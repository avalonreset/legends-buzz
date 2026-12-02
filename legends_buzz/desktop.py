"""Windows PE subsystem inspection, embedded frontend asset scanning, and Buzz Desktop install auditing."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import struct
import sys
from typing import Any

IMAGE_SUBSYSTEM_WINDOWS_GUI = 2
IMAGE_SUBSYSTEM_WINDOWS_CUI = 3
_ASSET_PATTERN = re.compile(rb"assets/[A-Za-z0-9._-]{4,120}\.(?:js|css|woff2?|svg|png|webp|wasm)")
_MACOS_SYSTEM_SYMLINKS = frozenset({Path("/var"), Path("/tmp"), Path("/etc")})


def _check_no_symlink_chain(path: Path) -> None:
    """Reject symlinked target paths or symlinked non-system parent directories before .resolve()."""
    from .api import BuzzSecurityError

    target = Path(path).expanduser()
    if target.is_symlink():
        raise BuzzSecurityError(f"Refusing symlinked path: {target}")
    for parent in target.absolute().parents:
        if sys.platform == "darwin" and parent in _MACOS_SYSTEM_SYMLINKS:
            continue
        if parent.is_symlink():
            raise BuzzSecurityError(f"Refusing path under symlinked parent directory: {parent}")


def inspect_pe_file(path: Path) -> dict[str, Any]:
    """Inspect a Windows Portable Executable (PE) header to classify GUI vs CUI (console) binaries."""
    target = Path(path)
    if not target.exists() or target.is_symlink() or not target.is_file():
        return {
            "exists": False,
            "is_pe": False,
            "subsystem_code": None,
            "subsystem": "missing",
        }
    try:
        with target.open("rb") as handle:
            mz = handle.read(64)
            if len(mz) < 64 or mz[:2] != b"MZ":
                return {
                    "exists": True,
                    "is_pe": False,
                    "subsystem_code": None,
                    "subsystem": "non_pe",
                }
            pe_offset = struct.unpack_from("<I", mz, 0x3C)[0]
            if pe_offset < 64 or pe_offset > 16 * 1024 * 1024:
                return {
                    "exists": True,
                    "is_pe": False,
                    "subsystem_code": None,
                    "subsystem": "non_pe",
                }
            handle.seek(pe_offset)
            header = handle.read(24 + 96)
            if len(header) < 24 + 70 or header[:4] != b"PE\x00\x00":
                return {
                    "exists": True,
                    "is_pe": False,
                    "subsystem_code": None,
                    "subsystem": "non_pe",
                }
            opt_magic = struct.unpack_from("<H", header, 24)[0]
            if opt_magic not in (0x10B, 0x20B):
                return {
                    "exists": True,
                    "is_pe": False,
                    "subsystem_code": None,
                    "subsystem": "non_pe",
                }
            subsystem_code = struct.unpack_from("<H", header, 24 + 68)[0]
    except OSError:
        return {
            "exists": False,
            "is_pe": False,
            "subsystem_code": None,
            "subsystem": "unreadable",
        }

    if subsystem_code == IMAGE_SUBSYSTEM_WINDOWS_CUI:
        subsystem_name = "cui"
    elif subsystem_code == IMAGE_SUBSYSTEM_WINDOWS_GUI:
        subsystem_name = "gui"
    else:
        subsystem_name = f"other_{subsystem_code}"

    return {
        "exists": True,
        "is_pe": True,
        "subsystem_code": subsystem_code,
        "subsystem": subsystem_name,
    }


def scan_embedded_frontend_assets(path: Path, max_bytes: int = 256 * 1024 * 1024) -> dict[str, Any]:
    """Scan a compiled Buzz Desktop binary for embedded index.html and hashed assets/... bundles."""
    target = Path(path)
    if not target.exists() or target.is_symlink() or not target.is_file():
        return {
            "exists": False,
            "has_index_html": False,
            "asset_count": 0,
            "sample_assets": [],
            "sha256": None,
            "size_bytes": 0,
        }
    size_bytes = target.stat().st_size
    if size_bytes > max_bytes:
        raise ValueError(f"Binary {target.name} exceeds scan ceiling ({size_bytes} > {max_bytes} bytes).")

    hasher = hashlib.sha256()
    has_index_html = False
    discovered_assets: set[str] = set()
    overlap = b""
    chunk_size = 4 * 1024 * 1024

    with target.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)
            window = overlap + chunk
            if not has_index_html and b"index.html" in window:
                has_index_html = True
            for match in _ASSET_PATTERN.finditer(window):
                discovered_assets.add(match.group(0).decode("ascii", errors="ignore"))
            overlap = window[-256:]

    sorted_assets = sorted(discovered_assets)
    return {
        "exists": True,
        "has_index_html": has_index_html,
        "asset_count": len(sorted_assets),
        "sample_assets": sorted_assets[:10],
        "sha256": hasher.hexdigest(),
        "size_bytes": size_bytes,
    }


def default_buzz_install_dir() -> Path:
    """Return the default platform installation directory for Buzz Desktop."""
    if os.name == "nt":
        local_app_data = os.environ.get("LOCALAPPDATA")
        if local_app_data:
            return Path(local_app_data) / "Programs" / "Buzz"
        return Path.home() / "AppData" / "Local" / "Programs" / "Buzz"
    return Path("/Applications/Buzz.app/Contents/MacOS")


def audit_desktop_install(
    install_dir: Path | None = None,
    cli_bin: Path | None = None,
) -> dict[str, Any]:
    """Audit a Buzz Desktop installation for NTFS Buzz.exe/buzz.exe collisions, PE subsystems, and embedded assets."""
    raw_root = Path(install_dir).expanduser() if install_dir else default_buzz_install_dir()
    _check_no_symlink_chain(raw_root)
    root = raw_root.resolve()
    findings: list[dict[str, str]] = []
    binaries: dict[str, Any] = {}

    root_buzz_path = root / "buzz.exe"
    if not root_buzz_path.exists() and (root / "Buzz.exe").exists():
        root_buzz_path = root / "Buzz.exe"

    candidates = [
        ("desktop_0x", root / "buzz-desktop.exe"),
        ("root_buzz_exe", root_buzz_path),
        ("bin_buzz_exe", root / "bin" / "buzz.exe"),
        ("bin_buzz_agent_command", root / "bin" / "buzz-agent-command.exe"),
        ("bin_goose_acp", root / "bin" / "goose-acp.exe"),
        ("buzz_acp_root", root / "buzz-acp.exe"),
    ]
    if cli_bin is not None:
        raw_cli = Path(cli_bin).expanduser()
        _check_no_symlink_chain(raw_cli)
        candidates.append(("explicit_cli_bin", raw_cli.resolve()))

    for label, candidate in candidates:
        if candidate.exists() and not candidate.is_symlink() and candidate.is_file():
            pe = inspect_pe_file(candidate)
            info: dict[str, Any] = {
                "path": str(candidate),
                "size_bytes": candidate.stat().st_size,
                "pe": pe,
            }
            if label in ("desktop_0x", "root_buzz_exe") and pe.get("subsystem") == "gui":
                assets = scan_embedded_frontend_assets(candidate)
                info["embedded_assets"] = assets
            else:
                info["sha256"] = hashlib.sha256(candidate.read_bytes()).hexdigest()
            binaries[label] = info

    ntfs_case_collision = False
    root_buzz = binaries.get("root_buzz_exe")
    bin_buzz = binaries.get("bin_buzz_exe")
    has_0x_colocated = ("desktop_0x" in binaries) or ("buzz_acp_root" in binaries)
    has_cui_bin_cli = bool(bin_buzz and bin_buzz["pe"].get("subsystem") == "cui")
    default_root = default_buzz_install_dir().resolve()
    is_default_buzz_root = root == default_root
    is_isolated_1x_layout = False

    if root_buzz and root_buzz["pe"].get("subsystem") == "gui":
        if not has_0x_colocated and has_cui_bin_cli and not is_default_buzz_root:
            is_isolated_1x_layout = True
        else:
            ntfs_case_collision = True
            findings.append(
                {
                    "severity": "critical",
                    "code": "ntfs_buzz_exe_case_collision",
                    "message": (
                        "Root buzz.exe/Buzz.exe has PE subsystem WINDOWS_GUI (2) instead of WINDOWS_CUI (3). "
                        "On Windows NTFS (case-insensitive), installing Buzz 1.0.x (block/buzz-app) directly into Programs\\Buzz "
                        "overwrites the CLI buzz.exe with the GUI Buzz.exe binary. Use bin\\buzz.exe for CLI "
                        "automation or restore a CUI buzz.exe at the install root and place Buzz 1.0 GUI in Programs\\Buzz-1.0."
                    ),
                }
            )

    gui_target = binaries.get("desktop_0x")
    if gui_target is None and root_buzz and root_buzz["pe"].get("subsystem") == "gui":
        gui_target = root_buzz

    if gui_target and "embedded_assets" in gui_target:
        assets_info = gui_target["embedded_assets"]
        if not assets_info.get("has_index_html") or int(assets_info.get("asset_count", 0)) == 0:
            findings.append(
                {
                    "severity": "critical",
                    "code": "missing_embedded_frontend_assets",
                    "message": (
                        "Desktop GUI binary is missing embedded index.html or hashed assets/ bundles "
                        "(the 0.5.22 empty-asset build trap). Run pnpm build before cargo build --release."
                    ),
                }
            )

    if not binaries:
        findings.append(
            {
                "severity": "warning",
                "code": "install_dir_empty_or_missing",
                "message": f"No Buzz binaries found under {root}.",
            }
        )

    native_mcp_script = root / "scripts" / "native-mcp-client.mjs"
    native_mcp_detected = native_mcp_script.is_file() and not native_mcp_script.is_symlink()

    if not binaries:
        layout = "empty"
    elif ntfs_case_collision:
        layout = "ntfs_collision"
    elif is_isolated_1x_layout:
        layout = "isolated_1x"
    else:
        layout = "0x_or_coexistence"

    healthy = not any(item["severity"] == "critical" for item in findings) and bool(binaries)
    return {
        "schema": "legends-buzz.desktop-audit/v1",
        "install_dir": str(root),
        "exists": root.is_dir(),
        "ok": healthy,
        "healthy": healthy,
        "layout": layout,
        "ntfs_case_collision_detected": ntfs_case_collision,
        "native_mcp_client_detected": native_mcp_detected,
        "binaries": binaries,
        "findings": findings,
    }
