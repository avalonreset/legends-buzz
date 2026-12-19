"""Regression unit tests covering Stage 4C security, protocol, and CLI hardening (H-1..L-3, I-1)."""
from __future__ import annotations

import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from legends_buzz.api import (
    BuzzSecurityError,
    BuzzValidationError,
    _BECH32_ALPHABET,
    _bech32_hrp_expand,
    _bech32_polymod,
    _http_get,
    _is_disallowed_ip,
    check_no_symlink_chain,
    cli_inventory,
    scrub_payload,
    scrub_secrets,
    validate_relay_url,
)
from legends_buzz.blueprints import BLUEPRINTS, build_relay_upgrade_plan
from legends_buzz.cli import MAX_NIP29_INPUT_BYTES, _emit_json, main as cli_main
from legends_buzz.desktop import (
    _check_no_symlink_chain as desktop_check_no_symlink_chain,
    audit_desktop_install,
    scan_embedded_frontend_assets,
    sha256_file_bounded,
)
from legends_buzz.mcp_map import query_mcp_map, render_mcp_map_markdown
from legends_buzz.nip29 import (
    _bech32_encode_tlv,
    build_subgroup_tree,
    encode_naddr,
    inspect_nip29_payload,
    parse_group_metadata_event,
    parse_nip29_invite_uri,
    parse_pin_list_event,
)

SAMPLE_PUBKEY = "f87ad5a085eff18299c8409dc13be588444aa7db7d7ee41ef2de03d18f6400cb"
SAMPLE_EV_1 = "1" * 64
SAMPLE_COORD = f"30023:{SAMPLE_PUBKEY}:ops-runbook"


def _build_synthetic_pe(subsystem: int, extra_payload: bytes = b"") -> bytes:
    mz = bytearray(64)
    mz[0:2] = b"MZ"
    struct.pack_into("<I", mz, 0x3C, 64)
    pe_hdr = bytearray(24 + 96)
    pe_hdr[0:4] = b"PE\x00\x00"
    struct.pack_into("<H", pe_hdr, 24, 0x20B)
    struct.pack_into("<H", pe_hdr, 24 + 68, subsystem)
    return bytes(mz) + bytes(pe_hdr) + extra_payload


def _synth_bech32(hrp: str, payload_32: bytes) -> str:
    acc = 0
    bits = 0
    words: list[int] = []
    for byte in payload_32:
        acc = (acc << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            words.append((acc >> bits) & 31)
    if bits:
        words.append((acc << (5 - bits)) & 31)
    values = _bech32_hrp_expand(hrp) + words
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ 1
    checksum = [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]
    return hrp + "1" + "".join(_BECH32_ALPHABET[w] for w in words + checksum)


def _raw_naddr_tlv(identifier: str, pubkey_hex: str, kind: int = 39000, relays: list[str] | None = None) -> str:
    d_bytes = identifier.encode("utf-8")
    tlv = bytearray([0, len(d_bytes)]) + bytearray(d_bytes)
    for relay in relays or []:
        r_bytes = relay.encode("utf-8")
        tlv.extend([1, len(r_bytes)])
        tlv.extend(r_bytes)
    pk_bytes = bytes.fromhex(pubkey_hex)
    tlv.extend([2, len(pk_bytes)])
    tlv.extend(pk_bytes)
    tlv.extend([3, 4])
    tlv.extend(struct.pack(">I", kind))
    return _bech32_encode_tlv("naddr", bytes(tlv))


class H1SecretScrubbingAndInviteTests(unittest.TestCase):
    def test_scrub_secrets_redacts_underscore_prefixed_nsec_and_tokens(self) -> None:
        synth_nsec = _synth_bech32("nsec", b"\x22" * 32)
        synth_hex = "ab" * 32
        synth_tok = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9=="
        sample = (
            f"backup_{synth_nsec}_prod "
            f"BUZZ_PRIVATE_KEY={synth_hex} "
            f"BUZZ_FEDERATED_IDENTITY_TOKEN={synth_tok}"
        )
        scrubbed = scrub_secrets(sample)
        self.assertNotIn(synth_nsec, scrubbed)
        self.assertNotIn(synth_hex, scrubbed)
        self.assertNotIn(synth_tok, scrubbed)
        self.assertIn("backup_nsec1[REDACTED]_prod", scrubbed)
        self.assertIn("[REDACTED_HEX64]", scrubbed)
        self.assertIn("[REDACTED_TOKEN]", scrubbed)

    def test_scrub_secrets_does_not_corrupt_legitimate_catalog_or_blueprints(self) -> None:
        md = render_mcp_map_markdown(query_mcp_map())
        self.assertEqual(scrub_secrets(md), md)
        plan_json = json.dumps(build_relay_upgrade_plan("https://buzz.example.com"), indent=2)
        self.assertEqual(scrub_secrets(plan_json), plan_json)
        for bp in BLUEPRINTS.values():
            self.assertEqual(scrub_secrets(bp["content"]), bp["content"])

    def test_invite_uri_rejects_bech32_nsec_in_invite_code(self) -> None:
        valid_naddr = encode_naddr("ops-room", SAMPLE_PUBKEY, 39000, ["wss://buzz.example.com"])
        synth_nsec = _synth_bech32("nsec", b"\x33" * 32)
        for bad_code in (synth_nsec, synth_nsec.upper(), f"prefix_{synth_nsec}", "nsec1short"):
            with self.subTest(bad_code=bad_code[:16]):
                with self.assertRaises(BuzzValidationError):
                    parse_nip29_invite_uri(f"{valid_naddr}?invite={bad_code}")
                err_buf = io.StringIO()
                out_buf = io.StringIO()
                with mock.patch("sys.stdout", out_buf), mock.patch("sys.stderr", err_buf):
                    rc = cli_main(["nip29-inspect", "--invite-uri", f"{valid_naddr}?invite={bad_code}"])
                self.assertEqual(rc, 2)
                self.assertEqual(out_buf.getvalue(), "")
                self.assertNotIn(synth_nsec, err_buf.getvalue())

    def test_cli_emit_json_and_markdown_scrub_embedded_secrets(self) -> None:
        synth_nsec = _synth_bech32("nsec", b"\x44" * 32)
        synth_hex = "cd" * 32
        synth_tok = "tok_secret_value_0123456789abcdef"
        ev = {
            "kind": 39000,
            "tags": [
                ["d", "ops-room"],
                ["name", f"leak_{synth_nsec}"],
                ["about", f"BUZZ_PRIVATE_KEY={synth_hex} BUZZ_FEDERATED_IDENTITY_TOKEN={synth_tok}"],
            ],
        }
        out_buf = io.StringIO()
        with mock.patch("sys.stdout", out_buf):
            rc = cli_main(["nip29-inspect", "--event-json", json.dumps(ev)])
        self.assertEqual(rc, 0)
        rendered = out_buf.getvalue()
        self.assertNotIn(synth_nsec, rendered)
        self.assertNotIn(synth_hex, rendered)
        self.assertNotIn(synth_tok, rendered)
        parsed = json.loads(rendered)
        self.assertIn("nsec1[REDACTED]", parsed["name"])
        self.assertIn("[REDACTED_HEX64]", parsed["about"])
        self.assertIn("[REDACTED_TOKEN]", parsed["about"])

        # Markdown relay-upgrade-plan scrubbing
        md_buf = io.StringIO()
        with mock.patch("sys.stdout", md_buf):
            rc_md = cli_main(
                [
                    "relay-upgrade-plan",
                    "--relay",
                    f"https://buzz.example.com/{synth_nsec}",
                    "--format",
                    "markdown",
                ]
            )
        self.assertEqual(rc_md, 0)
        self.assertNotIn(synth_nsec, md_buf.getvalue())
        self.assertIn("nsec1[REDACTED]", md_buf.getvalue())

    def test_http_get_scrubs_200_ok_body(self) -> None:
        synth_nsec = _synth_bech32("nsec", b"\x55" * 32)
        synth_hex = "ef" * 32
        synth_tok = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9_200"
        body_bytes = json.dumps(
            {
                "name": f"Relay {synth_nsec}",
                "description": f"BUZZ_PRIVATE_KEY={synth_hex}",
                "nip29": {"subgroups": True, "leak": f"BUZZ_FEDERATED_IDENTITY_TOKEN={synth_tok}"},
            }
        ).encode("utf-8")

        class _FakeResp:
            status = 200
            headers = {"Content-Type": "application/nostr+json"}

            def read(self, n: int = -1) -> bytes:
                return body_bytes[:n] if n >= 0 else body_bytes

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        class _FakeOpener:
            def open(self, req, timeout=10.0):
                return _FakeResp()

        with mock.patch("urllib.request.build_opener", return_value=_FakeOpener()):
            resp = _http_get("https://buzz.example.com/")
        self.assertTrue(resp["ok"])
        self.assertNotIn(synth_nsec, resp["body"])
        self.assertNotIn(synth_hex, resp["body"])
        self.assertNotIn(synth_tok, resp["body"])
        parsed = json.loads(resp["body"])
        self.assertIn("nsec1[REDACTED]", parsed["name"])

    def test_p2_h1_multiline_json_escaped_and_dict_key_secrets_scrubbed(self) -> None:
        synth_nsec = _synth_bech32("nsec", b"\x66" * 32)
        synth_hex = "12" * 32
        synth_tok = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9_p2h1"

        # 1. Multiline / control-escaped nsec1 in JSON payload via _emit_json & scrub_payload
        payload = {
            "multiline": f"line1\n{synth_nsec}\t{synth_nsec}\r{synth_nsec}",
            "quoted_env": f'BUZZ_PRIVATE_KEY="{synth_hex}" BUZZ_FEDERATED_IDENTITY_TOKEN="{synth_tok}"',
            "BUZZ_PRIVATE_KEY": synth_hex,
            "private_key": synth_hex,
            "buzz_nsec": synth_nsec,
            "BUZZ_FEDERATED_IDENTITY_TOKEN": synth_tok,
            "Authorization": f"Bearer {synth_tok}",
            "nested": [
                {"authorization": synth_tok},
                {"buzz_private_key_hex": synth_hex},
            ],
        }
        out_buf = io.StringIO()
        with mock.patch("sys.stdout", out_buf):
            _emit_json(payload)
        emitted = out_buf.getvalue()
        self.assertNotIn(synth_nsec, emitted)
        self.assertNotIn(synth_hex, emitted)
        self.assertNotIn(synth_tok, emitted)
        parsed = json.loads(emitted)
        self.assertEqual(parsed["multiline"], "line1\nnsec1[REDACTED]\tnsec1[REDACTED]\rnsec1[REDACTED]")
        self.assertEqual(parsed["BUZZ_PRIVATE_KEY"], "[REDACTED_HEX64]")
        self.assertEqual(parsed["private_key"], "[REDACTED_HEX64]")
        self.assertEqual(parsed["buzz_nsec"], "nsec1[REDACTED]")
        self.assertEqual(parsed["BUZZ_FEDERATED_IDENTITY_TOKEN"], "[REDACTED_TOKEN]")
        self.assertEqual(parsed["Authorization"], "Bearer [REDACTED_TOKEN]")
        self.assertEqual(parsed["nested"][0]["authorization"], "[REDACTED_TOKEN]")
        self.assertEqual(parsed["nested"][1]["buzz_private_key_hex"], "[REDACTED_HEX64]")
        self.assertIn("[REDACTED_HEX64]", parsed["quoted_env"])
        self.assertIn("[REDACTED_TOKEN]", parsed["quoted_env"])

        # 2. Raw JSON-serialized HTTP body with \n, \t, \r, \b, \f, \u000a prefixes and escaped quotes / JSON keys
        raw_json_body = (
            json.dumps(
                {
                    "desc": f"line1\n{synth_nsec}\t{synth_nsec}\r{synth_nsec}\b{synth_nsec}\f{synth_nsec}",
                    "env": f'BUZZ_PRIVATE_KEY="{synth_hex}" BUZZ_FEDERATED_IDENTITY_TOKEN="{synth_tok}"',
                    "BUZZ_PRIVATE_KEY": synth_hex,
                    "BUZZ_FEDERATED_IDENTITY_TOKEN": synth_tok,
                    "Authorization": f"Bearer {synth_tok}",
                }
            )
            + f' "\\u000a{synth_nsec}"'
        )
        scrubbed_raw = scrub_secrets(raw_json_body)
        self.assertNotIn(synth_nsec, scrubbed_raw)
        self.assertNotIn(synth_hex, scrubbed_raw)
        self.assertNotIn(synth_tok, scrubbed_raw)
        self.assertIn(r"\nnsec1[REDACTED]", scrubbed_raw)
        self.assertIn(r"\tnsec1[REDACTED]", scrubbed_raw)
        self.assertIn(r"\rnsec1[REDACTED]", scrubbed_raw)
        self.assertIn(r"\bnsec1[REDACTED]", scrubbed_raw)
        self.assertIn(r"\fnsec1[REDACTED]", scrubbed_raw)
        self.assertIn(r"\u000ansec1[REDACTED]", scrubbed_raw)

        # Verify raw JSON HTTP 200 body via _http_get() has zero leak and stays valid JSON
        http_body_bytes = json.dumps(
            {
                "description": f"line1\n{synth_nsec}",
                "BUZZ_PRIVATE_KEY": synth_hex,
                "BUZZ_FEDERATED_IDENTITY_TOKEN": synth_tok,
                "env_line": f'BUZZ_PRIVATE_KEY="{synth_hex}"',
            }
        ).encode("utf-8")

        class _FakeResp:
            status = 200
            headers = {"Content-Type": "application/json"}

            def read(self, n: int = -1) -> bytes:
                return http_body_bytes[:n] if n >= 0 else http_body_bytes

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        class _FakeOpener:
            def open(self, req, timeout=10.0):
                return _FakeResp()

        with mock.patch("urllib.request.build_opener", return_value=_FakeOpener()):
            resp = _http_get("https://buzz.example.com/")
        self.assertNotIn(synth_nsec, resp["body"])
        self.assertNotIn(synth_hex, resp["body"])
        self.assertNotIn(synth_tok, resp["body"])
        parsed_http = json.loads(resp["body"])
        self.assertEqual(parsed_http["description"], "line1\nnsec1[REDACTED]")
        self.assertEqual(parsed_http["BUZZ_PRIVATE_KEY"], "[REDACTED_HEX64]")
        self.assertEqual(parsed_http["BUZZ_FEDERATED_IDENTITY_TOKEN"], "[REDACTED_TOKEN]")

    def test_p2_h1_benign_authorization_and_bearer_strings_preserved_verbatim(self) -> None:
        benign_cases = [
            "https://auth.example.com/authorization/oauth2/callback",
            "authorization_header_missing_on_request",
            "bearer_assertion_expired_retry_login",
        ]
        for text in benign_cases:
            with self.subTest(text=text):
                self.assertEqual(scrub_secrets(text), text)
                self.assertEqual(scrub_payload({"detail": text})["detail"], text)

        out_buf = io.StringIO()
        with mock.patch("sys.stdout", out_buf):
            _emit_json({"cases": benign_cases})
        self.assertEqual(json.loads(out_buf.getvalue())["cases"], benign_cases)


class H2ReparseLinkAndNtfsJunctionTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "Windows NTFS directory junction test requires Windows")
    def test_real_windows_ntfs_junction_rejected_across_api_cli_and_desktop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            real_dir = base / "real_target"
            real_dir.mkdir()
            ev_file = real_dir / "event.json"
            ev_file.write_text(json.dumps({"kind": 39000, "tags": [["d", "ops"]]}), encoding="utf-8")

            junc_dir = base / "junc_link"
            proc = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(junc_dir), str(real_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"mklink /J failed: {proc.stdout} {proc.stderr}")
            try:
                from legends_buzz.api import _is_reparse_link

                self.assertTrue(_is_reparse_link(junc_dir))

                # Direct junction and child under junction refused by check_no_symlink_chain
                with self.assertRaises(BuzzSecurityError):
                    check_no_symlink_chain(junc_dir)
                with self.assertRaises(BuzzSecurityError):
                    check_no_symlink_chain(junc_dir / "event.json")

                # CLI nip29-inspect --event-file refuses file under junction
                err_buf = io.StringIO()
                with mock.patch("sys.stderr", err_buf):
                    rc = cli_main(["nip29-inspect", "--event-file", str(junc_dir / "event.json")])
                self.assertEqual(rc, 2)
                self.assertIn("BuzzSecurityError", err_buf.getvalue())

                # audit_desktop_install refuses junction as install_dir
                with self.assertRaises(BuzzSecurityError):
                    audit_desktop_install(install_dir=junc_dir)

                # audit_desktop_install refuses junction at root/bin and root/scripts
                inst_bin = base / "inst_bin"
                inst_bin.mkdir()
                bin_junc = inst_bin / "bin"
                proc_bin = subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(bin_junc), str(real_dir)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc_bin.returncode, 0)
                with self.assertRaises(BuzzSecurityError):
                    audit_desktop_install(install_dir=inst_bin)

                inst_scripts = base / "inst_scripts"
                inst_scripts.mkdir()
                scripts_junc = inst_scripts / "scripts"
                proc_scripts = subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(scripts_junc), str(real_dir)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc_scripts.returncode, 0)
                with self.assertRaises(BuzzSecurityError):
                    audit_desktop_install(install_dir=inst_scripts)
            finally:
                for link in (junc_dir, base / "inst_bin" / "bin", base / "inst_scripts" / "scripts"):
                    if link.exists() or getattr(link, "is_junction", lambda: False)():
                        subprocess.run(["cmd", "/c", "rmdir", str(link)], capture_output=True, check=False)

    def test_reparse_check_runs_before_exists_or_is_file_on_desktop_candidates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "Buzz-Safe"
            root.mkdir()
            target_script = (root / "scripts" / "native-mcp-client.mjs").resolve()

            orig_is_file = Path.is_file
            called_is_file_on_target = False

            def tracked_is_file(self_path: Path) -> bool:
                nonlocal called_is_file_on_target
                if self_path.name == "native-mcp-client.mjs":
                    called_is_file_on_target = True
                return orig_is_file(self_path)

            def fake_reparse(p: Path) -> bool:
                return p.name == "native-mcp-client.mjs"

            with (
                mock.patch("legends_buzz.desktop._is_reparse_link", side_effect=fake_reparse),
                mock.patch.object(Path, "is_file", tracked_is_file),
            ):
                with self.assertRaises(BuzzSecurityError):
                    audit_desktop_install(install_dir=root)
            self.assertFalse(called_is_file_on_target)
            self.assertEqual(target_script.name, "native-mcp-client.mjs")

    def test_p2_l1_check_no_symlink_chain_traverses_parents_top_down_before_leaf(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            leaf = Path(tmp) / "lvl1" / "lvl2" / "leaf.txt"
            abs_leaf = leaf.expanduser().absolute()
            expected_order = list(reversed(abs_leaf.parents)) + [abs_leaf]
            if sys.platform == "darwin":
                expected_order = [p for p in expected_order if p not in {Path("/var"), Path("/tmp"), Path("/etc")}]

            for label, checker, patch_target in (
                ("api", check_no_symlink_chain, "legends_buzz.api._is_reparse_link"),
                ("desktop", desktop_check_no_symlink_chain, "legends_buzz.desktop._is_reparse_link"),
            ):
                with self.subTest(module=label, mode="full_order"):
                    seen: list[Path] = []

                    def record_clean(p: Path) -> bool:
                        seen.append(p)
                        return False

                    with mock.patch(patch_target, side_effect=record_clean):
                        checker(leaf)
                    self.assertEqual(seen, expected_order)

                with self.subTest(module=label, mode="short_circuit_at_parent"):
                    seen_short: list[Path] = []

                    def fail_at_lvl1(p: Path) -> bool:
                        seen_short.append(p)
                        return p.name == "lvl1"

                    with mock.patch(patch_target, side_effect=fail_at_lvl1):
                        with self.assertRaises(BuzzSecurityError):
                            checker(leaf)
                    self.assertEqual(seen_short[-1].name, "lvl1")
                    self.assertNotIn(abs_leaf, seen_short)
                    self.assertFalse(any(p.name in ("lvl2", "leaf.txt") for p in seen_short))


class M1HostnameEncodeNaddrAndSixToFourTests(unittest.TestCase):
    def test_nip29_display_and_relay_urls_block_internal_fqdn_malformed_and_port_zero(self) -> None:
        bad_display_urls = [
            "https://postgres:5432/evil",
            "https://redis/evil",
            "https://buzz-relay:3000/_readiness",
            "https://metadata/computeMetadata/v1/",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://instance-data.ec2.internal/latest/meta-data/",
            "https://router.home.arpa/a.png",
            "https://app.corp/a.png",
            "https://nas.lan/a.png",
            "https://test.invalid/a.png",
            "https://evil..example.com/a.png",
            "https://example.com../a.png",
            "https://-bad.example.com/a.png",
            "https://bad-.example.com/a.png",
            "https://host.123/a.png",
            "https://example.com:0/a.png",
            "https://[2002:7f00:0001::1]/a.png",
            "https://[2002:a9fe:a9fe::1]/a.png",
            "https://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/a.png",
            "https://" + ("a" * 60 + ".") * 5 + "com/a.png",
        ]
        for bad_url in bad_display_urls:
            with self.subTest(display_url=bad_url):
                with self.assertRaises(BuzzValidationError):
                    parse_group_metadata_event({"kind": 39000, "tags": [["d", "g1"], ["banner", bad_url]]})

        bad_relay_urls = [
            "wss://postgres:5432",
            "wss://buzz-relay:3000",
            "wss://metadata.google.internal",
            "wss://node.home.arpa",
            "wss://relay.corp",
            "wss://relay.lan",
            "wss://relay.invalid",
            "wss://evil..example.com",
            "wss://example.com:0",
            "wss://[2002:7f00:0001::1]",
            "wss://[2002:a9fe:a9fe::1]",
        ]
        for bad_relay in bad_relay_urls:
            with self.subTest(relay_url=bad_relay):
                with self.assertRaises(BuzzValidationError):
                    parse_pin_list_event({"kind": 9010, "tags": [["h", "ops"], ["e", SAMPLE_EV_1, bad_relay]]})

    def test_encode_naddr_validates_kind_identifier_and_relays(self) -> None:
        with self.assertRaises(BuzzValidationError):
            encode_naddr("ops", SAMPLE_PUBKEY, kind=True)  # type: ignore[arg-type]
        with self.assertRaises(BuzzValidationError):
            encode_naddr("ops", SAMPLE_PUBKEY, kind=False)  # type: ignore[arg-type]
        with self.assertRaises(BuzzValidationError):
            encode_naddr("ops", SAMPLE_PUBKEY, kind=39000.0)  # type: ignore[arg-type]
        with self.assertRaises(BuzzValidationError):
            encode_naddr("", SAMPLE_PUBKEY, kind=39000)
        with self.assertRaises(BuzzValidationError):
            encode_naddr("../escape", SAMPLE_PUBKEY, kind=39000)
        with self.assertRaises(BuzzValidationError):
            encode_naddr("--help", SAMPLE_PUBKEY, kind=39000)
        with self.assertRaises(BuzzValidationError):
            encode_naddr("ops", SAMPLE_PUBKEY, relays=["javascript:alert(1)"])
        with self.assertRaises(BuzzValidationError):
            encode_naddr("ops", SAMPLE_PUBKEY, relays=["http://127.0.0.1:8080\r\nX-Evil: 1"])
        with self.assertRaises(BuzzValidationError):
            encode_naddr("ops", SAMPLE_PUBKEY, relays=["wss://example.com:0"])
        with self.assertRaises(BuzzValidationError):
            encode_naddr("ops", SAMPLE_PUBKEY, relays=[f"wss://r{i}.example.com" for i in range(33)])

    def test_api_is_disallowed_ip_blocks_sixtofour_and_teredo(self) -> None:
        for ip_text in (
            "2002:7f00:0001::1",
            "2002:a9fe:a9fe::1",
            "2002:0a00:0001::1",
            "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
            "::ffff:127.0.0.1",
            "100.64.0.1",
        ):
            with self.subTest(ip=ip_text):
                self.assertTrue(_is_disallowed_ip(ipaddress.ip_address(ip_text)))

        self.assertFalse(_is_disallowed_ip(ipaddress.ip_address("93.184.216.34")))
        self.assertFalse(_is_disallowed_ip(ipaddress.ip_address("2606:2800:220:1:248:1893:25c8:1946")))

        fake_6to4 = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2002:7f00:0001::1", 443, 0, 0))]
        with mock.patch("socket.getaddrinfo", return_value=fake_6to4):
            with self.assertRaises(BuzzSecurityError):
                validate_relay_url("https://sixtofour.example.com", allow_private_network=False)


class M2BoundsErrorHandlingAndLinearTreeTests(unittest.TestCase):
    def test_cli_nip29_inspect_handles_non_utf8_oversized_and_deep_recursion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_utf8 = Path(tmp) / "utf16.json"
            bad_utf8.write_bytes(b"\xff\xfe{\x00}\x00")
            err_buf = io.StringIO()
            with mock.patch("sys.stderr", err_buf):
                rc = cli_main(["nip29-inspect", "--event-file", str(bad_utf8)])
            self.assertEqual(rc, 2)
            payload = json.loads(err_buf.getvalue())
            self.assertEqual(payload["error_type"], "BuzzValidationError")

            oversized = Path(tmp) / "huge.json"
            oversized.write_bytes(b" " * (MAX_NIP29_INPUT_BYTES + 10))
            err_buf2 = io.StringIO()
            with mock.patch("sys.stderr", err_buf2):
                rc2 = cli_main(["nip29-inspect", "--event-file", str(oversized)])
            self.assertEqual(rc2, 2)
            self.assertEqual(json.loads(err_buf2.getvalue())["error_type"], "BuzzValidationError")

        # Oversized inline JSON
        err_buf3 = io.StringIO()
        with mock.patch("sys.stderr", err_buf3):
            rc3 = cli_main(["nip29-inspect", "--event-json", " " * (MAX_NIP29_INPUT_BYTES + 10)])
        self.assertEqual(rc3, 2)
        self.assertEqual(json.loads(err_buf3.getvalue())["error_type"], "BuzzValidationError")

        # Deep recursion JSON does not crash with unhandled traceback
        deep_json = ("[" * 1500) + ("]" * 1500)
        err_buf4 = io.StringIO()
        with mock.patch("sys.stderr", err_buf4):
            rc4 = cli_main(["nip29-inspect", "--event-json", deep_json])
        self.assertEqual(rc4, 2)
        self.assertEqual(json.loads(err_buf4.getvalue())["error_type"], "BuzzValidationError")

    def test_nip29_caps_tags_events_coord_len_and_linear_tree_build(self) -> None:
        too_many_tags = [["d", "ops"]] + [["name", "x"]] * 4096
        with self.assertRaises(BuzzValidationError):
            parse_group_metadata_event({"kind": 39000, "tags": too_many_tags})

        long_coord = f"30023:{SAMPLE_PUBKEY}:" + ("d" * 257)
        with self.assertRaises(BuzzValidationError):
            parse_pin_list_event({"kind": 9010, "tags": [["h", "ops"], ["a", long_coord]]})

        too_many_events = [{"kind": 39000, "tags": [["d", f"g{i}"]]} for i in range(2001)]
        with self.assertRaises(BuzzValidationError):
            build_subgroup_tree(too_many_events)

        # Deep 1500-node chain executes in linear O(N) time well under 1 second
        chain = [{"kind": 39000, "tags": [["d", "g0"], ["child", "g1"]]}]
        for i in range(1, 1499):
            chain.append({"kind": 39000, "tags": [["d", f"g{i}"], ["parent", f"g{i - 1}"], ["child", f"g{i + 1}"]]})
        chain.append({"kind": 39000, "tags": [["d", "g1499"], ["parent", "g1498"]]})
        t0 = time.monotonic()
        tree = build_subgroup_tree(chain)
        elapsed = time.monotonic() - t0
        self.assertTrue(tree["ok"])
        self.assertEqual(tree["group_count"], 1500)
        self.assertLess(elapsed, 2.0)


class M3CliFlagsAndProtocolCorrectnessTests(unittest.TestCase):
    def test_mcp_map_and_docs_use_home_channel_and_channels_create_type(self) -> None:
        proj = query_mcp_map(domain="projects")["domains"][0]
        add_ch = next(s for s in proj["subcommands"] if s["name"] == "add-channel")
        self.assertIn("--home-channel", add_ch["syntax"])
        self.assertNotIn("--slug", add_ch["syntax"])

        tpl = query_mcp_map(domain="channel_templates")["domains"][0]
        tpl_proj = next(s for s in tpl["subcommands"] if s["name"] == "apply-project-channel")
        self.assertIn("--home-channel", tpl_proj["syntax"])
        self.assertNotIn("--slug", tpl_proj["syntax"])

        ch = query_mcp_map(domain="channels")["domains"][0]
        ch_create = next(s for s in ch["subcommands"] if s["name"] == "create")
        self.assertIn("--type <stream|forum>", ch_create["syntax"])

        for rel in (
            "wiki/moderation-projects-and-workflows.md",
            "knowledge/buzz/vault/moderation-projects-and-workflows.md",
        ):
            txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertIn("projects add-channel --home-channel", txt)
            self.assertNotIn("projects add-channel --slug", txt)

    def test_p2_l2_projects_subcommands_use_positional_slug(self) -> None:
        proj = query_mcp_map(domain="projects")["domains"][0]
        by_name = {s["name"]: s["syntax"] for s in proj["subcommands"]}
        for subcmd in ("create", "get", "add-repo", "remove-repo", "update", "delete"):
            with self.subTest(subcmd=subcmd):
                syntax = by_name[subcmd]
                self.assertNotIn("--slug", syntax)
                self.assertIn(f"projects {subcmd} <slug>", syntax)

        for rel in (
            "wiki/moderation-projects-and-workflows.md",
            "knowledge/buzz/vault/moderation-projects-and-workflows.md",
        ):
            txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertIn("buzz projects create cto-legends --name", txt)
            self.assertIn("buzz projects add-repo cto-legends --repo", txt)
            self.assertNotIn("--slug", txt)

    def test_strict_kind_group_id_address_coord_tags_and_empty_tree(self) -> None:
        # Float and bool kinds rejected
        for bad_kind in (39000.0, 9010.0, True, False):
            with self.subTest(bad_kind=bad_kind):
                with self.assertRaises(BuzzValidationError):
                    inspect_nip29_payload({"kind": bad_kind, "tags": [["d", "g1"]]})

        # Unsafe naddr identifiers rejected by parse_nip29_invite_uri
        for bad_id in ("../../etc/passwd", "<script>", ".", "..", "a..b", "--help", "-x"):
            with self.subTest(bad_id=bad_id):
                raw_uri = _raw_naddr_tlv(bad_id, SAMPLE_PUBKEY, 39000, ["wss://buzz.example.com"])
                with self.assertRaises(BuzzValidationError):
                    parse_nip29_invite_uri(raw_uri)

        # Non-addressable kinds & leading zeros rejected in 'a' tags
        for bad_coord in (
            f"1:{SAMPLE_PUBKEY}:slug",
            f"9:{SAMPLE_PUBKEY}:slug",
            f"1059:{SAMPLE_PUBKEY}:slug",
            f"29999:{SAMPLE_PUBKEY}:slug",
            f"40000:{SAMPLE_PUBKEY}:slug",
            f"030023:{SAMPLE_PUBKEY}:slug",
            f"0039000:{SAMPLE_PUBKEY}:slug",
        ):
            with self.subTest(bad_coord=bad_coord):
                with self.assertRaises(BuzzValidationError):
                    parse_pin_list_event({"kind": 39005, "tags": [["d", "ops"], ["a", bad_coord]]})

        # Fail-closed non-string or non-list tags
        for bad_tags in (
            [["d", "ops"], "not-a-list"],
            [["d", "ops"], []],
            [["d", "ops"], ["name", 123]],
            [["d", "ops"], ["name", None]],
            [["d", "ops"], ["name", True]],
            [["d", "ops"], [123, "val"]],
        ):
            with self.subTest(bad_tags=bad_tags):
                with self.assertRaises(BuzzValidationError):
                    parse_group_metadata_event({"kind": 39000, "tags": bad_tags})
        with self.assertRaises(BuzzValidationError):
            parse_pin_list_event({"kind": 9010, "tags": [["h", "ops"], ["e", 123]]})

        # Empty subgroup array rejected
        with self.assertRaises(BuzzValidationError):
            build_subgroup_tree([])
        err_buf = io.StringIO()
        with mock.patch("sys.stderr", err_buf):
            self.assertEqual(cli_main(["nip29-inspect", "--event-json", "[]"]), 2)


class LowFindingsAndDesktopCandidatesTests(unittest.TestCase):
    def test_l1_no_stale_domain_copy_in_manifest_script_or_svgs(self) -> None:
        manifest = json.loads((REPO_ROOT / "assets" / "manifest.json").read_text(encoding="utf-8"))
        self.assertIn("30-domain", manifest["subtitle"])
        self.assertNotIn("28-domain", manifest["subtitle"])
        self.assertNotIn("26-domain", manifest["subtitle"])

        script_txt = (REPO_ROOT / "scripts" / "render_cards.py").read_text(encoding="utf-8")
        for stale in ("26-domain", "26-Domain", "26 Buzz domains", "28-domain", "28-Domain", "28 Buzz domains"):
            self.assertNotIn(stale, script_txt)
        self.assertIn("30 Buzz domains", script_txt)
        self.assertIn("30-Domain CLI", script_txt)

        for svg_path in (REPO_ROOT / "assets" / "cards" / "r1").glob("*.svg"):
            raw = svg_path.read_bytes()
            self.assertNotIn(b"\r\n", raw, f"CRLF found in {svg_path.name}")
            txt = raw.decode("utf-8")
            self.assertNotIn("26-domain", txt)
            self.assertNotIn("26 Buzz domains", txt)
            self.assertNotIn("28-domain", txt)
            self.assertNotIn("28 Buzz domains", txt)

    def test_l2_oversized_binary_raises_buzz_security_error_and_chunked_hash_matches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "buzz.exe"
            payload = _build_synthetic_pe(3, b"0123456789" * 100)
            sample.write_bytes(payload)

            expected = hashlib.sha256(payload).hexdigest()
            self.assertEqual(sha256_file_bounded(sample), expected)

            with self.assertRaises(BuzzSecurityError):
                sha256_file_bounded(sample, max_bytes=32)

            with self.assertRaises(BuzzSecurityError):
                scan_embedded_frontend_assets(sample, max_bytes=32)

            resolved = {
                "found": True,
                "source": "explicit",
                "path": str(sample),
                "rejected_gui_collisions": [],
            }
            with (
                mock.patch("legends_buzz.api.resolve_buzz_binary", return_value=resolved),
                mock.patch("legends_buzz.api.sha256_file_bounded", side_effect=BuzzSecurityError("too big")),
            ):
                with self.assertRaises(BuzzSecurityError):
                    cli_inventory(buzz_bin=sample)

    def test_l3_doctor_offline_flag_and_mutual_exclusion(self) -> None:
        out_buf = io.StringIO()
        with mock.patch("sys.stdout", out_buf):
            rc = cli_main(["doctor", "--offline", "--json"])
        self.assertEqual(rc, 0)
        parsed = json.loads(out_buf.getvalue())
        self.assertEqual(parsed["mode"], "offline")
        self.assertTrue(parsed["ok"])

        with mock.patch("sys.stderr", io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                cli_main(["doctor", "--offline", "--live"])
        self.assertEqual(cm.exception.code, 2)

    def test_i1_desktop_audit_inventories_buzz_dev_mcp_and_buzz_agent(self) -> None:
        gui_bytes = _build_synthetic_pe(
            2,
            b"<html>index.html</html> assets/MainScreen-AbCdEf12.js",
        )
        cui_bytes = _build_synthetic_pe(3, b"Buzz CUI")
        with tempfile.TemporaryDirectory() as tmp:
            iso_root = Path(tmp) / "Buzz-1.0"
            (iso_root / "bin").mkdir(parents=True)
            (iso_root / "Buzz.exe").write_bytes(gui_bytes)
            (iso_root / "bin" / "buzz.exe").write_bytes(cui_bytes)
            (iso_root / "buzz-dev-mcp.exe").write_bytes(cui_bytes)
            (iso_root / "buzz-agent.exe").write_bytes(cui_bytes)

            audit = audit_desktop_install(install_dir=iso_root)
            self.assertTrue(audit["healthy"])
            self.assertEqual(audit["layout"], "isolated_1x")
            self.assertIn("buzz_dev_mcp", audit["binaries"])
            self.assertIn("buzz_agent", audit["binaries"])


if __name__ == "__main__":
    unittest.main()
