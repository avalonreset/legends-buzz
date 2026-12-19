# Buzz 0.X vs 1.0 Architecture, macOS DPoP & Windows NTFS Safety

## 1. The Upstream Repository Split (`2026-11-05` / `2026-12-18`)

Block Buzz is maintained across two open-source repositories under the `block` GitHub organization:

| Repository | Scope | Latest Reference Release | Tauri Bundle Identifier |
| --- | --- | --- | --- |
| [`block/buzz`](https://github.com/block/buzz) | Relay (`buzz-relay` incl. `/buzz/v1` and `/open/`), CLI (`buzz-cli` with 29 root domains incl. `groups`, `gov`, `raw`, and `channel_templates`), `buzz-webhook-gateway`, Mobile (`mobile/`), SQLx Migrations (`migrations/`, 156 migrations), 30 Block NIP Specifications (`docs/nips/`), and the Buzz `0.X` Desktop App (`desktop/`). Note: `crates/buzz-dev-mcp`, `buzz-acp`, and `buzz-agent` were removed before `v1.0.17`. | `desktop-v0.5.30` tag; commit `b396029f` pinned by `buzz-app v1.0.21` | `xyz.block.buzz.app` |
| [`block/buzz-app`](https://github.com/block/buzz-app) | Next-generation Buzz `1.0` Tauri `2.13.1` Desktop & Web Application adding the `buzzodz` plugin manager (signing/trust/secret vault), bundled `webhooks` plugin, macOS DPoP bound sessions, `buzz-agent-controller`, `buzz-ifc` Information Flow Control, `nsec-backup`, standalone `buzz-mcp` stdio server (`src/buzz-mcp/main.ts` -> `dist-buzz-mcp/buzz-mcp.mjs`), and debug-only `buzz-native` UI testing bridge. | `v1.0.21` (stable; upgraded from `v1.0.11`) | `xyz.block.buzz.desktop` |

Note on `channel_templates` path quirk: `block/buzz-app` `src-tauri/tauri.conf.json` sets `"identifier": "xyz.block.buzz.desktop"`, while `crates/buzz-cli/src/commands/channel_templates.rs` continues to read `PROD_BUNDLE_IDENTIFIER = "xyz.block.buzz.app"` unless `--templates-file <path>` is passed explicitly.

## 2. Critical Windows NTFS `Buzz.exe` vs `buzz.exe` Case-Insensitive Collision

On Windows NTFS (which is case-insensitive by default), the packaging layout changed between Buzz `0.5.x` and Buzz `1.0.x`:

- **Buzz `0.5.x` (`desktop-v0.5.28` .. `desktop-v0.5.30`)**:
  - GUI application: `%LOCALAPPDATA%\Programs\Buzz\buzz-desktop.exe` (PE subsystem `IMAGE_SUBSYSTEM_WINDOWS_GUI = 2`)
  - CLI binary: `%LOCALAPPDATA%\Programs\Buzz\buzz.exe` (PE subsystem `IMAGE_SUBSYSTEM_WINDOWS_CUI = 3`)
- **Buzz `1.0.x` (`v1.0.0` .. `v1.0.21`, `block/buzz-app`)**:
  - GUI application: `%LOCALAPPDATA%\Programs\Buzz\Buzz.exe` (GUI binary, PE subsystem `IMAGE_SUBSYSTEM_WINDOWS_GUI = 2`, unsigned x64 NSIS installer)
  - CLI binary: `%LOCALAPPDATA%\Programs\Buzz\bin\buzz.exe` (`resources/bin/` -> `bin/`, PE subsystem `IMAGE_SUBSYSTEM_WINDOWS_CUI = 3`)
  - Standalone MCP server: `dist-buzz-mcp/buzz-mcp.mjs` (`src/buzz-mcp/main.ts`, `@modelcontextprotocol/server 2.5.0`)
  - Debug-only Tauri UI MCP bridge: `.mcp.json` configures `buzz-native` via `bin/node scripts/native-mcp-client.mjs` (`@hypothesi/tauri-mcp-server 0.13.3`).

### Why This Matters for AI Agents and Operators

1. **Silent CLI Overwrite**: Running the `1.0.x` NSIS installer directly into `%LOCALAPPDATA%\Programs\Buzz\` overwrites `buzz.exe` at the install root with the GUI `Buzz.exe`. Any script, scheduled task, or agent invoking `Programs\Buzz\buzz.exe` will spawn a GUI desktop window instead of running a console CLI command.
2. **Separate Tauri AppData Stores**: Buzz `0.X` stores its joined communities, WebView local storage, and managed ACP agent rosters under `%APPDATA%\xyz.block.buzz.app` and `%LOCALAPPDATA%\xyz.block.buzz.app`. Buzz `1.0.x` uses `xyz.block.buzz.desktop` and does not automatically migrate `0.X` joined communities or local ACP agent definitions.
3. **Windows Desktop Credential Transport Status**: In Buzz `1.0.x`, `BUZZ_CREDENTIAL_PROVIDER` and `buzz auth desktop pair` support macOS and Linux keychain sockets first; on native Windows, CLI and ACP agents authenticate reliably using `BUZZ_PRIVATE_KEY` (`nsec1...` or 64-char hex).
4. **Removed Build-Time Environment Variables (`docs/configuration.md`)**: `BUZZ_BUILD_AGENT_ENV`, `BUZZ_BUILD_BUZZ_AGENT_PROVIDER`, `BUZZ_BUILD_AGENT_ACCESS_OWNER_ONLY`, and `BUZZ_OWNER_MCP_COMMUNITIES` are no longer read by `block/buzz-app v1.0.21` builds.

### Recommended Coexistence Layout on Windows

- Keep `Programs\Buzz\buzz-desktop.exe` (`0.5.28` or owner-patched `0.5.28-owner.1`) as the active `xyz.block.buzz.app` client when preserving existing `0.X` community state and Windows ACP harnesses.
- Upgrade `Programs\Buzz\bin\buzz.exe` AND `Programs\Buzz\buzz.exe` to a `1.0.21+` console CLI binary (PE subsystem `CUI = 3`) alongside `bin\buzz-agent-command.exe` and `bin\goose-acp.exe` to unlock `raw`, `groups`, `gov`, and `NIP-GG` `repos` commands.
- Stage the `1.0.x` GUI executable in a separate folder (`Programs\Buzz-1.0\Buzz.exe`) so `Buzz.exe` never collides with `Programs\Buzz\buzz.exe`.
- Run `legends-buzz desktop-audit --json` and `legends-buzz cli-inventory --json` after any desktop update to verify PE subsystems (`cui` vs `gui`), confirm zero NTFS collisions, and inspect `supports_raw`, `supports_groups`, and `supports_gov`.

## 3. macOS Native Session DPoP (`docs/dpop-stage-1-2.md`) & Desktop Identity Controls

Starting in `block/buzz-app v1.0.17+` / `v1.0.21`, macOS clients support RFC 9449 **Demonstration of Proof-of-Possession (DPoP)** device-bound sessions (`secure-enclave` or `software` key backing):

- **Request Auth Model**: Bound requests send `Authorization: DPoP <token>` alongside exact-body `Nostr-Authorization` (`NIP-98`) carrying a random `nonce` tag.
- **Intentional Feature Restrictions in Bound Sessions**: Device-bound DPoP sessions intentionally disable **Decisions**, **Voice**, **Hosted Browser**, **Communities management**, **Remote Agents**, and the **Apps control plane**. Operators needing those workflows must use an unbound identity or dedicated CLI seat.
- **Self-Service Desktop Identity Settings**: Buzz Desktop Identity settings now expose **Unpair**, **Re-pair**, **Permanently retire identity**, and **Relink local agents** flows.

## 4. Preventing the Empty-Asset Custom Desktop Build Trap

When building `buzz-desktop.exe` from source on Windows (for example to apply custom moderation or notification patches), Tauri embeds the compiled frontend assets from `desktop/dist` (or the protected feature artifact staging directory) into the Rust executable only if `pnpm build` completes before `cargo build --release`.

- If `cargo build --release` is run against an unbuilt or cleaned frontend directory, Rust compiles a valid ~15 MB GUI binary containing zero embedded WebView assets (`has_index_html = false`, `asset_count = 0`), resulting in a blank white window at launch (first observed in `0.5.22`).
- `legends-buzz desktop-audit` scans the compiled executable for `index.html` and hashed `assets/...` bundle entries (expecting 200+ embedded assets in `1.0.x` and 480+ embedded assets in `0.5.28`) before the binary is promoted.

## 5. Official Upstream MCP Surfaces (`buzz-mcp` vs `buzz-native` vs Zero-Daemon CLI)

Block Buzz exposes two active MCP surfaces upstream in addition to the standalone CLI (after deleting `crates/buzz-dev-mcp` before `v1.0.17`):

1. **`buzz-mcp` (`block/buzz-app`, `src/buzz-mcp/main.ts` -> `dist-buzz-mcp/buzz-mcp.mjs`, `@modelcontextprotocol/server 2.5.0`)**: Active standalone Node stdio MCP server configured with `BUZZ_RELAY_URL`, `BUZZ_PRIVATE_KEY`, `BUZZ_AUTH_TAG`, `BUZZ_CHANNEL`, and `BUZZ_MCP_ROOT`. Exposes `TOOLS` and `SOLO_WORKER_TOOLS`, including `agent_create` and `agent_update` (replacing the retired CLI `agents draft-create` / `draft-update` commands).
2. **`buzz-native` (`block/buzz-app`, `.mcp.json` -> `bin/node scripts/native-mcp-client.mjs`, `@hypothesi/tauri-mcp-server 0.13.3`)**: Debug-build Tauri UI testing loopback WebSocket bridge connecting to a running debug Buzz `1.0.x` Desktop main window (`legends-buzz desktop-audit` detects `scripts/native-mcp-client.mjs` presence).
3. **Zero-Daemon `buzz` CLI (`legends-buzz mcp-map`)**: Preferred for headless coding agents and multi-relay operators because it avoids ambient MCP process overhead, supports `--format agent`, and passes `BUZZ_PRIVATE_KEY` per subprocess without persistent token sprawl.

## 6. See Also

- [Overview & System Architecture](overview.md)
- [Complete 30-Domain MCP-to-CLI Reference Map](mcp-to-cli-complete-map.md)
- [Troubleshooting & Anti-Patterns](troubleshooting.md)
