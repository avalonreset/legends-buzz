# Changelog

All notable changes to `legends-buzz` are documented in this file.

## [0.3.0] - 2026-12-19

### Added
- **Upstream `block/buzz-app v1.0.21` (`block/buzz` rev `b396029f`) CLI & Governance Parity (`legends_buzz/mcp_map.py`)**:
  - Added the `groups` domain (6 subcommands: `create`, `list`, `get`, `update`, `add`, `remove`) for channel-native people groups (`type=group`, gated on NIP-11 `buzz-groups`).
  - Added the `gov` domain (2 subcommands: `floor`, `trusted`) for `NIP-GG` community Git governance documents (`KIND_GOVERNANCE_STATE`) with optimistic `--expected <event-id|absent>` precondition heads.
  - Added 7 new `NIP-GG` subcommands to `repos` (`effective`, `receipts`, `rules`, `labels`, `grant`, `revoke`, `grants`).
  - Documented `BUZZ_GIT_ORIGIN_CHANNEL_ID` and `BUZZ_GIT_ORIGIN_AGENT_NAME` ACP Git provenance environment variables and the `BUZZ_OUTPUT_FORMAT` fallback-to-`json` behavior.
- **`NIP-MA` Membership Authority, `/open/` Edge & `buzz-groups` Diagnostics (`legends_buzz/nip29.py`, `legends_buzz/api.py`)**:
  - Added `NIP-MA` `membership_authority` tag validation in `parse_group_metadata_event()` (allowed on `kind:39000`, strictly forbidden on `kind:9002` per `NIP-MA.md`), added `parse_group_members_event()` (`kind:39002`) supporting authority handoffs (`A -> B` and `"none"` back to relay) plus `--expected-authority` verification (`authority_signed` / `authority_mismatch`) dispatched by `nip29-inspect`, and preserved `membership_authority` through `membership_check()` into `owner-access-audit`'s `nip_ma_channels`.
  - Updated `cli-inventory` to recognize `groups` and `gov` (`supports_groups`, `supports_gov`), updated `parse_nip11_nip29()` and `relay-probe` to detect NIP-11 `buzz-groups` and `buzz-membership-authority` (`supports_nip_ma`) and probe the HTTPS `/open/` front without following redirects, and surfaced `supports_buzz_groups` in `membership-check`.

### Changed
- **Retired CLI Agent Drafts & Updated Official MCP Surfaces**: Annotated `agents draft-create` and `draft-update` as retired upstream (`deprecated: true`, `mutates: false`, exit `1` / `CliError::Usage`) pointing to standalone `buzz-mcp` (`agent_create` / `agent_update`). Added standalone Node stdio `buzz-mcp` (`block/buzz-app` `src/buzz-mcp/main.ts` -> `dist-buzz-mcp/buzz-mcp.mjs`, `@modelcontextprotocol/server 2.5.0`) to `OFFICIAL_MCP_SURFACES`, clarified `buzz-native` debug-build scope, and marked deleted `crates/buzz-dev-mcp` as `removed` (`1.0.17+`).
- **Knowledge Pack, 30-NIP Index & Security Docs Refresh**: Updated `routes.json`, `README.md`, `docs/AGENT-RECIPE.md`, `references/sources.md`, `wiki/`, and `knowledge/buzz/` (`pack.json` SHA-256 hashes) to **30 domains / 149 subcommands**, pinned `block/buzz-app v1.0.21` (`b396029f`, Tauri `2.13.1`), expanded the Block Custom NIPs index to 30 specs (adding `NIP-GG`, `NIP-MA`, `NIP-B7-labels`, `NIP-LM`, `NIP-PS`, `NIP-TT`), and documented `buzzodz` plugin signing/trust/secret vault, bundled `webhooks`, removed build-time env vars, `106 -> 156` SQLx migrations, and macOS DPoP (`dpop-stage-1-2.md`).

### Fixed
- **NIP-11 `supported_extensions` Detection (`legends_buzz/nip29.py`)**: Extended `_advertises_buzz_groups()` to inspect the live Buzz Relay NIP-11 `supported_extensions` array (in addition to `supported_nips`, `extensions`, `capabilities`, and `buzz_extensions`) so upgraded relays advertising `buzz-groups` are detected accurately.
- **Exact-Secret Redaction on CLI Error Paths (`legends_buzz/api.py`)**: Hardened `run_buzz_cli()` to redact exact injected `private_key` and `federated_token` values (including case variants) from `stdout`/`stderr` prior to pattern scrubbing so bare 64-hex keys echoed on CLI failure paths never leak into exceptions or CLI stderr JSON envelopes.
- **Thread Deduplication & Timestamp Safety (`legends_buzz/api.py`)**: Deduplicated relay fan-out/reconnect duplicate events by lowercased `id` in `thread_context()` and added `_safe_created_at()` clamping malformed or out-of-range `created_at` values so CLI `thread-context` never crashes with an uncaught `ValueError`.
- **Multi-Segment Pairing WebSocket Handshake (`legends_buzz/api.py`)**: Added bounded `_recv_http_head()` (up to `\r\n\r\n`, 8 KiB cap) to `_probe_pairing_websocket()` so valid `HTTP/1.1 101` responses split across TCP or TLS segments pass verification reliably.
- **Atomic Outbox Deduplication & Bridge Echo Guard (`legends_buzz/blueprints.py`)**: Hardened `BuzzOutboxStore.should_process_inbound()` in `durable-bridge-guard` to require 64-char hex `bridge_pubkey` (failing closed on un-decoded `npub1...`), lowercase `event_id`, and deduplicate atomically via `INSERT OR IGNORE` + `rowcount`.

## [0.2.0] - 2026-12-02

### Added
- **Jul-2026 NIP-29 Protocol Extensions (`legends_buzz/nip29.py`, `legends-buzz nip29-inspect`, `relay-probe`)**:
  - Message pinning parsers, validators, and event builders for moderation `kind:9010` (`update-pin-list`) and relay-signed `kind:39005` (`group pinned events`), supporting both regular `e` tags (64-hex event IDs) and addressable `a` tags (`<kind>:<64-hex-pubkey>:<d-tag>`).
  - Hierarchical subgroup metadata support (`parent` and ordered `child` tags on `kind:39000` / `kind:9002`), subgroup tree assembly (`build_subgroup_tree`) with cycle, dangling-parent, and asymmetry diagnostics, and NIP-11 `nip29.subgroups` capability reporting in `relay-probe`.
  - Group display and visibility metadata validation for `banner` URLs and `hidden` tag semantics on `kind:39000` / `kind:9002`.
  - Strict NIP-29 invite URI suffix parsing (`parse_nip29_invite_uri` / `encode_naddr` / `build_join_request_event`) for `naddr1...?invite=<code>`, preserving full BIP-173 Bech32 and NIP-19 TLV validation on the `naddr1...` prefix while cleanly extracting `code` for `kind:9021` join requests.
- **Machine-Readable `routes.json`**: Added `routes.json` (`legends.routes/v1`) at repository root (and mirrored into wheel `_data`) covering all `legends-buzz` CLI commands with explicit `read_only`, `preview`, and `mutation` safety classes.
- **Upstream `buzz-cli` & Official MCP Parity**: Added `raw` (`query`, `publish`) and `channel_templates` (`apply-channel`, `apply-project-channel`) domains to `legends_buzz/mcp_map.py`, added `OFFICIAL_MCP_SURFACES` contrasting `buzz-dev-mcp` (`rmcp 3.4.1`) and `buzz-native` (`bin/node scripts/native-mcp-client.mjs`) against the zero-daemon CLI, and updated `cli-inventory` and `desktop-audit` to detect `raw`, `channel_templates`, and `native-mcp-client.mjs`.

### Changed
- **Dynamic Command-Count Reconciliation**: Reconciled MCP-to-CLI domain and subcommand counts to the exact live catalog (**28 domains / 134 subcommands**) via `mcp_domain_count()` / `mcp_subcommand_count()` across `cli.py`, `README.md`, `docs/AGENT-RECIPE.md`, `wiki/`, `knowledge/buzz/vault/`, and `knowledge/buzz/pack.json`.
- **Upstream Knowledge Pack & Router Pin Sync**: Documented `block/buzz-app v1.0.11`, `block/buzz desktop-v0.5.30`, the expanded 23-spec Block NIPs index (`block/buzz/docs/nips/`), and `buzz-native` MCP across `wiki/`, `references/sources.md`, and `knowledge/buzz/vault/` with refreshed SHA-256 hashes in `knowledge/buzz/pack.json`. Synced `.legends-router-pin`, `docs/router-provenance.json`, and `skills/cto-legends/SKILL.md` to router commit `ff90a8bd2348`.

## [0.1.3] - 2026-11-22

- Sync vendored `cto-legends` router skill pin (`69ddc4f68faa`), enforce LF line endings via `.gitattributes`, and standardize release artifact checksums.

## [0.1.2] - 2026-11-21

### Changed
- **Evergreen README & Outlined Legends Font Design System (`r1`)**: Added `scripts/render_cards.py` generating seven outlined Legends Font SVG architecture, plain-english routing, and comparison cards under `assets/cards/r1/`, reorganized `README.md` with collapsible `<details>` reference drawers and zero hardcoded version or module-count strings, and added `.svg` asset mirroring to `setup.py` and `MANIFEST.in`.

## [0.1.1] - 2026-11-11

### Security & Hardening
- **Hardened XML & Office Archive Media Inspection (`BUZ-P1-01`)**: Replaced prefix-only XML inspection with full-buffer UTF-8/UTF-16 scanning plus Expat `EntityDeclHandler`, `StartDoctypeDeclHandler`, and `ExternalEntityRefHandler` hooks to unconditionally reject `<!DOCTYPE` and `<!ENTITY` declarations (CWE-776). Bounded ZIP member decompression streams via `_read_bounded_zip_member` (`10 MB` per XML entry, `60 MB` cumulative decompressed stream ceiling, CWE-409) and made `inspect_media_attachment` Gate 3 fail closed across both list and `{"messages": [...]}` JSON shapes when NIP-92 `imeta` bindings cannot be verified (CWE-345).
- **Pinned-IP HTTP Relay Probes & Proxy Isolation (`BUZ-P1-02`, `BUZ-P3-01`)**: Added `urllib.request.ProxyHandler({})` and `_PinnedHTTPHandler` / `_PinnedHTTPSHandler` to `_http_get()` so all `relay-probe` HTTP endpoints connect directly to `resolved_ips[0]` while preserving TLS SNI and `Host` headers (preventing DNS rebinding TOCTOU). Updated `_probe_pairing_websocket()` to honor plaintext `ws://` when `--allow-private-network` is active and preserve non-root relay base paths on `/pair`.
- **Full BIP-173 Bech32 Key & Pubkey Validation (`BUZ-P2-01`)**: Hardened `classify_key()` and `normalize_pubkey()` with strict mixed-case rejection, exact 63-character length checks, full BIP-173 polymod checksum verification, non-zero 5-to-8 bit padding validation, and `HEX64_RE` validation on raw hex public keys.
- **Canonical Channel UUID & Event Hex64 Enforcement (`BUZ-P2-02`)**: Added `validate_channel_uuid()` and `validate_event_hex64()` across `channel_snapshot()`, `message_canary()`, and `owner_access_audit()` to prevent subprocess option injection from untrusted channel or event identifiers (CWE-88).
- **Pre-Resolve Symlink Refusal & Documentation Sync (`BUZ-P2-03`, `BUZ-P3-02`)**: Enforced `check_no_symlink_chain()` on un-resolved paths in `desktop.py` and `resolve_buzz_binary()`, restricted `/var`, `/tmp`, and `/etc` symlink exemptions to Darwin, and synchronized `README.md`, `AGENTS.md`, and `docs/AGENT-RECIPE.md`.

## [0.1.0] - 2026-11-10

### Added
- Initial public release of `legends-buzz` (`0.1.0`) for the `cto-legends` ecosystem.
- Complete 25-domain / 97-subcommand MCP-to-CLI reference map (`legends-buzz mcp-map`) and live CLI capability introspection (`legends-buzz cli-inventory`) covering both Buzz `0.5.x` (`block/buzz`) and Buzz `1.0.0+` (`block/buzz-app`).
- Desktop installation and NSIS bundle auditor (`legends-buzz desktop-audit`) with Windows PE subsystem detection (`IMAGE_SUBSYSTEM_WINDOWS_CUI` vs `IMAGE_SUBSYSTEM_WINDOWS_GUI`) to prevent the `Buzz.exe` vs `buzz.exe` NTFS case-insensitive overwrite trap and verify embedded WebView assets (`index.html` + `assets/`).
- SSRF-guarded, redirect-refusing relay readiness probe (`legends-buzz relay-probe`) inspecting `/_readiness`, `/health`, and NIP-11 relay metadata (`Accept: application/nostr+json`), including `NIP-FI` federated identity detection.
- Authenticated relay membership and channel-access diagnostics (`legends-buzz membership-check`, `legends-buzz owner-access-audit`, `legends-buzz channel-snapshot`) distinguishing `member` access from `residual_403` (`relay_membership_required`) and `nip_fi_required`.
- Preview-first SHA-256 plan-gated disposable message canary (`legends-buzz message-canary`) testing message send, readback, reaction add/remove, and cleanup deletion.
- Zero-downtime self-hosted relay upgrade planner (`legends-buzz relay-upgrade-plan`) and 6 drop-in server/agent blueprints (`legends-buzz blueprint`).
- Attachable Empire knowledge pack (`knowledge/buzz/pack.json`, `legends.knowledge-pack/v1`) with 9 vault notes and 3 private operation receipt templates.
