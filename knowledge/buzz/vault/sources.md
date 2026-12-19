# Primary Sources & Specifications

## Upstream Repositories, Releases & Official MCP Surfaces

1. **Block Buzz Core Repository (`block/buzz`)**:
   - URL: `https://github.com/block/buzz`
   - Scope: `buzz-relay` (including `/buzz/v1` read state and `/open/` HTTPS deep-link front), `buzz-cli` (29 root domains including `groups`, `gov`, `raw`, and `channel_templates`), `buzz-webhook-gateway`, `buzz-db`, `migrations/` (156 SQLx migrations through `20261217200000_channel_import_jobs.sql`, including `community_grants`, `group_mentionable_handle`, `read_anchor`, and `nip_fi_virtual_allowlist`), `docs/nips/` (32 files: 30 Block NIP specs + 2 `NIP-MP` fixture files), and Buzz `0.X` Desktop (`desktop/`, reference tag `desktop-v0.5.30`; pinned commit `b396029f6fa824f315979078b14361af408257ed` in `block/buzz-app v1.0.21`).
   - Removed crates: `crates/buzz-dev-mcp` (`rmcp 3.4.1`), `buzz-acp`, and `buzz-agent` were removed from `block/buzz` prior to `v1.0.17`.
   - License: Apache License 2.0.
2. **Block Buzz 1.0 Desktop & Web Application (`block/buzz-app`)**:
   - URL: `https://github.com/block/buzz-app`
   - Scope: Buzz `1.0` Tauri `2.13.1` / Web client (reference stable release `v1.0.21`, upgraded from `v1.0.11`), `buzzodz` plugin manager (`plugin sign/pack/sign-policy/managed/access/trust`, `secret_vault.rs`, `secret_slots.rs`, `same_source.rs`, `credential_target.rs`), bundled `webhooks` plugin (`src/bundled/webhooks`), macOS native session DPoP (`docs/dpop-stage-1-2.md`), `buzz-agent-controller`, `buzz-ifc` Information Flow Control, `nsec-backup`, bundled `bin/buzz` CLI (`resources/bin/` -> `bin/`), standalone `buzz-mcp` Node stdio MCP server (`src/buzz-mcp/main.ts` -> `dist-buzz-mcp/buzz-mcp.mjs`, `@modelcontextprotocol/server 2.5.0`, exposing `TOOLS` + `SOLO_WORKER_TOOLS` including `agent_create`/`agent_update`), and debug-build `buzz-native` MCP UI testing bridge (`.mcp.json` -> `bin/node scripts/native-mcp-client.mjs`, `@hypothesi/tauri-mcp-server 0.13.3`).
   - License: Apache License 2.0.
3. **Block Buzz Container Registry**:
   - URL: `https://github.com/block/buzz/pkgs/container/buzz`
   - Image coordinates: `ghcr.io/block/buzz@sha256:<digest>`

## Nostr Protocol NIP Specifications (`nostr-protocol/nips`)

| Specification | Title / Scope | Reference |
| --- | --- | --- |
| `NIP-01` | Basic protocol flow, event serialization, and secp256k1 Schnorr signatures | `https://github.com/nostr-protocol/nips/blob/master/01.md` |
| `NIP-09` | Event deletion request (`kind:5`) | `https://github.com/nostr-protocol/nips/blob/master/09.md` |
| `NIP-10` | Conventions for `e` and `p` tags in text events (threads and replies) | `https://github.com/nostr-protocol/nips/blob/master/10.md` |
| `NIP-11` | Relay Information Document (`Accept: application/nostr+json`, including `nip29.subgroups` and `buzz-groups`) | `https://github.com/nostr-protocol/nips/blob/master/11.md` |
| `NIP-17` / `NIP-44` / `NIP-59` | Private Direct Messages using versioned encryption and gift wraps (`kind:14`, `kind:1059`) | `https://github.com/nostr-protocol/nips/blob/master/17.md` |
| `NIP-19` | Bech32-encoded entities (`nsec1`, `npub1`, `naddr1` TLV encoding) | `https://github.com/nostr-protocol/nips/blob/master/19.md` |
| `NIP-23` | Long-form Content (`kind:30023`) | `https://github.com/nostr-protocol/nips/blob/master/23.md` |
| `NIP-25` | Reactions (`kind:7`) | `https://github.com/nostr-protocol/nips/blob/master/25.md` |
| `NIP-29` | Relay-based Groups (Jul-2026 spec: channels, roles, `kind:9000-9022` incl. `kind:9010` `update-pin-list`, `kind:39000-39003` & `kind:39005` pinned `e`/`a` lists, subgroups `parent`/`child` tags + NIP-11 `nip29.subgroups`, `banner` & `hidden` metadata tags, `naddr1...?invite=<code>` -> `kind:9021` `code` tag) | `https://github.com/nostr-protocol/nips/blob/master/29.md` |
| `NIP-30` | Custom Emoji (`:shortcode:` tags) | `https://github.com/nostr-protocol/nips/blob/master/30.md` |
| `NIP-34` | `git` stuff (repositories `kind:30617`, patches `kind:1617`, PRs `kind:1618-1619`, issues `kind:1621`) | `https://github.com/nostr-protocol/nips/blob/master/34.md` |
| `NIP-38` | User Statuses (`kind:30315`) | `https://github.com/nostr-protocol/nips/blob/master/38.md` |
| `NIP-42` | Authentication of clients to relays (`kind:22242`) | `https://github.com/nostr-protocol/nips/blob/master/42.md` |
| `NIP-50` | Search capability | `https://github.com/nostr-protocol/nips/blob/master/50.md` |
| `NIP-56` | Reporting (`kind:1984`) | `https://github.com/nostr-protocol/nips/blob/master/56.md` |

## Expanded Block Buzz Custom NIPs Index (`block/buzz/docs/nips/`, 30 Specs + 2 Fixtures)

| Specification | Title / Scope | Reference |
| --- | --- | --- |
| `NIP-AA` | Agent Authentication | `https://github.com/block/buzz/blob/main/docs/nips/NIP-AA.md` |
| `NIP-AB` | Agent / CLI Desktop Pairing (`buzz auth desktop`; legacy `crates/pairing/src/NIP-AB.md` removed from `block/buzz-app`) | `https://github.com/block/buzz/tree/main/docs/nips` |
| `NIP-AE` | Agent Engrams (persistent memory `buzz mem`) | `https://github.com/block/buzz/blob/main/docs/nips/NIP-AE.md` |
| `NIP-AM` | Agent Turn Metrics | `https://github.com/block/buzz/blob/main/docs/nips/NIP-AM.md` |
| `NIP-AO` | Agent Observability | `https://github.com/block/buzz/blob/main/docs/nips/NIP-AO.md` |
| `NIP-AP` | Agent Personas | `https://github.com/block/buzz/blob/main/docs/nips/NIP-AP.md` |
| `NIP-AR` | Channel Artifacts | `https://github.com/block/buzz/blob/main/docs/nips/NIP-AR.md` |
| `NIP-B7-labels` | Blossom Upload Usage (`usage` tag on `kind:24242` BUD-11 auth for `/upload` and `/media`) | `https://github.com/block/buzz/blob/main/docs/nips/NIP-B7-labels.md` |
| `NIP-CE` | Custom Emoji Entries | `https://github.com/block/buzz/blob/main/docs/nips/NIP-CE.md` |
| `NIP-CL` | Channel Identity and Discovery | `https://github.com/block/buzz/blob/main/docs/nips/NIP-CL.md` |
| `NIP-CW` | Channel and Thread Windows | `https://github.com/block/buzz/blob/main/docs/nips/NIP-CW.md` |
| `NIP-DV` | DM Visibility | `https://github.com/block/buzz/blob/main/docs/nips/NIP-DV.md` |
| `NIP-ER` | Event Reminders | `https://github.com/block/buzz/blob/main/docs/nips/NIP-ER.md` |
| `NIP-FA` | Federated Identity Adapter | `https://github.com/block/buzz/blob/main/docs/nips/NIP-FA.md` |
| `NIP-FI` | Federated Identity Authorization (Stateless Core + virtual allowlists) | `https://github.com/block/buzz/blob/main/docs/nips/NIP-FI.md` |
| `NIP-GG` | Git Governance Commands, Evidence and Grants (`buzz gov`, `buzz repos effective\|receipts\|rules\|labels\|grant\|revoke\|grants`) | `https://github.com/block/buzz/blob/main/docs/nips/NIP-GG.md` |
| `NIP-GS` | Git Object Signing with Nostr Keys | `https://github.com/block/buzz/blob/main/docs/nips/NIP-GS.md` |
| `NIP-IA` | Identity Archival (`kind:9035`, `kind:9036`, `kind:13535`) | `https://github.com/block/buzz/blob/main/docs/nips/NIP-IA.md` |
| `NIP-LM` | Live Mention Subscriptions | `https://github.com/block/buzz/blob/main/docs/nips/NIP-LM.md` |
| `NIP-MA` | Membership Authority (opt-in per-channel `membership_authority` pubkey signing `kind:39002` + `kind:9023` request decision) | `https://github.com/block/buzz/blob/main/docs/nips/NIP-MA.md` |
| `NIP-MP` | Multi-Repository Projects (`kind:30621`, plus `NIP-MP.fixtures.json` and `NIP-MP.fold-fixtures.json`) | `https://github.com/block/buzz/blob/main/docs/nips/NIP-MP.md` |
| `NIP-OA` | Owner Attestation & HTTP Request Auth (`kind:24242` / `BUZZ_AUTH_TAG`) | `https://github.com/block/buzz/blob/main/docs/nips/NIP-OA.md` |
| `NIP-PL` | Push Leases | `https://github.com/block/buzz/blob/main/docs/nips/NIP-PL.md` |
| `NIP-PM` | Pinned Messages | `https://github.com/block/buzz/blob/main/docs/nips/NIP-PM.md` |
| `NIP-PMA` | Private Managed-Agent Aggregate (draft protocol reservation) | `https://github.com/block/buzz/blob/main/docs/nips/NIP-PMA.md` |
| `NIP-PS` | Plugin Signing (binds plugin artifact to Nostr publisher key; canonicalized in `block/buzz/docs/nips/`) | `https://github.com/block/buzz/blob/main/docs/nips/NIP-PS.md` |
| `NIP-RS` | Cross-Device Read State Sync | `https://github.com/block/buzz/blob/main/docs/nips/NIP-RS.md` |
| `NIP-SL` | Send Later | `https://github.com/block/buzz/blob/main/docs/nips/NIP-SL.md` |
| `NIP-TT` | Thread Titles (canonicalized in `block/buzz/docs/nips/`) | `https://github.com/block/buzz/blob/main/docs/nips/NIP-TT.md` |
| `NIP-WP` | Workspace Profile | `https://github.com/block/buzz/blob/main/docs/nips/NIP-WP.md` |
