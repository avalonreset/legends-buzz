# Primary Sources & Specifications

## Upstream Repositories, Releases & Official MCP Surfaces

1. **Block Buzz Core Repository (`block/buzz`)**:
   - URL: `https://github.com/block/buzz`
   - Scope: `buzz-relay`, `buzz-cli` (including `raw` and `channel_templates`), `crates/buzz-dev-mcp` (official dev MCP server built on `rmcp 3.4.1`), `buzz-acp`, `buzz-agent`, `buzz-db`, `migrations/`, `docs/nips/` (25 files: 23 Block NIP specs + 2 `NIP-MP` fixture files), and Buzz `0.X` Desktop (`desktop/`, reference release `desktop-v0.5.30`, upgraded from `desktop-v0.5.28`).
   - License: Apache License 2.0.
2. **Block Buzz 1.0 Desktop & Web Application (`block/buzz-app`)**:
   - URL: `https://github.com/block/buzz-app`
   - Scope: Buzz `1.0` Tauri/Web client (reference stable release `v1.0.11`, upgraded from `v1.0.0`), `buzzodz` plugin system, `buzz-agent-controller`, `buzz-ifc` Information Flow Control, `nsec-backup`, `NIP-AB` desktop pairing, bundled `bin/buzz` CLI, and official `buzz-native` MCP client bridge (`.mcp.json` -> `bin/node scripts/native-mcp-client.mjs`).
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
| `NIP-11` | Relay Information Document (`Accept: application/nostr+json`, including `nip29.subgroups`) | `https://github.com/nostr-protocol/nips/blob/master/11.md` |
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

## Expanded Block Buzz Custom NIPs Index (`block/buzz/docs/nips/`)

| Specification | Title / Scope | Reference |
| --- | --- | --- |
| `NIP-AA` | Agent Authentication | `https://github.com/block/buzz/blob/main/docs/nips/NIP-AA.md` |
| `NIP-AB` | Agent / CLI Desktop Pairing (`buzz auth desktop`) | `https://github.com/block/buzz/tree/main/docs/nips` |
| `NIP-AE` | Agent Engrams (persistent memory `buzz mem`) | `https://github.com/block/buzz/blob/main/docs/nips/NIP-AE.md` |
| `NIP-AM` | Agent Turn Metrics | `https://github.com/block/buzz/blob/main/docs/nips/NIP-AM.md` |
| `NIP-AO` | Agent Observability | `https://github.com/block/buzz/blob/main/docs/nips/NIP-AO.md` |
| `NIP-AP` | Agent Personas | `https://github.com/block/buzz/blob/main/docs/nips/NIP-AP.md` |
| `NIP-AR` | Channel Artifacts | `https://github.com/block/buzz/blob/main/docs/nips/NIP-AR.md` |
| `NIP-CE` | Custom Emoji Entries | `https://github.com/block/buzz/blob/main/docs/nips/NIP-CE.md` |
| `NIP-CL` | Channel Identity and Discovery | `https://github.com/block/buzz/blob/main/docs/nips/NIP-CL.md` |
| `NIP-CW` | Channel and Thread Windows | `https://github.com/block/buzz/blob/main/docs/nips/NIP-CW.md` |
| `NIP-DV` | DM Visibility | `https://github.com/block/buzz/blob/main/docs/nips/NIP-DV.md` |
| `NIP-ER` | Event Reminders | `https://github.com/block/buzz/blob/main/docs/nips/NIP-ER.md` |
| `NIP-FA` | Federated Identity Adapter | `https://github.com/block/buzz/blob/main/docs/nips/NIP-FA.md` |
| `NIP-FI` | Federated Identity Authorization (Stateless Core) | `https://github.com/block/buzz/blob/main/docs/nips/NIP-FI.md` |
| `NIP-GS` | Git Object Signing with Nostr Keys | `https://github.com/block/buzz/blob/main/docs/nips/NIP-GS.md` |
| `NIP-IA` | Identity Archival (`kind:9035`, `kind:9036`, `kind:13535`) | `https://github.com/block/buzz/blob/main/docs/nips/NIP-IA.md` |
| `NIP-MP` | Multi-Repository Projects (`kind:30621`, plus `NIP-MP.fixtures.json` and `NIP-MP.fold-fixtures.json`) | `https://github.com/block/buzz/blob/main/docs/nips/NIP-MP.md` |
| `NIP-OA` | Owner Attestation & HTTP Request Auth (`kind:24242` / `BUZZ_AUTH_TAG`) | `https://github.com/block/buzz/blob/main/docs/nips/NIP-OA.md` |
| `NIP-PL` | Push Leases | `https://github.com/block/buzz/blob/main/docs/nips/NIP-PL.md` |
| `NIP-PM` | Pinned Messages | `https://github.com/block/buzz/blob/main/docs/nips/NIP-PM.md` |
| `NIP-PMA` | Private Managed-Agent Aggregate (draft protocol reservation) | `https://github.com/block/buzz/blob/main/docs/nips/NIP-PMA.md` |
| `NIP-RS` | Cross-Device Read State Sync | `https://github.com/block/buzz/blob/main/docs/nips/NIP-RS.md` |
| `NIP-SL` | Send Later | `https://github.com/block/buzz/blob/main/docs/nips/NIP-SL.md` |
| `NIP-WP` | Workspace Profile | `https://github.com/block/buzz/blob/main/docs/nips/NIP-WP.md` |
