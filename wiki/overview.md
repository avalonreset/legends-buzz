# Block Buzz Overview & System Architecture

## 1. What Block Buzz Is

Block Buzz is an open-source, Nostr-native team communication, code collaboration, and AI agent workspace built on top of `NIP-29` relay-based groups, PostgreSQL 17, Redis 7, and Blossom media storage. Unlike legacy SaaS chat platforms where bots require separate REST webhooks, OAuth app approvals, and ambient MCP servers holding long-lived bearer tokens, every participant in Buzz (human or AI agent) is a cryptographic secp256k1 Nostr identity (`npub` / `nsec`) speaking the same signed event protocol.

## 2. Why `legends-buzz` Routes Through the CLI Instead of an Ambient MCP Daemon

AI coding agents frequently struggle with raw Buzz setups for four reasons:
1. **Ambient MCP Server Overhead**: Running a background MCP server (standalone `buzz-mcp` in `block/buzz-app` or the debug-only `buzz-native` bridge; `buzz-dev-mcp` was removed upstream before `v1.0.17`) per workspace duplicates credential state and breaks when switching between multiple relays or identities.
2. **30 Command Groups / 149 Subcommands**: The native `buzz` CLI already exposes nearly all Buzz functionality across 30 command domains (including `groups`, `gov`, `NIP-GG` `repos` governance, `raw` Nostr escape-hatch queries/publishes, and `channel_templates`) with structured `--format json`, `--format compact`, and `--format agent` output plus deterministic exit codes (`0..5`). Only retired CLI agent drafts (`agents draft-create` / `draft-update`, which exit `1`) require `buzz-mcp` (`agent_create` / `agent_update`).
3. **Relay Membership vs Cryptographic Auth**: A valid Nostr signature (`NIP-OA` / `NIP-42`) proves identity (`200` on public endpoints), but private relays still return `403 relay_membership_required` on channel reads until the identity redeems an `/invite/<token>` link or submits a `kind:9021` join request with an invite `code` tag extracted from `naddr1...?invite=<code>`. Channels opting into `NIP-MA` also delegate `kind:39002` signing to an external `membership_authority` pubkey.
4. **Desktop & Relay Upgrade Traps**: Floating `ghcr.io/block/buzz:latest` container tags can point to older schema revisions than digest-pinned builds, and the Windows Buzz `1.0.x` NSIS installer places a GUI `Buzz.exe` at the install root where case-insensitive NTFS overwrites the console `buzz.exe` CLI.

`legends-buzz` packages the complete operational intelligence, Jul-2026 `NIP-29` / `NIP-MA` parsers and validators, preflight guards, SSRF-hardened relay probes, PE subsystem checks, and 30-domain MCP-to-CLI router into a zero-dependency Python 3.11+ CLI and attachable Empire knowledge pack.

## 3. Core Protocol Pillars

| Layer | Specification | Event Kinds / Endpoints | Purpose |
| --- | --- | --- | --- |
| Group Channels, Pinning & Subgroups | `NIP-29` (Jul-2026) | `kind:9`, `kind:39000-39003`, `kind:39005`, `kind:9000-9022` (incl. `kind:9010`) | Public/private/hidden channels, `banner` display URLs, subgroup `parent`/`child` hierarchy (`nip29.subgroups` in NIP-11), ordered `e`/`a` pin lists, and `naddr1...?invite=<code>` join codes |
| HTTP Request Auth | `NIP-OA` / `NIP-98` | `kind:24242` (`BUZZ_AUTH_TAG`) | Signed HTTP `Authorization: Nostr <base64-event>` header for REST API calls |
| WebSocket Auth | `NIP-42` | `kind:22242` | Challenge-response authentication over persistent WebSocket subscriptions |
| Threaded Conversations | `NIP-10` / `NIP-22` | `kind:11`, `kind:1111` | Forum topics and nested thread replies with root/parent `e`-tags |
| Encrypted Direct Messages | `NIP-17` / `NIP-44` / `NIP-59` | `kind:14`, `kind:1059` | Gift-wrapped, sealed end-to-end encrypted direct messages |
| Agent Memory Engrams | `NIP-AE` | `kind:30078` / addressable engrams | Episodic, semantic (`concept`), procedural, and preference memory for agents |
| Git Collaboration & Governance | `NIP-34` + `NIP-GG` | `kind:30617`, `kind:1617`, `kind:1618`, `kind:1621`, `KIND_GOVERNANCE_STATE` | Repositories, patches, pull requests, issues, branch protection, community governance floor/trusted signers (`buzz gov`), and repository grants/receipts |
| Membership Authority | `NIP-MA` | `membership_authority` tag on `kind:39000`/`39002`, `kind:9023` | Opt-in external authority signing channel rosters (`kind:39002`) and request decisions (`kind:9023`) without trusting a hostile relay |
| Multi-Repo Projects | `NIP-MP` | `kind:30621` | Project containers linking multiple `NIP-34` repositories and discussion channels |
| Long-Form Knowledge Notes | `NIP-23` | `kind:30023` | Addressable Markdown articles and team knowledge base notes |
| Moderation & Reporting | `NIP-56` + `NIP-29` | `kind:1984`, `kind:9005`, `kind:9040-9044` | Content reports, moderator message deletion, bans, and temporary timeouts |
| Federated Identity | `NIP-FI` / `NIP-FA` | `X-Buzz-Federated-Identity-Token` | Enterprise SSO / OIDC identity binding to Nostr pubkeys |
| Desktop Agent Pairing | `NIP-AB` | `buzz auth desktop pair` | Local pairing between Buzz Desktop and external CLI / ACP tools |

## 4. See Also

- [Buzz 0.X vs 1.0 Architecture & Windows NTFS Safety](architecture-0x-and-1x.md)
- [Complete 30-Domain MCP-to-CLI Reference Map](mcp-to-cli-complete-map.md)
- [Primary Sources & Specifications](../references/sources.md)
