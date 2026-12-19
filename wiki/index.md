# Block Buzz Knowledge Vault

Operational reference pack for self-hosted Block Buzz relays (`buzz-relay`), the 30-domain / 149-subcommand `buzz` CLI, Buzz Desktop `0.X` (`block/buzz`) and `1.0` (`block/buzz-app v1.0.21`), Jul-2026 `NIP-29` groups, `NIP-GG` Git governance, `NIP-MA` membership authority, `NIP-OA`/`NIP-FI` authentication, `buzzodz` signed plugins, macOS DPoP sessions, and ACP subscription agent harnesses.

## Core Wiki Pages

- [Overview & System Architecture](overview.md): High-level map of the Block Buzz ecosystem, relay data plane, and agent operating boundaries.
- [Buzz 0.X vs 1.0 Architecture, macOS DPoP & Windows NTFS Safety](architecture-0x-and-1x.md): Upstream repository split (`block/buzz` vs `block/buzz-app v1.0.21`), Tauri `2.13.1` bundle IDs, removed build env vars, macOS DPoP bound sessions, official MCP surfaces (`buzz-mcp` vs `buzz-native` vs removed `buzz-dev-mcp`), the Windows NTFS `Buzz.exe` vs `buzz.exe` case-collision hazard, and embedded WebView asset verification.
- [Complete 30-Domain MCP-to-CLI Reference Map](mcp-to-cli-complete-map.md): Full mapping of every Buzz capability (`groups`, `gov`, `NIP-GG` `repos` governance, `raw`, `channel_templates`, and retired `agents draft-*` routing) to deterministic `buzz` CLI commands, `--format agent` token optimization, official MCP surfaces (`buzz-mcp`, `buzz-native`, removed `buzz-dev-mcp`), environment variables, and exit codes `0..5`.
- [Self-Hosted Relay Setup, Migrations & Zero-Downtime Upgrades](relay-self-hosting-and-upgrades.md): Production Docker Compose topology (PostgreSQL 17 + Redis 7 + Blossom/Silo + Traefik/Caddy), `/open/` and `/buzz/v1` endpoints, `@sha256` digest pinning, the `:latest` downgrade trap, SQLx migrations (through migration 156), and isolated `--internal` network clone rehearsal.
- [Identity, Relay Membership, NIP-MA & NIP-FI Federated Auth](identity-membership-and-nip-fi.md): Nostr `nsec`/`npub` signing, `NIP-OA` HTTP authorization (`BUZZ_AUTH_TAG=24242`), resolving residual `403 relay_membership_required` via `/invite/<token>`, `NIP-MA` external `membership_authority` (`kind:39002`/`9023`), `groups` (`type=group`) vs channels filtering, and `NIP-FI`/`NIP-FA` enterprise federated identity + virtual allowlists.
- [ACP Subscription Agents, Buzzodz Plugins & Durable Bridges](agents-acp-and-bridges.md): Running Codex, Claude Code, and Goose subscription harnesses with `require_mention = true`, `NIP-AE` memory engrams, `buzzodz` plugin signing, trust, secret vault, and bundled `webhooks`, and SQLite outbox bridge reconciliation.
- [Moderation, NIP-29 Extensions, NIP-34/NIP-GG Git Repos, NIP-MP Projects & Workflows](moderation-projects-and-workflows.md): Jul-2026 `NIP-29` pinning (`kind:9010`/`39005`), subgroups (`parent`/`child`), `banner`/`hidden`/`membership_authority` tags, `naddr1...?invite=<code>` URIs, `groups` people rosters, `NIP-56` reporting, `kind:9040-9044` bans and timeouts, `NIP-34` + `NIP-GG` Git governance & grants, `NIP-MP` (`kind:30621`) multi-repo projects, and YAML workflows.
- [Troubleshooting & Anti-Patterns](troubleshooting.md): Symptom-to-remediation tables for relay, CLI, desktop, and agent failure modes.

## Citations & Receipts

- [Primary Sources & Specifications](../references/sources.md)
- [Private Operation Receipt Template](../templates/private-operation-receipt.md)
- [Relay Upgrade Receipt Template](../templates/relay-upgrade-receipt.md)
- [Canary Verification Receipt Template](../templates/canary-verification-receipt.md)
