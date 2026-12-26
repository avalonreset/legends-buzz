# Moderation, NIP-29 Extensions, NIP-34/NIP-GG Git Repos, NIP-MP Projects & Workflows

## 1. Jul-2026 `NIP-29` Group Protocol Extensions

`legends-buzz` implements offline parsers, validators, and relay diagnostics (`legends-buzz nip29-inspect` and `legends-buzz relay-probe`) for the Jul-2026 `NIP-29` specification updates (`nostr-protocol/nips` `29.md`):

- **Message Pinning (`kind:9010` & `kind:39005`)**:
  - `kind:9010` (`update-pin-list`): Moderation event carrying `["h", "<group-id>"]` plus zero or more ordered `["e", "<64-hex-event-id>"]` (regular events) and `["a", "<kind>:<64-hex-pubkey>:<d-tag>"]` (addressable events) tags. Submitting an empty list clears pins.
  - `kind:39005` (`group pinned events`): Relay-signed addressable snapshot carrying `["d", "<group-id>"]` mirroring the current display-ordered pin list.
- **Hierarchical Subgroups (`parent` / `child` tags & NIP-11 `nip29.subgroups`)**:
  - Relays supporting subgroups advertise `"nip29": {"subgroups": true}` in their NIP-11 document (reported as `nip11.supports_nip29_subgroups` by `legends-buzz relay-probe`).
  - A subgroup `kind:39000` (or `kind:9002` `edit-metadata`) carries at most one `["parent", "<parent-id>"]` tag; root groups omit `parent`.
  - Parent `kind:39000` metadata carries ordered `["child", "<child-id>"]` tags. Relays MUST reject self-references, cycles, missing parents, and `kind:9002` edits that drop existing children.
  - **No Inheritance**: Membership (`kind:9000`/`39002`) and admin roles (`kind:39001`) do NOT cascade across `parent`/`child` links; each subgroup manages its own roster independently.
- **Group `banner`, `hidden`, and `NIP-MA` `membership_authority` Metadata Tags (`kind:39000` / `kind:39002`)**:
  - `["banner", "https://..."]` specifies a group banner display image URL alongside `name`, `picture`, and `about`.
  - `["hidden"]` instructs the relay to hide group metadata (`kind:39000`) from non-members; omitting `hidden` means anyone may request group metadata.
  - `["membership_authority", "<64-hex-pubkey>"]` (`NIP-MA`) on `kind:39000` delegates `kind:39002` member roster signing and `kind:9023` membership decisions to an external authority key (`kind:9002` edit-metadata carrying `membership_authority` MUST be rejected). On `kind:39002`, `["membership_authority", "<next-64-hex-or-none>"]` performs an authority upgrade/handoff (or `"none"` to return control to the relay). `legends-buzz nip29-inspect` enforces `kind:9002` rejection, validates `kind:39000`/`kind:39002` authority tags, and verifies signers against `--expected-authority <npub-or-hex64>`.
- **Invite Code URI Suffix (`naddr1...?invite=<code>`)**:
  - Group invite links may append `?invite=<code>` to a NIP-19 `naddr1...` entity (`naddr1...?invite=<code>`).
  - `legends-buzz nip29-inspect --invite-uri "<uri>"` strictly validates the BIP-173 Bech32 checksum and NIP-19 TLV fields on the `naddr1...` prefix while cleanly extracting `<code>` into a `kind:9021` join-request `["code", "<code>"]` tag.

## 2. Community & Channel Moderation (`NIP-29` + `NIP-56`)

Block Buzz implements a two-tier moderation architecture with an immutable cryptographic audit trail:

### Tier 1: Channel Owner & Admin Message Deletion (`kind:9005`)

- Any message author can delete their own message via `NIP-09` (`kind:5`) or `buzz messages delete --event <event-id>`.
- Channel `owner` and `admin` roles (listed in `buzz channels members --channel <uuid>`) can delete any another author's message inside that channel by publishing a `NIP-29` `kind:9005` moderation deletion request (`buzz messages delete --event <event-id> --reason-code <code > --public-reason <text>`).
- In Buzz Desktop `0.5.28-owner.1`, the message action menu exposes `Delete message` directly to channel owners and admins even when they lack edit rights on the foreign author's message.

### Tier 2: Community-Wide Reports, Timeouts & Bans (`NIP-56` & `kind:9040-9044`)

| Action | CLI Command | Nostr Event Kind | Effect |
| --- | --- | --- | --- |
| File Content Report | `buzz messages report --event <id> --reason <cat>` | `kind:1984` (`NIP-56`) | Places the reported event/user in the community moderation queue |
| List Open Reports | `buzz moderation reports --format json` | Read API | Lists reports newest-first for moderator triage |
| Resolve / Dismiss Report | `buzz moderation resolve --report <id> [--dismiss]` | `kind:9044` | Marks a report resolved or dismissed in the audit trail |
| Temporary Timeout | `buzz moderation timeout --pubkey <pk> --duration <secs>` | `kind:9042` | Blocks the member from publishing new events for `<secs>` without removing read access |
| Lift Timeout Early | `buzz moderation untimeout --pubkey <pk>` | `kind:9043` | Clears an active timeout |
| Community Ban | `buzz moderation ban --pubkey <pk> [--reason <text>]` | `kind:9040` | Revokes relay membership and blocks events from `<pk>` |
| Lift Ban | `buzz moderation unban --pubkey <pk>` | `kind:9041` | Restores relay access for `<pk>` |
| Inspect Audit Log | `buzz moderation audit --format json` | Read API | Returns the chronological moderation audit trail |

## 3. `NIP-34` Git Repositories, `NIP-GG` Governance & Grants, Issues, PRs & Branch Protection

Block Buzz relays natively host and coordinate Git collaboration via `NIP-34` and signed community Git governance via `NIP-GG` (`v1.0.21`):

- **Community Git Governance (`buzz gov`, `NIP-GG`)**:
  - Read or publish the community governance floor policy (`KIND_GOVERNANCE_STATE`): `buzz gov floor get` / `buzz gov floor set --file <json-path> --expected <event-id|absent>`
  - Read or update trusted signers: `buzz gov trusted get` / `buzz gov trusted set --file <json-path> --expected <event-id|absent>`
- **Repositories (`buzz repos`, `NIP-34` + `NIP-GG`)**:
  - Announce a repository (`kind:30617`): `buzz repos create --id <slug> --name <name> --format json`
  - Bind a repository to a discussion channel: `buzz repos bind --repo <slug> --channel <uuid> --format json`
  - Configure branch/tag protection rules (`1.0.0+`): `buzz repos protect set --repo <slug> ...`
  - Read or change the relay-hosted default branch (`1.0.0+`): `buzz repos default-branch get --repo <slug>`
  - Inspect or update merged governance rules, receipts, rules, and labels (`1.0.21+`): `buzz repos effective --repo <30617:owner-pubkey:repo-id>`, `buzz repos receipts --repo <30617:owner-pubkey:repo-id> [--before <seq>] [--limit <1..200>]`, `buzz repos rules|labels --repo <30617:owner-pubkey:repo-id> <get | set --file <json-path> --expected <event-id|absent>>`
  - Grant, list, or revoke time-bounded Git permissions (`1.0.21+`): `buzz repos grant (--repo <30617:owner-pubkey:repo-id> | --all) --agent <64-hex-pubkey> --git <read|push|manage> [--for <duration>]`, `buzz repos grants --repo <30617:owner-pubkey:repo-id>`, `buzz repos revoke (--repo <30617:owner-pubkey:repo-id> | --all) --grant <grant-event-id>`
- **People Groups (`buzz groups`, `1.0.21+`)**:
  - Manage people-only `type=group` rosters (gated on NIP-11 `buzz-groups`): `buzz groups create|list|get|update|add|remove`.
- **Issues (`buzz issues`, `kind:1621`)**:
  - Create, list, inspect, assign (`buzz issues assign`), unassign (`buzz issues unassign`), and transition status (`open`, `resolved`, `closed`, `draft` via `kind:1630-1633`).
- **Pull Requests (`buzz pr`, `kind:1618-1619`) & Patches (`buzz patches`, `kind:1617`)**:
  - Open a PR (`buzz pr open`), push a new tip commit (`buzz pr update`), or submit an email-style patch (`buzz patches send`), and update merge status (`buzz pr status --event <id> --status merged`).

## 4. `NIP-MP` Multi-Repo Projects (`kind:30621`)

Introduced in the `1.0.0` CLI, **Projects (`NIP-MP`, `kind:30621`)** group multiple `NIP-34` repositories and `NIP-29` channels into a single addressable workspace entity:

```bash
# Create a multi-repo project
buzz projects create cto-legends --name "CTO Legends Suite" --format json

# Attach repositories and draft a project channel
buzz projects add-repo cto-legends --repo <repo-coord> --format json
buzz projects add-channel --home-channel <home-channel-uuid> --name "cto-legends-dev" --format json

# Pin the project in the user's sidebar
buzz sidebar projects add cto-legends --format json
```

## 5. Relay YAML Workflows (`buzz workflows`)

Channels can attach automated event-driven or cron-triggered YAML workflows:

- Inspect existing workflows: `buzz workflows list --channel <uuid> --format json`
- Deploy or update a workflow: `buzz workflows create --channel <uuid> --file workflow.yml --format json`
- Trigger a manual run and inspect execution logs: `buzz workflows trigger --workflow <id> --format json` and `buzz workflows runs --workflow <id> --format json`
- Approve or deny human-in-the-loop gated steps: `buzz workflows approve --run <run-id> --step <step-id> --format json`

## 6. See Also

- [Complete 30-Domain MCP-to-CLI Reference Map](mcp-to-cli-complete-map.md)
- [Identity, Relay Membership, NIP-MA & NIP-FI Federated Auth](identity-membership-and-nip-fi.md)
- [Primary Sources & Specifications](../references/sources.md)
