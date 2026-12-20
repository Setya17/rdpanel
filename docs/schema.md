# Database schema (v1)

SQLite, opened by `internal/db` with `journal_mode=WAL`, `foreign_keys=ON`,
`busy_timeout=5000`, `synchronous=NORMAL` and `BEGIN IMMEDIATE` transactions.
Migrations are embedded goose files in `internal/db/migrations/` and are applied
automatically on start (`rdpanel serve`, `rdpanel user ...`).

| file | contents |
|---|---|
| `00001_identity.sql` | user_groups, users, auth_tokens, identity_providers, user_identities, oauth_states, totp_secrets, recovery_codes |
| `00002_devices_addressbooks.sql` | device_groups, devices, address_books, address_book_shares, address_book_entries, address_book_tags, address_book_entry_tags, share_links |
| `00003_audit_settings.sql` | login_events, connection_audits, file_transfer_audits, alarm_audits, audit_nonces, admin_audit, server_commands, server_settings, settings, migration_runs |
| `00004_device_public_key.sql` | devices.pk |
| `00005_b2a_panel.sql` | panel_assets (branding logo), presence_samples (dashboard online series) |
| `00006_b2b_punch_requests.sql` | punch_requests |
| `00010_relay_agents.sql` | relays, relay_agents, relay_settings ([relay-agents.md](relay-agents.md), [design](design/relay-agents.md#9-db-schema-migration-00008_relay_agentssql)) |
| `00014_relay_traffic_samples.sql` | relay_traffic_samples (hourly relay traffic & session history) |
| `00015_relay_prefix_rules.sql` | relay_prefix_rules (GeoIP and CIDR prefix routing) |
| `00016_federation.sql` | federation_peers, federated_relays (inter-panel mesh) |
| `00017_strategies.sql` | client_strategies, device_groups.strategy_id, devices.strategy_id (MDM configuration push) |
| `00018_acl.sql` | control_roles, connection_acls (granular permissions and access matrix) |
| `00019_ldap.sql` | ldap_settings, users.is_ldap, users.ldap_dn (Active Directory / LDAP authentication and sync) |
| `00020_strategy_no_seeded_default.sql` | data only: the untouched seeded "Standard Office" strategy is no longer the default (no strategy is pushed until an admin assigns one) |
| `00022_server_share_links.sql` | server_share_links, user_groups.can_share_links ([share-links.md](share-links.md)) |
| `00027_personal_book_shares.sql` | address_book_shares.tag_id (personal books shared by tag, [api.md](api.md#sharing-a-personal-address-book)) |
| `00028_longer_windows.sql` | approvals.window_seconds up to 86400 (access windows up to a day) |
| `00033_device_wol.sql` | devices.wol_mac, wol_ip, wol_seen_at (Wake-on-LAN, learned from the ARP table) |

Later streams add new numbered files; never edit an applied migration.

### PostgreSQL

`internal/db/migrations_pg/` holds the PostgreSQL version of every migration under
the same number and name, so a new migration is added to both directories. Tests
check the counts match and, on PostgreSQL, that both schemas have the same tables,
columns (name, type class, nullability) and indexes. Mapping: `INTEGER` → `BIGINT`
(booleans stay 0/1), `BLOB` → `BYTEA`, `REAL` → `DOUBLE PRECISION`, `AUTOINCREMENT`
→ identity columns, `NOCASE` columns → `CITEXT`, `COLLATE NOCASE` → the ICU
collation `nocase` created by 00001; the `json_valid` CHECKs are dropped.

Repository SQL is written once, for SQLite. On PostgreSQL `internal/db` adapts it
at run time (placeholders, `LIKE` → `ILIKE`, Go booleans → 0/1, arguments no `?N`
refers to are dropped) and `WithTx` serializes transactions with an advisory lock,
as SQLite's `BEGIN IMMEDIATE` does. Keep SQLite-only SQL out of repositories:
scalar `max(a, b)`/`min(a, b)` (use `CASE`), `IS NOT ?` on values (`IS DISTINCT
FROM`), `json_each(?)` (`db.Dialect.InJSONArray`), `sum()` over booleans,
`LIMIT -1`, NUL bytes in `TEXT`; recover from a constraint error inside a
transaction only within `db.Savepoint`. Run the suites on PostgreSQL with
`RDPANEL_TEST_PG_DSN` (see the README).

## Conventions

- **Timestamps**: `INTEGER` UTC unix **milliseconds** (`*_at`). `NULL` = never/unset.
  Go helpers: `store.toMs` / `store.fromMs`.
- **Booleans**: `INTEGER` 0/1 with `CHECK (x IN (0, 1))`.
- **Enums**: `TEXT` with `CHECK (x IN (...))`.
- **JSON**: `TEXT` with `CHECK (json_valid(x))`.
- **Ids**: `INTEGER PRIMARY KEY AUTOINCREMENT` — ids are never reused, which matters
  because client JWTs embed `user_id` and hbbs cannot see revocation. The legacy
  importer preserves ids of `users`, `user_groups`, `address_books` (collections),
  `device_groups` and `identity_providers`, then the sequence continues after `max(id)`.
- **Secrets**: verify-only secrets are stored as `sha256` digests (`*_sha256 BLOB`, 32 bytes);
  secrets that must be returned are AEAD-encrypted (`*_enc BLOB`, XChaCha20-Poly1305,
  key from `secret.key` / `RDPANEL_SECRET_KEY`) with associated data `"<scope>:<row id>"`
  so ciphertexts cannot be moved between rows or columns. The scopes are fixed in
  `internal/crypto/ad.go` (always use its helpers): `ab_entry.password`, `ab_entry.hash`,
  `address_book.password`, `identity_provider.client_secret`, `share_link.password`,
  `oauth_state.pkce_verifier`, `totp` (keyed by user id).
- **Foreign keys** are real, with explicit `ON DELETE` rules (CASCADE for owned rows,
  SET NULL for optional references, so audit trails survive deletions).
- **Case**: usernames and group names are unique case-insensitively (`COLLATE NOCASE`);
  the legacy importer must report case-only username collisions instead of renaming.

## Identity

### `user_groups`
User groups (legacy `groups`).

| column | notes |
|---|---|
| id | preserved from legacy |
| name | unique, case-insensitive |
| visibility | `self` (members see only their own devices; legacy type 1) / `shared` (members see each other's devices and users in the client; legacy type 2) |
| note | admin note |
| can_share_links | `0/1`: members may create public server share links (00022) |
| created_at, updated_at | |

### `users`

| column | notes |
|---|---|
| id | `1..2^32-1` (CHECK) — embedded as `user_id: u32` in client JWTs; preserved from legacy |
| username | unique `NOCASE`, 1–128 chars |
| email | optional; indexed (non-unique) for OIDC linking |
| display_name, avatar_url, note | profile (legacy nickname/avatar/remark) |
| password_hash, password_algo | both NULL = no local password (OIDC-only). algo: `argon2id` (new), `bcrypt`, `legacy_md5_rustdesk_api` (`md5_hex(pw+"rustdesk-api")`); rehashed to argon2id on successful login |
| role | `admin` / `user` |
| status | `active` / `disabled` (clients get 1 / 0) |
| user_group_id | → user_groups, `SET NULL` (NULL behaves like a `self` group) |
| totp_required | admin-forced 2FA enrolment |
| is_service | service account for agents: no password or interactive sign-in, never `admin`, works only through API tokens an admin issues |
| access_windows | service accounts: connections need an open access window while `agents.access_windows_enforce` is on |
| password_changed_at, last_login_at | |
| created_at, updated_at | |

### `auth_tokens`
Client tokens and panel sessions. The plain token is never stored.

| column | notes |
|---|---|
| user_id | → users, CASCADE |
| kind | `client` (RustDesk app, HS256 JWT `{"user_id","exp"}`) / `web` (panel cookie session, opaque 256-bit) |
| token_sha256 | unique lookup key |
| jwt_expires_at | client: the fixed JWT `exp` (what hbbs enforces) |
| expires_at | client: sliding expiry (extended when < 1/3 lifetime left); web: idle expiry |
| absolute_expires_at | web: hard cap (default 7 d) |
| device_rustdesk_id, device_uuid, client_platform | client tokens: device the login came from (device deletion revokes by uuid) |
| user_agent, ip | for the sessions UI |
| mfa_pending | web: password accepted, TOTP step still owed |
| created_at, last_used_at | |
| revoked_at, revoke_reason | revocation (logout, password reset, admin) |
| legacy_id | `user_tokens.id` for migrated rows |

A token is active when `revoked_at IS NULL` and every non-NULL expiry is in the future
(`store.AuthTokens.GetActive`). The janitor deletes rows inactive for more than 24 h.

### `api_tokens`
Personal API tokens for the admin API (`Authorization: Bearer rdp_...`, see
[`api.md`](api.md)). The plain token is never stored.

| column | notes |
|---|---|
| user_id | → users, CASCADE; the token acts as this user with their current role |
| name | 1–64 chars, shown in the UI |
| prefix | first 10 characters (`rdp_` + 6) for recognising the token |
| token_sha256 | unique lookup key |
| scope | `read` (GET/HEAD only) / `write` (full rights of the owner) / `connect` (read, plus client tokens, approvals and the agent journal) |
| expires_at | NULL = never |
| created_at | |
| last_used_at, last_used_ip | updated at most once a minute |
| revoked_at | revocation by the owner or an admin |

### `identity_providers`
OAuth/OIDC providers (legacy `oauths`).

| column | notes |
|---|---|
| id | preserved from legacy |
| slug | unique; legacy `op` verbatim — clients see `oidc/<slug>`; identities key on it |
| kind | `github`, `google`, `oidc`, `linuxdo` |
| display_name | button label |
| client_id, client_secret_enc | secret AEAD-encrypted, write-only in the UI |
| issuer | OIDC discovery issuer |
| scopes | JSON array of strings (legacy comma list split) |
| pkce_enabled, pkce_method | `S256` / `plain` |
| auto_register | create a local user on first login |
| link_by_verified_email | link to an existing user by email **only** if the IdP asserts `email_verified` |
| enabled, sort_order | |

### `user_identities`
Links between local users and IdP subjects (legacy `user_thirds`).
`UNIQUE(provider_id, subject)`; `subject` = OIDC `sub` / GitHub numeric id (legacy `open_id` verbatim).
Columns: user_id (CASCADE), provider_id (CASCADE), subject, email, email_verified,
display_name, username, avatar_url, legacy_union_id, last_login_at, timestamps.

### `oauth_states`
Pending OAuth flows (replaces the legacy in-memory map), TTL 5 min, purged by the janitor.

| column | notes |
|---|---|
| state_sha256 | sha256 of the state (= the client's poll `code`) |
| action | `login`, `bind` (link identity to the logged-in panel user), `webauth` (approve a client login from a panel session) |
| flow | `client` (RustDesk app polling `/api/oidc/auth-query`) / `web` (panel) |
| provider_id | NULL only for `webauth` |
| pkce_verifier_enc, nonce | PKCE verifier (AEAD), OIDC nonce |
| device_rustdesk_id, device_uuid, device_name, device_os, device_type | requesting device; the poll must present the same id/uuid |
| redirect_path | panel return path |
| initiator_user_id | `bind`/`webauth`: panel user |
| result_user_id, result_error | set by the callback/approval, consumed by the poll |
| profile_json | IdP profile awaiting manual bind |
| consumed_at, created_at, expires_at | |

### `totp_secrets`
One row per user: `secret_enc` (AEAD, AD `totp:<user_id>`), `confirmed_at` (NULL while
enrolling), `last_used_step` (replay protection: codes at or before this 30 s step are refused).

### `recovery_codes`
`code_sha256` of normalised one-time codes (`auth.HashRecoveryCode`), `used_at`.

## Devices and address books

### `device_groups`
`name` (unique NOCASE), `note`. Ids preserved from legacy.

### `devices`
One row per RustDesk ID (legacy `peers`, deduplicated).

| column | notes |
|---|---|
| rustdesk_id | unique |
| uuid | client machine uuid (base64); changes restricted (SPEC §3) |
| hostname, os, cpu, memory, os_username, client_version | from `/api/sysinfo` |
| alias, note | admin-set |
| owner_user_id | → users, SET NULL (bound at client login) |
| device_group_id | → device_groups, SET NULL |
| last_seen_at, last_seen_ip | last observation (hbbs presence or heartbeat), throttled writes |
| last_heartbeat_at | last `/api/heartbeat` |
| sysinfo_at | last sysinfo upload |
| sysinfo_requested_at | heartbeat replies with `sysinfo` while `sysinfo_at` is older |
| wol_mac, wol_ip, wol_seen_at | Wake-on-LAN: MAC address read from the host's ARP table for a heartbeat from a LAN address, that address, when |

### `address_books`

| column | notes |
|---|---|
| id | preserved legacy collection id (personal books get new ids) |
| guid | stable public id (`?ab=<guid>`), never embeds a group id |
| owner_user_id | → users, CASCADE |
| name, note | |
| is_personal | at most one personal book per user (partial unique index) |
| legacy_collection_id | legacy collection id; 0 = legacy personal book |
| legacy_guid | `"<group_id>-<user_id>-<collection_id>"`, still accepted from cached clients |
| default_password_enc | shared books: default password (`info.password` in `shared/profiles`) |

### `address_book_shares`
Exactly one of `grantee_user_id` / `grantee_group_id` (CHECK), both CASCADE;
`permission` `read` / `read_write` / `full`; unique per (book, grantee).
Effective permission = max over the user's own share and their group's share; owners have `full`.
`tag_id` (NULL = whole book, CASCADE) limits a share to the entries with that tag of the book.
Personal books are shared read-only (the effective permission is capped at `read`) and only
by their owner; a reader sees the whole book when any of their shares has no tag, else only
the entries with the shared tags, and only those tag names.

### `address_book_entries`
`UNIQUE(address_book_id, rustdesk_id)`.

| column | client JSON key |
|---|---|
| rustdesk_id | `id` |
| alias | `alias` |
| os_username | `username` |
| hostname | `hostname` |
| platform | `platform` |
| login_name | `loginName` |
| note | `note` |
| password_enc | `password` (AEAD, returned byte-for-byte; shared books) |
| hash_enc | `hash` (AEAD, returned byte-for-byte; personal books) |
| force_always_relay | `forceAlwaysRelay` |
| rdp_port, rdp_username | `rdpPort`, `rdpUsername` |
| same_server | `sameServer` |

The legacy `online` column is dropped (stale client value).

### `address_book_tags`
`UNIQUE(address_book_id, name)`; `color_argb` = Flutter ARGB uint32 (`0..4294967295`).

### `address_book_entry_tags`
Join table (`WITHOUT ROWID`), both CASCADE. A trigger rejects linking a tag to an entry of another book.

### `share_links`
Web-client share links: `token_sha256` (unique), `device_rustdesk_id`, `password_mode`
(`once`/`fixed`), `password_enc`, `expires_at`, `used_at`, owner `user_id` (CASCADE).

### `server_share_links`
Public links to this server's settings and preconfigured client (`/s/<token>`,
[share-links.md](share-links.md)): owner `user_id` (CASCADE), `label`, `token_sha256`
(unique, lookups), `token_enc` (the token, AEAD with AD `server_share_link.token:<id>`, so
the owner can copy the link again), `expires_at` (NULL = permanent), `max_downloads`
(NULL = unlimited), `views`, `downloads`, `last_used_at`, `created_at`, `revoked_at`.
A link works while it is not revoked, expired or used up and its owner is active and an
admin or in a user group with `can_share_links`.

## Audit

### `login_events`
Every login attempt: `user_id` (SET NULL), `username_attempted` (failed attempts),
`token_id` (SET NULL), `method` (`password`/`oidc`/`webauth`), `result`
(`success`/`failure`), `failure_reason`, `client_kind` (legacy `client`), device id/uuid,
`platform`, `ip`, `user_agent`, `hidden_by_user` (legacy soft delete), `created_at`.

### `connection_audits`
From `/api/audit/conn` (controlled side). `guid` (unique; returned by
`/api/audit/conn/active`, used by `PUT /api/audit` notes), device id/uuid, `conn_id`
(client-local counter), `session_id` (u64 as TEXT), `conn_type` (0 desktop, 1 file,
2 port forward, 3 camera, 4 terminal), `primary_auth`, `two_factor`, `conn_audit_ref`,
controller id/name/ip, `note`, `started_at`, `ended_at`.
The legacy importer must generate a `guid` for every migrated row.

### `file_transfer_audits`
From `/api/audit/file`: device id/uuid, controller id/name/ip, `direction`
(0 remote→local, 1 local→remote), `is_file`, `path`, `file_count`, `info` (client JSON;
non-JSON legacy text wrapped as `{"raw": "..."}`).

### `alarm_audits`
From `/api/audit/alarm` (client ≥ 1.5.0): `alarm_type`, `conn_id`, `conn_audit_ref`, `info` JSON.

### `audit_nonces`
Client audit retry de-duplication: `nonce` primary key, kept 15 minutes (janitor).

### `admin_audit`
Every admin mutation (panel or CLI): `actor_user_id` (SET NULL) + `actor_name` snapshot
(`cli` for command-line actions), `actor_ip`, `action` (dotted verb, e.g. `user.create`),
`target_type`, `target_id`, `details` JSON (never secrets), `created_at`.
hbbs/hbbr admin-channel calls are recorded as `server.command` (mutating typed calls) and
`server.console` (raw console lines, with an `output_excerpt`; read by `/server/console/history`).

### `approvals`
Agent approval requests ([api.md → Approvals](api.md#approvals)): `id` (`apr_` + random
hex), requester `requester_user_id` (SET NULL) + `requester_name`, `api_token_id`,
`actor` (the agent's client), `summary`, `level`, `targets` (JSON array of device ids), `targets_sha256` and
`args_sha256` (64 hex each; consume must present the same), `why` (JSON array), `status`
(`pending` / `approved` / `denied` / `consumed`; "expired" is computed from `expires_at`),
`decided_by_user_id` (SET NULL) + `decided_by_name`, `decision_reason`, `created_at`,
`expires_at`, `decided_at`, `consumed_at`, `window_seconds` (length of the access window
consuming opens, default 900) and `window_until` (its end; NULL until consumed). Decide and consume are single guarded UPDATEs,
so an approval is used at most once.

### `agent_audit`
The agents' journal from `POST /audit/external`: `event_id` (unique per `user_id`; repeats
are ignored), `user_id` (SET NULL) + `user_name`, `occurred_at` (the agent's `time`),
`received_at`, the indexed fields `actor`, `tool`, `level`, `decision`, `approved_by`,
`targets` (JSON), `error`, and `record` (the whole record as sent, JSON).

### `punch_requests`
hbbs `pr` entries collected every minute by the panel (then cleared in hbbs with `pr -`):
`at`, `from_ip`, `to_rustdesk_id`, `to_ip`, `created_at`.

### Retention
The janitor purges audit rows older than the per-category settings
`retention.<category>_days` (written by `PATCH /settings` → `retention`; the same values
`GET /settings` shows), with the categories `login_events`, `connection_audits`,
`file_transfer_audits`, `alarm_audits`, `admin_audit`, `punch_requests`, `agent_audit`
(the agents' journal and approvals). Defaults (`store.RetentionDefaults`): 180 days, admin
audit and agent audit 365, punch requests 30; 0 keeps forever.
Open connections are kept for twice the retention.

### Runtime auth settings
`auth.password_login_enabled` (false refuses password sign-in for the `user` role on the
panel and the client API; admins keep it as break-glass access), `auth.session_idle_hours` /
`auth.session_absolute_days` (new panel sessions; the idle timeout also slides existing
ones) and `auth.client_token_lifetime_hours` (new client tokens and their sliding renewal;
the JWT lifetime follows unless `RDPANEL_JWT_LIFETIME` sets another) are read at runtime.
`public_url`, `admin_url`, trusted proxies and rate limits come from the configuration
(environment) and are shown read-only.

## Server control and settings

### `server_commands`
Saved custom console commands (legacy `server_cmds`): `target` (`hbbs`/`hbbr`; legacy
`"21115"`/`"21117"`), `cmd`, `alias`, `option_hint`, `description`. Unique (target, cmd).

### `server_settings`
Desired hbbs/hbbr runtime state re-applied by the reconciler. PK (`target`, `key`);
`value` JSON; `updated_by`, `updated_at`, `applied_at`, `last_error`.

### `settings`
Panel key/value settings (`key` PK, `value` JSON, `updated_by`, `updated_at`).
Well-known keys are constants in `internal/store/settings.go`.

`federation.peer.<peer id>.token` holds the token sent to a federation peer as
`{"token_enc": ...}` (AEAD, AD `settings.federation_peer_token:<peer id>`); it is
written and deleted together with the `federation_peers` row, whose `token_hash` only
keeps the token's SHA-256.

Keys written by `PATCH /settings` are constants in `internal/store/panel.go`
(`panel.public_url`, `branding.*`, `auth.*`, `retention.*_days`, `rate_limits.*`,
`http.trusted_proxies`); unset keys fall back to the configuration / built-in defaults.

### `panel_assets`
Small binary assets served by the panel: `name` PK (`branding.logo`), `content_type`
(`image/png`/`image/jpeg`/`image/webp`, SVG is refused), `data` (≤ 256 KiB), `sha256`
(cache-busting `?v=`), `updated_by`, `updated_at`.

### `presence_samples`
Hourly maximum of online devices (`hour_start` unix ms PK, `max_online`), written every
minute by the presence sampler and kept 7 days; feeds the dashboard `series.online`.

### `migration_runs`
Legacy import bookkeeping: `source`, `source_path`, `source_version` (expect 265),
`dry_run`, `status` (`running`/`succeeded`/`failed`), `report` JSON, `started_at`, `finished_at`.

### `relay_traffic_samples`
Hourly samples of relay traffic (`relay_id`, `hour_start` unix ms PK, `bytes`, `sessions`, `max_active`),
recorded periodically from hbbr usage or agent status reports, kept for 30 days.
