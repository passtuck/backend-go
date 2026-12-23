# API reference

<b>English</b> · <a href="api.uk.md">Українська</a>

## Conventions

- Base path: `/api`. Requests and responses are JSON unless stated otherwise.
- Authentication: `Authorization: Bearer <token>`. Endpoints marked **public** do not need it.
- Rate limits are per client address per minute. Unless a limit is listed, it is 600.
- Identifiers are UUIDs. Timestamps are ISO 8601 in UTC with milliseconds, for example `2026-11-29T10:02:03.456Z`.
- Encrypted values are opaque strings produced by the client: `v1.<iv>.<ciphertext>` for symmetric encryption and `s1.<…>` for keys sealed to a public key. The server only checks their format.
- Errors: `{"error":"code"}` with a matching HTTP status.

### Common errors

| Status | Code | Meaning |
|---|---|---|
| 400 | `invalid_request` | The body, query or path failed validation. |
| 401 | `unauthorized` | Missing, invalid, expired or revoked token. |
| 403 | `forbidden` | Authenticated, but the permission is missing. |
| 403 | `twofa_required` | The team requires two-factor authentication. |
| 403 | `membership_pending` | The membership is not active yet. |
| 403 | `no_project_access` | The user cannot open this folder or has no key for it. |
| 404 | `not_found` | The object does not exist or belongs to another team. |
| 409 | `change_pending` | The entry already has a change waiting for approval. |
| 413 | `payload_too_large` | The body exceeds the route's limit. |
| 429 | `rate_limited` | Too many requests from this address. |
| 500 | `internal_error` | Unexpected server error, details are in the server log. |

## Health and events

| Method | Path | Access | Description |
|---|---|---|---|
| GET | `/health` | public | Returns `{"ok":true}`. |
| GET | `/events` | user · 60/min | Server-sent events: `orgs`, `org` (with `orgId`), `sessions`, `favorites`. |

## Authentication

| Method | Path | Access | Description |
|---|---|---|---|
| POST | `/auth/prelogin` | public · 30/min | `{email}` → `{salt, kdf}`. Unknown emails get a stable fake salt, so the response does not reveal whether an account exists. |
| POST | `/auth/register` | public · 10/min | Creates the account and its first team. Body: `userId, email, salt, kdf, authHash, protectedKey, publicKey, protectedPrivateKey, org{id, name, orgKey}, locale?`. Returns `201`. `409 email_taken`. |
| POST | `/auth/login` | public · 10/min | `{email, authHash, totp?}` → `{token, userId, protectedKey, publicKey, protectedPrivateKey, locale}`. `totp` accepts a six-digit code or a backup code. `401 invalid_credentials`, `totp_required`, `invalid_totp`. |
| POST | `/auth/logout` | user | Revokes the current session. |
| POST | `/auth/password` | user · 10/min | `{authHash, newAuthHash, salt, kdf, protectedKey}`. Revokes all other sessions and quick-unlock devices. `401 invalid_password`. |
| POST | `/auth/recover/start` | public · 5/min | `{email, recoveryAuth}` → `{recoveryKey}`. `401 invalid_recovery`. |
| POST | `/auth/recover/complete` | public · 5/min | Sets a new master password with the recovery key and replaces the key: `{email, recoveryAuth, salt, kdf, authHash, protectedKey, newRecoveryAuth, newRecoveryKey}`. Revokes all sessions and devices. |

## Account

| Method | Path | Access | Description |
|---|---|---|---|
| GET | `/me` | user | `{userId, email, twoFactorEnabled, locale, avatarVersion, totpPolicy, recoveryCreatedAt, backupCodesLeft}`. |
| PUT | `/me/locale` | user | `{locale: "uk" \| "en"}`. |
| PUT | `/me/totp-policy` | user | `{policy: "always" \| "new_ip"}`. |
| PUT | `/me/recovery` | user · 10/min | `{authHash, recoveryAuth, recoveryKey}`. Creates or replaces the recovery key. |
| PUT | `/me/avatar` | user · 20/min · 512 KB | `{image}` base64 PNG, JPEG or WebP up to 256 KB → `{avatarVersion}`. |
| DELETE | `/me/avatar` | user | Removes the avatar. |
| GET | `/avatars/{userId}` | user | The avatar of yourself or of someone who shares a team with you. |

## Two-factor authentication

| Method | Path | Access | Description |
|---|---|---|---|
| POST | `/2fa/setup` | user · 10/min | `{otpauth, secret, qr}`, where `qr` is a PNG data URL. `409 totp_already_enabled`. |
| POST | `/2fa/enable` | user · 10/min | `{code}` → `{ok, backupCodes}` with ten one-time codes. |
| POST | `/2fa/disable` | user · 10/min | `{authHash, code}`. `409 twofa_enforced` if a team requires it. |
| POST | `/2fa/backup-codes` | user · 10/min | `{authHash}` → `{codes}`. Replaces all backup codes. |

## Sessions and quick unlock

| Method | Path | Access | Description |
|---|---|---|---|
| GET | `/sessions` | user | Active sessions: `id, kind, ip, userAgent, createdAt, lastSeenAt, current`. |
| DELETE | `/sessions/{id}` | user | Ends another session and its quick-unlock devices. `400 current_session`. |
| POST | `/sessions/revoke-others` | user | `{keepDevice?}` → `{ok, count}`. |
| POST | `/unlock-devices` | user · 20/min | `{method: "none" \| "pin" \| "totp", pin?}` → `{id, secret}`. |
| DELETE | `/unlock-devices/{id}` | user | Removes a device. |
| POST | `/unlock-devices/{id}/unlock` | public · 15/min | `{pin?, code?, secret?}` → a new session and the encrypted account keys. Three failures revoke the device: `401 unlock_revoked`. |

## Teams

| Method | Path | Access | Description |
|---|---|---|---|
| GET | `/orgs` | user | Teams of the user with role, permissions, sealed team key, settings and `pendingApprovals`. |
| POST | `/orgs` | user | `{id, name, orgKey}`. Creates a team with default roles. |
| PATCH | `/orgs/{orgId}` | `team.settings` | Any of `name, require2fa, requireApproval, description, website, contactEmail`. |
| PUT | `/orgs/{orgId}/avatar` | `team.settings` · 20/min | Team logo, same rules as the user avatar. |
| DELETE | `/orgs/{orgId}/avatar` | `team.settings` | Removes the logo. |
| GET | `/orgs/{orgId}/avatar` | member | The team logo. |

## Members and roles

| Method | Path | Access | Description |
|---|---|---|---|
| GET | `/orgs/{orgId}/members` | member | All members, including pending and removed. |
| POST | `/orgs/{orgId}/lookup` | `members.add` · 30/min | `{email}` → `{registered: false}` or `{registered, userId, email, publicKey}`. `409 already_member`. |
| POST | `/orgs/{orgId}/members` | `members.add` | `{userId, roleId, orgKey}` adds a registered user. |
| POST | `/orgs/{orgId}/members/{userId}/activate` | `members.add` | `{orgKey}` activates a pending member. |
| PATCH | `/orgs/{orgId}/members/{userId}` | `members.assign` | `{roleId?, owner?}`. Changing ownership needs an owner. `409 last_owner`. |
| POST | `/orgs/{orgId}/members/{userId}/remove` | `members.remove` | Removes the member, deletes their folder keys, marks every entry they could see for rotation and returns the offboarding report. |
| GET | `/orgs/{orgId}/offboarding/{userId}` | `members.remove` | The offboarding report: entries with `lastViewedAt`, `rotated`, `checked`. |
| GET | `/orgs/{orgId}/key-tasks` | member | Members waiting for activation and folder keys the caller should seal for others. |
| GET | `/orgs/{orgId}/roles` | member | Roles with permissions and member counts. |
| POST | `/orgs/{orgId}/roles` | `roles.manage` | `{name, perms}` → `201 {id}`. |
| PUT | `/orgs/{orgId}/roles/{roleId}` | `roles.manage` | `{name?, perms?}`. |
| DELETE | `/orgs/{orgId}/roles/{roleId}` | `roles.manage` | `409 role_in_use`, `last_role`. |
| GET | `/orgs/{orgId}/invites` | `members.add` | Legacy email invitations still waiting. |
| POST | `/orgs/{orgId}/invites` | user | Always `410 invites_disabled`: members are added by email lookup. |
| DELETE | `/invites/{id}` | `members.add` | Expires an invitation. |
| POST | `/invites/{id}/info` | public · 20/min | `{token}` → invitation details. |
| POST | `/invites/{id}/accept` | user · 20/min | `{token}` → `{orgId}`. |

## Access control

| Method | Path | Access | Description |
|---|---|---|---|
| GET | `/orgs/{orgId}/grants?targetKind=&targetId=` | view on target, `roles.manage` for the team | Grants on the target and inherited ones, each with `inherited`. |
| PUT | `/orgs/{orgId}/grants` | manage on target, `roles.manage` for the team | `{targetKind, targetId, subjectKind: "user" \| "role", subjectId, perms, expiresAt?}`. An empty `perms` removes the grant. |
| PUT | `/orgs/{orgId}/restricted` | manage on target | `{targetKind: "client" \| "project", targetId, restricted}` switches "selected people only". |

## Vault

| Method | Path | Access | Description |
|---|---|---|---|
| GET | `/orgs/{orgId}/tree` | member | Visible groups and folders with encrypted names, permissions and the caller's sealed folder key. |
| POST | `/orgs/{orgId}/clients` | `folders.create` | `{id, data}` creates a group. |
| PUT | `/clients/{id}` | manage | `{data}` renames a group. |
| DELETE | `/clients/{id}` | manage | `{label?}` deletes a group; its folders stay. |
| POST | `/orgs/{orgId}/projects` | `folders.create` or group manage | `{id, clientId?, data, keys}`; `keys` holds exactly the creator's sealed key. |
| PUT | `/projects/{id}` | manage | `{data, clientId?}` renames or moves a folder. |
| POST | `/projects/{id}/keys` | view | `{grants: [{userId, wrappedKey}]}` adds sealed keys for entitled members. |
| GET | `/projects/{id}/items` | view | Entries with encrypted metadata, rotation flag and `pending` change. |
| POST | `/projects/{id}/items` | create | `{id, meta, secret}` → `201`, or `202 {pending}` under change approval. |
| POST | `/projects/{id}/items/bulk` | create | `{items, source?}`, up to 500 entries. |
| GET | `/items/{id}/secret?action=&field=` | view | `{secret}`. Logged as a reveal. |
| POST | `/items/{id}/events` | view · 120/min | `{action: "copy" \| "open", field}` for the audit log. |
| PUT | `/items/{id}` | edit | `{meta, secret, rotated}`. |
| PUT | `/items/{id}/move` | delete on source, create on target | `{projectId, meta, secret}` re-encrypted for the target folder. |
| POST | `/items/{id}/rotation-ok` | edit | Clears the rotation warning without changing the password. |
| PUT | `/items/{id}/favorite` | view | `{on}`. Favorites are personal. |
| GET | `/orgs/{orgId}/favorites` | member | IDs of the caller's favorite entries. |
| POST | `/orgs/{orgId}/vault-dump` | member · 10/min | `{purpose: "export" \| "audit"}` → every entry the caller can view, with encrypted secrets. Logged. |
| POST | `/orgs/{orgId}/offline` | member · 120/min | `{since?}` → every entry the caller can view, for the desktop app's offline copy. `meta` and `secret` are included only for entries changed at or after `since`. Logged once a day. |
| POST | `/orgs/{orgId}/offline/events` | member · 60/min | `{events: [{itemId, type, action?, field?, at}]}`, up to 500. Adds entries viewed offline to the log. |
| GET | `/breach/{prefix}` | user | Have I Been Pwned range for a five-character SHA-1 prefix, as plain text. `502 breach_unavailable`. |
| GET | `/icon/{domain}` | user | Cached website icon. `404 icon_not_found`. |

## Trash

| Method | Path | Access | Description |
|---|---|---|---|
| DELETE | `/items/{id}` | delete | `{label?}` moves the entry to the trash. |
| POST | `/items/{id}/restore` | delete | Restores an entry. |
| DELETE | `/items/{id}/purge` | delete | Deletes an entry permanently. |
| DELETE | `/projects/{id}` | manage | Moves a folder to the trash. |
| POST | `/projects/{id}/restore` | manage | Restores a folder. |
| DELETE | `/projects/{id}/purge` | manage | Deletes a folder permanently. |
| GET | `/orgs/{orgId}/trash` | member | `{retentionDays, folders, items}` the caller may restore. |

## Change approval

| Method | Path | Access | Description |
|---|---|---|---|
| GET | `/orgs/{orgId}/changes` | member | `{canApprove, changes}`: approvers see all pending and recent changes in folders they can view, others see their own. |
| POST | `/changes/{id}/approve` | `changes.approve` | Applies the change. `409 change_decided`, `change_stale`. |
| POST | `/changes/{id}/reject` | `changes.approve` | `{comment?}`. |
| DELETE | `/changes/{id}` | author | Cancels the author's own pending change. |

## Credential requests

| Method | Path | Access | Description |
|---|---|---|---|
| POST | `/projects/{id}/requests` | create | `{id, message, templates, publicKey, protectedPrivateKey, expiresInHours}` → `201 {token, expiresAt}`. |
| GET | `/projects/{id}/requests` | create | Requests of a folder with their sealed submissions. |
| POST | `/requests/{id}/close` | create | `{status: "imported" \| "cancelled"}`. |
| POST | `/requests/{id}/open` | public · 30/min | `{token}` → `{orgName, message, templates, publicKey, expiresAt}`. |
| POST | `/requests/{id}/submit` | public · 10/min · 6 MB | `{token, submission}` with the submission sealed to the request's public key. |

## Audit log

| Method | Path | Access | Description |
|---|---|---|---|
| GET | `/orgs/{orgId}/log` | `log.view` | Query: `limit` (1–500, default 100), `before` (entry ID), `userId`, `itemId`, `projectId`, `actions` (comma-separated, `item.*` style wildcards), `from`, `to`. |
