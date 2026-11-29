# Architecture

<b>English</b> · <a href="architecture.uk.md">Українська</a>

This document explains how the Passtuck server is built, why it is built that way, and where to look when reviewing a particular behaviour.

## Principles

1. **The server never needs plaintext.** Every vault object arrives encrypted. The server's job is to decide who may read or change which ciphertext and to record what happened.
2. **One path to data.** Handlers never query vault data before the access guard has approved the request. Permission logic lives in one package and has no I/O.
3. **Small surface.** The standard library covers HTTP, routing, TLS, JSON and logging. Third-party code is limited to the PostgreSQL driver, JWT, scrypt and QR code generation.
4. **Boring operations.** One static binary, one database, schema applied on start, JSON logs, health check built into the binary.

## Layers

```
cmd/passtuck            wiring, background jobs, graceful shutdown
      │
internal/api            HTTP handlers, one file per domain
      │
internal/httpx          router, middleware, validation, JSON, errors
      │
internal/access         access guard + audit log
      │
internal/permissions    permission model (pure) + loaders
internal/sessions       server-side sessions
internal/events         real-time event hub
internal/icons          icon fetcher
internal/breach         breach range proxy
internal/security       scrypt, JWT, TOTP, tokens
      │
internal/database       pgx pool, transactions, embedded schema
```

Dependencies point downwards only. `api` is the only package that knows about HTTP handlers; lower packages accept a `context.Context` and a `database.Querier`, so the same function works inside or outside a transaction.

## Request lifecycle

1. **Client address.** `httpx.ResolveIP` stores the caller's address in the request context, taking it from `X-Forwarded-For` only when `TRUST_PROXY=true`.
2. **Recovery and logging.** Panics become `500 internal_error`; every request is logged as JSON with status and duration.
3. **Security headers.** Content Security Policy, frame, referrer and permission policies, and `no-store` for `/api/` responses unless a handler sets its own caching.
4. **CORS.** Only origins listed in `ALLOWED_ORIGINS` receive CORS headers. Preflight requests for `/api/` end with `204`.
5. **Rate limit.** Each route has a per-address limit per minute. The default is 600; sign-in, registration, recovery and quick unlock have much lower limits.
6. **Body limit.** 25 MB by default, lower for avatars and credential requests.
7. **Authentication.** Unless a route is public, the bearer token is verified and checked against the `sessions` table (see below).
8. **Handler.** Decodes JSON, validates every field, calls the access guard, runs SQL, writes the audit log and replies.
9. **Errors.** A handler returns an `httpx.Error` with a status and a stable code, for example `409 change_pending`. Anything else is logged and becomes `500 internal_error`.

## Access guard

`access.Guard` is the single entry point for authorisation:

| Method | Checks |
|---|---|
| `Org(org, user, opts)` | The user is a member, not removed, active, has two-factor authentication when the team requires it, and optionally holds a team permission or is the owner. |
| `Project(folder, user, opts)` | The folder exists and is or is not in the trash as expected, the user has the required folder permission, and by default holds a sealed copy of the folder key. |
| `Client(group, user, perm)` | The group exists and the user has the required group permission. |
| `Item(entry, user, perm, inTrash)` | Resolves the entry's folder and delegates to `Project`. |
| `Log` / `LogAs` | Writes an audit entry and notifies team members, except for quiet events such as reveals. |

A missing object and an object in another team both return `404`, so the API does not reveal what exists elsewhere.

## Permission model

Two kinds of permissions exist:

- **Team permissions**, held through a role: `members.add`, `members.remove`, `members.assign`, `roles.manage`, `folders.create`, `access.manage`, `log.view`, `team.settings`, `changes.approve`. Owners hold all of them.
- **Resource permissions** on groups and folders: `view`, `create`, `edit`, `delete`, `manage`.

`permissions.ProjectPerms` computes what a member may do in a folder:

1. Owners and holders of `access.manage` get every resource permission.
2. Everyone else gets `view` on folders that are not restricted, and a folder is restricted if it or its group is marked "selected people only".
3. Grants are added from the team level (only for unrestricted folders), from the folder's group and from the folder itself. A grant applies to a member directly or through the member's role.
4. Any grant implies `view`.

Folder keys follow permissions. `permissions.Entitled` lists who should hold each folder key, and `PruneKeys` removes keys from members who lost access, but never removes the last remaining key of a folder, so a folder cannot become unreadable. Missing keys are reported through `GET /orgs/{orgId}/key-tasks`, and any client that holds a key seals it for the new member. The server never handles a key in plaintext.

## Sessions

Tokens are HS256 JWTs carrying the user ID and a session ID. The signing key is generated on first start and stored in `server_secrets`.

A valid signature is not enough: the session must exist in the `sessions` table, not be revoked and not be expired. To avoid a database write per request, the server remembers when each session was last confirmed and checks the table again at most once a minute. Revoking a session removes it from that memory immediately.

Sessions are revoked on sign-out, from the device list, when the master password changes (all except the current one) and after account recovery (all). Revoking a session from the device list also removes quick-unlock devices created or used in it. Expired and revoked sessions are deleted after seven days.

## Change approval

When a team turns on change approval, members without `changes.approve` cannot change entries directly. Instead the handler stores a `pending_changes` row with the already encrypted payload and returns `{"pending": true}`.

- Only one pending change may exist per entry and per folder deletion.
- Approvers decrypt the proposed and current versions on their own device to compare them.
- Approval applies the change inside a transaction that locks the row, and writes the audit entry on behalf of the author with `approvedBy`.
- If the entry was deleted or moved in the meantime, approval fails with `409 change_stale`.

## Real-time events

`events.Hub` keeps an in-memory set of subscribers per user. `GET /api/events` is a server-sent events stream with a keep-alive comment every 25 seconds. Events carry no data beyond their type and team ID: `orgs`, `org`, `sessions`, `favorites`. Clients reload what they need. Team events are debounced for 200 ms so a burst of changes produces one notification.

## Background jobs

| Job | Interval |
|---|---|
| Delete trash older than 30 days | Hourly and at start |
| Delete sessions expired or revoked more than seven days ago | Hourly and at start |
| Clear stale rate-limit buckets | Every minute |

## Database

The schema lives in `internal/database/schema.sql`, embedded in the binary and applied on every start. All statements are idempotent (`CREATE TABLE IF NOT EXISTS`, `ADD COLUMN IF NOT EXISTS`), so the binary can start against a fresh database or one created by an earlier version. A one-time data migration for the role model runs inside a transaction and records itself in `server_secrets`.

Writes that touch more than one table run in a transaction. The connection pool holds up to ten connections.

## Outbound requests

The server makes outbound requests in two places, both read-only:

- **Website icons.** Only HTTPS on port 443, only by host name. Names are resolved by the server, and the connection is refused if any resolved address is private, loopback, link-local, multicast or reserved, including after redirects. Responses are size-limited and sniffed so that only real images are stored.
- **Breach checks.** The client sends the first five characters of a SHA-1 hash; the server forwards them to Have I Been Pwned with response padding and caches the answer for an hour. The full hash never leaves the client.

## Compatibility

This server replaces an earlier Node.js implementation of the same API. It keeps the same database schema, the same scrypt hash format and the same JWT format, so existing accounts and open sessions keep working after the switch. The end-to-end test suite of the web client passes against both implementations.
