<p align="center">
  <img src="docs/assets/banner.png" alt="Passtuck on a phone and in the browser" width="100%">
</p>

<p align="center">
  <b>End-to-end encrypted password manager for teams.</b><br>
  This repository contains the API server, written in Go.
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-8b74e8" alt="License: AGPL-3.0"></a>
  <a href="https://www.bestpractices.dev/projects/18618"><img src="https://www.bestpractices.dev/projects/18618/badge" alt="OpenSSF Best Practices"></a>
  <img src="https://img.shields.io/badge/go-1.26-8b74e8" alt="Go 1.26">
  <img src="https://img.shields.io/badge/version-1.0.0-8b74e8" alt="Version 1.0.0">
  <img src="https://img.shields.io/badge/image-24%20MB-8b74e8" alt="Docker image 24 MB">
</p>

<p align="center">
  <b>English</b> · <a href="docs/README.uk.md">Українська</a>
</p>

<p align="center">
  📖 <a href="https://docs.passtuck.com/en/"><b>User guide</b></a>
</p>

---

## Contents

- [Overview](#overview)
- [Features](#features)
- [Security model](#security-model)
- [Architecture](#architecture)
- [Running locally](#running-locally)
- [Configuration](#configuration)
- [Project structure](#project-structure)
- [API](#api)
- [Testing](#testing)
- [Footprint](#footprint)
- [Security](#security)
- [Contributing](#contributing)
- [Code of conduct](#code-of-conduct)
- [License](#license)

## Overview

Passtuck keeps a team's passwords, hosting credentials, SSH keys and other secrets in one place, with access controlled per group and per folder. Everything is encrypted on the user's device before it leaves it. The server stores ciphertext, enforces permissions, keeps an audit log and pushes live updates, but it never sees a password, a note or a folder name in plain text.

The server is a single static Go binary backed by PostgreSQL. It can also serve the built web client, so one small container runs the whole product.

> **Open source.** Passtuck is free software under the [GNU AGPL-3.0](LICENSE). Anyone can read, run, change and self-host it. The other parts live in [app](https://github.com/passtuck/app) (web client and all client-side cryptography), [extension](https://github.com/passtuck/extension) and [download](https://github.com/passtuck/download) (desktop app).

## Features

**Vault**
- Folders and groups of folders, nine entry types: logins, hosting, SSH, FTP, databases, domains, CMS, social accounts, notes
- Tags, favorites and search across all folders
- Trash with 30-day retention, restore and permanent deletion
- Bulk import from Bitwarden, 1Password, LastPass, Chrome, Firefox, Proton Pass, KeePass, Dashlane and CSV
- Encrypted and plain exports
- One-time links that let outsiders submit credentials straight into a folder

**Teams and access**
- Several teams per account, members added by email
- Custom roles with team-level permissions
- Per-group and per-folder grants for roles or individual members, plus "selected people only" folders
- Change approval: edits, moves and deletions by members wait for an approver before they apply
- Offboarding report that lists every entry a removed member could see, with "rotate" or "checked" follow-up

**Account security**
- The master password never leaves the device; the server only sees a derived authentication hash
- TOTP two-factor authentication with one-time backup codes, optionally required for a whole team
- Recovery key that resets a forgotten master password without losing data
- Server-side sessions with a device list and "sign out everywhere"
- Quick unlock on trusted devices with a PIN, a TOTP code or one click
- Password health report: weak, reused and old passwords, plus breach checks through Have I Been Pwned using k-anonymity

**Operations**
- Full audit log with filters by member, action and period
- Real-time updates over server-sent events
- Schema migrations on start, compatible with existing databases
- Hourly cleanup of expired trash and sessions
- Website icons fetched and cached by the server, with protection against server-side request forgery

## Security model

| Step | Where it happens | What the server receives |
|---|---|---|
| Master password → Argon2id (64 MiB, 3 passes) → HKDF | Client | Nothing |
| HKDF → `authHash` | Client | `authHash`, stored as scrypt |
| HKDF → `encKey` → encrypts the random 256-bit user key | Client | Encrypted user key |
| ECDH P-256 + ML-KEM-768 hybrid key pair, private key encrypted with the user key | Client | Public key and encrypted private key |
| Random key per team and per folder, sealed to each member's public key | Client | Sealed keys |
| Every entry: AES-256-GCM with additional data bound to its ID | Client | Ciphertext only |

**The server can see** email addresses, team names, membership and permissions, timestamps, IP addresses in the audit log, and the size of encrypted blobs.

**The server cannot see** master passwords, entry names, fields, notes, folder and group names, tags, exported files or recovery keys.

**Further protections**
- Login, registration and recovery are rate limited per address; three failed quick-unlock attempts revoke the device.
- TOTP codes cannot be replayed and backup codes are single use.
- Tokens are bound to server-side sessions and can be revoked at any time.
- Strict Content Security Policy, `X-Frame-Options: DENY` and `no-store` caching for API responses.
- The icon fetcher resolves names itself and refuses private, loopback and link-local addresses, including through redirects.

A full database leak exposes no vault contents. The client-side cryptography lives in the web client repository.

**Known limits**
- Quick unlock (PIN, TOTP, passkey or one click) keeps the user key on the device, encrypted with a per-device secret that the server stores and returns after the check. Someone who holds both a database copy and that device's browser profile can open the vault without the master password. Removing the device in settings, or changing the master password, deletes the secret on the server.
- Public keys of other members come from the server. A compromised server could hand out its own key when a folder is shared; members can compare key fingerprints in settings to rule this out.

## Architecture

```
            HTTP request
                 │
   ┌─────────────▼──────────────┐
   │ middleware                 │  client IP · panic recovery · logging
   │                            │  security headers · CORS
   ├────────────────────────────┤
   │ router (httpx)             │  per-route rate limit · body limit · session auth
   ├────────────────────────────┤
   │ handlers (api)             │  input validation · response shaping
   ├────────────────────────────┤
   │ access guard               │  membership · permissions · audit log
   ├──────────────┬─────────────┤
   │ permissions  │ sessions    │  pure permission model · server-side sessions
   ├──────────────┴─────────────┤
   │ database (pgx)             │  PostgreSQL, embedded schema
   └────────────────────────────┘
```

Every request that touches data goes through the access guard, which checks membership, two-factor requirements and resource permissions, and writes the audit log. The permission model is a set of pure functions with no I/O, which keeps it easy to test. See [docs/architecture.md](docs/architecture.md) for the full description.

## Running locally

### Requirements

- Go 1.26 or newer
- PostgreSQL 15 or newer
- Optionally, the built web client, if you want the server to serve the UI

### Start

```bash
git clone https://github.com/passtuck/backend-go.git
cd backend-go

export DATABASE_URL=postgres://passtuck:a-strong-password@localhost:5432/passtuck
make run
```

The schema is created on the first start. The server listens on `http://localhost:8080`, and `GET /api/health` returns `{"ok":true}` when it is ready.

### Docker

```bash
make docker
docker run --rm -p 8080:8080 -e DATABASE_URL=postgres://... passtuck/server:dev
```

The image is built on `distroless/static`, runs as a non-root user and has a built-in health check (`passtuck healthcheck`).

### Commands

| Command | What it does |
|---|---|
| `make run` | Start the server |
| `make build` | Build `bin/passtuck` |
| `make test` | Run unit tests with the race detector |
| `make vet` | Run `go vet` |
| `make check` | Formatting, vet and tests, as in CI |
| `make docker` | Build the Docker image |
| `passtuck version` | Print the version |
| `passtuck healthcheck` | Exit with 0 if the local server is healthy |

## Configuration

All settings come from environment variables.

| Variable | Default | Description |
|---|---|---|
| `DATABASE_URL` | `postgres://passtuck:passtuck@localhost:5432/passtuck` | PostgreSQL connection string. The default is for local development only. |
| `TOTP_ENCRYPTION_KEY` | — | 32 random bytes in base64 (`openssl rand -base64 32`). Encrypts 2FA secrets in the database; existing secrets are encrypted on start. Keep it outside the database and never change it without migrating, or users with 2FA cannot sign in. |
| `PORT` | `8080` | HTTP port. |
| `HOST` | `0.0.0.0` | Interface to bind to. |
| `APP_NAME` | `Passtuck` | Product name shown in authenticator apps. |
| `WEB_DIST` | `../frontend/dist` next to the binary | Folder with the built web client. If it is missing, only the API is served. |
| `ALLOWED_ORIGINS` | `app://passtuck` | Comma-separated origins allowed for CORS, used by the desktop app. Add the admin panel origin here. |
| `ROOT_OWNER` | — | Comma-separated emails of admin panel owners. Owners sign in to Root with their app account and grant access to others by email in Root → «Доступ». |
| `GUMROAD_PING_SECRET` | — | Secret (32+ characters) in the Gumroad Ping URL `/api/billing/gumroad/<secret>`. Each sale or renewal grants Pro or Agency to the team owned by the buyer's email for the paid period plus 3 days; a refund or dispute takes that period back. Without it the endpoint is off. |
| `GUMROAD_PRODUCT` | `qgexra` | Gumroad product permalink whose sales are accepted. |
| `GUMROAD_ACCEPT_TEST` | `false` | `true` lets Gumroad test purchases (the seller buying their own product) grant plans. For local testing only. |
| `TRUST_PROXY` | `false` | Take the client address from `X-Forwarded-For`. Enable only behind a trusted reverse proxy. |
| `TOKEN_TTL` | `8h` | Lifetime of a session token, for example `30m`, `8h` or `7d`. |
| `SECRET_KEY` | `on` | Set to `off` to stop offering the secret key. Accounts that already use it keep working. |
| `ICON_FALLBACK` | `on` | Set to `off` to stop using public icon services when a site has no icon. |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error`. Logs are JSON. |

Server secrets, such as the token signing key, are generated on the first start and stored in the database.

## Project structure

```
cmd/passtuck/          Entry point, background jobs, graceful shutdown
internal/
├── config/            Environment configuration
├── database/          Connection pool, transactions, embedded schema
├── httpx/             Router, middleware, rate limiter, validation, JSON
├── security/          scrypt, JWT, TOTP, random tokens
├── permissions/       Team and resource permission model
├── access/            Access guard and audit log
├── sessions/          Server-side sessions
├── events/            Real-time event hub
├── icons/             Website icon fetcher with SSRF protection
├── breach/            Have I Been Pwned range proxy with cache
└── api/               HTTP handlers grouped by domain
docs/                  Architecture, API reference, logo
```

## API

All endpoints live under `/api`, accept and return JSON, and require `Authorization: Bearer <token>` unless they are marked public. Errors use the shape `{"error":"code"}` with an HTTP status code.

The full reference with every endpoint, its permissions and rate limits is in [docs/api.md](docs/api.md).

## Testing

```bash
make test
```

Unit tests cover the permission model, cryptographic helpers (including compatibility with hashes produced by the earlier Node.js server and RFC 4226 test vectors), validation, rate limiting, routing and the SSRF filter.

End-to-end tests that exercise the whole API together with client-side encryption live in the web client repository and run against a running server:

```bash
E2E_URL=http://localhost:8080 npm run test:e2e
```

## Footprint

Measured on the same machine against the earlier Node.js implementation of the same API:

| | Go server | Node.js server |
|---|---|---|
| Docker image | 24.5 MB | 288 MB |
| Memory at idle | 4.5 MB | 45 MB |
| Binary | 12 MB, static | Node.js runtime and dependencies |

Memory grows temporarily during sign-ins, because every scrypt verification uses 16 MB, and is returned to the system afterwards.

## Security

Please do not report vulnerabilities in public issues. See [SECURITY.md](docs/SECURITY.md) for how to report them privately.

## Contributing

Bug reports, ideas and pull requests are welcome. See [CONTRIBUTING.md](docs/CONTRIBUTING.md).

## Code of conduct

Everyone taking part in issues and discussions is expected to follow the [Code of Conduct](docs/CODE_OF_CONDUCT.md).

## License

Copyright © 2026 Passtuck.

Passtuck is licensed under the [GNU Affero General Public License v3.0](LICENSE). You may use, study, change and share it, including running it as a service. If you run a modified version for other people over a network, you must offer them its source code under the same license.

"Passtuck" and the Passtuck logo are trademarks of the project and are not covered by the code license. A public fork or hosted service needs its own name.
