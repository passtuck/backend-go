# Security Policy

<b>English</b> · <a href="SECURITY.uk.md">Українська</a>

Passtuck stores secrets for teams, so we take every report seriously and appreciate the time you spend on it.

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | Yes |
| Older | No |

Security fixes are released for the latest minor version. Please upgrade before reporting an issue that may already be fixed.

## Reporting a vulnerability

**Do not open a public issue, pull request or discussion for a security problem.**

Report it privately through GitHub: [open a private vulnerability report](https://github.com/passtuck/backend-go/security/advisories/new). Only the maintainers can see the report.

Please include:
- the affected version or commit
- a description of the issue and its impact
- steps to reproduce, a proof of concept or the affected endpoint
- any suggested fix, if you have one

Please do not include real user data or real secrets in the report.

## What to expect

| Step | Target time |
|---|---|
| Acknowledgement of your report | 3 business days |
| Initial assessment and severity | 7 business days |
| Fix for critical and high severity issues | 30 days |
| Fix for medium and low severity issues | Next planned release |

We will keep you updated while we work on the fix, agree on a disclosure date with you, and credit you in the release notes unless you prefer to stay anonymous.

## Scope

In scope:
- this server, its HTTP API and its Docker image
- authentication, sessions, two-factor authentication, recovery and quick unlock
- access control between teams, groups, folders, roles and members
- the audit log, change approvals and offboarding
- server-side request forgery, injection, denial of service with a small number of requests

Out of scope:
- vulnerabilities that require a compromised user device or a malicious browser extension
- missing security headers that have no demonstrated impact
- rate limits that can only be bypassed with a large botnet
- reports produced only by automated scanners without a working proof of concept
- social engineering of maintainers or users
- issues in third-party dependencies that are already publicly known and tracked upstream

## Safe harbor

We will not take legal action against research that:
- is done in good faith and only against your own installation or test accounts
- does not access, modify or delete data that is not yours
- does not degrade the service for other users
- is reported to us privately and not disclosed before a fix is available

## Hardening checklist for self-hosting

- Set a long random `POSTGRES_PASSWORD` and never use the development default.
- Serve the application only over HTTPS behind a reverse proxy and set `TRUST_PROXY=true`.
- Keep the database and its backups on encrypted storage with restricted access.
- Require two-factor authentication for every team that stores production credentials.
- Keep the server, PostgreSQL and the base image up to date.
