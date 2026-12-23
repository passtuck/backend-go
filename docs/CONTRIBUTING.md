# Contributing to Passtuck

<b>English</b> · <a href="CONTRIBUTING.uk.md">Українська</a>

Thank you for helping. Bug reports, ideas and pull requests are all welcome.

## Before you start

- **Security issues** go through a private report, never a public issue. See [SECURITY.md](SECURITY.md).
- **Bugs**: open an issue with steps to reproduce, what you expected and what happened. Never paste real passwords or vault data.
- **Bigger changes**: open an issue first and describe the idea, so we can agree on it before you spend time on code.

## Pull requests

1. Fork the repository and create a branch from `main`.
2. Keep the change focused on one thing and follow the style of the surrounding code.
3. Add or update a test when you change logic.
4. Run the checks locally:

   ```bash
   make check
   ```

5. Open the pull request and explain what it changes and why.

Changes to encryption, authentication or access control get an extra careful review, so expect questions there.

## License of contributions

Passtuck is licensed under the [GNU AGPL-3.0](../LICENSE). By opening a pull request you agree that your contribution is released under the same license.

Everyone taking part is expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
