# Contributing to DomainAtlas

Thank you for your interest in improving DomainAtlas. Contributions of bug reports,
documentation improvements, and focused code changes are welcome.

## Reporting issues

- Search existing GitHub issues before opening a new one.
- Use GitHub Issues for reproducible bugs and feature proposals.
- Do not include credentials, personal data, or private target details in issues, logs,
  screenshots, or attachments.
- Report security vulnerabilities in DomainAtlas itself privately through the process
  in [`SECURITY.md`](SECURITY.md).

## Development setup

You need Rust 1.88 or newer and a C compiler.

```sh
cargo build --release
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The GitHub Actions workflow runs these checks on pushes and pull requests. The tests use servers
on localhost and send no traffic to the internet.

## Adding a source

Sources are in `crates/domainatlas-discover/src/sources.rs`. A new source must:

- work without an API key or an account,
- be allowed by the service's terms and `robots.txt`,
- report failures and cut-off results,
- be listed in [docs/SOURCES.md](docs/SOURCES.md).

## Coding rules

- A failed lookup is *failed*. It must never count as "not found".
- Treat every reply as hostile: limit sizes and never trust lengths.
- Contact the target's own servers only when the user asked for it.
- Add tests for changed behaviour, and update the docs and `CHANGELOG.md`.
- When you change guessing, show what it finds and what it costs in extra questions.

## Pull requests

- Keep pull requests focused and describe the motivation, behavior changes,
  tests run, and any known limitations.
- Confirm that no unrelated generated files, databases, credentials, or local
  build artifacts are included.
- By submitting a contribution, you agree that it is your original work or is
  compatible with the repository's MIT license and that you have the right to
  submit it under that license.

## Code of conduct

Participation in this project is governed by
[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).
