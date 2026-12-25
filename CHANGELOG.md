# Changelog

All notable changes to DomainAtlas are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, anything may change.

## [Unreleased]

### Added

- `crtname` and `maltiverse`, two more public sources without an API key.
- Listing of all names in DNSSEC signed zones that show them.
- `--quick` for a shorter scan, often about a minute, and `--timing` to see where the time goes.
- A longer built-in word list, tried along with the guesses.
- A guessing rule that fills gaps in a grid of names, such as every device at every site.

### Changed

- Names from public sources are checked as they arrive, and the wait for slow sources is used for
  more guesses.
- Guessing goes on while it finds hosts, and rules that find nothing get less time.
- OpenDNS replaces Quad9 as a default resolver, because Quad9 dropped many questions.
- Each public resolver gets a limited number of questions. One that stops answering rests for a while
  and no longer slows down the whole scan.

### Fixed

- Hosts were confirmed by mistake in zones where only some resolvers answer for every name.

## [0.1.0] - 2026-12-23

First public version.

### Added

- Subdomain discovery from 13 public sources, DNS records, a word list and learned guesses, without
  API keys.
- DNS checks with wildcard detection, and a pace that adapts to the network.
- Hosting network and provider, registration dates, and optional certificate details.
- Saved history with new, gone, returned and moved hosts.
- Comparison with a CSV list of approved assets.
- Text, JSON, CSV and HTML reports.

[Unreleased]: https://github.com/sudor-io/domainatlas/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/sudor-io/domainatlas/releases/tag/v0.1.0
