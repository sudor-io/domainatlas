# Changelog

All notable changes to DomainAtlas are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, anything may change.

## [Unreleased]

### Added

- Two more public sources without API keys: `crtname` and `scanmalware`.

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
