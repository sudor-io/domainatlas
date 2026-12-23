<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.png">
    <img src="assets/logo-light.png" alt="DomainAtlas" width="560">
  </picture>
</p>

<p align="center">Open-source subdomain discovery without API keys, written in Rust.</p>

<p align="center">
  <a href="https://github.com/sudor-io/domainatlas/actions/workflows/ci.yml"><img src="https://github.com/sudor-io/domainatlas/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <img src="https://img.shields.io/badge/Rust-1.88%2B-orange?logo=rust" alt="Rust 1.88 or newer">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT licence"></a>
  <img src="https://img.shields.io/badge/status-early%20version-informational" alt="Early version">
</p>

DomainAtlas finds the subdomains of a domain and checks each one in DNS. It shows who hosts
them, reads registration dates and certificates, remembers every scan, and reports what
changed. It needs no API keys and no accounts.

It does not scan ports or look for vulnerabilities. Use
[PortHound](https://github.com/sudor-io/porthound) for network services and
[Vane](https://github.com/sudor-io/vane) for web applications.

> **Use it only on domains you own or have permission to test.**

## Install

**Ready-made program**, for 64-bit Linux (x86_64) with glibc 2.35 or newer, such as Ubuntu 22.04 or
Debian 12:

```bash
curl -LO https://github.com/sudor-io/domainatlas/releases/download/v0.1.0/domainatlas-v0.1.0-x86_64-unknown-linux-gnu.tar.gz
```

```bash
curl -LO https://github.com/sudor-io/domainatlas/releases/download/v0.1.0/SHA256SUMS && sha256sum -c SHA256SUMS
```

```bash
tar xzf domainatlas-v0.1.0-x86_64-unknown-linux-gnu.tar.gz && sudo install domainatlas-v0.1.0-x86_64-unknown-linux-gnu/domainatlas /usr/local/bin/
```

**From source.** You need Rust 1.88 or newer and a C compiler:

```bash
git clone https://github.com/sudor-io/domainatlas.git && cd domainatlas && cargo install --path crates/domainatlas-cli --locked
```

## Use

Find subdomains:

```bash
domainatlas discover example.com
```

Make a web page from the saved results:

```bash
domainatlas report example.com --format html --output report.html
```

See what changed between scans:

```bash
domainatlas changes example.com
```

Sample report for `iana.org`, shortened to four of its 59 hosts:

```text
data.iana.org         active  104.18.24.232, 104.18.25.232, ...  Cloudflare (CDN)
datatracker.iana.org  active  192.0.32.13, 2620:0:2d0:200::13    ICANN
rdap-qa.iana.org      active  10.47.230.105                      private address    testing
whois.iana.org        active  192.0.47.59, 2620:0:2830:200::59   ICANN
```

**Scan the same domain again to find more.** Some sources send a different sample each time,
and names from earlier scans improve the guesses.

## What it does

| Area | Details |
|---|---|
| Finding names | 13 public sources, DNS records, a word list, and guesses learned from the target's own naming |
| Checking names | Every name is checked in DNS, with wildcard detection |
| Hosting | Network, provider, country, and whether it is a CDN |
| Registration | Registrar, and registration and expiry dates |
| Certificates | Issuer, expiry date and extra names (optional, `--certificates`) |
| History | First and last seen, and new, gone, returned or moved hosts |
| Approved assets | Compares the results with your own CSV list and marks the rest as unapproved |
| Reports | Text, JSON, CSV and HTML |

## Useful options

| Option | Meaning |
|---|---|
| `--json` | One JSON object per line, for other tools |
| `--self-only` | Ask no outside service about the target, only DNS |
| `--certificates` | Read TLS certificates. **This connects to the target's own servers** |
| `--skip wayback,crtsh` | Leave out some sources |
| `--words FILE` | Use your own word list |
| `--guesses 50000` | Fewer guesses, for a quicker scan |
| `--rate 500` | Fewer DNS questions per second (default 1500) |
| `--no-save` | Do not save results, and ignore earlier scans |

[docs/USAGE.md](docs/USAGE.md) explains every command, the output, and the approved-asset list.

## How much it finds

`hyatt.com`, a public bug bounty target, compared with the public host list from
[ProjectDiscovery Chaos](https://chaos.projectdiscovery.io), 2026-12-23:

| | |
|---|---|
| Listed live hosts found | 2,513 of 2,870 (88%) |
| Live hosts that are not in the list | 522 |
| Time | 2.9 minutes |

Coverage was lower on another domain, at 68%. [docs/BENCHMARK.md](docs/BENCHMARK.md) has both
results, the method and its weak points.

## Limits

DomainAtlas is new. Know these before you rely on it:

- **No tool finds everything.** Sources that need API keys know hosts that DomainAtlas misses.
- Public sources often fail or limit requests. DomainAtlas says which ones failed.
- Coverage was measured on two domains only.
- Certificate reading was tested only against a local server.
- A real host that looks exactly like the wildcard answer is not confirmed.
- Provider names come from the network number, so a reseller shows as its upstream provider.
- Only Linux was tested.

## Privacy

The public sources and DNS resolvers see the domain you search for. With
`--self-only`, only DNS resolvers do. [docs/SOURCES.md](docs/SOURCES.md) lists every service that is
contacted.

## Documentation

| Document | Contents |
|---|---|
| [Usage](docs/USAGE.md) | Commands, options, output and history |
| [Sources](docs/SOURCES.md) | Every outside service, and what it is told |
| [Architecture](docs/ARCHITECTURE.md) | How a scan works, and the rules in the code |
| [Benchmark](docs/BENCHMARK.md) | Coverage and speed, and how they were measured |
| [Changelog](CHANGELOG.md) | What changed |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems in DomainAtlas itself
privately, as described in [SECURITY.md](SECURITY.md).

## Licence

[MIT](LICENSE). Data sources and libraries: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
