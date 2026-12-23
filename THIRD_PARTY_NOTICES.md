# Third-party notices

## Libraries

DomainAtlas uses Rust libraries under permissive licences, mostly MIT and Apache-2.0. Some parts use
ISC, BSD-3-Clause, Zlib, Unicode-3.0 or CDLA-Permissive-2.0. SQLite, which is built in, is in the
public domain. `Cargo.lock` lists the exact versions. To see each licence:

```sh
cargo install cargo-license && cargo license
```

Release downloads contain the full licence texts in `THIRD_PARTY_LICENSES.txt`.

## Data

DomainAtlas ships no data from the services it asks. It contacts them while it runs, each under its
own terms. [docs/SOURCES.md](docs/SOURCES.md) lists them.

Third-party names and trademarks remain the property of their respective owners.
