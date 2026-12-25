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

The longer built-in word list, `crates/domainatlas-discover/src/more_words.txt`, comes from
[SecLists](https://github.com/danielmiessler/SecLists) (`subdomains-top1million-20000.txt`), with
words removed that the short list already has. Its licence:

```text
MIT License

Copyright (c) 2018 Daniel Miessler

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

DomainAtlas ships no data from the services it asks. It contacts them while it runs, each under its
own terms. [docs/SOURCES.md](docs/SOURCES.md) lists them.

Third-party names and trademarks remain the property of their respective owners.
