# Architecture

| Crate | Task |
|---|---|
| `domainatlas-dns` | DNS client, resolver pool, wildcard detection |
| `domainatlas-discover` | Sources, guesses, networks, registration, certificates, and the scan itself |
| `domainatlas-store` | History in SQLite |
| `domainatlas-cli` | Commands and reports |

## A scan

1. **Start.** Resolvers are tested. Silent, wrong or unreliable ones are left out.
2. **First names.** The word list, DNS records (MX, NS, TXT, SOA, DMARC, SRV) and names from earlier
   scans are checked. All public sources start in the background.
3. **Sources.** Names are checked as sources answer. Slow sources do not hold up the rest.
4. **DNSSEC listing.** Some signed zones name the next existing name in every "not found" reply. The
   names of such a zone are read one after another. Most zones hide them, and one question shows that.
5. **Guesses.** New names are built from the ones known so far, in three rounds. There are more while
   guesses keep finding hosts, and the wait for slow sources is used for less likely guesses.
6. **Certificates**, when asked for. Names inside them are checked too.
7. **Retry.** Names without a DNS reply get one more try.
8. **Details.** Networks and registration are looked up, and the result is saved.

## Guesses

Names that no longer exist also show how a target names things, so the rules learn from them too.

| Rule | Example |
|---|---|
| `front` | `i.shop` and `shop` exist, as do `i.pay` and `pay`: try `i.` before every host, and always `www.` |
| `trim` | `api-dev` gives `api` and `dev` |
| `swap` | `api-dev` gives `api-stg`; `use1` gives `euw1` |
| `number` | `db01` gives `db02` |
| `cross` | `lon-sw1`, `lon-sw2` and `par-sw1` give `par-sw2` |
| `words` | A longer word list, directly under the domain |
| `zone` | Names used in one zone are tried in its sibling zones |
| `combine` | `origin-shop` and `pay-stg` give `origin-pay-stg` |

A rule that makes 10,000 guesses in a row without a find is stopped.

## Checking a name

1. **First pass.** Names that do not exist are removed quickly.
2. **Trusted pass.** The rest are confirmed for IPv4 and IPv6 by trusted resolvers.
3. **Wildcard check.** Random names beside the candidate show what a wildcard would answer. A
   candidate with the same answer is not confirmed.

Resolvers that lose questions get a smaller share, and the others get more. When all of them lose
questions, the network is overloaded and the whole scan slows down.

## Rules in the code

- A failed lookup is never shown as "not found", and never marks a host as gone.
- A source that failed or was cut short is always reported.
- Everything from outside is hostile: sizes are limited, and control characters are escaped before
  printing.
- The target's own servers are contacted only with `--certificates`, and never at a private address.
- No source may need a key or an account.

## Known gaps

- A wildcard that covers only some names, such as `api-*`, is not detected.
- With `--resolvers`, a bad resolver can hide a real name by saying it does not exist.
