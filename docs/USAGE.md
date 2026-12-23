# Usage

Results go to standard output. Progress and problems go to standard error, so output can be
piped safely. The exit code is 0 on success and not 0 when the command failed.

## discover

```bash
domainatlas discover example.com
```

Finds subdomains, checks them and saves the result. Each line has the hostname, addresses, aliases
(CNAME), status, hosting provider, and what found it, separated by tabs.

| Status | Meaning |
|---|---|
| `confirmed` | The name exists, and no wildcard explains the answer |
| `likely` | A wildcard hides the proof, but a public source or DNS record names the host |
| `wildcard` | The answer looks the same as for a random name. It may still be real |
| `unverified` | It answered, but part of the check failed |
| `not_found` | It does not exist, or it is as empty as a random name |
| `failed` | No usable DNS reply. The name may still exist |

Without `--all`, only confirmed and likely hosts are printed. A confirmed host can have no address,
for example when it only has names below it.

| Option | Meaning |
|---|---|
| `--json` | One JSON object per line |
| `--all` | Also print names that could not be confirmed |
| `--self-only` | Ask no outside service about the target. Uses DNS only |
| `--skip NAMES` | Sources to leave out, separated by commas |
| `--source-timeout N` | Longest time for each source, in seconds (default 90) |
| `--words FILE` | Word list to use instead of the built-in one |
| `--rounds N`, `--guesses N` | Rounds of guessing (default 3), and most guesses in total (default 150,000) |
| `--certificates` | Read TLS certificates. This connects to port 443 of the hosts found |
| `--resolvers FILE` | Extra DNS resolvers for the first pass. Trusted resolvers confirm the results |
| `--trusted FILE` | Your own trusted resolvers, one IP or IP:port per line |
| `--rate N` | DNS questions per second (default 1500). It slows down by itself when replies go missing |
| `--concurrency N`, `--timeout N` | Names checked at once (default 1000), and seconds to wait for a reply (default 2) |
| `--no-save` | Do not save the results, and ignore earlier scans |
| `--db FILE` | Another database file |

If your network has trouble during a scan, lower `--rate` first.

## report

```bash
domainatlas report example.com --format csv --output hosts.csv
```

Shows the saved results as `text`, `json`, `csv` or `html`. The report also has the environment
(production, staging and so on), which is guessed from the name.

### Approved assets

A scan cannot know who owns a host. List your approved assets in a CSV file with a `hostname` column
and any other columns you like. `*.shop.example.com` covers everything below that name.

```csv
hostname,owner,department
www.example.com,Ana,Web
*.shop.example.com,Bo,Sales
```

```bash
domainatlas report example.com --inventory assets.csv --format html --output report.html
```

Live hosts missing from the file are marked `unapproved`. Approved hosts that were never found are
listed too.

## changes

```bash
domainatlas changes example.com --json
```

| Change | Meaning |
|---|---|
| `new` | Not seen before by DomainAtlas. The host itself may be old |
| `gone` | It stopped resolving |
| `returned` | It resolves again |
| `alias` | Its alias moved to another service |
| `network` | It moved to another provider |

## resolve

Checks your own list. Use `--words` for words to put in front of the domain, or `--names` for full
hostnames. `-` reads standard input.

```bash
domainatlas resolve example.com --names hosts.txt --all
```

## records

Shows the DNS records of one name.

```bash
domainatlas records example.com
```

## History

Results are saved in `~/.local/share/domainatlas/atlas.db`, an SQLite file. A host that stops
resolving is `gone`, after 30 days `retired`, and after 180 days `archived`. A failed lookup never
marks a host as gone.
