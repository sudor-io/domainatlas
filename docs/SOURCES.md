# Outside services

DomainAtlas uses no API keys. This is every outside service it contacts, and what each one learns.

## Public sources

They are asked for names under the target domain, so they learn which domain you search for. Leave
some out with `--skip`, or all of them with `--self-only`.

| Name for `--skip` | Service | Kind of data |
|---|---|---|
| `crtsh` | crt.sh | Certificate logs |
| `certspotter` | api.certspotter.com | Certificate logs |
| `crtname` | crt.name | Certificate logs and collected names |
| `maltiverse` | api.maltiverse.com | Threat intelligence |
| `myssl` | myssl.com | Certificates |
| `rapiddns` | rapiddns.io | DNS data |
| `hackertarget` | api.hackertarget.com | DNS data |
| `anubis` | anubisdb.com | Collected names |
| `subdomaincenter` | api.subdomain.center | Collected names |
| `sitedossier` | www.sitedossier.com (no HTTPS) | Collected names |
| `thc` | ip.thc.org | Collected names |
| `hudsonrock` | cavalier.hudsonrock.com | URLs seen by the service |
| `urlscan` | urlscan.io | Scanned pages |
| `commoncrawl` | index.commoncrawl.org | Crawled pages |
| `wayback` | web.archive.org | Archived pages |

These services are run by others, have limits, and can change or stop at any time. crt.sh, the
Wayback Machine and Common Crawl are often busy. Cert Spotter and HackerTarget allow only a few
searches without an account, crt.name allows 100 a day from one
address, and Maltiverse 20 requests a day. DomainAtlas shows `ok`,
`partial` or `FAILED` for each source, and never shows a failed source as "nothing found".

Each service has its own terms. Check them before you use the results commercially.

## Other lookups

| Service | Used for | What it learns | With `--self-only` |
|---|---|---|---|
| Cloudflare, Google and OpenDNS | Checking names | Every name that is checked | Still used. `--trusted` replaces them |
| Team Cymru, through DNS | Network and provider | Address blocks of the hosts found | Not used |
| rdap.org, and the registry it points to | Registration dates | The domain | Not used |
| The target's own servers, port 443 | Certificates | Your IP address and the hostname | Only with `--certificates` |

The target's own name servers receive the DNS questions from the resolvers, not from you. They can
notice many questions for names that do not exist.

DomainAtlas identifies itself to web services as `DomainAtlas/<version>` and sends no other details
about you.
