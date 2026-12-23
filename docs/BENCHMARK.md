# Benchmark

Measured on 2026-12-23 from a home connection, with DNS and public sources only. Each scan started
with an empty database unless noted. Only DNS was used; no target server was contacted.

## hyatt.com

The comparison list is the public one from [ProjectDiscovery Chaos](https://chaos.projectdiscovery.io).
It had 3,609 names, of which 2,870 were live and not explained by a wildcard.

| | Listed live hosts found | Hosts not in the list | Time |
|---|---|---|---|
| Without the `front` rule | 2,404 (84%) | 176 | 2.3 min |
| With the `front` rule | 2,513 (88%) | 522 | 2.9 min |

The first line is the fair measure of a domain that DomainAtlas was not tuned on. The `front` rule was
added after looking at what that scan had missed. All 643 hosts that only the second scan found also
resolved through a separate resolver.

## tesla.com

The comparison list has 880 live hosts. It was collected in November 2026 with sources that need API
keys, so it is a harder test. These scans were made before the `front` rule was added.

| | Listed live hosts found | Time |
|---|---|---|
| First scan | 597 (68%) | 2.7 min |
| Second scan, using saved names | 632 (72%) | 1.9 min |

The other guessing rules were tuned while looking at hosts missed here, so this result may be
flattering. All 649 hosts with an address from the second scan resolved through a separate resolver.

## Weak points

- Two domains are not enough to predict the result for yours.
- Public lists are probably built partly from the same sources that DomainAtlas uses, which raises
  the score.
- No list is complete, so these are not percentages of all hosts that exist.
- Results change from scan to scan, because sources fail or send different samples.
- No other tool was run side by side.

## Measure it yourself

Check which listed names are live, then compare them with a scan:

```bash
domainatlas resolve example.com --names list.txt | cut -f1 | sort > live.txt
```

```bash
domainatlas discover example.com --no-save | cut -f1 | sort > found.txt
```

```bash
comm -12 live.txt found.txt | wc -l
```
