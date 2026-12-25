//! Guesses new names from the ones already found.
//!
//! Organisations name hosts in patterns: `api-dev` next to `api-stg`, `db1`
//! next to `db2`, the same services in every region. The rules here copy those
//! patterns, and the DNS engine throws away the wrong guesses.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const ENVIRONMENTS: &[&str] = &[
    "dev",
    "stg",
    "stage",
    "staging",
    "prod",
    "prd",
    "production",
    "test",
    "tst",
    "qa",
    "uat",
    "preprod",
    "pre",
    "sandbox",
    "beta",
    "demo",
    "int",
    "internal",
    "eng",
    "perf",
    "canary",
];
const REGIONS: &[&str] = &[
    "use1", "use2", "usw1", "usw2", "euw1", "euw2", "euw3", "euc1", "eun1", "aps1", "apse1",
    "apse2", "apne1", "apne2", "cac1", "sae1", "cnn1", "cnnw1",
];
const LONG_REGIONS: &[&str] = &[
    "us-east-1",
    "us-east-2",
    "us-west-1",
    "us-west-2",
    "eu-west-1",
    "eu-west-2",
    "eu-west-3",
    "eu-central-1",
    "eu-north-1",
    "ap-south-1",
    "ap-southeast-1",
    "ap-southeast-2",
    "ap-northeast-1",
    "ap-northeast-2",
    "ca-central-1",
    "sa-east-1",
    "cn-north-1",
];
const AREAS: &[&str] = &[
    "us", "eu", "uk", "ap", "apac", "emea", "na", "cn", "asia", "de", "jp",
];
const FAMILIES: &[&[&str]] = &[ENVIRONMENTS, REGIONS, LONG_REGIONS, AREAS];

/// Tried even when the target shows no example of them.
const STARTS: &[&str] = &[
    "origin",
    "api",
    "apigateway",
    "dev",
    "stg",
    "staging",
    "test",
    "uat",
    "prod",
];
const ENDS: &[&str] = &[
    "dev", "stg", "staging", "test", "qa", "uat", "prod", "internal", "api", "admin", "origin",
    "eng", "v2",
];

/// An affix must appear on this many names before it is copied to others.
const LEARN_AT: usize = 2;
const MAX_LEARNED: usize = 60;
/// Most labels to try in front of every live host.
const MAX_IN_FRONT: usize = 10;
/// Numbers are not guessed further in a series with this many live hosts, such as
/// `gw1`, `gw2` and so on. Some targets have thousands, often names for the same
/// few servers, and following them all would take most of the time.
const LONG_SERIES: usize = 500;
/// Most name comparisons for the grid rule, so that it stays fast.
const CROSS_WORK: usize = 5_000_000;
/// Longest list one rule may return.
const RULE_LIMIT: usize = 250_000;

/// What is known so far. All names are full hostnames under `domain`.
#[derive(Debug)]
pub struct Known<'a> {
    pub domain: &'a str,
    pub live: &'a BTreeSet<String>,
    /// Names that public sources mention but that no longer exist. They still
    /// show how the target names things.
    pub dead: &'a BTreeSet<String>,
    /// Zones where guessing is worthwhile.
    pub zones: &'a [String],
    /// Words to try in each zone, best first.
    pub words: &'a [String],
    /// Less likely words to try directly under the domain, best first.
    pub more_words: &'a [String],
}

/// New names from one naming pattern, most promising first.
#[derive(Debug)]
pub struct Rule {
    pub name: &'static str,
    pub names: Vec<String>,
}

/// Replaces each member of the family that appears as a whole word.
fn swap(prefix: &str, family: &[&str], out: &mut Vec<String>) {
    for member in family {
        for (at, _) in prefix.match_indices(member) {
            let end = at + member.len();
            let free = |b: Option<&u8>| b.is_none_or(|b| !b.is_ascii_alphanumeric());
            let bytes = prefix.as_bytes();
            if !free(at.checked_sub(1).and_then(|i| bytes.get(i))) || !free(bytes.get(end)) {
                continue;
            }
            for other in family.iter().filter(|other| *other != member) {
                out.push(format!("{}{other}{}", &prefix[..at], &prefix[end..]));
            }
        }
    }
}

/// Changes each number to its neighbours, keeping leading zeros.
fn renumber(prefix: &str, out: &mut Vec<String>) {
    let bytes = prefix.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        let start = at;
        while at < bytes.len() && bytes[at].is_ascii_digit() {
            at += 1;
        }
        if at == start {
            at += 1;
            continue;
        }
        let digits = &prefix[start..at];
        let Some(value) = (digits.len() <= 4)
            .then(|| digits.parse::<i32>().ok())
            .flatten()
        else {
            continue;
        };
        for step in [1, -1, 2, -2, 3] {
            if value + step >= 0 {
                let number = format!("{:0width$}", value + step, width = digits.len());
                out.push(format!("{}{number}{}", &prefix[..start], &prefix[at..]));
            }
        }
    }
}

/// The name with every number replaced, so members of a series look the same.
fn series(prefix: &str) -> String {
    let mut out = String::with_capacity(prefix.len());
    for c in prefix.chars() {
        if !c.is_ascii_digit() {
            out.push(c);
        } else if !out.ends_with('#') {
            out.push('#');
        }
    }
    out
}

fn most_common(counts: HashMap<&str, usize>, at_least: usize, limit: usize) -> Vec<&str> {
    let mut list: Vec<_> = counts.into_iter().filter(|(_, n)| *n >= at_least).collect();
    list.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    list.into_iter().take(limit).map(|(text, _)| text).collect()
}

fn split(prefix: &str) -> (&str, &str) {
    prefix.split_at(prefix.find('.').unwrap_or(prefix.len()))
}

/// Splits labels into start + stem + end and recombines them. If `origin-shop` and `pay-stg` exist, then
/// `origin-shop-stg` and `origin-pay-stg` are good guesses.
///
/// `origin` counts as a start when both `origin-shop` and `shop` exist. Without
/// that proof, half of a service's own name would pass as a pattern.
fn recombine(prefixes: &[&str], open: &HashSet<&str>) -> Vec<String> {
    let labels: HashSet<&str> = prefixes.iter().map(|prefix| split(prefix).0).collect();
    let mut starts: HashMap<&str, usize> = HashMap::new();
    let mut ends: HashMap<&str, usize> = HashMap::new();
    for label in &labels {
        for (at, _) in label.match_indices('-') {
            let (left, right) = (&label[..at], &label[at + 1..]);
            if labels.contains(right) {
                *starts.entry(left).or_default() += 1;
            }
            if labels.contains(left) {
                *ends.entry(right).or_default() += 1;
            }
        }
    }
    let mut starts = most_common(starts, LEARN_AT, MAX_LEARNED);
    let mut ends = most_common(ends, LEARN_AT, MAX_LEARNED);
    for start in STARTS {
        if !starts.contains(start) {
            starts.push(start);
        }
    }
    for end in ENDS {
        if !ends.contains(end) {
            ends.push(end);
        }
    }

    let mut shapes: HashMap<(&str, &str), usize> = HashMap::new();
    for start in STARTS {
        shapes.insert((start, ""), 1);
    }
    for end in ENDS {
        shapes.insert(("", end), 1);
    }
    let mut stems: Vec<(&str, &str)> = Vec::new();
    let mut rough: Vec<(&str, &str)> = Vec::new();
    let mut known: HashSet<(&str, &str)> = HashSet::new();
    for prefix in prefixes {
        let (label, zone) = split(prefix);
        if !open.contains(zone) {
            continue;
        }
        let start = starts
            .iter()
            .filter(|s| {
                label
                    .strip_prefix(**s)
                    .is_some_and(|rest| rest.len() > 1 && rest.starts_with('-'))
            })
            .max_by_key(|s| s.len())
            .copied()
            .unwrap_or("");
        let rest = label[start.len()..].trim_start_matches('-');
        let end = ends
            .iter()
            .filter(|e| {
                rest.strip_suffix(**e)
                    .is_some_and(|stem| stem.len() > 1 && stem.ends_with('-'))
            })
            .max_by_key(|e| e.len())
            .copied()
            .unwrap_or("");
        let stem = rest[..rest.len() - end.len()].trim_end_matches('-');
        *shapes.entry((start, end)).or_default() += 1;
        if !stem.is_empty() && known.insert((stem, zone)) {
            stems.push((stem, zone));
        }
        // Either cut can be wrong, so the partly cut forms are tried later.
        let without_end = label[..label.len() - end.len()].trim_end_matches('-');
        rough.extend([(rest, zone), (without_end, zone), (label, zone)]);
    }
    rough.retain(|stem| known.insert(*stem));
    let mut shapes: Vec<_> = shapes.into_iter().collect();
    shapes.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));

    let mut out = Vec::new();
    for stems in [stems, rough] {
        for ((start, end), _) in &shapes {
            for (stem, zone) in &stems {
                let before = if start.is_empty() { "" } else { "-" };
                let after = if end.is_empty() { "" } else { "-" };
                out.push(format!("{start}{before}{stem}{after}{end}{zone}"));
            }
            // Repeats and known names are removed later, so leave some room.
            if out.len() > RULE_LIMIT * 2 {
                return out;
            }
        }
    }
    out
}

/// Fills gaps in a grid of names. When `lon-sw1`, `lon-sw2` and `par-sw1` exist,
/// `par-sw2` is a good guess. Every known name that supports a guess counts for
/// it, and the best supported guesses come first.
fn crossed(prefixes: &[&str]) -> Vec<String> {
    let mut rows: BTreeMap<(&str, &str), BTreeSet<&str>> = BTreeMap::new();
    let mut columns: HashMap<(&str, &str), BTreeSet<&str>> = HashMap::new();
    for prefix in prefixes {
        let (label, zone) = split(prefix);
        for (at, _) in label.match_indices('-') {
            let (left, right) = (&label[..at], &label[at + 1..]);
            if !left.is_empty() && !right.is_empty() {
                rows.entry((left, zone)).or_default().insert(right);
                columns.entry((right, zone)).or_default().insert(left);
            }
        }
    }
    let mut work = 0;
    let mut guesses: Vec<(usize, String)> = Vec::new();
    for ((left, zone), rights) in &rows {
        let mut support: BTreeMap<&str, usize> = BTreeMap::new();
        for right in rights {
            for other in &columns[&(*right, *zone)] {
                let shared = &rows[&(*other, *zone)];
                work += shared.len();
                if other != left && work < CROSS_WORK {
                    for candidate in shared.difference(rights) {
                        *support.entry(candidate).or_default() += 1;
                    }
                }
            }
        }
        guesses.extend(
            support
                .into_iter()
                .map(|(right, n)| (n, format!("{left}-{right}{zone}"))),
        );
    }
    guesses.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    guesses.into_iter().map(|(_, name)| name).collect()
}

/// Labels that the target puts in front of whole hostnames, as in
/// `www.shop.example.com` next to `shop.example.com`.
fn in_front(live: &[&str]) -> Vec<String> {
    let hosts: HashSet<&str> = live.iter().copied().collect();
    let mut labels: HashMap<&str, usize> = HashMap::new();
    for host in live {
        if let Some((label, rest)) = host.split_once('.') {
            if hosts.contains(rest) {
                *labels.entry(label).or_default() += 1;
            }
        }
    }
    let mut labels = most_common(labels, LEARN_AT, MAX_IN_FRONT);
    if !labels.contains(&"www") {
        labels.push("www");
    }
    labels
        .iter()
        .flat_map(|label| {
            live.iter()
                // `www.i.shop` is hardly ever used.
                .filter(|host| !labels.contains(&split(host).0))
                .map(move |host| format!("{label}.{host}"))
        })
        .collect()
}

/// Returns new names for every rule. No name appears twice.
pub fn rules(known: &Known<'_>, seen: &HashSet<String>) -> Vec<Rule> {
    let tail = format!(".{}", known.domain);
    let live: Vec<&str> = known
        .live
        .iter()
        .filter_map(|n| n.strip_suffix(&tail))
        .collect();
    let dead = known.dead.iter().filter_map(|n| n.strip_suffix(&tail));
    let all: Vec<&str> = live.iter().copied().chain(dead).collect();

    // Zones that hold at least one live name. Others are mostly noise.
    let open: HashSet<&str> = live
        .iter()
        .map(|prefix| split(prefix).1)
        .chain([""])
        .collect();

    let (mut swapped, mut numbered, mut trimmed) = (Vec::new(), Vec::new(), Vec::new());
    let mut lengths: HashMap<String, usize> = HashMap::new();
    for prefix in &live {
        *lengths.entry(series(prefix)).or_default() += 1;
    }
    for prefix in &all {
        for family in FAMILIES {
            swap(prefix, family, &mut swapped);
        }
        if lengths
            .get(&series(prefix))
            .is_none_or(|n| *n < LONG_SERIES)
        {
            renumber(prefix, &mut numbered);
        }
        let (label, zone) = split(prefix);
        for (at, _) in label.match_indices('-') {
            trimmed.push(format!("{}{zone}", &label[..at]));
            trimmed.push(format!("{}{zone}", &label[at + 1..]));
        }
    }

    let mut picked: HashSet<String> = HashSet::new();
    [
        ("front", in_front(&live)),
        ("trim", trimmed),
        ("swap", swapped),
        ("number", numbered),
        ("zone", nested(known, &live)),
        ("cross", crossed(&all)),
        ("combine", recombine(&all, &open)),
        ("words", known.more_words.to_vec()),
    ]
    .into_iter()
    .map(|(name, prefixes)| {
        let mut names = Vec::new();
        for prefix in prefixes {
            if names.len() == RULE_LIMIT {
                break;
            }
            let Ok(full) = domainatlas_dns::normalize(&format!("{prefix}{tail}")) else {
                continue;
            };
            if !seen.contains(&full) && picked.insert(full.clone()) {
                names.push(full);
            }
        }
        Rule { name, names }
    })
    .collect()
}

/// Tries words inside sub-zones, starting with names used in sibling zones.
fn nested(known: &Known<'_>, prefixes: &[&str]) -> Vec<String> {
    let tail = format!(".{}", known.domain);
    let mut children: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut leaves: HashMap<&str, usize> = HashMap::new();
    for prefix in prefixes {
        if let Some((leaf, zone)) = prefix.split_once('.') {
            children.entry(zone).or_default().insert(leaf);
            *leaves.entry(leaf).or_default() += 1;
        }
    }
    let common = most_common(leaves, 2, 100);

    let per_zone: Vec<(&str, Vec<&str>)> = known
        .zones
        .iter()
        .filter_map(|zone| zone.strip_suffix(&tail))
        .map(|zone| {
            let parent = zone.split_once('.').map(|(_, parent)| parent);
            let siblings = children
                .iter()
                .filter(|(other, _)| {
                    **other != zone && other.split_once('.').map(|(_, parent)| parent) == parent
                })
                .flat_map(|(_, leaves)| leaves.iter().copied())
                .take(200);
            let words = siblings
                .chain(common.iter().copied())
                .chain(known.words.iter().map(String::as_str));
            (zone, words.collect())
        })
        .collect();
    let longest = per_zone
        .iter()
        .map(|(_, words)| words.len())
        .max()
        .unwrap_or(0);
    (0..longest)
        .flat_map(|i| {
            per_zone
                .iter()
                .filter_map(move |(zone, words)| Some(format!("{}.{zone}", words.get(i)?)))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| format!("{s}.example.com")).collect()
    }

    fn run(live: &[&str], dead: &[&str], zones: &[&str], words: &[&str]) -> Vec<String> {
        let (live, dead) = (full(live), full(dead));
        let zones: Vec<String> = full(zones).into_iter().collect();
        let words: Vec<String> = words.iter().map(|s| s.to_string()).collect();
        let seen = live.iter().chain(&dead).cloned().collect();
        let known = Known {
            domain: "example.com",
            live: &live,
            dead: &dead,
            zones: &zones,
            words: &words,
            more_words: &[],
        };
        rules(&known, &seen)
            .into_iter()
            .flat_map(|rule| rule.names)
            .collect()
    }

    fn has(list: &[String], prefix: &str) -> bool {
        list.contains(&format!("{prefix}.example.com"))
    }

    #[test]
    fn copies_naming_patterns() {
        let out = run(&["api-dev", "db01", "turn.usw2.vn"], &[], &[], &[]);
        for expected in [
            "api-stg",
            "api",
            "db02",
            "db00",
            "turn.euw1.vn",
            "origin-db01",
        ] {
            assert!(has(&out, expected), "missing {expected}");
        }
        assert!(
            !has(&out, "api-dev"),
            "already known names are not guessed again"
        );
        let unique: HashSet<_> = out.iter().collect();
        assert_eq!(unique.len(), out.len());
    }

    #[test]
    fn stops_counting_in_a_very_long_series() {
        let long: Vec<String> = (0..LONG_SERIES).map(|n| format!("gw{n}")).collect();
        let mut live: Vec<&str> = long.iter().map(String::as_str).collect();
        live.push("db1");
        let out = run(&live, &[], &[], &[]);
        assert!(!has(&out, &format!("gw{LONG_SERIES}")));
        assert!(has(&out, "db2"));
        live.remove(0);
        assert!(has(&run(&live, &[], &[], &[]), &format!("gw{LONG_SERIES}")));
    }

    #[test]
    fn only_swaps_whole_words() {
        assert!(!has(&run(&["device"], &[], &[], &[]), "stgice"));
    }

    #[test]
    fn learns_the_targets_own_affixes() {
        let out = run(&["zeta-a", "zeta-b", "a", "b", "shop"], &[], &[], &[]);
        assert!(has(&out, "zeta-shop"));
        assert!(!has(
            &run(&["zeta-a", "zeta-b", "shop"], &[], &[], &[]),
            "zeta-shop"
        ));
    }

    #[test]
    fn combines_a_start_and_an_end() {
        let live = ["zeta-a-stg", "zeta-b-stg", "a-stg", "b-stg", "shop"];
        assert!(has(&run(&live, &[], &[], &[]), "zeta-shop-stg"));
    }

    #[test]
    fn fills_gaps_in_a_grid() {
        let live = [
            "lon-sw1", "lon-sw2x", "lon-mgmt", "par-sw1", "par-mgmt", "rom-www", "a.b-c",
        ];
        let names: Vec<String> = live.iter().map(|s| s.to_string()).collect();
        let list: Vec<&str> = names.iter().map(String::as_str).collect();
        assert_eq!(crossed(&list), ["par-sw2x"]);
    }

    #[test]
    fn learns_from_dead_names() {
        let out = run(&["www"], &["pay-old1"], &[], &[]);
        assert!(has(&out, "origin-pay-old1"));
        assert!(has(&out, "pay"));
    }

    #[test]
    fn learns_labels_in_front_of_hosts() {
        let live = ["i.a", "a", "i.b", "b", "shop", "x.b"];
        let out = run(&live, &[], &[], &[]);
        assert!(has(&out, "i.shop"));
        assert!(has(&out, "www.shop"));
        assert!(!has(&out, "x.shop"), "seen only once");
        assert!(!has(&out, "www.i.a"));
    }

    #[test]
    fn copies_names_between_sibling_zones() {
        let out = run(&["turn.a.vn", "x.b.vn"], &[], &["b.vn"], &["mail"]);
        assert!(has(&out, "turn.b.vn"));
        assert!(has(&out, "mail.b.vn"));
    }
}
