//! Scores the guessing rules offline, without sending any traffic.
//!
//! guess_eval DOMAIN LIVE DEAD WANTED, where the last three are files with one
//! hostname per line. WANTED lists names that a good rule should produce.

use std::collections::{BTreeSet, HashSet};

use domainatlas_discover::{default_words, rules, Known};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let [_, domain, live, dead, wanted] = args.as_slice() else {
        eprintln!("usage: guess_eval DOMAIN LIVE DEAD WANTED");
        std::process::exit(2);
    };
    let read = |path: &String| -> BTreeSet<String> {
        let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
        text.split_whitespace()
            .map(str::to_ascii_lowercase)
            .collect()
    };
    let (live, dead, wanted) = (read(live), read(dead), read(wanted));
    let dead: BTreeSet<String> = dead.difference(&live).cloned().collect();
    let mut zones: BTreeSet<String> = BTreeSet::new();
    for name in &live {
        if let Some((_, parent)) = name.split_once('.') {
            if parent != domain {
                zones.insert(parent.to_string());
            }
        }
    }
    let zones: Vec<String> = zones.into_iter().collect();
    let words: Vec<String> = default_words().take(150).map(str::to_string).collect();
    let known = Known {
        domain,
        live: &live,
        dead: &dead,
        zones: &zones,
        words: &words,
        more_words: &[],
    };
    let seen: HashSet<String> = live.iter().chain(&dead).cloned().collect();
    println!(
        "wanted {}, already in the input {}",
        wanted.len(),
        wanted.iter().filter(|w| seen.contains(*w)).count()
    );
    for rule in rules(&known, &seen) {
        let mut hits = 0;
        let mut line = format!("{:<8} {:>7} guesses:", rule.name, rule.names.len());
        for (index, name) in rule.names.iter().enumerate() {
            hits += usize::from(wanted.contains(name));
            if [
                1_000, 5_000, 10_000, 20_000, 50_000, 100_000, 150_000, 200_000,
            ]
            .contains(&(index + 1))
            {
                line += &format!(" {hits}@{}k", (index + 1) / 1000);
            }
        }
        println!("{line} total {hits}");
    }
}
