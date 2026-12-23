//! Runs every stage and feeds new names back into the next one.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use domainatlas_dns::{candidate, in_scope, Engine, Finding, Pool, Verdict};
use futures_util::stream::StreamExt;
use serde::Serialize;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{timeout_at, Instant};

use crate::certificate::{Certificate, Reader};
use crate::extract::{extract, Extracted};
use crate::guess::{rules, Known};
use crate::records;
use crate::sources::{Client, Outcome, Report, Source};

/// Words tried inside each sub-zone.
const ZONE_WORDS: usize = 150;
const MAX_ZONES: usize = 200;
/// Time for sources to answer before guessing starts.
const HEAD_START: Duration = Duration::from_secs(25);
/// Guesses checked before a rule's success is judged.
const BATCH: usize = 2_500;
/// A rule stops after this many guesses in a row without a find.
const PATIENCE: usize = 10_000;

#[derive(Debug)]
pub struct Options {
    /// Words to put directly under the domain.
    pub words: Vec<String>,
    pub sources: Vec<&'static Source>,
    /// Names from earlier scans.
    pub history: Vec<String>,
    /// Guessing rounds. A round that finds nothing ends the search early.
    pub rounds: usize,
    /// Most guesses in total.
    pub guesses: usize,
    pub concurrency: usize,
    /// Reads certificates from the target's servers when set.
    pub certificates: Option<Reader>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// DNS proves that the name exists.
    Confirmed,
    /// A wildcard hides the proof, but a public source or DNS record names it.
    Likely,
    /// Matches a wildcard, and only a guess suggested the name.
    Wildcard,
    /// It answered, but the check could not be finished.
    Unverified,
    /// No usable DNS reply.
    Failed,
    NotFound,
}

#[derive(Debug, Clone, Serialize)]
pub struct Host {
    pub hostname: String,
    pub status: Status,
    pub addresses: Vec<IpAddr>,
    pub cnames: Vec<String>,
    pub found_by: BTreeSet<&'static str>,
    /// Set when certificates were requested and the host has a public address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate: Option<Result<Certificate, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Host {
    pub fn is_live(&self) -> bool {
        matches!(self.status, Status::Confirmed | Status::Likely)
    }

    /// True when something other than a guess mentioned this name.
    pub fn has_evidence(&self) -> bool {
        has_evidence(&self.found_by)
    }
}

/// Progress, for display while the search runs.
#[derive(Debug)]
pub enum Event<'a> {
    Source(&'a Report),
    /// A set of names is about to be checked.
    Checking {
        stage: &'static str,
        names: usize,
    },
    Progress {
        done: usize,
        total: usize,
    },
    /// A stage ended. `live` counts all live names so far.
    Checked {
        stage: &'static str,
        new: usize,
        live: usize,
    },
}

const WORDS: &str = "wordlist";
const GUESS: &str = "guess";
const HISTORY: &str = "history";
const RECORDS: &str = "dns_records";
const ALIAS: &str = "cname";
const PARENT: &str = "parent";
const CERTIFICATE: &str = "certificate";
const CERTIFICATE_READS: usize = 30;

struct State<'a> {
    engine: &'a Engine,
    domain: &'a str,
    concurrency: usize,
    findings: BTreeMap<String, Finding>,
    found_by: HashMap<String, BTreeSet<&'static str>>,
    zones: BTreeSet<String>,
    certificates: BTreeMap<String, Result<Certificate, String>>,
}

/// Results of sources that run in the background.
struct Arrivals {
    receiver: mpsc::UnboundedReceiver<(Extracted, Report)>,
    waiting: usize,
    reports: Vec<Report>,
}

impl Arrivals {
    /// Takes over finished sources. Waits until the given time, or for all of
    /// them when there is none.
    async fn collect(
        &mut self,
        state: &mut State<'_>,
        until: Option<Instant>,
        on_event: &mut (dyn FnMut(Event<'_>) + Send),
    ) {
        while self.waiting > 0 {
            let next = match until {
                Some(until) => match timeout_at(until, self.receiver.recv()).await {
                    Ok(next) => next,
                    Err(_) => return,
                },
                None => self.receiver.recv().await,
            };
            let Some((found, report)) = next else {
                self.waiting = 0;
                return;
            };
            self.waiting -= 1;
            on_event(Event::Source(&report));
            state.add(found, report.source);
            self.reports.push(report);
        }
    }
}

fn has_evidence(found_by: &BTreeSet<&'static str>) -> bool {
    found_by
        .iter()
        .any(|by| ![WORDS, GUESS, PARENT].contains(by))
}

impl State<'_> {
    fn add(&mut self, found: Extracted, by: &'static str) {
        for name in found.names {
            // Every level above a known name may be a host as well.
            let mut above = name.as_str();
            while let Some((_, parent)) = above.split_once('.') {
                if parent == self.domain || !in_scope(parent, self.domain) {
                    break;
                }
                self.found_by
                    .entry(parent.to_string())
                    .or_default()
                    .insert(PARENT);
                above = parent;
            }
            self.found_by.entry(name).or_default().insert(by);
        }
        self.zones.extend(found.zones);
    }

    fn live_count(&self) -> usize {
        self.live().count()
    }

    fn live(&self) -> impl Iterator<Item = &String> {
        self.findings
            .iter()
            .filter(|(name, finding)| self.counts_as_live(name, finding))
            .map(|(name, _)| name)
    }

    fn counts_as_live(&self, name: &str, finding: &Finding) -> bool {
        match finding.verdict {
            Verdict::Confirmed => true,
            Verdict::Wildcard => self.found_by.get(name).is_some_and(has_evidence),
            _ => false,
        }
    }

    fn is_live(&self, name: &str) -> bool {
        self.findings
            .get(name)
            .is_some_and(|finding| self.counts_as_live(name, finding))
    }

    fn waiting(&self) -> Vec<String> {
        let mut names: Vec<_> = self
            .found_by
            .keys()
            .filter(|n| !self.findings.contains_key(*n))
            .cloned()
            .collect();
        names.sort();
        names
    }

    /// Checks names, then follows any CNAME that points back into the domain.
    async fn check(
        &mut self,
        stage: &'static str,
        mut names: Vec<String>,
        on_event: &mut (dyn FnMut(Event<'_>) + Send),
    ) -> usize {
        let before = self.live_count();
        while !names.is_empty() {
            on_event(Event::Checking {
                stage,
                names: names.len(),
            });
            let total = names.len();
            let mut results = pin!(self.engine.run(names, self.concurrency));
            let mut done = 0;
            let mut aliases = Extracted::default();
            while let Some(finding) = results.next().await {
                done += 1;
                on_event(Event::Progress { done, total });
                aliases.names.extend(
                    finding
                        .cnames
                        .iter()
                        .filter(|c| in_scope(c, self.domain))
                        .cloned(),
                );
                self.findings.insert(finding.hostname.clone(), finding);
            }
            self.add(aliases, ALIAS);
            names = self.waiting();
        }
        let live = self.live_count();
        let new = live.saturating_sub(before);
        on_event(Event::Checked { stage, new, live });
        new
    }

    /// Reads certificates of live hosts and checks the names inside them, until
    /// nothing new turns up.
    async fn read_certificates(
        &mut self,
        reader: &Reader,
        on_event: &mut (dyn FnMut(Event<'_>) + Send),
    ) {
        loop {
            let hosts: Vec<(String, Vec<IpAddr>)> = self
                .live()
                .filter(|name| !self.certificates.contains_key(*name))
                .map(|name| (name.clone(), self.findings[name].addresses.clone()))
                .filter(|(_, addresses)| !addresses.is_empty())
                .collect();
            if hosts.is_empty() {
                return;
            }
            on_event(Event::Checking {
                stage: "certificates",
                names: hosts.len(),
            });
            let results: Vec<_> = futures_util::stream::iter(hosts)
                .map(|(name, addresses)| async move {
                    let result = reader.read(&name, &addresses).await;
                    (name, result)
                })
                .buffer_unordered(CERTIFICATE_READS)
                .collect()
                .await;
            for (name, result) in results {
                if let Ok(Some(certificate)) = &result {
                    self.add(
                        extract(&certificate.names.join(" "), self.domain),
                        CERTIFICATE,
                    );
                }
                let result = result
                    .transpose()
                    .unwrap_or_else(|| Err("no public address to connect to".into()));
                self.certificates.insert(name, result);
            }
            let names = self.waiting();
            if names.is_empty() {
                return;
            }
            self.check("certificates", names, on_event).await;
        }
    }

    /// One round of guessing. Rules take turns, and a rule that stops finding
    /// hosts drops out, so time goes to the patterns this target really uses.
    async fn guess(
        &mut self,
        words: &[String],
        budget: &mut usize,
        arrivals: &mut Arrivals,
        on_event: &mut (dyn FnMut(Event<'_>) + Send),
    ) -> usize {
        let zones = self.open_zones().await;
        let live: BTreeSet<String> = self.live().cloned().collect();
        let dead: BTreeSet<String> = self
            .findings
            .iter()
            .filter(|(name, finding)| {
                finding.verdict == Verdict::NotFound
                    && self.found_by.get(*name).is_some_and(has_evidence)
            })
            .map(|(name, _)| name.clone())
            .collect();
        let seen: HashSet<String> = self.findings.keys().cloned().collect();
        let known = Known {
            domain: self.domain,
            live: &live,
            dead: &dead,
            zones: &zones,
            words,
        };
        let mut queues: Vec<_> = rules(&known, &seen)
            .into_iter()
            .map(|rule| (rule.name, rule.names.into_iter(), 0))
            .collect();

        let mut total = 0;
        while *budget > 0 && !queues.is_empty() {
            // Names from slow sources go first, because they are better leads.
            arrivals.collect(self, Some(Instant::now()), on_event).await;
            let names = self.waiting();
            if !names.is_empty() {
                total += self.check("sources", names, on_event).await;
            }

            // All rules share one run, so nobody waits for the last slow reply
            // of every small batch.
            let mut batches: Vec<Vec<String>> = Vec::new();
            for (_, names, _) in &mut queues {
                let batch: Vec<String> = names
                    .by_ref()
                    .filter(|name| !self.findings.contains_key(name))
                    .take(BATCH.min(*budget))
                    .collect();
                *budget -= batch.len();
                batches.push(batch);
            }
            for name in batches.iter().flatten() {
                self.found_by.entry(name.clone()).or_default().insert(GUESS);
            }
            total += self.check("guesses", batches.concat(), on_event).await;
            for ((_, _, quiet), batch) in queues.iter_mut().zip(&batches) {
                *quiet = if batch.is_empty() {
                    usize::MAX
                } else if batch.iter().any(|name| self.is_live(name)) {
                    0
                } else {
                    *quiet + batch.len()
                };
            }
            queues.retain(|(_, _, quiet)| *quiet < PATIENCE);
        }
        total
    }

    /// Sub-zones worth guessing in, those with the most known names first.
    async fn open_zones(&self) -> Vec<String> {
        let mut counts: HashMap<&str, usize> = HashMap::new();
        for name in self.live() {
            if let Some((_, parent)) = name.split_once('.') {
                if parent != self.domain && in_scope(parent, self.domain) {
                    *counts.entry(parent).or_default() += 1;
                }
            }
        }
        for zone in self.zones.iter().filter(|zone| *zone != self.domain) {
            counts.entry(zone).or_default();
        }
        let mut zones: Vec<_> = counts.into_iter().collect();
        zones.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        zones.truncate(MAX_ZONES);

        let checks = zones
            .iter()
            .enumerate()
            .map(|(rank, (zone, _))| async move {
                // When the check fails, skip the zone rather than flood it.
                let open = matches!(self.engine.has_wildcard(zone).await, Ok(false));
                (rank, zone, open)
            });
        let mut open: Vec<_> = futures_util::stream::iter(checks)
            .buffer_unordered(20)
            .filter_map(|(rank, zone, open)| async move { open.then(|| (rank, zone.to_string())) })
            .collect()
            .await;
        open.sort();
        open.into_iter().map(|(_, zone)| zone).collect()
    }
}

/// Finds the subdomains of `domain`. Returns every checked name, sorted, with
/// a report for each source.
pub async fn discover(
    domain: &str,
    engine: &Engine,
    pool: &Arc<Pool>,
    client: &Client,
    options: &Options,
    on_event: &mut (dyn FnMut(Event<'_>) + Send),
) -> (Vec<Host>, Vec<Report>) {
    let mut state = State {
        engine,
        domain,
        concurrency: options.concurrency,
        findings: BTreeMap::new(),
        found_by: HashMap::new(),
        zones: BTreeSet::new(),
        certificates: BTreeMap::new(),
    };
    state
        .found_by
        .insert(domain.to_string(), BTreeSet::from(["target"]));

    // Sources take from one second to more than a minute, so they run in the
    // background and their names are checked as they arrive.
    let (sender, receiver) = mpsc::unbounded_channel();
    let mut tasks = JoinSet::new();
    for source in options.sources.iter().copied() {
        let (sender, client, domain) = (sender.clone(), client.clone(), domain.to_string());
        tasks.spawn(async move {
            let _ = sender.send(client.fetch(source, &domain).await);
        });
    }
    drop(sender);
    let mut arrivals = Arrivals {
        receiver,
        waiting: options.sources.len(),
        reports: Vec::new(),
    };
    let started = Instant::now();

    for word in &options.words {
        if let Ok(name) = candidate(word, domain, true) {
            state.found_by.entry(name).or_default().insert(WORDS);
        }
    }
    for name in options.history.iter().filter(|name| in_scope(name, domain)) {
        state
            .found_by
            .entry(name.clone())
            .or_default()
            .insert(HISTORY);
    }
    let first = state.waiting();
    let ((found, failed, asked), _) = tokio::join!(
        records::collect(pool, domain),
        state.check(WORDS, first, on_event)
    );

    let report = Report {
        source: RECORDS,
        outcome: match failed {
            0 => Outcome::Complete,
            n if n == asked => Outcome::Failed("no lookup worked".into()),
            n => Outcome::Partial(format!("{n} of {asked} lookups failed")),
        },
        names: found.names.len(),
        seconds: 0.0,
    };
    on_event(Event::Source(&report));
    arrivals.reports.push(report);
    state.add(found, RECORDS);
    // Good guesses need good examples, so give most sources time to answer.
    arrivals
        .collect(&mut state, Some(started + HEAD_START), on_event)
        .await;
    let names = state.waiting();
    state.check("sources", names, on_event).await;

    if let Some(reader) = &options.certificates {
        state.read_certificates(reader, on_event).await;
    }

    let zone_words: Vec<String> = options.words.iter().take(ZONE_WORDS).cloned().collect();
    let mut budget = options.guesses;
    let mut round = 0;
    loop {
        let mut progress = false;
        if round < options.rounds && budget > 0 {
            round += 1;
            progress = state
                .guess(&zone_words, &mut budget, &mut arrivals, on_event)
                .await
                > 0;
        }
        // Without more to guess, wait for the sources that are left.
        let idle = !progress || round == options.rounds || budget == 0;
        let late = arrivals.waiting > 0;
        let until = if idle { None } else { Some(Instant::now()) };
        arrivals.collect(&mut state, until, on_event).await;
        let names = state.waiting();
        if !names.is_empty() {
            progress |= state.check("sources", names, on_event).await > 0;
        }
        if !progress || (idle && !late) || (round == options.rounds && arrivals.waiting == 0) {
            break;
        }
    }
    let reports = arrivals.reports;

    // Give names without an answer one more chance, now that things are calm.
    let failed: Vec<String> = state
        .findings
        .values()
        .filter(|f| matches!(f.verdict, Verdict::Failed | Verdict::Unverified))
        .map(|f| f.hostname.clone())
        .collect();
    if !failed.is_empty() {
        state.check("retry", failed, on_event).await;
    }

    if let Some(reader) = &options.certificates {
        state.read_certificates(reader, on_event).await;
    }

    let State {
        findings,
        mut found_by,
        mut certificates,
        ..
    } = state;
    let hosts = findings
        .into_values()
        .map(|finding| {
            let found_by = found_by.remove(&finding.hostname).unwrap_or_default();
            let status = match finding.verdict {
                Verdict::Confirmed => Status::Confirmed,
                Verdict::Wildcard if has_evidence(&found_by) => Status::Likely,
                Verdict::Wildcard => Status::Wildcard,
                Verdict::Unverified => Status::Unverified,
                Verdict::Failed => Status::Failed,
                Verdict::NotFound => Status::NotFound,
            };
            Host {
                certificate: certificates.remove(&finding.hostname),
                hostname: finding.hostname,
                status,
                addresses: finding.addresses,
                cnames: finding.cnames,
                found_by,
                error: finding.error,
            }
        })
        .collect();
    (hosts, reports)
}
