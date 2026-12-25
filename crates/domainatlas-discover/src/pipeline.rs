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
use crate::walk;

/// Words tried inside each sub-zone.
const ZONE_WORDS: usize = 150;
const MAX_ZONES: usize = 200;
/// Longest time for sources to answer before guessing starts.
const HEAD_START: Duration = Duration::from_secs(25);
/// Guessing starts earlier when no source has answered for this long. Names
/// that come later are still checked, and they feed the next round.
const QUIET: Duration = Duration::from_secs(5);
/// Sources often answer together, so their names are checked together.
const GATHER: Duration = Duration::from_millis(500);
/// Guesses checked before a rule's success is judged.
const BATCH: usize = 2_500;
/// Guesses for a rule that found nothing before. Finding a host here gives it
/// full batches again.
const SMALL_BATCH: usize = 500;
/// A rule stops after this many guesses in a row without a find.
pub const PATIENCE: usize = 10_000;
/// After the set number of rounds, guessing goes on while at least one guess in
/// this many finds a host.
const WORTHWHILE: usize = 100;
/// Recombined names are the longest list and the least successful one.
const COMBINE_PATIENCE: usize = 5_000;

#[derive(Debug)]
pub struct Options {
    /// Words to put directly under the domain.
    pub words: Vec<String>,
    /// Less likely words, tried together with the guesses.
    pub more_words: Vec<String>,
    pub sources: Vec<&'static Source>,
    /// Names from earlier scans.
    pub history: Vec<String>,
    /// Guessing rounds. There are fewer when a round finds nothing, and more while
    /// guesses keep finding hosts or a slow source brings new ones.
    pub rounds: usize,
    /// Most guesses in total.
    pub guesses: usize,
    /// A guessing rule stops after this many names in a row without a find.
    pub patience: usize,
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
    /// One rule's guesses in a batch were checked.
    Guessed {
        rule: &'static str,
        names: usize,
        found: usize,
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
const DNSSEC: &str = "dnssec";
const CERTIFICATE_READS: usize = 30;

/// How much a round of guessing may try.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Effort {
    /// One of the set number of rounds.
    Full,
    /// An extra round because of new hosts, so rules give up sooner.
    Short,
    /// An extra round that only follows up the finds of the rules that work.
    GoodRules,
    /// Goes through everything that is left, until a slow source answers.
    Spare,
}

struct Round {
    found: usize,
    /// At least one rule finds enough to go on.
    pays: bool,
}

struct State<'a> {
    engine: &'a Engine,
    domain: &'a str,
    more_words: &'a [String],
    concurrency: usize,
    patience: usize,
    findings: BTreeMap<String, Finding>,
    found_by: HashMap<String, BTreeSet<&'static str>>,
    zones: BTreeSet<String>,
    /// Rules that dropped out of an earlier round.
    weak: HashSet<&'static str>,
    certificates: BTreeMap<String, Result<Certificate, String>>,
}

/// Results of sources that run in the background.
struct Arrivals {
    receiver: mpsc::UnboundedReceiver<(Extracted, Report)>,
    waiting: usize,
    reports: Vec<Report>,
}

impl Arrivals {
    /// Waits for the next source, then takes those that follow closely. Waits
    /// as long as it takes when there is no end time.
    async fn collect_next(
        &mut self,
        state: &mut State<'_>,
        until: Option<Instant>,
        on_event: &mut (dyn FnMut(Event<'_>) + Send),
    ) {
        let next = match until {
            Some(until) => timeout_at(until, self.receiver.recv()).await,
            None => Ok(self.receiver.recv().await),
        };
        match next {
            Ok(Some(first)) => {
                self.take(first, state, on_event);
                let close = Instant::now() + GATHER;
                self.collect(state, close, on_event).await;
            }
            Ok(None) => self.waiting = 0,
            Err(_) => {}
        }
    }

    fn take(
        &mut self,
        (found, report): (Extracted, Report),
        state: &mut State<'_>,
        on_event: &mut (dyn FnMut(Event<'_>) + Send),
    ) {
        self.waiting -= 1;
        on_event(Event::Source(&report));
        state.add(found, report.source);
        self.reports.push(report);
    }

    /// Takes over the sources that finish before the given time.
    async fn collect(
        &mut self,
        state: &mut State<'_>,
        until: Instant,
        on_event: &mut (dyn FnMut(Event<'_>) + Send),
    ) {
        while self.waiting > 0 {
            match timeout_at(until, self.receiver.recv()).await {
                Ok(Some(next)) => self.take(next, state, on_event),
                Ok(None) => self.waiting = 0,
                Err(_) => return,
            }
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
        effort: Effort,
        on_event: &mut (dyn FnMut(Event<'_>) + Send),
    ) -> Round {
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
            more_words: self.more_words,
        };
        let mut covered = HashMap::new();
        let mut queues: Vec<_> = rules(&known, &seen)
            .into_iter()
            .map(|mut rule| {
                rule.names
                    .retain(|name| !self.under_wildcard(name, &mut covered));
                (rule.name, rule.names.into_iter(), 0)
            })
            .collect();

        if effort == Effort::GoodRules {
            queues.retain(|(rule, _, _)| !self.weak.contains(rule));
        }
        let most = match effort {
            Effort::Full => self.patience,
            Effort::Short | Effort::GoodRules => self.patience.min(BATCH),
            Effort::Spare => usize::MAX,
        };

        let mut total = 0;
        let mut counts: HashMap<&str, (usize, usize)> = HashMap::new();
        while *budget > 0 && !queues.is_empty() {
            // Names from slow sources go first, because they are better leads.
            arrivals.collect(self, Instant::now(), on_event).await;
            let names = self.waiting();
            if !names.is_empty() {
                let found = self.check("sources", names, on_event).await;
                total += found;
                if found > 0 && effort == Effort::Spare {
                    break;
                }
            }
            if effort == Effort::Spare && arrivals.waiting == 0 {
                break;
            }

            // All rules share one run, so nobody waits for the last slow reply
            // of every small batch.
            let mut batches: Vec<Vec<String>> = Vec::new();
            for (rule, names, _) in &mut queues {
                let size = match effort != Effort::Spare && self.weak.contains(rule) {
                    true => SMALL_BATCH,
                    false => BATCH,
                };
                let batch: Vec<String> = names
                    .by_ref()
                    .filter(|name| !self.findings.contains_key(name))
                    .take(size.min(*budget))
                    .collect();
                *budget -= batch.len();
                batches.push(batch);
            }
            for name in batches.iter().flatten() {
                self.found_by.entry(name.clone()).or_default().insert(GUESS);
            }
            total += self.check("guesses", batches.concat(), on_event).await;
            for ((rule, _, quiet), batch) in queues.iter_mut().zip(&batches) {
                let found = batch.iter().filter(|name| self.is_live(name)).count();
                on_event(Event::Guessed {
                    rule,
                    names: batch.len(),
                    found,
                });
                let count = counts.entry(rule).or_default();
                count.0 += batch.len();
                count.1 += found;
                *quiet = if batch.is_empty() {
                    usize::MAX
                } else if found > 0 {
                    if effort != Effort::Spare {
                        self.weak.remove(rule);
                    }
                    0
                } else {
                    *quiet + batch.len()
                };
            }
            queues.retain(|(rule, _, quiet)| {
                if effort == Effort::Spare {
                    return *quiet != usize::MAX;
                }
                let patience = match *rule {
                    "combine" => COMBINE_PATIENCE,
                    _ => PATIENCE,
                };
                let failed = *quiet != usize::MAX
                    && (*quiet >= patience.min(most) || self.weak.contains(rule));
                if failed {
                    self.weak.insert(rule);
                }
                !failed && *quiet != usize::MAX
            });
        }
        let pays = counts
            .values()
            .any(|(tried, found)| *found > 0 && found * WORTHWHILE >= *tried);
        Round { found: total, pays }
    }

    /// True when a sub-zone above the name answers for every name. Guesses there
    /// cost many questions and can hardly ever be proven. `covered` remembers
    /// the zones already looked up.
    fn under_wildcard(&self, name: &str, covered: &mut HashMap<String, bool>) -> bool {
        let Some((_, zone)) = name.split_once('.') else {
            return false;
        };
        if zone == self.domain || !in_scope(zone, self.domain) {
            return false;
        }
        if let Some(known) = covered.get(zone) {
            return *known;
        }
        let result = self.engine.seen_wildcard(zone) || self.under_wildcard(zone, covered);
        covered.insert(zone.to_string(), result);
        result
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
        more_words: &options.more_words,
        concurrency: options.concurrency,
        patience: options.patience,
        findings: BTreeMap::new(),
        found_by: HashMap::new(),
        zones: BTreeSet::new(),
        weak: HashSet::new(),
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
    // Their names are checked meanwhile.
    let mut last_news = Instant::now();
    loop {
        let names = state.waiting();
        if !names.is_empty() {
            state.check("sources", names, on_event).await;
        }
        let until = (last_news + QUIET).min(started + HEAD_START);
        let before = arrivals.waiting;
        if before == 0 || Instant::now() >= until {
            break;
        }
        arrivals
            .collect_next(&mut state, Some(until), on_event)
            .await;
        if arrivals.waiting == before {
            break;
        }
        last_news = Instant::now();
    }

    // Some signed zones list all of their names, which beats any guess.
    let starts: Vec<String> = state.found_by.keys().cloned().collect();
    let started = Instant::now();
    if let Some(listing) = walk::list(pool, domain, starts).await {
        let mut found = Extracted::default();
        for name in &listing.names {
            let part = extract(name, domain);
            found.names.extend(part.names);
            found.zones.extend(part.zones);
        }
        let report = Report {
            source: DNSSEC,
            outcome: match listing.complete {
                true => Outcome::Complete,
                false => Outcome::Partial("the zone has more names".into()),
            },
            names: found.names.len(),
            seconds: started.elapsed().as_secs_f32(),
        };
        on_event(Event::Source(&report));
        arrivals.reports.push(report);
        state.add(found, DNSSEC);
        let names = state.waiting();
        if !names.is_empty() {
            state.check(DNSSEC, names, on_event).await;
        }
    }

    if let Some(reader) = &options.certificates {
        state.read_certificates(reader, on_event).await;
    }

    let zone_words: Vec<String> = options.words.iter().take(ZONE_WORDS).cloned().collect();
    let mut budget = options.guesses;
    let mut round = 0;
    let mut more = options.rounds > 0;
    let mut news = true;
    while more || arrivals.waiting > 0 {
        let before = budget;
        if more && budget > 0 {
            round += 1;
            let effort = match (round <= options.rounds, news) {
                (true, _) => Effort::Full,
                (false, true) => Effort::Short,
                (false, false) => Effort::GoodRules,
            };
            let round_result = state
                .guess(&zone_words, &mut budget, &mut arrivals, effort, on_event)
                .await;
            more = round_result.found > 0 && (round < options.rounds || round_result.pays);
            news = false;
            continue;
        }
        more = false;
        if arrivals.waiting == 0 {
            break;
        }
        // The wait for slow sources is free time for the less likely guesses.
        if budget > 0 && options.rounds > 0 {
            let result = state
                .guess(
                    &zone_words,
                    &mut budget,
                    &mut arrivals,
                    Effort::Spare,
                    on_event,
                )
                .await;
            more = result.found > 0;
            news = more;
        }
        if before == budget && !more && arrivals.waiting > 0 {
            arrivals.collect_next(&mut state, None, on_event).await;
            let names = state.waiting();
            if !names.is_empty() {
                news = state.check("sources", names, on_event).await > 0;
                more = news && options.rounds > 0;
            }
        }
    }
    let names = state.waiting();
    if !names.is_empty() {
        state.check("sources", names, on_event).await;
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
