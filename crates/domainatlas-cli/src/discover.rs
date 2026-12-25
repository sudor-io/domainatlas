use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use clap::Args;
use domainatlas_discover::{
    default_words, discover, more_words, networks, registration, Client, Event, Host, Network,
    Options, Outcome, Reader, Report, Role, Source, Status, PATIENCE, SOURCES,
};
use domainatlas_dns::{normalize, Engine};
use domainatlas_store::{time, Scan};

use crate::report::{open_store, summarise, DatabaseArgs};
use crate::{build_pool, open, read_resolvers, trusted_pool, DnsArgs};

#[derive(Args)]
pub struct DiscoverArgs {
    /// Target domain, for example example.com
    domain: String,
    /// File of words to try, instead of the built-in list
    #[arg(long, value_name = "FILE")]
    words: Option<PathBuf>,
    /// Do not ask outside services about the target. Uses DNS only
    #[arg(long)]
    self_only: bool,
    /// Sources to leave out, separated by commas
    #[arg(long, value_name = "NAMES", value_delimiter = ',')]
    skip: Vec<String>,
    /// Longest time for each source, in seconds
    #[arg(long, default_value_t = 90, value_parser = clap::value_parser!(u64).range(1..=3600))]
    source_timeout: u64,
    /// Rounds of guessing new names from the ones found
    #[arg(long, default_value_t = 3)]
    rounds: usize,
    /// Most guesses in total
    #[arg(long, default_value_t = 300_000)]
    guesses: usize,
    /// Finish sooner, often in about a minute. Guesses less and does not wait for slow sources
    #[arg(long, conflicts_with_all = ["rounds", "source_timeout"])]
    quick: bool,
    /// File of extra resolvers for the first pass. Trusted resolvers confirm the results
    #[arg(short, long, value_name = "FILE")]
    resolvers: Option<PathBuf>,
    /// Names checked at the same time
    #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u32).range(1..=10_000))]
    concurrency: u32,
    /// Show how long each step took and how the resolvers did
    #[arg(long)]
    timing: bool,
    /// Read TLS certificates. This connects to the target's own servers
    #[arg(long)]
    certificates: bool,
    /// Do not save the results, and ignore earlier scans
    #[arg(long)]
    no_save: bool,
    /// Also print names that could not be confirmed
    #[arg(long)]
    all: bool,
    #[command(flatten)]
    database: DatabaseArgs,
    #[command(flatten)]
    dns: DnsArgs,
}

fn pick_sources(args: &DiscoverArgs) -> Result<Vec<&'static Source>> {
    for name in &args.skip {
        if !SOURCES.iter().any(|s| s.name == name) {
            let known: Vec<_> = SOURCES.iter().map(|s| s.name).collect();
            bail!(
                "there is no source called \"{name}\". Sources: {}",
                known.join(", ")
            );
        }
    }
    if args.self_only {
        return Ok(Vec::new());
    }
    Ok(SOURCES
        .iter()
        .filter(|s| !args.skip.iter().any(|name| name == s.name))
        .collect())
}

fn read_words(args: &DiscoverArgs) -> Result<Vec<String>> {
    let Some(path) = &args.words else {
        return Ok(default_words().map(str::to_string).collect());
    };
    let mut words = Vec::new();
    let mut reader = open(path)?;
    let mut line = Vec::new();
    while reader.read_until(b'\n', &mut line)? > 0 {
        let word = String::from_utf8_lossy(&line).trim().to_string();
        if !word.is_empty() && !word.starts_with('#') {
            words.push(word);
        }
        line.clear();
    }
    Ok(words)
}

fn show_source(report: &Report) {
    let state = match &report.outcome {
        Outcome::Complete => "ok".to_string(),
        Outcome::Partial(reason) => format!("partial ({reason})"),
        Outcome::Failed(reason) => format!("FAILED ({reason})"),
    };
    eprintln!("  {:<16} {:>6} names  {state}", report.source, report.names);
}

pub async fn run(args: DiscoverArgs) -> Result<ExitCode> {
    let domain = normalize(&args.domain).context("the target domain is not valid")?;
    if !domain.contains('.') {
        bail!("the target must be a domain such as example.com");
    }
    // Opened first, so a problem shows up before a long scan and not after it.
    let mut store = if args.no_save {
        None
    } else {
        Some(open_store(&args.database)?)
    };
    let history = match &store {
        Some(store) => store.names(&domain)?,
        None => Vec::new(),
    };
    if !history.is_empty() {
        eprintln!("using {} names from earlier scans", history.len());
    }
    let certificates = match args.certificates {
        true => Some(Reader::new().context("cannot set up TLS")?),
        false => None,
    };
    let options = Options {
        words: read_words(&args)?,
        more_words: match args.words {
            Some(_) => Vec::new(),
            None => more_words().map(str::to_string).collect(),
        },
        sources: pick_sources(&args)?,
        history,
        rounds: if args.quick { 1 } else { args.rounds },
        guesses: args.guesses,
        patience: if args.quick { 2_500 } else { PATIENCE },
        concurrency: args.concurrency as usize,
        certificates,
    };
    let source_timeout = if args.quick { 25 } else { args.source_timeout };
    let client = Client::new(Duration::from_secs(source_timeout))
        .context("cannot set up the HTTPS client")?;
    let trusted = trusted_pool(&args.dns).await?;
    let fast = match &args.resolvers {
        Some(path) => build_pool(read_resolvers(path)?, "first-pass", &args.dns).await?,
        None => trusted.clone(),
    };
    let engine = Engine::new(domain.clone(), fast, trusted.clone());

    let started = Instant::now();
    let live_line = io::stderr().is_terminal();
    let mut drawn = Instant::now();
    let mut on_event = |event: Event<'_>| match event {
        Event::Source(report) => {
            if args.timing {
                eprint!("[{:.1}s]", started.elapsed().as_secs_f32());
            }
            show_source(report)
        }
        Event::Checking { stage, names } => {
            if args.timing {
                eprintln!(
                    "[{:.1}s] {stage}: {names} names",
                    started.elapsed().as_secs_f32()
                );
            } else if stage != "guesses" {
                eprintln!("checking {names} names ({stage})");
            }
        }
        Event::Progress { done, total } => {
            let wait = if live_line { 200 } else { 15_000 };
            if drawn.elapsed() >= Duration::from_millis(wait) {
                eprint!("  {done}/{total}{}", if live_line { "\r" } else { "\n" });
                drawn = Instant::now();
            }
        }
        Event::Guessed { rule, names, found } => {
            if args.timing {
                eprintln!("  rule {rule}: {names} names, {found} found");
            }
        }
        Event::Checked { stage, new, live } => {
            if args.timing {
                eprintln!(
                    "[{:.1}s] {stage}: done, {new} new, {live} live",
                    started.elapsed().as_secs_f32()
                );
                return;
            }
            // Guessing has many small steps, so only the useful ones are shown.
            if new > 0 || matches!(stage, "wordlist" | "sources" | "certificates") {
                eprintln!("  {stage}: {new} new, {live} live so far");
            }
        }
    };
    let (hosts, reports) =
        discover(&domain, &engine, &trusted, &client, &options, &mut on_event).await;

    if args.timing {
        let (resolvers, slowdown) = trusted.usage().await;
        eprintln!(
            "[{:.1}s] checks finished, sending {slowdown:.1} times slower than the set rate",
            started.elapsed().as_secs_f32()
        );
        for r in resolvers {
            eprintln!(
                "  {}: {} asked, {} lost, {} ms per reply",
                r.address, r.asked, r.lost, r.reply_ms
            );
        }
    }

    let found_at = time::now();
    let live: Vec<_> = hosts
        .iter()
        .filter(|h| h.is_live())
        .map(|h| (h.hostname.clone(), h.addresses.clone(), h.cnames.clone()))
        .collect();
    // The self-only mode promises not to tell outside services what was found.
    let (networks, registered) = if args.self_only {
        (BTreeMap::new(), None)
    } else {
        eprintln!("looking up hosting providers and registration");
        let ((networks, failed), registered) =
            tokio::join!(networks(&trusted, &live), registration(&client, &domain));
        if failed > 0 {
            eprintln!("  {failed} address blocks had no answer, so some providers are missing");
        }
        if let Err(problem) = &registered {
            eprintln!("  registration lookup FAILED ({problem})");
        }
        (networks, registered.ok())
    };

    let mut out = io::BufWriter::new(io::stdout().lock());
    for host in &hosts {
        let shown = match host.status {
            Status::Confirmed | Status::Likely => true,
            Status::Wildcard | Status::Unverified | Status::Failed => args.all,
            Status::NotFound => false,
        };
        if shown {
            write_host(&mut out, host, networks.get(&host.hostname), args.dns.json)?;
        }
    }
    out.flush()?;

    let count = |status| hosts.iter().filter(|h| h.status == status).count();
    let broken: Vec<_> = reports
        .iter()
        .filter(|r| matches!(r.outcome, Outcome::Failed(_)))
        .map(|r| r.source)
        .collect();
    eprintln!(
        "{domain}: {} confirmed ({} with an address), {} likely, {} unverified, {} failed. {} names checked in {:.0}s",
        count(Status::Confirmed),
        hosts
            .iter()
            .filter(|h| h.status == Status::Confirmed && !h.addresses.is_empty())
            .count(),
        count(Status::Likely),
        count(Status::Unverified),
        count(Status::Failed),
        hosts.len(),
        started.elapsed().as_secs_f32(),
    );
    if let Some(store) = &mut store {
        let scan = Scan {
            domain: &domain,
            at: found_at,
            hosts: &hosts,
            networks: &networks,
            registration: registered.as_ref(),
        };
        let changes = store
            .save(&scan)
            .context("the results could not be saved")?;
        summarise(store, &domain, &changes)?;
    }
    if !broken.is_empty() {
        eprintln!(
            "these sources failed, so names may be missing: {}",
            broken.join(", ")
        );
    }
    Ok(ExitCode::SUCCESS)
}

#[derive(serde::Serialize)]
struct Line<'a> {
    #[serde(flatten)]
    host: &'a Host,
    networks: &'a [Network],
}

/// `Akamai (CDN)` or `Amazon AWS`. Several providers are joined with commas.
pub fn provider_text(networks: &[Network]) -> String {
    let names: BTreeSet<String> = networks
        .iter()
        .filter_map(|network| match (network.role, &network.provider) {
            (Role::Private, _) => Some("private address".to_string()),
            (Role::CdnEdge, Some(name)) => Some(format!("{name} (CDN)")),
            (Role::Host, Some(name)) => Some(name.clone()),
            (_, None) => None,
        })
        .collect();
    Vec::from_iter(names).join(", ")
}

fn write_host(
    out: &mut impl Write,
    host: &Host,
    networks: Option<&Vec<Network>>,
    json: bool,
) -> Result<()> {
    let networks = networks.map(Vec::as_slice).unwrap_or_default();
    if json {
        let line = Line { host, networks };
        serde_json::to_writer(&mut *out, &line).map_err(io::Error::from)?;
        writeln!(out)?;
        return Ok(());
    }
    let status = match host.status {
        Status::Confirmed => "confirmed",
        Status::Likely => "likely",
        Status::Wildcard => "wildcard",
        Status::Unverified => "unverified",
        Status::Failed => "failed",
        Status::NotFound => "not_found",
    };
    let addresses: Vec<_> = host.addresses.iter().map(ToString::to_string).collect();
    let found_by: Vec<_> = host.found_by.iter().copied().collect();
    writeln!(
        out,
        "{}\t{}\t{}\t{status}\t{}\t{}",
        host.hostname,
        addresses.join(","),
        host.cnames.join(","),
        provider_text(networks),
        found_by.join(",")
    )?;
    Ok(())
}
