mod discover;
mod inventory;
mod report;

use std::collections::{BTreeMap, HashSet};
use std::io::{self, BufRead, BufReader, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use domainatlas_dns::{
    candidate, normalize, Engine, Finding, Pool, PoolConfig, Record, RecordType, Verdict, Vetting,
    DEFAULT_RESOLVERS,
};

/// Find the subdomains of a domain. Needs no API keys.
#[derive(Parser)]
#[command(name = "domainatlas", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Find subdomains, using public sources, DNS and guesses
    Discover(discover::DiscoverArgs),
    /// Show saved results as a table, CSV, JSON or web page
    Report(report::ReportArgs),
    /// Show what changed between scans
    Changes(report::ChangesArgs),
    /// Check candidate names and print the ones that really exist
    Resolve(ResolveArgs),
    /// Show the DNS records of one name
    Records(RecordsArgs),
}

#[derive(Args)]
struct DnsArgs {
    /// File of trusted resolvers, one IP or IP:port per line
    #[arg(long, value_name = "FILE")]
    trusted: Option<PathBuf>,
    /// DNS questions per second, for each set of resolvers
    #[arg(long, default_value_t = 1500, value_parser = clap::value_parser!(u32).range(1..))]
    rate: u32,
    /// Seconds to wait for each reply
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u64).range(1..=60))]
    timeout: u64,
    /// Print JSON, one object per line
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct ResolveArgs {
    /// Target domain, for example example.com
    domain: String,
    /// File of words to put in front of the domain ("-" for standard input)
    #[arg(long, value_name = "FILE", required_unless_present = "names")]
    words: Option<PathBuf>,
    /// File of full hostnames to check ("-" for standard input)
    #[arg(long, value_name = "FILE")]
    names: Option<PathBuf>,
    /// File of extra resolvers for the first pass. Trusted resolvers confirm the results
    #[arg(short, long, value_name = "FILE")]
    resolvers: Option<PathBuf>,
    /// Names checked at the same time
    #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u32).range(1..=10_000))]
    concurrency: u32,
    /// Also print names that were not confirmed
    #[arg(long)]
    all: bool,
    #[command(flatten)]
    dns: DnsArgs,
}

#[derive(Args)]
struct RecordsArgs {
    /// Name to look up
    name: String,
    #[command(flatten)]
    dns: DnsArgs,
}

#[tokio::main]
async fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Command::Discover(args) => discover::run(args).await,
        Command::Report(args) => report::run(args),
        Command::Changes(args) => report::changes(args),
        Command::Resolve(args) => resolve(args).await,
        Command::Records(args) => records(args).await,
    };
    match result {
        Ok(code) => code,
        Err(error) => {
            // The reader closed the pipe (for example `| head`), which is fine.
            let closed = error
                .downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe);
            if closed {
                return ExitCode::SUCCESS;
            }
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn open(path: &Path) -> Result<Box<dyn BufRead>> {
    if path == Path::new("-") {
        return Ok(Box::new(io::stdin().lock()));
    }
    let file =
        std::fs::File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    Ok(Box::new(BufReader::new(file)))
}

fn parse_resolver(text: &str) -> Result<SocketAddr> {
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, 53));
    }
    text.parse()
        .with_context(|| format!("\"{text}\" is not an IP address or IP:port"))
}

fn read_resolvers(path: &Path) -> Result<Vec<SocketAddr>> {
    let mut found = Vec::new();
    for line in open(path)?.lines() {
        let line = line?;
        let text = line.split('#').next().unwrap_or("").trim();
        if !text.is_empty() {
            let address = parse_resolver(text)?;
            if !found.contains(&address) {
                found.push(address);
            }
        }
    }
    Ok(found)
}

async fn build_pool(addresses: Vec<SocketAddr>, label: &str, dns: &DnsArgs) -> Result<Arc<Pool>> {
    let config = PoolConfig {
        rate: dns.rate,
        timeout: Duration::from_secs(dns.timeout),
        ..PoolConfig::default()
    };
    let vetting = Vetting::run(&addresses, config.timeout).await;
    for (address, reason) in vetting.rejected.iter().take(10) {
        eprintln!("skipping {label} resolver {address}: {reason}");
    }
    if vetting.rejected.len() > 10 {
        eprintln!(
            "skipping {} more {label} resolvers",
            vetting.rejected.len() - 10
        );
    }
    match Pool::new(&vetting.usable, config) {
        Some(pool) => Ok(Arc::new(pool)),
        None => bail!("no {label} resolver is working"),
    }
}

async fn trusted_pool(dns: &DnsArgs) -> Result<Arc<Pool>> {
    let addresses = match &dns.trusted {
        Some(path) => read_resolvers(path)?,
        None => DEFAULT_RESOLVERS
            .iter()
            .map(|r| parse_resolver(r))
            .collect::<Result<_>>()?,
    };
    build_pool(addresses, "trusted", dns).await
}

/// Reads candidates, dropping duplicates. Returns the names and the skipped count.
fn read_candidates(args: &ResolveArgs, domain: &str) -> Result<(Vec<String>, usize)> {
    let mut seen = HashSet::new();
    let mut names = Vec::new();
    let mut skipped = 0;
    for (path, as_prefix) in [(&args.words, true), (&args.names, false)] {
        let Some(path) = path else { continue };
        let mut reader = open(path)?;
        let mut line = Vec::new();
        // Read bytes, because word lists often contain lines that are not UTF-8.
        while reader.read_until(b'\n', &mut line)? > 0 {
            let text = String::from_utf8_lossy(&line);
            let text = text.trim();
            if !text.is_empty() && !text.starts_with('#') {
                match candidate(text, domain, as_prefix) {
                    Ok(name) => {
                        if seen.insert(name.clone()) {
                            names.push(name);
                        }
                    }
                    Err(_) => skipped += 1,
                }
            }
            line.clear();
        }
    }
    Ok((names, skipped))
}

fn write_finding(out: &mut impl Write, finding: &Finding, args: &ResolveArgs) -> Result<()> {
    if args.dns.json {
        serde_json::to_writer(&mut *out, finding).map_err(io::Error::from)?;
        writeln!(out)?;
    } else {
        let addresses: Vec<_> = finding.addresses.iter().map(ToString::to_string).collect();
        write!(
            out,
            "{}\t{}\t{}",
            finding.hostname,
            addresses.join(","),
            finding.cnames.join(",")
        )?;
        if args.all {
            write!(out, "\t{}", verdict_name(finding.verdict))?;
        }
        writeln!(out)?;
    }
    out.flush()?;
    Ok(())
}

fn verdict_name(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Confirmed => "confirmed",
        Verdict::Wildcard => "wildcard",
        Verdict::Unverified => "unverified",
        Verdict::NotFound => "not_found",
        Verdict::Failed => "failed",
    }
}

async fn resolve(args: ResolveArgs) -> Result<ExitCode> {
    use futures_util::StreamExt;

    let domain = normalize(&args.domain).context("the target domain is not valid")?;
    if !domain.contains('.') {
        bail!("the target must be a domain such as example.com");
    }
    let (names, skipped) = read_candidates(&args, &domain)?;
    if skipped > 0 {
        eprintln!("skipped {skipped} lines that are not valid names under {domain}");
    }
    if names.is_empty() {
        bail!("there are no names to check");
    }

    let trusted = trusted_pool(&args.dns).await?;
    let fast = match &args.resolvers {
        Some(path) => build_pool(read_resolvers(path)?, "first-pass", &args.dns).await?,
        None => trusted.clone(),
    };

    let total = names.len();
    let started = Instant::now();
    let mut reported = Instant::now();
    let mut counts: BTreeMap<Verdict, usize> = BTreeMap::new();
    let mut done = 0;
    let engine = Engine::new(domain, fast, trusted);
    let mut results = pin!(engine.run(names, args.concurrency as usize));
    let mut out = io::stdout().lock();
    while let Some(finding) = results.next().await {
        done += 1;
        *counts.entry(finding.verdict).or_default() += 1;
        if args.all || finding.verdict == Verdict::Confirmed {
            write_finding(&mut out, &finding, &args)?;
        }
        if reported.elapsed() >= Duration::from_secs(10) {
            eprintln!("checked {done} of {total}");
            reported = Instant::now();
        }
    }

    let count = |v| counts.get(&v).copied().unwrap_or(0);
    eprintln!(
        "checked {total} names in {:.1}s: {} confirmed, {} match a wildcard, {} unverified, {} not found, {} failed",
        started.elapsed().as_secs_f32(),
        count(Verdict::Confirmed),
        count(Verdict::Wildcard),
        count(Verdict::Unverified),
        count(Verdict::NotFound),
        count(Verdict::Failed),
    );
    if count(Verdict::Failed) > 0 {
        eprintln!("failed names got no usable DNS reply, so they may still exist");
    }
    Ok(if count(Verdict::Failed) == total {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

/// DNS records are written by the target, so control characters are escaped
/// before they reach the terminal. JSON output escapes them by itself.
fn printable(text: &str) -> String {
    text.chars()
        .flat_map(|c| {
            let escaped = c.is_control().then(|| c.escape_default());
            let plain = (!c.is_control()).then_some(c);
            escaped.into_iter().flatten().chain(plain)
        })
        .collect()
}

async fn records(args: RecordsArgs) -> Result<ExitCode> {
    let name = normalize(&args.name).context("the name is not valid")?;
    let pool = trusted_pool(&args.dns).await?;
    let kinds = [
        RecordType::A,
        RecordType::AAAA,
        RecordType::CNAME,
        RecordType::NS,
        RecordType::MX,
        RecordType::TXT,
        RecordType::SOA,
        RecordType::CAA,
        RecordType::SRV,
    ];
    let replies =
        futures_util::future::join_all(kinds.iter().map(|&k| pool.lookup(&name, k))).await;

    let mut out = io::stdout().lock();
    let mut failed = 0;
    for (kind, reply) in kinds.iter().zip(replies) {
        match reply {
            // For an alias, records of the other types belong to its target.
            Ok(reply) if *kind != RecordType::CNAME && !reply.cnames.is_empty() => {
                if matches!(kind, RecordType::A | RecordType::AAAA) {
                    print_records(&mut out, &reply.records, args.dns.json)?;
                }
            }
            Ok(reply) => print_records(&mut out, &reply.records, args.dns.json)?,
            Err(error) => {
                failed += 1;
                eprintln!("{kind} lookup failed: {error}");
            }
        }
    }
    Ok(if failed == kinds.len() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

fn print_records(out: &mut impl Write, records: &[Record], json: bool) -> Result<()> {
    for record in records {
        if json {
            serde_json::to_writer(&mut *out, record).map_err(io::Error::from)?;
            writeln!(out)?;
        } else {
            writeln!(
                out,
                "{}\t{}\t{}",
                record.kind,
                record.ttl,
                printable(&record.value)
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_terminal_control_codes() {
        assert_eq!(printable("v=spf1 é\x1b[2J"), "v=spf1 é\\u{1b}[2J");
    }

    #[test]
    fn reads_resolver_addresses() {
        assert_eq!(parse_resolver("1.1.1.1").unwrap().port(), 53);
        assert_eq!(parse_resolver("[::1]:5353").unwrap().port(), 5353);
        assert!(parse_resolver("dns.google").is_err());
    }
}
