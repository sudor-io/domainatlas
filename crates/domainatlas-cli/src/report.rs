use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{bail, Context, Result};
use clap::{Args, ValueEnum};
use domainatlas_discover::Registration;
use domainatlas_dns::normalize;
use domainatlas_store::{time, Asset, Change, Confidence, Lifecycle, Store};
use serde::Serialize;

use crate::discover::provider_text;
use crate::inventory::Inventory;

const SOON: i64 = 30 * 86_400;

#[derive(Args)]
pub struct DatabaseArgs {
    /// Database file. The default is in your data folder
    #[arg(long, value_name = "FILE")]
    db: Option<PathBuf>,
}

pub fn open_store(args: &DatabaseArgs) -> Result<Store> {
    let path = match &args.db {
        Some(path) => path.clone(),
        None => {
            let folder = |name| {
                std::env::var_os(name)
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            };
            folder("XDG_DATA_HOME")
                .or_else(|| folder("LOCALAPPDATA"))
                .or_else(|| Some(folder("HOME")?.join(".local/share")))
                .context("no data folder found. Use --db FILE")?
                .join("domainatlas/atlas.db")
        }
    };
    Store::open(&path).with_context(|| format!("cannot open the database {}", path.display()))
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
    Csv,
    Html,
}

#[derive(Args)]
pub struct ReportArgs {
    /// Domain that was scanned
    domain: String,
    #[arg(long, value_enum, default_value = "text")]
    format: Format,
    /// Write to this file instead of the screen
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,
    /// CSV file of approved assets, with a "hostname" column and any others,
    /// such as owner or department. Live hosts not in it are marked unapproved
    #[arg(long, value_name = "FILE")]
    inventory: Option<PathBuf>,
    #[command(flatten)]
    database: DatabaseArgs,
}

#[derive(Args)]
pub struct ChangesArgs {
    /// Domain that was scanned
    domain: String,
    /// Most changes to show
    #[arg(long, default_value_t = 200)]
    limit: usize,
    /// Print JSON, one object per line
    #[arg(long)]
    json: bool,
    #[command(flatten)]
    database: DatabaseArgs,
}

#[derive(Serialize)]
struct Entry {
    #[serde(flatten)]
    asset: Asset,
    /// Missing when no inventory was given.
    #[serde(skip_serializing_if = "Option::is_none")]
    approved: Option<bool>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    details: Vec<(String, String)>,
}

#[derive(Serialize)]
struct Report {
    domain: String,
    scanned: String,
    registration: Option<Registration>,
    assets: Vec<Entry>,
    /// Approved hosts that no scan has found.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    not_found: Vec<String>,
    changes: Vec<Change>,
}

fn load(domain: &str, store: &Store, inventory: Option<&Inventory>) -> Result<Report> {
    let domain = normalize(domain).context("the domain is not valid")?;
    let Some(scanned) = store.last_scan(&domain)? else {
        bail!("{domain} has not been scanned yet. Run: domainatlas discover {domain}");
    };
    let assets = store.assets(&domain, time::now())?;
    let not_found = inventory.map_or_else(Vec::new, |inventory| {
        let known: Vec<&str> = assets.iter().map(|a| a.hostname.as_str()).collect();
        inventory.missing(&known).map(str::to_string).collect()
    });
    let assets = assets
        .into_iter()
        .map(|asset| {
            let row = inventory.and_then(|inventory| inventory.find(&asset.hostname));
            Entry {
                approved: inventory.map(|_| row.is_some()),
                details: match (inventory, row) {
                    (Some(inventory), Some(row)) => inventory
                        .columns
                        .iter()
                        .cloned()
                        .zip(row.iter().cloned())
                        .collect(),
                    _ => Vec::new(),
                },
                asset,
            }
        })
        .collect();
    Ok(Report {
        registration: store.registration(&domain)?,
        changes: store.changes(&domain, 100)?,
        scanned: time::date(scanned),
        domain,
        assets,
        not_found,
    })
}

pub fn run(args: ReportArgs) -> Result<ExitCode> {
    let inventory = args.inventory.as_deref().map(Inventory::read).transpose()?;
    let store = open_store(&args.database)?;
    let report = load(&args.domain, &store, inventory.as_ref())?;
    let mut bytes = Vec::new();
    match args.format {
        Format::Text => write_text(&mut bytes, &report)?,
        Format::Json => {
            serde_json::to_writer_pretty(&mut bytes, &report)?;
            bytes.push(b'\n');
        }
        Format::Csv => write_csv(&mut bytes, &report, inventory.as_ref())?,
        Format::Html => bytes.extend(html(&report).into_bytes()),
    }
    match &args.output {
        Some(path) => {
            std::fs::write(path, bytes)
                .with_context(|| format!("cannot write {}", path.display()))?;
            eprintln!("saved {}", path.display());
        }
        None => io::stdout().lock().write_all(&bytes)?,
    }
    Ok(ExitCode::SUCCESS)
}

pub fn changes(args: ChangesArgs) -> Result<ExitCode> {
    let store = open_store(&args.database)?;
    let domain = normalize(&args.domain).context("the domain is not valid")?;
    if store.last_scan(&domain)?.is_none() {
        bail!("{domain} has not been scanned yet. Run: domainatlas discover {domain}");
    }
    let mut out = io::stdout().lock();
    for change in store.changes(&domain, args.limit)? {
        if args.json {
            serde_json::to_writer(&mut out, &change).map_err(io::Error::from)?;
            writeln!(out)?;
        } else {
            writeln!(out, "{}", change_text(&change))?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn change_text(change: &Change) -> String {
    let mut text = format!(
        "{}\t{}\t{}",
        time::date(change.at),
        change.kind,
        change.hostname
    );
    if change.before.is_some() || change.after.is_some() {
        let side = |value: &Option<String>| value.clone().unwrap_or_else(|| "none".into());
        text += &format!("\t{} -> {}", side(&change.before), side(&change.after));
    }
    text
}

/// Shown after a scan: registration, changes and certificates to renew.
pub fn summarise(store: &Store, domain: &str, changes: &[Change]) -> Result<()> {
    if let Some(found) = store.registration(domain)? {
        let or = |value: &Option<String>| value.clone().unwrap_or_else(|| "unknown".into());
        eprintln!(
            "registrar: {} (domain expires {})",
            or(&found.registrar),
            or(&found.expires)
        );
    }
    let now = time::now();
    for asset in store.assets(domain, now)? {
        if let Some(note) = expiry_note(&asset, now) {
            eprintln!("certificate of {} {note}", asset.hostname);
        }
    }
    if !changes.is_empty() {
        eprintln!("{} changes since the last scan:", changes.len());
        for change in changes.iter().take(20) {
            eprintln!("  {}", change_text(change));
        }
        if changes.len() > 20 {
            eprintln!("  more: domainatlas changes {domain}");
        }
    }
    Ok(())
}

fn expiry_note(asset: &Asset, now: i64) -> Option<String> {
    let until = asset.certificate.as_ref()?.valid_until;
    if asset.lifecycle != Lifecycle::Active || until - now > SOON {
        return None;
    }
    let verb = if until < now {
        "expired on"
    } else {
        "expires on"
    };
    Some(format!("{verb} {}", time::date(until)))
}

fn lifecycle(asset: &Asset) -> &'static str {
    match asset.lifecycle {
        Lifecycle::Active => "active",
        Lifecycle::Gone => "gone",
        Lifecycle::Retired => "retired",
        Lifecycle::Archived => "archived",
    }
}

fn confidence(asset: &Asset) -> &'static str {
    match asset.confidence {
        Confidence::High => "high",
        Confidence::Medium => "medium",
    }
}

fn join<T: ToString>(items: &[T]) -> String {
    items
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn approved(entry: &Entry) -> &'static str {
    match entry.approved {
        Some(true) => "approved",
        Some(false) => "unapproved",
        None => "",
    }
}

fn write_text(out: &mut Vec<u8>, report: &Report) -> Result<()> {
    for entry in &report.assets {
        let asset = &entry.asset;
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}",
            asset.hostname,
            lifecycle(asset),
            join(&asset.addresses),
            provider_text(&asset.networks),
            asset.environment.unwrap_or(""),
            approved(entry),
        )?;
    }
    for name in &report.not_found {
        writeln!(out, "{name}\tnot found\t\t\t\tapproved")?;
    }
    Ok(())
}

/// Spreadsheets run cells that start with these characters as formulas.
fn cell(text: String) -> String {
    if text.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{text}")
    } else {
        text
    }
}

fn write_csv(out: &mut Vec<u8>, report: &Report, inventory: Option<&Inventory>) -> Result<()> {
    let mut writer = csv::Writer::from_writer(out);
    let mut header: Vec<String> = [
        "hostname",
        "lifecycle",
        "confidence",
        "environment",
        "addresses",
        "cnames",
        "provider",
        "networks",
        "country",
        "certificate_issuer",
        "certificate_expires",
        "found_by",
        "first_seen",
        "last_seen",
        "verified",
    ]
    .map(String::from)
    .to_vec();
    let extra = inventory.map_or(&[][..], |inventory| &inventory.columns);
    if inventory.is_some() {
        header.push("approved".into());
        header.extend(extra.iter().cloned().map(cell));
    }
    writer.write_record(&header)?;
    for entry in &report.assets {
        let asset = &entry.asset;
        let unique = |values: Vec<String>| {
            Vec::from_iter(std::collections::BTreeSet::from_iter(values)).join(", ")
        };
        let networks = &asset.networks;
        let certificate = asset.certificate.as_ref();
        let mut row = vec![
            asset.hostname.clone(),
            lifecycle(asset).into(),
            confidence(asset).into(),
            asset.environment.unwrap_or("").into(),
            join(&asset.addresses),
            asset.cnames.join(", "),
            provider_text(networks),
            unique(
                networks
                    .iter()
                    .filter_map(|n| Some(format!("AS{}", n.asn?)))
                    .collect(),
            ),
            unique(networks.iter().filter_map(|n| n.country.clone()).collect()),
            certificate.map(|c| c.issuer.clone()).unwrap_or_default(),
            certificate
                .map(|c| time::date(c.valid_until))
                .unwrap_or_default(),
            Vec::from_iter(asset.found_by.iter().cloned()).join(", "),
            time::date(asset.first_seen),
            time::date(asset.last_seen),
            time::date(asset.verified),
        ];
        if inventory.is_some() {
            row.push(
                if entry.approved == Some(true) {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            );
            row.extend(entry.details.iter().map(|(_, value)| value.clone()));
        }
        row.resize(header.len(), String::new());
        writer.write_record(row.into_iter().map(cell))?;
    }
    for name in &report.not_found {
        let mut row = vec![name.clone(), "not found".into()];
        row.resize(header.len(), String::new());
        row[15] = "yes".into();
        if let Some(values) = inventory.and_then(|inventory| inventory.find(name)) {
            for (slot, value) in row[16..].iter_mut().zip(values) {
                *slot = value.clone();
            }
        }
        writer.write_record(row.into_iter().map(cell))?;
    }
    writer.flush()?;
    Ok(())
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// One file with no outside links, so it works offline and leaks nothing.
fn html(report: &Report) -> String {
    let now = time::now();
    let active = report
        .assets
        .iter()
        .filter(|e| e.asset.lifecycle == Lifecycle::Active);
    let count = |test: &dyn Fn(&Entry) -> bool| active.clone().filter(|e| test(e)).count();
    let mut cards = vec![
        ("Active hosts", count(&|_| true)),
        ("With an address", count(&|e| !e.asset.addresses.is_empty())),
        ("No longer active", report.assets.len() - count(&|_| true)),
        (
            "Certificates to renew",
            count(&|e| expiry_note(&e.asset, now).is_some()),
        ),
    ];
    if report.assets.iter().any(|e| e.approved.is_some()) {
        cards.push(("Unapproved", count(&|e| e.approved == Some(false))));
    }
    let cards: String = cards
        .iter()
        .map(|(name, value)| format!("<div class=card><b>{value}</b>{name}</div>"))
        .collect();

    let registration = report.registration.as_ref().map_or_else(String::new, |r| {
        let or = |value: &Option<String>| escape(value.as_deref().unwrap_or("unknown"));
        format!(
            "<p>Registrar: {} · Registered: {} · Expires: {}</p>",
            or(&r.registrar),
            or(&r.registered),
            or(&r.expires)
        )
    });

    let with_inventory = report.assets.iter().any(|e| e.approved.is_some());
    let mut rows = String::new();
    for entry in &report.assets {
        let asset = &entry.asset;
        let certificate = asset.certificate.as_ref().map_or_else(String::new, |c| {
            let class = if expiry_note(asset, now).is_some() {
                " class=warn"
            } else {
                ""
            };
            format!(
                "<span{class}>{}</span><small>{}</small>",
                time::date(c.valid_until),
                escape(&c.issuer)
            )
        });
        let address = asset
            .addresses
            .first()
            .map(ToString::to_string)
            .unwrap_or_default();
        let more = asset.addresses.len().saturating_sub(1);
        let more = if more > 0 {
            format!("<small>+{more} more</small>")
        } else {
            String::new()
        };
        let alias = asset.cnames.first().map_or_else(String::new, |c| {
            format!("<small>alias of {}</small>", escape(c))
        });
        rows += &format!(
            "<tr><td>{}{alias}</td><td>{}</td><td>{address}{more}</td><td>{}</td><td>{}</td><td>{certificate}</td><td class=date>{}</td><td class=date>{}</td>",
            escape(&asset.hostname),
            lifecycle(asset),
            escape(&provider_text(&asset.networks)),
            asset.environment.unwrap_or(""),
            time::date(asset.first_seen),
            time::date(asset.last_seen),
        );
        if with_inventory {
            let class = if entry.approved == Some(false) {
                " class=warn"
            } else {
                ""
            };
            let details: String = entry
                .details
                .iter()
                .filter(|(_, value)| !value.is_empty())
                .map(|(key, value)| format!("<small>{}: {}</small>", escape(key), escape(value)))
                .collect();
            rows += &format!("<td><span{class}>{}</span>{details}</td>", approved(entry));
        }
        rows += "</tr>\n";
    }
    let extra = if with_inventory {
        "<th>Inventory</th>"
    } else {
        ""
    };
    let changes: String = report
        .changes
        .iter()
        .map(|change| {
            let cells = change_text(change);
            let mut parts = cells.split('\t').map(escape).collect::<Vec<_>>();
            parts.resize(4, String::new());
            format!("<tr><td>{}</td></tr>\n", parts.join("</td><td>"))
        })
        .collect();
    let changes = if changes.is_empty() {
        "<p>No changes recorded yet. They appear from the second scan on.</p>".to_string()
    } else {
        format!("<table><tr><th>Date<th>Change<th>Host<th>Detail</tr>{changes}</table>")
    };
    let missing = if report.not_found.is_empty() {
        String::new()
    } else {
        let names: String = report
            .not_found
            .iter()
            .map(|n| format!("<li>{}</li>", escape(n)))
            .collect();
        format!("<h2>Approved but not found</h2><ul>{names}</ul>")
    };

    let domain = escape(&report.domain);
    format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{domain} - DomainAtlas</title>
<style>
:root{{color-scheme:light dark;--line:#8884;--green:#0a8f58}}
body{{font:15px/1.5 system-ui,sans-serif;margin:0 auto;padding:24px;max-width:1300px}}
h1{{margin:0}} h2{{margin-top:32px}}
.cards{{display:flex;flex-wrap:wrap;gap:12px;margin:20px 0}}
.card{{border:1px solid var(--line);border-radius:8px;padding:10px 16px}}
.card b{{display:block;font-size:26px;color:var(--green)}}
.scroll{{overflow-x:auto}}
table{{border-collapse:collapse;width:100%}}
th,td{{text-align:left;vertical-align:top;padding:7px 10px;border-bottom:1px solid var(--line)}}
small{{display:block;opacity:.7;overflow-wrap:anywhere}}
.date{{white-space:nowrap}}
.warn{{color:#c2410c;font-weight:600}}
input{{font:inherit;padding:8px 12px;width:min(420px,100%);box-sizing:border-box;border:1px solid var(--line);border-radius:8px}}
</style></head><body>
<h1>{domain}</h1><p>Last scan: {scanned}. Made with DomainAtlas.</p>{registration}
<div class="cards">{cards}</div>
<label>Filter <input id="filter" type="search" placeholder="name, provider, status"></label>
<div class="scroll"><table id="hosts"><thead><tr><th>Host</th><th>Status</th><th>Address</th><th>Provider</th><th>Environment (guess)</th><th>Certificate until</th><th>First seen</th><th>Last seen</th>{extra}</tr></thead><tbody>
{rows}</tbody></table></div>
{missing}
<h2>Changes</h2><div class="scroll">{changes}</div>
<script>
const rows=[...document.querySelectorAll('#hosts tbody tr')];
document.getElementById('filter').addEventListener('input',e=>{{const q=e.target.value.toLowerCase();
for(const r of rows)r.hidden=!r.textContent.toLowerCase().includes(q)}});
</script></body></html>
"#,
        scanned = report.scanned,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use domainatlas_discover::{Certificate, Host, Status};
    use domainatlas_store::Scan;
    use std::collections::{BTreeMap, BTreeSet};

    fn store() -> Store {
        let host = Host {
            hostname: "www.example.com".into(),
            status: Status::Confirmed,
            addresses: vec!["1.1.1.1".parse().unwrap()],
            cnames: Vec::new(),
            found_by: BTreeSet::from(["crtsh"]),
            certificate: Some(Ok(Certificate {
                issuer: "=cmd <script>alert(1)</script>".into(),
                valid_from: 0,
                valid_until: 86_400,
                names: Vec::new(),
            })),
            error: None,
        };
        let mut store = Store::in_memory().unwrap();
        let scan = Scan {
            domain: "example.com",
            at: time::now(),
            hosts: &[host],
            networks: &BTreeMap::new(),
            registration: None,
        };
        store.save(&scan).unwrap();
        store
    }

    #[test]
    fn output_is_safe_to_open() {
        let report = load("example.com", &store(), None).unwrap();
        let page = html(&report);
        assert!(
            !page.contains("<script>alert"),
            "certificate text must be escaped"
        );
        assert!(page.contains("www.example.com"));
        let mut out = Vec::new();
        write_csv(&mut out, &report, None).unwrap();
        assert!(String::from_utf8(out).unwrap().contains(",'=cmd"));
    }

    #[test]
    fn warns_about_certificates() {
        let report = load("example.com", &store(), None).unwrap();
        let note = expiry_note(&report.assets[0].asset, time::now());
        assert_eq!(note.as_deref(), Some("expired on 1970-01-02"));
    }

    #[test]
    fn unknown_domains_are_explained() {
        let error = load("other.com", &store(), None).err().unwrap();
        assert!(error.to_string().contains("has not been scanned"));
    }
}
