//! Local history of every scan, in one SQLite file.
//!
//! Names from sources are kept even when they no longer exist, because they
//! feed the next scan. Guesses that did not exist are not kept.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;

use domainatlas_discover::{Certificate, Host, Network, Registration, Status};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};

pub mod time;

const DAY: i64 = 86_400;
const RETIRED_AFTER: i64 = 30 * DAY;
const ARCHIVED_AFTER: i64 = 180 * DAY;
const VERSION: i32 = 1;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("cannot create the database folder: {0}")]
    Folder(#[from] std::io::Error),
    #[error("stored data is damaged: {0}")]
    Data(#[from] serde_json::Error),
    #[error("the database was made by a newer version of DomainAtlas")]
    Newer,
}

type Result<T> = std::result::Result<T, StoreError>;

/// Where a host is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lifecycle {
    Active,
    /// It was live before and stopped resolving less than 30 days ago.
    Gone,
    /// Gone for 30 days or more.
    Retired,
    /// Gone for 180 days or more.
    Archived,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// DNS proves the name.
    High,
    /// A wildcard hides the proof, but a source names it.
    Medium,
}

/// One host with everything known about it.
#[derive(Debug, Clone, Serialize)]
pub struct Asset {
    pub hostname: String,
    pub lifecycle: Lifecycle,
    pub confidence: Confidence,
    /// Guessed from the name, such as `-stg`.
    pub environment: Option<&'static str>,
    pub addresses: Vec<IpAddr>,
    pub cnames: Vec<String>,
    pub networks: Vec<Network>,
    pub certificate: Option<Certificate>,
    pub found_by: BTreeSet<String>,
    /// Seconds since 1970, like all times here.
    pub first_seen: i64,
    pub last_seen: i64,
    /// Last time DNS gave a clear answer about this name.
    pub verified: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    pub at: i64,
    pub hostname: String,
    /// `new`, `gone`, `returned`, `alias` or `network`.
    pub kind: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

/// Results of one scan.
#[derive(Debug)]
pub struct Scan<'a> {
    pub domain: &'a str,
    pub at: i64,
    pub hosts: &'a [Host],
    pub networks: &'a BTreeMap<String, Vec<Network>>,
    pub registration: Option<&'a Registration>,
}

#[derive(Debug)]
pub struct Store {
    connection: Connection,
}

struct Row {
    live: bool,
    gone_since: Option<i64>,
    first_seen: Option<i64>,
    cnames: Vec<String>,
    networks: Vec<Network>,
    found_by: BTreeSet<String>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(folder) = path.parent().filter(|f| !f.as_os_str().is_empty()) {
            std::fs::create_dir_all(folder)?;
        }
        Self::prepare(Connection::open(path)?)
    }

    pub fn in_memory() -> Result<Self> {
        Self::prepare(Connection::open_in_memory()?)
    }

    fn prepare(connection: Connection) -> Result<Self> {
        connection.busy_timeout(std::time::Duration::from_secs(10))?;
        let version: i32 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version > VERSION {
            return Err(StoreError::Newer);
        }
        connection.execute_batch(&format!(
            "BEGIN;
             CREATE TABLE IF NOT EXISTS hosts (
                 domain TEXT NOT NULL,
                 hostname TEXT NOT NULL,
                 live INTEGER NOT NULL,
                 confidence TEXT,
                 first_seen INTEGER,
                 last_seen INTEGER,
                 gone_since INTEGER,
                 verified INTEGER NOT NULL,
                 addresses TEXT NOT NULL,
                 cnames TEXT NOT NULL,
                 networks TEXT NOT NULL,
                 certificate TEXT,
                 found_by TEXT NOT NULL,
                 PRIMARY KEY (domain, hostname)
             ) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS changes (
                 id INTEGER PRIMARY KEY,
                 domain TEXT NOT NULL,
                 at INTEGER NOT NULL,
                 hostname TEXT NOT NULL,
                 kind TEXT NOT NULL,
                 before TEXT,
                 after TEXT
             );
             CREATE INDEX IF NOT EXISTS changes_domain ON changes (domain, at);
             CREATE TABLE IF NOT EXISTS domains (
                 domain TEXT PRIMARY KEY,
                 scans INTEGER NOT NULL,
                 last_scan INTEGER NOT NULL,
                 registration TEXT
             );
             PRAGMA user_version = {VERSION};
             COMMIT;"
        ))?;
        Ok(Self { connection })
    }

    /// Every name kept for this domain, live or not.
    pub fn names(&self, domain: &str) -> Result<Vec<String>> {
        let mut query = self
            .connection
            .prepare("SELECT hostname FROM hosts WHERE domain = ?1")?;
        let names = query.query_map([domain], |row| row.get(0))?;
        Ok(names.collect::<std::result::Result<_, _>>()?)
    }

    /// Time of the last scan, or `None` when there was none.
    pub fn last_scan(&self, domain: &str) -> Result<Option<i64>> {
        Ok(self
            .connection
            .query_row(
                "SELECT last_scan FROM domains WHERE domain = ?1",
                [domain],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn registration(&self, domain: &str) -> Result<Option<Registration>> {
        let text: Option<Option<String>> = self
            .connection
            .query_row(
                "SELECT registration FROM domains WHERE domain = ?1",
                [domain],
                |r| r.get(0),
            )
            .optional()?;
        Ok(text
            .flatten()
            .map(|text| serde_json::from_str(&text))
            .transpose()?)
    }

    /// Saves a scan and returns what changed since the previous one. The first
    /// scan of a domain is the starting point and reports no changes.
    pub fn save(&mut self, scan: &Scan<'_>) -> Result<Vec<Change>> {
        let first = self.last_scan(scan.domain)?.is_none();
        let transaction = self.connection.transaction()?;
        let mut changes = Vec::new();
        for host in scan.hosts {
            save_host(&transaction, scan, host, &mut changes)?;
        }
        if first {
            changes.clear();
        }
        for change in &changes {
            transaction.execute(
                "INSERT INTO changes (domain, at, hostname, kind, before, after)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    scan.domain,
                    change.at,
                    change.hostname,
                    change.kind,
                    change.before,
                    change.after
                ],
            )?;
        }
        let registration = scan.registration.map(serde_json::to_string).transpose()?;
        transaction.execute(
            "INSERT INTO domains (domain, scans, last_scan, registration) VALUES (?1, 1, ?2, ?3)
             ON CONFLICT (domain) DO UPDATE SET scans = scans + 1, last_scan = excluded.last_scan,
                 registration = COALESCE(excluded.registration, registration)",
            params![scan.domain, scan.at, registration],
        )?;
        transaction.commit()?;
        Ok(changes)
    }

    /// Hosts that are live or were live before.
    pub fn assets(&self, domain: &str, now: i64) -> Result<Vec<Asset>> {
        let mut query = self.connection.prepare(
            "SELECT hostname, confidence, first_seen, last_seen, gone_since, verified, addresses,
                    cnames, networks, certificate, found_by
             FROM hosts WHERE domain = ?1 AND first_seen IS NOT NULL ORDER BY hostname",
        )?;
        let mut rows = query.query([domain])?;
        let mut assets = Vec::new();
        while let Some(row) = rows.next()? {
            let hostname: String = row.get(0)?;
            let confidence: Option<String> = row.get(1)?;
            let gone: Option<i64> = row.get(4)?;
            let certificate: Option<String> = row.get(9)?;
            let json = |index: usize| row.get::<_, String>(index);
            assets.push(Asset {
                lifecycle: match gone.map(|since| now - since) {
                    None => Lifecycle::Active,
                    Some(age) if age >= ARCHIVED_AFTER => Lifecycle::Archived,
                    Some(age) if age >= RETIRED_AFTER => Lifecycle::Retired,
                    Some(_) => Lifecycle::Gone,
                },
                confidence: match confidence.as_deref() {
                    Some("medium") => Confidence::Medium,
                    _ => Confidence::High,
                },
                environment: environment(&hostname, domain),
                hostname,
                first_seen: row.get(2)?,
                last_seen: row.get(3)?,
                verified: row.get(5)?,
                addresses: serde_json::from_str(&json(6)?)?,
                cnames: serde_json::from_str(&json(7)?)?,
                networks: serde_json::from_str(&json(8)?)?,
                certificate: certificate.map(|c| serde_json::from_str(&c)).transpose()?,
                found_by: serde_json::from_str(&json(10)?)?,
            });
        }
        Ok(assets)
    }

    /// Newest changes first.
    pub fn changes(&self, domain: &str, limit: usize) -> Result<Vec<Change>> {
        let mut query = self.connection.prepare(
            "SELECT at, hostname, kind, before, after FROM changes WHERE domain = ?1
             ORDER BY at DESC, id LIMIT ?2",
        )?;
        let changes = query.query_map(params![domain, limit as i64], |row| {
            Ok(Change {
                at: row.get(0)?,
                hostname: row.get(1)?,
                kind: row.get(2)?,
                before: row.get(3)?,
                after: row.get(4)?,
            })
        })?;
        Ok(changes.collect::<std::result::Result<_, _>>()?)
    }
}

fn load(transaction: &Transaction<'_>, domain: &str, hostname: &str) -> Result<Option<Row>> {
    let raw = transaction
        .query_row(
            "SELECT live, gone_since, first_seen, cnames, networks, found_by
             FROM hosts WHERE domain = ?1 AND hostname = ?2",
            [domain, hostname],
            |row| {
                Ok((
                    row.get::<_, bool>(0)?,
                    row.get::<_, Option<i64>>(1)?,
                    row.get::<_, Option<i64>>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                ))
            },
        )
        .optional()?;
    raw.map(
        |(live, gone_since, first_seen, cnames, networks, found_by)| {
            Ok(Row {
                live,
                gone_since,
                first_seen,
                cnames: serde_json::from_str(&cnames)?,
                networks: serde_json::from_str(&networks)?,
                found_by: serde_json::from_str(&found_by)?,
            })
        },
    )
    .transpose()
}

/// The last two labels of an alias. Load balancers rotate the part before them,
/// as in `lb-a.example.net` and `lb-b.example.net`.
fn service(alias: &str) -> &str {
    alias
        .rmatch_indices('.')
        .nth(1)
        .map_or(alias, |(at, _)| &alias[at + 1..])
}

/// Provider names, which stay the same when a CDN rotates its addresses.
fn providers(networks: &[Network]) -> BTreeSet<String> {
    networks
        .iter()
        .filter_map(|n| n.provider.clone().or_else(|| Some(format!("AS{}", n.asn?))))
        .collect()
}

fn save_host(
    transaction: &Transaction<'_>,
    scan: &Scan<'_>,
    host: &Host,
    changes: &mut Vec<Change>,
) -> Result<()> {
    let before = load(transaction, scan.domain, &host.hostname)?;
    let mut change = |kind: &str, before: Option<String>, after: Option<String>| {
        changes.push(Change {
            at: scan.at,
            hostname: host.hostname.clone(),
            kind: kind.to_string(),
            before,
            after,
        });
    };

    let mut found_by: BTreeSet<String> = host.found_by.iter().map(|s| s.to_string()).collect();
    if let Some(row) = &before {
        found_by.extend(row.found_by.iter().cloned());
        found_by.remove("history");
    }
    let found_by = serde_json::to_string(&found_by)?;

    if !host.is_live() {
        match before {
            // A failed lookup proves nothing, so the stored state stays.
            Some(_) if host.status != Status::NotFound => {}
            Some(row) => {
                if row.live {
                    change("gone", None, None);
                }
                transaction.execute(
                    "UPDATE hosts SET live = 0, verified = ?3, gone_since = ?4
                     WHERE domain = ?1 AND hostname = ?2",
                    params![
                        scan.domain,
                        host.hostname,
                        scan.at,
                        row.first_seen.and(row.gone_since.or(Some(scan.at))),
                    ],
                )?;
            }
            None if host.has_evidence() => {
                transaction.execute(
                    "INSERT INTO hosts (domain, hostname, live, verified, addresses, cnames, networks, found_by)
                     VALUES (?1, ?2, 0, ?3, '[]', '[]', '[]', ?4)",
                    params![scan.domain, host.hostname, scan.at, found_by],
                )?;
            }
            None => {}
        }
        return Ok(());
    }

    let mut networks = scan
        .networks
        .get(&host.hostname)
        .cloned()
        .unwrap_or_default();
    match &before {
        Some(row) if row.live => {
            let (old_alias, new_alias) = (row.cnames.first(), host.cnames.first());
            if old_alias.map(|a| service(a)) != new_alias.map(|a| service(a)) {
                change("alias", old_alias.cloned(), new_alias.cloned());
            }
            // An empty lookup may be a failure, so it does not count as a move.
            // Behind an unchanged alias, a provider may switch CDNs at any time.
            let (old, new) = (providers(&row.networks), providers(&networks));
            let same_alias = old_alias.is_some() && old_alias == new_alias;
            if !old.is_empty() && !new.is_empty() && old != new && !same_alias {
                let text = |set: BTreeSet<String>| Some(Vec::from_iter(set).join(", "));
                change("network", text(old), text(new));
            }
            if networks.is_empty() && !host.addresses.is_empty() {
                networks = row.networks.clone();
            }
        }
        Some(row) if row.first_seen.is_some() => change("returned", None, None),
        _ => change("new", None, None),
    }
    let certificate = match &host.certificate {
        Some(Ok(certificate)) => Some(serde_json::to_string(certificate)?),
        _ => None,
    };
    let confidence = if host.status == Status::Likely {
        "medium"
    } else {
        "high"
    };
    transaction.execute(
        "INSERT INTO hosts (domain, hostname, live, confidence, first_seen, last_seen, verified,
                            addresses, cnames, networks, certificate, found_by)
         VALUES (?1, ?2, 1, ?3, ?4, ?4, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT (domain, hostname) DO UPDATE SET
             live = 1, gone_since = NULL, confidence = excluded.confidence,
             first_seen = COALESCE(first_seen, excluded.first_seen),
             last_seen = excluded.last_seen, verified = excluded.verified,
             addresses = excluded.addresses, cnames = excluded.cnames,
             networks = excluded.networks,
             certificate = COALESCE(excluded.certificate, certificate),
             found_by = excluded.found_by",
        params![
            scan.domain,
            host.hostname,
            confidence,
            scan.at,
            serde_json::to_string(&host.addresses)?,
            serde_json::to_string(&host.cnames)?,
            serde_json::to_string(&networks)?,
            certificate,
            found_by,
        ],
    )?;
    Ok(())
}

/// Guesses the environment from whole words in the name.
pub fn environment(hostname: &str, domain: &str) -> Option<&'static str> {
    let prefix = hostname.strip_suffix(domain)?;
    let words: Vec<&str> = prefix
        .split(['.', '-', '_'])
        .map(|word| word.trim_end_matches(|c: char| c.is_ascii_digit()))
        .collect();
    let has = |list: &[&str]| words.iter().any(|word| list.contains(word));
    // Checked in this order, because `preprod` systems often mention `prod` too.
    if has(&[
        "stg", "stage", "staging", "preprod", "pre", "uat", "preview",
    ]) {
        Some("staging")
    } else if has(&["test", "tst", "testing", "qa", "sandbox", "perf"]) {
        Some("testing")
    } else if has(&["dev", "devel", "development", "eng", "local"]) {
        Some("development")
    } else if has(&["prod", "prd", "production", "live"]) {
        Some("production")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use domainatlas_discover::Role;

    fn host(name: &str, status: Status, by: &'static str) -> Host {
        Host {
            hostname: format!("{name}.example.com"),
            status,
            addresses: vec!["1.1.1.1".parse().unwrap()],
            cnames: Vec::new(),
            found_by: BTreeSet::from([by]),
            certificate: None,
            error: None,
        }
    }

    fn network(provider: &str) -> Network {
        Network {
            ip: "1.1.1.1".parse().unwrap(),
            role: Role::Host,
            provider: Some(provider.into()),
            asn: Some(1),
            prefix: None,
            country: None,
        }
    }

    fn save(store: &mut Store, at: i64, hosts: &[Host], provider: &str) -> Vec<(String, String)> {
        let networks = hosts
            .iter()
            .map(|h| (h.hostname.clone(), vec![network(provider)]))
            .collect();
        let scan = Scan {
            domain: "example.com",
            at,
            hosts,
            networks: &networks,
            registration: None,
        };
        let changes = store.save(&scan).unwrap();
        changes
            .into_iter()
            .map(|c| (c.hostname.replace(".example.com", ""), c.kind))
            .collect()
    }

    fn pair(a: &str, b: &str) -> (String, String) {
        (a.into(), b.into())
    }

    #[test]
    fn follows_a_host_through_its_life() {
        use Status::*;
        let mut store = Store::in_memory().unwrap();
        let day = |n: i64| n * DAY;
        assert_eq!(
            save(&mut store, day(1), &[host("a", Confirmed, "crtsh")], "X"),
            []
        );
        let hosts = [host("a", Confirmed, "thc"), host("b", Confirmed, "guess")];
        assert_eq!(save(&mut store, day(2), &hosts, "X"), [pair("b", "new")]);
        // A failed lookup must not make a host disappear.
        assert_eq!(
            save(&mut store, day(3), &[host("a", Failed, "history")], "X"),
            []
        );
        assert_eq!(
            store.assets("example.com", day(3)).unwrap()[0].lifecycle,
            Lifecycle::Active
        );
        let gone = [host("a", NotFound, "history")];
        assert_eq!(save(&mut store, day(4), &gone, "X"), [pair("a", "gone")]);
        assert_eq!(save(&mut store, day(5), &gone, "X"), []);

        let state = |now| store.assets("example.com", now).unwrap()[0].clone();
        assert_eq!(state(day(5)).lifecycle, Lifecycle::Gone);
        assert_eq!(state(day(34)).lifecycle, Lifecycle::Retired);
        assert_eq!(state(day(184)).lifecycle, Lifecycle::Archived);
        assert_eq!(
            (state(day(5)).first_seen, state(day(5)).last_seen),
            (day(1), day(2))
        );
        assert_eq!(Vec::from_iter(state(day(5)).found_by), ["crtsh", "thc"]);

        let back = [host("a", Confirmed, "history")];
        assert_eq!(
            save(&mut store, day(6), &back, "X"),
            [pair("a", "returned")]
        );
        assert_eq!(
            store.assets("example.com", day(6)).unwrap()[0].first_seen,
            day(1)
        );
        assert_eq!(store.changes("example.com", 10).unwrap().len(), 3);
    }

    #[test]
    fn notices_moves() {
        let mut store = Store::in_memory().unwrap();
        let mut a = host("a", Status::Confirmed, "crtsh");
        save(&mut store, 1, std::slice::from_ref(&a), "X");
        assert_eq!(
            save(&mut store, 2, std::slice::from_ref(&a), "Y"),
            [pair("a", "network")]
        );
        a.cnames = vec!["cdn.net".into()];
        assert_eq!(
            save(&mut store, 3, std::slice::from_ref(&a), "Y"),
            [pair("a", "alias")]
        );
        // Rotation inside one service is not a change.
        a.cnames = vec!["lb-1.lb.net".into()];
        save(&mut store, 4, std::slice::from_ref(&a), "Y");
        a.cnames = vec!["lb-2.lb.net".into()];
        assert_eq!(save(&mut store, 5, std::slice::from_ref(&a), "Y"), []);
        assert_eq!(
            save(&mut store, 6, &[a], "Z"),
            [],
            "a CDN switch behind the same alias"
        );
    }

    #[test]
    fn keeps_dead_names_only_with_evidence() {
        let mut store = Store::in_memory().unwrap();
        let hosts = [
            host("old", Status::NotFound, "crtsh"),
            host("junk", Status::NotFound, "guess"),
        ];
        save(&mut store, 1, &hosts, "X");
        assert_eq!(store.names("example.com").unwrap(), ["old.example.com"]);
        assert!(
            store.assets("example.com", 1).unwrap().is_empty(),
            "it was never live"
        );
        assert!(store.names("other.com").unwrap().is_empty());
        let alive = [host("old", Status::Confirmed, "history")];
        assert_eq!(save(&mut store, 2, &alive, "X"), [pair("old", "new")]);
    }

    #[test]
    fn refuses_a_newer_database() {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch("PRAGMA user_version = 99")
            .unwrap();
        assert!(matches!(Store::prepare(connection), Err(StoreError::Newer)));
    }

    #[test]
    fn labels_environments() {
        let env = |name: &str| environment(&format!("{name}.example.com"), "example.com");
        assert_eq!(env("api-stg"), Some("staging"));
        assert_eq!(env("dev2.shop"), Some("development"));
        assert_eq!(env("qa1"), Some("testing"));
        assert_eq!(env("x.prd.cloud"), Some("production"));
        assert_eq!(env("device"), None);
    }
}
