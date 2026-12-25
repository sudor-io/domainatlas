//! Wildcard detection.
//!
//! A DNS wildcard answers for names nobody created, so an answer alone does not
//! prove a name exists. Random labels are queried beside the candidate, under
//! the same parent. That one level is enough: if a wildcard higher up covers the
//! candidate, it covers its random neighbours too.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use futures_util::future::try_join_all;
use rand::RngExt;
use tokio::sync::OnceCell;

use crate::client::{LookupError, RecordType, Reply};
use crate::pool::Pool;

const PROBES: usize = 3;
/// Extra probes when a wildcard hands out different addresses each time.
const MAX_EXTRA_PROBES: usize = 32;
/// Stop once this many extra probes in a row show nothing new.
const QUIET_PROBES: usize = 8;

pub(crate) fn random_label() -> String {
    const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::rng();
    (0..16)
        .map(|i| {
            let range = if i == 0 { 26 } else { LETTERS.len() };
            char::from(LETTERS[rng.random_range(0..range)])
        })
        .collect()
}

/// Everything known about one name from its A and AAAA lookups.
#[derive(Debug, Clone, Default)]
pub(crate) struct Answers {
    pub missing: bool,
    pub cnames: Vec<String>,
    pub addresses: BTreeSet<IpAddr>,
    /// The resolvers that sent these answers.
    pub servers: BTreeSet<SocketAddr>,
    /// Set when one of the two lookups failed.
    pub partial: Option<String>,
}

impl Answers {
    pub(crate) fn join(
        a: Result<Reply, LookupError>,
        aaaa: Result<Reply, LookupError>,
    ) -> Result<Self, LookupError> {
        let (replies, partial) = match (a, aaaa) {
            (Ok(a), Ok(b)) => (vec![a, b], None),
            (Ok(r), Err(e)) | (Err(e), Ok(r)) => (vec![r], Some(e.to_string())),
            (Err(e), Err(_)) => return Err(e),
        };
        Ok(Self {
            missing: replies.iter().all(Reply::is_missing),
            cnames: replies
                .iter()
                .map(|r| &r.cnames)
                .max_by_key(|c| c.len())
                .cloned()
                .unwrap_or_default(),
            addresses: replies
                .iter()
                .flat_map(|r| r.addresses.iter().copied())
                .collect(),
            servers: replies.iter().map(|r| r.server).collect(),
            partial,
        })
    }
}

async fn addresses_at(pool: &Pool, server: SocketAddr, name: &str) -> Result<Answers, LookupError> {
    let (a, aaaa) = tokio::join!(
        pool.lookup_at(server, name, RecordType::A),
        pool.lookup_at(server, name, RecordType::AAAA)
    );
    Answers::join(a, aaaa)
}

pub(crate) async fn addresses(pool: &Pool, name: &str) -> Result<Answers, LookupError> {
    let (a, aaaa) = tokio::join!(
        pool.lookup(name, RecordType::A),
        pool.lookup(name, RecordType::AAAA)
    );
    Answers::join(a, aaaa)
}

/// What random names under a parent answer with.
#[derive(Debug, Clone, Default)]
pub struct Wildcard {
    /// First CNAME target per probe, with the probe's label replaced by `*`.
    /// `None` stands for a probe without a CNAME.
    aliases: BTreeSet<Option<String>>,
    addresses: BTreeSet<IpAddr>,
    /// At least one probe existed but had no address.
    empty: bool,
    rotating: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Match {
    /// The candidate differs from the wildcard, so it has its own record.
    Distinct,
    /// The candidate looks the same as a random name.
    Same,
    /// The candidate and random names both come back empty. Some DNS hosts
    /// answer this way for every missing name.
    Empty,
}

fn same_network(a: &IpAddr, b: &IpAddr) -> bool {
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => a.octets()[..3] == b.octets()[..3],
        (IpAddr::V6(a), IpAddr::V6(b)) => a.segments()[..3] == b.segments()[..3],
        _ => false,
    }
}

impl Wildcard {
    /// False when random names only get empty replies.
    pub(crate) fn answers(&self) -> bool {
        !self.addresses.is_empty() || self.aliases.iter().any(Option::is_some)
    }

    fn add(&mut self, label: &str, answers: &Answers) -> bool {
        let alias = answers
            .cnames
            .first()
            .map(|target| target.replace(label, "*"));
        let mut new = self.aliases.insert(alias);
        for address in &answers.addresses {
            new |= self.addresses.insert(*address);
        }
        self.empty |= answers.addresses.is_empty();
        new
    }

    /// Compares a candidate's answers with the wildcard's.
    pub(crate) fn compare(&self, label: &str, answers: &Answers) -> Match {
        let alias = answers.cnames.first();
        let alias_matches = self
            .aliases
            .iter()
            .any(|known| known.as_ref().map(|k| k.replace('*', label)).as_ref() == alias);
        // When every probe agrees on the CNAME, a different one is proof of a
        // separate record, even if both end at the same address.
        if self.aliases.len() == 1 && !alias_matches {
            return Match::Distinct;
        }
        if alias.is_some() && alias_matches {
            return Match::Same;
        }
        if answers.addresses.is_empty() {
            return if self.empty {
                Match::Empty
            } else {
                Match::Distinct
            };
        }
        let overlaps = answers.addresses.iter().any(|ip| {
            self.addresses.contains(ip)
                || (self.rotating && self.addresses.iter().any(|known| same_network(ip, known)))
        });
        if overlaps {
            Match::Same
        } else {
            Match::Distinct
        }
    }
}

/// A zone, and the one resolver it was tested at. No resolver means any.
type Place = (String, Option<SocketAddr>);

/// Finds wildcards and remembers the result for each parent name.
#[derive(Debug)]
pub struct Detector {
    pool: Arc<Pool>,
    known: Mutex<HashMap<Place, Arc<OnceCell<Option<Wildcard>>>>>,
}

impl Detector {
    pub fn new(pool: Arc<Pool>) -> Self {
        Self {
            pool,
            known: Mutex::default(),
        }
    }

    /// Returns `None` when random names under `parent` do not exist.
    pub async fn check(&self, parent: &str) -> Result<Option<Wildcard>, LookupError> {
        self.remembered(parent, None).await
    }

    /// The same test at one resolver. Resolvers can disagree: for some zones one
    /// answers every name while another says that none exist.
    pub(crate) async fn check_at(
        &self,
        parent: &str,
        server: SocketAddr,
    ) -> Result<Option<Wildcard>, LookupError> {
        self.remembered(parent, Some(server)).await
    }

    /// True when an earlier test found that random names get a real answer.
    pub(crate) fn seen_answering(&self, parent: &str) -> bool {
        let known = self.known.lock().unwrap_or_else(|e| e.into_inner());
        self.pool
            .addresses()
            .into_iter()
            .map(Some)
            .chain([None])
            .filter_map(|server| known.get(&(parent.to_string(), server))?.get()?.as_ref())
            .any(Wildcard::answers)
    }

    async fn remembered(
        &self,
        parent: &str,
        server: Option<SocketAddr>,
    ) -> Result<Option<Wildcard>, LookupError> {
        let cell = {
            let mut known = self.known.lock().unwrap_or_else(|e| e.into_inner());
            known
                .entry((parent.to_string(), server))
                .or_default()
                .clone()
        };
        // Errors are not remembered, so the next candidate tries again.
        cell.get_or_try_init(|| self.probe(parent, server))
            .await
            .cloned()
    }

    async fn ask(
        &self,
        parent: &str,
        server: Option<SocketAddr>,
    ) -> Result<(String, Answers), LookupError> {
        let label = random_label();
        let name = format!("{label}.{parent}");
        if name.len() > 253 {
            // No room for a probe, so this parent cannot be tested.
            return Err(LookupError::BadName("no room for a wildcard probe".into()));
        }
        let answers = match server {
            Some(server) => addresses_at(&self.pool, server, &name).await?,
            None => addresses(&self.pool, &name).await?,
        };
        // Half an answer could hide the very addresses we need to compare.
        match answers.partial {
            Some(reason) => Err(LookupError::BadReply(reason)),
            None => Ok((label, answers)),
        }
    }

    async fn probe(
        &self,
        parent: &str,
        server: Option<SocketAddr>,
    ) -> Result<Option<Wildcard>, LookupError> {
        // One probe is enough to see whether a resolver differs from the rest.
        if server.is_some() && self.ask(parent, server).await?.1.missing {
            return Ok(None);
        }
        let first = try_join_all((0..PROBES).map(|_| self.ask(parent, server))).await?;
        let hits: Vec<_> = first.into_iter().filter(|(_, a)| !a.missing).collect();
        if hits.is_empty() {
            return Ok(None);
        }
        let mut wildcard = Wildcard::default();
        for (label, answers) in &hits {
            wildcard.add(label, answers);
        }
        wildcard.rotating = wildcard.aliases.len() > 1
            || hits.iter().any(|(_, a)| a.addresses != hits[0].1.addresses);
        if wildcard.rotating {
            let mut quiet = 0;
            let mut sent = 0;
            while sent < MAX_EXTRA_PROBES && quiet < QUIET_PROBES {
                let batch = try_join_all((0..4).map(|_| self.ask(parent, server))).await?;
                sent += batch.len();
                for (label, answers) in batch.iter().filter(|(_, a)| !a.missing) {
                    quiet = if wildcard.add(label, answers) {
                        0
                    } else {
                        quiet + 1
                    };
                }
            }
        }
        Ok(Some(wildcard))
    }
}
