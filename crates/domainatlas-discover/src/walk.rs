//! Lists the names of a DNSSEC signed zone.
//!
//! To prove that a name does not exist, some signed zones name the two existing
//! names around it (NSEC records). Following these from name to name gives the
//! whole zone. Most zones prevent it, and one question is enough to see that.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::time::Duration;

use domainatlas_dns::{in_scope, Gap, Pool};
use futures_util::stream::{FuturesUnordered, StreamExt};
use tokio::time::{timeout_at, Instant};

const AT_ONCE: usize = 200;
const MAX_QUESTIONS: usize = 20_000;
const LONGEST: Duration = Duration::from_secs(30);
/// Made up for the first question. Servers that hide their names answer with
/// invented neighbours that look like it.
const PROBE: &str = "zq7hidden4x";

#[derive(Debug)]
pub(crate) struct Listing {
    pub names: BTreeSet<String>,
    /// False when the time or the questions ran out before the end.
    pub complete: bool,
}

fn invented(gap: &Gap) -> bool {
    [&gap.0, &gap.1]
        .iter()
        .any(|name| name.contains(&PROBE[..8]) || name.contains("\\000") || name.contains("\\255"))
}

/// Returns `None` when the zone does not show its names. `known` names are
/// starting points, so that many parts of the zone are read at once.
pub(crate) async fn list(
    pool: &Pool,
    domain: &str,
    known: impl IntoIterator<Item = String>,
) -> Option<Listing> {
    let first = pool.gaps(&format!("{PROBE}.{domain}")).await.ok()?;
    let inside = |gap: &Gap| {
        let ours = |name: &str| name == domain || in_scope(name, domain);
        ours(&gap.0) && ours(&gap.1) && !invented(gap)
    };
    if !first.iter().any(inside) {
        return None;
    }

    let stop = Instant::now() + LONGEST;
    let mut next: HashMap<String, String> = HashMap::new();
    let mut asked: HashSet<String> = HashSet::new();
    let mut todo: VecDeque<String> = known.into_iter().chain([domain.to_string()]).collect();
    let mut running = FuturesUnordered::new();
    loop {
        while running.len() < AT_ONCE && asked.len() < MAX_QUESTIONS {
            let Some(name) = todo.pop_front() else { break };
            if asked.insert(name.clone()) {
                running.push(async move {
                    let reply = pool.gaps(&name).await;
                    (name, reply)
                });
            }
        }
        let Ok(Some((name, reply))) = timeout_at(stop, running.next()).await else {
            break;
        };
        let mut ends = vec![name];
        for (from, to) in reply.into_iter().flatten().filter(inside) {
            next.insert(from, to.clone());
            ends.push(to);
        }
        // Go on where a gap ends at a name whose own gap is not known yet. Ends
        // go first, because they lead to names nobody knows.
        for end in ends.into_iter().filter(|end| !next.contains_key(end)) {
            if !asked.contains(&end) {
                todo.push_front(end);
            } else if let (Some((label, rest)), true) =
                (end.split_once('.'), next.values().any(|to| *to == end))
            {
                // A name that belongs to another zone does not answer for this
                // one. A made-up name right after it does.
                todo.push_front(format!("{label}-0.{rest}"));
            }
        }
    }

    let complete = next.values().all(|end| next.contains_key(end));
    let names = next.into_iter().flat_map(|(from, to)| [from, to]).collect();
    Some(Listing { names, complete })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use domainatlas_dns::PoolConfig;
    use hickory_proto::op::{Message, ResponseCode};
    use hickory_proto::rr::rdata::NULL;
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use tokio::net::UdpSocket;

    use super::*;

    /// DNSSEC compares names from the last label to the first.
    fn key(name: &str) -> Vec<String> {
        name.rsplit('.').map(str::to_string).collect()
    }

    fn nsec(owner: &str, next: &str) -> Record {
        let mut data = Vec::new();
        for label in next.split('.') {
            data.push(label.len() as u8);
            data.extend_from_slice(label.as_bytes());
        }
        data.extend([0, 0, 1, 0x40]);
        let data = RData::Unknown {
            code: RecordType::NSEC,
            rdata: NULL::with(data),
        };
        Record::from_rdata(Name::from_ascii(format!("{owner}.")).unwrap(), 60, data)
    }

    /// Serves a signed zone. `foreign` names belong to another zone, so they
    /// give no NSEC record. With `hide`, the neighbours are invented.
    async fn pool(names: &[&str], foreign: &'static str, hide: bool) -> Pool {
        let mut names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        names.sort_by_key(|n| key(n));
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let at = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            loop {
                let (size, peer) = socket.recv_from(&mut buffer).await.unwrap();
                let request = Message::from_vec(&buffer[..size]).unwrap();
                let query = request.queries[0].clone();
                let host = query.name().to_ascii().trim_end_matches('.').to_string();
                let mut reply = Message::response(request.metadata.id, request.metadata.op_code);
                reply.metadata.recursion_available = true;
                reply.add_query(query);
                let after = names.partition_point(|n| key(n) <= key(&host));
                let next = &names[after % names.len()];
                if hide {
                    reply.add_answer(nsec(&host, &format!("a{host}")));
                } else if names[after - 1] == host {
                    if host != foreign {
                        reply.add_answer(nsec(&host, next));
                    }
                } else {
                    reply.metadata.response_code = ResponseCode::NXDomain;
                    reply.add_authority(nsec(&names[after - 1], next));
                }
                socket
                    .send_to(&reply.to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });
        let config = PoolConfig {
            rate: 100_000,
            timeout: Duration::from_millis(500),
            attempts: 2,
        };
        Pool::new(&[at], config).unwrap()
    }

    const ZONE: &[&str] = &[
        "example.com",
        "a.example.com",
        "b.a.example.com",
        "other.example.com",
        "secret-x9.example.com",
        "www.example.com",
    ];

    #[tokio::test]
    async fn lists_a_whole_zone() {
        let pool = pool(ZONE, "other.example.com", false).await;
        let starts = ["www.example.com".to_string(), "none.example.com".into()];
        let listing = list(&pool, "example.com", starts).await.unwrap();
        assert!(listing.complete);
        assert_eq!(listing.names, ZONE.iter().map(|n| n.to_string()).collect());
    }

    #[tokio::test]
    async fn leaves_zones_alone_that_hide_their_names() {
        let pool = pool(ZONE, "", true).await;
        assert!(list(&pool, "example.com", []).await.is_none());
    }
}
