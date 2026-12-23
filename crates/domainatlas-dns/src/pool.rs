//! A set of resolvers with a shared rate limit, retries and health tracking.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use futures_util::future::join_all;
use tokio::sync::Mutex;
use tokio::time::{sleep, sleep_until, Instant};

use crate::client::{self, LookupError, RecordType, Reply};
use crate::transport::Transport;
use crate::wildcard::random_label;

/// Extra questions that show whether a resolver answers reliably.
const VET_REPEATS: usize = 8;
/// A resolver's share of the questions, between these bounds. The lower one
/// keeps a trickle going, so a resolver that recovers is noticed.
const FULL_SHARE: u32 = 1_000_000;
const LEAST_SHARE: u32 = FULL_SHARE / 50;

/// Lookups per window used to judge whether the network keeps up.
const WINDOW: u32 = 100;
/// Slowest pace, as a fraction of the configured rate.
const MAX_SLOWDOWN: f64 = 16.0;
/// Most resolvers answer in well under a second, so the first try is short and
/// a lost reply is noticed early. Later tries get the full time.
const FIRST_TRY: Duration = Duration::from_millis(1000);
/// Pause after a network error, times the number of tries so far.
const NETWORK_PAUSE: Duration = Duration::from_millis(500);

#[derive(Debug, Clone)]
pub struct PoolConfig {
    /// Questions per second across the whole pool.
    pub rate: u32,
    pub timeout: Duration,
    /// Total tries per question, each on the next resolver.
    pub attempts: usize,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            rate: 500,
            timeout: Duration::from_secs(2),
            attempts: 4,
        }
    }
}

#[derive(Debug)]
struct Resolver {
    address: SocketAddr,
    share: AtomicU32,
}

impl Resolver {
    /// Public resolvers limit how much they answer. A lost reply costs a tenth
    /// of the share and an answer earns a little back, which settles where
    /// about 2% of the replies are lost.
    fn adjust(&self, answered: bool) {
        let share = self.share.load(Ordering::Relaxed);
        let share = if answered {
            (share + share / 500).min(FULL_SHARE)
        } else {
            (share - share / 10).max(LEAST_SHARE)
        };
        self.share.store(share, Ordering::Relaxed);
    }
}

#[derive(Debug)]
pub struct Pool {
    resolvers: Vec<Resolver>,
    pace: Mutex<Pace>,
    transport: Transport,
    interval: Duration,
    config: PoolConfig,
}

/// Sending pace. Many lost replies mean the network cannot keep up, so the pace
/// drops, and it recovers once replies arrive again.
#[derive(Debug)]
struct Pace {
    next: Instant,
    slowdown: f64,
    /// Lookups and lost replies per resolver in the current window.
    window: Vec<(u32, u32)>,
}

impl Pace {
    fn new(resolvers: usize) -> Self {
        Self {
            next: Instant::now(),
            slowdown: 1.0,
            window: vec![(0, 0); resolvers],
        }
    }

    fn record(&mut self, resolver: usize, lost: bool) {
        self.window[resolver].0 += 1;
        self.window[resolver].1 += u32::from(lost);
        if self.window.iter().map(|w| w.0).sum::<u32>() < WINDOW {
            return;
        }
        // Losses at some resolvers are their own limits, and those get a smaller
        // share. The network is to blame when even the better half loses replies.
        let mut used: Vec<(u32, u32)> = self.window.iter().copied().filter(|w| w.0 > 0).collect();
        used.sort_by_key(|(asked, lost)| lost * 1000 / asked);
        used.truncate(used.len().div_ceil(2));
        let (asked, lost) = used
            .iter()
            .fold((0, 0), |sum, w| (sum.0 + w.0, sum.1 + w.1));
        if lost * 10 > asked {
            self.slowdown = (self.slowdown * 1.5).min(MAX_SLOWDOWN);
        } else if lost * 50 <= asked {
            self.slowdown = (self.slowdown / 1.5).max(1.0);
        }
        self.window.fill((0, 0));
    }
}

/// Result of checking resolvers before use.
#[derive(Debug, Default)]
pub struct Vetting {
    pub usable: Vec<SocketAddr>,
    pub rejected: Vec<(SocketAddr, String)>,
}

impl Pool {
    /// Returns `None` when there are no resolvers.
    pub fn new(addresses: &[SocketAddr], config: PoolConfig) -> Option<Self> {
        if addresses.is_empty() {
            return None;
        }
        Some(Self {
            resolvers: addresses
                .iter()
                .map(|&address| Resolver {
                    address,
                    share: AtomicU32::new(FULL_SHARE),
                })
                .collect(),
            pace: Mutex::new(Pace::new(addresses.len())),
            transport: Transport::default(),
            interval: Duration::from_secs(1) / config.rate.max(1),
            config,
        })
    }

    pub fn addresses(&self) -> Vec<SocketAddr> {
        self.resolvers.iter().map(|r| r.address).collect()
    }

    async fn wait_for_slot(&self) {
        let at = {
            let mut pace = self.pace.lock().await;
            let at = pace.next.max(Instant::now());
            pace.next = at + self.interval.mul_f64(pace.slowdown);
            at
        };
        sleep_until(at).await;
    }

    /// Picks a resolver that was not tried yet, in proportion to the shares.
    fn pick(&self, tried: &[usize]) -> usize {
        let open = || {
            self.resolvers
                .iter()
                .enumerate()
                .filter(|(i, _)| !tried.contains(i))
                .map(|(i, r)| (i, u64::from(r.share.load(Ordering::Relaxed))))
        };
        let total: u64 = open().map(|(_, share)| share).sum();
        let mut point = rand::random_range(0..total.max(1));
        let mut last = 0;
        for (index, share) in open() {
            last = index;
            if point < share {
                break;
            }
            point -= share;
        }
        last
    }

    /// Asks one question, moving to another resolver after each failure.
    pub async fn lookup(&self, name: &str, kind: RecordType) -> Result<Reply, LookupError> {
        let mut tried = Vec::new();
        let mut last = LookupError::Timeout;
        for attempt in 1..=self.config.attempts.max(1) as u32 {
            if tried.len() == self.resolvers.len() {
                tried.clear();
            }
            let index = self.pick(&tried);
            tried.push(index);
            let resolver = &self.resolvers[index];
            let wait = match attempt {
                1 if self.config.attempts > 1 => self.config.timeout.min(FIRST_TRY),
                _ => self.config.timeout,
            };
            self.wait_for_slot().await;
            let result = client::query(&self.transport, resolver.address, name, kind, wait).await;
            let lost = matches!(result, Err(LookupError::Timeout | LookupError::Network(_)));
            self.pace.lock().await.record(index, lost);
            match result {
                Ok(reply) => {
                    resolver.adjust(true);
                    return Ok(reply);
                }
                Err(error @ LookupError::BadName(_)) => return Err(error),
                Err(error) => {
                    resolver.adjust(!lost);
                    if matches!(error, LookupError::Network(_)) {
                        sleep(NETWORK_PAUSE * attempt).await;
                    }
                    last = error;
                }
            }
        }
        Err(last)
    }
}

impl Vetting {
    /// Drops resolvers that do not answer, give a wrong answer for a name with a
    /// fixed address, or invent answers for a name that does not exist.
    pub async fn run(addresses: &[SocketAddr], wait: Duration) -> Self {
        let transport = &Transport::default();
        let checks = addresses.iter().map(|&address| async move {
            for attempt in 0..2 {
                match vet(transport, address, wait).await {
                    Err(_) if attempt == 0 => continue,
                    result => return (address, result),
                }
            }
            unreachable!("the second attempt always returns")
        });
        let mut vetting = Self::default();
        for (address, result) in join_all(checks).await {
            match result {
                Ok(()) => vetting.usable.push(address),
                Err(reason) => vetting.rejected.push((address, reason)),
            }
        }
        vetting
    }
}

async fn vet(transport: &Transport, address: SocketAddr, wait: Duration) -> Result<(), String> {
    let missing = format!("{}.root-servers.net", random_label());
    let (known, invented) = tokio::join!(
        client::query(
            transport,
            address,
            "a.root-servers.net",
            RecordType::A,
            wait
        ),
        client::query(transport, address, &missing, RecordType::A, wait),
    );
    let known = known.map_err(|e| e.to_string())?;
    if !known.records.iter().any(|r| r.value == "198.41.0.4") {
        return Err("wrong answer for a.root-servers.net".into());
    }
    if !invented.map_err(|e| e.to_string())?.is_missing() {
        return Err("invents answers for names that do not exist".into());
    }
    // Some networks let only part of a resolver's replies through.
    let again = join_all((0..VET_REPEATS).map(|_| {
        client::query(
            transport,
            address,
            "a.root-servers.net",
            RecordType::A,
            wait,
        )
    }))
    .await;
    if again.iter().filter(|reply| reply.is_err()).count() > 1 {
        return Err("only answers some of the time".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slows_down_on_loss_and_recovers() {
        let mut pace = Pace::new(4);
        for i in 0..WINDOW as usize {
            pace.record(i % 4, i % 3 == 0);
        }
        assert!(pace.slowdown > 1.0);
        for i in 0..WINDOW as usize * 5 {
            pace.record(i % 4, false);
        }
        assert_eq!(pace.slowdown, 1.0);
    }

    #[test]
    fn silent_resolvers_do_not_slow_the_rest() {
        let mut pace = Pace::new(4);
        for i in 0..WINDOW as usize * 3 {
            pace.record(i % 4, i % 4 >= 2);
        }
        assert_eq!(pace.slowdown, 1.0);
        let mut alone = Pace::new(1);
        for _ in 0..WINDOW {
            alone.record(0, true);
        }
        assert!(alone.slowdown > 1.0);
    }

    #[test]
    fn questions_move_to_the_resolvers_that_answer() {
        let addresses = ["127.0.0.1:1", "127.0.0.1:2"].map(|a| a.parse().unwrap());
        let pool = Pool::new(&addresses, PoolConfig::default()).unwrap();
        for _ in 0..100 {
            pool.resolvers[0].adjust(false);
        }
        let first = (0..1000).filter(|_| pool.pick(&[]) == 0).count();
        assert!(first < 100, "{first}");
        assert_eq!(pool.pick(&[1]), 0, "a retry never repeats a resolver");
        for _ in 0..3000 {
            pool.resolvers[0].adjust(true);
        }
        let first = (0..1000).filter(|_| pool.pick(&[]) == 0).count();
        assert!(first > 350, "{first}");
    }
}
