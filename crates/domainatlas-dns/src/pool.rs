//! A set of resolvers with a shared rate limit, retries and health tracking.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use futures_util::future::join_all;
use tokio::sync::Mutex;
use tokio::time::{sleep, sleep_until, Instant};

use crate::client::{self, Gap, LookupError, RecordType, Reply};
use crate::transport::Transport;
use crate::wildcard::random_label;

/// Extra questions that show whether a resolver answers reliably.
const VET_REPEATS: usize = 8;
/// A resolver's share of the questions, between these bounds. The lower one
/// keeps a trickle going, so a resolver that recovers is noticed.
const FULL_SHARE: u32 = 1_000_000;
const LEAST_SHARE: u32 = FULL_SHARE / 50;

/// Most questions per second for one public resolver. Google stops answering an
/// address completely, for minutes, when it asks too much for too long.
const RESOLVER_RATE: u32 = 350;
/// A resolver that loses this many questions in a row gets a rest.
const SILENT_AT: u32 = 15;
/// After a rest, this many more losses send it back.
const SECOND_CHANCE: u32 = 3;
const FIRST_REST: Duration = Duration::from_secs(10);
const LONGEST_REST: Duration = Duration::from_secs(60);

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
    asked: AtomicU64,
    lost: AtomicU64,
    /// Total time spent waiting for replies that came, in milliseconds.
    waited: AtomicU64,
}

/// How one resolver did so far.
#[derive(Debug, Clone, Copy)]
pub struct ResolverUse {
    pub address: SocketAddr,
    pub asked: u64,
    pub lost: u64,
    /// Average time to a reply.
    pub reply_ms: u64,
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

/// When one resolver may be asked again.
#[derive(Debug, Clone)]
struct Lane {
    next: Instant,
    /// Shortest time between questions. Zero for resolvers on the own network.
    interval: Duration,
    lost_in_row: u32,
    resting_until: Instant,
    rest: Duration,
}

impl Lane {
    fn new(address: &SocketAddr) -> Self {
        let own = match address.ip() {
            IpAddr::V4(ip) => ip.is_private() || ip.is_loopback() || ip.is_link_local(),
            IpAddr::V6(ip) => ip.is_unique_local() || ip.is_loopback(),
        };
        let now = Instant::now();
        Self {
            next: now,
            interval: match own {
                true => Duration::ZERO,
                false => Duration::from_secs(1) / RESOLVER_RATE,
            },
            lost_in_row: 0,
            resting_until: now,
            rest: FIRST_REST,
        }
    }

    fn rests(&self, now: Instant) -> bool {
        self.resting_until > now
    }

    fn record(&mut self, lost: bool, now: Instant) {
        if !lost {
            self.lost_in_row = 0;
            self.rest = FIRST_REST;
            self.resting_until = now;
        } else if !self.rests(now) {
            // Questions sent before the rest began do not make it longer.
            self.lost_in_row += 1;
            if self.lost_in_row >= SILENT_AT {
                self.resting_until = now + self.rest;
                self.rest = (self.rest * 2).min(LONGEST_REST);
                self.lost_in_row = SILENT_AT - SECOND_CHANCE;
            }
        }
    }
}

/// Sending pace. Many lost replies mean the network cannot keep up, so the pace
/// drops, and it recovers once replies arrive again.
#[derive(Debug)]
struct Pace {
    next: Instant,
    slowdown: f64,
    /// Lookups and lost replies per resolver in the current window.
    window: Vec<(u32, u32)>,
    lanes: Vec<Lane>,
}

impl Pace {
    fn new(addresses: &[SocketAddr]) -> Self {
        Self {
            next: Instant::now(),
            slowdown: 1.0,
            window: vec![(0, 0); addresses.len()],
            lanes: addresses.iter().map(Lane::new).collect(),
        }
    }

    /// Time of the next question under the shared rate.
    fn slot(&mut self, interval: Duration, now: Instant) -> Instant {
        let at = self.next.max(now);
        self.next = at + interval.mul_f64(self.slowdown);
        at
    }

    /// Picks a resolver that was not tried yet and is not resting, in proportion
    /// to the shares. When all are busy, takes the first one to be free.
    fn pick(&mut self, tried: &[usize], shares: &[u32], at: Instant) -> (usize, Instant) {
        let all = || 0..self.lanes.len();
        let mut open: Vec<usize> = all()
            .filter(|i| !tried.contains(i) && !self.lanes[*i].rests(at))
            .collect();
        if open.is_empty() {
            open = all().filter(|i| !tried.contains(i)).collect();
        }
        if open.is_empty() {
            open = all().collect();
        }
        let free = open.iter().copied().filter(|&i| self.lanes[i].next <= at);
        let total: u64 = free.clone().map(|i| u64::from(shares[i])).sum();
        let index = if total == 0 {
            open.into_iter().min_by_key(|&i| self.lanes[i].next)
        } else {
            let mut point = rand::random_range(0..total);
            free.into_iter().find(|&i| {
                let share = u64::from(shares[i]);
                let hit = point < share;
                point = point.saturating_sub(share);
                hit
            })
        };
        let index = index.unwrap_or(0);
        let lane = &mut self.lanes[index];
        let at = at.max(lane.next);
        let part = f64::from(FULL_SHARE) / f64::from(shares[index].max(1));
        lane.next = at + lane.interval.mul_f64(part);
        (index, at)
    }

    fn record(&mut self, resolver: usize, lost: bool, now: Instant) {
        self.lanes[resolver].record(lost, now);
        self.window[resolver].0 += 1;
        self.window[resolver].1 += u32::from(lost);
        if self.window.iter().map(|w| w.0).sum::<u32>() < WINDOW {
            return;
        }
        // Losses at some resolvers are their own limits, and those get a smaller
        // share. The network is to blame when even the better half loses replies.
        let mut used: Vec<(u32, u32)> = self
            .window
            .iter()
            .zip(&self.lanes)
            .filter(|(w, lane)| w.0 > 0 && !lane.rests(now))
            .map(|(w, _)| *w)
            .collect();
        used.sort_by_key(|(asked, lost)| lost * 1000 / asked);
        used.truncate(used.len().div_ceil(2));
        let (asked, lost) = used
            .iter()
            .fold((0, 0), |sum, w| (sum.0 + w.0, sum.1 + w.1));
        // Without any resolver left, the network itself is the likely cause.
        if used.is_empty() || lost * 10 > asked {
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
                    asked: AtomicU64::new(0),
                    lost: AtomicU64::new(0),
                    waited: AtomicU64::new(0),
                })
                .collect(),
            pace: Mutex::new(Pace::new(addresses)),
            transport: Transport::default(),
            interval: Duration::from_secs(1) / config.rate.max(1),
            config,
        })
    }

    pub fn addresses(&self) -> Vec<SocketAddr> {
        self.resolvers.iter().map(|r| r.address).collect()
    }

    /// Counts for each resolver, and how much slower than the set rate the pool
    /// sends right now.
    pub async fn usage(&self) -> (Vec<ResolverUse>, f64) {
        let load = |n: &AtomicU64| n.load(Ordering::Relaxed);
        let each = self.resolvers.iter().map(|r| {
            let (asked, lost) = (load(&r.asked), load(&r.lost));
            ResolverUse {
                address: r.address,
                asked,
                lost,
                reply_ms: load(&r.waited) / asked.saturating_sub(lost).max(1),
            }
        });
        (each.collect(), self.pace.lock().await.slowdown)
    }

    async fn wait_for_slot(&self) {
        let at = self.pace.lock().await.slot(self.interval, Instant::now());
        sleep_until(at).await;
    }

    /// Waits for the shared rate and for a resolver that may be asked.
    async fn wait_for_resolver(&self, tried: &[usize]) -> usize {
        let shares: Vec<u32> = self
            .resolvers
            .iter()
            .map(|r| r.share.load(Ordering::Relaxed))
            .collect();
        let (index, at) = {
            let mut pace = self.pace.lock().await;
            let at = pace.slot(self.interval, Instant::now());
            pace.pick(tried, &shares, at)
        };
        sleep_until(at).await;
        index
    }

    /// Asks one question at one resolver, and repeats it there after a loss.
    pub(crate) async fn lookup_at(
        &self,
        server: SocketAddr,
        name: &str,
        kind: RecordType,
    ) -> Result<Reply, LookupError> {
        let mut last = LookupError::Timeout;
        for _ in 0..self.config.attempts.max(1) {
            self.wait_for_slot().await;
            let wait = self.config.timeout;
            match client::query(&self.transport, server, name, kind, wait).await {
                Err(error @ (LookupError::Timeout | LookupError::Network(_))) => last = error,
                result => return result,
            }
        }
        Err(last)
    }

    /// Asks one question, moving to another resolver after each failure.
    pub async fn lookup(&self, name: &str, kind: RecordType) -> Result<Reply, LookupError> {
        self.ask(async |server, wait| {
            client::query(&self.transport, server, name, kind, wait).await
        })
        .await
    }

    /// The parts of a DNSSEC signed zone around a name that hold no other names.
    /// Empty for most zones.
    pub async fn gaps(&self, name: &str) -> Result<Vec<Gap>, LookupError> {
        self.ask(async |server, wait| client::gaps(&self.transport, server, name, wait).await)
            .await
    }

    async fn ask<T>(
        &self,
        question: impl AsyncFn(SocketAddr, Duration) -> Result<T, LookupError>,
    ) -> Result<T, LookupError> {
        let mut tried = Vec::new();
        let mut last = LookupError::Timeout;
        for attempt in 1..=self.config.attempts.max(1) as u32 {
            if tried.len() == self.resolvers.len() {
                tried.clear();
            }
            let index = self.wait_for_resolver(&tried).await;
            tried.push(index);
            let resolver = &self.resolvers[index];
            let wait = match attempt {
                1 if self.config.attempts > 1 => self.config.timeout.min(FIRST_TRY),
                _ => self.config.timeout,
            };
            let sent = Instant::now();
            let result = question(resolver.address, wait).await;
            let lost = matches!(result, Err(LookupError::Timeout | LookupError::Network(_)));
            resolver.asked.fetch_add(1, Ordering::Relaxed);
            if lost {
                resolver.lost.fetch_add(1, Ordering::Relaxed);
            } else {
                let took = sent.elapsed().as_millis() as u64;
                resolver.waited.fetch_add(took, Ordering::Relaxed);
            }
            self.pace.lock().await.record(index, lost, Instant::now());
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

    fn addresses(count: u8) -> Vec<SocketAddr> {
        (1..=count)
            .map(|i| SocketAddr::from(([192, 0, 2, i], 53)))
            .collect()
    }

    #[test]
    fn slows_down_on_loss_and_recovers() {
        let mut pace = Pace::new(&addresses(4));
        let now = Instant::now();
        for i in 0..WINDOW as usize {
            pace.record(i % 4, i % 3 == 0, now);
        }
        assert!(pace.slowdown > 1.0);
        for i in 0..WINDOW as usize * 5 {
            pace.record(i % 4, false, now);
        }
        assert_eq!(pace.slowdown, 1.0);
    }

    #[test]
    fn silent_resolvers_do_not_slow_the_rest() {
        let mut pace = Pace::new(&addresses(4));
        let now = Instant::now();
        // One resolver answers and three went silent.
        for i in 0..WINDOW as usize * 3 {
            pace.record(i % 4, i % 4 > 0, now);
        }
        assert_eq!(pace.slowdown, 1.0);
        let mut alone = Pace::new(&addresses(1));
        for _ in 0..WINDOW {
            alone.record(0, true, now);
        }
        assert!(alone.slowdown > 1.0);
    }

    #[test]
    fn a_silent_resolver_rests_and_gets_another_chance() {
        let shares = [FULL_SHARE; 2];
        let mut pace = Pace::new(&addresses(2));
        let now = Instant::now();
        for _ in 0..100 {
            pace.record(0, true, now);
        }
        let picks = |pace: &mut Pace, at| {
            (0..50)
                .filter(|_| pace.pick(&[], &shares, at).0 == 0)
                .count()
        };
        assert_eq!(picks(&mut pace, now), 0);
        assert_eq!(
            pace.pick(&[1], &shares, now).0,
            0,
            "used when nothing else is left"
        );
        let later = now + FIRST_REST;
        assert!(picks(&mut pace, later) > 0);
        for _ in 0..SECOND_CHANCE {
            pace.record(0, true, later);
        }
        assert!(
            pace.lanes[0].rests(later + FIRST_REST),
            "the next rest is longer"
        );
        pace.record(0, false, later);
        assert!(!pace.lanes[0].rests(later));
    }

    #[test]
    fn no_public_resolver_is_asked_too_much() {
        let mut pace = Pace::new(&addresses(2));
        let now = Instant::now();
        let shares = [FULL_SHARE; 2];
        let last = (0..RESOLVER_RATE * 4)
            .map(|_| pace.pick(&[], &shares, now).1)
            .max();
        let took = last.unwrap() - now;
        assert!(
            took > Duration::from_millis(1950) && took < Duration::from_millis(2050),
            "{took:?}"
        );
        let own = ["127.0.0.1:53".parse().unwrap()];
        let mut pace = Pace::new(&own);
        let now = Instant::now();
        assert!((0..5000).all(|_| pace.pick(&[], &shares, now).1 == now));
    }

    #[test]
    fn questions_move_to_the_resolvers_that_answer() {
        let own = ["127.0.0.1:1", "127.0.0.1:2"].map(|a| a.parse().unwrap());
        let mut pace = Pace::new(&own);
        let now = Instant::now();
        let mut first = |shares: [u32; 2]| {
            (0..1000)
                .filter(|_| pace.pick(&[], &shares, now).0 == 0)
                .count()
        };
        assert!(first([LEAST_SHARE, FULL_SHARE]) < 100);
        assert!(first([FULL_SHARE, FULL_SHARE]) > 350);
        assert_eq!(
            pace.pick(&[1], &[LEAST_SHARE, FULL_SHARE], now).0,
            0,
            "a retry never repeats a resolver"
        );

        let pool = Pool::new(&own, PoolConfig::default()).unwrap();
        let share = || pool.resolvers[0].share.load(Ordering::Relaxed);
        for _ in 0..100 {
            pool.resolvers[0].adjust(false);
        }
        assert_eq!(share(), LEAST_SHARE);
        for _ in 0..3000 {
            pool.resolvers[0].adjust(true);
        }
        assert!(share() > FULL_SHARE / 2);
    }
}
