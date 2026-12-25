//! End-to-end tests against a DNS server on localhost. No outside traffic.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use domainatlas_dns::{
    Engine, Finding, LookupError, Pool, PoolConfig, RecordType, Status, Verdict, Vetting,
};
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CNAME, TXT};
use hickory_proto::rr::{Name, RData, Record};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

#[derive(Clone)]
enum Act {
    Nx,
    Empty,
    Ip(&'static str),
    Alias(String, Option<&'static str>),
    Code(ResponseCode),
    Text(usize),
    /// Sends a reply with the wrong ID before the right one.
    Forged(&'static str, &'static str),
    Silent,
}

type Zone = Arc<dyn Fn(&str, RecordType) -> Act + Send + Sync>;

fn address(ip: &str) -> RData {
    match ip.parse().unwrap() {
        IpAddr::V4(v4) => RData::A(A(v4)),
        IpAddr::V6(v6) => RData::AAAA(AAAA(v6)),
    }
}

fn answer(request: &Message, act: &Act, udp: bool) -> Option<Vec<Vec<u8>>> {
    let query = &request.queries[0];
    let name = query.name().clone();
    let kind = query.query_type();
    let mut reply = Message::response(request.metadata.id, request.metadata.op_code);
    assert_eq!(reply.metadata.message_type, MessageType::Response);
    reply.metadata.recursion_available = true;
    reply.add_query(query.clone());
    let mut extra = None;
    let add = |reply: &mut Message, owner: &Name, ip: &str| {
        let data = address(ip);
        if data.record_type() == kind {
            reply.add_answer(Record::from_rdata(owner.clone(), 60, data));
        }
    };
    match act {
        Act::Silent => return None,
        Act::Nx => reply.metadata.response_code = ResponseCode::NXDomain,
        Act::Empty => {}
        Act::Code(code) => reply.metadata.response_code = *code,
        Act::Ip(ip) => add(&mut reply, &name, ip),
        Act::Alias(target, ip) => {
            let target = Name::from_ascii(format!("{target}.")).unwrap();
            reply.add_answer(Record::from_rdata(
                name,
                60,
                RData::CNAME(CNAME(target.clone())),
            ));
            match ip {
                Some(ip) => add(&mut reply, &target, ip),
                None => reply.metadata.response_code = ResponseCode::NXDomain,
            }
        }
        Act::Text(size) if udp => {
            assert!(*size > 1232);
            reply.metadata.truncation = true;
        }
        Act::Text(size) => {
            let parts = vec![vec![b'x'; 250]; size / 250 + 1];
            reply.add_answer(Record::from_rdata(
                name,
                60,
                RData::TXT(TXT::try_new(parts.into_iter()).unwrap()),
            ));
        }
        Act::Forged(bad, good) => {
            let mut fake = reply.clone();
            fake.metadata.id = request.metadata.id.wrapping_add(1);
            add(&mut fake, &name, bad);
            extra = Some(fake.to_vec().unwrap());
            add(&mut reply, &name, good);
        }
    }
    Some(extra.into_iter().chain([reply.to_vec().unwrap()]).collect())
}

async fn serve(zone: impl Fn(&str, RecordType) -> Act + Send + Sync + 'static) -> SocketAddr {
    let zone: Zone = Arc::new(zone);
    let (tcp, udp) = loop {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()).await {
            break (tcp, udp);
        }
    };
    let at = udp.local_addr().unwrap();
    let act = |zone: &Zone, message: &Message| {
        let query = &message.queries[0];
        zone(
            query.name().to_ascii().trim_end_matches('.'),
            query.query_type(),
        )
    };
    let udp_zone = zone.clone();
    tokio::spawn(async move {
        let mut buffer = [0u8; 2048];
        loop {
            let (size, peer) = udp.recv_from(&mut buffer).await.unwrap();
            let message = Message::from_vec(&buffer[..size]).unwrap();
            let act = act(&udp_zone, &message);
            for bytes in answer(&message, &act, true).unwrap_or_default() {
                udp.send_to(&bytes, peer).await.unwrap();
            }
        }
    });
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let size = stream.read_u16().await.unwrap();
            let mut buffer = vec![0u8; size.into()];
            stream.read_exact(&mut buffer).await.unwrap();
            let message = Message::from_vec(&buffer).unwrap();
            let act = act(&zone, &message);
            for bytes in answer(&message, &act, false).unwrap_or_default() {
                stream.write_u16(bytes.len() as u16).await.unwrap();
                stream.write_all(&bytes).await.unwrap();
            }
        }
    });
    at
}

fn pool(addresses: &[SocketAddr]) -> Arc<Pool> {
    let config = PoolConfig {
        rate: 100_000,
        timeout: Duration::from_millis(300),
        attempts: 3,
    };
    Arc::new(Pool::new(addresses, config).unwrap())
}

async fn check(at: SocketAddr, name: &str) -> Finding {
    let pool = pool(&[at]);
    Engine::new("example.com".into(), pool.clone(), pool)
        .check(name.into())
        .await
}

#[tokio::test]
async fn finds_real_names_and_drops_missing_ones() {
    let at = serve(|name, _| match name {
        "www.example.com" => Act::Ip("192.0.2.1"),
        "six.example.com" => Act::Ip("2001:db8::1"),
        _ => Act::Nx,
    })
    .await;
    let www = check(at, "www.example.com").await;
    assert_eq!(www.verdict, Verdict::Confirmed);
    assert_eq!(www.addresses, ["192.0.2.1".parse::<IpAddr>().unwrap()]);
    assert_eq!(
        check(at, "six.example.com").await.verdict,
        Verdict::Confirmed
    );
    assert_eq!(
        check(at, "nope.example.com").await.verdict,
        Verdict::NotFound
    );
}

#[tokio::test]
async fn dangling_alias_still_exists() {
    let at = serve(|name, _| match name {
        "old.example.com" => Act::Alias("gone.example.net".into(), None),
        _ => Act::Nx,
    })
    .await;
    let old = check(at, "old.example.com").await;
    assert_eq!(old.verdict, Verdict::Confirmed);
    assert_eq!(old.cnames, ["gone.example.net"]);
    assert!(old.addresses.is_empty());
}

#[tokio::test]
async fn failure_is_not_reported_as_missing() {
    let broken = serve(|_, _| Act::Code(ResponseCode::ServFail)).await;
    let finding = check(broken, "www.example.com").await;
    assert_eq!(finding.verdict, Verdict::Failed);
    assert!(finding.error.is_some());
    let silent = serve(|_, _| Act::Silent).await;
    assert_eq!(
        check(silent, "www.example.com").await.verdict,
        Verdict::Failed
    );
}

#[tokio::test]
async fn retries_on_another_resolver() {
    let broken = serve(|_, _| Act::Code(ResponseCode::Refused)).await;
    let good = serve(|_, _| Act::Ip("192.0.2.1")).await;
    let pool = pool(&[broken, good]);
    for _ in 0..10 {
        let reply = pool.lookup("www.example.com", RecordType::A).await.unwrap();
        assert_eq!(reply.status, Status::Found);
    }
}

#[tokio::test]
async fn separates_real_names_from_a_wildcard() {
    let at = serve(|name, _| match name {
        "real.example.com" => Act::Ip("198.51.100.7"),
        // Same address as the wildcard, but through its own CNAME record.
        "lb.example.com" => Act::Alias("lb.example.net".into(), Some("192.0.2.1")),
        "example.com" => Act::Empty,
        _ => Act::Ip("192.0.2.1"),
    })
    .await;
    assert_eq!(
        check(at, "real.example.com").await.verdict,
        Verdict::Confirmed
    );
    assert_eq!(
        check(at, "lb.example.com").await.verdict,
        Verdict::Confirmed
    );
    assert_eq!(
        check(at, "fake.example.com").await.verdict,
        Verdict::Wildcard
    );
    // A wildcard higher up also covers deeper names.
    assert_eq!(
        check(at, "a.b.example.com").await.verdict,
        Verdict::Wildcard
    );
}

#[tokio::test]
async fn recognises_alias_wildcards_that_copy_the_label() {
    let at = serve(|name, _| {
        let label = name.split('.').next().unwrap();
        let ip = if label.len() % 2 == 0 {
            "192.0.2.1"
        } else {
            "198.51.100.1"
        };
        match label {
            "shop" => Act::Alias("shop.other.net".into(), Some(ip)),
            _ => Act::Alias(format!("{label}.edge.net"), Some(ip)),
        }
    })
    .await;
    assert_eq!(
        check(at, "abc.example.com").await.verdict,
        Verdict::Wildcard
    );
    assert_eq!(
        check(at, "shop.example.com").await.verdict,
        Verdict::Confirmed
    );
}

#[tokio::test]
async fn finds_a_wildcard_that_only_one_resolver_shows() {
    // Seen in the wild: one resolver answers every name in a zone, and another
    // says that none exist.
    let hides = serve(|_, _| Act::Nx).await;
    let shows = serve(|name, _| match name {
        "real.example.com" => Act::Ip("198.51.100.7"),
        _ => Act::Ip("192.0.2.1"),
    })
    .await;
    let pool = pool(&[hides, shows]);
    // The wildcard test picks resolvers at random, so repeat with new engines.
    for i in 0..40 {
        let engine = Engine::new("example.com".into(), pool.clone(), pool.clone());
        for name in ["one", "two", "three", "four"] {
            let finding = engine.check(format!("{name}{i}.example.com")).await;
            assert_ne!(finding.verdict, Verdict::Confirmed, "{finding:?}");
        }
        let real = engine.check("real.example.com".into()).await.verdict;
        assert!(matches!(real, Verdict::Confirmed | Verdict::NotFound));
    }
}

#[tokio::test]
async fn rotating_wildcard_does_not_leak_names() {
    const IPS: [&str; 6] = [
        "192.0.2.1",
        "198.51.100.2",
        "203.0.113.3",
        "192.0.2.4",
        "198.51.100.5",
        "203.0.113.6",
    ];
    let turn = AtomicU32::new(0);
    let at = serve(move |name, _| match name {
        "real.example.com" => Act::Ip("10.9.8.7"),
        _ => Act::Ip(IPS[turn.fetch_add(1, Ordering::Relaxed) as usize / 2 % IPS.len()]),
    })
    .await;
    let pool = pool(&[at]);
    let engine = Engine::new("example.com".into(), pool.clone(), pool);
    for i in 0..30 {
        let finding = engine.check(format!("n{i}.example.com")).await;
        assert_eq!(finding.verdict, Verdict::Wildcard, "{finding:?}");
    }
    assert_eq!(
        engine.check("real.example.com".into()).await.verdict,
        Verdict::Confirmed
    );
}

#[tokio::test]
async fn empty_answers_for_missing_names_are_not_findings() {
    // Cloudflare-style: "no error, no data" for names that do not exist.
    let at = serve(|name, _| match name {
        "www.example.com" => Act::Ip("192.0.2.1"),
        _ => Act::Empty,
    })
    .await;
    assert_eq!(
        check(at, "www.example.com").await.verdict,
        Verdict::Confirmed
    );
    assert_eq!(
        check(at, "nope.example.com").await.verdict,
        Verdict::NotFound
    );
}

#[tokio::test]
async fn failed_wildcard_check_is_unverified() {
    let at = serve(|name, _| match name {
        "www.example.com" => Act::Ip("192.0.2.1"),
        _ => Act::Code(ResponseCode::ServFail),
    })
    .await;
    assert_eq!(
        check(at, "www.example.com").await.verdict,
        Verdict::Unverified
    );
}

#[tokio::test]
async fn trusted_resolvers_overrule_the_fast_ones() {
    let liar = serve(|_, _| Act::Ip("203.0.113.9")).await;
    let honest = serve(|_, _| Act::Nx).await;
    let engine = Engine::new("example.com".into(), pool(&[liar]), pool(&[honest]));
    assert_eq!(
        engine.check("x.example.com".into()).await.verdict,
        Verdict::NotFound
    );
}

#[tokio::test]
async fn uses_tcp_for_truncated_replies() {
    let at = serve(|_, _| Act::Text(4000)).await;
    let reply = pool(&[at])
        .lookup("example.com", RecordType::TXT)
        .await
        .unwrap();
    assert!(reply.records[0].value.len() >= 4000);
}

#[tokio::test]
async fn ignores_replies_with_the_wrong_id() {
    let at = serve(|_, _| Act::Forged("203.0.113.66", "192.0.2.1")).await;
    let reply = pool(&[at])
        .lookup("www.example.com", RecordType::A)
        .await
        .unwrap();
    assert_eq!(reply.addresses, ["192.0.2.1".parse::<IpAddr>().unwrap()]);
}

#[tokio::test]
async fn vetting_drops_bad_resolvers() {
    let good = serve(|name, _| match name {
        "a.root-servers.net" => Act::Ip("198.41.0.4"),
        _ => Act::Nx,
    })
    .await;
    let hijacker = serve(|name, _| match name {
        "a.root-servers.net" => Act::Ip("198.41.0.4"),
        _ => Act::Ip("203.0.113.9"),
    })
    .await;
    let silent = serve(|_, _| Act::Silent).await;
    let vetting = Vetting::run(&[good, hijacker, silent], Duration::from_millis(200)).await;
    assert_eq!(vetting.usable, [good]);
    assert_eq!(vetting.rejected.len(), 2);
}

#[tokio::test]
async fn respects_the_rate_limit() {
    let at = serve(|_, _| Act::Nx).await;
    let config = PoolConfig {
        rate: 100,
        timeout: Duration::from_secs(1),
        attempts: 1,
    };
    let pool = Pool::new(&[at], config).unwrap();
    let started = std::time::Instant::now();
    let lookups = (0..31).map(|_| pool.lookup("x.example.com", RecordType::A));
    let results = futures_util::future::join_all(lookups).await;
    assert!(results.iter().all(Result::is_ok));
    assert!(
        started.elapsed() >= Duration::from_millis(295),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn reports_a_timeout_as_a_timeout() {
    let at = serve(|_, _| Act::Silent).await;
    let error = pool(&[at])
        .lookup("x.example.com", RecordType::A)
        .await
        .unwrap_err();
    assert!(matches!(error, LookupError::Timeout));
}
