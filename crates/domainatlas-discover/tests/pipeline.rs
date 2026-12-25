//! The whole pipeline against a DNS server on localhost. No outside traffic.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use domainatlas_discover::{discover, Client, Host, Options, Outcome, Report, Status};
use domainatlas_dns::{Engine, Pool, PoolConfig};
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::{A, CNAME, MX};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use tokio::net::UdpSocket;

type Zone = fn(&str, RecordType) -> Result<Vec<RData>, ResponseCode>;

fn ip(last: u8) -> RData {
    RData::A(A(Ipv4Addr::new(192, 0, 2, last)))
}

fn name(text: &str) -> Name {
    Name::from_ascii(format!("{text}.")).unwrap()
}

async fn serve(zone: Zone) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let at = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0u8; 2048];
        loop {
            let (size, peer) = socket.recv_from(&mut buffer).await.unwrap();
            let request = Message::from_vec(&buffer[..size]).unwrap();
            let query = request.queries[0].clone();
            let mut reply = Message::response(request.metadata.id, request.metadata.op_code);
            reply.metadata.recursion_available = true;
            reply.add_query(query.clone());
            let host = query.name().to_ascii().trim_end_matches('.').to_string();
            match zone(&host, query.query_type()) {
                Ok(records) => {
                    let mut owner = query.name().clone();
                    for data in records {
                        let next = match &data {
                            RData::CNAME(target) => target.0.clone(),
                            _ => owner.clone(),
                        };
                        if data.record_type() == query.query_type()
                            || data.record_type() == RecordType::CNAME
                        {
                            reply.add_answer(Record::from_rdata(owner, 60, data));
                        }
                        owner = next;
                    }
                }
                Err(code) => reply.metadata.response_code = code,
            }
            socket
                .send_to(&reply.to_vec().unwrap(), peer)
                .await
                .unwrap();
        }
    });
    at
}

async fn run(zone: Zone, words: &[&str]) -> (Vec<Host>, Vec<Report>) {
    let config = PoolConfig {
        rate: 100_000,
        timeout: Duration::from_millis(500),
        attempts: 2,
    };
    let pool = Arc::new(Pool::new(&[serve(zone).await], config).unwrap());
    let engine = Engine::new("example.com".into(), pool.clone(), pool.clone());
    let options = Options {
        words: words.iter().map(|w| w.to_string()).collect(),
        more_words: vec!["rare".into()],
        sources: Vec::new(),
        history: Vec::new(),
        rounds: 3,
        guesses: 5_000,
        patience: 2_500,
        concurrency: 50,
        certificates: None,
    };
    let client = Client::new(Duration::from_secs(1)).unwrap();
    discover(
        "example.com",
        &engine,
        &pool,
        &client,
        &options,
        &mut |_| {},
    )
    .await
}

fn status(hosts: &[Host], host: &str) -> Option<Status> {
    hosts
        .iter()
        .find(|h| h.hostname == format!("{host}.example.com"))
        .map(|h| h.status)
}

#[tokio::test(flavor = "multi_thread")]
async fn follows_clues_from_one_stage_to_the_next() {
    let (hosts, reports) = run(
        |host, kind| match (host, kind) {
            ("example.com", RecordType::MX) => {
                Ok(vec![RData::MX(MX::new(10, name("mx.corp.example.com")))])
            }
            ("example.com", _) => Ok(vec![ip(1)]),
            // Word list -> CNAME -> number guess -> second guess.
            ("www.example.com", _) => {
                Ok(vec![RData::CNAME(CNAME(name("web01.example.com"))), ip(2)])
            }
            ("web01.example.com", _) => Ok(vec![ip(2)]),
            ("web03.example.com", _) => Ok(vec![ip(3)]),
            ("web03-stg.example.com", _) => Ok(vec![ip(4)]),
            // MX record -> parent zone -> word inside that zone.
            ("mx.corp.example.com", _) => Ok(vec![ip(5)]),
            ("corp.example.com", _) => Ok(vec![]),
            ("www.corp.example.com", _) => Ok(vec![ip(6)]),
            _ => Err(ResponseCode::NXDomain),
        },
        &["www", "mail"],
    )
    .await;
    for host in [
        "www",
        "web01",
        "web03",
        "web03-stg",
        "mx.corp",
        "corp",
        "www.corp",
    ] {
        assert_eq!(status(&hosts, host), Some(Status::Confirmed), "{host}");
    }
    assert_eq!(status(&hosts, "mail"), Some(Status::NotFound));
    let by = |host: &str| &hosts.iter().find(|h| h.hostname == host).unwrap().found_by;
    assert!(by("web01.example.com").contains("cname"));
    assert!(by("mx.corp.example.com").contains("dns_records"));
    assert!(by("web03-stg.example.com").contains("guess"));
    assert_eq!(reports.last().unwrap().outcome, Outcome::Complete);
}

#[tokio::test(flavor = "multi_thread")]
async fn wildcard_names_need_evidence() {
    let (hosts, _) = run(
        |host, kind| match (host, kind) {
            ("example.com", RecordType::MX) => {
                Ok(vec![RData::MX(MX::new(10, name("mx.example.com")))])
            }
            _ => Ok(vec![ip(9)]),
        },
        &["www"],
    )
    .await;
    assert_eq!(status(&hosts, "mx"), Some(Status::Likely));
    assert_eq!(status(&hosts, "www"), Some(Status::Wildcard));
    let live = hosts.iter().filter(|h| h.status <= Status::Likely).count();
    assert_eq!(live, 2, "only the target and the MX host");
}

#[tokio::test(flavor = "multi_thread")]
async fn broken_dns_is_reported() {
    let (hosts, reports) = run(|_, _| Err(ResponseCode::ServFail), &["www"]).await;
    assert_eq!(status(&hosts, "www"), Some(Status::Failed));
    assert!(matches!(
        reports.last().unwrap().outcome,
        Outcome::Failed(_)
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn guessing_goes_on_while_it_pays() {
    let (hosts, _) = run(
        |host, _| {
            let number = host
                .strip_prefix("gw")
                .and_then(|rest| rest.strip_suffix(".example.com"));
            match number {
                Some(n) if n.len() == 3 && n.parse::<u32>().is_ok_and(|n| n < 60) => {
                    Ok(vec![ip(1)])
                }
                _ => Err(ResponseCode::NXDomain),
            }
        },
        &["gw000"],
    )
    .await;
    // Three rounds alone would only reach gw009.
    assert_eq!(status(&hosts, "gw059"), Some(Status::Confirmed));
}

#[tokio::test(flavor = "multi_thread")]
async fn does_not_guess_inside_a_wildcard_zone() {
    let (hosts, _) = run(
        |host, kind| match (host, kind) {
            ("example.com", RecordType::MX) => {
                Ok(vec![RData::MX(MX::new(10, name("db1.any.example.com")))])
            }
            ("example.com", _) => Ok(vec![ip(1)]),
            (host, _) if host.ends_with(".any.example.com") => Ok(vec![ip(9)]),
            _ => Err(ResponseCode::NXDomain),
        },
        &["www"],
    )
    .await;
    assert_eq!(status(&hosts, "db1.any"), Some(Status::Likely));
    let inside = hosts
        .iter()
        .filter(|h| h.hostname.ends_with(".any.example.com"));
    assert_eq!(inside.count(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn tries_the_less_likely_words_too() {
    let (hosts, _) = run(
        |host, _| match host {
            "rare.example.com" => Ok(vec![ip(1)]),
            _ => Err(ResponseCode::NXDomain),
        },
        &["www"],
    )
    .await;
    assert_eq!(status(&hosts, "rare"), Some(Status::Confirmed));
}
