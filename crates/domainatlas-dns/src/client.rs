//! One DNS question to one resolver: UDP first, TCP when the reply is truncated.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use hickory_proto::op::{Edns, Message, MessageType, Query, ResponseCode};
use hickory_proto::rr::{Name, RData};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{timeout_at, Instant};

use crate::transport::Transport;

pub use hickory_proto::rr::RecordType;

/// Payload size that avoids IP fragmentation on normal networks.
const EDNS_PAYLOAD: u16 = 1232;
const MAX_CNAME_HOPS: usize = 16;

#[derive(Debug, Clone, thiserror::Error)]
pub enum LookupError {
    #[error("no reply before the timeout")]
    Timeout,
    #[error("network error: {0}")]
    Network(String),
    #[error("resolver answered {0}")]
    Refused(String),
    #[error("unusable reply: {0}")]
    BadReply(String),
    #[error("the name cannot be sent as a DNS question: {0}")]
    BadName(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Records of the requested type came back.
    Found,
    /// The resolver reported no error but returned no records of this type.
    /// Some DNS hosts send this for names that do not exist.
    NoData,
    /// The name, or the end of its CNAME chain, does not exist.
    NxDomain,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Record {
    #[serde(rename = "type")]
    pub kind: String,
    pub value: String,
    pub ttl: u32,
}

#[derive(Debug, Clone)]
pub struct Reply {
    /// The resolver that sent this reply.
    pub server: SocketAddr,
    pub status: Status,
    /// CNAME chain starting at the requested name.
    pub cnames: Vec<String>,
    pub addresses: Vec<IpAddr>,
    pub records: Vec<Record>,
}

impl Reply {
    /// True when the reply proves nothing exists at the name. A CNAME whose
    /// target is missing still proves that the name itself exists.
    pub fn is_missing(&self) -> bool {
        self.status == Status::NxDomain && self.cnames.is_empty()
    }
}

fn host(name: &Name) -> String {
    let text = name.to_ascii().to_ascii_lowercase();
    match text.strip_suffix('.') {
        Some(rest) if !rest.is_empty() => rest.to_string(),
        _ => text,
    }
}

fn network(error: std::io::Error) -> LookupError {
    LookupError::Network(error.to_string())
}

/// Two names with nothing between them, in the order that DNSSEC sorts names.
pub type Gap = (String, String);

pub(crate) async fn query(
    transport: &Transport,
    server: SocketAddr,
    name: &str,
    kind: RecordType,
    wait: Duration,
) -> Result<Reply, LookupError> {
    let (qname, reply) = exchange(transport, server, name, kind, false, wait).await?;
    interpret(server, &reply, &qname, kind)
}

/// Asks for the NSEC record of a name. For a name that does not exist, the reply
/// has the record that proves it. Both kinds are returned.
pub(crate) async fn gaps(
    transport: &Transport,
    server: SocketAddr,
    name: &str,
    wait: Duration,
) -> Result<Vec<Gap>, LookupError> {
    let (_, reply) = exchange(transport, server, name, RecordType::NSEC, true, wait).await?;
    let code = reply.metadata.response_code;
    if code != ResponseCode::NoError && code != ResponseCode::NXDomain {
        return Err(LookupError::Refused(code.to_string()));
    }
    let records = reply.answers.iter().chain(&reply.authorities);
    Ok(records
        .filter_map(|record| match &record.data {
            RData::Unknown { code, rdata } if *code == RecordType::NSEC => {
                Some((host(&record.name), host(&first_name(&rdata.anything)?)))
            }
            _ => None,
        })
        .collect())
}

/// Reads the name at the start of a record. Names in NSEC records are never
/// compressed.
fn first_name(data: &[u8]) -> Option<Name> {
    let mut labels: Vec<&[u8]> = Vec::new();
    let mut rest = data;
    loop {
        let (&size, after) = rest.split_first()?;
        if size == 0 {
            return Name::from_labels(labels).ok();
        }
        let size = usize::from(size);
        if size > 63 || after.len() < size {
            return None;
        }
        labels.push(&after[..size]);
        rest = &after[size..];
    }
}

async fn exchange(
    transport: &Transport,
    server: SocketAddr,
    name: &str,
    kind: RecordType,
    dnssec: bool,
    wait: Duration,
) -> Result<(Name, Message), LookupError> {
    let qname =
        Name::from_ascii(format!("{name}.")).map_err(|e| LookupError::BadName(e.to_string()))?;
    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(qname.clone(), kind));
    let mut edns = Edns::new();
    edns.set_max_payload(EDNS_PAYLOAD);
    edns.set_dnssec_ok(dnssec);
    message.set_edns(edns);

    let reply = timeout_at(
        Instant::now() + wait,
        transport.ask(server, &mut message, &qname, kind),
    )
    .await
    .map_err(|_| LookupError::Timeout)??;
    let reply = if reply.metadata.truncation {
        let id = message.metadata.id;
        let bytes = message
            .to_vec()
            .map_err(|e| LookupError::BadName(e.to_string()))?;
        timeout_at(Instant::now() + wait, tcp(server, &bytes, id, &qname, kind))
            .await
            .map_err(|_| LookupError::Timeout)??
    } else {
        reply
    };
    Ok((qname, reply))
}

async fn tcp(
    server: SocketAddr,
    bytes: &[u8],
    id: u16,
    qname: &Name,
    kind: RecordType,
) -> Result<Message, LookupError> {
    let mut stream = TcpStream::connect(server).await.map_err(network)?;
    let mut framed = (bytes.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(bytes);
    stream.write_all(&framed).await.map_err(network)?;
    let size = stream.read_u16().await.map_err(network)?;
    let mut buffer = vec![0u8; usize::from(size)];
    stream.read_exact(&mut buffer).await.map_err(network)?;
    let message = Message::from_vec(&buffer).map_err(|e| LookupError::BadReply(e.to_string()))?;
    if !matches(&message, id, qname, kind) {
        return Err(LookupError::BadReply(
            "it answers a different question".into(),
        ));
    }
    Ok(message)
}

pub(crate) fn matches(message: &Message, id: u16, qname: &Name, kind: RecordType) -> bool {
    message.metadata.id == id
        && message.metadata.message_type == MessageType::Response
        && message.queries.len() == 1
        && message.queries[0].query_type() == kind
        && host(message.queries[0].name()) == host(qname)
}

fn interpret(
    server: SocketAddr,
    message: &Message,
    qname: &Name,
    kind: RecordType,
) -> Result<Reply, LookupError> {
    let code = message.metadata.response_code;
    if code != ResponseCode::NoError && code != ResponseCode::NXDomain {
        return Err(LookupError::Refused(code.to_string()));
    }

    // Follow the CNAME chain by owner name, so unrelated records are ignored.
    let mut owner = host(qname);
    let mut cnames: Vec<String> = Vec::new();
    if kind != RecordType::CNAME {
        while cnames.len() < MAX_CNAME_HOPS {
            let next = message.answers.iter().find_map(|r| match &r.data {
                RData::CNAME(target) if host(&r.name) == owner => Some(host(&target.0)),
                _ => None,
            });
            match next {
                Some(target) if !cnames.contains(&target) => {
                    owner = target.clone();
                    cnames.push(target);
                }
                _ => break,
            }
        }
    }

    let mut records = Vec::new();
    let mut addresses = Vec::new();
    for record in &message.answers {
        if record.record_type() != kind || host(&record.name) != owner {
            continue;
        }
        let value = match &record.data {
            RData::A(ip) => {
                addresses.push(IpAddr::V4(ip.0));
                ip.0.to_string()
            }
            RData::AAAA(ip) => {
                addresses.push(IpAddr::V6(ip.0));
                ip.0.to_string()
            }
            RData::CNAME(target) => host(&target.0),
            RData::NS(target) => host(&target.0),
            RData::PTR(target) => host(&target.0),
            RData::MX(mx) => format!("{} {}", mx.preference, host(&mx.exchange)),
            RData::TXT(txt) => txt
                .txt_data
                .iter()
                .map(|part| String::from_utf8_lossy(part))
                .collect(),
            other => other.to_string(),
        };
        records.push(Record {
            kind: kind.to_string(),
            value,
            ttl: record.ttl,
        });
    }
    records.sort();
    records.dedup();
    addresses.sort();
    addresses.dedup();

    let status = if !records.is_empty() {
        Status::Found
    } else if code == ResponseCode::NXDomain {
        Status::NxDomain
    } else if !message.metadata.recursion_available {
        // An empty reply from a server that does not recurse proves nothing.
        return Err(LookupError::BadReply(
            "the server does not resolve names for us".into(),
        ));
    } else {
        Status::NoData
    };
    Ok(Reply {
        server,
        status,
        cnames,
        addresses,
        records,
    })
}
