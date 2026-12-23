//! Names mentioned in the domain's own DNS records.

use domainatlas_dns::{Pool, RecordType};
use futures_util::future::join_all;

use crate::extract::{extract, Extracted};

const SERVICES: &[&str] = &[
    "_autodiscover._tcp",
    "_caldavs._tcp",
    "_carddavs._tcp",
    "_imaps._tcp",
    "_submission._tcp",
    "_sip._tls",
    "_sip._tcp",
    "_sip._udp",
    "_sipfederationtls._tcp",
    "_xmpp-client._tcp",
    "_xmpp-server._tcp",
    "_ldap._tcp",
    "_kerberos._tcp",
    "_kerberos._udp",
    "_matrix._tcp",
    "_minecraft._tcp",
    "_stun._udp",
    "_turn._udp",
];

/// Reads NS, MX, TXT, SOA, DMARC and SRV records and collects names under the
/// domain. Also returns how many lookups failed, out of how many.
pub(crate) async fn collect(pool: &Pool, domain: &str) -> (Extracted, usize, usize) {
    let mut questions: Vec<(String, RecordType)> = [
        RecordType::NS,
        RecordType::MX,
        RecordType::TXT,
        RecordType::SOA,
    ]
    .into_iter()
    .map(|kind| (domain.to_string(), kind))
    .collect();
    questions.push((format!("_dmarc.{domain}"), RecordType::TXT));
    questions.extend(
        SERVICES
            .iter()
            .map(|s| (format!("{s}.{domain}"), RecordType::SRV)),
    );

    let replies = join_all(
        questions
            .iter()
            .map(|(name, kind)| pool.lookup(name, *kind)),
    )
    .await;
    let mut found = Extracted::default();
    let mut failed = 0;
    for reply in &replies {
        match reply {
            Ok(reply) => {
                let values = reply.records.iter().map(|r| r.value.as_str());
                for text in values.chain(reply.cnames.iter().map(String::as_str)) {
                    found.names.extend(extract(text, domain).names);
                }
            }
            Err(_) => failed += 1,
        }
    }
    (found, failed, replies.len())
}
