//! Who runs the network behind each address.
//!
//! Network numbers come from Team Cymru's free DNS service, so no key or
//! database download is needed. One question covers a whole address block.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

use domainatlas_dns::{Pool, RecordType, Status};
use futures_util::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// The address belongs to a CDN. The real server is somewhere else.
    CdnEdge,
    /// The address belongs to the host itself, or to its load balancer.
    Host,
    /// A private or reserved address, only reachable inside a network.
    Private,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Network {
    pub ip: IpAddr,
    pub role: Role,
    /// Short provider name, or the registered network name.
    pub provider: Option<String>,
    pub asn: Option<u32>,
    pub prefix: Option<String>,
    /// Country where the block is registered, not where the server is.
    pub country: Option<String>,
}

/// Network number, short name, and whether the whole network is a CDN.
const PROVIDERS: &[(u32, &str, bool)] = &[
    (13335, "Cloudflare", true),
    (209242, "Cloudflare", true),
    (20940, "Akamai", true),
    (16625, "Akamai", true),
    (54113, "Fastly", true),
    (19551, "Imperva", true),
    (30148, "Sucuri", true),
    (60068, "CDN77", true),
    (15133, "Edgio", true),
    (22822, "Edgio", true),
    (16509, "Amazon AWS", false),
    (14618, "Amazon AWS", false),
    (15169, "Google", false),
    (396982, "Google Cloud", false),
    (8075, "Microsoft Azure", false),
    (31898, "Oracle Cloud", false),
    (36351, "IBM Cloud", false),
    (45102, "Alibaba Cloud", false),
    (132203, "Tencent Cloud", false),
    (14061, "DigitalOcean", false),
    (63949, "Akamai Linode", false),
    (20473, "Vultr", false),
    (24940, "Hetzner", false),
    (16276, "OVHcloud", false),
    (51167, "Contabo", false),
    (12876, "Scaleway", false),
    (47583, "Hostinger", false),
    (26496, "GoDaddy", false),
    (36459, "GitHub", false),
    (14413, "LinkedIn", false),
    (14340, "Salesforce", false),
    (22606, "Salesforce", false),
    (11377, "Twilio SendGrid", false),
];

/// CNAME endings that name a CDN.
const CDN_ALIASES: &[(&str, &str)] = &[
    ("edgekey.net", "Akamai"),
    ("edgesuite.net", "Akamai"),
    ("akamaiedge.net", "Akamai"),
    ("akamai.net", "Akamai"),
    ("akamaized.net", "Akamai"),
    ("cloudfront.net", "Amazon CloudFront"),
    ("cdn.cloudflare.net", "Cloudflare"),
    ("fastly.net", "Fastly"),
    ("fastlylb.net", "Fastly"),
    ("azureedge.net", "Azure CDN"),
    ("azurefd.net", "Azure Front Door"),
    ("impervadns.net", "Imperva"),
    ("incapdns.net", "Imperva"),
    ("b-cdn.net", "Bunny CDN"),
    ("cdn77.org", "CDN77"),
];

fn cdn_alias(cnames: &[String]) -> Option<&'static str> {
    cnames.iter().rev().find_map(|cname| {
        CDN_ALIASES
            .iter()
            .find(|(ending, _)| {
                cname
                    .strip_suffix(ending)
                    .is_some_and(|rest| rest.ends_with('.'))
            })
            .map(|(_, name)| *name)
    })
}

/// True for addresses on the public internet.
pub(crate) fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_documentation()
                || a == 0
                || a >= 240
                || (a == 100 && (64..128).contains(&b))
                || (a == 198 && (b == 18 || b == 19))
                || (a == 192 && b == 0 && c == 0))
        }
        IpAddr::V6(ip) => {
            let first = ip.segments()[0];
            // Only 2000::/3 is in public use, minus the documentation block.
            first & 0xe000 == 0x2000 && !(first == 0x2001 && ip.segments()[1] == 0x0db8)
        }
    }
}

/// Addresses in one block share an answer: /24 for IPv4 and /48 for IPv6.
fn block(ip: &IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            format!("{c}.{b}.{a}.origin.asn.cymru.com")
        }
        IpAddr::V6(ip) => {
            let digits: String = ip.segments()[..3]
                .iter()
                .map(|s| format!("{s:04x}"))
                .collect();
            let reversed: Vec<String> = digits.chars().rev().map(String::from).collect();
            format!("{}.origin6.asn.cymru.com", reversed.join("."))
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
struct Origin {
    asn: u32,
    prefix: String,
    country: String,
}

/// Reads `13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11`.
fn parse_origin(text: &str) -> Option<Origin> {
    let mut parts = text.split('|').map(str::trim);
    let asn = parts.next()?.split_whitespace().next()?.parse().ok()?;
    let prefix = parts.next()?;
    prefix.contains('/').then(|| Origin {
        asn,
        prefix: prefix.to_string(),
        country: parts.next().unwrap_or("").to_string(),
    })
}

/// Reads the last part of `13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US`.
fn parse_name(text: &str) -> Option<String> {
    let name = text.rsplit('|').next()?.trim();
    let name = name.rsplit_once(", ").map_or(name, |(name, _)| name);
    // `WIKIMEDIA - Wikimedia Foundation Inc.` has a code before the real name.
    let name = name.split_once(" - ").map_or(name, |(_, name)| name).trim();
    (!name.is_empty()).then(|| name.chars().filter(|c| !c.is_control()).collect())
}

async fn text(pool: &Pool, name: &str) -> Result<Option<String>, String> {
    let reply = pool
        .lookup(name, RecordType::TXT)
        .await
        .map_err(|e| e.to_string())?;
    Ok(match reply.status {
        // Overlapping blocks give several answers. The longest prefix is exact.
        Status::Found => reply.records.into_iter().map(|r| r.value).max_by_key(|v| {
            parse_origin(v).and_then(|o| o.prefix.split_once('/')?.1.parse::<u8>().ok())
        }),
        _ => None,
    })
}

/// Looks up every host's addresses. Returns networks per hostname and the
/// number of address blocks whose lookup failed.
pub async fn networks(
    pool: &Pool,
    hosts: &[(String, Vec<IpAddr>, Vec<String>)],
) -> (BTreeMap<String, Vec<Network>>, usize) {
    let blocks: BTreeSet<String> = hosts
        .iter()
        .flat_map(|(_, ips, _)| ips)
        .filter(|ip| is_public(ip))
        .map(block)
        .collect();
    let answers: Vec<(String, Result<Option<String>, String>)> = stream::iter(blocks)
        .map(|name| async move {
            let answer = text(pool, &name).await;
            (name, answer)
        })
        .buffer_unordered(50)
        .collect()
        .await;
    let failed = answers.iter().filter(|(_, answer)| answer.is_err()).count();
    let origins: HashMap<String, Origin> = answers
        .into_iter()
        .filter_map(|(name, answer)| Some((name, parse_origin(&answer.ok()??)?)))
        .collect();

    let numbers: BTreeSet<u32> = origins
        .values()
        .map(|o| o.asn)
        .filter(|asn| !PROVIDERS.iter().any(|(known, ..)| known == asn))
        .collect();
    let names: HashMap<u32, String> = stream::iter(numbers)
        .map(|asn| async move {
            let answer = text(pool, &format!("AS{asn}.asn.cymru.com")).await.ok()??;
            Some((asn, parse_name(&answer)?))
        })
        .buffer_unordered(50)
        .filter_map(|found| async { found })
        .collect()
        .await;

    let networks = hosts
        .iter()
        .map(|(host, ips, cnames)| {
            let alias = cdn_alias(cnames);
            let list = ips
                .iter()
                .map(|ip| {
                    if !is_public(ip) {
                        let role = Role::Private;
                        return Network {
                            ip: *ip,
                            role,
                            provider: None,
                            asn: None,
                            prefix: None,
                            country: None,
                        };
                    }
                    let origin = origins.get(&block(ip));
                    let known = origin.and_then(|o| PROVIDERS.iter().find(|p| p.0 == o.asn));
                    let is_cdn = alias.is_some() || known.is_some_and(|p| p.2);
                    let provider = alias
                        .or(known.map(|p| p.1))
                        .map(str::to_string)
                        .or_else(|| names.get(&origin?.asn).cloned());
                    Network {
                        ip: *ip,
                        role: if is_cdn { Role::CdnEdge } else { Role::Host },
                        provider,
                        asn: origin.map(|o| o.asn),
                        prefix: origin.map(|o| o.prefix.clone()),
                        country: origin.map(|o| o.country.clone()).filter(|c| !c.is_empty()),
                    }
                })
                .collect();
            (host.clone(), list)
        })
        .collect();
    (networks, failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_questions() {
        assert_eq!(
            block(&"1.2.3.4".parse().unwrap()),
            "3.2.1.origin.asn.cymru.com"
        );
        assert_eq!(
            block(&"2606:4700:10::1".parse().unwrap()),
            "0.1.0.0.0.0.7.4.6.0.6.2.origin6.asn.cymru.com"
        );
    }

    #[test]
    fn reads_answers() {
        let origin = parse_origin("23028 1234 | 216.90.108.0/24 | US | arin | 1998-09-25").unwrap();
        assert_eq!(
            (origin.asn, origin.prefix.as_str()),
            (23028, "216.90.108.0/24")
        );
        assert_eq!(parse_origin("nonsense"), None);
        let name = parse_name("23028 | US | arin | 2002-01-04 | TEAM-CYMRU, US");
        assert_eq!(name.unwrap(), "TEAM-CYMRU");
        let name = parse_name(
            "14907 | US | arin | 2006-09-20 | WIKIMEDIA - Wikimedia Foundation Inc., US",
        );
        assert_eq!(name.unwrap(), "Wikimedia Foundation Inc.");
    }

    #[test]
    fn knows_cdn_aliases_and_private_addresses() {
        assert_eq!(cdn_alias(&["www.x.com.edgekey.net".into()]), Some("Akamai"));
        assert_eq!(cdn_alias(&["notedgekey.net".into()]), None);
        for ip in [
            "10.0.0.1",
            "127.0.0.1",
            "100.64.0.1",
            "169.254.169.254",
            "::1",
            "fd00::1",
            "2001:db8::1",
        ] {
            assert!(!is_public(&ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "2606:4700::1"] {
            assert!(is_public(&ip.parse().unwrap()), "{ip}");
        }
    }
}
