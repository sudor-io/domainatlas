//! The user's own list of approved assets, as a CSV file.
//!
//! A scan cannot know who owns a host or whether it is approved. This file adds
//! that, and live hosts missing from it are reported as unapproved.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{bail, Context, Result};
use domainatlas_dns::normalize;

#[derive(Debug, Default)]
pub struct Inventory {
    /// Extra columns, in file order.
    pub columns: Vec<String>,
    exact: BTreeMap<String, Vec<String>>,
    /// `*.shop.example.com` rows, stored without the star.
    zones: BTreeMap<String, Vec<String>>,
}

impl Inventory {
    pub fn read(path: &Path) -> Result<Self> {
        let file =
            std::fs::File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
        Self::parse(file).with_context(|| format!("cannot use {}", path.display()))
    }

    fn parse(input: impl std::io::Read) -> Result<Self> {
        let mut reader = csv::ReaderBuilder::new()
            .trim(csv::Trim::All)
            .from_reader(input);
        let headers = reader.headers()?.clone();
        let Some(key) = headers.iter().position(|h| {
            h.trim_start_matches('\u{feff}')
                .eq_ignore_ascii_case("hostname")
        }) else {
            bail!("the first line needs a \"hostname\" column");
        };
        let others = |record: &csv::StringRecord| -> Vec<String> {
            let kept = record.iter().enumerate().filter(|(i, _)| *i != key);
            kept.map(|(_, value)| value.to_string()).collect()
        };
        let mut inventory = Self {
            columns: others(&headers),
            ..Self::default()
        };
        for record in reader.records() {
            let record = record?;
            let name = record.get(key).unwrap_or("");
            if name.is_empty() {
                continue;
            }
            let (list, name) = match name.strip_prefix("*.") {
                Some(zone) => (&mut inventory.zones, zone),
                None => (&mut inventory.exact, name),
            };
            let line = record.position().map_or(0, |p| p.line());
            let name = normalize(name).with_context(|| format!("line {line}: \"{name}\""))?;
            list.insert(name, others(&record));
        }
        Ok(inventory)
    }

    /// The row for this host, or `None` when it is not approved. An exact row
    /// wins over a wildcard, and a closer wildcard over a wider one.
    pub fn find(&self, hostname: &str) -> Option<&[String]> {
        if let Some(row) = self.exact.get(hostname) {
            return Some(row);
        }
        let mut rest = hostname;
        while let Some((_, parent)) = rest.split_once('.') {
            if let Some(row) = self.zones.get(parent) {
                return Some(row);
            }
            rest = parent;
        }
        None
    }

    /// Approved hosts that the scan did not list.
    pub fn missing<'a>(&'a self, known: &'a [&str]) -> impl Iterator<Item = &'a str> {
        self.exact
            .keys()
            .map(String::as_str)
            .filter(move |name| !known.contains(name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_hosts() {
        let text = "owner,hostname,team\nAna,WWW.example.com,web\nBo,*.shop.example.com,shop\nCy,*.eu.shop.example.com,eu\n";
        let list = Inventory::parse(text.as_bytes()).unwrap();
        assert_eq!(list.columns, ["owner", "team"]);
        assert_eq!(list.find("www.example.com").unwrap(), ["Ana", "web"]);
        assert_eq!(list.find("a.b.shop.example.com").unwrap(), ["Bo", "shop"]);
        assert_eq!(list.find("a.eu.shop.example.com").unwrap(), ["Cy", "eu"]);
        assert!(list.find("shop.example.com").is_none());
        assert!(list.find("dev.example.com").is_none());
        assert_eq!(Vec::from_iter(list.missing(&["x"])), ["www.example.com"]);
    }

    #[test]
    fn explains_bad_files() {
        assert!(Inventory::parse("name\nx\n".as_bytes()).is_err());
        let error = Inventory::parse("hostname\nok.com\nbad name\n".as_bytes()).unwrap_err();
        assert!(format!("{error:#}").contains("line 3"), "{error:#}");
    }
}
