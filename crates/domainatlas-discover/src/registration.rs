//! Registrar and dates of the domain, from the public RDAP service.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::sources::Client;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registration {
    pub domain: String,
    pub registrar: Option<String>,
    /// Dates as `YYYY-MM-DD`.
    pub registered: Option<String>,
    pub expires: Option<String>,
    pub updated: Option<String>,
}

fn date(value: &Value, action: &str) -> Option<String> {
    let event = value
        .get("events")?
        .as_array()?
        .iter()
        .find(|event| event.get("eventAction").and_then(Value::as_str) == Some(action))?;
    let day = event.get("eventDate")?.as_str()?.get(..10)?;
    day.bytes()
        .enumerate()
        .all(|(i, b)| {
            if i == 4 || i == 7 {
                b == b'-'
            } else {
                b.is_ascii_digit()
            }
        })
        .then(|| day.to_string())
}

fn registrar(value: &Value) -> Option<String> {
    let entity = value.get("entities")?.as_array()?.iter().find(|entity| {
        entity
            .get("roles")
            .and_then(Value::as_array)
            .is_some_and(|roles| roles.iter().any(|role| role == "registrar"))
    })?;
    let fields = entity.get("vcardArray")?.get(1)?.as_array()?;
    let name = fields
        .iter()
        .find(|field| field.get(0).and_then(Value::as_str) == Some("fn"))?;
    let name: String = name
        .get(3)?
        .as_str()?
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    (!name.is_empty()).then_some(name)
}

fn parse(domain: &str, body: &str) -> Result<Registration, String> {
    let value: Value = serde_json::from_str(body).map_err(|_| "the reply is not JSON")?;
    let found = Registration {
        domain: domain.to_string(),
        registrar: registrar(&value),
        registered: date(&value, "registration"),
        expires: date(&value, "expiration"),
        updated: date(&value, "last changed"),
    };
    if found.registrar.is_none() && found.registered.is_none() && found.expires.is_none() {
        return Err("the registry shares no registration data".into());
    }
    Ok(found)
}

/// Looks up the registered domain that `domain` belongs to.
pub async fn registration(client: &Client, domain: &str) -> Result<Registration, String> {
    let mut name = domain;
    loop {
        let url = format!("https://rdap.org/domain/{name}");
        match client.text(&url, Duration::from_secs(20)).await {
            Ok(body) => return parse(name, &body),
            // For a subdomain, ask about the level above it.
            Err(problem) => match name.split_once('.') {
                Some((_, parent)) if parent.contains('.') && problem == "HTTP 404" => name = parent,
                _ => return Err(problem),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_rdap() {
        let body = r#"{"events":[{"eventAction":"registration","eventDate":"1992-11-04T05:00:00Z"},
            {"eventAction":"expiration","eventDate":"2027-11-03T05:00:00Z"}],
            "entities":[{"roles":["registrar"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Example Registrar"]]]}]}"#;
        let found = parse("example.com", body).unwrap();
        assert_eq!(found.registrar.as_deref(), Some("Example Registrar"));
        assert_eq!(found.expires.as_deref(), Some("2027-11-03"));
        assert_eq!(found.updated, None);
        assert!(parse("example.com", "{}").is_err());
        assert!(parse("example.com", "<html>").is_err());
    }
}
