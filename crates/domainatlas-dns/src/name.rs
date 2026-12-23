//! Hostname clean-up and scope checks.

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NameError {
    #[error("the name is empty")]
    Empty,
    #[error("the name is longer than 253 characters")]
    TooLong,
    #[error("a part of the name is empty or longer than 63 characters")]
    BadLabel,
    #[error("the name contains a character that is not allowed in a hostname")]
    BadCharacter,
    #[error("the name is outside the target domain")]
    OutOfScope,
}

/// Lowercases a hostname, strips the trailing dot and checks its syntax.
/// Underscores are allowed because names like `_dmarc` are common in DNS.
/// International names must already be in their `xn--` form.
pub fn normalize(input: &str) -> Result<String, NameError> {
    let trimmed = input.trim();
    let name = trimmed
        .strip_suffix('.')
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    if name.is_empty() {
        return Err(NameError::Empty);
    }
    if name.len() > 253 {
        return Err(NameError::TooLong);
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(NameError::BadLabel);
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(NameError::BadCharacter);
        }
    }
    Ok(name)
}

/// True for the domain itself and any name below it.
pub fn in_scope(name: &str, domain: &str) -> bool {
    name == domain
        || name
            .strip_suffix(domain)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

/// Turns an input line into a full hostname under `domain`.
///
/// A line that already ends in the domain is used as it is. Anything else is
/// treated as a prefix when `as_prefix` is set, and rejected otherwise.
pub fn candidate(line: &str, domain: &str, as_prefix: bool) -> Result<String, NameError> {
    let line = line.trim();
    let line = line.strip_prefix("*.").unwrap_or(line);
    let name = normalize(line)?;
    if in_scope(&name, domain) {
        return Ok(name);
    }
    if as_prefix {
        return normalize(&format!("{name}.{domain}"));
    }
    Err(NameError::OutOfScope)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleans_and_rejects() {
        assert_eq!(normalize(" WWW.Example.COM. ").unwrap(), "www.example.com");
        assert_eq!(
            normalize("_dmarc.example.com").unwrap(),
            "_dmarc.example.com"
        );
        assert_eq!(normalize(""), Err(NameError::Empty));
        assert_eq!(normalize("a..b"), Err(NameError::BadLabel));
        assert_eq!(normalize("a b.com"), Err(NameError::BadCharacter));
        assert_eq!(normalize("a\x1b[31m.com"), Err(NameError::BadCharacter));
        assert_eq!(normalize(&"a".repeat(64)), Err(NameError::BadLabel));
        assert_eq!(normalize(&["abcd"; 60].join(".")), Err(NameError::TooLong));
    }

    #[test]
    fn scope_needs_a_label_boundary() {
        assert!(in_scope("a.example.com", "example.com"));
        assert!(in_scope("example.com", "example.com"));
        assert!(!in_scope("badexample.com", "example.com"));
        assert!(!in_scope("example.com.evil.net", "example.com"));
    }

    #[test]
    fn builds_candidates() {
        let d = "example.com";
        assert_eq!(candidate("api", d, true).unwrap(), "api.example.com");
        assert_eq!(
            candidate("*.dev.example.com", d, false).unwrap(),
            "dev.example.com"
        );
        assert_eq!(
            candidate("api.example.com", d, true).unwrap(),
            "api.example.com"
        );
        assert_eq!(
            candidate("api.other.com", d, false),
            Err(NameError::OutOfScope)
        );
    }
}
