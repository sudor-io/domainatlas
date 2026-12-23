//! Pulls hostnames out of any text: JSON, HTML, CSV or lists of URLs.
//!
//! One scanner for every format also works on replies that were cut off.

use std::collections::BTreeSet;

use domainatlas_dns::{in_scope, normalize};

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Extracted {
    pub names: BTreeSet<String>,
    /// Parents of wildcard entries: `*.dev.example.com` gives `dev.example.com`.
    /// They hint that names exist below, but are not proof of a host.
    pub zones: BTreeSet<String>,
}

fn is_hex(bytes: &[u8], from: usize, count: usize) -> bool {
    bytes
        .get(from..from + count)
        .is_some_and(|part| part.iter().all(u8::is_ascii_hexdigit))
}

/// Length of an escape sequence at `at`, or 0. Without this, `\nwww.example.com`
/// in JSON would be read as `nwww.example.com`, and `%2Fwww` as `2fwww`.
fn escape_length(bytes: &[u8], at: usize) -> usize {
    match bytes[at] {
        b'\\' if bytes.get(at + 1) == Some(&b'u') && is_hex(bytes, at + 2, 4) => 6,
        b'\\' => 2,
        b'%' => {
            let mut end = at + 1;
            // Skip repeated encoding, such as %252F.
            while bytes[end..].starts_with(b"25") && is_hex(bytes, end + 2, 2) {
                end += 2;
            }
            if is_hex(bytes, end, 2) {
                end + 2 - at
            } else {
                1
            }
        }
        _ => 0,
    }
}

pub fn extract(text: &str, domain: &str) -> Extracted {
    let bytes = text.as_bytes();
    let mut found = Extracted::default();
    let mut at = 0;
    let mut star = false;
    while at < bytes.len() {
        let skip = escape_length(bytes, at);
        if skip > 0 {
            at += skip;
            star = false;
            continue;
        }
        let start = at;
        while at < bytes.len()
            && (bytes[at].is_ascii_alphanumeric() || matches!(bytes[at], b'-' | b'_' | b'.'))
        {
            at += 1;
        }
        if at == start {
            star = bytes[at] == b'*';
            at += 1;
            continue;
        }
        // The token is ASCII, so these are valid character boundaries.
        let token = &text[start..at];
        let name = token.trim_matches(['.', '-']);
        if name.len() >= domain.len() {
            if let Ok(name) = normalize(name) {
                if in_scope(&name, domain) {
                    if star && token.starts_with('.') {
                        found.zones.insert(name);
                    } else {
                        found.names.insert(name);
                    }
                }
            }
        }
        star = false;
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(text: &str) -> Vec<String> {
        extract(text, "example.com").names.into_iter().collect()
    }

    #[test]
    fn reads_json_with_escapes() {
        let text = r#"{"name_value":"a.example.com\nb.example.com\n*.dev.example.com","x":"\u003cc.example.com\u003e","u":"https:\/\/d.example.com\/x"}"#;
        let found = extract(text, "example.com");
        assert_eq!(
            Vec::from_iter(found.names),
            [
                "a.example.com",
                "b.example.com",
                "c.example.com",
                "d.example.com"
            ]
        );
        assert_eq!(Vec::from_iter(found.zones), ["dev.example.com"]);
    }

    #[test]
    fn reads_urls_html_and_csv() {
        assert_eq!(
            names("http://x.com/?u=https%3A%2F%2Fa.example.com%2F"),
            ["a.example.com"]
        );
        assert_eq!(
            names("u=http%253A%252F%252Fb.example.com"),
            ["b.example.com"]
        );
        assert_eq!(names("<td>C.Example.com</td>"), ["c.example.com"]);
        assert_eq!(names("d.example.com,192.0.2.1"), ["d.example.com"]);
        assert_eq!(names("me@mail.example.com."), ["mail.example.com"]);
    }

    #[test]
    fn ignores_other_domains_and_broken_input() {
        assert!(names("badexample.com example.com.evil.net a..example.com").is_empty());
        assert!(names("é % %2 \\ \\u12 100%").is_empty());
        assert_eq!(names("éa.example.comé"), ["a.example.com"]);
    }
}
