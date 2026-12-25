//! Public sources that need no API key.
//!
//! Each one reports whether it worked. A source that failed must never look the
//! same as a source that found nothing.

use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;
use tokio::time::{sleep, timeout_at, Instant as Deadline};

use crate::extract::{extract, Extracted};

const MAX_BODY: usize = 30 * 1024 * 1024;
const RETRY_WAIT: Duration = Duration::from_secs(4);
const MAX_TRIES: u32 = 3;
/// Subdomain Center is often busy, but it knows many names that others lack.
const PATIENT_TRIES: u32 = 8;
const LONGEST_WAIT: Duration = Duration::from_secs(10);
/// Pause between samples from the same source.
const SAMPLE_WAIT: Duration = Duration::from_secs(6);

type NextPage = fn(&str, &str, &str) -> Option<String>;

pub struct Source {
    pub name: &'static str,
    /// Addresses to try in order until one works.
    urls: fn(&str) -> Vec<String>,
    /// Address of the next page, given the current one's content, the domain and
    /// the current address.
    next: Option<NextPage>,
    /// How often to ask, for a source that sends a different sample each time.
    samples: usize,
    /// Finds errors that were sent with a success code.
    check: fn(&str) -> Result<(), String>,
}

impl std::fmt::Debug for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name)
    }
}

const MAX_PAGES: usize = 5;

fn any(_: &str) -> Result<(), String> {
    Ok(())
}

fn json(body: &str) -> Result<(), String> {
    if body.trim_start().starts_with(['[', '{']) {
        Ok(())
    } else {
        Err("the reply is not JSON".into())
    }
}

const MALTIVERSE_PAGE: usize = 500;

fn maltiverse(domain: &str, from: usize) -> String {
    format!(
        "https://api.maltiverse.com/search?query=hostname.keyword:*.{domain}&from={from}&size={MALTIVERSE_PAGE}"
    )
}

/// All sources. Common Crawl is handled in [`Client::fetch`], because the
/// address of its newest index has to be looked up first.
pub static SOURCES: &[Source] = &[
    Source {
        name: "crtsh",
        urls: |d| {
            vec![
                format!("https://crt.sh/?q=%25.{d}&output=json"),
                format!("https://crt.sh/?q=%25.{d}&output=json&exclude=expired"),
            ]
        },
        next: None,
        samples: 1,
        check: json,
    },
    Source {
        name: "certspotter",
        urls: |d| vec![certspotter(d)],
        next: Some(|body, d, _| {
            let page: Value = serde_json::from_str(body).ok()?;
            let id = page.as_array()?.last()?.get("id")?.as_str()?;
            id.bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| format!("{}&after={id}", certspotter(d)))
        }),
        samples: 1,
        check: json,
    },
    // Certificate logs plus other collected names. Without a key it allows 100
    // searches a day from one address.
    Source {
        name: "crtname",
        urls: |d| vec![format!("https://crt.name/v1/search?apex={d}&format=json")],
        next: None,
        samples: 1,
        check: json,
    },
    // Threat intelligence with many names that certificates never show. Without
    // a key it allows 20 requests a day from one address.
    Source {
        name: "maltiverse",
        urls: |d| vec![maltiverse(d, 0)],
        next: Some(|body, d, url| {
            let page: Value = serde_json::from_str(body).ok()?;
            let full = page.get("hits")?.get("hits")?.as_array()?.len() == MALTIVERSE_PAGE;
            let from = url.split_once("&from=")?.1.split('&').next()?;
            let from: usize = from.parse().ok()?;
            full.then(|| maltiverse(d, from + MALTIVERSE_PAGE))
        }),
        samples: 1,
        check: |body| {
            json(body)?;
            match body.contains("\"hits\"") {
                true => Ok(()),
                false => Err("the reply has no results in it".into()),
            }
        },
    },
    Source {
        name: "thc",
        urls: |d| {
            vec![format!(
                "https://ip.thc.org/api/v1/subdomains/download?domain={d}&limit=50000&hide_header=true"
            )]
        },
        next: None,
        samples: 1,
        check: any,
    },
    Source {
        name: "subdomaincenter",
        urls: |d| vec![format!("https://api.subdomain.center/?domain={d}")],
        next: None,
        samples: 8,
        check: json,
    },
    Source {
        name: "rapiddns",
        urls: |d| vec![format!("https://rapiddns.io/subdomain/{d}?full=1")],
        next: None,
        samples: 1,
        check: |body| {
            if body.contains("<table") {
                Ok(())
            } else {
                Err("the page has no result table".into())
            }
        },
    },
    Source {
        name: "hackertarget",
        urls: |d| vec![format!("https://api.hackertarget.com/hostsearch/?q={d}")],
        next: None,
        samples: 1,
        check: |body| {
            let first = body.lines().next().unwrap_or("");
            // Results look like "host,ip". Anything else is a message.
            if first.is_empty() || first.contains(',') || first.starts_with("No ") {
                Ok(())
            } else {
                Err(first.chars().filter(|c| !c.is_control()).take(80).collect())
            }
        },
    },
    Source {
        name: "sitedossier",
        urls: |d| vec![format!("http://www.sitedossier.com/parentdomain/{d}")],
        next: Some(|body, d, _| {
            let link = format!("/parentdomain/{d}/");
            let start = body.rfind(&link)? + link.len();
            let page: String = body[start..]
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            (!page.is_empty())
                .then(|| format!("http://www.sitedossier.com/parentdomain/{d}/{page}"))
        }),
        samples: 1,
        check: |body| {
            if body.contains("arent domain") || body.contains("No data currently available") {
                Ok(())
            } else {
                Err("the page is not a result page".into())
            }
        },
    },
    Source {
        name: "myssl",
        urls: |d| {
            vec![format!(
                "https://myssl.com/api/v1/discover_sub_domain?domain={d}"
            )]
        },
        next: None,
        samples: 1,
        check: json,
    },
    Source {
        name: "anubis",
        urls: |d| vec![format!("https://anubisdb.com/anubis/subdomains/{d}")],
        next: None,
        samples: 1,
        check: json,
    },
    Source {
        name: "hudsonrock",
        urls: |d| {
            vec![format!(
                "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/urls-by-domain?domain={d}"
            )]
        },
        next: None,
        samples: 1,
        check: json,
    },
    Source {
        name: "urlscan",
        urls: |d| vec![urlscan(d)],
        next: Some(|body, d, _| {
            let page: Value = serde_json::from_str(body).ok()?;
            if page.get("has_more")?.as_bool() != Some(true) {
                return None;
            }
            let sort = page
                .get("results")?
                .as_array()?
                .last()?
                .get("sort")?
                .as_array()?;
            let after: Vec<String> = sort
                .iter()
                .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_string))
                .collect();
            let after = after.join(",");
            // This text goes into an address, so only accept what is expected.
            after
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b',' | b'-' | b'_'))
                .then(|| format!("{}&search_after={after}", urlscan(d)))
        }),
        samples: 1,
        check: json,
    },
    Source {
        name: "wayback",
        // Collapsing on the start of the key drops most repeated hosts.
        urls: |d| {
            vec![format!(
                "https://web.archive.org/cdx/search/cdx?url=*.{d}&output=text&fl=original&collapse=urlkey:{}&limit=50000",
                d.len() + 16
            )]
        },
        next: None,
        samples: 1,
        check: any,
    },
    Source {
        name: COMMON_CRAWL,
        urls: |_| Vec::new(),
        next: None,
        samples: 1,
        check: any,
    },
];

const COMMON_CRAWL: &str = "commoncrawl";

fn certspotter(domain: &str) -> String {
    format!("https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names")
}

fn urlscan(domain: &str) -> String {
    format!("https://urlscan.io/api/v1/search/?q=page.domain:{domain}&size=100")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "state", content = "reason")]
pub enum Outcome {
    Complete,
    /// Some data arrived before something went wrong.
    Partial(String),
    Failed(String),
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub source: &'static str,
    pub outcome: Outcome,
    /// Names under the target domain, including ones other sources also gave.
    pub names: usize,
    pub seconds: f32,
}

struct Page {
    body: String,
    cut_off: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Client {
    http: reqwest::Client,
    /// Longest time one source may take in total.
    limit: Duration,
}

impl Client {
    pub fn new(limit: Duration) -> Result<Self, reqwest::Error> {
        let http = reqwest::Client::builder()
            .user_agent(concat!("DomainAtlas/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::limited(5))
            .build()?;
        Ok(Self { http, limit })
    }

    /// Fetches one complete page.
    pub(crate) async fn text(&self, url: &str, limit: Duration) -> Result<String, String> {
        let page = self.get(url, Deadline::now() + limit).await?;
        match page.cut_off {
            Some(problem) => Err(problem),
            None => Ok(page.body),
        }
    }

    /// Runs one source and returns what it found with a report.
    pub async fn fetch(&self, source: &Source, domain: &str) -> (Extracted, Report) {
        let started = Instant::now();
        let deadline = Deadline::now() + self.limit;
        let mut found = Extracted::default();
        let outcome = self.collect(source, domain, deadline, &mut found).await;
        let report = Report {
            source: source.name,
            outcome,
            names: found.names.len(),
            seconds: started.elapsed().as_secs_f32(),
        };
        (found, report)
    }

    async fn collect(
        &self,
        source: &Source,
        domain: &str,
        deadline: Deadline,
        found: &mut Extracted,
    ) -> Outcome {
        let urls = if source.name == COMMON_CRAWL {
            match self.crawl_urls(domain, deadline).await {
                Ok(urls) => urls,
                Err(reason) => return Outcome::Failed(reason),
            }
        } else {
            (source.urls)(domain)
        };

        let mut reason = String::from("no address to ask");
        for (index, url) in urls.iter().enumerate() {
            match self
                .pages(source, domain, url.clone(), deadline, found)
                .await
            {
                Ok(None) if index == 0 => {
                    for _ in 1..source.samples {
                        if Deadline::now() + SAMPLE_WAIT >= deadline {
                            break;
                        }
                        sleep(SAMPLE_WAIT).await;
                        let before = found.names.len();
                        // The first reply already counts, so a failure only ends this.
                        let more = self
                            .pages(source, domain, url.clone(), deadline, found)
                            .await;
                        let new = found.names.len() - before;
                        if more.is_err() || new * 20 < before {
                            break;
                        }
                    }
                    return Outcome::Complete;
                }
                Ok(None) => return Outcome::Partial(format!("used a smaller query: {reason}")),
                Ok(Some(problem)) => return Outcome::Partial(problem),
                Err(problem) => reason = problem,
            }
        }
        Outcome::Failed(reason)
    }

    /// `Err` means nothing was received. `Ok(Some(..))` means it stopped early.
    async fn pages(
        &self,
        source: &Source,
        domain: &str,
        mut url: String,
        deadline: Deadline,
        found: &mut Extracted,
    ) -> Result<Option<String>, String> {
        for number in 1..=MAX_PAGES {
            let page = match self.get(&url, deadline).await {
                Ok(page) => page,
                Err(problem) if number == 1 => return Err(problem),
                Err(problem) => return Ok(Some(format!("page {number}: {problem}"))),
            };
            if let Err(problem) = (source.check)(&page.body) {
                return if number == 1 {
                    Err(problem)
                } else {
                    Ok(Some(problem))
                };
            }
            let new = extract(&page.body, domain);
            found.names.extend(new.names);
            found.zones.extend(new.zones);
            if page.cut_off.is_some() {
                return Ok(page.cut_off);
            }
            match source.next.and_then(|next| next(&page.body, domain, &url)) {
                Some(next) if next != url => url = next,
                _ => return Ok(None),
            }
        }
        Ok(Some(format!("stopped after {MAX_PAGES} pages")))
    }

    async fn crawl_urls(&self, domain: &str, deadline: Deadline) -> Result<Vec<String>, String> {
        let list = self
            .get("https://index.commoncrawl.org/collinfo.json", deadline)
            .await?;
        let list: Value = serde_json::from_str(&list.body).map_err(|e| e.to_string())?;
        let urls: Vec<String> = list
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|entry| entry.get("cdx-api")?.as_str())
            .filter(|api| api.starts_with("https://index.commoncrawl.org/"))
            .take(2)
            .map(|api| format!("{api}?url=*.{domain}&fl=url&output=text"))
            .collect();
        if urls.is_empty() {
            return Err("the index list is empty".into());
        }
        Ok(urls)
    }

    /// One request, repeated with longer waits while the server is busy.
    async fn get(&self, url: &str, deadline: Deadline) -> Result<Page, String> {
        let mut tries = 0;
        loop {
            tries += 1;
            match self.request(url, deadline).await {
                Ok(page) => return Ok(page),
                Err((problem, busy)) => {
                    let most = match url.starts_with("https://api.subdomain.center/") {
                        true => PATIENT_TRIES,
                        false => MAX_TRIES,
                    };
                    let wait = (RETRY_WAIT * tries).min(LONGEST_WAIT);
                    if !busy || tries >= most || Deadline::now() + wait >= deadline {
                        return Err(problem);
                    }
                    sleep(wait).await;
                }
            }
        }
    }

    /// The error's second part tells whether trying again may help.
    async fn request(&self, url: &str, deadline: Deadline) -> Result<Page, (String, bool)> {
        let late = || ("no reply in time".to_string(), false);
        let mut response = timeout_at(deadline, self.http.get(url).send())
            .await
            .map_err(|_| late())?
            .map_err(|e| (describe(&e), true))?;
        let status = response.status();
        if !status.is_success() {
            // crt.sh also answers 404 when it is overloaded.
            // Some services say how many seconds are left until they answer again.
            let reset = response.headers().get("ratelimit-reset");
            let reset = reset.and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
            if status.as_u16() == 429
                && reset.is_some_and(|s| Duration::from_secs(s) > LONGEST_WAIT)
            {
                return Err(("its limit for now is used up".into(), false));
            }
            let busy = matches!(status.as_u16(), 429 | 500 | 502 | 503 | 504)
                || (status.as_u16() == 404 && url.starts_with("https://crt.sh/"));
            return Err((format!("HTTP {}", status.as_u16()), busy));
        }
        let mut body = Vec::new();
        let mut cut_off = None;
        loop {
            match timeout_at(deadline, response.chunk()).await {
                Ok(Ok(Some(chunk))) => body.extend_from_slice(&chunk),
                Ok(Ok(None)) => break,
                Ok(Err(e)) => cut_off = Some(describe(&e)),
                Err(_) => cut_off = Some("ran out of time".to_string()),
            }
            if body.len() > MAX_BODY {
                cut_off = Some("the reply was too large".to_string());
            }
            if cut_off.is_some() {
                // Drop the unfinished last line, which may hold half a name.
                let end = body
                    .iter()
                    .rposition(|b| matches!(b, b'\n' | b',' | b' '))
                    .unwrap_or(0);
                body.truncate(end);
                break;
            }
        }
        if let (true, Some(problem)) = (body.is_empty(), &cut_off) {
            return Err((problem.clone(), false));
        }
        Ok(Page {
            body: String::from_utf8_lossy(&body).into_owned(),
            cut_off,
        })
    }
}

fn describe(error: &reqwest::Error) -> String {
    if error.is_connect() {
        "could not connect".into()
    } else if error.is_timeout() {
        "no reply in time".into()
    } else {
        "the connection broke".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Answers each connection with the next reply. An empty reply stalls after
    /// sending a partial body.
    async fn serve(replies: Vec<&'static str>) -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        tokio::spawn(async move {
            let mut open = Vec::new();
            for reply in replies {
                let (mut stream, _) = listener.accept().await.unwrap();
                seen.fetch_add(1, Ordering::SeqCst);
                let mut buffer = [0u8; 2048];
                let _ = stream.read(&mut buffer).await.unwrap();
                stream.write_all(reply.as_bytes()).await.unwrap();
                if reply.contains("1000") {
                    open.push(stream);
                }
            }
            std::future::pending::<()>().await;
        });
        (url, count)
    }

    const BUSY: &str = "HTTP/1.1 503 Busy\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
    const GOOD: &str =
        "HTTP/1.1 200 OK\r\ncontent-length: 13\r\nconnection: close\r\n\r\na.example.com";
    const STALL: &str =
        "HTTP/1.1 200 OK\r\ncontent-length: 1000\r\n\r\na.example.com\nb.example.com\nc.exam";
    const MISSING: &str = "HTTP/1.1 404 No\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";

    async fn run(url: &str, limit: Duration) -> (Result<Option<String>, String>, Extracted) {
        let client = Client::new(limit).unwrap();
        let source = Source {
            name: "test",
            urls: |_| Vec::new(),
            next: None,
            samples: 1,
            check: any,
        };
        let mut found = Extracted::default();
        let deadline = Deadline::now() + limit;
        let result = client
            .pages(
                &source,
                "example.com",
                url.to_string(),
                deadline,
                &mut found,
            )
            .await;
        (result, found)
    }

    #[tokio::test]
    async fn retries_a_busy_server() {
        let (url, count) = serve(vec![BUSY, GOOD]).await;
        let (result, found) = run(&url, Duration::from_secs(20)).await;
        assert_eq!(result, Ok(None));
        assert_eq!(found.names.len(), 1);
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn keeps_complete_names_from_a_stalled_reply() {
        let (url, _) = serve(vec![STALL]).await;
        let (result, found) = run(&url, Duration::from_millis(500)).await;
        assert_eq!(result, Ok(Some("ran out of time".into())));
        assert_eq!(
            Vec::from_iter(found.names),
            ["a.example.com", "b.example.com"]
        );
    }

    #[tokio::test]
    async fn reports_an_http_error_as_failure() {
        let (url, count) = serve(vec![MISSING, GOOD]).await;
        let (result, _) = run(&url, Duration::from_secs(5)).await;
        assert_eq!(result, Err("HTTP 404".into()));
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    fn source(name: &str) -> &'static Source {
        SOURCES.iter().find(|s| s.name == name).unwrap()
    }

    #[test]
    fn finds_the_next_page() {
        let next = source("certspotter").next.unwrap();
        assert!(next(r#"[{"id":"7"},{"id":"42"}]"#, "example.com", "")
            .unwrap()
            .ends_with("&after=42"));
        assert_eq!(next("[]", "example.com", ""), None);
        let next = source("urlscan").next.unwrap();
        let body = r#"{"has_more":true,"results":[{"sort":[17,"ab-c"]}]}"#;
        assert!(next(body, "example.com", "")
            .unwrap()
            .ends_with("&search_after=17,ab-c"));
        let body = r#"{"has_more":true,"results":[{"sort":["x&y=1"]}]}"#;
        assert_eq!(next(body, "example.com", ""), None);
        let next = source("sitedossier").next.unwrap();
        let body = r#"<a href="/parentdomain/example.com/101">"#;
        assert!(next(body, "example.com", "")
            .unwrap()
            .ends_with("/example.com/101"));
    }

    #[test]
    fn reads_maltiverse_page_by_page() {
        let source = source("maltiverse");
        let page = |hits: usize| {
            let hit = r#"{"_source":{"hostname":"a.example.com"}}"#;
            format!(r#"{{"hits":{{"hits":[{}]}}}}"#, vec![hit; hits].join(","))
        };
        let first = (source.urls)("example.com").remove(0);
        let next = source.next.unwrap();
        let second = next(&page(MALTIVERSE_PAGE), "example.com", &first).unwrap();
        assert!(second.contains("&from=500&"), "{second}");
        assert_eq!(next(&page(3), "example.com", &second), None);
        assert!((source.check)(&page(0)).is_ok());
        assert!((source.check)(r#"{"status":"fail"}"#).is_err());
        assert_eq!(extract(&page(1), "example.com").names.len(), 1);
    }

    #[test]
    fn reads_crt_name_replies() {
        let source = source("crtname");
        let body = r#"[{"sub":"example.com"},{"sub":"a.example.com"}]"#;
        assert!((source.check)(body).is_ok());
        let names = Vec::from_iter(extract(body, "example.com").names);
        assert_eq!(names, ["a.example.com", "example.com"]);
        assert!((source.check)("rate limit exceeded").is_err());
    }

    #[test]
    fn spots_errors_sent_as_success() {
        let check = source("hackertarget").check;
        assert!(check("a.example.com,192.0.2.1").is_ok());
        assert!(check("API count exceeded - Increase Quota with Membership").is_err());
        assert!((source("crtsh").check)("<html>busy</html>").is_err());
    }
}
