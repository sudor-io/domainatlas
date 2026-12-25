//! The pipeline: fast lookup, trusted confirmation, wildcard check.

use std::net::IpAddr;
use std::sync::Arc;

use futures_util::stream::{self, Stream, StreamExt};
use serde::Serialize;

use crate::client::{LookupError, RecordType, Reply};
use crate::pool::Pool;
use crate::wildcard::{addresses, Answers, Detector, Match, Wildcard};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// The trusted resolvers agree and no wildcard explains the answer.
    Confirmed,
    /// Indistinguishable from a wildcard answer. The name may still be real.
    Wildcard,
    /// It answered, but a failed lookup stopped the wildcard check.
    Unverified,
    NotFound,
    /// No resolver gave a usable reply, so nothing is known about the name.
    Failed,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub hostname: String,
    pub verdict: Verdict,
    pub cnames: Vec<String>,
    pub addresses: Vec<IpAddr>,
    /// What went wrong, for incomplete results.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Finding {
    fn empty(hostname: String, verdict: Verdict, error: Option<String>) -> Self {
        Self {
            hostname,
            verdict,
            cnames: Vec::new(),
            addresses: Vec::new(),
            error,
        }
    }
}

#[derive(Debug)]
pub struct Engine {
    fast: Arc<Pool>,
    trusted: Arc<Pool>,
    detector: Detector,
    domain: String,
}

impl Engine {
    /// `fast` filters out names that do not exist. `trusted` decides the rest.
    /// Both may be the same pool.
    pub fn new(domain: String, fast: Arc<Pool>, trusted: Arc<Pool>) -> Self {
        Self {
            fast,
            detector: Detector::new(trusted.clone()),
            trusted,
            domain,
        }
    }

    /// Checks names concurrently. Results arrive in the order they finish.
    pub fn run<'a, I>(&'a self, names: I, concurrency: usize) -> impl Stream<Item = Finding> + 'a
    where
        I: IntoIterator<Item = String> + 'a,
    {
        stream::iter(names)
            .map(move |name| self.check(name))
            .buffer_unordered(concurrency.max(1))
    }

    /// True when random names under `zone` get a real answer. Guessing there
    /// costs many questions and proves little.
    pub async fn has_wildcard(&self, zone: &str) -> Result<bool, LookupError> {
        if self.detector.seen_answering(zone) {
            return Ok(true);
        }
        let found = self.detector.check(zone).await?;
        Ok(found.is_some_and(|wildcard| wildcard.answers()))
    }

    /// True when an earlier check found that random names under `zone` get a real
    /// answer. Asks nothing.
    pub fn seen_wildcard(&self, zone: &str) -> bool {
        self.detector.seen_answering(zone)
    }

    pub async fn check(&self, name: String) -> Finding {
        // A failure here is not final: the trusted pool gets its own try.
        let first = self.fast.lookup(&name, RecordType::A).await;
        if first.as_ref().is_ok_and(Reply::is_missing) {
            return Finding::empty(name, Verdict::NotFound, None);
        }
        let answers = match first {
            // The answer already came from a trusted resolver, so keep it.
            Ok(a) if Arc::ptr_eq(&self.fast, &self.trusted) => {
                Answers::join(Ok(a), self.trusted.lookup(&name, RecordType::AAAA).await)
            }
            _ => addresses(&self.trusted, &name).await,
        };
        let answers = match answers {
            Ok(answers) => answers,
            Err(error) => {
                return Finding::empty(name, Verdict::Failed, Some(error.to_string()));
            }
        };
        // "No such name" covers every record type, so one such reply is enough.
        if answers.missing {
            return Finding::empty(name, Verdict::NotFound, None);
        }

        let (verdict, error) = match self.judge(&name, &answers).await {
            // With one lookup missing, an empty answer cannot be trusted.
            Ok(Verdict::NotFound) if answers.partial.is_some() => (Verdict::Failed, None),
            Ok(_) if answers.partial.is_some() && answers.addresses.is_empty() => {
                (Verdict::Unverified, None)
            }
            Ok(verdict) => (verdict, None),
            Err(error) => (
                Verdict::Unverified,
                Some(format!("wildcard check failed: {error}")),
            ),
        };
        Finding {
            hostname: name,
            verdict,
            cnames: answers.cnames,
            addresses: answers.addresses.into_iter().collect(),
            error: error.or(answers.partial),
        }
    }

    async fn judge(&self, name: &str, answers: &Answers) -> Result<Verdict, LookupError> {
        // The target itself was given by the user, so its parent is not tested.
        if name == self.domain {
            return Ok(Verdict::Confirmed);
        }
        let Some((label, parent)) = name.split_once('.') else {
            return Ok(Verdict::Confirmed);
        };
        let verdict = |wildcard: Option<Wildcard>| match wildcard {
            None => Verdict::Confirmed,
            Some(wildcard) => match wildcard.compare(label, answers) {
                Match::Distinct => Verdict::Confirmed,
                Match::Same => Verdict::Wildcard,
                Match::Empty => Verdict::NotFound,
            },
        };
        let first = verdict(self.detector.check(parent).await?);
        if first != Verdict::Confirmed {
            return Ok(first);
        }
        // The test may have reached a resolver that hides the wildcard, so it
        // is repeated where this answer came from.
        for &server in &answers.servers {
            let again = verdict(self.detector.check_at(parent, server).await?);
            if again != Verdict::Confirmed {
                return Ok(again);
            }
        }
        Ok(first)
    }
}
