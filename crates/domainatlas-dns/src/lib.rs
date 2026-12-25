//! DNS engine: bulk resolving, trusted confirmation and wildcard detection.
//!
//! A lookup failure is always reported as a failure. It is never turned into
//! "this name does not exist".

// Linked only for the lock implementation hickory-proto relies on.
use critical_section as _;

mod client;
mod engine;
mod name;
mod pool;
mod transport;
mod wildcard;

pub use client::{Gap, LookupError, Record, RecordType, Reply, Status};
pub use engine::{Engine, Finding, Verdict};
pub use name::{candidate, in_scope, normalize, NameError};
pub use pool::{Pool, PoolConfig, ResolverUse, Vetting};
pub use wildcard::{Detector, Match, Wildcard};

/// Public resolvers that do not filter answers. Quad9's default address blocks
/// some names, so its unfiltered address is used instead.
pub const DEFAULT_RESOLVERS: &[&str] = &[
    "1.1.1.1",
    "8.8.8.8",
    "208.67.222.2",
    "1.0.0.1",
    "8.8.4.4",
    "208.67.220.2",
];
