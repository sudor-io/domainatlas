//! Finds the subdomains of a domain without API keys.
//!
//! Names come from public sources, the domain's own DNS records, a word list
//! and guesses based on names already found. The DNS engine decides which of
//! them exist.

mod certificate;
mod extract;
mod guess;
mod network;
mod pipeline;
mod records;
mod registration;
mod sources;
mod walk;

pub use certificate::{Certificate, Reader};
pub use extract::{extract, Extracted};
pub use guess::{rules, Known, Rule};
pub use network::{networks, Network, Role};
pub use pipeline::{discover, Event, Host, Options, Status, PATIENCE};
pub use registration::{registration, Registration};
pub use sources::{Client, Outcome, Report, Source, SOURCES};

/// Less likely words, tried when the scan has time for them. From SecLists, see
/// THIRD_PARTY_NOTICES.md.
pub fn more_words() -> impl Iterator<Item = &'static str> {
    include_str!("more_words.txt").split_whitespace()
}

/// Built-in words, most useful first.
pub fn default_words() -> impl Iterator<Item = &'static str> {
    include_str!("words.txt").split_whitespace()
}
