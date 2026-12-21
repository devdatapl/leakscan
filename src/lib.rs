//! leakscan: a fast secret scanner for working trees, git history and staged changes.
//!
//! Pipeline per text: Aho-Corasick keyword prefilter -> rule regex -> entropy threshold ->
//! allow-lists and inline suppressions -> dedup -> redacted findings with stable fingerprints.

pub mod baseline;
pub mod config;
pub mod entropy;
pub mod finding;
pub mod report;
pub mod rules;
pub mod scanner;
pub mod sources;
