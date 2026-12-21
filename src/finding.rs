//! A single detected secret. The raw secret never leaves the process: only a redacted preview and
//! a fingerprint are serialised.

use crate::rules::Severity;
use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub rule_id: String,
    pub description: String,
    pub severity: Severity,
    pub path: String,
    pub line: u32,
    pub column: u32,
    pub end_column: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    pub redacted: String,
    pub entropy: f64,
    pub fingerprint: String,
    #[serde(skip)]
    pub secret: String,
}

/// Stable identifier for baselines: rule, path and secret, but not line or commit, so the same
/// accepted secret stays accepted when code moves or history is rewritten.
pub fn fingerprint(rule_id: &str, path: &str, secret: &str) -> String {
    let mut h = Sha256::new();
    h.update(rule_id.as_bytes());
    h.update([0]);
    h.update(path.as_bytes());
    h.update([0]);
    h.update(secret.as_bytes());
    hex::encode(&h.finalize()[..16])
}

/// Shows at most 4 leading characters, and never more than a quarter of the secret.
pub fn redact(secret: &str) -> String {
    let n = secret.chars().count();
    let keep = (n / 4).min(4);
    let prefix: String = secret.chars().take(keep).collect();
    format!("{prefix}…({n} chars)")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redaction_keeps_little() {
        assert_eq!(redact("abcdefghijklmnopqrst"), "abcd…(20 chars)");
        assert_eq!(redact("abcdefgh"), "ab…(8 chars)");
        assert_eq!(redact("abc"), "…(3 chars)");
    }

    #[test]
    fn fingerprint_depends_on_all_parts() {
        let a = fingerprint("r", "p", "s");
        assert_eq!(a.len(), 32);
        assert_ne!(a, fingerprint("r", "p2", "s"));
        assert_ne!(a, fingerprint("r2", "p", "s"));
        assert_ne!(a, fingerprint("r", "p", "s2"));
        assert_eq!(a, fingerprint("r", "p", "s"));
    }
}
