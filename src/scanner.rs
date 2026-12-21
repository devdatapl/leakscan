//! Core matching: keyword prefilter, regex, entropy, allow-lists, inline suppressions, dedup.

use crate::config::Config;
use crate::entropy::shannon;
use crate::finding::{Finding, fingerprint, redact};

/// Comment marker that suppresses findings on the same line.
pub const INLINE_ALLOW: &str = "leakscan:allow";

/// Where a piece of text came from.
pub struct Origin<'a> {
    pub path: &'a str,
    pub commit: Option<&'a str>,
    /// Real line number of each line in the text (git hunks are not contiguous).
    /// `None` means the text is a whole file and line `i` is `i + 1`.
    pub line_numbers: Option<&'a [u32]>,
}

pub struct Scanner<'c> {
    cfg: &'c Config,
}

struct Raw {
    rule: usize,
    start: usize,
    end: usize,
    entropy: f64,
}

impl<'c> Scanner<'c> {
    pub fn new(cfg: &'c Config) -> Self {
        Scanner { cfg }
    }

    pub fn scan(&self, text: &str, origin: &Origin<'_>) -> Vec<Finding> {
        if self.cfg.allowlist.path_allowed(origin.path) {
            return Vec::new();
        }
        let rules = &self.cfg.rules;
        let mut raw: Vec<Raw> = Vec::new();

        for idx in rules.candidates(text.as_bytes()) {
            let rule = &rules.rules[idx];
            for caps in rule.regex.captures_iter(text) {
                let (Some(whole), Some(secret)) = (caps.get(0), caps.get(rule.secret_group)) else { continue };
                let s = secret.as_str();
                let entropy = shannon(s);
                if entropy < rule.min_entropy
                    || rule.allow_secret.iter().any(|r| r.is_match(s))
                    || rule.allow_match.iter().any(|r| r.is_match(whole.as_str()))
                    || self.cfg.allowlist.secret_allowed(s)
                    || line_of(text, secret.start()).contains(INLINE_ALLOW)
                {
                    continue;
                }
                raw.push(Raw { rule: idx, start: secret.start(), end: secret.end(), entropy });
            }
        }

        // A generic rule yields to any specific rule that found an overlapping secret.
        let specific: Vec<(usize, usize)> =
            raw.iter().filter(|r| !rules.rules[r.rule].generic).map(|r| (r.start, r.end)).collect();
        raw.retain(|r| !rules.rules[r.rule].generic || !specific.iter().any(|&(s, e)| r.start < e && s < r.end));
        raw.sort_by_key(|r| (r.start, r.rule));
        raw.dedup_by_key(|r| (r.start, r.end, r.rule));

        let index = LineIndex::new(text);
        raw.into_iter()
            .map(|r| {
                let rule = &rules.rules[r.rule];
                let secret = &text[r.start..r.end];
                let (line_idx, col) = index.locate(text, r.start);
                let line = match origin.line_numbers {
                    Some(nums) => nums.get(line_idx).copied().unwrap_or(0),
                    None => line_idx as u32 + 1,
                };
                Finding {
                    rule_id: rule.id.clone(),
                    description: rule.description.clone(),
                    severity: rule.severity,
                    path: origin.path.to_string(),
                    line,
                    column: col,
                    end_column: col + secret.chars().count() as u32,
                    commit: origin.commit.map(str::to_string),
                    redacted: redact(secret),
                    entropy: (r.entropy * 100.0).round() / 100.0,
                    fingerprint: fingerprint(&rule.id, origin.path, secret),
                    secret: secret.to_string(),
                }
            })
            .collect()
    }
}

fn line_of(text: &str, pos: usize) -> &str {
    let start = text[..pos].rfind('\n').map_or(0, |i| i + 1);
    let end = text[pos..].find('\n').map_or(text.len(), |i| pos + i);
    &text[start..end]
}

/// Byte offsets of line starts, for O(log n) offset -> (line, column).
struct LineIndex {
    starts: Vec<usize>,
}

impl LineIndex {
    fn new(text: &str) -> Self {
        let mut starts = vec![0];
        starts.extend(text.match_indices('\n').map(|(i, _)| i + 1));
        LineIndex { starts }
    }

    /// Zero-based line index and one-based column in characters.
    fn locate(&self, text: &str, offset: usize) -> (usize, u32) {
        let line = self.starts.partition_point(|&s| s <= offset) - 1;
        let col = text[self.starts[line]..offset].chars().count() as u32 + 1;
        (line, col)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(text: &str) -> Vec<Finding> {
        let cfg = Config::default_config().unwrap();
        Scanner::new(&cfg).scan(text, &Origin { path: "f.txt", commit: None, line_numbers: None })
    }

    #[test]
    fn reports_line_and_column() {
        let key = format!("AKIA{}", "Z7Q2LKP4XWM3RBVN");
        let f = scan(&format!("first\n  id = \"{key}\"\n"));
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].line, f[0].column, f[0].end_column), (2, 9, 29));
    }

    #[test]
    fn hunk_line_numbers_are_mapped() {
        let cfg = Config::default_config().unwrap();
        let key = format!("AKIA{}", "Z7Q2LKP4XWM3RBVN");
        let text = format!("a\n{key}\n");
        let f =
            Scanner::new(&cfg).scan(&text, &Origin { path: "x", commit: Some("abc"), line_numbers: Some(&[10, 42]) });
        assert_eq!(f[0].line, 42);
        assert_eq!(f[0].commit.as_deref(), Some("abc"));
    }

    #[test]
    fn inline_allow_suppresses() {
        let key = format!("AKIA{}", "Z7Q2LKP4XWM3RBVN");
        assert!(scan(&format!("k = {key} # leakscan:allow test fixture")).is_empty());
    }

    #[test]
    fn generic_rule_yields_to_specific() {
        let token = format!("ghp_{}", "q7Zt2LkP9xWm4RbV8nYcQ7Zt2LkP9xWm4RbV");
        let f = scan(&format!("api_key = \"{token}\""));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "github-token");
    }

    #[test]
    fn non_ascii_columns_count_characters() {
        let key = format!("AKIA{}", "Z7Q2LKP4XWM3RBVN");
        let f = scan(&format!("ключ={key}"));
        assert_eq!(f[0].column, 6);
    }
}
