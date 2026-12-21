//! Rule definitions and the compiled rule set.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::{Deserialize, Serialize};

const DEFAULT_RULES: &str = include_str!("../rules/default.toml");

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// SARIF `level` for this severity.
    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low => "note",
        }
    }

    /// GitHub code scanning reads `security-severity` (0.0-10.0) to rank alerts.
    pub fn security_severity(self) -> &'static str {
        match self {
            Severity::Critical => "9.5",
            Severity::High => "8.0",
            Severity::Medium => "5.5",
            Severity::Low => "3.0",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
        }
    }
}

/// A rule as written in TOML.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSpec {
    pub id: String,
    pub description: String,
    pub regex: String,
    pub keywords: Vec<String>,
    #[serde(default = "default_group")]
    pub secret_group: usize,
    #[serde(default)]
    pub min_entropy: f64,
    #[serde(default)]
    pub allow_secret: Vec<String>,
    #[serde(default)]
    pub allow_match: Vec<String>,
    /// Generic rules yield to a specific rule that matched the same secret.
    #[serde(default)]
    pub generic: bool,
    pub severity: Severity,
}

fn default_group() -> usize {
    1
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleFile {
    #[serde(default)]
    pub rules: Vec<RuleSpec>,
}

#[derive(Debug)]
pub struct Rule {
    pub id: String,
    pub description: String,
    pub regex: Regex,
    pub secret_group: usize,
    pub min_entropy: f64,
    pub allow_secret: Vec<Regex>,
    pub allow_match: Vec<Regex>,
    pub generic: bool,
    pub severity: Severity,
}

impl Rule {
    fn compile(spec: RuleSpec) -> Result<Rule> {
        let regex = Regex::new(&spec.regex).with_context(|| format!("rule {}: invalid regex", spec.id))?;
        if spec.secret_group >= regex.captures_len() {
            bail!("rule {}: secret_group {} does not exist in the regex", spec.id, spec.secret_group);
        }
        if spec.keywords.iter().all(|k| k.trim().is_empty()) {
            bail!("rule {}: at least one keyword is required for the prefilter", spec.id);
        }
        let compile_all = |list: &[String], what: &str| -> Result<Vec<Regex>> {
            list.iter()
                .map(|r| Regex::new(r).with_context(|| format!("rule {}: invalid {what} regex {r:?}", spec.id)))
                .collect()
        };
        Ok(Rule {
            allow_secret: compile_all(&spec.allow_secret, "allow_secret")?,
            allow_match: compile_all(&spec.allow_match, "allow_match")?,
            id: spec.id,
            description: spec.description,
            regex,
            secret_group: spec.secret_group,
            min_entropy: spec.min_entropy,
            generic: spec.generic,
            severity: spec.severity,
        })
    }
}

/// Compiled rules plus the keyword automaton used to skip rules that cannot match.
#[derive(Debug)]
pub struct RuleSet {
    pub rules: Vec<Rule>,
    keywords: AhoCorasick,
    /// keyword pattern index -> rule index
    keyword_rule: Vec<usize>,
}

impl RuleSet {
    pub fn builtin() -> Result<RuleSet> {
        RuleSet::from_specs(parse_rules(DEFAULT_RULES)?)
    }

    pub fn from_specs(specs: Vec<RuleSpec>) -> Result<RuleSet> {
        let mut seen = std::collections::HashSet::new();
        let mut rules = Vec::with_capacity(specs.len());
        let mut patterns = Vec::new();
        let mut keyword_rule = Vec::new();
        for spec in specs {
            if !seen.insert(spec.id.clone()) {
                bail!("duplicate rule id {}", spec.id);
            }
            for k in spec.keywords.iter().filter(|k| !k.trim().is_empty()) {
                patterns.push(k.to_ascii_lowercase());
                keyword_rule.push(rules.len());
            }
            rules.push(Rule::compile(spec)?);
        }
        let keywords = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::Standard)
            .build(&patterns)
            .context("building keyword automaton")?;
        Ok(RuleSet { rules, keywords, keyword_rule })
    }

    /// Indices of rules whose keywords occur in `haystack`.
    pub fn candidates(&self, haystack: &[u8]) -> Vec<usize> {
        let mut hit = vec![false; self.rules.len()];
        let mut remaining = self.rules.len();
        for m in self.keywords.find_overlapping_iter(haystack) {
            let r = self.keyword_rule[m.pattern().as_usize()];
            if !hit[r] {
                hit[r] = true;
                remaining -= 1;
                if remaining == 0 {
                    break;
                }
            }
        }
        hit.iter().enumerate().filter_map(|(i, &h)| h.then_some(i)).collect()
    }
}

pub fn parse_rules(text: &str) -> Result<Vec<RuleSpec>> {
    let file: RuleFile = toml::from_str(text).context("parsing rules")?;
    Ok(file.rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_rules_compile() {
        let rs = RuleSet::builtin().unwrap();
        assert!(rs.rules.len() >= 20);
    }

    #[test]
    fn prefilter_is_case_insensitive() {
        let rs = RuleSet::builtin().unwrap();
        let c = rs.candidates(b"export PASSWORD=1");
        let ids: Vec<_> = c.iter().map(|&i| rs.rules[i].id.as_str()).collect();
        assert!(ids.contains(&"generic-secret-assignment"));
        assert!(!ids.contains(&"github-token"));
    }

    #[test]
    fn rejects_missing_group() {
        let spec = parse_rules(
            r#"[[rules]]
id = "x"
description = "x"
regex = "abc"
keywords = ["abc"]
severity = "low""#,
        )
        .unwrap();
        assert!(RuleSet::from_specs(spec).is_err());
    }

    #[test]
    fn rejects_duplicate_ids() {
        let one = r#"[[rules]]
id = "x"
description = "x"
regex = "(abc)"
keywords = ["abc"]
severity = "low"
"#;
        let spec = parse_rules(&format!("{one}{one}")).unwrap();
        assert!(RuleSet::from_specs(spec).unwrap_err().to_string().contains("duplicate"));
    }
}
