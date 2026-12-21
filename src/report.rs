//! Output formats: human text, JSON and SARIF 2.1.0 (GitHub code scanning).

use crate::finding::Finding;
use crate::rules::RuleSet;
use crate::sources::Stats;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fmt::Write as _;

pub const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
pub const INFO_URI: &str = "https://github.com/devdatapl/leakscan";

pub fn text(findings: &[Finding]) -> String {
    let mut out = String::new();
    for f in findings {
        let _ = write!(
            out,
            "{:<8}  {:<26}  {}:{}:{}  {}",
            f.severity.as_str().to_uppercase(),
            f.rule_id,
            f.path,
            f.line,
            f.column,
            f.redacted
        );
        if let Some(c) = &f.commit {
            let _ = write!(out, "  commit {}", &c[..c.len().min(12)]);
        }
        out.push('\n');
    }
    out
}

pub fn summary(findings: &[Finding], stats: &Stats, millis: u128) -> String {
    let mut by_sev: BTreeMap<&str, usize> = BTreeMap::new();
    for f in findings {
        *by_sev.entry(f.severity.as_str()).or_default() += 1;
    }
    let mb = stats.bytes as f64 / 1_048_576.0;
    let rate = if millis > 0 { mb / (millis as f64 / 1000.0) } else { 0.0 };
    let detail = if findings.is_empty() {
        String::new()
    } else {
        format!(" ({})", by_sev.iter().rev().map(|(k, v)| format!("{v} {k}")).collect::<Vec<_>>().join(", "))
    };
    let scope = if stats.commits > 0 {
        format!("{}, {}", plural(stats.commits, "commit"), plural(stats.files, "file change"))
    } else {
        plural(stats.files, "file")
    };
    format!(
        "leakscan: {} finding(s){detail} in {scope}, {:.1} MiB in {} ms ({:.0} MiB/s)\n",
        findings.len(),
        mb,
        millis,
        rate
    )
}

pub fn json(findings: &[Finding], stats: &Stats) -> String {
    let v = json!({
        "tool": "leakscan",
        "version": env!("CARGO_PKG_VERSION"),
        "stats": stats,
        "findings": findings,
    });
    serde_json::to_string_pretty(&v).unwrap_or_default() + "\n"
}

pub fn sarif(findings: &[Finding], rules: &RuleSet) -> String {
    let index: BTreeMap<&str, usize> = rules.rules.iter().enumerate().map(|(i, r)| (r.id.as_str(), i)).collect();
    let driver_rules: Vec<Value> = rules
        .rules
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "name": to_pascal(&r.id),
                "shortDescription": { "text": r.description },
                "fullDescription": { "text": format!("{}. Rotate the credential, then remove it from history.", r.description) },
                "help": {
                    "text": "Revoke or rotate the secret first: removing it from the code does not remove it from git history or from clones.",
                    "markdown": "**Rotate the secret first.** Removing it from the code does not remove it from git history, forks or CI caches. Then move it to a secret manager and reference it at runtime."
                },
                "defaultConfiguration": { "level": r.severity.sarif_level() },
                "properties": {
                    "tags": ["security", "secrets", "external/cwe/cwe-798"],
                    "security-severity": r.severity.security_severity(),
                    "precision": if r.generic { "medium" } else { "high" }
                }
            })
        })
        .collect();

    let results: Vec<Value> = findings
        .iter()
        .map(|f| {
            let mut props = json!({ "entropy": f.entropy, "redacted": f.redacted });
            if let Some(c) = &f.commit {
                props["commit"] = json!(c);
            }
            json!({
                "ruleId": f.rule_id,
                "ruleIndex": index.get(f.rule_id.as_str()).copied().unwrap_or(0),
                "level": f.severity.sarif_level(),
                "message": { "text": format!("{} ({})", f.description, f.redacted) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.path, "uriBaseId": "%SRCROOT%" },
                        "region": { "startLine": f.line.max(1), "startColumn": f.column, "endColumn": f.end_column }
                    }
                }],
                "partialFingerprints": { "leakscan/v1": f.fingerprint },
                "properties": props
            })
        })
        .collect();

    let v = json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "leakscan",
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": INFO_URI,
                "rules": driver_rules
            }},
            "results": results
        }]
    });
    serde_json::to_string_pretty(&v).unwrap_or_default() + "\n"
}

fn plural(n: u64, word: &str) -> String {
    if n == 1 { format!("1 {word}") } else { format!("{n} {word}s") }
}

fn to_pascal(id: &str) -> String {
    id.split('-')
        .map(|w| {
            let mut c = w.chars();
            c.next().map(|f| f.to_ascii_uppercase().to_string() + c.as_str()).unwrap_or_default()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::scanner::{Origin, Scanner};

    fn findings() -> (Config, Vec<Finding>) {
        let cfg = Config::default_config().unwrap();
        let key = format!("AKIA{}", "Z7Q2LKP4XWM3RBVN");
        let f = Scanner::new(&cfg).scan(&key, &Origin { path: "a/b.env", commit: Some("abc"), line_numbers: None });
        (cfg, f)
    }

    #[test]
    fn sarif_has_required_structure() {
        let (cfg, f) = findings();
        let v: Value = serde_json::from_str(&sarif(&f, &cfg.rules)).unwrap();
        assert_eq!(v["version"], "2.1.0");
        let run = &v["runs"][0];
        let rule_index = run["results"][0]["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(run["tool"]["driver"]["rules"][rule_index]["id"], "aws-access-key-id");
        assert_eq!(run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "a/b.env");
        assert_eq!(run["results"][0]["properties"]["commit"], "abc");
        assert!(run["results"][0]["partialFingerprints"]["leakscan/v1"].is_string());
    }

    #[test]
    fn outputs_never_contain_the_secret() {
        let (cfg, f) = findings();
        for out in [text(&f), json(&f, &Stats::default()), sarif(&f, &cfg.rules)] {
            assert!(!out.contains(&f[0].secret));
        }
    }

    #[test]
    fn pascal_case() {
        assert_eq!(to_pascal("aws-access-key-id"), "AwsAccessKeyId");
    }
}
