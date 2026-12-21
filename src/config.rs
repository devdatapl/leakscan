//! `.leakscan.toml`: allow-lists, custom rules and limits.

use crate::rules::{RuleSet, RuleSpec, parse_rules};
use anyhow::{Context, Result, bail};
use globset::{Glob, GlobSet, GlobSetBuilder};
use regex::Regex;
use serde::Deserialize;
use std::path::Path;

pub const CONFIG_FILE: &str = ".leakscan.toml";

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigFile {
    #[serde(default)]
    pub allowlist: AllowlistSpec,
    #[serde(default)]
    pub disable_rules: Vec<String>,
    #[serde(default)]
    pub rules: Vec<RuleSpec>,
    pub max_file_size: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowlistSpec {
    /// Glob patterns relative to the scan root, e.g. "testdata/**".
    #[serde(default)]
    pub paths: Vec<String>,
    /// Regexes matched against the secret.
    #[serde(default)]
    pub regexes: Vec<String>,
    /// Case-insensitive substrings of the secret that mark documentation values.
    #[serde(default = "default_stopwords")]
    pub stopwords: Vec<String>,
}

impl Default for AllowlistSpec {
    fn default() -> Self {
        AllowlistSpec { paths: Vec::new(), regexes: Vec::new(), stopwords: default_stopwords() }
    }
}

fn default_stopwords() -> Vec<String> {
    // AWS and many vendors publish documentation keys containing these words.
    vec!["example".into(), "placeholder".into(), "dummy".into(), "sample".into(), "fake".into()]
}

#[derive(Debug)]
pub struct Allowlist {
    paths: GlobSet,
    regexes: Vec<Regex>,
    stopwords: Vec<String>,
}

impl Allowlist {
    pub fn path_allowed(&self, path: &str) -> bool {
        self.paths.is_match(path)
    }

    pub fn secret_allowed(&self, secret: &str) -> bool {
        let lower = secret.to_ascii_lowercase();
        self.stopwords.iter().any(|w| lower.contains(w.as_str())) || self.regexes.iter().any(|r| r.is_match(secret))
    }
}

#[derive(Debug)]
pub struct Config {
    pub rules: RuleSet,
    pub allowlist: Allowlist,
    pub max_file_size: u64,
}

impl Config {
    pub fn load(explicit: Option<&Path>, root: &Path) -> Result<Config> {
        let file = match explicit {
            Some(p) => Some(std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?),
            None => std::fs::read_to_string(root.join(CONFIG_FILE)).ok(),
        };
        let parsed: ConfigFile = match file {
            Some(text) => toml::from_str(&text).context("parsing config")?,
            None => ConfigFile::default(),
        };
        Config::from_file(parsed)
    }

    pub fn from_file(cfg: ConfigFile) -> Result<Config> {
        let mut specs = parse_rules(include_str!("../rules/default.toml"))?;
        for id in &cfg.disable_rules {
            if !specs.iter().any(|s| &s.id == id) {
                bail!("disable_rules: unknown rule {id}");
            }
        }
        specs.retain(|s| !cfg.disable_rules.contains(&s.id));
        specs.extend(cfg.rules);

        let mut globs = GlobSetBuilder::new();
        for p in &cfg.allowlist.paths {
            globs.add(Glob::new(p).with_context(|| format!("allowlist path {p:?}"))?);
        }
        let regexes = cfg
            .allowlist
            .regexes
            .iter()
            .map(|r| Regex::new(r).with_context(|| format!("allowlist regex {r:?}")))
            .collect::<Result<_>>()?;

        Ok(Config {
            rules: RuleSet::from_specs(specs)?,
            allowlist: Allowlist {
                paths: globs.build()?,
                regexes,
                stopwords: cfg.allowlist.stopwords.iter().map(|s| s.to_ascii_lowercase()).collect(),
            },
            max_file_size: cfg.max_file_size.unwrap_or(2 * 1024 * 1024),
        })
    }

    pub fn default_config() -> Result<Config> {
        Config::from_file(ConfigFile::default())
    }
}
