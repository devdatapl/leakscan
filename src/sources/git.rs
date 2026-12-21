//! Scan what git history added: every `+` line of `git log -p`, or of the staged diff.
//!
//! The `git` CLI is used instead of libgit2: it is always present where the scanner runs
//! (CI, pre-commit), honours the user's git configuration and keeps the binary small.

use super::Stats;
use crate::config::Config;
use crate::finding::Finding;
use crate::scanner::{Origin, Scanner};
use anyhow::{Context, Result, bail};
use rayon::prelude::*;
use std::path::Path;
use std::process::Command;

const COMMIT_MARKER: char = '\u{1}';

/// Added lines of one file in one commit.
#[derive(Debug, Default, PartialEq)]
pub struct Chunk {
    pub commit: Option<String>,
    pub path: String,
    pub lines: Vec<String>,
    pub line_numbers: Vec<u32>,
}

pub enum Mode<'a> {
    /// All refs, or a revision range such as `origin/main..HEAD`.
    History { range: Option<&'a str> },
    /// Changes in the index, for a pre-commit hook.
    Staged,
}

pub fn scan_git(repo: &Path, mode: Mode<'_>, cfg: &Config) -> Result<(Vec<Finding>, Stats)> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(repo).args(["-c", "core.quotePath=false"]);
    match mode {
        Mode::History { range } => {
            cmd.args(["log", "-p", "-U0", "--no-color", "--no-ext-diff", "--no-renames"]);
            cmd.arg(format!("--format={COMMIT_MARKER}%H"));
            match range {
                Some(r) => cmd.arg(r),
                None => cmd.arg("--all"),
            };
        }
        Mode::Staged => {
            cmd.args(["diff", "--cached", "-U0", "--no-color", "--no-ext-diff", "--no-renames"]);
        }
    }
    let out = cmd.output().context("running git (is it installed?)")?;
    if !out.status.success() {
        bail!("git failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let chunks = parse_patch(&text);

    let scanner = Scanner::new(cfg);
    let mut findings: Vec<Finding> = chunks
        .par_iter()
        .flat_map_iter(|c| {
            let body = c.lines.join("\n");
            scanner.scan(
                &body,
                &Origin { path: &c.path, commit: c.commit.as_deref(), line_numbers: Some(&c.line_numbers) },
            )
        })
        .collect();

    // git log is newest first; report each secret once, at the oldest commit that added it.
    findings.reverse();
    let mut seen = std::collections::HashSet::new();
    findings.retain(|f| seen.insert(f.fingerprint.clone()));
    findings.sort_by(|a, b| (&a.path, a.line, &a.commit).cmp(&(&b.path, b.line, &b.commit)));

    let commits = text.matches(COMMIT_MARKER).count() as u64;
    let stats = Stats {
        files: chunks.len() as u64,
        bytes: chunks.iter().map(|c| c.lines.iter().map(|l| l.len() as u64 + 1).sum::<u64>()).sum(),
        commits,
        ..Stats::default()
    };
    Ok((findings, stats))
}

/// Parses unified diff output with zero context lines into added-line chunks.
pub fn parse_patch(text: &str) -> Vec<Chunk> {
    let mut chunks = Vec::new();
    let mut commit: Option<String> = None;
    let mut current: Option<Chunk> = None;
    let mut in_hunk = false;
    let mut next_line = 0u32;

    let flush = |c: &mut Option<Chunk>, out: &mut Vec<Chunk>| {
        if let Some(chunk) = c.take()
            && !chunk.lines.is_empty()
        {
            out.push(chunk);
        }
    };

    for line in text.lines() {
        if let Some(sha) = line.strip_prefix(COMMIT_MARKER) {
            flush(&mut current, &mut chunks);
            commit = Some(sha.trim().to_string());
            in_hunk = false;
        } else if line.starts_with("diff --git ") {
            flush(&mut current, &mut chunks);
            in_hunk = false;
        } else if !in_hunk && line.starts_with("+++ ") {
            let p = line[4..].trim_matches('"');
            current = (p != "/dev/null").then(|| Chunk {
                commit: commit.clone(),
                path: p.strip_prefix("b/").unwrap_or(p).to_string(),
                ..Chunk::default()
            });
        } else if line.starts_with("@@ ") {
            in_hunk = true;
            next_line = parse_hunk_start(line).unwrap_or(0);
        } else if in_hunk && let Some(added) = line.strip_prefix('+') {
            if let Some(c) = current.as_mut() {
                c.lines.push(added.to_string());
                c.line_numbers.push(next_line);
            }
            next_line += 1;
        }
    }
    flush(&mut current, &mut chunks);
    chunks
}

/// `@@ -12,3 +40,5 @@ fn x()` -> 40
fn parse_hunk_start(header: &str) -> Option<u32> {
    let plus = header.split_whitespace().find(|t| t.starts_with('+'))?;
    plus[1..].split(',').next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_commits_files_and_line_numbers() {
        let patch = "\u{1}aaa111\n\
diff --git a/app.env b/app.env\n\
new file mode 100644\n\
--- /dev/null\n\
+++ b/app.env\n\
@@ -0,0 +1,2 @@\n\
+A=1\n\
+B=2\n\
diff --git a/src/x.py b/src/x.py\n\
--- a/src/x.py\n\
+++ b/src/x.py\n\
@@ -10 +10 @@ def f():\n\
-old\n\
+new\n\
@@ -30,0 +31,1 @@\n\
++++ looks like a header but is content\n\
\u{1}bbb222\n\
diff --git a/gone.txt b/gone.txt\n\
--- a/gone.txt\n\
+++ /dev/null\n\
@@ -1 +0,0 @@\n\
-bye\n";
        let chunks = parse_patch(patch);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].commit.as_deref(), Some("aaa111"));
        assert_eq!(chunks[0].path, "app.env");
        assert_eq!(chunks[0].line_numbers, vec![1, 2]);
        assert_eq!(chunks[1].path, "src/x.py");
        assert_eq!(chunks[1].lines, vec!["new", "+++ looks like a header but is content"]);
        assert_eq!(chunks[1].line_numbers, vec![10, 31]);
    }

    #[test]
    fn hunk_header() {
        assert_eq!(parse_hunk_start("@@ -1,2 +7,3 @@"), Some(7));
        assert_eq!(parse_hunk_start("@@ -0,0 +1 @@"), Some(1));
    }
}
