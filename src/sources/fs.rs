//! Scan a working tree. Honours .gitignore, skips .git, binaries and oversized files.

use super::Stats;
use crate::config::Config;
use crate::finding::Finding;
use crate::scanner::{Origin, Scanner};
use anyhow::Result;
use ignore::WalkBuilder;
use rayon::prelude::*;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const BINARY_SNIFF: usize = 8000;

pub fn scan_dir(root: &Path, cfg: &Config) -> Result<(Vec<Finding>, Stats)> {
    let files: Vec<PathBuf> = WalkBuilder::new(root)
        .hidden(false)
        .require_git(false)
        .filter_entry(|e| e.file_name() != ".git")
        .build()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_some_and(|t| t.is_file()))
        .map(|e| e.into_path())
        .collect();

    let (bytes, binary, large) = (AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0));
    let scanner = Scanner::new(cfg);

    let mut findings: Vec<Finding> = files
        .par_iter()
        .flat_map_iter(|path| {
            let rel = relative(root, path);
            let Ok(meta) = std::fs::metadata(path) else { return Vec::new() };
            if meta.len() > cfg.max_file_size {
                large.fetch_add(1, Ordering::Relaxed);
                return Vec::new();
            }
            let Ok(data) = std::fs::read(path) else { return Vec::new() };
            if data[..data.len().min(BINARY_SNIFF)].contains(&0) {
                binary.fetch_add(1, Ordering::Relaxed);
                return Vec::new();
            }
            bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
            let text = String::from_utf8_lossy(&data);
            scanner.scan(&text, &Origin { path: &rel, commit: None, line_numbers: None })
        })
        .collect();

    findings.sort_by(|a, b| (&a.path, a.line, a.column).cmp(&(&b.path, b.line, b.column)));
    let stats = Stats {
        files: files.len() as u64,
        bytes: bytes.into_inner(),
        skipped_binary: binary.into_inner(),
        skipped_large: large.into_inner(),
        commits: 0,
    };
    Ok((findings, stats))
}

/// Path relative to the scan root with forward slashes, as SARIF and globs expect.
pub fn relative(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.components().map(|c| c.as_os_str().to_string_lossy()).collect::<Vec<_>>().join("/")
}
