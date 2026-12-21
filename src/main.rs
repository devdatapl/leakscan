use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use leakscan::baseline::Baseline;
use leakscan::config::Config;
use leakscan::report;
use leakscan::sources::{fs::scan_dir, git::Mode, git::scan_git};
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

/// Find leaked credentials in files, git history or staged changes.
#[derive(Parser)]
#[command(name = "leakscan", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,

    /// Output format.
    #[arg(long, short, value_enum, default_value_t = Format::Text, global = true)]
    format: Format,

    /// Write the report to a file instead of stdout.
    #[arg(long, short, global = true)]
    output: Option<PathBuf>,

    /// Config file (default: <path>/.leakscan.toml if present).
    #[arg(long, short, global = true)]
    config: Option<PathBuf>,

    /// Ignore findings recorded in this baseline file.
    #[arg(long, global = true)]
    baseline: Option<PathBuf>,

    /// Record all current findings into this baseline file and exit 0.
    #[arg(long, global = true)]
    write_baseline: Option<PathBuf>,

    /// Exit 0 even when findings exist (report-only mode).
    #[arg(long, global = true)]
    exit_zero: bool,

    /// Do not print the summary line to stderr.
    #[arg(long, short, global = true)]
    quiet: bool,
}

#[derive(Subcommand)]
enum Cmd {
    /// Scan files in a directory (respects .gitignore).
    Dir {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Scan lines added in git history.
    Git {
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Revision range, e.g. origin/main..HEAD (default: all refs).
        #[arg(long)]
        range: Option<String>,
    },
    /// Scan staged changes (pre-commit hook).
    Staged {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// List the active rules.
    Rules {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
    Sarif,
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("leakscan: error: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    let root = match &cli.command {
        Cmd::Dir { path } | Cmd::Git { path, .. } | Cmd::Staged { path } | Cmd::Rules { path } => path.clone(),
    };
    let cfg = Config::load(cli.config.as_deref(), &root)?;

    let started = Instant::now();
    let (mut findings, stats) = match &cli.command {
        Cmd::Dir { path } => scan_dir(path, &cfg)?,
        Cmd::Git { path, range } => scan_git(path, Mode::History { range: range.as_deref() }, &cfg)?,
        Cmd::Staged { path } => scan_git(path, Mode::Staged, &cfg)?,
        Cmd::Rules { .. } => {
            for r in &cfg.rules.rules {
                println!("{:<26} {:<8} {}", r.id, r.severity.as_str(), r.description);
            }
            return Ok(ExitCode::SUCCESS);
        }
    };
    let millis = started.elapsed().as_millis();

    if let Some(path) = &cli.write_baseline {
        Baseline::from_findings(&findings).save(path)?;
        eprintln!("leakscan: wrote {} finding(s) to {}", findings.len(), path.display());
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(path) = &cli.baseline {
        findings = Baseline::load(path)?.filter(findings);
    }

    let body = match cli.format {
        Format::Text => report::text(&findings),
        Format::Json => report::json(&findings, &stats),
        Format::Sarif => report::sarif(&findings, &cfg.rules),
    };
    match &cli.output {
        Some(p) => std::fs::write(p, body)?,
        None => std::io::stdout().write_all(body.as_bytes())?,
    }
    if !cli.quiet {
        eprint!("{}", report::summary(&findings, &stats, millis));
    }

    Ok(if findings.is_empty() || cli.exit_zero { ExitCode::SUCCESS } else { ExitCode::from(1) })
}
