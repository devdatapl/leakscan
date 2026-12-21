//! End-to-end tests of the binary against temporary directories and git repositories.

mod common;
use assert_cmd::Command;
use common::*;
use predicates::prelude::*;
use serde_json::Value;
use std::path::Path;
use tempfile::TempDir;

fn leakscan() -> Command {
    Command::cargo_bin("leakscan").unwrap()
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false"])
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn repo() -> TempDir {
    let d = TempDir::new().unwrap();
    git(d.path(), &["init", "-q", "-b", "main"]);
    d
}

fn write(dir: &Path, rel: &str, content: &str) {
    let p = dir.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, content).unwrap();
}

fn json_findings(out: &[u8]) -> Vec<Value> {
    let v: Value = serde_json::from_slice(out).unwrap();
    v["findings"].as_array().unwrap().clone()
}

#[test]
fn clean_directory_exits_zero() {
    let d = TempDir::new().unwrap();
    write(d.path(), "README.md", "# nothing to see\n");
    leakscan().args(["dir"]).arg(d.path()).assert().success().stderr(predicate::str::contains("0 finding(s)"));
}

#[test]
fn directory_scan_finds_redacts_and_fails() {
    let d = TempDir::new().unwrap();
    let token = github_token(1);
    write(d.path(), "deploy/ci.sh", &format!("#!/bin/sh\nexport GH_TOKEN={token}\n"));
    let out = leakscan().args(["dir", "--format", "json"]).arg(d.path()).assert().code(1).get_output().stdout.clone();
    let f = json_findings(&out);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0]["rule_id"], "github-token");
    assert_eq!(f[0]["path"], "deploy/ci.sh");
    assert_eq!(f[0]["line"], 2);
    assert!(!String::from_utf8_lossy(&out).contains(&token));
}

#[test]
fn gitignored_binary_and_allowlisted_files_are_skipped() {
    let d = repo();
    let key = aws_key_id(2);
    write(d.path(), ".gitignore", "local.env\n");
    write(d.path(), "local.env", &key);
    write(d.path(), "testdata/fixture.txt", &key);
    std::fs::write(d.path().join("image.bin"), [key.as_bytes(), &[0u8, 1, 2]].concat()).unwrap();
    write(d.path(), ".leakscan.toml", "[allowlist]\npaths = [\"testdata/**\"]\n");
    leakscan().args(["dir"]).arg(d.path()).assert().success();
}

#[test]
fn history_scan_finds_secret_removed_from_the_tree() {
    let d = repo();
    let key = aws_key_id(3);
    write(d.path(), "app/settings.py", &format!("DEBUG = True\nAWS_KEY = \"{key}\"\n"));
    git(d.path(), &["add", "."]);
    git(d.path(), &["commit", "-qm", "add settings"]);
    let leaked_in = git(d.path(), &["rev-parse", "HEAD"]);
    write(d.path(), "app/settings.py", "DEBUG = True\nAWS_KEY = os.environ[\"AWS_KEY\"]\n");
    git(d.path(), &["commit", "-qam", "use env"]);

    // The working tree is clean ...
    leakscan().args(["dir"]).arg(d.path()).assert().success();
    // ... but history still contains the key, attributed to the commit that added it.
    let out = leakscan().args(["git", "--format", "json"]).arg(d.path()).assert().code(1).get_output().stdout.clone();
    let f = json_findings(&out);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0]["commit"], leaked_in.as_str());
    assert_eq!(f[0]["path"], "app/settings.py");
    assert_eq!(f[0]["line"], 2);
}

#[test]
fn range_limits_history_to_new_commits() {
    let d = repo();
    write(d.path(), "old.txt", &aws_key_id(4));
    git(d.path(), &["add", "."]);
    git(d.path(), &["commit", "-qm", "old leak"]);
    git(d.path(), &["branch", "base"]);
    write(d.path(), "new.txt", "nothing\n");
    git(d.path(), &["add", "."]);
    git(d.path(), &["commit", "-qm", "clean change"]);
    leakscan().args(["git", "--range", "base..HEAD"]).arg(d.path()).assert().success();
    leakscan().args(["git"]).arg(d.path()).assert().code(1);
}

#[test]
fn staged_scan_blocks_a_commit() {
    let d = repo();
    write(d.path(), "a.txt", "hello\n");
    git(d.path(), &["add", "."]);
    git(d.path(), &["commit", "-qm", "init"]);
    write(d.path(), "a.txt", &format!("hello\nslack = {}\n", ["xo", "xb-"].concat() + &rand(B62, 30, 5)));
    leakscan().args(["staged"]).arg(d.path()).assert().success(); // not staged yet
    git(d.path(), &["add", "a.txt"]);
    leakscan()
        .args(["staged"])
        .arg(d.path())
        .assert()
        .code(1)
        .stdout(predicate::str::contains("slack-token").and(predicate::str::contains("a.txt:2:")));
}

#[test]
fn baseline_accepts_known_findings_only() {
    let d = TempDir::new().unwrap();
    let baseline = d.path().join(".leakscan-baseline.json");
    write(d.path(), "legacy.cfg", &format!("token: {}\n", github_token(6)));
    leakscan().args(["dir", "--write-baseline"]).arg(&baseline).arg(d.path()).assert().success();
    let text = std::fs::read_to_string(&baseline).unwrap();
    assert!(!text.contains(&github_token(6)), "baseline must not store secrets");

    leakscan().args(["dir", "--baseline"]).arg(&baseline).arg(d.path()).assert().success();
    write(d.path(), "new.cfg", &format!("token: {}\n", github_token(7)));
    leakscan()
        .args(["dir", "--baseline"])
        .arg(&baseline)
        .arg(d.path())
        .assert()
        .code(1)
        .stdout(predicate::str::contains("new.cfg").and(predicate::str::contains("legacy.cfg").not()));
}

#[test]
fn custom_rules_and_disabled_rules_from_config() {
    let d = TempDir::new().unwrap();
    write(
        d.path(),
        ".leakscan.toml",
        r#"disable_rules = ["jwt"]

[[rules]]
id = "acme-internal-token"
description = "ACME internal service token"
regex = '''\b(acme_[a-f0-9]{32})\b'''
keywords = ["acme_"]
severity = "high"
"#,
    );
    write(d.path(), "svc.env", &format!("TOKEN=acme_{}\n", rand("0123456789abcdef", 32, 8)));
    write(
        d.path(),
        "jwt.txt",
        &format!("eyJ{}.eyJ{}.{}", rand(URLSAFE, 20, 1), rand(URLSAFE, 30, 2), rand(URLSAFE, 30, 3)),
    );
    let out = leakscan().args(["dir", "-f", "json"]).arg(d.path()).assert().code(1).get_output().stdout.clone();
    let ids: Vec<_> = json_findings(&out).iter().map(|f| f["rule_id"].as_str().unwrap().to_string()).collect();
    assert_eq!(ids, vec!["acme-internal-token"]);
}

#[test]
fn sarif_report_written_to_file() {
    let d = TempDir::new().unwrap();
    write(d.path(), "k.txt", &aws_key_id(9));
    let report = d.path().join("out.sarif");
    leakscan().args(["dir", "-f", "sarif", "--exit-zero", "-o"]).arg(&report).arg(d.path()).assert().success();
    let v: Value = serde_json::from_str(&std::fs::read_to_string(report).unwrap()).unwrap();
    assert_eq!(v["version"], "2.1.0");
    assert_eq!(v["runs"][0]["results"][0]["ruleId"], "aws-access-key-id");
}

#[test]
fn invalid_config_is_an_error_not_a_pass() {
    let d = TempDir::new().unwrap();
    write(d.path(), ".leakscan.toml", "disable_rules = [\"no-such-rule\"]\n");
    leakscan().args(["dir"]).arg(d.path()).assert().code(2).stderr(predicate::str::contains("unknown rule"));
}

#[test]
fn not_a_git_repository_is_an_error() {
    let d = TempDir::new().unwrap();
    leakscan().args(["git"]).arg(d.path()).assert().code(2);
}
