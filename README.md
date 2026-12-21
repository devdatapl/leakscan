# leakscan

[![ci](https://github.com/devdatapl/leakscan/actions/workflows/ci.yml/badge.svg)](https://github.com/devdatapl/leakscan/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/Rust-1.88%2B-B7410E)
![SARIF](https://img.shields.io/badge/output-SARIF%202.1.0-2F6FEB)
![license](https://img.shields.io/badge/license-MIT-green)

A **fast secret scanner in Rust** for working trees, **git history** and **staged changes**.
It finds cloud keys, API tokens, private keys and high-entropy passwords, never prints the
secret itself, and reports to the terminal, JSON or **SARIF for GitHub code scanning**.

```text
$ leakscan dir .        # working tree looks clean
leakscan: 0 finding(s) in 1 file, 0.0 MiB in 0 ms

$ leakscan git .        # history does not
CRITICAL  aws-access-key-id           app/settings.py:2:22  AKIA…(20 chars)  commit 7aa41750d44e
leakscan: 1 finding(s) (1 critical) in 2 commits, 2 file changes, 0.0 MiB in 68 ms
```

(`scripts/demo.sh` reproduces this with a generated key.)

![leakscan finds a key in the git history](docs/images/demo.png)

*The working tree is clean, but the key is still in the git history.*

## Why

Deleting a leaked key in the next commit does not remove it: it stays in history, in every clone
and in forks. The only fix is to **rotate** it, and the cheapest place to stop it is before the
commit (pre-commit hook) or before the merge (pull request check). leakscan covers all three
moments with one binary and one configuration.

## How it works

```mermaid
flowchart LR
  A[dir: files<br/>.gitignore aware] --> P
  B[git: lines added in<br/>git log -p, or a range] --> P
  C[staged: git diff --cached] --> P
  subgraph P[per file or hunk, in parallel]
    K[Aho-Corasick<br/>keyword prefilter] --> R[rule regex]
    R --> E[Shannon entropy<br/>threshold]
    E --> L[allow-lists,<br/>inline leakscan:allow]
    L --> D[dedup: specific rule<br/>beats generic]
  end
  P --> F[findings: redacted,<br/>SHA-256 fingerprint]
  F --> BL[baseline filter]
  BL --> O[text / JSON / SARIF]
```

- **Keyword prefilter.** Each rule declares cheap literals (`ghp_`, `akia`, `private key`). One
  Aho-Corasick pass over the file decides which regexes run at all, so most files cost one scan.
- **Entropy.** Generic rules (`password = "..."`) only fire above a Shannon entropy threshold, which
  removes `password123`, `${VAR}`, `{{ .Values.x }}` and similar.
- **History.** `git log -p -U0` is parsed into added lines with real line numbers; each secret is
  reported once, at the oldest commit that introduced it.
- **No secret leaves the process.** Reports contain a redacted preview (at most 4 characters, never
  more than a quarter of the secret) and a fingerprint. Property tests check this for all formats.

## What it demonstrates

| Area | Implementation |
|---|---|
| Systems programming | Rust 2024, rayon parallel scan, Aho-Corasick + `regex` (linear time, no backtracking), 3.3 MB static binary |
| Detection engineering | 20 built-in rules from TOML (cloud, VCS, payment, AI and package-registry tokens, private keys, JWT, DB URLs, generic secrets), custom rules per repo |
| Git internals | History and staged scanning via unified diff parsing, revision ranges for pull requests, oldest-commit attribution |
| DevSecOps integration | SARIF 2.1.0 with `security-severity` for code scanning, GitHub Action, pre-commit hook, baseline for adopting on legacy repos, exit codes 0/1/2 |
| Testing | 44 tests: unit, a positive and negative case per rule (enforced by a meta-test), CLI end-to-end against temporary git repos, property tests (no panics on arbitrary bytes, no secret in any output, exact line numbers) |
| Supply chain hygiene | Test secrets are generated at runtime, so the repository passes its own scan and GitHub push protection; `cargo audit` and an MSRV job in CI |

## Install and use

```bash
cargo install --git https://github.com/devdatapl/leakscan
leakscan dir .                                   # files in the working tree
leakscan git .                                   # entire history, all refs
leakscan git . --range origin/main..HEAD         # only the commits of a pull request
leakscan staged                                  # what is about to be committed
leakscan dir . -f sarif -o leakscan.sarif        # for code scanning
leakscan rules                                   # list active rules
```

Exit codes: `0` nothing found, `1` findings, `2` error (bad config, not a git repository). An
error never looks like a clean result.

### Pull requests (GitHub Action)

```yaml
- uses: actions/checkout@v5
  with: { fetch-depth: 0 }
- uses: devdatapl/leakscan@v0.1.0
  with:
    baseline: .leakscan-baseline.json
```

The action scans `base..head` of the pull request and uploads SARIF, so findings appear as code
scanning alerts on the changed lines. Full example: [examples/github-workflow.yml](examples/github-workflow.yml).

### Pre-commit

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/devdatapl/leakscan
    rev: v0.1.0
    hooks:
      - id: leakscan
```

### Adopting on an existing repository

```bash
leakscan git . --write-baseline .leakscan-baseline.json   # after rotating what was found
leakscan git . --baseline .leakscan-baseline.json         # from now on only new findings fail
```

The baseline stores fingerprints, rule ids and paths, never secrets. Fingerprints ignore line
numbers and commits, so moving code does not re-open accepted findings.

### Configuration

`.leakscan.toml` in the repository root ([full example](examples/leakscan.toml)):

```toml
disable_rules = ["jwt"]

[allowlist]
paths = ["**/testdata/**"]
stopwords = ["example", "placeholder", "dummy", "sample", "fake"]

[[rules]]
id = "acme-service-token"
description = "ACME internal service token"
regex = '''\b(acme_[a-f0-9]{32})\b'''
keywords = ["acme_"]
severity = "high"
```

A single line can be suppressed with a `leakscan:allow` comment.

## Measurements

On a 4-core cloud VM, release build, warm page cache (details in [docs/benchmarks.md](docs/benchmarks.md)):

| Corpus | Size | Time | Findings |
|---|---|---|---|
| Rust crates in `~/.cargo/registry` (4,383 files) | 50 MiB | 65 ms (~770 MiB/s) | 2, both PEM headers inside a regex test table |
| Go module cache (29,768 files) | 278 MiB | 1.2-1.4 s (~200-230 MiB/s) | 48, all in `testdata/` or `*_test.go` (test keys and tokens) |
| ripgrep history, `leakscan git` (2,421 commits) | 9 MiB of added lines | 0.83 s incl. `git log` | 0 |

## Design decisions

- [ADR 0001](docs/adr/0001-prefilter-then-regex.md): keyword prefilter + linear-time regex instead of one big regex
- [ADR 0002](docs/adr/0002-git-cli-not-libgit2.md): parse `git log -p` instead of linking libgit2
- [ADR 0003](docs/adr/0003-never-print-secrets.md): redaction and fingerprints, no `--show-secrets` flag

## Limitations

- Pattern and entropy based: it does not verify whether a credential is live (that would mean
  sending it to the vendor). Unknown token formats need a custom rule.
- Multi-line secrets are matched by their header (PEM), not as a whole block.
- History scanning sees added lines only; secrets in binary files and in git notes or stashes
  are not scanned.
- Fingerprints are unsalted SHA-256 of rule, path and secret. For low-entropy generic passwords a
  leaked baseline could be brute-forced; keep the baseline in the same repository it describes.

## License

MIT
