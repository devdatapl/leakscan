# Benchmarks

Environment: 4 vCPU cloud VM, Linux, `cargo build --release` (thin LTO), files in page cache
(second run reported). Numbers are wall time of the whole command.

| Corpus | Command | Files | Bytes scanned | Time | Throughput |
|---|---|---|---|---|---|
| `~/.cargo/registry/src` (this project's dependencies) | `leakscan dir` | 4,383 | 50.1 MiB | 65 ms | ~770 MiB/s |
| `~/go/pkg/mod` (Kubernetes controller-runtime dependency tree) | `leakscan dir` | 29,768 | 278.4 MiB | 1.2-1.4 s | ~200-230 MiB/s |
| BurntSushi/ripgrep, bare clone | `leakscan git` | 2,421 commits / 5,460 file changes | 9.1 MiB added lines | 826 ms | dominated by `git log -p` |

## Findings on third-party code

These corpora are real code nobody prepared for this tool, so they show the false-positive profile:

- Rust registry: 2 findings, both `private-key` headers written as strings inside a table of regex
  test cases. Technically correct matches of the header, not keys.
- Go module cache: 54 findings on the first run, 48 after adding `sample` and `fake` to the default
  stopwords. 34 `private-key` are real PEM keys committed as test fixtures (`testdata/*.key`, fake
  service accounts), 12 `generic-secret-assignment` are hard-coded tokens in `*_test.go`, one
  `aws-access-key-id` is a value in an AWS SDK test and one `jwt` a test token. **None of the 48 is
  outside test code or test data.** A typical repository config would allow-list `**/testdata/**`.

Reproduce:

```bash
cargo build --release
./target/release/leakscan dir ~/.cargo/registry/src --exit-zero -q -f json -o /tmp/r.json
git clone --bare https://github.com/BurntSushi/ripgrep /tmp/rg.git
time ./target/release/leakscan git /tmp/rg.git --exit-zero
```
