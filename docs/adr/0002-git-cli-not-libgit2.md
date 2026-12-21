# ADR 0002: Read history through the git CLI instead of libgit2

Status: accepted

## Context

History scanning needs every line added by every commit, with file paths and line numbers.

## Options

- **libgit2 (git2 crate)**: no subprocess, full control. But adds a C dependency and ~1 MB, and
  computing diffs per commit is slower than git's own implementation; behaviour can differ from the
  user's git (config, safe.directory, partial clones).
- **gitoxide**: pure Rust, fast, but a large dependency tree for this use.
- **`git log -p -U0 --no-renames`**: git is always present where secrets are scanned (CI, pre-commit),
  honours the user's configuration and handles packfiles, promisor remotes and shallow clones.

## Decision

Use the git CLI with zero context lines and a commit marker in `--format`, and parse the unified
diff. The parser keeps state (header vs hunk), so an added line that itself starts with `+++` is
treated as content, which a unit test covers.

## Consequences

- One subprocess per scan; its output is held in memory (fine for typical repositories, a streaming
  parser would be needed for very large monorepos).
- `--range` maps directly to git revision syntax, so pull request scanning is `base..head`.
- A missing git or a non-repository directory is an error (exit 2), never "no findings".
