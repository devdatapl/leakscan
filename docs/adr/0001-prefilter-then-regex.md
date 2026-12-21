# ADR 0001: Keyword prefilter, then linear-time regex per rule

Status: accepted

## Context

A scanner runs on every commit and every pull request, so it must be fast on large trees and must
not be vulnerable to pathological input (a crafted file that makes a backtracking regex take
minutes is a denial of service on CI).

## Options

| Option | For | Against |
|---|---|---|
| One combined regex (alternation of all rules) | One pass | Captures and per-rule thresholds get awkward; one bad rule slows everything |
| PCRE / fancy-regex with look-around | More expressive rules | Backtracking: exponential worst case |
| **Aho-Corasick prefilter + `regex` crate per rule** | Files without any keyword cost one linear pass; `regex` guarantees linear time | Every rule needs at least one literal keyword; no look-around |

## Decision

Each rule declares keywords. One case-insensitive Aho-Corasick pass collects the rules whose
keywords occur; only those regexes run. Look-around is replaced by explicit `allow_secret` /
`allow_match` lists and entropy thresholds evaluated after the match.

## Consequences

- Rule loading fails if a rule has no keyword or its secret group does not exist.
- On real code most files trigger zero or one rule (measurements in docs/benchmarks.md).
- Property tests feed arbitrary bytes to the full pipeline to catch panics.
