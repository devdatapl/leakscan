# ADR 0003: Never print the secret

Status: accepted

## Context

Scanner output ends up in CI logs, SARIF uploads and chat notifications, which are often more
widely readable than the repository itself. Printing a found secret there re-leaks it.

## Decision

- Findings keep the secret in memory only (`#[serde(skip)]`).
- Output shows at most 4 leading characters and never more than a quarter of the secret,
  plus its length.
- Baselines and SARIF `partialFingerprints` use a SHA-256 fingerprint of rule, path and secret.
- There is no flag to print full secrets. Location (file, line, column, commit) is enough to find it.

## Alternatives considered

- `--show-secrets` for local debugging: rejected; it would be copied into CI configs.
- Salted fingerprints: stronger against brute force of weak passwords, but the salt would have to be
  shared between developers and CI to keep baselines stable. Documented as a limitation instead.

## Consequences

Property tests generate tokens in random context and assert that neither the token nor its first
12 characters appear in text, JSON or SARIF output.
