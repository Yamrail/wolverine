# Security Policy

## Scope & Experimental Status
This release (`v0.5.0-rc.1`) is an **experimental pre-release** and carries **no general safety or security certification**.

## Fail-Closed Guarantees (Within Verified Scope)
- All workspace crates compile with `#![forbid(unsafe_code)]` and zero third-party Rust dependencies.
- `overflow-checks = true` is enabled in both `dev` and `release` profiles.
- Corrupted persisted CB state files fail closed to `TRIPPED_HOLD`.
- `HumanResetReceipt` requires external operator secret MAC, authorized `actor_id`, matching `scope`, valid expiration window, and single-use `nonce` replay protection.
- `SafeDisposalController` blocks disposal before evidence commit, during active processing, while on `HOLD`, or for unreproducible failure inputs.

## Reporting Vulnerabilities or Counterexamples
Submit minimal reproducible inputs, SHA-256 hashes, component version, and observed vs. expected verdicts. Counterexamples are preserved in append-only registries and never silently deleted.
