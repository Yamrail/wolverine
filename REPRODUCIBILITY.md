# Reproducibility Guide

## Prerequisites
- Rust toolchain `1.100.1+` (`cargo`, `rustc`) — **zero external crate downloads required (`--offline`)**.
- Python `3.11+` (for reference scripts under `python/`).

## Build & Verify from Clean Checkout
```bash
cargo test --workspace --release --offline
cargo run --release --offline -p yr-wolverine-router -- --emit-evidence ./local_verify_out
```

## Verifying Evidence & Release Integrity
Compare SHA-256 digests of source archives and evidence files against `R022_PUBLIC_PRERELEASE_SHA256SUMS.txt` published alongside the release and mirrored on Hugging Face.
