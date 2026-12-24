# Changelog

## `v0.5.0-rc.1` (2026-12-24 — Experimental Public Pre-Release Candidate)
- **Added (`R021`):** `yr-recomputable-stream` crate implementing `StreamingLineExtractor`, append-only `EvidenceChain`, 12-state `SourceLifecycle` safe-disposal controller, and `BoundedStorageController` (80%/90%/60% watermarks).
- **Fixed (`R019`):** Resolved `CE-R017-WEB-LEG-001` (per-`<link>` external CSS check, inert legacy relative `<script>`/empty hidden container stripping, 32 KiB chunked CB + sliding-window screening) and `CE-R017-ZIP-001` (`GenericZip` vs `OoxmlZip` separation).
- **Optimized (`R019`):** Zero-allocation streaming FIPS 180-4 SHA-256, 3-char sliding hidden-Unicode iterator, single-pass prompt-injection scanner, and scratch-reusing `EgressSlidingWindow` (verified 0 mismatches across 2,510 differential test cases).
- **Fixed (`R019`):** Cross-platform Windows support for `yr-wolverine-router` parent-directory symlink verification.
- **Disclosed (`R020`):** Registered `CE-R020-PATH-001` falsifying equivalence of the R019 1B fast path; enforced Full Ingridge OS Stack with zero skipped stages.
