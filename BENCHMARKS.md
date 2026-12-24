# Benchmark Methodology & Claim Boundaries

## Rules
1. **No Fast-Path Substitution (`CE-R020-PATH-001`):** The R019 1B fast path (`2,285,620.75 rec/s`) skipped `EgressSlidingWindow` and per-record `OBSERVED` receipt SHA-256. It is **falsified as a Full OS Stack benchmark** and must never be presented as such.
2. **Strict Unique vs. Replay Separation:** Replayed records are never counted as unique real records.
3. **No Extrapolation:** Unexecuted 24-hour durations are reported as `INCOMPLETE`.

## Reported Predecessor Baselines (Distinct from R022 Clean-Checkout Verification)
- **R020 Full Ingridge OS Stack (8T, 1M real Aozora records, `skipped_stages: 0`):** `491,129.54 rec/s` (vs. `2,780,109.98 rec/s` on falsified fast path — `5.66x` gap).
- **R020 Full Ingridge OS Stack (1T, 15s smoke with periodic fault injection, `skipped_stages: 0`):** `110,685.8 rec/s`, `p99 = 23us`.
- **R021 Full Ingridge OS Stack + Append-Only SHA-256 Evidence Chain (1T, 15s smoke, `skipped_stages: 0`):** `45,099.1 rec/s`, `p99 = 127us`.
