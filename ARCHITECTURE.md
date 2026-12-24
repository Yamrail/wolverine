# Architecture — Wolverine under Ingridge OS

## Workspace Crates (Zero External Dependencies, `#![forbid(unsafe_code)]`)
1. `crates/yr-ingest-cb` — Latched Circuit Breaker (`CLOSED`/`HALF_OPEN`/`OPEN`/`TRIPPED_HOLD`), zero-alloc FIPS 180-4 SHA-256, contextual hidden-Unicode check, single-pass prompt-injection scanner, `EgressSlidingWindow`, and durable `CbController` with authenticated `HumanResetReceipt`.
2. `crates/yr-wolverine-web` — Strict (`gate_html_strict`) and legacy-aware (`gate_html_legacy_aware`) HTML gates supporting Shift_JIS/CP932, EUC-JP, ISO-2022-JP, bounded entity decoding, and 32 KiB chunked CB + sliding-window screening.
3. `crates/yr-wolverine-gate` — Exclusive magic/polyglot kill (`classify_exclusive_no_polyglot`) and structural gates for PNG, JPEG, WebP, WAV, MP4, GeoTIFF 42, BigTIFF 43, Shapefile, OOXML ZIP, Generic ZIP, PDF, DXF, STEP, Design JSON, and parent-directory symlink checks.
4. `crates/yr-atg-media-core` — Media frame/stall-window safety gate.
5. `crates/yr-wolverine-cctv-pipe` — Bounded pipe (`BOUNDED_PIPE_CAP = 256`), `TwoPhaseArchive` taint isolation vault, and `STRICT_ZERO_CROSS_LINK` IPC policy.
6. `crates/yr-recomputable-stream` — `StreamingLineExtractor` (chunk-boundary invariant), append-only `EvidenceChain`, 12-state `SourceLifecycle` safe-disposal state machine, and `BoundedStorageController` (80%/90%/60% watermarks).
7. `crates/yr-wolverine-router` — Integrated `OsAdmissionGate` + full-stack router and E2E verification binary.

## Stream-Process-Commit-Dispose-Replay Model
`SOURCE_DISCOVERY -> ACQUISITION -> BOUNDED_STAGING -> STREAMING_DECODE -> FULL_INGRIDGE_OS_PROCESSING -> EVIDENCE_COMMIT -> RECOMPUTABILITY_GATE -> SAFE_DISPOSAL -> INDEPENDENT_REPLAY`.
