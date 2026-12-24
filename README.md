# Wolverine (`v0.5.0-rc.1`) — Public Pre-Release Candidate

> **PRE-RELEASE DISCLOSURE**
>
> This is an experimental pre-release.

Verification results apply only to the explicitly
documented configurations, datasets, execution paths,
and test conditions.

Full 24-hour global unique-data validation,
production deployment qualification,
and complete external-worker integration
have not been established.

No general safety certification is claimed.

## Overview
Wolverine is a zero-external-dependency Rust (`#![forbid(unsafe_code)]`) inspection, quarantine, circuit-breaker, and recomputable-evidence component suite operating under **Ingridge OS** governance (`Apache-2.0` workspace crates, strict `STRICT_ZERO_CROSS_LINK` IPC boundary).

- **Canonical Source of Truth:** GitHub (`YamRail/wolverine` — proposed repository name, pending human approval)
- **Public Evidence & Reproduction Mirror:** Hugging Face Dataset (`YamRail/wolverine-evidence` — proposed dataset name, pending human approval)
- **Release Channel:** `PUBLIC_PRERELEASE` (`EXPERIMENTAL`, `production_ready: false`, `safety_certified: false`)

## Standalone Library Capabilities vs. Ingridge OS Governance Guarantees
| Scope | What It Provides | What It Does **NOT** Guarantee Alone |
| :--- | :--- | :--- |
| **Wolverine Crates Standalone** (`yr-ingest-cb`, `yr-wolverine-web`, `yr-wolverine-gate`, `yr-atg-media-core`, `yr-wolverine-cctv-pipe`, `yr-recomputable-stream`) | Structural format validation, legacy Japanese HTML rescue, hidden-Unicode & prompt-injection detection, sliding-window split-payload rescan, durable CB state machine, authenticated human-reset verification, streaming extraction, and safe-disposal lifecycle checks. | Does **not** by itself enforce external OS-level authorization, worker qualification, intent binding, or kernel-level process containment (`cgroup.kill` / Windows Job Object). |
| **Under Ingridge OS Governance** (`yr-wolverine-router` + `OsAdmissionGate`) | Enforces all 10 governance boundaries (`Intent`, `Worker_Qualification`, `Capability`, `Authority`, `State`, `Evidence`, `Taint`, `Verdict`, `Stop`, `Recovery`) and critical invariants (`CAPABILITY_DOES_NOT_GRANT_AUTHORITY`, `NO_REJECT_TO_ACCEPT`, `NO_UNKNOWN_TO_VERIFIED`, `NO_UNAUTHORIZED_EXECUTION`, `NO_UNAUTHORIZED_RESET`, `NO_HOLD_LOSS`, `NO_TAINT_LOSS`, `NO_EVIDENCE_SUBSTITUTION`, `NO_SILENT_RECOVERY`). | Does **not** certify unimplemented formats, absent external workers (`G01`, `G02`), or unexecuted 24h global unique-data soak. |

## Historical Audit Chain & Critical Falsification Disclosure
All historical verdicts from R013 through R021 are preserved without redaction:
- `R013`: `HOLLOWED_PARTIALLY_DEGRADED` | `R014`: `FALSIFIED` | `R015`: `FALSIFIED`
- `R016`: `PARTIALLY_VERIFIED` | `R017`: `INCOMPLETE` | `R018`: `COMPLETE_WITHIN_DISCOVERED_SCOPE_HOLD`
- `R019`: `PARTIALLY_VERIFIED` | `R020`: `INCOMPLETE` | `R021`: `INCOMPLETE`

### Mandatory Disclosure: `CE-R020-PATH-001` (Falsified Fast Path)
In R019, a 1-billion-record benchmark (`2,285,620.75 rec/s`) ran a fast path (`screen_and_bind`) that **skipped `EgressSlidingWindow` rescan and per-record `OBSERVED` receipt SHA-256**. Independent testing in R020 proved that this fast path missed cross-record split-payload smuggling and inflated throughput by `5.66x` vs. the Full Ingridge OS Stack. **That fast path is rejected and MUST NOT be cited as Full Ingridge OS Stack performance.**

## Quick Start (Offline Clean Build & Verification)
```bash
cargo test --workspace --release --offline
cargo run --release --offline -p yr-wolverine-router
```
See [REPRODUCIBILITY.md](REPRODUCIBILITY.md), [BENCHMARKS.md](BENCHMARKS.md), [LIMITATIONS.md](LIMITATIONS.md), and [GOVERNANCE.md](GOVERNANCE.md).
## Respect & Attribution Clause (敬意条項)

Ingridge OS and Wolverine stand upon the work of open-source maintainers, standards bodies, public archivists, auditors, and human operators. This project commits to the following binding principles of respect:

1. **Respect for Open-Source & Free Software Communities:** We honor the authors and maintainers of Rust, FOSS4G / OSGeo, Apache, and Free Software ecosystems. License boundaries (`Apache-2.0` vs. `AGPL-3.0-only`, enforced via `STRICT_ZERO_CROSS_LINK` IPC isolation) are respected strictly and never circumvented or silently relicensed.
2. **Respect for Public Data Stewards & Cultural Archives:** We honor public-domain archivists and knowledge communities (including Aozora Bunko, Wikimedia Foundation contributors, and public standards institutions). We respect terms of service, rate limits, attribution obligations, and redistribution boundaries, and exclude third-party raw corpora from public release archives unless explicitly permitted.
3. **Respect for Historical Truth & Adversarial Auditors:** We honor prior auditors and falsification efforts (`R013`–`R021`) by preserving historical failures, counterexamples (`CE-R020-PATH-001` et al.), and unresolved unknowns verbatim—never erasing or greenwashing past defects.
4. **Respect for Human Sovereignty & Bounded Authority:** Capability never grants authority (`CAPABILITY_DOES_NOT_GRANT_AUTHORITY`). Automated agents remain bounded engineering workers; publication, reset of critical holds, and final release authority belong exclusively to responsible human decision-makers (`HOLD` / `HUMAN_ONLY`).
