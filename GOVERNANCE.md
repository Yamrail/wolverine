# Ingridge OS Governance Contract

- **Authority Root:** `INGRIDGE_OS`
- **Release Gate:** `HOLD` / `HUMAN_ONLY` (`automatic_release: false`)

## Required Boundaries
`Intent`, `Worker_Qualification`, `Capability`, `Authority`, `State`, `Evidence`, `Taint`, `Verdict`, `Stop`, `Recovery`.

## Critical Invariants
- `CAPABILITY_DOES_NOT_GRANT_AUTHORITY`
- `NO_REJECT_TO_ACCEPT`
- `NO_UNKNOWN_TO_VERIFIED`
- `NO_UNAUTHORIZED_EXECUTION`
- `NO_UNAUTHORIZED_RESET`
- `NO_HOLD_LOSS`
- `NO_TAINT_LOSS`
- `NO_EVIDENCE_SUBSTITUTION`
- `NO_SILENT_RECOVERY`

## Boundary Between Standalone Wolverine and OS Integration
Using individual Wolverine library functions (e.g., `evaluate_text`, `gate_pdf`) without `OsAdmissionGate` and durable `CbController` does **not** enforce Intent, Worker Qualification, Authority Scope, or Recovery Authority. Full governance guarantees apply only when all mandatory stages execute with zero skipped stages.
## Respect & Attribution Clause (敬意条項)

Ingridge OS and Wolverine stand upon the work of open-source maintainers, standards bodies, public archivists, auditors, and human operators. This project commits to the following binding principles of respect:

1. **Respect for Open-Source & Free Software Communities:** We honor the authors and maintainers of Rust, FOSS4G / OSGeo, Apache, and Free Software ecosystems. License boundaries (`Apache-2.0` vs. `AGPL-3.0-only`, enforced via `STRICT_ZERO_CROSS_LINK` IPC isolation) are respected strictly and never circumvented or silently relicensed.
2. **Respect for Public Data Stewards & Cultural Archives:** We honor public-domain archivists and knowledge communities (including Aozora Bunko, Wikimedia Foundation contributors, and public standards institutions). We respect terms of service, rate limits, attribution obligations, and redistribution boundaries, and exclude third-party raw corpora from public release archives unless explicitly permitted.
3. **Respect for Historical Truth & Adversarial Auditors:** We honor prior auditors and falsification efforts (`R013`–`R021`) by preserving historical failures, counterexamples (`CE-R020-PATH-001` et al.), and unresolved unknowns verbatim—never erasing or greenwashing past defects.
4. **Respect for Human Sovereignty & Bounded Authority:** Capability never grants authority (`CAPABILITY_DOES_NOT_GRANT_AUTHORITY`). Automated agents remain bounded engineering workers; publication, reset of critical holds, and final release authority belong exclusively to responsible human decision-makers (`HOLD` / `HUMAN_ONLY`).
