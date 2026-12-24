# Third-Party Notices & License Boundaries

- **Rust Workspace Crates (`crates/*`):** `Apache-2.0`, zero external crate dependencies (`Cargo.toml` uses `std` only).
- **Historical Ingridge OS Core Boundary:** Historical core components outside this workspace carry `AGPL-3.0-only` and are separated by `STRICT_ZERO_CROSS_LINK` IPC boundaries. No AGPL source code is linked into these Apache-2.0 crates.
- **Reference Corpora (Not Bundled in Public Pre-Release):** Real-world test benchmarks referenced Aozora Bunko (Public Domain) and Wikimedia dumps (CC BY-SA 4.0 / GFDL) metadata/hashes only. Raw third-party copyrighted corpora are excluded from public release archives.
## Respect & Attribution Clause (敬意条項)

Ingridge OS and Wolverine stand upon the work of open-source maintainers, standards bodies, public archivists, auditors, and human operators. This project commits to the following binding principles of respect:

1. **Respect for Open-Source & Free Software Communities:** We honor the authors and maintainers of Rust, FOSS4G / OSGeo, Apache, and Free Software ecosystems. License boundaries (`Apache-2.0` vs. `AGPL-3.0-only`, enforced via `STRICT_ZERO_CROSS_LINK` IPC isolation) are respected strictly and never circumvented or silently relicensed.
2. **Respect for Public Data Stewards & Cultural Archives:** We honor public-domain archivists and knowledge communities (including Aozora Bunko, Wikimedia Foundation contributors, and public standards institutions). We respect terms of service, rate limits, attribution obligations, and redistribution boundaries, and exclude third-party raw corpora from public release archives unless explicitly permitted.
3. **Respect for Historical Truth & Adversarial Auditors:** We honor prior auditors and falsification efforts (`R013`–`R021`) by preserving historical failures, counterexamples (`CE-R020-PATH-001` et al.), and unresolved unknowns verbatim—never erasing or greenwashing past defects.
4. **Respect for Human Sovereignty & Bounded Authority:** Capability never grants authority (`CAPABILITY_DOES_NOT_GRANT_AUTHORITY`). Automated agents remain bounded engineering workers; publication, reset of critical holds, and final release authority belong exclusively to responsible human decision-makers (`HOLD` / `HUMAN_ONLY`).
