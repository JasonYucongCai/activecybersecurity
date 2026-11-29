# IWS Cyber Security Arsenal

A standalone, Rust-based workbench for bounded, local-only security evidence
review. It provides directory inventory and digest-verified comparison,
deterministic analysis of an operator-supplied host snapshot, and static
analysis of one selected PE file. It does not collect live host state.

## Quick start

From this directory, open `cyber_security_tools` and run:

```powershell
Set-Location .\cyber_security_tools
cargo run --offline --locked -- validate-ipp
cargo test --offline --locked
cargo fmt -- --check
cargo run --offline --locked -- review "..\cyber_security_source\cyber_security_review_snapshot.example.json" --json
cargo run --offline --locked -- analyze-pe "D:\path\to\sample.exe" --json
```

Other commands:

```powershell
cargo run --offline --locked -- scan "D:\path\to\evidence" --json
cargo run --offline --locked -- compare "D:\reports\baseline.json" "D:\reports\current.json" --json
cargo run --offline --locked -- review-snapshot "..\cyber_security_source\cyber_security_review_snapshot.example.json" --output "D:\reports\review.json"
cargo run --offline --locked -- run-once "..\cyber_security_source\cyber_security_review_snapshot.example.json" --json
```

`review-snapshot` and `run-once` are aliases for comprehensive `review`.
`--output` writes a new local JSON file and refuses to overwrite an existing
file. The crate has its own Cargo workspace and `cyber_security_tools\Cargo.lock`;
it is not currently registered as a dependency of the repository's IWS System
or UI.

## What is implemented

Comprehensive review evaluates five snapshot-based layers: **System Baseline**,
**Process Review**, **Network Connections**, **Security Posture**, and
**Persistence Audit**. Its deterministic advanced modules include statistical
scoring (z-score, percentile, MAD/modified-z, EWMA, trend, bounded multivariate
distance), curated MITRE mapping, 32 built-in Sigma-like rules, and offline
cross-layer finding correlation. Static PE analysis parses bounded headers,
sections, and imports without executing the file.

The IPP v0.3.0 declaration preserves the legacy `host_snapshot_review` input
and declares separate channels for comprehensive review and PE analysis. The
five channels are `local_tree_audit`, `baseline_compare`,
`comprehensive_local_snapshot_review`, `host_snapshot_review`, and
`local_pe_static_review`. The legacy host-snapshot schema remains closed and
does not accept command lines, network records, or raw events; the comprehensive
CLI uses its own bounded snapshot contract.

The standalone dashboard imports local JSON reports and compares directory
reports in the browser. It has no server/API connection. Its offense-like panel
is a fictional lab simulator whose event ledger stays in browser-local storage.

## Safety and limitations

All scans, snapshot analysis, and PE parsing are read-only and bounded.
UNC/device paths and mapped remote drives are rejected. Evidence is parsed as
data: commands are never executed, no sockets or network requests are opened,
and no host setting is changed. Reports omit raw command/event text and remote
IP addresses. Findings are heuristic review signals, not malware verdicts.

Live PowerShell/registry/process/socket/persistence collectors and continuous
monitoring are not implemented. Also excluded are process-memory acquisition,
ETW sessions, threat-intelligence HTTP, YARA, full MITRE keyword coverage,
arbitrary Sigma YAML/export, PE resource/embedded-PE/version/Rich-header/TLS/
imphash/Authenticode analysis, and batch analysis of running processes. The PE
score is normalized to 0–1: capped terms are 0.05 per suspicious import, 0.15
per high-entropy section, 0.10 per indicator, 0.20 per writable/executable
section, plus 0.10 when measured overlay ratio is over 0.25. Import scoring
counts up to the 4,096-symbol parser limit; detail rows are deduplicated and
capped at 64. Unmeasured resource/TLS bonuses are omitted.

For the detailed construction record, IPP contracts, bounds, module matrix,
verification procedure, and source-feature omissions, see
[`project_readme.md`](project_readme.md). The inbox selector contract is
documented in [`runtime/inbox/README.md`](runtime/inbox/README.md).
