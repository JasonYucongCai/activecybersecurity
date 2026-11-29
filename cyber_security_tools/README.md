# Rust tools

## Environment

- Supported host: Windows 10/11. The crate builds on other Rust-supported
  platforms, but filesystem operations are disabled there until local-drive
  verification is implemented for that platform.
- Runtime: Rust/Cargo 1.80 or newer.
- Rust crates: `serde`, `serde_json`, and `sha2`.
- Python/Conda: not required. No Python tool or `pytorch_env` is used.
- The tools make no network requests. Cargo may need access to its configured
  package registry for the first dependency build.

## Build and run

Run commands from this `cyber_security_tools` directory:

```powershell
cargo build --release
cargo run -- validate-ipp
cargo run -- scan "D:\path\to\local\evidence" --json
cargo run -- compare "D:\reports\baseline.json" "D:\reports\current.json" --json
cargo run -- review "D:\evidence\host-snapshot.json" --json
cargo run -- review-snapshot "D:\evidence\host-snapshot.json" --output "D:\reports\review.json"
cargo run -- run-once "D:\evidence\host-snapshot.json" --json
cargo run -- analyze-pe "D:\evidence\sample.exe" --json --output "D:\reports\pe.json"
```

`review-snapshot` and `run-once` are aliases for the comprehensive `review`
operation. Each invocation is a standalone Rust process. `--output` creates a
new local report and refuses to replace an existing file.

This crate has a standalone Cargo workspace and an in-scope `Cargo.lock` so it
remains independently testable without changes to the repository workspace.
On Windows, the executable is built at
`cyber_security_tools\target\release\iws-cyber-security.exe`.

## Directory audit and comparison

`scan` performs a read-only local directory inventory, bounded SHA-256 hashing,
and conservative path/extension checks. Defaults are 50,000 directory entries,
10,000 files, depth 16, 64 MiB per file, 512 MiB total hashed data, and
600,000 ms elapsed time. The `--max-entries`, `--max-files`, `--max-depth`,
`--max-file-bytes`, `--max-total-bytes`, and `--max-duration-ms` options can
change those limits within the IPP caps.

UNC paths (including extended UNC), device/network namespaces, and mapped
remote drives are rejected before filesystem metadata or file opens. Existing
reparse points in a supplied path are rejected; linked/reparse entries inside
the selected tree are skipped. The scanner records relative paths, metadata,
eligible hashes, review signals, and collection warnings. It does not execute
files or commands, inspect file content for signatures, open sockets, or alter
the scanned directory.

`compare` accepts only this tool's versioned directory reports and verifies
their SHA-256 digests before comparison. Incomplete inventories do not support
definitive added/removed conclusions.

## Comprehensive snapshot review

`review <snapshot.json>` validates the bounded `comprehensive_local_snapshot_review`
input defined in `cyber_security_source/cyber_security.ipp.json`. It analyzes
only the supplied JSON; it does not collect host data, launch PowerShell, query
the registry, inspect live sockets, or run any value from the snapshot.
Command-line strings, when supplied, are treated as untrusted text, redacted
from the report, and never executed.

The report contains five named basic layers:

| Layer | Snapshot-based behavior |
| --- | --- |
| System Baseline | Summarizes supplied CPU, memory, uptime, process, disk, and interface counters. |
| Process Review | Scores supplied process names, paths, signatures, parent/child relations, and bounded command text. |
| Network Connections | Classifies supplied socket records and scores ports, address scope, repeats, and fan-out. It does not connect or scan. |
| Security Posture | Scores supplied Defender, firewall, preference, and hardening values; it never changes settings. |
| Persistence Audit | Scores supplied metadata for run keys, startup folders, tasks, services, WMI, IFEO, AppInit, LSA, BITS, COM, and PowerShell profiles. |

The snapshot is capped at 16 MiB and bounded to 10,000 process records, 50,000
socket records, 10,000 persistence entries, 10,000 normalized events, 64
metric series, and 200 samples per series. Missing evidence is reported as
partial or not supplied rather than inferred to be clean.

The comprehensive report also includes safe deterministic advanced modules:

| Module | Behavior |
| --- | --- |
| Statistical Anomaly | Compares current supplied metrics with supplied history using z-score, percentile, MAD/modified z-score, EWMA, trend, and bounded multivariate scoring. It does not persist or update a baseline. |
| Static MITRE ATT&CK | Maps emitted rule IDs and Sigma matches using a curated local mapping; no external ATT&CK lookup is made. |
| Built-in Sigma | Evaluates 32 bounded rules against normalized snapshot/process/persistence/socket records. Raw event and command text is not copied into matches. |
| Offline Deep Analysis | Correlates local findings, Sigma matches, and curated MITRE techniques across supplied evidence layers. It does not query a database, enrich externally, escalate, or take action. |
| Static PE Analysis | Use `analyze-pe` for one selected file up to 64 MiB. It parses bounded PE headers, section entropy/flags, imports, source-curated suspicious API names, overlays, and timestamp indicators without loading or executing the file. |

The normalized PE score is the capped sum of 0.05 per suspicious imported
symbol (capped at 0.30), 0.15 per high-entropy section (capped at 0.30), 0.10
per indicator (capped at 0.20), and 0.20 per writable/executable section
(capped at 0.20), plus 0.10 when the measured overlay ratio exceeds 0.25.
`suspicious_import_count` counts all matching imported symbols within the
4,096-import parsing bound; the report's detailed `suspicious_imports` list is
deduplicated and capped at 64 entries. Resource/embedded-PE and TLS analysis
are not implemented, so those source features and bonuses are omitted.

## Exact source-project exclusions

The reference project's live `psutil`/PowerShell collectors and continuous
monitor processes are not reproduced. The five basic layers operate on
operator-supplied snapshots instead. This keeps collection bounded and avoids
reading live process command lines, registry contents, or socket tables.

The source project's DB-backed cross-tier deep-analysis path—which enriches
confirmed findings with batch PE, threat-intelligence, and ETW results—is
excluded. The local offline correlation described above is implemented.
Other exclusions include full YARA rule execution, Sigma YAML
export/conversion, the complete MITRE keyword database, PE resource/
version/Rich-header/TLS/imphash analysis and running-process batch mode,
process-memory acquisition/inspection, ETW session creation, threat-intel HTTP
lookups, LLM/agent loops, and continuous monitoring. Static PE analysis is
limited to the fields listed above.

The original offense portal's firewall blocking, hosts-file sinkholing, tarpit
listener, OSINT enrichment, abuse-report/contact workflow, and real strike
command are not implemented. The representation provides only a clearly
labeled deterministic lab simulation and browser-local synthetic event ledger.
No exploit, credential attack, payload, remote execution, retaliation, or
unattended action is performed.

All findings are low-confidence review signals, not malware verdicts. The
reports are not proof that a host is clean and do not replace approved endpoint
protection or incident-response procedures.
