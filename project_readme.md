# Cyber Security Arsenal: Construction Record

This document records the implementation boundary, architecture, contracts,
and verification workflow for the standalone Cyber Security Arsenal. The
user-facing overview and quick start are in [`README.md`](README.md).

## 1. Construction goals and decisions

The port translates deterministic, defensible analysis into a standalone Rust
CLI. It uses only explicitly selected local files or operator-supplied JSON.
The system does not gather live host state, execute data from evidence, contact
other hosts, or take remediation actions.

The implementation keeps the Arsenal's component separation:

| Directory | Responsibility |
| --- | --- |
| `cyber_security_tools/` | Standalone Rust library and CLI: bounded reads, inventory, analysis, comparison, and report integrity. |
| `cyber_security_source/` | IPP v0.3.0 declaration and synthetic legacy/comprehensive snapshot fixtures. |
| `cyber_security_methodologies/` | Defensive procedure, interpretation, and supported-feature/omission matrix. |
| `cyber_security_representations/` | Offline report workbench, terminal renderer, and browser-local lab simulation. |
| `runtime/inbox/` | Documents the legacy local selector contract; it is not a live service. |

`cyber_security_tools/Cargo.toml` defines a nested Cargo workspace with its
own `Cargo.lock`. This keeps the crate buildable and testable without adding it
to the repository root workspace or wiring it into IWS System, Agent, or UI
runtime capabilities.

## 2. IPP v0.3.0 channels

The declaration contains five input-activated channels:

| Channel | Input | Rust behavior / boundary |
| --- | --- | --- |
| `local_tree_audit` | Operator-selected local directory and bounded scan limits. | Read-only inventory, eligible SHA-256, conservative path/extension signals, and coverage warnings. |
| `baseline_compare` | Two local directory scan reports. | Verifies each report digest before comparison; incomplete scans do not imply added/removed paths. |
| `comprehensive_local_snapshot_review` | Bounded comprehensive snapshot JSON. | `review`, `review-snapshot`, and `run-once`; five basic layers, deterministic advanced modules, metrics, MITRE, Sigma, and offline correlation. |
| `host_snapshot_review` | Legacy closed host snapshot. | Preserves the existing narrow contract: process name/path/signature, Defender/firewall state, persistence descriptors, and optional aggregate event counts. Command lines, raw events, and network records are rejected. |
| `local_pe_static_review` | One operator-selected local PE file. | Bounded static header, section, import, and overlay parsing. The file is never executed. |

The comprehensive review and legacy host snapshot use different input schemas
and report scopes; the richer CLI review does not silently replace the legacy
channel. `cyber_security_tools/src/ipp.rs` validates the bundled IPP shape and
contains regression assertions for the channel set and PE report contract.

## 3. CLI construction and report flow

Run the following from `cyber_security_tools`:

```powershell
cargo run --offline --locked -- validate-ipp
cargo test --offline --locked
cargo fmt -- --check
cargo metadata --offline --locked --format-version 1
```

The supported report commands are:

| Command | Result |
| --- | --- |
| `scan <local-directory> [--json] [--output <new-report>]` | Bounded directory inventory and local review signals. |
| `compare <baseline.json> <current.json> [--json] [--output <new-report>]` | Digest-verified directory report comparison. |
| `review <snapshot.json> [--json] [--output <new-report>]` | Comprehensive deterministic snapshot review. |
| `review-snapshot <snapshot.json> ...` | Alias for comprehensive `review`. |
| `run-once <snapshot.json> ...` | Alias for comprehensive `review`; it does not start a monitor. |
| `analyze-pe <local-file.exe> [--json] [--output <new-report>]` | Static review of a single bounded local PE file. |

`validate-ipp [declaration.json]` validates the bundled declaration by default
or a selected local declaration. `--output` uses create-new semantics, so an
existing report is never replaced. Reports are written only when this option
is explicitly supplied.

## 4. Deterministic analysis implemented

### Five basic snapshot layers

| Layer | Evidence and analysis |
| --- | --- |
| System Baseline | Summarizes supplied CPU, uptime, memory, process/thread, disk, network-interface, and byte/error counters. |
| Process Review | Scores supplied process name/path/signature/parent-child metadata and bounded command text as text only. |
| Network Connections | Scores supplied socket state, parsed IP scope, selected ports, repeated peers, and per-process fan-out. It opens no sockets and omits remote IPs from findings. |
| Security Posture | Scores supplied Defender, firewall, preference, and hardening values; reports field coverage and a posture grade. It changes no settings. |
| Persistence Audit | Scores supplied descriptors for run/startup entries, tasks, services, Winlogon, IFEO, AppInit, LSA, WMI, BITS, COM, and PowerShell profiles. |

Missing evidence is represented as `not_supplied` or `partial`; it is not
treated as clean. The comprehensive input is closed-schema and rejects unknown
fields.

### Nine advanced module records

| Module ID | Status and behavior |
| --- | --- |
| `statistical_anomaly` | Available when current values and history exist: z-score, percentile, median/MAD, modified-z, EWMA, trend, and bounded regularized multivariate distance. It does not persist or learn baselines. |
| `mitre_mapper` | Available static mapping from supported finding rules to a curated local ATT&CK subset; no remote lookup. |
| `memory_forensics` | Excluded: no process memory or dump acquisition. |
| `sigma_engine` | Evaluates 32 built-in deterministic rules over bounded normalized evidence. Raw command/event text is not emitted in matches. |
| `pe_analyzer` | Separate `analyze-pe` CLI operation for one selected file. |
| `threat_intel` | Excluded: no DNS, reputation, WHOIS, API key, or threat-intelligence request. |
| `deepseek_agent` | Excluded: no LLM, remote API, or agent loop. |
| `etw_consumer` | Excluded: no ETW session. Supplied normalized event records may still be reviewed offline. |
| `deep_analyze` | Offline correlation of review findings, Sigma matches, and curated techniques across supplied layers; no database, enrichment, escalation, or action. |

The built-in Sigma rules and curated mappings are deterministic code, not a
general-purpose Sigma YAML interpreter or full ATT&CK knowledge base.

### Static PE analysis

`analyze-pe` accepts one verified-local file up to 64 MiB. It validates DOS,
COFF, optional-header, data-directory, section, and import-table bounds before
reading them. It reports section entropy/flags, timestamp, overlay size, total
import count, suspicious import count, capped detail records, indicators, file
hash, and report hash. No executable, DLL, or evidence-supplied command is run.

The normalized score uses source-compatible bounded terms:

- `0.05` per suspicious imported symbol, capped at `0.30`;
- `0.15` per high-entropy section, capped at `0.30`;
- `0.10` per emitted indicator, capped at `0.20`;
- `0.20` per writable/executable section, capped at `0.20`;
- an additional `0.10` when measured `overlay_bytes / file_size_bytes` is
  strictly greater than `0.25`;
- final score capped at `1.0`.

The import scan is capped at 4,096 symbols. `suspicious_import_count` counts
each matching symbol within that limit; the detailed
`suspicious_imports` array is deduplicated and capped at 64 entries. Resource,
embedded-PE, TLS callback, version, Rich-header, imphash, and Authenticode
analysis are not measured or implemented, so their source bonuses/features are
omitted.

## 5. Bounds, privacy, and action boundary

Directory scan defaults are 50,000 entries, 10,000 files, depth 16, 64 MiB per
file, 512 MiB total hashed data, and 600,000 ms. Configurable maxima are
validated against the IPP caps. UNC/device namespaces, mapped remote drives,
and unsafe reparse paths are rejected or skipped.

Snapshot review caps the JSON input at 16 MiB, processes at 10,000, socket
records at 50,000, persistence records at 10,000, event records at 10,000,
findings at 5,000, Sigma matches at 2,000, metric series at 64, and samples per
series at 200. PE parsing caps input at 64 MiB, sections at 96, import
descriptors at 256, imports at 4,096, and suspicious-import details at 64.

Comprehensive reports contain a hash of the source snapshot, but do not copy
raw command lines, raw event records, or remote IP addresses. File names,
process names, and hashes may still be sensitive. Store generated reports
locally with appropriate access controls.

No workflow performs live process/registry/socket/persistence collection,
network discovery, remote access, exploitation, credential attacks, payload
execution, blocking, sinkholing, tarpit listening, retaliation, or automated
remediation. The offense-like representation is only a deterministic
fictional-lab simulator with a browser-local synthetic event ledger.

## 6. Representation and integration boundary

The dashboard is a standalone local report workbench. The operator runs the
Rust CLI and selects JSON report files for display; report digests shown by the
browser are not independently verified there. Directory comparison in the
browser is likewise a convenience view; use the Rust `compare` command for
digest verification.

The existing inbox README describes the legacy selector contract. This
standalone crate is not currently registered with the root IWS Cargo workspace,
IWS System, Agent tools, or the IWS UI. The five IPP declarations document
separate inputs/outputs and do not by themselves imply a runtime integration.

## 7. Verification baseline

The finalized standalone verification sequence is:

```powershell
cargo fmt -- --check
cargo metadata --offline --locked --format-version 1
cargo test --offline --locked
cargo run --offline --locked -- validate-ipp
cargo run --offline --locked -- review "..\cyber_security_source\cyber_security_review_snapshot.example.json" --json
cargo run --offline --locked -- analyze-pe "D:\path\to\sample.exe" --json
```

The current test suite contains 34 Rust unit tests, including closed-schema and
bounds checks, incomplete-report handling, statistical and multivariate
scoring, Sigma/MITRE correlation, PE parsing/import mapping/overlay threshold,
and IPP channel-contract assertions. The representation was also exercised
against real CLI-generated review and PE JSON; the DOM harness verified report
rendering and local simulator interactions without network requests.

## 8. Feature parity and deliberate omissions

| Reference behavior | Construction result |
| --- | --- |
| Standalone deterministic basic tools | Snapshot-based equivalents for all five basic layers; live data collection is explicitly absent. |
| Standalone deterministic advanced tools | Statistical scoring, curated MITRE, built-in Sigma, static PE, and offline deep correlation are implemented; memory, threat-intel, agent, and ETW collectors are excluded. |
| Defense dashboard/report UI | Offline local report import/comparison with explicit CLI instructions; no nonexistent API calls. |
| Offense / strike / honeypot actions | Replaced by a fictional deterministic lab simulator; no target action or listener. |
| Source PE metadata analysis | Bounded sections/imports/entropy/overlay/timestamp and mapped suspicious API scoring; no execution or live process batch mode. |

Other source behaviors not ported include continuous monitor processes, DB
backed cross-tier escalation, full Sigma YAML export/conversion, full MITRE
keyword coverage, YARA, memory inspection, ETW sessions, threat-intel
enrichment, and LLM/agent loops.
