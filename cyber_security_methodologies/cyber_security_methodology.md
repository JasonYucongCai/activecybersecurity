# Cyber Security Methodology

## Scope and input model

The arsenal provides three read-only local workflows:

1. A bounded scan of an operator-selected local directory.
2. Comprehensive deterministic review of an operator-supplied, versioned JSON
   snapshot.
3. Static parsing of one operator-selected local PE file.

The snapshot is evidence, not an instruction source. Its command strings,
paths, event fields, and metadata are only parsed as data; no evidence-supplied
command is run. `review`, `review-snapshot`, and `run-once` analyze a supplied
snapshot; they do not collect live process, registry, Defender, firewall,
socket, or persistence data and do not run continuously.

## Procedure

1. Validate the bundled IPP declaration and the bounded input schema.
2. For directory scans, resolve paths only against a verified local Windows
   drive. Reject UNC/device roots, mapped remote drives, and existing
   symbolic-link/reparse components before file access; skip linked/reparse
   entries below the selected root.
3. Walk the selected directory in read-only mode with limits for depth, entry
   count, file count, per-file bytes, total hashed bytes, and elapsed time.
4. For comprehensive review, validate the entire versioned snapshot and every
   record bound before applying deterministic rules. Missing sections produce
   partial/not-supplied status and coverage warnings.
5. For static PE analysis, read one verified-local file within the 64 MiB cap;
   validate every offset and size before parsing headers, sections, and imports.
   Never load or execute the file.
6. Emit a typed report with a fresh SHA-256 digest. If `--output` is requested,
   write only to a new verified-local path; never replace an existing report.
7. For baseline comparison, verify both directory-report digests before
   comparing paths. Do not infer additions or removals from incomplete scans.
8. Treat every finding as a review prompt. Confirm it with approved local
   evidence and an administrator before any separate response.

## Basic defense layers

| Layer | Deterministic analysis | Scope limits |
| --- | --- | --- |
| System Baseline | Summarizes supplied CPU, memory, uptime, process, thread, disk, and network-interface counters. | No `psutil`, WMI, PowerShell, hostname, user, MAC, or live performance collection. |
| Process Review | Scores supplied names, paths, signatures, parent/child relations, and bounded command-line text; command strings are not copied into findings. | No process launch, termination, command execution, signature query, or live process enumeration. |
| Network Connections | Scores supplied local socket state, port, parsed address scope, repeats, and per-process fan-out. Reports do not include raw remote IPs. | No socket table query, host discovery, port scan, connection, or network request. |
| Security Posture | Applies a deterministic score to supplied Defender, firewall, preference, and hardening values. | No live PowerShell/registry reads and no settings changes. |
| Persistence Audit | Scores supplied metadata for run keys, startup folders, tasks, services, WMI, IFEO, AppInit, LSA, BITS, COM, and PowerShell profiles. | No live registry/task/WMI enumeration; supplied commands are never executed or copied into reports. |

Process and persistence heuristics are conservative. Writable locations, names,
command patterns, and risk scores are not malware verdicts. The posture score
is a review aid, not a certification of system security.

## Advanced deterministic modules

| Module | Supported behavior | Omitted source behavior |
| --- | --- | --- |
| Statistical Anomaly | Compares current supplied values with supplied history using z-score, percentile, median/MAD and modified z-score, EWMA, trend, and bounded multivariate scoring. | Does not persist/learn a baseline or poll a live host. |
| Static MITRE ATT&CK | Maps emitted rule IDs and Sigma matches using a curated offline mapping and tactic summary. | Does not include the source's full 100+ keyword mapping database or perform external ATT&CK lookups. |
| Built-in Sigma | Evaluates the 32 built-in deterministic rules against bounded normalized event, process, persistence, and socket records. | Does not load arbitrary YAML rule packs or export Splunk/KQL/EQL conversions. |
| Offline Deep Analysis | Correlates review findings, Sigma matches, and curated MITRE techniques across supplied local evidence layers. | No database-backed cross-tier findings, external enrichment, automatic escalation, or response action. |
| Static PE Analysis | Parses bounded PE headers, section entropy/flags, the source-curated suspicious API map, overlay size, and timestamp indicators. Its 0–1 score uses capped contributions: 0.05 per matching import (cap 0.30), 0.15 per high-entropy section (cap 0.30), 0.10 per indicator (cap 0.20), 0.20 per RWX section (cap 0.20), and +0.10 when measured overlay ratio is over 0.25. | Matching import count is bounded by the 4,096-import parser limit; detail rows are deduplicated and capped at 64. No process batch mode, Authenticode query, resource/embedded-PE traversal, version/Rich-header/TLS parsing, or imphash; unmeasured resource/TLS bonuses are omitted. |

The source project's DB-backed cross-tier deep-analysis path, which enriches
confirmed findings with batch PE, threat-intelligence, and ETW results, is not
included; local offline correlation is implemented. Memory acquisition/
inspection, ETW session creation, threat-intelligence HTTP lookups, YARA
execution, and LLM/agent loops remain excluded. The report marks unsupported
modules as excluded or separate-command rather than presenting them as active.

## Offense-panel substitute

The original offense portal performed firewall blocking, hosts-file sinkholing,
tarpit listening, OSINT enrichment, abuse-report/contact workflows, and
one-click strikes. Those actions are not implemented. The representation
exposes only deterministic fictional lab scenarios, a safe response preview,
and a browser-local synthetic event ledger. The simulator makes no network
requests, changes no host state, and writes no Rust JSONL evidence file.

## IWS layer mapping

| IPP layer | Local implementation |
| --- | --- |
| L1 Payload | Operator-selected path, supplied security snapshot, or selected PE file. |
| L2 Metadata | Bounded record counts, relative evidence labels, input hash, and capture time. |
| L3 Control/status | CLI result, per-layer/module status, limits, and partial-scan indicators. |
| L4 Routing/addressing | No external routing; local paths and supplied records only. |
| L5 Integrity | SHA-256 of eligible files and sealed report payloads. |
| L6 Schema/template | IPP v0.3.0 declaration, closed JSON input contracts, and Rust report types. |
| L7 Policy/QoS | Read-only policy and explicit traversal, size, record, and time bounds. |
| L8 Provenance/audit | Report digest, module status, and explicit coverage warnings. |
| L9 Error/fallback | Typed CLI errors; missing sections and partial results are visible. |
| L10 Edge/topology | Zero external edge minima and no internal edges. |

## Data handling and limitations

Reports may contain host OS/architecture, process names, relative paths,
heuristic evidence labels, and hashes. Store them locally with appropriate
access controls. Snapshot inputs can contain command-line text and event
metadata; redact secrets before review. Reports omit raw command lines, raw
event records, and remote IP addresses. The analyzer accepts incomplete
snapshots but does not infer that missing evidence is benign. Files above the
configured directory hash budget remain inventoried but unhashed.

The current implementation is an offline analyzer, not a live endpoint
collector, persistent monitor, containment system, or incident-response
service. It makes no network requests and takes no remediation action.
