# Cyber Security Arsenal Instructions

## 1. Purpose and composition

This arsenal provides bounded local defensive analysis for IWS. It combines the
Rust tools in `cyber_security_tools`, IPP declarations in
`cyber_security_source/cyber_security.ipp.json`, procedures in
`cyber_security_methodologies/cyber_security_methodology.md`, and standalone
representations in `cyber_security_representations`.

The implementation translates deterministic basic and advanced analysis over
operator-supplied local evidence. It does not import the source project's live
monitoring/control plane or its real offense wing.

## 2. Operating procedure

1. For the existing IWS inbox workflow, use only
   `directory:<folder-name>` or `snapshot:<file-name>.json` under
   `runtime/inbox`. These are names, not filesystem paths. The inbox README
   describes this legacy selector contract.
2. From `cyber_security_tools`, run `cargo run -- validate-ipp` to validate the
   bundled IPP v0.3.0 declaration.
3. Run a bounded directory audit with
   `cargo run -- scan "<local-directory>" --json`. UNC/device paths, mapped
   remote drives, and paths crossing existing reparse points are rejected.
4. For the comprehensive deterministic review, prepare a versioned local JSON
   snapshot matching the `comprehensive_local_snapshot_review` IPP input and
   run:

   ```powershell
   cargo run -- review "<snapshot.json>" --json --output "<new-report.json>"
   ```

   `review-snapshot` and `run-once` are aliases for this same one-shot
   comprehensive operation. It is not a continuous monitor or live host
   collector. The review report presents five named basic layers and the
   available deterministic advanced modules; absent evidence is reported as
   partial or not supplied.
5. To statically inspect one operator-selected local PE file, run
   `cargo run -- analyze-pe "<local-file.exe>" --json --output "<new-report.json>"`.
   The file is parsed within size/offset bounds and is never executed.
6. To compare two directory scan reports, run
   `cargo run -- compare "<baseline.json>" "<current.json>" --json`. A missing
   path is called added/removed only when both scans are complete; otherwise
   it is reported as unverifiable.
7. Import the generated JSON in the standalone dashboard. The browser only
   reads files selected by the operator; it has no server/API dependency.
   The offense-like panel is a deterministic fictional lab simulator whose
   event ledger lives only in that browser's localStorage.
8. Treat findings as low-confidence review signals. Preserve reports only in
   approved local storage; use `--output` only where a new file can be created.

## 3. Basic and advanced review layers

The comprehensive review operates on a closed, bounded JSON snapshot:

| Layer/module | Function |
| --- | --- |
| System Baseline | Summarizes supplied system metrics and evidence counts. |
| Process Review | Scores supplied process/path/signature/parent-child and bounded command-text indicators. |
| Network Connections | Scores supplied local socket records, port/scope, repeat, and fan-out indicators without opening connections. |
| Security Posture | Scores supplied Defender, firewall, preference, and hardening values; it never changes settings. |
| Persistence Audit | Scores supplied persistence metadata across the supported source categories; no registry/task enumeration occurs. |
| Statistical Anomaly | Computes z-score, percentile, median/MAD and modified z-score, EWMA, trend, and bounded multivariate results against supplied history. |
| Static MITRE ATT&CK | Applies curated local technique mappings to emitted findings. |
| Built-in Sigma | Evaluates the deterministic built-in rules against supplied normalized records. |
| Offline Deep Analysis | Correlates review findings, Sigma matches, and curated MITRE techniques across supplied local evidence layers. |
| Static PE Analysis | Parses a selected local PE's bounded headers/sections/imports and reports static indicators. |

Review data is never executed. Process command text, normalized event content,
and network addresses are not copied into comprehensive findings. The
comprehensive command does not collect host state; it analyzes only the
operator-supplied snapshot.

## 4. Protocol and execution boundary

- The IPP declaration contains five input-activated channels:
  `local_tree_audit`, `baseline_compare`, `host_snapshot_review`,
  `comprehensive_local_snapshot_review`, and `local_pe_static_review`.
- The Rust process owns schema validation, bounded local file reads, static
  parsing, deterministic scoring, SHA-256 integrity, typed reporting, and
  errors.
- UNC/device namespaces and mapped remote drives are rejected for local file
  inputs. Report outputs use create-new semantics and never overwrite.
- There are no external partners, network connections, host discovery, or
  remote lookups.
- The tools never execute evidence files, commands, or payloads and never
  modify Defender, firewall, registry, persistence, accounts, or processes.
- Continuous monitor processes, live PowerShell/registry/socket collection,
  memory acquisition/inspection, ETW session creation, threat-intel HTTP,
  LLM/agent loops, YARA execution, and Sigma YAML export/conversion are omitted.
- The source project's DB-backed cross-tier deep-analysis path, which adds
  batch PE, threat-intelligence, and ETW enrichment, is excluded; offline
  finding/Sigma/MITRE correlation is implemented.
- The source offense portal's firewall block, hosts-file sinkhole, tarpit,
  OSINT, abuse-report/contact, and real strike actions are omitted. Only the
  browser-local lab simulation is exposed.

## 5. Interpretation and data handling

Directory and snapshot reports can contain relative filenames, selected
process/persistence names, supplied metadata, and hashes. Store them with
appropriate access controls. Missing or incomplete snapshot sections are not
evidence that a control or activity is absent. Static heuristics can produce
false positives; an empty report is not proof that a host is clean and does
not replace approved endpoint protection or incident-response procedures.
