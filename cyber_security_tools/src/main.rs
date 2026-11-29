use iws_cyber_security::baseline::{compare_reports, read_scan_report, BaselineDiffReport};
use iws_cyber_security::ipp::validate_ipp_document;
use iws_cyber_security::pe::{analyze_pe_file, PeAnalysisReport};
use iws_cyber_security::review::{analyze_review_file, ReviewReport};
use iws_cyber_security::scanner::{
    ensure_local_path, read_local_file_limited, scan_directory, ScanConfig, ScanReport,
};
use iws_cyber_security::{terminal_representation, DEFAULT_IPP};
use serde::Serialize;
use std::env;
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process;

fn main() {
    if let Err(error) = run() {
        eprintln!("Error: {error}");
        process::exit(2);
    }
}

fn run() -> Result<(), String> {
    let mut args = env::args_os().skip(1);
    let command = args
        .next()
        .ok_or_else(|| usage().to_string())?
        .to_string_lossy()
        .into_owned();

    match command.as_str() {
        "help" | "--help" | "-h" => {
            println!("{}", usage());
            Ok(())
        }
        "validate-ipp" => {
            let source = match args.next() {
                Some(path) => {
                    let path = PathBuf::from(path);
                    let bytes = read_local_file_limited(&path, 8 * 1024 * 1024)?;
                    String::from_utf8(bytes)
                        .map_err(|error| format!("IPP declaration is not UTF-8: {error}"))?
                }
                None => DEFAULT_IPP.to_string(),
            };
            if args.next().is_some() {
                return Err("validate-ipp accepts at most one declaration path".to_string());
            }
            let summary = validate_ipp_document(&source)?;
            println!(
                "IPP v0.3.0 declaration valid: node={} channels={} internal_edges={}",
                summary.node_id, summary.channels, summary.internal_edges
            );
            Ok(())
        }
        "scan" => {
            validate_bundled_ipp()?;
            let root = PathBuf::from(
                args.next()
                    .ok_or_else(|| "scan requires a local directory path".to_string())?,
            );
            let (config, json, output) = parse_scan_options(args)?;
            let report = scan_directory(&root, config)?;
            emit_scan_report(&report, json, output.as_deref())
        }
        "compare" => {
            validate_bundled_ipp()?;
            let baseline_path = PathBuf::from(
                args.next()
                    .ok_or_else(|| "compare requires a baseline report path".to_string())?,
            );
            let current_path = PathBuf::from(
                args.next()
                    .ok_or_else(|| "compare requires a current report path".to_string())?,
            );
            let (json, output) = parse_output_options(args)?;
            let baseline = read_scan_report(&baseline_path)?;
            let current = read_scan_report(&current_path)?;
            let report = compare_reports(&baseline, &current)?;
            emit_diff_report(&report, json, output.as_deref())
        }
        "review" | "review-snapshot" | "run-once" => {
            validate_bundled_ipp()?;
            let snapshot_path = PathBuf::from(
                args.next()
                    .ok_or_else(|| format!("{command} requires a local JSON snapshot path"))?,
            );
            let (json, output) = parse_output_options(args)?;
            let report = analyze_review_file(&snapshot_path)?;
            emit_review_report(&report, json, output.as_deref())
        }
        "analyze-pe" => {
            validate_bundled_ipp()?;
            let pe_path = PathBuf::from(
                args.next()
                    .ok_or_else(|| "analyze-pe requires a local PE file path".to_string())?,
            );
            let (json, output) = parse_output_options(args)?;
            let report = analyze_pe_file(&pe_path)?;
            emit_pe_report(&report, json, output.as_deref())
        }
        _ => Err(format!("unknown command {command:?}\n{}", usage())),
    }
}

fn validate_bundled_ipp() -> Result<(), String> {
    validate_ipp_document(DEFAULT_IPP)
        .map(|_| ())
        .map_err(|error| format!("bundled IPP declaration is invalid: {error}"))
}

fn parse_scan_options(
    args: impl Iterator<Item = OsString>,
) -> Result<(ScanConfig, bool, Option<PathBuf>), String> {
    let mut config = ScanConfig::default();
    let mut json = false;
    let mut output = None;
    let mut args = args.peekable();
    while let Some(argument) = args.next() {
        match argument.to_string_lossy().as_ref() {
            "--json" => json = true,
            "--max-entries" => {
                config.max_entries = parse_value(args.next(), "--max-entries")?;
            }
            "--max-files" => {
                config.max_files = parse_value(args.next(), "--max-files")?;
            }
            "--max-depth" => {
                config.max_depth = parse_value(args.next(), "--max-depth")?;
            }
            "--max-file-bytes" => {
                config.max_file_bytes = parse_value(args.next(), "--max-file-bytes")?;
            }
            "--max-total-bytes" => {
                config.max_total_bytes = parse_value(args.next(), "--max-total-bytes")?;
            }
            "--max-duration-ms" => {
                config.max_duration_ms = parse_value(args.next(), "--max-duration-ms")?;
            }
            "--output" => {
                output = Some(PathBuf::from(
                    args.next()
                        .ok_or_else(|| "--output requires a path".to_string())?,
                ));
            }
            option => return Err(format!("unknown scan option {option:?}")),
        }
    }
    config.validate()?;
    Ok((config, json, output))
}

fn parse_output_options(
    args: impl Iterator<Item = OsString>,
) -> Result<(bool, Option<PathBuf>), String> {
    let mut json = false;
    let mut output = None;
    let mut args = args.peekable();
    while let Some(argument) = args.next() {
        match argument.to_string_lossy().as_ref() {
            "--json" => json = true,
            "--output" => {
                output = Some(PathBuf::from(
                    args.next()
                        .ok_or_else(|| "--output requires a path".to_string())?,
                ));
            }
            option => return Err(format!("unknown report option {option:?}")),
        }
    }
    Ok((json, output))
}

fn parse_value<T: std::str::FromStr>(value: Option<OsString>, option: &str) -> Result<T, String> {
    value
        .ok_or_else(|| format!("{option} requires a value"))?
        .to_string_lossy()
        .parse::<T>()
        .map_err(|_| format!("{option} requires a valid numeric value"))
}

fn emit_scan_report(report: &ScanReport, json: bool, output: Option<&Path>) -> Result<(), String> {
    if let Some(path) = output {
        write_new_json(path, report)?;
    }
    let rendered = terminal_representation::render_scan(report, json)
        .map_err(|error| format!("cannot render scan report: {error}"))?;
    println!("{rendered}");
    Ok(())
}

fn emit_diff_report(
    report: &BaselineDiffReport,
    json: bool,
    output: Option<&Path>,
) -> Result<(), String> {
    if let Some(path) = output {
        write_new_json(path, report)?;
    }
    let rendered = terminal_representation::render_diff(report, json)
        .map_err(|error| format!("cannot render comparison report: {error}"))?;
    println!("{rendered}");
    Ok(())
}

fn emit_review_report(
    report: &ReviewReport,
    json: bool,
    output: Option<&Path>,
) -> Result<(), String> {
    if let Some(path) = output {
        write_new_json(path, report)?;
    }
    if json {
        let rendered = serde_json::to_string_pretty(report)
            .map_err(|error| format!("cannot render comprehensive review report: {error}"))?;
        println!("{rendered}");
        return Ok(());
    }

    let status = if report.complete {
        "complete"
    } else {
        "partial"
    };
    let mut lines = vec![
        "IWS Cyber Security - Comprehensive Local Review".to_string(),
        format!("Status: {status}"),
        format!("Host: {} ({})", report.host.os, report.host.architecture),
        format!(
            "Review findings: {} | Snapshot SHA-256: {}",
            report.findings.len(),
            report.snapshot_sha256
        ),
        String::from("Basic defense layers:"),
    ];
    for layer in &report.basic_layers {
        let score = layer
            .score
            .map(|value| {
                format!(
                    " | score {value:.1}/100 {}",
                    layer.grade.as_deref().unwrap_or("")
                )
            })
            .unwrap_or_default();
        lines.push(format!(
            "- {} [{}]: {} record(s), {} finding(s){}",
            layer.name, layer.status, layer.records_seen, layer.findings, score
        ));
        lines.push(format!("  {}", layer.summary));
    }
    lines.push(String::from("Advanced deterministic modules:"));
    for module in &report.advanced_modules {
        lines.push(format!(
            "- {} [{}]: {} record(s), {} result(s)",
            module.name, module.status, module.records_reviewed, module.findings
        ));
    }
    lines.push(format!(
        "Statistical metrics: {} | MITRE techniques: {} | Sigma matches: {}",
        report.metrics.len(),
        report.mitre.unique_techniques,
        report.sigma.match_count
    ));
    for finding in report.findings.iter().take(100) {
        lines.push(format!(
            "- [{}] {} ({})",
            finding.severity.to_ascii_uppercase(),
            finding.title,
            finding.rule_id
        ));
        if !finding.evidence.is_empty() {
            lines.push(format!("  Evidence: {}", finding.evidence.join(", ")));
        }
    }
    if report.findings.len() > 100 {
        lines.push(format!(
            "Additional findings omitted from terminal text: {}",
            report.findings.len() - 100
        ));
    }
    for warning in &report.inventory.collection_warnings {
        lines.push(format!("Coverage warning: {warning}"));
    }
    lines.push(format!("Report SHA-256: {}", report.digest_sha256));
    lines.push(
        "Offline review only: supplied commands were inspected as text, never executed; no network or remediation action was performed."
            .to_string(),
    );
    println!("{}", lines.join("\n"));
    Ok(())
}

fn emit_pe_report(
    report: &PeAnalysisReport,
    json: bool,
    output: Option<&Path>,
) -> Result<(), String> {
    if let Some(path) = output {
        write_new_json(path, report)?;
    }
    if json {
        let rendered = serde_json::to_string_pretty(report)
            .map_err(|error| format!("cannot render PE analysis report: {error}"))?;
        println!("{rendered}");
        return Ok(());
    }

    let risk_level = if report.risk_score >= 0.7 {
        "CRITICAL"
    } else if report.risk_score >= 0.4 {
        "HIGH"
    } else if report.risk_score >= 0.2 {
        "MEDIUM"
    } else {
        "LOW"
    };
    let mut lines = vec![
        "IWS Cyber Security - Static PE Analysis".to_string(),
        format!(
            "File: {} | Size: {} bytes",
            report.file_name, report.file_size_bytes
        ),
        format!(
            "Format: {} {} | Sections: {}",
            report.pe_format, report.machine, report.section_count
        ),
        format!(
            "Risk: {risk_level} ({:.2}) | Max entropy: {:.2} | RWX sections: {}",
            report.risk_score, report.max_entropy, report.rwx_sections
        ),
        format!(
            "Imports: {} | Suspicious imports: {} | Overlay: {} bytes",
            report.import_count, report.suspicious_import_count, report.overlay_bytes
        ),
        format!("File SHA-256: {}", report.sha256),
    ];
    for indicator in &report.indicators {
        lines.push(format!(
            "- [{}] {} ({})",
            indicator.severity.to_ascii_uppercase(),
            indicator.title,
            indicator.id
        ));
        lines.push(format!("  {}", indicator.rationale));
    }
    for import in &report.suspicious_imports {
        lines.push(format!(
            "- Import review: {}!{} ({})",
            import.library, import.function, import.mitre_technique
        ));
    }
    lines.push(format!("Report SHA-256: {}", report.digest_sha256));
    lines.push("Static analysis only: the selected file was not executed.".to_string());
    println!("{}", lines.join("\n"));
    Ok(())
}

fn write_new_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let path = ensure_local_path(path)?;
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|error| format!("cannot serialize report: {error}"))?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|error| format!("cannot create new report {}: {error}", path.display()))?;
    file.write_all(&bytes)
        .map_err(|error| format!("cannot write report {}: {error}", path.display()))?;
    file.write_all(b"\n")
        .map_err(|error| format!("cannot finish report {}: {error}", path.display()))?;
    file.sync_all()
        .map_err(|error| format!("cannot flush report {}: {error}", path.display()))?;
    Ok(())
}

fn usage() -> &'static str {
    "IWS Cyber Security local-only defensive audit\n\
Usage:\n\
  iws-cyber-security validate-ipp [declaration.json]\n\
  iws-cyber-security scan <local-directory> [--json] [--output <new-report.json>]\n\
      [--max-entries N] [--max-files N] [--max-depth N]\n\
      [--max-file-bytes N] [--max-total-bytes N] [--max-duration-ms N]\n\
  iws-cyber-security compare <baseline.json> <current.json> [--json]\n\
      [--output <new-diff.json>]\n\
  iws-cyber-security review <local-review-snapshot.json> [--json]\n\
      [--output <new-report.json>]\n\
  iws-cyber-security review-snapshot <local-review-snapshot.json> [--json]\n\
      [--output <new-report.json>]\n\
  iws-cyber-security run-once <local-review-snapshot.json> [--json]\n\
      [--output <new-report.json>]\n\
  iws-cyber-security analyze-pe <local-pe-file> [--json]\n\
      [--output <new-report.json>]\n\
\n\
All commands are read-only and local-only; supplied commands and PE files are never executed."
}
