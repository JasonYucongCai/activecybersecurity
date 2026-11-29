use crate::baseline::BaselineDiffReport;
use crate::scanner::ScanReport;
use crate::snapshot::SnapshotAnalysisReport;

pub fn render_scan(report: &ScanReport, json: bool) -> Result<String, serde_json::Error> {
    if json {
        return serde_json::to_string_pretty(report);
    }

    let status = if report.complete {
        "complete"
    } else {
        "partial"
    };
    let mut lines = vec![
        "IWS Cyber Security - Local Audit".to_string(),
        format!("Status: {status}"),
        format!(
            "Files: {} | SHA-256: {} | Review signals: {}",
            report.inventory.files_seen,
            report.inventory.files_hashed,
            report.findings.len()
        ),
        format!(
            "Directories: {} | Links skipped: {} | Warnings: {}",
            report.inventory.directories_seen,
            report.inventory.links_skipped,
            report.inventory.warnings.len()
        ),
        format!("Report SHA-256: {}", report.digest_sha256),
    ];

    if report.findings.is_empty() {
        lines.push("No heuristic review signals were found.".to_string());
        lines.push("This result is not proof that the directory is clean.".to_string());
    } else {
        lines.push("Review signals (not malware verdicts):".to_string());
        for finding in &report.findings {
            lines.push(format!(
                "- [{}] {}: {} ({})",
                finding.severity.to_ascii_uppercase(),
                finding.title,
                finding.relative_path,
                finding.rule_id
            ));
            lines.push(format!("  {}", finding.rationale));
        }
    }
    if !report.complete {
        lines.push(
            "The inventory is incomplete or contains unhashed files; interpret absences cautiously."
                .to_string(),
        );
    }
    lines.push("Read-only: no execution, network access, or remediation.".to_string());
    Ok(lines.join("\n"))
}

pub fn render_diff(report: &BaselineDiffReport, json: bool) -> Result<String, serde_json::Error> {
    if json {
        return serde_json::to_string_pretty(report);
    }
    let status = if report.complete {
        "complete"
    } else {
        "incomplete"
    };
    let mut lines = vec![
        "IWS Cyber Security - Baseline Comparison".to_string(),
        format!("Status: {status}"),
        format!(
            "Added: {} | Removed: {} | Changed: {} | Unverifiable: {} | Unchanged: {}",
            report.added.len(),
            report.removed.len(),
            report.changed.len(),
            report.unverifiable.len(),
            report.unchanged_count
        ),
        format!("Report SHA-256: {}", report.digest_sha256),
    ];
    for (label, paths) in [
        ("Added", &report.added),
        ("Removed", &report.removed),
        ("Changed", &report.changed),
        ("Unverifiable", &report.unverifiable),
    ] {
        for path in paths {
            lines.push(format!("- {label}: {path}"));
        }
    }
    for note in &report.notes {
        lines.push(format!("Note: {note}"));
    }
    Ok(lines.join("\n"))
}

pub fn render_snapshot(
    report: &SnapshotAnalysisReport,
    json: bool,
) -> Result<String, serde_json::Error> {
    if json {
        return serde_json::to_string_pretty(report);
    }

    let status = if report.complete {
        "complete"
    } else {
        "partial"
    };
    let mut lines = vec![
        "IWS Cyber Security - Local Host Snapshot Review".to_string(),
        format!("Status: {status}"),
        format!("Host: {} ({})", report.host.os, report.host.architecture),
        format!(
            "Process records: {} | Persistence entries: {} | Firewall profiles: {}",
            report.inventory.process_records,
            report.inventory.persistence_entries,
            report.inventory.firewall_profiles
        ),
        format!("Review signals: {}", report.findings.len()),
        format!("Snapshot SHA-256: {}", report.snapshot_sha256),
        format!("Report SHA-256: {}", report.digest_sha256),
    ];

    if report.findings.is_empty() {
        lines.push("No heuristic review signals were found.".to_string());
        lines.push("This result is not proof that the host is clean.".to_string());
    } else {
        lines.push("Review signals (not malware verdicts):".to_string());
        for finding in &report.findings {
            lines.push(format!(
                "- [{}] {} ({})",
                finding.severity.to_ascii_uppercase(),
                finding.title,
                finding.rule_id
            ));
            lines.push(format!("  {}", finding.rationale));
            if !finding.evidence.is_empty() {
                lines.push(format!("  Evidence: {}", finding.evidence.join(", ")));
            }
        }
    }
    for warning in &report.inventory.warnings {
        lines.push(format!("Collection warning: {warning}"));
    }
    lines.push(
        "Snapshot data is treated as untrusted; no commands or network actions were run."
            .to_string(),
    );
    Ok(lines.join("\n"))
}
