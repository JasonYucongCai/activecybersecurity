use crate::scanner::{is_safe_evidence_name, now_unix_ms, read_local_file_limited, sha256_hex};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const MAX_SNAPSHOT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_PROCESSES: usize = 10_000;
const MAX_PERSISTENCE_ENTRIES: usize = 10_000;
const MAX_FIREWALL_PROFILES: usize = 32;
const REPORT_SCHEMA_VERSION: &str = "1.0";
const TOOL_NAME: &str = "iws-cyber-security";

pub fn is_safe_snapshot_filename(filename: &str) -> bool {
    filename
        .strip_suffix(".json")
        .is_some_and(is_safe_evidence_name)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostSnapshot {
    schema_version: String,
    captured_at_unix_ms: u64,
    host: HostMetadata,
    processes: Vec<ProcessRecord>,
    security_controls: SecurityControls,
    persistence_entries: Vec<PersistenceEntry>,
    #[serde(default)]
    event_summary: Option<EventSummary>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostMetadata {
    os: String,
    architecture: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProcessRecord {
    name: String,
    #[serde(default)]
    image_path: Option<String>,
    #[serde(default)]
    signature_status: Option<SignatureStatus>,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SignatureStatus {
    Valid,
    Invalid,
    Unknown,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecurityControls {
    #[serde(default)]
    defender_realtime_enabled: Option<bool>,
    #[serde(default)]
    tamper_protection_enabled: Option<bool>,
    firewall_profiles: Vec<FirewallProfile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FirewallProfile {
    name: String,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    default_inbound_action: Option<FirewallAction>,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum FirewallAction {
    Allow,
    Block,
    NotConfigured,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistenceEntry {
    name: String,
    source: PersistenceSource,
    target_path: String,
    #[serde(default)]
    enabled: Option<bool>,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PersistenceSource {
    RunKey,
    StartupFolder,
    ScheduledTask,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EventSummary {
    window_hours: u32,
    failed_logons: u64,
    new_local_accounts: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SnapshotAnalysisReport {
    pub schema_version: String,
    pub tool: String,
    pub captured_at_unix_ms: u64,
    pub scope: String,
    pub snapshot_captured_at_unix_ms: u64,
    pub snapshot_sha256: String,
    pub host: SnapshotHostSummary,
    pub inventory: SnapshotInventory,
    pub findings: Vec<SnapshotFinding>,
    pub complete: bool,
    pub review_required: bool,
    pub digest_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SnapshotHostSummary {
    pub os: String,
    pub architecture: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SnapshotInventory {
    pub process_records: usize,
    pub persistence_entries: usize,
    pub firewall_profiles: usize,
    pub event_summary_included: bool,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SnapshotFinding {
    pub rule_id: String,
    pub severity: String,
    pub confidence: String,
    pub title: String,
    pub rationale: String,
    pub evidence: Vec<String>,
}

impl SnapshotAnalysisReport {
    pub fn is_digest_valid(&self) -> Result<bool, serde_json::Error> {
        Ok(self.digest_sha256 == sha256_hex(&self.digest_payload()?))
    }

    fn seal(&mut self) -> Result<(), serde_json::Error> {
        self.digest_sha256 = sha256_hex(&self.digest_payload()?);
        Ok(())
    }

    fn digest_payload(&self) -> Result<Vec<u8>, serde_json::Error> {
        #[derive(Serialize)]
        struct Payload<'a> {
            schema_version: &'a str,
            tool: &'a str,
            captured_at_unix_ms: u64,
            scope: &'a str,
            snapshot_captured_at_unix_ms: u64,
            snapshot_sha256: &'a str,
            host: &'a SnapshotHostSummary,
            inventory: &'a SnapshotInventory,
            findings: &'a [SnapshotFinding],
            complete: bool,
            review_required: bool,
        }

        serde_json::to_vec(&Payload {
            schema_version: &self.schema_version,
            tool: &self.tool,
            captured_at_unix_ms: self.captured_at_unix_ms,
            scope: &self.scope,
            snapshot_captured_at_unix_ms: self.snapshot_captured_at_unix_ms,
            snapshot_sha256: &self.snapshot_sha256,
            host: &self.host,
            inventory: &self.inventory,
            findings: &self.findings,
            complete: self.complete,
            review_required: self.review_required,
        })
    }
}

pub fn analyze_snapshot_file(path: &Path) -> Result<SnapshotAnalysisReport, String> {
    let bytes = read_local_file_limited(path, MAX_SNAPSHOT_BYTES)?;
    analyze_snapshot_json(&bytes)
}

pub fn analyze_snapshot_json(source: &[u8]) -> Result<SnapshotAnalysisReport, String> {
    if source.len() as u64 > MAX_SNAPSHOT_BYTES {
        return Err(format!(
            "snapshot exceeds the {MAX_SNAPSHOT_BYTES}-byte size limit"
        ));
    }
    let snapshot: HostSnapshot = serde_json::from_slice(source)
        .map_err(|error| format!("host snapshot is invalid: {error}"))?;
    validate_snapshot(&snapshot)?;

    let mut findings = Vec::new();
    analyze_processes(&snapshot.processes, &mut findings);
    analyze_security_controls(&snapshot.security_controls, &mut findings);
    analyze_persistence(&snapshot.persistence_entries, &mut findings);
    if let Some(events) = &snapshot.event_summary {
        analyze_events(events, &mut findings);
    }
    findings.sort_by(|left, right| {
        left.rule_id
            .cmp(&right.rule_id)
            .then_with(|| left.evidence.cmp(&right.evidence))
    });

    let mut warnings = Vec::new();
    if snapshot
        .security_controls
        .defender_realtime_enabled
        .is_none()
    {
        warnings.push("defender_realtime_status_not_reported".to_string());
    }
    if snapshot
        .security_controls
        .tamper_protection_enabled
        .is_none()
    {
        warnings.push("tamper_protection_status_not_reported".to_string());
    }
    if snapshot.security_controls.firewall_profiles.is_empty() {
        warnings.push("firewall_profiles_not_reported".to_string());
    }
    if snapshot.processes.is_empty() {
        warnings.push("process_inventory_empty".to_string());
    }
    if snapshot.event_summary.is_none() {
        warnings.push("event_summary_not_reported".to_string());
    }
    let complete = warnings.is_empty();
    let mut report = SnapshotAnalysisReport {
        schema_version: REPORT_SCHEMA_VERSION.to_string(),
        tool: TOOL_NAME.to_string(),
        captured_at_unix_ms: now_unix_ms()?,
        scope: "operator_supplied_local_host_snapshot".to_string(),
        snapshot_captured_at_unix_ms: snapshot.captured_at_unix_ms,
        snapshot_sha256: sha256_hex(source),
        host: SnapshotHostSummary {
            os: safe_text(&snapshot.host.os, 128),
            architecture: safe_text(&snapshot.host.architecture, 64),
        },
        inventory: SnapshotInventory {
            process_records: snapshot.processes.len(),
            persistence_entries: snapshot.persistence_entries.len(),
            firewall_profiles: snapshot.security_controls.firewall_profiles.len(),
            event_summary_included: snapshot.event_summary.is_some(),
            warnings,
        },
        review_required: !findings.is_empty() || !complete,
        findings,
        complete,
        digest_sha256: String::new(),
    };
    report
        .seal()
        .map_err(|error| format!("cannot seal snapshot analysis report: {error}"))?;
    Ok(report)
}

fn validate_snapshot(snapshot: &HostSnapshot) -> Result<(), String> {
    if snapshot.schema_version != "1.0" {
        return Err("unsupported host snapshot schema_version".to_string());
    }
    if !valid_text(&snapshot.host.os, 128) || !valid_text(&snapshot.host.architecture, 64) {
        return Err("host OS and architecture must be non-empty, bounded text".to_string());
    }
    if snapshot.processes.len() > MAX_PROCESSES {
        return Err(format!(
            "snapshot exceeds the {MAX_PROCESSES}-process limit"
        ));
    }
    if snapshot.persistence_entries.len() > MAX_PERSISTENCE_ENTRIES {
        return Err(format!(
            "snapshot exceeds the {MAX_PERSISTENCE_ENTRIES}-entry persistence limit"
        ));
    }
    if snapshot.security_controls.firewall_profiles.len() > MAX_FIREWALL_PROFILES {
        return Err(format!(
            "snapshot exceeds the {MAX_FIREWALL_PROFILES}-profile firewall limit"
        ));
    }
    for process in &snapshot.processes {
        if !valid_text(&process.name, 260)
            || process
                .image_path
                .as_deref()
                .is_some_and(|path| !valid_text(path, 1024))
        {
            return Err("process names and image paths must be bounded text".to_string());
        }
    }
    for profile in &snapshot.security_controls.firewall_profiles {
        if !valid_text(&profile.name, 128) {
            return Err("firewall profile names must be bounded text".to_string());
        }
    }
    for entry in &snapshot.persistence_entries {
        if !valid_text(&entry.name, 260) || !valid_text(&entry.target_path, 1024) {
            return Err("persistence names and target paths must be bounded text".to_string());
        }
    }
    if snapshot
        .event_summary
        .as_ref()
        .is_some_and(|events| events.window_hours == 0 || events.window_hours > 168)
    {
        return Err("event_summary.window_hours must be between 1 and 168".to_string());
    }
    Ok(())
}

fn analyze_processes(processes: &[ProcessRecord], findings: &mut Vec<SnapshotFinding>) {
    const SYSTEM_PROCESSES: &[&str] = &[
        "svchost.exe",
        "lsass.exe",
        "csrss.exe",
        "winlogon.exe",
        "services.exe",
        "smss.exe",
        "wininit.exe",
    ];

    for process in processes {
        let name = process.name.to_ascii_lowercase();
        if let Some(path) = &process.image_path {
            let normalized = path.replace('\\', "/").to_ascii_lowercase();
            if has_writable_path_component(&normalized) {
                findings.push(finding(
                    "process_writable_location",
                    "review",
                    "Process image is in a commonly writable location",
                    "Review provenance and context; location alone is not evidence of malicious activity.",
                    vec![format!("process:{}", safe_text(&process.name, 128))],
                ));
            }
            if SYSTEM_PROCESSES.contains(&name.as_str())
                && !normalized.contains("/windows/system32/")
                && !normalized.contains("/windows/syswow64/")
            {
                findings.push(finding(
                    "system_process_path_mismatch",
                    "review",
                    "System-named process image is outside a standard Windows system directory",
                    "Verify the image path and signer with trusted local tools; this heuristic can produce false positives.",
                    vec![format!("process:{}", safe_text(&process.name, 128))],
                ));
            }
        }
        if matches!(process.signature_status, Some(SignatureStatus::Invalid)) {
            findings.push(finding(
                "process_signature_invalid",
                "review",
                "Process image has an invalid signature status in the supplied snapshot",
                "Confirm the signature result and file provenance; signature status alone is not a malware verdict.",
                vec![format!("process:{}", safe_text(&process.name, 128))],
            ));
        }
    }
}

fn analyze_security_controls(controls: &SecurityControls, findings: &mut Vec<SnapshotFinding>) {
    if controls.defender_realtime_enabled == Some(false) {
        findings.push(finding(
            "defender_realtime_disabled",
            "attention",
            "Real-time protection is reported as disabled",
            "Verify the local security-control state with an authorized administrator.",
            vec!["control:defender_realtime".to_string()],
        ));
    }
    if controls.tamper_protection_enabled == Some(false) {
        findings.push(finding(
            "defender_tamper_protection_disabled",
            "review",
            "Tamper protection is reported as disabled",
            "Verify the local security-control state with an authorized administrator.",
            vec!["control:defender_tamper_protection".to_string()],
        ));
    }
    for profile in &controls.firewall_profiles {
        let name = safe_text(&profile.name, 128);
        if profile.enabled == Some(false) {
            findings.push(finding(
                "firewall_profile_disabled",
                "attention",
                "A firewall profile is reported as disabled",
                "Confirm whether the profile is intentionally disabled.",
                vec![format!("firewall_profile:{name}")],
            ));
        }
        if matches!(profile.default_inbound_action, Some(FirewallAction::Allow)) {
            findings.push(finding(
                "firewall_inbound_default_allow",
                "review",
                "A firewall profile is reported to allow inbound traffic by default",
                "Review the profile policy with an authorized administrator.",
                vec![format!("firewall_profile:{name}")],
            ));
        }
    }
}

fn analyze_persistence(entries: &[PersistenceEntry], findings: &mut Vec<SnapshotFinding>) {
    for entry in entries {
        if entry.enabled == Some(false) {
            continue;
        }
        let path = entry.target_path.replace('\\', "/").to_ascii_lowercase();
        if has_writable_path_component(&path) {
            findings.push(finding(
                "persistence_writable_target",
                "review",
                "A persistence entry targets a commonly writable location",
                "Confirm the entry is expected and authorized; its presence is not by itself malicious.",
                vec![
                    format!("source:{}", persistence_source_label(entry.source)),
                    format!("entry:{}", safe_text(&entry.name, 128)),
                ],
            ));
        }
    }
}

fn analyze_events(events: &EventSummary, findings: &mut Vec<SnapshotFinding>) {
    if events.failed_logons > 25 {
        findings.push(finding(
            "elevated_failed_logons",
            "review",
            "The supplied event summary reports a high failed-logon count",
            "Review the local event summary and authentication context; this is not attribution.",
            vec![format!(
                "failed_logons:{} in {}h",
                events.failed_logons, events.window_hours
            )],
        ));
    }
    if events.new_local_accounts > 0 {
        findings.push(finding(
            "new_local_accounts",
            "review",
            "The supplied event summary reports newly created local accounts",
            "Confirm that account creation was authorized.",
            vec![format!("new_local_accounts:{}", events.new_local_accounts)],
        ));
    }
}

fn finding(
    rule_id: &str,
    severity: &str,
    title: &str,
    rationale: &str,
    evidence: Vec<String>,
) -> SnapshotFinding {
    SnapshotFinding {
        rule_id: rule_id.to_string(),
        severity: severity.to_string(),
        confidence: "low".to_string(),
        title: title.to_string(),
        rationale: rationale.to_string(),
        evidence,
    }
}

fn persistence_source_label(source: PersistenceSource) -> &'static str {
    match source {
        PersistenceSource::RunKey => "run_key",
        PersistenceSource::StartupFolder => "startup_folder",
        PersistenceSource::ScheduledTask => "scheduled_task",
    }
}

fn has_writable_path_component(path: &str) -> bool {
    path.split('/').any(|component| {
        matches!(
            component,
            "downloads" | "temp" | "tmp" | "appdata" | "desktop" | "public"
        )
    })
}

fn valid_text(value: &str, max_len: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max_len && !value.chars().any(char::is_control)
}

fn safe_text(value: &str, max_len: usize) -> String {
    value
        .chars()
        .filter(|character| !character.is_control())
        .take(max_len)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_snapshot() -> serde_json::Value {
        json!({
            "schema_version": "1.0",
            "captured_at_unix_ms": 1000,
            "host": { "os": "Windows 11", "architecture": "x86_64" },
            "processes": [
                { "name": "sample.exe", "image_path": "C:\\Users\\Public\\Downloads\\sample.exe", "signature_status": "invalid" },
                { "name": "svchost.exe", "image_path": "C:\\Users\\Public\\svchost.exe" }
            ],
            "security_controls": {
                "defender_realtime_enabled": false,
                "tamper_protection_enabled": false,
                "firewall_profiles": [
                    { "name": "Public", "enabled": false, "default_inbound_action": "allow" }
                ]
            },
            "persistence_entries": [
                { "name": "Example Startup", "source": "startup_folder", "target_path": "C:\\Users\\Public\\AppData\\startup.exe", "enabled": true }
            ],
            "event_summary": {
                "window_hours": 24,
                "failed_logons": 30,
                "new_local_accounts": 1
            }
        })
    }

    #[test]
    fn analyzes_local_snapshot_without_command_or_network_data() {
        let source = serde_json::to_vec(&sample_snapshot()).unwrap();
        let report = analyze_snapshot_json(&source).expect("snapshot should be analyzed");
        let rule_ids: Vec<&str> = report
            .findings
            .iter()
            .map(|finding| finding.rule_id.as_str())
            .collect();
        assert!(rule_ids.contains(&"process_writable_location"));
        assert!(rule_ids.contains(&"system_process_path_mismatch"));
        assert!(rule_ids.contains(&"defender_realtime_disabled"));
        assert!(rule_ids.contains(&"firewall_profile_disabled"));
        assert!(rule_ids.contains(&"persistence_writable_target"));
        assert!(rule_ids.contains(&"elevated_failed_logons"));
        assert!(report.review_required);
        assert!(report.is_digest_valid().unwrap());
    }

    #[test]
    fn documented_snapshot_example_matches_the_closed_contract() {
        let report = analyze_snapshot_json(include_bytes!(
            "../../cyber_security_source/cyber_security_snapshot.example.json"
        ))
        .expect("documented example should satisfy the snapshot contract");
        assert!(report.complete);
        assert!(report.findings.is_empty());
        assert!(report.is_digest_valid().unwrap());
    }

    #[test]
    fn rejects_command_lines_and_network_fields() {
        let mut snapshot = sample_snapshot();
        snapshot["processes"][0]["command_line"] = json!("never accepted");
        snapshot["network_connections"] = json!([]);
        let source = serde_json::to_vec(&snapshot).unwrap();
        let error = analyze_snapshot_json(&source)
            .expect_err("unknown active-data fields must be rejected");
        assert!(error.contains("unknown field"));
    }

    #[test]
    fn rejects_out_of_range_snapshot_sections() {
        let mut snapshot = sample_snapshot();
        snapshot["event_summary"]["window_hours"] = json!(0);
        let source = serde_json::to_vec(&snapshot).unwrap();
        let error =
            analyze_snapshot_json(&source).expect_err("invalid event windows must be rejected");
        assert!(error.contains("window_hours"));
    }
}
