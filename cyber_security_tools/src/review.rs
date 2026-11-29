use crate::scanner::{now_unix_ms, read_local_file_limited, sha256_hex};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;

const MAX_REVIEW_BYTES: usize = 16 * 1024 * 1024;
const MAX_MULTIVARIATE_METRICS: usize = 16;
const MAX_PROCESSES: usize = 10_000;
const MAX_CONNECTIONS: usize = 50_000;
const MAX_PERSISTENCE_ENTRIES: usize = 10_000;
const MAX_EVENTS: usize = 10_000;
const MAX_FINDINGS: usize = 5_000;
const MAX_SIGMA_MATCHES: usize = 2_000;
const MAX_METRIC_SERIES: usize = 64;
const MAX_METRIC_SAMPLES: usize = 200;
const MAX_METRIC_ABS: f64 = 1.0e12;
const POSTURE_EXPECTED_FIELDS: usize = 38;
const REPORT_SCHEMA_VERSION: &str = "1.0";
const TOOL_NAME: &str = "iws-cyber-security";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewSnapshot {
    schema_version: String,
    captured_at_unix_ms: u64,
    host: HostMetadata,
    #[serde(default)]
    system_baseline: Option<SystemBaseline>,
    #[serde(default)]
    processes: Option<Vec<ProcessRecord>>,
    #[serde(default)]
    network_connections: Option<Vec<ConnectionRecord>>,
    #[serde(default)]
    security_controls: Option<SecurityControls>,
    #[serde(default)]
    persistence_entries: Option<Vec<PersistenceEntry>>,
    #[serde(default)]
    event_summary: Option<EventSummary>,
    #[serde(default)]
    event_records: Option<Vec<EventRecord>>,
    #[serde(default)]
    metric_history: Option<BTreeMap<String, Vec<f64>>>,
    #[serde(default)]
    collection_warnings: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostMetadata {
    os: String,
    architecture: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SystemBaseline {
    #[serde(default)]
    logical_cpu_cores: Option<u32>,
    #[serde(default)]
    physical_cpu_cores: Option<u32>,
    #[serde(default)]
    cpu_mhz: Option<f64>,
    #[serde(default)]
    uptime_hours: Option<f64>,
    #[serde(default)]
    ram_total_bytes: Option<u64>,
    #[serde(default)]
    ram_available_bytes: Option<u64>,
    #[serde(default)]
    ram_used_percent: Option<f64>,
    #[serde(default)]
    swap_used_percent: Option<f64>,
    #[serde(default)]
    process_count: Option<u32>,
    #[serde(default)]
    thread_count: Option<u32>,
    #[serde(default)]
    disk_count: Option<u32>,
    #[serde(default)]
    disk_total_bytes: Option<u64>,
    #[serde(default)]
    disk_free_bytes: Option<u64>,
    #[serde(default)]
    network_interface_count: Option<u32>,
    #[serde(default)]
    network_interfaces_up: Option<u32>,
    #[serde(default)]
    network_bytes_sent: Option<u64>,
    #[serde(default)]
    network_bytes_received: Option<u64>,
    #[serde(default)]
    network_errors: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProcessRecord {
    name: String,
    #[serde(default)]
    image_path: Option<String>,
    #[serde(default)]
    parent_name: Option<String>,
    #[serde(default)]
    command_line: Option<String>,
    #[serde(default)]
    signature_status: Option<SignatureStatus>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum SignatureStatus {
    Valid,
    Invalid,
    Unknown,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConnectionRecord {
    status: String,
    #[serde(default)]
    local_port: Option<u16>,
    #[serde(default)]
    remote_ip: Option<String>,
    #[serde(default)]
    remote_port: Option<u16>,
    #[serde(default)]
    process_name: Option<String>,
    #[serde(default)]
    image_path: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecurityControls {
    #[serde(default)]
    defender_realtime_enabled: Option<bool>,
    #[serde(default)]
    tamper_protection_enabled: Option<bool>,
    #[serde(default)]
    defender: Option<DefenderStatus>,
    #[serde(default)]
    prefs: Option<DefenderPreferences>,
    #[serde(default)]
    firewall_profiles: Option<Vec<FirewallProfile>>,
    #[serde(default)]
    hardening: Option<HardeningSettings>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DefenderStatus {
    #[serde(default)]
    antivirus_enabled: Option<bool>,
    #[serde(default)]
    realtime_protection_enabled: Option<bool>,
    #[serde(default)]
    behavior_monitor_enabled: Option<bool>,
    #[serde(default)]
    ioav_protection_enabled: Option<bool>,
    #[serde(default)]
    network_inspection_enabled: Option<bool>,
    #[serde(default)]
    tamper_protection_enabled: Option<bool>,
    #[serde(default)]
    signature_age_days: Option<u32>,
    #[serde(default)]
    quick_scan_age_days: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DefenderPreferences {
    #[serde(default)]
    maps_enabled: Option<bool>,
    #[serde(default)]
    pua_protection_enabled: Option<bool>,
    #[serde(default)]
    asr_block_rules: Option<u32>,
    #[serde(default)]
    controlled_folder_access_enabled: Option<bool>,
    #[serde(default)]
    network_protection_enabled: Option<bool>,
    #[serde(default)]
    exclusion_path_count: Option<u32>,
    #[serde(default)]
    exclusion_extension_count: Option<u32>,
    #[serde(default)]
    exclusion_process_count: Option<u32>,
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
struct HardeningSettings {
    #[serde(default)]
    lsa_protection_enabled: Option<bool>,
    #[serde(default)]
    credential_guard_enabled: Option<bool>,
    #[serde(default)]
    wdigest_credentials_enabled: Option<bool>,
    #[serde(default)]
    lm_compatibility_level: Option<u8>,
    #[serde(default)]
    smb1_enabled: Option<bool>,
    #[serde(default)]
    script_block_logging_enabled: Option<bool>,
    #[serde(default)]
    module_logging_enabled: Option<bool>,
    #[serde(default)]
    powershell_transcription_enabled: Option<bool>,
    #[serde(default)]
    uac_enabled: Option<bool>,
    #[serde(default)]
    admin_consent_prompt_enabled: Option<bool>,
    #[serde(default)]
    autorun_enabled: Option<bool>,
    #[serde(default)]
    smartscreen_enabled: Option<bool>,
    #[serde(default)]
    rdp_enabled: Option<bool>,
    #[serde(default)]
    winrm_unencrypted_allowed: Option<bool>,
    #[serde(default)]
    secure_boot_enabled: Option<bool>,
    #[serde(default)]
    tpm_present: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistenceEntry {
    name: String,
    source: PersistenceSource,
    target_path: String,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PersistenceSource {
    RunKey,
    StartupFolder,
    ScheduledTask,
    Service,
    Winlogon,
    IfeoDebugger,
    AppinitDll,
    LsaPackage,
    WmiSubscription,
    BitsJob,
    ComHijack,
    PowershellProfile,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EventSummary {
    window_hours: u32,
    failed_logons: u64,
    new_local_accounts: u64,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EventRecord {
    category: String,
    #[serde(default)]
    event_id: Option<u32>,
    #[serde(default)]
    image: Option<String>,
    #[serde(default)]
    parent_image: Option<String>,
    #[serde(default)]
    command_line: Option<String>,
    #[serde(default)]
    target_image: Option<String>,
    #[serde(default)]
    granted_access: Option<String>,
    #[serde(default)]
    destination_port: Option<u16>,
    #[serde(default)]
    target_object: Option<String>,
    #[serde(default)]
    details: Option<String>,
    #[serde(default)]
    event_namespace: Option<String>,
    #[serde(default)]
    destination: Option<String>,
    #[serde(default)]
    image_loaded: Option<String>,
    #[serde(default)]
    signature_status: Option<SignatureStatus>,
    #[serde(default)]
    target_filename: Option<String>,
    #[serde(default)]
    image_path: Option<String>,
    #[serde(default)]
    ticket_encryption_type: Option<String>,
    #[serde(default)]
    ticket_options: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ReviewFinding {
    pub layer: String,
    pub rule_id: String,
    pub severity: String,
    pub confidence: String,
    pub title: String,
    pub rationale: String,
    pub evidence: Vec<String>,
    pub risk_score: Option<f64>,
    pub mitre_techniques: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct BasicLayerReport {
    pub id: String,
    pub name: String,
    pub status: String,
    pub records_seen: usize,
    pub findings: usize,
    pub score: Option<f64>,
    pub grade: Option<String>,
    pub summary: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct AdvancedModuleReport {
    pub id: String,
    pub name: String,
    pub status: String,
    pub records_reviewed: usize,
    pub findings: usize,
    pub summary: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct MetricResult {
    pub metric: String,
    pub value: f64,
    pub sample_count: usize,
    pub mean: f64,
    pub standard_deviation: f64,
    pub z_score: Option<f64>,
    pub z_score_infinite: bool,
    pub percentile_rank: f64,
    pub median: f64,
    pub mad: f64,
    pub modified_z_score: Option<f64>,
    pub modified_z_infinite: bool,
    pub ewma: f64,
    pub trend: f64,
    pub anomalous: bool,
    pub robust_anomalous: bool,
    pub anomaly_score: f64,
    pub explanation: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct MultivariateMetricResult {
    pub metrics: Vec<String>,
    pub sample_count: usize,
    pub mahalanobis_distance: f64,
    pub regularized: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct CorrelatedTechnique {
    pub technique_id: String,
    pub technique_name: String,
    pub tactic_id: String,
    pub tactic_name: String,
    pub source_layers: Vec<String>,
    pub signal_count: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct DeepAnalysisSummary {
    pub findings_reviewed: usize,
    pub sigma_matches_reviewed: usize,
    pub correlated_techniques: Vec<CorrelatedTechnique>,
    pub correlated_technique_count: usize,
    pub summary: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct TechniqueSummary {
    pub technique_id: String,
    pub technique_name: String,
    pub tactic_id: String,
    pub tactic_name: String,
    pub finding_count: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct MitreSummary {
    pub mapped_findings: usize,
    pub unique_techniques: usize,
    pub techniques: Vec<TechniqueSummary>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SigmaMatch {
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    pub record_index: usize,
    pub event_category: String,
    pub mitre_techniques: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SigmaSummary {
    pub rules_loaded: usize,
    pub records_reviewed: usize,
    pub match_count: usize,
    pub matches_truncated: bool,
    pub matches: Vec<SigmaMatch>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ReviewReport {
    pub schema_version: String,
    pub tool: String,
    pub captured_at_unix_ms: u64,
    pub scope: String,
    pub snapshot_captured_at_unix_ms: u64,
    pub snapshot_sha256: String,
    pub host: HostSummary,
    pub inventory: ReviewInventory,
    pub basic_layers: Vec<BasicLayerReport>,
    pub advanced_modules: Vec<AdvancedModuleReport>,
    pub metrics: Vec<MetricResult>,
    pub multivariate_metrics: Option<MultivariateMetricResult>,
    pub mitre: MitreSummary,
    pub sigma: SigmaSummary,
    pub deep_analysis: DeepAnalysisSummary,
    pub findings: Vec<ReviewFinding>,
    pub complete: bool,
    pub review_required: bool,
    pub digest_sha256: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct HostSummary {
    pub os: String,
    pub architecture: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ReviewInventory {
    pub system_baseline_included: bool,
    pub process_records: usize,
    pub network_connections: usize,
    pub security_profiles: usize,
    pub persistence_entries: usize,
    pub event_summary_included: bool,
    pub event_records: usize,
    pub collection_warnings: Vec<String>,
    pub truncated: bool,
}

impl ReviewReport {
    pub fn is_digest_valid(&self) -> Result<bool, serde_json::Error> {
        Ok(self.digest_sha256 == sha256_hex(&self.digest_payload()?))
    }

    pub fn seal(&mut self) -> Result<(), serde_json::Error> {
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
            host: &'a HostSummary,
            inventory: &'a ReviewInventory,
            basic_layers: &'a [BasicLayerReport],
            advanced_modules: &'a [AdvancedModuleReport],
            metrics: &'a [MetricResult],
            multivariate_metrics: &'a Option<MultivariateMetricResult>,
            mitre: &'a MitreSummary,
            sigma: &'a SigmaSummary,
            deep_analysis: &'a DeepAnalysisSummary,
            findings: &'a [ReviewFinding],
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
            basic_layers: &self.basic_layers,
            advanced_modules: &self.advanced_modules,
            metrics: &self.metrics,
            multivariate_metrics: &self.multivariate_metrics,
            mitre: &self.mitre,
            sigma: &self.sigma,
            deep_analysis: &self.deep_analysis,
            findings: &self.findings,
            complete: self.complete,
            review_required: self.review_required,
        })
    }
}

pub fn analyze_review_file(path: &Path) -> Result<ReviewReport, String> {
    let source = read_local_file_limited(path, MAX_REVIEW_BYTES as u64)?;
    analyze_review_json(&source)
}

pub fn analyze_review_json(source: &[u8]) -> Result<ReviewReport, String> {
    if source.len() > MAX_REVIEW_BYTES {
        return Err(format!(
            "review snapshot exceeds the {MAX_REVIEW_BYTES}-byte size limit"
        ));
    }

    let snapshot: ReviewSnapshot = serde_json::from_slice(source)
        .map_err(|error| format!("review snapshot is invalid: {error}"))?;
    validate_snapshot(&snapshot)?;

    let processes = snapshot.processes.as_deref().unwrap_or_default();
    let connections = snapshot.network_connections.as_deref().unwrap_or_default();
    let persistence = snapshot.persistence_entries.as_deref().unwrap_or_default();
    let event_records = snapshot.event_records.as_deref().unwrap_or_default();

    let mut findings = Vec::new();
    let mut truncated = false;

    let process_findings = analyze_processes(processes, &mut findings, &mut truncated);
    let network_findings = analyze_connections(connections, &mut findings, &mut truncated);
    let (security_findings, posture_score, posture_grade, security_coverage) =
        if let Some(controls) = &snapshot.security_controls {
            let (result, score, grade, coverage) =
                assess_security_posture(controls, &mut findings, &mut truncated);
            (result, score, grade, coverage)
        } else {
            (0, None, None, 0)
        };
    let persistence_findings = analyze_persistence(persistence, &mut findings, &mut truncated);
    let event_findings = analyze_event_summary(
        snapshot.event_summary.as_ref(),
        &mut findings,
        &mut truncated,
    );
    let security_findings = security_findings + event_findings;

    let sigma_records = build_sigma_records(&snapshot, processes, connections, persistence);
    let sigma = match_sigma_records(&sigma_records);
    let current = current_metrics(
        snapshot.system_baseline.as_ref(),
        processes,
        snapshot.processes.is_some(),
        connections,
        snapshot.network_connections.is_some(),
        persistence,
        snapshot.persistence_entries.is_some(),
        snapshot.event_summary.as_ref(),
        findings.len(),
    );
    validate_metric_map(&current)?;
    let metrics = snapshot
        .metric_history
        .as_ref()
        .map_or_else(Vec::new, |history| score_metrics(&current, history));
    let multivariate_metrics = snapshot
        .metric_history
        .as_ref()
        .and_then(|history| score_multivariate_metrics(&current, history));

    let mitre = summarize_mitre(&findings);
    let deep_analysis = correlate_review_signals(&findings, &sigma);
    let basic_layers = vec![
        BasicLayerReport {
            id: "system_baseline".to_string(),
            name: "System Baseline".to_string(),
            status: if snapshot.system_baseline.is_some() {
                "available"
            } else {
                "partial"
            }
            .to_string(),
            records_seen: usize::from(snapshot.system_baseline.is_some()),
            findings: 0,
            score: None,
            grade: None,
            summary: baseline_summary(snapshot.system_baseline.as_ref(), processes),
        },
        BasicLayerReport {
            id: "process_review".to_string(),
            name: "Process Review".to_string(),
            status: availability(snapshot.processes.is_some()),
            records_seen: processes.len(),
            findings: process_findings,
            score: None,
            grade: None,
            summary: process_summary(processes),
        },
        BasicLayerReport {
            id: "network_review".to_string(),
            name: "Network Connections".to_string(),
            status: availability(snapshot.network_connections.is_some()),
            records_seen: connections.len(),
            findings: network_findings,
            score: None,
            grade: None,
            summary: connection_summary(connections),
        },
        BasicLayerReport {
            id: "security_posture".to_string(),
            name: "Security Posture".to_string(),
            status: security_status(snapshot.security_controls.is_some(), security_coverage),
            records_seen: security_coverage,
            findings: security_findings,
            score: posture_score,
            grade: posture_grade.clone(),
            summary: posture_summary(posture_score, posture_grade.as_deref(), security_coverage),
        },
        BasicLayerReport {
            id: "persistence_audit".to_string(),
            name: "Persistence Audit".to_string(),
            status: availability(snapshot.persistence_entries.is_some()),
            records_seen: persistence.len(),
            findings: persistence_findings,
            score: None,
            grade: None,
            summary: persistence_summary(
                persistence,
                findings_for_layer(&findings, "persistence_audit"),
            ),
        },
    ];

    let metrics_status = if snapshot.metric_history.is_some() && !metrics.is_empty() {
        "available"
    } else {
        "not_supplied"
    };
    let advanced_modules = vec![
        AdvancedModuleReport {
            id: "statistical_anomaly".to_string(),
            name: "Statistical Anomaly".to_string(),
            status: metrics_status.to_string(),
            records_reviewed: metrics.iter().map(|metric| metric.sample_count).sum(),
            findings: metrics.iter().filter(|metric| metric.anomalous || metric.robust_anomalous).count(),
            summary: if metrics.is_empty() {
                "Supply bounded prior metric_history with the snapshot; no baseline is created or modified."
                    .to_string()
            } else {
                format!(
                    "Scored {} current metrics; multivariate distance {}.",
                    metrics.len(),
                    if multivariate_metrics.is_some() { "was calculated" } else { "was unavailable" }
                )
            },
        },
        AdvancedModuleReport {
            id: "mitre_mapper".to_string(),
            name: "Static MITRE ATT&CK Mapper".to_string(),
            status: "available".to_string(),
            records_reviewed: findings.len(),
            findings: mitre.mapped_findings,
            summary: format!(
                "Mapped {} review findings to {} curated technique IDs; no external ATT&CK lookup was used.",
                mitre.mapped_findings, mitre.unique_techniques
            ),
        },
        AdvancedModuleReport {
            id: "memory_forensics".to_string(),
            name: "Memory Forensics".to_string(),
            status: "excluded".to_string(),
            records_reviewed: 0,
            findings: 0,
            summary: "Live process-memory inspection and dump acquisition are not performed.".to_string(),
        },
        AdvancedModuleReport {
            id: "sigma_engine".to_string(),
            name: "Built-in Sigma Rules".to_string(),
            status: if snapshot.event_records.is_some()
                || snapshot.processes.is_some()
                || snapshot.persistence_entries.is_some()
                || snapshot.network_connections.is_some()
            {
                "available"
            } else {
                "not_supplied"
            }
            .to_string(),
            records_reviewed: sigma.records_reviewed,
            findings: sigma.match_count,
            summary: format!(
                "Evaluated {} local evidence records against {} built-in rules.",
                sigma.records_reviewed, sigma.rules_loaded
            ),
        },
        AdvancedModuleReport {
            id: "pe_analyzer".to_string(),
            name: "Static PE Analysis".to_string(),
            status: "separate_command".to_string(),
            records_reviewed: 0,
            findings: 0,
            summary: "Use `analyze-pe` for one operator-selected local PE file; the parser is bounded and never launches it."
                .to_string(),
        },
        AdvancedModuleReport {
            id: "threat_intel".to_string(),
            name: "Threat Intelligence".to_string(),
            status: "excluded".to_string(),
            records_reviewed: 0,
            findings: 0,
            summary: "External reputation, DNS, WHOIS, API-key, and threat-intelligence lookups are not performed."
                .to_string(),
        },
        AdvancedModuleReport {
            id: "deepseek_agent".to_string(),
            name: "DeepSeek Agent".to_string(),
            status: "excluded".to_string(),
            records_reviewed: 0,
            findings: 0,
            summary: "No LLM, external API, agent loop, or autonomous action is invoked."
                .to_string(),
        },
        AdvancedModuleReport {
            id: "etw_consumer".to_string(),
            name: "ETW Consumer".to_string(),
            status: "excluded".to_string(),
            records_reviewed: 0,
            findings: 0,
            summary: "No ETW session is started; normalized local event records may be reviewed offline."
                .to_string(),
        },
        AdvancedModuleReport {
            id: "deep_analyze".to_string(),
            name: "Deep Analysis · Offline Correlation".to_string(),
            status: "available".to_string(),
            records_reviewed: deep_analysis.findings_reviewed + deep_analysis.sigma_matches_reviewed,
            findings: deep_analysis.correlated_technique_count,
            summary: deep_analysis.summary.clone(),
        },
    ];

    let mut warnings = snapshot.collection_warnings.clone();
    if snapshot.network_connections.is_none() {
        warnings.push("network_connection_records_not_supplied".to_string());
    }
    if snapshot.system_baseline.is_none() {
        warnings.push("system_baseline_metrics_not_supplied".to_string());
    }
    if snapshot.processes.is_none() {
        warnings.push("process_records_not_supplied".to_string());
    }
    if snapshot.metric_history.is_none() {
        warnings.push("metric_history_not_supplied_statistical_scoring_unavailable".to_string());
    }
    if snapshot.security_controls.is_none() {
        warnings.push("security_control_states_not_supplied".to_string());
    } else if security_coverage < POSTURE_EXPECTED_FIELDS {
        warnings.push("security_posture_coverage_partial".to_string());
    }
    if snapshot.persistence_entries.is_none() {
        warnings.push("persistence_entries_not_supplied".to_string());
    }
    if snapshot.event_summary.is_none() {
        warnings.push("event_summary_not_supplied".to_string());
    }
    if truncated {
        warnings.push("review_output_truncated_at_safety_limit".to_string());
    }

    let complete = snapshot.system_baseline.is_some()
        && snapshot.processes.is_some()
        && snapshot.network_connections.is_some()
        && snapshot.security_controls.is_some()
        && security_coverage >= POSTURE_EXPECTED_FIELDS
        && snapshot.persistence_entries.is_some()
        && snapshot.collection_warnings.is_empty()
        && !truncated;
    let inventory = ReviewInventory {
        system_baseline_included: snapshot.system_baseline.is_some(),
        process_records: processes.len(),
        network_connections: connections.len(),
        security_profiles: snapshot
            .security_controls
            .as_ref()
            .and_then(|controls| controls.firewall_profiles.as_ref())
            .map_or(0, Vec::len),
        persistence_entries: persistence.len(),
        event_summary_included: snapshot.event_summary.is_some(),
        event_records: event_records.len(),
        collection_warnings: warnings,
        truncated,
    };
    let mut report = ReviewReport {
        schema_version: REPORT_SCHEMA_VERSION.to_string(),
        tool: TOOL_NAME.to_string(),
        captured_at_unix_ms: now_unix_ms()?,
        scope: "operator_supplied_local_security_snapshot".to_string(),
        snapshot_captured_at_unix_ms: snapshot.captured_at_unix_ms,
        snapshot_sha256: sha256_hex(source),
        host: HostSummary {
            os: safe_text(&snapshot.host.os, 128),
            architecture: safe_text(&snapshot.host.architecture, 64),
        },
        inventory,
        basic_layers,
        advanced_modules,
        metrics,
        multivariate_metrics,
        mitre,
        sigma,
        deep_analysis,
        review_required: !findings.is_empty() || !complete,
        findings,
        complete,
        digest_sha256: String::new(),
    };
    report
        .seal()
        .map_err(|error| format!("cannot seal comprehensive review report: {error}"))?;
    Ok(report)
}

fn validate_snapshot(snapshot: &ReviewSnapshot) -> Result<(), String> {
    if snapshot.schema_version != REPORT_SCHEMA_VERSION {
        return Err("unsupported review snapshot schema_version".to_string());
    }
    if !valid_text(&snapshot.host.os, 128) || !valid_text(&snapshot.host.architecture, 64) {
        return Err("host OS and architecture must be non-empty, bounded text".to_string());
    }
    if let Some(baseline) = &snapshot.system_baseline {
        validate_baseline(baseline)?;
    }
    if snapshot
        .processes
        .as_ref()
        .is_some_and(|records| records.len() > MAX_PROCESSES)
    {
        return Err(format!(
            "snapshot exceeds the {MAX_PROCESSES}-process limit"
        ));
    }
    if snapshot
        .network_connections
        .as_ref()
        .is_some_and(|records| records.len() > MAX_CONNECTIONS)
    {
        return Err(format!(
            "snapshot exceeds the {MAX_CONNECTIONS}-connection limit"
        ));
    }
    if snapshot
        .persistence_entries
        .as_ref()
        .is_some_and(|records| records.len() > MAX_PERSISTENCE_ENTRIES)
    {
        return Err(format!(
            "snapshot exceeds the {MAX_PERSISTENCE_ENTRIES}-entry persistence limit"
        ));
    }
    if snapshot
        .event_records
        .as_ref()
        .is_some_and(|records| records.len() > MAX_EVENTS)
    {
        return Err(format!("snapshot exceeds the {MAX_EVENTS}-event limit"));
    }
    if snapshot.collection_warnings.len() > 256 {
        return Err("snapshot has too many collection warnings".to_string());
    }
    for warning in &snapshot.collection_warnings {
        if !valid_warning_code(warning) {
            return Err(
                "collection warnings must be bounded ASCII codes using letters, digits, dot, underscore, or hyphen"
                    .to_string(),
            );
        }
    }
    for process in snapshot.processes.iter().flatten() {
        if !valid_text(&process.name, 260)
            || process
                .image_path
                .as_deref()
                .is_some_and(|value| !valid_text(value, 1024))
            || process
                .parent_name
                .as_deref()
                .is_some_and(|value| !valid_text(value, 260))
            || process
                .command_line
                .as_deref()
                .is_some_and(|value| !valid_text(value, 4096))
        {
            return Err("process evidence fields must be bounded text".to_string());
        }
    }
    for connection in snapshot.network_connections.iter().flatten() {
        if !valid_text(&connection.status, 32)
            || connection
                .remote_ip
                .as_deref()
                .is_some_and(|value| !valid_text(value, 64))
            || connection
                .process_name
                .as_deref()
                .is_some_and(|value| !valid_text(value, 260))
            || connection
                .image_path
                .as_deref()
                .is_some_and(|value| !valid_text(value, 1024))
        {
            return Err("network evidence fields must be bounded text".to_string());
        }
    }
    if let Some(controls) = &snapshot.security_controls {
        if controls
            .firewall_profiles
            .as_ref()
            .is_some_and(|profiles| profiles.len() > 32)
        {
            return Err("snapshot exceeds the 32-profile firewall limit".to_string());
        }
        for profile in controls.firewall_profiles.iter().flatten() {
            if !valid_text(&profile.name, 128) {
                return Err("firewall profile names must be bounded text".to_string());
            }
        }
        if let Some(defender) = &controls.defender {
            if defender
                .signature_age_days
                .is_some_and(|days| days > 36_500)
                || defender
                    .quick_scan_age_days
                    .is_some_and(|days| days > 36_500)
            {
                return Err("Defender age values exceed the supported limit".to_string());
            }
        }
    }
    for entry in snapshot.persistence_entries.iter().flatten() {
        if !valid_text(&entry.name, 260)
            || !valid_text(&entry.target_path, 1024)
            || entry
                .command
                .as_deref()
                .is_some_and(|value| !valid_text(value, 4096))
        {
            return Err("persistence evidence fields must be bounded text".to_string());
        }
    }
    if snapshot
        .event_summary
        .as_ref()
        .is_some_and(|events| events.window_hours == 0 || events.window_hours > 168)
    {
        return Err("event_summary.window_hours must be between 1 and 168".to_string());
    }
    if snapshot.event_summary.as_ref().is_some_and(|events| {
        events.failed_logons > 1_000_000_000_000 || events.new_local_accounts > 1_000_000_000_000
    }) {
        return Err("event_summary counts exceed the supported local review bound".to_string());
    }
    for event in snapshot.event_records.iter().flatten() {
        if !valid_text(&event.category, 64) {
            return Err("event category must be bounded text".to_string());
        }
        for field in [
            event.image.as_deref(),
            event.parent_image.as_deref(),
            event.command_line.as_deref(),
            event.target_image.as_deref(),
            event.granted_access.as_deref(),
            event.target_object.as_deref(),
            event.details.as_deref(),
            event.event_namespace.as_deref(),
            event.destination.as_deref(),
            event.image_loaded.as_deref(),
            event.target_filename.as_deref(),
            event.image_path.as_deref(),
            event.ticket_encryption_type.as_deref(),
            event.ticket_options.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            if !valid_text(field, 4096) {
                return Err("event evidence fields must be bounded text".to_string());
            }
        }
    }
    if let Some(history) = &snapshot.metric_history {
        validate_metric_history(history)?;
    }
    Ok(())
}

fn validate_baseline(baseline: &SystemBaseline) -> Result<(), String> {
    for value in [
        baseline.cpu_mhz,
        baseline.uptime_hours,
        baseline.ram_used_percent,
        baseline.swap_used_percent,
    ]
    .into_iter()
    .flatten()
    {
        if !value.is_finite() || value < 0.0 {
            return Err("system baseline measurements must be finite and nonnegative".to_string());
        }
    }
    if baseline.cpu_mhz.is_some_and(|value| value > 100_000.0)
        || baseline
            .uptime_hours
            .is_some_and(|value| value > 1_000_000.0)
    {
        return Err("system baseline measurements exceed the supported range".to_string());
    }
    for value in [baseline.ram_used_percent, baseline.swap_used_percent]
        .into_iter()
        .flatten()
    {
        if value > 100.0 {
            return Err("system baseline percentages must not exceed 100".to_string());
        }
    }
    if let (Some(total), Some(free)) = (baseline.disk_total_bytes, baseline.disk_free_bytes) {
        if free > total {
            return Err("disk free bytes cannot exceed total bytes".to_string());
        }
    }
    if let (Some(total), Some(available)) = (baseline.ram_total_bytes, baseline.ram_available_bytes)
    {
        if available > total {
            return Err("available RAM cannot exceed total RAM".to_string());
        }
    }
    if let (Some(logical), Some(physical)) =
        (baseline.logical_cpu_cores, baseline.physical_cpu_cores)
    {
        if physical > logical {
            return Err("physical CPU cores cannot exceed logical CPU cores".to_string());
        }
    }
    if let (Some(total), Some(up)) = (
        baseline.network_interface_count,
        baseline.network_interfaces_up,
    ) {
        if up > total {
            return Err("up network interfaces cannot exceed total interfaces".to_string());
        }
    }
    Ok(())
}

fn validate_metric_history(history: &BTreeMap<String, Vec<f64>>) -> Result<(), String> {
    if history.len() > MAX_METRIC_SERIES {
        return Err(format!(
            "metric history exceeds the {MAX_METRIC_SERIES}-series limit"
        ));
    }
    for (name, values) in history {
        if !valid_metric_name(name) {
            return Err(format!("invalid metric name {name:?}"));
        }
        if values.len() > MAX_METRIC_SAMPLES {
            return Err(format!(
                "metric {name:?} exceeds the {MAX_METRIC_SAMPLES}-sample limit"
            ));
        }
        if values
            .iter()
            .any(|value| !value.is_finite() || value.abs() > MAX_METRIC_ABS)
        {
            return Err(format!(
                "metric {name:?} contains a non-finite or out-of-range value"
            ));
        }
    }
    Ok(())
}

fn valid_metric_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn valid_warning_code(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn validate_metric_map(metrics: &BTreeMap<String, f64>) -> Result<(), String> {
    if metrics.len() > MAX_METRIC_SERIES {
        return Err(format!(
            "metrics exceed the {MAX_METRIC_SERIES}-series limit"
        ));
    }
    for (name, value) in metrics {
        if !valid_metric_name(name) || !value.is_finite() {
            return Err(format!(
                "metric {name:?} must have a valid name and finite value"
            ));
        }
    }
    Ok(())
}

fn analyze_processes(
    processes: &[ProcessRecord],
    findings: &mut Vec<ReviewFinding>,
    truncated: &mut bool,
) -> usize {
    let before = findings.len();
    let system_names = [
        "svchost.exe",
        "lsass.exe",
        "csrss.exe",
        "winlogon.exe",
        "services.exe",
        "smss.exe",
        "wininit.exe",
        "spoolsv.exe",
        "dwm.exe",
        "taskhostw.exe",
        "fontdrvhost.exe",
        "lsaiso.exe",
        "securityhealthservice.exe",
        "runtimebroker.exe",
        "sihost.exe",
    ];
    let office_names = [
        "winword.exe",
        "excel.exe",
        "powerpnt.exe",
        "outlook.exe",
        "onenote.exe",
    ];
    let interpreter_names = [
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "rundll32.exe",
    ];
    let server_names = [
        "w3wp.exe",
        "nginx.exe",
        "httpd.exe",
        "tomcat.exe",
        "java.exe",
    ];
    let shell_names = [
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "whoami.exe",
        "net.exe",
    ];

    for process in processes {
        let name = process.name.to_ascii_lowercase();
        let path = process.image_path.as_deref().unwrap_or_default();
        let normalized_path = path.replace('\\', "/").to_ascii_lowercase();
        let command = process
            .command_line
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let parent = process
            .parent_name
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase();

        if has_writable_path_component(&normalized_path) {
            push_finding(
                findings,
                truncated,
                finding(
                    "process_review",
                    "process_writable_location",
                    "review",
                    "Process image is in a commonly writable location",
                    "Review provenance and context; location alone is not evidence of malicious activity.",
                    vec![format!("process:{}", safe_text(&process.name, 128))],
                    Some(1.5),
                ),
            );
        }
        if system_names.contains(&name.as_str())
            && !normalized_path.contains("/windows/system32/")
            && !normalized_path.contains("/windows/syswow64/")
        {
            push_finding(
                findings,
                truncated,
                finding(
                    "process_review",
                    "system_process_path_mismatch",
                    "review",
                    "System-named process image is outside a standard Windows system directory",
                    "Verify the local image path and signer; this heuristic can produce false positives.",
                    vec![format!("process:{}", safe_text(&process.name, 128))],
                    Some(3.5),
                ),
            );
        }
        if process.signature_status == Some(SignatureStatus::Invalid) {
            push_finding(
                findings,
                truncated,
                finding(
                    "process_review",
                    "process_signature_invalid",
                    "review",
                    "The supplied process evidence reports an invalid signature",
                    "Confirm the signature result and file provenance; signature status alone is not a malware verdict.",
                    vec![format!("process:{}", safe_text(&process.name, 128))],
                    Some(3.0),
                ),
            );
        }
        let anomalous_parent_child = !parent.is_empty()
            && ((office_names.contains(&parent.as_str())
                && interpreter_names.contains(&name.as_str()))
                || (server_names.contains(&parent.as_str())
                    && shell_names.contains(&name.as_str()))
                || (parent == "services.exe"
                    && [
                        "cmd.exe",
                        "powershell.exe",
                        "pwsh.exe",
                        "wscript.exe",
                        "cscript.exe",
                    ]
                    .contains(&name.as_str()))
                || (parent == "explorer.exe"
                    && ["mshta.exe", "regsvr32.exe"].contains(&name.as_str())));
        if anomalous_parent_child {
            push_finding(
                findings,
                truncated,
                finding(
                    "process_review",
                    "process_parent_child_anomaly",
                    "review",
                    "Process parent-child relationship merits review",
                    "A supplied parent-child pair matches a conservative script-interpreter or shell heuristic.",
                    vec![
                        format!("parent:{}", safe_text(&process.parent_name.clone().unwrap_or_default(), 128)),
                        format!("process:{}", safe_text(&process.name, 128)),
                    ],
                    Some(2.5),
                ),
            );
        }

        if command.is_empty() {
            continue;
        }
        let process_flags = command_flags(&name, &command);
        for (rule_id, title, rationale, weight, techniques) in process_flags {
            let mut item = finding(
                "process_review",
                rule_id,
                "review",
                title,
                rationale,
                vec![format!("process:{}", safe_text(&process.name, 128))],
                Some(weight),
            );
            item.mitre_techniques = techniques;
            push_finding(findings, truncated, item);
        }
    }
    findings.len().saturating_sub(before)
}

fn command_flags<'a>(
    process_name: &str,
    command: &str,
) -> Vec<(&'a str, &'a str, &'a str, f64, Vec<String>)> {
    let mut flags = Vec::new();
    let add = |flags: &mut Vec<(&'a str, &'a str, &'a str, f64, Vec<String>)>,
               id,
               title,
               rationale,
               weight,
               techniques: &[&str]| {
        flags.push((
            id,
            title,
            rationale,
            weight,
            techniques
                .iter()
                .map(|value| (*value).to_string())
                .collect(),
        ));
    };

    if contains_any(command, &["-encodedcommand", "frombase64string"]) {
        add(
            &mut flags,
            "process_encoded_command",
            "Encoded or Base64-related command indicator",
            "Encoded command text can be used by legitimate scripts or to obscure behavior; review the original record safely.",
            3.0,
            &["T1027", "T1059.001"],
        );
    }
    if contains_any(
        command,
        &[
            "downloadstring",
            "downloadfile",
            "invoke-webrequest",
            "invoke-restmethod",
            "net.webclient",
        ],
    ) {
        add(
            &mut flags,
            "process_remote_download_indicator",
            "Command contains a remote-download indicator",
            "This is a text-only heuristic over supplied evidence; no URL was opened and no content was downloaded.",
            3.0,
            &["T1105"],
        );
    }
    if contains_any(command, &["invoke-expression", "iex "]) {
        add(
            &mut flags,
            "process_invoke_expression",
            "Command contains an expression-evaluation indicator",
            "Review the supplied command context; the content was not evaluated or executed.",
            2.5,
            &["T1059.001"],
        );
    }
    if contains_any(command, &["-windowstyle hidden", "-w hidden"])
        || (command.contains("windowstyle") && command.contains("hidden"))
    {
        add(
            &mut flags,
            "process_hidden_window",
            "Command requests a hidden window",
            "Hidden-window usage can be administrative or suspicious; verify the originating context.",
            1.5,
            &["T1564.003"],
        );
    }
    if contains_any(command, &["executionpolicy bypass", "bypass -"]) {
        add(
            &mut flags,
            "process_policy_bypass",
            "Command contains an execution-policy bypass indicator",
            "This is a string match only; no policy or host setting was changed.",
            1.5,
            &["T1059.001"],
        );
    }
    if contains_any(command, &["net user ", "net localgroup "]) && command.contains("/add") {
        add(
            &mut flags,
            "process_account_manipulation",
            "Command contains an account-management indicator",
            "Review whether the supplied command was authorized; it was not run.",
            2.0,
            &["T1136", "T1087"],
        );
    }
    if contains_any(command, &["vssadmin", "wbadmin", "diskshadow"]) {
        add(
            &mut flags,
            "process_recovery_tool_indicator",
            "Command references a recovery or shadow-copy utility",
            "Review the supplied command for recovery-state changes; no utility was executed.",
            2.5,
            &["T1490"],
        );
    }
    if contains_any(command, &["schtasks /create", "register-scheduledtask"]) {
        add(
            &mut flags,
            "process_task_creation_indicator",
            "Command contains a scheduled-task creation indicator",
            "Review the task creation context; the task was not created.",
            1.0,
            &["T1053.005"],
        );
    }
    if contains_any(command, &["reg add", "reg.exe add", "set-itemproperty"]) {
        add(
            &mut flags,
            "process_registry_write_indicator",
            "Command contains a registry-write indicator",
            "Review the supplied command; no registry write was performed.",
            1.0,
            &["T1112"],
        );
    }
    if contains_any(command, &["certutil", "bitsadmin", "curl ", "wget "])
        && contains_any(
            command,
            &[
                "-decode",
                "-urlcache",
                "/transfer",
                "/addfile",
                "start-bitstransfer",
                " -o ",
            ],
        )
    {
        add(
            &mut flags,
            "process_transfer_utility_indicator",
            "Command combines a transfer utility with a download/decode option",
            "This only identifies a supplied text pattern; no transfer or decoding occurred.",
            2.0,
            &["T1105", "T1140"],
        );
    }
    if has_high_entropy_argument(command) {
        add(
            &mut flags,
            "process_high_entropy_argument",
            "Command contains a long high-entropy argument",
            "High entropy may indicate encoded data but also occurs in legitimate identifiers.",
            1.5,
            &["T1027"],
        );
    }
    if contains_any(
        command,
        &[
            "lsass",
            "sam",
            "security hive",
            "ntds",
            "dpapi",
            "vault",
            "credential",
            "password",
            "token",
        ],
    ) {
        add(
            &mut flags,
            "process_sensitive_target_reference",
            "Command references a sensitive credential or system target",
            "The supplied command was inspected as text only and was not executed.",
            2.0,
            &["T1003.001"],
        );
    }
    if process_name == "mshta.exe" && contains_any(command, &["http", "javascript:", "vbscript:"]) {
        add(
            &mut flags,
            "process_lolbin_mshta_arguments",
            "Mshta arguments match a review heuristic",
            "Dual-use system utilities may be legitimate; inspect provenance and context.",
            2.0,
            &["T1218.005"],
        );
    } else if process_name == "rundll32.exe"
        && contains_any(command, &["javascript:", "url.dll", ","])
    {
        add(
            &mut flags,
            "process_lolbin_rundll32_arguments",
            "Rundll32 arguments match a review heuristic",
            "Dual-use system utilities may be legitimate; inspect provenance and context.",
            2.0,
            &["T1218.011"],
        );
    } else if process_name == "regsvr32.exe"
        && contains_any(command, &["/i:http", "scrobj.dll", "/u /s"])
    {
        add(
            &mut flags,
            "process_lolbin_regsvr32_arguments",
            "Regsvr32 arguments match a review heuristic",
            "Dual-use system utilities may be legitimate; inspect provenance and context.",
            2.0,
            &["T1218.010"],
        );
    }

    let lolbin_signal = match process_name {
        "wscript.exe" | "cscript.exe"
            if contains_any(command, &[".js", ".vbs", ".jse", ".vbe"]) =>
        {
            Some((
                "process_lolbin_script_host",
                "Script host has script-file arguments",
                1.5,
                &["T1059.005"][..],
            ))
        }
        "certutil.exe" if contains_any(command, &["-urlcache", "-decode", "-encode", "-ping"]) => {
            Some((
                "process_lolbin_certutil",
                "Certutil arguments match a transfer or decode heuristic",
                2.5,
                &["T1140", "T1105"][..],
            ))
        }
        "bitsadmin.exe"
            if contains_any(command, &["/transfer", "/addfile", "/setnotifycmdline"]) =>
        {
            Some((
                "process_lolbin_bitsadmin",
                "Bitsadmin arguments match a transfer heuristic",
                2.0,
                &["T1197", "T1105"][..],
            ))
        }
        "msbuild.exe" if contains_any(command, &[".xml", ".proj"]) => Some((
            "process_lolbin_msbuild",
            "MSBuild has project-file arguments",
            1.5,
            &["T1127.001"][..],
        )),
        "installutil.exe" if contains_any(command, &[".exe", "/logfile="]) => Some((
            "process_lolbin_installutil",
            "InstallUtil arguments match a proxy-execution heuristic",
            1.5,
            &["T1218.004"][..],
        )),
        "msiexec.exe" if command.contains("http") => Some((
            "process_lolbin_msiexec",
            "Msiexec arguments contain a URL indicator",
            2.0,
            &["T1218.007", "T1105"][..],
        )),
        "regasm.exe" | "regsvcs.exe" if command.contains(".dll") => Some((
            "process_lolbin_regasm",
            "Registration utility has DLL arguments",
            1.5,
            &["T1218.009"][..],
        )),
        "wmic.exe"
            if (command.contains("process")
                && command.contains("call")
                && command.contains("create"))
                || command.contains("/node:") =>
        {
            Some((
                "process_lolbin_wmic",
                "WMI command-line arguments match a process-creation heuristic",
                2.0,
                &["T1047", "T1021.002"][..],
            ))
        }
        "forfiles.exe" if command.contains("/c ") => Some((
            "process_lolbin_forfiles",
            "Forfiles arguments invoke a command",
            1.5,
            &["T1202"][..],
        )),
        "pcalua.exe" if command.contains("-a ") => Some((
            "process_lolbin_pcalua",
            "Application compatibility utility has an explicit application argument",
            1.5,
            &["T1202"][..],
        )),
        "ntdsutil.exe" if contains_any(command, &["ifm", "create full"]) => Some((
            "process_lolbin_ntdsutil",
            "Directory-services utility has an IFM-style argument",
            2.5,
            &["T1003.003"][..],
        )),
        "procdump.exe" if contains_any(command, &["-ma ", "lsass"]) => Some((
            "process_lolbin_procdump",
            "Process-dump utility references a sensitive target",
            2.5,
            &["T1003.001"][..],
        )),
        "psexec.exe" if command.contains("\\\\") => Some((
            "process_lolbin_psexec",
            "Remote administration utility has a remote-path indicator",
            1.5,
            &["T1021.002", "T1569.002"][..],
        )),
        _ => None,
    };
    if let Some((id, title, weight, techniques)) = lolbin_signal {
        add(
            &mut flags,
            id,
            title,
            "Dual-use system tools may be legitimate; review supplied arguments only.",
            weight,
            techniques,
        );
    }

    if contains_any(
        command,
        &["whoami", "systeminfo", "ipconfig /all", "tasklist"],
    ) {
        add(
            &mut flags,
            "process_discovery_burst",
            "Command contains a host or process discovery indicator",
            "Discovery commands are common in administration; this string-only match does not establish intent.",
            0.5,
            &["T1033", "T1082"],
        );
    }
    flags
}

fn has_high_entropy_argument(command: &str) -> bool {
    command
        .split(|character: char| !character.is_ascii_alphanumeric() && !"+/=".contains(character))
        .any(|token| token.len() >= 40 && shannon_entropy(token) >= 4.6)
}

fn shannon_entropy(value: &str) -> f64 {
    if value.is_empty() {
        return 0.0;
    }
    let mut counts = HashMap::new();
    for byte in value.bytes() {
        *counts.entry(byte).or_insert(0usize) += 1;
    }
    let length = value.len() as f64;
    counts
        .values()
        .map(|count| {
            let probability = *count as f64 / length;
            -probability * probability.log2()
        })
        .sum()
}

fn analyze_connections(
    connections: &[ConnectionRecord],
    findings: &mut Vec<ReviewFinding>,
    truncated: &mut bool,
) -> usize {
    let before = findings.len();
    let mut repeats: HashMap<(String, String, u16), usize> = HashMap::new();
    let mut fanout: HashMap<String, HashSet<String>> = HashMap::new();
    for connection in connections {
        if connection.status.eq_ignore_ascii_case("established") {
            if let (Some(ip), Some(port)) = (&connection.remote_ip, connection.remote_port) {
                let scope = ip_scope(ip);
                if scope == "public" {
                    let process = connection
                        .process_name
                        .as_deref()
                        .unwrap_or("unknown")
                        .to_ascii_lowercase();
                    *repeats
                        .entry((process.clone(), ip.clone(), port))
                        .or_default() += 1;
                    fanout.entry(process).or_default().insert(ip.clone());
                }
            }
        }
    }

    for connection in connections {
        let status = connection.status.to_ascii_uppercase();
        let local_port = connection.local_port;
        let remote_port = connection.remote_port;
        let remote_ip = connection.remote_ip.as_deref().unwrap_or_default();
        let scope = if remote_ip.is_empty() {
            "unknown"
        } else {
            ip_scope(remote_ip)
        };
        let process = connection.process_name.as_deref().unwrap_or("unknown");
        let process_key = process.to_ascii_lowercase();
        let repeat_count = remote_port.map_or(0, |port| {
            repeats
                .get(&(process_key.clone(), remote_ip.to_string(), port))
                .copied()
                .unwrap_or(0)
        });
        let fan_out = fanout.get(&process_key).map_or(0, HashSet::len);
        let from_writable_path = connection.image_path.as_deref().is_some_and(|path| {
            has_writable_path_component(&path.replace('\\', "/").to_ascii_lowercase())
        });
        let mut flags = Vec::new();
        let mut techniques = BTreeSet::new();
        if status == "LISTEN" && local_port.is_some_and(is_sensitive_port) {
            flags.push(("network_sensitive_listener", 2.0));
            techniques.extend(["T1046", "T1133"]);
        }
        if status == "LISTEN" && local_port.is_some_and(is_suspicious_port) {
            flags.push(("network_suspicious_listener", 2.5));
            techniques.insert("T1571");
        }
        if status == "ESTABLISHED" && scope == "public" {
            flags.push(("network_public_remote", 1.0));
            techniques.insert("T1071");
        }
        if status == "ESTABLISHED"
            && scope == "public"
            && remote_port.is_some_and(is_suspicious_port)
        {
            flags.push(("network_suspicious_remote_port", 2.5));
            techniques.insert("T1571");
        }
        if status == "ESTABLISHED" && scope == "public" && remote_port.is_some_and(is_tor_port) {
            flags.push(("network_tor_port", 3.0));
            techniques.insert("T1090.003");
        }
        if status == "ESTABLISHED"
            && scope == "public"
            && remote_port.is_some_and(|port| !is_common_port(port))
        {
            flags.push(("network_unusual_public_port", 1.0));
            techniques.insert("T1571");
        }
        if from_writable_path {
            flags.push(("network_process_from_writable_path", 2.0));
            techniques.insert("T1070.004");
        }
        if repeat_count >= 6 {
            flags.push(("network_repeated_remote_peer", 2.5));
            techniques.insert("T1071");
        } else if repeat_count >= 3 {
            flags.push(("network_repeated_remote_peer", 1.0));
            techniques.insert("T1071");
        }
        if fan_out >= 10 {
            flags.push(("network_high_public_fanout", 2.0));
            techniques.extend(["T1071", "T1008"]);
        } else if fan_out >= 5 {
            flags.push(("network_public_fanout", 1.0));
            techniques.insert("T1071");
        }
        if flags.is_empty() {
            continue;
        }

        let score = diminishing_score(flags.iter().map(|(_, weight)| *weight));
        let primary_rule = flags
            .iter()
            .max_by(|left, right| left.1.total_cmp(&right.1))
            .map(|(rule_id, _)| *rule_id)
            .unwrap_or("network_review");
        let mut item = finding(
            "network_review",
            primary_rule,
            severity_for_score(score),
            "Local socket record matches one or more network review heuristics",
            "Only supplied local socket metadata was analyzed; no connection was opened and no host or port was scanned.",
            vec![
                format!("process:{}", safe_text(process, 128)),
                format!("state:{}", safe_text(&connection.status, 32)),
                format!("scope:{scope}"),
                format!(
                    "signals:{}",
                    flags
                        .iter()
                        .map(|(rule_id, _)| *rule_id)
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                local_port.map_or_else(|| "local_port:unknown".to_string(), |port| format!("local_port:{port}")),
                remote_port.map_or_else(|| "remote_port:unknown".to_string(), |port| format!("remote_port:{port}")),
                format!("repeat_count:{repeat_count}"),
                format!("public_peer_count:{fan_out}"),
            ],
            Some(score),
        );
        item.mitre_techniques = techniques.into_iter().map(str::to_string).collect();
        push_finding(findings, truncated, item);
    }
    findings.len().saturating_sub(before)
}

fn assess_security_posture(
    controls: &SecurityControls,
    findings: &mut Vec<ReviewFinding>,
    truncated: &mut bool,
) -> (usize, Option<f64>, Option<String>, usize) {
    let before = findings.len();
    let mut score = 100.0f64;
    let mut reported = 0usize;
    let mut expected = 0usize;
    let mut issue = |id: &str, severity: &str, title: &str, rationale: &str, penalty: f64| {
        score -= penalty;
        push_finding(
            findings,
            truncated,
            finding(
                "security_posture",
                id,
                severity,
                title,
                rationale,
                vec![format!("score_penalty:{penalty:.1}")],
                Some(penalty),
            ),
        );
    };

    let defender = controls.defender.as_ref();
    let prefs = controls.prefs.as_ref();
    let top_realtime = controls.defender_realtime_enabled;
    let top_tamper = controls.tamper_protection_enabled;

    expected += 8;
    let realtime = defender
        .and_then(|d| d.realtime_protection_enabled)
        .or(top_realtime);
    if let Some(value) = realtime {
        reported += 1;
        if !value {
            issue(
                "defender_realtime_disabled",
                "critical",
                "Defender real-time protection is reported as disabled",
                "Verify the local protection state with an authorized administrator.",
                30.0,
            );
        }
    }
    if let Some(value) = defender.and_then(|d| d.antivirus_enabled) {
        reported += 1;
        if !value {
            issue(
                "defender_antivirus_disabled",
                "critical",
                "Defender antivirus is reported as disabled",
                "Verify the local protection state with an authorized administrator.",
                25.0,
            );
        }
    }
    if let Some(value) = defender.and_then(|d| d.behavior_monitor_enabled) {
        reported += 1;
        if !value {
            issue(
                "defender_behavior_monitor_disabled",
                "high",
                "Defender behavior monitoring is reported as disabled",
                "Confirm the state with an authorized administrator.",
                10.0,
            );
        }
    }
    if let Some(value) = defender.and_then(|d| d.ioav_protection_enabled) {
        reported += 1;
        if !value {
            issue(
                "defender_ioav_disabled",
                "medium",
                "Downloaded-file scanning is reported as disabled",
                "Confirm the state with an authorized administrator.",
                8.0,
            );
        }
    }
    if let Some(value) = defender.and_then(|d| d.network_inspection_enabled) {
        reported += 1;
        if !value {
            issue(
                "defender_network_inspection_disabled",
                "medium",
                "Network inspection is reported as disabled",
                "Confirm the state with an authorized administrator.",
                5.0,
            );
        }
    }
    let tamper = defender
        .and_then(|d| d.tamper_protection_enabled)
        .or(top_tamper);
    if let Some(value) = tamper {
        reported += 1;
        if !value {
            issue(
                "defender_tamper_protection_disabled",
                "medium",
                "Tamper protection is reported as disabled",
                "Confirm the state with an authorized administrator.",
                8.0,
            );
        }
    }
    if let Some(age) = defender.and_then(|d| d.signature_age_days) {
        reported += 1;
        if age > 3 {
            issue(
                "defender_signatures_stale",
                if age > 14 { "high" } else { "medium" },
                "Defender signatures are reported as stale",
                "Signature freshness is a review signal; verify update status locally.",
                age.min(15) as f64,
            );
        }
    }
    if let Some(age) = defender.and_then(|d| d.quick_scan_age_days) {
        reported += 1;
        if age > 14 {
            issue(
                "defender_quick_scan_stale",
                "low",
                "No recent quick scan is reported",
                "Review the local scan schedule; no scan was launched by this tool.",
                3.0,
            );
        }
    }

    expected += 8;
    if let Some(value) = prefs.and_then(|p| p.maps_enabled) {
        reported += 1;
        if !value {
            issue(
                "defender_maps_disabled",
                "low",
                "Cloud-delivered protection is reported as disabled",
                "Review the configured protection policy with an administrator.",
                3.0,
            );
        }
    }
    if let Some(value) = prefs.and_then(|p| p.pua_protection_enabled) {
        reported += 1;
        if !value {
            issue(
                "defender_pua_disabled",
                "medium",
                "Potentially unwanted application protection is reported as disabled",
                "Review the configured protection policy with an administrator.",
                5.0,
            );
        }
    }
    if let Some(value) = prefs.and_then(|p| p.asr_block_rules) {
        reported += 1;
        if value < 5 {
            issue(
                "defender_asr_coverage_low",
                if value == 0 { "high" } else { "medium" },
                "Fewer than five attack-surface-reduction rules are reported in block mode",
                "Review the organization's approved ASR policy; this tool does not change it.",
                if value == 0 { 15.0 } else { 10.0 },
            );
        }
    }
    if let Some(value) = prefs.and_then(|p| p.controlled_folder_access_enabled) {
        reported += 1;
        if !value {
            issue(
                "defender_controlled_folder_access_disabled",
                "medium",
                "Controlled folder access is reported as disabled",
                "Review the configured protection policy with an administrator.",
                5.0,
            );
        }
    }
    if let Some(value) = prefs.and_then(|p| p.network_protection_enabled) {
        reported += 1;
        if !value {
            issue(
                "defender_network_protection_disabled",
                "low",
                "Network protection is reported as disabled",
                "Review the configured protection policy with an administrator.",
                3.0,
            );
        }
    }
    for (id, label, count, penalty) in [
        (
            "defender_path_exclusions",
            "path",
            prefs.and_then(|p| p.exclusion_path_count),
            8.0,
        ),
        (
            "defender_extension_exclusions",
            "extension",
            prefs.and_then(|p| p.exclusion_extension_count),
            5.0,
        ),
        (
            "defender_process_exclusions",
            "process",
            prefs.and_then(|p| p.exclusion_process_count),
            8.0,
        ),
    ] {
        if let Some(count) = count {
            reported += 1;
            if count > 0 {
                issue(id, "medium", "Defender exclusions are configured", &format!("A count of {count} {label} exclusion(s) was supplied; verify each is approved."), penalty);
            }
        }
    }
    expected += 6;
    let profiles = controls.firewall_profiles.as_deref();
    if let Some(profiles) = profiles {
        reported += profiles
            .iter()
            .take(3)
            .map(|profile| {
                usize::from(profile.enabled.is_some())
                    + usize::from(profile.default_inbound_action.is_some())
            })
            .sum::<usize>();
        for profile in profiles.iter().take(3) {
            let name = safe_text(&profile.name, 128);
            if profile.enabled == Some(false) {
                let rationale = format!("Firewall profile {name} is reported as disabled; confirm whether that state is intentional.");
                issue(
                    "firewall_profile_disabled",
                    "high",
                    "A firewall profile is reported as disabled",
                    &rationale,
                    10.0,
                );
            }
            if matches!(profile.default_inbound_action, Some(FirewallAction::Allow)) {
                let rationale = format!("Firewall profile {name} allows inbound traffic by default; review the local policy.");
                issue(
                    "firewall_inbound_default_allow",
                    "medium",
                    "A firewall profile allows inbound traffic by default",
                    &rationale,
                    5.0,
                );
            }
        }
    }

    expected += 16;
    if let Some(hardening) = &controls.hardening {
        macro_rules! check_bool {
            ($value:expr, $id:expr, $severity:expr, $title:expr, $rationale:expr, $penalty:expr, $risky_value:expr) => {
                if let Some(value) = $value {
                    reported += 1;
                    if value == $risky_value {
                        issue($id, $severity, $title, $rationale, $penalty);
                    }
                }
            };
        }
        check_bool!(
            hardening.lsa_protection_enabled,
            "lsa_protection_disabled",
            "medium",
            "LSA process protection is not reported as enabled",
            "Verify the approved Windows LSA protection policy.",
            6.0,
            false
        );
        check_bool!(
            hardening.credential_guard_enabled,
            "credential_guard_disabled",
            "medium",
            "Credential Guard is not reported as enabled",
            "Verify the approved virtualization-based security policy.",
            5.0,
            false
        );
        check_bool!(
            hardening.wdigest_credentials_enabled,
            "wdigest_credentials_enabled",
            "high",
            "WDigest credential storage is reported as enabled",
            "Review the local authentication policy with an administrator.",
            12.0,
            true
        );
        if let Some(level) = hardening.lm_compatibility_level {
            reported += 1;
            if level < 5 {
                issue(
                    "lm_compatibility_weak",
                    "medium",
                    "LM compatibility level is below 5",
                    "Review the approved NTLM compatibility policy.",
                    5.0,
                );
            }
        }
        check_bool!(
            hardening.smb1_enabled,
            "smb1_enabled",
            "high",
            "SMBv1 is reported as enabled",
            "Review legacy protocol requirements and approved policy.",
            10.0,
            true
        );
        check_bool!(
            hardening.script_block_logging_enabled,
            "powershell_script_logging_disabled",
            "medium",
            "PowerShell script-block logging is not reported as enabled",
            "Review the organization's PowerShell logging policy.",
            5.0,
            false
        );
        check_bool!(
            hardening.module_logging_enabled,
            "powershell_module_logging_disabled",
            "low",
            "PowerShell module logging is not reported as enabled",
            "Review the organization's PowerShell logging policy.",
            3.0,
            false
        );
        check_bool!(
            hardening.powershell_transcription_enabled,
            "powershell_transcription_disabled",
            "low",
            "PowerShell transcription is not reported as enabled",
            "Review the organization's PowerShell logging policy.",
            2.0,
            false
        );
        check_bool!(
            hardening.uac_enabled,
            "uac_disabled",
            "critical",
            "User Account Control is reported as disabled",
            "Verify the local UAC policy with an administrator.",
            20.0,
            false
        );
        check_bool!(
            hardening.admin_consent_prompt_enabled,
            "uac_admin_prompt_disabled",
            "high",
            "Administrator elevation prompts are not reported as enabled",
            "Verify the local UAC prompt policy.",
            10.0,
            false
        );
        check_bool!(
            hardening.autorun_enabled,
            "autorun_enabled",
            "low",
            "Autorun may be enabled for removable media",
            "Review the approved autorun policy.",
            2.0,
            true
        );
        check_bool!(
            hardening.smartscreen_enabled,
            "smartscreen_disabled",
            "medium",
            "SmartScreen is not reported as enabled",
            "Verify the local application reputation policy.",
            4.0,
            false
        );
        check_bool!(
            hardening.rdp_enabled,
            "rdp_enabled",
            "medium",
            "Remote Desktop is reported as enabled",
            "Confirm that Remote Desktop is required and protected.",
            4.0,
            true
        );
        check_bool!(
            hardening.winrm_unencrypted_allowed,
            "winrm_unencrypted_allowed",
            "high",
            "WinRM is reported to allow unencrypted traffic",
            "Review the local remote-management policy.",
            8.0,
            true
        );
        check_bool!(
            hardening.secure_boot_enabled,
            "secure_boot_disabled",
            "medium",
            "Secure Boot is reported as disabled",
            "Verify firmware and operating-system support.",
            5.0,
            false
        );
        check_bool!(
            hardening.tpm_present,
            "tpm_not_present",
            "low",
            "A TPM is not reported as present",
            "Verify the host hardware and platform security requirements.",
            2.0,
            false
        );
    }

    score = score.clamp(0.0, 100.0);
    let grade = posture_grade(score).to_string();
    (
        findings.len().saturating_sub(before),
        Some(score),
        Some(grade),
        reported.min(expected),
    )
}

fn analyze_persistence(
    entries: &[PersistenceEntry],
    findings: &mut Vec<ReviewFinding>,
    truncated: &mut bool,
) -> usize {
    let before = findings.len();
    for entry in entries {
        if entry.enabled == Some(false) {
            continue;
        }
        let command = entry
            .command
            .as_deref()
            .unwrap_or(&entry.target_path)
            .to_ascii_lowercase();
        let (base, technique) = persistence_source_weight(entry.source);
        let mut flags = vec![base];
        let mut techniques = BTreeSet::new();
        if let Some(technique) = technique {
            techniques.insert(technique);
        }
        for (pattern, weight, technique) in [
            ("encodedcommand", 3.0, "T1027"),
            ("frombase64string", 3.0, "T1027"),
            ("downloadstring", 2.5, "T1105"),
            ("downloadfile", 2.5, "T1105"),
            ("invoke-webrequest", 2.5, "T1105"),
            ("urlcache", 2.5, "T1105"),
            ("-windowstyle hidden", 1.5, "T1564.003"),
            ("-w hidden", 1.5, "T1564.003"),
            ("\\temp\\", 2.0, "T1070.004"),
            ("\\tmp\\", 2.0, "T1070.004"),
            ("\\appdata\\", 2.0, "T1070.004"),
            ("\\downloads\\", 2.0, "T1070.004"),
            ("\\public\\", 2.0, "T1070.004"),
            ("net user ", 2.5, "T1136"),
        ] {
            if command.contains(pattern) {
                flags.push(weight);
                techniques.insert(technique);
            }
        }
        if matches!(entry.source, PersistenceSource::Service)
            && !command.starts_with("c:\\windows\\")
            && !command.starts_with("\"c:\\windows\\")
            && !command.starts_with("%systemroot%")
        {
            flags.push(1.5);
            techniques.insert("T1543.003");
        }
        let score = diminishing_score(flags);
        if score < 3.0 {
            continue;
        }
        let source = persistence_source_name(entry.source);
        let mut item = finding(
            "persistence_audit",
            "persistence_entry_review",
            severity_for_score(score),
            "Persistence metadata matches a review heuristic",
            "Review the supplied startup metadata and confirm that the entry is expected; nothing was modified.",
            vec![
                format!("source:{source}"),
                format!("entry:{}", safe_text(&entry.name, 128)),
            ],
            Some(score),
        );
        item.mitre_techniques = techniques.into_iter().map(str::to_string).collect();
        push_finding(findings, truncated, item);
    }
    findings.len().saturating_sub(before)
}

fn analyze_event_summary(
    events: Option<&EventSummary>,
    findings: &mut Vec<ReviewFinding>,
    truncated: &mut bool,
) -> usize {
    let Some(events) = events else {
        return 0;
    };
    let before = findings.len();
    if events.failed_logons > 25 {
        push_finding(
            findings,
            truncated,
            finding(
                "security_posture",
                "elevated_failed_logons",
                "review",
                "The supplied event summary reports an elevated failed-logon count",
                "Review authentication context locally; this is not attribution and no account action was taken.",
                vec![format!("failed_logons:{} in {}h", events.failed_logons, events.window_hours)],
                Some(1.5),
            ),
        );
    }
    if events.new_local_accounts > 0 {
        push_finding(
            findings,
            truncated,
            finding(
                "security_posture",
                "new_local_accounts",
                "review",
                "The supplied event summary reports newly created local accounts",
                "Confirm that account creation was authorized; this tool does not modify accounts.",
                vec![format!("new_local_accounts:{}", events.new_local_accounts)],
                Some(1.5),
            ),
        );
    }
    findings.len().saturating_sub(before)
}

fn finding(
    layer: &str,
    rule_id: &str,
    severity: &str,
    title: &str,
    rationale: &str,
    evidence: Vec<String>,
    risk_score: Option<f64>,
) -> ReviewFinding {
    ReviewFinding {
        layer: layer.to_string(),
        rule_id: rule_id.to_string(),
        severity: severity.to_string(),
        confidence: "low".to_string(),
        title: title.to_string(),
        rationale: rationale.to_string(),
        evidence,
        risk_score,
        mitre_techniques: map_rule_to_techniques(rule_id),
    }
}

fn push_finding(findings: &mut Vec<ReviewFinding>, truncated: &mut bool, item: ReviewFinding) {
    if findings.len() >= MAX_FINDINGS {
        *truncated = true;
        return;
    }
    findings.push(item);
}

fn build_sigma_records(
    snapshot: &ReviewSnapshot,
    processes: &[ProcessRecord],
    connections: &[ConnectionRecord],
    persistence: &[PersistenceEntry],
) -> Vec<EventRecord> {
    let mut records = snapshot.event_records.clone().unwrap_or_default();
    for process in processes {
        records.push(EventRecord {
            category: "process_creation".to_string(),
            event_id: None,
            image: process
                .image_path
                .clone()
                .or_else(|| Some(process.name.clone())),
            parent_image: process.parent_name.clone(),
            command_line: process.command_line.clone(),
            target_image: None,
            granted_access: None,
            destination_port: None,
            target_object: None,
            details: None,
            event_namespace: None,
            destination: None,
            image_loaded: None,
            signature_status: process.signature_status,
            target_filename: None,
            image_path: process.image_path.clone(),
            ticket_encryption_type: None,
            ticket_options: None,
        });
    }
    for connection in connections {
        records.push(EventRecord {
            category: "network_connection".to_string(),
            event_id: None,
            image: connection
                .image_path
                .clone()
                .or_else(|| connection.process_name.clone()),
            parent_image: None,
            command_line: None,
            target_image: None,
            granted_access: None,
            destination_port: connection.remote_port,
            target_object: None,
            details: None,
            event_namespace: None,
            destination: None,
            image_loaded: None,
            signature_status: None,
            target_filename: None,
            image_path: connection.image_path.clone(),
            ticket_encryption_type: None,
            ticket_options: None,
        });
    }
    for entry in persistence {
        let category = match entry.source {
            PersistenceSource::RunKey => "registry_event",
            PersistenceSource::ScheduledTask => "process_creation",
            PersistenceSource::Service => "system_event",
            PersistenceSource::WmiSubscription => "wmi_event",
            PersistenceSource::PowershellProfile => "file_event",
            _ => "persistence",
        };
        records.push(EventRecord {
            category: category.to_string(),
            event_id: if matches!(entry.source, PersistenceSource::Service) {
                Some(7045)
            } else {
                None
            },
            image: if matches!(entry.source, PersistenceSource::ScheduledTask) {
                Some("schtasks.exe".to_string())
            } else {
                None
            },
            parent_image: None,
            command_line: entry.command.clone(),
            target_image: None,
            granted_access: None,
            destination_port: None,
            target_object: if matches!(entry.source, PersistenceSource::RunKey) {
                Some(entry.name.clone())
            } else {
                None
            },
            details: entry
                .command
                .clone()
                .or_else(|| Some(entry.target_path.clone())),
            event_namespace: if matches!(entry.source, PersistenceSource::WmiSubscription) {
                Some("root/subscription".to_string())
            } else {
                None
            },
            destination: if matches!(entry.source, PersistenceSource::WmiSubscription) {
                Some("root/subscription".to_string())
            } else {
                None
            },
            image_loaded: None,
            signature_status: None,
            target_filename: if matches!(entry.source, PersistenceSource::PowershellProfile) {
                Some(entry.target_path.clone())
            } else {
                None
            },
            image_path: if matches!(entry.source, PersistenceSource::Service) {
                Some(entry.target_path.clone())
            } else {
                None
            },
            ticket_encryption_type: None,
            ticket_options: None,
        });
    }
    records
}

fn match_sigma_records(records: &[EventRecord]) -> SigmaSummary {
    let mut matches = Vec::new();
    let mut match_count = 0usize;
    for (record_index, event) in records.iter().enumerate() {
        for id in 1..=32 {
            let rule_id = format!("acd-{id:03}");
            if !sigma_rule_matches(&rule_id, event) {
                continue;
            }
            match_count += 1;
            if matches.len() >= MAX_SIGMA_MATCHES {
                continue;
            }
            let (title, severity, techniques) = sigma_rule_metadata(&rule_id);
            matches.push(SigmaMatch {
                rule_id,
                title: title.to_string(),
                severity: severity.to_string(),
                record_index,
                event_category: safe_text(&event.category, 64),
                mitre_techniques: techniques.iter().map(|item| (*item).to_string()).collect(),
            });
        }
    }
    SigmaSummary {
        rules_loaded: 32,
        records_reviewed: records.len(),
        match_count,
        matches_truncated: match_count > MAX_SIGMA_MATCHES,
        matches,
    }
}

fn sigma_rule_matches(id: &str, event: &EventRecord) -> bool {
    let category = event.category.to_ascii_lowercase();
    let image = event
        .image
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let parent = event
        .parent_image
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let command = event
        .command_line
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let target_image = event
        .target_image
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let target_object = event
        .target_object
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let details = event
        .details
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let image_loaded = event
        .image_loaded
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let target_filename = event
        .target_filename
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let image_path = event
        .image_path
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let sig_invalid = event.signature_status == Some(SignatureStatus::Invalid);
    let process = category == "process_creation";

    match id {
        "acd-001" => {
            process
                && ends_with_any(&image, &["powershell.exe", "pwsh.exe"])
                && contains_any(
                    &command,
                    &["-encodedcommand", "-enc ", "-e ", "frombase64string"],
                )
        }
        "acd-002" => {
            process && has_writable_path_component(&image) && !image.contains("windows defender")
        }
        "acd-003" => {
            category == "process_access"
                && ends_with_any(&target_image, &["lsass.exe"])
                && contains_any(
                    &event
                        .granted_access
                        .as_deref()
                        .unwrap_or_default()
                        .to_ascii_lowercase(),
                    &["0x1fffff", "0x1f3fff", "0x143a", "0x1010"],
                )
                && !contains_any(
                    &image,
                    &[
                        "/system32/",
                        "\\system32\\",
                        "program files",
                        "windows defender",
                    ],
                )
        }
        "acd-004" => {
            category == "network_connection"
                && event
                    .destination_port
                    .is_some_and(|port| !is_common_port(port))
                && !ends_with_any(&image, &["chrome.exe", "firefox.exe", "msedge.exe"])
        }
        "acd-005" => {
            category == "registry_event"
                && contains_any(
                    &target_object,
                    &["\\currentversion\\run", "\\currentversion\\runonce"],
                )
                && has_writable_path_component(&details.replace('\\', "/"))
        }
        "acd-006" => category == "image_load" && image_loaded.contains("\\users\\") && sig_invalid,
        "acd-007" => {
            category == "wmi_event"
                && (event
                    .event_namespace
                    .as_deref()
                    .unwrap_or_default()
                    .to_ascii_lowercase()
                    .contains("root/subscription")
                    || event
                        .destination
                        .as_deref()
                        .unwrap_or_default()
                        .to_ascii_lowercase()
                        .contains("root/subscription"))
        }
        "acd-008" => {
            process
                && ends_with_any(&image, &["schtasks.exe"])
                && contains_any(
                    &command,
                    &["/hidden", "-window hidden", "windowstyle hidden"],
                )
        }
        "acd-009" => {
            process
                && ends_with_any(&image, &["rundll32.exe"])
                && command.contains("comsvcs.dll")
                && contains_any(&command, &["minidump", "#24"])
        }
        "acd-010" => {
            process
                && ends_with_any(&image, &["reg.exe"])
                && command.contains("save")
                && contains_any(&command, &["\\sam", "\\security", "\\system"])
        }
        "acd-011" => {
            category == "security_event"
                && event.event_id == Some(4769)
                && event
                    .ticket_encryption_type
                    .as_deref()
                    .is_some_and(|value| value.eq_ignore_ascii_case("0x17"))
                && event
                    .ticket_options
                    .as_deref()
                    .is_some_and(|value| value.eq_ignore_ascii_case("0x40810000"))
        }
        "acd-012" => {
            process
                && ends_with_any(&image, &["wmic.exe"])
                && ((command.contains("process")
                    && command.contains("call")
                    && command.contains("create"))
                    || command.contains("/node:"))
        }
        "acd-013" => {
            process
                && ends_with_any(
                    &parent,
                    &["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"],
                )
                && ends_with_any(
                    &image,
                    &[
                        "cmd.exe",
                        "powershell.exe",
                        "pwsh.exe",
                        "wscript.exe",
                        "cscript.exe",
                        "mshta.exe",
                    ],
                )
        }
        "acd-014" => {
            process
                && ends_with_any(
                    &parent,
                    &[
                        "w3wp.exe",
                        "nginx.exe",
                        "httpd.exe",
                        "tomcat.exe",
                        "java.exe",
                    ],
                )
                && ends_with_any(
                    &image,
                    &[
                        "cmd.exe",
                        "powershell.exe",
                        "pwsh.exe",
                        "whoami.exe",
                        "net.exe",
                    ],
                )
        }
        "acd-015" => {
            process
                && ((command.contains("vssadmin")
                    && command.contains("delete")
                    && command.contains("shadows"))
                    || (command.contains("wbadmin")
                        && command.contains("delete")
                        && command.contains("catalog"))
                    || (command.contains("diskshadow") && command.contains("delete")))
        }
        "acd-016" => category == "security_event" && matches!(event.event_id, Some(1102 | 104)),
        "acd-017" => {
            category == "registry_event"
                && (target_object.contains("\\windows defender\\exclusions")
                    || details.contains("add-mppreference"))
        }
        "acd-018" => {
            process
                && ((command.contains("netsh advfirewall set") && command.contains("state off"))
                    || (command.contains("set-netfirewallprofile")
                        && command.contains("-enabled false")))
        }
        "acd-019" => {
            process
                && (ends_with_any(&image, &["bitsadmin.exe", "powershell.exe", "pwsh.exe"])
                    && ((command.contains("bitsadmin") && command.contains("transfer"))
                        || command.contains("start-bitstransfer")
                        || command.contains("/addfile")))
        }
        "acd-020" => {
            process
                && ends_with_any(&image, &["schtasks.exe"])
                && command.contains("/create")
                && has_writable_path_component(&command.replace('\\', "/"))
        }
        "acd-021" => {
            category == "registry_event"
                && target_object.contains("\\currentversion\\run")
                && contains_any(&details, &["-enc", "-encodedcommand", "frombase64string"])
        }
        "acd-022" => {
            category == "image_load"
                && has_writable_path_component(&image_loaded.replace('\\', "/"))
                && sig_invalid
        }
        "acd-023" => category == "driver_load" && sig_invalid,
        "acd-024" => {
            process
                && ends_with_any(
                    &image,
                    &[
                        "whoami.exe",
                        "net.exe",
                        "net1.exe",
                        "tasklist.exe",
                        "systeminfo.exe",
                        "nltest.exe",
                        "query.exe",
                    ],
                )
                && !contains_any(
                    &parent,
                    &[
                        "\\program files\\",
                        "\\programdata\\",
                        "/program files/",
                        "/programdata/",
                    ],
                )
        }
        "acd-025" => {
            process
                && ends_with_any(&image, &["curl.exe", "certutil.exe", "bitsadmin.exe"])
                && contains_ipv4_url(&command)
        }
        "acd-026" => {
            process
                && contains_any(
                    &command,
                    &["dnscat", "iodine", "dns2tcp", "-dns", "nameserver"],
                )
        }
        "acd-027" => {
            process
                && ends_with_any(
                    &image,
                    &[
                        "rclone.exe",
                        "megacmd.exe",
                        "gdrive.exe",
                        "gsutil.exe",
                        "azcopy.exe",
                    ],
                )
                && contains_any(&command, &["copy", "sync", "upload", "put"])
        }
        "acd-028" => {
            category == "system_event"
                && event.event_id == Some(7045)
                && !contains_any(
                    &image_path,
                    &[
                        "\\windows\\system32\\",
                        "\\program files\\",
                        "/windows/system32/",
                        "/program files/",
                    ],
                )
        }
        "acd-029" => {
            category == "file_event"
                && ends_with_any(
                    &target_filename,
                    &["\\profile.ps1", "\\microsoft.powershell_profile.ps1"],
                )
        }
        "acd-030" => process && has_alternate_data_stream_path(&command),
        "acd-031" => {
            process
                && contains_any(
                    &command,
                    &[
                        "creationtime",
                        "lastwritetime",
                        "lastaccesstime",
                        "setfiletime",
                    ],
                )
                && !contains_any(&command, &["git ", "npm ", "dotnet build", "msbuild"])
        }
        "acd-032" => {
            process
                && ends_with_any(
                    &image,
                    &[
                        "fodhelper.exe",
                        "sdclt.exe",
                        "computerdefaults.exe",
                        "eventvwr.exe",
                    ],
                )
                && contains_any(&command, &["cmd", "powershell", "\\windows\\system32"])
        }
        _ => false,
    }
}

fn sigma_rule_metadata(id: &str) -> (&'static str, &'static str, &'static [&'static str]) {
    match id {
        "acd-001" => (
            "Suspicious PowerShell Encoded Command",
            "medium",
            &["T1059.001", "T1027"],
        ),
        "acd-002" => (
            "Process Started from Suspicious Folder",
            "high",
            &["T1070.004"],
        ),
        "acd-003" => (
            "Credential-Related LSASS Access Indicator",
            "high",
            &["T1003.001"],
        ),
        "acd-004" => ("Network Connection to Unusual Port", "low", &["T1571"]),
        "acd-005" => ("Persistence via Registry Run Key", "high", &["T1547.001"]),
        "acd-006" => ("Unsigned DLL Loaded from AppData", "medium", &["T1574.002"]),
        "acd-007" => ("WMI Event Subscription Persistence", "high", &["T1546.003"]),
        "acd-008" => (
            "Scheduled Task with Hidden Window",
            "medium",
            &["T1053.005", "T1564.003"],
        ),
        "acd-009" => ("LSASS Memory Access Indicator", "critical", &["T1003.001"]),
        "acd-010" => (
            "Sensitive Registry Hive Export Indicator",
            "critical",
            &["T1003.002"],
        ),
        "acd-011" => ("RC4 Service Ticket Pattern", "high", &["T1558.003"]),
        "acd-012" => ("WMI Process Creation Indicator", "high", &["T1047"]),
        "acd-013" => (
            "Office Application Spawning Interpreter",
            "high",
            &["T1204.002", "T1059"],
        ),
        "acd-014" => (
            "Web Server Process Spawning Shell",
            "critical",
            &["T1505.003", "T1059"],
        ),
        "acd-015" => ("Shadow Copy Deletion Indicator", "critical", &["T1490"]),
        "acd-016" => ("Windows Event Log Cleared", "critical", &["T1070.001"]),
        "acd-017" => (
            "Defender Exclusion Change Indicator",
            "high",
            &["T1562.001"],
        ),
        "acd-018" => ("Firewall Disable Command Indicator", "high", &["T1562.004"]),
        "acd-019" => ("BITS Transfer Indicator", "medium", &["T1197"]),
        "acd-020" => ("Scheduled Task in Writable Path", "high", &["T1053.005"]),
        "acd-021" => (
            "Run Key with Encoded Command Indicator",
            "critical",
            &["T1547.001", "T1027"],
        ),
        "acd-022" => ("DLL Loaded from Writable Path", "high", &["T1574.002"]),
        "acd-023" => ("Unsigned Driver Load", "high", &["T1014", "T1543.003"]),
        "acd-024" => (
            "System Discovery Process Indicator",
            "low",
            &["T1033", "T1087"],
        ),
        "acd-025" => ("Transfer Utility with Literal IP URL", "high", &["T1105"]),
        "acd-026" => ("DNS Tunneling Tooling Indicator", "high", &["T1071.004"]),
        "acd-027" => ("Cloud Storage Transfer Indicator", "high", &["T1567.002"]),
        "acd-028" => ("Service from Non-System Path", "medium", &["T1543.003"]),
        "acd-029" => ("PowerShell Profile Modification", "medium", &["T1546.013"]),
        "acd-030" => ("Alternate Data Stream Reference", "medium", &["T1564.004"]),
        "acd-031" => (
            "File Timestamp Modification Indicator",
            "medium",
            &["T1070.006"],
        ),
        "acd-032" => ("Autoelevated Binary Invocation", "high", &["T1548.002"]),
        _ => ("Unknown built-in rule", "low", &[]),
    }
}

fn contains_ipv4_url(command: &str) -> bool {
    for scheme in ["http://", "https://"] {
        for (index, _) in command.match_indices(scheme) {
            let host = &command[index + scheme.len()..];
            let token = host
                .split(['/', ':', ' ', '\'', '"'])
                .next()
                .unwrap_or_default();
            let parts: Vec<_> = token.split('.').collect();
            if parts.len() == 4
                && parts.iter().all(|part| {
                    !part.is_empty()
                        && part.len() <= 3
                        && part.bytes().all(|byte| byte.is_ascii_digit())
                        && part.parse::<u8>().is_ok()
                })
            {
                return true;
            }
        }
    }
    false
}

fn has_alternate_data_stream_path(command: &str) -> bool {
    command
        .as_bytes()
        .windows(3)
        .any(|window| window[0].is_ascii_alphabetic() && window[1] == b':' && window[2] == b'\\')
        && command
            .split_whitespace()
            .any(|token| token.matches(':').count() >= 2 && token.contains('\\'))
}

fn summarize_mitre(findings: &[ReviewFinding]) -> MitreSummary {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut mapped_findings = 0usize;
    for finding in findings {
        if !finding.mitre_techniques.is_empty() {
            mapped_findings += 1;
        }
        for technique in &finding.mitre_techniques {
            *counts.entry(technique).or_default() += 1;
        }
    }
    let techniques: Vec<_> = counts
        .into_iter()
        .filter_map(|(id, count)| {
            let (name, tactic_id, tactic_name) = technique_info(id)?;
            Some(TechniqueSummary {
                technique_id: id.to_string(),
                technique_name: name.to_string(),
                tactic_id: tactic_id.to_string(),
                tactic_name: tactic_name.to_string(),
                finding_count: count,
            })
        })
        .collect();
    MitreSummary {
        mapped_findings,
        unique_techniques: techniques.len(),
        techniques,
    }
}

fn correlate_review_signals(
    findings: &[ReviewFinding],
    sigma: &SigmaSummary,
) -> DeepAnalysisSummary {
    #[derive(Default)]
    struct TechniqueSignals {
        source_layers: BTreeSet<String>,
        signal_count: usize,
    }

    let mut signals: BTreeMap<String, TechniqueSignals> = BTreeMap::new();
    for finding in findings {
        for technique in &finding.mitre_techniques {
            let entry = signals.entry(technique.clone()).or_default();
            entry.source_layers.insert(finding.layer.clone());
            entry.signal_count += 1;
        }
    }
    for matched in &sigma.matches {
        let Some(layer) = sigma_layer(&matched.event_category) else {
            continue;
        };
        for technique in &matched.mitre_techniques {
            let entry = signals.entry(technique.clone()).or_default();
            entry.source_layers.insert(layer.to_string());
            entry.signal_count += 1;
        }
    }

    let correlated_techniques: Vec<_> = signals
        .into_iter()
        .filter_map(|(id, evidence)| {
            if evidence.source_layers.len() < 2 {
                return None;
            }
            let (technique_name, tactic_id, tactic_name) = technique_info(&id)?;
            Some(CorrelatedTechnique {
                technique_id: id,
                technique_name: technique_name.to_string(),
                tactic_id: tactic_id.to_string(),
                tactic_name: tactic_name.to_string(),
                source_layers: evidence.source_layers.into_iter().collect(),
                signal_count: evidence.signal_count,
            })
        })
        .collect();
    let correlated_technique_count = correlated_techniques.len();
    let summary = if correlated_technique_count == 0 {
        "Reviewed local findings and Sigma matches; no curated technique was corroborated across multiple evidence layers."
            .to_string()
    } else {
        format!(
            "Correlated {correlated_technique_count} curated technique(s) across multiple local evidence layers; no automatic escalation or action was taken."
        )
    };
    let summary = if sigma.matches_truncated {
        format!("{summary} Correlation used the retained Sigma matches; the match list was capped.")
    } else {
        summary
    };
    DeepAnalysisSummary {
        findings_reviewed: findings.len(),
        sigma_matches_reviewed: sigma.match_count,
        correlated_techniques,
        correlated_technique_count,
        summary,
    }
}

fn sigma_layer(category: &str) -> Option<&'static str> {
    match category.to_ascii_lowercase().as_str() {
        "process_creation" | "process_access" | "image_load" | "driver_load" => {
            Some("process_review")
        }
        "network_connection" => Some("network_review"),
        "registry_event" | "system_event" | "wmi_event" | "file_event" | "persistence" => {
            Some("persistence_audit")
        }
        "security_event" => Some("security_posture"),
        _ => None,
    }
}

fn map_rule_to_techniques(rule_id: &str) -> Vec<String> {
    let values: &[&str] = match rule_id {
        "process_writable_location" => &["T1070.004"],
        "system_process_path_mismatch" => &["T1036.005"],
        "process_signature_invalid" => &["T1553.002"],
        "process_parent_child_anomaly" => &["T1059"],
        "process_encoded_command" => &["T1027", "T1059.001"],
        "process_remote_download_indicator" => &["T1105"],
        "process_invoke_expression" => &["T1059.001"],
        "process_hidden_window" => &["T1564.003"],
        "process_policy_bypass" => &["T1059.001"],
        "process_account_manipulation" => &["T1136", "T1087"],
        "process_recovery_tool_indicator" => &["T1490"],
        "process_task_creation_indicator" => &["T1053.005"],
        "process_registry_write_indicator" => &["T1112"],
        "process_transfer_utility_indicator" => &["T1105", "T1140"],
        "process_high_entropy_argument" => &["T1027"],
        "process_sensitive_target_reference" => &["T1003.001"],
        "process_lolbin_mshta_arguments" => &["T1218.005"],
        "process_lolbin_rundll32_arguments" => &["T1218.011"],
        "process_lolbin_regsvr32_arguments" => &["T1218.010"],
        "network_sensitive_listener" => &["T1046", "T1133"],
        "network_suspicious_listener"
        | "network_suspicious_remote_port"
        | "network_unusual_public_port" => &["T1571"],
        "network_public_remote" | "network_repeated_remote_peer" | "network_public_fanout" => {
            &["T1071"]
        }
        "network_tor_port" => &["T1090.003"],
        "network_process_from_writable_path" => &["T1070.004"],
        "network_high_public_fanout" => &["T1071", "T1008"],
        "defender_realtime_disabled"
        | "defender_antivirus_disabled"
        | "defender_behavior_monitor_disabled"
        | "defender_ioav_disabled"
        | "defender_network_inspection_disabled"
        | "defender_tamper_protection_disabled"
        | "defender_maps_disabled"
        | "defender_pua_disabled"
        | "defender_asr_coverage_low"
        | "defender_controlled_folder_access_disabled"
        | "defender_network_protection_disabled"
        | "defender_path_exclusions"
        | "defender_extension_exclusions"
        | "defender_process_exclusions" => &["T1562.001"],
        "firewall_profile_disabled" => &["T1562.004"],
        "firewall_inbound_default_allow" => &["T1562.004"],
        "lsa_protection_disabled" | "credential_guard_disabled" => &["T1003.001"],
        "wdigest_credentials_enabled" => &["T1003.001"],
        "smb1_enabled" => &["T1210"],
        "powershell_script_logging_disabled"
        | "powershell_module_logging_disabled"
        | "powershell_transcription_disabled" => &["T1562.001"],
        "uac_disabled" | "uac_admin_prompt_disabled" => &["T1548.002"],
        "autorun_enabled" => &["T1547.001"],
        "rdp_enabled" => &["T1021.001"],
        "winrm_unencrypted_allowed" => &["T1021.006"],
        "persistence_entry_review" => &[],
        "elevated_failed_logons" => &["T1110"],
        "new_local_accounts" => &["T1136"],
        _ => &[],
    };
    values.iter().map(|value| (*value).to_string()).collect()
}

fn technique_info(id: &str) -> Option<(&'static str, &'static str, &'static str)> {
    Some(match id {
        "T1003.001" => (
            "OS Credential Dumping: LSASS Memory",
            "TA0006",
            "Credential Access",
        ),
        "T1003.002" => ("OS Credential Dumping: SAM", "TA0006", "Credential Access"),
        "T1003.003" => ("OS Credential Dumping: NTDS", "TA0006", "Credential Access"),
        "T1003" => ("OS Credential Dumping", "TA0006", "Credential Access"),
        "T1027" => (
            "Obfuscated Files or Information",
            "TA0005",
            "Defense Evasion",
        ),
        "T1036.005" => (
            "Match Legitimate Name or Location",
            "TA0005",
            "Defense Evasion",
        ),
        "T1046" => ("Network Service Discovery", "TA0007", "Discovery"),
        "T1047" => ("Windows Management Instrumentation", "TA0002", "Execution"),
        "T1048" => (
            "Exfiltration Over Alternative Protocol",
            "TA0010",
            "Exfiltration",
        ),
        "T1049" => (
            "System Network Connections Discovery",
            "TA0007",
            "Discovery",
        ),
        "T1008" => ("Fallback Channels", "TA0011", "Command and Control"),
        "T1055.012" => (
            "Process Injection: Process Hollowing",
            "TA0005",
            "Defense Evasion",
        ),
        "T1053.005" => ("Scheduled Task", "TA0003", "Persistence"),
        "T1059" => ("Command and Scripting Interpreter", "TA0002", "Execution"),
        "T1059.001" => ("PowerShell", "TA0002", "Execution"),
        "T1059.003" => ("Windows Command Shell", "TA0002", "Execution"),
        "T1059.005" => ("Visual Basic", "TA0002", "Execution"),
        "T1059.006" => ("Python", "TA0002", "Execution"),
        "T1056.001" => ("Input Capture: Keylogging", "TA0009", "Collection"),
        "T1057" => ("Process Discovery", "TA0007", "Discovery"),
        "T1033" => ("System Owner/User Discovery", "TA0007", "Discovery"),
        "T1070.004" => ("File Deletion", "TA0005", "Defense Evasion"),
        "T1070.001" => ("Clear Windows Event Logs", "TA0005", "Defense Evasion"),
        "T1070.006" => ("Timestomp", "TA0005", "Defense Evasion"),
        "T1071" => (
            "Application Layer Protocol",
            "TA0011",
            "Command and Control",
        ),
        "T1071.004" => (
            "Application Layer Protocol: DNS",
            "TA0011",
            "Command and Control",
        ),
        "T1090.003" => ("Multi-hop Proxy", "TA0011", "Command and Control"),
        "T1095" => (
            "Non-Application Layer Protocol",
            "TA0011",
            "Command and Control",
        ),
        "T1102" => ("Web Service", "TA0011", "Command and Control"),
        "T1105" => ("Ingress Tool Transfer", "TA0011", "Command and Control"),
        "T1110" => ("Brute Force", "TA0006", "Credential Access"),
        "T1112" => ("Modify Registry", "TA0005", "Defense Evasion"),
        "T1113" => ("Screen Capture", "TA0009", "Collection"),
        "T1115" => ("Clipboard Data", "TA0009", "Collection"),
        "T1133" => ("External Remote Services", "TA0001", "Initial Access"),
        "T1136" => ("Create Account", "TA0003", "Persistence"),
        "T1136.001" => ("Create Local Account", "TA0003", "Persistence"),
        "T1134" => (
            "Access Token Manipulation",
            "TA0004",
            "Privilege Escalation",
        ),
        "T1135" => ("Network Share Discovery", "TA0007", "Discovery"),
        "T1140" => (
            "Deobfuscate/Decode Files or Information",
            "TA0005",
            "Defense Evasion",
        ),
        "T1197" => ("BITS Jobs", "TA0003", "Persistence"),
        "T1210" => (
            "Exploitation of Remote Services",
            "TA0008",
            "Lateral Movement",
        ),
        "T1202" => ("Indirect Command Execution", "TA0002", "Execution"),
        "T1204.002" => ("Malicious File", "TA0002", "Execution"),
        "T1218.004" => ("InstallUtil", "TA0005", "Defense Evasion"),
        "T1218.005" => ("Mshta", "TA0005", "Defense Evasion"),
        "T1218.007" => ("Msiexec", "TA0005", "Defense Evasion"),
        "T1218.009" => ("Regsvcs/Regasm", "TA0005", "Defense Evasion"),
        "T1218.010" => ("Regsvr32", "TA0005", "Defense Evasion"),
        "T1218.011" => ("Rundll32", "TA0005", "Defense Evasion"),
        "T1127.001" => ("MSBuild", "TA0005", "Defense Evasion"),
        "T1485" => ("Data Destruction", "TA0040", "Impact"),
        "T1547.001" => (
            "Registry Run Keys / Startup Folder",
            "TA0003",
            "Persistence",
        ),
        "T1547.004" => ("Winlogon Helper DLL", "TA0003", "Persistence"),
        "T1547.005" => ("LSA Authentication Package", "TA0003", "Persistence"),
        "T1548.002" => (
            "Bypass User Account Control",
            "TA0004",
            "Privilege Escalation",
        ),
        "T1546.010" => ("AppInit DLLs", "TA0003", "Persistence"),
        "T1546.012" => (
            "Image File Execution Options Injection",
            "TA0003",
            "Persistence",
        ),
        "T1546.015" => ("Component Object Model Hijacking", "TA0003", "Persistence"),
        "T1562.001" => ("Disable or Modify Tools", "TA0005", "Defense Evasion"),
        "T1562.004" => (
            "Disable or Modify System Firewall",
            "TA0005",
            "Defense Evasion",
        ),
        "T1564.001" => ("Hidden Files and Directories", "TA0005", "Defense Evasion"),
        "T1564.003" => ("Hidden Window", "TA0005", "Defense Evasion"),
        "T1564.004" => ("NTFS File Attributes", "TA0005", "Defense Evasion"),
        "T1560" => ("Archive Collected Data", "TA0009", "Collection"),
        "T1560.001" => ("Archive via Utility", "TA0009", "Collection"),
        "T1569.002" => ("Service Execution", "TA0002", "Execution"),
        "T1567.002" => ("Exfiltration to Cloud Storage", "TA0010", "Exfiltration"),
        "T1571" => ("Non-Standard Port", "TA0011", "Command and Control"),
        "T1572" => ("Protocol Tunneling", "TA0011", "Command and Control"),
        "T1574.009" => ("Path Interception", "TA0004", "Privilege Escalation"),
        "T1574.011" => (
            "Services Registry Permissions Weakness",
            "TA0004",
            "Privilege Escalation",
        ),
        "T1553.002" => ("Code Signing", "TA0005", "Defense Evasion"),
        "T1553.006" => (
            "Code Signing Policy Modification",
            "TA0005",
            "Defense Evasion",
        ),
        "T1555" => (
            "Credentials from Password Stores",
            "TA0006",
            "Credential Access",
        ),
        "T1021.001" => ("Remote Desktop Protocol", "TA0008", "Lateral Movement"),
        "T1021.002" => ("SMB/Windows Admin Shares", "TA0008", "Lateral Movement"),
        "T1021.006" => ("Windows Remote Management", "TA0008", "Lateral Movement"),
        "T1012" => ("Query Registry", "TA0007", "Discovery"),
        "T1016" => (
            "System Network Configuration Discovery",
            "TA0007",
            "Discovery",
        ),
        "T1082" => ("System Information Discovery", "TA0007", "Discovery"),
        "T1087" => ("Account Discovery", "TA0007", "Discovery"),
        "T1083" => ("File and Directory Discovery", "TA0007", "Discovery"),
        "T1087.002" => ("Domain Account Discovery", "TA0007", "Discovery"),
        "T1069.001" => ("Local Groups Discovery", "TA0007", "Discovery"),
        "T1482" => ("Domain Trust Discovery", "TA0007", "Discovery"),
        "T1490" => ("Inhibit System Recovery", "TA0005", "Defense Evasion"),
        "T1505.003" => ("Web Shell", "TA0003", "Persistence"),
        "T1543.003" => ("Windows Service", "TA0003", "Persistence"),
        "T1546.003" => ("WMI Event Subscription", "TA0003", "Persistence"),
        "T1546.013" => ("PowerShell Profile", "TA0003", "Persistence"),
        "T1558.003" => ("Kerberoasting", "TA0006", "Credential Access"),
        "T1529" => ("System Shutdown/Reboot", "TA0040", "Impact"),
        "T1574.002" => ("DLL Side-Loading", "TA0005", "Defense Evasion"),
        "T1014" => ("Rootkit", "TA0005", "Defense Evasion"),
        "T1562.006" => ("Indicator Blocking", "TA0005", "Defense Evasion"),
        "T1486" => ("Data Encrypted for Impact", "TA0040", "Impact"),
        "T1123" => ("Audio Capture", "TA0009", "Collection"),
        "T1125" => ("Video Capture", "TA0009", "Collection"),
        "T1595.001" => (
            "Active Scanning: Scanning IP Blocks",
            "TA0043",
            "Reconnaissance",
        ),
        "T1596.005" => (
            "Search Open Technical Databases",
            "TA0043",
            "Reconnaissance",
        ),
        "T1593" => ("Search Open Websites/Domains", "TA0043", "Reconnaissance"),
        "T1587.001" => (
            "Develop Capabilities: Malware",
            "TA0042",
            "Resource Development",
        ),
        _ => return None,
    })
}

fn score_metrics(
    current: &BTreeMap<String, f64>,
    history: &BTreeMap<String, Vec<f64>>,
) -> Vec<MetricResult> {
    let mut results = Vec::new();
    for (metric, values) in history {
        let Some(value) = current.get(metric).copied() else {
            continue;
        };
        if values.is_empty() {
            continue;
        }
        let n = values.len();
        let mean = values.iter().sum::<f64>() / n as f64;
        let variance = values
            .iter()
            .map(|sample| (sample - mean).powi(2))
            .sum::<f64>()
            / n as f64;
        let standard_deviation = variance.sqrt();
        let (z_score, z_score_infinite) = if standard_deviation == 0.0 {
            (None, value != mean)
        } else {
            (Some((value - mean) / standard_deviation), false)
        };
        let mut sorted = values.clone();
        sorted.sort_by(f64::total_cmp);
        let median = median_sorted(&sorted);
        let mut deviations: Vec<_> = values
            .iter()
            .map(|sample| (sample - median).abs())
            .collect();
        deviations.sort_by(f64::total_cmp);
        let mad = median_sorted(&deviations);
        let (modified_z_score, modified_z_infinite) = if n < 3 {
            (None, false)
        } else if mad == 0.0 {
            (None, value != median)
        } else {
            (Some(0.6745 * (value - median) / mad), false)
        };
        let percentile_rank =
            100.0 * values.iter().filter(|sample| **sample < value).count() as f64 / n as f64;
        let ewma = ewma(values, 0.3);
        let trend = normalized_trend(values, 20);
        let anomalous = z_score.map_or(z_score_infinite, |z| z.abs() >= 2.5);
        let robust_anomalous = modified_z_score.map_or(modified_z_infinite, |z| z.abs() >= 3.5);
        let anomaly_score = z_score.map_or_else(
            || if z_score_infinite { 1.0 } else { 0.0 },
            |z| (z.abs() / 4.0).min(1.0),
        );
        let explanation = if anomalous || robust_anomalous {
            format!("Supplied value for {metric} deviates from its supplied history.")
        } else if trend.abs() >= 0.02 {
            format!("Supplied history for {metric} has a normalized trend.")
        } else {
            String::new()
        };
        results.push(MetricResult {
            metric: metric.clone(),
            value,
            sample_count: n,
            mean,
            standard_deviation,
            z_score,
            z_score_infinite,
            percentile_rank,
            median,
            mad,
            modified_z_score,
            modified_z_infinite,
            ewma,
            trend,
            anomalous,
            robust_anomalous,
            anomaly_score,
            explanation,
        });
    }
    results
}

fn median_sorted(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let middle = values.len() / 2;
    if values.len() % 2 == 0 {
        (values[middle - 1] + values[middle]) / 2.0
    } else {
        values[middle]
    }
}

fn ewma(values: &[f64], alpha: f64) -> f64 {
    let Some(first) = values.first() else {
        return 0.0;
    };
    values.iter().skip(1).fold(*first, |previous, value| {
        alpha * value + (1.0 - alpha) * previous
    })
}

fn normalized_trend(values: &[f64], window: usize) -> f64 {
    let values = &values[values.len().saturating_sub(window)..];
    if values.len() < 4 {
        return 0.0;
    }
    let n = values.len() as f64;
    let mean_x = (n - 1.0) / 2.0;
    let mean_y = values.iter().sum::<f64>() / n;
    let denominator: f64 = (0..values.len())
        .map(|index| (index as f64 - mean_x).powi(2))
        .sum();
    if denominator == 0.0 {
        return 0.0;
    }
    let slope = values
        .iter()
        .enumerate()
        .map(|(index, value)| (index as f64 - mean_x) * (value - mean_y))
        .sum::<f64>()
        / denominator;
    let scale = if mean_y == 0.0 { 1.0 } else { mean_y.abs() };
    (slope / scale * 10_000.0).round() / 10_000.0
}

fn score_multivariate_metrics(
    current: &BTreeMap<String, f64>,
    history: &BTreeMap<String, Vec<f64>>,
) -> Option<MultivariateMetricResult> {
    let metric_values: Vec<_> = history
        .iter()
        .filter_map(|(name, values)| {
            current
                .get(name)
                .filter(|_| values.len() >= 3)
                .map(|value| (name, values.as_slice(), *value))
        })
        .take(MAX_MULTIVARIATE_METRICS)
        .collect();
    if metric_values.len() < 2 {
        return None;
    }

    let sample_count = metric_values
        .iter()
        .map(|(_, values, _)| values.len())
        .min()?;
    if sample_count < 3 {
        return None;
    }
    let dimensions = metric_values.len();
    let mut scaled_history = vec![vec![0.0; dimensions]; sample_count];
    let mut scaled_current = vec![0.0; dimensions];
    for (column, (_, values, current_value)) in metric_values.iter().enumerate() {
        let aligned = &values[values.len() - sample_count..];
        let scale = aligned
            .iter()
            .fold(current_value.abs().max(1.0), |maximum, value| {
                maximum.max(value.abs())
            });
        for (row, value) in aligned.iter().enumerate() {
            scaled_history[row][column] = *value / scale;
        }
        scaled_current[column] = *current_value / scale;
    }

    let means: Vec<f64> = (0..dimensions)
        .map(|column| {
            scaled_history.iter().map(|row| row[column]).sum::<f64>() / sample_count as f64
        })
        .collect();
    let mut covariance = vec![vec![0.0; dimensions]; dimensions];
    for left in 0..dimensions {
        for right in 0..dimensions {
            covariance[left][right] = scaled_history
                .iter()
                .map(|row| (row[left] - means[left]) * (row[right] - means[right]))
                .sum::<f64>()
                / (sample_count - 1) as f64;
        }
        covariance[left][left] += covariance[left][left].abs().max(1.0e-8) * 1.0e-6;
    }
    let inverse = invert_matrix(&covariance)?;
    let difference: Vec<f64> = scaled_current
        .iter()
        .zip(&means)
        .map(|(value, mean)| value - mean)
        .collect();
    let mut distance_squared = 0.0;
    for left in 0..dimensions {
        for right in 0..dimensions {
            distance_squared += difference[left] * inverse[left][right] * difference[right];
        }
    }
    if !distance_squared.is_finite() {
        return None;
    }

    Some(MultivariateMetricResult {
        metrics: metric_values
            .iter()
            .map(|(name, _, _)| (*name).clone())
            .collect(),
        sample_count,
        mahalanobis_distance: distance_squared.max(0.0).sqrt(),
        regularized: true,
    })
}

fn invert_matrix(matrix: &[Vec<f64>]) -> Option<Vec<Vec<f64>>> {
    let dimension = matrix.len();
    if dimension == 0 || matrix.iter().any(|row| row.len() != dimension) {
        return None;
    }
    let mut augmented = vec![vec![0.0; dimension * 2]; dimension];
    for row in 0..dimension {
        augmented[row][..dimension].copy_from_slice(&matrix[row]);
        augmented[row][dimension + row] = 1.0;
    }

    for column in 0..dimension {
        let pivot_row = (column..dimension).max_by(|left, right| {
            augmented[*left][column]
                .abs()
                .total_cmp(&augmented[*right][column].abs())
        })?;
        if augmented[pivot_row][column].abs() < 1.0e-15 {
            return None;
        }
        augmented.swap(column, pivot_row);
        let pivot = augmented[column][column];
        for value in &mut augmented[column] {
            *value /= pivot;
        }
        for row in 0..dimension {
            if row == column {
                continue;
            }
            let factor = augmented[row][column];
            for entry in 0..dimension * 2 {
                augmented[row][entry] -= factor * augmented[column][entry];
            }
        }
    }

    Some(
        augmented
            .into_iter()
            .map(|row| row[dimension..].to_vec())
            .collect(),
    )
}

fn current_metrics(
    baseline: Option<&SystemBaseline>,
    processes: &[ProcessRecord],
    processes_supplied: bool,
    connections: &[ConnectionRecord],
    connections_supplied: bool,
    persistence: &[PersistenceEntry],
    persistence_supplied: bool,
    events: Option<&EventSummary>,
    finding_count: usize,
) -> BTreeMap<String, f64> {
    let mut metrics = BTreeMap::new();
    if processes_supplied {
        metrics.insert(
            "total_processes".to_string(),
            baseline
                .and_then(|value| value.process_count)
                .map_or(processes.len() as f64, f64::from),
        );
    }
    if connections_supplied {
        metrics.insert("total_connections".to_string(), connections.len() as f64);
        metrics.insert(
            "listening_ports".to_string(),
            connections
                .iter()
                .filter(|connection| connection.status.eq_ignore_ascii_case("listen"))
                .count() as f64,
        );
    }
    if let Some(value) = baseline.and_then(|value| value.ram_used_percent) {
        metrics.insert("memory_used_percent".to_string(), value);
    }
    if let Some(value) = baseline.and_then(|value| value.thread_count) {
        metrics.insert("total_threads".to_string(), f64::from(value));
    }
    if let Some(value) = baseline.and_then(|value| value.disk_count) {
        metrics.insert("disk_count".to_string(), f64::from(value));
    }
    if let Some(value) = baseline.and_then(|value| value.network_bytes_sent) {
        metrics.insert("network_bytes_sent".to_string(), value as f64);
    }
    if let Some(value) = baseline.and_then(|value| value.network_bytes_received) {
        metrics.insert("network_bytes_received".to_string(), value as f64);
    }
    if let Some(value) = baseline.and_then(|value| value.network_errors) {
        metrics.insert("network_errors".to_string(), value as f64);
    }
    if persistence_supplied {
        metrics.insert("persistence_entries".to_string(), persistence.len() as f64);
    }
    if let Some(events) = events {
        metrics.insert("failed_logons".to_string(), events.failed_logons as f64);
        metrics.insert(
            "new_local_accounts".to_string(),
            events.new_local_accounts as f64,
        );
    }
    let denominator = processes.len() + connections.len() + persistence.len();
    if denominator > 0 {
        metrics.insert(
            "flagged_ratio".to_string(),
            finding_count as f64 / denominator as f64,
        );
    }
    metrics
}

fn baseline_summary(baseline: Option<&SystemBaseline>, processes: &[ProcessRecord]) -> String {
    let Some(baseline) = baseline else {
        return format!(
            "Host metadata supplied; system telemetry is not included. {} process records available to other layers.",
            processes.len()
        );
    };
    let process_count = baseline
        .process_count
        .map_or(processes.len(), |value| value as usize);
    let mut parts = vec![format!("{process_count} processes")];
    if let Some(cores) = baseline.logical_cpu_cores {
        parts.push(format!("{cores} logical CPU cores"));
    }
    if let Some(threads) = baseline.thread_count {
        parts.push(format!("{threads} threads"));
    }
    if let Some(ram) = baseline.ram_used_percent {
        parts.push(format!("RAM {:.1}% used", ram));
    }
    if let Some(disks) = baseline.disk_count {
        parts.push(format!("{disks} disks"));
    }
    if let (Some(total), Some(free)) = (baseline.disk_total_bytes, baseline.disk_free_bytes) {
        parts.push(format!(
            "disk {:.1}% free",
            free as f64 * 100.0 / total.max(1) as f64
        ));
    }
    if let Some(sent) = baseline.network_bytes_sent {
        parts.push(format!("{sent} network bytes sent"));
    }
    if let Some(received) = baseline.network_bytes_received {
        parts.push(format!("{received} network bytes received"));
    }
    if let Some(errors) = baseline.network_errors {
        parts.push(format!("{errors} network errors"));
    }
    parts.join(" · ")
}

fn process_summary(processes: &[ProcessRecord]) -> String {
    let with_paths = processes
        .iter()
        .filter(|process| process.image_path.is_some())
        .count();
    let with_commands = processes
        .iter()
        .filter(|process| process.command_line.is_some())
        .count();
    format!(
        "{} supplied process records; {} image paths and {} command strings analyzed as text only.",
        processes.len(),
        with_paths,
        with_commands
    )
}

fn connection_summary(connections: &[ConnectionRecord]) -> String {
    let listening = connections
        .iter()
        .filter(|connection| connection.status.eq_ignore_ascii_case("listen"))
        .count();
    let established = connections
        .iter()
        .filter(|connection| connection.status.eq_ignore_ascii_case("established"))
        .count();
    format!(
        "{} supplied socket records; {listening} listening and {established} established.",
        connections.len()
    )
}

fn posture_summary(score: Option<f64>, grade: Option<&str>, fields: usize) -> String {
    match (score, grade) {
        (Some(score), Some(grade)) => {
            format!(
                "Read-only posture estimate {score:.1}/100 ({grade}); {fields}/{POSTURE_EXPECTED_FIELDS} supported security fields supplied."
            )
        }
        _ => "Security-control evidence was not supplied.".to_string(),
    }
}

fn persistence_summary(entries: &[PersistenceEntry], findings: usize) -> String {
    format!(
        "{} supplied persistence records; {findings} met the source-inspired review threshold. No entry was changed.",
        entries.len()
    )
}

fn findings_for_layer(findings: &[ReviewFinding], layer: &str) -> usize {
    findings
        .iter()
        .filter(|finding| finding.layer == layer)
        .count()
}

fn availability(supplied: bool) -> String {
    if supplied {
        "available".to_string()
    } else {
        "not_supplied".to_string()
    }
}

fn security_status(supplied: bool, coverage: usize) -> String {
    if !supplied {
        "not_supplied".to_string()
    } else if coverage < POSTURE_EXPECTED_FIELDS {
        "partial".to_string()
    } else {
        "available".to_string()
    }
}

fn posture_grade(score: f64) -> &'static str {
    grade_for_score(score)
}

fn grade_for_score(score: f64) -> &'static str {
    if score >= 90.0 {
        "A"
    } else if score >= 80.0 {
        "B"
    } else if score >= 65.0 {
        "C"
    } else if score >= 50.0 {
        "D"
    } else {
        "F"
    }
}

fn severity_for_score(score: f64) -> &'static str {
    if score >= 6.0 {
        "high"
    } else if score >= 3.0 {
        "medium"
    } else {
        "low"
    }
}

fn diminishing_score(weights: impl IntoIterator<Item = f64>) -> f64 {
    let mut values: Vec<_> = weights.into_iter().collect();
    values.sort_by(f64::total_cmp);
    values.reverse();
    let mut multiplier = 1.0;
    let mut total = 0.0;
    for value in values {
        total += value * multiplier;
        multiplier *= 0.75;
    }
    total.min(10.0)
}

fn persistence_source_weight(source: PersistenceSource) -> (f64, Option<&'static str>) {
    match source {
        PersistenceSource::WmiSubscription => (3.5, Some("T1546.003")),
        PersistenceSource::IfeoDebugger => (3.0, Some("T1546.012")),
        PersistenceSource::AppinitDll => (3.0, Some("T1546.010")),
        PersistenceSource::Winlogon => (2.5, Some("T1547.004")),
        PersistenceSource::LsaPackage => (2.5, Some("T1547.005")),
        PersistenceSource::BitsJob => (2.0, Some("T1197")),
        PersistenceSource::ComHijack => (2.5, Some("T1546.015")),
        PersistenceSource::Service => (1.5, Some("T1543.003")),
        PersistenceSource::ScheduledTask => (1.5, Some("T1053.005")),
        PersistenceSource::RunKey => (1.0, Some("T1547.001")),
        PersistenceSource::StartupFolder => (1.0, Some("T1547.001")),
        PersistenceSource::PowershellProfile => (1.5, Some("T1546.013")),
    }
}

fn persistence_source_name(source: PersistenceSource) -> &'static str {
    match source {
        PersistenceSource::RunKey => "run_key",
        PersistenceSource::StartupFolder => "startup_folder",
        PersistenceSource::ScheduledTask => "scheduled_task",
        PersistenceSource::Service => "service",
        PersistenceSource::Winlogon => "winlogon",
        PersistenceSource::IfeoDebugger => "ifeo_debugger",
        PersistenceSource::AppinitDll => "appinit_dll",
        PersistenceSource::LsaPackage => "lsa_package",
        PersistenceSource::WmiSubscription => "wmi_subscription",
        PersistenceSource::BitsJob => "bits_job",
        PersistenceSource::ComHijack => "com_hijack",
        PersistenceSource::PowershellProfile => "powershell_profile",
    }
}

fn ip_scope(value: &str) -> &'static str {
    let Ok(ip) = value.parse::<IpAddr>() else {
        return "unknown";
    };
    match ip {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            if ip.is_loopback() {
                "loopback"
            } else if ip.is_private() {
                "private"
            } else if ip.is_link_local() {
                "link_local"
            } else if ip.is_multicast() || ip.is_unspecified() || octets[0] == 0 {
                "non_public"
            } else {
                "public"
            }
        }
        IpAddr::V6(ip) => {
            if ip.is_loopback() {
                "loopback"
            } else if ip.is_unique_local() || ip.is_unicast_link_local() {
                "private"
            } else if ip.is_multicast() || ip.is_unspecified() {
                "non_public"
            } else {
                "public"
            }
        }
    }
}

fn is_sensitive_port(port: u16) -> bool {
    matches!(
        port,
        21 | 22 | 23 | 135 | 139 | 445 | 3389 | 5985 | 5986 | 5900
    )
}

fn is_suspicious_port(port: u16) -> bool {
    matches!(
        port,
        1080 | 1337
            | 31337
            | 4444
            | 4445
            | 5554
            | 5555
            | 6666
            | 6667
            | 6668
            | 6669
            | 8888
            | 8889
            | 9001
            | 9030
            | 9050
            | 9150
            | 12345
            | 27374
            | 25565
    )
}

fn is_tor_port(port: u16) -> bool {
    matches!(port, 9001 | 9030 | 9050 | 9150)
}

fn is_common_port(port: u16) -> bool {
    matches!(
        port,
        20 | 21
            | 22
            | 25
            | 53
            | 80
            | 110
            | 123
            | 143
            | 443
            | 445
            | 465
            | 587
            | 993
            | 995
            | 3389
            | 8080
            | 8443
    )
}

fn has_writable_path_component(path: &str) -> bool {
    path.split(['/', '\\']).any(|component| {
        matches!(
            component,
            "downloads"
                | "temp"
                | "tmp"
                | "appdata"
                | "desktop"
                | "documents"
                | "public"
                | "programdata"
                | "$recycle.bin"
                | "perflogs"
        )
    })
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

fn ends_with_any(haystack: &str, suffixes: &[&str]) -> bool {
    suffixes.iter().any(|suffix| {
        haystack.ends_with(suffix)
            || haystack
                .rsplit(['/', '\\'])
                .next()
                .is_some_and(|name| name == *suffix)
    })
}

fn safe_text(value: &str, max_len: usize) -> String {
    value
        .chars()
        .filter(|character| !character.is_control())
        .take(max_len)
        .collect()
}

fn valid_text(value: &str, max_len: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max_len && !value.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample() -> serde_json::Value {
        json!({
            "schema_version": "1.0",
            "captured_at_unix_ms": 1000,
            "host": { "os": "Windows 11", "architecture": "x86_64" },
            "system_baseline": {
                "logical_cpu_cores": 8,
                "physical_cpu_cores": 4,
                "uptime_hours": 48.0,
                "ram_total_bytes": 17179869184_u64,
                "ram_available_bytes": 8589934592_u64,
                "ram_used_percent": 50.0,
                "process_count": 2,
                "thread_count": 30,
                "disk_count": 1,
                "disk_total_bytes": 1000,
                "disk_free_bytes": 500,
                "network_interface_count": 1,
                "network_interfaces_up": 1
            },
            "processes": [
                {
                    "name": "powershell.exe",
                    "image_path": "C:\\Users\\Public\\Downloads\\powershell.exe",
                    "parent_name": "winword.exe",
                    "command_line": "powershell.exe -EncodedCommand AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "signature_status": "invalid"
                },
                {
                    "name": "svchost.exe",
                    "image_path": "C:\\Users\\Public\\svchost.exe"
                }
            ],
            "network_connections": [
                { "status": "established", "remote_ip": "8.8.8.8", "remote_port": 4444, "local_port": 50100, "process_name": "sample.exe" },
                { "status": "established", "remote_ip": "8.8.8.8", "remote_port": 4444, "local_port": 50101, "process_name": "sample.exe" },
                { "status": "established", "remote_ip": "8.8.8.8", "remote_port": 4444, "local_port": 50102, "process_name": "sample.exe" },
                { "status": "listen", "local_port": 445, "process_name": "services.exe" }
            ],
            "security_controls": {
                "defender": {
                    "antivirus_enabled": false,
                    "realtime_protection_enabled": false,
                    "behavior_monitor_enabled": true,
                    "tamper_protection_enabled": false
                },
                "prefs": {
                    "maps_enabled": true,
                    "pua_protection_enabled": true,
                    "asr_block_rules": 6,
                    "controlled_folder_access_enabled": true,
                    "network_protection_enabled": true
                },
                "firewall_profiles": [
                    { "name": "Public", "enabled": false, "default_inbound_action": "allow" }
                ],
                "hardening": {
                    "lsa_protection_enabled": true,
                    "credential_guard_enabled": true,
                    "wdigest_credentials_enabled": false,
                    "lm_compatibility_level": 5,
                    "smb1_enabled": false,
                    "script_block_logging_enabled": true,
                    "uac_enabled": true,
                    "rdp_enabled": false,
                    "secure_boot_enabled": true,
                    "tpm_present": true
                }
            },
            "persistence_entries": [
                {
                    "name": "Updater",
                    "source": "run_key",
                    "target_path": "C:\\Users\\Public\\AppData\\updater.exe",
                    "command": "powershell -EncodedCommand AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "enabled": true
                },
                {
                    "name": "Task",
                    "source": "scheduled_task",
                    "target_path": "C:\\Program Files\\task.exe",
                    "enabled": true
                }
            ],
            "event_summary": { "window_hours": 24, "failed_logons": 30, "new_local_accounts": 1 },
            "event_records": [
                {
                    "category": "security_event",
                    "event_id": 1102
                }
            ],
            "metric_history": {
                "total_processes": [10.0, 11.0, 9.0, 12.0, 10.0],
                "memory_used_percent": [40.0, 42.0, 41.0, 43.0, 39.0]
            }
        })
    }

    #[test]
    fn comprehensive_review_runs_all_five_basic_layers_and_advanced_modules() {
        let report = analyze_review_json(sample().to_string().as_bytes())
            .expect("snapshot should be reviewed");
        let layer_ids: Vec<_> = report
            .basic_layers
            .iter()
            .map(|layer| layer.id.as_str())
            .collect();
        assert_eq!(
            layer_ids,
            [
                "system_baseline",
                "process_review",
                "network_review",
                "security_posture",
                "persistence_audit"
            ]
        );
        let module_ids: Vec<_> = report
            .advanced_modules
            .iter()
            .map(|module| module.id.as_str())
            .collect();
        assert_eq!(
            module_ids,
            [
                "statistical_anomaly",
                "mitre_mapper",
                "memory_forensics",
                "sigma_engine",
                "pe_analyzer",
                "threat_intel",
                "deepseek_agent",
                "etw_consumer",
                "deep_analyze"
            ]
        );
        assert!(report
            .basic_layers
            .iter()
            .all(|layer| layer.status != "not_supplied"));
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.rule_id == "process_encoded_command"));
        let network_signal = report
            .findings
            .iter()
            .find(|finding| finding.rule_id == "network_suspicious_remote_port")
            .expect("suspicious remote port should be the primary network signal");
        assert!(network_signal
            .evidence
            .iter()
            .any(|item| item.contains("network_public_remote")));
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.rule_id == "defender_antivirus_disabled"));
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.rule_id == "persistence_entry_review"));
        assert!(report.is_digest_valid().expect("digest serialization"));
        for finding in &report.findings {
            for technique in &finding.mitre_techniques {
                assert!(
                    technique_info(technique).is_some(),
                    "unmapped curated technique {technique}"
                );
            }
        }
    }

    #[test]
    fn packaged_comprehensive_fixture_runs_full_offline_path_without_echoing_text() {
        let report = analyze_review_json(include_bytes!(
            "../../cyber_security_source/cyber_security_review_snapshot.example.json"
        ))
        .expect("packaged review fixture should be valid");
        assert!(report.complete);
        assert_eq!(report.basic_layers.len(), 5);
        assert_eq!(report.advanced_modules.len(), 9);
        assert!(!report.metrics.is_empty());
        assert!(report.multivariate_metrics.is_some());
        assert!(report.sigma.match_count > 0);
        assert!(report
            .deep_analysis
            .correlated_techniques
            .iter()
            .any(|technique| {
                technique.technique_id == "T1562.001" && technique.source_layers.len() >= 2
            }));
        let rendered = serde_json::to_string(&report).expect("report should serialize");
        assert!(!rendered.contains("REDACTED-SYNTHETIC-EVIDENCE"));
    }

    #[test]
    fn statistical_scoring_reports_z_percentile_mad_ewma_and_trend() {
        let history = BTreeMap::from([("m".to_string(), vec![1.0, 1.0, 1.0, 1.0, 1.0, 1.0])]);
        let current = BTreeMap::from([("m".to_string(), 9.0)]);
        let result = score_metrics(&current, &history);
        assert_eq!(result.len(), 1);
        assert!(result[0].anomalous);
        assert!(result[0].robust_anomalous);
        assert_eq!(result[0].percentile_rank, 100.0);
        assert!(result[0].z_score_infinite);
        assert!(result[0].modified_z_infinite);
        assert_eq!(result[0].ewma, 1.0);
    }

    #[test]
    fn multivariate_scoring_handles_aligned_collinear_series() {
        let current = BTreeMap::from([("a".to_string(), 6.0), ("b".to_string(), 12.0)]);
        let history = BTreeMap::from([
            ("a".to_string(), vec![1.0, 2.0, 3.0, 4.0]),
            ("b".to_string(), vec![2.0, 4.0, 6.0, 8.0]),
        ]);
        let result = score_multivariate_metrics(&current, &history)
            .expect("two aligned metric series should be scored");
        assert_eq!(result.sample_count, 4);
        assert_eq!(result.metrics, vec!["a".to_string(), "b".to_string()]);
        assert!(result.mahalanobis_distance.is_finite());
        assert!(result.mahalanobis_distance > 0.0);
        assert!(result.regularized);
    }

    #[test]
    fn sigma_rules_match_supplied_normalized_events_without_echoing_them() {
        let mut snapshot = sample();
        snapshot["event_records"] = json!([
            {
                "category": "process_creation",
                "image": "C:\\Windows\\System32\\powershell.exe",
                "parent_image": "C:\\Program Files\\Microsoft Office\\WINWORD.EXE",
                "command_line": "powershell.exe -EncodedCommand SECRET_VALUE"
            },
            { "category": "security_event", "event_id": 1102 }
        ]);
        let report = analyze_review_json(snapshot.to_string().as_bytes())
            .expect("snapshot should be reviewed");
        assert!(report.sigma.match_count >= 3);
        assert!(report
            .sigma
            .matches
            .iter()
            .any(|item| item.rule_id == "acd-001"));
        assert!(report
            .sigma
            .matches
            .iter()
            .any(|item| item.rule_id == "acd-013"));
        assert!(report
            .sigma
            .matches
            .iter()
            .any(|item| item.rule_id == "acd-016"));
        let rendered = serde_json::to_string(&report).unwrap();
        assert!(!rendered.contains("SECRET_VALUE"));
    }

    #[test]
    fn invalid_snapshot_fields_and_oversized_histories_are_rejected() {
        let mut invalid = sample();
        invalid["processes"][0]["unexpected"] = json!("value");
        let error = analyze_review_json(invalid.to_string().as_bytes())
            .expect_err("unknown fields must be rejected");
        assert!(error.contains("unknown field"));

        let history = BTreeMap::from([("m".to_string(), vec![1.0; MAX_METRIC_SAMPLES + 1])]);
        assert!(validate_metric_history(&history).is_err());
    }

    #[test]
    fn incomplete_scans_do_not_claim_full_layer_coverage() {
        let mut snapshot = sample();
        snapshot
            .as_object_mut()
            .unwrap()
            .remove("network_connections");
        let report = analyze_review_json(snapshot.to_string().as_bytes())
            .expect("partial snapshot should still be reportable");
        let network = report
            .basic_layers
            .iter()
            .find(|layer| layer.id == "network_review")
            .unwrap();
        assert_eq!(network.status, "not_supplied");
        assert!(!report.complete);
        assert!(report
            .inventory
            .collection_warnings
            .contains(&"network_connection_records_not_supplied".to_string()));
    }

    #[test]
    fn posture_coverage_counts_reported_fields_not_profile_rows() {
        let mut snapshot = sample();
        snapshot["security_controls"] = json!({
            "firewall_profiles": [{ "name": "Private" }]
        });
        let report = analyze_review_json(snapshot.to_string().as_bytes())
            .expect("partial posture evidence should be reportable");
        let posture = report
            .basic_layers
            .iter()
            .find(|layer| layer.id == "security_posture")
            .expect("security posture layer should exist");
        assert_eq!(posture.records_seen, 0);
        assert_eq!(posture.status, "partial");
        assert!(posture.summary.contains("0/38"));
    }

    #[test]
    fn source_inspired_helpers_score_ports_persistence_and_mitre_mapping() {
        assert!(is_sensitive_port(445));
        assert!(is_suspicious_port(4444));
        assert_eq!(ip_scope("8.8.8.8"), "public");
        assert_eq!(ip_scope("127.0.0.1"), "loopback");
        assert!(map_rule_to_techniques("process_encoded_command").contains(&"T1027".to_string()));
        assert_eq!(
            persistence_source_weight(PersistenceSource::WmiSubscription).0,
            3.5
        );
        assert_eq!(severity_for_score(6.0), "high");
    }
}
