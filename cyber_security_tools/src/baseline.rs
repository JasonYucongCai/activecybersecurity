use crate::scanner::{read_local_file_limited, sha256_hex, Artifact, ScanReport};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const MAX_REPORT_BYTES: u64 = 16 * 1024 * 1024;
const REPORT_SCHEMA_VERSION: &str = "1.0";
const TOOL_NAME: &str = "iws-cyber-security";

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct BaselineDiffReport {
    pub schema_version: String,
    pub tool: String,
    pub baseline_digest_sha256: String,
    pub current_digest_sha256: String,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
    pub unverifiable: Vec<String>,
    pub unchanged_count: usize,
    pub complete: bool,
    pub notes: Vec<String>,
    pub digest_sha256: String,
}

impl BaselineDiffReport {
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
            baseline_digest_sha256: &'a str,
            current_digest_sha256: &'a str,
            added: &'a [String],
            removed: &'a [String],
            changed: &'a [String],
            unverifiable: &'a [String],
            unchanged_count: usize,
            complete: bool,
            notes: &'a [String],
        }

        serde_json::to_vec(&Payload {
            schema_version: &self.schema_version,
            tool: &self.tool,
            baseline_digest_sha256: &self.baseline_digest_sha256,
            current_digest_sha256: &self.current_digest_sha256,
            added: &self.added,
            removed: &self.removed,
            changed: &self.changed,
            unverifiable: &self.unverifiable,
            unchanged_count: self.unchanged_count,
            complete: self.complete,
            notes: &self.notes,
        })
    }
}

pub fn read_scan_report(path: &Path) -> Result<ScanReport, String> {
    let bytes = read_local_file_limited(path, MAX_REPORT_BYTES)?;
    let report: ScanReport = serde_json::from_slice(&bytes)
        .map_err(|error| format!("local report {} is invalid: {error}", path.display()))?;
    validate_scan_report(&report)?;
    Ok(report)
}

pub fn compare_reports(
    baseline: &ScanReport,
    current: &ScanReport,
) -> Result<BaselineDiffReport, String> {
    validate_scan_report(baseline)?;
    validate_scan_report(current)?;

    let baseline_artifacts = artifact_map(baseline)?;
    let current_artifacts = artifact_map(current)?;
    let all_paths: BTreeSet<&str> = baseline_artifacts
        .keys()
        .chain(current_artifacts.keys())
        .copied()
        .collect();
    let both_complete = baseline.complete && current.complete;

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    let mut unverifiable = Vec::new();
    let mut unchanged_count = 0usize;

    for path in all_paths {
        match (
            baseline_artifacts.get(path).copied(),
            current_artifacts.get(path).copied(),
        ) {
            (None, Some(_)) if both_complete => added.push(path.to_string()),
            (Some(_), None) if both_complete => removed.push(path.to_string()),
            (None, Some(_)) | (Some(_), None) => unverifiable.push(path.to_string()),
            (Some(old), Some(new)) => match (&old.sha256, &new.sha256) {
                (Some(old_hash), Some(new_hash)) if old_hash == new_hash => {
                    unchanged_count += 1;
                }
                (Some(_), Some(_)) => changed.push(path.to_string()),
                _ => unverifiable.push(path.to_string()),
            },
            (None, None) => unreachable!("all_paths is the union of both artifact maps"),
        }
    }

    let mut notes = vec![
        "Differences are local review signals, not a malware verdict.".to_string(),
        "A missing path is classified as added or removed only when both scans are complete."
            .to_string(),
    ];
    if !both_complete {
        notes.push(
            "At least one scan is incomplete; absence-based changes are reported as unverifiable."
                .to_string(),
        );
    }
    if !unverifiable.is_empty() {
        notes.push("One or more files could not be compared by verified SHA-256.".to_string());
    }

    let complete = both_complete && unverifiable.is_empty();
    let mut report = BaselineDiffReport {
        schema_version: REPORT_SCHEMA_VERSION.to_string(),
        tool: TOOL_NAME.to_string(),
        baseline_digest_sha256: baseline.digest_sha256.clone(),
        current_digest_sha256: current.digest_sha256.clone(),
        added,
        removed,
        changed,
        unverifiable,
        unchanged_count,
        complete,
        notes,
        digest_sha256: String::new(),
    };
    report
        .seal()
        .map_err(|error| format!("cannot seal baseline difference report: {error}"))?;
    Ok(report)
}

fn validate_scan_report(report: &ScanReport) -> Result<(), String> {
    if report.schema_version != REPORT_SCHEMA_VERSION || report.tool != TOOL_NAME {
        return Err("report schema or tool identity is unsupported".to_string());
    }
    if !report
        .is_digest_valid()
        .map_err(|error| format!("cannot verify report digest: {error}"))?
    {
        return Err("report SHA-256 digest does not match its contents".to_string());
    }
    Ok(())
}

fn artifact_map(report: &ScanReport) -> Result<BTreeMap<&str, &Artifact>, String> {
    let mut artifacts = BTreeMap::new();
    for artifact in &report.artifacts {
        if artifacts
            .insert(artifact.relative_path.as_str(), artifact)
            .is_some()
        {
            return Err(format!(
                "report contains duplicate relative path {:?}",
                artifact.relative_path
            ));
        }
    }
    Ok(artifacts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::{HashStatus, InventorySummary, ScanConfig, ScanWarning};

    fn report(artifacts: Vec<Artifact>, complete: bool) -> ScanReport {
        let mut report = ScanReport {
            schema_version: REPORT_SCHEMA_VERSION.to_string(),
            tool: TOOL_NAME.to_string(),
            captured_at_unix_ms: 1,
            scope: "operator_selected_local_directory".to_string(),
            limits: ScanConfig::default(),
            inventory: InventorySummary {
                entries_seen: artifacts.len(),
                directories_seen: 1,
                files_seen: artifacts.len(),
                files_hashed: artifacts
                    .iter()
                    .filter(|artifact| artifact.sha256.is_some())
                    .count(),
                files_unhashed: artifacts
                    .iter()
                    .filter(|artifact| artifact.sha256.is_none())
                    .count(),
                links_skipped: 0,
                special_entries_skipped: 0,
                bytes_observed: 0,
                bytes_hashed: 0,
                truncated: !complete,
                warnings: if complete {
                    Vec::<ScanWarning>::new()
                } else {
                    vec![ScanWarning {
                        code: "fixture_partial".to_string(),
                        relative_path: None,
                    }]
                },
            },
            artifacts,
            findings: Vec::new(),
            complete,
            review_required: false,
            digest_sha256: String::new(),
        };
        report.seal().expect("fixture digest should serialize");
        report
    }

    fn artifact(path: &str, hash: Option<&str>) -> Artifact {
        Artifact {
            relative_path: path.to_string(),
            size_bytes: 10,
            modified_unix_ms: Some(1),
            sha256: hash.map(str::to_string),
            hash_status: if hash.is_some() {
                HashStatus::Computed
            } else {
                HashStatus::SkippedFileSize
            },
        }
    }

    #[test]
    fn compares_verified_local_reports() {
        let baseline = report(
            vec![
                artifact("same.txt", Some("a")),
                artifact("old.txt", Some("b")),
            ],
            true,
        );
        let current = report(
            vec![
                artifact("same.txt", Some("a")),
                artifact("changed.txt", Some("c")),
                artifact("old.txt", Some("d")),
            ],
            true,
        );
        let diff = compare_reports(&baseline, &current).expect("comparison should succeed");
        assert_eq!(diff.added, vec!["changed.txt"]);
        assert_eq!(diff.changed, vec!["old.txt"]);
        assert!(diff.removed.is_empty());
        assert_eq!(diff.unchanged_count, 1);
        assert!(diff
            .is_digest_valid()
            .expect("diff digest should serialize"));
    }

    #[test]
    fn incomplete_scans_do_not_claim_absence_based_changes() {
        let baseline = report(vec![artifact("old.txt", Some("a"))], false);
        let current = report(vec![artifact("new.txt", Some("b"))], true);
        let diff = compare_reports(&baseline, &current).expect("comparison should succeed");
        assert!(diff.added.is_empty());
        assert!(diff.removed.is_empty());
        assert_eq!(diff.unverifiable, vec!["new.txt", "old.txt"]);
        assert!(!diff.complete);
    }

    #[test]
    fn rejects_tampered_scan_reports() {
        let mut baseline = report(vec![artifact("a.txt", Some("a"))], true);
        baseline.artifacts[0].sha256 = Some("tampered".to_string());
        let current = report(vec![artifact("a.txt", Some("a"))], true);
        let error = compare_reports(&baseline, &current)
            .expect_err("tampered reports must not be compared");
        assert!(error.contains("digest"));
    }
}
