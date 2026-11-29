use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_ALLOWED_ENTRIES: usize = 100_000;
const MAX_ALLOWED_FILES: usize = 50_000;
const MAX_ALLOWED_DEPTH: usize = 64;
const MAX_ALLOWED_FILE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_ALLOWED_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_ALLOWED_DURATION_MS: u64 = 600_000;
const REPORT_SCHEMA_VERSION: &str = "1.0";
const TOOL_NAME: &str = "iws-cyber-security";

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ScanConfig {
    pub max_entries: usize,
    pub max_files: usize,
    pub max_depth: usize,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    pub max_duration_ms: u64,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_entries: 50_000,
            max_files: 10_000,
            max_depth: 16,
            max_file_bytes: 64 * 1024 * 1024,
            max_total_bytes: 512 * 1024 * 1024,
            max_duration_ms: 600_000,
        }
    }
}

impl ScanConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.max_entries == 0 || self.max_entries > MAX_ALLOWED_ENTRIES {
            return Err(format!(
                "max_entries must be between 1 and {MAX_ALLOWED_ENTRIES}"
            ));
        }
        if self.max_files == 0 || self.max_files > MAX_ALLOWED_FILES {
            return Err(format!(
                "max_files must be between 1 and {MAX_ALLOWED_FILES}"
            ));
        }
        if self.max_depth > MAX_ALLOWED_DEPTH {
            return Err(format!("max_depth must not exceed {MAX_ALLOWED_DEPTH}"));
        }
        if self.max_file_bytes == 0 || self.max_file_bytes > MAX_ALLOWED_FILE_BYTES {
            return Err(format!(
                "max_file_bytes must be between 1 and {MAX_ALLOWED_FILE_BYTES}"
            ));
        }
        if self.max_total_bytes == 0 || self.max_total_bytes > MAX_ALLOWED_TOTAL_BYTES {
            return Err(format!(
                "max_total_bytes must be between 1 and {MAX_ALLOWED_TOTAL_BYTES}"
            ));
        }
        if self.max_duration_ms == 0 || self.max_duration_ms > MAX_ALLOWED_DURATION_MS {
            return Err(format!(
                "max_duration_ms must be between 1 and {MAX_ALLOWED_DURATION_MS}"
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ScanReport {
    pub schema_version: String,
    pub tool: String,
    pub captured_at_unix_ms: u64,
    pub scope: String,
    pub limits: ScanConfig,
    pub inventory: InventorySummary,
    pub artifacts: Vec<Artifact>,
    pub findings: Vec<Finding>,
    pub complete: bool,
    pub review_required: bool,
    pub digest_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct InventorySummary {
    pub entries_seen: usize,
    pub directories_seen: usize,
    pub files_seen: usize,
    pub files_hashed: usize,
    pub files_unhashed: usize,
    pub links_skipped: usize,
    pub special_entries_skipped: usize,
    pub bytes_observed: u64,
    pub bytes_hashed: u64,
    pub truncated: bool,
    pub warnings: Vec<ScanWarning>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ScanWarning {
    pub code: String,
    pub relative_path: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Artifact {
    pub relative_path: String,
    pub size_bytes: u64,
    pub modified_unix_ms: Option<u64>,
    pub sha256: Option<String>,
    pub hash_status: HashStatus,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HashStatus {
    Computed,
    SkippedFileSize,
    SkippedTotalBudget,
    SkippedDuration,
    ReadError,
    ChangedDuringRead,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Finding {
    pub rule_id: String,
    pub severity: String,
    pub confidence: String,
    pub title: String,
    pub rationale: String,
    pub relative_path: String,
    pub sha256: Option<String>,
}

impl ScanReport {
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
            limits: &'a ScanConfig,
            inventory: &'a InventorySummary,
            artifacts: &'a [Artifact],
            findings: &'a [Finding],
            complete: bool,
            review_required: bool,
        }

        serde_json::to_vec(&Payload {
            schema_version: &self.schema_version,
            tool: &self.tool,
            captured_at_unix_ms: self.captured_at_unix_ms,
            scope: &self.scope,
            limits: &self.limits,
            inventory: &self.inventory,
            artifacts: &self.artifacts,
            findings: &self.findings,
            complete: self.complete,
            review_required: self.review_required,
        })
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    format!("{digest:x}")
}

pub fn is_safe_evidence_name(name: &str) -> bool {
    if name.is_empty()
        || name.len() > 128
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return false;
    }
    !matches!(
        name.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

pub fn ensure_local_path(path: &Path) -> Result<PathBuf, String> {
    let supplied = path.to_string_lossy();
    validate_windows_path_syntax(&supplied)?;

    #[cfg(windows)]
    {
        let candidate = if windows_drive_root(&supplied).is_some() {
            PathBuf::from(path)
        } else {
            let normalized = supplied.replace('/', "\\");
            if normalized.starts_with('\\') {
                return Err(
                    "rooted paths must include a local drive letter; UNC/device paths are not allowed"
                        .to_string(),
                );
            }
            let current = std::env::current_dir()
                .map_err(|error| format!("cannot resolve the current local directory: {error}"))?;
            let current_text = current.to_string_lossy();
            validate_windows_path_syntax(&current_text)?;
            let drive_root = windows_drive_root(&current_text).ok_or_else(|| {
                "the current directory is not on a verifiable local drive".to_string()
            })?;
            ensure_local_drive(&drive_root)?;
            current.join(path)
        };

        let candidate_text = candidate.to_string_lossy();
        validate_windows_path_syntax(&candidate_text)?;
        let drive_root = windows_drive_root(&candidate_text)
            .ok_or_else(|| "path must resolve to a local drive-letter volume".to_string())?;
        ensure_local_drive(&drive_root)?;
        reject_reparse_ancestors(&candidate)?;
        Ok(candidate)
    }

    #[cfg(not(windows))]
    {
        let _ = supplied;
        Err("local path verification is supported on Windows only".to_string())
    }
}

pub fn read_local_file_limited(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let local_path = ensure_local_path(path)?;
    let mut file = open_read_only_no_follow(&local_path)
        .map_err(|error| format!("cannot open local file {}: {error}", local_path.display()))?;
    let metadata = file.metadata().map_err(|error| {
        format!(
            "cannot inspect local file {}: {error}",
            local_path.display()
        )
    })?;
    if metadata.len() > max_bytes {
        return Err(format!(
            "local file {} exceeds the {max_bytes}-byte size limit",
            local_path.display()
        ));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.by_ref()
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot read local file {}: {error}", local_path.display()))?;
    if bytes.len() as u64 > max_bytes {
        return Err(format!(
            "local file {} exceeds the {max_bytes}-byte size limit",
            local_path.display()
        ));
    }
    Ok(bytes)
}

pub fn scan_directory(root: &Path, config: ScanConfig) -> Result<ScanReport, String> {
    config.validate()?;
    let root = ensure_local_path(root)?;
    let root_metadata = fs::symlink_metadata(&root)
        .map_err(|error| format!("cannot inspect selected directory: {error}"))?;
    if is_link_or_reparse(&root_metadata) {
        return Err(
            "the selected scan root cannot be a symbolic link or reparse point".to_string(),
        );
    }
    if !root_metadata.is_dir() {
        return Err("the selected scan root is not a directory".to_string());
    }
    let started = Instant::now();
    let deadline = started + Duration::from_millis(config.max_duration_ms);
    let mut state = WalkState {
        root: root.clone(),
        config: config.clone(),
        deadline,
        inventory: InventorySummary {
            entries_seen: 0,
            directories_seen: 1,
            files_seen: 0,
            files_hashed: 0,
            files_unhashed: 0,
            links_skipped: 0,
            special_entries_skipped: 0,
            bytes_observed: 0,
            bytes_hashed: 0,
            truncated: false,
            warnings: Vec::new(),
        },
        artifacts: Vec::new(),
        findings: Vec::new(),
        hashing_stopped: false,
        stop: false,
    };

    walk_directory(&root, Path::new(""), 0, true, &mut state)?;
    state.artifacts.sort_by(|left, right| {
        left.relative_path
            .cmp(&right.relative_path)
            .then_with(|| left.hash_status_name().cmp(right.hash_status_name()))
    });
    state.findings.sort_by(|left, right| {
        left.relative_path
            .cmp(&right.relative_path)
            .then_with(|| left.rule_id.cmp(&right.rule_id))
    });

    let complete = !state.inventory.truncated
        && state.inventory.files_unhashed == 0
        && state.inventory.links_skipped == 0
        && state.inventory.special_entries_skipped == 0
        && state.inventory.warnings.is_empty();
    let mut report = ScanReport {
        schema_version: REPORT_SCHEMA_VERSION.to_string(),
        tool: TOOL_NAME.to_string(),
        captured_at_unix_ms: now_unix_ms()?,
        scope: "operator_selected_local_directory".to_string(),
        limits: config,
        inventory: state.inventory,
        review_required: !state.findings.is_empty(),
        findings: state.findings,
        artifacts: state.artifacts,
        complete,
        digest_sha256: String::new(),
    };
    report
        .seal()
        .map_err(|error| format!("cannot seal scan report: {error}"))?;
    Ok(report)
}

impl Artifact {
    fn hash_status_name(&self) -> &'static str {
        match self.hash_status {
            HashStatus::Computed => "computed",
            HashStatus::SkippedFileSize => "skipped_file_size",
            HashStatus::SkippedTotalBudget => "skipped_total_budget",
            HashStatus::SkippedDuration => "skipped_duration",
            HashStatus::ReadError => "read_error",
            HashStatus::ChangedDuringRead => "changed_during_read",
        }
    }
}

struct WalkState {
    root: PathBuf,
    config: ScanConfig,
    deadline: Instant,
    inventory: InventorySummary,
    artifacts: Vec<Artifact>,
    findings: Vec<Finding>,
    hashing_stopped: bool,
    stop: bool,
}

impl WalkState {
    fn add_warning(&mut self, code: &str, relative_path: Option<String>) {
        if !self
            .inventory
            .warnings
            .iter()
            .any(|warning| warning.code == code)
        {
            self.inventory.warnings.push(ScanWarning {
                code: code.to_string(),
                relative_path,
            });
        }
    }

    fn mark_truncated(&mut self, code: &str, relative_path: Option<String>) {
        self.inventory.truncated = true;
        self.add_warning(code, relative_path);
        self.stop = true;
    }

    fn time_expired(&self) -> bool {
        Instant::now() >= self.deadline
    }
}

fn walk_directory(
    directory: &Path,
    relative_directory: &Path,
    depth: usize,
    is_root: bool,
    state: &mut WalkState,
) -> Result<(), String> {
    if state.stop {
        return Ok(());
    }
    if state.time_expired() {
        state.mark_truncated(
            "duration_limit_reached",
            Some(display_relative(relative_directory)),
        );
        return Ok(());
    }

    let metadata = fs::symlink_metadata(directory)
        .map_err(|error| format!("cannot inspect local directory: {error}"))?;
    if is_link_or_reparse(&metadata) {
        state.inventory.links_skipped += 1;
        return Ok(());
    }

    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if is_root => {
            return Err(format!("cannot read selected directory: {error}"));
        }
        Err(_) => {
            state.add_warning(
                "directory_read_failed",
                Some(display_relative(relative_directory)),
            );
            return Ok(());
        }
    };

    for entry_result in entries {
        if state.stop {
            break;
        }
        if state.time_expired() {
            state.mark_truncated(
                "duration_limit_reached",
                Some(display_relative(relative_directory)),
            );
            break;
        }
        if state.inventory.entries_seen >= state.config.max_entries {
            state.mark_truncated(
                "entry_limit_reached",
                Some(display_relative(relative_directory)),
            );
            break;
        }
        state.inventory.entries_seen += 1;

        let entry = match entry_result {
            Ok(entry) => entry,
            Err(_) => {
                state.add_warning(
                    "directory_entry_unavailable",
                    Some(display_relative(relative_directory)),
                );
                continue;
            }
        };
        let path = entry.path();
        let relative_path = if relative_directory.as_os_str().is_empty() {
            PathBuf::from(entry.file_name())
        } else {
            relative_directory.join(entry.file_name())
        };
        let display_path = display_relative(&relative_path);
        let item_metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(_) => {
                state.add_warning("metadata_read_failed", Some(display_path));
                continue;
            }
        };

        if is_link_or_reparse(&item_metadata) {
            state.inventory.links_skipped += 1;
            continue;
        }
        if item_metadata.is_dir() {
            state.inventory.directories_seen += 1;
            if depth >= state.config.max_depth {
                state.add_warning("depth_limit_reached", Some(display_path));
                state.inventory.truncated = true;
                continue;
            }
            walk_directory(&path, &relative_path, depth + 1, false, state)?;
            continue;
        }
        if !item_metadata.is_file() {
            state.inventory.special_entries_skipped += 1;
            continue;
        }
        if state.inventory.files_seen >= state.config.max_files {
            state.mark_truncated("file_limit_reached", Some(display_path));
            break;
        }

        state.inventory.files_seen += 1;
        let file_size = item_metadata.len();
        state.inventory.bytes_observed = state.inventory.bytes_observed.saturating_add(file_size);
        let modified_unix_ms = modified_unix_ms(&item_metadata);
        let mut artifact = Artifact {
            relative_path: display_path.clone(),
            size_bytes: file_size,
            modified_unix_ms,
            sha256: None,
            hash_status: HashStatus::SkippedFileSize,
        };

        if file_size > state.config.max_file_bytes {
            state.inventory.files_unhashed += 1;
            artifact.hash_status = HashStatus::SkippedFileSize;
        } else if state.hashing_stopped
            || file_size
                > state
                    .config
                    .max_total_bytes
                    .saturating_sub(state.inventory.bytes_hashed)
        {
            state.inventory.files_unhashed += 1;
            artifact.hash_status = HashStatus::SkippedTotalBudget;
            state.hashing_stopped = true;
            state.add_warning("total_hash_budget_reached", None);
        } else if state.time_expired() {
            state.inventory.files_unhashed += 1;
            artifact.hash_status = HashStatus::SkippedDuration;
            state.mark_truncated("duration_limit_reached", Some(display_path.clone()));
        } else {
            let outcome = hash_file(&path, file_size, state.deadline);
            state.inventory.bytes_hashed = state
                .inventory
                .bytes_hashed
                .saturating_add(outcome.bytes_read);
            match outcome.failure {
                None => {
                    artifact.sha256 = outcome.digest;
                    artifact.hash_status = HashStatus::Computed;
                    state.inventory.files_hashed += 1;
                }
                Some(HashFailure::Io(kind)) => {
                    artifact.hash_status = HashStatus::ReadError;
                    state.inventory.files_unhashed += 1;
                    state.add_warning(
                        &format!("file_read_failed_{kind:?}").to_lowercase(),
                        Some(display_path.clone()),
                    );
                }
                Some(HashFailure::ChangedDuringRead) => {
                    artifact.hash_status = HashStatus::ChangedDuringRead;
                    state.inventory.files_unhashed += 1;
                    state.add_warning("file_changed_during_read", Some(display_path.clone()));
                }
                Some(HashFailure::ReparsePoint) => {
                    state.inventory.links_skipped += 1;
                    state.inventory.files_unhashed += 1;
                    artifact.hash_status = HashStatus::ReadError;
                    state.add_warning("reparse_point_skipped", Some(display_path.clone()));
                }
                Some(HashFailure::DurationLimit) => {
                    state.inventory.files_unhashed += 1;
                    artifact.hash_status = HashStatus::SkippedDuration;
                    state.mark_truncated("duration_limit_reached", Some(display_path.clone()));
                }
            }
        }

        state.findings.extend(findings_for(
            &state.root,
            &relative_path,
            artifact.sha256.as_deref(),
        ));
        state.artifacts.push(artifact);
    }
    Ok(())
}

struct HashOutcome {
    digest: Option<String>,
    bytes_read: u64,
    failure: Option<HashFailure>,
}

enum HashFailure {
    Io(io::ErrorKind),
    ChangedDuringRead,
    ReparsePoint,
    DurationLimit,
}

fn hash_file(path: &Path, expected_len: u64, deadline: Instant) -> HashOutcome {
    let file = match open_read_only_no_follow(path) {
        Ok(file) => file,
        Err(error) => {
            return HashOutcome {
                digest: None,
                bytes_read: 0,
                failure: Some(HashFailure::Io(error.kind())),
            };
        }
    };
    let before = match file.metadata() {
        Ok(metadata) => metadata,
        Err(error) => {
            return HashOutcome {
                digest: None,
                bytes_read: 0,
                failure: Some(HashFailure::Io(error.kind())),
            };
        }
    };
    if is_link_or_reparse(&before) {
        return HashOutcome {
            digest: None,
            bytes_read: 0,
            failure: Some(HashFailure::ReparsePoint),
        };
    }
    if before.len() != expected_len {
        return HashOutcome {
            digest: None,
            bytes_read: 0,
            failure: Some(HashFailure::ChangedDuringRead),
        };
    }

    let mut reader = file;
    let mut hasher = Sha256::new();
    let mut bytes_read = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    while bytes_read < expected_len {
        if Instant::now() >= deadline {
            return HashOutcome {
                digest: None,
                bytes_read,
                failure: Some(HashFailure::DurationLimit),
            };
        }
        let remaining = (expected_len - bytes_read).min(buffer.len() as u64) as usize;
        let count = match reader.read(&mut buffer[..remaining]) {
            Ok(0) => {
                return HashOutcome {
                    digest: None,
                    bytes_read,
                    failure: Some(HashFailure::ChangedDuringRead),
                };
            }
            Ok(count) => count,
            Err(error) => {
                return HashOutcome {
                    digest: None,
                    bytes_read,
                    failure: Some(HashFailure::Io(error.kind())),
                };
            }
        };
        hasher.update(&buffer[..count]);
        bytes_read += count as u64;
    }

    let after = match reader.metadata() {
        Ok(metadata) => metadata,
        Err(error) => {
            return HashOutcome {
                digest: None,
                bytes_read,
                failure: Some(HashFailure::Io(error.kind())),
            };
        }
    };
    if after.len() != expected_len || is_link_or_reparse(&after) {
        return HashOutcome {
            digest: None,
            bytes_read,
            failure: Some(HashFailure::ChangedDuringRead),
        };
    }
    HashOutcome {
        digest: Some(format!("{:x}", hasher.finalize())),
        bytes_read,
        failure: None,
    }
}

fn open_read_only_no_follow(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    if is_link_or_reparse(&file.metadata()?) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "symbolic links and reparse points are not read",
        ));
    }
    Ok(file)
}

fn is_link_or_reparse(metadata: &fs::Metadata) -> bool {
    if metadata.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        return metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn display_relative(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn modified_unix_ms(metadata: &fs::Metadata) -> Option<u64> {
    metadata
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|duration| duration.as_millis().min(u64::MAX as u128) as u64)
}

pub(crate) fn now_unix_ms() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u64::MAX as u128) as u64)
        .map_err(|error| format!("system clock is before the Unix epoch: {error}"))
}

fn findings_for(root: &Path, relative_path: &Path, sha256: Option<&str>) -> Vec<Finding> {
    const EXECUTABLE_EXTENSIONS: &[&str] = &["exe", "dll", "sys", "scr", "msi", "com", "cpl"];
    const SCRIPT_EXTENSIONS: &[&str] = &[
        "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse", "hta", "wsf", "wsh", "sh",
    ];

    let relative = display_relative(relative_path);
    let extension = relative_path
        .extension()
        .map(|value| value.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let is_executable = EXECUTABLE_EXTENSIONS.contains(&extension.as_str());
    let is_script = SCRIPT_EXTENSIONS.contains(&extension.as_str());
    if !is_executable && !is_script {
        return Vec::new();
    }

    let full_context = format!(
        "{}/{}",
        display_relative(root),
        relative.to_ascii_lowercase()
    )
    .to_ascii_lowercase();
    let components: Vec<&str> = full_context.split('/').collect();
    let in_startup = components.iter().any(|part| *part == "startup");
    let in_writable_area = components.iter().any(|part| {
        matches!(
            *part,
            "downloads" | "temp" | "tmp" | "appdata" | "desktop" | "public"
        )
    });

    let mut findings = Vec::new();
    if in_startup {
        findings.push(Finding {
            rule_id: "startup_executable".to_string(),
            severity: "review".to_string(),
            confidence: "low".to_string(),
            title: "Executable or script under a Startup-named directory".to_string(),
            rationale: "Confirm the entry is expected and authorized; the path alone is not evidence of malicious activity.".to_string(),
            relative_path: relative.clone(),
            sha256: sha256.map(str::to_string),
        });
    } else if in_writable_area {
        findings.push(Finding {
            rule_id: "writable_location_executable".to_string(),
            severity: "review".to_string(),
            confidence: "low".to_string(),
            title: "Executable or script in a commonly writable location".to_string(),
            rationale: "Review provenance and context; downloads, temporary, or user-data paths commonly contain benign files.".to_string(),
            relative_path: relative.clone(),
            sha256: sha256.map(str::to_string),
        });
    }

    let filename = relative_path
        .file_name()
        .map(|value| value.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let stem = relative_path
        .file_stem()
        .map(|value| value.to_string_lossy())
        .unwrap_or_default();
    if is_executable && stem.contains('.') {
        findings.push(Finding {
            rule_id: "double_extension_executable".to_string(),
            severity: "review".to_string(),
            confidence: "low".to_string(),
            title: "Executable filename contains an earlier extension".to_string(),
            rationale: format!(
                "The filename {filename:?} has multiple extensions; this pattern can be used to disguise file types but also occurs legitimately."
            ),
            relative_path: relative,
            sha256: sha256.map(str::to_string),
        });
    }
    findings
}

fn validate_windows_path_syntax(path: &str) -> Result<(), String> {
    let normalized = path.replace('/', "\\");
    let lower = normalized.to_ascii_lowercase();
    let is_extended_drive_path = is_extended_local_drive_path(&lower);

    if lower.starts_with("\\\\.\\")
        || lower.starts_with("\\\\?\\unc\\")
        || lower.starts_with("\\\\?\\globalroot\\")
        || lower.starts_with("\\\\?\\device\\")
        || lower.starts_with("\\device\\")
        || lower.starts_with("\\??\\")
        || (lower.starts_with("\\\\?\\") && !is_extended_drive_path)
        || (lower.starts_with("\\\\") && !is_extended_drive_path)
    {
        return Err("UNC, device, and network-namespace paths are not allowed".to_string());
    }

    let bytes = lower.as_bytes();
    if bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || bytes.get(2) != Some(&b'\\'))
    {
        return Err("drive-relative paths are not allowed; use an absolute local path".to_string());
    }
    Ok(())
}

fn is_extended_local_drive_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("\\\\?\\") else {
        return false;
    };
    let bytes = rest.as_bytes();
    bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\'
}

fn windows_drive_root(path: &str) -> Option<String> {
    let normalized = path.replace('/', "\\");
    let candidate = normalized.strip_prefix("\\\\?\\").unwrap_or(&normalized);
    let bytes = candidate.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        return Some(format!("{}:\\", (bytes[0] as char).to_ascii_uppercase()));
    }
    None
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn ensure_local_drive(drive_root: &str) -> Result<(), String> {
    let mut wide: Vec<u16> = drive_root.encode_utf16().collect();
    wide.push(0);
    // Classify the drive locally before any file operation can contact a redirector.
    let drive_type = unsafe { GetDriveTypeW(wide.as_ptr()) };
    validate_local_drive_type(drive_type)
}

fn validate_local_drive_type(drive_type: u32) -> Result<(), String> {
    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_FIXED: u32 = 3;
    const DRIVE_REMOTE: u32 = 4;
    const DRIVE_CDROM: u32 = 5;
    const DRIVE_RAMDISK: u32 = 6;

    match drive_type {
        DRIVE_REMOVABLE | DRIVE_FIXED | DRIVE_CDROM | DRIVE_RAMDISK => Ok(()),
        DRIVE_REMOTE => Err("mapped remote drives are not allowed".to_string()),
        _ => Err("drive type could not be verified as local".to_string()),
    }
}

#[cfg(windows)]
fn reject_reparse_ancestors(path: &Path) -> Result<(), String> {
    let path_text = path.to_string_lossy();
    let drive_root = windows_drive_root(&path_text)
        .ok_or_else(|| "path must resolve to a local drive-letter volume".to_string())?;
    let mut current = PathBuf::from(drive_root);
    check_reparse_component(&current)?;
    for component in path.components() {
        if matches!(
            component,
            std::path::Component::Prefix(_)
                | std::path::Component::RootDir
                | std::path::Component::CurDir
        ) {
            continue;
        }
        current.push(component.as_os_str());
        if !check_reparse_component(&current)? {
            break;
        }
    }
    Ok(())
}

#[cfg(windows)]
fn check_reparse_component(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if is_link_or_reparse(&metadata) => Err(format!(
            "symbolic link or reparse point in local path: {}",
            path.display()
        )),
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!(
            "cannot verify local path component {}: {error}",
            path.display()
        )),
    }
}

#[allow(unsafe_code)]
#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetDriveTypeW(root_path_name: *const u16) -> u32;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("local-tree")
    }

    #[test]
    fn rejects_unc_and_device_paths_before_filesystem_access() {
        for path in [
            "\\\\server\\share",
            "\\\\?\\UNC\\server\\share",
            "\\\\.\\UNC\\server\\share",
            "\\\\?\\GLOBALROOT\\Device\\Mup\\server\\share",
            "\\Device\\Mup\\server\\share",
            "\\??\\UNC\\server\\share",
            "Z:relative",
        ] {
            let error = ensure_local_path(Path::new(path))
                .expect_err("network/device path must be rejected");
            assert!(
                error.contains("not allowed") || error.contains("drive-relative"),
                "unexpected error for {path:?}: {error}"
            );
        }
        assert!(validate_windows_path_syntax("\\\\?\\C:\\local\\folder").is_ok());
    }

    #[test]
    fn scan_entry_point_rejects_unc_before_metadata_access() {
        let error = scan_directory(Path::new("\\\\server\\share"), ScanConfig::default())
            .expect_err("UNC roots must be rejected before filesystem access");
        assert!(error.contains("UNC"));
    }

    #[test]
    fn rejects_remote_or_unverified_drive_types() {
        assert!(validate_local_drive_type(4).is_err());
        assert!(validate_local_drive_type(0).is_err());
        assert!(validate_local_drive_type(3).is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn scans_local_fixture_and_emits_review_signals() {
        let report = scan_directory(&fixture_root(), ScanConfig::default())
            .expect("fixture scan should succeed");
        assert_eq!(report.inventory.files_seen, 3);
        assert_eq!(report.inventory.files_hashed, 3);
        assert!(report.complete);
        assert!(report.review_required);
        assert!(report
            .is_digest_valid()
            .expect("digest serialization should work"));
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.rule_id == "double_extension_executable"));
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.rule_id == "startup_executable"));
        assert!(report
            .artifacts
            .iter()
            .all(|artifact| artifact.relative_path.find(':').is_none()));
    }

    #[cfg(windows)]
    #[test]
    fn reports_unhashed_files_as_incomplete_without_losing_inventory() {
        let config = ScanConfig {
            max_file_bytes: 1,
            ..ScanConfig::default()
        };
        let report = scan_directory(&fixture_root(), config).expect("fixture scan should succeed");
        assert_eq!(report.inventory.files_seen, 3);
        assert_eq!(report.inventory.files_hashed, 0);
        assert_eq!(report.inventory.files_unhashed, 3);
        assert!(!report.complete);
    }

    #[cfg(windows)]
    #[test]
    fn rejects_non_directory_roots() {
        let file = fixture_root().join("notes.txt");
        let error = scan_directory(&file, ScanConfig::default())
            .expect_err("file roots must not be scanned as directories");
        assert!(error.contains("not a directory"));
    }
}
