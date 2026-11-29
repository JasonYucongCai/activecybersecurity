use crate::scanner::{now_unix_ms, read_local_file_limited, sha256_hex};
use serde::Serialize;
use std::collections::BTreeSet;
use std::path::Path;

const MAX_PE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_SECTIONS: usize = 96;
const MAX_IMPORT_DESCRIPTORS: usize = 256;
const MAX_IMPORTS: usize = 4096;
const MAX_SUSPICIOUS_IMPORTS: usize = 64;

#[derive(Clone, Debug, Serialize)]
pub struct PeAnalysisReport {
    pub schema_version: String,
    pub tool: String,
    pub captured_at_unix_ms: u64,
    pub scope: String,
    pub file_name: String,
    pub file_size_bytes: usize,
    pub sha256: String,
    pub machine: String,
    pub pe_format: String,
    pub is_dll: bool,
    pub entry_point_rva: u32,
    pub compile_timestamp_unix: u32,
    pub future_timestamp: bool,
    pub section_count: usize,
    pub mean_entropy: f64,
    pub max_entropy: f64,
    pub high_entropy_sections: usize,
    pub rwx_sections: usize,
    pub unusual_sections: usize,
    pub import_count: usize,
    pub suspicious_import_count: usize,
    pub suspicious_imports: Vec<SuspiciousImport>,
    pub overlay_bytes: usize,
    pub indicators: Vec<PeIndicator>,
    pub risk_score: f64,
    pub complete: bool,
    pub review_required: bool,
    pub digest_sha256: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct SuspiciousImport {
    pub library: String,
    pub function: String,
    pub mitre_technique: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct PeIndicator {
    pub id: String,
    pub severity: String,
    pub title: String,
    pub rationale: String,
    pub mitre_techniques: Vec<String>,
}

impl PeAnalysisReport {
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
            file_name: &'a str,
            file_size_bytes: usize,
            sha256: &'a str,
            machine: &'a str,
            pe_format: &'a str,
            is_dll: bool,
            entry_point_rva: u32,
            compile_timestamp_unix: u32,
            future_timestamp: bool,
            section_count: usize,
            mean_entropy: f64,
            max_entropy: f64,
            high_entropy_sections: usize,
            rwx_sections: usize,
            unusual_sections: usize,
            import_count: usize,
            suspicious_import_count: usize,
            suspicious_imports: &'a [SuspiciousImport],
            overlay_bytes: usize,
            indicators: &'a [PeIndicator],
            risk_score: f64,
            complete: bool,
            review_required: bool,
        }

        serde_json::to_vec(&Payload {
            schema_version: &self.schema_version,
            tool: &self.tool,
            captured_at_unix_ms: self.captured_at_unix_ms,
            scope: &self.scope,
            file_name: &self.file_name,
            file_size_bytes: self.file_size_bytes,
            sha256: &self.sha256,
            machine: &self.machine,
            pe_format: &self.pe_format,
            is_dll: self.is_dll,
            entry_point_rva: self.entry_point_rva,
            compile_timestamp_unix: self.compile_timestamp_unix,
            future_timestamp: self.future_timestamp,
            section_count: self.section_count,
            mean_entropy: self.mean_entropy,
            max_entropy: self.max_entropy,
            high_entropy_sections: self.high_entropy_sections,
            rwx_sections: self.rwx_sections,
            unusual_sections: self.unusual_sections,
            import_count: self.import_count,
            suspicious_import_count: self.suspicious_import_count,
            suspicious_imports: &self.suspicious_imports,
            overlay_bytes: self.overlay_bytes,
            indicators: &self.indicators,
            risk_score: self.risk_score,
            complete: self.complete,
            review_required: self.review_required,
        })
    }
}

#[derive(Clone, Debug)]
struct Section {
    virtual_address: u32,
    virtual_size: u32,
    raw_offset: usize,
    raw_size: usize,
}

pub fn analyze_pe_file(path: &Path) -> Result<PeAnalysisReport, String> {
    let bytes = read_local_file_limited(path, MAX_PE_BYTES)?;
    analyze_pe_bytes(path, &bytes)
}

fn analyze_pe_bytes(path: &Path, bytes: &[u8]) -> Result<PeAnalysisReport, String> {
    if bytes.len() < 64 || bytes.get(0..2) != Some(b"MZ") {
        return Err("selected local file does not have a valid DOS executable header".to_string());
    }
    let pe_offset = read_u32(bytes, 0x3c)? as usize;
    if slice(bytes, pe_offset, 4)? != b"PE\0\0" {
        return Err("selected local file does not have a valid PE signature".to_string());
    }

    let coff = pe_offset
        .checked_add(4)
        .ok_or_else(|| "PE header offset overflow".to_string())?;
    let machine = read_u16(bytes, coff)?;
    let section_count = read_u16(bytes, coff + 2)? as usize;
    let compile_timestamp_unix = read_u32(bytes, coff + 4)?;
    let optional_size = read_u16(bytes, coff + 16)? as usize;
    let characteristics = read_u16(bytes, coff + 18)?;
    if section_count == 0 || section_count > MAX_SECTIONS {
        return Err(format!(
            "PE section count must be between 1 and {MAX_SECTIONS}"
        ));
    }

    let optional_start = coff
        .checked_add(20)
        .ok_or_else(|| "PE optional-header offset overflow".to_string())?;
    let optional_end = optional_start
        .checked_add(optional_size)
        .ok_or_else(|| "PE optional-header size overflow".to_string())?;
    slice(bytes, optional_start, optional_size)?;
    let magic = read_u16(bytes, optional_start)?;
    let (pe_format, directory_offset, directory_count_offset, thunk_width) = match magic {
        0x10b => ("PE32", 96usize, 92usize, 4usize),
        0x20b => ("PE32+", 112usize, 108usize, 8usize),
        _ => return Err("PE optional-header format is unsupported".to_string()),
    };
    if optional_size < directory_offset || optional_size < 64 {
        return Err("PE optional header is truncated".to_string());
    }
    let entry_point_rva = read_u32(bytes, optional_start + 16)?;
    let size_of_headers = read_u32(bytes, optional_start + 60)?;
    let directory_count = read_u32(bytes, optional_start + directory_count_offset)?;
    let available_directories = (optional_size - directory_offset) / 8;
    if directory_count as usize > available_directories {
        return Err("PE data-directory count exceeds the optional-header bounds".to_string());
    }
    let (import_rva, import_size) = if directory_count > 1 {
        let import_directory = optional_start
            .checked_add(directory_offset)
            .and_then(|offset| offset.checked_add(8))
            .ok_or_else(|| "PE import-directory offset overflow".to_string())?;
        let import_directory_end = import_directory
            .checked_add(8)
            .ok_or_else(|| "PE import-directory range overflow".to_string())?;
        if import_directory_end > optional_end {
            return Err("PE import-directory entry is outside the optional header".to_string());
        }
        (
            read_u32(bytes, import_directory)?,
            read_u32(bytes, import_directory + 4)?,
        )
    } else {
        (0, 0)
    };

    let section_table_size = section_count
        .checked_mul(40)
        .ok_or_else(|| "PE section-table size overflow".to_string())?;
    let _section_table_end = optional_end
        .checked_add(section_table_size)
        .ok_or_else(|| "PE section-table offset overflow".to_string())?;
    slice(bytes, optional_end, section_table_size)?;

    let mut sections = Vec::with_capacity(section_count);
    let mut entropy_total = 0.0;
    let mut max_entropy: f64 = 0.0;
    let mut high_entropy_sections = 0usize;
    let mut rwx_sections = 0usize;
    let mut unusual_sections = 0usize;
    let mut last_section_end = 0usize;
    for index in 0..section_count {
        let header = optional_end + index * 40;
        let name_bytes = slice(bytes, header, 8)?;
        let name_length = name_bytes.iter().position(|byte| *byte == 0).unwrap_or(8);
        let name = safe_text(&String::from_utf8_lossy(&name_bytes[..name_length]), 8);
        let virtual_size = read_u32(bytes, header + 8)?;
        let virtual_address = read_u32(bytes, header + 12)?;
        let raw_size = read_u32(bytes, header + 16)? as usize;
        let raw_offset = read_u32(bytes, header + 20)? as usize;
        let section_characteristics = read_u32(bytes, header + 36)?;
        if raw_size > 0 {
            let raw_end = raw_offset
                .checked_add(raw_size)
                .ok_or_else(|| "PE section range overflow".to_string())?;
            slice(bytes, raw_offset, raw_size)?;
            last_section_end = last_section_end.max(raw_end);
        }

        let executable = section_characteristics & 0x2000_0000 != 0;
        let writable = section_characteristics & 0x8000_0000 != 0;
        let known_name = is_known_section_name(&name);
        if !known_name {
            unusual_sections += 1;
        }
        if executable && writable {
            rwx_sections += 1;
        }
        let entropy = if raw_size == 0 {
            0.0
        } else {
            shannon_entropy(slice(bytes, raw_offset, raw_size)?)
        };
        if entropy > 7.0 {
            high_entropy_sections += 1;
        }
        max_entropy = max_entropy.max(entropy);
        entropy_total += entropy;
        sections.push(Section {
            virtual_address,
            virtual_size,
            raw_offset,
            raw_size,
        });
    }

    let (import_count, suspicious_import_count, suspicious_imports) = if import_rva == 0 {
        (0, 0, Vec::new())
    } else {
        parse_imports(
            bytes,
            &sections,
            size_of_headers,
            import_rva,
            import_size,
            thunk_width,
        )?
    };
    let overlay_bytes = bytes.len().saturating_sub(last_section_end);
    let overlay_ratio = overlay_bytes as f64 / bytes.len().max(1) as f64;
    let now = now_unix_ms()?;
    let future_timestamp = compile_timestamp_unix != 0
        && u64::from(compile_timestamp_unix).saturating_mul(1000)
            > now.saturating_add(24 * 60 * 60 * 1000);
    let mean_entropy = entropy_total / section_count as f64;
    let indicators = build_indicators(
        max_entropy,
        high_entropy_sections,
        rwx_sections,
        unusual_sections,
        suspicious_import_count,
        future_timestamp,
        overlay_bytes,
        bytes.len(),
    );
    let risk_score = risk_score(
        suspicious_import_count,
        high_entropy_sections,
        indicators.len(),
        rwx_sections,
        overlay_ratio,
    );
    let file_name = path
        .file_name()
        .map(|name| safe_text(&name.to_string_lossy(), 260))
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "selected-file".to_string());
    let mut report = PeAnalysisReport {
        schema_version: "1.0".to_string(),
        tool: "iws-cyber-security".to_string(),
        captured_at_unix_ms: now,
        scope: "operator_selected_local_pe_file".to_string(),
        file_name,
        file_size_bytes: bytes.len(),
        sha256: sha256_hex(bytes),
        machine: machine_name(machine).to_string(),
        pe_format: pe_format.to_string(),
        is_dll: characteristics & 0x2000 != 0,
        entry_point_rva,
        compile_timestamp_unix,
        future_timestamp,
        section_count,
        mean_entropy: round_two(mean_entropy),
        max_entropy: round_two(max_entropy),
        high_entropy_sections,
        rwx_sections,
        unusual_sections,
        import_count,
        suspicious_import_count,
        suspicious_imports,
        overlay_bytes,
        review_required: !indicators.is_empty(),
        complete: true,
        indicators,
        risk_score,
        digest_sha256: String::new(),
    };
    report
        .seal()
        .map_err(|error| format!("cannot seal PE analysis report: {error}"))?;
    Ok(report)
}

fn parse_imports(
    bytes: &[u8],
    sections: &[Section],
    size_of_headers: u32,
    import_rva: u32,
    import_size: u32,
    thunk_width: usize,
) -> Result<(usize, usize, Vec<SuspiciousImport>), String> {
    let import_offset = rva_to_offset(bytes, sections, size_of_headers, import_rva)
        .ok_or_else(|| "PE import directory does not map to the file".to_string())?;
    let descriptor_limit = if import_size >= 20 {
        (import_size as usize / 20).min(MAX_IMPORT_DESCRIPTORS)
    } else {
        MAX_IMPORT_DESCRIPTORS
    };
    let mut import_count = 0usize;
    let mut suspicious_import_count = 0usize;
    let mut suspicious = BTreeSet::new();
    for index in 0..descriptor_limit {
        let descriptor = import_offset
            .checked_add(index * 20)
            .ok_or_else(|| "PE import descriptor offset overflow".to_string())?;
        let descriptor_bytes = slice(bytes, descriptor, 20)?;
        if descriptor_bytes.iter().all(|byte| *byte == 0) {
            break;
        }
        let original_thunk = read_u32(bytes, descriptor)?;
        let name_rva = read_u32(bytes, descriptor + 12)?;
        let first_thunk = read_u32(bytes, descriptor + 16)?;
        if name_rva == 0 {
            continue;
        }
        let library = read_rva_string(bytes, sections, size_of_headers, name_rva, 256)?;
        if library.is_empty() {
            continue;
        }
        let thunk_rva = if original_thunk == 0 {
            first_thunk
        } else {
            original_thunk
        };
        if thunk_rva == 0 {
            continue;
        }
        for thunk_index in 0..MAX_IMPORTS.saturating_sub(import_count) {
            let byte_delta = thunk_index
                .checked_mul(thunk_width)
                .and_then(|value| u32::try_from(value).ok())
                .ok_or_else(|| "PE import thunk offset overflow".to_string())?;
            let current_rva = thunk_rva
                .checked_add(byte_delta)
                .ok_or_else(|| "PE import thunk RVA overflow".to_string())?;
            let Some(thunk_offset) = rva_to_offset(bytes, sections, size_of_headers, current_rva)
            else {
                break;
            };
            let value = if thunk_width == 8 {
                read_u64(bytes, thunk_offset)?
            } else {
                u64::from(read_u32(bytes, thunk_offset)?)
            };
            if value == 0 {
                break;
            }
            let ordinal_mask = if thunk_width == 8 {
                1u64 << 63
            } else {
                1u64 << 31
            };
            if value & ordinal_mask != 0 {
                continue;
            }
            let function_rva = u32::try_from(value)
                .map_err(|_| "PE import name RVA exceeds 32 bits".to_string())?;
            let Some(function_offset) =
                rva_to_offset(bytes, sections, size_of_headers, function_rva)
            else {
                continue;
            };
            let name_offset = function_offset
                .checked_add(2)
                .ok_or_else(|| "PE import name offset overflow".to_string())?;
            let function = read_c_string(bytes, name_offset, 256)?;
            if function.is_empty() {
                continue;
            }
            import_count += 1;
            if let Some(technique) = suspicious_import_technique(&function) {
                suspicious_import_count += 1;
                if suspicious.len() < MAX_SUSPICIOUS_IMPORTS {
                    suspicious.insert((library.clone(), function, technique.to_string()));
                }
            }
            if import_count >= MAX_IMPORTS {
                break;
            }
        }
        if import_count >= MAX_IMPORTS {
            break;
        }
    }
    let suspicious_imports = suspicious
        .into_iter()
        .map(|(library, function, mitre_technique)| SuspiciousImport {
            library,
            function,
            mitre_technique,
        })
        .collect();
    Ok((import_count, suspicious_import_count, suspicious_imports))
}

fn rva_to_offset(
    bytes: &[u8],
    sections: &[Section],
    size_of_headers: u32,
    rva: u32,
) -> Option<usize> {
    if rva < size_of_headers {
        let offset = rva as usize;
        return (offset < bytes.len()).then_some(offset);
    }
    for section in sections {
        let span = section.virtual_size.max(section.raw_size as u32);
        let Some(relative) = rva.checked_sub(section.virtual_address) else {
            continue;
        };
        if relative < span && (relative as usize) < section.raw_size {
            let offset = section.raw_offset.checked_add(relative as usize)?;
            if offset < bytes.len() {
                return Some(offset);
            }
        }
    }
    None
}

fn read_rva_string(
    bytes: &[u8],
    sections: &[Section],
    size_of_headers: u32,
    rva: u32,
    max_len: usize,
) -> Result<String, String> {
    let offset = rva_to_offset(bytes, sections, size_of_headers, rva)
        .ok_or_else(|| "PE import string does not map to the file".to_string())?;
    read_c_string(bytes, offset, max_len)
}

fn read_c_string(bytes: &[u8], offset: usize, max_len: usize) -> Result<String, String> {
    if offset >= bytes.len() {
        return Err("PE string offset is outside the file".to_string());
    }
    let length = bytes[offset..]
        .iter()
        .take(max_len)
        .position(|byte| *byte == 0)
        .unwrap_or_else(|| (bytes.len() - offset).min(max_len));
    Ok(safe_text(
        &String::from_utf8_lossy(&bytes[offset..offset + length]),
        max_len,
    ))
}

fn build_indicators(
    max_entropy: f64,
    high_entropy_sections: usize,
    rwx_sections: usize,
    unusual_sections: usize,
    suspicious_import_count: usize,
    future_timestamp: bool,
    overlay_bytes: usize,
    file_size_bytes: usize,
) -> Vec<PeIndicator> {
    let mut indicators = Vec::new();
    if high_entropy_sections > 0 {
        indicators.push(indicator(
            "pe_high_entropy",
            "medium",
            "One or more sections have high entropy",
            &format!(
                "{high_entropy_sections} section(s) exceed 7.0 bits per byte (maximum {max_entropy:.2}); packing or encrypted content is one possible explanation."
            ),
            &["T1027"],
        ));
    }
    if rwx_sections > 0 {
        indicators.push(indicator(
            "pe_rwx_section",
            "high",
            "A section is both writable and executable",
            &format!("{rwx_sections} section(s) have writable and executable characteristics."),
            &["T1055"],
        ));
    }
    if unusual_sections > 0 {
        indicators.push(indicator(
            "pe_unusual_section_name",
            "low",
            "One or more section names are outside a common PE set",
            &format!("{unusual_sections} section(s) use uncommon names; benign software may also do this."),
            &[],
        ));
    }
    if suspicious_import_count > 0 {
        indicators.push(indicator(
            "pe_suspicious_import",
            "medium",
            "The import table includes APIs associated with sensitive behaviors",
            &format!(
                "{suspicious_import_count} imported API symbol(s) match the bounded local review list; imports alone do not establish behavior."
            ),
            &["T1055", "T1003.001", "T1105"],
        ));
    }
    if future_timestamp {
        indicators.push(indicator(
            "pe_future_timestamp",
            "low",
            "The PE timestamp is in the future",
            "The COFF timestamp is later than the current clock by more than 24 hours; timestamps can be forged or affected by clock differences.",
            &[],
        ));
    }
    let overlay_ratio = overlay_bytes as f64 / file_size_bytes.max(1) as f64;
    if overlay_bytes > 16_384 && overlay_ratio > 0.10 {
        indicators.push(indicator(
            "pe_overlay_data",
            "medium",
            "The file has substantial data after its last section",
            &format!(
                "{overlay_bytes} bytes follow the final section (about {:.1}% of the file).",
                overlay_ratio * 100.0
            ),
            &["T1027"],
        ));
    }
    indicators
}

fn indicator(
    id: &str,
    severity: &str,
    title: &str,
    rationale: &str,
    mitre_techniques: &[&str],
) -> PeIndicator {
    PeIndicator {
        id: id.to_string(),
        severity: severity.to_string(),
        title: title.to_string(),
        rationale: rationale.to_string(),
        mitre_techniques: mitre_techniques
            .iter()
            .map(|technique| (*technique).to_string())
            .collect(),
    }
}

fn risk_score(
    suspicious_import_count: usize,
    high_entropy_sections: usize,
    indicator_count: usize,
    rwx_sections: usize,
    overlay_ratio: f64,
) -> f64 {
    let score = (suspicious_import_count as f64 * 0.05).min(0.3)
        + (high_entropy_sections as f64 * 0.15).min(0.3)
        + (indicator_count as f64 * 0.10).min(0.2)
        + (rwx_sections as f64 * 0.20).min(0.2)
        + if overlay_ratio > 0.25 { 0.1 } else { 0.0 };
    let score = score.clamp(0.0, 1.0);
    (score * 1000.0).round() / 1000.0
}

const SUSPICIOUS_IMPORT_TECHNIQUES: &[(&str, &str)] = &[
    ("VirtualAllocEx", "T1055.012"),
    ("VirtualAlloc", "T1055"),
    ("WriteProcessMemory", "T1055"),
    ("CreateRemoteThread", "T1055"),
    ("NtCreateThreadEx", "T1055"),
    ("QueueUserAPC", "T1055.004"),
    ("SetThreadContext", "T1055"),
    ("MapViewOfSection", "T1055"),
    ("ResumeThread", "T1055"),
    ("OpenProcess", "T1003.001"),
    ("MiniDumpWriteDump", "T1003.001"),
    ("LsaOpenPolicy", "T1003"),
    ("SamOpenUser", "T1003.002"),
    ("CredEnumerateW", "T1003"),
    ("VirtualProtect", "T1055"),
    ("NtProtectVirtualMemory", "T1055"),
    ("SetWindowsHookEx", "T1056.001"),
    ("SetWindowsHookExA", "T1056.001"),
    ("SetWindowsHookExW", "T1056.001"),
    ("GetAsyncKeyState", "T1056.001"),
    ("RtlDecompressBuffer", "T1140"),
    ("CreateToolhelp32Snapshot", "T1057"),
    ("Process32First", "T1057"),
    ("Process32FirstW", "T1057"),
    ("Process32Next", "T1057"),
    ("Process32NextW", "T1057"),
    ("EnumProcesses", "T1057"),
    ("NetShareEnum", "T1135"),
    ("WNetEnumResourceW", "T1135"),
    ("RegOpenKeyEx", "T1012"),
    ("RegOpenKeyExA", "T1012"),
    ("RegOpenKeyExW", "T1012"),
    ("RegQueryValueEx", "T1012"),
    ("RegQueryValueExA", "T1012"),
    ("RegQueryValueExW", "T1012"),
    ("InternetOpen", "T1071.001"),
    ("InternetOpenA", "T1071.001"),
    ("InternetOpenW", "T1071.001"),
    ("InternetConnect", "T1071.001"),
    ("InternetConnectA", "T1071.001"),
    ("InternetConnectW", "T1071.001"),
    ("URLDownloadToFile", "T1105"),
    ("URLDownloadToFileA", "T1105"),
    ("URLDownloadToFileW", "T1105"),
    ("WinHttpOpen", "T1071.001"),
    ("WSASocket", "T1095"),
    ("connect", "T1071"),
    ("send", "T1041"),
    ("recv", "T1071"),
    ("CreateService", "T1543.003"),
    ("CreateServiceA", "T1543.003"),
    ("CreateServiceW", "T1543.003"),
    ("RegCreateKeyEx", "T1547.001"),
    ("RegCreateKeyExA", "T1547.001"),
    ("RegCreateKeyExW", "T1547.001"),
    ("RegSetValueEx", "T1547.001"),
    ("RegSetValueExA", "T1547.001"),
    ("RegSetValueExW", "T1547.001"),
    ("WMI", "T1047"),
    ("NtSetInformationProcess", "T1562.006"),
    ("NtQuerySystemInformation", "T1082"),
    ("OutputDebugString", "T1055"),
    ("OutputDebugStringA", "T1055"),
    ("OutputDebugStringW", "T1055"),
    ("CryptAcquireContext", "T1486"),
    ("CryptAcquireContextA", "T1486"),
    ("CryptAcquireContextW", "T1486"),
    ("CryptEncrypt", "T1486"),
    ("CryptGenKey", "T1486"),
    ("BCryptEncrypt", "T1486"),
];

fn suspicious_import_technique(function: &str) -> Option<&'static str> {
    SUSPICIOUS_IMPORT_TECHNIQUES
        .iter()
        .find_map(|(name, technique)| name.eq_ignore_ascii_case(function).then_some(*technique))
}

fn is_known_section_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        ".text"
            | ".rdata"
            | ".data"
            | ".pdata"
            | ".rsrc"
            | ".reloc"
            | ".idata"
            | ".edata"
            | ".didat"
            | ".tls"
            | ".bss"
            | ".00cfg"
            | ".crt"
            | ".xdata"
            | ".gfids"
    )
}

fn machine_name(machine: u16) -> &'static str {
    match machine {
        0x014c => "x86",
        0x8664 => "x86_64",
        0x01c0 | 0x01c4 => "ARM",
        0xaa64 => "ARM64",
        _ => "unknown",
    }
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for byte in bytes {
        counts[*byte as usize] += 1;
    }
    let length = bytes.len() as f64;
    counts
        .iter()
        .filter(|count| **count > 0)
        .map(|count| {
            let probability = *count as f64 / length;
            -probability * probability.log2()
        })
        .sum()
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, String> {
    let data: [u8; 2] = slice(bytes, offset, 2)?
        .try_into()
        .map_err(|_| "PE field is truncated".to_string())?;
    Ok(u16::from_le_bytes(data))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, String> {
    let data: [u8; 4] = slice(bytes, offset, 4)?
        .try_into()
        .map_err(|_| "PE field is truncated".to_string())?;
    Ok(u32::from_le_bytes(data))
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, String> {
    let data: [u8; 8] = slice(bytes, offset, 8)?
        .try_into()
        .map_err(|_| "PE field is truncated".to_string())?;
    Ok(u64::from_le_bytes(data))
}

fn slice(bytes: &[u8], offset: usize, length: usize) -> Result<&[u8], String> {
    let end = offset
        .checked_add(length)
        .ok_or_else(|| "PE file offset overflow".to_string())?;
    bytes
        .get(offset..end)
        .ok_or_else(|| "PE file is truncated or contains an out-of-range section".to_string())
}

fn safe_text(value: &str, max_len: usize) -> String {
    value
        .chars()
        .filter(|character| !character.is_control())
        .take(max_len)
        .collect()
}

fn round_two(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_pe(rwx: bool, high_entropy: bool) -> Vec<u8> {
        let mut bytes = vec![0u8; 0x400];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        bytes[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
        bytes[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        bytes[coff + 16..coff + 18].copy_from_slice(&0xf0u16.to_le_bytes());
        bytes[coff + 18..coff + 20].copy_from_slice(&0x0002u16.to_le_bytes());
        let optional = coff + 20;
        bytes[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        bytes[optional + 16..optional + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[optional + 60..optional + 64].copy_from_slice(&0x200u32.to_le_bytes());
        bytes[optional + 108..optional + 112].copy_from_slice(&16u32.to_le_bytes());
        let section = optional + 0xf0;
        bytes[section..section + 5].copy_from_slice(b".text");
        bytes[section + 8..section + 12].copy_from_slice(&0x200u32.to_le_bytes());
        bytes[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
        bytes[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
        let section_flags = if rwx { 0xe000_0020u32 } else { 0x6000_0020u32 };
        bytes[section + 36..section + 40].copy_from_slice(&section_flags.to_le_bytes());
        if high_entropy {
            for (index, byte) in bytes[0x200..0x400].iter_mut().enumerate() {
                *byte = index as u8;
            }
        } else {
            bytes[0x200..0x400].fill(0x41);
        }
        bytes
    }

    fn minimal_pe_with_import() -> Vec<u8> {
        let mut bytes = vec![0u8; 0x600];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        bytes[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
        bytes[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        bytes[coff + 16..coff + 18].copy_from_slice(&0xf0u16.to_le_bytes());
        bytes[coff + 18..coff + 20].copy_from_slice(&0x0002u16.to_le_bytes());
        let optional = coff + 20;
        bytes[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        bytes[optional + 60..optional + 64].copy_from_slice(&0x200u32.to_le_bytes());
        bytes[optional + 108..optional + 112].copy_from_slice(&16u32.to_le_bytes());
        bytes[optional + 120..optional + 124].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[optional + 124..optional + 128].copy_from_slice(&20u32.to_le_bytes());
        let section = optional + 0xf0;
        bytes[section..section + 5].copy_from_slice(b".text");
        bytes[section + 8..section + 12].copy_from_slice(&0x400u32.to_le_bytes());
        bytes[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[section + 16..section + 20].copy_from_slice(&0x400u32.to_le_bytes());
        bytes[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
        bytes[section + 36..section + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
        bytes[0x200..0x204].copy_from_slice(&0x1040u32.to_le_bytes());
        bytes[0x20c..0x210].copy_from_slice(&0x1020u32.to_le_bytes());
        bytes[0x210..0x214].copy_from_slice(&0x1060u32.to_le_bytes());
        bytes[0x220..0x22d].copy_from_slice(b"KERNEL32.dll\0");
        bytes[0x240..0x248].copy_from_slice(&0x1080u64.to_le_bytes());
        bytes[0x248..0x250].copy_from_slice(&0x1080u64.to_le_bytes());
        bytes[0x280..0x282].copy_from_slice(&0u16.to_le_bytes());
        bytes[0x282..0x295].copy_from_slice(b"CreateRemoteThread\0");
        bytes
    }

    #[test]
    fn parses_bounded_headers_sections_and_seals_the_report() {
        let bytes = minimal_pe(false, false);
        let report = analyze_pe_bytes(Path::new("sample.exe"), &bytes)
            .expect("minimal synthetic PE should parse");
        assert_eq!(report.machine, "x86_64");
        assert_eq!(report.pe_format, "PE32+");
        assert_eq!(report.section_count, 1);
        assert_eq!(report.import_count, 0);
        assert_eq!(report.max_entropy, 0.0);
        assert!(report.risk_score <= 1.0);
        assert!(report
            .is_digest_valid()
            .expect("report digest should serialize"));
        assert!(!report.digest_sha256.is_empty());
    }

    #[test]
    fn reports_high_entropy_and_writable_executable_sections_as_review_signals() {
        let bytes = minimal_pe(true, true);
        let report = analyze_pe_bytes(Path::new("sample.exe"), &bytes)
            .expect("synthetic section should parse");
        assert_eq!(report.high_entropy_sections, 1);
        assert_eq!(report.rwx_sections, 1);
        assert_eq!(report.risk_score, 0.55);
        assert!(report.review_required);
        assert!(report
            .indicators
            .iter()
            .any(|item| item.id == "pe_high_entropy"));
        assert!(report
            .indicators
            .iter()
            .any(|item| item.id == "pe_rwx_section"));
    }

    #[test]
    fn pe_risk_score_uses_source_weights_and_caps() {
        assert_eq!(risk_score(1, 1, 1, 1, 0.0), 0.5);
        assert_eq!(risk_score(6, 0, 0, 0, 0.0), 0.3);
        assert_eq!(risk_score(100, 0, 0, 0, 0.0), 0.3);
        assert_eq!(risk_score(100, 100, 100, 100, 0.0), 1.0);
        assert_eq!(risk_score(0, 0, 0, 0, 0.25), 0.0);
        assert_eq!(risk_score(0, 0, 0, 0, 0.251), 0.1);
    }

    #[test]
    fn reports_overlay_ratio_bonus_without_claiming_unmeasured_resources() {
        let mut bytes = minimal_pe(false, false);
        bytes.resize(bytes.len() + 0x200, 0x41);
        let report = analyze_pe_bytes(Path::new("overlay.exe"), &bytes)
            .expect("synthetic overlay should parse");
        assert_eq!(report.overlay_bytes, 0x200);
        assert_eq!(report.risk_score, 0.1);
    }

    #[test]
    fn reads_only_bounded_import_names_and_maps_sensitive_apis() {
        let bytes = minimal_pe_with_import();
        let report = analyze_pe_bytes(Path::new("sample.exe"), &bytes)
            .expect("synthetic import table should parse");
        assert_eq!(report.import_count, 2);
        assert_eq!(report.suspicious_import_count, 2);
        assert_eq!(report.suspicious_imports.len(), 1);
        assert_eq!(report.suspicious_imports[0].mitre_technique, "T1055");
    }

    #[test]
    fn maps_the_source_curated_import_categories_case_insensitively() {
        for (function, technique) in [
            ("VirtualAllocEx", "T1055.012"),
            ("queueuserapc", "T1055.004"),
            ("SamOpenUser", "T1003.002"),
            ("VirtualProtect", "T1055"),
            ("GetAsyncKeyState", "T1056.001"),
            ("CreateToolhelp32Snapshot", "T1057"),
            ("RegSetValueExW", "T1547.001"),
            ("WMI", "T1047"),
            ("WSASocket", "T1095"),
            ("CryptGenKey", "T1486"),
        ] {
            assert_eq!(suspicious_import_technique(function), Some(technique));
        }
    }

    #[test]
    fn rejects_data_directories_that_cross_the_optional_header() {
        let mut bytes = minimal_pe(false, false);
        let optional = 0x84 + 20;
        bytes[0x84 + 16..0x84 + 18].copy_from_slice(&120u16.to_le_bytes());
        bytes[optional + 108..optional + 112].copy_from_slice(&2u32.to_le_bytes());
        assert!(analyze_pe_bytes(Path::new("truncated.exe"), &bytes).is_err());
    }

    #[test]
    fn maps_rvas_when_sections_are_not_sorted_by_virtual_address() {
        let bytes = vec![0u8; 0x300];
        let sections = vec![
            Section {
                virtual_address: 0x2000,
                virtual_size: 0x100,
                raw_offset: 0x100,
                raw_size: 0x100,
            },
            Section {
                virtual_address: 0x1000,
                virtual_size: 0x100,
                raw_offset: 0x200,
                raw_size: 0x100,
            },
        ];
        assert_eq!(rva_to_offset(&bytes, &sections, 0x200, 0x1010), Some(0x210));
    }

    #[test]
    fn rejects_invalid_and_out_of_range_pe_headers() {
        assert!(analyze_pe_bytes(Path::new("bad.exe"), b"not a PE file").is_err());
        let mut bytes = minimal_pe(false, false);
        bytes[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(analyze_pe_bytes(Path::new("bad.exe"), &bytes).is_err());
    }
}
