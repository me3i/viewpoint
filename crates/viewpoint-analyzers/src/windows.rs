//! Static-only Windows forensic artifact analyzers:
//! - Registry hives (`regf`: NTUSER.DAT, SYSTEM, SOFTWARE, etc.) via `notatin`
//! - Windows Event Logs (`.evtx`) via `evtx`
//! - Windows Prefetch (`.pf`: MAM/Xpress-Huffman + SCCA v30/31 via `prefetch-core`, plus SCCA v17/23/26 header fallback)
//! - Windows Recycle Bin `$I` metadata files (v1 and v2)

use std::collections::{BTreeMap, HashSet};
use std::io::Cursor;

use notatin::cell_key_node::CellKeyNode;
use notatin::cell_value::CellValue;
use notatin::parser::Parser as RegParser;
use notatin::parser_builder::ParserBuilder;
use viewpoint_core::{
    Analyzer, AnalyzerContext, AnalyzerOutput, Confidence, EvidenceStatus, ExtractedArtifact,
    FindingDraft, MetadataEntry, Severity, TransformationStep, UnresolvedDraft,
};

const MAX_REG_DEPTH: usize = 24;
const MAX_REG_KEYS: usize = 25_000;
const MAX_REG_VALUES: usize = 50_000;
const MAX_REG_FINDINGS: usize = 120;
const MAX_REG_VALUE_PREVIEW: usize = 512;

const MAX_EVTX_RECORDS: usize = 50_000;
const MAX_EVTX_FINDINGS: usize = 120;
const MAX_EVTX_SCRIPT_CHILDREN: usize = 12;
const MAX_EVTX_SCRIPT_BYTES: usize = 64 * 1024;

const MAX_PREFETCH_DECOMPRESSED: usize = 16 * 1024 * 1024;
const MAX_PREFETCH_FILENAMES_META: usize = 30;

const MAX_RECYCLE_PATH_CHARS: usize = 4096;

/// Convert a Windows `FILETIME` (100-ns ticks since 1601-01-01T00:00:00Z) to ISO-8601 UTC.
#[must_use]
pub fn filetime_to_iso8601(ft: u64) -> Option<String> {
    if ft == 0 {
        return None;
    }
    const EPOCH_DIFF_SECS: i64 = 11_644_473_600;
    let total_secs = (ft / 10_000_000) as i64;
    let nanos = ((ft % 10_000_000) * 100) as u32;
    let unix_secs = total_secs.checked_sub(EPOCH_DIFF_SECS)?;
    // Reject absurd timestamps outside 1970..=2100.
    if !(0..=4_102_444_800).contains(&unix_secs) {
        return None;
    }
    chrono::DateTime::from_timestamp(unix_secs, nanos)
        .map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i >= max_chars {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out
}

fn decode_utf16le_prefix(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

fn is_suspicious_exec_path(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    const MARKERS: &[&str] = &[
        "\\temp\\",
        "\\tmp\\",
        "\\appdata\\local\\temp",
        "\\programdata\\",
        "\\public\\",
        "powershell",
        "pwsh",
        "cmd.exe",
        "wscript",
        "cscript",
        "mshta",
        "rundll32",
        "regsvr32",
        "certutil",
        "bitsadmin",
        "-enc",
        "frombase64",
        "http://",
        "https://",
    ];
    MARKERS.iter().any(|m| lower.contains(m))
}

fn is_lolbin_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const LOLBINS: &[&str] = &[
        "powershell.exe",
        "pwsh.exe",
        "cmd.exe",
        "mshta.exe",
        "wscript.exe",
        "cscript.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "certutil.exe",
        "bitsadmin.exe",
        "wmic.exe",
        "psexec",
        "mimikatz",
        "procdump",
        "whoami.exe",
        "nltest.exe",
    ];
    LOLBINS.iter().any(|m| lower.contains(m))
}

// ============================================================================
// 1. Windows Registry Hive Analyzer (regf)
// ============================================================================

/// Static-only Windows Registry hive (`regf`) parser powered by `notatin`.
pub struct RegistryHiveAnalyzer;

impl Analyzer for RegistryHiveAnalyzer {
    fn name(&self) -> &'static str {
        "registry"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        ctx.identification.primary.id == "regf"
            || (ctx.data.len() >= 32 && ctx.data.starts_with(b"regf"))
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        let mut out = AnalyzerOutput::default();
        if ctx.data.len() < 4096 {
            out.unresolved.push(UnresolvedDraft {
                reason: format!(
                    "Truncated Windows Registry hive ({} bytes; REGF base block is 4096 bytes)",
                    ctx.data.len()
                ),
                offset: Some(0),
                limit_hit: false,
            });
            return out;
        }

        let cursor = Cursor::new(ctx.data.to_vec());
        let mut parser = match ParserBuilder::from_file(cursor).build() {
            Ok(p) => p,
            Err(err) => {
                out.unresolved.push(UnresolvedDraft {
                    reason: format!("Failed to parse Windows Registry hive: {err}"),
                    offset: Some(0),
                    limit_hit: false,
                });
                return out;
            }
        };

        let root = match parser.get_root_key() {
            Ok(Some(r)) => r,
            Ok(None) => {
                out.unresolved.push(UnresolvedDraft {
                    reason: "Registry hive has no root key node".to_string(),
                    offset: Some(0),
                    limit_hit: false,
                });
                return out;
            }
            Err(err) => {
                out.unresolved.push(UnresolvedDraft {
                    reason: format!("Failed to read Registry root key: {err}"),
                    offset: Some(0),
                    limit_hit: false,
                });
                return out;
            }
        };

        let root_name = root.key_name.clone();
        out.metadata.push(MetadataEntry {
            group: "registry".to_string(),
            key: "root_key".to_string(),
            value: root_name,
            offset: Some(root.file_offset_absolute as u64),
        });

        let mut stack: Vec<(CellKeyNode, usize)> = vec![(root, 0)];
        let mut visited: HashSet<usize> = HashSet::new();
        let mut keys_walked: usize = 0;
        let mut values_walked: usize = 0;
        let mut findings_emitted: usize = 0;
        let mut depth_limit_hit = false;
        let mut count_limit_hit = false;

        let mut run_hits = 0usize;
        let mut service_hits = 0usize;
        let mut appinit_hits = 0usize;
        let mut usbstor_hits = 0usize;
        let mut recentdocs_hits = 0usize;

        while let Some((mut node, depth)) = stack.pop() {
            if !visited.insert(node.file_offset_absolute) {
                continue;
            }
            keys_walked += 1;
            if keys_walked > MAX_REG_KEYS {
                count_limit_hit = true;
                break;
            }

            let key_path = node.get_pretty_path().to_string();
            let key_lower = key_path.to_ascii_lowercase();
            let key_offset = node.file_offset_absolute as u64;

            let is_run_key = key_lower.ends_with("\\currentversion\\run")
                || key_lower.ends_with("\\currentversion\\runonce")
                || key_lower.ends_with("\\currentversion\\runonceex")
                || key_lower.ends_with("\\currentversion\\runservices")
                || key_lower.ends_with("\\currentversion\\runservicesonce")
                || key_lower.ends_with("\\policies\\explorer\\run")
                || key_lower.ends_with("\\run")
                || key_lower.ends_with("\\runonce");

            let is_service_key =
                key_lower.contains("\\services\\") && !key_lower.contains("\\services\\eventlog\\");
            let is_windows_nt_windows =
                key_lower.ends_with("\\windows nt\\currentversion\\windows");
            let is_usbstor_device = key_lower.contains("\\enum\\usbstor\\");
            let is_recent_docs = key_lower.contains("\\explorer\\recentdocs");

            if is_usbstor_device {
                let parts: Vec<&str> = key_path.split('\\').collect();
                if let Some(idx) = parts.iter().position(|p| p.eq_ignore_ascii_case("USBSTOR"))
                    && parts.len() == idx + 3
                {
                    usbstor_hits += 1;
                    let device_class = parts[idx + 1];
                    let serial = parts[idx + 2];
                    let friendly = node
                        .get_value("FriendlyName")
                        .map(|v| format_reg_value(&v.get_content().0))
                        .unwrap_or_default();
                    if findings_emitted < MAX_REG_FINDINGS {
                        findings_emitted += 1;
                        out.findings.push(FindingDraft {
                            title: format!("USBSTOR device history: {device_class}"),
                            category: "windows_registry".to_string(),
                            severity: Severity::Info,
                            confidence: Confidence::Confirmed,
                            status: EvidenceStatus::Confirmed,
                            description: format!(
                                "USB storage device recorded under {key_path} (serial={serial}{})",
                                if friendly.is_empty() {
                                    String::new()
                                } else {
                                    format!(", FriendlyName={friendly}")
                                }
                            ),
                            evidence: format!("{key_path} @ 0x{key_offset:x}"),
                            offset: Some(key_offset),
                            extraction_hint: None,
                        });
                    }
                }
            }

            let mut val_idx = 0usize;
            while let Some((val, next_idx)) = node.next_value(val_idx) {
                val_idx = next_idx;
                values_walked += 1;
                if values_walked > MAX_REG_VALUES {
                    count_limit_hit = true;
                    break;
                }
                let val_name = val.get_pretty_name();
                let val_name_lower = val_name.to_ascii_lowercase();
                let val_offset = val.file_offset_absolute as u64;
                let (content, _) = val.get_content();

                if is_run_key {
                    run_hits += 1;
                    let rendered = format_reg_value(&content);
                    let suspicious = is_suspicious_exec_path(&rendered);
                    if findings_emitted < MAX_REG_FINDINGS {
                        findings_emitted += 1;
                        out.findings.push(FindingDraft {
                            title: format!("Registry persistence ({val_name})"),
                            category: "windows_registry".to_string(),
                            severity: if suspicious {
                                Severity::High
                            } else {
                                Severity::Medium
                            },
                            confidence: Confidence::Confirmed,
                            status: EvidenceStatus::Confirmed,
                            description: format!(
                                "Autorun entry at {key_path}\\{val_name} = {rendered}"
                            ),
                            evidence: format!(
                                "{key_path}\\{val_name} = {} @ 0x{val_offset:x}",
                                truncate_str(&rendered, 160)
                            ),
                            offset: Some(val_offset),
                            extraction_hint: None,
                        });
                    }
                } else if is_windows_nt_windows
                    && (val_name_lower == "appinit_dlls" || val_name_lower == "loadappinit_dlls")
                {
                    let rendered = format_reg_value(&content);
                    let non_default = (val_name_lower == "appinit_dlls"
                        && !rendered.trim().is_empty())
                        || (val_name_lower == "loadappinit_dlls"
                            && matches!(content, CellValue::U32(1) | CellValue::I32(1)));
                    if non_default {
                        appinit_hits += 1;
                        if findings_emitted < MAX_REG_FINDINGS {
                            findings_emitted += 1;
                            out.findings.push(FindingDraft {
                                title: format!("AppInit_DLLs configured ({val_name})"),
                                category: "windows_registry".to_string(),
                                severity: Severity::High,
                                confidence: Confidence::Confirmed,
                                status: EvidenceStatus::Confirmed,
                                description: format!(
                                    "DLL injection persistence value {key_path}\\{val_name} = {rendered}"
                                ),
                                evidence: format!(
                                    "{key_path}\\{val_name} = {} @ 0x{val_offset:x}",
                                    truncate_str(&rendered, 160)
                                ),
                                offset: Some(val_offset),
                                extraction_hint: None,
                            });
                        }
                    }
                } else if is_service_key
                    && (val_name_lower == "imagepath" || val_name_lower == "servicedll")
                {
                    let rendered = format_reg_value(&content);
                    if !rendered.trim().is_empty() {
                        service_hits += 1;
                        let suspicious = is_suspicious_exec_path(&rendered);
                        if findings_emitted < MAX_REG_FINDINGS {
                            findings_emitted += 1;
                            out.findings.push(FindingDraft {
                                title: format!("Registry service {val_name}"),
                                category: "windows_registry".to_string(),
                                severity: if suspicious {
                                    Severity::High
                                } else {
                                    Severity::Low
                                },
                                confidence: Confidence::Confirmed,
                                status: EvidenceStatus::Confirmed,
                                description: format!(
                                    "Service entry at {key_path}\\{val_name} = {rendered}"
                                ),
                                evidence: format!(
                                    "{key_path}\\{val_name} = {} @ 0x{val_offset:x}",
                                    truncate_str(&rendered, 160)
                                ),
                                offset: Some(val_offset),
                                extraction_hint: None,
                            });
                        }
                    }
                } else if is_recent_docs
                    && val_name_lower != "mrulistex"
                    && let CellValue::Binary(bytes) = &content
                {
                    let decoded = decode_utf16le_prefix(bytes);
                    if !decoded.is_empty() {
                        recentdocs_hits += 1;
                        if findings_emitted < MAX_REG_FINDINGS {
                            findings_emitted += 1;
                            out.findings.push(FindingDraft {
                                title: format!("RecentDocs entry: {}", truncate_str(&decoded, 80)),
                                category: "windows_registry".to_string(),
                                severity: Severity::Info,
                                confidence: Confidence::Confirmed,
                                status: EvidenceStatus::Confirmed,
                                description: format!(
                                    "Recently accessed document recorded at {key_path}\\{val_name}: {decoded}"
                                ),
                                evidence: format!(
                                    "{key_path}\\{val_name} -> {} @ 0x{val_offset:x}",
                                    truncate_str(&decoded, 120)
                                ),
                                offset: Some(val_offset),
                                extraction_hint: None,
                            });
                        }
                    }
                }
            }

            if count_limit_hit {
                break;
            }
            if depth >= MAX_REG_DEPTH {
                depth_limit_hit = true;
                continue;
            }

            let sub_keys = read_sub_keys_safe(&mut node, &mut parser);
            for child in sub_keys.into_iter().rev() {
                stack.push((child, depth + 1));
            }
        }

        out.metadata.push(MetadataEntry {
            group: "registry".to_string(),
            key: "keys_walked".to_string(),
            value: keys_walked.to_string(),
            offset: None,
        });
        out.metadata.push(MetadataEntry {
            group: "registry".to_string(),
            key: "values_walked".to_string(),
            value: values_walked.to_string(),
            offset: None,
        });
        if run_hits > 0 {
            out.metadata.push(MetadataEntry {
                group: "registry".to_string(),
                key: "run_entries".to_string(),
                value: run_hits.to_string(),
                offset: None,
            });
        }
        if service_hits > 0 {
            out.metadata.push(MetadataEntry {
                group: "registry".to_string(),
                key: "service_entries".to_string(),
                value: service_hits.to_string(),
                offset: None,
            });
        }
        if appinit_hits > 0 {
            out.metadata.push(MetadataEntry {
                group: "registry".to_string(),
                key: "appinit_hits".to_string(),
                value: appinit_hits.to_string(),
                offset: None,
            });
        }
        if usbstor_hits > 0 {
            out.metadata.push(MetadataEntry {
                group: "registry".to_string(),
                key: "usbstor_devices".to_string(),
                value: usbstor_hits.to_string(),
                offset: None,
            });
        }
        if recentdocs_hits > 0 {
            out.metadata.push(MetadataEntry {
                group: "registry".to_string(),
                key: "recentdocs_entries".to_string(),
                value: recentdocs_hits.to_string(),
                offset: None,
            });
        }
        if depth_limit_hit || count_limit_hit {
            out.unresolved.push(UnresolvedDraft {
                reason: format!(
                    "Registry hive walk hit bound (max_depth={MAX_REG_DEPTH}, max_keys={MAX_REG_KEYS}, max_values={MAX_REG_VALUES})"
                ),
                offset: None,
                limit_hit: true,
            });
        }

        out
    }
}

fn read_sub_keys_safe(node: &mut CellKeyNode, parser: &mut RegParser) -> Vec<CellKeyNode> {
    node.read_sub_keys(parser)
}

fn format_reg_value(val: &CellValue) -> String {
    match val {
        CellValue::String(s) => truncate_str(s, MAX_REG_VALUE_PREVIEW),
        CellValue::MultiString(v) => truncate_str(&v.join("; "), MAX_REG_VALUE_PREVIEW),
        CellValue::U32(n) => n.to_string(),
        CellValue::I32(n) => n.to_string(),
        CellValue::U64(n) => n.to_string(),
        CellValue::I64(n) => n.to_string(),
        CellValue::Binary(b) => {
            let preview: String = b
                .iter()
                .take(32)
                .map(|byte| format!("{byte:02x}"))
                .collect::<Vec<_>>()
                .join(" ");
            if b.len() > 32 {
                format!("{preview}... ({} bytes)", b.len())
            } else {
                preview
            }
        }
        CellValue::None => String::new(),
        CellValue::Error => "<error>".to_string(),
    }
}

// ============================================================================
// 2. Windows EVTX Event Log Analyzer
// ============================================================================

/// Static-only Windows Event Log (`.evtx`) analyzer powered by `evtx`.
pub struct EvtxAnalyzer;

impl Analyzer for EvtxAnalyzer {
    fn name(&self) -> &'static str {
        "evtx"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        ctx.identification.primary.id == "evtx"
            || (ctx.data.len() >= 128 && ctx.data.starts_with(b"ElfFile\x00"))
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        let mut out = AnalyzerOutput::default();
        if ctx.data.len() < 4096 {
            out.unresolved.push(UnresolvedDraft {
                reason: format!(
                    "Truncated EVTX file ({} bytes; file header is 4096 bytes)",
                    ctx.data.len()
                ),
                offset: Some(0),
                limit_hit: false,
            });
            return out;
        }

        let cursor = Cursor::new(ctx.data.to_vec());
        let mut parser = match evtx::EvtxParser::from_read_seek(cursor) {
            Ok(p) => p,
            Err(err) => {
                out.unresolved.push(UnresolvedDraft {
                    reason: format!("Failed to parse EVTX header: {err}"),
                    offset: Some(0),
                    limit_hit: false,
                });
                return out;
            }
        };

        let mut total_records = 0usize;
        let mut parse_errors = 0usize;
        let mut event_counts: BTreeMap<u64, usize> = BTreeMap::new();
        let mut findings_emitted = 0usize;
        let mut scripts_emitted = 0usize;
        let mut hit_limit = false;

        for rec_res in parser.records_json_value() {
            if total_records >= MAX_EVTX_RECORDS {
                hit_limit = true;
                break;
            }
            let rec = match rec_res {
                Ok(r) => r,
                Err(_) => {
                    parse_errors += 1;
                    if parse_errors > 1000 {
                        hit_limit = true;
                        break;
                    }
                    continue;
                }
            };
            total_records += 1;
            let event_id = extract_event_id(&rec.data);
            if let Some(eid) = event_id {
                *event_counts.entry(eid).or_insert(0) += 1;
                if findings_emitted < MAX_EVTX_FINDINGS {
                    if let Some(finding) = build_evtx_finding(eid, rec.event_record_id, &rec.data) {
                        findings_emitted += 1;
                        out.findings.push(finding);
                    }
                }
                if eid == 4104
                    && scripts_emitted < MAX_EVTX_SCRIPT_CHILDREN
                    && let Some(script_text) = json_event_data_str(&rec.data, "ScriptBlockText")
                    && !script_text.trim().is_empty()
                {
                    let bytes = script_text.as_bytes();
                    let capped = &bytes[..bytes.len().min(MAX_EVTX_SCRIPT_BYTES)];
                    scripts_emitted += 1;
                    out.extracted.push(ExtractedArtifact {
                        name: format!("evtx_4104_rec{}.ps1", rec.event_record_id),
                        data: capped.to_vec(),
                        step: TransformationStep {
                            method: "evtx_script_block".to_string(),
                            detail: format!("Event ID 4104 record {}", rec.event_record_id),
                            offset: None,
                            length: Some(capped.len() as u64),
                        },
                        is_decode_step: false,
                    });
                }
            }
        }

        out.metadata.push(MetadataEntry {
            group: "evtx".to_string(),
            key: "total_records".to_string(),
            value: total_records.to_string(),
            offset: None,
        });
        if parse_errors > 0 {
            out.metadata.push(MetadataEntry {
                group: "evtx".to_string(),
                key: "parse_errors".to_string(),
                value: parse_errors.to_string(),
                offset: None,
            });
        }
        for key_eid in [4624u64, 4625, 4688, 7045, 4103, 4104] {
            if let Some(count) = event_counts.get(&key_eid) {
                out.metadata.push(MetadataEntry {
                    group: "evtx".to_string(),
                    key: format!("event_{key_eid}_count"),
                    value: count.to_string(),
                    offset: None,
                });
            }
        }
        if hit_limit {
            out.unresolved.push(UnresolvedDraft {
                reason: format!(
                    "EVTX scan stopped at safety limit (records={total_records}, errors={parse_errors})"
                ),
                offset: None,
                limit_hit: true,
            });
        }

        out
    }
}

fn extract_event_id(val: &serde_json::Value) -> Option<u64> {
    let eid = val.pointer("/Event/System/EventID")?;
    if let Some(n) = eid.as_u64() {
        return Some(n);
    }
    if let Some(s) = eid.as_str() {
        return s.parse::<u64>().ok();
    }
    eid.get("#text")
        .and_then(|t| t.as_u64().or_else(|| t.as_str()?.parse::<u64>().ok()))
}

fn json_event_data_str<'a>(val: &'a serde_json::Value, field: &str) -> Option<&'a str> {
    val.pointer(&format!("/Event/EventData/{field}"))
        .and_then(|v| v.as_str())
        .or_else(|| {
            val.pointer(&format!("/Event/UserData/{field}"))
                .and_then(|v| v.as_str())
        })
}

fn build_evtx_finding(
    event_id: u64,
    record_id: u64,
    val: &serde_json::Value,
) -> Option<FindingDraft> {
    let computer = val
        .pointer("/Event/System/Computer")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let ts = val
        .pointer("/Event/System/TimeCreated/#attributes/SystemTime")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");

    match event_id {
        4624 => {
            let user = json_event_data_str(val, "TargetUserName").unwrap_or("?");
            let logon_type = json_event_data_str(val, "LogonType").unwrap_or("?");
            let ip = json_event_data_str(val, "IpAddress").unwrap_or("-");
            Some(FindingDraft {
                title: format!("EVTX 4624: Successful logon ({user})"),
                category: "windows_evtx".to_string(),
                severity: Severity::Info,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: format!(
                    "Record {record_id} on {computer} at {ts}: user={user}, LogonType={logon_type}, IpAddress={ip}"
                ),
                evidence: format!("EventID=4624 RecordID={record_id} User={user} IP={ip}"),
                offset: None,
                extraction_hint: None,
            })
        }
        4625 => {
            let user = json_event_data_str(val, "TargetUserName").unwrap_or("?");
            let status = json_event_data_str(val, "Status").unwrap_or("-");
            let ip = json_event_data_str(val, "IpAddress").unwrap_or("-");
            Some(FindingDraft {
                title: format!("EVTX 4625: Failed logon ({user})"),
                category: "windows_evtx".to_string(),
                severity: Severity::Medium,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: format!(
                    "Record {record_id} on {computer} at {ts}: user={user}, Status={status}, IpAddress={ip}"
                ),
                evidence: format!("EventID=4625 RecordID={record_id} User={user} IP={ip}"),
                offset: None,
                extraction_hint: None,
            })
        }
        4688 => {
            let proc_name = json_event_data_str(val, "NewProcessName").unwrap_or("?");
            let cmd = json_event_data_str(val, "CommandLine").unwrap_or("");
            let suspicious = is_suspicious_exec_path(proc_name) || is_suspicious_exec_path(cmd);
            Some(FindingDraft {
                title: format!(
                    "EVTX 4688: Process creation ({})",
                    truncate_str(proc_name, 60)
                ),
                category: "windows_evtx".to_string(),
                severity: if suspicious {
                    Severity::Medium
                } else {
                    Severity::Info
                },
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: format!(
                    "Record {record_id} on {computer} at {ts}: NewProcessName={proc_name}{}",
                    if cmd.is_empty() {
                        String::new()
                    } else {
                        format!(", CommandLine={}", truncate_str(cmd, 240))
                    }
                ),
                evidence: format!(
                    "EventID=4688 RecordID={record_id} Proc={}",
                    truncate_str(proc_name, 120)
                ),
                offset: None,
                extraction_hint: None,
            })
        }
        7045 => {
            let svc = json_event_data_str(val, "ServiceName").unwrap_or("?");
            let img = json_event_data_str(val, "ImagePath").unwrap_or("?");
            let start = json_event_data_str(val, "StartType").unwrap_or("?");
            Some(FindingDraft {
                title: format!("EVTX 7045: Service installed ({})", truncate_str(svc, 60)),
                category: "windows_evtx".to_string(),
                severity: Severity::High,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: format!(
                    "Record {record_id} on {computer} at {ts}: ServiceName={svc}, ImagePath={img}, StartType={start}"
                ),
                evidence: format!(
                    "EventID=7045 RecordID={record_id} Service={svc} ImagePath={}",
                    truncate_str(img, 140)
                ),
                offset: None,
                extraction_hint: None,
            })
        }
        4103 => {
            let ctx_info = json_event_data_str(val, "ContextInfo").unwrap_or("");
            let payload = json_event_data_str(val, "Payload").unwrap_or("");
            Some(FindingDraft {
                title: "EVTX 4103: PowerShell module logging".to_string(),
                category: "windows_evtx".to_string(),
                severity: Severity::Medium,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: format!(
                    "Record {record_id} on {computer} at {ts}: {}",
                    truncate_str(&format!("{ctx_info} {payload}"), 240)
                ),
                evidence: format!("EventID=4103 RecordID={record_id}"),
                offset: None,
                extraction_hint: None,
            })
        }
        4104 => {
            let script = json_event_data_str(val, "ScriptBlockText").unwrap_or("");
            let suspicious = is_suspicious_exec_path(script)
                || script.to_ascii_lowercase().contains("iex")
                || script.to_ascii_lowercase().contains("invoke-expression")
                || script.to_ascii_lowercase().contains("downloadstring");
            Some(FindingDraft {
                title: "EVTX 4104: PowerShell script block".to_string(),
                category: "windows_evtx".to_string(),
                severity: if suspicious {
                    Severity::High
                } else {
                    Severity::Medium
                },
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: format!(
                    "Record {record_id} on {computer} at {ts}: {}",
                    truncate_str(script, 240)
                ),
                evidence: format!(
                    "EventID=4104 RecordID={record_id} Preview={}",
                    truncate_str(script, 120)
                ),
                offset: None,
                extraction_hint: None,
            })
        }
        _ => None,
    }
}

// ============================================================================
// 3. Windows Prefetch Analyzer (.pf)
// ============================================================================

/// Static-only Windows Prefetch (`.pf`) analyzer powered by `prefetch-core`
/// with a bounded fallback for legacy SCCA v17/23/26 headers.
pub struct PrefetchAnalyzer;

impl Analyzer for PrefetchAnalyzer {
    fn name(&self) -> &'static str {
        "prefetch"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        ctx.identification.primary.id == "prefetch"
            || (ctx.data.len() >= 84 && &ctx.data[4..8] == b"SCCA")
            || (ctx.data.len() >= 8 && &ctx.data[0..3] == b"MAM" && ctx.data[3] == 0x04)
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        let mut out = AnalyzerOutput::default();
        let data = ctx.data;
        if data.len() < 8 {
            out.unresolved.push(UnresolvedDraft {
                reason: format!("Truncated Windows Prefetch file ({} bytes)", data.len()),
                offset: Some(0),
                limit_hit: false,
            });
            return out;
        }

        // Guard MAM declared decompressed size before calling prefetch_core::parse.
        if &data[0..3] == b"MAM" && data[3] == 0x04 {
            let declared = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;
            if declared == 0 || declared > MAX_PREFETCH_DECOMPRESSED {
                out.unresolved.push(UnresolvedDraft {
                    reason: format!(
                        "Refusing MAM prefetch decompression with invalid/oversized declared size ({declared} bytes; cap {MAX_PREFETCH_DECOMPRESSED})"
                    ),
                    offset: Some(4),
                    limit_hit: declared > MAX_PREFETCH_DECOMPRESSED,
                });
                return out;
            }
        }

        match prefetch_core::parse(data) {
            Ok(info) => {
                out.metadata.push(MetadataEntry {
                    group: "prefetch".to_string(),
                    key: "version".to_string(),
                    value: info.version.to_string(),
                    offset: Some(0),
                });
                out.metadata.push(MetadataEntry {
                    group: "prefetch".to_string(),
                    key: "executable".to_string(),
                    value: info.executable.clone(),
                    offset: Some(16),
                });
                out.metadata.push(MetadataEntry {
                    group: "prefetch".to_string(),
                    key: "run_count".to_string(),
                    value: info.run_count.to_string(),
                    offset: None,
                });
                if let Some(&last_ft) = info.last_run_times.first()
                    && last_ft > 0
                    && let Some(iso) = filetime_to_iso8601(last_ft as u64)
                {
                    out.metadata.push(MetadataEntry {
                        group: "prefetch".to_string(),
                        key: "last_run_time".to_string(),
                        value: iso,
                        offset: None,
                    });
                }
                for (i, vol) in info.volumes.iter().take(4).enumerate() {
                    out.metadata.push(MetadataEntry {
                        group: "prefetch".to_string(),
                        key: format!("volume_{i}"),
                        value: format!("{} (serial {:08X})", vol.device_path, vol.serial),
                        offset: None,
                    });
                }
                for (i, fname) in info
                    .filenames
                    .iter()
                    .take(MAX_PREFETCH_FILENAMES_META)
                    .enumerate()
                {
                    out.metadata.push(MetadataEntry {
                        group: "prefetch".to_string(),
                        key: format!("file_{i}"),
                        value: truncate_str(fname, 200),
                        offset: None,
                    });
                }

                let last_run_str = info
                    .last_run_times
                    .first()
                    .copied()
                    .filter(|&ft| ft > 0)
                    .and_then(|ft| filetime_to_iso8601(ft as u64))
                    .unwrap_or_else(|| "unknown".to_string());
                let lolbin = is_lolbin_name(&info.executable);
                out.findings.push(FindingDraft {
                    title: format!("Prefetch execution evidence: {}", info.executable),
                    category: "windows_prefetch".to_string(),
                    severity: if lolbin {
                        Severity::Medium
                    } else {
                        Severity::Info
                    },
                    confidence: Confidence::Confirmed,
                    status: EvidenceStatus::Confirmed,
                    description: format!(
                        "Executed {} (run_count={}, last_run={}, version=SCCA v{}, {} referenced files)",
                        info.executable,
                        info.run_count,
                        last_run_str,
                        info.version,
                        info.filenames.len()
                    ),
                    evidence: format!(
                        "{} run_count={} last_run={last_run_str}",
                        info.executable, info.run_count
                    ),
                    offset: Some(0),
                    extraction_hint: None,
                });
            }
            Err(prefetch_core::PrefetchError::UnsupportedVersion(ver)) => {
                // Bounded fallback for raw SCCA v17 (XP), v23 (Vista/7), v26 (Win8.1).
                if let Some(parsed) = parse_legacy_scca(data, ver) {
                    out.metadata.push(MetadataEntry {
                        group: "prefetch".to_string(),
                        key: "version".to_string(),
                        value: ver.to_string(),
                        offset: Some(0),
                    });
                    out.metadata.push(MetadataEntry {
                        group: "prefetch".to_string(),
                        key: "executable".to_string(),
                        value: parsed.executable.clone(),
                        offset: Some(16),
                    });
                    out.metadata.push(MetadataEntry {
                        group: "prefetch".to_string(),
                        key: "run_count".to_string(),
                        value: parsed.run_count.to_string(),
                        offset: Some(parsed.run_count_offset as u64),
                    });
                    let last_run_str = parsed
                        .last_run_ft
                        .and_then(filetime_to_iso8601)
                        .unwrap_or_else(|| "unknown".to_string());
                    if last_run_str != "unknown" {
                        out.metadata.push(MetadataEntry {
                            group: "prefetch".to_string(),
                            key: "last_run_time".to_string(),
                            value: last_run_str.clone(),
                            offset: Some(parsed.last_run_offset as u64),
                        });
                    }
                    let lolbin = is_lolbin_name(&parsed.executable);
                    out.findings.push(FindingDraft {
                        title: format!("Prefetch execution evidence: {}", parsed.executable),
                        category: "windows_prefetch".to_string(),
                        severity: if lolbin {
                            Severity::Medium
                        } else {
                            Severity::Info
                        },
                        confidence: Confidence::Confirmed,
                        status: EvidenceStatus::Confirmed,
                        description: format!(
                            "Executed {} (run_count={}, last_run={}, version=SCCA v{})",
                            parsed.executable, parsed.run_count, last_run_str, ver
                        ),
                        evidence: format!(
                            "{} run_count={} last_run={last_run_str}",
                            parsed.executable, parsed.run_count
                        ),
                        offset: Some(0),
                        extraction_hint: None,
                    });
                } else {
                    out.unresolved.push(UnresolvedDraft {
                        reason: format!("Unsupported or truncated SCCA prefetch version {ver}"),
                        offset: Some(0),
                        limit_hit: false,
                    });
                }
            }
            Err(err) => {
                out.unresolved.push(UnresolvedDraft {
                    reason: format!("Failed to parse Windows Prefetch file: {err:?}"),
                    offset: Some(0),
                    limit_hit: false,
                });
            }
        }

        out
    }
}

struct LegacyPrefetch {
    executable: String,
    run_count: u32,
    run_count_offset: usize,
    last_run_ft: Option<u64>,
    last_run_offset: usize,
}

fn parse_legacy_scca(data: &[u8], version: u32) -> Option<LegacyPrefetch> {
    if data.len() < 84 || &data[4..8] != b"SCCA" {
        return None;
    }
    let executable = decode_utf16le_prefix(data.get(16..76)?);
    let (last_run_offset, run_count_offset) = match version {
        17 => (120usize, 144usize),
        23 => (128usize, 152usize),
        26 => (128usize, 208usize),
        _ => return None,
    };
    let rc_bytes = data.get(run_count_offset..run_count_offset + 4)?;
    let run_count = u32::from_le_bytes([rc_bytes[0], rc_bytes[1], rc_bytes[2], rc_bytes[3]]);
    let lr_bytes = data.get(last_run_offset..last_run_offset + 8)?;
    let ft = u64::from_le_bytes([
        lr_bytes[0],
        lr_bytes[1],
        lr_bytes[2],
        lr_bytes[3],
        lr_bytes[4],
        lr_bytes[5],
        lr_bytes[6],
        lr_bytes[7],
    ]);
    Some(LegacyPrefetch {
        executable,
        run_count,
        run_count_offset,
        last_run_ft: (ft > 0).then_some(ft),
        last_run_offset,
    })
}

// ============================================================================
// 4. Windows Recycle Bin $I Analyzer
// ============================================================================

/// Static-only Windows Recycle Bin `$I` metadata file analyzer (v1 and v2).
pub struct RecycleBinAnalyzer;

impl Analyzer for RecycleBinAnalyzer {
    fn name(&self) -> &'static str {
        "recycle_bin"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        ctx.identification.primary.id == "recycle_bin_i"
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        let mut out = AnalyzerOutput::default();
        let data = ctx.data;
        if data.len() < 28 {
            out.unresolved.push(UnresolvedDraft {
                reason: format!("Truncated Recycle Bin $I file ({} bytes)", data.len()),
                offset: Some(0),
                limit_hit: false,
            });
            return out;
        }

        let version = u64::from_le_bytes([
            data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
        ]);
        let orig_size = u64::from_le_bytes([
            data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15],
        ]);
        let del_ft = u64::from_le_bytes([
            data[16], data[17], data[18], data[19], data[20], data[21], data[22], data[23],
        ]);
        let del_time = filetime_to_iso8601(del_ft).unwrap_or_else(|| format!("raw:{del_ft}"));

        let (orig_path, path_offset) = match version {
            1 => {
                if data.len() < 544 {
                    out.unresolved.push(UnresolvedDraft {
                        reason: format!(
                            "Truncated Recycle Bin $I v1 file ({} bytes; expected 544)",
                            data.len()
                        ),
                        offset: Some(24),
                        limit_hit: false,
                    });
                    return out;
                }
                (decode_utf16le_prefix(&data[24..544]), 24u64)
            }
            2 => {
                let path_chars =
                    u32::from_le_bytes([data[24], data[25], data[26], data[27]]) as usize;
                if path_chars > MAX_RECYCLE_PATH_CHARS {
                    out.unresolved.push(UnresolvedDraft {
                        reason: format!(
                            "Recycle Bin $I v2 path length exceeds cap ({path_chars} > {MAX_RECYCLE_PATH_CHARS})"
                        ),
                        offset: Some(24),
                        limit_hit: true,
                    });
                    return out;
                }
                let byte_len = match path_chars.checked_mul(2) {
                    Some(n) => n,
                    None => {
                        out.unresolved.push(UnresolvedDraft {
                            reason: "Recycle Bin $I v2 path length overflow".to_string(),
                            offset: Some(24),
                            limit_hit: false,
                        });
                        return out;
                    }
                };
                let Some(path_slice) = data.get(28..28 + byte_len) else {
                    out.unresolved.push(UnresolvedDraft {
                        reason: format!(
                            "Truncated Recycle Bin $I v2 path ({} bytes present; declared {byte_len} bytes)",
                            data.len().saturating_sub(28)
                        ),
                        offset: Some(28),
                        limit_hit: false,
                    });
                    return out;
                };
                (decode_utf16le_prefix(path_slice), 28u64)
            }
            other => {
                out.unresolved.push(UnresolvedDraft {
                    reason: format!("Unsupported Recycle Bin $I header version ({other})"),
                    offset: Some(0),
                    limit_hit: false,
                });
                return out;
            }
        };

        out.metadata.push(MetadataEntry {
            group: "recycle_bin".to_string(),
            key: "version".to_string(),
            value: version.to_string(),
            offset: Some(0),
        });
        out.metadata.push(MetadataEntry {
            group: "recycle_bin".to_string(),
            key: "original_size".to_string(),
            value: orig_size.to_string(),
            offset: Some(8),
        });
        out.metadata.push(MetadataEntry {
            group: "recycle_bin".to_string(),
            key: "deletion_time".to_string(),
            value: del_time.clone(),
            offset: Some(16),
        });
        out.metadata.push(MetadataEntry {
            group: "recycle_bin".to_string(),
            key: "original_path".to_string(),
            value: orig_path.clone(),
            offset: Some(path_offset),
        });

        out.findings.push(FindingDraft {
            title: format!("Recycle Bin deleted file: {}", truncate_str(&orig_path, 80)),
            category: "windows_recycle_bin".to_string(),
            severity: Severity::Info,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Confirmed,
            description: format!(
                "Original path: {orig_path} | Size: {orig_size} bytes | Deleted: {del_time} ($I v{version})"
            ),
            evidence: format!("{orig_path} (deleted {del_time})"),
            offset: Some(path_offset),
            extraction_hint: None,
        });

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use viewpoint_core::{ArtifactId, InvestigationMode, Limits, identify::identify};

    fn ctx<'a>(
        name: &'a str,
        data: &'a [u8],
        id: &'a ArtifactId,
        ident: &'a viewpoint_core::Identification,
        limits: &'a Limits,
    ) -> AnalyzerContext<'a> {
        AnalyzerContext {
            id,
            name,
            data,
            identification: ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Deep,
            limits,
        }
    }

    fn utf16le_nul(s: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for u in s.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out.extend_from_slice(&[0, 0]);
        out
    }

    #[test]
    fn recycle_bin_v2_roundtrip() {
        let path = "C:\\Users\\alice\\Desktop\\secret.txt";
        let path_bytes = utf16le_nul(path);
        let path_chars = (path_bytes.len() / 2) as u32;
        let mut buf = Vec::new();
        buf.extend_from_slice(&2u64.to_le_bytes());
        buf.extend_from_slice(&1234u64.to_le_bytes());
        // 2024-01-15T12:00:00Z in FILETIME
        let ft = (1_705_320_000u64 + 11_644_473_600u64) * 10_000_000u64;
        buf.extend_from_slice(&ft.to_le_bytes());
        buf.extend_from_slice(&path_chars.to_le_bytes());
        buf.extend_from_slice(&path_bytes);

        let id = ArtifactId("a1".to_string());
        let ident = identify(&buf, "$I123456.txt");
        assert_eq!(ident.primary.id, "recycle_bin_i");
        let limits = Limits::for_mode(InvestigationMode::Deep);
        let out = RecycleBinAnalyzer.analyze(&ctx("$I123456.txt", &buf, &id, &ident, &limits));
        assert!(out.unresolved.is_empty());
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "original_path" && m.value == path)
        );
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "original_size" && m.value == "1234")
        );
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "deletion_time" && m.value == "2024-01-15T12:00:00Z")
        );
        assert_eq!(out.findings.len(), 1);
    }

    #[test]
    fn recycle_bin_v1_roundtrip() {
        let path = "C:\\temp\\old.doc";
        let mut buf = vec![0u8; 544];
        buf[0..8].copy_from_slice(&1u64.to_le_bytes());
        buf[8..16].copy_from_slice(&512u64.to_le_bytes());
        let ft = (1_700_000_000u64 + 11_644_473_600u64) * 10_000_000u64;
        buf[16..24].copy_from_slice(&ft.to_le_bytes());
        let pb = utf16le_nul(path);
        buf[24..24 + pb.len()].copy_from_slice(&pb);

        let id = ArtifactId("a1".to_string());
        let ident = identify(&buf, "$IABCDEF.doc");
        assert_eq!(ident.primary.id, "recycle_bin_i");
        let limits = Limits::for_mode(InvestigationMode::Deep);
        let out = RecycleBinAnalyzer.analyze(&ctx("$IABCDEF.doc", &buf, &id, &ident, &limits));
        assert!(out.unresolved.is_empty());
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "original_path" && m.value == path)
        );
    }

    #[test]
    fn prefetch_rejects_oversized_mam_declared_size() {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"MAM\x04");
        buf.extend_from_slice(&(u32::MAX).to_le_bytes());
        buf.extend_from_slice(&[0u8; 32]);

        let id = ArtifactId("a1".to_string());
        let ident = identify(&buf, "EVIL.EXE-12345678.pf");
        assert_eq!(ident.primary.id, "prefetch");
        let limits = Limits::for_mode(InvestigationMode::Deep);
        let out =
            PrefetchAnalyzer.analyze(&ctx("EVIL.EXE-12345678.pf", &buf, &id, &ident, &limits));
        assert!(!out.unresolved.is_empty());
        assert!(out.unresolved[0].limit_hit);
    }

    #[test]
    fn prefetch_v30_uncompressed_scca() {
        let mut buf = vec![0u8; 512];
        buf[0..4].copy_from_slice(&30u32.to_le_bytes());
        buf[4..8].copy_from_slice(b"SCCA");
        let total_len = buf.len() as u32;
        buf[12..16].copy_from_slice(&total_len.to_le_bytes());
        let exe = utf16le_nul("POWERSHELL.EXE");
        buf[16..16 + exe.len()].copy_from_slice(&exe);
        // SCCA v30 last run time at offset 128, run count at offset 208
        let ft = (1_705_320_000u64 + 11_644_473_600u64) * 10_000_000u64;
        buf[128..136].copy_from_slice(&ft.to_le_bytes());
        buf[208..212].copy_from_slice(&7u32.to_le_bytes());

        let id = ArtifactId("a1".to_string());
        let ident = identify(&buf, "POWERSHELL.EXE-AAAAAAAA.pf");
        assert_eq!(ident.primary.id, "prefetch");
        let limits = Limits::for_mode(InvestigationMode::Deep);
        let out = PrefetchAnalyzer.analyze(&ctx(
            "POWERSHELL.EXE-AAAAAAAA.pf",
            &buf,
            &id,
            &ident,
            &limits,
        ));
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "executable" && m.value == "POWERSHELL.EXE")
        );
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "run_count" && m.value == "7")
        );
        assert!(out.findings.iter().any(|f| f.severity == Severity::Medium));
    }

    #[test]
    fn empty_and_truncated_inputs_are_safe() {
        let id = ArtifactId("a1".to_string());
        let limits = Limits::for_mode(InvestigationMode::Deep);
        for data in [
            &[][..],
            b"regf",
            b"ElfFile\x00",
            b"MAM\x04",
            b"\x02\x00\x00\x00\x00\x00\x00\x00",
        ] {
            let ident = identify(data, "$Ibad");
            let _ = RegistryHiveAnalyzer.analyze(&ctx("h", data, &id, &ident, &limits));
            let _ = EvtxAnalyzer.analyze(&ctx("e.evtx", data, &id, &ident, &limits));
            let _ = PrefetchAnalyzer.analyze(&ctx("p.pf", data, &id, &ident, &limits));
            let _ = RecycleBinAnalyzer.analyze(&ctx("$Ibad", data, &id, &ident, &limits));
        }
    }

    #[test]
    fn registry_and_evtx_real_fixtures_from_crates() {
        // Test notatin on a minimal malformed regf (must return unresolved cleanly)
        let mut fake_regf = vec![0u8; 4096];
        fake_regf[0..4].copy_from_slice(b"regf");
        let id = ArtifactId("r1".to_string());
        let ident = identify(&fake_regf, "NTUSER.DAT");
        assert_eq!(ident.primary.id, "regf");
        let limits = Limits::for_mode(InvestigationMode::Deep);
        let out =
            RegistryHiveAnalyzer.analyze(&ctx("NTUSER.DAT", &fake_regf, &id, &ident, &limits));
        assert!(!out.unresolved.is_empty());

        // Test evtx on a minimal header-only ElfFile\0 (must yield 0 records cleanly, no panic)
        let mut fake_evtx = vec![0u8; 4096];
        fake_evtx[0..8].copy_from_slice(b"ElfFile\x00");
        let ident_e = identify(&fake_evtx, "Security.evtx");
        assert_eq!(ident_e.primary.id, "evtx");
        let out_e = EvtxAnalyzer.analyze(&ctx("Security.evtx", &fake_evtx, &id, &ident_e, &limits));
        assert!(
            !out_e.unresolved.is_empty()
                || out_e
                    .metadata
                    .iter()
                    .any(|m| m.key == "total_records" && m.value == "0")
        );
    }
}
