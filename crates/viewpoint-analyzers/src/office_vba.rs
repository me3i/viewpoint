//! Bounded, pure-Rust OLE2/CFBF reader and MS-OVBA macro source extractor.
//!
//! Works for both legacy binary Office files (`.doc`, `.xls`, `.ppt`) and OOXML
//! `vbaProject.bin` streams extracted from `.docx`, `.docm`, `.xlsx`, `.xlsm`, `.pptx`, `.pptm`.

use std::collections::HashSet;
use std::io::Read;

use flate2::read::ZlibDecoder;
use viewpoint_core::{
    Analyzer, AnalyzerContext, AnalyzerOutput, Confidence, EvidenceStatus, ExtractedArtifact,
    FindingDraft, MetadataEntry, Severity, TransformationStep, UnresolvedDraft,
};

const OLE_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
const ENDOFCHAIN: u32 = 0xFFFFFFFE;
const FREESECT: u32 = 0xFFFFFFFF;
const MAX_SECTORS: usize = 65_536;
const MAX_DIR_ENTRIES: usize = 1_024;
const MAX_STREAM_BYTES: usize = 4 * 1024 * 1024;
const MAX_TOTAL_STREAM_BYTES: usize = 128 * 1024 * 1024;
const MAX_VBA_OUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_OLE_DEPTH: usize = 2;
const MAX_PPT_RECORDS: usize = 100_000;
const MAX_PPT_EX_OLE_STGS: usize = 32;
const PPT_REC_EX_OLE_OBJ_STG: u16 = 0x1011;

const AUTORUN_TRIGGERS: &[&str] = &[
    "autoopen",
    "auto_open",
    "autoexec",
    "autoclose",
    "document_open",
    "document_close",
    "workbook_open",
    "workbook_activate",
    "worksheet_activate",
    "presentation_open",
];

const LAUNCH_OR_DOWNLOAD_APIS: &[&str] = &[
    "shell(",
    "shell ",
    "wscript.shell",
    "createobject(",
    "urldownloadtofile",
    "xmlhttp",
    "winhttp",
    "internetopen",
    "msxml2.",
    "powershell",
    "cmd.exe",
    "downloadfile",
    "downloadstring",
    "invoke-expression",
    "http://",
    "https://",
];

/// Static-only analyzer for legacy OLE2/CFBF Office files (`.doc`, `.xls`, `.ppt`).
pub struct OleOfficeAnalyzer;

impl Analyzer for OleOfficeAnalyzer {
    fn name(&self) -> &'static str {
        "ole_office"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        ctx.identification.primary.id == "ole"
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        let mut out = AnalyzerOutput::default();
        inspect_ole_vba(ctx.data, ctx.name, &mut out);
        out
    }
}

/// Parse `[MS-OLEPS]` `\x05SummaryInformation` or `\x05DocumentSummaryInformation` stream.
fn parse_ole_property_set(data: &[u8], is_doc_summary: bool, out: &mut AnalyzerOutput) {
    // PropertySetStream header: byteOrder(2=0xFFFE), version(2), sysId(4), clsid(16), numPropSets(4)
    if data.len() < 48 {
        return;
    }
    let byte_order = u16::from_le_bytes([data[0], data[1]]);
    if byte_order != 0xFFFE {
        return;
    }
    let num_sets = u32::from_le_bytes([data[24], data[25], data[26], data[27]]) as usize;
    if num_sets == 0 || num_sets > 8 {
        return;
    }
    // Each FMTID+Offset entry is 20 bytes starting at offset 28.
    let set_off = u32::from_le_bytes([data[44], data[45], data[46], data[47]]) as usize;
    let Some(ps) = data.get(set_off..) else {
        return;
    };
    if ps.len() < 8 {
        return;
    }
    let num_props = u32::from_le_bytes([ps[4], ps[5], ps[6], ps[7]]) as usize;
    for i in 0..num_props.min(64) {
        let e = 8 + i * 8;
        if e + 8 > ps.len() {
            break;
        }
        let pid = u32::from_le_bytes([ps[e], ps[e + 1], ps[e + 2], ps[e + 3]]);
        let val_off = u32::from_le_bytes([ps[e + 4], ps[e + 5], ps[e + 6], ps[e + 7]]) as usize;
        if val_off + 4 > ps.len() {
            continue;
        }
        let key = if is_doc_summary {
            match pid {
                2 => "category",
                14 => "manager",
                15 => "company",
                _ => continue,
            }
        } else {
            match pid {
                2 => "title",
                3 => "subject",
                4 => "author",
                5 => "keywords",
                6 => "comments",
                7 => "template",
                8 => "last_modified_by",
                9 => "revision",
                10 => "edit_time_min",
                11 => "last_printed",
                12 => "created",
                13 => "modified",
                14 => "pages",
                15 => "words",
                16 => "characters",
                18 => "application",
                _ => continue,
            }
        };
        let vt = u32::from_le_bytes([
            ps[val_off],
            ps[val_off + 1],
            ps[val_off + 2],
            ps[val_off + 3],
        ]) & 0xFFFF;
        let payload = &ps[val_off + 4..];
        let val = match vt {
            // VT_I4 (3)
            3 if payload.len() >= 4 => {
                let n = i32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                Some(n.to_string())
            }
            // VT_LPSTR (30)
            30 if payload.len() >= 4 => {
                let len =
                    u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
                let end = 4usize.saturating_add(len.min(512)).min(payload.len());
                let raw = &payload[4..end];
                let clean = raw.split(|&b| b == 0).next().unwrap_or(raw);
                let s = String::from_utf8_lossy(clean).trim().to_string();
                if s.is_empty() { None } else { Some(s) }
            }
            // VT_LPWSTR (31)
            31 if payload.len() >= 4 => {
                let chars =
                    u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
                let byte_len = chars.min(256).saturating_mul(2);
                let end = 4usize.saturating_add(byte_len).min(payload.len());
                let units: Vec<u16> = payload[4..end]
                    .chunks_exact(2)
                    .map(|p| u16::from_le_bytes([p[0], p[1]]))
                    .take_while(|&u| u != 0)
                    .collect();
                let s = String::from_utf16_lossy(&units).trim().to_string();
                if s.is_empty() { None } else { Some(s) }
            }
            // VT_FILETIME (64): 100-ns intervals since 1601-01-01 UTC
            64 if payload.len() >= 8 => {
                let ft = u64::from_le_bytes([
                    payload[0], payload[1], payload[2], payload[3], payload[4], payload[5],
                    payload[6], payload[7],
                ]);
                if pid == 10 {
                    // EditTime is a duration in 100-ns ticks.
                    let mins = ft / 600_000_000;
                    Some(mins.to_string())
                } else if ft > 116_444_736_000_000_000 {
                    let unix_secs = ((ft - 116_444_736_000_000_000) / 10_000_000) as i64;
                    format_unix_utc(unix_secs)
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(v) = val {
            out.metadata.push(MetadataEntry {
                group: "office".to_string(),
                key: key.to_string(),
                value: v,
                offset: Some((set_off + val_off) as u64),
            });
        }
    }
}

fn format_unix_utc(unix_secs: i64) -> Option<String> {
    if !(0..=4_102_444_800).contains(&unix_secs) {
        return None;
    }
    let days = unix_secs / 86_400;
    let rem = unix_secs % 86_400;
    let h = rem / 3_600;
    let m = (rem % 3_600) / 60;
    let s = rem % 60;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if mo <= 2 { y + 1 } else { y };
    Some(format!("{yr:04}-{mo:02}-{d:02} {h:02}:{m:02}:{s:02} UTC"))
}

/// Inspect raw OLE2/CFBF bytes (either a legacy Office document or an extracted `vbaProject.bin`).
/// Extracts any VBA macro source streams into `out.extracted` and emits findings when auto-run
/// triggers are combined with program launch or download indicators.
pub fn inspect_ole_vba(data: &[u8], parent_name: &str, out: &mut AnalyzerOutput) {
    inspect_ole_vba_inner(data, parent_name, 0, out);
}

fn inspect_ole_vba_inner(data: &[u8], parent_name: &str, depth: usize, out: &mut AnalyzerOutput) {
    if depth > MAX_OLE_DEPTH {
        out.unresolved.push(UnresolvedDraft {
            reason: format!("Nested OLE2 storage in '{parent_name}' exceeded max depth ({MAX_OLE_DEPTH}); macro content not inspected"),
            offset: None,
            limit_hit: true,
        });
        return;
    }

    let Some(streams) = read_ole_streams(data) else {
        if depth == 0 && data.starts_with(&OLE_MAGIC) {
            out.unresolved.push(UnresolvedDraft {
                reason: "OLE2/CFBF container structure could not be parsed; macros or embedded active content were not inspected".to_string(),
                offset: Some(0),
                limit_hit: false,
            });
        }
        return;
    };

    if depth == 0 {
        out.metadata.push(MetadataEntry {
            group: "office".to_string(),
            key: "ole_stream_count".to_string(),
            value: streams.len().to_string(),
            offset: Some(0),
        });
    }

    let mut macro_count = 0usize;
    let mut combined_source = String::new();
    let mut has_vba_storage = false;
    let mut has_encryption_info = false;
    let mut has_encrypted_package = false;
    let mut nested_ole_storages: Vec<(usize, Vec<u8>)> = Vec::new();

    for (stream_name, bytes) in &streams {
        let lower_name = stream_name.to_ascii_lowercase();
        if lower_name == "_vba_project" || lower_name == "project" {
            has_vba_storage = true;
        }
        if lower_name == "encryptioninfo" {
            has_encryption_info = true;
            continue;
        }
        if lower_name == "encryptedpackage" {
            has_encrypted_package = true;
            continue;
        }
        // OLE2 PropertySet streams (\x05SummaryInformation & \x05DocumentSummaryInformation).
        if lower_name.ends_with("summaryinformation") && depth == 0 {
            let is_doc_summary = lower_name.ends_with("documentsummaryinformation");
            parse_ole_property_set(bytes, is_doc_summary, out);
            continue;
        }
        // Embedded OLE10Native packages inside legacy Office documents (e.g. .lnk / .exe / .pdf).
        if lower_name.contains("ole10native") {
            if let Some((label, payload)) = parse_ole10_native(bytes) {
                let safe_label: String = label
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                            c
                        } else {
                            '_'
                        }
                    })
                    .take(80)
                    .collect();
                let child_name = format!(
                    "{parent_name}__ole_{}",
                    if safe_label.is_empty() {
                        "embedded.bin".to_string()
                    } else {
                        safe_label
                    }
                );
                out.findings.push(FindingDraft {
                    title: format!("Embedded OLE10Native object ({label})"),
                    category: "embedded".to_string(),
                    severity: Severity::Info,
                    confidence: Confidence::Confirmed,
                    status: EvidenceStatus::Extracted,
                    description: format!(
                        "Extracted {} bytes from OLE10Native stream '{stream_name}' (original label '{label}').",
                        payload.len()
                    ),
                    evidence: format!("label={label}, size={}", payload.len()),
                    offset: Some(0),
                    extraction_hint: Some(child_name.clone()),
                });
                out.extracted.push(ExtractedArtifact {
                    name: child_name,
                    data: payload,
                    step: TransformationStep {
                        method: "ole10native_extract".to_string(),
                        detail: format!("OLE10Native stream '{stream_name}'"),
                        offset: Some(0),
                        length: Some(bytes.len() as u64),
                    },
                    is_decode_step: false,
                });
            }
            continue;
        }

        // Legacy PowerPoint (.ppt) stores VBA projects inside ExOleObjStg (0x1011) records
        // within the "PowerPoint Document" stream, usually zlib-compressed with Z_SYNC_FLUSH.
        if lower_name == "powerpoint document" && depth < MAX_OLE_DEPTH {
            let stgs = extract_ppt_ex_ole_stgs(bytes, parent_name, out);
            nested_ole_storages.extend(stgs);
            continue;
        }

        // Skip CFBF metadata streams that never hold VBA module source.
        if matches!(
            lower_name.as_str(),
            "dir"
                | "_vba_project"
                | "project"
                | "projectwm"
                | "worddocument"
                | "1table"
                | "0table"
                | "workbook"
                | "current user"
                | "pictures"
                | "summaryinformation"
                | "documentsummaryinformation"
        ) || lower_name.contains("compobj")
        {
            continue;
        }

        let source_opt = extract_vba_module_source(bytes);
        let Some(source) = source_opt else {
            continue;
        };

        macro_count += 1;
        if combined_source.len() < MAX_VBA_OUT_BYTES {
            combined_source.push_str(&source);
            combined_source.push('\n');
        }

        let safe_mod: String = stream_name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
            .take(40)
            .collect();
        let child_name = format!(
            "{parent_name}__{}.bas",
            if safe_mod.is_empty() {
                "macro"
            } else {
                &safe_mod
            }
        );

        out.extracted.push(ExtractedArtifact {
            name: child_name,
            data: source.into_bytes(),
            step: TransformationStep {
                method: "vba_extract".to_string(),
                detail: format!("VBA macro source extracted from OLE stream '{stream_name}'"),
                offset: None,
                length: None,
            },
            is_decode_step: true,
        });
    }

    if macro_count > 0 {
        out.metadata.push(MetadataEntry {
            group: "office".to_string(),
            key: "vba_modules_extracted".to_string(),
            value: macro_count.to_string(),
            offset: None,
        });
        analyze_vba_source(&combined_source, macro_count, out);
    } else if has_vba_storage {
        out.unresolved.push(UnresolvedDraft {
            reason: format!(
                "VBA macro storage present in '{parent_name}' but module source could not be extracted"
            ),
            offset: None,
            limit_hit: false,
        });
    }

    if has_encryption_info || has_encrypted_package {
        let streams_found = match (has_encryption_info, has_encrypted_package) {
            (true, true) => "EncryptionInfo, EncryptedPackage",
            (true, false) => "EncryptionInfo",
            (false, true) => "EncryptedPackage",
            (false, false) => unreachable!(),
        };
        out.metadata.push(MetadataEntry {
            group: "office".to_string(),
            key: "encrypted".to_string(),
            value: "true".to_string(),
            offset: Some(0),
        });
        out.findings.push(FindingDraft {
            title: "Encrypted Office document".to_string(),
            category: "crypto".to_string(),
            severity: Severity::Info,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Unresolved,
            description: format!(
                "OLE container holds {streams_found}; document contents and any macros are encrypted and could not be inspected."
            ),
            evidence: streams_found.to_string(),
            offset: Some(0),
            extraction_hint: None,
        });
        out.unresolved.push(UnresolvedDraft {
            reason: format!(
                "Encrypted Office document ({streams_found}); contents and macros were not inspected"
            ),
            offset: Some(0),
            limit_hit: false,
        });
    }

    for (idx, stg_bytes) in nested_ole_storages {
        let child_parent = format!("{parent_name}::ole_stg_{idx}");
        inspect_ole_vba_inner(&stg_bytes, &child_parent, depth + 1, out);
    }
}

/// Walk MS-PPT record headers inside a `PowerPoint Document` stream and decompress
/// any `ExOleObjStg` (`0x1011`) OLE2 storage records (including VBA macro storage).
fn extract_ppt_ex_ole_stgs(
    pp_stream: &[u8],
    parent_name: &str,
    out: &mut AnalyzerOutput,
) -> Vec<(usize, Vec<u8>)> {
    let mut results = Vec::new();
    let mut pos = 0usize;
    let mut records = 0usize;
    let mut stg_idx = 0usize;

    while pos.saturating_add(8) <= pp_stream.len() && records < MAX_PPT_RECORDS {
        records += 1;
        let rec_ver_inst = u16::from_le_bytes([pp_stream[pos], pp_stream[pos + 1]]);
        let rec_type = u16::from_le_bytes([pp_stream[pos + 2], pp_stream[pos + 3]]);
        let rec_len = u32::from_le_bytes([
            pp_stream[pos + 4],
            pp_stream[pos + 5],
            pp_stream[pos + 6],
            pp_stream[pos + 7],
        ]) as usize;
        let rec_ver = rec_ver_inst & 0x0F;
        let rec_inst = rec_ver_inst >> 4;
        let body_start = pos + 8;

        if rec_type == PPT_REC_EX_OLE_OBJ_STG {
            if stg_idx >= MAX_PPT_EX_OLE_STGS {
                out.unresolved.push(UnresolvedDraft {
                    reason: format!(
                        "PowerPoint document '{parent_name}' exceeded max ExOleObjStg records ({MAX_PPT_EX_OLE_STGS}); remaining OLE storages not inspected"
                    ),
                    offset: Some(pos as u64),
                    limit_hit: true,
                });
                break;
            }
            let Some(body_end) = body_start.checked_add(rec_len) else {
                break;
            };
            let Some(payload) = pp_stream.get(body_start..body_end) else {
                out.unresolved.push(UnresolvedDraft {
                    reason: format!(
                        "PowerPoint ExOleObjStg record at stream offset 0x{pos:x} is truncated; embedded OLE/VBA storage not inspected"
                    ),
                    offset: Some(pos as u64),
                    limit_hit: false,
                });
                break;
            };

            let current_idx = stg_idx;
            stg_idx += 1;

            if rec_inst == 1 {
                match decompress_ppt_ole_stg(payload) {
                    Ok(dec) if dec.starts_with(&OLE_MAGIC) => {
                        out.metadata.push(MetadataEntry {
                            group: "office".to_string(),
                            key: format!("ppt_ex_ole_stg_{current_idx}"),
                            value: format!(
                                "decompressed {} bytes -> {} bytes (compressed OLE2 storage)",
                                payload.len(),
                                dec.len()
                            ),
                            offset: Some(pos as u64),
                        });
                        results.push((current_idx, dec));
                    }
                    Ok(_) => {
                        // Valid zlib stream, not an OLE2 container (e.g. non-OLE embedded object).
                    }
                    Err(msg) => {
                        out.unresolved.push(UnresolvedDraft {
                            reason: format!(
                                "PowerPoint compressed ExOleObjStg #{current_idx} at stream offset 0x{pos:x} could not be decompressed ({msg}); embedded OLE/VBA storage not inspected"
                            ),
                            offset: Some(pos as u64),
                            limit_hit: false,
                        });
                    }
                }
            } else if payload.starts_with(&OLE_MAGIC) {
                if payload.len() > MAX_STREAM_BYTES {
                    out.unresolved.push(UnresolvedDraft {
                        reason: format!(
                            "PowerPoint ExOleObjStg #{current_idx} at stream offset 0x{pos:x} exceeded size limit; embedded OLE/VBA storage not inspected"
                        ),
                        offset: Some(pos as u64),
                        limit_hit: true,
                    });
                } else {
                    results.push((current_idx, payload.to_vec()));
                }
            }
        }

        // Container records (ver == 0xF) hold nested child records immediately after the 8-byte header.
        if rec_ver == 0x0F {
            pos = body_start;
        } else {
            let Some(next) = body_start.checked_add(rec_len) else {
                break;
            };
            pos = next;
        }
    }

    results
}

/// Decompress a PowerPoint `ExOleObjStg` compressed payload:
/// 4-byte LE uncompressed length followed by a zlib stream.
/// PowerPoint commonly terminates the stream with `Z_SYNC_FLUSH` (`00 00 ff ff`) without
/// a trailing Adler-32 checksum, so an `UnexpectedEof` is accepted once all `declared_len`
/// bytes of a valid OLE2 header have been decoded.
fn decompress_ppt_ole_stg(payload: &[u8]) -> Result<Vec<u8>, &'static str> {
    if payload.len() < 6 {
        return Err("payload too short");
    }
    let declared_len =
        u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    if declared_len > MAX_STREAM_BYTES {
        return Err("declared uncompressed size exceeds limit");
    }
    let cap = if declared_len == 0 {
        MAX_STREAM_BYTES
    } else {
        declared_len
    };
    let mut decoder = ZlibDecoder::new(&payload[4..]);
    let mut out = Vec::with_capacity(cap.min(64 * 1024));
    let mut buf = [0u8; 8192];
    loop {
        let remaining = cap.saturating_sub(out.len());
        if remaining == 0 {
            // Check whether decoder has unexpected extra data beyond declared_len.
            let mut probe = [0u8; 1];
            match decoder.read(&mut probe) {
                Ok(0) => return Ok(out),
                Ok(_) => return Err("decompressed data exceeded declared size"),
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(out),
                Err(_) => return Err("zlib stream error"),
            }
        }
        let max_read = buf.len().min(remaining);
        match decoder.read(&mut buf[..max_read]) {
            Ok(0) => {
                return Ok(out);
            }
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if out.len() >= 1024 * 1024 {
                    let comp_len = payload[4..].len().max(1) as u64;
                    if (out.len() as u64) / comp_len >= crate::decode::MAX_DECOMPRESS_BOMB_RATIO {
                        return Err("decompression bomb ratio exceeded");
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                if out.len() >= declared_len && declared_len >= 512 && out.starts_with(&OLE_MAGIC) {
                    return Ok(out);
                }
                return Err("truncated zlib stream");
            }
            Err(_) => return Err("invalid zlib stream"),
        }
    }
}

fn analyze_vba_source(source: &str, module_count: usize, out: &mut AnalyzerOutput) {
    let lc = source.to_ascii_lowercase();
    let matched_trigger = AUTORUN_TRIGGERS.iter().copied().find(|t| lc.contains(t));
    let matched_action = LAUNCH_OR_DOWNLOAD_APIS
        .iter()
        .copied()
        .find(|a| lc.contains(a));

    match (matched_trigger, matched_action) {
        (Some(trigger), Some(action)) => {
            out.findings.push(FindingDraft {
                title: "Office macro auto-run with program launch/download".to_string(),
                category: "document_security".to_string(),
                severity: Severity::Critical,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: format!(
                    "Extracted VBA source ({module_count} module(s)) combines auto-run trigger '{trigger}' with launch/download API '{action}'."
                ),
                evidence: format!("trigger={trigger}, action={action}"),
                offset: None,
                extraction_hint: None,
            });
        }
        (Some(trigger), None) => {
            out.findings.push(FindingDraft {
                title: "Office macro contains auto-run trigger".to_string(),
                category: "document_security".to_string(),
                severity: Severity::High,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: format!(
                    "Extracted VBA source ({module_count} module(s)) defines auto-run trigger '{trigger}'."
                ),
                evidence: format!("trigger={trigger}"),
                offset: None,
                extraction_hint: None,
            });
        }
        (None, Some(action)) => {
            out.findings.push(FindingDraft {
                title: "Office macro contains program launch/download indicator".to_string(),
                category: "document_security".to_string(),
                severity: Severity::Medium,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Heuristic,
                description: format!(
                    "Extracted VBA source ({module_count} module(s)) references '{action}'."
                ),
                evidence: format!("action={action}"),
                offset: None,
                extraction_hint: None,
            });
        }
        (None, None) => {
            out.findings.push(FindingDraft {
                title: format!("Office VBA macro source extracted ({module_count} module(s))"),
                category: "document".to_string(),
                severity: Severity::Info,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Decoded,
                description: "Macro source was statically extracted (never executed). No auto-run or launch/download trigger detected.".to_string(),
                evidence: format!("{module_count} VBA module(s)"),
                offset: None,
                extraction_hint: None,
            });
        }
    }
}

/// Try to decompress a VBA stream using MS-OVBA RLE (either from offset 0 or after a
/// standard VBA module header containing `0x01` followed by a compressed chunk header).
/// Falls back to detecting plain uncompressed VBA source text.
fn extract_vba_module_source(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    // 1. Try direct MS-OVBA compressed container at offset 0.
    if bytes[0] == 0x01
        && let Some(dec) = decompress_ms_ovba_to_string(bytes)
        && looks_like_vba_source(&dec)
    {
        return Some(dec);
    }
    // 2. Scan forward for MS-OVBA signature byte 0x01 with a valid chunk signature (0b011).
    let scan_limit = bytes.len().min(64 * 1024);
    for i in 1..scan_limit.saturating_sub(3) {
        if bytes[i] == 0x01 {
            let chunk_hdr = u16::from_le_bytes([bytes[i + 1], bytes[i + 2]]);
            if (chunk_hdr >> 12) & 0x7 == 0x3
                && let Some(dec) = decompress_ms_ovba_to_string(&bytes[i..])
                && looks_like_vba_source(&dec)
            {
                return Some(dec);
            }
        }
    }
    // 3. Fallback: uncompressed ASCII/UTF-8 VBA source inside stream.
    if bytes.len() <= MAX_VBA_OUT_BYTES
        && let Ok(text) = std::str::from_utf8(bytes)
        && looks_like_vba_source(text)
    {
        return Some(text.to_string());
    }
    None
}

fn looks_like_vba_source(text: &str) -> bool {
    let lc = text.to_ascii_lowercase();
    let has_vba_kw = lc.contains("sub ")
        || lc.contains("function ")
        || lc.contains("attribute vb_")
        || lc.contains("dim ");
    if !has_vba_kw {
        return false;
    }
    let printable = text
        .chars()
        .filter(|c| c.is_ascii_graphic() || c.is_ascii_whitespace())
        .count();
    printable * 10 >= text.chars().count().max(1) * 8
}

fn decompress_ms_ovba_to_string(src: &[u8]) -> Option<String> {
    let out = decompress_ms_ovba_bytes(src)?;
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// Public byte-level MS-OVBA RLE decompressor for direct unit & fuzz testing.
pub fn decompress_ms_ovba_bytes(src: &[u8]) -> Option<Vec<u8>> {
    if src.len() < 3 || src[0] != 0x01 {
        return None;
    }
    let mut pos = 1usize;
    let mut out = Vec::new();
    while pos + 2 <= src.len() {
        let header = u16::from_le_bytes([src[pos], src[pos + 1]]);
        pos += 2;
        let chunk_sig = (header >> 12) & 0x7;
        if chunk_sig != 0x3 {
            break;
        }
        let is_compressed = (header & 0x8000) != 0;
        let chunk_data_size = ((header & 0x0FFF) as usize) + 1;
        let chunk_end = pos.saturating_add(chunk_data_size).min(src.len());
        let chunk_start_out = out.len();

        if !is_compressed {
            let take = chunk_end.saturating_sub(pos);
            if out.len().saturating_add(take) > MAX_VBA_OUT_BYTES {
                return None;
            }
            out.extend_from_slice(&src[pos..chunk_end]);
            pos = chunk_end;
            continue;
        }

        while pos < chunk_end {
            let flag_byte = src[pos];
            pos += 1;
            for bit in 0..8 {
                if pos >= chunk_end {
                    break;
                }
                if (flag_byte & (1 << bit)) == 0 {
                    if out.len() >= MAX_VBA_OUT_BYTES {
                        return None;
                    }
                    out.push(src[pos]);
                    pos += 1;
                } else {
                    if pos + 2 > chunk_end {
                        pos = chunk_end;
                        break;
                    }
                    let token = u16::from_le_bytes([src[pos], src[pos + 1]]);
                    pos += 2;
                    let diff = out.len().saturating_sub(chunk_start_out);
                    let bit_count = if diff <= 16 {
                        4usize
                    } else {
                        ((diff - 1).ilog2() as usize + 1).max(4)
                    };
                    if bit_count >= 16 {
                        return None;
                    }
                    let length_mask = (1u16 << (16 - bit_count)) - 1;
                    let offset_mask = !length_mask;
                    let length = ((token & length_mask) as usize) + 3;
                    let offset = (((token & offset_mask) >> (16 - bit_count)) as usize) + 1;
                    if offset == 0 || offset > out.len() {
                        return None;
                    }
                    if out.len().saturating_add(length) > MAX_VBA_OUT_BYTES {
                        return None;
                    }
                    for _ in 0..length {
                        let idx = out.len() - offset;
                        let b = out[idx];
                        out.push(b);
                    }
                }
            }
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

/// Bounded OLE2/CFBF reader returning `(stream_name, stream_bytes)` pairs.
/// Parse an MS-OLEDS `\x01Ole10Native` embedded object stream.
/// Returns `(label_filename, payload_bytes)` with strict bounds checking.
fn parse_ole10_native(stream: &[u8]) -> Option<(String, Vec<u8>)> {
    if stream.len() < 10 {
        return None;
    }
    let total_size = u32::from_le_bytes([stream[0], stream[1], stream[2], stream[3]]) as usize;
    let body = stream.get(4..4usize.checked_add(total_size)?.min(stream.len()))?;
    if body.len() < 4 {
        return None;
    }
    // Skip flags (u16)
    let mut pos = 2usize;
    let read_cstr = |buf: &[u8], start: usize| -> Option<(String, usize)> {
        let rel = buf.get(start..)?.iter().position(|&b| b == 0)?;
        let s = String::from_utf8_lossy(&buf[start..start + rel]).into_owned();
        Some((s, start + rel + 1))
    };
    let (label, next) = read_cstr(body, pos)?;
    pos = next;
    let (_org_path, next) = read_cstr(body, pos)?;
    pos = next;
    // flags2 (u32) + temp_path_len (u32)
    if pos + 8 > body.len() {
        return None;
    }
    pos += 4; // flags2 (typically 0x00000002)
    let temp_len =
        u32::from_le_bytes([body[pos], body[pos + 1], body[pos + 2], body[pos + 3]]) as usize;
    pos = pos.checked_add(4)?.checked_add(temp_len)?;
    if pos + 4 > body.len() {
        return None;
    }
    let data_len =
        u32::from_le_bytes([body[pos], body[pos + 1], body[pos + 2], body[pos + 3]]) as usize;
    pos += 4;
    let payload = body.get(pos..pos.checked_add(data_len)?)?;
    if payload.is_empty() || payload.len() > MAX_VBA_OUT_BYTES * 8 {
        return None;
    }
    Some((label, payload.to_vec()))
}

pub(crate) fn read_ole_streams(data: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    if data.len() < 512 || data[..8] != OLE_MAGIC {
        return None;
    }
    let sector_shift = u16::from_le_bytes([data[0x1E], data[0x1F]]) as usize;
    if !(9..=12).contains(&sector_shift) {
        return None;
    }
    let sector_size = 1usize << sector_shift;
    let mini_sector_shift = u16::from_le_bytes([data[0x20], data[0x21]]) as usize;
    if !(4..=8).contains(&mini_sector_shift) {
        return None;
    }
    let mini_sector_size = 1usize << mini_sector_shift;
    let num_fat_sectors = read_u32_le(data, 0x2C)? as usize;
    let first_dir_sector = read_u32_le(data, 0x30)?;
    let mini_cutoff = read_u32_le(data, 0x38)? as usize;
    let first_minifat_sector = read_u32_le(data, 0x3C)?;
    let num_minifat_sectors = read_u32_le(data, 0x40)? as usize;
    let mut first_difat_sector = read_u32_le(data, 0x44)?;
    let num_difat_sectors = read_u32_le(data, 0x48)? as usize;

    // Build DIFAT -> list of FAT sector indices.
    let mut fat_sectors = Vec::with_capacity(num_fat_sectors.min(MAX_SECTORS));
    for i in 0..109 {
        if fat_sectors.len() >= num_fat_sectors || fat_sectors.len() >= MAX_SECTORS {
            break;
        }
        let s = read_u32_le(data, 0x4C + i * 4)?;
        if s != FREESECT && s != ENDOFCHAIN {
            fat_sectors.push(s);
        }
    }
    let mut difat_visited = HashSet::new();
    for _ in 0..num_difat_sectors.min(128) {
        if first_difat_sector == ENDOFCHAIN
            || first_difat_sector == FREESECT
            || !difat_visited.insert(first_difat_sector)
        {
            break;
        }
        let sec = sector_slice(data, first_difat_sector, sector_size)?;
        let entries_per_sec = (sector_size / 4).saturating_sub(1);
        for i in 0..entries_per_sec {
            if fat_sectors.len() >= num_fat_sectors || fat_sectors.len() >= MAX_SECTORS {
                break;
            }
            let s = read_u32_le(sec, i * 4)?;
            if s != FREESECT && s != ENDOFCHAIN {
                fat_sectors.push(s);
            }
        }
        first_difat_sector = read_u32_le(sec, entries_per_sec * 4)?;
    }

    // Build FAT table.
    let mut fat = Vec::new();
    for sec_idx in fat_sectors {
        let Some(sec) = sector_slice(data, sec_idx, sector_size) else {
            break;
        };
        for chunk in sec.chunks_exact(4) {
            if fat.len() >= MAX_SECTORS {
                break;
            }
            fat.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
        }
    }

    // Read Directory stream.
    let dir_bytes = read_chain(
        data,
        &fat,
        first_dir_sector,
        sector_size,
        MAX_DIR_ENTRIES * 128,
    )?;

    // Parse directory entries to find Root Entry (for mini-stream) and user streams.
    struct DirEntry {
        name: String,
        obj_type: u8,
        start_sector: u32,
        size: usize,
    }
    let mut entries = Vec::new();
    for chunk in dir_bytes.chunks_exact(128).take(MAX_DIR_ENTRIES) {
        let obj_type = chunk[0x42];
        if obj_type == 0 {
            continue;
        }
        let name_len = (u16::from_le_bytes([chunk[0x40], chunk[0x41]]) as usize).min(64);
        let name_bytes = &chunk[..name_len.saturating_sub(2)];
        let name_u16: Vec<u16> = name_bytes
            .chunks_exact(2)
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .collect();
        let name = String::from_utf16_lossy(&name_u16);
        let start_sector = u32::from_le_bytes([chunk[0x74], chunk[0x75], chunk[0x76], chunk[0x77]]);
        let size =
            u32::from_le_bytes([chunk[0x78], chunk[0x79], chunk[0x7A], chunk[0x7B]]) as usize;
        entries.push(DirEntry {
            name,
            obj_type,
            start_sector,
            size,
        });
    }

    // Build mini-stream and mini-FAT if present.
    let root_entry = entries.iter().find(|e| e.obj_type == 5);
    let mini_stream = if let Some(root) = root_entry
        && root.start_sector != ENDOFCHAIN
        && root.start_sector != FREESECT
    {
        read_chain(
            data,
            &fat,
            root.start_sector,
            sector_size,
            root.size.min(MAX_STREAM_BYTES),
        )
        .unwrap_or_default()
    } else {
        Vec::new()
    };

    let mut minifat = Vec::new();
    if num_minifat_sectors > 0
        && first_minifat_sector != ENDOFCHAIN
        && first_minifat_sector != FREESECT
    {
        if let Some(mf_bytes) = read_chain(
            data,
            &fat,
            first_minifat_sector,
            sector_size,
            num_minifat_sectors
                .saturating_mul(sector_size)
                .min(MAX_STREAM_BYTES),
        ) {
            for chunk in mf_bytes.chunks_exact(4) {
                if minifat.len() >= MAX_SECTORS {
                    break;
                }
                minifat.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
            }
        }
    }

    let mut result = Vec::new();
    let mut total_bytes_read = 0usize;
    for entry in entries {
        if entry.obj_type != 2 || entry.size == 0 || entry.size > MAX_STREAM_BYTES {
            continue;
        }
        if total_bytes_read.saturating_add(entry.size) > MAX_TOTAL_STREAM_BYTES {
            break;
        }
        let stream_bytes =
            if entry.size < mini_cutoff && !mini_stream.is_empty() && !minifat.is_empty() {
                read_mini_chain(
                    &mini_stream,
                    &minifat,
                    entry.start_sector,
                    mini_sector_size,
                    entry.size,
                )
            } else {
                read_chain(data, &fat, entry.start_sector, sector_size, entry.size)
            };
        if let Some(bytes) = stream_bytes {
            total_bytes_read = total_bytes_read.saturating_add(bytes.len());
            result.push((entry.name, bytes));
        }
    }
    Some(result)
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let slice = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn sector_slice(data: &[u8], sector: u32, sector_size: usize) -> Option<&[u8]> {
    let start = (sector as usize).checked_add(1)?.checked_mul(sector_size)?;
    let end = start.checked_add(sector_size)?;
    data.get(start..end)
}

fn read_chain(
    data: &[u8],
    fat: &[u32],
    start: u32,
    sector_size: usize,
    max_bytes: usize,
) -> Option<Vec<u8>> {
    if start == ENDOFCHAIN || start == FREESECT {
        return None;
    }
    let mut out = Vec::new();
    let mut visited = HashSet::new();
    let mut cur = start;
    while cur != ENDOFCHAIN && cur != FREESECT && out.len() < max_bytes {
        if !visited.insert(cur) || visited.len() > MAX_SECTORS {
            break;
        }
        let sec = sector_slice(data, cur, sector_size)?;
        let need = (max_bytes - out.len()).min(sec.len());
        out.extend_from_slice(&sec[..need]);
        cur = *fat.get(cur as usize)?;
    }
    Some(out)
}

fn read_mini_chain(
    mini_stream: &[u8],
    minifat: &[u32],
    start: u32,
    mini_sector_size: usize,
    max_bytes: usize,
) -> Option<Vec<u8>> {
    if start == ENDOFCHAIN || start == FREESECT {
        return None;
    }
    let mut out = Vec::new();
    let mut visited = HashSet::new();
    let mut cur = start;
    while cur != ENDOFCHAIN && cur != FREESECT && out.len() < max_bytes {
        if !visited.insert(cur) || visited.len() > MAX_SECTORS {
            break;
        }
        let off = (cur as usize).checked_mul(mini_sector_size)?;
        let end = off.checked_add(mini_sector_size)?;
        let sec = mini_stream.get(off..end)?;
        let need = (max_bytes - out.len()).min(sec.len());
        out.extend_from_slice(&sec[..need]);
        cur = *minifat.get(cur as usize)?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal valid OLE2/CFBF container with a single named stream.
    fn build_minimal_ole(stream_name: &str, stream_data: &[u8]) -> Vec<u8> {
        let sector_size = 512usize;
        let data_sectors = stream_data.len().div_ceil(sector_size);
        let data_sectors = data_sectors.max(1);
        // Layout: Header (512B), FAT (sec 0), Dir (sec 1), Stream (sec 2..).
        let total_sectors = 2 + data_sectors;
        let mut buf = vec![0u8; (1 + total_sectors) * sector_size];
        buf[..8].copy_from_slice(&OLE_MAGIC);
        buf[0x1C..0x1E].copy_from_slice(&0xFFFEu16.to_le_bytes()); // byte order
        buf[0x1E..0x20].copy_from_slice(&9u16.to_le_bytes()); // sector_shift = 9 (512B)
        buf[0x20..0x22].copy_from_slice(&6u16.to_le_bytes()); // mini_sector_shift = 6 (64B)
        buf[0x2C..0x30].copy_from_slice(&1u32.to_le_bytes()); // 1 FAT sector
        buf[0x30..0x34].copy_from_slice(&1u32.to_le_bytes()); // dir starts at sec 1
        buf[0x38..0x3C].copy_from_slice(&0x1000u32.to_le_bytes()); // mini cutoff 4096
        buf[0x3C..0x40].copy_from_slice(&ENDOFCHAIN.to_le_bytes());
        buf[0x44..0x48].copy_from_slice(&ENDOFCHAIN.to_le_bytes());
        for i in 0..109 {
            let v = if i == 0 { 0u32 } else { FREESECT };
            buf[0x4C + i * 4..0x4C + i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }

        // FAT at sector 0
        let fat_off = sector_size;
        for i in 0..(sector_size / 4) {
            buf[fat_off + i * 4..fat_off + i * 4 + 4].copy_from_slice(&FREESECT.to_le_bytes());
        }
        buf[fat_off..fat_off + 4].copy_from_slice(&0xFFFFFFFDu32.to_le_bytes()); // FATSECT
        buf[fat_off + 4..fat_off + 8].copy_from_slice(&ENDOFCHAIN.to_le_bytes()); // Dir
        for i in 0..data_sectors {
            let sec_idx = 2 + i;
            let next = if i + 1 == data_sectors {
                ENDOFCHAIN
            } else {
                (sec_idx + 1) as u32
            };
            buf[fat_off + sec_idx * 4..fat_off + sec_idx * 4 + 4]
                .copy_from_slice(&next.to_le_bytes());
        }

        // Dir at sector 1: entry 0 = Root Entry, entry 1 = stream
        let dir_off = 2 * sector_size;
        let root_name: Vec<u16> = "Root Entry\0".encode_utf16().collect();
        for (i, u) in root_name.iter().enumerate() {
            buf[dir_off + i * 2..dir_off + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        buf[dir_off + 0x40..dir_off + 0x42]
            .copy_from_slice(&((root_name.len() * 2) as u16).to_le_bytes());
        buf[dir_off + 0x42] = 5; // Root Storage
        buf[dir_off + 0x74..dir_off + 0x78].copy_from_slice(&ENDOFCHAIN.to_le_bytes());

        let e_off = dir_off + 128;
        let mut s_name: Vec<u16> = stream_name.encode_utf16().collect();
        s_name.push(0);
        for (i, u) in s_name.iter().enumerate() {
            buf[e_off + i * 2..e_off + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        buf[e_off + 0x40..e_off + 0x42].copy_from_slice(&((s_name.len() * 2) as u16).to_le_bytes());
        buf[e_off + 0x42] = 2; // Stream
        buf[e_off + 0x74..e_off + 0x78].copy_from_slice(&2u32.to_le_bytes());
        buf[e_off + 0x78..e_off + 0x7C].copy_from_slice(&(stream_data.len() as u32).to_le_bytes());

        // Stream data at sector 2
        let s_off = 3 * sector_size;
        buf[s_off..s_off + stream_data.len()].copy_from_slice(stream_data);
        buf
    }

    #[test]
    fn extracts_uncompressed_vba_and_flags_autorun_plus_launch() {
        let mut vba = b"Attribute VB_Name = \"Module1\"\r\n\
Sub AutoOpen()\r\n\
    Shell \"cmd.exe /c echo demo\", vbHide\r\n\
End Sub\r\n"
            .to_vec();
        // Pad >= 4096 bytes so it uses regular FAT sectors.
        vba.resize(4096, b' ');
        let ole = build_minimal_ole("Module1", &vba);
        let mut out = AnalyzerOutput::default();
        inspect_ole_vba(&ole, "invoice.doc", &mut out);
        assert_eq!(out.extracted.len(), 1);
        assert!(
            out.findings.iter().any(|f| {
                f.title.contains("auto-run with program launch/download")
                    && f.severity == Severity::Critical
            }),
            "expected critical auto-run+launch finding, got: {:?}",
            out.findings
        );
    }

    #[test]
    fn decompresses_ms_ovba_uncompressed_chunk() {
        let src = b"Sub Test()\r\nEnd Sub\r\n";
        let mut container = vec![0x01u8];
        let hdr: u16 = 0x3000 | ((src.len() as u16) - 1);
        container.extend_from_slice(&hdr.to_le_bytes());
        container.extend_from_slice(src);
        let out = decompress_ms_ovba_bytes(&container).expect("decompress");
        assert_eq!(out, src);
    }

    #[test]
    fn handles_empty_and_malformed_ole_and_ovba() {
        assert!(read_ole_streams(&[]).is_none());
        assert!(read_ole_streams(&OLE_MAGIC).is_none());
        assert!(decompress_ms_ovba_bytes(&[]).is_none());
        assert!(decompress_ms_ovba_bytes(&[0x01, 0xFF, 0xFF]).is_none());
        assert!(decompress_ppt_ole_stg(&[]).is_err());
        assert!(decompress_ppt_ole_stg(&[0xFF, 0xFF, 0xFF, 0x7F, 0x78, 0x01]).is_err());
    }

    #[test]
    fn extracts_vba_from_compressed_ppt_ex_ole_obj_stg() {
        use flate2::{Compression, write::ZlibEncoder};
        use std::io::Write;

        let mut vba = b"Attribute VB_Name = \"Module1\"\r\n\
Sub Auto_Open()\r\n\
    MsgBox \"hello\"\r\n\
End Sub\r\n"
            .to_vec();
        vba.resize(4096, b' ');
        let inner_ole = build_minimal_ole("Module1", &vba);

        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&inner_ole).expect("zlib write");
        let mut zbytes = enc.finish().expect("zlib finish");
        // Strip trailing Adler-32 checksum to mimic PowerPoint's Z_SYNC_FLUSH quirk.
        zbytes.truncate(zbytes.len().saturating_sub(4));

        let mut stg_payload = (inner_ole.len() as u32).to_le_bytes().to_vec();
        stg_payload.extend_from_slice(&zbytes);

        let mut ppt_stream = Vec::new();
        // ExOleObjStg record: ver=0, inst=1 (compressed) => 0x0010, type=0x1011
        ppt_stream.extend_from_slice(&0x0010u16.to_le_bytes());
        ppt_stream.extend_from_slice(&PPT_REC_EX_OLE_OBJ_STG.to_le_bytes());
        ppt_stream.extend_from_slice(&(stg_payload.len() as u32).to_le_bytes());
        ppt_stream.extend_from_slice(&stg_payload);

        let outer_ppt = build_minimal_ole("PowerPoint Document", &ppt_stream);
        let mut out = AnalyzerOutput::default();
        inspect_ole_vba(&outer_ppt, "deck.ppt", &mut out);
        assert_eq!(out.extracted.len(), 1, "expected extracted VBA module");
        assert!(
            out.findings
                .iter()
                .any(|f| f.title.contains("auto-run trigger") && f.severity == Severity::High),
            "expected high auto-run finding, got: {:?}",
            out.findings
        );
    }

    #[test]
    fn reports_unresolved_when_ppt_ex_ole_obj_stg_corrupt() {
        let mut ppt_stream = Vec::new();
        let bad_payload = [0x00, 0x10, 0x00, 0x00, 0x78, 0x9C, 0xFF, 0xFF, 0xFF];
        ppt_stream.extend_from_slice(&0x0010u16.to_le_bytes());
        ppt_stream.extend_from_slice(&PPT_REC_EX_OLE_OBJ_STG.to_le_bytes());
        ppt_stream.extend_from_slice(&(bad_payload.len() as u32).to_le_bytes());
        ppt_stream.extend_from_slice(&bad_payload);

        let outer_ppt = build_minimal_ole("PowerPoint Document", &ppt_stream);
        let mut out = AnalyzerOutput::default();
        inspect_ole_vba(&outer_ppt, "corrupt.ppt", &mut out);
        assert!(
            !out.unresolved.is_empty(),
            "corrupt compressed ExOleObjStg must emit an unresolved entry"
        );
    }

    #[test]
    fn detects_encrypted_office_ole_document_as_unresolved() {
        let ole = build_minimal_ole("EncryptionInfo", &[0x04, 0x00, 0x02, 0x00, 0x40, 0x00]);
        let mut out = AnalyzerOutput::default();
        inspect_ole_vba(&ole, "encrypted.docx", &mut out);
        assert!(
            out.findings
                .iter()
                .any(|f| f.title == "Encrypted Office document" && f.severity == Severity::Info),
            "expected encrypted Office INFO finding, got: {:?}",
            out.findings
        );
        assert!(
            out.unresolved
                .iter()
                .any(|u| u.reason.contains("Encrypted Office document")),
            "expected unresolved item for encrypted Office document, got: {:?}",
            out.unresolved
        );
    }

    #[test]
    fn extracts_ole10_native_embedded_object() {
        let payload = b"LNK_PAYLOAD_DEMO";
        let mut body = Vec::new();
        body.extend_from_slice(&2u16.to_le_bytes()); // flags
        body.extend_from_slice(b"dropper.lnk\0");
        body.extend_from_slice(b"C:\\temp\\dropper.lnk\0");
        body.extend_from_slice(&2u32.to_le_bytes()); // flags2
        let temp = b"C:\\tmp\\d.lnk\0";
        body.extend_from_slice(&(temp.len() as u32).to_le_bytes());
        body.extend_from_slice(temp);
        body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        body.extend_from_slice(payload);

        let mut stream = (body.len() as u32).to_le_bytes().to_vec();
        stream.extend_from_slice(&body);

        let (label, got) = parse_ole10_native(&stream).expect("ole10native");
        assert_eq!(label, "dropper.lnk");
        assert_eq!(got, payload);
        assert!(parse_ole10_native(&[0, 0, 0, 0]).is_none());
    }
}
