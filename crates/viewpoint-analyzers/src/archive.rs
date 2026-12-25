use std::io::{Cursor, Read};

use viewpoint_core::{
    Analyzer, AnalyzerContext, AnalyzerOutput, Confidence, EvidenceStatus, ExtractedArtifact,
    FindingDraft, InvestigationMode, MetadataEntry, Severity, StructureNode, TransformationStep,
    UnresolvedDraft,
};

use crate::archive_ext;
use crate::decode::{DecompressResult, bounded_deflate_checked, bounded_read_checked};

const MAX_ARCHIVE_ENTRIES: usize = 256;
const MAX_ENTRY_EXTRACT_DEFAULT: usize = 8 * 1024 * 1024;
const MAX_ENTRY_EXTRACT_DEEP: usize = 32 * 1024 * 1024;
const MAX_TOTAL_EXTRACT_DEFAULT: usize = 32 * 1024 * 1024;
const MAX_TOTAL_EXTRACT_DEEP: usize = 128 * 1024 * 1024;
const MAX_BOMB_RATIO: u64 = 100;

fn extract_limits(mode: InvestigationMode) -> (usize, usize, &'static str) {
    match mode {
        InvestigationMode::Default => (
            MAX_ENTRY_EXTRACT_DEFAULT,
            MAX_TOTAL_EXTRACT_DEFAULT,
            " (rerun with --deep to raise to 32 MiB)",
        ),
        InvestigationMode::Deep => (MAX_ENTRY_EXTRACT_DEEP, MAX_TOTAL_EXTRACT_DEEP, ""),
    }
}

/// Archive inspector & safe bounded extractor for ZIP, TAR, GZIP, BZIP2, XZ, Zstd, and 7z.
pub struct ArchiveAnalyzer;

impl Analyzer for ArchiveAnalyzer {
    fn name(&self) -> &'static str {
        "archive"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        let d = ctx.data;
        d.starts_with(b"PK\x03\x04")
            || d.starts_with(b"PK\x05\x06")
            || (d.len() >= 265 && &d[257..262] == b"ustar")
            || d.starts_with(&[0x1F, 0x8B, 0x08])
            || archive_ext::is_extended_archive(d)
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        let mut out = AnalyzerOutput::default();
        if ctx.data.starts_with(b"PK\x03\x04") || ctx.data.starts_with(b"PK\x05\x06") {
            analyze_zip(ctx.data, ctx.name, ctx.mode, &mut out);
        } else if ctx.data.len() >= 265 && &ctx.data[257..262] == b"ustar" {
            analyze_tar(ctx.data, ctx.name, ctx.mode, &mut out);
        } else if ctx.data.starts_with(&[0x1F, 0x8B, 0x08]) {
            analyze_gzip_header(ctx.data, &mut out);
        } else if archive_ext::is_extended_archive(ctx.data) {
            archive_ext::analyze_extended_archive_with_mode(ctx.data, ctx.name, ctx.mode, &mut out);
        }
        out
    }
}

fn analyze_zip(data: &[u8], root_name: &str, mode: InvestigationMode, out: &mut AnalyzerOutput) {
    // Prefer the `zip` crate so the Central Directory, data descriptors (flags & 0x08),
    // and ZIP64 headers are handled properly.
    if analyze_zip_central_dir(data, root_name, mode, out) {
        return;
    }
    // Fallback to bounded local-header scanning for carved/truncated ZIPs without a valid EOCD.
    out.unresolved.push(UnresolvedDraft {
        reason: "ZIP Central Directory missing or invalid; fell back to local-header scan"
            .to_string(),
        offset: Some(0),
        limit_hit: false,
    });
    analyze_zip_local_headers(data, root_name, mode, out);
}

fn analyze_zip_central_dir(
    data: &[u8],
    root_name: &str,
    mode: InvestigationMode,
    out: &mut AnalyzerOutput,
) -> bool {
    let (max_entry, max_total, deep_hint) = extract_limits(mode);
    let Ok(mut archive) = zip::ZipArchive::new(Cursor::new(data)) else {
        return false;
    };

    let total_entries = archive.len();
    let comment = archive.comment();
    if !comment.is_empty() {
        out.metadata.push(MetadataEntry {
            group: "archive".to_string(),
            key: "zip_comment".to_string(),
            value: String::from_utf8_lossy(&comment[..comment.len().min(512)]).into_owned(),
            offset: None,
        });
    }

    let limit = total_entries.min(MAX_ARCHIVE_ENTRIES);
    if total_entries > MAX_ARCHIVE_ENTRIES {
        out.unresolved.push(UnresolvedDraft {
            reason: format!("ZIP entry limit reached ({MAX_ARCHIVE_ENTRIES} of {total_entries})"),
            offset: None,
            limit_hit: true,
        });
    }

    let mut total_extracted = 0usize;
    for i in 0..limit {
        let Ok(file) = archive.by_index_raw(i) else {
            out.unresolved.push(UnresolvedDraft {
                reason: format!("Failed to read ZIP entry #{i}"),
                offset: None,
                limit_hit: false,
            });
            continue;
        };

        let entry_name = file
            .name()
            .map(std::borrow::Cow::into_owned)
            .unwrap_or_else(|_| format!("entry_{i}"));
        let encrypted = file.encrypted();
        let comp_size = file.compressed_size();
        let uncomp_size = file.size();
        let header_off = file.header_start();
        let method = format!("{:?}", file.compression());
        let is_dir = file.is_dir();

        if is_traversal_path(&entry_name) {
            out.findings.push(FindingDraft {
                title: "ZIP path traversal entry name".to_string(),
                category: "archive_security".to_string(),
                severity: Severity::High,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: format!(
                    "Entry '{entry_name}' contains absolute or parent-traversal path segments."
                ),
                evidence: entry_name.clone(),
                offset: Some(header_off),
                extraction_hint: None,
            });
        }

        if encrypted {
            out.unresolved.push(UnresolvedDraft {
                reason: format!("Encrypted ZIP entry '{entry_name}' (password required)"),
                offset: Some(header_off),
                limit_hit: false,
            });
            out.findings.push(FindingDraft {
                title: "Encrypted ZIP entry detected".to_string(),
                category: "crypto".to_string(),
                severity: Severity::Info,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Unresolved,
                description: format!("ZIP entry '{entry_name}' is marked encrypted."),
                evidence: format!("method={method}"),
                offset: Some(header_off),
                extraction_hint: None,
            });
        }

        let ratio = uncomp_size.checked_div(comp_size).unwrap_or(0);
        if ratio >= MAX_BOMB_RATIO && uncomp_size >= 1024 * 1024 {
            out.findings.push(FindingDraft {
                title: "Potential ZIP bomb compression ratio".to_string(),
                category: "archive_security".to_string(),
                severity: Severity::High,
                confidence: Confidence::High,
                status: EvidenceStatus::Probable,
                description: format!(
                    "Entry '{entry_name}' declares ratio {ratio}x ({comp_size} -> {uncomp_size} bytes)."
                ),
                evidence: format!("ratio={ratio}:1"),
                offset: Some(header_off),
                extraction_hint: None,
            });
        }

        out.structure.push(StructureNode {
            name: format!("ZIP:{entry_name}"),
            offset: header_off,
            size: comp_size,
            detail: format!(
                "method={method}, comp={comp_size}, uncomp={uncomp_size}{}",
                if encrypted { ", encrypted" } else { "" }
            ),
            status: Some(if encrypted { "encrypted" } else { "valid" }.to_string()),
            children: Vec::new(),
        });

        drop(file);

        if !encrypted && !is_dir && comp_size > 0 && ratio < MAX_BOMB_RATIO {
            if uncomp_size > max_entry as u64 {
                out.unresolved.push(UnresolvedDraft {
                    reason: format!(
                        "ZIP entry '{entry_name}' ({uncomp_size} bytes) exceeded {} MiB extraction limit{deep_hint}",
                        max_entry / (1024 * 1024)
                    ),
                    offset: Some(header_off),
                    limit_hit: true,
                });
            } else if total_extracted >= max_total {
                out.unresolved.push(UnresolvedDraft {
                    reason: format!(
                        "ZIP total extraction limit ({} MiB) reached before '{entry_name}'{deep_hint}",
                        max_total / (1024 * 1024)
                    ),
                    offset: Some(header_off),
                    limit_hit: true,
                });
            } else {
                match archive.by_index(i) {
                    Ok(entry) => match bounded_read_checked(entry, comp_size as usize, max_entry) {
                        DecompressResult::Ok(buf) => {
                            total_extracted = total_extracted.saturating_add(buf.len());
                            let safe_name = sanitize_entry(&entry_name);
                            out.extracted.push(ExtractedArtifact {
                                name: format!("{root_name}.{safe_name}"),
                                data: buf,
                                step: TransformationStep {
                                    method: format!("zip_extract_{method}"),
                                    detail: format!("ZIP entry '{entry_name}' (central directory)"),
                                    offset: Some(header_off),
                                    length: Some(comp_size),
                                },
                                is_decode_step: false,
                            });
                        }
                        DecompressResult::BombRatio {
                            expanded,
                            compressed,
                            ratio,
                        } => {
                            out.findings.push(FindingDraft {
                                    title: "Potential ZIP decompression bomb".to_string(),
                                    category: "archive_security".to_string(),
                                    severity: Severity::High,
                                    confidence: Confidence::Confirmed,
                                    status: EvidenceStatus::Confirmed,
                                    description: format!(
                                        "Entry '{entry_name}' stopped after expanding {compressed} bytes to {expanded} bytes (ratio {ratio}x >= {MAX_BOMB_RATIO}x)."
                                    ),
                                    evidence: format!("ratio={ratio}:1"),
                                    offset: Some(header_off),
                                    extraction_hint: None,
                                });
                            out.unresolved.push(UnresolvedDraft {
                                    reason: format!(
                                        "ZIP entry '{entry_name}' stopped at bomb ratio limit ({ratio}x)."
                                    ),
                                    offset: Some(header_off),
                                    limit_hit: true,
                                });
                        }
                        DecompressResult::LimitHit => {
                            out.unresolved.push(UnresolvedDraft {
                                    reason: format!(
                                        "ZIP entry '{entry_name}' exceeded {} MiB extraction limit{deep_hint}",
                                        max_entry / (1024 * 1024)
                                    ),
                                    offset: Some(header_off),
                                    limit_hit: true,
                                });
                        }
                        DecompressResult::Invalid => {
                            out.unresolved.push(UnresolvedDraft {
                                reason: format!(
                                    "ZIP entry '{entry_name}' ({method}) could not be decompressed"
                                ),
                                offset: Some(header_off),
                                limit_hit: false,
                            });
                        }
                    },
                    Err(e) => {
                        out.unresolved.push(UnresolvedDraft {
                            reason: format!(
                                "ZIP entry '{entry_name}' ({method}) could not be extracted: {e}"
                            ),
                            offset: Some(header_off),
                            limit_hit: false,
                        });
                    }
                }
            }
        }
    }

    out.metadata.push(MetadataEntry {
        group: "archive".to_string(),
        key: "zip_entries".to_string(),
        value: total_entries.to_string(),
        offset: Some(0),
    });
    out.metadata.push(MetadataEntry {
        group: "archive".to_string(),
        key: "zip_source".to_string(),
        value: "central_directory".to_string(),
        offset: Some(0),
    });
    true
}

fn analyze_zip_local_headers(
    data: &[u8],
    root_name: &str,
    mode: InvestigationMode,
    out: &mut AnalyzerOutput,
) {
    let (max_entry, max_total, deep_hint) = extract_limits(mode);
    let mut off = 0usize;
    let mut entries = 0usize;
    let mut total_extracted = 0usize;

    while off + 30 <= data.len() {
        if &data[off..off + 4] != b"PK\x03\x04" {
            break;
        }
        if entries >= MAX_ARCHIVE_ENTRIES {
            out.unresolved.push(UnresolvedDraft {
                reason: format!("ZIP entry limit reached ({MAX_ARCHIVE_ENTRIES})"),
                offset: Some(off as u64),
                limit_hit: true,
            });
            break;
        }

        let flags = u16::from_le_bytes([data[off + 6], data[off + 7]]);
        let method = u16::from_le_bytes([data[off + 8], data[off + 9]]);
        let comp_size = u32::from_le_bytes([
            data[off + 18],
            data[off + 19],
            data[off + 20],
            data[off + 21],
        ]) as usize;
        let uncomp_size = u32::from_le_bytes([
            data[off + 22],
            data[off + 23],
            data[off + 24],
            data[off + 25],
        ]) as u64;
        let name_len = u16::from_le_bytes([data[off + 26], data[off + 27]]) as usize;
        let extra_len = u16::from_le_bytes([data[off + 28], data[off + 29]]) as usize;

        let hdr_end = match off
            .checked_add(30)
            .and_then(|v| v.checked_add(name_len))
            .and_then(|v| v.checked_add(extra_len))
        {
            Some(v) if v <= data.len() => v,
            _ => {
                out.unresolved.push(UnresolvedDraft {
                    reason: format!("Truncated ZIP local header at offset {off}"),
                    offset: Some(off as u64),
                    limit_hit: false,
                });
                break;
            }
        };

        let entry_name = String::from_utf8_lossy(&data[off + 30..off + 30 + name_len]).into_owned();
        let encrypted = (flags & 1) != 0;
        let suspicious_path = is_traversal_path(&entry_name);

        if suspicious_path {
            out.findings.push(FindingDraft {
                title: "ZIP path traversal entry name".to_string(),
                category: "archive_security".to_string(),
                severity: Severity::High,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: format!(
                    "Entry '{entry_name}' contains absolute or parent-traversal path segments."
                ),
                evidence: entry_name.clone(),
                offset: Some(off as u64),
                extraction_hint: None,
            });
        }

        if encrypted {
            out.unresolved.push(UnresolvedDraft {
                reason: format!("Encrypted ZIP entry '{entry_name}' (password required)"),
                offset: Some(off as u64),
                limit_hit: false,
            });
            out.findings.push(FindingDraft {
                title: "Encrypted ZIP entry detected".to_string(),
                category: "crypto".to_string(),
                severity: Severity::Medium,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Unresolved,
                description: format!("ZIP entry '{entry_name}' is marked encrypted (flag bit 0)."),
                evidence: format!("method={method}, flags=0x{flags:04x}"),
                offset: Some(off as u64),
                extraction_hint: None,
            });
        }

        let ratio = if comp_size > 0 {
            uncomp_size / (comp_size as u64)
        } else {
            0
        };
        if ratio >= MAX_BOMB_RATIO && uncomp_size >= 1024 * 1024 {
            out.findings.push(FindingDraft {
                title: "Potential ZIP bomb compression ratio".to_string(),
                category: "archive_security".to_string(),
                severity: Severity::High,
                confidence: Confidence::High,
                status: EvidenceStatus::Probable,
                description: format!(
                    "Entry '{entry_name}' declares ratio {ratio}x ({comp_size} -> {uncomp_size} bytes)."
                ),
                evidence: format!("ratio={ratio}:1"),
                offset: Some(off as u64),
                extraction_hint: None,
            });
        }

        let has_data_descriptor = (flags & 0x08) != 0 && comp_size == 0;
        if has_data_descriptor {
            out.unresolved.push(UnresolvedDraft {
                reason: format!(
                    "ZIP entry '{entry_name}' at offset {off} uses a data descriptor (size unknown without Central Directory); scanning forward for next local header"
                ),
                offset: Some(off as u64),
                limit_hit: false,
            });
            out.structure.push(StructureNode {
                name: format!("ZIP:{entry_name}"),
                offset: off as u64,
                size: (hdr_end - off) as u64,
                detail: format!(
                    "method={method}, data_descriptor=true{}",
                    if encrypted { ", encrypted" } else { "" }
                ),
                status: Some("unresolved".to_string()),
                children: Vec::new(),
            });
            entries += 1;
            if let Some(next_rel) = memchr::memmem::find(&data[hdr_end..], b"PK\x03\x04") {
                off = hdr_end.saturating_add(next_rel);
                continue;
            }
            break;
        }

        let data_end = match hdr_end.checked_add(comp_size) {
            Some(v) if v <= data.len() => v,
            _ => {
                out.unresolved.push(UnresolvedDraft {
                    reason: format!("Truncated ZIP payload for '{entry_name}' at offset {off}"),
                    offset: Some(off as u64),
                    limit_hit: false,
                });
                break;
            }
        };

        let payload = &data[hdr_end..data_end];
        out.structure.push(StructureNode {
            name: format!("ZIP:{entry_name}"),
            offset: off as u64,
            size: (data_end - off) as u64,
            detail: format!(
                "method={method}, comp={comp_size}, uncomp={uncomp_size}{}",
                if encrypted { ", encrypted" } else { "" }
            ),
            status: Some(if encrypted { "encrypted" } else { "valid" }.to_string()),
            children: Vec::new(),
        });

        let is_dir = entry_name.ends_with('/');
        if !encrypted && !is_dir && comp_size > 0 && ratio < MAX_BOMB_RATIO {
            if uncomp_size > max_entry as u64 {
                out.unresolved.push(UnresolvedDraft {
                    reason: format!(
                        "ZIP entry '{entry_name}' ({uncomp_size} bytes) exceeded {} MiB extraction limit{deep_hint}",
                        max_entry / (1024 * 1024)
                    ),
                    offset: Some(off as u64),
                    limit_hit: true,
                });
            } else if total_extracted >= max_total {
                out.unresolved.push(UnresolvedDraft {
                    reason: format!(
                        "ZIP total extraction limit ({} MiB) reached before '{entry_name}'{deep_hint}",
                        max_total / (1024 * 1024)
                    ),
                    offset: Some(off as u64),
                    limit_hit: true,
                });
            } else {
                let extracted_res = match method {
                    0 => DecompressResult::Ok(payload.to_vec()),
                    8 => bounded_deflate_checked(payload, max_entry),
                    _ => DecompressResult::Invalid,
                };
                match extracted_res {
                    DecompressResult::Ok(bytes) => {
                        total_extracted = total_extracted.saturating_add(bytes.len());
                        let safe_name = sanitize_entry(&entry_name);
                        let child_name = format!("{root_name}.{safe_name}");
                        out.extracted.push(ExtractedArtifact {
                            name: child_name,
                            data: bytes,
                            step: TransformationStep {
                                method: format!("zip_extract_m{method}"),
                                detail: format!("ZIP entry '{entry_name}'"),
                                offset: Some(off as u64),
                                length: Some(comp_size as u64),
                            },
                            is_decode_step: false,
                        });
                    }
                    DecompressResult::BombRatio {
                        expanded,
                        compressed,
                        ratio,
                    } => {
                        out.findings.push(FindingDraft {
                            title: "Potential ZIP decompression bomb".to_string(),
                            category: "archive_security".to_string(),
                            severity: Severity::High,
                            confidence: Confidence::Confirmed,
                            status: EvidenceStatus::Confirmed,
                            description: format!(
                                "Entry '{entry_name}' stopped after expanding {compressed} bytes to {expanded} bytes (ratio {ratio}x >= {MAX_BOMB_RATIO}x)."
                            ),
                            evidence: format!("ratio={ratio}:1"),
                            offset: Some(off as u64),
                            extraction_hint: None,
                        });
                        out.unresolved.push(UnresolvedDraft {
                            reason: format!(
                                "ZIP entry '{entry_name}' stopped at bomb ratio limit ({ratio}x)."
                            ),
                            offset: Some(off as u64),
                            limit_hit: true,
                        });
                    }
                    DecompressResult::LimitHit => {
                        out.unresolved.push(UnresolvedDraft {
                            reason: format!(
                                "ZIP entry '{entry_name}' exceeded {} MiB extraction limit{deep_hint}",
                                max_entry / (1024 * 1024)
                            ),
                            offset: Some(off as u64),
                            limit_hit: true,
                        });
                    }
                    DecompressResult::Invalid => {}
                }
            }
        }

        off = data_end;
        entries += 1;
    }

    out.metadata.push(MetadataEntry {
        group: "archive".to_string(),
        key: "zip_entries".to_string(),
        value: entries.to_string(),
        offset: Some(0),
    });
}

fn analyze_tar(data: &[u8], root_name: &str, mode: InvestigationMode, out: &mut AnalyzerOutput) {
    let (max_entry, _max_total, deep_hint) = extract_limits(mode);
    let mut off = 0usize;
    let mut entries = 0usize;
    let mut saw_eof_marker = false;

    while off + 512 <= data.len() {
        let hdr = &data[off..off + 512];
        if hdr.iter().all(|&b| b == 0) {
            saw_eof_marker = true;
            break;
        }
        if entries >= MAX_ARCHIVE_ENTRIES {
            out.unresolved.push(UnresolvedDraft {
                reason: format!("TAR entry limit reached ({MAX_ARCHIVE_ENTRIES})"),
                offset: Some(off as u64),
                limit_hit: true,
            });
            break;
        }

        let name = read_cstr(&hdr[0..100]);
        let size_str = read_cstr(&hdr[124..136]);
        let Ok(size) = usize::from_str_radix(size_str.trim(), 8) else {
            out.unresolved.push(UnresolvedDraft {
                reason: format!("Malformed TAR size field '{size_str}' at offset {off}"),
                offset: Some(off as u64),
                limit_hit: false,
            });
            break;
        };
        let typeflag = hdr[156];

        if is_traversal_path(&name) {
            out.findings.push(FindingDraft {
                title: "TAR path traversal entry name".to_string(),
                category: "archive_security".to_string(),
                severity: Severity::High,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: format!("TAR entry '{name}' contains traversal path segments."),
                evidence: name.clone(),
                offset: Some(off as u64),
                extraction_hint: None,
            });
        }

        let data_start = off + 512;
        let data_end = match data_start.checked_add(size) {
            Some(v) if v <= data.len() => v,
            _ => {
                out.unresolved.push(UnresolvedDraft {
                    reason: format!("Truncated TAR entry '{name}' at offset {off}"),
                    offset: Some(off as u64),
                    limit_hit: false,
                });
                break;
            }
        };

        out.structure.push(StructureNode {
            name: format!("TAR:{name}"),
            offset: off as u64,
            size: (512 + size) as u64,
            detail: format!("type={}, size={size}", typeflag as char),
            status: Some("valid".to_string()),
            children: Vec::new(),
        });

        if (typeflag == b'0' || typeflag == 0) && size > 0 {
            if size > max_entry {
                out.unresolved.push(UnresolvedDraft {
                    reason: format!(
                        "TAR entry '{name}' ({size} bytes) exceeded {} MiB extraction limit{deep_hint}",
                        max_entry / (1024 * 1024)
                    ),
                    offset: Some(data_start as u64),
                    limit_hit: true,
                });
            } else {
                out.extracted.push(ExtractedArtifact {
                    name: format!("{root_name}.{}", sanitize_entry(&name)),
                    data: data[data_start..data_end].to_vec(),
                    step: TransformationStep {
                        method: "tar_extract".to_string(),
                        detail: format!("TAR entry '{name}'"),
                        offset: Some(data_start as u64),
                        length: Some(size as u64),
                    },
                    is_decode_step: false,
                });
            }
        }

        let padded = size.div_ceil(512).saturating_mul(512);
        off = match data_start.checked_add(padded) {
            Some(next) => next,
            None => break,
        };
        entries += 1;
    }

    if !saw_eof_marker {
        out.unresolved.push(UnresolvedDraft {
            reason: "TAR archive truncated or missing end-of-archive zero block".to_string(),
            offset: Some(off as u64),
            limit_hit: false,
        });
    }

    out.metadata.push(MetadataEntry {
        group: "archive".to_string(),
        key: "tar_entries".to_string(),
        value: entries.to_string(),
        offset: Some(0),
    });
}

fn analyze_gzip_header(data: &[u8], out: &mut AnalyzerOutput) {
    if data.len() < 10 {
        return;
    }
    let flg = data[3];
    let mtime = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    out.metadata.push(MetadataEntry {
        group: "gzip".to_string(),
        key: "mtime".to_string(),
        value: mtime.to_string(),
        offset: Some(4),
    });
    let mut off = 10usize;
    if (flg & 0x04) != 0 && off + 2 <= data.len() {
        let xlen = u16::from_le_bytes([data[off], data[off + 1]]) as usize;
        off = off.saturating_add(2 + xlen);
    }
    if (flg & 0x08) != 0 && off < data.len() {
        let fname = read_cstr(&data[off..data.len().min(off + 256)]);
        if !fname.is_empty() {
            out.metadata.push(MetadataEntry {
                group: "gzip".to_string(),
                key: "original_filename".to_string(),
                value: fname,
                offset: Some(off as u64),
            });
        }
    }
}

fn is_traversal_path(name: &str) -> bool {
    name.starts_with('/')
        || name.starts_with('\\')
        || name.contains("../")
        || name.contains("..\\")
        || name == ".."
        || (name.len() >= 2
            && name.as_bytes()[0].is_ascii_alphabetic()
            && name.as_bytes()[1] == b':')
}

fn sanitize_entry(name: &str) -> String {
    name.replace(['/', '\\', '\0'], "_")
        .replace("..", "_")
        .chars()
        .take(64)
        .collect()
}

fn read_cstr(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

/// Attempt bounded decryption of encrypted ZIP entries using a user-supplied password.
/// Never logs or stores the password.
pub fn extract_encrypted_zip_entries(
    data: &[u8],
    password: &str,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    const MAX_ENTRY: usize = 8 * 1024 * 1024;
    const MAX_TOTAL: usize = 32 * 1024 * 1024;
    const MAX_ENTRIES: usize = 256;

    let mut archive = zip::ZipArchive::new(Cursor::new(data))
        .map_err(|e| format!("failed to open ZIP archive: {e}"))?;
    let mut results = Vec::new();
    let mut total = 0usize;
    let count = archive.len().min(MAX_ENTRIES);
    for i in 0..count {
        let mut decrypted: Option<(String, Vec<u8>)> = None;
        let mut try_aes = false;
        if let Ok(file) = archive.by_index_decrypt(i, password.as_bytes()) {
            if file.is_dir() {
                continue;
            }
            let raw_name = file
                .name()
                .map(|s| s.into_owned())
                .unwrap_or_else(|_| format!("entry_{i}"));
            let name = sanitize_entry(&raw_name);
            let mut buf = Vec::new();
            let cap = (MAX_ENTRY as u64).saturating_add(1);
            file.take(cap)
                .read_to_end(&mut buf)
                .map_err(|_| "incorrect password or corrupt encrypted entry".to_string())?;
            if buf.len() > MAX_ENTRY {
                continue;
            }
            decrypted = Some((name, buf));
        } else {
            try_aes = true;
        }
        if try_aes {
            // Fall back to pure-Rust WinZip AES decryption (AE-1 / AE-2) when `zip` crate
            // reports unsupported encryption method (AES-128/192/256).
            let Ok(raw) = archive.by_index_raw(i) else {
                return Err("failed to read encrypted ZIP entry".to_string());
            };
            if raw.is_dir() {
                continue;
            }
            let header_off = raw.header_start();
            let comp_size = raw.compressed_size();
            let raw_name = raw
                .name()
                .map(|s| s.into_owned())
                .unwrap_or_else(|_| format!("entry_{i}"));
            let name = sanitize_entry(&raw_name);
            drop(raw);
            let buf = crate::zip_aes::decrypt_winzip_aes_entry(
                data, header_off, comp_size, password, MAX_ENTRY,
            )?;
            decrypted = Some((name, buf));
        }
        if let Some((name, buf)) = decrypted {
            total = total.saturating_add(buf.len());
            if total > MAX_TOTAL {
                break;
            }
            results.push((name, buf));
        }
    }
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use viewpoint_core::{ArtifactId, InvestigationMode, Limits, identify::identify};

    fn make_stored_zip(entry_name: &str, payload: &[u8]) -> Vec<u8> {
        let mut z = Vec::new();
        z.extend_from_slice(b"PK\x03\x04");
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes()); // flags
        z.extend_from_slice(&0u16.to_le_bytes()); // store
        z.extend_from_slice(&0u16.to_le_bytes()); // time
        z.extend_from_slice(&0u16.to_le_bytes()); // date
        z.extend_from_slice(&crc32fast::hash(payload).to_le_bytes());
        z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        z.extend_from_slice(&(entry_name.len() as u16).to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(entry_name.as_bytes());
        z.extend_from_slice(payload);
        z
    }

    #[test]
    fn extracts_zip_and_flags_traversal() {
        let zip = make_stored_zip("../evil.txt", b"hello_from_zip");
        let id = ArtifactId("A0001".to_string());
        let ident = identify(&zip, "a.zip");
        let limits = Limits::for_mode(InvestigationMode::Default);
        let ctx = AnalyzerContext {
            id: &id,
            name: "a.zip",
            data: &zip,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Default,
            limits: &limits,
        };
        let out = ArchiveAnalyzer.analyze(&ctx);
        assert!(out.findings.iter().any(|f| f.title.contains("traversal")));
        assert!(out.extracted.iter().any(|e| e.data == b"hello_from_zip"));
    }

    #[test]
    fn handles_truncated_zip_without_panic() {
        let id = ArtifactId("A0001".to_string());
        let data = b"PK\x03\x04\x14\x00\x00\x00";
        let ident = identify(data, "bad.zip");
        let limits = Limits::for_mode(InvestigationMode::Default);
        let ctx = AnalyzerContext {
            id: &id,
            name: "bad.zip",
            data,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Default,
            limits: &limits,
        };
        let out = ArchiveAnalyzer.analyze(&ctx);
        assert!(out.findings.is_empty());
    }

    #[test]
    fn reads_central_directory_and_data_descriptor_zip() {
        // Build a valid deflated ZIP with Central Directory using `zip::ZipWriter`.
        // Verify `zip_source = central_directory` and that entry data is extracted even
        // when the local header uses a data descriptor (flags & 0x08).
        use std::io::Write;
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut cursor);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            w.start_file("nested/flag.txt", opts).expect("start file");
            w.write_all(b"FLAG{central_dir_zip_ok}").expect("write");
            w.set_comment("forensic test comment").expect("set comment");
            w.finish().expect("finish");
        }
        let zip_bytes = cursor.into_inner();
        let id = ArtifactId("A0001".to_string());
        let ident = identify(&zip_bytes, "cd.zip");
        let limits = Limits::for_mode(InvestigationMode::Default);
        let ctx = AnalyzerContext {
            id: &id,
            name: "cd.zip",
            data: &zip_bytes,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Default,
            limits: &limits,
        };
        let out = ArchiveAnalyzer.analyze(&ctx);
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "zip_source" && m.value == "central_directory")
        );
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "zip_comment" && m.value.contains("forensic"))
        );
        assert!(
            out.extracted
                .iter()
                .any(|e| e.data == b"FLAG{central_dir_zip_ok}")
        );
    }

    #[test]
    fn detects_windows_drive_letter_traversal_paths() {
        assert!(is_traversal_path("C:\\Windows\\System32\\evil.dll"));
        assert!(is_traversal_path("D:/evil.txt"));
        assert!(is_traversal_path("c:relative.txt"));
        assert!(!is_traversal_path("subdir/file.txt"));
    }

    #[test]
    fn unsupported_zip_compression_method_emits_unresolved() {
        // Construct a minimal ZIP with central directory declaring method=14 (LZMA).
        let entry_name = b"inner.bin";
        let payload = b"not-real-lzma";
        let mut z = Vec::new();
        // Local file header
        z.extend_from_slice(b"PK\x03\x04");
        z.extend_from_slice(&63u16.to_le_bytes()); // version needed
        z.extend_from_slice(&0u16.to_le_bytes()); // flags
        z.extend_from_slice(&14u16.to_le_bytes()); // method = LZMA
        z.extend_from_slice(&0u16.to_le_bytes()); // time
        z.extend_from_slice(&0u16.to_le_bytes()); // date
        z.extend_from_slice(&0u32.to_le_bytes()); // crc
        z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        z.extend_from_slice(&100u32.to_le_bytes());
        z.extend_from_slice(&(entry_name.len() as u16).to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(entry_name);
        z.extend_from_slice(payload);
        let cd_offset = z.len() as u32;
        // Central directory header
        z.extend_from_slice(b"PK\x01\x02");
        z.extend_from_slice(&63u16.to_le_bytes());
        z.extend_from_slice(&63u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&14u16.to_le_bytes()); // method = LZMA
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        z.extend_from_slice(&100u32.to_le_bytes());
        z.extend_from_slice(&(entry_name.len() as u16).to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(entry_name);
        let cd_size = (z.len() as u32) - cd_offset;
        // EOCD
        z.extend_from_slice(b"PK\x05\x06");
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&1u16.to_le_bytes());
        z.extend_from_slice(&1u16.to_le_bytes());
        z.extend_from_slice(&cd_size.to_le_bytes());
        z.extend_from_slice(&cd_offset.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());

        let id = ArtifactId("A0001".to_string());
        let ident = identify(&z, "lzma.zip");
        let limits = Limits::for_mode(InvestigationMode::Default);
        let ctx = AnalyzerContext {
            id: &id,
            name: "lzma.zip",
            data: &z,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Default,
            limits: &limits,
        };
        let out = ArchiveAnalyzer.analyze(&ctx);
        assert!(out.extracted.is_empty());
        assert!(
            out.unresolved
                .iter()
                .any(|u| u.reason.contains("inner.bin") && u.reason.contains("14")),
            "expected unresolved item mentioning unsupported method 14, got: {:?}",
            out.unresolved
        );
    }

    #[test]
    fn truncated_tar_without_eof_block_emits_unresolved() {
        let mut hdr = [0u8; 512];
        hdr[..9].copy_from_slice(b"hello.txt");
        hdr[124..136].copy_from_slice(b"00000000005\0");
        hdr[156] = b'0';
        hdr[257..262].copy_from_slice(b"ustar");
        let mut tar = hdr.to_vec();
        tar.extend_from_slice(b"hello");
        tar.resize(1024, 0); // payload block present, but NO EOF zero block

        let mut out = AnalyzerOutput::default();
        analyze_tar(&tar, "trunc.tar", InvestigationMode::Default, &mut out);
        assert!(
            out.unresolved
                .iter()
                .any(|u| u.reason.contains("end-of-archive")),
            "expected unresolved item for missing TAR EOF block, got: {:?}",
            out.unresolved
        );

        // Appending a 512-byte zero EOF block makes it complete and clean.
        tar.extend_from_slice(&[0u8; 512]);
        let mut out_ok = AnalyzerOutput::default();
        analyze_tar(&tar, "ok.tar", InvestigationMode::Default, &mut out_ok);
        assert!(
            out_ok.unresolved.is_empty(),
            "complete TAR should have no unresolved items: {:?}",
            out_ok.unresolved
        );
    }
}
