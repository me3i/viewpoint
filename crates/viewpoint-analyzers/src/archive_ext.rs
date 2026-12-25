use std::io::{self, BufReader, Cursor, Read, Write};

use viewpoint_core::{
    AnalyzerOutput, Confidence, EvidenceStatus, ExtractedArtifact, FindingDraft, InvestigationMode,
    MetadataEntry, Severity, StructureNode, TransformationStep, UnresolvedDraft,
};

const MAX_ZSTD_BLOCKS: usize = 4096;
const MAX_ZSTD_WINDOW: u64 = 16 * 1024 * 1024;
const MAX_DECOMPRESS_DEFAULT: usize = 8 * 1024 * 1024;
const MAX_DECOMPRESS_DEEP: usize = 32 * 1024 * 1024;
const MAX_TOTAL_EXTRACT_DEFAULT: usize = 32 * 1024 * 1024;
const MAX_TOTAL_EXTRACT_DEEP: usize = 128 * 1024 * 1024;

fn decompress_limits(mode: InvestigationMode) -> (usize, usize) {
    match mode {
        InvestigationMode::Default => (MAX_DECOMPRESS_DEFAULT, MAX_TOTAL_EXTRACT_DEFAULT),
        InvestigationMode::Deep => (MAX_DECOMPRESS_DEEP, MAX_TOTAL_EXTRACT_DEEP),
    }
}
const MAX_ARCHIVE_ENTRIES: usize = 256;
const MAX_BOMB_RATIO: u64 = 100;
const MAX_BOMB_MIN_OUTPUT: usize = 1024 * 1024;
const MAX_7Z_MEMORY_KB: usize = 64 * 1024;
const MAX_XZ_INDEX_RECORDS: usize = 1024;
const MAX_7Z_NEXT_HEADER: usize = 4 * 1024 * 1024;
const MAX_7Z_FILES_LIST: usize = 256;

enum BoundedError {
    SizeLimit(usize),
    BombRatio {
        expanded: usize,
        compressed: usize,
        ratio: u64,
    },
    Io(String),
}

fn read_bounded<R: Read>(
    mut reader: R,
    compressed_len: usize,
    max_bytes: usize,
) -> Result<Vec<u8>, BoundedError> {
    let mut out = Vec::new();
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| BoundedError::Io(e.to_string()))?;
        if n == 0 {
            break;
        }
        let next_len = out.len().saturating_add(n);
        if next_len > max_bytes {
            return Err(BoundedError::SizeLimit(max_bytes));
        }
        out.extend_from_slice(&buf[..n]);
        if out.len() >= MAX_BOMB_MIN_OUTPUT {
            let ratio = (out.len() as u64) / (compressed_len.max(1) as u64);
            if ratio >= MAX_BOMB_RATIO {
                return Err(BoundedError::BombRatio {
                    expanded: out.len(),
                    compressed: compressed_len,
                    ratio,
                });
            }
        }
    }
    Ok(out)
}

struct BoundedWriter {
    buf: Vec<u8>,
    max_bytes: usize,
    compressed_len: usize,
    hit_size_limit: bool,
    hit_bomb_ratio: Option<(usize, u64)>,
}

impl BoundedWriter {
    fn new(compressed_len: usize, max_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            max_bytes,
            compressed_len,
            hit_size_limit: false,
            hit_bomb_ratio: None,
        }
    }
}

impl Write for BoundedWriter {
    fn write(&mut self, chunk: &[u8]) -> io::Result<usize> {
        let next_len = self.buf.len().saturating_add(chunk.len());
        if next_len > self.max_bytes {
            self.hit_size_limit = true;
            return Err(io::Error::other("decompressed size limit exceeded"));
        }
        self.buf.extend_from_slice(chunk);
        if self.buf.len() >= MAX_BOMB_MIN_OUTPUT {
            let ratio = (self.buf.len() as u64) / (self.compressed_len.max(1) as u64);
            if ratio >= MAX_BOMB_RATIO {
                self.hit_bomb_ratio = Some((self.buf.len(), ratio));
                return Err(io::Error::other("decompression bomb ratio exceeded"));
            }
        }
        Ok(chunk.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn record_bounded_error(format: &str, err: BoundedError, out: &mut AnalyzerOutput) {
    match err {
        BoundedError::SizeLimit(limit) => {
            let hint = if limit <= MAX_DECOMPRESS_DEFAULT {
                " (rerun with --deep to raise to 32 MiB)"
            } else {
                ""
            };
            out.unresolved.push(UnresolvedDraft {
                reason: format!(
                    "{format} decompression exceeded {} MiB ({limit}-byte) safety limit{hint}.",
                    limit / (1024 * 1024)
                ),
                offset: Some(0),
                limit_hit: true,
            });
        }
        BoundedError::BombRatio {
            expanded,
            compressed,
            ratio,
        } => {
            out.findings.push(FindingDraft {
                title: format!("Potential {format} decompression bomb"),
                category: "archive_security".to_string(),
                severity: Severity::High,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: format!(
                    "Decompression stopped after expanding {compressed} bytes to {expanded} bytes (ratio {ratio}x >= {MAX_BOMB_RATIO}x)."
                ),
                evidence: format!("compressed={compressed}, expanded={expanded}, ratio={ratio}x"),
                offset: Some(0),
                extraction_hint: None,
            });
            out.unresolved.push(UnresolvedDraft {
                reason: format!("{format} decompression stopped at bomb ratio limit ({ratio}x)."),
                offset: Some(0),
                limit_hit: true,
            });
        }
        BoundedError::Io(msg) => {
            out.unresolved.push(UnresolvedDraft {
                reason: format!("{format} decompression failed: {msg}"),
                offset: Some(0),
                limit_hit: false,
            });
        }
    }
}

fn strip_compressed_ext(root_name: &str, exts: &[&str], fallback: &str) -> String {
    let lower = root_name.to_ascii_lowercase();
    for ext in exts {
        if lower.ends_with(ext) && root_name.len() > ext.len() {
            return root_name[..root_name.len() - ext.len()].to_string();
        }
    }
    if lower.ends_with(".tbz2") || lower.ends_with(".tbz") {
        let trim = if lower.ends_with(".tbz2") { 5 } else { 4 };
        return format!("{}.tar", &root_name[..root_name.len() - trim]);
    }
    if lower.ends_with(".txz") {
        return format!("{}.tar", &root_name[..root_name.len() - 4]);
    }
    if lower.ends_with(".tzst") {
        return format!("{}.tar", &root_name[..root_name.len() - 5]);
    }
    format!("{root_name}.{fallback}")
}

fn is_traversal_path(name: &str) -> bool {
    name.starts_with('/')
        || name.starts_with('\\')
        || name.contains("..\\")
        || name.contains("../")
        || name == ".."
        || (name.len() >= 2
            && name.as_bytes()[1] == b':'
            && name.as_bytes()[0].is_ascii_alphabetic())
}

/// Returns `true` if `data` matches a BZIP2, XZ, Zstandard, 7z, RAR, or CAB signature.
#[must_use]
pub fn is_extended_archive(data: &[u8]) -> bool {
    is_bzip2(data) || is_xz(data) || is_zstd(data) || is_7z(data) || is_rar(data) || is_cab(data)
}

#[must_use]
pub fn is_rar(data: &[u8]) -> bool {
    data.len() >= 7 && data.starts_with(b"Rar!\x1a\x07")
}

#[must_use]
pub fn is_cab(data: &[u8]) -> bool {
    data.len() >= 36 && data.starts_with(b"MSCF")
}

#[must_use]
pub fn is_bzip2(data: &[u8]) -> bool {
    data.len() >= 4 && data.starts_with(b"BZh") && (b'1'..=b'9').contains(&data[3])
}

#[must_use]
pub fn is_xz(data: &[u8]) -> bool {
    data.len() >= 6 && data.starts_with(&[0xFD, b'7', b'z', b'X', b'Z', 0x00])
}

#[must_use]
pub fn is_zstd(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    let m = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    m == 0xFD2F_B528 || (0x184D_2A50..=0x184D_2A5F).contains(&m)
}

#[must_use]
pub fn is_7z(data: &[u8]) -> bool {
    data.len() >= 6 && data.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])
}

/// Dispatch to the matching BZIP2, XZ, Zstandard, 7z, RAR, or CAB analyzer.
pub fn analyze_extended_archive(data: &[u8], root_name: &str, out: &mut AnalyzerOutput) {
    analyze_extended_archive_with_mode(data, root_name, InvestigationMode::Default, out);
}

/// Dispatch to the matching extended archive analyzer with mode-appropriate size limits.
pub fn analyze_extended_archive_with_mode(
    data: &[u8],
    root_name: &str,
    mode: InvestigationMode,
    out: &mut AnalyzerOutput,
) {
    let (max_decomp, max_total) = decompress_limits(mode);
    if is_bzip2(data) {
        analyze_bzip2(data, root_name, max_decomp, out);
    } else if is_xz(data) {
        analyze_xz(data, root_name, max_decomp, out);
    } else if is_zstd(data) {
        analyze_zstd(data, root_name, max_decomp, out);
    } else if is_7z(data) {
        analyze_7z(data, root_name, max_decomp, max_total, out);
    } else if is_rar(data) {
        analyze_rar(data, out);
    } else if is_cab(data) {
        analyze_cab(data, root_name, max_decomp, max_total, out);
    }
}

fn analyze_rar(data: &[u8], out: &mut AnalyzerOutput) {
    let ver = if data.len() >= 8 && data[6] == 0x01 && data[7] == 0x00 {
        "RAR5"
    } else if data[6] == 0x00 {
        "RAR4"
    } else {
        "RAR (unknown version)"
    };
    out.metadata.push(MetadataEntry {
        group: "rar".to_string(),
        key: "version".to_string(),
        value: ver.to_string(),
        offset: Some(0),
    });
    out.structure.push(StructureNode {
        name: "rar_signature".to_string(),
        offset: 0,
        size: if ver == "RAR5" { 8 } else { 7 },
        detail: ver.to_string(),
        status: Some("valid".to_string()),
        children: Vec::new(),
    });
    out.unresolved.push(UnresolvedDraft {
        reason: "RAR signature parsed; proprietary RAR archive extraction is not supported offline without an unrar codec.".to_string(),
        offset: Some(0),
        limit_hit: false,
    });
}

fn analyze_cab(
    data: &[u8],
    root_name: &str,
    max_decomp: usize,
    max_total: usize,
    out: &mut AnalyzerOutput,
) {
    let cb_cabinet = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
    let ver_minor = data[24];
    let ver_major = data[25];
    let c_folders = u16::from_le_bytes([data[26], data[27]]);
    let c_files = u16::from_le_bytes([data[28], data[29]]);
    let flags = u16::from_le_bytes([data[30], data[31]]);
    out.metadata.push(MetadataEntry {
        group: "cab".to_string(),
        key: "version".to_string(),
        value: format!("{ver_major}.{ver_minor}"),
        offset: Some(24),
    });
    out.metadata.push(MetadataEntry {
        group: "cab".to_string(),
        key: "folders".to_string(),
        value: c_folders.to_string(),
        offset: Some(26),
    });
    out.metadata.push(MetadataEntry {
        group: "cab".to_string(),
        key: "files".to_string(),
        value: c_files.to_string(),
        offset: Some(28),
    });
    out.metadata.push(MetadataEntry {
        group: "cab".to_string(),
        key: "declared_size".to_string(),
        value: format!("{cb_cabinet} bytes"),
        offset: Some(8),
    });
    out.structure.push(StructureNode {
        name: "cab_header".to_string(),
        offset: 0,
        size: 36,
        detail: format!(
            "v{ver_major}.{ver_minor} folders={c_folders} files={c_files} flags=0x{flags:04x}"
        ),
        status: Some("valid".to_string()),
        children: Vec::new(),
    });
    let mut cabinet = match cab::Cabinet::new(Cursor::new(data)) {
        Ok(c) => c,
        Err(e) => {
            out.unresolved.push(UnresolvedDraft {
                reason: format!("CAB parse failed: {e}"),
                offset: Some(0),
                limit_hit: false,
            });
            return;
        }
    };

    let mut names = Vec::new();
    for folder in cabinet.folder_entries() {
        for file in folder.file_entries() {
            if names.len() >= MAX_ARCHIVE_ENTRIES {
                out.unresolved.push(UnresolvedDraft {
                    reason: format!("CAB entry limit reached ({MAX_ARCHIVE_ENTRIES})."),
                    offset: None,
                    limit_hit: true,
                });
                break;
            }
            names.push((file.name().to_string(), file.uncompressed_size() as u64));
        }
    }

    let mut total_extracted = 0usize;
    for (entry_name, declared_size) in names {
        if is_traversal_path(&entry_name) {
            out.findings.push(FindingDraft {
                title: "CAB path traversal entry name".to_string(),
                category: "archive_security".to_string(),
                severity: Severity::High,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: format!(
                    "Entry '{entry_name}' contains absolute or parent-traversal path segments."
                ),
                evidence: entry_name.clone(),
                offset: None,
                extraction_hint: None,
            });
            continue;
        }
        if total_extracted >= max_total {
            out.unresolved.push(UnresolvedDraft {
                reason: format!("CAB total extraction limit reached ({max_total} bytes)."),
                offset: None,
                limit_hit: true,
            });
            break;
        }
        let max_this = max_decomp.min(max_total - total_extracted);
        if declared_size > max_this as u64 {
            out.unresolved.push(UnresolvedDraft {
                reason: format!(
                    "CAB entry '{entry_name}' exceeds extraction limit ({declared_size} bytes)."
                ),
                offset: None,
                limit_hit: true,
            });
            continue;
        }
        match cabinet.read_file(&entry_name) {
            Ok(reader) => match read_bounded(reader, data.len(), max_this) {
                Ok(bytes) => {
                    total_extracted = total_extracted.saturating_add(bytes.len());
                    let safe_leaf = entry_name.rsplit(['/', '\\']).next().unwrap_or("entry");
                    out.extracted.push(ExtractedArtifact {
                        name: format!("{root_name}:{safe_leaf}"),
                        data: bytes,
                        step: TransformationStep {
                            method: "cab_extract".to_string(),
                            detail: format!("Extracted CAB entry '{entry_name}'"),
                            offset: None,
                            length: Some(declared_size),
                        },
                        is_decode_step: false,
                    });
                }
                Err(e) => record_bounded_error("CAB", e, out),
            },
            Err(e) => out.unresolved.push(UnresolvedDraft {
                reason: format!("Failed to extract CAB entry '{entry_name}': {e}"),
                offset: None,
                limit_hit: false,
            }),
        }
    }
}

/// Parse BZIP2 stream header, block magic, and optional stream trailer CRC32.
fn analyze_bzip2(data: &[u8], root_name: &str, max_decomp: usize, out: &mut AnalyzerOutput) {
    let level = data[3] - b'0';
    let block_size_kib = u32::from(level) * 100;
    out.metadata.push(MetadataEntry {
        group: "bzip2".to_string(),
        key: "block_size_kib".to_string(),
        value: format!("{block_size_kib} KiB (level {level})"),
        offset: Some(3),
    });
    out.structure.push(StructureNode {
        name: "bzip2_header".to_string(),
        offset: 0,
        size: 4,
        detail: format!("BZh{level} ({block_size_kib} KiB block)"),
        status: Some("valid".to_string()),
        children: Vec::new(),
    });

    let block_magic: [u8; 6] = [0x31, 0x41, 0x59, 0x26, 0x53, 0x59];
    let eos_magic: [u8; 6] = [0x17, 0x72, 0x45, 0x38, 0x50, 0x90];

    let has_block_magic = data.len() >= 10 && data[4..10] == block_magic;
    if has_block_magic {
        out.structure.push(StructureNode {
            name: "bzip2_block_0".to_string(),
            offset: 4,
            size: 6,
            detail: "block header magic 0x314159265359".to_string(),
            status: Some("valid".to_string()),
            children: Vec::new(),
        });
    } else if data.len() >= 10 && data[4..10] == eos_magic {
        // Empty bzip2 stream (valid 0-byte compressed stream)
        out.metadata.push(MetadataEntry {
            group: "bzip2".to_string(),
            key: "empty_stream".to_string(),
            value: "true".to_string(),
            offset: Some(4),
        });
    } else {
        out.structure.push(StructureNode {
            name: "bzip2_stream".to_string(),
            offset: 4,
            size: data.len().saturating_sub(4) as u64,
            detail: "missing or truncated block magic".to_string(),
            status: Some("truncated".to_string()),
            children: Vec::new(),
        });
    }

    // Bounded scan for the end-of-stream marker 0x177245385090 (pi/sqrt(pi)).
    let scan_end = data.len().min(16 * 1024 * 1024);
    let eos_pos = memchr::memmem::rfind(&data[..scan_end], &eos_magic);
    if let Some(pos) = eos_pos {
        if pos + 10 <= data.len() {
            let crc =
                u32::from_be_bytes([data[pos + 6], data[pos + 7], data[pos + 8], data[pos + 9]]);
            out.metadata.push(MetadataEntry {
                group: "bzip2".to_string(),
                key: "combined_crc32".to_string(),
                value: format!("0x{crc:08x}"),
                offset: Some((pos + 6) as u64),
            });
            out.metadata.push(MetadataEntry {
                group: "bzip2".to_string(),
                key: "stream_complete".to_string(),
                value: "true".to_string(),
                offset: Some(pos as u64),
            });
            out.structure.push(StructureNode {
                name: "bzip2_trailer".to_string(),
                offset: pos as u64,
                size: 10,
                detail: format!("EOS magic, combined CRC32=0x{crc:08x}"),
                status: Some("valid".to_string()),
                children: Vec::new(),
            });
        } else {
            out.structure.push(StructureNode {
                name: "bzip2_trailer".to_string(),
                offset: pos as u64,
                size: (data.len() - pos) as u64,
                detail: "truncated EOS marker".to_string(),
                status: Some("truncated".to_string()),
                children: Vec::new(),
            });
        }
    } else if data.len() <= scan_end {
        out.metadata.push(MetadataEntry {
            group: "bzip2".to_string(),
            key: "stream_complete".to_string(),
            value: "false (no EOS magic found)".to_string(),
            offset: None,
        });
    }

    let reader = bzip2_rs::DecoderReader::new(Cursor::new(data));
    match read_bounded(reader, data.len(), max_decomp) {
        Ok(bytes) => {
            let child_name = strip_compressed_ext(root_name, &[".bz2", ".bzip2"], "bzip2_decoded");
            out.metadata.push(MetadataEntry {
                group: "bzip2".to_string(),
                key: "decompressed_size".to_string(),
                value: format!("{} bytes", bytes.len()),
                offset: None,
            });
            out.extracted.push(ExtractedArtifact {
                name: child_name,
                data: bytes,
                step: TransformationStep {
                    method: "bzip2_decompress".to_string(),
                    detail: "Decompressed BZIP2 stream (bzip2-rs)".to_string(),
                    offset: Some(0),
                    length: None,
                },
                is_decode_step: true,
            });
        }
        Err(e) => record_bounded_error("BZIP2", e, out),
    }
}

/// Parse XZ stream header, stream footer, index metadata, and verify header/footer CRC32s.
fn analyze_xz(data: &[u8], root_name: &str, max_decomp: usize, out: &mut AnalyzerOutput) {
    if data.len() < 12 {
        out.structure.push(StructureNode {
            name: "xz_header".to_string(),
            offset: 0,
            size: data.len() as u64,
            detail: "truncated XZ stream header (< 12 bytes)".to_string(),
            status: Some("truncated".to_string()),
            children: Vec::new(),
        });
        return;
    }

    let flags = &data[6..8];
    let hdr_crc_stored = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
    let hdr_crc_calc = crc32fast::hash(flags);
    let hdr_crc_ok = hdr_crc_stored == hdr_crc_calc;

    let check_name = match flags[1] & 0x0F {
        0 => "None",
        1 => "CRC32",
        4 => "CRC64",
        10 => "SHA-256",
        other => {
            out.findings.push(FindingDraft {
                title: "Unknown XZ check type".to_string(),
                category: "format_anomaly".to_string(),
                severity: Severity::Low,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: format!("XZ stream flags specify unknown check ID {other}."),
                evidence: format!("flags=[0x{:02x}, 0x{:02x}]", flags[0], flags[1]),
                offset: Some(7),
                extraction_hint: None,
            });
            "unknown"
        }
    };

    out.metadata.push(MetadataEntry {
        group: "xz".to_string(),
        key: "check_type".to_string(),
        value: check_name.to_string(),
        offset: Some(7),
    });
    out.metadata.push(MetadataEntry {
        group: "xz".to_string(),
        key: "header_crc32".to_string(),
        value: format!(
            "0x{hdr_crc_stored:08x} ({})",
            if hdr_crc_ok { "valid" } else { "MISMATCH" }
        ),
        offset: Some(8),
    });
    if !hdr_crc_ok {
        out.findings.push(FindingDraft {
            title: "XZ stream header CRC32 mismatch".to_string(),
            category: "format_anomaly".to_string(),
            severity: Severity::Medium,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Confirmed,
            description: "Header CRC32 does not match stream flags.".to_string(),
            evidence: format!("stored=0x{hdr_crc_stored:08x}, calc=0x{hdr_crc_calc:08x}"),
            offset: Some(8),
            extraction_hint: None,
        });
    }
    out.structure.push(StructureNode {
        name: "xz_stream_header".to_string(),
        offset: 0,
        size: 12,
        detail: format!(
            "check={check_name} crc={}",
            if hdr_crc_ok { "ok" } else { "bad" }
        ),
        status: Some(if hdr_crc_ok { "valid" } else { "malformed" }.to_string()),
        children: Vec::new(),
    });

    // Stream footer (12 bytes at end ending in "YZ")
    if data.len() >= 24 && data[data.len() - 2..] == *b"YZ" {
        let f_off = data.len() - 12;
        let f_crc_stored = u32::from_le_bytes([
            data[f_off],
            data[f_off + 1],
            data[f_off + 2],
            data[f_off + 3],
        ]);
        let f_crc_calc = crc32fast::hash(&data[f_off + 4..f_off + 10]);
        let f_crc_ok = f_crc_stored == f_crc_calc;
        let backward_raw = u32::from_le_bytes([
            data[f_off + 4],
            data[f_off + 5],
            data[f_off + 6],
            data[f_off + 7],
        ]);
        let backward_size = (u64::from(backward_raw) + 1) * 4;
        let f_flags = &data[f_off + 8..f_off + 10];
        let flags_match = f_flags == flags;

        out.metadata.push(MetadataEntry {
            group: "xz".to_string(),
            key: "footer_crc32".to_string(),
            value: format!(
                "0x{f_crc_stored:08x} ({})",
                if f_crc_ok { "valid" } else { "MISMATCH" }
            ),
            offset: Some(f_off as u64),
        });
        out.metadata.push(MetadataEntry {
            group: "xz".to_string(),
            key: "index_size".to_string(),
            value: format!("{backward_size} bytes"),
            offset: Some((f_off + 4) as u64),
        });

        if !f_crc_ok || !flags_match {
            out.findings.push(FindingDraft {
                title: "XZ stream footer integrity anomaly".to_string(),
                category: "format_anomaly".to_string(),
                severity: Severity::Medium,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: format!(
                    "Footer CRC valid: {f_crc_ok}; header/footer flags match: {flags_match}."
                ),
                evidence: format!("stored=0x{f_crc_stored:08x}, calc=0x{f_crc_calc:08x}"),
                offset: Some(f_off as u64),
                extraction_hint: None,
            });
        }

        out.structure.push(StructureNode {
            name: "xz_stream_footer".to_string(),
            offset: f_off as u64,
            size: 12,
            detail: format!(
                "backward_size={backward_size} crc={}",
                if f_crc_ok { "ok" } else { "bad" }
            ),
            status: Some(if f_crc_ok { "valid" } else { "malformed" }.to_string()),
            children: Vec::new(),
        });

        // Parse Index section right before footer if in bounds
        let idx_len = backward_size as usize;
        if idx_len >= 6 && idx_len <= f_off {
            let idx_off = f_off - idx_len;
            if data[idx_off] == 0x00
                && let Some((num_records, mut p)) = read_xz_vli(data, idx_off + 1)
            {
                let mut total_uncomp = 0u64;
                let mut parsed = 0usize;
                for _ in 0..(num_records as usize).min(MAX_XZ_INDEX_RECORDS) {
                    let Some((_, p1)) = read_xz_vli(data, p) else {
                        break;
                    };
                    let Some((uncomp, p2)) = read_xz_vli(data, p1) else {
                        break;
                    };
                    total_uncomp = total_uncomp.saturating_add(uncomp);
                    p = p2;
                    parsed += 1;
                }
                out.metadata.push(MetadataEntry {
                    group: "xz".to_string(),
                    key: "block_count".to_string(),
                    value: num_records.to_string(),
                    offset: Some((idx_off + 1) as u64),
                });
                if parsed > 0 {
                    out.metadata.push(MetadataEntry {
                        group: "xz".to_string(),
                        key: "uncompressed_size".to_string(),
                        value: format!("{total_uncomp} bytes"),
                        offset: Some(idx_off as u64),
                    });
                }
                out.structure.push(StructureNode {
                    name: "xz_index".to_string(),
                    offset: idx_off as u64,
                    size: idx_len as u64,
                    detail: format!("{num_records} blocks, uncomp={total_uncomp}B"),
                    status: Some("valid".to_string()),
                    children: Vec::new(),
                });
            }
        }
    } else {
        out.structure.push(StructureNode {
            name: "xz_stream_footer".to_string(),
            offset: data.len() as u64,
            size: 0,
            detail: "missing or truncated YZ footer".to_string(),
            status: Some("truncated".to_string()),
            children: Vec::new(),
        });
    }

    let mut writer = BoundedWriter::new(data.len(), max_decomp);
    let mut reader = BufReader::new(Cursor::new(data));
    match lzma_rs::xz_decompress(&mut reader, &mut writer) {
        Ok(()) => {
            let bytes = writer.buf;
            let child_name = strip_compressed_ext(root_name, &[".xz", ".lzma"], "xz_decoded");
            out.metadata.push(MetadataEntry {
                group: "xz".to_string(),
                key: "decompressed_size".to_string(),
                value: format!("{} bytes", bytes.len()),
                offset: None,
            });
            out.extracted.push(ExtractedArtifact {
                name: child_name,
                data: bytes,
                step: TransformationStep {
                    method: "xz_decompress".to_string(),
                    detail: "Decompressed XZ stream (lzma-rs)".to_string(),
                    offset: Some(0),
                    length: None,
                },
                is_decode_step: true,
            });
        }
        Err(e) => {
            if let Some((expanded, ratio)) = writer.hit_bomb_ratio {
                record_bounded_error(
                    "XZ",
                    BoundedError::BombRatio {
                        expanded,
                        compressed: data.len(),
                        ratio,
                    },
                    out,
                );
            } else if writer.hit_size_limit {
                record_bounded_error("XZ", BoundedError::SizeLimit(max_decomp), out);
            } else {
                record_bounded_error("XZ", BoundedError::Io(e.to_string()), out);
            }
        }
    }
}

fn read_xz_vli(data: &[u8], mut pos: usize) -> Option<(u64, usize)> {
    let mut val = 0u64;
    for i in 0..9 {
        let &b = data.get(pos)?;
        pos += 1;
        val |= u64::from(b & 0x7F) << (i * 7);
        if (b & 0x80) == 0 {
            return Some((val, pos));
        }
    }
    None
}

/// Parse Zstandard frames and blocks. Fully decompresses frames made solely of Raw/RLE blocks.
fn analyze_zstd(data: &[u8], root_name: &str, max_decomp: usize, out: &mut AnalyzerOutput) {
    let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    if (0x184D_2A50..=0x184D_2A5F).contains(&magic) {
        let skip_size = if data.len() >= 8 {
            u32::from_le_bytes([data[4], data[5], data[6], data[7]])
        } else {
            0
        };
        out.metadata.push(MetadataEntry {
            group: "zstd".to_string(),
            key: "frame_type".to_string(),
            value: format!("skippable (0x{magic:08x}, {skip_size} bytes)"),
            offset: Some(0),
        });
        out.structure.push(StructureNode {
            name: "zstd_skippable_frame".to_string(),
            offset: 0,
            size: 8u64.saturating_add(u64::from(skip_size)),
            detail: format!("magic=0x{magic:08x}"),
            status: Some("valid".to_string()),
            children: Vec::new(),
        });
        return;
    }

    if data.len() < 5 {
        out.structure.push(StructureNode {
            name: "zstd_header".to_string(),
            offset: 0,
            size: data.len() as u64,
            detail: "truncated Zstd frame header".to_string(),
            status: Some("truncated".to_string()),
            children: Vec::new(),
        });
        out.unresolved.push(UnresolvedDraft {
            reason: format!(
                "Truncated Zstd frame header ({} bytes; expected at least 5)",
                data.len()
            ),
            offset: Some(0),
            limit_hit: false,
        });
        return;
    }

    let fhd = data[4];
    let fcs_flag = (fhd >> 6) & 0x03;
    let single_segment = (fhd & 0x20) != 0;
    let has_checksum = (fhd & 0x04) != 0;
    let dict_flag = fhd & 0x03;

    let mut pos = 5usize;
    let mut window_size = None;
    if !single_segment {
        let Some(&wd) = data.get(pos) else {
            out.structure.push(StructureNode {
                name: "zstd_header".to_string(),
                offset: 0,
                size: data.len() as u64,
                detail: "truncated window descriptor".to_string(),
                status: Some("truncated".to_string()),
                children: Vec::new(),
            });
            out.unresolved.push(UnresolvedDraft {
                reason: "Truncated Zstd window descriptor".to_string(),
                offset: Some(pos as u64),
                limit_hit: false,
            });
            return;
        };
        pos += 1;
        let exp = u64::from(wd >> 3);
        let mant = u64::from(wd & 0x07);
        let win_log = 10 + exp;
        let win_base = 1u64 << win_log.min(31);
        window_size = Some(win_base + (win_base / 8) * mant);
    }

    let dict_size = match dict_flag {
        0 => 0,
        1 => 1,
        2 => 2,
        _ => 4,
    };
    if pos + dict_size > data.len() {
        return;
    }
    if dict_size > 0 {
        let mut dict_id = 0u32;
        for (i, &b) in data[pos..pos + dict_size].iter().enumerate() {
            dict_id |= u32::from(b) << (i * 8);
        }
        out.metadata.push(MetadataEntry {
            group: "zstd".to_string(),
            key: "dictionary_id".to_string(),
            value: format!("0x{dict_id:x}"),
            offset: Some(pos as u64),
        });
    }
    pos += dict_size;

    let fcs_size = match fcs_flag {
        0 => usize::from(single_segment),
        1 => 2,
        2 => 4,
        _ => 8,
    };
    if pos + fcs_size > data.len() {
        return;
    }
    let content_size = match fcs_size {
        0 => None,
        1 => Some(u64::from(data[pos])),
        2 => Some(u64::from(u16::from_le_bytes([data[pos], data[pos + 1]])) + 256),
        4 => Some(u64::from(u32::from_le_bytes([
            data[pos],
            data[pos + 1],
            data[pos + 2],
            data[pos + 3],
        ]))),
        8 => Some(u64::from_le_bytes([
            data[pos],
            data[pos + 1],
            data[pos + 2],
            data[pos + 3],
            data[pos + 4],
            data[pos + 5],
            data[pos + 6],
            data[pos + 7],
        ])),
        _ => None,
    };
    pos += fcs_size;

    if let Some(cs) = content_size {
        out.metadata.push(MetadataEntry {
            group: "zstd".to_string(),
            key: "content_size".to_string(),
            value: format!("{cs} bytes"),
            offset: Some(5),
        });
    }
    if let Some(ws) = window_size {
        out.metadata.push(MetadataEntry {
            group: "zstd".to_string(),
            key: "window_size".to_string(),
            value: format!("{ws} bytes"),
            offset: Some(5),
        });
    }
    out.metadata.push(MetadataEntry {
        group: "zstd".to_string(),
        key: "has_content_checksum".to_string(),
        value: has_checksum.to_string(),
        offset: Some(4),
    });

    out.structure.push(StructureNode {
        name: "zstd_frame_header".to_string(),
        offset: 0,
        size: pos as u64,
        detail: format!("single_segment={single_segment} checksum={has_checksum}"),
        status: Some("valid".to_string()),
        children: Vec::new(),
    });

    // Walk blocks (and decode natively if all blocks are Raw/RLE)
    let mut blocks = 0usize;
    let mut has_compressed_block = false;
    let mut decompressed = Vec::new();
    let mut exceed_limit = false;
    let mut last_block_seen = false;

    while pos + 3 <= data.len() && blocks < MAX_ZSTD_BLOCKS {
        let hdr = u32::from(data[pos])
            | (u32::from(data[pos + 1]) << 8)
            | (u32::from(data[pos + 2]) << 16);
        let is_last = (hdr & 1) != 0;
        let btype = (hdr >> 1) & 3;
        let bsize = (hdr >> 3) as usize;
        let bstart = pos;
        pos += 3;

        let (bname, raw_len) = match btype {
            0 => ("raw", bsize),
            1 => ("rle", 1),
            2 => {
                has_compressed_block = true;
                ("compressed", bsize)
            }
            _ => {
                out.findings.push(FindingDraft {
                    title: "Invalid Zstandard reserved block type".to_string(),
                    category: "format_anomaly".to_string(),
                    severity: Severity::Medium,
                    confidence: Confidence::Confirmed,
                    status: EvidenceStatus::Confirmed,
                    description: "Block header uses reserved block type 3.".to_string(),
                    evidence: format!("header=0x{hdr:06x}"),
                    offset: Some(bstart as u64),
                    extraction_hint: None,
                });
                break;
            }
        };

        if pos.saturating_add(raw_len) > data.len() {
            out.structure.push(StructureNode {
                name: format!("zstd_block_{blocks}"),
                offset: bstart as u64,
                size: (data.len() - bstart) as u64,
                detail: format!("{bname} truncated (needs {raw_len}B)"),
                status: Some("truncated".to_string()),
                children: Vec::new(),
            });
            break;
        }

        if !has_compressed_block && !exceed_limit {
            if btype == 0 {
                if decompressed.len().saturating_add(bsize) <= max_decomp {
                    decompressed.extend_from_slice(&data[pos..pos + bsize]);
                } else {
                    exceed_limit = true;
                }
            } else if btype == 1 {
                if decompressed.len().saturating_add(bsize) <= max_decomp {
                    decompressed.resize(decompressed.len() + bsize, data[pos]);
                } else {
                    exceed_limit = true;
                }
            }
        }

        if blocks < 64 {
            out.structure.push(StructureNode {
                name: format!("zstd_block_{blocks}"),
                offset: bstart as u64,
                size: (3 + raw_len) as u64,
                detail: format!("type={bname} decoded_size={bsize}B last={is_last}"),
                status: Some("valid".to_string()),
                children: Vec::new(),
            });
        }

        pos += raw_len;
        blocks += 1;
        if is_last {
            last_block_seen = true;
            break;
        }
    }

    out.metadata.push(MetadataEntry {
        group: "zstd".to_string(),
        key: "blocks".to_string(),
        value: blocks.to_string(),
        offset: None,
    });

    if last_block_seen && has_checksum && pos + 4 <= data.len() {
        let ck = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        out.metadata.push(MetadataEntry {
            group: "zstd".to_string(),
            key: "content_checksum".to_string(),
            value: format!("0x{ck:08x}"),
            offset: Some(pos as u64),
        });
    }
    let frame_end = if last_block_seen {
        pos.saturating_add(if has_checksum { 4 } else { 0 })
    } else {
        pos
    };
    if !last_block_seen {
        out.unresolved.push(UnresolvedDraft {
            reason: format!(
                "Truncated Zstd frame (last block not reached at offset {pos} of {} bytes)",
                data.len()
            ),
            offset: Some(pos as u64),
            limit_hit: false,
        });
    } else if has_checksum && frame_end > data.len() {
        out.unresolved.push(UnresolvedDraft {
            reason: format!(
                "Truncated Zstd content checksum at offset {pos} ({} bytes remaining)",
                data.len().saturating_sub(pos)
            ),
            offset: Some(pos as u64),
            limit_hit: false,
        });
    } else if frame_end < data.len() {
        let rem = data.len() - frame_end;
        out.unresolved.push(UnresolvedDraft {
            reason: format!(
                "Trailing Zstd frame or truncated data at offset {frame_end} ({rem} bytes not inspected)"
            ),
            offset: Some(frame_end as u64),
            limit_hit: false,
        });
    }

    if last_block_seen && !has_compressed_block && !exceed_limit {
        let name = strip_compressed_ext(root_name, &[".zst", ".zstd"], "zstd_decoded");
        out.extracted.push(ExtractedArtifact {
            name,
            data: decompressed,
            step: TransformationStep {
                method: "zstd_raw_rle".to_string(),
                detail: "Decompressed Zstd raw/RLE blocks".to_string(),
                offset: Some(0),
                length: None,
            },
            is_decode_step: true,
        });
    } else if has_compressed_block {
        match ruzstd::decoding::StreamingDecoder::new_with_max_window_size(
            Cursor::new(data),
            MAX_ZSTD_WINDOW,
        ) {
            Ok(decoder) => match read_bounded(decoder, data.len(), max_decomp) {
                Ok(bytes) => {
                    let child_name =
                        strip_compressed_ext(root_name, &[".zst", ".zstd"], "zstd_decoded");
                    out.metadata.push(MetadataEntry {
                        group: "zstd".to_string(),
                        key: "decompressed_size".to_string(),
                        value: format!("{} bytes", bytes.len()),
                        offset: None,
                    });
                    out.extracted.push(ExtractedArtifact {
                        name: child_name,
                        data: bytes,
                        step: TransformationStep {
                            method: "zstd_decompress".to_string(),
                            detail: "Decompressed Zstandard frame (ruzstd)".to_string(),
                            offset: Some(0),
                            length: None,
                        },
                        is_decode_step: true,
                    });
                }
                Err(e) => record_bounded_error("Zstd", e, out),
            },
            Err(e) => record_bounded_error("Zstd", BoundedError::Io(e.to_string()), out),
        }
    } else if exceed_limit {
        out.unresolved.push(UnresolvedDraft {
            reason: format!("Zstandard raw/RLE expansion exceeded {max_decomp}-byte safety limit."),
            offset: Some(0),
            limit_hit: true,
        });
    }
}

/// Parse 7z start header, verify CRCs, inspect uncompressed Next Header & filenames if available.
fn analyze_7z(
    data: &[u8],
    root_name: &str,
    max_decomp: usize,
    max_total: usize,
    out: &mut AnalyzerOutput,
) {
    if data.len() < 32 {
        out.structure.push(StructureNode {
            name: "7z_start_header".to_string(),
            offset: 0,
            size: data.len() as u64,
            detail: "truncated 7z start header (< 32 bytes)".to_string(),
            status: Some("truncated".to_string()),
            children: Vec::new(),
        });
        out.unresolved.push(UnresolvedDraft {
            reason: format!(
                "Truncated 7z start header ({} bytes; expected at least 32)",
                data.len()
            ),
            offset: Some(0),
            limit_hit: false,
        });
        return;
    }

    let ver_major = data[6];
    let ver_minor = data[7];
    let start_crc_stored = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
    let start_crc_calc = crc32fast::hash(&data[12..32]);
    let start_crc_ok = start_crc_stored == start_crc_calc;

    let next_hdr_off = u64::from_le_bytes([
        data[12], data[13], data[14], data[15], data[16], data[17], data[18], data[19],
    ]);
    let next_hdr_size = u64::from_le_bytes([
        data[20], data[21], data[22], data[23], data[24], data[25], data[26], data[27],
    ]);
    let next_hdr_crc_stored = u32::from_le_bytes([data[28], data[29], data[30], data[31]]);

    out.metadata.push(MetadataEntry {
        group: "7z".to_string(),
        key: "version".to_string(),
        value: format!("{ver_major}.{ver_minor}"),
        offset: Some(6),
    });
    out.metadata.push(MetadataEntry {
        group: "7z".to_string(),
        key: "start_header_crc32".to_string(),
        value: format!(
            "0x{start_crc_stored:08x} ({})",
            if start_crc_ok { "valid" } else { "MISMATCH" }
        ),
        offset: Some(8),
    });

    if !start_crc_ok {
        out.findings.push(FindingDraft {
            title: "7z start header CRC32 mismatch".to_string(),
            category: "format_anomaly".to_string(),
            severity: Severity::Medium,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Confirmed,
            description: "7z start header CRC32 does not match bytes 12..32.".to_string(),
            evidence: format!("stored=0x{start_crc_stored:08x}, calc=0x{start_crc_calc:08x}"),
            offset: Some(8),
            extraction_hint: None,
        });
    }

    out.structure.push(StructureNode {
        name: "7z_start_header".to_string(),
        offset: 0,
        size: 32,
        detail: format!(
            "v{ver_major}.{ver_minor} next_off={next_hdr_off} next_size={next_hdr_size}"
        ),
        status: Some(if start_crc_ok { "valid" } else { "malformed" }.to_string()),
        children: Vec::new(),
    });

    let abs_off = 32usize.saturating_add(next_hdr_off as usize);
    let hdr_len = next_hdr_size as usize;
    if hdr_len > MAX_7Z_NEXT_HEADER || abs_off.saturating_add(hdr_len) > data.len() {
        out.structure.push(StructureNode {
            name: "7z_next_header".to_string(),
            offset: abs_off as u64,
            size: next_hdr_size,
            detail: "next header out of bounds or exceeds safety limit".to_string(),
            status: Some("truncated".to_string()),
            children: Vec::new(),
        });
        out.unresolved.push(UnresolvedDraft {
            reason: format!(
                "7z archive truncated: next header at offset {abs_off} ({next_hdr_size} bytes) exceeds file size ({} bytes)",
                data.len()
            ),
            offset: Some(abs_off as u64),
            limit_hit: false,
        });
        return;
    }

    let next_hdr = &data[abs_off..abs_off + hdr_len];
    let next_crc_calc = crc32fast::hash(next_hdr);
    let next_crc_ok = next_hdr_crc_stored == next_crc_calc;
    out.metadata.push(MetadataEntry {
        group: "7z".to_string(),
        key: "next_header_crc32".to_string(),
        value: format!(
            "0x{next_hdr_crc_stored:08x} ({})",
            if next_crc_ok { "valid" } else { "MISMATCH" }
        ),
        offset: Some(28),
    });
    if !next_crc_ok {
        out.findings.push(FindingDraft {
            title: "7z next header CRC32 mismatch".to_string(),
            category: "format_anomaly".to_string(),
            severity: Severity::Medium,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Confirmed,
            description: "7z next header CRC32 verification failed.".to_string(),
            evidence: format!("stored=0x{next_hdr_crc_stored:08x}, calc=0x{next_crc_calc:08x}"),
            offset: Some(abs_off as u64),
            extraction_hint: None,
        });
    }

    // Check for 7zAES coder ID (06 F1 07 01) anywhere in the next header
    let is_aes = memchr::memmem::find(next_hdr, &[0x06, 0xF1, 0x07, 0x01]).is_some();
    if is_aes {
        out.metadata.push(MetadataEntry {
            group: "7z".to_string(),
            key: "encrypted".to_string(),
            value: "true (7zAES coder detected)".to_string(),
            offset: Some(abs_off as u64),
        });
        out.findings.push(FindingDraft {
            title: "Encrypted 7z archive detected".to_string(),
            category: "crypto".to_string(),
            severity: Severity::Info,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Confirmed,
            description: "7z header references the 7zAES (SHA-256 + AES-256-CBC) coder."
                .to_string(),
            evidence: "coder_id=06F10701".to_string(),
            offset: Some(abs_off as u64),
            extraction_hint: None,
        });
        out.unresolved.push(UnresolvedDraft {
            reason: "Encrypted 7z archive (password required; no password guessing)".to_string(),
            offset: Some(abs_off as u64),
            limit_hit: false,
        });
    }

    if let Some(&prop_id) = next_hdr.first() {
        let kind = match prop_id {
            0x01 => "kHeader (uncompressed)",
            0x17 => "kEncodedHeader (compressed/encrypted)",
            _ => "unknown",
        };
        out.metadata.push(MetadataEntry {
            group: "7z".to_string(),
            key: "header_type".to_string(),
            value: kind.to_string(),
            offset: Some(abs_off as u64),
        });
        out.structure.push(StructureNode {
            name: "7z_next_header".to_string(),
            offset: abs_off as u64,
            size: hdr_len as u64,
            detail: format!("{kind} crc={}", if next_crc_ok { "ok" } else { "bad" }),
            status: Some(if next_crc_ok { "valid" } else { "malformed" }.to_string()),
            children: Vec::new(),
        });

        // If uncompressed kHeader, try to pull UTF-16LE filenames from kName (0x11)
        if prop_id == 0x01 {
            extract_7z_names(next_hdr, abs_off as u64, out);
        }
    }

    match sevenz_rust2::ArchiveReader::new_with_memory_limit(
        Cursor::new(data),
        sevenz_rust2::Password::empty(),
        MAX_7Z_MEMORY_KB,
    ) {
        Ok(mut reader) => {
            let mut total_extracted = 0usize;
            let mut entry_count = 0usize;
            let mut limit_err: Option<BoundedError> = None;
            let res = reader.for_each_entries(|entry, r| {
                if entry.is_directory() {
                    return Ok(true);
                }
                entry_count += 1;
                if entry_count > MAX_ARCHIVE_ENTRIES {
                    out.unresolved.push(UnresolvedDraft {
                        reason: format!("7z entry limit reached ({MAX_ARCHIVE_ENTRIES})."),
                        offset: None,
                        limit_hit: true,
                    });
                    return Ok(false);
                }
                let entry_name = entry.name().to_string();
                if is_traversal_path(&entry_name) {
                    out.findings.push(FindingDraft {
                        title: "7z path traversal entry name".to_string(),
                        category: "archive_security".to_string(),
                        severity: Severity::High,
                        confidence: Confidence::Confirmed,
                        status: EvidenceStatus::Confirmed,
                        description: format!(
                            "Entry '{entry_name}' contains absolute or parent-traversal path segments."
                        ),
                        evidence: entry_name,
                        offset: None,
                        extraction_hint: None,
                    });
                    return Ok(true);
                }
                if total_extracted >= max_total {
                    out.unresolved.push(UnresolvedDraft {
                        reason: format!("7z total extraction limit reached ({max_total} bytes)."),
                        offset: None,
                        limit_hit: true,
                    });
                    return Ok(false);
                }
                let max_this = max_decomp.min(max_total - total_extracted);
                match read_bounded(r, data.len(), max_this) {
                    Ok(bytes) => {
                        total_extracted = total_extracted.saturating_add(bytes.len());
                        let safe_leaf =
                            entry_name.rsplit(['/', '\\']).next().unwrap_or("entry");
                        out.extracted.push(ExtractedArtifact {
                            name: format!("{root_name}:{safe_leaf}"),
                            data: bytes,
                            step: TransformationStep {
                                method: "7z_extract".to_string(),
                                detail: format!("Extracted 7z entry '{entry_name}' (sevenz-rust2)"),
                                offset: None,
                                length: Some(entry.size()),
                            },
                            is_decode_step: false,
                        });
                    }
                    Err(e) => {
                        limit_err = Some(e);
                        return Ok(false);
                    }
                }
                Ok(true)
            });
            if let Some(e) = limit_err {
                record_bounded_error("7z", e, out);
            } else if let Err(e) = res {
                out.unresolved.push(UnresolvedDraft {
                    reason: format!("7z extraction stopped: {e}"),
                    offset: Some(0),
                    limit_hit: false,
                });
            }
        }
        Err(e) => {
            out.unresolved.push(UnresolvedDraft {
                reason: format!("7z extraction unavailable: {e}"),
                offset: Some(0),
                limit_hit: false,
            });
        }
    }
}

/// Decrypt and extract entries from a password-protected 7z archive using a caller-supplied
/// password. Enforces entry count, path traversal, bomb ratio, and size limits.
pub fn extract_encrypted_7z_entries(
    data: &[u8],
    password: &str,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let pw = sevenz_rust2::Password::from(password);
    let mut reader =
        sevenz_rust2::ArchiveReader::new_with_memory_limit(Cursor::new(data), pw, MAX_7Z_MEMORY_KB)
            .map_err(|e| format!("failed to open 7z archive: {e}"))?;
    let mut out = Vec::new();
    let mut total_extracted = 0usize;
    let mut entry_count = 0usize;
    let mut err_msg: Option<String> = None;
    let res = reader.for_each_entries(|entry, r| {
        if entry.is_directory() {
            return Ok(true);
        }
        entry_count += 1;
        if entry_count > MAX_ARCHIVE_ENTRIES {
            err_msg = Some(format!("7z entry limit reached ({MAX_ARCHIVE_ENTRIES})."));
            return Ok(false);
        }
        let entry_name = entry.name().to_string();
        if is_traversal_path(&entry_name) {
            return Ok(true);
        }
        if total_extracted >= MAX_TOTAL_EXTRACT_DEEP {
            err_msg = Some(format!(
                "7z total extraction limit reached ({MAX_TOTAL_EXTRACT_DEEP} bytes)."
            ));
            return Ok(false);
        }
        let max_this = MAX_DECOMPRESS_DEEP.min(MAX_TOTAL_EXTRACT_DEEP - total_extracted);
        match read_bounded(r, data.len(), max_this) {
            Ok(bytes) => {
                total_extracted = total_extracted.saturating_add(bytes.len());
                let safe_leaf = entry_name.rsplit(['/', '\\']).next().unwrap_or("entry");
                out.push((safe_leaf.to_string(), bytes));
            }
            Err(BoundedError::SizeLimit(limit)) => {
                err_msg = Some(format!("7z entry exceeded {limit}-byte safety limit."));
                return Ok(false);
            }
            Err(BoundedError::BombRatio { ratio, .. }) => {
                err_msg = Some(format!(
                    "7z entry stopped at bomb ratio limit ({ratio}x >= {MAX_BOMB_RATIO}x)."
                ));
                return Ok(false);
            }
            Err(BoundedError::Io(msg)) => {
                err_msg = Some(format!("failed to decrypt/extract '{entry_name}': {msg}"));
                return Ok(false);
            }
        }
        Ok(true)
    });
    if let Some(msg) = err_msg {
        return Err(msg);
    }
    if let Err(e) = res {
        return Err(format!("7z decryption failed: {e}"));
    }
    if out.is_empty() {
        return Err("no files extracted (wrong password or empty archive)".to_string());
    }
    Ok(out)
}

fn extract_7z_names(hdr: &[u8], base_off: u64, out: &mut AnalyzerOutput) {
    // Only scan inside a kFilesInfo (0x05) section after the kHeader (0x01) marker
    // to avoid false hits from arbitrary 0x11 bytes in unrelated header fields.
    if hdr.first() != Some(&0x01) {
        return;
    }
    let Some(files_info_rel) = hdr[1..].iter().position(|&b| b == 0x05) else {
        return;
    };
    let mut pos = 1usize.saturating_add(files_info_rel).saturating_add(1);
    while pos + 3 < hdr.len() {
        if hdr[pos] == 0x11
            && let Some((size, p1)) = read_7z_u64(hdr, pos + 1)
            && (3..=65536).contains(&size)
            && p1 + (size as usize) <= hdr.len()
            && hdr[p1] == 0x00
        {
            let raw_utf16 = &hdr[p1 + 1..p1 + size as usize];
            let mut names = Vec::new();
            let mut cur = Vec::new();
            let mut i = 0usize;
            while i + 1 < raw_utf16.len() && names.len() < MAX_7Z_FILES_LIST {
                let ch = u16::from_le_bytes([raw_utf16[i], raw_utf16[i + 1]]);
                i += 2;
                if ch == 0 {
                    if !cur.is_empty() {
                        names.push(String::from_utf16_lossy(&cur));
                        cur.clear();
                    }
                } else {
                    cur.push(ch);
                }
            }
            if !names.is_empty() {
                out.metadata.push(MetadataEntry {
                    group: "7z".to_string(),
                    key: "entries_count".to_string(),
                    value: names.len().to_string(),
                    offset: Some(base_off + pos as u64),
                });
                for name in names.iter().take(16) {
                    if name.contains("..") || name.starts_with('/') || name.starts_with('\\') {
                        out.findings.push(FindingDraft {
                            title: "7z path traversal entry name".to_string(),
                            category: "archive_security".to_string(),
                            severity: Severity::High,
                            confidence: Confidence::Confirmed,
                            status: EvidenceStatus::Confirmed,
                            description: format!(
                                "Entry '{name}' contains absolute or parent-traversal path segments."
                            ),
                            evidence: name.clone(),
                            offset: Some(base_off + pos as u64),
                            extraction_hint: None,
                        });
                    }
                }
                let sample: Vec<&str> = names.iter().take(10).map(String::as_str).collect();
                out.metadata.push(MetadataEntry {
                    group: "7z".to_string(),
                    key: "entries_sample".to_string(),
                    value: sample.join(", "),
                    offset: Some(base_off + pos as u64),
                });
                break;
            }
        }
        pos += 1;
    }
}

fn read_7z_u64(data: &[u8], pos: usize) -> Option<(u64, usize)> {
    let &first = data.get(pos)?;
    let mut mask = 0x80u8;
    let mut value = 0u64;
    for i in 0..8 {
        if (first & mask) == 0 {
            let high = u64::from(first & (mask - 1));
            value |= high << (8 * i);
            return Some((value, pos + 1 + i));
        }
        let &b = data.get(pos + 1 + i)?;
        value |= u64::from(b) << (8 * i);
        mask >>= 1;
    }
    Some((value, pos + 9))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_clean_bzip2_header_and_trailer() {
        let mut data = b"BZh9\x31\x41\x59\x26\x53\x59\x00\x00".to_vec();
        data.extend_from_slice(&[0x17, 0x72, 0x45, 0x38, 0x50, 0x90]);
        data.extend_from_slice(&0xDEADBEEFu32.to_be_bytes());
        let mut out = AnalyzerOutput::default();
        analyze_bzip2(&data, "test.bz2", MAX_DECOMPRESS_DEFAULT, &mut out);
        assert!(out.metadata.iter().any(|m| m.value.contains("900 KiB")));
        assert!(out.metadata.iter().any(|m| m.value == "0xdeadbeef"));
        assert!(!out.findings.iter().any(|f| f.severity >= Severity::High));
    }

    #[test]
    fn parses_clean_xz_and_verifies_crcs() {
        let flags = [0x00u8, 0x04u8]; // CRC64
        let hdr_crc = crc32fast::hash(&flags);
        let mut xz = Vec::new();
        xz.extend_from_slice(&[0xFD, b'7', b'z', b'X', b'Z', 0x00]);
        xz.extend_from_slice(&flags);
        xz.extend_from_slice(&hdr_crc.to_le_bytes());

        // Minimal Index: indicator=0x00, num_records=0, 3 bytes padding -> 4 bytes total
        let index = [0x00u8, 0x00, 0x00, 0x00];
        xz.extend_from_slice(&index);

        // Footer: CRC32 of (backward_size + flags), backward_size=0 (4 bytes), flags, "YZ"
        let mut f_body = Vec::new();
        f_body.extend_from_slice(&0u32.to_le_bytes());
        f_body.extend_from_slice(&flags);
        let f_crc = crc32fast::hash(&f_body);
        xz.extend_from_slice(&f_crc.to_le_bytes());
        xz.extend_from_slice(&f_body);
        xz.extend_from_slice(b"YZ");

        let mut out = AnalyzerOutput::default();
        analyze_xz(&xz, "test.xz", MAX_DECOMPRESS_DEFAULT, &mut out);
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "check_type" && m.value == "CRC64")
        );
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "header_crc32" && m.value.contains("valid"))
        );
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "footer_crc32" && m.value.contains("valid"))
        );
        assert!(!out.findings.iter().any(|f| f.severity >= Severity::High));
    }

    #[test]
    fn decompresses_raw_zstd_frame() {
        let payload = b"hello zstd world";
        let mut zstd = Vec::new();
        zstd.extend_from_slice(&0xFD2F_B528u32.to_le_bytes());
        zstd.push(0x20); // single_segment=1, fcs_flag=0 -> 1 byte content size
        zstd.push(payload.len() as u8);
        // Raw block (type=0), last=1, size=payload.len()
        let hdr = 1u32 | ((payload.len() as u32) << 3);
        zstd.extend_from_slice(&hdr.to_le_bytes()[..3]);
        zstd.extend_from_slice(payload);

        let mut out = AnalyzerOutput::default();
        analyze_zstd(&zstd, "test.zst", MAX_DECOMPRESS_DEFAULT, &mut out);
        assert!(out.extracted.iter().any(|e| e.data == payload));
        assert!(!out.findings.iter().any(|f| f.severity >= Severity::High));
    }

    #[test]
    fn parses_clean_7z_and_verifies_crcs() {
        // Minimal uncompressed kHeader with kName("hello.txt\0")
        let mut next_hdr = vec![0x01u8, 0x05, 0x11];
        let name_utf16: Vec<u8> = "hello.txt\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let name_len = 1 + name_utf16.len() as u8;
        next_hdr.push(name_len);
        next_hdr.push(0x00); // external=0
        next_hdr.extend_from_slice(&name_utf16);
        next_hdr.push(0x00); // kEnd

        let next_crc = crc32fast::hash(&next_hdr);
        let mut hdr_desc = Vec::new();
        hdr_desc.extend_from_slice(&0u64.to_le_bytes()); // NextHeaderOffset
        hdr_desc.extend_from_slice(&(next_hdr.len() as u64).to_le_bytes());
        hdr_desc.extend_from_slice(&next_crc.to_le_bytes());
        let start_crc = crc32fast::hash(&hdr_desc);

        let mut arc = Vec::new();
        arc.extend_from_slice(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x04]);
        arc.extend_from_slice(&start_crc.to_le_bytes());
        arc.extend_from_slice(&hdr_desc);
        arc.extend_from_slice(&next_hdr);

        let mut out = AnalyzerOutput::default();
        analyze_7z(
            &arc,
            "test.7z",
            MAX_DECOMPRESS_DEFAULT,
            MAX_TOTAL_EXTRACT_DEFAULT,
            &mut out,
        );
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "version" && m.value == "0.4")
        );
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "start_header_crc32" && m.value.contains("valid"))
        );
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "next_header_crc32" && m.value.contains("valid"))
        );
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "entries_sample" && m.value.contains("hello.txt"))
        );
        assert!(!out.findings.iter().any(|f| f.severity >= Severity::High));
    }

    #[test]
    fn parses_rar_and_cab_headers() {
        let rar = b"Rar!\x1a\x07\x01\x00";
        assert!(is_rar(rar));
        let mut out_rar = AnalyzerOutput::default();
        analyze_rar(rar, &mut out_rar);
        assert!(out_rar.metadata.iter().any(|m| m.value == "RAR5"));
        assert!(
            !out_rar
                .findings
                .iter()
                .any(|f| f.severity >= Severity::High)
        );

        let mut cab = vec![0u8; 36];
        cab[0..4].copy_from_slice(b"MSCF");
        cab[8..12].copy_from_slice(&1234u32.to_le_bytes());
        cab[24] = 3; // minor
        cab[25] = 1; // major
        cab[26..28].copy_from_slice(&2u16.to_le_bytes()); // folders
        cab[28..30].copy_from_slice(&5u16.to_le_bytes()); // files
        assert!(is_cab(&cab));
        let mut out_cab = AnalyzerOutput::default();
        analyze_cab(
            &cab,
            "test.cab",
            MAX_DECOMPRESS_DEFAULT,
            MAX_TOTAL_EXTRACT_DEFAULT,
            &mut out_cab,
        );
        assert!(
            out_cab
                .metadata
                .iter()
                .any(|m| m.key == "version" && m.value == "1.3")
        );
        assert!(
            out_cab
                .metadata
                .iter()
                .any(|m| m.key == "files" && m.value == "5")
        );
        assert!(
            !out_cab
                .findings
                .iter()
                .any(|f| f.severity >= Severity::High)
        );
    }

    #[test]
    fn encrypted_7z_extractor_rejects_empty_and_bad_data() {
        assert!(extract_encrypted_7z_entries(&[], "pw").is_err());
        assert!(extract_encrypted_7z_entries(b"not a 7z file", "pw").is_err());
    }
}
