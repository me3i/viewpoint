use memchr::memmem;
use viewpoint_core::{
    Analyzer, AnalyzerContext, AnalyzerOutput, Confidence, EvidenceStatus, ExtractedArtifact,
    FindingDraft, Severity, TransformationStep,
};

struct SignatureSpec {
    id: &'static str,
    label: &'static str,
    magic: &'static [u8],
    ext: &'static str,
}

const SIGNATURES: &[SignatureSpec] = &[
    SignatureSpec {
        id: "png",
        label: "Embedded PNG image",
        magic: b"\x89PNG\r\n\x1a\n",
        ext: "png",
    },
    SignatureSpec {
        id: "pdf",
        label: "Embedded PDF document",
        magic: b"%PDF-",
        ext: "pdf",
    },
    SignatureSpec {
        id: "zip",
        label: "Embedded ZIP archive",
        magic: b"PK\x03\x04",
        ext: "zip",
    },
    SignatureSpec {
        id: "gzip",
        label: "Embedded GZIP stream",
        magic: &[0x1F, 0x8B, 0x08],
        ext: "gz",
    },
    SignatureSpec {
        id: "elf",
        label: "Embedded ELF binary",
        magic: b"\x7FELF",
        ext: "elf",
    },
    SignatureSpec {
        id: "sqlite",
        label: "Embedded SQLite database",
        magic: b"SQLite format 3\x00",
        ext: "sqlite",
    },
    SignatureSpec {
        id: "gif",
        label: "Embedded GIF image",
        magic: b"GIF89a",
        ext: "gif",
    },
    SignatureSpec {
        id: "7z",
        label: "Embedded 7z archive",
        magic: &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C],
        ext: "7z",
    },
    SignatureSpec {
        id: "xz",
        label: "Embedded XZ stream",
        magic: &[0xFD, b'7', b'z', b'X', b'Z', 0x00],
        ext: "xz",
    },
];

/// Scans binary data for embedded files and formats at non-zero offsets and carves them safely.
pub struct DiscoveryAnalyzer;

impl Analyzer for DiscoveryAnalyzer {
    fn name(&self) -> &'static str {
        "discovery"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        // Avoid carving recursively inside tiny buffers, already-carved raw slices, or deep layers.
        if ctx.data.len() < 16 || ctx.depth >= ctx.limits.max_depth || ctx.name.contains(".carved_")
        {
            return false;
        }
        // Small HTTP-extracted JPEGs/GIFs are already inspected for trailing data & embedded
        // metadata by jpeg.rs / image_ext.rs; skipping redundant full-file signature scans keeps
        // captures with 500+ web assets fast without losing coverage.
        if ctx.depth >= 1
            && ctx.name.starts_with("http_")
            && matches!(ctx.identification.primary.id.as_str(), "jpeg" | "gif")
            && ctx.data.len() < 128 * 1024
        {
            return false;
        }
        true
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        let mut out = AnalyzerOutput::default();
        let data = ctx.data;
        let (max_carves, max_carve_len) = (128usize, 256 * 1024 * 1024usize);
        let deep_hint = "";
        let mut carved = 0usize;
        let mut covered_zip_ranges: Vec<(usize, usize)> = Vec::new();

        // If the artifact itself is a ZIP-based container (ZIP, DOCX, XLSX, PPTX, EPUB, JAR),
        // record its own byte span so its entry local headers are never carved as embedded ZIPs.
        if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
            let root_end = find_valid_zip_end(data, 0, data.len())
                .unwrap_or_else(|| find_carve_end(data, 0, "zip", max_carve_len));
            if root_end > 22 {
                covered_zip_ranges.push((0, root_end));
            }
        }

        // Pre-compute spans of ZIP archives appended inside the file (e.g. PNG + multi-entry ZIP)
        // so subsequent entry headers inside the same ZIP aren't carved separately, while a second
        // genuinely separate ZIP appended after it is still detected.
        for off in memmem::find_iter(data, b"PK\x03\x04") {
            if off == 0 {
                continue;
            }
            if covered_zip_ranges.iter().any(|&(s, e)| off >= s && off < e) {
                continue;
            }
            if !validate_hit(data, off, "zip") {
                continue;
            }
            if let Some(end) = find_valid_zip_end(data, off, max_carve_len) {
                let slice = &data[off..end];
                // Legacy Office 97-2003 OLE2 files saved by Office 2007+ legitimately contain
                // internal OOXML DrawingML roundtrip (`drs/`) and theme (`theme/`) XML ZIP packages.
                let is_office_roundtrip = ctx.identification.primary.id == "ole"
                    && is_office_internal_xml_zip(data, off, end);
                if !is_office_roundtrip && carved < max_carves && end > off + 4 {
                    let name = format!("{}.carved_zip_{off}.zip", ctx.name);
                    out.findings.push(FindingDraft {
                        title: format!("Embedded ZIP archive at offset 0x{off:x}"),
                        category: "embedded".to_string(),
                        severity: Severity::High,
                        confidence: Confidence::High,
                        status: EvidenceStatus::Extracted,
                        description: format!(
                            "Discovered embedded ZIP signature at offset {off} ({} bytes carved).",
                            slice.len()
                        ),
                        evidence: format!("magic=zip, offset=0x{off:x}"),
                        offset: Some(off as u64),
                        extraction_hint: Some(name.clone()),
                    });
                    out.extracted.push(ExtractedArtifact {
                        name,
                        data: slice.to_vec(),
                        step: TransformationStep {
                            method: "carve_zip".to_string(),
                            detail: format!("Carved embedded zip at offset 0x{off:x}"),
                            offset: Some(off as u64),
                            length: Some(slice.len() as u64),
                        },
                        is_decode_step: false,
                    });
                    carved += 1;
                }
                covered_zip_ranges.push((off, end));
            }
        }

        for spec in SIGNATURES {
            if spec.id == "zip" {
                continue;
            }
            // PNG images inside ICO (Windows Vista+), PSD (preview/XMP), and FLAC (cover art) are standard.
            if spec.id == "png"
                && matches!(
                    ctx.identification.primary.id.as_str(),
                    "ico" | "psd" | "flac"
                )
            {
                continue;
            }
            if carved >= max_carves {
                break;
            }
            for off in memmem::find_iter(data, spec.magic) {
                if off == 0 {
                    continue;
                }
                if covered_zip_ranges.iter().any(|&(s, e)| off >= s && off < e) {
                    continue;
                }
                if carved >= max_carves {
                    break;
                }
                if !validate_hit(data, off, spec.id) {
                    continue;
                }
                let end = find_carve_end(data, off, spec.id, max_carve_len);
                if end <= off + spec.magic.len() {
                    continue;
                }
                if end == off.saturating_add(max_carve_len) && end < data.len() {
                    out.unresolved.push(viewpoint_core::UnresolvedDraft {
                        reason: format!(
                            "Carved {} at offset 0x{off:x} truncated at {} MiB limit{deep_hint}",
                            spec.id.to_uppercase(),
                            max_carve_len / (1024 * 1024)
                        ),
                        offset: Some(off as u64),
                        limit_hit: true,
                    });
                }
                let slice = &data[off..end];
                let name = format!("{}.carved_{}_{}.{}", ctx.name, spec.id, off, spec.ext);
                out.findings.push(FindingDraft {
                    title: format!("{} at offset 0x{off:x}", spec.label),
                    category: "embedded".to_string(),
                    severity: Severity::High,
                    confidence: Confidence::High,
                    status: EvidenceStatus::Extracted,
                    description: format!(
                        "Discovered embedded {} signature at offset {off} ({} bytes carved).",
                        spec.id.to_uppercase(),
                        slice.len()
                    ),
                    evidence: format!("magic={}, offset=0x{off:x}", spec.id),
                    offset: Some(off as u64),
                    extraction_hint: Some(name.clone()),
                });
                out.extracted.push(ExtractedArtifact {
                    name,
                    data: slice.to_vec(),
                    step: TransformationStep {
                        method: format!("carve_{}", spec.id),
                        detail: format!("Carved embedded {} at offset 0x{off:x}", spec.id),
                        offset: Some(off as u64),
                        length: Some(slice.len() as u64),
                    },
                    is_decode_step: false,
                });
                carved += 1;
            }
        }

        out
    }
}

/// Validate an embedded GZIP candidate by checking RFC 1952 header fields
/// and confirming `flate2` can decode at least the header and first deflate bytes
/// without error (prevents random font/binary magic collisions).
fn is_valid_gzip_stream(rem: &[u8]) -> bool {
    if rem.len() < 18 {
        return false;
    }
    let flg = rem[3];
    let xfl = rem[8];
    let os = rem[9];
    if (flg & 0xE0) != 0 {
        return false;
    }
    if !matches!(xfl, 0 | 2 | 4) {
        return false;
    }
    if !matches!(os, 0..=13 | 255) {
        return false;
    }
    use std::io::Read as _;
    let mut decoder = flate2::read::GzDecoder::new(rem);
    let mut probe = [0u8; 64];
    match decoder.read(&mut probe) {
        Ok(n) => n > 0 || rem.len() >= 20,
        Err(_) => false,
    }
}

fn validate_hit(data: &[u8], off: usize, id: &str) -> bool {
    let rem = &data[off..];
    match id {
        "png" => rem.len() >= 24 && &rem[12..16] == b"IHDR",
        "pdf" => rem.len() >= 10 && rem[5].is_ascii_digit(),
        "zip" => {
            if rem.len() < 30 {
                return false;
            }
            let comp = u16::from_le_bytes([rem[8], rem[9]]);
            let name_len = u16::from_le_bytes([rem[26], rem[27]]) as usize;
            matches!(comp, 0 | 8) && name_len > 0 && name_len <= 256 && 30 + name_len <= rem.len()
        }
        "gzip" => is_valid_gzip_stream(rem),
        "elf" => rem.len() >= 16 && matches!(rem[4], 1 | 2) && matches!(rem[5], 1 | 2),
        "sqlite" => {
            if rem.len() < 100 {
                return false;
            }
            let ps = u16::from_be_bytes([rem[16], rem[17]]);
            matches!(ps, 1 | 512 | 1024 | 2048 | 4096 | 8192 | 16384 | 32768)
                && rem[18] <= 2
                && rem[19] <= 2
        }
        "gif" => {
            if rem.len() < 14 {
                return false;
            }
            let w = u16::from_le_bytes([rem[6], rem[7]]);
            let h = u16::from_le_bytes([rem[8], rem[9]]);
            w > 0 && h > 0 && w <= 16384 && h <= 16384 && rem[12] == 0
        }
        "7z" => rem.len() >= 32 && rem[6] == 0x00 && rem[7] <= 0x05,
        "xz" => rem.len() >= 24 && rem[6] == 0x00 && (rem[7] & 0xF0) == 0x00,
        _ => rem.len() >= 16,
    }
}

/// Return `true` when the valid ZIP at `data[start..end]` contains exclusively
/// Office internal DrawingML roundtrip (`drs/`) or theme (`theme/`) XML/rels metadata.
/// Walks only the central directory headers (`PK\x01\x02`), with zero decompression.
fn is_office_internal_xml_zip(data: &[u8], start: usize, end: usize) -> bool {
    let slice = match data.get(start..end) {
        Some(s) if s.len() >= 22 => s,
        _ => return false,
    };
    let Some(eocd_rel) = memmem::rfind(slice, b"PK\x05\x06") else {
        return false;
    };
    if eocd_rel + 22 > slice.len() {
        return false;
    }
    let cd_size = u32::from_le_bytes([
        slice[eocd_rel + 12],
        slice[eocd_rel + 13],
        slice[eocd_rel + 14],
        slice[eocd_rel + 15],
    ]) as usize;
    let cd_off = u32::from_le_bytes([
        slice[eocd_rel + 16],
        slice[eocd_rel + 17],
        slice[eocd_rel + 18],
        slice[eocd_rel + 19],
    ]) as usize;
    if cd_size == 0 || cd_off.checked_add(cd_size) != Some(eocd_rel) {
        return false;
    }
    let Some(cd) = slice.get(cd_off..eocd_rel) else {
        return false;
    };
    let mut pos = 0usize;
    let mut count = 0usize;
    let mut has_office_dir = false;
    while pos < cd.len() {
        if count >= 256 || pos + 46 > cd.len() || &cd[pos..pos + 4] != b"PK\x01\x02" {
            return false;
        }
        let name_len = u16::from_le_bytes([cd[pos + 28], cd[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([cd[pos + 30], cd[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([cd[pos + 32], cd[pos + 33]]) as usize;
        let name_start = pos + 46;
        let Some(name_end) = name_start.checked_add(name_len) else {
            return false;
        };
        let Some(name_bytes) = cd.get(name_start..name_end) else {
            return false;
        };
        let Ok(name) = std::str::from_utf8(name_bytes) else {
            return false;
        };
        if name.contains("..") || name.contains('\\') {
            return false;
        }
        let lc = name.to_ascii_lowercase();
        let allowed = if lc == "[content_types].xml" || lc == "_rels/.rels" {
            true
        } else if lc == "tablestyles.xml" {
            has_office_dir = true;
            true
        } else if lc.starts_with("drs/") || lc.starts_with("theme/") {
            has_office_dir = true;
            lc.ends_with(".xml") || lc.ends_with(".rels")
        } else {
            false
        };
        if !allowed {
            return false;
        }
        let Some(next) = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
        else {
            return false;
        };
        pos = next;
        count += 1;
    }
    count > 0 && has_office_dir
}

/// Locate the end offset of a structurally valid ZIP archive starting at `start`.
/// Walks EOCDs (`PK\x05\x06`) forward so back-to-back concatenated ZIPs stop at the first archive.
fn find_valid_zip_end(data: &[u8], start: usize, max_len: usize) -> Option<usize> {
    let max_end = data.len().min(start.saturating_add(max_len));
    let slice = &data[start..max_end];
    for rel in memmem::find_iter(slice, b"PK\x05\x06") {
        if rel + 22 > slice.len() {
            continue;
        }
        let cd_size = u32::from_le_bytes([
            slice[rel + 12],
            slice[rel + 13],
            slice[rel + 14],
            slice[rel + 15],
        ]) as usize;
        let cd_off = u32::from_le_bytes([
            slice[rel + 16],
            slice[rel + 17],
            slice[rel + 18],
            slice[rel + 19],
        ]) as usize;
        let comment_len = u16::from_le_bytes([slice[rel + 20], slice[rel + 21]]) as usize;
        let Some(end_rel) = rel.checked_add(22).and_then(|v| v.checked_add(comment_len)) else {
            continue;
        };
        if end_rel > slice.len() {
            continue;
        }
        // Normal ZIP: cd_off is relative to `start`.
        let rel_ok = cd_off.checked_add(cd_size) == Some(rel)
            && (cd_size == 0 || slice.get(cd_off..cd_off + 4) == Some(b"PK\x01\x02"));
        // Polyglot ZIP: cd_off may be relative to file offset 0.
        let abs_ok = start > 0
            && cd_off.checked_add(cd_size) == start.checked_add(rel)
            && (cd_size == 0 || data.get(cd_off..cd_off + 4) == Some(b"PK\x01\x02"));
        if rel_ok || abs_ok {
            return Some(start + end_rel);
        }
    }
    None
}

fn find_carve_end(data: &[u8], off: usize, id: &str, max_len: usize) -> usize {
    let max_end = data.len().min(off.saturating_add(max_len));
    let slice = &data[off..max_end];
    match id {
        "png" => {
            if let Some(pos) = memmem::find(slice, b"IEND\xAE\x42\x60\x82") {
                return off + pos + 8;
            }
            max_end
        }
        "pdf" => {
            if let Some(pos) = memmem::find(slice, b"%%EOF") {
                return off + pos + 5;
            }
            max_end
        }
        "zip" => {
            if let Some(pos) = memmem::find(slice, b"PK\x05\x06")
                && pos + 22 <= slice.len()
            {
                let comment_len = u16::from_le_bytes([slice[pos + 20], slice[pos + 21]]) as usize;
                let end = off + pos + 22 + comment_len;
                return end.min(max_end);
            }
            max_end
        }
        "gif" => {
            if let Some(end) = find_gif_end(slice) {
                return off.saturating_add(end).min(max_end);
            }
            max_end
        }
        "xz" => {
            if let Some(pos) = memmem::find(&slice[12.min(slice.len())..], b"YZ") {
                return off + 12.min(slice.len()) + pos + 2;
            }
            max_end
        }
        "gzip" => {
            if let Some(end) = find_gzip_end(slice, max_len) {
                return off.saturating_add(end).min(max_end);
            }
            max_end
        }
        _ => max_end,
    }
}

/// Decode a single RFC 1952 GZIP member bounded by `max_out` bytes and return
/// the exact number of compressed input bytes consumed (including the 8-byte trailer).
fn find_gzip_end(slice: &[u8], max_out: usize) -> Option<usize> {
    use std::io::{Cursor, Read as _};
    let mut cursor = Cursor::new(slice);
    let mut decoder = flate2::bufread::GzDecoder::new(&mut cursor);
    let mut buf = [0u8; 8192];
    let mut total_out = 0usize;
    let out_cap = max_out.min(256 * 1024 * 1024);
    loop {
        match decoder.read(&mut buf) {
            Ok(0) => {
                let consumed = cursor.position() as usize;
                return (consumed >= 18 && consumed <= slice.len()).then_some(consumed);
            }
            Ok(n) => {
                total_out = total_out.saturating_add(n);
                if total_out >= out_cap {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
}

/// Walk GIF structural blocks from the header and return the byte offset right after trailer `0x3B`.
fn find_gif_end(slice: &[u8]) -> Option<usize> {
    if slice.len() < 14 || (!slice.starts_with(b"GIF87a") && !slice.starts_with(b"GIF89a")) {
        return None;
    }
    let packed = slice[10];
    let has_gct = (packed & 0x80) != 0;
    let gct_bytes = if has_gct {
        (1usize << (u32::from(packed & 0x07) + 1)).saturating_mul(3)
    } else {
        0
    };
    let mut off = 13usize.checked_add(gct_bytes)?;
    let mut blocks = 0usize;
    while off < slice.len() && blocks < 1024 {
        blocks += 1;
        match slice[off] {
            0x3B => return Some(off + 1),
            0x21 => {
                // Extension block: introducer (1) + label (1) + sub-blocks
                off = off.checked_add(2)?;
                loop {
                    let &sz = slice.get(off)?;
                    off = off.checked_add(1)?;
                    if sz == 0 {
                        break;
                    }
                    off = off.checked_add(usize::from(sz))?;
                }
            }
            0x2C => {
                // Image Descriptor: 10 bytes + optional LCT + LZW min code size (1) + sub-blocks
                if off.saturating_add(10) > slice.len() {
                    return None;
                }
                let img_packed = slice[off + 9];
                let has_lct = (img_packed & 0x80) != 0;
                let lct_bytes = if has_lct {
                    (1usize << (u32::from(img_packed & 0x07) + 1)).saturating_mul(3)
                } else {
                    0
                };
                off = off
                    .checked_add(10)?
                    .checked_add(lct_bytes)?
                    .checked_add(1)?;
                loop {
                    let &sz = slice.get(off)?;
                    off = off.checked_add(1)?;
                    if sz == 0 {
                        break;
                    }
                    off = off.checked_add(usize::from(sz))?;
                }
            }
            _ => return None,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use viewpoint_core::InvestigationMode;
    use viewpoint_core::{ArtifactId, Limits, identify::identify};

    #[test]
    fn carves_embedded_png_and_pdf() {
        let mut blob = vec![0xAA; 64];
        blob.extend_from_slice(b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF");
        blob.extend_from_slice(&[0xBB; 32]);

        let id = ArtifactId("A0001".to_string());
        let ident = identify(&blob, "blob.bin");
        let limits = Limits::for_mode(InvestigationMode::Default);
        let ctx = AnalyzerContext {
            id: &id,
            name: "blob.bin",
            data: &blob,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Default,
            limits: &limits,
        };
        let out = DiscoveryAnalyzer.analyze(&ctx);
        assert!(
            out.extracted
                .iter()
                .any(|e| e.data.starts_with(b"%PDF-1.4") && e.data.ends_with(b"%%EOF"))
        );
    }

    #[test]
    fn skips_png_inside_ico_and_validates_gzip_streams() {
        // Clean ICO header containing a PNG entry must NOT carve the PNG as an embedded threat.
        let mut ico = vec![0u8, 0, 1, 0, 1, 0, 16, 16, 0, 0, 1, 0, 32, 0];
        let png_stub: &[u8] =
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x10\x00\x00\x00\x10\x08\x06\x00\x00\x00";
        ico.extend_from_slice(&(png_stub.len() as u32).to_le_bytes());
        ico.extend_from_slice(&22u32.to_le_bytes());
        ico.extend_from_slice(png_stub);
        let id = ArtifactId("A0001".to_string());
        let ident = identify(&ico, "icon.ico");
        let limits = Limits::for_mode(InvestigationMode::Deep);
        let ctx_ico = AnalyzerContext {
            id: &id,
            name: "icon.ico",
            data: &ico,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Deep,
            limits: &limits,
        };
        let out_ico = DiscoveryAnalyzer.analyze(&ctx_ico);
        assert!(
            !out_ico.findings.iter().any(|f| f.title.contains("PNG")),
            "PNG inside ICO should not be flagged as embedded: {:?}",
            out_ico.findings
        );

        // Fake GZIP magic bytes inside font-like data must NOT be carved.
        let mut fake = vec![0x41u8; 32];
        fake.extend_from_slice(&[0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0, 0x03]);
        fake.extend_from_slice(&[0xFF; 32]);
        let ident_fake = identify(&fake, "font.otf");
        let ctx_fake = AnalyzerContext {
            id: &id,
            name: "font.otf",
            data: &fake,
            identification: &ident_fake,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Deep,
            limits: &limits,
        };
        let out_fake = DiscoveryAnalyzer.analyze(&ctx_fake);
        assert!(
            !out_fake.findings.iter().any(|f| f.title.contains("GZIP")),
            "invalid GZIP magic collision must not be carved: {:?}",
            out_fake.findings
        );

        // Real embedded GZIP stream MUST still be detected and carved.
        use std::io::Write as _;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(b"real embedded gzip payload for testing")
            .expect("write gzip");
        let gz_bytes = enc.finish().expect("finish gzip");
        let mut real_blob = vec![0x22u8; 24];
        real_blob.extend_from_slice(&gz_bytes);
        let ident_real = identify(&real_blob, "carrier.bin");
        let ctx_real = AnalyzerContext {
            id: &id,
            name: "carrier.bin",
            data: &real_blob,
            identification: &ident_real,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Deep,
            limits: &limits,
        };
        let out_real = DiscoveryAnalyzer.analyze(&ctx_real);
        assert!(
            out_real.findings.iter().any(|f| f.title.contains("GZIP")),
            "real embedded GZIP stream must still be detected"
        );
    }

    #[test]
    fn skips_office_internal_xml_zips_in_ole_but_carves_real_zip() {
        use std::io::Write as _;

        fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
            let mut cur = std::io::Cursor::new(Vec::new());
            {
                let mut w = zip::ZipWriter::new(&mut cur);
                let opts = zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Stored);
                for (name, bytes) in entries {
                    w.start_file(*name, opts).expect("start zip entry");
                    w.write_all(bytes).expect("write zip entry");
                }
                w.finish().expect("finish zip");
            }
            cur.into_inner()
        }

        let office_meta = build_zip(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("_rels/.rels", b"<Relationships/>"),
            ("drs/shapexml.xml", b"<p:sp/>"),
        ]);
        let table_styles = build_zip(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("_rels/.rels", b"<Relationships/>"),
            ("tableStyles.xml", b"<a:tblStyleLst/>"),
        ]);
        let real_zip = build_zip(&[("payload.txt", b"suspicious payload")]);

        let mut ole_benign = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
        ole_benign.resize(512, 0);
        ole_benign.extend_from_slice(&office_meta);
        ole_benign.extend_from_slice(&table_styles);

        let id = ArtifactId("A0001".to_string());
        let ident = identify(&ole_benign, "deck.ppt");
        let limits = Limits::for_mode(InvestigationMode::Default);
        let ctx_benign = AnalyzerContext {
            id: &id,
            name: "deck.ppt",
            data: &ole_benign,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Default,
            limits: &limits,
        };
        let out_benign = DiscoveryAnalyzer.analyze(&ctx_benign);
        assert!(
            !out_benign.findings.iter().any(|f| f.title.contains("ZIP")),
            "Office internal XML ZIPs must not be flagged: {:?}",
            out_benign.findings
        );

        let mut ole_real = ole_benign.clone();
        ole_real.extend_from_slice(&real_zip);
        let ctx_real = AnalyzerContext {
            id: &id,
            name: "deck.ppt",
            data: &ole_real,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Default,
            limits: &limits,
        };
        let out_real = DiscoveryAnalyzer.analyze(&ctx_real);
        assert!(
            out_real.findings.iter().any(|f| f.title.contains("ZIP")),
            "real embedded ZIP inside OLE must still be flagged"
        );
    }

    #[test]
    fn skips_png_preview_inside_psd() {
        let mut psd = b"8BPS\x00\x01\x00\x00\x00\x00\x00\x00\x00\x03".to_vec();
        psd.extend_from_slice(&[0u8; 32]);
        psd.extend_from_slice(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR");
        psd.extend_from_slice(&[0u8; 13]);
        psd.extend_from_slice(b"\x00\x00\x00\x00IEND\xaeB`\x82");

        let id = ArtifactId("A0001".to_string());
        let ident = identify(&psd, "image.psd");
        let limits = Limits::for_mode(InvestigationMode::Default);
        let ctx = AnalyzerContext {
            id: &id,
            name: "image.psd",
            data: &psd,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Default,
            limits: &limits,
        };
        let out = DiscoveryAnalyzer.analyze(&ctx);
        assert!(
            !out.findings.iter().any(|f| f.title.contains("PNG")),
            "PSD embedded PNG preview should not be flagged as suspicious: {:?}",
            out.findings
        );
    }
}
