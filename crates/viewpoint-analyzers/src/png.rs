use viewpoint_core::{
    Analyzer, AnalyzerContext, AnalyzerOutput, Confidence, EvidenceStatus, ExtractedArtifact,
    FindingDraft, InvestigationMode, MetadataEntry, Severity, StructureNode, TransformationStep,
    UnresolvedDraft,
};

use crate::decode::{
    DecompressResult, MAX_DECOMPRESS_BOMB_RATIO, bounded_zlib_checked, bounded_zlib_checked_ratio,
};

const MAX_PNG_IDAT_BOMB_RATIO: u64 = 1000;

const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
const MAX_CHUNKS: usize = 2048;
const MAX_TEXT_INFLATE: usize = 512 * 1024;
const MAX_IDAT_INFLATE: usize = 16 * 1024 * 1024;

/// PNG structure, metadata, CRC, trailing-data, and LSB/bit-plane analyzer.
pub struct PngAnalyzer;

impl Analyzer for PngAnalyzer {
    fn name(&self) -> &'static str {
        "png"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        ctx.data.starts_with(b"\x89PNG")
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        let mut out = AnalyzerOutput::default();
        let data = ctx.data;

        if !data.starts_with(PNG_SIG) {
            out.structure.push(StructureNode {
                name: "PNG Signature".to_string(),
                offset: 0,
                size: data.len().min(8) as u64,
                detail: "Corrupted PNG signature (expected 89 50 4E 47 0D 0A 1A 0A)".to_string(),
                status: Some("corrupted".to_string()),
                children: Vec::new(),
            });
            out.unresolved.push(UnresolvedDraft {
                reason: "Corrupted PNG signature (expected 89 50 4E 47 0D 0A 1A 0A; possible newline/transfer corruption)".to_string(),
                offset: Some(0),
                limit_hit: false,
            });
            return out;
        }

        out.structure.push(StructureNode {
            name: "PNG Signature".to_string(),
            offset: 0,
            size: 8,
            detail: "89 50 4E 47 0D 0A 1A 0A".to_string(),
            status: Some("valid".to_string()),
            children: Vec::new(),
        });

        let mut off = 8usize;
        let mut chunk_count = 0usize;
        let mut saw_ihdr = false;
        let mut saw_iend = false;
        let mut idat_bytes: Vec<u8> = Vec::new();
        let mut idat_truncated = false;
        let mut width = 0u32;
        let mut height = 0u32;
        let mut bit_depth = 0u8;
        let mut color_type = 0u8;
        let mut interlace = 0u8;

        while off + 12 <= data.len() {
            if chunk_count >= MAX_CHUNKS {
                out.unresolved.push(UnresolvedDraft {
                    reason: format!("PNG chunk count exceeded safety cap ({MAX_CHUNKS})"),
                    offset: Some(off as u64),
                    limit_hit: true,
                });
                break;
            }
            let len = u32::from_be_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
                as usize;
            let ctype = &data[off + 4..off + 8];
            let ctype_str = String::from_utf8_lossy(ctype).into_owned();
            let total = match len.checked_add(12) {
                Some(t) => t,
                None => {
                    out.findings.push(FindingDraft {
                        title: "PNG chunk length overflow".to_string(),
                        category: "structure".to_string(),
                        severity: Severity::Medium,
                        confidence: Confidence::Confirmed,
                        status: EvidenceStatus::Confirmed,
                        description: format!("Chunk '{ctype_str}' declares overflowing length."),
                        evidence: format!("length={len}"),
                        offset: Some(off as u64),
                        extraction_hint: None,
                    });
                    break;
                }
            };
            if off.saturating_add(total) > data.len() {
                out.unresolved.push(UnresolvedDraft {
                    reason: format!(
                        "Truncated PNG chunk '{ctype_str}' at offset {off} (declared {len} bytes, {} remaining)",
                        data.len().saturating_sub(off + 8)
                    ),
                    offset: Some(off as u64),
                    limit_hit: false,
                });
                break;
            }

            let payload = &data[off + 8..off + 8 + len];
            let stored_crc = u32::from_be_bytes([
                data[off + 8 + len],
                data[off + 8 + len + 1],
                data[off + 8 + len + 2],
                data[off + 8 + len + 3],
            ]);
            let mut hasher = crc32fast::Hasher::new();
            hasher.update(ctype);
            hasher.update(payload);
            let calc_crc = hasher.finalize();
            let crc_ok = calc_crc == stored_crc;

            let mut detail = format!("len={len}");
            if !crc_ok {
                detail.push_str(&format!(
                    ", CRC MISMATCH (stored {stored_crc:08x}, calc {calc_crc:08x})"
                ));
                out.findings.push(FindingDraft {
                    title: format!("PNG CRC mismatch in chunk {ctype_str}"),
                    category: "integrity".to_string(),
                    severity: Severity::Medium,
                    confidence: Confidence::Confirmed,
                    status: EvidenceStatus::Confirmed,
                    description: format!(
                        "Chunk '{ctype_str}' has stored CRC {stored_crc:08x} but computed CRC is {calc_crc:08x}."
                    ),
                    evidence: format!("chunk={ctype_str}, offset={off}, length={len}"),
                    offset: Some(off as u64),
                    extraction_hint: None,
                });
            }

            match ctype {
                b"IHDR" if payload.len() == 13 => {
                    saw_ihdr = true;
                    width = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                    height = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
                    bit_depth = payload[8];
                    color_type = payload[9];
                    interlace = payload[12];
                    let color_name = match color_type {
                        0 => "grayscale",
                        2 => "RGB",
                        3 => "indexed palette",
                        4 => "grayscale+alpha",
                        6 => "RGBA",
                        _ => "unknown",
                    };
                    detail = format!(
                        "{width}x{height}, {bit_depth}-bit {color_name}, interlace={interlace}"
                    );
                    out.metadata.push(MetadataEntry {
                        group: "image".to_string(),
                        key: "dimensions".to_string(),
                        value: format!("{width}x{height}"),
                        offset: Some(off as u64),
                    });
                    out.metadata.push(MetadataEntry {
                        group: "image".to_string(),
                        key: "color_type".to_string(),
                        value: format!("{color_name} ({color_type})"),
                        offset: Some(off as u64),
                    });
                    out.metadata.push(MetadataEntry {
                        group: "image".to_string(),
                        key: "bit_depth".to_string(),
                        value: bit_depth.to_string(),
                        offset: Some(off as u64),
                    });
                    out.metadata.push(MetadataEntry {
                        group: "image".to_string(),
                        key: "interlace".to_string(),
                        value: interlace.to_string(),
                        offset: Some(off as u64),
                    });
                    if width == 0 || height == 0 {
                        out.findings.push(FindingDraft {
                            title: "Invalid zero-dimension PNG IHDR".to_string(),
                            category: "anomaly".to_string(),
                            severity: Severity::High,
                            confidence: Confidence::Confirmed,
                            status: EvidenceStatus::Confirmed,
                            description: format!("IHDR reports {width}x{height}."),
                            evidence: "IHDR chunk".to_string(),
                            offset: Some(off as u64),
                            extraction_hint: None,
                        });
                    }
                }
                b"tEXt" => {
                    if let Some(nul) = payload.iter().position(|&b| b == 0) {
                        let k = String::from_utf8_lossy(&payload[..nul]).into_owned();
                        let v = String::from_utf8_lossy(&payload[nul + 1..]).into_owned();
                        detail = format!("key={k}");
                        out.metadata.push(MetadataEntry {
                            group: "png_text".to_string(),
                            key: k.clone(),
                            value: v.clone(),
                            offset: Some(off as u64),
                        });
                        if v.len() >= 8 {
                            let child_name = format!("{}.tEXt_{}", ctx.name, sanitize(&k));
                            out.findings.push(FindingDraft {
                                title: format!("PNG tEXt chunk '{k}'"),
                                category: "metadata".to_string(),
                                severity: Severity::Info,
                                confidence: Confidence::Confirmed,
                                status: EvidenceStatus::Extracted,
                                description: format!(
                                    "Extracted PNG tEXt value for key '{k}' ({} bytes).",
                                    v.len()
                                ),
                                evidence: v.chars().take(120).collect(),
                                offset: Some(off as u64),
                                extraction_hint: Some(child_name.clone()),
                            });
                            out.extracted.push(ExtractedArtifact {
                                name: child_name,
                                data: v.into_bytes(),
                                step: TransformationStep {
                                    method: "png_tEXt".to_string(),
                                    detail: format!("PNG tEXt chunk '{k}'"),
                                    offset: Some(off as u64),
                                    length: Some(len as u64),
                                },
                                is_decode_step: false,
                            });
                        }
                    }
                }
                b"zTXt" => {
                    if let Some(nul) = payload.iter().position(|&b| b == 0)
                        && nul + 2 <= payload.len()
                    {
                        let k = String::from_utf8_lossy(&payload[..nul]).into_owned();
                        let comp = &payload[nul + 2..];
                        match bounded_zlib_checked(comp, MAX_TEXT_INFLATE) {
                            DecompressResult::Ok(inflated) => {
                                let v = String::from_utf8_lossy(&inflated).into_owned();
                                out.metadata.push(MetadataEntry {
                                    group: "png_ztxt".to_string(),
                                    key: k.clone(),
                                    value: v.clone(),
                                    offset: Some(off as u64),
                                });
                                if k.eq_ignore_ascii_case("Raw profile type exif")
                                    && let Some(raw_exif) = parse_imagemagick_raw_profile(&inflated)
                                {
                                    let exif_slice = raw_exif
                                        .windows(6)
                                        .position(|w| w == b"Exif\0\0")
                                        .map(|p| &raw_exif[p + 6..])
                                        .unwrap_or(&raw_exif);
                                    crate::image_meta::parse_exif_tiff(
                                        exif_slice, off as u64, ctx.name, &mut out,
                                    );
                                }
                                let child_name = format!("{}.zTXt_{}", ctx.name, sanitize(&k));
                                out.extracted.push(ExtractedArtifact {
                                    name: child_name,
                                    data: inflated,
                                    step: TransformationStep {
                                        method: "png_zTXt".to_string(),
                                        detail: format!("PNG compressed zTXt chunk '{k}'"),
                                        offset: Some(off as u64),
                                        length: Some(len as u64),
                                    },
                                    is_decode_step: true,
                                });
                            }
                            DecompressResult::BombRatio {
                                expanded,
                                compressed,
                                ratio,
                            } => {
                                out.findings.push(FindingDraft {
                                    title: "Potential PNG zTXt decompression bomb".to_string(),
                                    category: "archive_security".to_string(),
                                    severity: Severity::High,
                                    confidence: Confidence::Confirmed,
                                    status: EvidenceStatus::Confirmed,
                                    description: format!(
                                        "PNG zTXt chunk '{k}' stopped after expanding {compressed} bytes to {expanded} bytes (ratio {ratio}x >= {MAX_DECOMPRESS_BOMB_RATIO}x)."
                                    ),
                                    evidence: format!("ratio={ratio}:1"),
                                    offset: Some(off as u64),
                                    extraction_hint: None,
                                });
                                out.unresolved.push(UnresolvedDraft {
                                    reason: format!(
                                        "PNG zTXt chunk '{k}' stopped at bomb ratio limit ({ratio}x)."
                                    ),
                                    offset: Some(off as u64),
                                    limit_hit: true,
                                });
                            }
                            DecompressResult::LimitHit => {
                                out.unresolved.push(UnresolvedDraft {
                                    reason: format!(
                                        "PNG zTXt chunk '{k}' exceeded decompression limit."
                                    ),
                                    offset: Some(off as u64),
                                    limit_hit: true,
                                });
                            }
                            DecompressResult::Invalid => {}
                        }
                    }
                }
                b"iTXt" => {
                    if let Some(nul) = payload.iter().position(|&b| b == 0) {
                        let k = String::from_utf8_lossy(&payload[..nul]).into_owned();
                        if nul + 3 <= payload.len() {
                            let compressed = payload[nul + 1] == 1;
                            let rest = &payload[nul + 3..];
                            // Skip language tag + translated keyword (2 NULs)
                            if let Some(n1) = rest.iter().position(|&b| b == 0)
                                && let Some(n2) = rest[n1 + 1..].iter().position(|&b| b == 0)
                            {
                                let text_bytes = &rest[n1 + 1 + n2 + 1..];
                                let decoded_bytes = if compressed {
                                    match bounded_zlib_checked(text_bytes, MAX_TEXT_INFLATE) {
                                        DecompressResult::Ok(b) => Some(b),
                                        DecompressResult::BombRatio {
                                            expanded,
                                            compressed: comp_len,
                                            ratio,
                                        } => {
                                            out.findings.push(FindingDraft {
                                                title: "Potential PNG iTXt decompression bomb"
                                                    .to_string(),
                                                category: "archive_security".to_string(),
                                                severity: Severity::High,
                                                confidence: Confidence::Confirmed,
                                                status: EvidenceStatus::Confirmed,
                                                description: format!(
                                                    "PNG iTXt chunk '{k}' stopped after expanding {comp_len} bytes to {expanded} bytes (ratio {ratio}x >= {MAX_DECOMPRESS_BOMB_RATIO}x)."
                                                ),
                                                evidence: format!("ratio={ratio}:1"),
                                                offset: Some(off as u64),
                                                extraction_hint: None,
                                            });
                                            out.unresolved.push(UnresolvedDraft {
                                                reason: format!(
                                                    "PNG iTXt chunk '{k}' stopped at bomb ratio limit ({ratio}x)."
                                                ),
                                                offset: Some(off as u64),
                                                limit_hit: true,
                                            });
                                            None
                                        }
                                        DecompressResult::LimitHit => {
                                            out.unresolved.push(UnresolvedDraft {
                                                reason: format!(
                                                    "PNG iTXt chunk '{k}' exceeded decompression limit."
                                                ),
                                                offset: Some(off as u64),
                                                limit_hit: true,
                                            });
                                            None
                                        }
                                        DecompressResult::Invalid => None,
                                    }
                                } else {
                                    Some(text_bytes.to_vec())
                                };
                                if let Some(b) = decoded_bytes {
                                    let v = String::from_utf8_lossy(&b).into_owned();
                                    out.metadata.push(MetadataEntry {
                                        group: "png_itxt".to_string(),
                                        key: k.clone(),
                                        value: v.clone(),
                                        offset: Some(off as u64),
                                    });
                                    if k == "XML:com.adobe.xmp" {
                                        crate::image_meta::parse_xmp_metadata(
                                            &b, off as u64, &mut out,
                                        );
                                    }
                                    if b.len() >= 8 {
                                        out.extracted.push(ExtractedArtifact {
                                            name: format!("{}.iTXt_{}", ctx.name, sanitize(&k)),
                                            data: b,
                                            step: TransformationStep {
                                                method: "png_iTXt".to_string(),
                                                detail: format!("PNG iTXt chunk '{k}'"),
                                                offset: Some(off as u64),
                                                length: Some(len as u64),
                                            },
                                            is_decode_step: compressed,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                b"pHYs" if payload.len() == 9 => {
                    let x = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                    let y = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
                    let unit = if payload[8] == 1 { "px/m" } else { "ratio" };
                    out.metadata.push(MetadataEntry {
                        group: "image".to_string(),
                        key: "resolution".to_string(),
                        value: format!("{x}x{y} {unit}"),
                        offset: Some(off as u64),
                    });
                }
                b"tIME" if payload.len() == 7 => {
                    let yr = u16::from_be_bytes([payload[0], payload[1]]);
                    out.metadata.push(MetadataEntry {
                        group: "image".to_string(),
                        key: "timestamp".to_string(),
                        value: format!(
                            "{yr:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
                            payload[2], payload[3], payload[4], payload[5], payload[6]
                        ),
                        offset: Some(off as u64),
                    });
                }
                b"sRGB" if payload.len() == 1 => {
                    let intent = match payload[0] {
                        0 => "Perceptual",
                        1 => "Relative colorimetric",
                        2 => "Saturation",
                        3 => "Absolute colorimetric",
                        _ => "Other",
                    };
                    out.metadata.push(MetadataEntry {
                        group: "image".to_string(),
                        key: "srgb_intent".to_string(),
                        value: format!("{intent} ({})", payload[0]),
                        offset: Some(off as u64),
                    });
                }
                b"gAMA" if payload.len() == 4 => {
                    let raw = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                    out.metadata.push(MetadataEntry {
                        group: "image".to_string(),
                        key: "gamma".to_string(),
                        value: format!("{:.4}", f64::from(raw) / 100_000.0),
                        offset: Some(off as u64),
                    });
                }
                b"iCCP" => {
                    out.metadata.push(MetadataEntry {
                        group: "image".to_string(),
                        key: "icc_profile".to_string(),
                        value: format!("present ({len} bytes)"),
                        offset: Some(off as u64),
                    });
                }
                b"eXIf" => {
                    out.metadata.push(MetadataEntry {
                        group: "image".to_string(),
                        key: "exif_chunk".to_string(),
                        value: format!("present ({len} bytes)"),
                        offset: Some(off as u64),
                    });
                    if !payload.is_empty() {
                        crate::image_meta::parse_exif_tiff(
                            payload,
                            off as u64 + 8,
                            ctx.name,
                            &mut out,
                        );
                        out.extracted.push(ExtractedArtifact {
                            name: format!("{}.exif", ctx.name),
                            data: payload.to_vec(),
                            step: TransformationStep {
                                method: "png_eXIf".to_string(),
                                detail: "PNG eXIf metadata chunk".to_string(),
                                offset: Some(off as u64),
                                length: Some(len as u64),
                            },
                            is_decode_step: false,
                        });
                    }
                }
                b"IDAT" => {
                    if idat_bytes.len().saturating_add(payload.len()) <= 4 * 1024 * 1024 {
                        idat_bytes.extend_from_slice(payload);
                    } else {
                        idat_truncated = true;
                    }
                }
                b"IEND" => {
                    saw_iend = true;
                }
                _ => {}
            }

            out.structure.push(StructureNode {
                name: ctype_str,
                offset: off as u64,
                size: total as u64,
                detail,
                status: Some(if crc_ok { "valid" } else { "crc_mismatch" }.to_string()),
                children: Vec::new(),
            });

            off += total;
            chunk_count += 1;

            if saw_iend {
                break;
            }
        }

        if !saw_ihdr {
            out.findings.push(FindingDraft {
                title: "PNG missing IHDR header chunk".to_string(),
                category: "integrity".to_string(),
                severity: Severity::Medium,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: "PNG signature present, but no valid IHDR chunk was parsed."
                    .to_string(),
                evidence: "chunk walk".to_string(),
                offset: Some(8),
                extraction_hint: None,
            });
            out.unresolved.push(UnresolvedDraft {
                reason: "PNG missing valid IHDR header chunk".to_string(),
                offset: Some(8),
                limit_hit: false,
            });
        } else if !saw_iend {
            out.unresolved.push(UnresolvedDraft {
                reason: "PNG stream truncated or missing IEND trailer chunk".to_string(),
                offset: Some(off as u64),
                limit_hit: false,
            });
        }

        // Trailing data after IEND
        if saw_iend && off < data.len() {
            let trail_len = data.len() - off;
            let trail = &data[off..];
            let child_name = format!("{}.trailing_at_{off}", ctx.name);
            out.findings.push(FindingDraft {
                title: "Trailing data appended after PNG IEND".to_string(),
                category: "steganography".to_string(),
                severity: Severity::High,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Extracted,
                description: format!(
                    "Found {trail_len} bytes appended after PNG IEND marker at offset {off}."
                ),
                evidence: format!(
                    "First bytes: {}",
                    viewpoint_core::hash::to_hex(&trail[..trail.len().min(16)])
                ),
                offset: Some(off as u64),
                extraction_hint: Some(child_name.clone()),
            });
            out.structure.push(StructureNode {
                name: "Trailing Data".to_string(),
                offset: off as u64,
                size: trail_len as u64,
                detail: "Appended data past PNG IEND".to_string(),
                status: Some("suspicious".to_string()),
                children: Vec::new(),
            });
            out.extracted.push(ExtractedArtifact {
                name: child_name,
                data: trail.to_vec(),
                step: TransformationStep {
                    method: "png_trailing_data".to_string(),
                    detail: format!("Bytes after PNG IEND at offset {off}"),
                    offset: Some(off as u64),
                    length: Some(trail_len as u64),
                },
                is_decode_step: false,
            });
        }

        // Basic LSB / bit-plane inspection for non-interlaced 8-bit RGB/RGBA images
        if saw_ihdr
            && !idat_truncated
            && !idat_bytes.is_empty()
            && bit_depth == 8
            && interlace == 0
            && (color_type == 2 || color_type == 6)
            && width <= 4096
            && height <= 4096
        {
            inspect_lsb(ctx, width, height, color_type, &idat_bytes, &mut out);
        }

        out
    }
}

fn inspect_lsb(
    ctx: &AnalyzerContext<'_>,
    width: u32,
    height: u32,
    color_type: u8,
    idat: &[u8],
    out: &mut AnalyzerOutput,
) {
    let bpp = if color_type == 6 { 4usize } else { 3usize };
    let stride = match (width as usize).checked_mul(bpp) {
        Some(s) => s,
        None => return,
    };
    let expected = match (stride + 1).checked_mul(height as usize) {
        Some(e) if e <= MAX_IDAT_INFLATE => e,
        _ => return,
    };
    let raw = match bounded_zlib_checked_ratio(idat, MAX_IDAT_INFLATE, MAX_PNG_IDAT_BOMB_RATIO) {
        DecompressResult::Ok(r) => r,
        DecompressResult::BombRatio {
            expanded,
            compressed,
            ratio,
        } => {
            out.findings.push(FindingDraft {
                title: "Potential PNG IDAT decompression bomb".to_string(),
                category: "archive_security".to_string(),
                severity: Severity::High,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: format!(
                    "PNG IDAT stopped after expanding {compressed} bytes to {expanded} bytes (ratio {ratio}x >= {MAX_PNG_IDAT_BOMB_RATIO}x)."
                ),
                evidence: format!("ratio={ratio}:1"),
                offset: None,
                extraction_hint: None,
            });
            out.unresolved.push(UnresolvedDraft {
                reason: format!("PNG IDAT stopped at bomb ratio limit ({ratio}x)."),
                offset: None,
                limit_hit: true,
            });
            return;
        }
        DecompressResult::LimitHit => {
            out.unresolved.push(UnresolvedDraft {
                reason: "PNG IDAT exceeded decompression limit.".to_string(),
                offset: None,
                limit_hit: true,
            });
            return;
        }
        DecompressResult::Invalid => return,
    };
    if raw.len() != expected {
        out.findings.push(FindingDraft {
            title: "PNG IDAT size inconsistency".to_string(),
            category: "anomaly".to_string(),
            severity: Severity::Low,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Confirmed,
            description: format!(
                "Decompressed IDAT is {} bytes, expected {expected} bytes for {width}x{height}.",
                raw.len()
            ),
            evidence: format!("raw={}, expected={expected}", raw.len()),
            offset: None,
            extraction_hint: None,
        });
        return;
    }

    let Some(pixels) = unfilter_png(&raw, stride, height as usize, bpp) else {
        return;
    };

    let planes: &[u8] = if ctx.mode == InvestigationMode::Deep {
        &[0, 1, 2, 3]
    } else {
        &[0]
    };

    // Build channel-extraction layouts (zsteg-compatible: RGB skipping alpha, RGBA, and single channels in deep mode).
    let mut layouts: Vec<(&str, Vec<u8>)> = Vec::new();
    let max_samples = 8192 * 8;
    if bpp == 4 {
        // RGB interleaved (skipping alpha — very common in RGBA PNG stego like picoCTF What Lies Within).
        let mut rgb = Vec::with_capacity(max_samples.min(pixels.len()));
        for px in pixels.chunks_exact(4) {
            rgb.push(px[0]);
            rgb.push(px[1]);
            rgb.push(px[2]);
            if rgb.len() >= max_samples {
                break;
            }
        }
        layouts.push(("rgb", rgb));
    }
    layouts.push(("all", pixels.iter().copied().take(max_samples).collect()));
    if ctx.mode == InvestigationMode::Deep {
        for (ch_idx, ch_name) in [(0usize, "r"), (1usize, "g"), (2usize, "b")] {
            let mut ch = Vec::with_capacity(max_samples.min(pixels.len() / bpp));
            for px in pixels.chunks_exact(bpp) {
                ch.push(px[ch_idx]);
                if ch.len() >= max_samples {
                    break;
                }
            }
            layouts.push((ch_name, ch));
        }
    }

    'outer: for &plane in planes {
        for (layout_name, samples) in &layouts {
            for msb_first in [true, false] {
                let mut lsb_bytes = Vec::with_capacity((samples.len() / 8).min(8192));
                let mut acc = 0u8;
                let mut bits = 0u8;
                for &p in samples {
                    let bit = (p >> plane) & 1;
                    if msb_first {
                        acc = (acc << 1) | bit;
                    } else {
                        acc |= bit << bits;
                    }
                    bits += 1;
                    if bits == 8 {
                        lsb_bytes.push(acc);
                        acc = 0;
                        bits = 0;
                    }
                }
                let extracted_slice: Option<&[u8]> =
                    if let Some(nul) = lsb_bytes.iter().position(|&b| b == 0) {
                        let cand = &lsb_bytes[..nul];
                        if cand.len() >= 6 && cand.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
                            let mut seen = [false; 96];
                            let mut distinct = 0usize;
                            for &b in cand {
                                let i = (b - 0x20) as usize;
                                if !seen[i] {
                                    seen[i] = true;
                                    distinct += 1;
                                }
                            }
                            if distinct >= 4 { Some(cand) } else { None }
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                let candidate = extracted_slice.or_else(|| {
                    // Also check for non-NUL-terminated flag prefixes or valid Base64 payloads right at offset 0.
                    let printable_prefix = lsb_bytes
                        .iter()
                        .take_while(|&&b| (0x20..=0x7e).contains(&b))
                        .count();
                    if printable_prefix >= 10 {
                        let s = String::from_utf8_lossy(&lsb_bytes[..printable_prefix]);
                        if !viewpoint_core::strings::find_flags(&s).is_empty() {
                            return Some(&lsb_bytes[..printable_prefix]);
                        }
                        // Check for repeating/unterminated Base64 block decoding to clean ASCII.
                        let b64_len = lsb_bytes[..printable_prefix]
                            .iter()
                            .take_while(|&&b| {
                                b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')
                            })
                            .count();
                        if b64_len >= 16 {
                            let end = lsb_bytes[..b64_len]
                                .iter()
                                .position(|&b| b == b'=')
                                .map(|p| {
                                    if p + 1 < b64_len && lsb_bytes[p + 1] == b'=' {
                                        p + 2
                                    } else {
                                        p + 1
                                    }
                                })
                                .unwrap_or((b64_len / 4) * 4);
                            if end >= 16
                                && let Ok(dec) = base64::Engine::decode(
                                    &base64::engine::general_purpose::STANDARD,
                                    &lsb_bytes[..end],
                                )
                                && dec.len() >= 8
                                && dec.iter().all(|&b| {
                                    (0x20..=0x7e).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t')
                                })
                            {
                                return Some(&lsb_bytes[..end]);
                            }
                        }
                    }
                    None
                });
                if let Some(cand) = candidate {
                    let order = if msb_first { "msb" } else { "lsb" };
                    let text = String::from_utf8_lossy(cand).into_owned();
                    let child_name = format!("{}.lsb_{layout_name}_p{plane}_{order}", ctx.name);
                    out.findings.push(FindingDraft {
                        title: format!(
                            "Hidden ASCII payload in PNG {layout_name} bit plane {plane} ({order})"
                        ),
                        category: "steganography".to_string(),
                        severity: Severity::High,
                        confidence: Confidence::High,
                        status: EvidenceStatus::Extracted,
                        description: format!(
                            "Extracted ASCII string ({} bytes) from {layout_name} bit plane {plane} ({order}-first).",
                            cand.len()
                        ),
                        evidence: text.chars().take(120).collect(),
                        offset: None,
                        extraction_hint: Some(child_name.clone()),
                    });
                    out.extracted.push(ExtractedArtifact {
                        name: child_name,
                        data: cand.to_vec(),
                        step: TransformationStep {
                            method: format!("png_lsb_{layout_name}_p{plane}_{order}"),
                            detail: format!(
                                "PNG {layout_name} channel bit plane {plane} ({order}-first) LSB extraction"
                            ),
                            offset: None,
                            length: Some(cand.len() as u64),
                        },
                        is_decode_step: false,
                    });
                    break 'outer;
                }
            }
        }
    }
}

/// Parses ImageMagick's ASCII-hex `Raw profile type ...` format stored in PNG text chunks.
fn parse_imagemagick_raw_profile(raw: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(raw).ok()?;
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let _kind = lines.next()?;
    let _declared_len = lines.next()?.parse::<usize>().ok()?;
    let hex: String = lines
        .flat_map(|l| l.chars())
        .filter(|c| c.is_ascii_hexdigit())
        .take(512 * 1024)
        .collect();
    if hex.len() < 8 || hex.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let b = hex.as_bytes();
    let mut i = 0usize;
    while i + 1 < b.len() {
        let hi = (b[i] as char).to_digit(16)?;
        let lo = (b[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Some(out)
}

fn unfilter_png(raw: &[u8], stride: usize, height: usize, bpp: usize) -> Option<Vec<u8>> {
    let mut out = vec![0u8; stride.checked_mul(height)?];
    for row in 0..height {
        let ftype = raw[row * (stride + 1)];
        let src = &raw[row * (stride + 1) + 1..(row + 1) * (stride + 1)];
        let dst_start = row * stride;
        for col in 0..stride {
            let x = src[col];
            let a = if col >= bpp {
                out[dst_start + col - bpp]
            } else {
                0
            };
            let b = if row > 0 {
                out[dst_start - stride + col]
            } else {
                0
            };
            let c = if row > 0 && col >= bpp {
                out[dst_start - stride + col - bpp]
            } else {
                0
            };
            out[dst_start + col] = match ftype {
                0 => x,
                1 => x.wrapping_add(a),
                2 => x.wrapping_add(b),
                3 => x.wrapping_add((((a as u16) + (b as u16)) / 2) as u8),
                4 => x.wrapping_add(paeth(a, b, c)),
                _ => return None,
            };
        }
    }
    Some(out)
}

fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let p = (a as i32) + (b as i32) - (c as i32);
    let pa = (p - a as i32).abs();
    let pb = (p - b as i32).abs();
    let pc = (p - c as i32).abs();
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .take(32)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::ZlibEncoder};
    use std::io::Write;
    use viewpoint_core::{ArtifactId, Limits, identify::identify};

    fn make_chunk(ctype: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(ctype);
        out.extend_from_slice(payload);
        let mut h = crc32fast::Hasher::new();
        h.update(ctype);
        h.update(payload);
        out.extend_from_slice(&h.finalize().to_be_bytes());
        out
    }

    pub fn build_test_png(text: Option<(&str, &str)>, trailing: &[u8]) -> Vec<u8> {
        let mut png = PNG_SIG.to_vec();
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
        png.extend_from_slice(&make_chunk(b"IHDR", &ihdr));
        if let Some((k, v)) = text {
            let mut p = k.as_bytes().to_vec();
            p.push(0);
            p.extend_from_slice(v.as_bytes());
            png.extend_from_slice(&make_chunk(b"tEXt", &p));
        }
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&[0, 255, 0, 0]).expect("zlib");
        let idat = enc.finish().expect("finish");
        png.extend_from_slice(&make_chunk(b"IDAT", &idat));
        png.extend_from_slice(&make_chunk(b"IEND", &[]));
        png.extend_from_slice(trailing);
        png
    }

    #[test]
    fn parses_png_text_and_trailing_data() {
        let png = build_test_png(
            Some(("Comment", "secret_comment_value")),
            b"APPENDED_PAYLOAD",
        );
        let id = ArtifactId("A0001".to_string());
        let ident = identify(&png, "sample.png");
        let limits = Limits::for_mode(InvestigationMode::Default);
        let ctx = AnalyzerContext {
            id: &id,
            name: "sample.png",
            data: &png,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Default,
            limits: &limits,
        };
        let out = PngAnalyzer.analyze(&ctx);
        assert!(out.metadata.iter().any(|m| m.value == "1x1"));
        assert!(out.extracted.iter().any(|e| e.data == b"APPENDED_PAYLOAD"));
        assert!(
            out.extracted
                .iter()
                .any(|e| e.data == b"secret_comment_value")
        );
    }

    #[test]
    fn handles_truncated_png_without_panic() {
        let png = build_test_png(None, b"");
        let truncated = &png[..20];
        let id = ArtifactId("A0001".to_string());
        let ident = identify(truncated, "trunc.png");
        let limits = Limits::for_mode(InvestigationMode::Default);
        let ctx = AnalyzerContext {
            id: &id,
            name: "trunc.png",
            data: truncated,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Default,
            limits: &limits,
        };
        let out = PngAnalyzer.analyze(&ctx);
        assert!(!out.unresolved.is_empty());
    }

    #[test]
    fn parses_png_ztxt_phys_time_and_detects_bad_crc() {
        let mut png = vec![0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n'];
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
        png.extend_from_slice(&make_chunk(b"IHDR", &ihdr));

        // zTXt
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"compressed_secret").expect("z write");
        let zdata = enc.finish().expect("z finish");
        let mut ztxt = b"Author\0\0".to_vec();
        ztxt.extend_from_slice(&zdata);
        png.extend_from_slice(&make_chunk(b"zTXt", &ztxt));

        // pHYs (2835 px/m, meter unit = 1)
        let mut phys = Vec::new();
        phys.extend_from_slice(&2835u32.to_be_bytes());
        phys.extend_from_slice(&2835u32.to_be_bytes());
        phys.push(1);
        png.extend_from_slice(&make_chunk(b"pHYs", &phys));

        // tIME (2026-12-24 10:20:30)
        let mut time_d = Vec::new();
        time_d.extend_from_slice(&2026u16.to_be_bytes());
        time_d.extend_from_slice(&[12, 24, 10, 20, 30]);
        png.extend_from_slice(&make_chunk(b"tIME", &time_d));

        // Corrupt CRC on a tEXt chunk
        let mut bad_chunk = make_chunk(b"tEXt", b"Key\0Val");
        if let Some(last) = bad_chunk.last_mut() {
            *last ^= 0xFF;
        }
        png.extend_from_slice(&bad_chunk);
        png.extend_from_slice(&make_chunk(b"IEND", &[]));

        let id = ArtifactId("A0001".to_string());
        let ident = identify(&png, "meta.png");
        let limits = Limits::for_mode(InvestigationMode::Default);
        let ctx = AnalyzerContext {
            id: &id,
            name: "meta.png",
            data: &png,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Default,
            limits: &limits,
        };
        let out = PngAnalyzer.analyze(&ctx);
        assert!(out.extracted.iter().any(|e| e.data == b"compressed_secret"));
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "resolution" && m.value.contains("2835x2835"))
        );
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "timestamp" && m.value.contains("2026-12-24"))
        );
        assert!(
            out.findings
                .iter()
                .any(|f| f.title.to_ascii_lowercase().contains("crc"))
        );
    }

    #[test]
    fn parses_imagemagick_raw_profile_hex() {
        let profile = b"\nexif\n    8\n45786966000049492a00\n";
        let raw = parse_imagemagick_raw_profile(profile).expect("raw profile");
        assert!(raw.starts_with(b"Exif\0\0II*\0"));
    }

    #[test]
    fn corrupted_png_signature_emits_unresolved() {
        let bad_sig = b"\x89PNG\r\r\x1a\r\x00\x00\x00\rIHDR";
        let id = ArtifactId("A0001".to_string());
        let ident = identify(bad_sig, "xcrn.png");
        let limits = Limits::for_mode(InvestigationMode::Default);
        let ctx = AnalyzerContext {
            id: &id,
            name: "xcrn.png",
            data: bad_sig,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Default,
            limits: &limits,
        };
        assert!(PngAnalyzer.applies_to(&ctx));
        let out = PngAnalyzer.analyze(&ctx);
        assert!(
            out.unresolved.iter().any(|u| u
                .reason
                .to_ascii_lowercase()
                .contains("corrupted png signature")),
            "expected corrupted PNG signature unresolved, got: {:?}",
            out.unresolved
        );
    }
}
