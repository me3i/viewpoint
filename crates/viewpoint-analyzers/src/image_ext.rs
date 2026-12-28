//! Extended image analyzers (GIF, BMP, TIFF, WebP) and common steganography extraction.
//!
//! Supported extraction methods (detection is never counted as extraction):
//! - GIF: Comment Extension (0xFE) text, trailing data after trailer `0x3B`.
//! - BMP: trailing data past declared `bfSize`, uncompressed 24/32-bit LSB bit plane 0
//!   (interleaved BGR/BGRA; plus per-channel B/G/R in `--deep`).
//! - TIFF: `ImageDescription` (270) / `Artist` (315) / `XMP` (700) metadata, and
//!   uncompressed (`Compression=1`) strip-0 LSB bit plane 0.
//! - WebP: `XMP ` / `EXIF` chunks, trailing data past declared RIFF size (`8 + riff_size`).

use viewpoint_core::{
    Analyzer, AnalyzerContext, AnalyzerOutput, Confidence, EvidenceStatus, ExtractedArtifact,
    FindingDraft, InvestigationMode, MetadataEntry, Severity, StructureNode, TransformationStep,
    UnresolvedDraft,
};

const MAX_CHUNKS: usize = 256;
const MAX_LSB_SCAN_BYTES: usize = 512 * 1024;
const MAX_LSB_PAYLOAD_BYTES: usize = 4096;
const MAX_TRAILING_DEFAULT: usize = 8 * 1024 * 1024;
const MAX_TRAILING_DEEP: usize = 32 * 1024 * 1024;

fn max_trailing_extract(mode: InvestigationMode) -> (usize, &'static str) {
    match mode {
        InvestigationMode::Default => (
            MAX_TRAILING_DEFAULT,
            " (rerun with --deep to raise to 32 MiB)",
        ),
        InvestigationMode::Deep => (MAX_TRAILING_DEEP, ""),
    }
}

/// Analyzer for GIF, BMP, TIFF, and WebP images plus common steganography extraction.
pub struct ExtendedImageAnalyzer;

impl Analyzer for ExtendedImageAnalyzer {
    fn name(&self) -> &'static str {
        "image_ext"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        let id = ctx.identification.primary.id.as_str();
        matches!(id, "gif" | "bmp" | "tiff" | "webp" | "ico" | "psd")
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        let mut out = AnalyzerOutput::default();
        match ctx.identification.primary.id.as_str() {
            "gif" => analyze_gif(ctx.data, ctx.name, ctx.mode, &mut out),
            "bmp" => analyze_bmp(ctx.data, ctx.name, ctx.mode, &mut out),
            "tiff" => analyze_tiff(ctx.data, ctx.name, &mut out),
            "webp" => analyze_webp(ctx.data, ctx.name, ctx.mode, &mut out),
            "ico" => analyze_ico(ctx.data, &mut out),
            "psd" => analyze_psd(ctx.data, &mut out),
            _ => {}
        }
        out
    }
}

fn analyze_ico(data: &[u8], out: &mut AnalyzerOutput) {
    if data.len() < 6 || !data.starts_with(&[0x00, 0x00, 0x01, 0x00]) {
        return;
    }
    let count = u16::from_le_bytes([data[4], data[5]]) as usize;
    out.metadata.push(MetadataEntry {
        group: "ico".to_string(),
        key: "icon_count".to_string(),
        value: count.to_string(),
        offset: Some(4),
    });
    for i in 0..count.min(32) {
        let e = 6 + i * 16;
        if e + 16 > data.len() {
            break;
        }
        let w = if data[e] == 0 {
            256u32
        } else {
            u32::from(data[e])
        };
        let h = if data[e + 1] == 0 {
            256u32
        } else {
            u32::from(data[e + 1])
        };
        let bpp = u16::from_le_bytes([data[e + 6], data[e + 7]]);
        let size = u32::from_le_bytes([data[e + 8], data[e + 9], data[e + 10], data[e + 11]]);
        let off = u32::from_le_bytes([data[e + 12], data[e + 13], data[e + 14], data[e + 15]]);
        let is_png = data
            .get(off as usize..(off as usize).saturating_add(8))
            .is_some_and(|s| s.starts_with(b"\x89PNG\r\n\x1a\n"));
        out.structure.push(StructureNode {
            name: format!("icon_{i}"),
            offset: u64::from(off),
            size: u64::from(size),
            detail: format!("{w}x{h} {bpp}bpp{}", if is_png { " (PNG)" } else { "" }),
            status: Some("valid".to_string()),
            children: Vec::new(),
        });
    }
}

fn analyze_psd(data: &[u8], out: &mut AnalyzerOutput) {
    if data.len() < 26 || !data.starts_with(b"8BPS") {
        return;
    }
    let version = u16::from_be_bytes([data[4], data[5]]);
    let channels = u16::from_be_bytes([data[12], data[13]]);
    let height = u32::from_be_bytes([data[14], data[15], data[16], data[17]]);
    let width = u32::from_be_bytes([data[18], data[19], data[20], data[21]]);
    let depth = u16::from_be_bytes([data[22], data[23]]);
    let color_mode = u16::from_be_bytes([data[24], data[25]]);
    let mode_name = match color_mode {
        0 => "Bitmap",
        1 => "Grayscale",
        2 => "Indexed",
        3 => "RGB",
        4 => "CMYK",
        7 => "Multichannel",
        8 => "Duotone",
        9 => "Lab",
        _ => "unknown",
    };
    out.metadata.push(MetadataEntry {
        group: "psd".to_string(),
        key: "version".to_string(),
        value: if version == 2 { "PSB (v2)" } else { "PSD (v1)" }.to_string(),
        offset: Some(4),
    });
    out.metadata.push(MetadataEntry {
        group: "psd".to_string(),
        key: "dimensions".to_string(),
        value: format!("{width}x{height}"),
        offset: Some(14),
    });
    out.metadata.push(MetadataEntry {
        group: "psd".to_string(),
        key: "format".to_string(),
        value: format!("{channels}ch, {depth}-bit, {mode_name}"),
        offset: Some(12),
    });
    out.structure.push(StructureNode {
        name: "psd_header".to_string(),
        offset: 0,
        size: 26,
        detail: format!("{width}x{height} {mode_name}"),
        status: Some("valid".to_string()),
        children: Vec::new(),
    });
}

fn analyze_gif(data: &[u8], root_name: &str, mode: InvestigationMode, out: &mut AnalyzerOutput) {
    if data.len() < 13 || (!data.starts_with(b"GIF87a") && !data.starts_with(b"GIF89a")) {
        return;
    }
    let ver = String::from_utf8_lossy(&data[..6]).into_owned();
    let width = u16::from_le_bytes([data[6], data[7]]);
    let height = u16::from_le_bytes([data[8], data[9]]);
    let packed = data[10];
    let has_gct = (packed & 0x80) != 0;
    let gct_bits = (packed & 0x07) as u32;
    let gct_entries = if has_gct { 1usize << (gct_bits + 1) } else { 0 };
    let gct_bytes = gct_entries.saturating_mul(3);

    out.metadata.push(MetadataEntry {
        group: "image".to_string(),
        key: "gif_version".to_string(),
        value: ver,
        offset: Some(0),
    });
    out.metadata.push(MetadataEntry {
        group: "image".to_string(),
        key: "dimensions".to_string(),
        value: format!("{width}x{height}"),
        offset: Some(6),
    });
    if has_gct {
        out.metadata.push(MetadataEntry {
            group: "image".to_string(),
            key: "global_color_table".to_string(),
            value: format!("{gct_entries} entries ({gct_bytes} bytes)"),
            offset: Some(13),
        });
    }

    let mut off = 13usize.saturating_add(gct_bytes);
    let mut frames = 0usize;
    let mut comments = 0usize;
    let mut blocks = 0usize;
    let mut saw_trailer = false;

    while off < data.len() && blocks < MAX_CHUNKS {
        blocks += 1;
        match data[off] {
            0x3B => {
                out.structure.push(StructureNode {
                    name: "TRAILER".to_string(),
                    offset: off as u64,
                    size: 1,
                    detail: "GIF trailer (0x3B)".to_string(),
                    status: Some("valid".to_string()),
                    children: Vec::new(),
                });
                off += 1;
                saw_trailer = true;
                break;
            }
            0x21 => {
                // Extension block
                if off + 2 > data.len() {
                    break;
                }
                let ext_start = off;
                let label = data[off + 1];
                off += 2;
                let mut payload = Vec::new();
                while off < data.len() {
                    let sub_len = data[off] as usize;
                    off += 1;
                    if sub_len == 0 {
                        break;
                    }
                    let end = off.saturating_add(sub_len).min(data.len());
                    if payload.len() < 64 * 1024 {
                        let remain = 64 * 1024 - payload.len();
                        let take = (end - off).min(remain);
                        payload.extend_from_slice(&data[off..off + take]);
                    }
                    off = end;
                }
                if label == 0xFE && !payload.is_empty() {
                    comments += 1;
                    let text = String::from_utf8_lossy(&payload).into_owned();
                    out.metadata.push(MetadataEntry {
                        group: "image".to_string(),
                        key: format!("comment_{comments}"),
                        value: text.chars().take(256).collect(),
                        offset: Some(ext_start as u64),
                    });
                    if payload.len() >= 4 {
                        let child_name = format!("{root_name}.comment_{comments}");
                        out.findings.push(FindingDraft {
                            title: format!("GIF comment extension extracted (#{comments})"),
                            category: "steganography".to_string(),
                            severity: Severity::Low,
                            confidence: Confidence::Confirmed,
                            status: EvidenceStatus::Extracted,
                            description: format!(
                                "Extracted {} bytes from GIF Comment Extension (0xFE) at offset {ext_start}.",
                                payload.len()
                            ),
                            evidence: text.chars().take(120).collect(),
                            offset: Some(ext_start as u64),
                            extraction_hint: Some(child_name.clone()),
                        });
                        out.extracted.push(ExtractedArtifact {
                            name: child_name,
                            data: payload,
                            step: TransformationStep {
                                method: "gif_comment".to_string(),
                                detail: format!("GIF comment extension #{comments}"),
                                offset: Some(ext_start as u64),
                                length: None,
                            },
                            is_decode_step: false,
                        });
                    }
                } else if label == 0xFF && payload.len() >= 11 {
                    let app_id = String::from_utf8_lossy(&payload[..11]).into_owned();
                    out.metadata.push(MetadataEntry {
                        group: "image".to_string(),
                        key: "application_extension".to_string(),
                        value: app_id.trim().to_string(),
                        offset: Some(ext_start as u64),
                    });
                }
            }
            0x2C => {
                // Image descriptor (10 bytes header + optional LCT + LZW min code size + sub-blocks)
                if off + 10 > data.len() {
                    break;
                }
                frames += 1;
                let l_packed = data[off + 9];
                let has_lct = (l_packed & 0x80) != 0;
                let lct_bytes = if has_lct {
                    (1usize << ((l_packed & 0x07) as u32 + 1)).saturating_mul(3)
                } else {
                    0
                };
                off = off.saturating_add(10 + lct_bytes);
                if off >= data.len() {
                    break;
                }
                off += 1; // LZW minimum code size
                while off < data.len() {
                    let sub_len = data[off] as usize;
                    off += 1;
                    if sub_len == 0 {
                        break;
                    }
                    off = off.saturating_add(sub_len);
                }
            }
            _ => break,
        }
    }

    out.metadata.push(MetadataEntry {
        group: "image".to_string(),
        key: "frames".to_string(),
        value: frames.to_string(),
        offset: None,
    });

    if saw_trailer && off < data.len() {
        let (max_trail, deep_hint) = max_trailing_extract(mode);
        if data.len() - off > max_trail {
            out.unresolved.push(UnresolvedDraft {
                reason: format!(
                    "GIF trailing data ({} bytes) truncated at {} MiB limit{deep_hint}",
                    data.len() - off,
                    max_trail / (1024 * 1024)
                ),
                offset: Some(off as u64),
                limit_hit: true,
            });
        }
        let trail = &data[off..data.len().min(off + max_trail)];
        if !trail.is_empty() {
            let child_name = format!("{root_name}.trailing_at_{off}");
            let is_single_byte = trail.len() == 1;
            out.findings.push(FindingDraft {
                title: if is_single_byte {
                    "Single trailing byte after GIF trailer".to_string()
                } else {
                    "Trailing data appended after GIF trailer".to_string()
                },
                category: "steganography".to_string(),
                severity: if is_single_byte {
                    Severity::Info
                } else {
                    Severity::Medium
                },
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Extracted,
                description: if is_single_byte {
                    format!(
                        "Found 1 trailing byte (0x{:02x}) after GIF trailer (0x3B) at offset {off}; likely padding or newline.",
                        trail[0]
                    )
                } else {
                    format!(
                        "Found {} bytes appended after GIF trailer (0x3B) at offset {off}.",
                        trail.len()
                    )
                },
                evidence: format!("offset=0x{off:x}, len={}", trail.len()),
                offset: Some(off as u64),
                extraction_hint: Some(child_name.clone()),
            });
            out.extracted.push(ExtractedArtifact {
                name: child_name,
                data: trail.to_vec(),
                step: TransformationStep {
                    method: "gif_trailing_data".to_string(),
                    detail: "Bytes appended after GIF trailer 0x3B".to_string(),
                    offset: Some(off as u64),
                    length: Some(trail.len() as u64),
                },
                is_decode_step: false,
            });
        }
    }
}

fn analyze_bmp(data: &[u8], root_name: &str, mode: InvestigationMode, out: &mut AnalyzerOutput) {
    if data.len() < 54 || !data.starts_with(b"BM") {
        return;
    }
    let declared_size = u32::from_le_bytes([data[2], data[3], data[4], data[5]]) as usize;
    let pixel_off = u32::from_le_bytes([data[10], data[11], data[12], data[13]]) as usize;
    let dib_size = u32::from_le_bytes([data[14], data[15], data[16], data[17]]);
    let width = i32::from_le_bytes([data[18], data[19], data[20], data[21]]);
    let height_raw = i32::from_le_bytes([data[22], data[23], data[24], data[25]]);
    let bpp = u16::from_le_bytes([data[28], data[29]]);
    let compression = u32::from_le_bytes([data[30], data[31], data[32], data[33]]);

    let top_down = height_raw < 0;
    let height = height_raw.unsigned_abs();
    let width_u = width.unsigned_abs();

    out.metadata.push(MetadataEntry {
        group: "image".to_string(),
        key: "dimensions".to_string(),
        value: format!("{width_u}x{height}"),
        offset: Some(18),
    });
    out.metadata.push(MetadataEntry {
        group: "image".to_string(),
        key: "bit_depth".to_string(),
        value: format!("{bpp}-bit"),
        offset: Some(28),
    });
    out.metadata.push(MetadataEntry {
        group: "image".to_string(),
        key: "compression".to_string(),
        value: match compression {
            0 => "BI_RGB (uncompressed)".to_string(),
            1 => "BI_RLE8".to_string(),
            2 => "BI_RLE4".to_string(),
            3 => "BI_BITFIELDS".to_string(),
            other => format!("unknown ({other})"),
        },
        offset: Some(30),
    });
    out.metadata.push(MetadataEntry {
        group: "image".to_string(),
        key: "dib_header_size".to_string(),
        value: dib_size.to_string(),
        offset: Some(14),
    });

    // Trailing data past declared file size
    if declared_size >= 54 && data.len() > declared_size + 2 {
        let (max_trail, deep_hint) = max_trailing_extract(mode);
        if data.len() - declared_size > max_trail {
            out.unresolved.push(UnresolvedDraft {
                reason: format!(
                    "BMP trailing data ({} bytes) truncated at {} MiB limit{deep_hint}",
                    data.len() - declared_size,
                    max_trail / (1024 * 1024)
                ),
                offset: Some(declared_size as u64),
                limit_hit: true,
            });
        }
        let trail = &data[declared_size..data.len().min(declared_size + max_trail)];
        let child_name = format!("{root_name}.trailing_at_{declared_size}");
        out.findings.push(FindingDraft {
            title: "Trailing data appended past BMP declared size".to_string(),
            category: "steganography".to_string(),
            severity: Severity::Medium,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Extracted,
            description: format!(
                "Found {} bytes past BMP header bfSize={declared_size}.",
                trail.len()
            ),
            evidence: format!("offset=0x{declared_size:x}, len={}", trail.len()),
            offset: Some(declared_size as u64),
            extraction_hint: Some(child_name.clone()),
        });
        out.extracted.push(ExtractedArtifact {
            name: child_name,
            data: trail.to_vec(),
            step: TransformationStep {
                method: "bmp_trailing_data".to_string(),
                detail: "Bytes appended past BMP bfSize".to_string(),
                offset: Some(declared_size as u64),
                length: Some(trail.len() as u64),
            },
            is_decode_step: false,
        });
    }

    // LSB extraction for uncompressed 24-bit and 32-bit BMPs.
    if compression == 0
        && (bpp == 24 || bpp == 32)
        && width_u > 0
        && height > 0
        && pixel_off < data.len()
    {
        let bytes_per_px = (bpp / 8) as usize;
        let row_bytes = (width_u as usize).saturating_mul(bytes_per_px);
        let padded_stride = row_bytes.saturating_add(3) & !3;
        let pixel_data = &data[pixel_off..data.len().min(pixel_off + MAX_LSB_SCAN_BYTES)];
        let available_rows = pixel_data.len() / padded_stride.max(1);
        let rows = (height as usize).min(available_rows);

        // Flatten pixels in visual order (BMP is bottom-up unless height is negative).
        let mut flat = Vec::with_capacity(rows.saturating_mul(row_bytes).min(MAX_LSB_SCAN_BYTES));
        for visual_row in 0..rows {
            if flat.len() >= MAX_LSB_SCAN_BYTES {
                break;
            }
            let src_row = if top_down {
                visual_row
            } else {
                rows - 1 - visual_row
            };
            let s = src_row.saturating_mul(padded_stride);
            let e = s.saturating_add(row_bytes).min(pixel_data.len());
            if s < e {
                let remain = MAX_LSB_SCAN_BYTES - flat.len();
                let take = (e - s).min(remain);
                flat.extend_from_slice(&pixel_data[s..s + take]);
            }
        }

        // Interleaved BGR/BGRA bit plane 0
        if !try_extract_lsb_ascii(
            &flat,
            0,
            "bmp_lsb_plane_0",
            "interleaved BGR/BGRA",
            root_name,
            Some(pixel_off as u64),
            out,
        ) {
            // Also try file-order (raw bottom-up) in case embedder didn't flip rows.
            let _ = try_extract_lsb_ascii(
                pixel_data,
                0,
                "bmp_lsb_raw_plane_0",
                "raw pixel bytes",
                root_name,
                Some(pixel_off as u64),
                out,
            );
        }

        // Per-channel LSB in --deep mode (B=0, G=1, R=2).
        if mode == InvestigationMode::Deep {
            for (ch_idx, ch_name) in [(0, "B"), (1, "G"), (2, "R")] {
                let chan: Vec<u8> = flat
                    .iter()
                    .skip(ch_idx)
                    .step_by(bytes_per_px)
                    .copied()
                    .collect();
                let _ = try_extract_lsb_ascii(
                    &chan,
                    0,
                    &format!("bmp_lsb_{ch_name}"),
                    &format!("channel {ch_name}"),
                    root_name,
                    Some(pixel_off as u64),
                    out,
                );
            }
        }
    }
}

fn analyze_tiff(data: &[u8], root_name: &str, out: &mut AnalyzerOutput) {
    if data.len() < 8 {
        return;
    }
    let le = if &data[0..4] == b"II*\x00" {
        true
    } else if &data[0..4] == b"MM\x00*" {
        false
    } else {
        return;
    };
    let read_u16 = |o: usize| -> Option<u16> {
        let s = data.get(o..o + 2)?;
        Some(if le {
            u16::from_le_bytes([s[0], s[1]])
        } else {
            u16::from_be_bytes([s[0], s[1]])
        })
    };
    let read_u32 = |o: usize| -> Option<u32> {
        let s = data.get(o..o + 4)?;
        Some(if le {
            u32::from_le_bytes([s[0], s[1], s[2], s[3]])
        } else {
            u32::from_be_bytes([s[0], s[1], s[2], s[3]])
        })
    };

    out.metadata.push(MetadataEntry {
        group: "image".to_string(),
        key: "endianness".to_string(),
        value: if le { "little-endian" } else { "big-endian" }.to_string(),
        offset: Some(0),
    });

    let Some(ifd_off) = read_u32(4).map(|v| v as usize) else {
        return;
    };
    let Some(entry_count) = read_u16(ifd_off).map(|v| v as usize) else {
        return;
    };

    let mut width = 0u32;
    let mut height = 0u32;
    let mut compression = 0u32;
    let mut strip_off = 0usize;
    let mut strip_len = 0usize;

    for i in 0..entry_count.min(128) {
        let e = ifd_off.saturating_add(2).saturating_add(i * 12);
        let (Some(tag), Some(typ), Some(cnt)) = (read_u16(e), read_u16(e + 2), read_u32(e + 4))
        else {
            break;
        };
        let val_raw = read_u32(e + 8).unwrap_or(0);
        let int_val = if typ == 3 && cnt == 1 {
            read_u16(e + 8).unwrap_or(0) as u32
        } else {
            val_raw
        };

        match tag {
            256 => width = int_val,
            257 => height = int_val,
            259 => compression = int_val,
            273 => strip_off = val_raw as usize,
            279 => strip_len = val_raw as usize,
            270 | 271 | 272 | 305 | 306 | 315 | 700 => {
                let len = (cnt as usize).min(64 * 1024);
                let bytes_opt = if typ == 2 || typ == 1 || typ == 7 {
                    if len <= 4 {
                        data.get(e + 8..e + 8 + len)
                    } else {
                        let s = val_raw as usize;
                        data.get(s..s.saturating_add(len))
                    }
                } else {
                    None
                };
                if let Some(raw_bytes) = bytes_opt {
                    let clean = raw_bytes.split(|&b| b == 0).next().unwrap_or(raw_bytes);
                    let text = String::from_utf8_lossy(clean).trim().to_string();
                    if !text.is_empty() {
                        let key = match tag {
                            270 => "description",
                            271 => "make",
                            272 => "model",
                            305 => "software",
                            306 => "datetime",
                            315 => "artist",
                            700 => "xmp",
                            _ => "tag",
                        };
                        out.metadata.push(MetadataEntry {
                            group: "image".to_string(),
                            key: key.to_string(),
                            value: text.chars().take(256).collect(),
                            offset: Some(val_raw as u64),
                        });
                        if matches!(tag, 270 | 700) && clean.len() >= 8 {
                            if tag == 700 {
                                crate::image_meta::parse_xmp_metadata(clean, val_raw as u64, out);
                            }
                            let child_name = format!("{root_name}.tiff_{key}");
                            out.extracted.push(ExtractedArtifact {
                                name: child_name,
                                data: clean.to_vec(),
                                step: TransformationStep {
                                    method: format!("tiff_tag_{key}"),
                                    detail: format!("TIFF tag {tag} ({key})"),
                                    offset: Some(val_raw as u64),
                                    length: Some(clean.len() as u64),
                                },
                                is_decode_step: false,
                            });
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if width > 0 && height > 0 {
        out.metadata.push(MetadataEntry {
            group: "image".to_string(),
            key: "dimensions".to_string(),
            value: format!("{width}x{height}"),
            offset: None,
        });
    }
    if compression > 0 {
        out.metadata.push(MetadataEntry {
            group: "image".to_string(),
            key: "compression".to_string(),
            value: if compression == 1 {
                "none (uncompressed)".to_string()
            } else {
                format!("scheme {compression}")
            },
            offset: None,
        });
    }

    // Deep EXIF/GPS/MakerNote/IFD1 parsing across the entire TIFF structure.
    crate::image_meta::parse_exif_tiff(data, 0, root_name, out);

    // Uncompressed TIFF strip-0 LSB bit plane 0 extraction.
    if compression == 1 && strip_off > 0 && strip_len > 0 && strip_off < data.len() {
        let end = strip_off
            .saturating_add(strip_len)
            .min(data.len())
            .min(strip_off + MAX_LSB_SCAN_BYTES);
        let strip = &data[strip_off..end];
        let _ = try_extract_lsb_ascii(
            strip,
            0,
            "tiff_lsb_plane_0",
            "strip 0",
            root_name,
            Some(strip_off as u64),
            out,
        );
    }
}

fn analyze_webp(data: &[u8], root_name: &str, mode: InvestigationMode, out: &mut AnalyzerOutput) {
    if data.len() < 12 || &data[0..4] != b"RIFF" || &data[8..12] != b"WEBP" {
        return;
    }
    let riff_size = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;
    let riff_end = 8usize.saturating_add(riff_size);

    let mut off = 12usize;
    let mut chunks = 0usize;
    while off + 8 <= data.len() && off < riff_end && chunks < MAX_CHUNKS {
        chunks += 1;
        let fourcc = &data[off..off + 4];
        let size = u32::from_le_bytes([data[off + 4], data[off + 5], data[off + 6], data[off + 7]])
            as usize;
        let payload_start = off + 8;
        let payload_end = payload_start.saturating_add(size).min(data.len());
        let payload = &data[payload_start..payload_end];
        let cc_str = String::from_utf8_lossy(fourcc).into_owned();

        out.structure.push(StructureNode {
            name: cc_str.clone(),
            offset: off as u64,
            size: size as u64,
            detail: format!("WebP chunk '{cc_str}'"),
            status: Some("valid".to_string()),
            children: Vec::new(),
        });

        match fourcc {
            b"VP8X" if payload.len() >= 10 => {
                let w = 1
                    + (payload[4] as u32
                        | ((payload[5] as u32) << 8)
                        | ((payload[6] as u32) << 16));
                let h = 1
                    + (payload[7] as u32
                        | ((payload[8] as u32) << 8)
                        | ((payload[9] as u32) << 16));
                out.metadata.push(MetadataEntry {
                    group: "image".to_string(),
                    key: "dimensions".to_string(),
                    value: format!("{w}x{h}"),
                    offset: Some(payload_start as u64),
                });
            }
            b"VP8L" if payload.len() >= 5 && payload[0] == 0x2F => {
                let bits = u32::from_le_bytes([payload[1], payload[2], payload[3], payload[4]]);
                let w = (bits & 0x3FFF) + 1;
                let h = ((bits >> 14) & 0x3FFF) + 1;
                out.metadata.push(MetadataEntry {
                    group: "image".to_string(),
                    key: "dimensions".to_string(),
                    value: format!("{w}x{h}"),
                    offset: Some(payload_start as u64),
                });
            }
            b"EXIF" | b"XMP " if !payload.is_empty() => {
                let key = if fourcc == b"EXIF" { "exif" } else { "xmp" };
                if fourcc == b"EXIF" {
                    let tiff = payload.strip_prefix(b"Exif\0\0").unwrap_or(payload);
                    crate::image_meta::parse_exif_tiff(tiff, payload_start as u64, root_name, out);
                } else {
                    crate::image_meta::parse_xmp_metadata(payload, payload_start as u64, out);
                }
                let child_name = format!("{root_name}.webp_{key}");
                out.metadata.push(MetadataEntry {
                    group: "image".to_string(),
                    key: key.to_string(),
                    value: format!("{} bytes", payload.len()),
                    offset: Some(payload_start as u64),
                });
                out.extracted.push(ExtractedArtifact {
                    name: child_name,
                    data: payload.to_vec(),
                    step: TransformationStep {
                        method: format!("webp_{key}"),
                        detail: format!("WebP {cc_str} chunk"),
                        offset: Some(payload_start as u64),
                        length: Some(payload.len() as u64),
                    },
                    is_decode_step: false,
                });
            }
            _ => {}
        }

        let padded = size.saturating_add(size & 1);
        off = payload_start.saturating_add(padded);
    }

    if data.len() > riff_end + 2 {
        let (max_trail, deep_hint) = max_trailing_extract(mode);
        if data.len() - riff_end > max_trail {
            out.unresolved.push(UnresolvedDraft {
                reason: format!(
                    "WebP trailing data ({} bytes) truncated at {} MiB limit{deep_hint}",
                    data.len() - riff_end,
                    max_trail / (1024 * 1024)
                ),
                offset: Some(riff_end as u64),
                limit_hit: true,
            });
        }
        let trail = &data[riff_end..data.len().min(riff_end + max_trail)];
        let child_name = format!("{root_name}.trailing_at_{riff_end}");
        out.findings.push(FindingDraft {
            title: "Trailing data appended past WebP RIFF size".to_string(),
            category: "steganography".to_string(),
            severity: Severity::Medium,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Extracted,
            description: format!(
                "Found {} bytes appended past declared WebP RIFF end ({riff_end}).",
                trail.len()
            ),
            evidence: format!("offset=0x{riff_end:x}, len={}", trail.len()),
            offset: Some(riff_end as u64),
            extraction_hint: Some(child_name.clone()),
        });
        out.extracted.push(ExtractedArtifact {
            name: child_name,
            data: trail.to_vec(),
            step: TransformationStep {
                method: "webp_trailing_data".to_string(),
                detail: "Bytes appended past WebP RIFF size".to_string(),
                offset: Some(riff_end as u64),
                length: Some(trail.len() as u64),
            },
            is_decode_step: false,
        });
    }
}

/// Extract a NUL-terminated printable ASCII payload hidden in a single bit plane.
/// Uses strict criteria so clean noisy photos do not produce false positives.
fn try_extract_lsb_ascii(
    bytes: &[u8],
    plane: u8,
    method: &str,
    channel_desc: &str,
    root_name: &str,
    offset: Option<u64>,
    out: &mut AnalyzerOutput,
) -> bool {
    let max_bits = MAX_LSB_PAYLOAD_BYTES.saturating_mul(8);
    if bytes.len() < 64 {
        return false;
    }
    let bit_count = bytes.len().min(max_bits);
    let byte_count = bit_count / 8;
    let mut decoded = Vec::with_capacity(byte_count);

    for i in 0..byte_count {
        let mut val = 0u8;
        for b in 0..8 {
            val = (val << 1) | ((bytes[i * 8 + b] >> plane) & 1);
        }
        if val == 0 {
            break;
        }
        if !(0x20..=0x7e).contains(&val) && !matches!(val, b'\n' | b'\r' | b'\t') {
            return false;
        }
        decoded.push(val);
    }

    if decoded.len() < 8 {
        return false;
    }
    let text = String::from_utf8_lossy(&decoded).into_owned();
    let child_name = format!("{root_name}.{method}");
    out.findings.push(FindingDraft {
        title: format!("Hidden ASCII payload extracted via {method}"),
        category: "steganography".to_string(),
        severity: Severity::Medium,
        confidence: Confidence::High,
        status: EvidenceStatus::Extracted,
        description: format!(
            "Extracted NUL-terminated ASCII payload ({} bytes) from {channel_desc} bit plane {plane}.",
            decoded.len()
        ),
        evidence: text.chars().take(120).collect(),
        offset,
        extraction_hint: Some(child_name.clone()),
    });
    out.extracted.push(ExtractedArtifact {
        name: child_name,
        data: decoded,
        step: TransformationStep {
            method: method.to_string(),
            detail: format!("LSB bit plane {plane} ({channel_desc}) extraction"),
            offset,
            length: None,
        },
        is_decode_step: false,
    });
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use viewpoint_core::{ArtifactId, Limits, identify::identify};

    fn run_img(name: &str, data: &[u8], mode: InvestigationMode) -> AnalyzerOutput {
        let id = ArtifactId("A0001".to_string());
        let ident = identify(data, name);
        let limits = Limits::for_mode(mode);
        let ctx = AnalyzerContext {
            id: &id,
            name,
            data,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode,
            limits: &limits,
        };
        ExtendedImageAnalyzer.analyze(&ctx)
    }

    fn embed_lsb_bits(buf: &mut [u8], secret_nul: &[u8]) {
        for (i, &b) in secret_nul.iter().enumerate() {
            for bit in 0..8 {
                let idx = i * 8 + bit;
                if idx >= buf.len() {
                    return;
                }
                let val = (b >> (7 - bit)) & 1;
                buf[idx] = (buf[idx] & 0xFE) | val;
            }
        }
    }

    #[test]
    fn gif_extracts_comment_and_trailing_data() {
        let mut gif = Vec::new();
        gif.extend_from_slice(b"GIF89a");
        gif.extend_from_slice(&2u16.to_le_bytes()); // w
        gif.extend_from_slice(&2u16.to_le_bytes()); // h
        gif.extend_from_slice(&[0x00, 0x00, 0x00]); // no GCT
        // Comment extension
        let cmt = b"flag{gif_comment_ok}";
        gif.extend_from_slice(&[0x21, 0xFE, cmt.len() as u8]);
        gif.extend_from_slice(cmt);
        gif.push(0x00); // terminator
        gif.push(0x3B); // trailer
        gif.extend_from_slice(b"flag{gif_trail_ok}");

        let out = run_img("stego.gif", &gif, InvestigationMode::Default);
        assert!(
            out.extracted
                .iter()
                .any(|e| e.data == b"flag{gif_comment_ok}")
        );
        assert!(
            out.extracted
                .iter()
                .any(|e| e.data == b"flag{gif_trail_ok}")
        );
    }

    #[test]
    fn bmp_extracts_lsb_and_trailing_data() {
        let width = 64u32;
        let height = 2u32;
        let row_bytes = (width * 3) as usize;
        let mut pixels = vec![0x80u8; row_bytes * height as usize];
        // Embed into top visual row (row index 1 for bottom-up BMP)
        embed_lsb_bits(&mut pixels[row_bytes..], b"flag{bmp_lsb_ok}\0");

        let bf_off = 54u32;
        let bf_size = bf_off + pixels.len() as u32;
        let mut bmp = Vec::new();
        bmp.extend_from_slice(b"BM");
        bmp.extend_from_slice(&bf_size.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&bf_off.to_le_bytes());
        bmp.extend_from_slice(&40u32.to_le_bytes()); // DIB size
        bmp.extend_from_slice(&(width as i32).to_le_bytes());
        bmp.extend_from_slice(&(height as i32).to_le_bytes());
        bmp.extend_from_slice(&1u16.to_le_bytes()); // planes
        bmp.extend_from_slice(&24u16.to_le_bytes()); // bpp
        bmp.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
        bmp.extend_from_slice(&[0u8; 20]);
        bmp.extend_from_slice(&pixels);
        bmp.extend_from_slice(b"flag{bmp_trail_ok}");

        let out = run_img("stego.bmp", &bmp, InvestigationMode::Default);
        assert!(out.extracted.iter().any(|e| e.data == b"flag{bmp_lsb_ok}"));
        assert!(
            out.extracted
                .iter()
                .any(|e| e.data == b"flag{bmp_trail_ok}")
        );
    }

    #[test]
    fn tiff_extracts_description_and_lsb() {
        let mut strip = vec![0x80u8; 256];
        embed_lsb_bits(&mut strip, b"flag{tiff_lsb_ok}\0");
        let desc = b"flag{tiff_desc_ok}\0";

        let ifd_off = 8u32;
        let num_entries = 6u16;
        let data_start = ifd_off + 2 + (num_entries as u32 * 12) + 4;
        let desc_off = data_start;
        let strip_off = desc_off + desc.len() as u32;

        let mut tiff = Vec::new();
        tiff.extend_from_slice(b"II*\x00");
        tiff.extend_from_slice(&ifd_off.to_le_bytes());
        tiff.extend_from_slice(&num_entries.to_le_bytes());
        let mut push = |tag: u16, typ: u16, cnt: u32, val: u32| {
            tiff.extend_from_slice(&tag.to_le_bytes());
            tiff.extend_from_slice(&typ.to_le_bytes());
            tiff.extend_from_slice(&cnt.to_le_bytes());
            tiff.extend_from_slice(&val.to_le_bytes());
        };
        push(256, 4, 1, 64); // width
        push(257, 4, 1, 1); // height
        push(259, 3, 1, 1); // uncompressed
        push(270, 2, desc.len() as u32, desc_off); // ImageDescription
        push(273, 4, 1, strip_off); // StripOffsets
        push(279, 4, 1, strip.len() as u32); // StripByteCounts
        tiff.extend_from_slice(&0u32.to_le_bytes()); // next IFD
        tiff.extend_from_slice(desc);
        tiff.extend_from_slice(&strip);

        let out = run_img("stego.tiff", &tiff, InvestigationMode::Default);
        assert!(
            out.extracted
                .iter()
                .any(|e| e.data == b"flag{tiff_desc_ok}")
        );
        assert!(out.extracted.iter().any(|e| e.data == b"flag{tiff_lsb_ok}"));
    }

    #[test]
    fn webp_extracts_xmp_and_trailing_data() {
        let xmp = b"<xmp>flag{webp_xmp_ok}</xmp>";
        let mut inner = Vec::new();
        inner.extend_from_slice(b"WEBP");
        inner.extend_from_slice(b"XMP ");
        inner.extend_from_slice(&(xmp.len() as u32).to_le_bytes());
        inner.extend_from_slice(xmp);
        if xmp.len() & 1 == 1 {
            inner.push(0);
        }

        let mut webp = Vec::new();
        webp.extend_from_slice(b"RIFF");
        webp.extend_from_slice(&(inner.len() as u32).to_le_bytes());
        webp.extend_from_slice(&inner);
        webp.extend_from_slice(b"flag{webp_trail_ok}");

        let out = run_img("stego.webp", &webp, InvestigationMode::Default);
        assert!(
            out.extracted
                .iter()
                .any(|e| String::from_utf8_lossy(&e.data).contains("flag{webp_xmp_ok}"))
        );
        assert!(
            out.extracted
                .iter()
                .any(|e| e.data == b"flag{webp_trail_ok}")
        );
    }

    #[test]
    fn clean_noisy_bmp_photo_has_no_high_findings() {
        let width = 32u32;
        let height = 32u32;
        let mut pixels = Vec::with_capacity((width * height * 3) as usize);
        let mut state: u32 = 0xCAFE_BABE;
        for _ in 0..(width * height * 3) {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            pixels.push((state >> 16) as u8);
        }
        let bf_off = 54u32;
        let bf_size = bf_off + pixels.len() as u32;
        let mut bmp = Vec::new();
        bmp.extend_from_slice(b"BM");
        bmp.extend_from_slice(&bf_size.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&bf_off.to_le_bytes());
        bmp.extend_from_slice(&40u32.to_le_bytes());
        bmp.extend_from_slice(&(width as i32).to_le_bytes());
        bmp.extend_from_slice(&(height as i32).to_le_bytes());
        bmp.extend_from_slice(&1u16.to_le_bytes());
        bmp.extend_from_slice(&24u16.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&[0u8; 20]);
        bmp.extend_from_slice(&pixels);

        let out = run_img("photo.bmp", &bmp, InvestigationMode::Deep);
        assert!(out.findings.iter().all(|f| f.severity < Severity::High));
        assert!(out.extracted.is_empty());
    }

    #[test]
    fn parses_ico_and_psd_headers() {
        let mut ico = vec![0x00, 0x00, 0x01, 0x00, 0x01, 0x00];
        ico.extend_from_slice(&[16, 16, 0, 0, 1, 0, 32, 0]);
        ico.extend_from_slice(&64u32.to_le_bytes());
        ico.extend_from_slice(&22u32.to_le_bytes());
        let mut out_ico = AnalyzerOutput::default();
        analyze_ico(&ico, &mut out_ico);
        assert!(
            out_ico
                .metadata
                .iter()
                .any(|m| m.key == "icon_count" && m.value == "1")
        );
        assert!(
            out_ico
                .structure
                .iter()
                .any(|s| s.detail.contains("16x16 32bpp"))
        );

        let mut psd = vec![0u8; 26];
        psd[0..4].copy_from_slice(b"8BPS");
        psd[4..6].copy_from_slice(&1u16.to_be_bytes());
        psd[12..14].copy_from_slice(&3u16.to_be_bytes()); // RGB channels
        psd[14..18].copy_from_slice(&100u32.to_be_bytes()); // height
        psd[18..22].copy_from_slice(&200u32.to_be_bytes()); // width
        psd[22..24].copy_from_slice(&8u16.to_be_bytes()); // depth
        psd[24..26].copy_from_slice(&3u16.to_be_bytes()); // RGB mode
        let mut out_psd = AnalyzerOutput::default();
        analyze_psd(&psd, &mut out_psd);
        assert!(
            out_psd
                .metadata
                .iter()
                .any(|m| m.key == "dimensions" && m.value == "200x100")
        );
        assert!(out_psd.metadata.iter().any(|m| m.value.contains("RGB")));
    }

    #[test]
    fn gif_single_trailing_byte_is_info_while_multi_byte_is_medium() {
        let mut gif_base = b"GIF89a\x01\x00\x01\x00\x00\x00\x00".to_vec();
        gif_base.push(0x3B); // GIF trailer

        let mut one_byte = gif_base.clone();
        one_byte.push(b'\n');
        let mut out_one = AnalyzerOutput::default();
        analyze_gif(&one_byte, "one.gif", InvestigationMode::Deep, &mut out_one);
        let f_one = out_one
            .findings
            .iter()
            .find(|f| f.title.contains("GIF trailer"))
            .expect("expected finding for 1 trailing byte");
        assert_eq!(f_one.severity, Severity::Info);

        let mut many_bytes = gif_base;
        many_bytes.extend_from_slice(b"HIDDEN_PAYLOAD");
        let mut out_many = AnalyzerOutput::default();
        analyze_gif(
            &many_bytes,
            "many.gif",
            InvestigationMode::Deep,
            &mut out_many,
        );
        let f_many = out_many
            .findings
            .iter()
            .find(|f| f.title.contains("GIF trailer"))
            .expect("expected finding for multi-byte trailing data");
        assert_eq!(f_many.severity, Severity::Medium);
    }
}
