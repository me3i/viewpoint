use viewpoint_core::{
    Analyzer, AnalyzerContext, AnalyzerOutput, Confidence, EvidenceStatus, ExtractedArtifact,
    FindingDraft, MetadataEntry, Severity, StructureNode, TransformationStep, UnresolvedDraft,
};

/// JPEG segment, EXIF (including GPS & thumbnail), XMP, ICC, COM, and trailing-data analyzer.
pub struct JpegAnalyzer;

impl Analyzer for JpegAnalyzer {
    fn name(&self) -> &'static str {
        "jpeg"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        ctx.data.len() >= 3 && ctx.data[0] == 0xFF && ctx.data[1] == 0xD8 && ctx.data[2] == 0xFF
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        let mut out = AnalyzerOutput::default();
        let data = ctx.data;

        out.structure.push(StructureNode {
            name: "SOI".to_string(),
            offset: 0,
            size: 2,
            detail: "Start of Image (FF D8)".to_string(),
            status: Some("valid".to_string()),
            children: Vec::new(),
        });

        let mut off = 2usize;
        let mut seg_count = 0usize;
        let mut saw_eoi = false;

        while off + 1 < data.len() {
            if seg_count > 1024 {
                out.unresolved.push(UnresolvedDraft {
                    reason: "JPEG segment count exceeded safety cap (1024)".to_string(),
                    offset: Some(off as u64),
                    limit_hit: true,
                });
                break;
            }
            if data[off] != 0xFF {
                out.unresolved.push(UnresolvedDraft {
                    reason: format!(
                        "Unexpected byte 0x{:02x} while scanning JPEG markers",
                        data[off]
                    ),
                    offset: Some(off as u64),
                    limit_hit: false,
                });
                break;
            }
            while off < data.len() && data[off] == 0xFF {
                off += 1;
            }
            if off >= data.len() {
                break;
            }
            let marker = data[off];
            let marker_off = off - 1;
            off += 1;
            seg_count += 1;

            if marker == 0xD9 {
                out.structure.push(StructureNode {
                    name: "EOI".to_string(),
                    offset: marker_off as u64,
                    size: 2,
                    detail: "End of Image (FF D9)".to_string(),
                    status: Some("valid".to_string()),
                    children: Vec::new(),
                });
                saw_eoi = true;
                break;
            }
            // Standalone markers
            if (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
                continue;
            }
            if off + 2 > data.len() {
                out.unresolved.push(UnresolvedDraft {
                    reason: format!("Truncated JPEG marker FF {marker:02X}"),
                    offset: Some(marker_off as u64),
                    limit_hit: false,
                });
                break;
            }
            let seg_len = u16::from_be_bytes([data[off], data[off + 1]]) as usize;
            if seg_len < 2 || off + seg_len > data.len() {
                out.unresolved.push(UnresolvedDraft {
                    reason: format!(
                        "Invalid/truncated JPEG segment length {seg_len} at {marker_off}"
                    ),
                    offset: Some(marker_off as u64),
                    limit_hit: false,
                });
                break;
            }
            let payload = &data[off + 2..off + seg_len];
            let name = marker_name(marker);
            let mut detail = format!("len={seg_len}");

            match marker {
                0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF if payload.len() >= 6 => {
                    let precision = payload[0];
                    let h = u16::from_be_bytes([payload[1], payload[2]]);
                    let w = u16::from_be_bytes([payload[3], payload[4]]);
                    let comps = payload[5];
                    detail = format!("{w}x{h}, {precision}-bit, {comps} components");
                    out.metadata.push(MetadataEntry {
                        group: "image".to_string(),
                        key: "dimensions".to_string(),
                        value: format!("{w}x{h}"),
                        offset: Some(marker_off as u64),
                    });
                    out.metadata.push(MetadataEntry {
                        group: "image".to_string(),
                        key: "components".to_string(),
                        value: comps.to_string(),
                        offset: Some(marker_off as u64),
                    });
                }
                0xE0 if payload.starts_with(b"JFIF\x00") && payload.len() >= 14 => {
                    let maj = payload[5];
                    let min = payload[6];
                    detail = format!("JFIF {maj}.{min:02}");
                    out.metadata.push(MetadataEntry {
                        group: "jfif".to_string(),
                        key: "version".to_string(),
                        value: format!("{maj}.{min:02}"),
                        offset: Some(marker_off as u64),
                    });
                }
                0xE1 if payload.starts_with(b"Exif\x00\x00") => {
                    detail = format!("EXIF ({} bytes)", payload.len());
                    parse_exif(&payload[6..], marker_off as u64, ctx.name, &mut out);
                }
                0xE1 if payload.starts_with(b"http://ns.adobe.com/xap/1.0/\x00") => {
                    let xmp = &payload[29..];
                    detail = format!("XMP packet ({} bytes)", xmp.len());
                    out.metadata.push(MetadataEntry {
                        group: "xmp".to_string(),
                        key: "present".to_string(),
                        value: format!("{} bytes", xmp.len()),
                        offset: Some(marker_off as u64),
                    });
                    if !xmp.is_empty() {
                        out.extracted.push(ExtractedArtifact {
                            name: format!("{}.xmp.xml", ctx.name),
                            data: xmp.to_vec(),
                            step: TransformationStep {
                                method: "jpeg_xmp".to_string(),
                                detail: "JPEG APP1 XMP packet".to_string(),
                                offset: Some(marker_off as u64),
                                length: Some(xmp.len() as u64),
                            },
                            is_decode_step: false,
                        });
                    }
                }
                0xE2 if payload.starts_with(b"ICC_PROFILE\x00") => {
                    detail = format!("ICC profile ({} bytes)", payload.len());
                    out.metadata.push(MetadataEntry {
                        group: "icc".to_string(),
                        key: "present".to_string(),
                        value: format!("{} bytes", payload.len()),
                        offset: Some(marker_off as u64),
                    });
                }
                0xED if payload.starts_with(b"Photoshop 3.0\x00") => {
                    detail = format!("IPTC/Photoshop IRB ({} bytes)", payload.len());
                    out.metadata.push(MetadataEntry {
                        group: "iptc".to_string(),
                        key: "present".to_string(),
                        value: format!("{} bytes", payload.len()),
                        offset: Some(marker_off as u64),
                    });
                }
                0xFE => {
                    let comment = String::from_utf8_lossy(payload).into_owned();
                    detail = format!("COM ({} bytes)", payload.len());
                    out.metadata.push(MetadataEntry {
                        group: "jpeg_comment".to_string(),
                        key: "comment".to_string(),
                        value: comment.clone(),
                        offset: Some(marker_off as u64),
                    });
                    if payload.len() >= 4 {
                        let child_name = format!("{}.comment_{marker_off}", ctx.name);
                        out.findings.push(FindingDraft {
                            title: "JPEG COM comment present".to_string(),
                            category: "metadata".to_string(),
                            severity: Severity::Info,
                            confidence: Confidence::Confirmed,
                            status: EvidenceStatus::Extracted,
                            description: format!("Extracted {} byte JPEG comment.", payload.len()),
                            evidence: comment.chars().take(120).collect(),
                            offset: Some(marker_off as u64),
                            extraction_hint: Some(child_name.clone()),
                        });
                        out.extracted.push(ExtractedArtifact {
                            name: child_name,
                            data: payload.to_vec(),
                            step: TransformationStep {
                                method: "jpeg_com".to_string(),
                                detail: "JPEG COM comment segment".to_string(),
                                offset: Some(marker_off as u64),
                                length: Some(payload.len() as u64),
                            },
                            is_decode_step: false,
                        });
                    }
                }
                0xDA => {
                    // Start of Scan: advance through entropy-coded data to EOI (FF D9).
                    out.structure.push(StructureNode {
                        name: name.to_string(),
                        offset: marker_off as u64,
                        size: (seg_len + 2) as u64,
                        detail: "Start of Scan".to_string(),
                        status: Some("valid".to_string()),
                        children: Vec::new(),
                    });
                    let mut scan = off + seg_len;
                    while scan + 1 < data.len() {
                        if data[scan] == 0xFF {
                            let next = data[scan + 1];
                            if next == 0xFF {
                                // Fill byte: stay on second 0xFF.
                                scan += 1;
                                continue;
                            }
                            if next == 0x00 || (0xD0..=0xD7).contains(&next) {
                                // Byte-stuffed literal 0xFF or restart marker RST0..RST7.
                                scan += 2;
                                continue;
                            }
                            if next == 0xD9 {
                                out.structure.push(StructureNode {
                                    name: "EOI".to_string(),
                                    offset: scan as u64,
                                    size: 2,
                                    detail: "End of Image (FF D9)".to_string(),
                                    status: Some("valid".to_string()),
                                    children: Vec::new(),
                                });
                                off = scan + 2;
                                saw_eoi = true;
                                break;
                            }
                        }
                        scan += 1;
                    }
                    break;
                }
                _ => {}
            }

            out.structure.push(StructureNode {
                name: name.to_string(),
                offset: marker_off as u64,
                size: (seg_len + 2) as u64,
                detail,
                status: Some("valid".to_string()),
                children: Vec::new(),
            });

            off += seg_len;
        }

        if saw_eoi && off < data.len() {
            let trail = &data[off..];
            if trail.iter().all(|&b| b == 0) {
                out.structure.push(StructureNode {
                    name: "Trailing Zero Padding".to_string(),
                    offset: off as u64,
                    size: trail.len() as u64,
                    detail: "All-zero padding after JPEG EOI".to_string(),
                    status: Some("valid".to_string()),
                    children: Vec::new(),
                });
                out.findings.push(FindingDraft {
                    title: "Zero-padding after JPEG EOI".to_string(),
                    category: "structure".to_string(),
                    severity: Severity::Info,
                    confidence: Confidence::Confirmed,
                    status: EvidenceStatus::Confirmed,
                    description: format!(
                        "Found {} bytes of all-zero padding after JPEG EOI marker at offset {off}.",
                        trail.len()
                    ),
                    evidence: format!("{} zero bytes", trail.len()),
                    offset: Some(off as u64),
                    extraction_hint: None,
                });
            } else {
                let child_name = format!("{}.trailing_at_{off}", ctx.name);
                out.findings.push(FindingDraft {
                    title: "Trailing data appended after JPEG EOI".to_string(),
                    category: "steganography".to_string(),
                    severity: Severity::High,
                    confidence: Confidence::Confirmed,
                    status: EvidenceStatus::Extracted,
                    description: format!(
                        "Found {} bytes appended after JPEG EOI marker at offset {off}.",
                        trail.len()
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
                    size: trail.len() as u64,
                    detail: "Appended data past JPEG EOI".to_string(),
                    status: Some("suspicious".to_string()),
                    children: Vec::new(),
                });
                out.extracted.push(ExtractedArtifact {
                    name: child_name,
                    data: trail.to_vec(),
                    step: TransformationStep {
                        method: "jpeg_trailing_data".to_string(),
                        detail: format!("Bytes after JPEG EOI at offset {off}"),
                        offset: Some(off as u64),
                        length: Some(trail.len() as u64),
                    },
                    is_decode_step: false,
                });
            }
        }

        crate::jpeg_forensics::analyze_jpeg_forensics(data, ctx.name, &mut out);

        out
    }
}

fn marker_name(m: u8) -> &'static str {
    match m {
        0xC0 => "SOF0",
        0xC2 => "SOF2",
        0xC4 => "DHT",
        0xDA => "SOS",
        0xDB => "DQT",
        0xDD => "DRI",
        0xE0 => "APP0",
        0xE1 => "APP1",
        0xE2 => "APP2",
        0xED => "APP13",
        0xFE => "COM",
        _ => "SEG",
    }
}

fn read_u16(b: &[u8], off: usize, le: bool) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(if le {
        u16::from_le_bytes([s[0], s[1]])
    } else {
        u16::from_be_bytes([s[0], s[1]])
    })
}

fn read_u32(b: &[u8], off: usize, le: bool) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(if le {
        u32::from_le_bytes([s[0], s[1], s[2], s[3]])
    } else {
        u32::from_be_bytes([s[0], s[1], s[2], s[3]])
    })
}

fn parse_exif(tiff: &[u8], base_off: u64, root_name: &str, out: &mut AnalyzerOutput) {
    if tiff.len() < 8 {
        return;
    }
    let le = match &tiff[0..2] {
        b"II" => true,
        b"MM" => false,
        _ => return,
    };
    if read_u16(tiff, 2, le) != Some(42) {
        return;
    }
    let Some(ifd0_off) = read_u32(tiff, 4, le).map(|v| v as usize) else {
        return;
    };
    if let Some(next_ifd) = parse_ifd(tiff, ifd0_off, le, "exif", base_off, out)
        && next_ifd > 0
        && next_ifd + 2 <= tiff.len()
    {
        // IFD1 often holds an embedded thumbnail.
        let mut thumb_off: Option<usize> = None;
        let mut thumb_len: Option<usize> = None;
        let count = read_u16(tiff, next_ifd, le).unwrap_or(0) as usize;
        for i in 0..count.min(64) {
            let e = next_ifd + 2 + i * 12;
            if e + 12 > tiff.len() {
                break;
            }
            let tag = read_u16(tiff, e, le).unwrap_or(0);
            let val = read_u32(tiff, e + 8, le).unwrap_or(0) as usize;
            if tag == 0x0201 {
                thumb_off = Some(val);
            } else if tag == 0x0202 {
                thumb_len = Some(val);
            }
        }
        if let (Some(to), Some(tl)) = (thumb_off, thumb_len)
            && tl > 4
            && to.saturating_add(tl) <= tiff.len()
        {
            let name = format!("{root_name}.exif_thumb.jpg");
            out.findings.push(FindingDraft {
                title: "Embedded EXIF thumbnail extracted".to_string(),
                category: "metadata".to_string(),
                severity: Severity::Info,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Extracted,
                description: format!("Extracted {tl}-byte embedded thumbnail from EXIF IFD1."),
                evidence: format!("offset={to}, len={tl}"),
                offset: Some(base_off + to as u64),
                extraction_hint: Some(name.clone()),
            });
            out.extracted.push(ExtractedArtifact {
                name,
                data: tiff[to..to + tl].to_vec(),
                step: TransformationStep {
                    method: "exif_thumbnail".to_string(),
                    detail: "EXIF IFD1 embedded thumbnail".to_string(),
                    offset: Some(base_off + to as u64),
                    length: Some(tl as u64),
                },
                is_decode_step: false,
            });
        }
    }
}

fn parse_ifd(
    tiff: &[u8],
    ifd_off: usize,
    le: bool,
    group: &str,
    base_off: u64,
    out: &mut AnalyzerOutput,
) -> Option<usize> {
    if ifd_off + 2 > tiff.len() {
        return None;
    }
    let count = read_u16(tiff, ifd_off, le)? as usize;
    let mut gps_ifd: Option<usize> = None;
    for i in 0..count.min(128) {
        let e = ifd_off + 2 + i * 12;
        if e + 12 > tiff.len() {
            break;
        }
        let tag = read_u16(tiff, e, le)?;
        let ftype = read_u16(tiff, e + 2, le)?;
        let n = read_u32(tiff, e + 4, le)? as usize;
        if tag == 0x8825 {
            gps_ifd = read_u32(tiff, e + 8, le).map(|v| v as usize);
            continue;
        }
        let key = match tag {
            0x010E => "ImageDescription",
            0x010F => "Make",
            0x0110 => "Model",
            0x0112 => "Orientation",
            0x0131 => "Software",
            0x0132 => "DateTime",
            0x013B => "Artist",
            0x8298 => "Copyright",
            _ => continue,
        };
        if ftype == 2 && n > 0 && n <= 512 {
            let data_off = if n <= 4 {
                e + 8
            } else {
                read_u32(tiff, e + 8, le)? as usize
            };
            if data_off.saturating_add(n) <= tiff.len() {
                let s = String::from_utf8_lossy(&tiff[data_off..data_off + n])
                    .trim_end_matches('\0')
                    .to_string();
                if !s.is_empty() {
                    out.metadata.push(MetadataEntry {
                        group: group.to_string(),
                        key: key.to_string(),
                        value: s,
                        offset: Some(base_off + data_off as u64),
                    });
                }
            }
        }
    }
    if let Some(go) = gps_ifd {
        out.metadata.push(MetadataEntry {
            group: "exif_gps".to_string(),
            key: "gps_ifd".to_string(),
            value: format!("present at TIFF offset {go}"),
            offset: Some(base_off + go as u64),
        });
        out.findings.push(FindingDraft {
            title: "EXIF GPS metadata present".to_string(),
            category: "privacy".to_string(),
            severity: Severity::Low,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Confirmed,
            description: "JPEG contains an EXIF GPS IFD pointing to potential geolocation data."
                .to_string(),
            evidence: format!("GPS IFD offset {go}"),
            offset: Some(base_off + go as u64),
            extraction_hint: None,
        });
    }
    let next_ifd_off = ifd_off
        .checked_add(2)
        .and_then(|v| count.checked_mul(12).and_then(|n| v.checked_add(n)))?;
    read_u32(tiff, next_ifd_off, le).map(|v| v as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use viewpoint_core::{ArtifactId, InvestigationMode, Limits, identify::identify};

    #[test]
    fn parses_jpeg_comment_and_trailing() {
        let mut jpg = vec![0xFF, 0xD8];
        // APP0 JFIF
        jpg.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x10]);
        jpg.extend_from_slice(b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00");
        // COM
        let msg = b"hello_jpeg_comment";
        let len = (msg.len() + 2) as u16;
        jpg.extend_from_slice(&[0xFF, 0xFE]);
        jpg.extend_from_slice(&len.to_be_bytes());
        jpg.extend_from_slice(msg);
        // EOI + trailing
        jpg.extend_from_slice(&[0xFF, 0xD9]);
        jpg.extend_from_slice(b"AFTER_EOI");

        let id = ArtifactId("A0001".to_string());
        let ident = identify(&jpg, "test.jpg");
        let limits = Limits::for_mode(InvestigationMode::Default);
        let ctx = AnalyzerContext {
            id: &id,
            name: "test.jpg",
            data: &jpg,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Default,
            limits: &limits,
        };
        let out = JpegAnalyzer.analyze(&ctx);
        assert!(out.metadata.iter().any(|m| m.value == "hello_jpeg_comment"));
        assert!(out.extracted.iter().any(|e| e.data == b"AFTER_EOI"));
    }

    #[test]
    fn handles_truncated_jpeg_gracefully() {
        let jpg = vec![0xFF, 0xD8, 0xFF, 0xE1, 0x01, 0x00];
        let id = ArtifactId("A0001".to_string());
        let ident = identify(&jpg, "trunc.jpg");
        let limits = Limits::for_mode(InvestigationMode::Default);
        let ctx = AnalyzerContext {
            id: &id,
            name: "trunc.jpg",
            data: &jpg,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Default,
            limits: &limits,
        };
        let out = JpegAnalyzer.analyze(&ctx);
        assert!(!out.unresolved.is_empty());
    }

    #[test]
    fn skips_byte_stuffing_and_rst_markers_in_sos_scan() {
        let mut jpg = vec![0xFF, 0xD8];
        // SOS header (len = 2 + 1 = 3)
        jpg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x03, 0x00]);
        // Scan data containing FF 00 (stuffed), FF D0 (RST0), FF FF D9 (fill + EOI)
        jpg.extend_from_slice(&[0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56, 0xFF, 0xFF, 0xD9]);
        jpg.extend_from_slice(b"REAL_TRAIL");

        let id = ArtifactId("A0001".to_string());
        let ident = identify(&jpg, "sos.jpg");
        let limits = Limits::for_mode(InvestigationMode::Default);
        let ctx = AnalyzerContext {
            id: &id,
            name: "sos.jpg",
            data: &jpg,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Default,
            limits: &limits,
        };
        let out = JpegAnalyzer.analyze(&ctx);
        assert!(out.extracted.iter().any(|e| e.data == b"REAL_TRAIL"));
    }

    #[test]
    fn parse_ifd_computes_next_ifd_with_full_entry_count() {
        let count = 130u16;
        let ifd_off = 8usize;
        let next_ifd_val = 0x1234_5678u32;
        let total = ifd_off + 2 + (count as usize) * 12 + 4;
        let mut tiff = vec![0u8; total];
        tiff[0..2].copy_from_slice(b"II");
        tiff[2..4].copy_from_slice(&42u16.to_le_bytes());
        tiff[4..8].copy_from_slice(&(ifd_off as u32).to_le_bytes());
        tiff[ifd_off..ifd_off + 2].copy_from_slice(&count.to_le_bytes());
        let next_off = ifd_off + 2 + (count as usize) * 12;
        tiff[next_off..next_off + 4].copy_from_slice(&next_ifd_val.to_le_bytes());

        let mut out = AnalyzerOutput::default();
        let got = parse_ifd(&tiff, ifd_off, true, "exif", 0, &mut out);
        assert_eq!(got, Some(next_ifd_val as usize));
    }

    #[test]
    fn all_zero_trailing_padding_after_eoi_is_info_not_high() {
        let mut jpg = vec![0xFF, 0xD8, 0xFF, 0xDA, 0x00, 0x04, 0x01, 0x00, 0xFF, 0xD9];
        jpg.extend_from_slice(&[0u8; 256]);
        let id = ArtifactId("A0001".to_string());
        let ident = identify(&jpg, "thumb.jpg");
        let limits = Limits::for_mode(InvestigationMode::Default);
        let ctx = AnalyzerContext {
            id: &id,
            name: "thumb.jpg",
            data: &jpg,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Default,
            limits: &limits,
        };
        let out = JpegAnalyzer.analyze(&ctx);
        assert!(
            out.extracted.is_empty(),
            "all-zero padding should not be extracted as trailing payload"
        );
        assert!(
            out.findings.iter().all(|f| f.severity == Severity::Info),
            "all-zero padding must not produce HIGH/MEDIUM findings: {:?}",
            out.findings
        );
    }
}
