use viewpoint_core::{
    Analyzer, AnalyzerContext, AnalyzerOutput, ExtractedArtifact, MetadataEntry, StructureNode,
    TransformationStep, UnresolvedDraft,
};

const MAX_CHUNKS: usize = 256;
const MAX_ID3_FRAMES: usize = 128;
const MAX_OGG_PAGES: usize = 64;

/// Metadata & container structure analyzer for WAV, AVI, MP3, FLAC, OGG, MP4/MOV/M4A, and MKV/WebM.
pub struct MediaAnalyzer;

impl Analyzer for MediaAnalyzer {
    fn name(&self) -> &'static str {
        "media"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        let d = ctx.data;
        is_riff_wav(d)
            || is_riff_avi(d)
            || is_flac(d)
            || is_ogg(d)
            || is_mp3(d)
            || is_isobmff_media(d)
            || is_ebml(d)
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        let mut out = AnalyzerOutput::default();
        let d = ctx.data;
        if is_riff_wav(d) {
            analyze_wav(d, ctx.name, &mut out);
        } else if is_riff_avi(d) {
            analyze_avi(d, ctx.name, &mut out);
        } else if is_flac(d) {
            analyze_flac(d, ctx.name, &mut out);
        } else if is_ogg(d) {
            analyze_ogg(d, ctx.name, &mut out);
        } else if is_isobmff_media(d) {
            analyze_isobmff(d, ctx.name, &mut out);
        } else if is_ebml(d) {
            analyze_ebml(d, &mut out);
        } else if is_mp3(d) {
            analyze_mp3(d, ctx.name, &mut out);
        }
        out
    }
}

fn is_riff_wav(d: &[u8]) -> bool {
    d.len() >= 12 && &d[0..4] == b"RIFF" && &d[8..12] == b"WAVE"
}

fn is_riff_avi(d: &[u8]) -> bool {
    d.len() >= 12 && &d[0..4] == b"RIFF" && &d[8..12] == b"AVI "
}

fn is_flac(d: &[u8]) -> bool {
    d.len() >= 4 && d.starts_with(b"fLaC")
}

fn is_ogg(d: &[u8]) -> bool {
    d.len() >= 4 && d.starts_with(b"OggS")
}

fn is_mp3(d: &[u8]) -> bool {
    if d.len() >= 10 && d.starts_with(b"ID3") {
        return true;
    }
    d.len() >= 4 && d[0] == 0xFF && (d[1] & 0xE0) == 0xE0
}

fn is_isobmff_media(d: &[u8]) -> bool {
    d.len() >= 12 && &d[4..8] == b"ftyp"
}

fn is_ebml(d: &[u8]) -> bool {
    d.len() >= 4 && d.starts_with(&[0x1A, 0x45, 0xDF, 0xA3])
}

fn analyze_wav(data: &[u8], root_name: &str, out: &mut AnalyzerOutput) {
    let riff_size = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;
    let container_end = riff_size.saturating_add(8).min(data.len());
    out.metadata.push(MetadataEntry {
        group: "wav".to_string(),
        key: "riff_size".to_string(),
        value: format!("{riff_size} bytes"),
        offset: Some(4),
    });

    let mut pos = 12usize;
    let mut byte_rate = 0u32;
    let mut data_size = 0u32;
    let mut fmt_info: Option<(u16, u16, u32, u16)> = None;
    let mut data_span: Option<(usize, usize)> = None;
    let mut chunks = 0usize;

    while pos + 8 <= container_end && chunks < MAX_CHUNKS {
        let id = &data[pos..pos + 4];
        let size = u32::from_le_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]])
            as usize;
        let payload_start = pos + 8;
        let payload_end = payload_start.saturating_add(size).min(container_end);
        let id_str = String::from_utf8_lossy(id).into_owned();

        if id == b"fmt " && payload_end - payload_start >= 16 {
            let fmt = &data[payload_start..payload_end];
            let audio_fmt = u16::from_le_bytes([fmt[0], fmt[1]]);
            let channels = u16::from_le_bytes([fmt[2], fmt[3]]);
            let sample_rate = u32::from_le_bytes([fmt[4], fmt[5], fmt[6], fmt[7]]);
            byte_rate = u32::from_le_bytes([fmt[8], fmt[9], fmt[10], fmt[11]]);
            let bits = u16::from_le_bytes([fmt[14], fmt[15]]);
            fmt_info = Some((audio_fmt, channels, sample_rate, bits));
            let fmt_name = match audio_fmt {
                1 => "PCM",
                3 => "IEEE Float",
                6 => "A-law",
                7 => "u-law",
                _ => "other",
            };
            out.metadata.push(MetadataEntry {
                group: "wav".to_string(),
                key: "format".to_string(),
                value: format!(
                    "{fmt_name} ({audio_fmt}), {channels}ch, {sample_rate} Hz, {bits}-bit"
                ),
                offset: Some(payload_start as u64),
            });
        } else if id == b"data" {
            data_size = size as u32;
            data_span = Some((payload_start, payload_end));
        } else if id == b"LIST" && payload_end - payload_start >= 4 {
            let list_type = &data[payload_start..payload_start + 4];
            if list_type == b"INFO" {
                parse_riff_info(&data[payload_start + 4..payload_end], "wav", out);
            }
        } else if (id == b"id3 " || id == b"ID3 ") && payload_end - payload_start >= 10 {
            analyze_mp3(&data[payload_start..payload_end], root_name, out);
        }

        out.structure.push(StructureNode {
            name: id_str,
            offset: pos as u64,
            size: size as u64,
            detail: "RIFF chunk".to_string(),
            status: Some(
                if payload_start.saturating_add(size) <= container_end {
                    "valid"
                } else {
                    "truncated"
                }
                .to_string(),
            ),
            children: Vec::new(),
        });

        pos = payload_start.saturating_add(size + (size & 1));
        chunks += 1;
    }

    if byte_rate > 0 && data_size > 0 {
        let secs = f64::from(data_size) / f64::from(byte_rate);
        out.metadata.push(MetadataEntry {
            group: "wav".to_string(),
            key: "duration_sec".to_string(),
            value: format!("{secs:.2}s"),
            offset: None,
        });
    }

    if let (Some((audio_fmt, channels, sample_rate, bits)), Some((ds, de))) = (fmt_info, data_span)
        && de > ds
    {
        crate::audio_forensics::analyze_pcm_wav(
            &data[ds..de],
            ds,
            root_name,
            crate::audio_forensics::PcmFormat {
                audio_fmt,
                channels,
                sample_rate,
                bits_per_sample: bits,
            },
            out,
        );
    }

    check_riff_trailing(data, riff_size, root_name, "wav_trailing", out);
}

fn analyze_avi(data: &[u8], root_name: &str, out: &mut AnalyzerOutput) {
    let riff_size = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;
    let container_end = riff_size.saturating_add(8).min(data.len());
    out.metadata.push(MetadataEntry {
        group: "avi".to_string(),
        key: "riff_size".to_string(),
        value: format!("{riff_size} bytes"),
        offset: Some(4),
    });

    let mut pos = 12usize;
    let mut chunks = 0usize;
    while pos + 8 <= container_end && chunks < MAX_CHUNKS {
        let id = &data[pos..pos + 4];
        let size = u32::from_le_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]])
            as usize;
        let payload_start = pos + 8;
        let payload_end = payload_start.saturating_add(size).min(container_end);
        let id_str = String::from_utf8_lossy(id).into_owned();

        if id == b"LIST" && payload_end - payload_start >= 4 {
            let ltype = &data[payload_start..payload_start + 4];
            if ltype == b"hdrl" {
                let hdr = &data[payload_start + 4..payload_end];
                if hdr.len() >= 48 && &hdr[0..4] == b"avih" {
                    let avih = &hdr[8..];
                    let total_frames = u32::from_le_bytes([avih[16], avih[17], avih[18], avih[19]]);
                    let streams = u32::from_le_bytes([avih[24], avih[25], avih[26], avih[27]]);
                    let width = u32::from_le_bytes([avih[32], avih[33], avih[34], avih[35]]);
                    let height = u32::from_le_bytes([avih[36], avih[37], avih[38], avih[39]]);
                    out.metadata.push(MetadataEntry {
                        group: "avi".to_string(),
                        key: "dimensions".to_string(),
                        value: format!("{width}x{height}"),
                        offset: Some((payload_start + 44) as u64),
                    });
                    out.metadata.push(MetadataEntry {
                        group: "avi".to_string(),
                        key: "streams".to_string(),
                        value: streams.to_string(),
                        offset: Some((payload_start + 36) as u64),
                    });
                    out.metadata.push(MetadataEntry {
                        group: "avi".to_string(),
                        key: "total_frames".to_string(),
                        value: total_frames.to_string(),
                        offset: Some((payload_start + 28) as u64),
                    });
                }
            } else if ltype == b"INFO" {
                parse_riff_info(&data[payload_start + 4..payload_end], "avi", out);
            }
        }

        out.structure.push(StructureNode {
            name: id_str,
            offset: pos as u64,
            size: size as u64,
            detail: "AVI chunk".to_string(),
            status: Some("valid".to_string()),
            children: Vec::new(),
        });

        pos = payload_start.saturating_add(size + (size & 1));
        chunks += 1;
    }

    check_riff_trailing(data, riff_size, root_name, "avi_trailing", out);
}

fn parse_riff_info(slice: &[u8], group: &str, out: &mut AnalyzerOutput) {
    let mut p = 0usize;
    let mut n = 0usize;
    while p + 8 <= slice.len() && n < 32 {
        let tag = String::from_utf8_lossy(&slice[p..p + 4]).into_owned();
        let len =
            u32::from_le_bytes([slice[p + 4], slice[p + 5], slice[p + 6], slice[p + 7]]) as usize;
        let start = p + 8;
        let end = start.saturating_add(len).min(slice.len());
        let val = String::from_utf8_lossy(&slice[start..end])
            .trim_end_matches('\0')
            .trim()
            .to_string();
        if !val.is_empty() {
            out.metadata.push(MetadataEntry {
                group: group.to_string(),
                key: format!("info_{tag}"),
                value: val,
                offset: None,
            });
        }
        p = start.saturating_add(len + (len & 1));
        n += 1;
    }
}

fn check_riff_trailing(
    data: &[u8],
    riff_size: usize,
    root_name: &str,
    method: &str,
    out: &mut AnalyzerOutput,
) {
    let expected_end = riff_size.saturating_add(8);
    if expected_end < data.len() && data.len() - expected_end >= 16 {
        let tail = &data[expected_end..];
        let name = format!("{root_name}.trailing_at_{expected_end}");
        out.extracted.push(ExtractedArtifact {
            name,
            data: tail.to_vec(),
            step: TransformationStep {
                method: method.to_string(),
                detail: format!("{} bytes appended after RIFF container", tail.len()),
                offset: Some(expected_end as u64),
                length: Some(tail.len() as u64),
            },
            is_decode_step: false,
        });
    }
}

fn analyze_flac(data: &[u8], root_name: &str, out: &mut AnalyzerOutput) {
    let mut pos = 4usize;
    let mut blocks = 0usize;
    while pos + 4 <= data.len() && blocks < 64 {
        let hdr = data[pos];
        let is_last = (hdr & 0x80) != 0;
        let btype = hdr & 0x7F;
        let len = (usize::from(data[pos + 1]) << 16)
            | (usize::from(data[pos + 2]) << 8)
            | usize::from(data[pos + 3]);
        let start = pos + 4;
        let end = start.saturating_add(len).min(data.len());
        let name = match btype {
            0 => "STREAMINFO",
            1 => "PADDING",
            2 => "APPLICATION",
            3 => "SEEKTABLE",
            4 => "VORBIS_COMMENT",
            5 => "CUESHEET",
            6 => "PICTURE",
            _ => "UNKNOWN",
        };

        if btype == 0 && end - start >= 34 {
            let si = &data[start..end];
            let sample_rate =
                (u32::from(si[10]) << 12) | (u32::from(si[11]) << 4) | (u32::from(si[12]) >> 4);
            let channels = ((si[12] >> 1) & 0x07) + 1;
            let bps = (((si[12] & 0x01) << 4) | (si[13] >> 4)) + 1;
            let total_samples = (u64::from(si[13] & 0x0F) << 32)
                | u64::from(u32::from_be_bytes([si[14], si[15], si[16], si[17]]));
            out.metadata.push(MetadataEntry {
                group: "flac".to_string(),
                key: "stream".to_string(),
                value: format!(
                    "{sample_rate} Hz, {channels}ch, {bps}-bit, {total_samples} samples"
                ),
                offset: Some(start as u64),
            });
            if sample_rate > 0 && total_samples > 0 {
                let secs = total_samples as f64 / f64::from(sample_rate);
                out.metadata.push(MetadataEntry {
                    group: "flac".to_string(),
                    key: "duration_sec".to_string(),
                    value: format!("{secs:.2}s"),
                    offset: None,
                });
            }
        } else if btype == 4 && end - start >= 8 {
            let vc = &data[start..end];
            let vendor_len = u32::from_le_bytes([vc[0], vc[1], vc[2], vc[3]]) as usize;
            if 4 + vendor_len + 4 <= vc.len() {
                let vendor = String::from_utf8_lossy(&vc[4..4 + vendor_len]).into_owned();
                if !vendor.is_empty() {
                    out.metadata.push(MetadataEntry {
                        group: "flac".to_string(),
                        key: "vendor".to_string(),
                        value: vendor,
                        offset: Some((start + 4) as u64),
                    });
                }
                let mut vp = 4 + vendor_len;
                let count =
                    u32::from_le_bytes([vc[vp], vc[vp + 1], vc[vp + 2], vc[vp + 3]]) as usize;
                vp += 4;
                for _ in 0..count.min(128) {
                    if vp + 4 > vc.len() {
                        break;
                    }
                    let clen =
                        u32::from_le_bytes([vc[vp], vc[vp + 1], vc[vp + 2], vc[vp + 3]]) as usize;
                    vp += 4;
                    if vp.saturating_add(clen) > vc.len() {
                        break;
                    }
                    let comment = String::from_utf8_lossy(&vc[vp..vp + clen]).into_owned();
                    if let Some((k, v)) = comment.split_once('=') {
                        let kl = k.to_ascii_lowercase();
                        out.metadata.push(MetadataEntry {
                            group: "flac".to_string(),
                            key: kl.clone(),
                            value: v.to_string(),
                            offset: Some((start + vp) as u64),
                        });
                        if kl == "lyrics" && !v.is_empty() {
                            out.extracted.push(ExtractedArtifact {
                                name: format!("{root_name}.lyrics.txt"),
                                data: v.as_bytes().to_vec(),
                                step: TransformationStep {
                                    method: "flac_lyrics".to_string(),
                                    detail: "FLAC Vorbis LYRICS comment".to_string(),
                                    offset: Some((start + vp) as u64),
                                    length: Some(v.len() as u64),
                                },
                                is_decode_step: false,
                            });
                        }
                    }
                    vp += clen;
                }
            }
        } else if btype == 6 && end - start >= 32 {
            // FLAC METADATA_BLOCK_PICTURE (cover art)
            parse_flac_picture(&data[start..end], root_name, start as u64, out);
        }

        out.structure.push(StructureNode {
            name: name.to_string(),
            offset: pos as u64,
            size: len as u64,
            detail: format!("type={btype} last={is_last}"),
            status: Some("valid".to_string()),
            children: Vec::new(),
        });

        pos = start.saturating_add(len);
        blocks += 1;
        if is_last {
            break;
        }
    }
}

fn parse_flac_picture(pic: &[u8], root_name: &str, base_off: u64, out: &mut AnalyzerOutput) {
    let mut p = 4usize; // skip picture_type (4)
    if p + 4 > pic.len() {
        return;
    }
    let mime_len = u32::from_be_bytes([pic[p], pic[p + 1], pic[p + 2], pic[p + 3]]) as usize;
    p += 4;
    if p.saturating_add(mime_len) + 4 > pic.len() {
        return;
    }
    let mime = String::from_utf8_lossy(&pic[p..p + mime_len]).into_owned();
    p += mime_len;
    let desc_len = u32::from_be_bytes([pic[p], pic[p + 1], pic[p + 2], pic[p + 3]]) as usize;
    p += 4;
    if p.saturating_add(desc_len) + 20 > pic.len() {
        return;
    }
    p += desc_len;
    // Skip width(4), height(4), depth(4), colors(4)
    p += 16;
    let img_len = u32::from_be_bytes([pic[p], pic[p + 1], pic[p + 2], pic[p + 3]]) as usize;
    p += 4;
    if img_len == 0 || img_len > 4 * 1024 * 1024 || p.saturating_add(img_len) > pic.len() {
        return;
    }
    let ext = image_ext_for_mime(&mime);
    out.metadata.push(MetadataEntry {
        group: "flac".to_string(),
        key: "cover_art".to_string(),
        value: format!("{mime} ({img_len} bytes)"),
        offset: Some(base_off),
    });
    out.extracted.push(ExtractedArtifact {
        name: format!("{root_name}.cover.{ext}"),
        data: pic[p..p + img_len].to_vec(),
        step: TransformationStep {
            method: "flac_picture".to_string(),
            detail: format!("FLAC embedded cover art ({mime})"),
            offset: Some(base_off + p as u64),
            length: Some(img_len as u64),
        },
        is_decode_step: false,
    });
}

fn image_ext_for_mime(mime: &str) -> &'static str {
    let m = mime.to_ascii_lowercase();
    if m.contains("png") {
        "png"
    } else if m.contains("jpeg") || m.contains("jpg") {
        "jpg"
    } else if m.contains("webp") {
        "webp"
    } else if m.contains("gif") {
        "gif"
    } else {
        "bin"
    }
}

fn analyze_ogg(data: &[u8], root_name: &str, out: &mut AnalyzerOutput) {
    let mut pos = 0usize;
    let mut pages = 0usize;
    while pos + 27 <= data.len() && pages < MAX_OGG_PAGES {
        if &data[pos..pos + 4] != b"OggS" {
            break;
        }
        let header_type = data[pos + 5];
        let serial = u32::from_le_bytes([
            data[pos + 14],
            data[pos + 15],
            data[pos + 16],
            data[pos + 17],
        ]);
        let seq = u32::from_le_bytes([
            data[pos + 18],
            data[pos + 19],
            data[pos + 20],
            data[pos + 21],
        ]);
        let segs = usize::from(data[pos + 26]);
        let seg_tbl_end = pos + 27 + segs;
        if seg_tbl_end > data.len() {
            break;
        }
        let body_len: usize = data[pos + 27..seg_tbl_end]
            .iter()
            .map(|&b| usize::from(b))
            .sum();
        let body_start = seg_tbl_end;
        let body_end = body_start.saturating_add(body_len).min(data.len());

        if pages == 0 && body_end > body_start {
            let body = &data[body_start..body_end];
            let codec = if body.starts_with(b"OpusHead") {
                "Opus"
            } else if body.starts_with(b"\x01vorbis") {
                "Vorbis"
            } else if body.starts_with(b"\x7fFLAC") {
                "FLAC"
            } else if body.starts_with(b"Speex   ") {
                "Speex"
            } else if body.starts_with(b"\x80theora") {
                "Theora"
            } else {
                "unknown"
            };
            out.metadata.push(MetadataEntry {
                group: "ogg".to_string(),
                key: "codec".to_string(),
                value: codec.to_string(),
                offset: Some(body_start as u64),
            });
            out.metadata.push(MetadataEntry {
                group: "ogg".to_string(),
                key: "serial".to_string(),
                value: format!("0x{serial:08x}"),
                offset: Some((pos + 14) as u64),
            });
        } else if (pages == 1 || pages == 2) && body_end > body_start {
            let body = &data[body_start..body_end];
            let vc_slice = body
                .strip_prefix(b"\x03vorbis")
                .or_else(|| body.strip_prefix(b"OpusTags"));
            if let Some(vc) = vc_slice
                && vc.len() >= 8
            {
                let vendor_len = u32::from_le_bytes([vc[0], vc[1], vc[2], vc[3]]) as usize;
                if 4 + vendor_len + 4 <= vc.len() {
                    let vendor = String::from_utf8_lossy(&vc[4..4 + vendor_len]).into_owned();
                    if !vendor.is_empty() {
                        out.metadata.push(MetadataEntry {
                            group: "ogg".to_string(),
                            key: "vendor".to_string(),
                            value: vendor,
                            offset: Some(body_start as u64),
                        });
                    }
                    let mut vp = 4 + vendor_len;
                    let count =
                        u32::from_le_bytes([vc[vp], vc[vp + 1], vc[vp + 2], vc[vp + 3]]) as usize;
                    vp += 4;
                    for _ in 0..count.min(64) {
                        if vp + 4 > vc.len() {
                            break;
                        }
                        let clen = u32::from_le_bytes([vc[vp], vc[vp + 1], vc[vp + 2], vc[vp + 3]])
                            as usize;
                        vp += 4;
                        if vp.saturating_add(clen) > vc.len() {
                            break;
                        }
                        let comment = String::from_utf8_lossy(&vc[vp..vp + clen]).into_owned();
                        if let Some((k, v)) = comment.split_once('=') {
                            let kl = k.to_ascii_lowercase();
                            out.metadata.push(MetadataEntry {
                                group: "ogg".to_string(),
                                key: kl.clone(),
                                value: v.to_string(),
                                offset: Some((body_start + vp) as u64),
                            });
                            if kl == "lyrics" && !v.is_empty() {
                                out.extracted.push(ExtractedArtifact {
                                    name: format!("{root_name}.lyrics.txt"),
                                    data: v.as_bytes().to_vec(),
                                    step: TransformationStep {
                                        method: "ogg_lyrics".to_string(),
                                        detail: "OGG Vorbis LYRICS comment".to_string(),
                                        offset: Some((body_start + vp) as u64),
                                        length: Some(v.len() as u64),
                                    },
                                    is_decode_step: false,
                                });
                            }
                        }
                        vp += clen;
                    }
                }
            }
        }

        if pages < 16 {
            out.structure.push(StructureNode {
                name: format!("ogg_page_{seq}"),
                offset: pos as u64,
                size: (body_end - pos) as u64,
                detail: format!("flags=0x{header_type:02x} body={body_len}B"),
                status: Some("valid".to_string()),
                children: Vec::new(),
            });
        }

        pos = body_end;
        pages += 1;
    }

    out.metadata.push(MetadataEntry {
        group: "ogg".to_string(),
        key: "pages_scanned".to_string(),
        value: pages.to_string(),
        offset: None,
    });
}

fn decode_id3_text(payload: &[u8]) -> String {
    if payload.len() <= 1 {
        return String::new();
    }
    let encoding = payload[0];
    let body = &payload[1..];
    let raw = match encoding {
        // UTF-16 with BOM
        1 => {
            if body.len() >= 2 && body[0] == 0xFE && body[1] == 0xFF {
                decode_utf16_bytes(&body[2..], false)
            } else if body.len() >= 2 && body[0] == 0xFF && body[1] == 0xFE {
                decode_utf16_bytes(&body[2..], true)
            } else {
                decode_utf16_bytes(body, true)
            }
        }
        // UTF-16BE without BOM
        2 => decode_utf16_bytes(body, false),
        // ISO-8859-1 (0) or UTF-8 (3)
        _ => String::from_utf8_lossy(body).into_owned(),
    };
    raw.trim_matches('\0').to_string()
}

fn decode_utf16_bytes(bytes: &[u8], little_endian: bool) -> String {
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let u = if little_endian {
            u16::from_le_bytes([pair[0], pair[1]])
        } else {
            u16::from_be_bytes([pair[0], pair[1]])
        };
        if u == 0 {
            break;
        }
        units.push(u);
    }
    String::from_utf16_lossy(&units)
}

fn analyze_mp3(data: &[u8], root_name: &str, out: &mut AnalyzerOutput) {
    let mut audio_off = 0usize;
    if data.len() >= 10 && data.starts_with(b"ID3") {
        let ver_major = data[3];
        let ver_minor = data[4];
        let tag_size = ((usize::from(data[6] & 0x7F)) << 21)
            | ((usize::from(data[7] & 0x7F)) << 14)
            | ((usize::from(data[8] & 0x7F)) << 7)
            | usize::from(data[9] & 0x7F);
        out.metadata.push(MetadataEntry {
            group: "mp3".to_string(),
            key: "id3v2_version".to_string(),
            value: format!("2.{ver_major}.{ver_minor} ({tag_size} bytes)"),
            offset: Some(0),
        });
        let tag_end = 10usize.saturating_add(tag_size).min(data.len());
        audio_off = tag_end;

        let mut p = 10usize;
        let mut frames = 0usize;
        while p.saturating_add(10) <= tag_end && frames < MAX_ID3_FRAMES {
            if data[p] == 0 {
                break;
            }
            let fid = String::from_utf8_lossy(&data[p..p + 4]).into_owned();
            let fsize = if ver_major >= 4 {
                ((usize::from(data[p + 4] & 0x7F)) << 21)
                    | ((usize::from(data[p + 5] & 0x7F)) << 14)
                    | ((usize::from(data[p + 6] & 0x7F)) << 7)
                    | usize::from(data[p + 7] & 0x7F)
            } else {
                u32::from_be_bytes([data[p + 4], data[p + 5], data[p + 6], data[p + 7]]) as usize
            };
            let Some(frame_end) = p.checked_add(10).and_then(|v| v.checked_add(fsize)) else {
                break;
            };
            if fsize == 0 || frame_end > tag_end {
                break;
            }
            if fid.starts_with('T') {
                let payload = &data[p + 10..frame_end];
                let text = decode_id3_text(payload);
                if !text.is_empty() {
                    out.metadata.push(MetadataEntry {
                        group: "id3v2".to_string(),
                        key: fid,
                        value: text,
                        offset: Some(p as u64),
                    });
                }
            } else if fid == "COMM" && frame_end - (p + 10) > 4 {
                let payload = &data[p + 10..frame_end];
                let enc = payload[0];
                let rest = &payload[4..]; // skip encoding(1) + lang(3)
                let text = decode_id3_text_with_enc(enc, rest);
                if !text.is_empty() {
                    out.metadata.push(MetadataEntry {
                        group: "id3v2".to_string(),
                        key: "COMM".to_string(),
                        value: text,
                        offset: Some(p as u64),
                    });
                }
            } else if fid == "USLT" && frame_end - (p + 10) > 4 {
                let payload = &data[p + 10..frame_end];
                let enc = payload[0];
                let rest = &payload[4..];
                let text = decode_id3_text_with_enc(enc, rest);
                if !text.is_empty() {
                    out.metadata.push(MetadataEntry {
                        group: "id3v2".to_string(),
                        key: "USLT".to_string(),
                        value: format!("{} bytes (extracted)", text.len()),
                        offset: Some(p as u64),
                    });
                    out.extracted.push(ExtractedArtifact {
                        name: format!("{root_name}.lyrics.txt"),
                        data: text.into_bytes(),
                        step: TransformationStep {
                            method: "id3v2_uslt".to_string(),
                            detail: "ID3v2 USLT unsynchronized lyrics".to_string(),
                            offset: Some(p as u64),
                            length: Some(fsize as u64),
                        },
                        is_decode_step: false,
                    });
                }
            } else if fid == "APIC" && frame_end - (p + 10) > 4 {
                parse_id3_apic(&data[p + 10..frame_end], root_name, p as u64, out);
            } else if fid.starts_with('W') && frame_end > p + 10 {
                let url = String::from_utf8_lossy(&data[p + 10..frame_end])
                    .trim_matches('\0')
                    .trim()
                    .to_string();
                if !url.is_empty() {
                    out.metadata.push(MetadataEntry {
                        group: "id3v2".to_string(),
                        key: fid,
                        value: url,
                        offset: Some(p as u64),
                    });
                }
            }
            p = frame_end;
            frames += 1;
        }
    }

    // Parse ID3v1 trailer if present (last 128 bytes starting with "TAG")
    if data.len() >= 128 {
        let v1 = &data[data.len() - 128..];
        if &v1[0..3] == b"TAG" {
            let base = (data.len() - 128) as u64;
            for (slice, key, off_add) in [
                (&v1[3..33], "title", 3u64),
                (&v1[33..63], "artist", 33),
                (&v1[63..93], "album", 63),
                (&v1[93..97], "year", 93),
                (&v1[97..125], "comment", 97),
            ] {
                let val = String::from_utf8_lossy(slice)
                    .trim_end_matches(['\0', ' '])
                    .to_string();
                if !val.is_empty() {
                    out.metadata.push(MetadataEntry {
                        group: "id3v1".to_string(),
                        key: key.to_string(),
                        value: val,
                        offset: Some(base + off_add),
                    });
                }
            }
            if v1[127] != 255 {
                out.metadata.push(MetadataEntry {
                    group: "id3v1".to_string(),
                    key: "genre_id".to_string(),
                    value: v1[127].to_string(),
                    offset: Some(base + 127),
                });
            }
        }
    }

    if audio_off + 4 <= data.len()
        && data[audio_off] == 0xFF
        && (data[audio_off + 1] & 0xE0) == 0xE0
    {
        let b1 = data[audio_off + 1];
        let b2 = data[audio_off + 2];
        let mpeg_ver = match (b1 >> 3) & 0x03 {
            3 => "MPEG1",
            2 => "MPEG2",
            0 => "MPEG2.5",
            _ => "reserved",
        };
        let layer = match (b1 >> 1) & 0x03 {
            3 => "Layer I",
            2 => "Layer II",
            1 => "Layer III",
            _ => "reserved",
        };
        let br_idx = usize::from((b2 >> 4) & 0x0F);
        let sr_idx = usize::from((b2 >> 2) & 0x03);
        let mpeg1_l3_br = [
            0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0,
        ];
        let mpeg1_sr = [44100, 48000, 32000, 0];
        let br = if mpeg_ver == "MPEG1" && layer == "Layer III" {
            mpeg1_l3_br[br_idx]
        } else {
            0
        };
        let sr = if mpeg_ver == "MPEG1" {
            mpeg1_sr[sr_idx]
        } else {
            0
        };
        out.metadata.push(MetadataEntry {
            group: "mp3".to_string(),
            key: "frame_header".to_string(),
            value: format!("{mpeg_ver} {layer}, {br} kbps, {sr} Hz"),
            offset: Some(audio_off as u64),
        });
    }
}

fn analyze_isobmff(data: &[u8], root_name: &str, out: &mut AnalyzerOutput) {
    let mut pos = 0usize;
    let mut boxes = 0usize;
    let mut last_box_end = 0usize;

    while pos + 8 <= data.len() && boxes < MAX_CHUNKS {
        let size32 = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        let btype = &data[pos + 4..pos + 8];
        let type_str = String::from_utf8_lossy(btype).into_owned();
        let (box_size, hdr_len) = if size32 == 1 {
            if pos + 16 > data.len() {
                break;
            }
            let s64 = u64::from_be_bytes([
                data[pos + 8],
                data[pos + 9],
                data[pos + 10],
                data[pos + 11],
                data[pos + 12],
                data[pos + 13],
                data[pos + 14],
                data[pos + 15],
            ]);
            (s64 as usize, 16usize)
        } else if size32 == 0 {
            (data.len() - pos, 8usize)
        } else {
            (size32 as usize, 8usize)
        };

        if box_size < hdr_len {
            out.unresolved.push(UnresolvedDraft {
                reason: format!(
                    "Invalid ISOBMFF box '{type_str}' size ({box_size}) at offset {pos}"
                ),
                offset: Some(pos as u64),
                limit_hit: false,
            });
            break;
        }
        if pos.saturating_add(box_size) > data.len() {
            out.unresolved.push(UnresolvedDraft {
                reason: format!(
                    "Truncated ISOBMFF box '{type_str}' at offset {pos} (declared {box_size} bytes, {} remaining)",
                    data.len().saturating_sub(pos)
                ),
                offset: Some(pos as u64),
                limit_hit: false,
            });
        }
        let end = pos.saturating_add(box_size).min(data.len());
        let body = &data[pos + hdr_len..end];

        if btype == b"pssh"
            || memchr::memmem::find(body, b"sinf").is_some()
            || memchr::memmem::find(body, b"encv").is_some()
            || memchr::memmem::find(body, b"enca").is_some()
            || memchr::memmem::find(body, b"drms").is_some()
            || memchr::memmem::find(body, b"drmi").is_some()
        {
            out.unresolved.push(UnresolvedDraft {
                reason: "ISOBMFF/MP4 contains encrypted or DRM-protected media streams (sinf/encv/enca/drms/drmi/pssh)".to_string(),
                offset: Some(pos as u64),
                limit_hit: false,
            });
        }

        if btype == b"ftyp" && body.len() >= 8 {
            let major = String::from_utf8_lossy(&body[0..4]).into_owned();
            let minor = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
            out.metadata.push(MetadataEntry {
                group: "isobmff".to_string(),
                key: "major_brand".to_string(),
                value: format!("{major} (minor={minor})"),
                offset: Some((pos + hdr_len) as u64),
            });
            let mut brands = Vec::new();
            let mut bp = 8usize;
            while bp + 4 <= body.len() && brands.len() < 12 {
                brands.push(String::from_utf8_lossy(&body[bp..bp + 4]).into_owned());
                bp += 4;
            }
            if !brands.is_empty() {
                out.metadata.push(MetadataEntry {
                    group: "isobmff".to_string(),
                    key: "compatible_brands".to_string(),
                    value: brands.join(", "),
                    offset: Some((pos + hdr_len + 8) as u64),
                });
            }
        } else if btype == b"moov" {
            // Peek for mvhd child
            if let Some(mvhd) = find_subbox(body, b"mvhd")
                && mvhd.len() >= 20
            {
                let ver = mvhd[0];
                let (timescale, duration) = if ver == 0 && mvhd.len() >= 20 {
                    (
                        u32::from_be_bytes([mvhd[12], mvhd[13], mvhd[14], mvhd[15]]),
                        u64::from(u32::from_be_bytes([mvhd[16], mvhd[17], mvhd[18], mvhd[19]])),
                    )
                } else if ver == 1 && mvhd.len() >= 32 {
                    (
                        u32::from_be_bytes([mvhd[20], mvhd[21], mvhd[22], mvhd[23]]),
                        u64::from_be_bytes([
                            mvhd[24], mvhd[25], mvhd[26], mvhd[27], mvhd[28], mvhd[29], mvhd[30],
                            mvhd[31],
                        ]),
                    )
                } else {
                    (0, 0)
                };
                if timescale > 0 {
                    let secs = duration as f64 / f64::from(timescale);
                    out.metadata.push(MetadataEntry {
                        group: "isobmff".to_string(),
                        key: "duration_sec".to_string(),
                        value: format!("{secs:.2}s"),
                        offset: Some(pos as u64),
                    });
                }
            }
            // Extract MP4/MOV udta atoms: GPS (©xyz), meta/ilst tags, cover art (covr), lyrics (©lyr).
            if let Some(udta) = find_subbox(body, b"udta") {
                parse_mp4_udta(udta, root_name, pos as u64, out);
            }
        }

        out.structure.push(StructureNode {
            name: type_str,
            offset: pos as u64,
            size: (end - pos) as u64,
            detail: "ISOBMFF box".to_string(),
            status: Some("valid".to_string()),
            children: Vec::new(),
        });

        last_box_end = end;
        pos = end;
        boxes += 1;
    }

    if last_box_end < data.len() && data.len() - last_box_end >= 16 {
        let tail = &data[last_box_end..];
        let name = format!("{root_name}.trailing_at_{last_box_end}");
        out.extracted.push(ExtractedArtifact {
            name,
            data: tail.to_vec(),
            step: TransformationStep {
                method: "isobmff_trailing".to_string(),
                detail: format!("{} bytes appended after last ISOBMFF box", tail.len()),
                offset: Some(last_box_end as u64),
                length: Some(tail.len() as u64),
            },
            is_decode_step: false,
        });
    }
}

fn decode_id3_text_with_enc(encoding: u8, body: &[u8]) -> String {
    let raw = match encoding {
        1 => {
            if body.len() >= 2 && body[0] == 0xFE && body[1] == 0xFF {
                decode_utf16_bytes(&body[2..], false)
            } else if body.len() >= 2 && body[0] == 0xFF && body[1] == 0xFE {
                decode_utf16_bytes(&body[2..], true)
            } else {
                decode_utf16_bytes(body, true)
            }
        }
        2 => decode_utf16_bytes(body, false),
        _ => String::from_utf8_lossy(body).into_owned(),
    };
    raw.trim_matches('\0').trim().to_string()
}

fn parse_id3_apic(payload: &[u8], root_name: &str, base_off: u64, out: &mut AnalyzerOutput) {
    let enc = payload[0];
    let rest = &payload[1..];
    let Some(mime_end) = rest.iter().position(|&b| b == 0) else {
        return;
    };
    let mime = String::from_utf8_lossy(&rest[..mime_end]).into_owned();
    let after_mime = rest.get(mime_end + 2..).unwrap_or(&[]); // skip NUL + pic_type(1)
    let img_start = if enc == 1 || enc == 2 {
        after_mime
            .windows(2)
            .position(|w| w == [0, 0])
            .map(|p| p + 2)
    } else {
        after_mime.iter().position(|&b| b == 0).map(|p| p + 1)
    };
    let Some(istart) = img_start else {
        return;
    };
    let img = &after_mime[istart..];
    if img.is_empty() || img.len() > 4 * 1024 * 1024 {
        return;
    }
    let ext = image_ext_for_mime(&mime);
    out.metadata.push(MetadataEntry {
        group: "id3v2".to_string(),
        key: "APIC".to_string(),
        value: format!("{mime} ({} bytes)", img.len()),
        offset: Some(base_off),
    });
    out.extracted.push(ExtractedArtifact {
        name: format!("{root_name}.cover.{ext}"),
        data: img.to_vec(),
        step: TransformationStep {
            method: "id3v2_apic".to_string(),
            detail: format!("ID3v2 APIC cover art ({mime})"),
            offset: Some(base_off),
            length: Some(img.len() as u64),
        },
        is_decode_step: false,
    });
}

fn find_subbox<'a>(parent: &'a [u8], target: &[u8; 4]) -> Option<&'a [u8]> {
    let mut p = 0usize;
    while p + 8 <= parent.len() {
        let sz =
            u32::from_be_bytes([parent[p], parent[p + 1], parent[p + 2], parent[p + 3]]) as usize;
        if sz < 8 || p + sz > parent.len() {
            break;
        }
        if &parent[p + 4..p + 8] == target {
            return Some(&parent[p + 8..p + sz]);
        }
        p += sz;
    }
    None
}

fn parse_mp4_udta(udta: &[u8], root_name: &str, base_off: u64, out: &mut AnalyzerOutput) {
    // Direct ©xyz ISO-6709 GPS coordinates inside udta (common in phone-recorded MP4/MOV).
    if let Some(xyz) = find_subbox(udta, b"\xa9xyz")
        && xyz.len() >= 4
    {
        let str_len = u16::from_be_bytes([xyz[0], xyz[1]]) as usize;
        let start = 4usize.min(xyz.len());
        let end = start.saturating_add(str_len).min(xyz.len());
        let val = String::from_utf8_lossy(&xyz[start..end])
            .trim_matches('\0')
            .trim()
            .to_string();
        if !val.is_empty() {
            out.metadata.push(MetadataEntry {
                group: "isobmff_gps".to_string(),
                key: "iso6709".to_string(),
                value: val,
                offset: Some(base_off),
            });
        }
    }
    // meta box (4-byte fullbox version/flags before child boxes) -> ilst
    if let Some(meta) = find_subbox(udta, b"meta")
        && meta.len() > 4
        && let Some(ilst) = find_subbox(&meta[4..], b"ilst")
    {
        let mut p = 0usize;
        let mut atoms = 0usize;
        while p + 8 <= ilst.len() && atoms < 64 {
            let sz = u32::from_be_bytes([ilst[p], ilst[p + 1], ilst[p + 2], ilst[p + 3]]) as usize;
            if sz < 8 || p + sz > ilst.len() {
                break;
            }
            let atom = &ilst[p + 4..p + 8];
            let abody = &ilst[p + 8..p + sz];
            if let Some(data_box) = find_subbox(abody, b"data")
                && data_box.len() > 8
            {
                let payload = &data_box[8..];
                if atom == b"covr" && !payload.is_empty() && payload.len() <= 4 * 1024 * 1024 {
                    let ext = if payload.starts_with(b"\x89PNG") {
                        "png"
                    } else if payload.starts_with(b"\xFF\xD8\xFF") {
                        "jpg"
                    } else {
                        "bin"
                    };
                    out.metadata.push(MetadataEntry {
                        group: "isobmff_tag".to_string(),
                        key: "cover_art".to_string(),
                        value: format!("{} bytes", payload.len()),
                        offset: Some(base_off + p as u64),
                    });
                    out.extracted.push(ExtractedArtifact {
                        name: format!("{root_name}.cover.{ext}"),
                        data: payload.to_vec(),
                        step: TransformationStep {
                            method: "mp4_covr".to_string(),
                            detail: "MP4 embedded cover art (covr atom)".to_string(),
                            offset: Some(base_off + p as u64),
                            length: Some(payload.len() as u64),
                        },
                        is_decode_step: false,
                    });
                } else {
                    let key = match atom {
                        b"\xa9nam" => "title",
                        b"\xa9ART" => "artist",
                        b"aART" => "album_artist",
                        b"\xa9alb" => "album",
                        b"\xa9day" => "date",
                        b"\xa9gen" => "genre",
                        b"\xa9too" => "encoder",
                        b"\xa9cmt" => "comment",
                        b"\xa9lyr" => "lyrics",
                        b"\xa9wrt" => "composer",
                        b"\xa9xyz" => "gps_iso6709",
                        _ => "",
                    };
                    if !key.is_empty() {
                        let val = String::from_utf8_lossy(payload)
                            .trim_matches('\0')
                            .trim()
                            .to_string();
                        if !val.is_empty() {
                            out.metadata.push(MetadataEntry {
                                group: "isobmff_tag".to_string(),
                                key: key.to_string(),
                                value: val.clone(),
                                offset: Some(base_off + p as u64),
                            });
                            if key == "lyrics" {
                                out.extracted.push(ExtractedArtifact {
                                    name: format!("{root_name}.lyrics.txt"),
                                    data: val.into_bytes(),
                                    step: TransformationStep {
                                        method: "mp4_lyrics".to_string(),
                                        detail: "MP4 ©lyr lyrics atom".to_string(),
                                        offset: Some(base_off + p as u64),
                                        length: None,
                                    },
                                    is_decode_step: false,
                                });
                            }
                        }
                    }
                }
            }
            p += sz;
            atoms += 1;
        }
    }
}

fn analyze_ebml(data: &[u8], out: &mut AnalyzerOutput) {
    // Parse EBML DocType ("matroska" or "webm") within the EBML header window
    let hdr_window = &data[..data.len().min(128)];
    if let Some(pos) = memchr::memmem::find(hdr_window, &[0x42, 0x82])
        && let Some((len, start)) = read_ebml_vint(hdr_window, pos + 2)
    {
        let end = start.saturating_add(len as usize).min(hdr_window.len());
        let doctype = String::from_utf8_lossy(&hdr_window[start..end])
            .trim_matches('\0')
            .to_string();
        out.metadata.push(MetadataEntry {
            group: "ebml".to_string(),
            key: "doctype".to_string(),
            value: doctype,
            offset: Some(start as u64),
        });
    }

    // Record top-level EBML header size
    if let Some((hdr_size, hdr_start)) = read_ebml_vint(data, 4) {
        out.structure.push(StructureNode {
            name: "EBML_Header".to_string(),
            offset: 0,
            size: hdr_start as u64 + hdr_size,
            detail: format!("payload={hdr_size}B"),
            status: Some("valid".to_string()),
            children: Vec::new(),
        });
    }

    // Scan for key Matroska/WebM top-level element IDs
    let markers: &[(&[u8], &str)] = &[
        (&[0x18, 0x53, 0x80, 0x67], "Segment"),
        (&[0x15, 0x49, 0xA9, 0x66], "Info"),
        (&[0x16, 0x54, 0xAE, 0x6B], "Tracks"),
        (&[0x19, 0x41, 0xA4, 0x69], "Attachments"),
    ];
    let scan = &data[..data.len().min(65536)];
    for (sig, name) in markers {
        if let Some(off) = memchr::memmem::find(scan, sig) {
            out.structure.push(StructureNode {
                name: (*name).to_string(),
                offset: off as u64,
                size: 0,
                detail: "EBML element".to_string(),
                status: Some("valid".to_string()),
                children: Vec::new(),
            });
        }
    }
}

fn read_ebml_vint(data: &[u8], pos: usize) -> Option<(u64, usize)> {
    let &first = data.get(pos)?;
    if first == 0 {
        return None;
    }
    let width = first.leading_zeros() as usize + 1;
    if width > 8 || pos + width > data.len() {
        return None;
    }
    let mask = 0xFFu8 >> width;
    let mut val = u64::from(first & mask);
    for &b in &data[pos + 1..pos + width] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, pos + width))
}

#[cfg(test)]
mod tests {
    use super::*;
    use viewpoint_core::Severity;

    #[test]
    fn parses_clean_wav_and_extracts_trailing() {
        let mut wav = Vec::new();
        let fmt_chunk = [
            1, 0, // PCM
            2, 0, // 2 channels
            0x44, 0xAC, 0x00, 0x00, // 44100 Hz
            0x10, 0xB1, 0x02, 0x00, // 176400 B/s
            4, 0, // block align
            16, 0, // 16-bit
        ];
        let audio = vec![0u8; 1764]; // 0.01s
        let riff_size = 4 + (8 + fmt_chunk.len()) + (8 + audio.len());
        wav.extend_from_slice(b"RIFF");
        wav.extend_from_slice(&(riff_size as u32).to_le_bytes());
        wav.extend_from_slice(b"WAVE");
        wav.extend_from_slice(b"fmt ");
        wav.extend_from_slice(&(fmt_chunk.len() as u32).to_le_bytes());
        wav.extend_from_slice(&fmt_chunk);
        wav.extend_from_slice(b"data");
        wav.extend_from_slice(&(audio.len() as u32).to_le_bytes());
        wav.extend_from_slice(&audio);

        let mut out = AnalyzerOutput::default();
        analyze_wav(&wav, "clean.wav", &mut out);
        assert!(out.metadata.iter().any(|m| m.value.contains("44100 Hz")));
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "duration_sec" && m.value == "0.01s")
        );
        assert!(!out.findings.iter().any(|f| f.severity >= Severity::High));

        // Append trailing payload
        wav.extend_from_slice(b"FLAG{wav_trailing_payload}");
        let mut out2 = AnalyzerOutput::default();
        analyze_wav(&wav, "stego.wav", &mut out2);
        assert!(
            out2.extracted
                .iter()
                .any(|e| e.data == b"FLAG{wav_trailing_payload}")
        );
    }

    #[test]
    fn parses_clean_mp4_ftyp_and_mvhd() {
        let mut mvhd = vec![0u8; 28];
        mvhd[0] = 0; // version 0
        mvhd[12..16].copy_from_slice(&1000u32.to_be_bytes()); // timescale=1000
        mvhd[16..20].copy_from_slice(&5000u32.to_be_bytes()); // duration=5000 (5.00s)

        let mut mp4 = Vec::new();
        // ftyp box (20 bytes)
        mp4.extend_from_slice(&20u32.to_be_bytes());
        mp4.extend_from_slice(b"ftypisom");
        mp4.extend_from_slice(&512u32.to_be_bytes());
        mp4.extend_from_slice(b"mp41");
        // moov box wrapping mvhd
        let moov_size = 8 + 8 + mvhd.len();
        mp4.extend_from_slice(&(moov_size as u32).to_be_bytes());
        mp4.extend_from_slice(b"moov");
        mp4.extend_from_slice(&((8 + mvhd.len()) as u32).to_be_bytes());
        mp4.extend_from_slice(b"mvhd");
        mp4.extend_from_slice(&mvhd);

        let mut out = AnalyzerOutput::default();
        analyze_isobmff(&mp4, "video.mp4", &mut out);
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "major_brand" && m.value.contains("isom"))
        );
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "duration_sec" && m.value == "5.00s")
        );
        assert!(!out.findings.iter().any(|f| f.severity >= Severity::High));
    }

    #[test]
    fn parses_flac_mp3_ogg_and_webm_cleanly() {
        // FLAC
        let mut flac = b"fLaC".to_vec();
        flac.extend_from_slice(&[0x80, 0x00, 0x00, 0x22]); // last=1, STREAMINFO, 34 bytes
        let mut si = vec![0u8; 34];
        // 44100 Hz (0x0AC44) in bits 0..20 of si[10..13], 2ch (1) in bits 20..23, 16-bit (15)
        si[10] = 0x0A;
        si[11] = 0xC4;
        si[12] = 0x42; // low nibble 4, channels=1 (2ch), bps high=0
        si[13] = 0xF0; // bps low=15 (16-bit)
        flac.extend_from_slice(&si);
        let mut out_flac = AnalyzerOutput::default();
        analyze_flac(&flac, "test.flac", &mut out_flac);
        assert!(
            out_flac
                .metadata
                .iter()
                .any(|m| m.value.contains("44100 Hz"))
        );

        // MP3 with ID3v2.3 TIT2
        let mut mp3 = Vec::new();
        mp3.extend_from_slice(b"ID3\x03\x00\x00\x00\x00\x00\x10");
        mp3.extend_from_slice(b"TIT2\x00\x00\x00\x06\x00\x00\x00Hello");
        let mut out_mp3 = AnalyzerOutput::default();
        analyze_mp3(&mp3, "test.mp3", &mut out_mp3);
        assert!(
            out_mp3
                .metadata
                .iter()
                .any(|m| m.key == "TIT2" && m.value == "Hello")
        );

        // OGG Opus BOS
        let mut ogg = vec![0u8; 27];
        ogg[0..4].copy_from_slice(b"OggS");
        ogg[26] = 1;
        ogg.push(8);
        ogg.extend_from_slice(b"OpusHead");
        let mut out_ogg = AnalyzerOutput::default();
        analyze_ogg(&ogg, "test.ogg", &mut out_ogg);
        assert!(
            out_ogg
                .metadata
                .iter()
                .any(|m| m.key == "codec" && m.value == "Opus")
        );

        // WebM EBML
        let mut webm = vec![0x1A, 0x45, 0xDF, 0xA3, 0x87, 0x42, 0x82, 0x84];
        webm.extend_from_slice(b"webm");
        let mut out_webm = AnalyzerOutput::default();
        analyze_ebml(&webm, &mut out_webm);
        assert!(
            out_webm
                .metadata
                .iter()
                .any(|m| m.key == "doctype" && m.value == "webm")
        );
    }

    #[test]
    fn mp4_with_drms_box_emits_unresolved() {
        let mut moov_body = b"drms".to_vec();
        moov_body.extend_from_slice(&[0u8; 16]);
        let mut data = Vec::new();
        data.extend_from_slice(&((8 + moov_body.len()) as u32).to_be_bytes());
        data.extend_from_slice(b"moov");
        data.extend_from_slice(&moov_body);

        let mut out = AnalyzerOutput::default();
        analyze_isobmff(&data, "drm.m4a", &mut out);
        assert!(
            out.unresolved
                .iter()
                .any(|u| u.reason.to_ascii_lowercase().contains("drm")),
            "expected DRM unresolved item, got: {:?}",
            out.unresolved
        );
    }

    #[test]
    fn extracts_id3_apic_uslt_flac_picture_and_mp4_gps_covr_lyr() {
        // ID3v2.3 with COMM, USLT, and APIC
        let mut apic_body = vec![0u8]; // encoding latin-1
        apic_body.extend_from_slice(b"image/png\0\x03cover\0\x89PNG\r\n\x1a\nDATA");
        let mut uslt_body = vec![0u8];
        uslt_body.extend_from_slice(b"enghello lyrics line");
        let mut comm_body = vec![0u8];
        comm_body.extend_from_slice(b"engsample comment");

        let mut frames = Vec::new();
        for (id, body) in [
            (b"COMM", comm_body.as_slice()),
            (b"USLT", uslt_body.as_slice()),
            (b"APIC", apic_body.as_slice()),
        ] {
            frames.extend_from_slice(id);
            frames.extend_from_slice(&(body.len() as u32).to_be_bytes());
            frames.extend_from_slice(&[0, 0]);
            frames.extend_from_slice(body);
        }
        let sz = frames.len() as u32;
        let syncsafe = [
            ((sz >> 21) & 0x7F) as u8,
            ((sz >> 14) & 0x7F) as u8,
            ((sz >> 7) & 0x7F) as u8,
            (sz & 0x7F) as u8,
        ];
        let mut mp3 = b"ID3\x03\x00\x00".to_vec();
        mp3.extend_from_slice(&syncsafe);
        mp3.extend_from_slice(&frames);
        let mut out_mp3 = AnalyzerOutput::default();
        analyze_mp3(&mp3, "song.mp3", &mut out_mp3);
        assert!(out_mp3.metadata.iter().any(|m| m.key == "COMM"));
        assert!(
            out_mp3
                .extracted
                .iter()
                .any(|e| e.name == "song.mp3.lyrics.txt")
        );
        assert!(
            out_mp3
                .extracted
                .iter()
                .any(|e| e.name == "song.mp3.cover.png")
        );

        // MP4 udta with ©xyz GPS + meta/ilst ©nam + ©lyr + covr
        let mut udta_body = Vec::new();
        let gps = b"+37.7749-122.4194/";
        let mut xyz = Vec::new();
        xyz.extend_from_slice(&(gps.len() as u16).to_be_bytes());
        xyz.extend_from_slice(&[0x15, 0xC7]);
        xyz.extend_from_slice(gps);
        udta_body.extend_from_slice(&((8 + xyz.len()) as u32).to_be_bytes());
        udta_body.extend_from_slice(b"\xa9xyz");
        udta_body.extend_from_slice(&xyz);

        let mut ilst = Vec::new();
        for (atom, payload) in [
            (b"\xa9nam", b"Track Title".as_slice()),
            (b"\xa9lyr", b"Line 1\nLine 2".as_slice()),
            (b"covr", b"\xFF\xD8\xFF\xE0JPEG".as_slice()),
        ] {
            let data_sz = 16 + payload.len();
            let atom_sz = 8 + data_sz;
            ilst.extend_from_slice(&(atom_sz as u32).to_be_bytes());
            ilst.extend_from_slice(atom);
            ilst.extend_from_slice(&(data_sz as u32).to_be_bytes());
            ilst.extend_from_slice(b"data");
            ilst.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0]);
            ilst.extend_from_slice(payload);
        }
        let meta_sz = 12 + 8 + ilst.len();
        udta_body.extend_from_slice(&(meta_sz as u32).to_be_bytes());
        udta_body.extend_from_slice(b"meta");
        udta_body.extend_from_slice(&[0, 0, 0, 0]);
        udta_body.extend_from_slice(&((8 + ilst.len()) as u32).to_be_bytes());
        udta_body.extend_from_slice(b"ilst");
        udta_body.extend_from_slice(&ilst);

        let mut out_mp4 = AnalyzerOutput::default();
        parse_mp4_udta(&udta_body, "clip.mp4", 0, &mut out_mp4);
        assert!(
            out_mp4
                .metadata
                .iter()
                .any(|m| m.group == "isobmff_gps" && m.value.contains("+37.7749-122.4194"))
        );
        assert!(
            out_mp4
                .metadata
                .iter()
                .any(|m| m.key == "title" && m.value == "Track Title")
        );
        assert!(
            out_mp4
                .extracted
                .iter()
                .any(|e| e.name == "clip.mp4.lyrics.txt")
        );
        assert!(
            out_mp4
                .extracted
                .iter()
                .any(|e| e.name == "clip.mp4.cover.jpg")
        );
    }
}
