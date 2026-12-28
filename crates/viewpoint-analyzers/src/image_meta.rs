//! Deep pure-Rust image metadata parsers shared across JPEG, PNG, TIFF, and WebP:
//! - Full EXIF/TIFF tag tables (IFD0, ExifIFD, GPSInfoIFD with decimal degrees, InteropIFD, IFD1 thumbnail)
//! - MakerNote presence & byte size
//! - XMP XML attribute and element extraction
//! - IPTC-NAA (IIM dataset 2) inside Photoshop 8BIM Image Resource Blocks (JPEG APP13)
//!
//! Every field emitted is read directly from the file bytes. Absent fields are omitted.

use std::collections::BTreeSet;

use viewpoint_core::{
    AnalyzerOutput, Confidence, EvidenceStatus, ExtractedArtifact, FindingDraft, MetadataEntry,
    Severity, TransformationStep,
};

const MAX_IFD_ENTRIES: usize = 256;
const MAX_IFDS: usize = 6;
const MAX_XMP_FIELDS: usize = 128;
const MAX_IPTC_FIELDS: usize = 128;
const MAX_STR_LEN: usize = 512;

fn read_u16(b: &[u8], off: usize, le: bool) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(if le {
        u16::from_le_bytes([s[0], s[1]])
    } else {
        u16::from_be_bytes([s[0], s[1]])
    })
}

fn read_u32(b: &[u8], off: usize, le: bool) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(if le {
        u32::from_le_bytes([s[0], s[1], s[2], s[3]])
    } else {
        u32::from_be_bytes([s[0], s[1], s[2], s[3]])
    })
}

fn read_i32(b: &[u8], off: usize, le: bool) -> Option<i32> {
    read_u32(b, off, le).map(|v| v as i32)
}

fn read_rational(b: &[u8], off: usize, le: bool) -> Option<(u32, u32)> {
    let num = read_u32(b, off, le)?;
    let den = read_u32(b, off.checked_add(4)?, le)?;
    Some((num, den))
}

fn read_srational(b: &[u8], off: usize, le: bool) -> Option<(i32, i32)> {
    let num = read_i32(b, off, le)?;
    let den = read_i32(b, off.checked_add(4)?, le)?;
    Some((num, den))
}

fn type_size(ftype: u16) -> Option<usize> {
    Some(match ftype {
        1 | 2 | 6 | 7 => 1,
        3 | 8 => 2,
        4 | 9 | 11 => 4,
        5 | 10 | 12 => 8,
        _ => return None,
    })
}

fn read_ascii_value(tiff: &[u8], entry_off: usize, count: usize, le: bool) -> Option<String> {
    if count == 0 {
        return None;
    }
    let len = count.min(MAX_STR_LEN);
    let data_off = if count <= 4 {
        entry_off.checked_add(8)?
    } else {
        read_u32(tiff, entry_off.checked_add(8)?, le)? as usize
    };
    let slice = tiff.get(data_off..data_off.checked_add(len)?)?;
    let clean = slice.split(|&b| b == 0).next().unwrap_or(slice);
    let s = String::from_utf8_lossy(clean).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

fn read_int_value(
    tiff: &[u8],
    entry_off: usize,
    ftype: u16,
    count: usize,
    le: bool,
) -> Option<i64> {
    if count == 0 {
        return None;
    }
    let val_off = entry_off.checked_add(8)?;
    Some(match ftype {
        1 => i64::from(*tiff.get(val_off)?),
        6 => i64::from(*tiff.get(val_off)? as i8),
        3 => i64::from(read_u16(tiff, val_off, le)?),
        8 => i64::from(read_u16(tiff, val_off, le)? as i16),
        4 => i64::from(read_u32(tiff, val_off, le)?),
        9 => i64::from(read_i32(tiff, val_off, le)?),
        _ => return None,
    })
}

fn read_rational_f64(
    tiff: &[u8],
    entry_off: usize,
    ftype: u16,
    count: usize,
    le: bool,
) -> Option<f64> {
    if count == 0 {
        return None;
    }
    let data_off = read_u32(tiff, entry_off.checked_add(8)?, le)? as usize;
    match ftype {
        5 => {
            let (n, d) = read_rational(tiff, data_off, le)?;
            if d == 0 {
                None
            } else {
                Some(f64::from(n) / f64::from(d))
            }
        }
        10 => {
            let (n, d) = read_srational(tiff, data_off, le)?;
            if d == 0 {
                None
            } else {
                Some(f64::from(n) / f64::from(d))
            }
        }
        _ => None,
    }
}

fn read_rational_triplet(tiff: &[u8], entry_off: usize, le: bool) -> Option<[(u32, u32); 3]> {
    let data_off = read_u32(tiff, entry_off.checked_add(8)?, le)? as usize;
    let r0 = read_rational(tiff, data_off, le)?;
    let r1 = read_rational(tiff, data_off.checked_add(8)?, le)?;
    let r2 = read_rational(tiff, data_off.checked_add(16)?, le)?;
    Some([r0, r1, r2])
}

fn dms_to_decimal(dms: [(u32, u32); 3], neg_ref: bool) -> Option<f64> {
    if dms[0].1 == 0 || dms[1].1 == 0 || dms[2].1 == 0 {
        return None;
    }
    let deg = f64::from(dms[0].0) / f64::from(dms[0].1);
    let min = f64::from(dms[1].0) / f64::from(dms[1].1);
    let sec = f64::from(dms[2].0) / f64::from(dms[2].1);
    let val = deg + min / 60.0 + sec / 3600.0;
    Some(if neg_ref { -val } else { val })
}

/// Parse a complete TIFF/EXIF header (starting at `II` or `MM`), extracting all known
/// IFD0, ExifIFD, GPSInfoIFD (decimal degrees), InteropIFD, MakerNote presence, and IFD1 thumbnail.
pub fn parse_exif_tiff(tiff: &[u8], base_off: u64, root_name: &str, out: &mut AnalyzerOutput) {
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

    let mut visited = BTreeSet::new();
    let mut next_ifd = ifd0_off;
    let mut ifd_idx = 0usize;

    while next_ifd > 0 && next_ifd + 2 <= tiff.len() && ifd_idx < MAX_IFDS {
        if !visited.insert(next_ifd) {
            break;
        }
        if ifd_idx == 0 {
            let (exif_sub, gps_sub, next) =
                parse_main_ifd(tiff, next_ifd, le, "exif", base_off, out);
            if let Some(eo) = exif_sub
                && visited.insert(eo)
            {
                let interop_sub = parse_exif_subifd(tiff, eo, le, base_off, out);
                if let Some(io) = interop_sub
                    && visited.insert(io)
                {
                    parse_interop_ifd(tiff, io, le, base_off, out);
                }
            }
            if let Some(go) = gps_sub
                && visited.insert(go)
            {
                parse_gps_ifd(tiff, go, le, base_off, out);
            }
            next_ifd = next.unwrap_or(0);
        } else {
            // IFD1 (and chained IFDs): check for embedded JPEG thumbnail.
            next_ifd =
                parse_thumbnail_ifd(tiff, next_ifd, le, base_off, root_name, out).unwrap_or(0);
        }
        ifd_idx += 1;
    }
}

fn parse_main_ifd(
    tiff: &[u8],
    ifd_off: usize,
    le: bool,
    group: &str,
    base_off: u64,
    out: &mut AnalyzerOutput,
) -> (Option<usize>, Option<usize>, Option<usize>) {
    let Some(count) = read_u16(tiff, ifd_off, le).map(|v| v as usize) else {
        return (None, None, None);
    };
    let mut exif_ifd = None;
    let mut gps_ifd = None;

    for i in 0..count.min(MAX_IFD_ENTRIES) {
        let e = ifd_off + 2 + i * 12;
        if e + 12 > tiff.len() {
            break;
        }
        let Some(tag) = read_u16(tiff, e, le) else {
            break;
        };
        let Some(ftype) = read_u16(tiff, e + 2, le) else {
            break;
        };
        let Some(n) = read_u32(tiff, e + 4, le).map(|v| v as usize) else {
            break;
        };
        let data_off_hint = if n.saturating_mul(type_size(ftype).unwrap_or(1)) <= 4 {
            base_off + (e + 8) as u64
        } else {
            base_off + read_u32(tiff, e + 8, le).unwrap_or(0) as u64
        };

        match tag {
            0x8769 => {
                exif_ifd = read_u32(tiff, e + 8, le).map(|v| v as usize);
                continue;
            }
            0x8825 => {
                gps_ifd = read_u32(tiff, e + 8, le).map(|v| v as usize);
                continue;
            }
            0x010E | 0x010F | 0x0110 | 0x0131 | 0x0132 | 0x013B | 0x8298 | 0x010D | 0x013C => {
                if ftype == 2
                    && let Some(s) = read_ascii_value(tiff, e, n, le)
                {
                    let key = match tag {
                        0x010D => "DocumentName",
                        0x010E => "ImageDescription",
                        0x010F => "Make",
                        0x0110 => "Model",
                        0x0131 => "Software",
                        0x0132 => "DateTime",
                        0x013B => "Artist",
                        0x013C => "HostComputer",
                        0x8298 => "Copyright",
                        _ => continue,
                    };
                    out.metadata.push(MetadataEntry {
                        group: group.to_string(),
                        key: key.to_string(),
                        value: s,
                        offset: Some(data_off_hint),
                    });
                }
            }
            0x0112 => {
                if let Some(v) = read_int_value(tiff, e, ftype, n, le) {
                    let label = match v {
                        1 => "Horizontal (normal)",
                        2 => "Mirror horizontal",
                        3 => "Rotate 180",
                        4 => "Mirror vertical",
                        5 => "Mirror horizontal + rotate 270 CW",
                        6 => "Rotate 90 CW",
                        7 => "Mirror horizontal + rotate 90 CW",
                        8 => "Rotate 270 CW",
                        _ => "Other",
                    };
                    out.metadata.push(MetadataEntry {
                        group: group.to_string(),
                        key: "Orientation".to_string(),
                        value: format!("{label} ({v})"),
                        offset: Some(data_off_hint),
                    });
                }
            }
            0x011A | 0x011B => {
                if let Some(val) = read_rational_f64(tiff, e, ftype, n, le) {
                    let key = if tag == 0x011A {
                        "XResolution"
                    } else {
                        "YResolution"
                    };
                    out.metadata.push(MetadataEntry {
                        group: group.to_string(),
                        key: key.to_string(),
                        value: format!("{val:.2}"),
                        offset: Some(data_off_hint),
                    });
                }
            }
            0x0128 => {
                if let Some(v) = read_int_value(tiff, e, ftype, n, le) {
                    let label = match v {
                        2 => "inches",
                        3 => "centimeters",
                        _ => "none",
                    };
                    out.metadata.push(MetadataEntry {
                        group: group.to_string(),
                        key: "ResolutionUnit".to_string(),
                        value: label.to_string(),
                        offset: Some(data_off_hint),
                    });
                }
            }
            _ => {}
        }
    }

    let next_ifd_off = ifd_off
        .checked_add(2)
        .and_then(|v| count.checked_mul(12).and_then(|n| v.checked_add(n)));
    let next_ifd = next_ifd_off
        .and_then(|o| read_u32(tiff, o, le))
        .map(|v| v as usize);

    (exif_ifd, gps_ifd, next_ifd)
}

fn parse_exif_subifd(
    tiff: &[u8],
    ifd_off: usize,
    le: bool,
    base_off: u64,
    out: &mut AnalyzerOutput,
) -> Option<usize> {
    let count = read_u16(tiff, ifd_off, le)? as usize;
    let mut interop_ifd = None;

    for i in 0..count.min(MAX_IFD_ENTRIES) {
        let e = ifd_off + 2 + i * 12;
        if e + 12 > tiff.len() {
            break;
        }
        let Some(tag) = read_u16(tiff, e, le) else {
            break;
        };
        let Some(ftype) = read_u16(tiff, e + 2, le) else {
            break;
        };
        let Some(n) = read_u32(tiff, e + 4, le).map(|v| v as usize) else {
            break;
        };
        let data_off_hint = if n.saturating_mul(type_size(ftype).unwrap_or(1)) <= 4 {
            base_off + (e + 8) as u64
        } else {
            base_off + read_u32(tiff, e + 8, le).unwrap_or(0) as u64
        };

        match tag {
            0xA005 => {
                interop_ifd = read_u32(tiff, e + 8, le).map(|v| v as usize);
            }
            0x829A => {
                // ExposureTime
                if ftype == 5
                    && let Some(off) = read_u32(tiff, e + 8, le).map(|v| v as usize)
                    && let Some((num, den)) = read_rational(tiff, off, le)
                    && den > 0
                {
                    let val = if num == 1 || num < den {
                        format!("{num}/{den} s")
                    } else {
                        format!("{:.4} s", f64::from(num) / f64::from(den))
                    };
                    out.metadata.push(MetadataEntry {
                        group: "exif".to_string(),
                        key: "ExposureTime".to_string(),
                        value: val,
                        offset: Some(data_off_hint),
                    });
                }
            }
            0x829D => {
                // FNumber
                if let Some(v) = read_rational_f64(tiff, e, ftype, n, le) {
                    out.metadata.push(MetadataEntry {
                        group: "exif".to_string(),
                        key: "FNumber".to_string(),
                        value: format!("f/{v:.1}"),
                        offset: Some(data_off_hint),
                    });
                }
            }
            0x8822 => {
                if let Some(v) = read_int_value(tiff, e, ftype, n, le) {
                    let label = match v {
                        1 => "Manual",
                        2 => "Normal program",
                        3 => "Aperture priority",
                        4 => "Shutter priority",
                        5 => "Creative program",
                        6 => "Action program",
                        7 => "Portrait mode",
                        8 => "Landscape mode",
                        _ => "Other",
                    };
                    out.metadata.push(MetadataEntry {
                        group: "exif".to_string(),
                        key: "ExposureProgram".to_string(),
                        value: format!("{label} ({v})"),
                        offset: Some(data_off_hint),
                    });
                }
            }
            0x8827 | 0x8832 => {
                // ISOSpeedRatings / RecommendedExposureIndex
                if let Some(v) = read_int_value(tiff, e, ftype, n, le) {
                    let key = if tag == 0x8827 {
                        "ISO"
                    } else {
                        "RecommendedExposureIndex"
                    };
                    out.metadata.push(MetadataEntry {
                        group: "exif".to_string(),
                        key: key.to_string(),
                        value: v.to_string(),
                        offset: Some(data_off_hint),
                    });
                }
            }
            0x9000 | 0xA000 => {
                let off = if n <= 4 {
                    e + 8
                } else {
                    read_u32(tiff, e + 8, le).unwrap_or(0) as usize
                };
                if let Some(raw) = tiff.get(off..off.saturating_add(4.min(n))) {
                    let key = if tag == 0x9000 {
                        "ExifVersion"
                    } else {
                        "FlashpixVersion"
                    };
                    out.metadata.push(MetadataEntry {
                        group: "exif".to_string(),
                        key: key.to_string(),
                        value: String::from_utf8_lossy(raw).into_owned(),
                        offset: Some(data_off_hint),
                    });
                }
            }
            0x9003 | 0x9004 | 0x9010 | 0x9011 | 0x9012 | 0xA420 | 0xA430 | 0xA431 | 0xA433
            | 0xA434 | 0xA435 => {
                if ftype == 2
                    && let Some(s) = read_ascii_value(tiff, e, n, le)
                {
                    let key = match tag {
                        0x9003 => "DateTimeOriginal",
                        0x9004 => "CreateDate",
                        0x9010 => "OffsetTime",
                        0x9011 => "OffsetTimeOriginal",
                        0x9012 => "OffsetTimeDigitized",
                        0xA420 => "ImageUniqueID",
                        0xA430 => "CameraOwnerName",
                        0xA431 => "BodySerialNumber",
                        0xA433 => "LensMake",
                        0xA434 => "LensModel",
                        0xA435 => "LensSerialNumber",
                        _ => continue,
                    };
                    out.metadata.push(MetadataEntry {
                        group: "exif".to_string(),
                        key: key.to_string(),
                        value: s,
                        offset: Some(data_off_hint),
                    });
                }
            }
            0x9201..=0x9205 => {
                if let Some(v) = read_rational_f64(tiff, e, ftype, n, le) {
                    let (key, val) = match tag {
                        0x9201 => ("ShutterSpeedValue", format!("{v:.2} EV")),
                        0x9202 => ("ApertureValue", format!("f/{:.1}", (2.0_f64).powf(v * 0.5))),
                        0x9203 => ("BrightnessValue", format!("{v:.2} EV")),
                        0x9204 => ("ExposureCompensation", format!("{v:+.2} EV")),
                        0x9205 => (
                            "MaxApertureValue",
                            format!("f/{:.1}", (2.0_f64).powf(v * 0.5)),
                        ),
                        _ => continue,
                    };
                    out.metadata.push(MetadataEntry {
                        group: "exif".to_string(),
                        key: key.to_string(),
                        value: val,
                        offset: Some(data_off_hint),
                    });
                }
            }
            0x9207 => {
                if let Some(v) = read_int_value(tiff, e, ftype, n, le) {
                    let label = match v {
                        1 => "Average",
                        2 => "CenterWeightedAverage",
                        3 => "Spot",
                        4 => "MultiSpot",
                        5 => "Pattern",
                        6 => "Partial",
                        _ => "Other",
                    };
                    out.metadata.push(MetadataEntry {
                        group: "exif".to_string(),
                        key: "MeteringMode".to_string(),
                        value: format!("{label} ({v})"),
                        offset: Some(data_off_hint),
                    });
                }
            }
            0x9209 => {
                if let Some(v) = read_int_value(tiff, e, ftype, n, le) {
                    let fired = if (v & 1) != 0 {
                        "Fired"
                    } else {
                        "Did not fire"
                    };
                    out.metadata.push(MetadataEntry {
                        group: "exif".to_string(),
                        key: "Flash".to_string(),
                        value: format!("{fired} (0x{v:02x})"),
                        offset: Some(data_off_hint),
                    });
                }
            }
            0x920A => {
                if let Some(v) = read_rational_f64(tiff, e, ftype, n, le) {
                    out.metadata.push(MetadataEntry {
                        group: "exif".to_string(),
                        key: "FocalLength".to_string(),
                        value: format!("{v:.1} mm"),
                        offset: Some(data_off_hint),
                    });
                }
            }
            0x927C => {
                // MakerNote: record presence and byte length even when vendor format is opaque.
                out.metadata.push(MetadataEntry {
                    group: "exif".to_string(),
                    key: "MakerNote".to_string(),
                    value: format!("present ({n} bytes, opaque vendor block)"),
                    offset: Some(data_off_hint),
                });
            }
            0x9286 => {
                // UserComment (8-byte charset prefix + payload)
                if n > 8
                    && let Some(off) = read_u32(tiff, e + 8, le).map(|v| v as usize)
                    && let Some(raw) = tiff.get(off..off.saturating_add(n.min(MAX_STR_LEN)))
                {
                    let payload = &raw[8..];
                    let text = if raw.starts_with(b"UNICODE\0") {
                        decode_utf16_bytes(payload, le)
                    } else {
                        String::from_utf8_lossy(payload).into_owned()
                    };
                    let clean = text.trim_matches('\0').trim().to_string();
                    if !clean.is_empty() {
                        out.metadata.push(MetadataEntry {
                            group: "exif".to_string(),
                            key: "UserComment".to_string(),
                            value: clean,
                            offset: Some(data_off_hint),
                        });
                    }
                }
            }
            0xA001 => {
                if let Some(v) = read_int_value(tiff, e, ftype, n, le) {
                    let label = match v {
                        1 => "sRGB",
                        2 => "Adobe RGB",
                        65535 => "Uncalibrated",
                        _ => "Other",
                    };
                    out.metadata.push(MetadataEntry {
                        group: "exif".to_string(),
                        key: "ColorSpace".to_string(),
                        value: format!("{label} ({v})"),
                        offset: Some(data_off_hint),
                    });
                }
            }
            0xA002 | 0xA003 | 0xA405 => {
                if let Some(v) = read_int_value(tiff, e, ftype, n, le) {
                    let (key, val) = match tag {
                        0xA002 => ("PixelXDimension", v.to_string()),
                        0xA003 => ("PixelYDimension", v.to_string()),
                        0xA405 => ("FocalLengthIn35mmFormat", format!("{v} mm")),
                        _ => continue,
                    };
                    out.metadata.push(MetadataEntry {
                        group: "exif".to_string(),
                        key: key.to_string(),
                        value: val,
                        offset: Some(data_off_hint),
                    });
                }
            }
            0xA402 | 0xA403 | 0xA406 => {
                if let Some(v) = read_int_value(tiff, e, ftype, n, le) {
                    let (key, val) = match tag {
                        0xA402 => (
                            "ExposureMode",
                            match v {
                                0 => "Auto",
                                1 => "Manual",
                                2 => "Auto bracket",
                                _ => "Other",
                            },
                        ),
                        0xA403 => (
                            "WhiteBalance",
                            match v {
                                0 => "Auto",
                                1 => "Manual",
                                _ => "Other",
                            },
                        ),
                        0xA406 => (
                            "SceneCaptureType",
                            match v {
                                0 => "Standard",
                                1 => "Landscape",
                                2 => "Portrait",
                                3 => "Night",
                                _ => "Other",
                            },
                        ),
                        _ => continue,
                    };
                    out.metadata.push(MetadataEntry {
                        group: "exif".to_string(),
                        key: key.to_string(),
                        value: val.to_string(),
                        offset: Some(data_off_hint),
                    });
                }
            }
            _ => {}
        }
    }

    interop_ifd
}

fn parse_interop_ifd(
    tiff: &[u8],
    ifd_off: usize,
    le: bool,
    base_off: u64,
    out: &mut AnalyzerOutput,
) {
    let Some(count) = read_u16(tiff, ifd_off, le).map(|v| v as usize) else {
        return;
    };
    for i in 0..count.min(32) {
        let e = ifd_off + 2 + i * 12;
        if e + 12 > tiff.len() {
            break;
        }
        let Some(tag) = read_u16(tiff, e, le) else {
            break;
        };
        let Some(ftype) = read_u16(tiff, e + 2, le) else {
            break;
        };
        let Some(n) = read_u32(tiff, e + 4, le).map(|v| v as usize) else {
            break;
        };
        if tag == 0x0001
            && ftype == 2
            && let Some(s) = read_ascii_value(tiff, e, n, le)
        {
            out.metadata.push(MetadataEntry {
                group: "exif".to_string(),
                key: "InteropIndex".to_string(),
                value: s,
                offset: Some(base_off + (e + 8) as u64),
            });
        }
    }
}

fn parse_gps_ifd(tiff: &[u8], ifd_off: usize, le: bool, base_off: u64, out: &mut AnalyzerOutput) {
    let Some(count) = read_u16(tiff, ifd_off, le).map(|v| v as usize) else {
        return;
    };
    out.metadata.push(MetadataEntry {
        group: "exif_gps".to_string(),
        key: "gps_ifd".to_string(),
        value: format!("present at TIFF offset {ifd_off}"),
        offset: Some(base_off + ifd_off as u64),
    });
    out.findings.push(FindingDraft {
        title: "EXIF GPS metadata present".to_string(),
        category: "privacy".to_string(),
        severity: Severity::Low,
        confidence: Confidence::Confirmed,
        status: EvidenceStatus::Confirmed,
        description: "Image contains an EXIF GPS IFD with geolocation metadata.".to_string(),
        evidence: format!("GPS IFD offset {ifd_off}"),
        offset: Some(base_off + ifd_off as u64),
        extraction_hint: None,
    });

    let mut lat_ref: Option<String> = None;
    let mut lat_dms: Option<[(u32, u32); 3]> = None;
    let mut lon_ref: Option<String> = None;
    let mut lon_dms: Option<[(u32, u32); 3]> = None;
    let mut alt_ref: u8 = 0;
    let mut alt_val: Option<f64> = None;
    let mut gps_time: Option<String> = None;
    let mut gps_date: Option<String> = None;

    for i in 0..count.min(MAX_IFD_ENTRIES) {
        let e = ifd_off + 2 + i * 12;
        if e + 12 > tiff.len() {
            break;
        }
        let Some(tag) = read_u16(tiff, e, le) else {
            break;
        };
        let Some(ftype) = read_u16(tiff, e + 2, le) else {
            break;
        };
        let Some(n) = read_u32(tiff, e + 4, le).map(|v| v as usize) else {
            break;
        };
        match tag {
            0x0001 if ftype == 2 => lat_ref = read_ascii_value(tiff, e, n, le),
            0x0002 if ftype == 5 && n == 3 => lat_dms = read_rational_triplet(tiff, e, le),
            0x0003 if ftype == 2 => lon_ref = read_ascii_value(tiff, e, n, le),
            0x0004 if ftype == 5 && n == 3 => lon_dms = read_rational_triplet(tiff, e, le),
            0x0005 if ftype == 1 && n >= 1 => alt_ref = tiff.get(e + 8).copied().unwrap_or(0),
            0x0006 if ftype == 5 => alt_val = read_rational_f64(tiff, e, ftype, n, le),
            0x0007 if ftype == 5 && n == 3 => {
                if let Some(t) = read_rational_triplet(tiff, e, le)
                    && t[0].1 > 0
                    && t[1].1 > 0
                    && t[2].1 > 0
                {
                    let h = f64::from(t[0].0) / f64::from(t[0].1);
                    let m = f64::from(t[1].0) / f64::from(t[1].1);
                    let s = f64::from(t[2].0) / f64::from(t[2].1);
                    gps_time = Some(format!("{:02.0}:{:02.0}:{:02.0} UTC", h, m, s));
                }
            }
            0x001D if ftype == 2 => gps_date = read_ascii_value(tiff, e, n, le),
            _ => {}
        }
    }

    if let (Some(dms), Some(r)) = (lat_dms, lat_ref.as_deref())
        && let Some(dec) = dms_to_decimal(dms, r.eq_ignore_ascii_case("S"))
    {
        out.metadata.push(MetadataEntry {
            group: "exif_gps".to_string(),
            key: "GPSLatitude".to_string(),
            value: format!("{dec:.6}° ({r})"),
            offset: Some(base_off + ifd_off as u64),
        });
    }
    if let (Some(dms), Some(r)) = (lon_dms, lon_ref.as_deref())
        && let Some(dec) = dms_to_decimal(dms, r.eq_ignore_ascii_case("W"))
    {
        out.metadata.push(MetadataEntry {
            group: "exif_gps".to_string(),
            key: "GPSLongitude".to_string(),
            value: format!("{dec:.6}° ({r})"),
            offset: Some(base_off + ifd_off as u64),
        });
    }
    if let Some(alt) = alt_val {
        let signed = if alt_ref == 1 { -alt } else { alt };
        out.metadata.push(MetadataEntry {
            group: "exif_gps".to_string(),
            key: "GPSAltitude".to_string(),
            value: format!("{signed:.2} m"),
            offset: Some(base_off + ifd_off as u64),
        });
    }
    if let Some(ts) = gps_time {
        out.metadata.push(MetadataEntry {
            group: "exif_gps".to_string(),
            key: "GPSTimeStamp".to_string(),
            value: ts,
            offset: Some(base_off + ifd_off as u64),
        });
    }
    if let Some(ds) = gps_date {
        out.metadata.push(MetadataEntry {
            group: "exif_gps".to_string(),
            key: "GPSDateStamp".to_string(),
            value: ds,
            offset: Some(base_off + ifd_off as u64),
        });
    }
}

fn parse_thumbnail_ifd(
    tiff: &[u8],
    ifd_off: usize,
    le: bool,
    base_off: u64,
    root_name: &str,
    out: &mut AnalyzerOutput,
) -> Option<usize> {
    let count = read_u16(tiff, ifd_off, le)? as usize;
    let mut thumb_off: Option<usize> = None;
    let mut thumb_len: Option<usize> = None;
    for i in 0..count.min(64) {
        let e = ifd_off + 2 + i * 12;
        if e + 12 > tiff.len() {
            break;
        }
        let tag = read_u16(tiff, e, le)?;
        let val = read_u32(tiff, e + 8, le)? as usize;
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
    let next_ifd_off = ifd_off
        .checked_add(2)
        .and_then(|v| count.checked_mul(12).and_then(|n| v.checked_add(n)))?;
    read_u32(tiff, next_ifd_off, le).map(|v| v as usize)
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

/// Extract all real attribute and simple element fields present in an XMP XML packet.
pub fn parse_xmp_metadata(xmp: &[u8], base_off: u64, out: &mut AnalyzerOutput) {
    let Ok(text) = std::str::from_utf8(xmp) else {
        return;
    };
    let mut count = 0usize;
    let mut pos = 0usize;
    let mut seen = BTreeSet::new();

    while pos < text.len() && count < MAX_XMP_FIELDS {
        let Some(lt_rel) = text[pos..].find('<') else {
            break;
        };
        let tag_start = pos + lt_rel;
        let rest = &text[tag_start..];
        if rest.starts_with("<?") || rest.starts_with("<!--") || rest.starts_with("</") {
            pos = tag_start + 1;
            continue;
        }
        let Some(gt_rel) = rest.find('>') else {
            break;
        };
        let inner = &rest[1..gt_rel];
        let self_closing = inner.ends_with('/');
        let header = inner.trim_end_matches('/').trim();
        let (tag_name, attrs) = match header.find(|c: char| c.is_ascii_whitespace()) {
            Some(sp) => (&header[..sp], header[sp..].trim()),
            None => (header, ""),
        };

        // Extract namespace:key attributes (skip xmlns:* and rdf:about).
        for (k, v) in iter_xml_attrs(attrs) {
            if count >= MAX_XMP_FIELDS {
                break;
            }
            if k.starts_with("xmlns")
                || k == "rdf:about"
                || k == "rdf:parseType"
                || k == "xml:lang"
                || !k.contains(':')
            {
                continue;
            }
            let val = v.trim();
            if !val.is_empty() && seen.insert((k.to_string(), val.to_string())) {
                out.metadata.push(MetadataEntry {
                    group: "xmp".to_string(),
                    key: k.to_string(),
                    value: val.chars().take(MAX_STR_LEN).collect(),
                    offset: Some(base_off + tag_start as u64),
                });
                count += 1;
            }
        }

        let body_start = tag_start + gt_rel + 1;
        if !self_closing
            && tag_name.contains(':')
            && !tag_name.starts_with("rdf:")
            && !tag_name.starts_with("x:")
        {
            let close_tok = format!("</{tag_name}>");
            if let Some(close_rel) = text[body_start..].find(&close_tok) {
                let body = text[body_start..body_start + close_rel].trim();
                if !body.is_empty() && !body.contains('<') {
                    if seen.insert((tag_name.to_string(), body.to_string())) {
                        out.metadata.push(MetadataEntry {
                            group: "xmp".to_string(),
                            key: tag_name.to_string(),
                            value: body.chars().take(MAX_STR_LEN).collect(),
                            offset: Some(base_off + body_start as u64),
                        });
                        count += 1;
                    }
                    pos = body_start + close_rel + close_tok.len();
                    continue;
                }
            }
        }
        pos = body_start;
    }
}

fn iter_xml_attrs(attrs: &str) -> Vec<(&str, &str)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < attrs.len() && out.len() < 32 {
        let trimmed = attrs[pos..].trim_start();
        let lead = attrs.len() - pos - trimmed.len();
        pos += lead;
        let Some(eq) = trimmed.find('=') else {
            break;
        };
        let key = trimmed[..eq].trim();
        let after_eq = trimmed[eq + 1..].trim_start();
        let Some(quote) = after_eq.chars().next() else {
            break;
        };
        if quote != '"' && quote != '\'' {
            break;
        }
        let val_start = &after_eq[1..];
        let Some(end_q) = val_start.find(quote) else {
            break;
        };
        let val = &val_start[..end_q];
        if !key.is_empty() {
            out.push((key, val));
        }
        let consumed = (attrs.len() - pos) - (val_start.len() - end_q - 1);
        pos += consumed;
    }
    out
}

/// Extract IPTC-NAA (IIM dataset 2) fields from Photoshop 8BIM Image Resource Blocks (JPEG APP13).
pub fn parse_iptc_irb(irb: &[u8], base_off: u64, out: &mut AnalyzerOutput) {
    let mut pos = 0usize;
    let mut fields = 0usize;
    while pos + 12 <= irb.len() && fields < MAX_IPTC_FIELDS {
        if &irb[pos..pos + 4] != b"8BIM" {
            break;
        }
        let Some(res_id) = read_u16(irb, pos + 4, false) else {
            break;
        };
        let name_len = usize::from(*irb.get(pos + 6).unwrap_or(&0));
        let mut cur = pos + 7 + name_len;
        if (name_len + 1) % 2 != 0 {
            cur += 1;
        }
        let Some(data_len) = read_u32(irb, cur, false).map(|v| v as usize) else {
            break;
        };
        cur += 4;
        let Some(data_end) = cur.checked_add(data_len) else {
            break;
        };
        if data_end > irb.len() {
            break;
        }
        if res_id == 0x0404 {
            // IPTC-NAA record
            let rec = &irb[cur..data_end];
            let mut p = 0usize;
            while p + 5 <= rec.len() && fields < MAX_IPTC_FIELDS {
                if rec[p] != 0x1C {
                    break;
                }
                let rec_num = rec[p + 1];
                let ds_num = rec[p + 2];
                let Some(len) = read_u16(rec, p + 3, false).map(|v| v as usize) else {
                    break;
                };
                p += 5;
                if (len & 0x8000) != 0 || p.saturating_add(len) > rec.len() {
                    break;
                }
                if rec_num == 2 && len > 0 {
                    if ds_num == 0 && len == 2 {
                        let ver = u16::from_be_bytes([rec[p], rec[p + 1]]);
                        out.metadata.push(MetadataEntry {
                            group: "iptc".to_string(),
                            key: "RecordVersion".to_string(),
                            value: ver.to_string(),
                            offset: Some(base_off + (cur + p) as u64),
                        });
                        fields += 1;
                    } else {
                        let val = String::from_utf8_lossy(&rec[p..p + len]).trim().to_string();
                        if !val.is_empty() && val.chars().any(|c| !c.is_control()) {
                            let key = iptc_dataset2_name(ds_num);
                            out.metadata.push(MetadataEntry {
                                group: "iptc".to_string(),
                                key: key.to_string(),
                                value: val.chars().take(MAX_STR_LEN).collect(),
                                offset: Some(base_off + (cur + p) as u64),
                            });
                            fields += 1;
                        }
                    }
                }
                p += len;
            }
        }
        pos = data_end + (data_len & 1);
    }
}

fn iptc_dataset2_name(ds: u8) -> &'static str {
    match ds {
        5 => "ObjectName",
        15 => "Category",
        20 => "SupplementalCategory",
        25 => "Keywords",
        40 => "SpecialInstructions",
        55 => "DateCreated",
        60 => "TimeCreated",
        62 => "DigitalCreationDate",
        63 => "DigitalCreationTime",
        80 => "By-line",
        85 => "By-lineTitle",
        90 => "City",
        92 => "Sub-location",
        95 => "Province-State",
        100 => "CountryCode",
        101 => "Country",
        103 => "OriginalTransmissionReference",
        105 => "Headline",
        110 => "Credit",
        115 => "Source",
        116 => "CopyrightNotice",
        118 => "Contact",
        120 => "Caption-Abstract",
        122 => "Writer-Editor",
        _ => "Dataset2",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_xmp_and_iptc_and_handles_empty() {
        let mut out = AnalyzerOutput::default();
        parse_exif_tiff(&[], 0, "empty.jpg", &mut out);
        parse_xmp_metadata(&[], 0, &mut out);
        parse_iptc_irb(&[], 0, &mut out);
        assert!(out.metadata.is_empty());

        let xmp = br#"<x:xmpmeta><rdf:RDF><rdf:Description xmp:CreatorTool="GIMP 2.10" exif:LensModel="50mm f/1.8"><dc:title>Test Photo</dc:title></rdf:Description></rdf:RDF></x:xmpmeta>"#;
        parse_xmp_metadata(xmp, 100, &mut out);
        assert!(
            out.metadata
                .iter()
                .any(|m| m.group == "xmp" && m.key == "xmp:CreatorTool" && m.value == "GIMP 2.10")
        );
        assert!(
            out.metadata
                .iter()
                .any(|m| m.group == "xmp" && m.key == "exif:LensModel" && m.value == "50mm f/1.8")
        );
        assert!(
            out.metadata
                .iter()
                .any(|m| m.group == "xmp" && m.key == "dc:title" && m.value == "Test Photo")
        );

        // IPTC 8BIM resource block with 0x0404 By-line (2:80) = "Alice"
        let mut iptc_rec = vec![0x1C, 2, 80, 0, 5];
        iptc_rec.extend_from_slice(b"Alice");
        let mut irb = b"8BIM\x04\x04\x00\x00".to_vec();
        irb.extend_from_slice(&(iptc_rec.len() as u32).to_be_bytes());
        irb.extend_from_slice(&iptc_rec);
        parse_iptc_irb(&irb, 200, &mut out);
        assert!(
            out.metadata
                .iter()
                .any(|m| m.group == "iptc" && m.key == "By-line" && m.value == "Alice")
        );
    }

    #[test]
    fn converts_gps_dms_to_decimal_degrees() {
        let lat = dms_to_decimal([(37, 1), (46, 1), (2964, 100)], false).unwrap();
        assert!((lat - 37.7749).abs() < 0.0002);
        let lon = dms_to_decimal([(122, 1), (25, 1), (984, 100)], true).unwrap();
        assert!((lon + 122.4194).abs() < 0.0002);
    }
}
