//! Bounded pure-Rust SSTV (Slow-Scan Television) VIS detector and FM image demodulator.
//!
//! Supported modes:
//! - Scottie 1 (VIS 60, 320x256 RGB)
//! - Scottie 2 (VIS 56, 320x256 RGB)
//! - Martin 1 (VIS 44, 320x256 RGB)
//! - Martin 2 (VIS 40, 320x256 RGB)
//!
//! Emits a valid PNG child artifact (`*.sstv.png`) when a verified VIS calibration header
//! and sufficient image data are present.

use std::f64::consts::PI;
use std::io::Write as _;

use flate2::{Compression, write::ZlibEncoder};
use viewpoint_core::{
    AnalyzerOutput, Confidence, EvidenceStatus, ExtractedArtifact, FindingDraft, MetadataEntry,
    Severity, TransformationStep,
};

use crate::audio_forensics::PcmFormat;

const MAX_SSTV_FRAMES: usize = 7_500_000;
const MAX_SEARCH_SECONDS: f64 = 10.0;
const IMAGE_WIDTH: usize = 320;
const IMAGE_HEIGHT: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SstvMode {
    Scottie1,
    Scottie2,
    Martin1,
    Martin2,
}

impl SstvMode {
    fn from_vis(vis: u8) -> Option<Self> {
        match vis {
            60 => Some(Self::Scottie1),
            56 => Some(Self::Scottie2),
            44 => Some(Self::Martin1),
            40 => Some(Self::Martin2),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Scottie1 => "Scottie 1",
            Self::Scottie2 => "Scottie 2",
            Self::Martin1 => "Martin 1",
            Self::Martin2 => "Martin 2",
        }
    }

    fn vis_code(self) -> u8 {
        match self {
            Self::Scottie1 => 60,
            Self::Scottie2 => 56,
            Self::Martin1 => 44,
            Self::Martin2 => 40,
        }
    }

    /// Scan duration for a single color channel (milliseconds).
    fn color_scan_ms(self) -> f64 {
        match self {
            Self::Scottie1 => 138.240,
            Self::Scottie2 => 88.064,
            Self::Martin1 => 146.432,
            Self::Martin2 => 73.216,
        }
    }

    /// Total duration of one full image line (milliseconds).
    fn line_total_ms(self) -> f64 {
        match self {
            // Scottie: 1.5 sep + 138.24 G + 1.5 sep + 138.24 B + 9.0 sync + 1.5 porch + 138.24 R
            Self::Scottie1 => 1.5 + 138.240 + 1.5 + 138.240 + 9.0 + 1.5 + 138.240,
            Self::Scottie2 => 1.5 + 88.064 + 1.5 + 88.064 + 9.0 + 1.5 + 88.064,
            // Martin: 4.862 sync + 0.572 porch + 146.432 G + 0.572 sep + 146.432 B + 0.572 sep + 146.432 R + 0.572 sep
            Self::Martin1 => 4.862 + 0.572 + 3.0 * (146.432 + 0.572),
            Self::Martin2 => 4.862 + 0.572 + 3.0 * (73.216 + 0.572),
        }
    }
}

/// Detect and demodulate an SSTV image from raw uncompressed PCM WAV bytes.
/// Returns `true` if a supported SSTV transmission was decoded and emitted.
pub fn detect_and_decode_sstv(
    pcm: &[u8],
    fmt: PcmFormat,
    root_name: &str,
    data_offset: usize,
    out: &mut AnalyzerOutput,
) -> bool {
    if fmt.audio_fmt != 1
        || !(1..=2).contains(&fmt.channels)
        || !(8000..=96_000).contains(&fmt.sample_rate)
        || (fmt.bits_per_sample != 8 && fmt.bits_per_sample != 16)
    {
        return false;
    }
    let bps = (fmt.bits_per_sample / 8) as usize;
    let frame_bytes = bps * (fmt.channels as usize);
    let total_frames = pcm.len() / frame_bytes;
    let sr = fmt.sample_rate as f64;
    // Require at least 20 seconds of audio before scanning for SSTV transmissions.
    if (total_frames as f64) / sr < 20.0 || total_frames > MAX_SSTV_FRAMES {
        return false;
    }

    let search_frames = total_frames.min((sr * MAX_SEARCH_SECONDS) as usize);
    let mut head = Vec::with_capacity(search_frames);
    for i in 0..search_frames {
        head.push(read_mono_sample(pcm, i * frame_bytes, fmt.bits_per_sample));
    }

    let Some((mode, image_start_frame)) = find_vis_header(&head, sr) else {
        return false;
    };

    // Demodulate the entire audio region needed for the 256-line frame.
    let needed_frames =
        ((mode.line_total_ms() * (IMAGE_HEIGHT as f64) / 1000.0 + 0.5) * sr) as usize;
    if image_start_frame >= total_frames {
        return false;
    }
    let avail_frames = (total_frames - image_start_frame).min(needed_frames);
    let mut signal = Vec::with_capacity(avail_frames);
    for i in 0..avail_frames {
        signal.push(read_mono_sample(
            pcm,
            (image_start_frame + i) * frame_bytes,
            fmt.bits_per_sample,
        ));
    }

    let freqs = fm_demodulate(&signal, sr);
    let rgb = decode_rgb_image(&freqs, sr, mode);
    let Some(png_bytes) = encode_rgb_png(&rgb, IMAGE_WIDTH, IMAGE_HEIGHT) else {
        return false;
    };

    let child_name = format!("{root_name}.sstv.png");
    let vis = mode.vis_code();
    let mname = mode.name();
    out.metadata.push(MetadataEntry {
        group: "audio_signal".to_string(),
        key: "sstv_mode".to_string(),
        value: format!("{mname} (VIS={vis}, {IMAGE_WIDTH}x{IMAGE_HEIGHT})"),
        offset: Some((data_offset + image_start_frame * frame_bytes) as u64),
    });
    out.findings.push(FindingDraft {
        title: format!("SSTV image transmission decoded ({mname})"),
        category: "steganography".to_string(),
        severity: Severity::Medium,
        confidence: Confidence::Confirmed,
        status: EvidenceStatus::Extracted,
        description: format!(
            "Detected SSTV calibration header (VIS={vis}, {mname}) and demodulated a {IMAGE_WIDTH}x{IMAGE_HEIGHT} RGB image to {child_name}."
        ),
        evidence: format!("{mname} VIS={vis} start={:.2}s -> {child_name}", (image_start_frame as f64) / sr),
        offset: Some((data_offset + image_start_frame * frame_bytes) as u64),
        extraction_hint: Some(child_name.clone()),
    });
    out.extracted.push(ExtractedArtifact {
        name: child_name,
        data: png_bytes,
        step: TransformationStep {
            method: "sstv_demod".to_string(),
            detail: format!(
                "SSTV {mname} (VIS={vis}) FM demodulation to {IMAGE_WIDTH}x{IMAGE_HEIGHT} PNG"
            ),
            offset: Some((data_offset + image_start_frame * frame_bytes) as u64),
            length: Some((avail_frames * frame_bytes) as u64),
        },
        is_decode_step: true,
    });
    true
}

fn read_mono_sample(pcm: &[u8], off: usize, bits: u16) -> f64 {
    if bits == 16 {
        if let Some(pair) = pcm.get(off..off + 2) {
            return f64::from(i16::from_le_bytes([pair[0], pair[1]])) / 32768.0;
        }
    } else if let Some(&u) = pcm.get(off) {
        return (f64::from(u) - 128.0) / 128.0;
    }
    0.0
}

fn goertzel_power(buf: &[f64], freq: f64, sr: f64) -> f64 {
    let omega = 2.0 * PI * freq / sr;
    let coeff = 2.0 * omega.cos();
    let mut q1 = 0.0f64;
    let mut q2 = 0.0f64;
    for &s in buf {
        let q0 = coeff * q1 - q2 + s;
        q2 = q1;
        q1 = q0;
    }
    q1 * q1 + q2 * q2 - q1 * q2 * coeff
}

/// Scans for a standard SSTV calibration leader (1900Hz-1200Hz-1900Hz-1200Hz) and decodes the 7-bit VIS code.
fn find_vis_header(samples: &[f64], sr: f64) -> Option<(SstvMode, usize)> {
    let step = (sr * 0.005) as usize;
    let win = (sr * 0.020) as usize;
    if step == 0 || win == 0 || samples.len() < win * 4 {
        return None;
    }

    let mut i = 0usize;
    let mut run19 = 0usize;
    let mut seen_l1 = false;
    let mut seen_l2 = false;

    while i + win < samples.len() {
        let seg = &samples[i..i + win];
        let e19 = goertzel_power(seg, 1900.0, sr);
        let e12 = goertzel_power(seg, 1200.0, sr);
        let e11 = goertzel_power(seg, 1100.0, sr);
        let e13 = goertzel_power(seg, 1300.0, sr);
        if e19 > e12.max(e11).max(e13) * 1.5 {
            run19 += 1;
        } else {
            if run19 >= 40 {
                // >= 200 ms of 1900 Hz leader
                if !seen_l1 {
                    seen_l1 = true;
                } else {
                    seen_l2 = true;
                }
            }
            run19 = 0;
            if seen_l2 && e12 > e19 * 1.5 {
                // Start bit (30ms of 1200 Hz) detected; data bits begin after 30ms.
                let vis_bit0 = i + (sr * 0.035) as usize;
                let mut vis = 0u8;
                let mut valid = true;
                for b in 0..7usize {
                    let p0 = vis_bit0 + (sr * (b as f64) * 0.030) as usize;
                    if p0 + win > samples.len() {
                        valid = false;
                        break;
                    }
                    let bseg = &samples[p0..p0 + win];
                    let be11 = goertzel_power(bseg, 1100.0, sr);
                    let be13 = goertzel_power(bseg, 1300.0, sr);
                    if be11 > be13 {
                        vis |= 1 << b;
                    }
                }
                if valid && let Some(mode) = SstvMode::from_vis(vis) {
                    // Image data starts after 7 data bits + parity bit + stop bit (9 * 30ms = 270ms).
                    let image_start = i + (sr * 0.300) as usize;
                    return Some((mode, image_start));
                }
                // False trigger: keep searching.
                seen_l1 = false;
                seen_l2 = false;
            }
        }
        i += step;
    }
    None
}

/// Quadrature FM discriminator centered at 1900 Hz with a 1-pole low-pass filter
/// plus a short boxcar smoothing pass to suppress the 2*f_c mixer ripple.
fn fm_demodulate(signal: &[f64], sr: f64) -> Vec<f32> {
    let mut freqs = Vec::with_capacity(signal.len());
    let omega = 2.0 * PI * 1900.0 / sr;
    let alpha = 0.14f64;
    let mut lp_i = 0.0f64;
    let mut lp_q = 0.0f64;
    let mut prev_i = 0.0f64;
    let mut prev_q = 0.0f64;
    let scale = sr / (2.0 * PI);

    for (n, &s) in signal.iter().enumerate() {
        let ang = omega * (n as f64);
        let mix_i = s * ang.cos();
        let mix_q = -s * ang.sin();
        lp_i += alpha * (mix_i - lp_i);
        lp_q += alpha * (mix_q - lp_q);
        // Multiply current complex sample by conjugate of previous.
        let re = lp_i * prev_i + lp_q * prev_q;
        let im = lp_q * prev_i - lp_i * prev_q;
        let f = 1900.0 + scale * im.atan2(re);
        freqs.push(f.clamp(1000.0, 2600.0) as f32);
        prev_i = lp_i;
        prev_q = lp_q;
    }
    freqs
}

fn freq_to_luma(freqs: &[f32], start: f64, width: f64) -> u8 {
    let i0 = (start.max(0.0) as usize).min(freqs.len());
    let i1 = ((start + width).max(start + 1.0) as usize).min(freqs.len());
    if i1 <= i0 {
        return 0;
    }
    let sum: f64 = freqs[i0..i1].iter().map(|&f| f64::from(f)).sum();
    let avg = sum / ((i1 - i0) as f64);
    let norm = ((avg - 1500.0) / 800.0).clamp(0.0, 1.0);
    (norm * 255.0).round() as u8
}

fn find_sync_pulse_near(freqs: &[f32], center: f64, sr: f64, sync_ms: f64) -> f64 {
    let ms = sr / 1000.0;
    let sync_len = (sync_ms * ms).max(8.0) as usize;
    let search = (18.0 * ms) as isize;
    let step = (0.5 * ms).max(1.0) as usize;
    let start_i = ((center as isize) - search).max(0) as usize;
    let end_i = ((center as isize) + search)
        .max(0)
        .min(freqs.len().saturating_sub(sync_len) as isize) as usize;
    if end_i <= start_i || sync_len == 0 {
        return center;
    }
    let mut best_pos = start_i;
    let mut best_avg = f64::INFINITY;
    let mut idx = start_i;
    while idx < end_i {
        let avg: f64 = freqs[idx..idx + sync_len]
            .iter()
            .map(|&f| f64::from(f))
            .sum::<f64>()
            / (sync_len as f64);
        if avg < best_avg {
            best_avg = avg;
            best_pos = idx;
        }
        idx += step;
    }
    if best_avg < 1380.0 {
        best_pos as f64
    } else {
        center
    }
}

fn decode_rgb_image(freqs: &[f32], sr: f64, mode: SstvMode) -> Vec<u8> {
    let mut rgb = vec![0u8; IMAGE_WIDTH * IMAGE_HEIGHT * 3];
    let ms = sr / 1000.0;
    let scan_w = mode.color_scan_ms() * ms;
    let px_w = scan_w / (IMAGE_WIDTH as f64);
    let line_len = mode.line_total_ms() * ms;

    let (sync_ms, sync_offset_in_line) = match mode {
        SstvMode::Scottie1 => (9.0, 1.5 + 138.240 + 1.5 + 138.240),
        SstvMode::Scottie2 => (9.0, 1.5 + 88.064 + 1.5 + 88.064),
        SstvMode::Martin1 | SstvMode::Martin2 => (4.862, 0.0),
    };

    let mut pos = match mode {
        // Scottie begins with a 9.0 ms sync pulse before line 0.
        SstvMode::Scottie1 | SstvMode::Scottie2 => 9.0 * ms,
        SstvMode::Martin1 | SstvMode::Martin2 => 0.0,
    };

    for row in 0..IMAGE_HEIGHT {
        // Lock onto each line's 1200 Hz horizontal sync pulse to eliminate clock drift/slant.
        let expected_sync = pos + sync_offset_in_line * ms;
        let locked_sync = find_sync_pulse_near(freqs, expected_sync, sr, sync_ms);
        if (locked_sync - expected_sync).abs() <= 18.0 * ms {
            pos = locked_sync - sync_offset_in_line * ms;
        }

        let base = pos;
        let (g_off, b_off, r_off) = match mode {
            SstvMode::Scottie1 => (
                base + 1.5 * ms,
                base + (1.5 + 138.240 + 1.5) * ms,
                base + (1.5 + 138.240 + 1.5 + 138.240 + 9.0 + 1.5) * ms,
            ),
            SstvMode::Scottie2 => (
                base + 1.5 * ms,
                base + (1.5 + 88.064 + 1.5) * ms,
                base + (1.5 + 88.064 + 1.5 + 88.064 + 9.0 + 1.5) * ms,
            ),
            SstvMode::Martin1 => (
                base + (4.862 + 0.572) * ms,
                base + (4.862 + 0.572 + 146.432 + 0.572) * ms,
                base + (4.862 + 0.572 + 2.0 * (146.432 + 0.572)) * ms,
            ),
            SstvMode::Martin2 => (
                base + (4.862 + 0.572) * ms,
                base + (4.862 + 0.572 + 73.216 + 0.572) * ms,
                base + (4.862 + 0.572 + 2.0 * (73.216 + 0.572)) * ms,
            ),
        };
        for col in 0..IMAGE_WIDTH {
            let off = (row * IMAGE_WIDTH + col) * 3;
            let dx = (col as f64) * px_w;
            rgb[off] = freq_to_luma(freqs, r_off + dx, px_w);
            rgb[off + 1] = freq_to_luma(freqs, g_off + dx, px_w);
            rgb[off + 2] = freq_to_luma(freqs, b_off + dx, px_w);
        }
        pos += line_len;
    }
    rgb
}

fn encode_rgb_png(rgb: &[u8], width: usize, height: usize) -> Option<Vec<u8>> {
    if rgb.len() != width * height * 3 {
        return None;
    }
    let mut raw = Vec::with_capacity((width * 3 + 1) * height);
    for row in 0..height {
        raw.push(0); // filter type 0 (None)
        let start = row * width * 3;
        raw.extend_from_slice(&rgb[start..start + width * 3]);
    }
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&raw).ok()?;
    let idat = enc.finish().ok()?;

    let mut png = Vec::with_capacity(idat.len() + 64);
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&(width as u32).to_be_bytes());
    ihdr.extend_from_slice(&(height as u32).to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    write_png_chunk(&mut png, b"IHDR", &ihdr);
    write_png_chunk(&mut png, b"IDAT", &idat);
    write_png_chunk(&mut png, b"IEND", &[]);
    Some(png)
}

fn write_png_chunk(out: &mut Vec<u8>, ctype: &[u8; 4], payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(ctype);
    out.extend_from_slice(payload);
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(ctype);
    hasher.update(payload);
    out.extend_from_slice(&hasher.finalize().to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vis_mode_mapping_is_exact() {
        assert_eq!(SstvMode::from_vis(60), Some(SstvMode::Scottie1));
        assert_eq!(SstvMode::from_vis(56), Some(SstvMode::Scottie2));
        assert_eq!(SstvMode::from_vis(44), Some(SstvMode::Martin1));
        assert_eq!(SstvMode::from_vis(40), Some(SstvMode::Martin2));
        assert_eq!(SstvMode::from_vis(0), None);
    }

    #[test]
    fn encodes_valid_png() {
        let rgb = vec![128u8; IMAGE_WIDTH * IMAGE_HEIGHT * 3];
        let png = encode_rgb_png(&rgb, IMAGE_WIDTH, IMAGE_HEIGHT).expect("png");
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert!(png.ends_with(b"IEND\xaeB`\x82"));
    }

    #[test]
    fn empty_and_short_wav_return_false() {
        let mut out = AnalyzerOutput::default();
        let fmt = PcmFormat {
            audio_fmt: 1,
            channels: 1,
            sample_rate: 48_000,
            bits_per_sample: 16,
        };
        assert!(!detect_and_decode_sstv(&[], fmt, "empty.wav", 44, &mut out));
        assert!(!detect_and_decode_sstv(
            &[0u8; 4096],
            fmt,
            "short.wav",
            44,
            &mut out
        ));
    }
}
