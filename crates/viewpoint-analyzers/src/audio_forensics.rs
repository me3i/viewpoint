//! Bounded, pure-Rust PCM audio forensics for WAV files.
//!
//! Capabilities:
//! - Sample statistics (peak, RMS, DC offset, LSB bias)
//! - PCM LSB payload probing (magic signatures & flag patterns only; no noise spam)
//! - Amplitude-envelope burst / silence segmentation
//! - Strict DTMF decoding via Goertzel filtering
//! - Single-tone Morse code (on/off keyed) detection and ITU decoding
//! - Automatic STFT/Goertzel spectrogram extraction for multi-tone bitmap/text audio

use std::f64::consts::PI;

use viewpoint_core::{
    AnalyzerOutput, Confidence, EvidenceStatus, ExtractedArtifact, FindingDraft, MetadataEntry,
    Severity, TransformationStep, strings::find_flags,
};

const MAX_SAMPLES: usize = 2_000_000;
const MAX_BURSTS: usize = 256;
const MAX_LSB_BYTES: usize = 8192;

const DTMF_LOW: [f64; 4] = [697.0, 770.0, 852.0, 941.0];
const DTMF_HIGH: [f64; 4] = [1209.0, 1336.0, 1477.0, 1633.0];
const DTMF_MAP: [[char; 4]; 4] = [
    ['1', '2', '3', 'A'],
    ['4', '5', '6', 'B'],
    ['7', '8', '9', 'C'],
    ['*', '0', '#', 'D'],
];

#[derive(Debug, Clone, Copy)]
struct Burst {
    start: usize,
    end: usize,
    rms: f64,
}

/// Uncompressed PCM format parameters for WAV analysis.
#[derive(Debug, Clone, Copy)]
pub struct PcmFormat {
    pub audio_fmt: u16,
    pub channels: u16,
    pub sample_rate: u32,
    pub bits_per_sample: u16,
}

/// Analyze uncompressed PCM audio payload from a WAV `data` chunk.
pub fn analyze_pcm_wav(
    pcm: &[u8],
    data_offset: usize,
    root_name: &str,
    fmt: PcmFormat,
    out: &mut AnalyzerOutput,
) {
    let PcmFormat {
        audio_fmt,
        channels,
        sample_rate,
        bits_per_sample,
    } = fmt;
    if audio_fmt != 1 || !(1..=2).contains(&channels) || !(1000..=192_000).contains(&sample_rate) {
        return;
    }
    if bits_per_sample != 8 && bits_per_sample != 16 {
        return;
    }

    let bytes_per_sample = (bits_per_sample / 8) as usize;
    let ch_count = channels as usize;
    let frame_bytes = bytes_per_sample.saturating_mul(ch_count);
    if frame_bytes == 0 || pcm.len() < frame_bytes {
        return;
    }

    let total_frames = (pcm.len() / frame_bytes).min(MAX_SAMPLES);
    if total_frames < 32 {
        return;
    }

    // Decode mono (channel 0) normalized samples in [-1.0, 1.0] and raw LSBs.
    let mut mono = Vec::with_capacity(total_frames);
    let mut raw_lsb_ch0 = Vec::with_capacity(total_frames.min(MAX_LSB_BYTES * 8));
    let mut min_val = f64::INFINITY;
    let mut max_val = f64::NEG_INFINITY;
    let mut sum = 0.0f64;
    let mut sum_sq = 0.0f64;
    let mut lsb_ones = 0usize;

    for i in 0..total_frames {
        let off = i * frame_bytes;
        let (norm, lsb) = if bits_per_sample == 16 {
            let Some(pair) = pcm.get(off..off + 2) else {
                break;
            };
            let s = i16::from_le_bytes([pair[0], pair[1]]);
            (f64::from(s) / 32768.0, (s & 1) as u8)
        } else {
            let Some(&u) = pcm.get(off) else {
                break;
            };
            let centered = f64::from(u) - 128.0;
            (centered / 128.0, u & 1)
        };
        if norm < min_val {
            min_val = norm;
        }
        if norm > max_val {
            max_val = norm;
        }
        sum += norm;
        sum_sq += norm * norm;
        lsb_ones += usize::from(lsb);
        mono.push(norm);
        if raw_lsb_ch0.len() < MAX_LSB_BYTES * 8 {
            raw_lsb_ch0.push(lsb);
        }
    }

    if mono.is_empty() {
        return;
    }

    let n = mono.len() as f64;
    let dc = sum / n;
    let rms = (sum_sq / n).sqrt();
    let lsb_ratio = lsb_ones as f64 / n;

    out.metadata.push(MetadataEntry {
        group: "audio_signal".to_string(),
        key: "samples_analyzed".to_string(),
        value: format!("{} ({:.2}s)", mono.len(), n / f64::from(sample_rate)),
        offset: Some(data_offset as u64),
    });
    out.metadata.push(MetadataEntry {
        group: "audio_signal".to_string(),
        key: "peak_and_rms".to_string(),
        value: format!(
            "min={min_val:.3}, max={max_val:.3}, rms={rms:.3}, dc={dc:.4}, lsb_ones={:.1}%",
            lsb_ratio * 100.0
        ),
        offset: None,
    });

    // 1. Probe PCM LSB bitstreams for embedded file signatures or flag patterns.
    probe_pcm_lsb(&raw_lsb_ch0, data_offset, root_name, "ch0", out);
    if ch_count == 2 {
        let mut raw_lsb_interleaved = Vec::with_capacity(total_frames.min(MAX_LSB_BYTES * 4) * 2);
        for i in 0..total_frames {
            if raw_lsb_interleaved.len() >= MAX_LSB_BYTES * 8 {
                break;
            }
            let off = i * frame_bytes;
            for c in 0..2 {
                let c_off = off + c * bytes_per_sample;
                let Some(&b) = pcm.get(c_off) else {
                    break;
                };
                raw_lsb_interleaved.push(b & 1);
            }
        }
        probe_pcm_lsb(
            &raw_lsb_interleaved,
            data_offset,
            root_name,
            "interleaved",
            out,
        );
    }

    // 1b. Check for SSTV image transmissions (Scottie 1/2, Martin 1/2).
    crate::sstv::detect_and_decode_sstv(pcm, fmt, root_name, data_offset, out);

    // Skip spectral/burst analysis on silence.
    if rms < 1e-4 {
        return;
    }

    // 1c. Goertzel spectral-band energy check (low/voice/high/near-ultrasonic).
    probe_spectral_bands(&mono, sample_rate, out);

    // 2. Segment active bursts vs silence gaps.
    let bursts = segment_bursts(&mono, sample_rate);
    if bursts.is_empty() {
        return;
    }
    let avg_burst_ms = bursts
        .iter()
        .map(|b| (b.end - b.start) as f64 * 1000.0 / f64::from(sample_rate))
        .sum::<f64>()
        / bursts.len() as f64;
    out.metadata.push(MetadataEntry {
        group: "audio_signal".to_string(),
        key: "tone_bursts".to_string(),
        value: format!("{} bursts, avg {:.1} ms", bursts.len(), avg_burst_ms),
        offset: None,
    });

    // 3. Strict DTMF detection.
    if let Some(dtmf) = decode_dtmf(&mono, sample_rate, &bursts) {
        let name = format!("{root_name}.dtmf.txt");
        out.findings.push(FindingDraft {
            title: "DTMF tone sequence decoded from WAV audio".to_string(),
            category: "steganography".to_string(),
            severity: Severity::Medium,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Decoded,
            description: format!(
                "Detected {} DTMF tones in PCM audio payload.",
                dtmf.chars().filter(|&c| c != ' ').count()
            ),
            evidence: dtmf.clone(),
            offset: Some(data_offset as u64),
            extraction_hint: Some(name.clone()),
        });
        out.extracted.push(ExtractedArtifact {
            name,
            data: dtmf.into_bytes(),
            step: TransformationStep {
                method: "wav_dtmf".to_string(),
                detail: "Goertzel DTMF decoder".to_string(),
                offset: Some(data_offset as u64),
                length: Some(pcm.len() as u64),
            },
            is_decode_step: true,
        });
        return;
    }

    // 4. Single-frequency Morse code detection.
    if let Some((morse_raw, decoded_text, carrier_hz)) = decode_morse(&mono, sample_rate, &bursts) {
        let name = format!("{root_name}.morse.txt");
        let body =
            format!("Carrier: ~{carrier_hz:.0} Hz\nMorse: {morse_raw}\nDecoded: {decoded_text}\n");
        out.findings.push(FindingDraft {
            title: "Morse code decoded from WAV audio".to_string(),
            category: "steganography".to_string(),
            severity: Severity::Medium,
            confidence: Confidence::High,
            status: EvidenceStatus::Decoded,
            description: format!(
                "On/off keyed tone bursts near {carrier_hz:.0} Hz match ITU Morse timing."
            ),
            evidence: decoded_text.chars().take(120).collect(),
            offset: Some(data_offset as u64),
            extraction_hint: Some(name.clone()),
        });
        out.extracted.push(ExtractedArtifact {
            name,
            data: body.into_bytes(),
            step: TransformationStep {
                method: "wav_morse".to_string(),
                detail: format!("On/off keyed Morse decoder (~{carrier_hz:.0} Hz)"),
                offset: Some(data_offset as u64),
                length: Some(pcm.len() as u64),
            },
            is_decode_step: true,
        });
        return;
    }

    // 5. Spectrogram / multi-tone bitmap extraction.
    if let Some((rendered, detail, freq_lo, freq_hi)) =
        extract_spectrogram(&mono, sample_rate, &bursts)
    {
        let name = format!("{root_name}.spectrogram.txt");
        out.metadata.push(MetadataEntry {
            group: "audio_signal".to_string(),
            key: "spectrogram_band".to_string(),
            value: format!("{freq_lo:.0}–{freq_hi:.0} Hz"),
            offset: None,
        });
        out.findings.push(FindingDraft {
            title: "Structured multi-tone / spectrogram pattern detected in WAV audio".to_string(),
            category: "steganography".to_string(),
            severity: Severity::Medium,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Extracted,
            description: detail.clone(),
            evidence: format!(
                "{} bursts spanning {freq_lo:.0}–{freq_hi:.0} Hz (rendered to {name})",
                bursts.len()
            ),
            offset: Some(data_offset as u64),
            extraction_hint: Some(name.clone()),
        });
        out.extracted.push(ExtractedArtifact {
            name,
            data: rendered.into_bytes(),
            step: TransformationStep {
                method: "wav_spectrogram".to_string(),
                detail,
                offset: Some(data_offset as u64),
                length: Some(pcm.len() as u64),
            },
            is_decode_step: false,
        });
    }
}

fn bits_to_bytes(bits: &[u8], msb_first: bool) -> Vec<u8> {
    bits.chunks_exact(8)
        .map(|chunk| {
            let mut v = 0u8;
            for (i, &bit) in chunk.iter().enumerate() {
                if bit != 0 {
                    let shift = if msb_first { 7 - i } else { i };
                    v |= 1 << shift;
                }
            }
            v
        })
        .collect()
}

fn probe_pcm_lsb(
    bits: &[u8],
    data_offset: usize,
    root_name: &str,
    channel_label: &str,
    out: &mut AnalyzerOutput,
) {
    if bits.len() < 64 {
        return;
    }
    let magics: &[(&[u8], &str)] = &[
        (b"PK\x03\x04", "ZIP"),
        (b"\x89PNG\r\n\x1a\n", "PNG"),
        (b"%PDF-", "PDF"),
        (b"\x7fELF", "ELF"),
        (b"GIF87a", "GIF"),
        (b"GIF89a", "GIF"),
        (b"\x1f\x8b\x08", "GZIP"),
        (b"BZh", "BZIP2"),
    ];
    for msb_first in [true, false] {
        let bytes = bits_to_bytes(bits, msb_first);
        let order = if msb_first { "msb" } else { "lsb" };
        if let Some((_, kind)) = magics.iter().find(|(sig, _)| bytes.starts_with(sig)) {
            let name = format!("{root_name}.pcm_lsb_{channel_label}_{order}.bin");
            out.findings.push(FindingDraft {
                title: format!("Embedded {kind} signature in WAV PCM LSB stream"),
                category: "steganography".to_string(),
                severity: Severity::High,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Extracted,
                description: format!(
                    "WAV PCM LSB bitstream ({channel_label}, {order}-first) begins with {kind} header."
                ),
                evidence: format!("{kind} magic at bit 0 ({} bytes extracted)", bytes.len()),
                offset: Some(data_offset as u64),
                extraction_hint: Some(name.clone()),
            });
            out.extracted.push(ExtractedArtifact {
                name,
                data: bytes,
                step: TransformationStep {
                    method: "wav_pcm_lsb".to_string(),
                    detail: format!("PCM LSB ({channel_label}, {order}-first) {kind} signature"),
                    offset: Some(data_offset as u64),
                    length: None,
                },
                is_decode_step: false,
            });
            return;
        }
        // Check for clean ASCII flag pattern in prefix.
        let prefix = &bytes[..bytes.len().min(512)];
        let printable = prefix
            .iter()
            .filter(|&&b| (0x20..=0x7E).contains(&b) || b == b'\n' || b == b'\r' || b == b'\t')
            .count();
        if prefix.len() >= 12 && printable * 100 >= prefix.len() * 92 {
            let text = String::from_utf8_lossy(prefix);
            let flags = find_flags(&text);
            if !flags.is_empty() || printable == prefix.len() {
                let name = format!("{root_name}.pcm_lsb_{channel_label}_{order}.txt");
                out.findings.push(FindingDraft {
                    title: "Hidden ASCII message in WAV PCM LSB stream".to_string(),
                    category: "steganography".to_string(),
                    severity: Severity::High,
                    confidence: Confidence::Confirmed,
                    status: EvidenceStatus::Extracted,
                    description: format!(
                        "WAV PCM LSB bitstream ({channel_label}, {order}-first) decodes to readable ASCII."
                    ),
                    evidence: text.chars().take(120).collect(),
                    offset: Some(data_offset as u64),
                    extraction_hint: Some(name.clone()),
                });
                out.extracted.push(ExtractedArtifact {
                    name,
                    data: prefix.to_vec(),
                    step: TransformationStep {
                        method: "wav_pcm_lsb".to_string(),
                        detail: format!("PCM LSB ({channel_label}, {order}-first) ASCII text"),
                        offset: Some(data_offset as u64),
                        length: Some(prefix.len() as u64),
                    },
                    is_decode_step: true,
                });
                return;
            }
        }
    }
}

fn goertzel_mag(samples: &[f64], sample_rate: f64, freq: f64) -> f64 {
    let n = samples.len();
    if n == 0 || freq <= 0.0 || freq >= sample_rate * 0.5 {
        return 0.0;
    }
    let w = 2.0 * PI * freq / sample_rate;
    let coeff = 2.0 * w.cos();
    let mut s1 = 0.0f64;
    let mut s2 = 0.0f64;
    for &x in samples {
        let s0 = x + coeff * s1 - s2;
        s2 = s1;
        s1 = s0;
    }
    let power = (s1 * s1 + s2 * s2 - coeff * s1 * s2).max(0.0);
    power.sqrt() * (2.0 / n as f64)
}

/// Measure relative Goertzel energy at representative frequencies across
/// low, voice, high, and near-ultrasonic bands (bounded sample window).
fn probe_spectral_bands(mono: &[f64], sample_rate: u32, out: &mut AnalyzerOutput) {
    let win = mono.len().min(65_536);
    if win < 512 || sample_rate < 8_000 {
        return;
    }
    let slice = &mono[..win];
    let nyquist = f64::from(sample_rate) / 2.0;
    let probe = |freq: f64| -> f64 {
        if freq >= nyquist * 0.95 {
            return 0.0;
        }
        let k = (0.5 + (win as f64 * freq) / f64::from(sample_rate)).floor();
        let omega = (2.0 * std::f64::consts::PI * k) / win as f64;
        let coeff = 2.0 * omega.cos();
        let mut q1 = 0.0f64;
        let mut q2 = 0.0f64;
        let denom = (win - 1).max(1) as f64;
        for (idx, &s) in slice.iter().enumerate() {
            // Apply Hann window so off-bin narrowband tones are still detected accurately.
            let w = 0.5 * (1.0 - (2.0 * std::f64::consts::PI * idx as f64 / denom).cos());
            let q0 = coeff * q1 - q2 + s * w;
            q2 = q1;
            q1 = q0;
        }
        (q1 * q1 + q2 * q2 - q1 * q2 * coeff).max(0.0).sqrt() / win as f64
    };

    let low = probe(250.0).max(probe(500.0));
    let voice = probe(1_000.0).max(probe(2_000.0));
    let high = probe(8_000.0).max(probe(12_000.0));
    let ultra = if nyquist > 17_000.0 {
        [17_000.0, 17_500.0, 18_000.0, 18_500.0, 19_000.0]
            .into_iter()
            .map(probe)
            .fold(0.0f64, f64::max)
    } else {
        0.0
    };

    out.metadata.push(MetadataEntry {
        group: "audio_signal".to_string(),
        key: "spectral_band_energy".to_string(),
        value: format!(
            "low={low:.5}, voice={voice:.5}, high={high:.5}, near_ultrasonic={ultra:.5}"
        ),
        offset: None,
    });

    let baseline = low.max(voice).max(1e-6);
    if ultra > 0.01 && ultra > baseline * 0.5 {
        out.findings.push(FindingDraft {
            title: "Anomalous near-ultrasonic energy in WAV audio".to_string(),
            category: "steganography".to_string(),
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            status: EvidenceStatus::Heuristic,
            description: format!(
                "Strong energy detected in the 17.5–19 kHz band (near_ultrasonic={ultra:.5} vs baseline={baseline:.5}), which may indicate hidden spectrogram data or an acoustic covert channel."
            ),
            evidence: format!("near_ultrasonic={ultra:.5}, baseline={baseline:.5}"),
            offset: None,
            extraction_hint: None,
        });
    }
}

fn segment_bursts(mono: &[f64], sample_rate: u32) -> Vec<Burst> {
    // 5 ms windows give crisp edges for DTMF, Morse, and spectrogram glyph slots.
    let win = ((sample_rate as usize) / 200).max(16);
    let mut rms_vals = Vec::with_capacity(mono.len() / win + 1);
    let mut max_rms = 0.0f64;
    for chunk in mono.chunks(win) {
        let sq: f64 = chunk.iter().map(|&x| x * x).sum();
        let r = (sq / chunk.len() as f64).sqrt();
        if r > max_rms {
            max_rms = r;
        }
        rms_vals.push(r);
    }
    if max_rms < 1e-4 {
        return Vec::new();
    }
    let threshold = (max_rms * 0.08).max(1e-4);
    let mut active_flags: Vec<bool> = rms_vals.iter().map(|&r| r >= threshold).collect();
    // Bridge isolated 1-window (5 ms) dips caused by per-column fade envelopes inside a single burst
    // (real inter-symbol gaps for DTMF, Morse, and spectrogram glyphs are >= 15–20 ms).
    if active_flags.len() >= 3 {
        for i in 1..active_flags.len() - 1 {
            if !active_flags[i] && active_flags[i - 1] && active_flags[i + 1] {
                active_flags[i] = true;
            }
        }
    }
    let mut bursts = Vec::new();
    let mut in_burst = false;
    let mut start_idx = 0usize;
    let mut sum_sq_acc = 0.0f64;
    let mut count_acc = 0usize;

    for (i, (&r, &active)) in rms_vals.iter().zip(active_flags.iter()).enumerate() {
        if active && !in_burst {
            in_burst = true;
            start_idx = i;
            sum_sq_acc = r * r;
            count_acc = 1;
        } else if active && in_burst {
            sum_sq_acc += r * r;
            count_acc += 1;
        } else if !active && in_burst {
            in_burst = false;
            let start = start_idx * win;
            let end = (i * win).min(mono.len());
            if end > start && bursts.len() < MAX_BURSTS {
                bursts.push(Burst {
                    start,
                    end,
                    rms: (sum_sq_acc / count_acc as f64).sqrt(),
                });
            }
        }
    }
    if in_burst && bursts.len() < MAX_BURSTS {
        let start = start_idx * win;
        let end = mono.len();
        if end > start {
            bursts.push(Burst {
                start,
                end,
                rms: (sum_sq_acc / count_acc.max(1) as f64).sqrt(),
            });
        }
    }
    bursts
}

fn decode_dtmf(mono: &[f64], sample_rate: u32, bursts: &[Burst]) -> Option<String> {
    if bursts.len() < 3 {
        return None;
    }
    let sr = f64::from(sample_rate);
    let mut out = String::new();
    let mut matched = 0usize;

    for (idx, b) in bursts.iter().enumerate() {
        let dur_ms = (b.end - b.start) as f64 * 1000.0 / sr;
        if !(25.0..=600.0).contains(&dur_ms) {
            return None;
        }
        let slice = &mono[b.start..b.end];
        let mut lows: Vec<(f64, usize)> = DTMF_LOW
            .iter()
            .enumerate()
            .map(|(i, &f)| (goertzel_mag(slice, sr, f), i))
            .collect();
        let mut highs: Vec<(f64, usize)> = DTMF_HIGH
            .iter()
            .enumerate()
            .map(|(i, &f)| (goertzel_mag(slice, sr, f), i))
            .collect();
        lows.sort_by(|a, b| b.0.total_cmp(&a.0));
        highs.sort_by(|a, b| b.0.total_cmp(&a.0));

        let (l1, li) = lows[0];
        let l2 = lows[1].0;
        let (h1, hi) = highs[0];
        let h2 = highs[1].0;

        // Require strong dominance inside each bank AND that the two tones explain the RMS.
        if l1 < 0.05 || h1 < 0.05 {
            return None;
        }
        if l2 * 2.5 > l1 || h2 * 2.5 > h1 {
            return None;
        }
        let dtmf_rms = ((l1 * l1 + h1 * h1) * 0.5).sqrt();
        if dtmf_rms < b.rms * 0.65 {
            return None;
        }
        // Check silence gap for word separator.
        if idx > 0 {
            let prev_end = bursts[idx - 1].end;
            let gap_ms = b.start.saturating_sub(prev_end) as f64 * 1000.0 / sr;
            if gap_ms > dur_ms * 1.5 {
                out.push(' ');
            }
        }
        out.push(DTMF_MAP[li][hi]);
        matched += 1;
    }

    if matched >= 3 { Some(out) } else { None }
}

fn decode_morse(mono: &[f64], sample_rate: u32, bursts: &[Burst]) -> Option<(String, String, f64)> {
    if bursts.len() < 4 {
        return None;
    }
    let sr = f64::from(sample_rate);
    let durs_ms: Vec<f64> = bursts
        .iter()
        .map(|b| (b.end - b.start) as f64 * 1000.0 / sr)
        .collect();
    let min_dur = durs_ms.iter().copied().fold(f64::INFINITY, f64::min);
    let max_dur = durs_ms.iter().copied().fold(0.0f64, f64::max);
    if min_dur < 15.0 || max_dur < min_dur * 2.1 || max_dur > min_dur * 6.0 {
        return None;
    }

    // Verify all bursts share a dominant single carrier frequency.
    let first = &mono[bursts[0].start..bursts[0].end];
    let mut best_freq = 0.0f64;
    let mut best_mag = 0.0f64;
    let nyq = (sr * 0.45).min(4000.0);
    let mut f = 200.0f64;
    while f <= nyq {
        let m = goertzel_mag(first, sr, f);
        if m > best_mag {
            best_mag = m;
            best_freq = f;
        }
        f += 25.0;
    }
    if best_mag < bursts[0].rms * 0.85 {
        return None;
    }
    for b in bursts.iter().skip(1).take(16) {
        let slice = &mono[b.start..b.end];
        let m = goertzel_mag(slice, sr, best_freq);
        if m < b.rms * 0.70 {
            return None;
        }
    }

    let unit = min_dur;
    let dash_thresh = unit * 1.9;
    let char_gap_thresh = unit * 2.0;
    let word_gap_thresh = unit * 5.0;

    let mut symbols = String::new();
    for (i, b) in bursts.iter().enumerate() {
        if i > 0 {
            let gap_ms = b.start.saturating_sub(bursts[i - 1].end) as f64 * 1000.0 / sr;
            if gap_ms >= word_gap_thresh {
                symbols.push_str(" / ");
            } else if gap_ms >= char_gap_thresh {
                symbols.push(' ');
            }
        }
        if durs_ms[i] >= dash_thresh {
            symbols.push('-');
        } else {
            symbols.push('.');
        }
    }

    let mut decoded = String::new();
    let mut total_tokens = 0usize;
    let mut valid_tokens = 0usize;
    for tok in symbols.split(' ') {
        if tok.is_empty() {
            continue;
        }
        if tok == "/" {
            decoded.push(' ');
            continue;
        }
        total_tokens += 1;
        if let Some(ch) = morse_to_char(tok) {
            decoded.push(ch);
            valid_tokens += 1;
        } else {
            decoded.push('?');
        }
    }

    if total_tokens >= 2 && valid_tokens * 5 >= total_tokens * 4 {
        Some((symbols, decoded, best_freq))
    } else {
        None
    }
}

fn morse_to_char(code: &str) -> Option<char> {
    Some(match code {
        ".-" => 'A',
        "-..." => 'B',
        "-.-." => 'C',
        "-.." => 'D',
        "." => 'E',
        "..-." => 'F',
        "--." => 'G',
        "...." => 'H',
        ".." => 'I',
        ".---" => 'J',
        "-.-" => 'K',
        ".-.." => 'L',
        "--" => 'M',
        "-." => 'N',
        "---" => 'O',
        ".--." => 'P',
        "--.-" => 'Q',
        ".-." => 'R',
        "..." => 'S',
        "-" => 'T',
        "..-" => 'U',
        "...-" => 'V',
        ".--" => 'W',
        "-..-" => 'X',
        "-.--" => 'Y',
        "--.." => 'Z',
        "-----" => '0',
        ".----" => '1',
        "..---" => '2',
        "...--" => '3',
        "....-" => '4',
        "....." => '5',
        "-...." => '6',
        "--..." => '7',
        "---.." => '8',
        "----." => '9',
        ".-.-.-" => '.',
        "--..--" => ',',
        "..--.." => '?',
        "-..-." => '/',
        "-....-" => '-',
        _ => return None,
    })
}

/// Automatically discover multi-tone / spectrogram bitmap content in bursty PCM audio.
/// Returns `(rendered_ascii, detail, freq_lo, freq_hi)` when clear structured time-frequency
/// patterns are present.
fn extract_spectrogram(
    mono: &[f64],
    sample_rate: u32,
    bursts: &[Burst],
) -> Option<(String, String, f64, f64)> {
    if bursts.len() < 3 {
        return None;
    }
    let sr = f64::from(sample_rate);
    let durs_ms: Vec<f64> = bursts
        .iter()
        .map(|b| (b.end - b.start) as f64 * 1000.0 / sr)
        .collect();
    let median_ms = {
        let mut sorted = durs_ms.clone();
        sorted.sort_by(f64::total_cmp);
        sorted[sorted.len() / 2]
    };
    // Look for uniform or near-uniform multi-tone character slots (e.g. 40ms–400ms each).
    if !(35.0..=500.0).contains(&median_ms) {
        return None;
    }
    let uniform_count = durs_ms
        .iter()
        .filter(|&&d| d >= median_ms * 0.7 && d <= median_ms * 1.35)
        .count();
    if uniform_count * 4 < bursts.len() * 3 {
        return None;
    }

    // Discover active frequency band from up to 16 sampled bursts.
    let nyq = (sr * 0.45).min(8000.0);
    let step_hz = 100.0f64;
    let mut freqs = Vec::new();
    let mut f = 200.0f64;
    while f <= nyq {
        freqs.push(f);
        f += step_hz;
    }
    if freqs.len() < 4 {
        return None;
    }

    let mut global_peak = 0.0f64;
    let mut band_peaks = vec![0.0f64; freqs.len()];
    let sample_step = (bursts.len() / 16).max(1);
    for b in bursts.iter().step_by(sample_step) {
        let slice = &mono[b.start..b.end];
        for (fi, &freq) in freqs.iter().enumerate() {
            let m = goertzel_mag(slice, sr, freq);
            if m > band_peaks[fi] {
                band_peaks[fi] = m;
            }
            if m > global_peak {
                global_peak = m;
            }
        }
    }
    if global_peak < 0.02 {
        return None;
    }

    let active_indices: Vec<usize> = band_peaks
        .iter()
        .enumerate()
        .filter(|&(_, &p)| p >= global_peak * 0.22)
        .map(|(i, _)| i)
        .collect();
    if active_indices.len() < 3 {
        return None;
    }

    let freq_lo = freqs[active_indices[0]];
    let freq_hi = freqs[*active_indices.last().unwrap_or(&0)];
    if freq_hi - freq_lo < 400.0 {
        return None;
    }

    // Build a clean 7-row (or up to 16-row) frequency grid spanning [freq_lo, freq_hi].
    // Detect distinct peak clusters first so uneven harmonic grids (like 900,1300,1750,2200,2650,3100,3500)
    // snap cleanly to the exact active tones!
    let mut row_freqs = cluster_peak_freqs(&freqs, &band_peaks, global_peak * 0.20, 16);
    if row_freqs.len() < 3 {
        let rows = 7usize;
        row_freqs = (0..rows)
            .map(|r| freq_lo + (freq_hi - freq_lo) * (r as f64) / ((rows - 1) as f64))
            .collect();
    }
    row_freqs.sort_by(|a, b| b.total_cmp(a)); // High freq on top (standard spectrogram orientation).

    // Sub-divide each burst into 5 time columns and check whether energy actually varies
    // across sub-frames (distinguishes real spectrogram glyphs from static chords!).
    let sub_cols = 5usize;
    let mut sub_grid: Vec<Vec<Vec<bool>>> = Vec::with_capacity(bursts.len());
    let mut sub_mags: Vec<Vec<Vec<f64>>> = Vec::with_capacity(bursts.len());
    let mut cell_peak = 0.0f64;

    for b in bursts.iter().take(64) {
        let len = b.end - b.start;
        let sub_len = len / sub_cols;
        if sub_len < 32 {
            return None;
        }
        let mut glyph_mags = vec![vec![0.0f64; sub_cols]; row_freqs.len()];
        for col in 0..sub_cols {
            let s0 = b.start + col * sub_len;
            let s1 = (s0 + sub_len).min(b.end);
            let slice = &mono[s0..s1];
            for (r, &rf) in row_freqs.iter().enumerate() {
                let m = goertzel_mag(slice, sr, rf);
                if let Some(cell) = glyph_mags.get_mut(r).and_then(|row| row.get_mut(col)) {
                    *cell = m;
                }
                if m > cell_peak {
                    cell_peak = m;
                }
            }
        }
        sub_mags.push(glyph_mags);
    }

    if cell_peak < 0.02 {
        return None;
    }

    let thresh = cell_peak * 0.25;
    let mut varying_bursts = 0usize;
    let mut total_on = 0usize;
    let mut total_cells = 0usize;

    for gm in &sub_mags {
        let mut bools = vec![vec![false; sub_cols]; row_freqs.len()];
        let mut burst_varies = false;
        for (r, row_m) in gm.iter().enumerate() {
            let mut first_on = None;
            for (c, &m) in row_m.iter().enumerate() {
                let on = m >= thresh;
                bools[r][c] = on;
                total_cells += 1;
                if on {
                    total_on += 1;
                }
                match first_on {
                    None => first_on = Some(on),
                    Some(prev) if prev != on => burst_varies = true,
                    _ => {}
                }
            }
        }
        if burst_varies {
            varying_bursts += 1;
        }
        sub_grid.push(bools);
    }

    // Require genuine time-frequency glyph modulation (not just static repeated chords or broadband noise).
    let fill_ratio = total_on as f64 / total_cells.max(1) as f64;
    if varying_bursts * 2 < sub_grid.len() || !(0.05..=0.75).contains(&fill_ratio) {
        return None;
    }

    // Compute silence gap positions to preserve word spacing in the rendered spectrogram.
    let gap_threshold_ms = median_ms * 0.9;
    let mut slots: Vec<Option<usize>> = Vec::with_capacity(sub_grid.len() + 8);
    for (i, _b) in bursts.iter().take(sub_grid.len()).enumerate() {
        if i > 0 {
            let gap_ms = bursts[i].start.saturating_sub(bursts[i - 1].end) as f64 * 1000.0 / sr;
            if gap_ms >= gap_threshold_ms {
                slots.push(None);
            }
        }
        slots.push(Some(i));
    }

    // Render in rows of up to 10 glyph slots for clean readability.
    let mut rendered = String::new();
    let per_line = 10usize;
    let total_chunks = slots.len().div_ceil(per_line);
    for (ci, chunk) in slots.chunks(per_line).enumerate() {
        if total_chunks > 1 {
            rendered.push_str(&format!("--- Row {} ---\n", ci + 1));
        }
        for (r, &rf) in row_freqs.iter().enumerate() {
            rendered.push_str(&format!("{rf:4.0} Hz | "));
            for (si, slot) in chunk.iter().enumerate() {
                if si > 0 {
                    rendered.push_str("  ");
                }
                match slot {
                    None => {
                        for _ in 0..sub_cols {
                            rendered.push(' ');
                        }
                    }
                    Some(bi) => {
                        for &on in &sub_grid[*bi][r] {
                            rendered.push(if on { '#' } else { ' ' });
                        }
                    }
                }
            }
            rendered.push('\n');
        }
        rendered.push('\n');
    }

    let detail = format!(
        "Detected {} uniform multi-tone bursts (~{median_ms:.0} ms each) across {freq_lo:.0}–{freq_hi:.0} Hz with {} frequency rows; rendered ASCII spectrogram.",
        sub_grid.len(),
        row_freqs.len()
    );
    Some((rendered, detail, freq_lo, freq_hi))
}

fn cluster_peak_freqs(freqs: &[f64], mags: &[f64], thresh: f64, max_rows: usize) -> Vec<f64> {
    let mut peaks = Vec::new();
    let mut i = 0usize;
    while i < freqs.len() {
        if mags[i] < thresh {
            i += 1;
            continue;
        }
        // Group adjacent bins above threshold and pick the local maximum.
        let mut best_i = i;
        let mut best_m = mags[i];
        while i < freqs.len() && mags[i] >= thresh {
            if mags[i] > best_m {
                best_m = mags[i];
                best_i = i;
            }
            i += 1;
        }
        peaks.push((best_m, freqs[best_i]));
    }
    peaks.sort_by(|a, b| b.0.total_cmp(&a.0));
    peaks.truncate(max_rows);
    peaks.into_iter().map(|(_, f)| f).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_sine_i16(freq: f64, sample_rate: u32, len: usize, amp: f64) -> Vec<f64> {
        (0..len)
            .map(|i| (2.0 * PI * freq * (i as f64) / f64::from(sample_rate)).sin() * amp)
            .collect()
    }

    fn f64_to_pcm16(samples: &[f64]) -> Vec<u8> {
        let mut out = Vec::with_capacity(samples.len() * 2);
        for &s in samples {
            let v = (s.clamp(-1.0, 1.0) * 32000.0) as i16;
            out.extend_from_slice(&v.to_le_bytes());
        }
        out
    }

    #[test]
    fn decodes_dtmf_sequence() {
        let sr = 8000u32;
        let tone_len = 640; // 80ms
        let gap_len = 320; // 40ms
        let seq = [
            (697.0, 1209.0),
            (697.0, 1336.0),
            (697.0, 1477.0),
            (770.0, 1209.0),
        ]; // 1234
        let mut samples = Vec::new();
        for (lf, hf) in seq {
            let a = make_sine_i16(lf, sr, tone_len, 0.4);
            let b = make_sine_i16(hf, sr, tone_len, 0.4);
            for i in 0..tone_len {
                samples.push(a[i] + b[i]);
            }
            samples.extend(std::iter::repeat_n(0.0, gap_len));
        }
        let pcm = f64_to_pcm16(&samples);
        let mut out = AnalyzerOutput::default();
        let fmt = PcmFormat {
            audio_fmt: 1,
            channels: 1,
            sample_rate: sr,
            bits_per_sample: 16,
        };
        analyze_pcm_wav(&pcm, 44, "dtmf.wav", fmt, &mut out);
        assert!(
            out.extracted
                .iter()
                .any(|e| String::from_utf8_lossy(&e.data) == "1234"),
            "expected DTMF 1234, got: {:?}",
            out.extracted
        );
    }

    #[test]
    fn decodes_morse_sos() {
        let sr = 8000u32;
        let unit = 480; // 60ms
        let dot = unit;
        let dash = unit * 3;
        let sym_gap = unit;
        let char_gap = unit * 3;
        let mut samples = Vec::new();
        let pattern: &[&[usize]] = &[&[dot, dot, dot], &[dash, dash, dash], &[dot, dot, dot]];
        for (gi, g) in pattern.iter().enumerate() {
            for (si, &dur) in g.iter().enumerate() {
                samples.extend(make_sine_i16(800.0, sr, dur, 0.6));
                if si + 1 < g.len() {
                    samples.extend(std::iter::repeat_n(0.0, sym_gap));
                }
            }
            if gi + 1 < pattern.len() {
                samples.extend(std::iter::repeat_n(0.0, char_gap));
            }
        }
        let pcm = f64_to_pcm16(&samples);
        let mut out = AnalyzerOutput::default();
        let fmt = PcmFormat {
            audio_fmt: 1,
            channels: 1,
            sample_rate: sr,
            bits_per_sample: 16,
        };
        analyze_pcm_wav(&pcm, 44, "sos.wav", fmt, &mut out);
        assert!(
            out.extracted
                .iter()
                .any(|e| String::from_utf8_lossy(&e.data).contains("SOS")),
            "expected Morse SOS, got: {:?}",
            out.extracted
        );
    }

    #[test]
    fn extracts_pcm_lsb_flag() {
        let secret = b"flag{wav_lsb_secret}";
        let mut samples = vec![0i16; secret.len() * 8];
        for (bi, &byte) in secret.iter().enumerate() {
            for bit in 0..8 {
                let idx = bi * 8 + bit;
                let v = (byte >> (7 - bit)) & 1;
                samples[idx] = 1000 + i16::from(v);
            }
        }
        let mut pcm = Vec::with_capacity(samples.len() * 2);
        for s in samples {
            pcm.extend_from_slice(&s.to_le_bytes());
        }
        let mut out = AnalyzerOutput::default();
        let fmt = PcmFormat {
            audio_fmt: 1,
            channels: 1,
            sample_rate: 44100,
            bits_per_sample: 16,
        };
        analyze_pcm_wav(&pcm, 44, "lsb.wav", fmt, &mut out);
        assert!(
            out.extracted
                .iter()
                .any(|e| String::from_utf8_lossy(&e.data).contains("flag{wav_lsb_secret}")),
            "expected LSB flag extraction, got: {:?}",
            out.extracted
        );
    }

    #[test]
    fn extracts_spectrogram_from_multitone_glyphs() {
        let sr = 16000u32;
        let sub_len = 320; // 20ms per column -> 100ms per 5-col glyph
        let gap_len = 320; // 20ms gap
        let freqs = [2400.0, 1800.0, 1200.0];
        // Alternating glyphs with distinct time-frequency patterns.
        let g_a = [[1, 1, 1, 1, 1], [1, 0, 0, 0, 1], [1, 0, 0, 0, 1]];
        let g_b = [[0, 0, 1, 0, 0], [1, 1, 1, 1, 1], [0, 0, 1, 0, 0]];
        let glyphs = [g_a, g_b, g_a, g_b];
        let mut samples = Vec::new();
        for g in glyphs {
            for col in 0..5 {
                for i in 0..sub_len {
                    let mut v = 0.0;
                    for (row, &f) in g.iter().zip(freqs.iter()) {
                        if row[col] == 1 {
                            v += (2.0 * PI * f * (i as f64) / f64::from(sr)).sin() * 0.25;
                        }
                    }
                    samples.push(v);
                }
            }
            samples.extend(std::iter::repeat_n(0.0, gap_len));
        }
        let pcm = f64_to_pcm16(&samples);
        let mut out = AnalyzerOutput::default();
        let fmt = PcmFormat {
            audio_fmt: 1,
            channels: 1,
            sample_rate: sr,
            bits_per_sample: 16,
        };
        analyze_pcm_wav(&pcm, 44, "spec.wav", fmt, &mut out);
        assert!(
            out.extracted
                .iter()
                .any(|e| e.name.ends_with(".spectrogram.txt")),
            "expected spectrogram extraction, got: {:?}",
            out.extracted
        );
    }

    #[test]
    fn silence_and_empty_produce_no_findings() {
        let fmt = PcmFormat {
            audio_fmt: 1,
            channels: 1,
            sample_rate: 44100,
            bits_per_sample: 16,
        };
        let mut out = AnalyzerOutput::default();
        analyze_pcm_wav(&[], 44, "empty.wav", fmt, &mut out);
        assert!(out.findings.is_empty());
        assert!(out.extracted.is_empty());

        let silence = vec![0u8; 4410];
        let mut out2 = AnalyzerOutput::default();
        analyze_pcm_wav(&silence, 44, "silent.wav", fmt, &mut out2);
        assert!(out2.findings.is_empty());
        assert!(out2.extracted.is_empty());
    }
}
