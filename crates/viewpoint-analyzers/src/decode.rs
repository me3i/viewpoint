use std::io::Read;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};

use viewpoint_core::{
    Analyzer, AnalyzerContext, AnalyzerOutput, Confidence, EvidenceStatus, ExtractedArtifact,
    FindingDraft, InvestigationMode, Severity, TransformationStep, UnresolvedDraft,
    identify::is_mostly_printable_utf8,
};

const MAX_DECOMPRESS_OUT_DEFAULT: usize = 8 * 1024 * 1024;
const MAX_DECOMPRESS_OUT_DEEP: usize = 32 * 1024 * 1024;
const MAX_TEXT_DECODE_DEFAULT: usize = 4 * 1024 * 1024;
const MAX_TEXT_DECODE_DEEP: usize = 16 * 1024 * 1024;
const MAX_CANDIDATES_DEFAULT: usize = 8;
const MAX_CANDIDATES_DEEP: usize = 24;
const MAX_BOMB_RATIO: u64 = 100;
const MAX_BOMB_MIN_OUTPUT: usize = 1024 * 1024;

/// Automatic recursive decoder (encodings, escapes, classical ciphers, compression).
pub struct DecodeAnalyzer;

impl Analyzer for DecodeAnalyzer {
    fn name(&self) -> &'static str {
        "decode"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        !ctx.data.is_empty()
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        let mut out = AnalyzerOutput::default();
        if ctx.decode_depth >= ctx.limits.max_decode_chain {
            let has_nested_stream = ctx.data.starts_with(&[0x1F, 0x8B, 0x08])
                || (looks_like_zlib(ctx.data)
                    && !matches!(
                        bounded_zlib_checked(ctx.data, 64 * 1024),
                        DecompressResult::Invalid
                    ));
            if has_nested_stream {
                out.unresolved.push(UnresolvedDraft {
                    reason: format!(
                        "Max decode chain depth ({}) reached; nested compressed stream was not decoded",
                        ctx.limits.max_decode_chain
                    ),
                    offset: Some(0),
                    limit_hit: true,
                });
            }
            return out;
        }
        let (max_candidates, max_decompress_out, max_text_cap) = match ctx.mode {
            InvestigationMode::Default => (
                MAX_CANDIDATES_DEFAULT,
                MAX_DECOMPRESS_OUT_DEFAULT,
                MAX_TEXT_DECODE_DEFAULT,
            ),
            InvestigationMode::Deep => (
                MAX_CANDIDATES_DEEP,
                MAX_DECOMPRESS_OUT_DEEP,
                MAX_TEXT_DECODE_DEEP,
            ),
        };
        let deep_hint = if ctx.mode == InvestigationMode::Default {
            " (rerun with --deep to raise to 32 MiB)"
        } else {
            ""
        };
        let mut emitted = 0usize;

        // 1. Decompression for raw gzip/zlib streams (whole artifact)
        if ctx.data.starts_with(&[0x1F, 0x8B, 0x08]) {
            match bounded_gzip_checked(ctx.data, max_decompress_out) {
                DecompressResult::Ok(decompressed) => {
                    if !decompressed.is_empty() && emitted < max_candidates {
                        emitted += 1;
                        let name = format!("{}.gunzip", strip_ext(ctx.name));
                        out.findings.push(FindingDraft {
                            title: "GZIP stream decompressed".to_string(),
                            category: "decode".to_string(),
                            severity: Severity::Info,
                            confidence: Confidence::Confirmed,
                            status: EvidenceStatus::Decoded,
                            description: format!(
                                "Decompressed {} bytes to {} bytes via GZIP.",
                                ctx.data.len(),
                                decompressed.len()
                            ),
                            evidence: format!(
                                "GZIP header 1F 8B 08 -> {} bytes",
                                decompressed.len()
                            ),
                            offset: Some(0),
                            extraction_hint: Some(name.clone()),
                        });
                        out.extracted.push(ExtractedArtifact {
                            name,
                            data: decompressed,
                            step: TransformationStep {
                                method: "gzip_decompress".to_string(),
                                detail: "GZIP stream decompression".to_string(),
                                offset: Some(0),
                                length: Some(ctx.data.len() as u64),
                            },
                            is_decode_step: true,
                        });
                    }
                }
                DecompressResult::BombRatio {
                    expanded,
                    compressed,
                    ratio,
                } => {
                    out.findings.push(FindingDraft {
                        title: "Potential GZIP decompression bomb".to_string(),
                        category: "archive_security".to_string(),
                        severity: Severity::High,
                        confidence: Confidence::Confirmed,
                        status: EvidenceStatus::Confirmed,
                        description: format!(
                            "Decompression stopped after expanding {compressed} bytes to {expanded} bytes (ratio {ratio}x >= {MAX_BOMB_RATIO}x)."
                        ),
                        evidence: format!(
                            "compressed={compressed}, expanded={expanded}, ratio={ratio}x"
                        ),
                        offset: Some(0),
                        extraction_hint: None,
                    });
                    out.unresolved.push(UnresolvedDraft {
                        reason: format!(
                            "GZIP decompression stopped at bomb ratio limit ({ratio}x)."
                        ),
                        offset: Some(0),
                        limit_hit: true,
                    });
                }
                DecompressResult::LimitHit => {
                    out.unresolved.push(UnresolvedDraft {
                        reason: format!(
                            "GZIP stream exceeded {} MiB decompression limit{deep_hint}",
                            max_decompress_out / (1024 * 1024)
                        ),
                        offset: Some(0),
                        limit_hit: true,
                    });
                }
                DecompressResult::Invalid => {
                    out.unresolved.push(UnresolvedDraft {
                        reason: "GZIP stream failed validation or is truncated/corrupted"
                            .to_string(),
                        offset: Some(0),
                        limit_hit: false,
                    });
                }
            }
        }

        if looks_like_zlib(ctx.data) {
            match bounded_zlib_checked(ctx.data, max_decompress_out) {
                DecompressResult::Ok(decompressed) => {
                    if !decompressed.is_empty() && emitted < max_candidates {
                        emitted += 1;
                        let name = format!("{}.zlib_out", ctx.name);
                        out.findings.push(FindingDraft {
                            title: "Zlib stream decompressed".to_string(),
                            category: "decode".to_string(),
                            severity: Severity::Info,
                            confidence: Confidence::Confirmed,
                            status: EvidenceStatus::Decoded,
                            description: format!(
                                "Decompressed {} bytes to {} bytes via zlib.",
                                ctx.data.len(),
                                decompressed.len()
                            ),
                            evidence: format!(
                                "zlib header {:02x} {:02x}",
                                ctx.data[0], ctx.data[1]
                            ),
                            offset: Some(0),
                            extraction_hint: Some(name.clone()),
                        });
                        out.extracted.push(ExtractedArtifact {
                            name,
                            data: decompressed,
                            step: TransformationStep {
                                method: "zlib_decompress".to_string(),
                                detail: "zlib stream decompression".to_string(),
                                offset: Some(0),
                                length: Some(ctx.data.len() as u64),
                            },
                            is_decode_step: true,
                        });
                    }
                }
                DecompressResult::BombRatio {
                    expanded,
                    compressed,
                    ratio,
                } => {
                    out.findings.push(FindingDraft {
                        title: "Potential zlib decompression bomb".to_string(),
                        category: "archive_security".to_string(),
                        severity: Severity::High,
                        confidence: Confidence::Confirmed,
                        status: EvidenceStatus::Confirmed,
                        description: format!(
                            "Decompression stopped after expanding {compressed} bytes to {expanded} bytes (ratio {ratio}x >= {MAX_BOMB_RATIO}x)."
                        ),
                        evidence: format!(
                            "compressed={compressed}, expanded={expanded}, ratio={ratio}x"
                        ),
                        offset: Some(0),
                        extraction_hint: None,
                    });
                    out.unresolved.push(UnresolvedDraft {
                        reason: format!(
                            "Zlib decompression stopped at bomb ratio limit ({ratio}x)."
                        ),
                        offset: Some(0),
                        limit_hit: true,
                    });
                }
                DecompressResult::LimitHit => {
                    out.unresolved.push(UnresolvedDraft {
                        reason: format!(
                            "Zlib stream exceeded {} MiB decompression limit{deep_hint}",
                            max_decompress_out / (1024 * 1024)
                        ),
                        offset: Some(0),
                        limit_hit: true,
                    });
                }
                DecompressResult::Invalid => {}
            }
        }

        // Only run text decoders on printable UTF-8 text (4 MiB default / 16 MiB --deep).
        // If input exceeds the cap, report partial inspection rather than silently truncating.
        let max_text_len = (ctx.limits.max_artifact_bytes as usize).min(max_text_cap);
        let truncated = ctx.data.len() > max_text_len;
        let text_len = ctx.data.len().min(max_text_len);
        let sample = &ctx.data[..text_len];
        if !is_mostly_printable_utf8(sample) {
            return out;
        }
        let Ok(text) = std::str::from_utf8(sample) else {
            return out;
        };
        if truncated {
            out.unresolved.push(UnresolvedDraft {
                reason: format!(
                    "Text decoding inspected partial prefix ({text_len} of {} bytes)",
                    ctx.data.len()
                ),
                offset: Some(text_len as u64),
                limit_hit: true,
            });
        }
        let trimmed = text.trim();
        if trimmed.len() < 4 {
            return out;
        }

        // 2. Whole-text encodings
        let candidates = [
            ("base64", decode_base64(trimmed)),
            ("base64url", decode_base64url(trimmed)),
            ("base32", decode_base32(trimmed)),
            ("hex", decode_hex(trimmed)),
            ("binary", decode_binary_bits(trimmed)),
            (
                "url_decode",
                if count_url_percent_escapes(trimmed) >= 2 {
                    decode_url_percent(trimmed)
                } else {
                    None
                },
            ),
            (
                "html_entities",
                if count_html_entities(trimmed) >= 3 {
                    decode_html_entities(trimmed)
                } else {
                    None
                },
            ),
            (
                "unicode_escape",
                if count_unicode_hex_escapes(trimmed) >= 2 {
                    decode_escapes(trimmed)
                } else {
                    None
                },
            ),
            ("morse", decode_morse(trimmed)),
            ("octal", decode_octal(trimmed)),
        ];

        for (method, decoded_opt) in candidates {
            if emitted >= max_candidates {
                break;
            }
            if let Some(decoded) = decoded_opt {
                if decoded == ctx.data || decoded.is_empty() {
                    continue;
                }
                let score = score_decoded(&decoded, method);
                if score >= 50 {
                    emitted += 1;
                    let name = format!("{}.{method}", ctx.name);
                    let status = EvidenceStatus::Decoded;
                    let conf = if score >= 80 {
                        Confidence::High
                    } else {
                        Confidence::Medium
                    };
                    let preview = preview_text(&decoded);
                    out.findings.push(FindingDraft {
                        title: format!("Decoded {method} payload"),
                        category: "decode".to_string(),
                        severity: Severity::Info,
                        confidence: conf,
                        status,
                        description: format!(
                            "Decoded {} bytes -> {} bytes using {method} (score {score}/100).",
                            trimmed.len(),
                            decoded.len()
                        ),
                        evidence: preview,
                        offset: Some(0),
                        extraction_hint: Some(name.clone()),
                    });
                    out.extracted.push(ExtractedArtifact {
                        name,
                        data: decoded,
                        step: TransformationStep {
                            method: method.to_string(),
                            detail: format!("Automatic {method} decode (score {score}/100)"),
                            offset: Some(0),
                            length: Some(trimmed.len() as u64),
                        },
                        is_decode_step: true,
                    });
                }
            }
        }

        // 2b. Per-line encoded payloads (e.g., `hex: ...`, `bin: ...`, `oct: ...`, `morse: ...`)
        if trimmed.contains('\n') && emitted < max_candidates {
            let mut offset = 0usize;
            for raw_line in text.split('\n').take(32) {
                if emitted >= max_candidates {
                    break;
                }
                let line = raw_line.trim();
                let line_off = offset;
                offset = offset.saturating_add(raw_line.len() + 1);
                if line.len() < 6 {
                    continue;
                }
                let payload = if let Some((label, rest)) = line.split_once(':') {
                    let lbl = label.trim();
                    if lbl.len() <= 16
                        && lbl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    {
                        rest.trim()
                    } else {
                        line
                    }
                } else {
                    line
                };
                if payload.len() < 6 || payload == trimmed {
                    continue;
                }
                for (method, decoded_opt) in [
                    ("hex", decode_hex(payload)),
                    ("binary", decode_binary_bits(payload)),
                    ("octal", decode_octal(payload)),
                    ("morse", decode_morse(payload)),
                ] {
                    if emitted >= max_candidates {
                        break;
                    }
                    if let Some(decoded) = decoded_opt
                        && !decoded.is_empty()
                        && (score_decoded(&decoded, method) >= 40
                            || (method == "morse" && decoded.len() >= 2))
                    {
                        emitted += 1;
                        let name = format!("{}.{method}_line_{line_off}", ctx.name);
                        let preview = preview_text(&decoded);
                        out.findings.push(FindingDraft {
                            title: format!("Decoded {method} payload"),
                            category: "decode".to_string(),
                            severity: Severity::Info,
                            confidence: Confidence::High,
                            status: EvidenceStatus::Decoded,
                            description: format!(
                                "Decoded inline {method} line at offset {line_off} -> {} bytes.",
                                decoded.len()
                            ),
                            evidence: preview,
                            offset: Some(line_off as u64),
                            extraction_hint: Some(name.clone()),
                        });
                        out.extracted.push(ExtractedArtifact {
                            name,
                            data: decoded,
                            step: TransformationStep {
                                method: method.to_string(),
                                detail: format!("Inline {method} decode at offset {line_off}"),
                                offset: Some(line_off as u64),
                                length: Some(payload.len() as u64),
                            },
                            is_decode_step: true,
                        });
                    }
                }
            }
        }

        // 3. Classical ciphers (only when high-confidence English/flag signal)
        if trimmed.len() <= 8192 && emitted < max_candidates {
            let rot13 = apply_rot13(trimmed);
            let rot13_score = score_english_or_flag(&rot13);
            let orig_score = score_english_or_flag(trimmed);
            if rot13 != trimmed && rot13_score >= orig_score + 18 && rot13_score >= 40 {
                emitted += 1;
                let name = format!("{}.rot13", ctx.name);
                let data = rot13.into_bytes();
                let preview = preview_text(&data);
                out.findings.push(FindingDraft {
                    title: "Candidate ROT13 decoding".to_string(),
                    category: "decode".to_string(),
                    severity: Severity::Info,
                    confidence: Confidence::Medium,
                    status: EvidenceStatus::Probable,
                    description: format!(
                        "ROT13 improved readability/keyword score from {orig_score} to {rot13_score}."
                    ),
                    evidence: preview,
                    offset: Some(0),
                    extraction_hint: Some(name.clone()),
                });
                out.extracted.push(ExtractedArtifact {
                    name,
                    data,
                    step: TransformationStep {
                        method: "rot13".to_string(),
                        detail: format!("ROT13 candidate (score {rot13_score})"),
                        offset: Some(0),
                        length: Some(trimmed.len() as u64),
                    },
                    is_decode_step: true,
                });
            }

            if ctx.mode == InvestigationMode::Deep && emitted < max_candidates {
                let mut best_caesar: Option<(u8, i32, String)> = None;
                for shift in 1u8..26 {
                    if shift == 13 {
                        continue;
                    }
                    let shifted = apply_caesar(trimmed, shift);
                    let sc = score_english_or_flag(&shifted);
                    if sc >= orig_score + 20
                        && sc >= 45
                        && best_caesar.as_ref().is_none_or(|b| sc > b.1)
                    {
                        best_caesar = Some((shift, sc, shifted));
                    }
                }
                if let Some((shift, sc, decoded_str)) = best_caesar {
                    emitted += 1;
                    let name = format!("{}.caesar_{shift}", ctx.name);
                    let data = decoded_str.into_bytes();
                    let preview = preview_text(&data);
                    out.findings.push(FindingDraft {
                        title: format!("Candidate Caesar shift (-{shift})"),
                        category: "decode".to_string(),
                        severity: Severity::Info,
                        confidence: Confidence::Low,
                        status: EvidenceStatus::Heuristic,
                        description: format!(
                            "Deep brute-force Caesar shift {shift} raised score from {orig_score} to {sc}."
                        ),
                        evidence: preview,
                        offset: Some(0),
                        extraction_hint: Some(name.clone()),
                    });
                    out.extracted.push(ExtractedArtifact {
                        name,
                        data,
                        step: TransformationStep {
                            method: format!("caesar_{shift}"),
                            detail: format!("Caesar candidate shift {shift} (score {sc})"),
                            offset: Some(0),
                            length: Some(trimmed.len() as u64),
                        },
                        is_decode_step: true,
                    });
                }

                if emitted < max_candidates {
                    let r47 = apply_rot47(trimmed);
                    let r47_score = score_english_or_flag(&r47);
                    if r47 != trimmed && r47_score >= orig_score + 20 && r47_score >= 45 {
                        emitted += 1;
                        let name = format!("{}.rot47", ctx.name);
                        let data = r47.into_bytes();
                        let preview = preview_text(&data);
                        out.findings.push(FindingDraft {
                            title: "Candidate ROT47 decoding".to_string(),
                            category: "decode".to_string(),
                            severity: Severity::Info,
                            confidence: Confidence::Low,
                            status: EvidenceStatus::Heuristic,
                            description: format!(
                                "Deep ROT47 raised score from {orig_score} to {r47_score}."
                            ),
                            evidence: preview,
                            offset: Some(0),
                            extraction_hint: Some(name.clone()),
                        });
                        out.extracted.push(ExtractedArtifact {
                            name,
                            data,
                            step: TransformationStep {
                                method: "rot47".to_string(),
                                detail: format!("ROT47 candidate (score {r47_score})"),
                                offset: Some(0),
                                length: Some(trimmed.len() as u64),
                            },
                            is_decode_step: true,
                        });
                    }
                }
            }
        }

        // 4. Embedded Base64 tokens inside larger text (e.g., logs/scripts/notes)
        if emitted < max_candidates && trimmed.len() >= 24 {
            for (tok_off, tok) in find_b64_tokens(trimmed, max_candidates - emitted) {
                if tok == trimmed {
                    continue;
                }
                if let Some(decoded) = decode_base64(tok).or_else(|| decode_base64url(tok)) {
                    let score = score_decoded(&decoded, "base64_token");
                    if emitted >= max_candidates {
                        break;
                    }
                    if score >= 65 && !decoded.is_empty() && decoded.len() >= 4 {
                        emitted += 1;
                        let name = format!("{}.b64_at_{tok_off}", ctx.name);
                        let preview = preview_text(&decoded);
                        out.findings.push(FindingDraft {
                            title: "Embedded Base64 token decoded".to_string(),
                            category: "decode".to_string(),
                            severity: Severity::Info,
                            confidence: Confidence::Medium,
                            status: EvidenceStatus::Decoded,
                            description: format!(
                                "Extracted Base64 token at offset {tok_off} ({} -> {} bytes).",
                                tok.len(),
                                decoded.len()
                            ),
                            evidence: preview,
                            offset: Some(tok_off as u64),
                            extraction_hint: Some(name.clone()),
                        });
                        out.extracted.push(ExtractedArtifact {
                            name,
                            data: decoded,
                            step: TransformationStep {
                                method: "base64_token".to_string(),
                                detail: format!("Embedded Base64 token at offset {tok_off}"),
                                offset: Some(tok_off as u64),
                                length: Some(tok.len() as u64),
                            },
                            is_decode_step: true,
                        });
                    }
                }
            }
        }

        out
    }
}

pub const MAX_DECOMPRESS_BOMB_RATIO: u64 = MAX_BOMB_RATIO;

pub enum DecompressResult {
    Ok(Vec<u8>),
    BombRatio {
        expanded: usize,
        compressed: usize,
        ratio: u64,
    },
    LimitHit,
    Invalid,
}

pub fn bounded_zlib_checked_ratio(data: &[u8], max_out: usize, max_ratio: u64) -> DecompressResult {
    bounded_read_checked_ratio(ZlibDecoder::new(data), data.len(), max_out, max_ratio)
}

pub fn bounded_read_checked<R: Read>(
    reader: R,
    compressed_len: usize,
    max_out: usize,
) -> DecompressResult {
    bounded_read_checked_ratio(reader, compressed_len, max_out, MAX_BOMB_RATIO)
}

pub fn bounded_read_checked_ratio<R: Read>(
    mut reader: R,
    compressed_len: usize,
    max_out: usize,
    max_ratio: u64,
) -> DecompressResult {
    let mut out = Vec::new();
    let mut buf = [0u8; 32 * 1024];
    let denom = compressed_len.max(1) as u64;
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => return DecompressResult::Invalid,
        };
        if out.len().saturating_add(n) > max_out {
            return DecompressResult::LimitHit;
        }
        out.extend_from_slice(&buf[..n]);
        if out.len() >= MAX_BOMB_MIN_OUTPUT {
            let ratio = (out.len() as u64) / denom;
            if ratio >= max_ratio {
                return DecompressResult::BombRatio {
                    expanded: out.len(),
                    compressed: compressed_len,
                    ratio,
                };
            }
        }
    }
    DecompressResult::Ok(out)
}

pub fn bounded_zlib_checked(data: &[u8], max_out: usize) -> DecompressResult {
    bounded_read_checked(ZlibDecoder::new(data), data.len(), max_out)
}

pub fn bounded_gzip_checked(data: &[u8], max_out: usize) -> DecompressResult {
    bounded_read_checked(GzDecoder::new(data), data.len(), max_out)
}

pub fn bounded_deflate_checked(data: &[u8], max_out: usize) -> DecompressResult {
    bounded_read_checked(DeflateDecoder::new(data), data.len(), max_out)
}

pub fn bounded_gzip(data: &[u8], max_out: usize) -> Option<Vec<u8>> {
    match bounded_gzip_checked(data, max_out) {
        DecompressResult::Ok(out) => Some(out),
        DecompressResult::BombRatio { .. }
        | DecompressResult::LimitHit
        | DecompressResult::Invalid => None,
    }
}

pub fn bounded_zlib(data: &[u8], max_out: usize) -> Option<Vec<u8>> {
    match bounded_zlib_checked(data, max_out) {
        DecompressResult::Ok(out) => Some(out),
        DecompressResult::BombRatio { .. }
        | DecompressResult::LimitHit
        | DecompressResult::Invalid => None,
    }
}

pub fn bounded_deflate(data: &[u8], max_out: usize) -> Option<Vec<u8>> {
    match bounded_deflate_checked(data, max_out) {
        DecompressResult::Ok(out) => Some(out),
        DecompressResult::BombRatio { .. }
        | DecompressResult::LimitHit
        | DecompressResult::Invalid => None,
    }
}

fn looks_like_zlib(data: &[u8]) -> bool {
    if data.len() < 6 {
        return false;
    }
    let cmf = data[0];
    let flg = data[1];
    (cmf & 0x0f) == 8 && (cmf >> 4) <= 7 && (((cmf as u16) << 8) | (flg as u16)) % 31 == 0
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.len() < 8 {
        return None;
    }
    if !compact
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
    {
        return None;
    }
    if compact.len() % 4 == 1 {
        return None;
    }
    STANDARD
        .decode(&compact)
        .or_else(|_| STANDARD_NO_PAD.decode(&compact))
        .ok()
}

fn decode_base64url(input: &str) -> Option<Vec<u8>> {
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.len() < 8 || !(compact.contains('-') || compact.contains('_')) {
        return None;
    }
    if !compact
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'=')
    {
        return None;
    }
    URL_SAFE
        .decode(&compact)
        .or_else(|_| URL_SAFE_NO_PAD.decode(&compact))
        .ok()
}

fn decode_base32(input: &str) -> Option<Vec<u8>> {
    let compact: String = input
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_uppercase();
    if compact.len() < 8 {
        return None;
    }
    let mut out = Vec::with_capacity(compact.len() * 5 / 8);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut saw_pad = false;
    for b in compact.bytes() {
        if b == b'=' {
            saw_pad = true;
            continue;
        }
        if saw_pad {
            return None;
        }
        let val = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'2'..=b'7' => (b - b'2' + 26) as u32,
            _ => return None,
        };
        acc = (acc << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

fn decode_hex(input: &str) -> Option<Vec<u8>> {
    let cleaned: String = input
        .split_whitespace()
        .flat_map(|w| {
            w.strip_prefix("0x")
                .or_else(|| w.strip_prefix("0X"))
                .unwrap_or(w)
                .chars()
        })
        .collect();
    if cleaned.len() < 8 || cleaned.len() % 2 != 0 {
        return None;
    }
    if !cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes = cleaned.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_val(pair[0])?;
        let lo = hex_val(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_binary_bits(input: &str) -> Option<Vec<u8>> {
    let bits: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if bits.len() < 32 || bits.len() % 8 != 0 {
        return None;
    }
    if !bits.bytes().all(|b| b == b'0' || b == b'1') {
        return None;
    }
    let mut out = Vec::with_capacity(bits.len() / 8);
    for chunk in bits.as_bytes().chunks_exact(8) {
        let mut v = 0u8;
        for &b in chunk {
            v = (v << 1) | (b - b'0');
        }
        out.push(v);
    }
    Some(out)
}

fn count_url_percent_escapes(input: &str) -> usize {
    let bytes = input.as_bytes();
    let mut i = 0;
    let mut count = 0usize;
    while i + 2 < bytes.len() {
        if bytes[i] == b'%' && hex_val(bytes[i + 1]).is_some() && hex_val(bytes[i + 2]).is_some() {
            count += 1;
            i += 3;
            continue;
        }
        i += 1;
    }
    count
}

fn count_html_entities(input: &str) -> usize {
    let mut rest = input;
    let mut count = 0usize;
    while let Some(amp) = rest.find('&') {
        let after = &rest[amp..];
        if let Some(semi) = after.find(';').filter(|&s| s <= 12) {
            let entity = &after[1..semi];
            let valid = matches!(entity, "amp" | "lt" | "gt" | "quot" | "apos" | "nbsp")
                || ((entity.starts_with("#x") || entity.starts_with("#X"))
                    && u32::from_str_radix(&entity[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                        .is_some())
                || (entity.starts_with('#')
                    && entity[1..]
                        .parse::<u32>()
                        .ok()
                        .and_then(char::from_u32)
                        .is_some());
            if valid {
                count += 1;
                rest = &after[semi + 1..];
                continue;
            }
        }
        rest = &after[1..];
    }
    count
}

fn count_unicode_hex_escapes(input: &str) -> usize {
    let bytes = input.as_bytes();
    let mut i = 0;
    let mut count = 0usize;
    while i + 1 < bytes.len() {
        if bytes[i] == b'\\' {
            if bytes[i + 1] == b'u'
                && i + 6 <= bytes.len()
                && bytes[i + 2..i + 6].iter().all(|b| b.is_ascii_hexdigit())
            {
                count += 1;
                i += 6;
                continue;
            }
            if bytes[i + 1] == b'x'
                && i + 4 <= bytes.len()
                && bytes[i + 2..i + 4].iter().all(|b| b.is_ascii_hexdigit())
            {
                count += 1;
                i += 4;
                continue;
            }
        }
        i += 1;
    }
    count
}

fn decode_url_percent(input: &str) -> Option<Vec<u8>> {
    if !input.contains('%') {
        return None;
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut decoded_count = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            decoded_count += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    if decoded_count >= 1 { Some(out) } else { None }
}

fn decode_html_entities(input: &str) -> Option<Vec<u8>> {
    if !input.contains('&') || !input.contains(';') {
        return None;
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    let mut replaced = 0usize;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp..];
        if let Some(semi) = after.find(';').filter(|&s| s <= 12) {
            let entity = &after[1..semi];
            let ch = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some(' '),
                e if e.starts_with("#x") || e.starts_with("#X") => u32::from_str_radix(&e[2..], 16)
                    .ok()
                    .and_then(char::from_u32),
                e if e.starts_with('#') => e[1..].parse::<u32>().ok().and_then(char::from_u32),
                _ => None,
            };
            if let Some(c) = ch {
                out.push(c);
                replaced += 1;
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = &after[1..];
    }
    out.push_str(rest);
    if replaced >= 2 {
        Some(out.into_bytes())
    } else {
        None
    }
}

fn decode_escapes(input: &str) -> Option<Vec<u8>> {
    if !input.contains("\\u") && !input.contains("\\x") {
        return None;
    }
    let mut out = Vec::with_capacity(input.len());
    let mut chars = input.char_indices().peekable();
    let mut replaced = 0usize;
    let mut utf8_buf = [0u8; 4];

    while let Some((i, ch)) = chars.next() {
        if ch == '\\'
            && let Some(&(_, next_ch)) = chars.peek()
        {
            match next_ch {
                'u' if i + 6 <= input.len() && input.is_char_boundary(i + 6) => {
                    if let Ok(code) = u32::from_str_radix(&input[i + 2..i + 6], 16)
                        && let Some(decoded) = char::from_u32(code)
                    {
                        out.extend_from_slice(decoded.encode_utf8(&mut utf8_buf).as_bytes());
                        for _ in 0..5 {
                            chars.next();
                        }
                        replaced += 1;
                        continue;
                    }
                }
                'x' if i + 4 <= input.len() && input.is_char_boundary(i + 4) => {
                    if let Ok(byte) = u8::from_str_radix(&input[i + 2..i + 4], 16) {
                        out.push(byte);
                        for _ in 0..3 {
                            chars.next();
                        }
                        replaced += 1;
                        continue;
                    }
                }
                'n' => {
                    out.push(b'\n');
                    chars.next();
                    replaced += 1;
                    continue;
                }
                't' => {
                    out.push(b'\t');
                    chars.next();
                    replaced += 1;
                    continue;
                }
                'r' => {
                    out.push(b'\r');
                    chars.next();
                    replaced += 1;
                    continue;
                }
                _ => {}
            }
        }
        out.extend_from_slice(ch.encode_utf8(&mut utf8_buf).as_bytes());
    }
    if replaced >= 2 { Some(out) } else { None }
}

fn decode_octal(input: &str) -> Option<Vec<u8>> {
    let tokens: Vec<&str> = input.split_whitespace().collect();
    if tokens.len() < 3 || tokens.len() > 4096 {
        return None;
    }
    let mut out = Vec::with_capacity(tokens.len());
    for tok in tokens {
        if !(2..=3).contains(&tok.len()) || !tok.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
            return None;
        }
        let byte = u8::from_str_radix(tok, 8).ok()?;
        if !matches!(byte, 0x09 | 0x0A | 0x0D | 0x20..=0x7E) {
            return None;
        }
        out.push(byte);
    }
    Some(out)
}

fn decode_morse(input: &str) -> Option<Vec<u8>> {
    if !input
        .bytes()
        .all(|b| matches!(b, b'.' | b'-' | b' ' | b'/' | b'\n' | b'\r' | b'\t'))
    {
        return None;
    }
    let mut out = String::new();
    let mut decoded = 0usize;
    for word in input.split('/') {
        if !out.is_empty() {
            out.push(' ');
        }
        for tok in word.split_whitespace() {
            let ch = match tok {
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
                _ => return None,
            };
            out.push(ch);
            decoded += 1;
        }
    }
    if decoded >= 3 {
        Some(out.into_bytes())
    } else {
        None
    }
}

fn apply_rot13(s: &str) -> String {
    apply_caesar(s, 13)
}

fn apply_caesar(s: &str, shift: u8) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_lowercase() {
                let off = (c as u8 - b'a' + 26 - shift) % 26;
                (b'a' + off) as char
            } else if c.is_ascii_uppercase() {
                let off = (c as u8 - b'A' + 26 - shift) % 26;
                (b'A' + off) as char
            } else {
                c
            }
        })
        .collect()
}

fn apply_rot47(s: &str) -> String {
    s.chars()
        .map(|c| {
            let b = c as u32;
            if (33..=126).contains(&b) {
                char::from_u32(33 + ((b - 33 + 47) % 94)).unwrap_or(c)
            } else {
                c
            }
        })
        .collect()
}

fn find_b64_tokens(text: &str, limit: usize) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && out.len() < limit {
        while i < bytes.len() && !is_b64_char(bytes[i]) {
            i += 1;
        }
        let start = i;
        while i < bytes.len() && is_b64_char(bytes[i]) {
            i += 1;
        }
        let len = i - start;
        if (16..=4096).contains(&len) {
            let tok = &text[start..i];
            if tok.bytes().any(|b| b.is_ascii_digit())
                && tok.bytes().any(|b| b.is_ascii_uppercase())
                && tok.bytes().any(|b| b.is_ascii_lowercase())
            {
                out.push((start, tok));
            }
        }
    }
    out
}

fn is_b64_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
}

fn score_decoded(data: &[u8], _method: &str) -> i32 {
    if data.is_empty() {
        return 0;
    }
    // Check if decoded output is a recognized binary format (magic bytes).
    let id = viewpoint_core::identify::identify(data, "decoded");
    if id.primary.confidence >= 88 && !matches!(id.primary.id.as_str(), "text" | "binary" | "empty")
    {
        return 92;
    }
    if is_mostly_printable_utf8(data) {
        let s = String::from_utf8_lossy(data);
        let base = 55 + score_english_or_flag(&s).min(40);
        return base.min(100);
    }
    // Allow high-confidence base64/hex if moderately sized binary with recognizable entropy.
    if data.len() >= 16 && data.starts_with(&[0x1F, 0x8B, 0x08]) {
        return 95;
    }
    20
}

fn score_english_or_flag(s: &str) -> i32 {
    let lower = s.to_ascii_lowercase();
    let mut score = 0i32;
    if contains_flag_or_secret(s) {
        score += 45;
    }
    let common = [
        "the ", " and ", "that ", "this ", "with ", "from ", "have ", "http", "secret", "password",
        "key", "hello", "world", "message", "hidden", "found", "admin", "flag", "token", "data",
    ];
    for w in common {
        if lower.contains(w) {
            score += 12;
        }
    }
    // Basic vowel ratio bonus
    let letters: usize = lower.chars().filter(|c| c.is_ascii_alphabetic()).count();
    let vowels: usize = lower
        .chars()
        .filter(|c| matches!(c, 'a' | 'e' | 'i' | 'o' | 'u'))
        .count();
    if letters >= 6 {
        let ratio = vowels * 100 / letters;
        if (28..=50).contains(&ratio) {
            score += 10;
        }
    }
    score
}

fn contains_flag_or_secret(s: &str) -> bool {
    let upper = s.to_ascii_uppercase();
    upper.contains("FLAG{")
        || upper.contains("CTF{")
        || upper.contains("HTB{")
        || upper.contains("THM{")
        || upper.contains("PICOCTF{")
        || upper.contains("PASSWORD=")
        || upper.contains("SECRET=")
}

fn preview_text(data: &[u8]) -> String {
    let end = data.len().min(140);
    String::from_utf8_lossy(&data[..end])
        .replace('\n', "\\n")
        .replace('\r', "")
}

fn strip_ext(name: &str) -> &str {
    name.strip_suffix(".gz")
        .or_else(|| name.strip_suffix(".gzip"))
        .unwrap_or(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use viewpoint_core::{ArtifactId, InvestigationMode, Limits, identify::identify};

    fn run_decode(data: &[u8], mode: InvestigationMode) -> AnalyzerOutput {
        let id = ArtifactId("A0001".to_string());
        let ident = identify(data, "test.txt");
        let limits = Limits::for_mode(mode);
        let ctx = AnalyzerContext {
            id: &id,
            name: "test.txt",
            data,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode,
            limits: &limits,
        };
        DecodeAnalyzer.analyze(&ctx)
    }

    #[test]
    fn decodes_base64_and_hex() {
        let b64 = b"RkxBR3t2aWV3cG9pbnRfYjY0X29rfQ==";
        let out = run_decode(b64, InvestigationMode::Default);
        assert!(
            out.extracted
                .iter()
                .any(|e| e.data == b"FLAG{viewpoint_b64_ok}")
        );

        let hex = b"48656c6c6f20776f726c642066726f6d20686578";
        let out2 = run_decode(hex, InvestigationMode::Default);
        assert!(
            out2.extracted
                .iter()
                .any(|e| e.data == b"Hello world from hex")
        );
    }

    #[test]
    fn decodes_rot13_flag() {
        let out = run_decode(b"SYNT{ebg13_jbexf_tbbq}", InvestigationMode::Default);
        assert!(
            out.extracted
                .iter()
                .any(|e| e.data == b"FLAG{rot13_works_good}")
        );
    }

    #[test]
    fn handles_empty_and_garbage() {
        assert!(
            run_decode(b"", InvestigationMode::Default)
                .extracted
                .is_empty()
        );
        let _ = run_decode(&[0xff, 0x00, 0xfe, 0x01], InvestigationMode::Deep);
    }

    #[test]
    fn decodes_url_single_percent_and_utf8_escapes() {
        // Single %20 percent escape must decode (previously required >= 2).
        let url_out = decode_url_percent("hello%20world").expect("single %20");
        assert_eq!(url_out, b"hello world");

        // Multibyte UTF-8 literal 'é' + \u0041 + \x21 must stay valid UTF-8 (no mojibake).
        let esc_out = decode_escapes("café\\u0041\\x21").expect("utf8 escapes");
        assert_eq!(std::str::from_utf8(&esc_out).expect("valid utf8"), "caféA!");
    }

    #[test]
    fn decodes_base64url_base32_binary_html_morse_and_rot47() {
        // Base64URL with '-' / '_' in the encoded alphabet
        let encoded_u = URL_SAFE_NO_PAD.encode(b"\xfb\xff\xfehello");
        assert!(encoded_u.contains('-') || encoded_u.contains('_'));
        let b64u = decode_base64url(&encoded_u).expect("base64url");
        assert_eq!(b64u, b"\xfb\xff\xfehello");

        // Base32 ("JBSWY3DPEBLW64TMMQ======" -> "Hello World")
        let b32 = decode_base32("JBSWY3DPEBLW64TMMQ======").expect("base32");
        assert_eq!(b32, b"Hello World");

        // Binary ("Hello")
        let bin =
            decode_binary_bits("01001000 01100101 01101100 01101100 01101111").expect("binary");
        assert_eq!(bin, b"Hello");

        // HTML entities
        let html = decode_html_entities("a &lt; b &amp; c &gt; d").expect("html entities");
        assert_eq!(html, b"a < b & c > d");

        // Morse ("HELLO")
        let morse = decode_morse(".... . .-.. .-.. ---").expect("morse");
        assert_eq!(morse, b"HELLO");

        // ROT47 round-trip
        let s = "FLAG{rot47_ok!}";
        let enc = apply_rot47(s);
        assert_eq!(apply_rot47(&enc), s);
        let c_dec = apply_caesar("khoor", 3);
        assert_eq!(c_dec, "hello");
    }

    #[test]
    fn bounded_zlib_gzip_and_deflate_roundtrip() {
        use flate2::Compression;
        use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
        use std::io::Write;

        let msg = b"compressed forensic payload ok!";

        let mut ze = ZlibEncoder::new(Vec::new(), Compression::default());
        ze.write_all(msg).expect("z write");
        let z = ze.finish().expect("z finish");
        assert_eq!(bounded_zlib(&z, 1024).as_deref(), Some(msg.as_slice()));

        let mut ge = GzEncoder::new(Vec::new(), Compression::default());
        ge.write_all(msg).expect("g write");
        let g = ge.finish().expect("g finish");
        assert_eq!(bounded_gzip(&g, 1024).as_deref(), Some(msg.as_slice()));

        let mut de = DeflateEncoder::new(Vec::new(), Compression::default());
        de.write_all(msg).expect("d write");
        let d = de.finish().expect("d finish");
        assert_eq!(bounded_deflate(&d, 1024).as_deref(), Some(msg.as_slice()));
    }

    #[test]
    fn invalid_zlib_header_collision_does_not_report_limit_hit() {
        // 0x78 0x9C is a valid zlib header (0x789C % 31 == 0), followed by non-zlib garbage.
        let fake_zlib = [0x78, 0x9C, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x01, 0x02, 0x03];
        let out = run_decode(&fake_zlib, InvestigationMode::Default);
        assert!(
            !out.unresolved.iter().any(|u| u.limit_hit),
            "inflate validation failure must not report limit_hit=true"
        );
    }

    #[test]
    fn decoded_flag_payloads_are_info_severity_for_every_method() {
        // Base64-encoded flag{...}
        let b64 = STANDARD.encode(b"flag{harmless_b64_test}");
        let out_b64 = run_decode(b64.as_bytes(), InvestigationMode::Default);
        let f_b64 = out_b64
            .findings
            .iter()
            .find(|f| f.title == "Decoded base64 payload")
            .expect("base64 finding");
        assert_eq!(f_b64.severity, Severity::Info);
        assert!(
            out_b64
                .findings
                .iter()
                .all(|f| f.severity == Severity::Info),
            "all decode findings must be Info: {:?}",
            out_b64.findings
        );

        // ROT13-encoded FLAG{...}
        let out_rot13 = run_decode(b"SYNT{ebg13_jbexf_tbbq}", InvestigationMode::Default);
        assert!(
            out_rot13
                .findings
                .iter()
                .all(|f| f.severity == Severity::Info),
            "ROT13 decode findings must be Info: {:?}",
            out_rot13.findings
        );

        // Embedded Base64 token containing FLAG{...}
        let embedded = format!(
            "note: {} end of note here.",
            STANDARD.encode(b"FLAG{embedded_ok}")
        );
        let out_emb = run_decode(embedded.as_bytes(), InvestigationMode::Default);
        assert!(
            out_emb
                .findings
                .iter()
                .any(|f| f.title == "Embedded Base64 token decoded")
        );
        assert!(
            out_emb
                .findings
                .iter()
                .all(|f| f.severity == Severity::Info),
            "embedded base64 decode findings must be Info: {:?}",
            out_emb.findings
        );

        // Deep mode Caesar / ROT47 candidates must also be Info
        let rot47_flag = apply_rot47("FLAG{rot47_info_only!}");
        let out_r47 = run_decode(rot47_flag.as_bytes(), InvestigationMode::Deep);
        assert!(
            out_r47
                .findings
                .iter()
                .all(|f| f.severity == Severity::Info),
            "deep decode findings must be Info: {:?}",
            out_r47.findings
        );
    }

    #[test]
    fn gzip_decompression_bomb_is_flagged_high_and_stopped_early() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write;

        let mut enc = GzEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&vec![0u8; 2 * 1024 * 1024]).unwrap();
        let bomb = enc.finish().unwrap();

        let out = run_decode(&bomb, InvestigationMode::Default);
        assert!(
            out.extracted.is_empty(),
            "gzip bomb should not be extracted as a full child artifact"
        );
        assert!(
            out.findings
                .iter()
                .any(|f| f.severity >= Severity::High
                    && f.title.to_ascii_lowercase().contains("bomb")),
            "expected HIGH bomb finding, got: {:?}",
            out.findings
        );
        assert!(
            out.unresolved.iter().any(|u| u.limit_hit),
            "expected limit_hit unresolved item for gzip bomb"
        );
    }

    #[test]
    fn zlib_and_deflate_decompression_bombs_are_flagged_and_stopped() {
        use flate2::Compression;
        use flate2::write::{DeflateEncoder, ZlibEncoder};
        use std::io::Write;

        let zeros = vec![0u8; 2 * 1024 * 1024];

        let mut zenc = ZlibEncoder::new(Vec::new(), Compression::best());
        zenc.write_all(&zeros).unwrap();
        let zbomb = zenc.finish().unwrap();

        let out = run_decode(&zbomb, InvestigationMode::Deep);
        assert!(
            out.extracted.is_empty(),
            "zlib bomb should not be extracted as a full child artifact"
        );
        assert!(
            out.findings
                .iter()
                .any(|f| f.severity >= Severity::High
                    && f.title.to_ascii_lowercase().contains("bomb")),
            "expected HIGH zlib bomb finding, got: {:?}",
            out.findings
        );
        assert!(
            out.unresolved.iter().any(|u| u.limit_hit),
            "expected limit_hit unresolved item for zlib bomb"
        );

        let mut denc = DeflateEncoder::new(Vec::new(), Compression::best());
        denc.write_all(&zeros).unwrap();
        let dbomb = denc.finish().unwrap();
        assert!(
            matches!(
                bounded_deflate_checked(&dbomb, MAX_DECOMPRESS_OUT_DEEP),
                DecompressResult::BombRatio { .. }
            ),
            "expected BombRatio for raw deflate bomb"
        );
    }

    #[test]
    fn decode_depth_limit_emits_limit_hit_unresolved() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write;

        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"inner payload").unwrap();
        let gz = enc.finish().unwrap();

        let id = ArtifactId("A0011".to_string());
        let ident = identify(&gz, "nested.gz");
        let limits = Limits::for_mode(InvestigationMode::Deep);
        let ctx = AnalyzerContext {
            id: &id,
            name: "nested.gz",
            data: &gz,
            identification: &ident,
            depth: limits.max_decode_chain,
            decode_depth: limits.max_decode_chain,
            mode: InvestigationMode::Deep,
            limits: &limits,
        };
        assert!(DecodeAnalyzer.applies_to(&ctx));
        let out = DecodeAnalyzer.analyze(&ctx);
        assert!(out.extracted.is_empty());
        assert!(
            out.unresolved.iter().any(
                |u| u.limit_hit && u.reason.to_ascii_lowercase().contains("decode chain depth")
            ),
            "expected decode depth limit_hit unresolved, got: {:?}",
            out.unresolved
        );
    }
}
