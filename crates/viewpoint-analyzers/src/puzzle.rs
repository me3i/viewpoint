//! Bounded static decoders for common puzzle and obfuscation techniques:
//! - Base58 (Bitcoin alphabet)
//! - Base85 / Ascii85 (`<~...~>` and raw 5-tuple tokens)
//! - Reversed text
//! - Zero-width Unicode characters (ZWSP / ZWNJ / ZWJ)
//! - Space/tab trailing-whitespace hidden messages
//!
//! Only emits a finding or child artifact when decoded output is clearly meaningful data.

use viewpoint_core::{
    Analyzer, AnalyzerContext, AnalyzerOutput, Confidence, EvidenceStatus, ExtractedArtifact,
    FindingDraft, FormatCategory, Severity, TransformationStep, strings::find_flags,
};

const MAX_PUZZLE_INPUT_BYTES: usize = 256 * 1024;
const MAX_TOKEN_LEN: usize = 2048;
const MAX_EMITTED_PER_ARTIFACT: usize = 8;

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

const ZWSP: char = '\u{200B}';
const ZWNJ: char = '\u{200C}';
const ZWJ: char = '\u{200D}';

/// Static analyzer for puzzle encodings and invisible-text steganography.
pub struct PuzzleAnalyzer;

impl Analyzer for PuzzleAnalyzer {
    fn name(&self) -> &'static str {
        "puzzle"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        !ctx.data.is_empty()
            && ctx.decode_depth < ctx.limits.max_decode_chain
            && matches!(
                ctx.identification.primary.category,
                FormatCategory::Text | FormatCategory::Code | FormatCategory::Document
            )
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        let mut out = AnalyzerOutput::default();
        let slice = &ctx.data[..ctx.data.len().min(MAX_PUZZLE_INPUT_BYTES)];
        let Ok(text) = std::str::from_utf8(slice) else {
            return out;
        };

        let mut emitted = 0usize;
        let mut seen: Vec<Vec<u8>> = Vec::new();

        // 1. Zero-width characters (ZWSP/ZWNJ/ZWJ binary encoding).
        if let Some((decoded, detail, offset)) = decode_zero_width(text)
            && emitted < MAX_EMITTED_PER_ARTIFACT
            && !seen.contains(&decoded)
        {
            seen.push(decoded.clone());
            emit_puzzle(
                ctx.name,
                &mut out,
                "zero_width",
                "Zero-width character hidden message decoded",
                &detail,
                decoded,
                Some(offset),
                emitted,
            );
            emitted += 1;
        }

        // 2. Trailing space/tab whitespace hidden message.
        if let Some((decoded, detail)) = decode_whitespace_stego(text)
            && emitted < MAX_EMITTED_PER_ARTIFACT
            && !seen.contains(&decoded)
        {
            seen.push(decoded.clone());
            emit_puzzle(
                ctx.name,
                &mut out,
                "whitespace_stego",
                "Space/tab hidden message decoded",
                &detail,
                decoded,
                None,
                emitted,
            );
            emitted += 1;
        }

        // 2b. Full-document Unicode/ASCII whitespace binary stego (e.g., U+2003 EM SPACE vs U+0020 SPACE).
        if let Some((decoded, detail)) = decode_unicode_whitespace_stego(text)
            && emitted < MAX_EMITTED_PER_ARTIFACT
            && !seen.contains(&decoded)
        {
            seen.push(decoded.clone());
            emit_puzzle(
                ctx.name,
                &mut out,
                "unicode_ws_stego",
                "Unicode whitespace binary hidden message decoded",
                &detail,
                decoded,
                Some(0),
                emitted,
            );
            emitted += 1;
        }

        // 3. Reversed text (only report when reversal reveals a flag, URL, or script header not present forward).
        // Never report reversed text derived from a heuristic XOR guess.
        let from_xor_guess = ctx.name.contains(".xor_0x") || ctx.name.contains(".rxor_");
        if !from_xor_guess
            && text.len() <= 64 * 1024
            && let Some((decoded, detail, offset)) = detect_reversed_meaningful(text)
            && emitted < MAX_EMITTED_PER_ARTIFACT
            && !seen.contains(&decoded)
        {
            seen.push(decoded.clone());
            emit_puzzle(
                ctx.name,
                &mut out,
                "reversed_text",
                "Reversed hidden text detected",
                &detail,
                decoded,
                offset,
                emitted,
            );
            emitted += 1;
        }

        // 4. Adobe Ascii85 `<~...~>` blocks.
        if emitted < MAX_EMITTED_PER_ARTIFACT {
            for (offset, decoded) in scan_ascii85_blocks(text) {
                if emitted >= MAX_EMITTED_PER_ARTIFACT {
                    break;
                }
                if !is_meaningful_decoded(&decoded) || seen.contains(&decoded) {
                    continue;
                }
                seen.push(decoded.clone());
                emit_puzzle(
                    ctx.name,
                    &mut out,
                    "ascii85",
                    "Ascii85/Base85 payload decoded",
                    "Adobe Ascii85 (<~...~>) decoded to meaningful data",
                    decoded,
                    Some(offset),
                    emitted,
                );
                emitted += 1;
            }
        }

        // 5. Standalone Base58 tokens.
        if emitted < MAX_EMITTED_PER_ARTIFACT {
            for (offset, token) in iter_candidate_tokens(text, 16, MAX_TOKEN_LEN) {
                if emitted >= MAX_EMITTED_PER_ARTIFACT {
                    break;
                }
                if !token.bytes().all(|b| BASE58_ALPHABET.contains(&b)) {
                    continue;
                }
                let Some(decoded) = decode_base58(token) else {
                    continue;
                };
                if !is_strongly_meaningful(&decoded) || seen.contains(&decoded) {
                    continue;
                }
                seen.push(decoded.clone());
                emit_puzzle(
                    ctx.name,
                    &mut out,
                    "base58",
                    "Base58 payload decoded",
                    "Bitcoin-alphabet Base58 decoded to meaningful data",
                    decoded,
                    Some(offset),
                    emitted,
                );
                emitted += 1;
            }
        }

        out
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_puzzle(
    parent_name: &str,
    out: &mut AnalyzerOutput,
    method: &str,
    title: &str,
    detail: &str,
    data: Vec<u8>,
    offset: Option<u64>,
    idx: usize,
) {
    let preview: String = String::from_utf8_lossy(&data)
        .chars()
        .take(120)
        .map(|c| if c.is_ascii_control() { ' ' } else { c })
        .collect();
    let name = format!("{parent_name}.{method}_{idx}.txt");
    out.findings.push(FindingDraft {
        title: title.to_string(),
        category: "puzzle".to_string(),
        severity: Severity::Info,
        confidence: Confidence::Confirmed,
        status: EvidenceStatus::Decoded,
        description: format!("{detail} ({} bytes).", data.len()),
        evidence: preview.trim().to_string(),
        offset,
        extraction_hint: Some(name.clone()),
    });
    out.extracted.push(ExtractedArtifact {
        name,
        data,
        step: TransformationStep {
            method: method.to_string(),
            detail: detail.to_string(),
            offset,
            length: None,
        },
        is_decode_step: true,
    });
}

/// Decode a Bitcoin-alphabet Base58 string (bounded output).
pub fn decode_base58(input: &str) -> Option<Vec<u8>> {
    if input.is_empty() || input.len() > MAX_TOKEN_LEN {
        return None;
    }
    let mut table = [255u8; 128];
    for (i, &b) in BASE58_ALPHABET.iter().enumerate() {
        table[b as usize] = i as u8;
    }
    let mut acc: Vec<u8> = vec![0];
    for b in input.bytes() {
        if b >= 128 {
            return None;
        }
        let val = table[b as usize];
        if val == 255 {
            return None;
        }
        let mut carry = val as u32;
        for byte in &mut acc {
            let x = (*byte as u32) * 58 + carry;
            *byte = (x & 0xFF) as u8;
            carry = x >> 8;
        }
        while carry > 0 {
            if acc.len() > MAX_TOKEN_LEN {
                return None;
            }
            acc.push((carry & 0xFF) as u8);
            carry >>= 8;
        }
    }
    let leading_zeros = input.bytes().take_while(|&b| b == b'1').count();
    let mut out = vec![0u8; leading_zeros];
    while acc.last() == Some(&0) && acc.len() > 1 {
        acc.pop();
    }
    if !(acc.len() == 1 && acc[0] == 0) {
        acc.reverse();
        out.extend_from_slice(&acc);
    }
    if out.is_empty() { None } else { Some(out) }
}

/// Decode an Adobe Ascii85 string (without the `<~` and `~>` delimiters).
pub fn decode_ascii85(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut group = Vec::with_capacity(5);
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'z' {
            if !group.is_empty() {
                return None;
            }
            out.extend_from_slice(&[0, 0, 0, 0]);
            if out.len() > MAX_TOKEN_LEN {
                return None;
            }
            continue;
        }
        if !(b'!'..=b'u').contains(&b) {
            return None;
        }
        group.push((b - b'!') as u32);
        if group.len() == 5 {
            let mut val = 0u64;
            for &d in &group {
                val = val * 85 + (d as u64);
            }
            if val > u32::MAX as u64 {
                return None;
            }
            out.extend_from_slice(&(val as u32).to_be_bytes());
            group.clear();
            if out.len() > MAX_TOKEN_LEN {
                return None;
            }
        }
    }
    if !group.is_empty() {
        let orig_len = group.len();
        if orig_len == 1 {
            return None;
        }
        while group.len() < 5 {
            group.push(84);
        }
        let mut val = 0u64;
        for &d in &group {
            val = val * 85 + (d as u64);
        }
        if val > u32::MAX as u64 {
            return None;
        }
        let bytes = (val as u32).to_be_bytes();
        out.extend_from_slice(&bytes[..orig_len - 1]);
    }
    if out.is_empty() { None } else { Some(out) }
}

fn scan_ascii85_blocks(text: &str) -> Vec<(u64, Vec<u8>)> {
    let mut results = Vec::new();
    let mut from = 0usize;
    while let Some(rel) = text[from..].find("<~") {
        let start = from + rel;
        let inner_start = start + 2;
        let Some(end_rel) = text[inner_start..].find("~>") else {
            break;
        };
        let inner = &text[inner_start..inner_start + end_rel];
        if inner.len() <= MAX_TOKEN_LEN
            && let Some(dec) = decode_ascii85(inner)
        {
            results.push((start as u64, dec));
        }
        from = inner_start + end_rel + 2;
    }
    results
}

fn iter_candidate_tokens(text: &str, min_len: usize, max_len: usize) -> Vec<(u64, &str)> {
    let mut out = Vec::new();
    let mut start = None;
    for (idx, b) in text.bytes().enumerate() {
        let is_tok = b.is_ascii_alphanumeric();
        match (start, is_tok) {
            (None, true) => start = Some(idx),
            (Some(s), false) => {
                let len = idx - s;
                if (min_len..=max_len).contains(&len) {
                    out.push((s as u64, &text[s..idx]));
                }
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = start {
        let len = text.len() - s;
        if (min_len..=max_len).contains(&len) {
            out.push((s as u64, &text[s..]));
        }
    }
    out
}

fn decode_zero_width(text: &str) -> Option<(Vec<u8>, String, u64)> {
    let mut first_off = None;
    let mut zw: Vec<char> = Vec::new();
    for (off, ch) in text.char_indices() {
        if matches!(ch, ZWSP | ZWNJ | ZWJ) {
            if first_off.is_none() {
                first_off = Some(off as u64);
            }
            zw.push(ch);
            if zw.len() >= 16_384 {
                break;
            }
        }
    }
    if zw.len() < 16 {
        return None;
    }
    let pairs: &[(char, char, &str)] = &[
        (ZWSP, ZWNJ, "ZWSP=0/ZWNJ=1"),
        (ZWNJ, ZWSP, "ZWNJ=0/ZWSP=1"),
        (ZWSP, ZWJ, "ZWSP=0/ZWJ=1"),
        (ZWJ, ZWSP, "ZWJ=0/ZWSP=1"),
        (ZWNJ, ZWJ, "ZWNJ=0/ZWJ=1"),
        (ZWJ, ZWNJ, "ZWJ=0/ZWNJ=1"),
    ];
    for &(zero, one, label) in pairs {
        let bits: Vec<u8> = zw
            .iter()
            .filter_map(|&c| {
                if c == zero {
                    Some(0)
                } else if c == one {
                    Some(1)
                } else {
                    None
                }
            })
            .collect();
        if bits.len() < 24 || bits.len() % 8 != 0 {
            continue;
        }
        for msb_first in [true, false] {
            let bytes = bits_to_bytes(&bits, msb_first);
            if is_clean_ascii_message(&bytes) {
                let order = if msb_first { "MSB" } else { "LSB" };
                return Some((
                    bytes,
                    format!("Zero-width steganography ({label}, {order}-first)"),
                    first_off.unwrap_or(0),
                ));
            }
        }
    }
    None
}

fn decode_whitespace_stego(text: &str) -> Option<(Vec<u8>, String)> {
    let mut bits_raw: Vec<u8> = Vec::new();
    'lines: for line in text.lines() {
        let stripped = line.trim_end_matches('\r');
        let trailing: Vec<u8> = stripped
            .bytes()
            .rev()
            .take_while(|&b| b == b' ' || b == b'\t')
            .collect();
        if trailing.is_empty() {
            continue;
        }
        for b in trailing.into_iter().rev() {
            bits_raw.push(b);
            if bits_raw.len() >= 16_384 {
                break 'lines;
            }
        }
    }
    if bits_raw.len() < 24 {
        return None;
    }
    for (zero_b, _one_b, label) in [
        (b' ', b'\t', "space=0/tab=1"),
        (b'\t', b' ', "tab=0/space=1"),
    ] {
        let bits: Vec<u8> = bits_raw
            .iter()
            .map(|&b| if b == zero_b { 0 } else { 1 })
            .collect();
        // Trim to whole bytes.
        let usable = (bits.len() / 8) * 8;
        if usable < 24 {
            continue;
        }
        for msb_first in [true, false] {
            let bytes = bits_to_bytes(&bits[..usable], msb_first);
            if is_clean_ascii_message(&bytes) {
                let order = if msb_first { "MSB" } else { "LSB" };
                return Some((
                    bytes,
                    format!("Trailing whitespace steganography ({label}, {order}-first)"),
                ));
            }
        }
    }
    None
}

/// Decodes full-document binary steganography using pairs of whitespace characters
/// (e.g., U+2003 EM SPACE vs U+0020 SPACE, as used in WhitePages-style challenges).
fn decode_unicode_whitespace_stego(text: &str) -> Option<(Vec<u8>, String)> {
    const PAIRS: &[(char, char, &str)] = &[
        ('\u{2003}', ' ', "U+2003/SPACE"),
        ('\u{2002}', ' ', "U+2002/SPACE"),
        ('\u{00A0}', ' ', "NBSP/SPACE"),
        ('\u{2009}', ' ', "THINSP/SPACE"),
        ('\t', ' ', "TAB/SPACE"),
    ];
    let total_chars = text.chars().count();
    if total_chars < 24 {
        return None;
    }
    for &(a, b, label) in PAIRS {
        let mut count_a = 0usize;
        let mut count_b = 0usize;
        let mut bits_ab: Vec<u8> = Vec::with_capacity(total_chars.min(16_384));
        for ch in text.chars() {
            if ch == a {
                count_a += 1;
                if bits_ab.len() < 16_384 {
                    bits_ab.push(0);
                }
            } else if ch == b {
                count_b += 1;
                if bits_ab.len() < 16_384 {
                    bits_ab.push(1);
                }
            }
        }
        let matched = count_a + count_b;
        if count_a < 4 || count_b < 4 || matched * 10 < total_chars * 9 {
            continue;
        }
        let usable = (bits_ab.len() / 8) * 8;
        if usable < 24 {
            continue;
        }
        for invert in [false, true] {
            let bits: Vec<u8> = if invert {
                bits_ab[..usable].iter().map(|&x| x ^ 1).collect()
            } else {
                bits_ab[..usable].to_vec()
            };
            for msb_first in [true, false] {
                let bytes = bits_to_bytes(&bits, msb_first);
                let printable = bytes
                    .iter()
                    .filter(|&&c| {
                        (0x20..=0x7E).contains(&c) || c == b'\n' || c == b'\r' || c == b'\t'
                    })
                    .count();
                let alpha = bytes.iter().filter(|&&c| c.is_ascii_alphanumeric()).count();
                // Allow whitespace-heavy headers/padding as long as >= 90% printable and contains real text/flag.
                if printable * 10 >= bytes.len() * 9 && alpha >= 4 {
                    let s = String::from_utf8_lossy(&bytes);
                    let has_flag = !find_flags(&s).is_empty();
                    if has_flag || printable == bytes.len() {
                        let pol = if invert { "1/0" } else { "0/1" };
                        let order = if msb_first { "MSB" } else { "LSB" };
                        return Some((
                            bytes,
                            format!(
                                "Unicode whitespace binary steganography ({label}, {pol}, {order}-first)"
                            ),
                        ));
                    }
                }
            }
        }
    }
    None
}

fn bits_to_bytes(bits: &[u8], msb_first: bool) -> Vec<u8> {
    bits.chunks_exact(8)
        .map(|chunk| {
            let mut byte = 0u8;
            for (i, &bit) in chunk.iter().enumerate() {
                if bit != 0 {
                    let shift = if msb_first { 7 - i } else { i };
                    byte |= 1 << shift;
                }
            }
            byte
        })
        .collect()
}

fn detect_reversed_meaningful(text: &str) -> Option<(Vec<u8>, String, Option<u64>)> {
    let forward_flags = find_flags(text);
    for (line_idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.len() < 8 || trimmed.len() > 4096 {
            continue;
        }
        let rev: String = trimmed.chars().rev().collect();
        let rev_flags = find_flags(&rev);
        if rev_flags.iter().any(|f| !forward_flags.contains(f)) {
            return Some((
                rev.into_bytes(),
                format!("Reversed line {} contains a flag pattern", line_idx + 1),
                None,
            ));
        }
        let rev_lc = rev.to_ascii_lowercase();
        let fwd_lc = trimmed.to_ascii_lowercase();
        for marker in [
            "http://",
            "https://",
            "#!/bin/sh",
            "#!/bin/bash",
            "powershell ",
        ] {
            if rev_lc.contains(marker) && !fwd_lc.contains(marker) {
                return Some((
                    rev.into_bytes(),
                    format!("Reversed line {} reveals '{marker}'", line_idx + 1),
                    None,
                ));
            }
        }
    }
    None
}

fn is_clean_ascii_message(bytes: &[u8]) -> bool {
    if bytes.len() < 3 {
        return false;
    }
    let printable = bytes
        .iter()
        .filter(|&&b| (0x20..=0x7E).contains(&b) || b == b'\n' || b == b'\r' || b == b'\t')
        .count();
    if printable != bytes.len() {
        return false;
    }
    let alpha_num = bytes.iter().filter(|&&b| b.is_ascii_alphanumeric()).count();
    alpha_num * 2 >= bytes.len()
}

fn is_meaningful_decoded(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    if bytes.starts_with(b"\x89PNG")
        || bytes.starts_with(b"%PDF")
        || bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"\x7FELF")
    {
        return true;
    }
    is_clean_ascii_message(bytes)
}

/// Stricter check for un-delimited Base58 tokens so random identifiers/hashes never trigger.
fn is_strongly_meaningful(bytes: &[u8]) -> bool {
    if bytes.len() < 6 {
        return false;
    }
    if bytes.starts_with(b"\x89PNG")
        || bytes.starts_with(b"%PDF")
        || bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"\x7FELF")
    {
        return true;
    }
    let Ok(s) = std::str::from_utf8(bytes) else {
        return false;
    };
    if !is_clean_ascii_message(bytes) {
        return false;
    }
    let lc = s.to_ascii_lowercase();
    if !find_flags(s).is_empty()
        || lc.contains("http://")
        || lc.contains("https://")
        || lc.contains("powershell")
    {
        return true;
    }
    // Or clearly multi-word natural text (at least one space and >= 75% letters/spaces).
    let space_count = s.chars().filter(|&c| c == ' ').count();
    let word_chars = s
        .chars()
        .filter(|c| {
            c.is_ascii_alphabetic() || *c == ' ' || matches!(c, '.' | ',' | '!' | '?' | ':' | '-')
        })
        .count();
    space_count >= 1 && word_chars * 4 >= s.len() * 3
}

#[cfg(test)]
mod tests {
    use super::*;
    use viewpoint_core::{ArtifactId, InvestigationMode, Limits, identify::identify};

    fn run_puzzle(name: &str, content: &str) -> AnalyzerOutput {
        let data = content.as_bytes();
        let ident = identify(data, name);
        let limits = Limits::for_mode(InvestigationMode::Deep);
        let id = ArtifactId("A0001".to_string());
        let ctx = AnalyzerContext {
            id: &id,
            name,
            data,
            identification: &ident,
            mode: InvestigationMode::Deep,
            limits: &limits,
            depth: 0,
            decode_depth: 0,
        };
        PuzzleAnalyzer.analyze(&ctx)
    }

    fn encode_base58(input: &[u8]) -> String {
        let mut digits = vec![0u8];
        for &b in input {
            let mut carry = b as u32;
            for d in &mut digits {
                let x = (*d as u32) * 256 + carry;
                *d = (x % 58) as u8;
                carry = x / 58;
            }
            while carry > 0 {
                digits.push((carry % 58) as u8);
                carry /= 58;
            }
        }
        let mut out = String::new();
        for &b in input.iter().take_while(|&&b| b == 0) {
            let _ = b;
            out.push('1');
        }
        for &d in digits.iter().rev() {
            out.push(BASE58_ALPHABET[d as usize] as char);
        }
        out
    }

    fn encode_ascii85(input: &[u8]) -> String {
        let mut out = String::from("<~");
        for chunk in input.chunks(4) {
            let mut buf = [0u8; 4];
            buf[..chunk.len()].copy_from_slice(chunk);
            let mut val = u32::from_be_bytes(buf);
            if val == 0 && chunk.len() == 4 {
                out.push('z');
                continue;
            }
            let mut chars = [0u8; 5];
            for i in (0..5).rev() {
                chars[i] = (val % 85) as u8 + b'!';
                val /= 85;
            }
            for &c in &chars[..chunk.len() + 1] {
                out.push(c as char);
            }
        }
        out.push_str("~>");
        out
    }

    #[test]
    fn decodes_base58_and_ascii85_meaningful_payloads() {
        let b58 = encode_base58(b"hello puzzle world");
        let a85 = encode_ascii85(b"https://example.invalid/a85");
        let text = format!("token: {b58}\nblock: {a85}\n");
        let out = run_puzzle("puzzle.txt", &text);
        let decoded: Vec<String> = out
            .extracted
            .iter()
            .map(|e| String::from_utf8_lossy(&e.data).into_owned())
            .collect();
        assert!(decoded.iter().any(|d| d == "hello puzzle world"));
        assert!(decoded.iter().any(|d| d == "https://example.invalid/a85"));
    }

    #[test]
    fn decodes_zero_width_and_space_tab_hidden_messages() {
        let secret = b"HI!";
        let mut zw = String::from("Normal looking text");
        for &b in secret {
            for bit in (0..8).rev() {
                zw.push(if (b >> bit) & 1 == 1 { ZWNJ } else { ZWSP });
            }
        }
        let out_zw = run_puzzle("zw.txt", &zw);
        assert!(out_zw.extracted.iter().any(|e| e.data == b"HI!"));

        let mut ws = String::new();
        for &b in b"OK!" {
            ws.push_str("line");
            for bit in (0..8).rev() {
                ws.push(if (b >> bit) & 1 == 1 { '\t' } else { ' ' });
            }
            ws.push('\n');
        }
        let out_ws = run_puzzle("ws.txt", &ws);
        assert!(out_ws.extracted.iter().any(|e| e.data == b"OK!"));
    }

    #[test]
    fn detects_reversed_flag_and_ignores_ordinary_text() {
        let rev = "}1_tset_ver{galf";
        let out = run_puzzle("rev.txt", rev);
        assert!(
            out.extracted
                .iter()
                .any(|e| String::from_utf8_lossy(&e.data) == "flag{rev_test_1}")
        );

        let clean =
            "This is an ordinary README file with normal sentences.\nNothing hidden here.\n";
        let out_clean = run_puzzle("readme.txt", clean);
        assert!(out_clean.extracted.is_empty());
        assert!(out_clean.findings.is_empty());
    }

    #[test]
    fn decodes_unicode_em_space_binary_stego() {
        let msg = b"picoCTF{ws_test_1234}";
        let mut encoded = String::new();
        for &b in msg {
            for bit in (0..8).rev() {
                if ((b >> bit) & 1) == 0 {
                    encoded.push('\u{2003}');
                } else {
                    encoded.push(' ');
                }
            }
        }
        let (dec, detail) = decode_unicode_whitespace_stego(&encoded).expect("decode");
        assert_eq!(dec, msg);
        assert!(detail.contains("U+2003/SPACE"));
    }

    #[test]
    fn handles_empty_and_malformed_puzzle_inputs() {
        assert!(run_puzzle("empty.txt", "").extracted.is_empty());
        assert!(decode_base58("0OIl").is_none());
        assert!(decode_ascii85("!!!!!~").is_none());
    }
}
