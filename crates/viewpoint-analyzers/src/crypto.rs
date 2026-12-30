use viewpoint_core::{
    Analyzer, AnalyzerContext, AnalyzerOutput, Confidence, EvidenceStatus, ExtractedArtifact,
    FindingDraft, InvestigationMode, MetadataEntry, Severity, TransformationStep,
};

/// Cryptographic artifact recognition (hashes, PEM keys, JWTs) and deep single/repeating-key XOR search.
pub struct CryptoAnalyzer;

impl Analyzer for CryptoAnalyzer {
    fn name(&self) -> &'static str {
        "crypto"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        !ctx.data.is_empty()
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        let mut out = AnalyzerOutput::default();

        // Raw OpenSSL salted encrypted blob (`Salted__` + 8-byte salt + ciphertext).
        if ctx.data.len() >= 32 && ctx.data.starts_with(b"Salted__") {
            let salt_hex: String = ctx.data[8..16].iter().map(|b| format!("{b:02x}")).collect();
            let ct_len = ctx.data.len() - 16;
            out.metadata.push(MetadataEntry {
                group: "crypto".to_string(),
                key: "openssl_salted_blob".to_string(),
                value: format!("salt={salt_hex}, ciphertext_bytes={ct_len}"),
                offset: Some(0),
            });
            out.findings.push(FindingDraft {
                title: "OpenSSL salted encrypted payload detected".to_string(),
                category: "crypto".to_string(),
                severity: Severity::Medium,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: format!(
                    "Starts with OpenSSL 'Salted__' magic (8-byte salt {salt_hex}, {ct_len} ciphertext bytes). Decrypt requires the passphrase (e.g. openssl enc -d -aes-256-cbc -pbkdf2)."
                ),
                evidence: format!("Salted__ salt={salt_hex} len={}", ctx.data.len()),
                offset: Some(0),
                extraction_hint: None,
            });
        }

        if let Ok(text) = std::str::from_utf8(&ctx.data[..ctx.data.len().min(64 * 1024)]) {
            // Base64-encoded OpenSSL salted encrypted blob (`U2FsdGVkX1...`).
            if let Some(pos) = text.find("U2FsdGVkX1") {
                let tok: String = text[pos..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
                    .take(2048)
                    .collect();
                if tok.len() >= 44
                    && let Ok(raw) = base64::Engine::decode(
                        &base64::engine::general_purpose::STANDARD,
                        tok.as_bytes(),
                    )
                    && raw.len() >= 32
                    && raw.starts_with(b"Salted__")
                {
                    let salt_hex: String = raw[8..16].iter().map(|b| format!("{b:02x}")).collect();
                    let ct_len = raw.len() - 16;
                    out.metadata.push(MetadataEntry {
                        group: "crypto".to_string(),
                        key: "openssl_salted_b64".to_string(),
                        value: format!("salt={salt_hex}, ciphertext_bytes={ct_len}"),
                        offset: Some(pos as u64),
                    });
                    out.findings.push(FindingDraft {
                        title: "Base64 OpenSSL salted encrypted payload detected".to_string(),
                        category: "crypto".to_string(),
                        severity: Severity::Medium,
                        confidence: Confidence::Confirmed,
                        status: EvidenceStatus::Confirmed,
                        description: format!(
                            "Base64 token decodes to OpenSSL 'Salted__' magic (8-byte salt {salt_hex}, {ct_len} ciphertext bytes). Decrypt requires the passphrase."
                        ),
                        evidence: tok.chars().take(80).collect(),
                        offset: Some(pos as u64),
                        extraction_hint: None,
                    });
                }
            }

            // PEM private key / certificate detection
            if text.contains("-----BEGIN ") && text.contains("PRIVATE KEY-----") {
                out.findings.push(FindingDraft {
                    title: "PEM private key detected".to_string(),
                    category: "crypto".to_string(),
                    severity: Severity::High,
                    confidence: Confidence::Confirmed,
                    status: EvidenceStatus::Confirmed,
                    description: "Found PEM private key block header inside artifact.".to_string(),
                    evidence: "-----BEGIN ... PRIVATE KEY-----".to_string(),
                    offset: text.find("-----BEGIN ").map(|o| o as u64),
                    extraction_hint: None,
                });
            }

            // JWT detection (header.payload.signature with base64url segments)
            for raw_tok in text.split(|c: char| {
                c.is_whitespace()
                    || matches!(
                        c,
                        '=' | ':' | '"' | '\'' | ',' | ';' | ')' | '(' | ']' | '['
                    )
            }) {
                if is_likely_jwt(raw_tok) {
                    let parts: Vec<&str> = raw_tok.split('.').collect();
                    let header_json = base64::Engine::decode(
                        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                        parts[0].trim_end_matches('='),
                    )
                    .ok()
                    .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
                    let payload_json = base64::Engine::decode(
                        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                        parts[1].trim_end_matches('='),
                    )
                    .ok()
                    .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
                    let alg = header_json
                        .as_ref()
                        .and_then(|h| h.get("alg"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown");
                    let is_alg_none = alg.eq_ignore_ascii_case("none");
                    let off = text.find(raw_tok).map(|o| o as u64);

                    if let Some(ref h) = header_json {
                        out.metadata.push(MetadataEntry {
                            group: "crypto".to_string(),
                            key: "jwt_header".to_string(),
                            value: h.to_string(),
                            offset: off,
                        });
                    }
                    if let Some(ref p) = payload_json {
                        out.metadata.push(MetadataEntry {
                            group: "crypto".to_string(),
                            key: "jwt_claims".to_string(),
                            value: p.to_string(),
                            offset: off,
                        });
                    }
                    out.findings.push(FindingDraft {
                        title: if is_alg_none {
                            "JWT uses insecure 'alg: none' signature bypass".to_string()
                        } else {
                            format!("JWT token detected (alg={alg})")
                        },
                        category: "crypto".to_string(),
                        severity: if is_alg_none {
                            Severity::High
                        } else {
                            Severity::Medium
                        },
                        confidence: Confidence::Confirmed,
                        status: EvidenceStatus::Confirmed,
                        description: format!(
                            "Decoded JSON Web Token: alg={alg}{}",
                            payload_json
                                .as_ref()
                                .map_or(String::new(), |p| format!(", claims={p}"))
                        ),
                        evidence: raw_tok.chars().take(128).collect(),
                        offset: off,
                        extraction_hint: None,
                    });
                    break;
                }
            }

            // Hash string identification on compact input or embedded tokens (bounded)
            let trimmed = text.trim();
            if let Some(kind) = identify_hash_string(trimmed) {
                out.metadata.push(MetadataEntry {
                    group: "crypto".to_string(),
                    key: "hash_candidate".to_string(),
                    value: kind.to_string(),
                    offset: Some(0),
                });
                out.findings.push(FindingDraft {
                    title: format!("Hash string identified: {kind}"),
                    category: "crypto".to_string(),
                    severity: Severity::Info,
                    confidence: Confidence::Medium,
                    status: EvidenceStatus::Probable,
                    description: format!("Input matches length and character class of {kind}."),
                    evidence: trimmed.chars().take(128).collect(),
                    offset: Some(0),
                    extraction_hint: None,
                });
            } else {
                let mut found = 0usize;
                for clean in text.split(|c: char| {
                    c.is_whitespace()
                        || matches!(
                            c,
                            '=' | ':' | '"' | '\'' | ',' | ';' | ')' | '(' | ']' | '['
                        )
                }) {
                    if found >= 5 {
                        break;
                    }
                    if clean.len() >= 32
                        && let Some(kind) = identify_hash_string(clean)
                    {
                        out.findings.push(FindingDraft {
                            title: format!("Hash string identified: {kind}"),
                            category: "crypto".to_string(),
                            severity: Severity::Info,
                            confidence: Confidence::Medium,
                            status: EvidenceStatus::Probable,
                            description: format!(
                                "Embedded token matches length and character class of {kind}."
                            ),
                            evidence: clean.chars().take(128).collect(),
                            offset: text.find(clean).map(|o| o as u64),
                            extraction_hint: None,
                        });
                        found += 1;
                    }
                }
            }
        }

        // Single-byte and repeating-key XOR brute-force candidate search in --deep mode.
        // Skip recognized structured/binary formats, PDF stream artifacts, and already-readable
        // text/XML to avoid false positives on benign files.
        let is_der_cert = ctx.data.len() >= 32
            && ctx.data[0] == 0x30
            && matches!(ctx.data[1], 0x81..=0x83)
            && ctx.data.windows(3).any(|w| w == [0x2A, 0x86, 0x48]); // PKCS#1 / X.509 OID prefix
        let skip_xor_format = is_structured_format_for_xor(&ctx.identification.primary.id)
            || is_der_cert
            || ctx.name.contains(".stream_")
            || ctx.name.contains(".xor_0x")
            || ctx.name.contains(".rxor_");
        if ctx.mode == InvestigationMode::Deep
            && !skip_xor_format
            && ctx.data.len() >= 12
            && ctx.data.len() <= 16 * 1024
            && !looks_like_readable_text(&ctx.data[..ctx.data.len().min(256)])
        {
            if let Some((key, score, decoded)) = find_best_single_byte_xor(ctx.data) {
                let name = format!("{}.xor_0x{key:02x}", ctx.name);
                let preview: String = String::from_utf8_lossy(&decoded[..decoded.len().min(120)])
                    .replace('\n', "\\n");
                out.findings.push(FindingDraft {
                    title: format!("Candidate single-byte XOR (key 0x{key:02x})"),
                    category: "crypto".to_string(),
                    severity: Severity::Low,
                    confidence: Confidence::Low,
                    status: EvidenceStatus::Heuristic,
                    description: format!(
                        "Deep XOR scan found readable candidate with key 0x{key:02x} (score {score})."
                    ),
                    evidence: preview,
                    offset: Some(0),
                    extraction_hint: Some(name.clone()),
                });
                out.extracted.push(ExtractedArtifact {
                    name,
                    data: decoded,
                    step: TransformationStep {
                        method: format!("xor_0x{key:02x}"),
                        detail: format!(
                            "Single-byte XOR candidate (key 0x{key:02x}, score {score})"
                        ),
                        offset: Some(0),
                        length: Some(ctx.data.len() as u64),
                    },
                    is_decode_step: true,
                });
            } else if ctx.data.len() >= 24
                && !ctx.name.contains(".rxor_")
                && let Some((key, score, decoded)) = find_best_repeating_xor(ctx.data)
            {
                let key_hex = viewpoint_core::hash::to_hex(&key);
                let name = format!("{}.rxor_{key_hex}", ctx.name);
                let preview: String = String::from_utf8_lossy(&decoded[..decoded.len().min(120)])
                    .replace('\n', "\\n");
                out.findings.push(FindingDraft {
                    title: format!(
                        "Candidate repeating-key XOR ({}-byte key 0x{key_hex})",
                        key.len()
                    ),
                    category: "crypto".to_string(),
                    severity: Severity::Low,
                    confidence: Confidence::Low,
                    status: EvidenceStatus::Heuristic,
                    description: format!(
                        "Deep repeating-key XOR scan found readable candidate with key 0x{key_hex} (score {score})."
                    ),
                    evidence: preview,
                    offset: Some(0),
                    extraction_hint: Some(name.clone()),
                });
                out.extracted.push(ExtractedArtifact {
                    name,
                    data: decoded,
                    step: TransformationStep {
                        method: format!("rxor_{key_hex}"),
                        detail: format!(
                            "Repeating-key XOR candidate (key 0x{key_hex}, score {score})"
                        ),
                        offset: Some(0),
                        length: Some(ctx.data.len() as u64),
                    },
                    is_decode_step: true,
                });
            }
        }

        out
    }
}

fn is_likely_jwt(s: &str) -> bool {
    if !s.starts_with("eyJ") || s.len() > 8192 {
        return false;
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    parts[0].len() >= 8
        && parts[1].len() >= 4
        && parts.iter().all(|p| {
            p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

fn looks_like_readable_text(data: &[u8]) -> bool {
    if data.is_empty() {
        return true;
    }
    let start = data
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(data.len());
    let trimmed = &data[start..];
    if trimmed.starts_with(b"<?xml")
        || trimmed.starts_with(b"<!doctype")
        || trimmed.starts_with(b"<!DOCTYPE")
        || trimmed.starts_with(b"<html")
        || trimmed.starts_with(b"<svg")
    {
        return true;
    }
    if (trimmed.starts_with(b"{") || trimmed.starts_with(b"["))
        && trimmed.contains(&b':')
        && trimmed.contains(&b'"')
    {
        return true;
    }
    let printable = data
        .iter()
        .filter(|&&b| (0x20..=0x7e).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t'))
        .count();
    let spaces = data.iter().filter(|&&b| b == b' ').count();
    let letters = data.iter().filter(|&&b| b.is_ascii_alphabetic()).count();
    if printable * 100 / data.len() >= 95
        && letters * 100 / data.len() >= 55
        && spaces * 100 / data.len() >= 8
    {
        return true;
    }
    let lt = data.iter().filter(|&&b| b == b'<').count();
    let gt = data.iter().filter(|&&b| b == b'>').count();
    printable * 100 / data.len() >= 95 && lt >= 2 && gt >= 2
}

fn identify_hash_string(s: &str) -> Option<&'static str> {
    if s.starts_with("$2a$") || s.starts_with("$2b$") || s.starts_with("$2y$") {
        return Some("bcrypt");
    }
    if s.starts_with("$argon2") {
        return Some("Argon2");
    }
    if s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return match s.len() {
            8 => Some("CRC32"),
            32 => Some("MD5 / NTLM"),
            40 => Some("SHA-1"),
            56 => Some("SHA-224"),
            64 => Some("SHA-256 / SHA3-256 / BLAKE3"),
            96 => Some("SHA-384"),
            128 => Some("SHA-512 / SHA3-512"),
            _ => None,
        };
    }
    None
}

fn is_structured_format_for_xor(id: &str) -> bool {
    matches!(
        id,
        "pdf"
            | "png"
            | "jpeg"
            | "gif"
            | "webp"
            | "bmp"
            | "tiff"
            | "ico"
            | "avif"
            | "heic"
            | "psd"
            | "svg"
            | "xml"
            | "html"
            | "json"
            | "yaml"
            | "markdown"
            | "csv"
            | "rtf"
            | "eml"
            | "lnk"
            | "zip"
            | "jar"
            | "docx"
            | "xlsx"
            | "pptx"
            | "odt"
            | "epub"
            | "gzip"
            | "bzip2"
            | "xz"
            | "zstd"
            | "7z"
            | "cab"
            | "rar"
            | "tar"
            | "elf"
            | "pe"
            | "macho"
            | "java_class"
            | "wasm"
            | "sqlite"
            | "pcap"
            | "pcapng"
            | "mp4"
            | "mov"
            | "m4a"
            | "avi"
            | "mkv"
            | "webm"
            | "wav"
            | "flac"
            | "ogg"
            | "mp3"
    )
}

fn contains_known_flag_prefix(upper: &str) -> bool {
    upper.contains("FLAG{")
        || upper.contains("CTF{")
        || upper.contains("CTFLEARN{")
        || upper.contains("HTB{")
        || upper.contains("PICOCTF{")
        || upper.contains("THM{")
}

fn find_best_single_byte_xor(data: &[u8]) -> Option<(u8, i32, Vec<u8>)> {
    let input_printable = data
        .iter()
        .filter(|&&b| (0x20..=0x7e).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t'))
        .count();
    let input_spaces = data.iter().filter(|&&b| b == b' ').count();
    let input_score =
        (input_printable * 100 / data.len()) as i32 + (input_spaces.min(20) as i32 * 2);

    let mut best: Option<(u8, i32, Vec<u8>)> = None;
    for key in 1u8..=255 {
        let mut printable = 0usize;
        let mut letters = 0usize;
        let mut spaces = 0usize;
        for &b in data {
            let x = b ^ key;
            if (0x20..=0x7e).contains(&x) || matches!(x, b'\n' | b'\r' | b'\t') {
                printable += 1;
                if x.is_ascii_alphabetic() {
                    letters += 1;
                } else if x == b' ' {
                    spaces += 1;
                }
            }
        }
        if printable * 100 / data.len() < 92 || letters * 100 / data.len() < 45 {
            continue;
        }
        let decoded: Vec<u8> = data.iter().map(|&b| b ^ key).collect();
        let upper = String::from_utf8_lossy(&decoded).to_ascii_uppercase();
        let has_flag = contains_known_flag_prefix(&upper);
        if data.len() >= 24 && !has_flag {
            let mut counts = [0usize; 128];
            let mut distinct = 0usize;
            let mut max_count = 0usize;
            for &b in &decoded {
                if b < 128 {
                    let c = &mut counts[b as usize];
                    if *c == 0 {
                        distinct += 1;
                    }
                    *c += 1;
                    if *c > max_count {
                        max_count = *c;
                    }
                }
            }
            if distinct < 8 || max_count * 2 > decoded.len() {
                continue;
            }
        }
        let mut score = (printable * 100 / data.len()) as i32 + (spaces.min(20) as i32 * 2);
        if has_flag {
            score += 40;
        } else if upper.contains("HTTP") {
            score += 5;
        }
        if score >= 115 && score > input_score && best.as_ref().is_none_or(|b| score > b.1) {
            best = Some((key, score, decoded));
        }
    }
    best
}

fn english_byte_score(b: u8) -> i32 {
    match b {
        b' ' => 12,
        b'e' | b'E' => 11,
        b't' | b'T' | b'a' | b'A' | b'o' | b'O' | b'i' | b'I' | b'n' | b'N' => 9,
        b's' | b'S' | b'h' | b'H' | b'r' | b'R' | b'd' | b'D' | b'l' | b'L' => 7,
        b'a'..=b'z' | b'A'..=b'Z' => 4,
        b'0'..=b'9' | b'.' | b',' | b':' | b'_' | b'-' | b'{' | b'}' | b'\n' => 2,
        0x20..=0x7e | b'\r' | b'\t' => 1,
        _ => -20,
    }
}

fn find_best_repeating_xor(data: &[u8]) -> Option<(Vec<u8>, i32, Vec<u8>)> {
    // Reject obvious noise/re-XOR cascades by requiring the decoded text to be
    // strictly and substantially more English-like than the original input.
    let input_avg: i32 =
        data.iter().map(|&b| english_byte_score(b)).sum::<i32>() / (data.len() as i32);
    let mut best: Option<(Vec<u8>, i32, Vec<u8>)> = None;
    let max_k = 12usize.min(data.len() / 10);
    for key_len in 2..=max_k {
        if data.len() < key_len * 10 {
            continue;
        }
        let mut key = Vec::with_capacity(key_len);
        for col in 0..key_len {
            let mut best_b = 0u8;
            let mut best_col_score = i32::MIN;
            for cand in 0u8..=255 {
                let mut s = 0i32;
                let mut idx = col;
                while idx < data.len() {
                    s += english_byte_score(data[idx] ^ cand);
                    idx += key_len;
                }
                if s > best_col_score {
                    best_col_score = s;
                    best_b = cand;
                }
            }
            key.push(best_b);
        }
        if key.iter().all(|&b| b == key[0]) {
            continue;
        }
        if key.iter().filter(|&&b| b == 0).count() * 2 > key_len {
            continue;
        }
        let decoded: Vec<u8> = data
            .iter()
            .enumerate()
            .map(|(i, &b)| b ^ key[i % key_len])
            .collect();
        let printable = decoded
            .iter()
            .filter(|&&x| (0x20..=0x7e).contains(&x) || matches!(x, b'\n' | b'\r' | b'\t'))
            .count();
        let letters = decoded.iter().filter(|&&x| x.is_ascii_alphabetic()).count();
        let spaces = decoded.iter().filter(|&&x| x == b' ').count();
        if printable * 100 / decoded.len() < 97
            || letters * 100 / decoded.len() < 55
            || spaces * 100 / decoded.len() < 8
        {
            continue;
        }
        let penalty = (key_len as i32) - 2;
        let avg_score: i32 = decoded.iter().map(|&b| english_byte_score(b)).sum::<i32>()
            / (decoded.len() as i32)
            - penalty;
        let upper = String::from_utf8_lossy(&decoded).to_ascii_uppercase();
        let bonus = if contains_known_flag_prefix(&upper) {
            10
        } else {
            0
        };
        let total = avg_score + bonus;
        if total >= 6 && total >= input_avg + 3 && best.as_ref().is_none_or(|b| total > b.1) {
            best = Some((key, total, decoded));
        }
    }
    best
}

/// Decrypts an OpenSSL `Salted__` AES-256-CBC blob using pure-Rust KDFs:
/// - PBKDF2-HMAC-SHA256 (10,000 iterations, OpenSSL 1.1.1+ / 3.x / 4.x `-pbkdf2`)
/// - EVP_BytesToKey with SHA-256 (OpenSSL 1.1.0 default)
/// - EVP_BytesToKey with MD5 (OpenSSL 1.0.x legacy default)
///
/// Returns `Some((kdf_name, plaintext))` only when PKCS#7 unpadding succeeds AND the
/// resulting plaintext is clean printable UTF-8/ASCII or a known binary magic header.
pub fn decrypt_openssl_salted(raw: &[u8], passphrase: &[u8]) -> Option<(&'static str, Vec<u8>)> {
    if raw.len() < 32 || !raw.starts_with(b"Salted__") {
        return None;
    }
    let salt = &raw[8..16];
    let ct = &raw[16..];
    if ct.is_empty() || ct.len() % 16 != 0 || ct.len() > 2 * 1024 * 1024 {
        return None;
    }

    let kdfs: [(&'static str, [u8; 32], [u8; 16]); 3] = {
        let (k_pbkdf, iv_pbkdf) = derive_openssl_pbkdf2_sha256(passphrase, salt, 10_000);
        let (k_sha256, iv_sha256) = derive_evp_bytes_to_key_sha256(passphrase, salt);
        let (k_md5, iv_md5) = derive_evp_bytes_to_key_md5(passphrase, salt);
        [
            ("pbkdf2-sha256", k_pbkdf, iv_pbkdf),
            ("evp-sha256", k_sha256, iv_sha256),
            ("evp-md5", k_md5, iv_md5),
        ]
    };

    for (label, key, iv) in kdfs {
        let Some(cipher) = crate::crack::primitives::AesCipher::new(&key) else {
            continue;
        };
        let dec = cipher.decrypt_cbc_no_pad(iv, ct);
        let Some(plain) = crate::crack::primitives::strip_pkcs7_padding(&dec) else {
            continue;
        };
        if plain.is_empty() {
            continue;
        }
        let known_magic = plain.starts_with(b"\x89PNG\r\n\x1a\n")
            || plain.starts_with(b"%PDF")
            || plain.starts_with(b"PK\x03\x04")
            || plain.starts_with(b"\xFF\xD8\xFF")
            || plain.starts_with(b"GIF8");
        if known_magic {
            return Some((label, plain.to_vec()));
        }
        if let Ok(s) = std::str::from_utf8(plain) {
            let printable = s
                .bytes()
                .filter(|&b| (0x20..=0x7E).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t'))
                .count();
            let has_flag = !viewpoint_core::strings::find_flags(s).is_empty();
            if has_flag || (printable * 100 >= plain.len() * 95 && plain.len() >= 4) {
                return Some((label, plain.to_vec()));
            }
        }
    }
    None
}

fn derive_openssl_pbkdf2_sha256(pass: &[u8], salt: &[u8], iters: u32) -> ([u8; 32], [u8; 16]) {
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;

    let mut dk = [0u8; 48];
    for (block_idx, chunk) in dk.chunks_mut(32).enumerate() {
        let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(pass) else {
            continue;
        };
        mac.update(salt);
        mac.update(&((block_idx as u32) + 1).to_be_bytes());
        let mut u = mac.finalize().into_bytes();
        let mut t = u;
        for _ in 1..iters {
            let Ok(mut m) = Hmac::<Sha256>::new_from_slice(pass) else {
                break;
            };
            m.update(&u);
            u = m.finalize().into_bytes();
            for (ti, ui) in t.iter_mut().zip(u.iter()) {
                *ti ^= *ui;
            }
        }
        chunk.copy_from_slice(&t[..chunk.len()]);
    }
    let mut key = [0u8; 32];
    let mut iv = [0u8; 16];
    key.copy_from_slice(&dk[..32]);
    iv.copy_from_slice(&dk[32..48]);
    (key, iv)
}

fn derive_evp_bytes_to_key_sha256(pass: &[u8], salt: &[u8]) -> ([u8; 32], [u8; 16]) {
    use sha2::{Digest, Sha256};
    let mut buf = Vec::with_capacity(64);
    let mut prev: Vec<u8> = Vec::new();
    while buf.len() < 48 {
        let mut h = Sha256::new();
        if !prev.is_empty() {
            h.update(&prev);
        }
        h.update(pass);
        h.update(salt);
        prev = h.finalize().to_vec();
        buf.extend_from_slice(&prev);
    }
    let mut key = [0u8; 32];
    let mut iv = [0u8; 16];
    key.copy_from_slice(&buf[..32]);
    iv.copy_from_slice(&buf[32..48]);
    (key, iv)
}

fn derive_evp_bytes_to_key_md5(pass: &[u8], salt: &[u8]) -> ([u8; 32], [u8; 16]) {
    use md5::{Digest, Md5};
    let mut buf = Vec::with_capacity(48);
    let mut prev: Vec<u8> = Vec::new();
    while buf.len() < 48 {
        let mut h = Md5::new();
        if !prev.is_empty() {
            h.update(&prev);
        }
        h.update(pass);
        h.update(salt);
        prev = h.finalize().to_vec();
        buf.extend_from_slice(&prev);
    }
    let mut key = [0u8; 32];
    let mut iv = [0u8; 16];
    key.copy_from_slice(&buf[..32]);
    iv.copy_from_slice(&buf[32..48]);
    (key, iv)
}

/// Cross-artifact post-processor: when an OpenSSL `Salted__`/`U2FsdGVkX1` blob and a candidate
/// passphrase finding coexist in the same investigation, attempt verified pure-Rust decryption.
pub fn auto_decrypt_openssl_salted(
    artifacts: &mut Vec<viewpoint_core::ArtifactRecord>,
    findings: &mut Vec<viewpoint_core::Finding>,
    next_finding_num: &mut usize,
) {
    // 1. Collect unique candidate passphrases from secret/credential findings (bounded to 64).
    let mut passphrases: Vec<String> = Vec::new();
    for f in findings.iter() {
        let t = f.title.to_ascii_lowercase();
        if !t.contains("secret") && !t.contains("credential") && !t.contains("password") {
            continue;
        }
        let ev = f.evidence.trim();
        // Extract value after common separators like "password: foo", "pass=foo".
        let mut cands: Vec<&str> = vec![ev];
        if let Some((_, rhs)) = ev.split_once(':').or_else(|| ev.split_once('=')) {
            cands.push(rhs.trim());
        }
        for raw_c in cands {
            let cleaned = raw_c.trim_matches(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | '`' | ',' | ';')
            });
            if (3..=128).contains(&cleaned.len())
                && !passphrases.iter().any(|p| p == cleaned)
                && passphrases.len() < 64
            {
                passphrases.push(cleaned.to_string());
            }
        }
    }
    if passphrases.is_empty() {
        return;
    }

    // 2. Collect OpenSSL Salted__ blobs from findings/evidence (base64 U2FsdGVkX1...) and raw artifact bytes.
    let mut blobs: Vec<(viewpoint_core::ArtifactId, String, Vec<u8>)> = Vec::new();
    for f in findings.iter() {
        if let Some(pos) = f.evidence.find("U2FsdGVkX1") {
            let tok: String = f.evidence[pos..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
                .take(4096)
                .collect();
            if tok.len() >= 44
                && let Ok(raw) = base64::Engine::decode(
                    &base64::engine::general_purpose::STANDARD,
                    tok.as_bytes(),
                )
                && raw.len() >= 32
                && raw.starts_with(b"Salted__")
                && !blobs.iter().any(|(_, _, b)| b == &raw)
            {
                let parent_name = artifacts
                    .iter()
                    .find(|a| a.id == f.artifact_id)
                    .map(|a| a.name.clone())
                    .unwrap_or_else(|| f.artifact_id.0.clone());
                blobs.push((f.artifact_id.clone(), parent_name, raw));
            }
        }
    }
    for a in artifacts.iter() {
        if let Some(bytes) = &a.retained_bytes {
            if bytes.len() >= 32
                && bytes.starts_with(b"Salted__")
                && !blobs.iter().any(|(_, _, b)| b == bytes)
            {
                blobs.push((a.id.clone(), a.name.clone(), bytes.clone()));
            } else if let Ok(s) = std::str::from_utf8(&bytes[..bytes.len().min(8192)])
                && let Some(pos) = s.find("U2FsdGVkX1")
            {
                let tok: String = s[pos..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
                    .take(4096)
                    .collect();
                if tok.len() >= 44
                    && let Ok(raw) = base64::Engine::decode(
                        &base64::engine::general_purpose::STANDARD,
                        tok.as_bytes(),
                    )
                    && raw.len() >= 32
                    && raw.starts_with(b"Salted__")
                    && !blobs.iter().any(|(_, _, b)| b == &raw)
                {
                    blobs.push((a.id.clone(), a.name.clone(), raw));
                }
            }
        }
    }

    // 3. Try verified decryption for each (blob, passphrase) pair.
    let mut new_records = Vec::new();
    let mut new_findings = Vec::new();
    for (parent_id, parent_name, raw_blob) in blobs {
        for pw in &passphrases {
            if let Some((kdf, plain)) = decrypt_openssl_salted(&raw_blob, pw.as_bytes()) {
                let child_id = viewpoint_core::ArtifactId(format!(
                    "A{:04}",
                    artifacts.len() + new_records.len() + 1
                ));
                let child_name = format!("{parent_name}.openssl_decrypted");
                let text_preview = std::str::from_utf8(&plain)
                    .ok()
                    .map(|s| s.chars().take(512).collect::<String>());
                let evidence_str = text_preview
                    .as_deref()
                    .unwrap_or("<binary decrypted payload>")
                    .chars()
                    .take(160)
                    .collect::<String>();

                let fid = format!("F{:04}", *next_finding_num);
                *next_finding_num += 1;
                new_findings.push(viewpoint_core::Finding {
                    id: fid,
                    artifact_id: child_id.clone(),
                    analyzer: "crypto".to_string(),
                    title: format!("OpenSSL Salted__ payload decrypted ({kdf})"),
                    category: "crypto".to_string(),
                    severity: Severity::High,
                    confidence: Confidence::Confirmed,
                    status: EvidenceStatus::Extracted,
                    description: format!(
                        "Decrypted OpenSSL AES-256-CBC payload from {parent_name} using {kdf} and in-file candidate passphrase '{pw}'."
                    ),
                    evidence: evidence_str,
                    offset: Some(0),
                    extraction_ref: Some(child_id.clone()),
                });

                if let Some(txt) = &text_preview {
                    for flag in viewpoint_core::strings::find_flags(txt) {
                        let ffid = format!("F{:04}", *next_finding_num);
                        *next_finding_num += 1;
                        new_findings.push(viewpoint_core::Finding {
                            id: ffid,
                            artifact_id: child_id.clone(),
                            analyzer: "crypto".to_string(),
                            title: "Flag-like token detected".to_string(),
                            category: "indicator".to_string(),
                            severity: Severity::Info,
                            confidence: Confidence::High,
                            status: EvidenceStatus::Extracted,
                            description:
                                "Matched a flag-like token inside decrypted OpenSSL payload."
                                    .to_string(),
                            evidence: flag,
                            offset: None,
                            extraction_ref: None,
                        });
                    }
                }

                let hashes = viewpoint_core::hash::compute_hashes(&plain);
                let identification = viewpoint_core::identify::identify(&plain, &child_name);
                let entropy = viewpoint_core::entropy::entropy_profile(&plain);
                new_records.push(viewpoint_core::ArtifactRecord {
                    id: child_id,
                    parent_id: Some(parent_id),
                    name: child_name,
                    origin_path: None,
                    size: plain.len() as u64,
                    depth: 1,
                    hashes,
                    identification,
                    entropy,
                    transformation_chain: vec![TransformationStep {
                        method: format!("openssl_{kdf}"),
                        detail: format!("AES-256-CBC decrypted with passphrase '{pw}'"),
                        offset: Some(0),
                        length: Some(raw_blob.len() as u64),
                    }],
                    metadata: Vec::new(),
                    structure: Vec::new(),
                    strings_count: 0,
                    sample_strings: Vec::new(),
                    indicators: Vec::new(),
                    text_preview,
                    retained_bytes: Some(plain),
                });
                break;
            }
        }
    }
    artifacts.extend(new_records);
    findings.extend(new_findings);
}

#[cfg(test)]
mod tests {
    use super::*;
    use viewpoint_core::{ArtifactId, Limits, identify::identify};

    #[test]
    fn identifies_sha256_hash_string() {
        let h = b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let id = ArtifactId("A0001".to_string());
        let ident = identify(h, "hash.txt");
        let limits = Limits::for_mode(InvestigationMode::Default);
        let ctx = AnalyzerContext {
            id: &id,
            name: "hash.txt",
            data: h,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Default,
            limits: &limits,
        };
        let out = CryptoAnalyzer.analyze(&ctx);
        assert!(out.metadata.iter().any(|m| m.value.contains("SHA-256")));
    }

    #[test]
    fn deep_mode_finds_single_byte_xor_flag() {
        let plain = b"secret message FLAG{xor_key_found_ok}";
        let xored: Vec<u8> = plain.iter().map(|&b| b ^ 0x5A).collect();
        let id = ArtifactId("A0001".to_string());
        let ident = identify(&xored, "enc.bin");
        let limits = Limits::for_mode(InvestigationMode::Deep);
        let ctx = AnalyzerContext {
            id: &id,
            name: "enc.bin",
            data: &xored,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Deep,
            limits: &limits,
        };
        let out = CryptoAnalyzer.analyze(&ctx);
        assert!(out.extracted.iter().any(|e| e.data == plain));
    }

    #[test]
    fn deep_mode_finds_single_byte_xor_ctflearn_flag() {
        let plain = b"secret message CTFlearn{xor_key_found_ok}";
        let xored: Vec<u8> = plain.iter().map(|&b| b ^ 0x37).collect();
        let id = ArtifactId("A0001".to_string());
        let ident = identify(&xored, "ctflearn_enc.bin");
        let limits = Limits::for_mode(InvestigationMode::Deep);
        let ctx = AnalyzerContext {
            id: &id,
            name: "ctflearn_enc.bin",
            data: &xored,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Deep,
            limits: &limits,
        };
        let out = CryptoAnalyzer.analyze(&ctx);
        assert!(out.extracted.iter().any(|e| e.data == plain));
    }

    #[test]
    fn deep_mode_finds_repeating_key_xor() {
        let plain = b"This is a secret repeating XOR message for forensic testing with enough English letters to score clearly.";
        let key = [0xA5u8, 0x3C, 0xF1];
        let xored: Vec<u8> = plain
            .iter()
            .enumerate()
            .map(|(i, &b)| b ^ key[i % key.len()])
            .collect();
        let id = ArtifactId("A0001".to_string());
        let ident = identify(&xored, "rxor.bin");
        let limits = Limits::for_mode(InvestigationMode::Deep);
        let ctx = AnalyzerContext {
            id: &id,
            name: "rxor.bin",
            data: &xored,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Deep,
            limits: &limits,
        };
        let out = CryptoAnalyzer.analyze(&ctx);
        assert!(
            out.extracted.iter().any(|e| e.data == plain),
            "expected repeating-key XOR recovery, got {} candidates",
            out.extracted.len()
        );
    }

    #[test]
    fn deep_mode_finds_ascii_keyed_repeating_xor() {
        let plain = b"This is a secret repeating XOR message for forensic testing with enough English letters to score clearly.";
        let key = b"KEY";
        let xored: Vec<u8> = plain
            .iter()
            .enumerate()
            .map(|(i, &b)| b ^ key[i % key.len()])
            .collect();
        let id = ArtifactId("A0001".to_string());
        let ident = identify(&xored, "rxor_ascii.bin");
        let limits = Limits::for_mode(InvestigationMode::Deep);
        let ctx = AnalyzerContext {
            id: &id,
            name: "rxor_ascii.bin",
            data: &xored,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Deep,
            limits: &limits,
        };
        let out = CryptoAnalyzer.analyze(&ctx);
        assert!(
            out.extracted.iter().any(|e| e.data == plain),
            "expected ASCII-keyed repeating XOR recovery"
        );
    }

    #[test]
    fn detects_pem_private_key_jwt_and_embedded_hash() {
        let sample = b"token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U\nhash=ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----\n";
        let id = ArtifactId("A0001".to_string());
        let ident = identify(sample, "secrets.txt");
        let limits = Limits::for_mode(InvestigationMode::Default);
        let ctx = AnalyzerContext {
            id: &id,
            name: "secrets.txt",
            data: sample,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Default,
            limits: &limits,
        };
        let out = CryptoAnalyzer.analyze(&ctx);
        assert!(out.findings.iter().any(|f| f.title.contains("JWT")));
        assert!(
            out.findings
                .iter()
                .any(|f| f.title.contains("PEM private key"))
        );
        assert!(out.findings.iter().any(|f| f.title.contains("SHA-256")));
    }

    #[test]
    fn clean_pdf_does_not_trigger_rxor_false_positive() {
        let mut pdf = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n%%EOF\n".to_vec();
        pdf.extend_from_slice(&[0x00, 0x00, 0x03, 0x45, 0x45].repeat(20));
        let id = ArtifactId("A0001".to_string());
        let ident = identify(&pdf, "clean.pdf");
        let limits = Limits::for_mode(InvestigationMode::Deep);
        let ctx = AnalyzerContext {
            id: &id,
            name: "clean.pdf",
            data: &pdf,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Deep,
            limits: &limits,
        };
        let out = CryptoAnalyzer.analyze(&ctx);
        assert!(
            !out.extracted.iter().any(|e| e.name.contains(".rxor_")),
            "clean PDF must not trigger rxor_ extraction"
        );
        assert!(
            !out.extracted.iter().any(|e| e.name.contains(".xor_0x")),
            "clean PDF must not trigger xor_0x extraction"
        );
    }

    #[test]
    fn zlib_zero_bomb_does_not_trigger_xor_false_positive() {
        use flate2::Compression;
        use flate2::write::ZlibEncoder;
        use std::io::Write;

        let mut enc = ZlibEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&vec![0u8; 10 * 1024 * 1024]).unwrap();
        let bomb = enc.finish().unwrap();

        let id = ArtifactId("A0001".to_string());
        let ident = identify(&bomb, "zlib_bomb_10mib.bin");
        let limits = Limits::for_mode(InvestigationMode::Deep);
        let ctx = AnalyzerContext {
            id: &id,
            name: "zlib_bomb_10mib.bin",
            data: &bomb,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Deep,
            limits: &limits,
        };
        let out = CryptoAnalyzer.analyze(&ctx);
        assert!(
            !out.findings
                .iter()
                .any(|f| f.title.to_ascii_lowercase().contains("xor")),
            "zlib zero bomb must not trigger false XOR candidate: {:?}",
            out.findings
        );
    }

    #[test]
    fn readable_xml_and_json_do_not_trigger_xor_guessing() {
        let samples = [
            (
                "doc.xml",
                b"<?xml version=\"1.0\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"/>".as_slice(),
            ),
            (
                "data.json",
                b"{\"name\":\"viewpoint\",\"version\":\"1.5.2\",\"ok\":true}".as_slice(),
            ),
            (
                "raw.txt",
                b"<?xml version=\"1.0\"?><a b=\"1\" c=\"2\" d=\"3\" e=\"4\"/>".as_slice(),
            ),
        ];
        for (name, bytes) in samples {
            let id = ArtifactId("A0001".to_string());
            let ident = identify(bytes, name);
            let limits = Limits::for_mode(InvestigationMode::Deep);
            let ctx = AnalyzerContext {
                id: &id,
                name,
                data: bytes,
                identification: &ident,
                depth: 0,
                decode_depth: 0,
                mode: InvestigationMode::Deep,
                limits: &limits,
            };
            let out = CryptoAnalyzer.analyze(&ctx);
            assert!(
                out.extracted.is_empty(),
                "expected no XOR guesses on {name}, got: {:?}",
                out.extracted.iter().map(|e| &e.name).collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn detects_raw_and_b64_openssl_salted_blob() {
        let mut raw = b"Salted__\x01\x02\x03\x04\x05\x06\x07\x08".to_vec();
        raw.extend_from_slice(&[0xAA; 32]);
        let id = ArtifactId("A0001".to_string());
        let ident = identify(&raw, "secret.enc");
        let limits = Limits::for_mode(InvestigationMode::Default);
        let ctx = AnalyzerContext {
            id: &id,
            name: "secret.enc",
            data: &raw,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Default,
            limits: &limits,
        };
        let out = CryptoAnalyzer.analyze(&ctx);
        assert!(
            out.findings
                .iter()
                .any(|f| f.title.contains("OpenSSL salted encrypted payload"))
        );

        let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &raw);
        let ident2 = identify(b64.as_bytes(), "comment.txt");
        let ctx2 = AnalyzerContext {
            id: &id,
            name: "comment.txt",
            data: b64.as_bytes(),
            identification: &ident2,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Default,
            limits: &limits,
        };
        let out2 = CryptoAnalyzer.analyze(&ctx2);
        assert!(
            out2.findings
                .iter()
                .any(|f| f.title.contains("Base64 OpenSSL salted"))
        );
    }

    #[test]
    fn rejects_wrong_passphrase_for_openssl_salted() {
        let mut raw = b"Salted__\x01\x02\x03\x04\x05\x06\x07\x08".to_vec();
        raw.extend_from_slice(&[0x55; 32]);
        assert!(decrypt_openssl_salted(&raw, b"wrongpass").is_none());
        assert!(decrypt_openssl_salted(b"too_short", b"pw").is_none());
    }
}
