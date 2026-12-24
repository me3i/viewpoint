use viewpoint_core::{
    Analyzer, AnalyzerContext, AnalyzerOutput, Confidence, EvidenceStatus, ExtractedArtifact,
    FindingDraft, InvestigationMode, MetadataEntry, Severity, TransformationStep,
    identify::is_mostly_printable_utf8,
};

/// Cryptographic artifact recognition (hashes, PEM keys, JWTs) and deep single-byte XOR search.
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

        if let Ok(text) = std::str::from_utf8(&ctx.data[..ctx.data.len().min(64 * 1024)]) {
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

            // Hash string identification on compact lines/tokens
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
            }
        }

        // Single-byte XOR brute-force candidate search in --deep mode on small binary buffers
        if ctx.mode == InvestigationMode::Deep
            && ctx.data.len() >= 12
            && ctx.data.len() <= 16 * 1024
            && !is_mostly_printable_utf8(&ctx.data[..ctx.data.len().min(256)])
            && let Some((key, score, decoded)) = find_best_single_byte_xor(ctx.data)
        {
            let name = format!("{}.xor_0x{key:02x}", ctx.name);
            let preview: String =
                String::from_utf8_lossy(&decoded[..decoded.len().min(120)]).replace('\n', "\\n");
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
                    detail: format!("Single-byte XOR candidate (key 0x{key:02x}, score {score})"),
                    offset: Some(0),
                    length: Some(ctx.data.len() as u64),
                },
                is_decode_step: true,
            });
        }

        out
    }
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

fn find_best_single_byte_xor(data: &[u8]) -> Option<(u8, i32, Vec<u8>)> {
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
        let mut score = (printable * 100 / data.len()) as i32 + (spaces.min(20) as i32 * 2);
        if upper.contains("FLAG{") || upper.contains("CTF{") || upper.contains("HTTP") {
            score += 60;
        }
        if score >= 115 && best.as_ref().is_none_or(|b| score > b.1) {
            best = Some((key, score, decoded));
        }
    }
    best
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
}
