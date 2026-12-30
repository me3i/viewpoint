//! Crypto certificate and SSH key analyzer:
//! - X.509 certificates (PEM, raw DER, embedded in PE Authenticode, embedded in PDF `/Contents`)
//! - OpenSSH public keys and `openssh-key-v1` private key headers with SHA-256 fingerprints

use std::collections::HashSet;

use base64::Engine as _;
use sha2::{Digest, Sha256};
use x509_parser::certificate::X509Certificate;
use x509_parser::parse_x509_certificate;
use x509_parser::public_key::PublicKey;

use viewpoint_core::{
    Analyzer, AnalyzerContext, AnalyzerOutput, Confidence, EvidenceStatus, FindingDraft,
    MetadataEntry, Severity,
};

const MAX_CERTS: usize = 16;
const MAX_SSH_KEYS: usize = 16;
const MAX_PEM_BLOCK_BYTES: usize = 64 * 1024;
const MAX_SCAN_TEXT_BYTES: usize = 256 * 1024;

/// Static-only analyzer for X.509 certificates (PEM/DER/PE/PDF) and OpenSSH keys.
pub struct CertAndKeyAnalyzer;

impl Analyzer for CertAndKeyAnalyzer {
    fn name(&self) -> &'static str {
        "certs"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        !ctx.data.is_empty()
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        let mut out = AnalyzerOutput::default();
        let data = ctx.data;
        let mut seen_fps: HashSet<String> = HashSet::new();
        let mut cert_count = 0usize;

        // 1. Raw DER X.509 certificate
        if data.len() >= 32
            && data.len() <= 64 * 1024
            && data[0] == 0x30
            && matches!(data[1], 0x81..=0x83)
            && let Ok((_, cert)) = parse_x509_certificate(data)
        {
            emit_x509(
                &cert,
                data,
                "der",
                Some(0),
                &mut seen_fps,
                &mut cert_count,
                &mut out,
            );
        }

        // 2. PEM X.509 certificates & OpenSSH keys (scan text window)
        let text_slice = &data[..data.len().min(MAX_SCAN_TEXT_BYTES)];
        if let Ok(text) = std::str::from_utf8(text_slice) {
            scan_pem_certs(text, &mut seen_fps, &mut cert_count, &mut out);
            scan_ssh_keys(text, &mut out);
        } else {
            // Even in binary files, search for PEM CERTIFICATE blocks cheaply if marker exists.
            if data.len() <= 8 * 1024 * 1024
                && data
                    .windows(b"-----BEGIN CERTIFICATE-----".len())
                    .any(|w| w == b"-----BEGIN CERTIFICATE-----")
            {
                let lossy = String::from_utf8_lossy(&data[..data.len().min(2 * 1024 * 1024)]);
                scan_pem_certs(&lossy, &mut seen_fps, &mut cert_count, &mut out);
            }
        }

        // 3. PE Authenticode embedded certificates (IMAGE_DIRECTORY_ENTRY_SECURITY)
        if ctx.identification.primary.id == "pe" || (data.starts_with(b"MZ") && data.len() >= 64) {
            scan_pe_authenticode_certs(data, &mut seen_fps, &mut cert_count, &mut out);
        }

        // 4. PDF signature /Contents <hex> PKCS#7 embedded certificates
        if ctx.identification.primary.id == "pdf" || data.starts_with(b"%PDF-") {
            scan_pdf_signature_certs(data, &mut seen_fps, &mut cert_count, &mut out);
        }

        out
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn scan_pem_certs(
    text: &str,
    seen_fps: &mut HashSet<String>,
    cert_count: &mut usize,
    out: &mut AnalyzerOutput,
) {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut search_from = 0usize;
    while *cert_count < MAX_CERTS {
        let Some(rel_start) = text[search_from..].find(BEGIN) else {
            break;
        };
        let start = search_from + rel_start;
        let body_start = start + BEGIN.len();
        let Some(rel_end) = text[body_start..].find(END) else {
            break;
        };
        let body_end = body_start + rel_end;
        search_from = body_end + END.len();

        let body = &text[body_start..body_end];
        if body.len() > MAX_PEM_BLOCK_BYTES {
            continue;
        }
        let cleaned: Vec<u8> = body.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        let Ok(der) = base64::engine::general_purpose::STANDARD.decode(&cleaned) else {
            continue;
        };
        if let Ok((_, cert)) = parse_x509_certificate(&der) {
            emit_x509(
                &cert,
                &der,
                "pem",
                Some(start as u64),
                seen_fps,
                cert_count,
                out,
            );
        }
    }
}

fn scan_pe_authenticode_certs(
    data: &[u8],
    seen_fps: &mut HashSet<String>,
    cert_count: &mut usize,
    out: &mut AnalyzerOutput,
) {
    if data.len() < 64 || !data.starts_with(b"MZ") {
        return;
    }
    let pe_off = u32::from_le_bytes([data[60], data[61], data[62], data[63]]) as usize;
    let Some(pe) = data.get(pe_off..) else {
        return;
    };
    if pe.len() < 24 || !pe.starts_with(b"PE\x00\x00") {
        return;
    }
    let opt_size = u16::from_le_bytes([pe[20], pe[21]]) as usize;
    let Some(opt) = pe.get(24..24 + opt_size) else {
        return;
    };
    if opt.len() < 2 {
        return;
    }
    let magic = u16::from_le_bytes([opt[0], opt[1]]);
    // DataDirectory[4] is IMAGE_DIRECTORY_ENTRY_SECURITY (file offset, size).
    let dd_off = match magic {
        0x010B => 96 + 4 * 8,  // PE32
        0x020B => 112 + 4 * 8, // PE32+
        _ => return,
    };
    let Some(sec_dir) = opt.get(dd_off..dd_off + 8) else {
        return;
    };
    let sec_off = u32::from_le_bytes([sec_dir[0], sec_dir[1], sec_dir[2], sec_dir[3]]) as usize;
    let sec_len = u32::from_le_bytes([sec_dir[4], sec_dir[5], sec_dir[6], sec_dir[7]]) as usize;
    if sec_off == 0 || !(8..=2 * 1024 * 1024).contains(&sec_len) {
        return;
    }
    let Some(win_cert) = data.get(sec_off..sec_off.saturating_add(sec_len).min(data.len())) else {
        return;
    };
    let cert_type = u16::from_le_bytes([win_cert[6], win_cert[7]]);
    if cert_type != 0x0002 {
        // Not WIN_CERT_TYPE_PKCS_SIGNED_DATA
        return;
    }
    let pkcs7 = &win_cert[8..];
    carve_der_x509_from_blob(
        pkcs7,
        "pe_authenticode",
        sec_off as u64 + 8,
        seen_fps,
        cert_count,
        out,
    );
}

fn scan_pdf_signature_certs(
    data: &[u8],
    seen_fps: &mut HashSet<String>,
    cert_count: &mut usize,
    out: &mut AnalyzerOutput,
) {
    let needle = b"/Contents";
    let mut pos = 0usize;
    let limit = data.len().min(4 * 1024 * 1024);
    while *cert_count < MAX_CERTS && pos < limit {
        let Some(rel) = data[pos..limit]
            .windows(needle.len())
            .position(|w| w == needle)
        else {
            break;
        };
        let mut cur = pos + rel + needle.len();
        pos = cur;
        while cur < limit && data[cur].is_ascii_whitespace() {
            cur += 1;
        }
        if cur >= limit || data[cur] != b'<' {
            continue;
        }
        let hex_start = cur + 1;
        let Some(rel_end) = data[hex_start..limit].iter().position(|&b| b == b'>') else {
            break;
        };
        let hex_end = hex_start + rel_end;
        let hex_bytes = &data[hex_start..hex_end];
        if hex_bytes.len() < 128 || hex_bytes.len() > 256 * 1024 {
            continue;
        }
        let Some(der) = decode_hex_whitespace(hex_bytes) else {
            continue;
        };
        carve_der_x509_from_blob(
            &der,
            "pdf_signature",
            hex_start as u64,
            seen_fps,
            cert_count,
            out,
        );
    }
}

fn decode_hex_whitespace(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut hi: Option<u8> = None;
    for &b in bytes {
        if b.is_ascii_whitespace() {
            continue;
        }
        let v = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return None,
        };
        if let Some(h) = hi.take() {
            out.push((h << 4) | v);
        } else {
            hi = Some(v);
        }
    }
    Some(out)
}

/// Scan a PKCS#7/CMS SignedData blob for embedded DER X.509 certificates.
fn carve_der_x509_from_blob(
    blob: &[u8],
    source: &str,
    base_offset: u64,
    seen_fps: &mut HashSet<String>,
    cert_count: &mut usize,
    out: &mut AnalyzerOutput,
) {
    let mut i = 0usize;
    while i + 4 < blob.len() && *cert_count < MAX_CERTS {
        // X.509 certs begin with ASN.1 SEQUENCE (0x30) long-form length (0x82 XX YY or 0x81 XX).
        if blob[i] == 0x30 && matches!(blob[i + 1], 0x81 | 0x82) {
            let (hdr_len, body_len) = if blob[i + 1] == 0x81 {
                (3usize, blob[i + 2] as usize)
            } else {
                (
                    4usize,
                    u16::from_be_bytes([blob[i + 2], blob[i + 3]]) as usize,
                )
            };
            let total = hdr_len.saturating_add(body_len);
            if (128..=16_384).contains(&total)
                && i.checked_add(total).is_some_and(|end| end <= blob.len())
            {
                let candidate = &blob[i..i + total];
                if let Ok((rem, cert)) = parse_x509_certificate(candidate)
                    && rem.is_empty()
                {
                    emit_x509(
                        &cert,
                        candidate,
                        source,
                        Some(base_offset + i as u64),
                        seen_fps,
                        cert_count,
                        out,
                    );
                    i += total;
                    continue;
                }
            }
        }
        i += 1;
    }
}

fn emit_x509(
    cert: &X509Certificate<'_>,
    der: &[u8],
    source: &str,
    offset: Option<u64>,
    seen_fps: &mut HashSet<String>,
    cert_count: &mut usize,
    out: &mut AnalyzerOutput,
) {
    let fp = sha256_hex(der);
    if !seen_fps.insert(fp.clone()) {
        return;
    }
    *cert_count += 1;
    let idx = *cert_count;

    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    let serial = cert.raw_serial_as_string();
    let not_before = cert.validity().not_before.to_rfc2822().unwrap_or_default();
    let not_after = cert.validity().not_after.to_rfc2822().unwrap_or_default();
    let sig_alg = format_sig_alg(&cert.signature_algorithm.algorithm.to_id_string());
    let (key_alg, key_bits) = describe_public_key(cert.public_key().parsed().ok());
    let self_signed = subject == issuer;
    let now_ts = chrono::Utc::now().timestamp();
    let nb_ts = cert.validity().not_before.timestamp();
    let na_ts = cert.validity().not_after.timestamp();
    let expired = na_ts < now_ts;
    let not_yet_valid = nb_ts > now_ts;
    let weak_sig = is_weak_sig_oid(&cert.signature_algorithm.algorithm.to_id_string());
    let weak_rsa = key_alg == "RSA" && key_bits.is_some_and(|b| b < 2048);

    let prefix = if idx == 1 {
        "x509".to_string()
    } else {
        format!("x509_{idx}")
    };
    out.metadata.push(MetadataEntry {
        group: "crypto".to_string(),
        key: format!("{prefix}_source"),
        value: source.to_string(),
        offset,
    });
    out.metadata.push(MetadataEntry {
        group: "crypto".to_string(),
        key: format!("{prefix}_subject"),
        value: subject.clone(),
        offset,
    });
    out.metadata.push(MetadataEntry {
        group: "crypto".to_string(),
        key: format!("{prefix}_issuer"),
        value: issuer.clone(),
        offset,
    });
    out.metadata.push(MetadataEntry {
        group: "crypto".to_string(),
        key: format!("{prefix}_serial"),
        value: serial,
        offset,
    });
    out.metadata.push(MetadataEntry {
        group: "crypto".to_string(),
        key: format!("{prefix}_not_before"),
        value: not_before.clone(),
        offset,
    });
    out.metadata.push(MetadataEntry {
        group: "crypto".to_string(),
        key: format!("{prefix}_not_after"),
        value: not_after.clone(),
        offset,
    });
    out.metadata.push(MetadataEntry {
        group: "crypto".to_string(),
        key: format!("{prefix}_signature_algorithm"),
        value: sig_alg.clone(),
        offset,
    });
    out.metadata.push(MetadataEntry {
        group: "crypto".to_string(),
        key: format!("{prefix}_key"),
        value: match key_bits {
            Some(bits) => format!("{key_alg} {bits}-bit"),
            None => key_alg.to_string(),
        },
        offset,
    });
    out.metadata.push(MetadataEntry {
        group: "crypto".to_string(),
        key: format!("{prefix}_sha256"),
        value: fp.clone(),
        offset,
    });

    if weak_sig {
        out.findings.push(FindingDraft {
            title: format!("X.509 certificate uses weak signature algorithm ({sig_alg})"),
            category: "crypto".to_string(),
            severity: Severity::High,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Confirmed,
            description: format!(
                "Certificate ({source}) for '{subject}' is signed with {sig_alg}, which is cryptographically weak (MD2/MD5/SHA-1)."
            ),
            evidence: format!("sig_alg={sig_alg} subject={subject} sha256={fp}"),
            offset,
            extraction_hint: None,
        });
    }
    if weak_rsa {
        let bits = key_bits.unwrap_or(0);
        out.findings.push(FindingDraft {
            title: format!("X.509 certificate has weak RSA key ({bits}-bit < 2048)"),
            category: "crypto".to_string(),
            severity: Severity::Medium,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Confirmed,
            description: format!(
                "Certificate ({source}) for '{subject}' uses a {bits}-bit RSA public key, below the 2048-bit minimum."
            ),
            evidence: format!("RSA-{bits} subject={subject} sha256={fp}"),
            offset,
            extraction_hint: None,
        });
    }
    if expired {
        out.findings.push(FindingDraft {
            title: "X.509 certificate is expired".to_string(),
            category: "crypto".to_string(),
            severity: Severity::Medium,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Confirmed,
            description: format!("Certificate ({source}) for '{subject}' expired on {not_after}."),
            evidence: format!("not_after={not_after} subject={subject}"),
            offset,
            extraction_hint: None,
        });
    }
    if not_yet_valid {
        out.findings.push(FindingDraft {
            title: "X.509 certificate is not yet valid".to_string(),
            category: "crypto".to_string(),
            severity: Severity::Medium,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Confirmed,
            description: format!(
                "Certificate ({source}) for '{subject}' is not valid until {not_before}."
            ),
            evidence: format!("not_before={not_before} subject={subject}"),
            offset,
            extraction_hint: None,
        });
    }
    if self_signed {
        out.findings.push(FindingDraft {
            title: "X.509 certificate is self-signed".to_string(),
            category: "crypto".to_string(),
            severity: Severity::Low,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Confirmed,
            description: format!(
                "Certificate ({source}) has identical subject and issuer: '{subject}'."
            ),
            evidence: format!("subject=issuer='{subject}' sha256={fp}"),
            offset,
            extraction_hint: None,
        });
    }
}

fn format_sig_alg(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.2" => "md2WithRSAEncryption".to_string(),
        "1.2.840.113549.1.1.4" => "md5WithRSAEncryption".to_string(),
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption".to_string(),
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption".to_string(),
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption".to_string(),
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption".to_string(),
        "1.2.840.10045.4.1" => "ecdsa-with-SHA1".to_string(),
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256".to_string(),
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384".to_string(),
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512".to_string(),
        "1.3.101.112" => "Ed25519".to_string(),
        "1.3.101.113" => "Ed448".to_string(),
        _ => oid.to_string(),
    }
}

fn is_weak_sig_oid(oid: &str) -> bool {
    matches!(
        oid,
        "1.2.840.113549.1.1.2" // md2WithRSAEncryption
            | "1.2.840.113549.1.1.4" // md5WithRSAEncryption
            | "1.2.840.113549.1.1.5" // sha1WithRSAEncryption
            | "1.2.840.10045.4.1" // ecdsa-with-SHA1
            | "1.2.840.10040.4.3" // dsa-with-sha1
    )
}

fn describe_public_key(pk: Option<PublicKey<'_>>) -> (&'static str, Option<usize>) {
    match pk {
        Some(PublicKey::RSA(rsa)) => {
            // Strip leading 0x00 sign byte when counting modulus bits.
            let m = rsa.modulus;
            let trimmed = m.iter().position(|&b| b != 0).map_or(&[][..], |i| &m[i..]);
            ("RSA", Some(trimmed.len() * 8))
        }
        Some(PublicKey::EC(ec)) => {
            let bits = match ec.data().len() {
                65 => Some(256),
                97 => Some(384),
                133 => Some(521),
                32 => Some(255),
                _ => None,
            };
            ("EC", bits)
        }
        Some(PublicKey::DSA(_)) => ("DSA", None),
        Some(PublicKey::GostR3410(_)) => ("GOST R 34.10", None),
        Some(PublicKey::GostR3410_2012(_)) => ("GOST R 34.10-2012", None),
        Some(PublicKey::Unknown(_)) | None => ("Unknown", None),
    }
}

// ============================================================================
// OpenSSH Public & Private Keys
// ============================================================================

const SSH_PREFIXES: &[&str] = &[
    "ssh-ed25519 ",
    "ssh-rsa ",
    "ssh-dss ",
    "ecdsa-sha2-nistp256 ",
    "ecdsa-sha2-nistp384 ",
    "ecdsa-sha2-nistp521 ",
    "sk-ssh-ed25519@openssh.com ",
    "sk-ecdsa-sha2-nistp256@openssh.com ",
];

fn scan_ssh_keys(text: &str, out: &mut AnalyzerOutput) {
    let mut found = 0usize;

    // Public key lines
    for line in text.lines() {
        if found >= MAX_SSH_KEYS {
            break;
        }
        let trimmed = line.trim();
        let Some(prefix) = SSH_PREFIXES.iter().find(|p| trimmed.starts_with(**p)) else {
            continue;
        };
        let mut parts = trimmed.split_whitespace();
        let Some(ktype) = parts.next() else { continue };
        let Some(b64_blob) = parts.next() else {
            continue;
        };
        let comment = parts.collect::<Vec<_>>().join(" ");
        let Ok(blob) = base64::engine::general_purpose::STANDARD.decode(b64_blob) else {
            continue;
        };
        if blob.len() < 16 {
            continue;
        }
        let fp = format!(
            "SHA256:{}",
            base64::engine::general_purpose::STANDARD_NO_PAD.encode(Sha256::digest(&blob))
        );
        let key_bits = parse_ssh_rsa_bits(ktype, &blob);
        found += 1;
        let _ = prefix;
        out.metadata.push(MetadataEntry {
            group: "crypto".to_string(),
            key: format!("ssh_pubkey_{found}_type"),
            value: match key_bits {
                Some(b) => format!("{ktype} ({b}-bit)"),
                None => ktype.to_string(),
            },
            offset: text.find(trimmed).map(|o| o as u64),
        });
        out.metadata.push(MetadataEntry {
            group: "crypto".to_string(),
            key: format!("ssh_pubkey_{found}_fingerprint"),
            value: fp.clone(),
            offset: text.find(trimmed).map(|o| o as u64),
        });
        out.findings.push(FindingDraft {
            title: format!("OpenSSH public key detected ({ktype})"),
            category: "crypto".to_string(),
            severity: if ktype == "ssh-rsa" && key_bits.is_some_and(|b| b < 2048) {
                Severity::Medium
            } else {
                Severity::Info
            },
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Confirmed,
            description: format!(
                "Key type: {ktype}{}, Fingerprint: {fp}{}",
                key_bits.map_or(String::new(), |b| format!(" ({b}-bit)")),
                if comment.is_empty() {
                    String::new()
                } else {
                    format!(", Comment: {comment}")
                }
            ),
            evidence: format!("{ktype} {fp}"),
            offset: text.find(trimmed).map(|o| o as u64),
            extraction_hint: None,
        });
    }

    // OpenSSH private key header (`openssh-key-v1\0`)
    const BEGIN_PRIV: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
    const END_PRIV: &str = "-----END OPENSSH PRIVATE KEY-----";
    if let Some(start) = text.find(BEGIN_PRIV) {
        let body_start = start + BEGIN_PRIV.len();
        if let Some(rel_end) = text[body_start..].find(END_PRIV) {
            let cleaned: Vec<u8> = text[body_start..body_start + rel_end]
                .bytes()
                .filter(|b| !b.is_ascii_whitespace())
                .collect();
            if cleaned.len() <= MAX_PEM_BLOCK_BYTES
                && let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(&cleaned)
                && let Some((cipher, kdf, ktype, fp)) = parse_openssh_priv_header(&raw)
            {
                out.metadata.push(MetadataEntry {
                    group: "crypto".to_string(),
                    key: "ssh_privkey_type".to_string(),
                    value: ktype.clone(),
                    offset: Some(start as u64),
                });
                out.metadata.push(MetadataEntry {
                    group: "crypto".to_string(),
                    key: "ssh_privkey_cipher".to_string(),
                    value: format!("{cipher} (kdf={kdf})"),
                    offset: Some(start as u64),
                });
                out.metadata.push(MetadataEntry {
                    group: "crypto".to_string(),
                    key: "ssh_privkey_fingerprint".to_string(),
                    value: fp.clone(),
                    offset: Some(start as u64),
                });
                out.findings.push(FindingDraft {
                    title: format!("OpenSSH private key ({ktype}, cipher={cipher})"),
                    category: "crypto".to_string(),
                    severity: Severity::High,
                    confidence: Confidence::Confirmed,
                    status: EvidenceStatus::Confirmed,
                    description: format!(
                        "OpenSSH private key (type={ktype}, cipher={cipher}, kdf={kdf}, fingerprint={fp})."
                    ),
                    evidence: format!("{ktype} {fp} cipher={cipher}"),
                    offset: Some(start as u64),
                    extraction_hint: None,
                });
            }
        }
    }
}

fn read_ssh_string(data: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    let len_bytes = data.get(*pos..*pos + 4)?;
    let len = u32::from_be_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]) as usize;
    *pos += 4;
    let slice = data.get(*pos..pos.checked_add(len)?)?;
    *pos += len;
    Some(slice.to_vec())
}

fn parse_ssh_rsa_bits(ktype: &str, blob: &[u8]) -> Option<usize> {
    if ktype != "ssh-rsa" {
        return None;
    }
    let mut pos = 0usize;
    let _alg = read_ssh_string(blob, &mut pos)?;
    let _e = read_ssh_string(blob, &mut pos)?;
    let n = read_ssh_string(blob, &mut pos)?;
    let trimmed = n.iter().position(|&b| b != 0).map_or(&[][..], |i| &n[i..]);
    Some(trimmed.len() * 8)
}

fn parse_openssh_priv_header(raw: &[u8]) -> Option<(String, String, String, String)> {
    const MAGIC: &[u8] = b"openssh-key-v1\0";
    if !raw.starts_with(MAGIC) {
        return None;
    }
    let mut pos = MAGIC.len();
    let cipher = String::from_utf8(read_ssh_string(raw, &mut pos)?).ok()?;
    let kdf = String::from_utf8(read_ssh_string(raw, &mut pos)?).ok()?;
    let _kdf_opts = read_ssh_string(raw, &mut pos)?;
    let nkeys_bytes = raw.get(pos..pos + 4)?;
    let nkeys = u32::from_be_bytes([
        nkeys_bytes[0],
        nkeys_bytes[1],
        nkeys_bytes[2],
        nkeys_bytes[3],
    ]);
    pos += 4;
    if nkeys == 0 {
        return None;
    }
    let pub_blob = read_ssh_string(raw, &mut pos)?;
    let mut ppos = 0usize;
    let ktype = String::from_utf8(read_ssh_string(&pub_blob, &mut ppos)?).ok()?;
    let fp = format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(Sha256::digest(&pub_blob))
    );
    Some((cipher, kdf, ktype, fp))
}

#[cfg(test)]
mod tests {
    use super::*;
    use viewpoint_core::{ArtifactId, InvestigationMode, Limits, identify::identify};

    fn ctx<'a>(
        name: &'a str,
        data: &'a [u8],
        id: &'a ArtifactId,
        ident: &'a viewpoint_core::Identification,
        limits: &'a Limits,
    ) -> AnalyzerContext<'a> {
        AnalyzerContext {
            id,
            name,
            data,
            identification: ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Deep,
            limits,
        }
    }

    #[test]
    fn parses_ssh_ed25519_pubkey_fingerprint() {
        let line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test@example.com";
        let id = ArtifactId("s1".to_string());
        let ident = identify(line.as_bytes(), "id_ed25519.pub");
        let limits = Limits::for_mode(InvestigationMode::Deep);
        let out = CertAndKeyAnalyzer.analyze(&ctx(
            "id_ed25519.pub",
            line.as_bytes(),
            &id,
            &ident,
            &limits,
        ));
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "ssh_pubkey_1_type" && m.value == "ssh-ed25519")
        );
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "ssh_pubkey_1_fingerprint" && m.value.starts_with("SHA256:"))
        );
    }

    #[test]
    fn empty_and_malformed_certs_are_safe() {
        let id = ArtifactId("c1".to_string());
        let limits = Limits::for_mode(InvestigationMode::Deep);
        for data in [
            &[][..],
            b"-----BEGIN CERTIFICATE-----\nINVALID\n-----END CERTIFICATE-----",
            b"\x30\x82\x01\x00\x00\x00",
            b"ssh-rsa NOT_BASE64",
            b"-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----",
        ] {
            let ident = identify(data, "bad.pem");
            let _ = CertAndKeyAnalyzer.analyze(&ctx("bad.pem", data, &id, &ident, &limits));
        }
    }
}
