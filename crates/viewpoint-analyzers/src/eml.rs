//! Static-only RFC 5322 / MIME EML email analyzer.
//!
//! Extracts headers, checks From/Reply-To/Return-Path domain mismatches, extracts URLs,
//! detects mismatched HTML anchor link text, and extracts MIME attachments as child artifacts
//! so the engine scans them recursively.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use regex::Regex;
use std::sync::LazyLock;
use viewpoint_core::{
    Analyzer, AnalyzerContext, AnalyzerOutput, Confidence, EvidenceStatus, ExtractedArtifact,
    FindingDraft, Indicator, MetadataEntry, Severity, TransformationStep,
};

const MAX_EML_BYTES: usize = 16 * 1024 * 1024;
const MAX_MIME_DEPTH: usize = 8;
const MAX_MIME_PARTS: usize = 64;
const MAX_ATTACHMENT_BYTES: usize = 8 * 1024 * 1024;
const MAX_URLS_PER_EMAIL: usize = 200;
const MAX_MISMATCH_FINDINGS: usize = 32;

static URL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)https?://[^\s<>"'()\[\]{},;]{3,512}"#).expect("valid URL_RE")
});

static ANCHOR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<a\b[^>]*\bhref\s*=\s*["']([^"']{1,1024})["'][^>]*>(.*?)</a>"#)
        .expect("valid ANCHOR_RE")
});

static TAG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?s)<[^>]{0,512}>"#).expect("valid TAG_RE"));

static DOMAIN_LIKE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)^(?:https?://)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?:[:/?#]|$)"#)
        .expect("valid DOMAIN_LIKE_RE")
});

/// Static-only analyzer for RFC 5322 `.eml` email files.
pub struct EmlAnalyzer;

impl Analyzer for EmlAnalyzer {
    fn name(&self) -> &'static str {
        "eml"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        if ctx.identification.primary.id == "eml" {
            return true;
        }
        // Also recognize RFC 5322 email messages saved with generic extensions (e.g. .txt).
        if ctx.identification.primary.category == viewpoint_core::FormatCategory::Text {
            let head = &ctx.data[..ctx.data.len().min(4096)];
            if let Ok(s) = std::str::from_utf8(head) {
                let lc = s.to_ascii_lowercase();
                let hits = [
                    "delivered-to:",
                    "received:",
                    "from:",
                    "to:",
                    "subject:",
                    "mime-version:",
                ]
                .iter()
                .filter(|h| lc.contains(**h))
                .count();
                return hits >= 3;
            }
        }
        false
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        let mut out = AnalyzerOutput::default();
        if ctx.data.is_empty() {
            return out;
        }
        let slice = &ctx.data[..ctx.data.len().min(MAX_EML_BYTES)];
        let text = String::from_utf8_lossy(slice);

        let (headers, body) = split_headers_body(&text);
        if headers.is_empty() {
            return out;
        }

        // 1. Record key headers as metadata.
        for key in [
            "from",
            "to",
            "cc",
            "reply-to",
            "return-path",
            "subject",
            "date",
            "message-id",
            "authentication-results",
            "content-type",
        ] {
            if let Some(val) = get_header(&headers, key) {
                out.metadata.push(MetadataEntry {
                    group: "email".to_string(),
                    key: key.to_string(),
                    value: truncate_str(val, 240),
                    offset: None,
                });
            }
        }

        // 1b. Record custom X-* headers and probe hex/base64 + cross-header repeating-key XOR.
        let mut x_decoded_keys: Vec<(String, Vec<u8>)> = Vec::new();
        let mut x_decoded_blobs: Vec<(String, Vec<u8>)> = Vec::new();
        let mut x_count = 0usize;
        for (hname, hval) in &headers {
            if !hname.starts_with("x-") || x_count >= 32 {
                continue;
            }
            let trimmed = hval.trim();
            if trimmed.is_empty() {
                continue;
            }
            x_count += 1;
            out.metadata.push(MetadataEntry {
                group: "email_x_header".to_string(),
                key: hname.clone(),
                value: truncate_str(trimmed, 240),
                offset: None,
            });
            // Try hex decode (even length, >= 8 hex chars).
            if trimmed.len() >= 8
                && trimmed.len() % 2 == 0
                && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
                && let Some(raw) = decode_hex_bytes(trimmed)
            {
                if is_plausible_key(&raw) {
                    x_decoded_keys.push((hname.clone(), raw.clone()));
                }
                x_decoded_blobs.push((hname.clone(), raw));
            } else if trimmed.len() >= 16
                && trimmed.len() <= 4096
                && trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
                && let Ok(raw) = STANDARD
                    .decode(trimmed.as_bytes())
                    .or_else(|_| STANDARD_NO_PAD.decode(trimmed.as_bytes()))
            {
                if is_plausible_key(&raw) {
                    x_decoded_keys.push((hname.clone(), raw.clone()));
                }
                x_decoded_blobs.push((hname.clone(), raw));
            }
        }
        // Cross-header repeating-key XOR check (bounded: keys <= 16, blobs <= 16).
        let mut xor_found = false;
        'xor_search: for (key_hdr, key_bytes) in x_decoded_keys.iter().take(16) {
            for (blob_hdr, blob_bytes) in x_decoded_blobs.iter().take(16) {
                if key_hdr == blob_hdr || blob_bytes.len() < 12 || key_bytes.is_empty() {
                    continue;
                }
                let dec: Vec<u8> = blob_bytes
                    .iter()
                    .enumerate()
                    .map(|(i, &b)| b ^ key_bytes[i % key_bytes.len()])
                    .collect();
                let printable = dec
                    .iter()
                    .filter(|&&c| (0x20..=0x7E).contains(&c) || matches!(c, b'\n' | b'\r' | b'\t'))
                    .count();
                if printable * 100 >= dec.len() * 95 {
                    let s = String::from_utf8_lossy(&dec).into_owned();
                    let has_flag = !viewpoint_core::strings::find_flags(&s).is_empty();
                    let has_spaces = s.bytes().filter(|&b| b == b' ').count() >= 2;
                    if has_flag || has_spaces {
                        let key_str = String::from_utf8_lossy(key_bytes).into_owned();
                        let child_name = format!("{}.x_header_xor.txt", ctx.name);
                        out.findings.push(FindingDraft {
                            title: format!(
                                "Hidden message XOR-decoded from email header '{blob_hdr}' using '{key_hdr}'"
                            ),
                            category: "email_hidden".to_string(),
                            severity: Severity::High,
                            confidence: Confidence::High,
                            status: EvidenceStatus::Extracted,
                            description: format!(
                                "Decoded '{blob_hdr}' (Base64/hex) with repeating-key XOR from '{key_hdr}' ('{key_str}')."
                            ),
                            evidence: s.chars().take(140).collect(),
                            offset: None,
                            extraction_hint: Some(child_name.clone()),
                        });
                        out.extracted.push(ExtractedArtifact {
                            name: child_name,
                            data: dec,
                            step: TransformationStep {
                                method: "email_x_header_xor".to_string(),
                                detail: format!(
                                    "Repeating-key XOR of header '{blob_hdr}' with key from '{key_hdr}'"
                                ),
                                offset: None,
                                length: Some(blob_bytes.len() as u64),
                            },
                            is_decode_step: true,
                        });
                        xor_found = true;
                        break 'xor_search;
                    }
                }
            }
        }
        let _ = xor_found;

        // 2. Check From vs Reply-To / Return-Path domain mismatch.
        let from_domain = get_header(&headers, "from").and_then(extract_email_domain);
        let reply_domain = get_header(&headers, "reply-to").and_then(extract_email_domain);
        if let (Some(fd), Some(rd)) = (&from_domain, &reply_domain)
            && !same_org_domain(fd, rd)
        {
            out.findings.push(FindingDraft {
                title: "Email Reply-To domain differs from From domain".to_string(),
                category: "phishing".to_string(),
                severity: Severity::Medium,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Heuristic,
                description: format!(
                    "Replies go to domain '{rd}', which differs from the sender domain '{fd}'."
                ),
                evidence: format!("From: {fd} vs Reply-To: {rd}"),
                offset: Some(0),
                extraction_hint: None,
            });
        }

        // 3. Parse MIME parts recursively (bounded depth and count).
        let mut parts_seen = 0usize;
        let mut urls_seen = Vec::new();
        let mut attachments_emitted = 0usize;
        parse_mime_entity(
            &headers,
            body,
            0,
            ctx.name,
            &mut parts_seen,
            &mut urls_seen,
            &mut attachments_emitted,
            &mut out,
        );

        // 4. Deduplicate and record extracted URLs as indicators.
        urls_seen.sort();
        urls_seen.dedup();
        for url in urls_seen.into_iter().take(MAX_URLS_PER_EMAIL) {
            out.indicators.push(Indicator {
                kind: "url".to_string(),
                value: url,
                offset: None,
            });
        }

        out
    }
}

fn split_headers_body(raw: &str) -> (Vec<(String, String)>, &str) {
    let (hdr_str, body) = if let Some(idx) = raw.find("\r\n\r\n") {
        (&raw[..idx], &raw[idx + 4..])
    } else if let Some(idx) = raw.find("\n\n") {
        (&raw[..idx], &raw[idx + 2..])
    } else {
        (raw, "")
    };

    let mut headers: Vec<(String, String)> = Vec::new();
    for line in hdr_str.lines() {
        let line = line.trim_end_matches('\r');
        if (line.starts_with(' ') || line.starts_with('\t')) && !headers.is_empty() {
            if let Some((_, val)) = headers.last_mut()
                && val.len() < 4096
            {
                val.push(' ');
                val.push_str(line.trim());
            }
            continue;
        }
        if let Some(colon) = line.find(':') {
            let name = line[..colon].trim().to_ascii_lowercase();
            let val = line[colon + 1..].trim().to_string();
            if !name.is_empty() && name.len() <= 80 && headers.len() < 128 {
                headers.push((name, val));
            }
        }
    }
    (headers, body)
}

fn get_header<'a>(headers: &'a [(String, String)], key: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn extract_param(header_val: &str, param: &str) -> Option<String> {
    let target = format!("{}=", param.to_ascii_lowercase());
    for part in header_val.split(';') {
        let trimmed = part.trim();
        let lc = trimmed.to_ascii_lowercase();
        if lc.starts_with(&target) {
            let val = trimmed[target.len()..].trim();
            let unquoted = val
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .or_else(|| val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
                .unwrap_or(val);
            if !unquoted.is_empty() {
                return Some(unquoted.to_string());
            }
        }
    }
    None
}

fn same_org_domain(a: &str, b: &str) -> bool {
    let a = a.trim_end_matches('.').to_ascii_lowercase();
    let b = b.trim_end_matches('.').to_ascii_lowercase();
    if a == b {
        return true;
    }
    let a_labels: Vec<&str> = a.split('.').collect();
    let b_labels: Vec<&str> = b.split('.').collect();
    if a_labels.len() >= 2 && b_labels.len() >= 2 {
        return a_labels[a_labels.len() - 2..] == b_labels[b_labels.len() - 2..];
    }
    false
}

fn extract_email_domain(header_val: &str) -> Option<String> {
    let addr = if let (Some(lt), Some(gt)) = (header_val.rfind('<'), header_val.rfind('>')) {
        if gt > lt {
            &header_val[lt + 1..gt]
        } else {
            header_val
        }
    } else {
        header_val
    };
    let at = addr.rfind('@')?;
    let domain = addr[at + 1..]
        .trim()
        .trim_end_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-')
        .to_ascii_lowercase();
    if domain.contains('.') && !domain.is_empty() {
        Some(domain)
    } else {
        None
    }
}

fn extract_url_host(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let cap = DOMAIN_LIKE_RE.captures(trimmed)?;
    let host = cap.get(1)?.as_str().to_ascii_lowercase();
    Some(host.strip_prefix("www.").unwrap_or(&host).to_string())
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let prefix: String = s.chars().take(max_chars).collect();
        format!("{prefix}...")
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_mime_entity(
    headers: &[(String, String)],
    body: &str,
    depth: usize,
    root_name: &str,
    parts_seen: &mut usize,
    urls_seen: &mut Vec<String>,
    attachments_emitted: &mut usize,
    out: &mut AnalyzerOutput,
) {
    if depth > MAX_MIME_DEPTH || *parts_seen >= MAX_MIME_PARTS {
        return;
    }
    *parts_seen += 1;

    let content_type = get_header(headers, "content-type").unwrap_or("text/plain");
    let ct_lower = content_type.to_ascii_lowercase();

    // Multipart container
    if ct_lower.contains("multipart/")
        && let Some(boundary) = extract_param(content_type, "boundary")
    {
        let marker = format!("--{boundary}");
        for chunk in body.split(&marker).skip(1) {
            if chunk.starts_with("--") {
                break;
            }
            let chunk = chunk
                .strip_prefix("\r\n")
                .or_else(|| chunk.strip_prefix('\n'))
                .unwrap_or(chunk);
            if chunk.trim().is_empty() {
                continue;
            }
            let (part_hdrs, part_body) = split_headers_body(chunk);
            parse_mime_entity(
                &part_hdrs,
                part_body,
                depth + 1,
                root_name,
                parts_seen,
                urls_seen,
                attachments_emitted,
                out,
            );
            if *parts_seen >= MAX_MIME_PARTS {
                break;
            }
        }
        return;
    }

    let transfer_enc = get_header(headers, "content-transfer-encoding")
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let disposition = get_header(headers, "content-disposition").unwrap_or("");
    let disp_lower = disposition.to_ascii_lowercase();

    let filename =
        extract_param(disposition, "filename").or_else(|| extract_param(content_type, "name"));
    let is_attachment = disp_lower.contains("attachment") || filename.is_some();

    let decoded_bytes = match transfer_enc.as_str() {
        "base64" => decode_mime_base64(body),
        "quoted-printable" => decode_quoted_printable(body),
        _ => body.as_bytes()[..body.len().min(MAX_ATTACHMENT_BYTES)].to_vec(),
    };

    if is_attachment {
        if !decoded_bytes.is_empty() && *attachments_emitted < 16 {
            let safe_name = sanitize_attachment_name(
                filename.as_deref().unwrap_or("attachment.bin"),
                *attachments_emitted,
            );
            let child_name = format!("{root_name}__{safe_name}");
            out.metadata.push(MetadataEntry {
                group: "email".to_string(),
                key: format!("attachment_{}", *attachments_emitted),
                value: format!("{safe_name} ({} bytes)", decoded_bytes.len()),
                offset: None,
            });
            out.extracted.push(ExtractedArtifact {
                name: child_name,
                data: decoded_bytes,
                step: TransformationStep {
                    method: "eml_attachment".to_string(),
                    detail: format!("EML MIME attachment '{safe_name}'"),
                    offset: None,
                    length: None,
                },
                is_decode_step: false,
            });
            *attachments_emitted += 1;
        }
        return;
    }

    let part_text = String::from_utf8_lossy(&decoded_bytes);

    // Collect URLs
    for m in URL_RE.find_iter(&part_text) {
        if urls_seen.len() >= MAX_URLS_PER_EMAIL {
            break;
        }
        let cleaned = m.as_str().trim_end_matches(['.', ',', ';', ')', ']']);
        if !cleaned.is_empty() {
            urls_seen.push(cleaned.to_string());
        }
    }

    // Check mismatched HTML anchor link text (`<a href="https://evil.test">https://bank.test</a>`).
    if ct_lower.contains("text/html") || part_text.to_ascii_lowercase().contains("<a ") {
        let mut mismatch_count = 0usize;
        for cap in ANCHOR_RE.captures_iter(&part_text) {
            if mismatch_count >= MAX_MISMATCH_FINDINGS {
                break;
            }
            let (Some(href_m), Some(text_m)) = (cap.get(1), cap.get(2)) else {
                continue;
            };
            let href = href_m.as_str().trim();
            if !href.to_ascii_lowercase().starts_with("http://")
                && !href.to_ascii_lowercase().starts_with("https://")
            {
                continue;
            }
            let display_raw = TAG_RE.replace_all(text_m.as_str(), "");
            let display = display_raw.trim();
            if display.is_empty() {
                continue;
            }
            let Some(href_host) = extract_url_host(href) else {
                continue;
            };
            // Only flag when the visible link text itself looks like a URL or domain name.
            if let Some(display_host) = extract_url_host(display)
                && display_host != href_host
                && !display_host.ends_with(&format!(".{href_host}"))
                && !href_host.ends_with(&format!(".{display_host}"))
            {
                out.findings.push(FindingDraft {
                    title: "Phishing: mismatched link text".to_string(),
                    category: "phishing".to_string(),
                    severity: Severity::High,
                    confidence: Confidence::Confirmed,
                    status: EvidenceStatus::Confirmed,
                    description: format!(
                        "Link displays '{display}' (host '{display_host}') but points to '{href}' (host '{href_host}')."
                    ),
                    evidence: format!("{display} -> {href}"),
                    offset: Some(href_m.start() as u64),
                    extraction_hint: None,
                });
                mismatch_count += 1;
            }
        }
    }
}

fn decode_mime_base64(body: &str) -> Vec<u8> {
    let cleaned: String = body
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .take(MAX_ATTACHMENT_BYTES.saturating_mul(2))
        .collect();
    STANDARD
        .decode(cleaned.as_bytes())
        .or_else(|_| STANDARD_NO_PAD.decode(cleaned.trim_end_matches('=').as_bytes()))
        .map(|mut v| {
            v.truncate(MAX_ATTACHMENT_BYTES);
            v
        })
        .unwrap_or_default()
}

fn decode_quoted_printable(body: &str) -> Vec<u8> {
    let bytes = body.as_bytes();
    let mut out = Vec::with_capacity(bytes.len().min(MAX_ATTACHMENT_BYTES));
    let mut i = 0usize;
    while i < bytes.len() && out.len() < MAX_ATTACHMENT_BYTES {
        if bytes[i] == b'=' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'\n' {
                i += 2;
                continue;
            }
            if bytes[i + 1] == b'\r' && i + 2 < bytes.len() && bytes[i + 2] == b'\n' {
                i += 3;
                continue;
            }
            if i + 2 < bytes.len()
                && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
                && let Ok(v) = u8::from_str_radix(hex, 16)
            {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

fn sanitize_attachment_name(raw: &str, idx: usize) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw).trim();
    let filtered: String = base
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(80)
        .collect();
    if filtered.is_empty() || filtered == "." || filtered == ".." {
        format!("attachment_{idx}.bin")
    } else {
        filtered
    }
}

fn decode_hex_bytes(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    let mut i = 0usize;
    while i + 1 < b.len() {
        let hi = (b[i] as char).to_digit(16)?;
        let lo = (b[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Some(out)
}

fn is_plausible_key(bytes: &[u8]) -> bool {
    (4..=64).contains(&bytes.len()) && bytes.iter().all(|&b| (0x20..=0x7E).contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use viewpoint_core::{ArtifactId, InvestigationMode, Limits, identify::identify};

    fn run_eml(name: &str, content: &str) -> AnalyzerOutput {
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
        EmlAnalyzer.analyze(&ctx)
    }

    #[test]
    fn detects_mismatched_link_reply_to_and_extracts_attachment() {
        let payload_b64 = STANDARD.encode(b"#!/bin/sh\necho attached\n");
        let eml = format!(
            "From: Security <alerts@example.org>\r\n\
             Reply-To: support@attacker.invalid\r\n\
             To: user@example.org\r\n\
             Subject: Action required\r\n\
             MIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"BOUND\"\r\n\
             \r\n\
             --BOUND\r\n\
             Content-Type: text/html; charset=utf-8\r\n\
             \r\n\
             <p>Visit <a href=\"https://evil.invalid/login\">https://example.org/login</a></p>\r\n\
             --BOUND\r\n\
             Content-Type: application/octet-stream; name=\"note.sh\"\r\n\
             Content-Transfer-Encoding: base64\r\n\
             Content-Disposition: attachment; filename=\"note.sh\"\r\n\
             \r\n\
             {payload_b64}\r\n\
             --BOUND--\r\n"
        );
        let out = run_eml("phish.eml", &eml);
        assert!(
            out.findings
                .iter()
                .any(|f| f.title.contains("mismatched link text") && f.severity == Severity::High)
        );
        assert!(
            out.findings
                .iter()
                .any(|f| f.title.contains("Reply-To domain differs"))
        );
        assert_eq!(out.extracted.len(), 1);
        assert!(out.extracted[0].name.ends_with("note.sh"));
        assert_eq!(out.extracted[0].data, b"#!/bin/sh\necho attached\n");
    }

    #[test]
    fn clean_email_has_no_high_or_medium_findings() {
        let eml = "From: Alice <alice@example.org>\r\n\
                   To: Bob <bob@example.org>\r\n\
                   Subject: Meeting notes\r\n\
                   Date: Fri, 25 Dec 2026 09:00:00 +0000\r\n\
                   Content-Type: text/html; charset=utf-8\r\n\
                   \r\n\
                   <p>Notes are at <a href=\"https://docs.example.org/notes\">https://docs.example.org/notes</a>.</p>\r\n";
        let out = run_eml("notes.eml", eml);
        assert!(out.findings.iter().all(|f| f.severity <= Severity::Low));
        assert!(
            out.indicators
                .iter()
                .any(|i| i.kind == "url" && i.value.contains("docs.example.org"))
        );
    }

    #[test]
    fn decodes_x_header_hex_key_xor_payload() {
        let key = b"my-secret-key";
        let plain = b"Meet at dawn flag{hdr_xor_ok}";
        let xored: Vec<u8> = plain
            .iter()
            .enumerate()
            .map(|(i, &b)| b ^ key[i % key.len()])
            .collect();
        let b64 = STANDARD.encode(&xored);
        let hex_key: String = key.iter().map(|b| format!("{b:02x}")).collect();
        let eml = format!(
            "From: a@example.org\r\nTo: b@example.org\r\nSubject: Hi\r\n\
             X-Key: {hex_key}\r\nX-Data: {b64}\r\n\r\nBody.\r\n"
        );
        let out = run_eml("test.txt", &eml);
        assert!(
            out.findings
                .iter()
                .any(|f| f.title.contains("XOR-decoded from email header"))
        );
        assert!(
            out.extracted
                .iter()
                .any(|e| String::from_utf8_lossy(&e.data).contains("flag{hdr_xor_ok}"))
        );
    }

    #[test]
    fn handles_empty_and_malformed_eml() {
        assert!(run_eml("empty.eml", "").findings.is_empty());
        assert!(
            run_eml(
                "bad.eml",
                "From: a@b\r\nContent-Type: multipart/mixed; boundary=\"X\"\r\n\r\n--X\r\n--X--"
            )
            .findings
            .is_empty()
        );
    }
}
