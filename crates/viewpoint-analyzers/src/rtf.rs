//! Static-only Rich Text Format (RTF) forensic analyzer:
//! - Bounded group/control-word parser (`{\rtf...`)
//! - Decodes `\'xx` hex escapes and `\uN?` Unicode escapes (respecting `\ucN`)
//! - Extracts `\object` / `\objdata` hex blobs (ignoring injected noise groups/whitespace)
//! - Detects `DDE` / `DDEAUTO` fields (even when hex-escaped or split across groups)
//! - Flags `\objupdate` / `\objautlink` auto-executing embedded object attributes

use viewpoint_core::{
    Analyzer, AnalyzerContext, AnalyzerOutput, Confidence, EvidenceStatus, ExtractedArtifact,
    FindingDraft, MetadataEntry, Severity, TransformationStep, UnresolvedDraft,
};

const MAX_RTF_DEPTH: usize = 128;
const MAX_RTF_OBJECTS: usize = 32;
const MAX_RTF_OBJDATA_BYTES: usize = 16 * 1024 * 1024;
const MAX_RTF_TEXT_BYTES: usize = 512 * 1024;
const OLE2_MAGIC: &[u8; 8] = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1";

#[derive(Clone, Copy)]
struct GroupState {
    in_objdata: bool,
    in_fldinst: bool,
    in_ignored_dest: bool,
    uc: usize,
}

/// Static-only forensic analyzer for RTF documents.
pub struct RtfAnalyzer;

impl Analyzer for RtfAnalyzer {
    fn name(&self) -> &'static str {
        "rtf"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        ctx.identification.primary.id == "rtf" || ctx.data.starts_with(b"{\\rtf")
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        let mut out = AnalyzerOutput::default();
        let data = ctx.data;
        if data.len() < 6 || !data.starts_with(b"{\\rtf") {
            out.unresolved.push(UnresolvedDraft {
                reason: format!("Invalid or truncated RTF header ({} bytes)", data.len()),
                offset: Some(0),
                limit_hit: false,
            });
            return out;
        }

        let mut stack: Vec<GroupState> = vec![GroupState {
            in_objdata: false,
            in_fldinst: false,
            in_ignored_dest: false,
            uc: 1,
        }];
        let mut depth_limit_hit = false;
        let mut object_count = 0usize;
        let mut objupdate_count = 0usize;
        let mut objautlink_count = 0usize;
        let mut hex_escapes = 0usize;
        let mut unicode_escapes = 0usize;
        let mut objdata_blobs: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut current_obj_hex: Vec<u8> = Vec::new();
        let mut current_obj_offset: u64 = 0;
        let mut current_obj_depth: usize = 0;
        let mut objdata_limit_hit = false;

        let mut fldinst_texts: Vec<(u64, String)> = Vec::new();
        let mut current_fldinst = String::new();
        let mut current_fldinst_offset: u64 = 0;
        let mut current_fldinst_depth: usize = 0;

        let mut decoded_text = String::new();
        let mut skip_chars: usize = 0;
        let mut prev_star = false;

        let mut i = 0usize;
        while i < data.len() {
            let b = data[i];
            match b {
                b'{' => {
                    if stack.len() >= MAX_RTF_DEPTH {
                        depth_limit_hit = true;
                        i += 1;
                        continue;
                    }
                    let top = *stack.last().unwrap_or(&GroupState {
                        in_objdata: false,
                        in_fldinst: false,
                        in_ignored_dest: false,
                        uc: 1,
                    });
                    stack.push(top);
                    prev_star = false;
                    i += 1;
                }
                b'}' => {
                    let closing_depth = stack.len();
                    if !current_obj_hex.is_empty() && closing_depth == current_obj_depth {
                        if objdata_blobs.len() < MAX_RTF_OBJECTS
                            && let Some(bytes) = decode_hex_nibbles(&current_obj_hex)
                            && bytes.len() >= 16
                        {
                            objdata_blobs.push((current_obj_offset, bytes));
                        }
                        current_obj_hex.clear();
                        current_obj_depth = 0;
                    }
                    if !current_fldinst.is_empty() && closing_depth == current_fldinst_depth {
                        let trimmed = current_fldinst.trim().to_string();
                        if !trimmed.is_empty() {
                            fldinst_texts.push((current_fldinst_offset, trimmed));
                        }
                        current_fldinst.clear();
                        current_fldinst_depth = 0;
                    }
                    if stack.len() > 1 {
                        stack.pop();
                    }
                    prev_star = false;
                    i += 1;
                }
                b'\\' => {
                    if i + 1 >= data.len() {
                        break;
                    }
                    let next = data[i + 1];
                    match next {
                        b'*' => {
                            prev_star = true;
                            i += 2;
                        }
                        b'\'' => {
                            // Hex escape \'xx
                            if i + 3 < data.len()
                                && let (Some(hi), Some(lo)) =
                                    (hex_val(data[i + 2]), hex_val(data[i + 3]))
                            {
                                hex_escapes += 1;
                                let byte = (hi << 4) | lo;
                                let ch = byte as char;
                                if skip_chars > 0 {
                                    skip_chars -= 1;
                                } else if let Some(top) = stack.last() {
                                    if top.in_fldinst && current_fldinst.len() < 4096 {
                                        current_fldinst.push(ch);
                                    } else if !top.in_objdata
                                        && !top.in_ignored_dest
                                        && decoded_text.len() < MAX_RTF_TEXT_BYTES
                                    {
                                        decoded_text.push(ch);
                                    }
                                }
                                i += 4;
                            } else {
                                i += 2;
                            }
                            prev_star = false;
                        }
                        b'\\' | b'{' | b'}' => {
                            let ch = next as char;
                            if let Some(top) = stack.last() {
                                if top.in_fldinst && current_fldinst.len() < 4096 {
                                    current_fldinst.push(ch);
                                } else if !top.in_objdata
                                    && !top.in_ignored_dest
                                    && decoded_text.len() < MAX_RTF_TEXT_BYTES
                                {
                                    decoded_text.push(ch);
                                }
                            }
                            i += 2;
                            prev_star = false;
                        }
                        b'~' => {
                            if let Some(top) = stack.last()
                                && top.in_fldinst
                                && current_fldinst.len() < 4096
                            {
                                current_fldinst.push(' ');
                            }
                            i += 2;
                            prev_star = false;
                        }
                        b'\r' | b'\n' => {
                            i += 2;
                            prev_star = false;
                        }
                        _ if next.is_ascii_alphabetic() => {
                            let word_start = i + 1;
                            let mut j = word_start;
                            while j < data.len() && data[j].is_ascii_alphabetic() {
                                j += 1;
                            }
                            let word = &data[word_start..j];
                            let mut neg = false;
                            let mut has_param = false;
                            let mut param: i64 = 0;
                            if j < data.len() && data[j] == b'-' {
                                neg = true;
                                j += 1;
                            }
                            while j < data.len() && data[j].is_ascii_digit() {
                                has_param = true;
                                param = param
                                    .saturating_mul(10)
                                    .saturating_add((data[j] - b'0') as i64);
                                j += 1;
                            }
                            if neg {
                                param = -param;
                            }
                            if j < data.len() && data[j] == b' ' {
                                j += 1;
                            }

                            match word {
                                b"object" => {
                                    object_count += 1;
                                }
                                b"objupdate" => {
                                    objupdate_count += 1;
                                }
                                b"objautlink" => {
                                    objautlink_count += 1;
                                }
                                b"objdata" => {
                                    if let Some(top) = stack.last_mut() {
                                        top.in_objdata = true;
                                        top.in_ignored_dest = false;
                                    }
                                    if current_obj_depth == 0 {
                                        current_obj_depth = stack.len();
                                        current_obj_offset = i as u64;
                                    }
                                }
                                b"fldinst" => {
                                    if let Some(top) = stack.last_mut() {
                                        top.in_fldinst = true;
                                        top.in_ignored_dest = false;
                                    }
                                    if current_fldinst_depth == 0 {
                                        current_fldinst_depth = stack.len();
                                        current_fldinst_offset = i as u64;
                                    }
                                }
                                b"fonttbl"
                                | b"colortbl"
                                | b"stylesheet"
                                | b"expandedcolortbl"
                                | b"themedata"
                                | b"colorschememapping" => {
                                    if let Some(top) = stack.last_mut() {
                                        top.in_ignored_dest = true;
                                    }
                                }
                                b"uc" if has_param => {
                                    if let Some(top) = stack.last_mut() {
                                        top.uc = (param.clamp(0, 16)) as usize;
                                    }
                                }
                                b"u" if has_param => {
                                    unicode_escapes += 1;
                                    let code_u16 = (param as i32 as i16) as u16;
                                    if let Some(ch) = char::from_u32(code_u16 as u32)
                                        && let Some(top) = stack.last()
                                    {
                                        if top.in_fldinst && current_fldinst.len() < 4096 {
                                            current_fldinst.push(ch);
                                        } else if !top.in_objdata
                                            && !top.in_ignored_dest
                                            && decoded_text.len() < MAX_RTF_TEXT_BYTES
                                        {
                                            decoded_text.push(ch);
                                        }
                                    }
                                    if let Some(top) = stack.last() {
                                        skip_chars = top.uc;
                                    }
                                }
                                b"par" | b"line" => {
                                    if let Some(top) = stack.last()
                                        && !top.in_objdata
                                        && !top.in_ignored_dest
                                        && decoded_text.len() < MAX_RTF_TEXT_BYTES
                                    {
                                        decoded_text.push('\n');
                                    }
                                }
                                _ => {
                                    // Unknown \* destination: mark ignored unless inside objdata/fldinst
                                    if prev_star
                                        && let Some(top) = stack.last_mut()
                                        && !top.in_objdata
                                        && !top.in_fldinst
                                    {
                                        top.in_ignored_dest = true;
                                    }
                                }
                            }
                            prev_star = false;
                            i = j;
                        }
                        _ => {
                            i += 2;
                            prev_star = false;
                        }
                    }
                }
                b'\r' | b'\n' => {
                    i += 1;
                }
                _ => {
                    if let Some(top) = stack.last() {
                        if top.in_objdata {
                            if b.is_ascii_hexdigit() {
                                // Cap raw hex buffer at 2 * MAX_RTF_OBJDATA_BYTES.
                                if current_obj_hex.len() < MAX_RTF_OBJDATA_BYTES * 2 {
                                    current_obj_hex.push(b);
                                } else {
                                    objdata_limit_hit = true;
                                }
                            }
                        } else if skip_chars > 0 {
                            skip_chars -= 1;
                        } else if top.in_fldinst {
                            if current_fldinst.len() < 4096 {
                                current_fldinst.push(b as char);
                            }
                        } else if !top.in_ignored_dest && decoded_text.len() < MAX_RTF_TEXT_BYTES {
                            decoded_text.push(b as char);
                        }
                    }
                    prev_star = false;
                    i += 1;
                }
            }
        }

        // Flush any unclosed \objdata or \fldinst at EOF.
        if !current_obj_hex.is_empty()
            && objdata_blobs.len() < MAX_RTF_OBJECTS
            && let Some(bytes) = decode_hex_nibbles(&current_obj_hex)
            && bytes.len() >= 16
        {
            objdata_blobs.push((current_obj_offset, bytes));
        }
        if !current_fldinst.is_empty() {
            let trimmed = current_fldinst.trim().to_string();
            if !trimmed.is_empty() {
                fldinst_texts.push((current_fldinst_offset, trimmed));
            }
        }

        out.metadata.push(MetadataEntry {
            group: "rtf".to_string(),
            key: "objects".to_string(),
            value: object_count.to_string(),
            offset: None,
        });
        out.metadata.push(MetadataEntry {
            group: "rtf".to_string(),
            key: "objdata_extracted".to_string(),
            value: objdata_blobs.len().to_string(),
            offset: None,
        });
        if hex_escapes > 0 {
            out.metadata.push(MetadataEntry {
                group: "rtf".to_string(),
                key: "hex_escapes".to_string(),
                value: hex_escapes.to_string(),
                offset: None,
            });
        }
        if unicode_escapes > 0 {
            out.metadata.push(MetadataEntry {
                group: "rtf".to_string(),
                key: "unicode_escapes".to_string(),
                value: unicode_escapes.to_string(),
                offset: None,
            });
        }
        let text_preview = decoded_text.trim();
        if !text_preview.is_empty() {
            let snippet: String = text_preview.chars().take(240).collect();
            out.metadata.push(MetadataEntry {
                group: "rtf".to_string(),
                key: "decoded_text_preview".to_string(),
                value: snippet,
                offset: None,
            });
        }

        // Emit extracted \objdata payloads as child artifacts.
        for (idx, (off, blob)) in objdata_blobs.into_iter().enumerate() {
            let is_ole = blob.starts_with(OLE2_MAGIC);
            let ext = if is_ole { "ole" } else { "bin" };
            let name = format!("rtf_objdata_{}.{ext}", idx + 1);
            let len = blob.len() as u64;
            out.findings.push(FindingDraft {
                title: format!(
                    "RTF embedded \\objdata payload #{} ({} bytes{})",
                    idx + 1,
                    len,
                    if is_ole { ", OLE2" } else { "" }
                ),
                category: "document_rtf".to_string(),
                severity: Severity::Medium,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: format!(
                    "Extracted decoded RTF \\objdata blob #{}{}.",
                    idx + 1,
                    if is_ole {
                        " (contains OLE2 compound document magic)"
                    } else {
                        ""
                    }
                ),
                evidence: format!("{name} ({len} bytes) @ 0x{off:x}"),
                offset: Some(off),
                extraction_hint: Some(name.clone()),
            });
            out.extracted.push(ExtractedArtifact {
                name,
                data: blob,
                step: TransformationStep {
                    method: "rtf_objdata_extract".to_string(),
                    detail: format!("Decoded RTF \\objdata payload #{}", idx + 1),
                    offset: Some(off),
                    length: Some(len),
                },
                is_decode_step: false,
            });
        }

        // Check for DDE / DDEAUTO in field instructions.
        for (off, fld) in &fldinst_texts {
            let upper = fld.to_ascii_uppercase();
            let has_ddeauto = upper.contains("DDEAUTO");
            let has_dde = !has_ddeauto && upper.split_whitespace().any(|tok| tok == "DDE");
            if has_ddeauto || has_dde {
                let kind = if has_ddeauto { "DDEAUTO" } else { "DDE" };
                let preview: String = fld.chars().take(200).collect();
                out.findings.push(FindingDraft {
                    title: format!("RTF {kind} field detected (command execution vector)"),
                    category: "document_rtf".to_string(),
                    severity: if has_ddeauto {
                        Severity::High
                    } else {
                        Severity::Medium
                    },
                    confidence: Confidence::Confirmed,
                    status: EvidenceStatus::Confirmed,
                    description: format!(
                        "Decoded RTF \\fldinst contains {kind} field instruction: {preview}"
                    ),
                    evidence: preview,
                    offset: Some(*off),
                    extraction_hint: None,
                });
            }
        }

        if objupdate_count > 0 || objautlink_count > 0 {
            out.findings.push(FindingDraft {
                title: "RTF auto-updating embedded object flags detected".to_string(),
                category: "document_rtf".to_string(),
                severity: Severity::High,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: format!(
                    "Found \\objupdate ({objupdate_count}) and/or \\objautlink ({objautlink_count}), which trigger automatic object loading when opened."
                ),
                evidence: format!("objupdate={objupdate_count} objautlink={objautlink_count}"),
                offset: None,
                extraction_hint: None,
            });
        }

        if depth_limit_hit || objdata_limit_hit {
            out.unresolved.push(UnresolvedDraft {
                reason: format!(
                    "RTF parser hit safety bound (depth_limit_hit={depth_limit_hit}, objdata_limit_hit={objdata_limit_hit})"
                ),
                offset: None,
                limit_hit: true,
            });
        }

        out
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_hex_nibbles(hex: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.chunks_exact(2) {
        let hi = hex_val(pair[0])?;
        let lo = hex_val(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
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
    fn clean_rtf_has_no_findings() {
        let rtf = br"{\rtf1\ansi\deff0{\fonttbl{\f0 Arial;}}Hello, clean world!}";
        let id = ArtifactId("r1".to_string());
        let ident = identify(rtf, "clean.rtf");
        assert_eq!(ident.primary.id, "rtf");
        let limits = Limits::for_mode(InvestigationMode::Deep);
        let out = RtfAnalyzer.analyze(&ctx("clean.rtf", rtf, &id, &ident, &limits));
        assert!(out.findings.is_empty());
        assert!(out.extracted.is_empty());
        assert!(out.unresolved.is_empty());
        assert!(out
            .metadata
            .iter()
            .any(|m| m.key == "decoded_text_preview" && m.value.contains("Hello, clean world!")));
    }

    #[test]
    fn rtf_decodes_hex_and_unicode_escapes_and_detects_ddeauto() {
        // Spell DDEAUTO using hex escapes + unicode escape
        let rtf =
            br"{\rtf1\ansi{\field{\*\fldinst \'44\'44\u69?AUTO cmd.exe /c calc.exe}{\fldrslt ok}}}";
        let id = ArtifactId("r2".to_string());
        let ident = identify(rtf, "evil.rtf");
        let limits = Limits::for_mode(InvestigationMode::Deep);
        let out = RtfAnalyzer.analyze(&ctx("evil.rtf", rtf, &id, &ident, &limits));
        assert!(
            out.findings
                .iter()
                .any(|f| f.severity == Severity::High && f.title.contains("DDEAUTO"))
        );
    }

    #[test]
    fn rtf_extracts_objdata_ole2_payload_and_flags_objupdate() {
        let mut payload = OLE2_MAGIC.to_vec();
        payload.extend_from_slice(b"VIEWPOINT_TEST_OLE_PAYLOAD");
        let hex: String = payload.iter().map(|b| format!("{b:02x}")).collect();
        let rtf = format!("{{\\rtf1\\ansi{{\\object\\objemb\\objupdate{{\\*\\objdata {hex}}}}}}}");
        let id = ArtifactId("r3".to_string());
        let ident = identify(rtf.as_bytes(), "dropper.rtf");
        let limits = Limits::for_mode(InvestigationMode::Deep);
        let out = RtfAnalyzer.analyze(&ctx("dropper.rtf", rtf.as_bytes(), &id, &ident, &limits));
        assert_eq!(out.extracted.len(), 1);
        assert!(out.extracted[0].name.ends_with(".ole"));
        assert_eq!(out.extracted[0].data, payload);
        assert!(
            out.findings
                .iter()
                .any(|f| f.title.contains("auto-updating"))
        );
    }

    #[test]
    fn empty_truncated_and_deeply_nested_rtf_are_safe() {
        let id = ArtifactId("r4".to_string());
        let limits = Limits::for_mode(InvestigationMode::Deep);
        let mut deep = b"{\\rtf1".to_vec();
        deep.extend(std::iter::repeat_n(b'{', 500));
        for data in [&[][..], b"{\\rtf", b"{\\rtf1\\'", deep.as_slice()] {
            let ident = identify(data, "bad.rtf");
            let _ = RtfAnalyzer.analyze(&ctx("bad.rtf", data, &id, &ident, &limits));
        }
    }
}
