use std::collections::HashMap;

use memchr::memmem;
use viewpoint_core::{
    Analyzer, AnalyzerContext, AnalyzerOutput, Confidence, EvidenceStatus, ExtractedArtifact,
    FindingDraft, MetadataEntry, Severity, TransformationStep, UnresolvedDraft,
};

use crate::decode::{DecompressResult, MAX_DECOMPRESS_BOMB_RATIO, bounded_zlib_checked};

const MAX_PDF_STREAMS: usize = 32;
const MAX_PDF_INFLATE: usize = 4 * 1024 * 1024;
const MAX_REF_DEPTH: usize = 4;

/// PDF structural, active-content (JS/OpenAction/AA/Launch/URI/EmbeddedFile), and stream analyzer.
pub struct PdfAnalyzer;

impl Analyzer for PdfAnalyzer {
    fn name(&self) -> &'static str {
        "pdf"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        ctx.identification.primary.id == "pdf" || ctx.data.starts_with(b"%PDF-")
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        let mut out = AnalyzerOutput::default();
        let data = ctx.data;

        if memmem::rfind(data, b"%%EOF").is_none() {
            out.unresolved.push(UnresolvedDraft {
                reason: "PDF is truncated or missing %%EOF trailer".to_string(),
                offset: Some(data.len() as u64),
                limit_hit: false,
            });
        }

        if let Some(nl) = data.iter().position(|&b| b == b'\n' || b == b'\r') {
            let ver = String::from_utf8_lossy(&data[..nl.min(16)]).into_owned();
            out.metadata.push(MetadataEntry {
                group: "pdf".to_string(),
                key: "header".to_string(),
                value: ver,
                offset: Some(0),
            });
        }

        // Best-effort metadata: page count, /Info dictionary (all standard & custom keys),
        // XMP packet, incremental revision count, and /Encrypt presence.
        let page_count = memmem::find_iter(data, b"/Page")
            .filter(|&p| {
                let next = data.get(p + 5).copied().unwrap_or(b' ');
                next != b's' && !next.is_ascii_alphanumeric()
            })
            .count();
        if page_count > 0 {
            out.metadata.push(MetadataEntry {
                group: "pdf".to_string(),
                key: "pages_approx".to_string(),
                value: page_count.to_string(),
                offset: None,
            });
        }
        let eof_count = memmem::find_iter(data, b"%%EOF").count();
        if eof_count > 1 {
            out.metadata.push(MetadataEntry {
                group: "pdf".to_string(),
                key: "revisions".to_string(),
                value: eof_count.to_string(),
                offset: None,
            });
        }
        let is_encrypted = find_pdf_name(data, b"/Encrypt").is_some();
        out.metadata.push(MetadataEntry {
            group: "pdf".to_string(),
            key: "encrypted".to_string(),
            value: is_encrypted.to_string(),
            offset: None,
        });
        if is_encrypted {
            out.unresolved.push(UnresolvedDraft {
                reason: "PDF is encrypted (/Encrypt dictionary); encrypted streams and metadata were not inspected without the password".to_string(),
                offset: None,
                limit_hit: false,
            });
        }

        // 1. Locate all `stream..endstream` binary ranges and inflate `/FlateDecode` streams.
        let mut stream_ranges: Vec<(usize, usize)> = Vec::new();
        let mut objstm_texts: Vec<Vec<u8>> = Vec::new();
        let mut streams = 0usize;
        let mut search_from = 0usize;

        while streams < MAX_PDF_STREAMS && search_from < data.len() {
            let Some(rel) = memmem::find(&data[search_from..], b"stream") else {
                break;
            };
            let pos = search_from + rel;
            // Ignore `endstream` or `stream` inside a name/word token.
            if pos > 0 && data[pos - 1].is_ascii_alphanumeric() {
                search_from = pos + 6;
                continue;
            }
            let mut start = pos + 6;
            if data.get(start) == Some(&b'\r') {
                start += 1;
            }
            if data.get(start) == Some(&b'\n') {
                start += 1;
            }
            let Some(end_rel) = memmem::find(&data[start..], b"endstream") else {
                break;
            };
            let end = start + end_rel;
            let raw = data[start..end]
                .strip_suffix(b"\r\n")
                .or_else(|| data[start..end].strip_suffix(b"\n"))
                .unwrap_or(&data[start..end]);

            stream_ranges.push((start, end));

            let lookback_start = pos.saturating_sub(2048);
            let lookback = &data[lookback_start..pos];
            let dict_rel = memmem::rfind(lookback, b"endobj")
                .map(|r| r + 6)
                .or_else(|| memmem::rfind(lookback, b" obj").map(|r| r + 4))
                .unwrap_or(0);
            let header_window = &lookback[dict_rel..];
            let has_flate = find_pdf_name(header_window, b"/FlateDecode").is_some()
                || find_pdf_name(header_window, b"/Fl").is_some();
            let is_objstm = find_pdf_name(header_window, b"/ObjStm").is_some();

            if has_flate && raw.len() >= 6 {
                match bounded_zlib_checked(raw, MAX_PDF_INFLATE) {
                    DecompressResult::Ok(inflated) if !inflated.is_empty() => {
                        if is_objstm {
                            objstm_texts.push(inflated.clone());
                        }
                        out.extracted.push(ExtractedArtifact {
                            name: format!("{}.stream_{streams}", ctx.name),
                            data: inflated,
                            step: TransformationStep {
                                method: "pdf_flate_stream".to_string(),
                                detail: format!("Inflated PDF stream #{streams} at offset {pos}"),
                                offset: Some(start as u64),
                                length: Some(raw.len() as u64),
                            },
                            is_decode_step: true,
                        });
                    }
                    DecompressResult::BombRatio {
                        expanded,
                        compressed,
                        ratio,
                    } => {
                        out.findings.push(FindingDraft {
                            title: "Potential PDF FlateDecode decompression bomb".to_string(),
                            category: "archive_security".to_string(),
                            severity: Severity::High,
                            confidence: Confidence::Confirmed,
                            status: EvidenceStatus::Confirmed,
                            description: format!(
                                "PDF stream #{streams} stopped after expanding {compressed} bytes to {expanded} bytes (ratio {ratio}x >= {MAX_DECOMPRESS_BOMB_RATIO}x)."
                            ),
                            evidence: format!(
                                "compressed={compressed}, expanded={expanded}, ratio={ratio}x"
                            ),
                            offset: Some(start as u64),
                            extraction_hint: None,
                        });
                        out.unresolved.push(UnresolvedDraft {
                            reason: format!(
                                "PDF FlateDecode stream #{streams} stopped at bomb ratio limit ({ratio}x)."
                            ),
                            offset: Some(start as u64),
                            limit_hit: true,
                        });
                    }
                    DecompressResult::LimitHit => {
                        out.unresolved.push(UnresolvedDraft {
                            reason: format!(
                                "PDF FlateDecode stream #{streams} exceeded {} MiB decompression limit.",
                                MAX_PDF_INFLATE / (1024 * 1024)
                            ),
                            offset: Some(start as u64),
                            limit_hit: true,
                        });
                    }
                    DecompressResult::Ok(_) | DecompressResult::Invalid => {}
                }
            }

            streams += 1;
            search_from = end + 9;
        }

        // 2. Collect top-level indirect objects (outside binary stream ranges) and ObjStm objects.
        let objects = parse_indirect_objects(data, &stream_ranges);
        let obj_count = objects.len();
        out.metadata.push(MetadataEntry {
            group: "pdf".to_string(),
            key: "objects".to_string(),
            value: obj_count.to_string(),
            offset: None,
        });

        // 2b. Extract full /Info dictionary metadata (standard & custom keys) and uncompressed XMP.
        extract_pdf_info_dict(data, &objects, &mut out);
        extract_pdf_xmp(data, &mut out);

        // 3. Scan top-level non-stream bytes for whole-token PDF names.
        scan_pdf_structure(data, &stream_ranges, &objects, &objstm_texts, &mut out);

        // 4. Also scan decompressed `/ObjStm` object streams for hidden actions/keywords.
        for objstm in &objstm_texts {
            scan_pdf_structure(objstm, &[], &objects, &[], &mut out);
        }

        out
    }
}

fn scan_pdf_structure(
    data: &[u8],
    stream_ranges: &[(usize, usize)],
    objects: &HashMap<u32, &[u8]>,
    objstm_texts: &[Vec<u8>],
    out: &mut AnalyzerOutput,
) {
    // Direct dangerous/informational PDF name keywords (whole-token only, outside binary streams).
    let keywords: &[(&[u8], &str, Severity)] = &[
        (
            b"/JavaScript",
            "PDF contains /JavaScript action",
            Severity::High,
        ),
        (b"/JS", "PDF contains /JS script reference", Severity::High),
        (b"/Launch", "PDF contains /Launch action", Severity::High),
        (
            b"/EmbeddedFile",
            "PDF contains /EmbeddedFile",
            Severity::Medium,
        ),
        (b"/URI", "PDF contains /URI external link", Severity::Low),
        (
            b"/Encrypt",
            "PDF is encrypted (/Encrypt dictionary)",
            Severity::Medium,
        ),
    ];

    for &(kw, title, sev) in keywords {
        let positions = find_pdf_names_outside(data, kw, stream_ranges);
        if let Some(&first_pos) = positions.first() {
            let count = positions.len();
            out.findings.push(FindingDraft {
                title: title.to_string(),
                category: "document_security".to_string(),
                severity: sev,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: format!(
                    "Found {count} whole-token occurrence(s) of {} outside binary streams.",
                    String::from_utf8_lossy(kw)
                ),
                evidence: String::from_utf8_lossy(kw).into_owned(),
                offset: Some(first_pos as u64),
                extraction_hint: None,
            });
        }
    }

    // Inspect `/OpenAction` and `/AA` targets before deciding severity.
    for (kw, label) in [(b"/OpenAction".as_slice(), "/OpenAction"), (b"/AA", "/AA")] {
        for pos in find_pdf_names_outside(data, kw, stream_ranges) {
            let after = &data[(pos + kw.len())..data.len().min(pos + kw.len() + 256)];
            let (sev, desc, status) = classify_action_target(after, objects, objstm_texts, 0);
            out.findings.push(FindingDraft {
                title: format!("PDF {label} {desc}"),
                category: "document_security".to_string(),
                severity: sev,
                confidence: Confidence::High,
                status,
                description: format!("{label} at offset 0x{pos:x} resolves to: {desc}."),
                evidence: label.to_string(),
                offset: Some(pos as u64),
                extraction_hint: None,
            });
        }
    }
}

fn classify_action_target(
    after: &[u8],
    objects: &HashMap<u32, &[u8]>,
    objstm_texts: &[Vec<u8>],
    depth: usize,
) -> (Severity, String, EvidenceStatus) {
    let trimmed = trim_pdf_ws(after);
    if depth >= MAX_REF_DEPTH {
        return (
            Severity::Info,
            "unresolved action (max reference depth)".to_string(),
            EvidenceStatus::Unresolved,
        );
    }

    // Indirect object reference: `N G R`
    if let Some(obj_num) = parse_indirect_ref(trimmed) {
        if let Some(&body) = objects.get(&obj_num) {
            return classify_action_body(body, objects, depth + 1);
        }
        // Check decompressed object streams by parsing the `/ObjStm` header table
        // (`obj_num rel_offset ...`) and only inspecting object `obj_num`'s own slice.
        for stm in objstm_texts {
            if let Some(obj_slice) = find_obj_in_objstm(stm, obj_num) {
                let (sev, desc, status) = classify_action_body(obj_slice, objects, depth + 1);
                return (
                    sev,
                    format!("indirect object {obj_num} in compressed object stream ({desc})"),
                    status,
                );
            }
        }
        return (
            Severity::Info,
            format!("indirect object {obj_num} (unresolved)"),
            EvidenceStatus::Unresolved,
        );
    }

    classify_action_body(trimmed, objects, depth)
}

fn classify_action_body(
    body: &[u8],
    objects: &HashMap<u32, &[u8]>,
    depth: usize,
) -> (Severity, String, EvidenceStatus) {
    if depth >= MAX_REF_DEPTH {
        return (
            Severity::Info,
            "unresolved action (max reference depth)".to_string(),
            EvidenceStatus::Unresolved,
        );
    }
    let trimmed = trim_pdf_ws(body);
    // An array `[pageRef /Fit ...]` or `[pageRef /XYZ ...]` is a benign view destination.
    if trimmed.starts_with(b"[") {
        let end = trimmed
            .iter()
            .position(|&b| b == b']')
            .unwrap_or(trimmed.len());
        let arr = &trimmed[..end];
        if contains_dangerous_action(arr) {
            return (
                Severity::High,
                "active action inside array".to_string(),
                EvidenceStatus::Confirmed,
            );
        }
        return (
            Severity::Info,
            "view destination".to_string(),
            EvidenceStatus::Confirmed,
        );
    }

    // Inspect inline dictionary (or referenced object body).
    if find_pdf_name(trimmed, b"/JavaScript").is_some()
        || find_pdf_name(trimmed, b"/JS").is_some()
        || find_pdf_name(trimmed, b"/Launch").is_some()
        || find_pdf_name(trimmed, b"/SubmitForm").is_some()
        || find_pdf_name(trimmed, b"/ImportData").is_some()
    {
        return (
            Severity::High,
            "dangerous action (JavaScript/Launch/SubmitForm)".to_string(),
            EvidenceStatus::Confirmed,
        );
    }
    if find_pdf_name(trimmed, b"/URI").is_some() || find_pdf_name(trimmed, b"/GoToR").is_some() {
        return (
            Severity::Medium,
            "external action (URI/GoToR)".to_string(),
            EvidenceStatus::Confirmed,
        );
    }
    if find_pdf_name(trimmed, b"/GoTo").is_some()
        || find_pdf_name(trimmed, b"/Fit").is_some()
        || find_pdf_name(trimmed, b"/FitH").is_some()
        || find_pdf_name(trimmed, b"/FitV").is_some()
        || find_pdf_name(trimmed, b"/XYZ").is_some()
    {
        return (
            Severity::Info,
            "view destination".to_string(),
            EvidenceStatus::Confirmed,
        );
    }

    // Nested `/O 5 0 R`, `/E 6 0 R`, etc. inside `/AA << /O 5 0 R /E 6 0 R >>`.
    // Inspect all trigger keys and return the highest severity match.
    let mut best_nested: Option<(Severity, String, EvidenceStatus)> = None;
    for pos in trimmed.find_all_nested_refs() {
        if let Some(obj_num) = parse_indirect_ref(&trimmed[pos..])
            && let Some(&target) = objects.get(&obj_num)
        {
            let res = classify_action_body(target, objects, depth + 1);
            if best_nested.as_ref().is_none_or(|b| res.0 > b.0) {
                best_nested = Some(res);
            }
        }
    }
    if let Some(res) = best_nested {
        return res;
    }

    (
        Severity::Info,
        "action dictionary".to_string(),
        EvidenceStatus::Confirmed,
    )
}

trait NestedRefFind {
    fn find_all_nested_refs(&self) -> Vec<usize>;
}

impl NestedRefFind for [u8] {
    fn find_all_nested_refs(&self) -> Vec<usize> {
        let mut out = Vec::new();
        for key in [
            b"/O".as_slice(),
            b"/E",
            b"/C",
            b"/PV",
            b"/PC",
            b"/WC",
            b"/WS",
        ] {
            if let Some(pos) = find_pdf_name(self, key) {
                out.push(pos + key.len());
            }
        }
        out
    }
}

/// Parse an `/ObjStm` header table (`obj_num rel_offset ...`) and return the slice for `target`.
fn find_obj_in_objstm(stm: &[u8], target: u32) -> Option<&[u8]> {
    let mut p = 0usize;
    let mut pairs: Vec<(u32, usize)> = Vec::new();
    let max_pairs = 512usize;

    while pairs.len() < max_pairs {
        while p < stm.len() && stm[p].is_ascii_whitespace() {
            p += 1;
        }
        let num_start = p;
        while p < stm.len() && stm[p].is_ascii_digit() {
            p += 1;
        }
        if p == num_start {
            break;
        }
        let obj_num = std::str::from_utf8(&stm[num_start..p])
            .ok()?
            .parse::<u32>()
            .ok()?;

        while p < stm.len() && stm[p].is_ascii_whitespace() {
            p += 1;
        }
        let off_start = p;
        while p < stm.len() && stm[p].is_ascii_digit() {
            p += 1;
        }
        if p == off_start {
            // Reached object body; unwind to before this number.
            p = num_start;
            break;
        }
        let rel_off = std::str::from_utf8(&stm[off_start..p])
            .ok()?
            .parse::<usize>()
            .ok()?;
        pairs.push((obj_num, rel_off));
    }

    if pairs.is_empty() {
        return None;
    }
    while p < stm.len() && stm[p].is_ascii_whitespace() {
        p += 1;
    }
    let first = p;
    let idx = pairs.iter().position(|&(num, _)| num == target)?;
    let start = first.checked_add(pairs[idx].1)?;
    if start >= stm.len() {
        return None;
    }
    let end = pairs
        .get(idx + 1)
        .and_then(|&(_, next_off)| first.checked_add(next_off))
        .unwrap_or(stm.len())
        .min(stm.len());
    if end > start {
        Some(&stm[start..end])
    } else {
        None
    }
}

fn contains_dangerous_action(bytes: &[u8]) -> bool {
    find_pdf_name(bytes, b"/JavaScript").is_some()
        || find_pdf_name(bytes, b"/JS").is_some()
        || find_pdf_name(bytes, b"/Launch").is_some()
        || find_pdf_name(bytes, b"/SubmitForm").is_some()
        || find_pdf_name(bytes, b"/ImportData").is_some()
}

fn parse_indirect_objects<'a>(
    data: &'a [u8],
    stream_ranges: &[(usize, usize)],
) -> HashMap<u32, &'a [u8]> {
    let mut map = HashMap::new();
    for pos in memmem::find_iter(data, b" obj") {
        if in_ranges(pos, stream_ranges) {
            continue;
        }
        // Read object number immediately before ` 0 obj` (or ` G obj`).
        let before = &data[pos.saturating_sub(24)..pos];
        let mut parts = before.split(|&b| b.is_ascii_whitespace()).rev();
        let Some(_gen) = parts.find(|p| !p.is_empty()) else {
            continue;
        };
        let Some(num_bytes) = parts.find(|p| !p.is_empty()) else {
            continue;
        };
        let Ok(num_str) = std::str::from_utf8(num_bytes) else {
            continue;
        };
        let Ok(obj_num) = num_str.parse::<u32>() else {
            continue;
        };
        let body_start = pos + 4;
        let search_end = data.len().min(body_start + 1024);
        let body_end = memmem::find(&data[body_start..search_end], b"endobj")
            .map_or(search_end, |rel| body_start + rel);
        map.insert(obj_num, &data[body_start..body_end]);
    }
    map
}

fn parse_indirect_ref(bytes: &[u8]) -> Option<u32> {
    let trimmed = trim_pdf_ws(bytes);
    let mut parts = trimmed.split(|&b| b.is_ascii_whitespace());
    let num_s = std::str::from_utf8(parts.find(|p| !p.is_empty())?).ok()?;
    let gen_s = std::str::from_utf8(parts.find(|p| !p.is_empty())?).ok()?;
    let r_s = std::str::from_utf8(parts.find(|p| !p.is_empty())?).ok()?;
    if r_s.starts_with('R') && gen_s.bytes().all(|b| b.is_ascii_digit()) {
        num_s.parse::<u32>().ok()
    } else {
        None
    }
}

fn extract_pdf_info_dict(data: &[u8], objects: &HashMap<u32, &[u8]>, out: &mut AnalyzerOutput) {
    let mut dict_slice: Option<(&[u8], u64)> = None;
    if let Some(info_pos) = find_pdf_name(data, b"/Info") {
        let after =
            trim_pdf_ws(&data[(info_pos + 5).min(data.len())..data.len().min(info_pos + 256)]);
        if after.starts_with(b"<<") {
            if let Some(end) = memmem::find(after, b">>") {
                dict_slice = Some((&after[2..end], info_pos as u64));
            }
        } else if let Some(obj_num) = parse_indirect_ref(after)
            && let Some(&body) = objects.get(&obj_num)
            && let Some(start) = memmem::find(body, b"<<")
            && let Some(end) = memmem::rfind(&body[start + 2..], b">>")
        {
            dict_slice = Some((&body[start + 2..start + 2 + end], info_pos as u64));
        }
    }

    let std_keys: &[(&[u8], &str)] = &[
        (b"/Title", "title"),
        (b"/Author", "author"),
        (b"/Subject", "subject"),
        (b"/Keywords", "keywords"),
        (b"/Creator", "creator"),
        (b"/Producer", "producer"),
        (b"/CreationDate", "creation_date"),
        (b"/ModDate", "mod_date"),
        (b"/Trapped", "trapped"),
    ];

    if let Some((dict, base_off)) = dict_slice {
        let mut p = 0usize;
        let mut emitted = 0usize;
        while p < dict.len() && emitted < 64 {
            while p < dict.len() && (dict[p].is_ascii_whitespace() || dict[p] == 0) {
                p += 1;
            }
            if p >= dict.len() || dict[p] != b'/' {
                p += 1;
                continue;
            }
            let key_start = p;
            p += 1;
            while p < dict.len() && !is_pdf_name_end(dict[p]) {
                p += 1;
            }
            let raw_key = &dict[key_start..p];
            let key_name = std_keys
                .iter()
                .find(|(k, _)| *k == raw_key)
                .map(|(_, label)| (*label).to_string())
                .unwrap_or_else(|| String::from_utf8_lossy(&raw_key[1..]).into_owned());
            let rest = trim_pdf_ws(&dict[p..]);
            let consumed_ws = dict.len() - p - rest.len();
            p += consumed_ws;

            if let Some((val, used)) = parse_pdf_string_value(rest) {
                let formatted = if matches!(key_name.as_str(), "creation_date" | "mod_date") {
                    format_pdf_date(&val).unwrap_or(val)
                } else {
                    val
                };
                if !formatted.is_empty() {
                    let group = if std_keys.iter().any(|(k, _)| *k == raw_key) {
                        "pdf_info"
                    } else {
                        "pdf_info_custom"
                    };
                    out.metadata.push(MetadataEntry {
                        group: group.to_string(),
                        key: key_name.clone(),
                        value: formatted.clone(),
                        offset: Some(base_off),
                    });
                    if key_name == "author" {
                        out.metadata.push(MetadataEntry {
                            group: "pdf".to_string(),
                            key: "author".to_string(),
                            value: formatted,
                            offset: Some(base_off),
                        });
                    }
                    emitted += 1;
                }
                p += used;
            } else if let Some(name_rest) = rest.strip_prefix(b"/") {
                let mut np = 0usize;
                while np < name_rest.len() && !is_pdf_name_end(name_rest[np]) {
                    np += 1;
                }
                let val = String::from_utf8_lossy(&name_rest[..np]).into_owned();
                if !val.is_empty() {
                    out.metadata.push(MetadataEntry {
                        group: "pdf_info".to_string(),
                        key: key_name,
                        value: val,
                        offset: Some(base_off),
                    });
                    emitted += 1;
                }
                p += 1 + np;
            }
        }
    } else {
        // Fallback: check top-level /Author if no /Info dict resolved cleanly.
        if let Some(ap) = find_pdf_name(data, b"/Author") {
            let rest = trim_pdf_ws(&data[(ap + 7).min(data.len())..data.len().min(ap + 263)]);
            if let Some((author, _)) = parse_pdf_string_value(rest)
                && !author.is_empty()
            {
                out.metadata.push(MetadataEntry {
                    group: "pdf".to_string(),
                    key: "author".to_string(),
                    value: author,
                    offset: Some(ap as u64),
                });
            }
        }
    }
}

fn parse_pdf_string_value(s: &[u8]) -> Option<(String, usize)> {
    if let Some(inner) = s.strip_prefix(b"(") {
        let mut out = Vec::new();
        let mut depth = 1usize;
        let mut i = 0usize;
        while i < inner.len() && out.len() < 1024 {
            let b = inner[i];
            if b == b'\\' && i + 1 < inner.len() {
                let next = inner[i + 1];
                match next {
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'(' | b')' | b'\\' => out.push(next),
                    _ => out.push(next),
                }
                i += 2;
                continue;
            }
            if b == b'(' {
                depth += 1;
                out.push(b);
            } else if b == b')' {
                depth -= 1;
                if depth == 0 {
                    let decoded = decode_pdf_text_bytes(&out);
                    return Some((decoded, i + 2));
                }
                out.push(b);
            } else {
                out.push(b);
            }
            i += 1;
        }
        None
    } else if let Some(inner) = s.strip_prefix(b"<")
        && !s.starts_with(b"<<")
    {
        let end = inner.iter().position(|&b| b == b'>')?;
        let hex: String = inner[..end]
            .iter()
            .filter(|b| !b.is_ascii_whitespace())
            .map(|&b| b as char)
            .collect();
        let mut raw = Vec::with_capacity(hex.len() / 2);
        let bytes = hex.as_bytes();
        let mut i = 0usize;
        while i + 1 < bytes.len() {
            let pair = std::str::from_utf8(&bytes[i..i + 2]).ok()?;
            raw.push(u8::from_str_radix(pair, 16).ok()?);
            i += 2;
        }
        Some((decode_pdf_text_bytes(&raw), end + 2))
    } else {
        None
    }
}

fn decode_pdf_text_bytes(raw: &[u8]) -> String {
    if raw.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = raw[2..]
            .chunks_exact(2)
            .map(|p| u16::from_be_bytes([p[0], p[1]]))
            .collect();
        String::from_utf16_lossy(&units)
            .trim_matches('\0')
            .trim()
            .to_string()
    } else if raw.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = raw[2..]
            .chunks_exact(2)
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .collect();
        String::from_utf16_lossy(&units)
            .trim_matches('\0')
            .trim()
            .to_string()
    } else {
        String::from_utf8_lossy(raw)
            .trim_matches('\0')
            .trim()
            .to_string()
    }
}

fn format_pdf_date(raw: &str) -> Option<String> {
    let s = raw.strip_prefix("D:").unwrap_or(raw);
    let bytes = s.as_bytes();
    let date_bytes = bytes.get(..8)?;
    if !date_bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let y = std::str::from_utf8(&date_bytes[0..4]).ok()?;
    let mo = std::str::from_utf8(&date_bytes[4..6]).ok()?;
    let d = std::str::from_utf8(&date_bytes[6..8]).ok()?;
    if let Some(time_bytes) = bytes.get(8..14)
        && time_bytes.iter().all(u8::is_ascii_digit)
    {
        let h = std::str::from_utf8(&time_bytes[0..2]).ok()?;
        let mi = std::str::from_utf8(&time_bytes[2..4]).ok()?;
        let sec = std::str::from_utf8(&time_bytes[4..6]).ok()?;
        let tz = bytes
            .get(14..)
            .map(|rest| {
                String::from_utf8_lossy(rest)
                    .replace('\'', ":")
                    .trim_end_matches(':')
                    .to_string()
            })
            .unwrap_or_default();
        if tz.is_empty() {
            Some(format!("{y}-{mo}-{d} {h}:{mi}:{sec}"))
        } else {
            Some(format!("{y}-{mo}-{d} {h}:{mi}:{sec}{tz}"))
        }
    } else {
        Some(format!("{y}-{mo}-{d}"))
    }
}

fn extract_pdf_xmp(data: &[u8], out: &mut AnalyzerOutput) {
    if let Some(start) = memmem::find(data, b"<x:xmpmeta") {
        let limit = data.len().min(start + 64 * 1024);
        if let Some(end_rel) = memmem::find(&data[start..limit], b"</x:xmpmeta>") {
            let xmp = &data[start..start + end_rel + 12];
            crate::image_meta::parse_xmp_metadata(xmp, start as u64, out);
        }
    }
}

fn trim_pdf_ws(mut b: &[u8]) -> &[u8] {
    while let Some(&first) = b.first() {
        if first.is_ascii_whitespace() || first == 0 {
            b = &b[1..];
        } else {
            break;
        }
    }
    b
}

/// PDF name delimiter check per ISO 32000-1 §7.3.5.
fn is_pdf_name_end(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            0 | b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
        )
}

/// Find the first whole-token occurrence of a PDF name `name` (e.g. `b"/AA"`).
fn find_pdf_name(data: &[u8], name: &[u8]) -> Option<usize> {
    for pos in memmem::find_iter(data, name) {
        let after_ok = data
            .get(pos + name.len())
            .is_none_or(|&b| is_pdf_name_end(b));
        if after_ok {
            return Some(pos);
        }
    }
    None
}

/// Find all whole-token occurrences of a PDF name outside `stream_ranges`.
fn find_pdf_names_outside(
    data: &[u8],
    name: &[u8],
    stream_ranges: &[(usize, usize)],
) -> Vec<usize> {
    memmem::find_iter(data, name)
        .filter(|&pos| {
            !in_ranges(pos, stream_ranges)
                && data
                    .get(pos + name.len())
                    .is_none_or(|&b| is_pdf_name_end(b))
        })
        .collect()
}

fn in_ranges(pos: usize, ranges: &[(usize, usize)]) -> bool {
    ranges.iter().any(|&(s, e)| pos >= s && pos < e)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::io::Write;
    use viewpoint_core::{ArtifactId, InvestigationMode, Limits, identify::identify};

    fn run_pdf(pdf: &[u8]) -> AnalyzerOutput {
        let id = ArtifactId("A0001".to_string());
        let ident = identify(pdf, "doc.pdf");
        let limits = Limits::for_mode(InvestigationMode::Default);
        let ctx = AnalyzerContext {
            id: &id,
            name: "doc.pdf",
            data: pdf,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Default,
            limits: &limits,
        };
        PdfAnalyzer.analyze(&ctx)
    }

    #[test]
    fn detects_pdf_javascript_and_openaction() {
        let pdf =
            b"%PDF-1.7\n1 0 obj\n<< /OpenAction 2 0 R /JavaScript (app.alert(1)) >>\nendobj\n2 0 obj\n<< /S /JavaScript /JS (app.alert(1)) >>\nendobj\n%%EOF";
        let out = run_pdf(pdf);
        assert!(out.findings.iter().any(|f| f.evidence == "/JavaScript"));
        assert!(
            out.findings
                .iter()
                .any(|f| f.evidence == "/OpenAction" && f.severity == Severity::High)
        );
    }

    #[test]
    fn clean_certificate_pdf_ignores_font_prefix_and_binary_stream() {
        let pdf = b"%PDF-1.4\n1 0 obj\n<< /BaseFont /AAAAAA+Helvetica /OpenAction [3 0 R /Fit] >>\nendobj\n2 0 obj\n<< /Length 24 >>\nstream\n/AA /JS /Launch /JavaScript\nendstream\nendobj\n3 0 obj\n<< /Type /Page >>\nendobj\n%%EOF";
        let out = run_pdf(pdf);
        assert!(
            !out.findings.iter().any(|f| f.evidence == "/AA"),
            "/AA must not match /AAAAAA+Helvetica or binary stream"
        );
        assert!(
            !out.findings.iter().any(|f| f.evidence == "/JS"),
            "/JS inside binary stream must be ignored"
        );
        assert!(
            !out.findings.iter().any(|f| f.evidence == "/Launch"),
            "/Launch inside binary stream must be ignored"
        );
        assert!(
            out.findings
                .iter()
                .any(|f| f.evidence == "/OpenAction" && f.severity == Severity::Info),
            "view destination /OpenAction should be Info only"
        );
        assert!(out.findings.iter().all(|f| f.severity < Severity::Medium));
    }

    #[test]
    fn detects_malicious_action_in_indirect_and_compressed_object_stream() {
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"10 0 << /S /Launch /F (cmd.exe) >>")
            .expect("z write");
        let zdata = enc.finish().expect("z finish");

        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.5\n1 0 obj\n<< /AA << /O 2 0 R >> >>\nendobj\n");
        pdf.extend_from_slice(b"2 0 obj\n<< /S /JavaScript /JS (eval(1)) >>\nendobj\n");
        pdf.extend_from_slice(
            format!(
                "3 0 obj\n<< /Type /ObjStm /Filter /FlateDecode /Length {} >>\nstream\n",
                zdata.len()
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(&zdata);
        pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF");

        let out = run_pdf(&pdf);
        assert!(
            out.findings
                .iter()
                .any(|f| f.evidence == "/AA" && f.severity == Severity::High),
            "expected /AA -> indirect JS action to be High"
        );
        assert!(
            out.findings
                .iter()
                .any(|f| f.evidence == "/Launch" && f.severity == Severity::High),
            "expected /Launch inside compressed /ObjStm to be detected"
        );
    }

    #[test]
    fn nested_aa_checks_all_trigger_keys_and_picks_highest_severity() {
        // /O points to a benign view destination (Info), while /E points to a JS action (High).
        let pdf = b"%PDF-1.5\n1 0 obj\n<< /AA << /O 2 0 R /E 3 0 R >> >>\nendobj\n2 0 obj\n<< /GoTo [4 0 R /Fit] >>\nendobj\n3 0 obj\n<< /S /JavaScript /JS (app.alert(1)) >>\nendobj\n4 0 obj\n<< /Type /Page >>\nendobj\n%%EOF";
        let out = run_pdf(pdf);
        assert!(
            out.findings
                .iter()
                .any(|f| f.evidence == "/AA" && f.severity == Severity::High),
            "expected /AA with benign /O and dangerous /E to report High severity"
        );
    }

    #[test]
    fn encrypted_pdf_with_non_utf8_creation_date_does_not_panic() {
        // 7 ASCII bytes followed by invalid UTF-8 produces U+FFFD at byte range 7..10,
        // which previously panicked on `&s[..8]` inside format_pdf_date().
        let lossy = String::from_utf8_lossy(b"D:2024010\xff\xfeXYZ");
        assert_eq!(format_pdf_date(&lossy), None);

        let lossy_time = String::from_utf8_lossy(b"D:2024010212\xff\xfe99");
        assert_eq!(format_pdf_date(&lossy_time).as_deref(), Some("2024-01-02"));

        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.7\n1 0 obj\n<< /Encrypt 2 0 R /CreationDate (D:2024010");
        pdf.extend_from_slice(&[0xFF, 0xFE, 0x80, 0x81]);
        pdf.extend_from_slice(
            b") >>\nendobj\n2 0 obj\n<< /Filter /Standard /V 4 /R 4 >>\nendobj\n%%EOF",
        );
        let out = run_pdf(&pdf);
        assert!(
            out.findings.iter().any(|f| f.evidence == "/Encrypt"),
            "expected /Encrypt finding, got: {:?}",
            out.findings
        );
        assert!(
            out.unresolved
                .iter()
                .any(|u| u.reason.to_ascii_lowercase().contains("encrypt")),
            "expected encrypted PDF to report unresolved/encrypted, got: {:?}",
            out.unresolved
        );
    }
}
