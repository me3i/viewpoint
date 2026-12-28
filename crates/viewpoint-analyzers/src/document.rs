//! Document analyzers for Office OOXML (DOCX/XLSX/PPTX), ODT, EPUB, JSON, XML, and HTML.
//! All parsing is strictly static, offline, and bounded in entry count, depth, and size.

use std::io::{Cursor, Read};

use memchr::memmem;
use serde_json::Value;
use viewpoint_core::{
    Analyzer, AnalyzerContext, AnalyzerOutput, Confidence, EvidenceStatus, FindingDraft, Indicator,
    MetadataEntry, Severity, StructureNode, UnresolvedDraft,
};

const MAX_ZIP_PARTS: usize = 512;
const MAX_XML_PART_BYTES: usize = 4 * 1024 * 1024;
const MAX_JSON_DEFAULT: usize = 8 * 1024 * 1024;
const MAX_JSON_DEEP: usize = 32 * 1024 * 1024;
const MAX_JSON_DEPTH: usize = 64;
const MAX_DOC_TEXT_BYTES: usize = 4 * 1024;

/// Static analyzer for Office (DOCX, XLSX, PPTX, ODT), EPUB, JSON, XML, and HTML documents.
pub struct DocumentAnalyzer;

impl Analyzer for DocumentAnalyzer {
    fn name(&self) -> &'static str {
        "document"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        let id = ctx.identification.primary.id.as_str();
        matches!(
            id,
            "docx" | "xlsx" | "pptx" | "odt" | "epub" | "json" | "xml" | "html"
        ) || (id == "zip" && is_office_or_epub_name(ctx.name))
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        let mut out = AnalyzerOutput::default();
        let id = ctx.identification.primary.id.as_str();
        match id {
            "docx" | "xlsx" | "pptx" | "odt" => analyze_office(ctx.data, id, &mut out),
            "epub" => analyze_epub(ctx.data, &mut out),
            "zip" => {
                if let Some(ext_kind) = detect_ooxml_or_epub_from_zip(ctx.data) {
                    if ext_kind == "epub" {
                        analyze_epub(ctx.data, &mut out);
                    } else {
                        analyze_office(ctx.data, ext_kind, &mut out);
                    }
                }
            }
            "json" => analyze_json(ctx.data, ctx.mode, &mut out),
            "xml" => analyze_xml(ctx.data, &mut out),
            "html" => analyze_html(ctx.data, &mut out),
            _ => {}
        }
        out
    }
}

fn is_office_or_epub_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [".docx", ".xlsx", ".pptx", ".odt", ".epub"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

fn detect_ooxml_or_epub_from_zip(data: &[u8]) -> Option<&'static str> {
    let mut archive = zip::ZipArchive::new(Cursor::new(data)).ok()?;
    let limit = archive.len().min(MAX_ZIP_PARTS);
    let mut has_content_types = false;
    let mut has_mimetype = false;
    for i in 0..limit {
        let Ok(file) = archive.by_index_raw(i) else {
            continue;
        };
        let Ok(name) = file.name() else {
            continue;
        };
        match name.as_ref() {
            "mimetype" => has_mimetype = true,
            "word/document.xml" => return Some("docx"),
            "xl/workbook.xml" => return Some("xlsx"),
            "ppt/presentation.xml" => return Some("pptx"),
            "content.xml" => return Some("odt"),
            "[Content_Types].xml" => has_content_types = true,
            _ => {}
        }
    }
    if has_mimetype {
        if let Some(mime) = read_zip_part(&mut archive, "mimetype") {
            let m = mime.trim().to_ascii_lowercase();
            if m.contains("opendocument") {
                return Some("odt");
            }
            if m.contains("epub") {
                return Some("epub");
            }
        }
        return Some("epub");
    }
    if has_content_types {
        Some("docx")
    } else {
        None
    }
}

fn read_zip_part(archive: &mut zip::ZipArchive<Cursor<&[u8]>>, target: &str) -> Option<String> {
    let file = archive.by_name(target).ok()?;
    let mut buf = Vec::new();
    let cap = (MAX_XML_PART_BYTES as u64).saturating_add(1);
    file.take(cap).read_to_end(&mut buf).ok()?;
    if buf.len() > MAX_XML_PART_BYTES {
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn analyze_office(data: &[u8], kind: &str, out: &mut AnalyzerOutput) {
    let Ok(mut archive) = zip::ZipArchive::new(Cursor::new(data)) else {
        out.unresolved.push(UnresolvedDraft {
            reason: format!("Could not open {kind} as a valid ZIP container"),
            offset: Some(0),
            limit_hit: false,
        });
        return;
    };

    let count = archive.len();
    let limit = count.min(MAX_ZIP_PARTS);
    let mut part_names = Vec::with_capacity(limit);
    let mut has_macros = false;
    let mut embeddings = 0usize;
    let mut rels_parts = Vec::new();

    for i in 0..limit {
        let Ok(file) = archive.by_index_raw(i) else {
            continue;
        };
        let Ok(name) = file.name() else {
            continue;
        };
        let name = name.into_owned();
        let lower = name.to_ascii_lowercase();
        if lower.ends_with("vbaproject.bin")
            || lower.ends_with("vbadata.xml")
            || lower.contains("macrosheets/")
            || lower.ends_with("basic/script.xml")
        {
            has_macros = true;
            out.findings.push(FindingDraft {
                title: format!("Office macro container detected ({name})"),
                category: "document_security".to_string(),
                severity: Severity::High,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: format!(
                    "The {kind} package contains macro/VBA code at '{name}' (never executed)."
                ),
                evidence: name.clone(),
                offset: Some(file.header_start()),
                extraction_hint: None,
            });
        }
        if lower.contains("/embeddings/") || lower.starts_with("embeddings/") {
            embeddings += 1;
        }
        if lower.ends_with(".rels") {
            rels_parts.push(name.clone());
        }
        part_names.push(name);
    }

    out.metadata.push(MetadataEntry {
        group: "office".to_string(),
        key: "format".to_string(),
        value: kind.to_uppercase(),
        offset: Some(0),
    });
    out.metadata.push(MetadataEntry {
        group: "office".to_string(),
        key: "parts_count".to_string(),
        value: count.to_string(),
        offset: Some(0),
    });
    out.metadata.push(MetadataEntry {
        group: "office".to_string(),
        key: "has_macros".to_string(),
        value: has_macros.to_string(),
        offset: None,
    });
    if embeddings > 0 {
        out.metadata.push(MetadataEntry {
            group: "office".to_string(),
            key: "embedded_objects".to_string(),
            value: embeddings.to_string(),
            offset: None,
        });
        out.findings.push(FindingDraft {
            title: format!("Embedded objects inside {kind} ({embeddings})"),
            category: "document".to_string(),
            severity: Severity::Low,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Confirmed,
            description: format!("Package contains {embeddings} part(s) under embeddings/."),
            evidence: format!("{embeddings} embedding(s)"),
            offset: None,
            extraction_hint: None,
        });
    }

    if has_macros {
        // Inspect any embedded vbaProject.bin streams for actual VBA source & auto-run + launch/download.
        let vba_parts: Vec<String> = part_names
            .iter()
            .filter(|n| n.to_ascii_lowercase().ends_with("vbaproject.bin"))
            .cloned()
            .collect();
        for vba_name in vba_parts.iter().take(4) {
            if let Ok(file) = archive.by_name(vba_name) {
                let mut vba_bytes = Vec::new();
                let cap = (4 * 1024 * 1024u64).saturating_add(1);
                if file.take(cap).read_to_end(&mut vba_bytes).is_ok()
                    && vba_bytes.len() <= 4 * 1024 * 1024
                {
                    crate::office_vba::inspect_ole_vba(&vba_bytes, vba_name, out);
                }
            }
        }
    }

    // Core, App, Custom, and review/hidden-content metadata (OOXML)
    if let Some(core_xml) = read_zip_part(&mut archive, "docProps/core.xml") {
        for (tag, key) in [
            ("dc:title", "title"),
            ("dc:subject", "subject"),
            ("dc:creator", "author"),
            ("cp:keywords", "keywords"),
            ("dc:description", "description"),
            ("cp:lastModifiedBy", "last_modified_by"),
            ("cp:revision", "revision"),
            ("cp:lastPrinted", "last_printed"),
            ("dcterms:created", "created"),
            ("dcterms:modified", "modified"),
            ("cp:category", "category"),
            ("cp:contentStatus", "content_status"),
            ("dc:language", "language"),
        ] {
            if let Some(val) = extract_xml_tag_text(&core_xml, tag) {
                out.metadata.push(MetadataEntry {
                    group: "office".to_string(),
                    key: key.to_string(),
                    value: val,
                    offset: None,
                });
            }
        }
    }
    if let Some(app_xml) = read_zip_part(&mut archive, "docProps/app.xml") {
        for (tag, key) in [
            ("Template", "template"),
            ("TotalTime", "total_edit_time_min"),
            ("Pages", "pages"),
            ("Words", "words"),
            ("Characters", "characters"),
            ("Application", "application"),
            ("DocSecurity", "doc_security"),
            ("Lines", "lines"),
            ("Paragraphs", "paragraphs"),
            ("Company", "company"),
            ("Manager", "manager"),
            ("AppVersion", "app_version"),
            ("Slides", "slides"),
            ("Notes", "notes"),
            ("HiddenSlides", "hidden_slides"),
            ("MMClips", "mm_clips"),
            ("SharedDoc", "shared_doc"),
        ] {
            if let Some(val) = extract_xml_tag_text(&app_xml, tag) {
                out.metadata.push(MetadataEntry {
                    group: "office".to_string(),
                    key: key.to_string(),
                    value: val,
                    offset: None,
                });
            }
        }
    }
    if let Some(custom_xml) = read_zip_part(&mut archive, "docProps/custom.xml") {
        parse_ooxml_custom_props(&custom_xml, out);
    }
    // Comment, tracked-changes, and hidden sheet/slide presence.
    let comment_parts: Vec<&String> = part_names
        .iter()
        .filter(|n| {
            let l = n.to_ascii_lowercase();
            l.ends_with("comments.xml")
                || l.contains("threadedcomments")
                || l.ends_with("commentsextended.xml")
        })
        .collect();
    if !comment_parts.is_empty() {
        out.metadata.push(MetadataEntry {
            group: "office".to_string(),
            key: "has_comments".to_string(),
            value: format!("true ({} part(s))", comment_parts.len()),
            offset: None,
        });
    }
    if kind == "docx" {
        let mut tracked = false;
        if let Some(settings) = read_zip_part(&mut archive, "word/settings.xml")
            && settings.contains("trackRevisions")
        {
            tracked = true;
        }
        if let Some(doc_xml) = read_zip_part(&mut archive, "word/document.xml")
            && (doc_xml.contains("<w:ins ") || doc_xml.contains("<w:del "))
        {
            tracked = true;
        }
        if tracked {
            out.metadata.push(MetadataEntry {
                group: "office".to_string(),
                key: "has_tracked_changes".to_string(),
                value: "true".to_string(),
                offset: None,
            });
        }
    } else if kind == "xlsx"
        && let Some(wb_xml) = read_zip_part(&mut archive, "xl/workbook.xml")
    {
        let hidden = wb_xml.matches("state=\"hidden\"").count()
            + wb_xml.matches("state=\"veryHidden\"").count();
        if hidden > 0 {
            out.metadata.push(MetadataEntry {
                group: "office".to_string(),
                key: "hidden_sheets".to_string(),
                value: hidden.to_string(),
                offset: None,
            });
        }
    }
    // ODT metadata
    if kind == "odt" {
        if let Some(meta_xml) = read_zip_part(&mut archive, "meta.xml") {
            for (tag, key) in [
                ("dc:title", "title"),
                ("dc:subject", "subject"),
                ("dc:description", "description"),
                ("dc:creator", "author"),
                ("meta:initial-creator", "initial_creator"),
                ("meta:keyword", "keywords"),
                ("meta:generator", "application"),
                ("meta:creation-date", "created"),
                ("dc:date", "modified"),
                ("meta:editing-cycles", "revision"),
                ("meta:editing-duration", "edit_duration"),
                ("meta:print-date", "last_printed"),
                ("meta:printed-by", "printed_by"),
            ] {
                if let Some(val) = extract_xml_tag_text(&meta_xml, tag) {
                    out.metadata.push(MetadataEntry {
                        group: "office".to_string(),
                        key: key.to_string(),
                        value: val,
                        offset: None,
                    });
                }
            }
            parse_odf_user_defined(&meta_xml, out);
        }
        if let Some(content_xml) = read_zip_part(&mut archive, "content.xml") {
            if content_xml.contains("<text:tracked-changes") {
                out.metadata.push(MetadataEntry {
                    group: "office".to_string(),
                    key: "has_tracked_changes".to_string(),
                    value: "true".to_string(),
                    offset: None,
                });
            }
            if content_xml.contains("<office:annotation") {
                out.metadata.push(MetadataEntry {
                    group: "office".to_string(),
                    key: "has_comments".to_string(),
                    value: "true".to_string(),
                    offset: None,
                });
            }
        }
    }

    // External relationships (.rels)
    for rel_part in rels_parts.iter().take(32) {
        if let Some(xml) = read_zip_part(&mut archive, rel_part) {
            for url in extract_external_rel_targets(&xml) {
                let is_remote = url.starts_with("http://")
                    || url.starts_with("https://")
                    || url.starts_with("file://");
                out.indicators.push(Indicator {
                    kind: "external_link".to_string(),
                    value: url.clone(),
                    offset: None,
                });
                out.findings.push(FindingDraft {
                    title: format!("External relationship in {rel_part}"),
                    category: "document_security".to_string(),
                    severity: if url.starts_with("file://") {
                        Severity::High
                    } else if is_remote {
                        Severity::Medium
                    } else {
                        Severity::Low
                    },
                    confidence: Confidence::Confirmed,
                    status: EvidenceStatus::Confirmed,
                    description: format!(
                        "Relationship part '{rel_part}' references an external target."
                    ),
                    evidence: url,
                    offset: None,
                    extraction_hint: None,
                });
            }
        }
    }

    // Check core document content for DDE / field commands and build text preview.
    let main_part = match kind {
        "docx" => "word/document.xml",
        "xlsx" => "xl/sharedStrings.xml",
        "pptx" => "ppt/slides/slide1.xml",
        "odt" => "content.xml",
        _ => "word/document.xml",
    };
    if let Some(xml) = read_zip_part(&mut archive, main_part) {
        let upper = xml.to_ascii_uppercase();
        if upper.contains("DDEAUTO") || upper.contains("<W:INSTRTEXT>DDE ") {
            out.findings.push(FindingDraft {
                title: "Office DDE field command detected".to_string(),
                category: "document_security".to_string(),
                severity: Severity::High,
                confidence: Confidence::High,
                status: EvidenceStatus::Confirmed,
                description: format!(
                    "Detected DDE/DDEAUTO instruction inside '{main_part}' (possible command injection)."
                ),
                evidence: "DDEAUTO / DDE".to_string(),
                offset: None,
                extraction_hint: None,
            });
        }
        let plain = strip_xml_tags(&xml);
        if !plain.is_empty() {
            out.text_preview = Some(plain.chars().take(MAX_DOC_TEXT_BYTES).collect());
        }
        out.structure.push(StructureNode {
            name: main_part.to_string(),
            offset: 0,
            size: xml.len() as u64,
            detail: format!("Main {kind} content part"),
            status: Some("valid".to_string()),
            children: Vec::new(),
        });
    }
}

fn analyze_epub(data: &[u8], out: &mut AnalyzerOutput) {
    let Ok(mut archive) = zip::ZipArchive::new(Cursor::new(data)) else {
        out.unresolved.push(UnresolvedDraft {
            reason: "Could not open EPUB as a valid ZIP container".to_string(),
            offset: Some(0),
            limit_hit: false,
        });
        return;
    };

    if let Some(mime) = read_zip_part(&mut archive, "mimetype") {
        out.metadata.push(MetadataEntry {
            group: "epub".to_string(),
            key: "mimetype".to_string(),
            value: mime.trim().to_string(),
            offset: Some(0),
        });
    }

    let opf_path = read_zip_part(&mut archive, "META-INF/container.xml")
        .and_then(|xml| extract_attr_value(&xml, "full-path"));

    let mut chapters = 0usize;
    let limit = archive.len().min(MAX_ZIP_PARTS);
    let mut chapter_names = Vec::new();
    for i in 0..limit {
        let Ok(file) = archive.by_index_raw(i) else {
            continue;
        };
        let Ok(name) = file.name() else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".xhtml") || lower.ends_with(".html") || lower.ends_with(".htm") {
            chapters += 1;
            if chapter_names.len() < 16 {
                chapter_names.push(name.into_owned());
            }
        }
    }

    out.metadata.push(MetadataEntry {
        group: "epub".to_string(),
        key: "chapters".to_string(),
        value: chapters.to_string(),
        offset: None,
    });

    if let Some(opf) = opf_path {
        out.metadata.push(MetadataEntry {
            group: "epub".to_string(),
            key: "opf_path".to_string(),
            value: opf.clone(),
            offset: None,
        });
        if let Some(opf_xml) = read_zip_part(&mut archive, &opf) {
            for (tag, key) in [
                ("dc:title", "title"),
                ("dc:creator", "author"),
                ("dc:contributor", "contributor"),
                ("dc:subject", "subject"),
                ("dc:description", "description"),
                ("dc:publisher", "publisher"),
                ("dc:date", "date"),
                ("dc:rights", "rights"),
                ("dc:language", "language"),
                ("dc:identifier", "identifier"),
                ("dc:source", "source"),
            ] {
                if let Some(val) = extract_xml_tag_text(&opf_xml, tag) {
                    out.metadata.push(MetadataEntry {
                        group: "epub".to_string(),
                        key: key.to_string(),
                        value: val,
                        offset: None,
                    });
                }
            }
            out.structure.push(StructureNode {
                name: opf,
                offset: 0,
                size: opf_xml.len() as u64,
                detail: format!("EPUB package manifest ({chapters} chapter(s))"),
                status: Some("valid".to_string()),
                children: Vec::new(),
            });
        }
    }

    for ch_name in chapter_names {
        if let Some(xhtml) = read_zip_part(&mut archive, &ch_name) {
            let lower = xhtml.to_ascii_lowercase();
            if let Some(pos) = lower.find("<script") {
                out.findings.push(FindingDraft {
                    title: format!("Script tag in EPUB chapter ({ch_name})"),
                    category: "document_security".to_string(),
                    severity: Severity::Medium,
                    confidence: Confidence::Confirmed,
                    status: EvidenceStatus::Confirmed,
                    description: format!("EPUB chapter '{ch_name}' contains a <script> tag."),
                    evidence: "<script".to_string(),
                    offset: Some(pos as u64),
                    extraction_hint: None,
                });
            }
            if out.text_preview.is_none() {
                let plain = strip_xml_tags(&xhtml);
                if !plain.is_empty() {
                    out.text_preview = Some(plain.chars().take(MAX_DOC_TEXT_BYTES).collect());
                }
            }
        }
    }
}

fn analyze_json(data: &[u8], mode: viewpoint_core::InvestigationMode, out: &mut AnalyzerOutput) {
    let (max_json, deep_hint) = match mode {
        viewpoint_core::InvestigationMode::Default => {
            (MAX_JSON_DEFAULT, " (rerun with --deep to raise to 32 MiB)")
        }
        viewpoint_core::InvestigationMode::Deep => (MAX_JSON_DEEP, ""),
    };
    if data.len() > max_json {
        out.unresolved.push(UnresolvedDraft {
            reason: format!(
                "JSON exceeds {} MiB ({max_json} byte) parse limit{deep_hint}",
                max_json / (1024 * 1024)
            ),
            offset: Some(0),
            limit_hit: true,
        });
        return;
    }
    let val: Value = match serde_json::from_slice(data) {
        Ok(v) => v,
        Err(err) => {
            out.unresolved.push(UnresolvedDraft {
                reason: format!("Invalid JSON: {err}"),
                offset: None,
                limit_hit: false,
            });
            return;
        }
    };

    let (root_type, top_count) = match &val {
        Value::Object(map) => ("object", map.len()),
        Value::Array(arr) => ("array", arr.len()),
        Value::String(_) => ("string", 1),
        Value::Number(_) => ("number", 1),
        Value::Bool(_) => ("boolean", 1),
        Value::Null => ("null", 0),
    };
    let max_depth = json_depth(&val, 0);

    out.metadata.push(MetadataEntry {
        group: "json".to_string(),
        key: "root_type".to_string(),
        value: root_type.to_string(),
        offset: Some(0),
    });
    out.metadata.push(MetadataEntry {
        group: "json".to_string(),
        key: "top_level_count".to_string(),
        value: top_count.to_string(),
        offset: Some(0),
    });
    out.metadata.push(MetadataEntry {
        group: "json".to_string(),
        key: "max_depth".to_string(),
        value: max_depth.to_string(),
        offset: None,
    });

    if let Value::Object(map) = &val {
        for key in map.keys().take(32) {
            out.structure.push(StructureNode {
                name: key.clone(),
                offset: 0,
                size: 0,
                detail: "top-level JSON key".to_string(),
                status: Some("valid".to_string()),
                children: Vec::new(),
            });
        }
    }

    let mut secret_hits = 0usize;
    scan_json_secrets(&val, "$", 0, &mut secret_hits, out);
}

fn json_depth(val: &Value, depth: usize) -> usize {
    if depth >= MAX_JSON_DEPTH {
        return depth;
    }
    match val {
        Value::Object(map) => map
            .values()
            .take(64)
            .map(|v| json_depth(v, depth + 1))
            .max()
            .unwrap_or(depth + 1),
        Value::Array(arr) => arr
            .iter()
            .take(64)
            .map(|v| json_depth(v, depth + 1))
            .max()
            .unwrap_or(depth + 1),
        _ => depth,
    }
}

fn scan_json_secrets(
    val: &Value,
    path: &str,
    depth: usize,
    hits: &mut usize,
    out: &mut AnalyzerOutput,
) {
    if depth >= MAX_JSON_DEPTH || *hits >= 10 {
        return;
    }
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                if *hits >= 10 {
                    break;
                }
                let kl = k.to_ascii_lowercase();
                let is_secret_key = matches!(
                    kl.as_str(),
                    "password"
                        | "passwd"
                        | "secret"
                        | "api_key"
                        | "apikey"
                        | "token"
                        | "private_key"
                );
                if is_secret_key
                    && let Value::String(s) = v
                    && !s.is_empty()
                {
                    *hits += 1;
                    out.findings.push(FindingDraft {
                        title: format!("Sensitive JSON key '{k}' with non-empty value"),
                        category: "indicator".to_string(),
                        severity: Severity::Medium,
                        confidence: Confidence::High,
                        status: EvidenceStatus::Confirmed,
                        description: format!(
                            "JSON path '{path}.{k}' holds a non-empty string value."
                        ),
                        evidence: format!("{k}=<{} chars>", s.len()),
                        offset: None,
                        extraction_hint: None,
                    });
                } else {
                    scan_json_secrets(v, &format!("{path}.{k}"), depth + 1, hits, out);
                }
            }
        }
        Value::Array(arr) => {
            for (i, v) in arr.iter().take(64).enumerate() {
                scan_json_secrets(v, &format!("{path}[{i}]"), depth + 1, hits, out);
            }
        }
        _ => {}
    }
}

fn analyze_xml(data: &[u8], out: &mut AnalyzerOutput) {
    let slice = &data[..data.len().min(MAX_XML_PART_BYTES)];
    let Ok(text) = std::str::from_utf8(slice) else {
        out.unresolved.push(UnresolvedDraft {
            reason: "XML is not valid UTF-8 in inspected prefix".to_string(),
            offset: None,
            limit_hit: false,
        });
        return;
    };

    if let Some(root) = extract_xml_root_tag(text) {
        out.metadata.push(MetadataEntry {
            group: "xml".to_string(),
            key: "root_element".to_string(),
            value: root,
            offset: Some(0),
        });
    }
    let elem_count = memmem::find_iter(slice, b"<")
        .filter(|&i| {
            slice
                .get(i + 1)
                .is_some_and(|&b| b.is_ascii_alphabetic() || b == b'_')
        })
        .count();
    out.metadata.push(MetadataEntry {
        group: "xml".to_string(),
        key: "elements".to_string(),
        value: elem_count.to_string(),
        offset: None,
    });

    if let Some(pos) = text.find("<!ENTITY") {
        let window: String = text[pos..].chars().take(256).collect();
        let upper = window.to_ascii_uppercase();
        if upper.contains("SYSTEM") || upper.contains("PUBLIC") {
            out.findings.push(FindingDraft {
                title: "External XML entity declaration (XXE risk)".to_string(),
                category: "document_security".to_string(),
                severity: Severity::High,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: "XML contains an <!ENTITY ... SYSTEM/PUBLIC> declaration.".to_string(),
                evidence: window.chars().take(120).collect(),
                offset: Some(pos as u64),
                extraction_hint: None,
            });
        }
    }
}

fn analyze_html(data: &[u8], out: &mut AnalyzerOutput) {
    let slice = &data[..data.len().min(MAX_XML_PART_BYTES)];
    let text = String::from_utf8_lossy(slice);
    let lower = text.to_ascii_lowercase();

    if let Some(title) = extract_xml_tag_text_ci(&text, "title") {
        out.metadata.push(MetadataEntry {
            group: "html".to_string(),
            key: "title".to_string(),
            value: title,
            offset: None,
        });
    }

    let forms = lower.matches("<form").count();
    let scripts = lower.matches("<script").count();
    let iframes = lower.matches("<iframe").count();
    let links = lower.matches("<a ").count();

    out.metadata.push(MetadataEntry {
        group: "html".to_string(),
        key: "forms".to_string(),
        value: forms.to_string(),
        offset: None,
    });
    out.metadata.push(MetadataEntry {
        group: "html".to_string(),
        key: "scripts".to_string(),
        value: scripts.to_string(),
        offset: None,
    });
    out.metadata.push(MetadataEntry {
        group: "html".to_string(),
        key: "iframes".to_string(),
        value: iframes.to_string(),
        offset: None,
    });
    out.metadata.push(MetadataEntry {
        group: "html".to_string(),
        key: "links".to_string(),
        value: links.to_string(),
        offset: None,
    });

    if scripts > 0 {
        out.structure.push(StructureNode {
            name: "<script>".to_string(),
            offset: lower.find("<script").unwrap_or(0) as u64,
            size: 0,
            detail: format!("{scripts} script tag(s)"),
            status: Some("present".to_string()),
            children: Vec::new(),
        });
    }
    if iframes > 0 {
        let off = lower.find("<iframe").unwrap_or(0);
        let tag_end = lower[off..].find('>').map_or(lower.len(), |i| off + i + 1);
        let iframe_tag = &lower[off..tag_end];
        if iframe_tag.contains("display:none")
            || iframe_tag.contains("width=\"0\"")
            || iframe_tag.contains("height=\"0\"")
            || iframe_tag.contains("visibility:hidden")
        {
            out.findings.push(FindingDraft {
                title: "Hidden HTML iframe detected".to_string(),
                category: "document_security".to_string(),
                severity: Severity::Medium,
                confidence: Confidence::High,
                status: EvidenceStatus::Heuristic,
                description: "Found an <iframe> styled as hidden or zero-sized.".to_string(),
                evidence: iframe_tag.chars().take(120).collect(),
                offset: Some(off as u64),
                extraction_hint: None,
            });
        }
    }
    if let Some(pos) = lower.find("javascript:") {
        out.findings.push(FindingDraft {
            title: "javascript: URI inside HTML".to_string(),
            category: "document_security".to_string(),
            severity: Severity::Medium,
            confidence: Confidence::High,
            status: EvidenceStatus::Confirmed,
            description: "Found a javascript: URI scheme inside HTML markup.".to_string(),
            evidence: "javascript:".to_string(),
            offset: Some(pos as u64),
            extraction_hint: None,
        });
    }
}

fn parse_ooxml_custom_props(xml: &str, out: &mut AnalyzerOutput) {
    let mut pos = 0usize;
    let mut count = 0usize;
    while let Some(rel) = xml[pos..].find("<property ") {
        if count >= 64 {
            break;
        }
        let start = pos + rel;
        let Some(gt_rel) = xml[start..].find('>') else {
            break;
        };
        let header = &xml[start..start + gt_rel + 1];
        let body_start = start + gt_rel + 1;
        let Some(close_rel) = xml[body_start..].find("</property>") else {
            break;
        };
        let body = &xml[body_start..body_start + close_rel];
        if let Some(name) = extract_attr_value(header, "name") {
            let val = strip_xml_tags(body).trim().to_string();
            if !val.is_empty() {
                out.metadata.push(MetadataEntry {
                    group: "office_custom".to_string(),
                    key: name,
                    value: val.chars().take(256).collect(),
                    offset: None,
                });
                count += 1;
            }
        }
        pos = body_start + close_rel + 11;
    }
}

fn parse_odf_user_defined(xml: &str, out: &mut AnalyzerOutput) {
    let mut pos = 0usize;
    let mut count = 0usize;
    while let Some(rel) = xml[pos..].find("<meta:user-defined ") {
        if count >= 64 {
            break;
        }
        let start = pos + rel;
        let Some(gt_rel) = xml[start..].find('>') else {
            break;
        };
        let header = &xml[start..start + gt_rel + 1];
        let body_start = start + gt_rel + 1;
        let Some(close_rel) = xml[body_start..].find("</meta:user-defined>") else {
            break;
        };
        let body = xml[body_start..body_start + close_rel].trim();
        if let Some(name) = extract_attr_value(header, "meta:name")
            && !body.is_empty()
        {
            out.metadata.push(MetadataEntry {
                group: "office_custom".to_string(),
                key: name,
                value: body.chars().take(256).collect(),
                offset: None,
            });
            count += 1;
        }
        pos = body_start + close_rel + 20;
    }
}

fn extract_xml_tag_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let start = xml.find(&open)?;
    let gt = xml[start..].find('>')? + start + 1;
    let close = format!("</{tag}>");
    let end = xml[gt..].find(&close)? + gt;
    let val = xml[gt..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.chars().take(256).collect())
    }
}

fn extract_xml_tag_text_ci(xml: &str, tag: &str) -> Option<String> {
    let lower = xml.to_ascii_lowercase();
    let open = format!("<{tag}");
    let start = lower.find(&open)?;
    let gt = lower[start..].find('>')? + start + 1;
    let close = format!("</{tag}>");
    let end = lower[gt..].find(&close)? + gt;
    let val = xml.get(gt..end)?.trim();
    if val.is_empty() {
        None
    } else {
        Some(val.chars().take(256).collect())
    }
}

fn extract_attr_value(xml: &str, attr: &str) -> Option<String> {
    let needle = format!("{attr}=\"");
    let start = xml.find(&needle)? + needle.len();
    let end = xml[start..].find('"')? + start;
    let val = &xml[start..end];
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

fn extract_external_rel_targets(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in xml.split("<Relationship") {
        let lower = part.to_ascii_lowercase();
        if lower.contains("targetmode=\"external\"")
            && let Some(target) = extract_attr_value(part, "Target")
        {
            out.push(target);
        }
    }
    out
}

fn extract_xml_root_tag(xml: &str) -> Option<String> {
    let mut rest = xml;
    while let Some(lt) = rest.find('<') {
        let after = &rest[lt + 1..];
        if after.starts_with('?') || after.starts_with('!') {
            let skip = after.find('>')?;
            rest = &after[skip + 1..];
            continue;
        }
        let name: String = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':' | '.'))
            .collect();
        return if name.is_empty() { None } else { Some(name) };
    }
    None
}

fn strip_xml_tags(xml: &str) -> String {
    let mut out = String::with_capacity(xml.len().min(MAX_DOC_TEXT_BYTES));
    let mut in_tag = false;
    let mut last_space = true;
    for ch in xml.chars() {
        match ch {
            '<' => {
                in_tag = true;
                if !last_space {
                    out.push(' ');
                    last_space = true;
                }
            }
            '>' => in_tag = false,
            c if !in_tag => {
                if c.is_whitespace() {
                    if !last_space {
                        out.push(' ');
                        last_space = true;
                    }
                } else {
                    out.push(c);
                    last_space = false;
                }
            }
            _ => {}
        }
        if out.len() >= MAX_DOC_TEXT_BYTES {
            break;
        }
    }
    out.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use viewpoint_core::{ArtifactId, InvestigationMode, Limits, identify::identify};

    fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut cursor);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            for &(name, body) in entries {
                w.start_file(name, opts).expect("start");
                w.write_all(body).expect("write");
            }
            w.finish().expect("finish");
        }
        cursor.into_inner()
    }

    fn run_doc(name: &str, data: &[u8]) -> AnalyzerOutput {
        let id = ArtifactId("A0001".to_string());
        let ident = identify(data, name);
        let limits = Limits::for_mode(InvestigationMode::Default);
        let ctx = AnalyzerContext {
            id: &id,
            name,
            data,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Default,
            limits: &limits,
        };
        DocumentAnalyzer.analyze(&ctx)
    }

    #[test]
    fn parses_clean_docx_metadata_and_text_with_no_high_findings() {
        let docx = make_zip(&[
            ("[Content_Types].xml", b"<Types/>"),
            (
                "docProps/core.xml",
                b"<cp:coreProperties><dc:title>Q4 Report</dc:title><dc:creator>Alice</dc:creator></cp:coreProperties>",
            ),
            (
                "word/document.xml",
                b"<w:document><w:body><w:p><w:r><w:t>Hello clean document</w:t></w:r></w:p></w:body></w:document>",
            ),
        ]);
        let out = run_doc("clean.docx", &docx);
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "title" && m.value == "Q4 Report")
        );
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "author" && m.value == "Alice")
        );
        assert!(
            out.text_preview
                .as_deref()
                .is_some_and(|t| t.contains("Hello clean document"))
        );
        assert!(out.findings.iter().all(|f| f.severity < Severity::High));
    }

    #[test]
    fn flags_docx_macros_and_external_relationships() {
        let docx = make_zip(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("word/document.xml", b"<w:document/>"),
            ("word/vbaProject.bin", b"fake macro bytes"),
            (
                "word/_rels/document.xml.rels",
                b"<Relationships><Relationship Id=\"r1\" Target=\"https://evil.example/tpl.dotm\" TargetMode=\"External\"/></Relationships>",
            ),
        ]);
        let out = run_doc("macro.docx", &docx);
        assert!(out.findings.iter().any(|f| f.title.contains("macro")));
        assert!(
            out.indicators
                .iter()
                .any(|i| i.kind == "external_link" && i.value.contains("evil.example"))
        );
    }

    #[test]
    fn parses_epub_manifest_metadata_and_chapters() {
        let epub = make_zip(&[
            ("mimetype", b"application/epub+zip"),
            (
                "META-INF/container.xml",
                b"<container><rootfiles><rootfile full-path=\"OEBPS/content.opf\"/></rootfiles></container>",
            ),
            (
                "OEBPS/content.opf",
                b"<package><metadata><dc:title>Test Book</dc:title><dc:creator>Bob</dc:creator><dc:language>en</dc:language></metadata></package>",
            ),
            (
                "OEBPS/ch1.xhtml",
                b"<html><body><h1>Chapter 1</h1><p>Welcome reader.</p></body></html>",
            ),
        ]);
        let out = run_doc("book.epub", &epub);
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "title" && m.value == "Test Book")
        );
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "chapters" && m.value == "1")
        );
        assert!(out.findings.iter().all(|f| f.severity < Severity::High));
    }

    #[test]
    fn distinguishes_odt_from_epub_by_mimetype_and_content_xml() {
        let odt = make_zip(&[
            ("mimetype", b"application/vnd.oasis.opendocument.text"),
            (
                "meta.xml",
                b"<office:document-meta><dc:title>Notes</dc:title></office:document-meta>",
            ),
            (
                "content.xml",
                b"<office:document-content><text:p>Clean ODT text</text:p></office:document-content>",
            ),
        ]);
        let out = run_doc("notes.odt", &odt);
        assert!(
            out.metadata
                .iter()
                .any(|m| m.group == "office" && m.key == "format" && m.value == "ODT")
        );
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "title" && m.value == "Notes")
        );
        assert!(out.findings.iter().all(|f| f.severity < Severity::High));
    }

    #[test]
    fn parses_json_xml_and_html_clean_and_suspicious() {
        let clean_json = br#"{"name":"viewpoint","version":1,"items":[1,2,3]}"#;
        let out_j = run_doc("cfg.json", clean_json);
        assert!(
            out_j
                .metadata
                .iter()
                .any(|m| m.key == "root_type" && m.value == "object")
        );
        assert!(
            out_j
                .metadata
                .iter()
                .any(|m| m.key == "top_level_count" && m.value == "3")
        );
        assert!(out_j.findings.is_empty());

        let xxe_xml = b"<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><r>&xxe;</r>";
        let out_x = run_doc("xxe.xml", xxe_xml);
        assert!(out_x.findings.iter().any(|f| f.title.contains("XXE")));

        let clean_xml = b"<?xml version=\"1.0\"?><catalog><book>Rust</book></catalog>";
        let out_xc = run_doc("clean.xml", clean_xml);
        assert!(
            out_xc
                .metadata
                .iter()
                .any(|m| m.key == "root_element" && m.value == "catalog")
        );
        assert!(out_xc.findings.is_empty());

        let clean_html = b"<!DOCTYPE html><html><head><title>Hello</title></head><body><h1>Hi</h1></body></html>";
        let out_hc = run_doc("index.html", clean_html);
        assert!(
            out_hc
                .metadata
                .iter()
                .any(|m| m.key == "title" && m.value == "Hello")
        );
        assert!(out_hc.findings.is_empty());

        let sus_html = b"<html><body><iframe src=\"x\" style=\"display:none\"></iframe><a href=\"javascript:alert(1)\">x</a></body></html>";
        let out_hs = run_doc("sus.html", sus_html);
        assert!(out_hs.findings.iter().any(|f| f.title.contains("iframe")));
        assert!(
            out_hs
                .findings
                .iter()
                .any(|f| f.title.contains("javascript:"))
        );
    }

    #[test]
    fn xml_entity_utf8_boundary_does_not_panic() {
        // Place a multi-byte UTF-8 character across byte offset `pos + 256` after `<!ENTITY`.
        let mut xml = String::from("<?xml version=\"1.0\"?><!DOCTYPE r [");
        let entity = "<!ENTITY x SYSTEM \"file:///etc/passwd\">";
        xml.push_str(entity);
        let pad = 255usize.saturating_sub(entity.len());
        xml.push_str(&"a".repeat(pad));
        xml.push('é'); // 2-byte UTF-8 char straddling byte 256
        xml.push_str("tail]><r/>");
        let out = run_doc("xxe.xml", xml.as_bytes());
        assert!(
            out.findings
                .iter()
                .any(|f| f.title.contains("External XML entity"))
        );
    }
}
