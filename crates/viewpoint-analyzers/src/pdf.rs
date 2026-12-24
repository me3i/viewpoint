use memchr::memmem;
use viewpoint_core::{
    Analyzer, AnalyzerContext, AnalyzerOutput, Confidence, EvidenceStatus, ExtractedArtifact,
    FindingDraft, MetadataEntry, Severity, TransformationStep,
};

use crate::decode::bounded_zlib;

const MAX_PDF_STREAMS: usize = 32;
const MAX_PDF_INFLATE: usize = 4 * 1024 * 1024;

/// PDF structural, active-content (JS/OpenAction/Launch/URI/EmbeddedFile), and stream analyzer.
pub struct PdfAnalyzer;

impl Analyzer for PdfAnalyzer {
    fn name(&self) -> &'static str {
        "pdf"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        ctx.data.starts_with(b"%PDF-")
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        let mut out = AnalyzerOutput::default();
        let data = ctx.data;

        if let Some(nl) = data.iter().position(|&b| b == b'\n' || b == b'\r') {
            let ver = String::from_utf8_lossy(&data[..nl.min(16)]).into_owned();
            out.metadata.push(MetadataEntry {
                group: "pdf".to_string(),
                key: "header".to_string(),
                value: ver,
                offset: Some(0),
            });
        }

        let obj_count = memmem::find_iter(data, b" obj").count();
        out.metadata.push(MetadataEntry {
            group: "pdf".to_string(),
            key: "objects".to_string(),
            value: obj_count.to_string(),
            offset: None,
        });

        let keywords: &[(&[u8], &str, Severity)] = &[
            (
                b"/JavaScript",
                "PDF contains /JavaScript action",
                Severity::High,
            ),
            (b"/JS", "PDF contains /JS script reference", Severity::High),
            (
                b"/OpenAction",
                "PDF contains /OpenAction auto-trigger",
                Severity::Medium,
            ),
            (
                b"/AA",
                "PDF contains /AA additional actions",
                Severity::Medium,
            ),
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
            if let Some(pos) = memmem::find(data, kw) {
                let count = memmem::find_iter(data, kw).count();
                out.findings.push(FindingDraft {
                    title: title.to_string(),
                    category: "document_security".to_string(),
                    severity: sev,
                    confidence: Confidence::Confirmed,
                    status: EvidenceStatus::Confirmed,
                    description: format!(
                        "Found {count} occurrence(s) of {} inside PDF structure.",
                        String::from_utf8_lossy(kw)
                    ),
                    evidence: String::from_utf8_lossy(kw).into_owned(),
                    offset: Some(pos as u64),
                    extraction_hint: None,
                });
            }
        }

        // Safely inflate FlateDecode / zlib streams for recursive inspection.
        let mut streams = 0usize;
        let mut search_from = 0usize;
        while streams < MAX_PDF_STREAMS && search_from < data.len() {
            let Some(rel) = memmem::find(&data[search_from..], b"stream") else {
                break;
            };
            let pos = search_from + rel;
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

            let dict_start = pos.saturating_sub(512);
            let header_window = &data[dict_start..pos];
            let has_flate = memmem::find(header_window, b"/FlateDecode").is_some()
                || memmem::find(header_window, b"/Fl").is_some();

            if has_flate
                && raw.len() >= 6
                && let Some(inflated) = bounded_zlib(raw, MAX_PDF_INFLATE)
                && !inflated.is_empty()
            {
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

            streams += 1;
            search_from = end + 9;
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use viewpoint_core::{ArtifactId, InvestigationMode, Limits, identify::identify};

    #[test]
    fn detects_pdf_javascript_and_openaction() {
        let pdf =
            b"%PDF-1.7\n1 0 obj\n<< /OpenAction 2 0 R /JavaScript (app.alert(1)) >>\nendobj\n%%EOF";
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
        let out = PdfAnalyzer.analyze(&ctx);
        assert!(out.findings.iter().any(|f| f.evidence == "/JavaScript"));
        assert!(out.findings.iter().any(|f| f.evidence == "/OpenAction"));
    }
}
