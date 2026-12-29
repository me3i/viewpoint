//! Pure-Rust multi-page PDF 1.4 report renderer (zero external dependencies).
//!
//! Uses built-in PDF Type1 fonts (`Helvetica`, `Helvetica-Bold`, `Courier`) so the
//! generated `report.pdf` is compact, searchable (`pdftotext`), and opens cleanly in
//! every standard PDF viewer while containing every section VIEWPOINT extracted.

use std::fmt::Write as _;

use viewpoint_core::verdict::{VerdictLevel, build_who_and_when, compute_verdict};
use viewpoint_core::{InvestigationReport, Severity};

use crate::ordered_artifact_tree;

// US Letter geometry (points).
const PAGE_W: f32 = 612.0;
const PAGE_H: f32 = 792.0;
const MARGIN_X: f32 = 42.0;
const MARGIN_TOP: f32 = 46.0;
const MARGIN_BOTTOM: f32 = 46.0;
const CONTENT_W: f32 = PAGE_W - 2.0 * MARGIN_X;

#[derive(Clone, Copy)]
enum Font {
    Regular,
    Bold,
    Mono,
}

impl Font {
    fn key(self) -> &'static str {
        match self {
            Self::Regular => "/F1",
            Self::Bold => "/F2",
            Self::Mono => "/F3",
        }
    }

    fn avg_char_width_ratio(self) -> f32 {
        match self {
            Self::Regular => 0.50,
            Self::Bold => 0.54,
            Self::Mono => 0.60,
        }
    }
}

struct PdfBuilder {
    pages: Vec<String>,
    cur: String,
    y: f32,
}

impl PdfBuilder {
    fn new() -> Self {
        Self {
            pages: Vec::new(),
            cur: String::with_capacity(4096),
            y: PAGE_H - MARGIN_TOP,
        }
    }

    fn new_page(&mut self) {
        let finished = std::mem::take(&mut self.cur);
        if !finished.is_empty() {
            self.pages.push(finished);
        }
        self.y = PAGE_H - MARGIN_TOP;
    }

    fn ensure_space(&mut self, needed: f32) {
        if self.y - needed < MARGIN_BOTTOM {
            self.new_page();
        }
    }

    fn fill_rect(&mut self, x: f32, y: f32, w: f32, h: f32, rgb: (f32, f32, f32)) {
        let (r, g, b) = rgb;
        let _ = writeln!(
            self.cur,
            "{r:.3} {g:.3} {b:.3} rg {x:.1} {y:.1} {w:.1} {h:.1} re f"
        );
    }

    fn hline(&mut self, x: f32, y: f32, w: f32, rgb: (f32, f32, f32), lw: f32) {
        let (r, g, b) = rgb;
        let _ = writeln!(
            self.cur,
            "{lw:.2} w {r:.3} {g:.3} {b:.3} RG {x:.1} {y:.1} m {:.1} {y:.1} l S",
            x + w
        );
    }

    fn text_at(&mut self, x: f32, y: f32, font: Font, size: f32, rgb: (f32, f32, f32), text: &str) {
        let (r, g, b) = rgb;
        let esc = pdf_escape(text);
        let _ = writeln!(
            self.cur,
            "BT {r:.3} {g:.3} {b:.3} rg {} {size:.1} Tf {x:.1} {y:.1} Td ({esc}) Tj ET",
            font.key()
        );
    }

    fn gap(&mut self, pts: f32) {
        self.y -= pts;
        if self.y < MARGIN_BOTTOM {
            self.new_page();
        }
    }

    fn section_header(&mut self, title: &str) {
        self.ensure_space(34.0);
        self.y -= 8.0;
        let bar_y = self.y - 14.0;
        self.fill_rect(MARGIN_X, bar_y, CONTENT_W, 18.0, (0.92, 0.94, 0.97));
        self.fill_rect(MARGIN_X, bar_y, 3.5, 18.0, (0.16, 0.45, 0.80));
        self.text_at(
            MARGIN_X + 10.0,
            bar_y + 5.0,
            Font::Bold,
            10.5,
            (0.09, 0.16, 0.27),
            title,
        );
        self.y = bar_y - 8.0;
    }

    fn subheading(&mut self, title: &str) {
        self.ensure_space(18.0);
        self.text_at(
            MARGIN_X,
            self.y - 9.0,
            Font::Bold,
            9.0,
            (0.20, 0.27, 0.36),
            title,
        );
        self.y -= 13.0;
    }

    fn wrapped_text(
        &mut self,
        text: &str,
        font: Font,
        size: f32,
        indent: f32,
        rgb: (f32, f32, f32),
    ) {
        let avail_w = (CONTENT_W - indent).max(60.0);
        let max_chars = ((avail_w / (size * font.avg_char_width_ratio())) as usize).max(16);
        let line_h = size * 1.32;
        for raw_line in text.split('\n') {
            let trimmed_cr = raw_line.trim_end_matches('\r');
            if trimmed_cr.is_empty() {
                self.gap(line_h * 0.55);
                continue;
            }
            for chunk in wrap_line(trimmed_cr, max_chars) {
                self.ensure_space(line_h);
                self.text_at(MARGIN_X + indent, self.y - size, font, size, rgb, &chunk);
                self.y -= line_h;
            }
        }
    }

    fn kv_line(&mut self, key: &str, value: &str, indent: f32) {
        let prefix = format!("{key}: ");
        let full = format!("{prefix}{value}");
        let avail_w = (CONTENT_W - indent).max(60.0);
        let max_chars = ((avail_w / (8.5 * Font::Mono.avg_char_width_ratio())) as usize).max(20);
        let lines = wrap_line(&full, max_chars);
        let line_h = 11.2;
        for (idx, chunk) in lines.iter().enumerate() {
            self.ensure_space(line_h);
            if idx == 0 {
                let k_w = (prefix.len() as f32) * 8.0 * 0.54;
                let rest = chunk.strip_prefix(&prefix).unwrap_or("");
                self.text_at(
                    MARGIN_X + indent,
                    self.y - 8.2,
                    Font::Bold,
                    8.0,
                    (0.18, 0.24, 0.34),
                    &prefix,
                );
                self.text_at(
                    MARGIN_X + indent + k_w.min(180.0),
                    self.y - 8.2,
                    Font::Mono,
                    7.8,
                    (0.12, 0.14, 0.18),
                    rest,
                );
            } else {
                self.text_at(
                    MARGIN_X + indent + 12.0,
                    self.y - 8.2,
                    Font::Mono,
                    7.8,
                    (0.12, 0.14, 0.18),
                    chunk,
                );
            }
            self.y -= line_h;
        }
    }

    fn finalize(mut self) -> Vec<u8> {
        if !self.cur.is_empty() {
            self.pages.push(self.cur);
        }
        if self.pages.is_empty() {
            self.pages.push(String::new());
        }

        // Stamp subtle page footer on every page.
        let total = self.pages.len();
        let ver = env!("CARGO_PKG_VERSION");
        for (i, page) in self.pages.iter_mut().enumerate() {
            let fy = MARGIN_BOTTOM - 20.0;
            let _ = writeln!(
                page,
                "0.5 w 0.80 0.84 0.88 RG {MARGIN_X:.1} {:.1} m {:.1} {:.1} l S",
                fy + 11.0,
                PAGE_W - MARGIN_X,
                fy + 11.0
            );
            let left = pdf_escape(&format!(
                "VIEWPOINT v{ver} · by me3i  |  Static forensic report (nothing executed)"
            ));
            let right = pdf_escape(&format!("Page {} of {total}", i + 1));
            let _ = writeln!(
                page,
                "BT 0.42 0.47 0.54 rg /F1 7.5 Tf {MARGIN_X:.1} {fy:.1} Td ({left}) Tj ET"
            );
            let _ = writeln!(
                page,
                "BT 0.42 0.47 0.54 rg /F1 7.5 Tf {:.1} {fy:.1} Td ({right}) Tj ET",
                PAGE_W - MARGIN_X - 56.0
            );
        }

        // Assemble PDF 1.4 objects:
        // 1: Catalog, 2: Pages, 3: F1 Helvetica, 4: F2 Helvetica-Bold, 5: F3 Courier
        // Then per page: (content_obj_id, page_obj_id)
        let mut objects: Vec<Vec<u8>> = Vec::with_capacity(5 + total * 2);
        objects.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());

        let mut page_refs = Vec::with_capacity(total);
        for i in 0..total {
            let page_obj_id = 6 + i * 2 + 1;
            page_refs.push(format!("{page_obj_id} 0 R"));
        }
        objects.push(
            format!(
                "<< /Type /Pages /Count {total} /Kids [{}] >>",
                page_refs.join(" ")
            )
            .into_bytes(),
        );
        objects.push(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec());
        objects.push(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>".to_vec());
        objects.push(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>".to_vec());

        for (i, content) in self.pages.into_iter().enumerate() {
            let content_bytes = content.into_bytes();
            let content_id = 6 + i * 2;
            let mut stream_obj =
                format!("<< /Length {} >>\nstream\n", content_bytes.len()).into_bytes();
            stream_obj.extend_from_slice(&content_bytes);
            stream_obj.extend_from_slice(b"\nendstream");
            objects.push(stream_obj);

            let page_obj = format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W:.0} {PAGE_H:.0}] \
                 /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> \
                 /Contents {content_id} 0 R >>"
            );
            objects.push(page_obj.into_bytes());
        }

        let mut out = Vec::with_capacity(16 * 1024);
        out.extend_from_slice(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n");
        let mut offsets = Vec::with_capacity(objects.len() + 1);
        offsets.push(0usize);
        for (idx, body) in objects.iter().enumerate() {
            offsets.push(out.len());
            out.extend_from_slice(format!("{} 0 obj\n", idx + 1).as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\nendobj\n");
        }
        let xref_pos = out.len();
        out.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
        out.extend_from_slice(b"0000000000 65535 f \n");
        for off in offsets.iter().skip(1) {
            out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n",
                objects.len() + 1
            )
            .as_bytes(),
        );
        out
    }
}

/// Render a complete, searchable, multi-page PDF 1.4 forensic report containing
/// every verdict, summary, WHO & WHEN entry, hash, artifact, finding (untruncated),
/// indicator, metadata field, extracted text preview, and unresolved item.
#[must_use]
pub fn render_pdf(report: &InvestigationReport) -> Vec<u8> {
    let mut pdf = PdfBuilder::new();
    let ver = env!("CARGO_PKG_VERSION");

    // Dark-slate title banner
    let banner_h = 68.0;
    let banner_y = pdf.y - banner_h;
    pdf.fill_rect(MARGIN_X, banner_y, CONTENT_W, banner_h, (0.06, 0.09, 0.14));
    pdf.fill_rect(MARGIN_X, banner_y, 5.0, banner_h, (0.34, 0.65, 1.00));
    pdf.text_at(
        MARGIN_X + 16.0,
        banner_y + 46.0,
        Font::Bold,
        15.0,
        (0.93, 0.96, 1.00),
        "VIEWPOINT",
    );
    pdf.text_at(
        MARGIN_X + 112.0,
        banner_y + 47.0,
        Font::Regular,
        8.5,
        (0.60, 0.69, 0.80),
        &format!("v{ver}  ·  by me3i  ·  Investigation Report"),
    );
    let target_label = truncate_ascii(&report.root_name, 78);
    pdf.text_at(
        MARGIN_X + 16.0,
        banner_y + 26.0,
        Font::Bold,
        10.5,
        (0.34, 0.65, 1.00),
        &target_label,
    );
    let started_short: String = report.started_at.chars().take(19).collect();
    pdf.text_at(
        MARGIN_X + 16.0,
        banner_y + 10.0,
        Font::Mono,
        7.3,
        (0.68, 0.74, 0.82),
        &format!(
            "Mode: {} | Started: {started_short}Z | Time: {} ms | Artifacts: {} | Findings: {} | Unresolved: {}",
            report.mode,
            report.duration_ms,
            report.artifacts.len(),
            report.findings.len(),
            report.unresolved.len()
        ),
    );
    pdf.y = banner_y - 12.0;

    // 1. Verdict
    let verdict = compute_verdict(report);
    let verdict_rgb = match verdict.level {
        VerdictLevel::Dangerous => (0.78, 0.16, 0.16),
        VerdictLevel::Suspicious => (0.78, 0.48, 0.06),
        VerdictLevel::Incomplete => (0.20, 0.42, 0.72),
        VerdictLevel::NoThreatsFound => (0.12, 0.56, 0.28),
    };
    pdf.ensure_space(40.0);
    let vy = pdf.y - 22.0;
    pdf.fill_rect(MARGIN_X, vy, CONTENT_W, 22.0, verdict_rgb);
    pdf.text_at(
        MARGIN_X + 10.0,
        vy + 7.0,
        Font::Bold,
        10.5,
        (1.0, 1.0, 1.0),
        &format!(
            "VERDICT: {} {}",
            verdict.level.symbol(),
            verdict.level.label()
        ),
    );
    pdf.y = vy - 8.0;
    for reason in &verdict.reasons {
        pdf.wrapped_text(
            &format!("- {reason}"),
            Font::Regular,
            8.5,
            8.0,
            (0.12, 0.14, 0.18),
        );
    }
    pdf.wrapped_text(
        &verdict.disclaimer,
        Font::Regular,
        7.5,
        8.0,
        (0.40, 0.45, 0.52),
    );

    // 2. Executive Summary
    pdf.section_header("1. Summary");
    pdf.subheading("What is this?");
    pdf.wrapped_text(
        &report.summary.what_is_this,
        Font::Regular,
        8.5,
        8.0,
        (0.10, 0.12, 0.16),
    );
    if !report.summary.what_is_inside.is_empty() {
        pdf.subheading("What is inside?");
        for line in &report.summary.what_is_inside {
            pdf.wrapped_text(
                &format!("- {line}"),
                Font::Regular,
                8.3,
                8.0,
                (0.12, 0.14, 0.18),
            );
        }
    }
    if !report.summary.what_is_suspicious.is_empty() {
        pdf.subheading("What is suspicious?");
        for line in &report.summary.what_is_suspicious {
            pdf.wrapped_text(
                &format!("- {line}"),
                Font::Regular,
                8.3,
                8.0,
                (0.12, 0.14, 0.18),
            );
        }
    }
    if !report.summary.what_could_not_be_opened.is_empty() {
        pdf.subheading("What could not be opened, and why?");
        for line in &report.summary.what_could_not_be_opened {
            pdf.wrapped_text(
                &format!("- {line}"),
                Font::Regular,
                8.3,
                8.0,
                (0.35, 0.30, 0.20),
            );
        }
    }

    // 3. WHO & WHEN
    let who_when = build_who_and_when(report);
    if !who_when.is_empty() {
        pdf.section_header("2. WHO & WHEN (Authorship, Device, Tools, Location & Timeline)");
        for (label, value) in &who_when {
            pdf.kv_line(label, value, 6.0);
        }
    }

    // 4. Root Hashes
    if let Some(root) = report.artifacts.first() {
        pdf.section_header("3. Root Cryptographic Hashes");
        for (alg, val) in [
            ("CRC32", &root.hashes.crc32),
            ("MD5", &root.hashes.md5),
            ("SHA-1", &root.hashes.sha1),
            ("SHA-256", &root.hashes.sha256),
            ("SHA-512", &root.hashes.sha512),
            ("SHA3-256", &root.hashes.sha3_256),
            ("BLAKE2b-256", &root.hashes.blake2b_256),
            ("BLAKE3", &root.hashes.blake3),
        ] {
            pdf.kv_line(alg, val, 6.0);
        }
    }

    // 5. Artifact Tree
    pdf.section_header(&format!(
        "4. Artifact Tree ({} artifacts)",
        report.artifacts.len()
    ));
    for (a, depth) in ordered_artifact_tree(&report.artifacts) {
        let indent = "  ".repeat(depth.min(8));
        let via = a
            .transformation_chain
            .last()
            .map(|s| format!(" [via {}]", s.method))
            .unwrap_or_default();
        let line = format!(
            "{indent}{}  {}  —  {} ({} bytes, entropy {:.3}){via}",
            a.id.0, a.name, a.identification.primary.label, a.size, a.entropy.overall
        );
        pdf.wrapped_text(&line, Font::Mono, 7.6, 6.0, (0.12, 0.14, 0.18));
    }

    // 6. All Findings (untruncated!)
    pdf.section_header(&format!("5. Findings ({} total)", report.findings.len()));
    if report.findings.is_empty() {
        pdf.wrapped_text(
            "No findings recorded.",
            Font::Regular,
            8.5,
            8.0,
            (0.35, 0.40, 0.46),
        );
    } else {
        for f in &report.findings {
            let sev_rgb = match f.severity {
                Severity::Critical | Severity::High => (0.72, 0.12, 0.12),
                Severity::Medium => (0.70, 0.42, 0.04),
                Severity::Low => (0.10, 0.48, 0.24),
                Severity::Info => (0.32, 0.38, 0.46),
            };
            let off = f.offset.map(|o| format!(" @ 0x{o:x}")).unwrap_or_default();
            pdf.ensure_space(30.0);
            pdf.wrapped_text(
                &format!(
                    "[{} | {} | {}] {} — {} ({}{})",
                    f.id,
                    f.severity.to_string().to_uppercase(),
                    f.status,
                    f.title,
                    f.category,
                    f.artifact_id.0,
                    off
                ),
                Font::Bold,
                8.3,
                4.0,
                sev_rgb,
            );
            if !f.description.is_empty() {
                pdf.wrapped_text(&f.description, Font::Regular, 7.9, 14.0, (0.20, 0.24, 0.30));
            }
            if !f.evidence.is_empty() {
                pdf.wrapped_text(
                    &format!("Evidence: {}", f.evidence),
                    Font::Mono,
                    7.4,
                    14.0,
                    (0.10, 0.12, 0.16),
                );
            }
            pdf.hline(
                MARGIN_X + 6.0,
                pdf.y - 1.0,
                CONTENT_W - 12.0,
                (0.88, 0.90, 0.93),
                0.4,
            );
            pdf.gap(5.0);
        }
    }

    // 7. All Indicators
    let total_ind: usize = report.artifacts.iter().map(|a| a.indicators.len()).sum();
    if total_ind > 0 {
        pdf.section_header(&format!("6. Extracted Indicators ({total_ind} total)"));
        for a in &report.artifacts {
            if a.indicators.is_empty() {
                continue;
            }
            pdf.subheading(&format!("{} — {}", a.id.0, a.name));
            for ind in &a.indicators {
                let off = ind
                    .offset
                    .map(|o| format!(" @ 0x{o:x}"))
                    .unwrap_or_default();
                pdf.wrapped_text(
                    &format!("[{}] {}{off}", ind.kind, ind.value),
                    Font::Mono,
                    7.5,
                    10.0,
                    (0.12, 0.14, 0.18),
                );
            }
        }
    }

    // 8. Full Metadata (every artifact, every field)
    let total_meta: usize = report.artifacts.iter().map(|a| a.metadata.len()).sum();
    if total_meta > 0 {
        pdf.section_header(&format!("7. Full Metadata ({total_meta} entries)"));
        for a in &report.artifacts {
            if a.metadata.is_empty() {
                continue;
            }
            pdf.subheading(&format!(
                "{} — {} ({} fields)",
                a.id.0,
                a.name,
                a.metadata.len()
            ));
            for m in &a.metadata {
                let off = m.offset.map(|o| format!(" @0x{o:x}")).unwrap_or_default();
                pdf.kv_line(&format!("{}/{}{off}", m.group, m.key), &m.value, 10.0);
            }
        }
    }

    // 9. Extracted Child Text Previews (decoded payloads, OpenSSL output, UDP streams, spectrogram)
    let previews: Vec<_> = report
        .artifacts
        .iter()
        .filter(|a| {
            a.text_preview
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
        })
        .collect();
    if !previews.is_empty() {
        pdf.section_header(&format!(
            "8. Text Previews & Decoded Output ({})",
            previews.len()
        ));
        for a in previews {
            if let Some(prev) = &a.text_preview {
                pdf.subheading(&format!("{} — {} ({} bytes)", a.id.0, a.name, a.size));
                pdf.wrapped_text(prev, Font::Mono, 7.0, 10.0, (0.12, 0.14, 0.18));
                pdf.gap(4.0);
            }
        }
    }

    // 10. Unresolved Items & Limits
    if !report.unresolved.is_empty() {
        pdf.section_header(&format!(
            "9. Unresolved Items & Limits ({})",
            report.unresolved.len()
        ));
        for u in &report.unresolved {
            let off = u.offset.map(|o| format!(" @ 0x{o:x}")).unwrap_or_default();
            pdf.wrapped_text(
                &format!(
                    "- {} ({}{}): {}",
                    u.artifact_id.0, u.analyzer, off, u.reason
                ),
                Font::Regular,
                8.0,
                8.0,
                (0.35, 0.25, 0.12),
            );
        }
    }

    pdf.finalize()
}

fn pdf_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            '\t' => out.push(' '),
            c if (' '..='~').contains(&c) => out.push(c),
            '·' | '•' => out.push('*'),
            '—' | '–' => out.push('-'),
            '├' | '│' => out.push('|'),
            '└' => out.push('`'),
            '─' => out.push('-'),
            '→' => out.push_str("->"),
            '°' => out.push_str(" deg"),
            '✓' => out.push_str("[OK]"),
            '⚠' | '!' => out.push('!'),
            c if c.is_control() => out.push(' '),
            _ => out.push('?'),
        }
    }
    out
}

fn wrap_line(s: &str, max_chars: usize) -> Vec<String> {
    if s.chars().count() <= max_chars {
        return vec![s.to_string()];
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut cur_len = 0usize;
    for ch in s.chars() {
        if cur_len >= max_chars {
            // Prefer breaking at a recent space if one exists in the second half.
            if let Some(sp) = cur.rfind(' ')
                && sp >= max_chars / 2
            {
                let rest = cur[sp + 1..].to_string();
                cur.truncate(sp);
                out.push(std::mem::take(&mut cur));
                cur = rest;
                cur_len = cur.chars().count();
            } else {
                out.push(std::mem::take(&mut cur));
                cur_len = 0;
            }
        }
        cur.push(ch);
        cur_len += 1;
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn truncate_ascii(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(3)).collect();
        out.push_str("...");
        out
    }
}
