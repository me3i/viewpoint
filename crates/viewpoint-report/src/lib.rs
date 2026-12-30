//! Report generators (JSON, Markdown, self-contained HTML, pure-Rust PDF) and safe artifact exporter.

#![forbid(unsafe_code)]

mod pdf_export;
pub use pdf_export::render_pdf;

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use thiserror::Error;
use viewpoint_core::verdict::{build_who_and_when, compute_verdict};
use viewpoint_core::{ArtifactRecord, InvestigationReport, Severity};

/// Errors produced when rendering or writing reports.
#[derive(Debug, Error)]
pub enum ReportError {
    #[error("JSON serialization failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("I/O error writing {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

/// Render the investigation report as pretty-printed JSON.
pub fn render_json(report: &InvestigationReport) -> Result<String, ReportError> {
    let mut val = serde_json::to_value(report)?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "verdict".to_string(),
            serde_json::to_value(compute_verdict(report))?,
        );
    }
    Ok(serde_json::to_string_pretty(&val)?)
}

/// Render the investigation report as clean, readable Markdown.
#[must_use]
pub fn render_markdown(report: &InvestigationReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# VIEWPOINT Investigation Report");
    let _ = writeln!(out);
    let _ = writeln!(out, "**THE OMNISCIENT EYE. Nothing goes unseen.**");
    let _ = writeln!(out);
    let _ = writeln!(out, "- **Target:** `{}`", md_escape(&report.root_name));
    let _ = writeln!(out, "- **Mode:** `{}`", report.mode);
    let _ = writeln!(out, "- **Started:** `{}`", report.started_at);
    let _ = writeln!(out, "- **Duration:** {} ms", report.duration_ms);
    let _ = writeln!(
        out,
        "- **Artifacts:** {} ({} derived) | **Findings:** {} | **Unresolved:** {}",
        report.artifacts.len(),
        report.artifacts.len().saturating_sub(1),
        report.findings.len(),
        report.unresolved.len()
    );
    let _ = writeln!(out);

    let verdict = compute_verdict(report);
    let _ = writeln!(out, "## Verdict");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "**{} {}**",
        verdict.level.symbol(),
        verdict.level.label()
    );
    let _ = writeln!(out);
    for reason in &verdict.reasons {
        let _ = writeln!(out, "- {}", md_escape(reason));
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "*{}*", md_escape(&verdict.disclaimer));
    let _ = writeln!(out);

    let _ = writeln!(out, "## Summary");
    let _ = writeln!(out);
    let _ = writeln!(out, "### What is this?");
    let _ = writeln!(out, "{}", md_escape(&report.summary.what_is_this));
    let _ = writeln!(out);
    let _ = writeln!(out, "### What is inside?");
    for line in &report.summary.what_is_inside {
        let _ = writeln!(out, "- {}", md_escape(line));
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "### What is suspicious?");
    for line in &report.summary.what_is_suspicious {
        let _ = writeln!(out, "- {}", md_escape(line));
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "### What could not be opened, and why?");
    for line in &report.summary.what_could_not_be_opened {
        let _ = writeln!(out, "- {}", md_escape(line));
    }
    let _ = writeln!(out);

    let who_when = build_who_and_when(report);
    if !who_when.is_empty() {
        let _ = writeln!(out, "## WHO & WHEN");
        let _ = writeln!(out);
        for (label, value) in &who_when {
            let _ = writeln!(out, "- **{}:** {}", md_escape(label), md_escape(value));
        }
        let _ = writeln!(out);
    }

    if let Some(root) = report.artifacts.first() {
        let _ = writeln!(out, "## Root Hashes");
        let _ = writeln!(out);
        let _ = writeln!(out, "| Algorithm | Digest |");
        let _ = writeln!(out, "|---|---|");
        let _ = writeln!(out, "| CRC32 | `{}` |", root.hashes.crc32);
        let _ = writeln!(out, "| MD5 | `{}` |", root.hashes.md5);
        let _ = writeln!(out, "| SHA-1 | `{}` |", root.hashes.sha1);
        let _ = writeln!(out, "| SHA-256 | `{}` |", root.hashes.sha256);
        let _ = writeln!(out, "| SHA-512 | `{}` |", root.hashes.sha512);
        let _ = writeln!(out, "| SHA3-256 | `{}` |", root.hashes.sha3_256);
        let _ = writeln!(out, "| BLAKE2b-256 | `{}` |", root.hashes.blake2b_256);
        let _ = writeln!(out, "| BLAKE3 | `{}` |", root.hashes.blake3);
        let _ = writeln!(out);
    }

    let _ = writeln!(out, "## Artifact Tree");
    let _ = writeln!(out);
    for (a, depth) in ordered_artifact_tree(&report.artifacts) {
        let indent = "  ".repeat(depth);
        let via = a
            .transformation_chain
            .last()
            .map(|s| format!(" via `{}`", s.method))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "{indent}- **{}** `{}` — {} ({} bytes, entropy {:.2}){via}",
            a.id,
            md_escape(&a.name),
            md_escape(&a.identification.primary.label),
            a.size,
            a.entropy.overall
        );
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## Findings");
    let _ = writeln!(out);
    if report.findings.is_empty() {
        let _ = writeln!(out, "No findings recorded.");
    } else {
        let _ = writeln!(
            out,
            "| ID | Severity | Status | Artifact | Offset | Title | Evidence |"
        );
        let _ = writeln!(out, "|---|---|---|---|---|---|---|");
        for f in &report.findings {
            let off = f
                .offset
                .map(|o| format!("0x{o:x}"))
                .unwrap_or_else(|| "-".to_string());
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} | {} |",
                f.id,
                f.severity,
                f.status,
                f.artifact_id,
                off,
                md_escape(&f.title),
                md_escape(&f.evidence)
            );
        }
    }
    let _ = writeln!(out);

    let total_ind: usize = report.artifacts.iter().map(|a| a.indicators.len()).sum();
    if total_ind > 0 {
        let _ = writeln!(out, "## Indicators ({total_ind})");
        let _ = writeln!(out);
        for a in &report.artifacts {
            if a.indicators.is_empty() {
                continue;
            }
            let _ = writeln!(out, "### {} `{}`", a.id, md_escape(&a.name));
            for ind in &a.indicators {
                let off = ind
                    .offset
                    .map(|o| format!(" @ `0x{o:x}`"))
                    .unwrap_or_default();
                let _ = writeln!(
                    out,
                    "- **{}**: `{}`{off}",
                    md_escape(&ind.kind),
                    md_escape(&ind.value)
                );
            }
            let _ = writeln!(out);
        }
    }

    let total_meta: usize = report.artifacts.iter().map(|a| a.metadata.len()).sum();
    if total_meta > 0 {
        let _ = writeln!(out, "## Full Metadata ({total_meta} entries)");
        let _ = writeln!(out);
        for a in &report.artifacts {
            if a.metadata.is_empty() {
                continue;
            }
            let _ = writeln!(out, "### {} `{}`", a.id, md_escape(&a.name));
            let _ = writeln!(out, "| Group | Key | Value | Offset |");
            let _ = writeln!(out, "|---|---|---|---|");
            for m in &a.metadata {
                let off = m
                    .offset
                    .map(|o| format!("0x{o:x}"))
                    .unwrap_or_else(|| "-".to_string());
                let _ = writeln!(
                    out,
                    "| {} | {} | {} | {off} |",
                    md_escape(&m.group),
                    md_escape(&m.key),
                    md_escape(&m.value)
                );
            }
            let _ = writeln!(out);
        }
    }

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
        let _ = writeln!(out, "## Text Previews & Decoded Output");
        let _ = writeln!(out);
        for a in previews {
            if let Some(prev) = &a.text_preview {
                let _ = writeln!(
                    out,
                    "### {} `{}` ({} bytes)",
                    a.id,
                    md_escape(&a.name),
                    a.size
                );
                let _ = writeln!(out, "```text");
                let _ = writeln!(out, "{prev}");
                let _ = writeln!(out, "```");
                let _ = writeln!(out);
            }
        }
    }

    if !report.unresolved.is_empty() {
        let _ = writeln!(out, "## Unresolved Items & Limits");
        let _ = writeln!(out);
        for u in &report.unresolved {
            let _ = writeln!(
                out,
                "- `{}` (`{}`): {}",
                u.artifact_id,
                u.analyzer,
                md_escape(&u.reason)
            );
        }
        let _ = writeln!(out);
    }

    out
}

/// Render a self-contained, strictly HTML-escaped report with zero remote assets.
#[must_use]
pub fn render_html(report: &InvestigationReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "<!DOCTYPE html>");
    let _ = writeln!(out, "<html lang=\"en\"><head><meta charset=\"utf-8\">");
    let _ = writeln!(
        out,
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
    );
    let _ = writeln!(
        out,
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
    );
    let _ = writeln!(
        out,
        "<title>VIEWPOINT — {}</title>",
        html_escape(&report.root_name)
    );
    let _ = writeln!(
        out,
        "<style>
:root{{--crimson:#c0303a;--ink:#14171c;--muted:#5b6472;--border:#d8dde6;--panel:#f7f8fa;--hi:#b42318;--med:#b54708;--low:#067647;}}
@page{{size:A4;margin:14mm;}}
*{{box-sizing:border-box}}
body{{margin:0;padding:24px;font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#eef0f4;color:var(--ink);line-height:1.45;font-size:13px}}
.print-bar{{max-width:860px;margin:0 auto 14px;padding:10px 16px;background:#14171c;color:#f5f7fa;border-left:4px solid var(--crimson);border-radius:6px;display:flex;justify-content:space-between;align-items:center;gap:12px;font-size:12px}}
.print-bar strong{{color:#f4a7b9}}
.print-bar kbd{{background:#262b33;border:1px solid #444c56;border-radius:4px;padding:1px 6px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;color:#fff}}
.sheet{{max-width:860px;margin:0 auto;background:#fff;border:1px solid var(--border);border-radius:6px;padding:28px 32px;box-shadow:0 4px 18px rgba(0,0,0,.08)}}
h1,h2,h3{{margin:0 0 8px;color:var(--ink)}}
h1{{font-size:20px;word-break:break-word}}
h2{{font-size:14px;text-transform:uppercase;letter-spacing:.8px;color:var(--crimson);border-bottom:1px solid var(--border);padding-bottom:4px;margin-top:20px}}
header{{border-top:4px solid var(--crimson);border-bottom:1px solid var(--border);padding:12px 0 14px;margin-bottom:18px}}
.tag{{color:var(--crimson);font-size:11px;font-weight:700;letter-spacing:2px;text-transform:uppercase;margin-bottom:4px}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:14px;margin-bottom:18px}}
.card{{background:var(--panel);border:1px solid var(--border);border-left:3px solid var(--crimson);border-radius:4px;padding:12px 16px;margin-bottom:14px;break-inside:avoid;page-break-inside:avoid}}
table{{width:100%;border-collapse:collapse;background:#fff;border:1px solid var(--border);margin-bottom:18px}}
tr{{break-inside:avoid;page-break-inside:avoid}}
th,td{{padding:6px 9px;border-bottom:1px solid var(--border);text-align:left;vertical-align:top;font-size:12px}}
th{{background:#f0f2f5;color:#2c3340;font-weight:700}}
code,pre{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;word-break:break-all}}
.sev-critical,.sev-high{{color:var(--hi);font-weight:700}}.sev-medium{{color:var(--med);font-weight:600}}.sev-low{{color:var(--low)}}.sev-info{{color:var(--muted)}}
ul{{margin:6px 0;padding-left:20px}}
@media print{{.no-print{{display:none !important}}body{{background:#fff;padding:0}}.sheet{{max-width:none;border:none;border-radius:0;padding:0;box-shadow:none}}}}
</style></head><body>"
    );
    let _ = writeln!(
        out,
        "<div class=\"print-bar no-print\"><div><strong>VIEWPOINT</strong> &mdash; Print-ready forensic report (matches PDF layout)</div><div>Save as PDF: press <kbd>Ctrl</kbd>+<kbd>P</kbd> (or <kbd>Cmd</kbd>+<kbd>P</kbd> on macOS) and choose <strong>Save as PDF</strong></div></div>"
    );
    let _ = writeln!(out, "<main class=\"sheet\">");

    let _ = writeln!(out, "<header>");
    let _ = writeln!(
        out,
        "<div class=\"tag\">VIEWPOINT // THE OMNISCIENT EYE</div>"
    );
    let _ = writeln!(out, "<h1>{}</h1>", html_escape(&report.root_name));
    let _ = writeln!(
        out,
        "<p>Mode: <code>{}</code> &middot; Duration: <code>{} ms</code> &middot; Artifacts: <code>{}</code> &middot; Findings: <code>{}</code> &middot; Unresolved: <code>{}</code></p>",
        report.mode,
        report.duration_ms,
        report.artifacts.len(),
        report.findings.len(),
        report.unresolved.len()
    );
    let _ = writeln!(out, "</header>");

    let verdict = compute_verdict(report);
    let _ = writeln!(out, "<section class=\"card\">");
    let _ = writeln!(
        out,
        "<h2>Verdict: {} {}</h2>",
        html_escape(verdict.level.symbol()),
        html_escape(verdict.level.label())
    );
    let _ = writeln!(out, "<ul>");
    for reason in &verdict.reasons {
        let _ = writeln!(out, "<li>{}</li>", html_escape(reason));
    }
    let _ = writeln!(out, "</ul>");
    let _ = writeln!(out, "<p><em>{}</em></p>", html_escape(&verdict.disclaimer));
    let _ = writeln!(out, "</section>");

    let _ = writeln!(out, "<section class=\"grid\">");
    render_summary_card(
        &mut out,
        "What is this?",
        std::slice::from_ref(&report.summary.what_is_this),
    );
    render_summary_card(&mut out, "What is inside?", &report.summary.what_is_inside);
    render_summary_card(
        &mut out,
        "What is suspicious?",
        &report.summary.what_is_suspicious,
    );
    render_summary_card(
        &mut out,
        "What could not be opened?",
        &report.summary.what_could_not_be_opened,
    );
    let _ = writeln!(out, "</section>");

    let who_when = build_who_and_when(report);
    if !who_when.is_empty() {
        let _ = writeln!(out, "<h2>WHO &amp; WHEN</h2><table><tbody>");
        for (label, value) in &who_when {
            let _ = writeln!(
                out,
                "<tr><th>{}</th><td>{}</td></tr>",
                html_escape(label),
                html_escape(value)
            );
        }
        let _ = writeln!(out, "</tbody></table>");
    }

    if let Some(root) = report.artifacts.first() {
        let _ = writeln!(out, "<h2>Root Hashes</h2><table><tbody>");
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
            let _ = writeln!(
                out,
                "<tr><th>{alg}</th><td><code>{}</code></td></tr>",
                html_escape(val)
            );
        }
        let _ = writeln!(out, "</tbody></table>");
    }

    let _ = writeln!(
        out,
        "<h2>Artifact Tree</h2><table><thead><tr><th>ID</th><th>Name</th><th>Format</th><th>Size</th><th>Entropy</th><th>Method</th></tr></thead><tbody>"
    );
    for (a, depth) in ordered_artifact_tree(&report.artifacts) {
        let pad = "&nbsp;&nbsp;".repeat(depth * 2);
        let method = a
            .transformation_chain
            .last()
            .map(|s| s.method.as_str())
            .unwrap_or("root");
        let _ = writeln!(
            out,
            "<tr><td><code>{}</code></td><td>{pad}<code>{}</code></td><td>{}</td><td>{}</td><td>{:.3}</td><td><code>{}</code></td></tr>",
            html_escape(&a.id.0),
            html_escape(&a.name),
            html_escape(&a.identification.primary.label),
            a.size,
            a.entropy.overall,
            html_escape(method)
        );
    }
    let _ = writeln!(out, "</tbody></table>");

    let _ = writeln!(
        out,
        "<h2>Findings</h2><table><thead><tr><th>ID</th><th>Severity</th><th>Status</th><th>Artifact</th><th>Offset</th><th>Title</th><th>Evidence</th></tr></thead><tbody>"
    );
    for f in &report.findings {
        let sev_class = match f.severity {
            Severity::Critical => "sev-critical",
            Severity::High => "sev-high",
            Severity::Medium => "sev-medium",
            Severity::Low => "sev-low",
            Severity::Info => "sev-info",
        };
        let off = f
            .offset
            .map(|o| format!("0x{o:x}"))
            .unwrap_or_else(|| "-".to_string());
        let _ = writeln!(
            out,
            "<tr><td><code>{}</code></td><td class=\"{sev_class}\">{}</td><td>{}</td><td><code>{}</code></td><td><code>{off}</code></td><td>{}</td><td><code>{}</code></td></tr>",
            html_escape(&f.id),
            f.severity,
            f.status,
            html_escape(&f.artifact_id.0),
            html_escape(&f.title),
            html_escape(&f.evidence)
        );
    }
    let _ = writeln!(out, "</tbody></table>");

    let total_ind: usize = report.artifacts.iter().map(|a| a.indicators.len()).sum();
    if total_ind > 0 {
        let _ = writeln!(
            out,
            "<h2>Indicators ({total_ind})</h2><table><thead><tr><th>Artifact</th><th>Kind</th><th>Value</th><th>Offset</th></tr></thead><tbody>"
        );
        for a in &report.artifacts {
            for ind in &a.indicators {
                let off = ind
                    .offset
                    .map(|o| format!("0x{o:x}"))
                    .unwrap_or_else(|| "-".to_string());
                let _ = writeln!(
                    out,
                    "<tr><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td><td><code>{off}</code></td></tr>",
                    html_escape(&a.id.0),
                    html_escape(&ind.kind),
                    html_escape(&ind.value)
                );
            }
        }
        let _ = writeln!(out, "</tbody></table>");
    }

    let total_meta: usize = report.artifacts.iter().map(|a| a.metadata.len()).sum();
    if total_meta > 0 {
        let _ = writeln!(out, "<h2>Full Metadata ({total_meta} entries)</h2>");
        for a in &report.artifacts {
            if a.metadata.is_empty() {
                continue;
            }
            let _ = writeln!(
                out,
                "<h3>{} — <code>{}</code></h3><table><thead><tr><th>Group</th><th>Key</th><th>Value</th><th>Offset</th></tr></thead><tbody>",
                html_escape(&a.id.0),
                html_escape(&a.name)
            );
            for m in &a.metadata {
                let off = m
                    .offset
                    .map(|o| format!("0x{o:x}"))
                    .unwrap_or_else(|| "-".to_string());
                let _ = writeln!(
                    out,
                    "<tr><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td><td><code>{off}</code></td></tr>",
                    html_escape(&m.group),
                    html_escape(&m.key),
                    html_escape(&m.value)
                );
            }
            let _ = writeln!(out, "</tbody></table>");
        }
    }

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
        let _ = writeln!(out, "<h2>Text Previews &amp; Decoded Output</h2>");
        for a in previews {
            if let Some(prev) = &a.text_preview {
                let _ = writeln!(
                    out,
                    "<div class=\"card\"><h3>{} — <code>{}</code> ({} bytes)</h3><pre>{}</pre></div>",
                    html_escape(&a.id.0),
                    html_escape(&a.name),
                    a.size,
                    html_escape(prev)
                );
            }
        }
    }

    if !report.unresolved.is_empty() {
        let _ = writeln!(out, "<h2>Unresolved Items &amp; Limits</h2><ul>");
        for u in &report.unresolved {
            let _ = writeln!(
                out,
                "<li><code>{}</code> (<code>{}</code>): {}</li>",
                html_escape(&u.artifact_id.0),
                html_escape(&u.analyzer),
                html_escape(&u.reason)
            );
        }
        let _ = writeln!(out, "</ul>");
    }

    let _ = writeln!(out, "</main></body></html>");
    out
}

fn render_summary_card(out: &mut String, title: &str, items: &[String]) {
    let _ = writeln!(
        out,
        "<div class=\"card\"><h3>{}</h3><ul>",
        html_escape(title)
    );
    for item in items {
        let _ = writeln!(out, "<li>{}</li>", html_escape(item));
    }
    let _ = writeln!(out, "</ul></div>");
}

/// Write JSON, Markdown, HTML reports and safely extracted derived artifacts into `out_dir`.
pub fn write_bundle(
    report: &InvestigationReport,
    out_dir: &Path,
) -> Result<Vec<PathBuf>, ReportError> {
    fs::create_dir_all(out_dir).map_err(|source| ReportError::Io {
        path: out_dir.display().to_string(),
        source,
    })?;

    let mut written = Vec::new();
    let json_path = out_dir.join("report.json");
    fs::write(&json_path, render_json(report)?).map_err(|source| ReportError::Io {
        path: json_path.display().to_string(),
        source,
    })?;
    written.push(json_path);

    let md_path = out_dir.join("report.md");
    fs::write(&md_path, render_markdown(report)).map_err(|source| ReportError::Io {
        path: md_path.display().to_string(),
        source,
    })?;
    written.push(md_path);

    let html_path = out_dir.join("report.html");
    fs::write(&html_path, render_html(report)).map_err(|source| ReportError::Io {
        path: html_path.display().to_string(),
        source,
    })?;
    written.push(html_path);

    let pdf_path = out_dir.join("report.pdf");
    fs::write(&pdf_path, render_pdf(report)).map_err(|source| ReportError::Io {
        path: pdf_path.display().to_string(),
        source,
    })?;
    written.push(pdf_path);

    let extracted_dir = out_dir.join("extracted");
    let mut created_extracted = false;
    for a in report.artifacts.iter().skip(1) {
        if let Some(bytes) = &a.retained_bytes {
            if !created_extracted {
                fs::create_dir_all(&extracted_dir).map_err(|source| ReportError::Io {
                    path: extracted_dir.display().to_string(),
                    source,
                })?;
                created_extracted = true;
            }
            let safe_name = format!(
                "{}_{}",
                sanitize_filename(&a.id.0),
                sanitize_filename(&a.name)
            );
            let target = extracted_dir.join(safe_name);
            fs::write(&target, bytes).map_err(|source| ReportError::Io {
                path: target.display().to_string(),
                source,
            })?;
            written.push(target);
        }
    }

    Ok(written)
}

/// Strictly escape untrusted artifact text for HTML output.
#[must_use]
pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c => out.push(c),
        }
    }
    out
}

fn md_escape(input: &str) -> String {
    input
        .replace('|', "\\|")
        .replace('`', "\\`")
        .replace('\n', " ")
        .replace('\r', "")
}

/// Group artifacts by `parent_id` in depth-first order so siblings and descendants render nested.
fn ordered_artifact_tree(artifacts: &[ArtifactRecord]) -> Vec<(&ArtifactRecord, usize)> {
    let mut children_by_parent: BTreeMap<&str, Vec<&ArtifactRecord>> = BTreeMap::new();
    let known_ids: HashSet<&str> = artifacts.iter().map(|a| a.id.0.as_str()).collect();
    let mut roots = Vec::new();
    for a in artifacts {
        match a.parent_id.as_ref() {
            Some(pid) if known_ids.contains(pid.0.as_str()) => {
                children_by_parent
                    .entry(pid.0.as_str())
                    .or_default()
                    .push(a);
            }
            _ => roots.push(a),
        }
    }
    let mut ordered = Vec::with_capacity(artifacts.len());
    let mut visited = HashSet::new();
    for root in roots {
        dfs_artifact_tree(root, 0, &children_by_parent, &mut visited, &mut ordered);
    }
    // Safety fallback for any disconnected cycle.
    for a in artifacts {
        if !visited.contains(a.id.0.as_str()) {
            ordered.push((a, a.depth));
        }
    }
    ordered
}

fn dfs_artifact_tree<'a>(
    node: &'a ArtifactRecord,
    depth: usize,
    children_by_parent: &BTreeMap<&'a str, Vec<&'a ArtifactRecord>>,
    visited: &mut HashSet<&'a str>,
    out: &mut Vec<(&'a ArtifactRecord, usize)>,
) {
    if !visited.insert(node.id.0.as_str()) {
        return;
    }
    out.push((node, depth));
    if let Some(kids) = children_by_parent.get(node.id.0.as_str()) {
        for kid in kids {
            dfs_artifact_tree(kid, depth + 1, children_by_parent, visited, out);
        }
    }
}

/// Sanitize a filename so it can never escape the extraction directory (defeats path traversal).
#[must_use]
pub fn sanitize_filename(name: &str) -> String {
    let stripped = name.replace(['/', '\\', '\0'], "_").replace("..", "_");
    let cleaned: String = stripped
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(96)
        .collect();
    if cleaned.is_empty() || cleaned == "." {
        "artifact.bin".to_string()
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_html_xss_payloads() {
        assert_eq!(
            html_escape("<script>alert('x')</script>"),
            "&lt;script&gt;alert(&#x27;x&#x27;)&lt;/script&gt;"
        );
    }

    #[test]
    fn sanitizes_traversal_filenames() {
        assert!(!sanitize_filename("../../etc/passwd").contains(".."));
        assert!(!sanitize_filename("../../etc/passwd").contains('/'));
        assert_eq!(sanitize_filename(""), "artifact.bin");
    }

    #[test]
    fn renders_json_markdown_html_and_writes_bundle() {
        let engine = viewpoint_core::Engine::new(viewpoint_core::AnalyzerRegistry::new());
        let report = engine.investigate_bytes(
            "<xss>.bin",
            None,
            b"report payload".to_vec(),
            viewpoint_core::InvestigationMode::Default,
            None,
            None,
        );
        let json = render_json(&report).expect("json");
        assert!(json.contains("\"root_name\": \"<xss>.bin\""));

        let md = render_markdown(&report);
        assert!(md.contains("VIEWPOINT"));
        assert!(md.contains("<xss>.bin"));

        let html = render_html(&report);
        assert!(html.contains("default-src 'none'"));
        assert!(!html.contains("<xss>.bin"));
        assert!(html.contains("&lt;xss&gt;.bin"));

        let out_dir = std::env::temp_dir().join(format!("vp_report_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&out_dir);
        let written = write_bundle(&report, &out_dir).expect("write bundle");
        assert!(written.len() >= 4);
        assert!(out_dir.join("report.pdf").exists());
        let pdf_bytes = render_pdf(&report);
        assert!(pdf_bytes.starts_with(b"%PDF-1.4\n"));
        assert!(pdf_bytes.ends_with(b"%%EOF\n"));
        let _ = std::fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn md_escape_escapes_backticks_and_reports_include_all_8_hashes_and_nested_tree() {
        assert_eq!(md_escape("a`b|c\nd"), "a\\`b\\|c d");

        let engine = viewpoint_core::Engine::new(viewpoint_core::AnalyzerRegistry::new());
        let mut report = engine.investigate_bytes(
            "root.bin",
            None,
            b"root payload".to_vec(),
            viewpoint_core::InvestigationMode::Default,
            None,
            None,
        );
        let mut child1 = report.artifacts[0].clone();
        child1.id = viewpoint_core::ArtifactId("A0002".to_string());
        child1.parent_id = Some(viewpoint_core::ArtifactId("A0001".to_string()));
        child1.name = "child1.bin".to_string();
        child1.depth = 1;

        let mut child2 = report.artifacts[0].clone();
        child2.id = viewpoint_core::ArtifactId("A0003".to_string());
        child2.parent_id = Some(viewpoint_core::ArtifactId("A0001".to_string()));
        child2.name = "child2.bin".to_string();
        child2.depth = 1;

        let mut grandchild = report.artifacts[0].clone();
        grandchild.id = viewpoint_core::ArtifactId("A0004".to_string());
        grandchild.parent_id = Some(viewpoint_core::ArtifactId("A0002".to_string()));
        grandchild.name = "grandchild.bin".to_string();
        grandchild.depth = 2;

        // Intentionally store in BFS order: A0001, A0002, A0003, A0004.
        report.artifacts.push(child1);
        report.artifacts.push(child2);
        report.artifacts.push(grandchild);

        let md = render_markdown(&report);
        let html = render_html(&report);
        for alg in [
            "CRC32",
            "MD5",
            "SHA-1",
            "SHA-256",
            "SHA-512",
            "SHA3-256",
            "BLAKE2b-256",
            "BLAKE3",
        ] {
            assert!(md.contains(alg), "markdown missing hash {alg}");
            assert!(html.contains(alg), "html missing hash {alg}");
        }

        // DFS tree order puts grandchild (A0004) under child1 (A0002) BEFORE child2 (A0003).
        let md_pos_c1 = md.find("A0002").expect("A0002 in md");
        let md_pos_gc = md.find("A0004").expect("A0004 in md");
        let md_pos_c2 = md.find("A0003").expect("A0003 in md");
        assert!(md_pos_c1 < md_pos_gc && md_pos_gc < md_pos_c2);

        let html_pos_c1 = html.find("A0002").expect("A0002 in html");
        let html_pos_gc = html.find("A0004").expect("A0004 in html");
        let html_pos_c2 = html.find("A0003").expect("A0003 in html");
        assert!(html_pos_c1 < html_pos_gc && html_pos_gc < html_pos_c2);
    }

    #[test]
    fn json_markdown_and_html_reports_include_verdict() {
        let engine = viewpoint_core::Engine::new(viewpoint_core::AnalyzerRegistry::new());
        let report = engine.investigate_bytes(
            "clean.txt",
            None,
            b"hello world\n".to_vec(),
            viewpoint_core::InvestigationMode::Default,
            None,
            None,
        );
        let json_str = render_json(&report).expect("json");
        let parsed: serde_json::Value = serde_json::from_str(&json_str).expect("parse json");
        assert_eq!(parsed["verdict"]["level"], "no_threats_found");
        assert!(parsed["verdict"]["reasons"].is_array());
        assert!(parsed["verdict"]["disclaimer"].is_string());

        let md = render_markdown(&report);
        assert!(md.contains("## Verdict"));
        assert!(md.contains("NO THREATS FOUND"));

        let html = render_html(&report);
        assert!(html.contains("Verdict:"));
        assert!(html.contains("NO THREATS FOUND"));
    }
}
