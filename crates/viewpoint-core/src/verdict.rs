//! Evidence-based safety verdicts, plain-English finding explanations, next steps, and flag extraction.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::brand::NOT_AN_ANTIVIRUS;
use crate::model::{Finding, FormatCategory, InvestigationReport, Severity};
use crate::strings::find_flags;

/// High-level evidence-based verdict. Never claims a file is "safe".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictLevel {
    Dangerous,
    Suspicious,
    Incomplete,
    NoThreatsFound,
}

impl VerdictLevel {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Dangerous => "DANGEROUS",
            Self::Suspicious => "SUSPICIOUS",
            Self::Incomplete => "INCOMPLETE CHECK",
            Self::NoThreatsFound => "NO THREATS FOUND",
        }
    }

    #[must_use]
    pub fn symbol(self) -> &'static str {
        match self {
            Self::Dangerous => "[!!]",
            Self::Suspicious => "[!]",
            Self::Incomplete => "[?]",
            Self::NoThreatsFound => "[ok]",
        }
    }
}

/// Complete verdict with reasons and non-antivirus disclaimer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verdict {
    pub level: VerdictLevel,
    pub reasons: Vec<String>,
    pub disclaimer: String,
}

/// Compute an evidence-based verdict from an `InvestigationReport`.
///
/// Rules:
/// - `DANGEROUS` requires concrete high-risk threat evidence:
///   - Office macros with auto-run triggers
///   - PDF `/Launch`, `/JavaScript`, `/JS`, `/OpenAction`, or `/AA` actions
///   - Executable disguised by a misleading file extension
///   - Archive bomb / extreme compression ratio
///   - Path traversal entry names in an archive
///   - Critical-severity findings
/// - A flag token or hidden data alone is NEVER `DANGEROUS`.
/// - Clean files with only Info/Low observations get `NO THREATS FOUND`.
#[must_use]
pub fn compute_verdict(report: &InvestigationReport) -> Verdict {
    let mut danger_reasons: Vec<String> = Vec::new();
    let mut suspicious_reasons: Vec<String> = Vec::new();

    // 1. Disguised executable: root artifact is an executable whose extension claims otherwise.
    if let Some(root) = report.artifacts.first()
        && root.identification.primary.category == FormatCategory::Executable
        && let Some(mismatch) = &root.identification.extension_mismatch
    {
        push_unique(
            &mut danger_reasons,
            format!("Executable disguised by extension ({mismatch})"),
        );
    }

    // 2. Inspect findings for concrete threat evidence.
    for f in &report.findings {
        let title_lc = f.title.to_ascii_lowercase();
        let desc_lc = f.description.to_ascii_lowercase();
        let ev_lc = f.evidence.to_ascii_lowercase();

        // Flags alone are informational for the analyst/CTF player, never DANGEROUS or SUSPICIOUS.
        if title_lc.contains("flag-like") || title_lc.contains("flag pattern") {
            continue;
        }

        // Critical findings always escalate to DANGEROUS.
        if f.severity == Severity::Critical {
            push_unique(&mut danger_reasons, format!("{}: {}", f.title, f.evidence));
            continue;
        }

        // Office macros with auto-run triggers.
        // Only escalate when severity is at least High (an Info finding saying
        // "No auto-run or launch/download trigger detected" must never match).
        let is_macro = title_lc.contains("macro") || desc_lc.contains("macro");
        let is_autorun = f.severity >= Severity::High
            && (title_lc.contains("auto-run")
                || title_lc.contains("autorun")
                || desc_lc.contains("auto-run")
                || desc_lc.contains("autorun")
                || desc_lc.contains("autoopen")
                || desc_lc.contains("autoexec")
                || desc_lc.contains("document_open")
                || desc_lc.contains("workbook_open")
                || ev_lc.contains("autoopen")
                || ev_lc.contains("autoexec")
                || ev_lc.contains("document_open")
                || ev_lc.contains("workbook_open"));
        if is_macro && is_autorun {
            push_unique(
                &mut danger_reasons,
                "Office document contains macro code with auto-run behavior".to_string(),
            );
            continue;
        }

        // Any Office file containing macros (legacy or OOXML/ODF) is at least SUSPICIOUS:
        // macros can run code when enabled.
        let is_macro_present = is_macro
            && !title_lc.contains("no macro")
            && (title_lc.contains("macro container")
                || title_lc.contains("vba macro")
                || title_lc.contains("office macro")
                || title_lc.contains("macro source"));
        if is_macro_present {
            push_unique(
                &mut suspicious_reasons,
                format!(
                    "Office file contains macros, which can run code ({})",
                    f.title
                ),
            );
            continue;
        }

        // PDF dangerous actions (/Launch, /JavaScript, /JS, /OpenAction, /AA).
        // Verdict depends on what the action actually does: a view destination or Info-only
        // observation is never a threat.
        if title_lc.starts_with("pdf ")
            && !title_lc.contains("view destination")
            && f.severity > Severity::Info
            && (title_lc.contains("launch")
                || title_lc.contains("javascript")
                || title_lc.contains(" /js")
                || (f.severity >= Severity::High
                    && (title_lc.contains("openaction")
                        || title_lc.contains(" /aa")
                        || title_lc.contains("automatic action"))))
        {
            push_unique(
                &mut danger_reasons,
                format!("Active PDF threat: {}", f.title),
            );
            continue;
        }

        // Archive bombs / extreme compression ratios.
        if title_lc.contains("bomb")
            || title_lc.contains("compression ratio")
            || desc_lc.contains("compression bomb")
        {
            push_unique(
                &mut danger_reasons,
                format!("Archive bomb risk detected: {}", f.title),
            );
            continue;
        }

        // Archive path traversal entries.
        if title_lc.contains("path traversal") || desc_lc.contains("path traversal") {
            push_unique(
                &mut danger_reasons,
                format!("Archive attempts path traversal (zip-slip): {}", f.title),
            );
            continue;
        }

        // Non-dangerous suspicious evidence.
        let is_benign = is_benign_hidden_data_title(&title_lc)
            && !(title_lc.contains("comment") && f.severity >= Severity::High);
        if is_benign {
            if f.severity >= Severity::Medium {
                push_unique(
                    &mut suspicious_reasons,
                    format!("Hidden or appended data found ({})", f.title),
                );
            }
            continue;
        }

        if f.severity >= Severity::Medium {
            push_unique(&mut suspicious_reasons, f.title.clone());
        }
    }

    // 3. Fail closed: ANY unresolved item or hit limit prevents NO THREATS FOUND
    //    unless a worse verdict (DANGEROUS or SUSPICIOUS) already applies.
    let mut uninspected_reasons: Vec<String> = Vec::new();
    for u in &report.unresolved {
        let r_lc = u.reason.to_ascii_lowercase();
        if r_lc.contains("bomb") || (r_lc.contains("ratio") && r_lc.contains("exceed")) {
            push_unique(
                &mut danger_reasons,
                "Decompression stopped by archive bomb protection".to_string(),
            );
        }
        push_unique(
            &mut uninspected_reasons,
            format!("Not checked: {}", u.reason),
        );
    }
    for lim in &report.limits_hit {
        push_unique(&mut uninspected_reasons, format!("Limit hit: {lim}"));
    }

    // 4. Encrypted/unreadable findings where inner active content could not be inspected.
    for f in &report.findings {
        if f.status == crate::model::EvidenceStatus::Decoded {
            continue;
        }
        let t_lc = f.title.to_ascii_lowercase();
        let d_lc = f.description.to_ascii_lowercase();
        if t_lc.contains("encrypted")
            && (d_lc.contains("password")
                || d_lc.contains("cannot be")
                || d_lc.contains("could not")
                || d_lc.contains("unreadable"))
        {
            push_unique(
                &mut uninspected_reasons,
                format!("Not checked: {} ({})", f.title, f.evidence),
            );
        }
    }

    let has_depth_limit = report.limits_hit.iter().any(|l| {
        let lc = l.to_ascii_lowercase();
        lc.contains("depth") || lc.contains("decode chain")
    });

    if !danger_reasons.is_empty() {
        danger_reasons.truncate(6);
        Verdict {
            level: VerdictLevel::Dangerous,
            reasons: danger_reasons,
            disclaimer: NOT_AN_ANTIVIRUS.to_string(),
        }
    } else if has_depth_limit && !uninspected_reasons.is_empty() {
        uninspected_reasons.extend(suspicious_reasons);
        uninspected_reasons.truncate(6);
        Verdict {
            level: VerdictLevel::Incomplete,
            reasons: uninspected_reasons,
            disclaimer: NOT_AN_ANTIVIRUS.to_string(),
        }
    } else if !suspicious_reasons.is_empty() {
        suspicious_reasons.truncate(6);
        Verdict {
            level: VerdictLevel::Suspicious,
            reasons: suspicious_reasons,
            disclaimer: NOT_AN_ANTIVIRUS.to_string(),
        }
    } else if !uninspected_reasons.is_empty() {
        uninspected_reasons.truncate(6);
        Verdict {
            level: VerdictLevel::Incomplete,
            reasons: uninspected_reasons,
            disclaimer: NOT_AN_ANTIVIRUS.to_string(),
        }
    } else {
        Verdict {
            level: VerdictLevel::NoThreatsFound,
            reasons: vec![
                "No dangerous actions, disguised executables, archive bombs, or path traversal detected."
                    .to_string(),
            ],
            disclaimer: NOT_AN_ANTIVIRUS.to_string(),
        }
    }
}

fn is_benign_hidden_data_title(title_lc: &str) -> bool {
    title_lc.contains("trailing data")
        || title_lc.contains("lsb")
        || title_lc.contains("bit plane")
        || title_lc.contains("hidden ascii payload")
        || title_lc.contains("text chunk")
        || title_lc.contains("comment")
}

/// Explain a single finding in one plain sentence with a suggested next step.
#[must_use]
pub fn explain_finding(finding: &Finding) -> (String, String) {
    let t = finding.title.to_ascii_lowercase();
    let d = finding.description.to_ascii_lowercase();

    if t.contains("flag-like") || t.contains("flag pattern") {
        (
            "A text pattern that looks like a CTF flag was found inside this file.".to_string(),
            "Verify the flag string shown in the FLAGS FOUND section.".to_string(),
        )
    } else if t.contains("macro")
        && finding.severity >= Severity::High
        && (t.contains("auto-run") || d.contains("auto-run") || d.contains("autoopen"))
    {
        (
            "This Office document contains macro code configured to run automatically when opened.".to_string(),
            "Do not open it in Office; inspect the extracted macro text in an isolated environment.".to_string(),
        )
    } else if t.contains("macro") {
        (
            "This Office document contains embedded macro code that can run actions if enabled."
                .to_string(),
            "Keep macros disabled and review the extracted Office files before trusting it."
                .to_string(),
        )
    } else if t.starts_with("pdf ")
        && (t.contains("launch") || t.contains("javascript") || t.contains(" /js"))
    {
        (
            "This PDF includes an action that can run JavaScript or launch an external program.".to_string(),
            "Do not open it in a PDF viewer with scripts enabled; inspect the PDF objects statically.".to_string(),
        )
    } else if t.starts_with("pdf ") && t.contains("view destination") {
        (
            "Sets the initial page view or zoom when the PDF is opened.".to_string(),
            String::new(),
        )
    } else if t.starts_with("pdf ") && t.contains("external action") {
        (
            "This PDF automatically opens an external link or remote document when triggered."
                .to_string(),
            "Verify the destination URL or file before opening this PDF.".to_string(),
        )
    } else if t.starts_with("pdf ") && t.contains("/uri") {
        ("Contains external web link(s).".to_string(), String::new())
    } else if t.starts_with("pdf ")
        && (t.contains("openaction") || t.contains(" /aa"))
        && finding.severity <= Severity::Info
    {
        (
            "Defines an informational PDF action dictionary (no active script or launch detected)."
                .to_string(),
            String::new(),
        )
    } else if t.starts_with("pdf ") && (t.contains("openaction") || t.contains(" /aa")) {
        (
            "This PDF is set up to trigger an active action as soon as it is opened.".to_string(),
            "Inspect the referenced PDF object before opening the document.".to_string(),
        )
    } else if t.contains("path traversal") {
        (
            "An archive entry tries to write outside the destination folder using '../' or an absolute path.".to_string(),
            "Do not extract this archive with an unsafe tool; inspect the listed entries inside VIEWPOINT.".to_string(),
        )
    } else if t.contains("bomb") || t.contains("compression ratio") {
        (
            "This archive expands to an unusually large size that could fill disk or memory."
                .to_string(),
            "Do not decompress it blindly; inspect its metadata and entry list first.".to_string(),
        )
    } else if t.contains("extension mismatch") {
        (
            "The file's real contents do not match its filename extension.".to_string(),
            "Confirm the real file type shown under Type before opening or sharing it.".to_string(),
        )
    } else if t.contains("polyglot") {
        (
            "This file is formatted so two different programs can read it as different file types."
                .to_string(),
            "Review both detected formats and all extracted child artifacts.".to_string(),
        )
    } else if t.contains("trailing data") {
        (
            "Extra bytes were appended past the normal end of this file.".to_string(),
            "Check the extracted trailing artifact in Contents or Hex view.".to_string(),
        )
    } else if t.contains("bit plane") || t.contains("hidden ascii payload") || t.contains("lsb") {
        (
            "Readable data was recovered from low-order image bits (common in steganography)."
                .to_string(),
            "Inspect the extracted text preview and check for hidden messages or flags."
                .to_string(),
        )
    } else if t.contains("writable+executable") || t.contains("executable stack") {
        (
            "This binary marks memory as both writable and executable, which weakens exploit protections.".to_string(),
            "Treat the binary with caution and inspect its sections and imports.".to_string(),
        )
    } else if t.contains("pem private key") {
        (
            "A cryptographic private key block was found in plaintext inside the file.".to_string(),
            "Avoid sharing this file publicly and rotate the key if it is real.".to_string(),
        )
    } else if t.contains("secret") || t.contains("credential") || t.contains("jwt") {
        (
            "Text resembling a password, API key, token, or login credential was found."
                .to_string(),
            "Verify whether it is sensitive or a test value; rotate real credentials immediately."
                .to_string(),
        )
    } else if t.contains("encrypted") {
        (
            "Part or all of this file is encrypted and cannot be read without the right key or password.".to_string(),
            "Provide the password if known, or note it as unreadable without credentials.".to_string(),
        )
    } else if t.contains("crc mismatch") || t.contains("overflow") || t.contains("zero-dimension") {
        (
            "The file structure contains a damaged checksum or invalid header value.".to_string(),
            "Check whether the file was corrupted during transfer or deliberately altered."
                .to_string(),
        )
    } else if t.contains("decoded") || t.contains("decompressed") {
        (
            "Encoded or compressed data was automatically unpacked into a readable child artifact."
                .to_string(),
            "Inspect the unpacked child artifact in the INSIDE section.".to_string(),
        )
    } else if t.contains("entropy") {
        (
            "This data looks highly random, which usually means it is compressed or encrypted."
                .to_string(),
            "Check for encryption headers or embedded archives; run --deep for XOR checks."
                .to_string(),
        )
    } else if t.contains("embedded") {
        (
            "Another file format was detected hidden inside this file's bytes.".to_string(),
            "Review the extracted child artifact in Contents or export the report with --out."
                .to_string(),
        )
    } else {
        (
            clean_one_sentence(&finding.description),
            "Inspect this artifact's details in the Structure or Hex view if relevant.".to_string(),
        )
    }
}

/// Collect unique, validated flag strings across all artifacts and findings in a report.
#[must_use]
pub fn collect_flags(report: &InvestigationReport) -> Vec<String> {
    let mut flags = Vec::new();
    let mut seen = HashSet::new();

    for art in &report.artifacts {
        for ind in &art.indicators {
            if ind.kind == "flag_pattern" && seen.insert(ind.value.clone()) {
                flags.push(ind.value.clone());
            }
        }
        if let Some(preview) = &art.text_preview {
            for fl in find_flags(preview) {
                if seen.insert(fl.clone()) {
                    flags.push(fl);
                }
            }
        }
    }
    for f in &report.findings {
        for fl in find_flags(&f.evidence) {
            if seen.insert(fl.clone()) {
                flags.push(fl);
            }
        }
    }
    flags
}

/// Produce practical, beginner-friendly next steps for the whole report.
#[must_use]
pub fn suggested_next_steps(
    report: &InvestigationReport,
    verdict: &Verdict,
    flags: &[String],
) -> Vec<String> {
    let mut steps = Vec::new();
    match verdict.level {
        VerdictLevel::Dangerous => {
            steps.push("Do not open or run this file directly on your main computer.".to_string());
            steps.push(
                "Review the exact findings below or inspect them in an isolated sandbox."
                    .to_string(),
            );
        }
        VerdictLevel::Suspicious => {
            steps.push(
                "Review the highlighted findings below before opening or sharing this file."
                    .to_string(),
            );
        }
        VerdictLevel::Incomplete => {
            steps.push(
                "Some macros, active content, or container contents could not be inspected; do not treat this file as clean."
                    .to_string(),
            );
        }
        VerdictLevel::NoThreatsFound => {
            steps.push(
                "No known threat patterns stood out, though static checks cannot guarantee safety."
                    .to_string(),
            );
        }
    }
    if !flags.is_empty() {
        steps.push(format!(
            "Found {} flag candidate(s) — check the FLAGS FOUND section.",
            flags.len()
        ));
    }
    if report.artifacts.len() > 1 {
        steps.push(
            "Inspect extracted child artifacts in the Contents tree or save them with --out <dir>."
                .to_string(),
        );
    }
    if !report.limits_hit.is_empty() && report.mode == crate::model::InvestigationMode::Default {
        steps.push("Some limits were reached; re-run with --deep for larger budgets.".to_string());
    }
    steps
}

fn clean_one_sentence(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return "See the technical evidence for this finding.".to_string();
    }
    let first = trimmed.split('\n').next().unwrap_or(trimmed).trim();
    if first.ends_with('.') || first.ends_with('!') || first.ends_with('?') {
        first.to_string()
    } else {
        format!("{first}.")
    }
}

fn push_unique(vec: &mut Vec<String>, item: String) {
    if !vec.contains(&item) {
        vec.push(item);
    }
}

/// Build a unified, strictly evidence-backed "WHO & WHEN" authorship/provenance/timeline
/// summary from metadata already extracted on the report's artifacts.
/// Absent fields are omitted; nothing is guessed or defaulted.
#[must_use]
pub fn build_who_and_when(report: &InvestigationReport) -> Vec<(String, String)> {
    let mut authors = Vec::new();
    let mut orgs = Vec::new();
    let mut devices = Vec::new();
    let mut tools = Vec::new();
    let mut gps = Vec::new();
    let mut timestamps = Vec::new();
    let mut revisions = Vec::new();

    for art in &report.artifacts {
        for m in &art.metadata {
            let g = m.group.as_str();
            let k = m.key.as_str();
            let v = m.value.trim();
            if v.is_empty() {
                continue;
            }
            match (g, k) {
                (
                    "office" | "pdf_info" | "pdf" | "epub" | "exif" | "iptc" | "flac" | "ogg",
                    "author" | "initial_creator" | "last_modified_by" | "printed_by" | "Artist"
                    | "CameraOwnerName" | "By-line" | "artist",
                ) => push_unique(&mut authors, format!("{k}: {v}")),
                (
                    "office" | "office_custom" | "pe_version",
                    "company" | "manager" | "company_name",
                ) => push_unique(&mut orgs, format!("{k}: {v}")),
                (
                    "exif",
                    "Make" | "Model" | "BodySerialNumber" | "LensModel" | "LensSerialNumber"
                    | "HostComputer",
                ) => push_unique(&mut devices, format!("{k}: {v}")),
                ("exif", "Software")
                | ("office", "application" | "template")
                | ("pdf_info", "creator" | "producer")
                | (
                    "xmp",
                    "xmp:CreatorTool" | "stEvt:softwareAgent" | "pdf:Producer" | "GIMP:Version",
                )
                | ("elf", "compiler_comment")
                | ("pe", "linker_version") => push_unique(&mut tools, v.to_string()),
                (
                    "exif_gps",
                    "GPSLatitude" | "GPSLongitude" | "GPSAltitude" | "GPSTimeStamp"
                    | "GPSDateStamp",
                )
                | ("isobmff_gps", "iso6709") => push_unique(&mut gps, format!("{k}: {v}")),
                (
                    "office" | "pdf_info" | "exif" | "iptc" | "image" | "pe" | "xmp",
                    "created"
                    | "modified"
                    | "last_printed"
                    | "creation_date"
                    | "mod_date"
                    | "DateTime"
                    | "DateTimeOriginal"
                    | "CreateDate"
                    | "DateCreated"
                    | "DigitalCreationDate"
                    | "timestamp"
                    | "build_timestamp"
                    | "xmp:CreateDate"
                    | "xmp:ModifyDate"
                    | "stEvt:when",
                ) => push_unique(&mut timestamps, format!("{k}: {v}")),
                ("office" | "pdf", "revision" | "revisions") => {
                    push_unique(&mut revisions, format!("{g} {k}: {v}"))
                }
                _ => {}
            }
        }
    }

    let mut out = Vec::new();
    if !authors.is_empty() {
        out.push(("Who".to_string(), authors.join(" | ")));
    }
    if !orgs.is_empty() {
        out.push(("Org".to_string(), orgs.join(" | ")));
    }
    if !devices.is_empty() {
        out.push(("Device".to_string(), devices.join(" | ")));
    }
    if !tools.is_empty() {
        let preview = if tools.len() > 6 {
            let first: Vec<&str> = tools.iter().take(6).map(String::as_str).collect();
            format!("{} (+{} more)", first.join(" -> "), tools.len() - 6)
        } else {
            tools.join(" -> ")
        };
        out.push(("Tools".to_string(), preview));
    }
    if !gps.is_empty() {
        out.push(("GPS".to_string(), gps.join(", ")));
    }
    if !timestamps.is_empty() {
        timestamps.sort();
        let preview = if timestamps.len() > 6 {
            let first: Vec<&str> = timestamps.iter().take(6).map(String::as_str).collect();
            format!("{} (+{} more)", first.join(" | "), timestamps.len() - 6)
        } else {
            timestamps.join(" | ")
        };
        out.push(("When".to_string(), preview));
    }
    if !revisions.is_empty() {
        out.push(("Revs".to_string(), revisions.join(", ")));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{AnalyzerRegistry, Engine};
    use crate::model::{Confidence, EvidenceStatus, InvestigationMode};

    fn base_report(name: &str, bytes: &[u8]) -> InvestigationReport {
        Engine::new(AnalyzerRegistry::new()).investigate_bytes(
            name,
            None,
            bytes.to_vec(),
            InvestigationMode::Default,
            None,
            None,
        )
    }

    fn push_finding(
        report: &mut InvestigationReport,
        title: &str,
        severity: Severity,
        desc: &str,
        ev: &str,
    ) {
        report.findings.push(Finding {
            id: format!("F{:04}", report.findings.len() + 1),
            artifact_id: report.artifacts[0].id.clone(),
            title: title.to_string(),
            category: "test".to_string(),
            severity,
            confidence: Confidence::High,
            status: EvidenceStatus::Confirmed,
            description: desc.to_string(),
            evidence: ev.to_string(),
            offset: Some(0),
            extraction_ref: None,
            analyzer: "test".to_string(),
        });
    }

    #[test]
    fn clean_file_gets_no_threats_found_and_never_says_safe() {
        let report = base_report("notes.txt", b"Just some friendly meeting notes.\n");
        let v = compute_verdict(&report);
        assert_eq!(v.level, VerdictLevel::NoThreatsFound);
        assert!(!v.level.label().to_ascii_lowercase().contains("safe"));
        assert!(
            v.disclaimer
                .to_ascii_lowercase()
                .contains("not an antivirus")
        );
    }

    #[test]
    fn flag_alone_is_not_dangerous_or_suspicious() {
        let report = base_report("challenge.txt", b"Here you go: CTFlearn{not_a_threat}\n");
        let v = compute_verdict(&report);
        assert_eq!(v.level, VerdictLevel::NoThreatsFound);
        let flags = collect_flags(&report);
        assert_eq!(flags, vec!["CTFlearn{not_a_threat}"]);
    }

    #[test]
    fn hidden_data_alone_is_not_dangerous() {
        let mut report = base_report("photo.png", b"\x89PNG\r\n\x1a\n");
        push_finding(
            &mut report,
            "Trailing data appended after PNG IEND",
            Severity::Medium,
            "Extra bytes after image trailer",
            "128 bytes",
        );
        let v = compute_verdict(&report);
        assert_eq!(v.level, VerdictLevel::Suspicious);
        assert_ne!(v.level, VerdictLevel::Dangerous);
    }

    #[test]
    fn macro_autorun_pdf_js_bomb_traversal_and_disguised_exe_are_dangerous() {
        // 1. Macro auto-run
        let mut r = base_report("invoice.docm", b"PK\x03\x04");
        push_finding(
            &mut r,
            "Office macro container detected (vbaProject.bin)",
            Severity::High,
            "Contains AutoOpen macro trigger",
            "AutoOpen",
        );
        assert_eq!(compute_verdict(&r).level, VerdictLevel::Dangerous);

        // 2. PDF JavaScript / Launch
        let mut r = base_report("doc.pdf", b"%PDF-1.7");
        push_finding(
            &mut r,
            "PDF /JavaScript action present",
            Severity::High,
            "Contains script",
            "/JavaScript",
        );
        assert_eq!(compute_verdict(&r).level, VerdictLevel::Dangerous);

        // 3. Archive bomb
        let mut r = base_report("big.zip", b"PK\x03\x04");
        push_finding(
            &mut r,
            "Potential ZIP bomb compression ratio",
            Severity::High,
            "Extreme compression ratio",
            "20000x",
        );
        assert_eq!(compute_verdict(&r).level, VerdictLevel::Dangerous);

        // 4. Path traversal
        let mut r = base_report("evil.tar", b"ustar");
        push_finding(
            &mut r,
            "TAR path traversal entry name",
            Severity::High,
            "Entry escapes directory",
            "../../etc/passwd",
        );
        assert_eq!(compute_verdict(&r).level, VerdictLevel::Dangerous);

        // 5. Executable disguised by extension
        let r = base_report(
            "vacation.jpg",
            b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        );
        assert_eq!(compute_verdict(&r).level, VerdictLevel::Dangerous);
        assert!(
            r.findings.iter().any(|f| f.severity >= Severity::High),
            "disguised executable must emit at least a HIGH finding"
        );
    }

    #[test]
    fn pdf_openaction_view_destination_is_not_dangerous_and_not_automatic_action() {
        let mut r = base_report("certificate.pdf", b"%PDF-1.4\n%%EOF");
        push_finding(
            &mut r,
            "PDF /OpenAction view destination",
            Severity::Info,
            "/OpenAction at offset 0x20 resolves to: view destination.",
            "/OpenAction",
        );
        let v = compute_verdict(&r);
        assert_eq!(v.level, VerdictLevel::NoThreatsFound);
        let (plain, _next) = explain_finding(&r.findings[0]);
        assert!(
            !plain
                .to_ascii_lowercase()
                .contains("triggers an automatic action"),
            "view destination explanation must not claim automatic action: {plain}"
        );
        assert!(
            !plain
                .to_ascii_lowercase()
                .contains("trigger an automatic action"),
            "view destination explanation must not claim automatic action: {plain}"
        );
        assert!(
            plain.to_ascii_lowercase().contains("view")
                || plain.to_ascii_lowercase().contains("page"),
            "expected view destination explanation, got: {plain}"
        );
    }

    #[test]
    fn disguised_macho_and_wasm_are_dangerous() {
        let macho = base_report("vacation.jpg", b"\xCF\xFA\xED\xFE\x07\x00\x00\x01");
        assert_eq!(compute_verdict(&macho).level, VerdictLevel::Dangerous);

        let wasm = base_report("resume.pdf", b"\x00asm\x01\x00\x00\x00");
        assert_eq!(compute_verdict(&wasm).level, VerdictLevel::Dangerous);
    }

    #[test]
    fn high_severity_comment_finding_is_not_swallowed_and_no_tui_box_wording() {
        let mut r = base_report("doc.txt", b"FLAG{check_wording}\n");
        let flag_f = r
            .findings
            .iter()
            .find(|f| f.title.to_ascii_lowercase().contains("flag-like"))
            .expect("flag finding");
        let (_, next) = explain_finding(flag_f);
        assert!(!next.contains("box above"));
        let steps = suggested_next_steps(&r, &compute_verdict(&r), &["FLAG{check_wording}".into()]);
        assert!(steps.iter().all(|s| !s.contains("box above")));

        push_finding(
            &mut r,
            "Malicious script in comment field",
            Severity::High,
            "Suspicious payload",
            "eval()",
        );
        let v = compute_verdict(&r);
        assert_eq!(v.level, VerdictLevel::Suspicious);
        assert!(
            v.reasons
                .iter()
                .any(|reason| reason == "Malicious script in comment field")
        );
    }

    #[test]
    fn decoded_explanation_references_inside_section() {
        let mut r = base_report("note.txt", b"hello");
        push_finding(
            &mut r,
            "Decoded base64 payload",
            Severity::Info,
            "Decoded 24 bytes -> 16 bytes using base64.",
            "flag{ok}",
        );
        let (_plain, next) = explain_finding(&r.findings[0]);
        assert!(
            next.contains("INSIDE"),
            "expected Next text to mention INSIDE section, got: {next}"
        );
        assert!(
            !next.contains("What is inside?"),
            "Next text must not reference 'What is inside?', got: {next}"
        );
    }

    #[test]
    fn uninspected_macros_or_encrypted_content_never_get_no_threats_found() {
        let mut r = base_report("mystery.ppt", b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1");
        r.unresolved.push(crate::model::UnresolvedItem {
            artifact_id: r.artifacts[0].id.clone(),
            analyzer: "ole_office".to_string(),
            reason: "PowerPoint compressed ExOleObjStg #0 could not be decompressed; embedded OLE/VBA storage not inspected".to_string(),
            offset: Some(0),
            limit_hit: false,
        });
        let v = compute_verdict(&r);
        assert_eq!(v.level, VerdictLevel::Incomplete);
        assert_ne!(v.level, VerdictLevel::NoThreatsFound);
        assert!(
            v.reasons
                .iter()
                .any(|s| s.contains("Not checked:") && s.contains("VBA")),
            "expected reason describing what was not checked, got: {:?}",
            v.reasons
        );

        let mut r_enc = base_report("secret.7z", b"7z\xBC\xAF\x27\x1C");
        r_enc.unresolved.push(crate::model::UnresolvedItem {
            artifact_id: r_enc.artifacts[0].id.clone(),
            analyzer: "archive".to_string(),
            reason: "Encrypted 7z entry requires a password".to_string(),
            offset: None,
            limit_hit: false,
        });
        let v_enc = compute_verdict(&r_enc);
        assert_eq!(v_enc.level, VerdictLevel::Incomplete);
        assert_ne!(v_enc.level, VerdictLevel::NoThreatsFound);
    }

    #[test]
    fn verdict_fails_closed_on_any_unresolved_or_limit_hit() {
        // Arbitrary unresolved reason without any special keywords must still yield Incomplete.
        let mut r = base_report("opaque.rar", b"Rar!\x1a\x07\x00");
        r.unresolved.push(crate::model::UnresolvedItem {
            artifact_id: r.artifacts[0].id.clone(),
            analyzer: "archive".to_string(),
            reason: "format parser stopped at offset 42".to_string(),
            offset: Some(42),
            limit_hit: false,
        });
        let v = compute_verdict(&r);
        assert_eq!(v.level, VerdictLevel::Incomplete);
        assert!(
            v.reasons.iter().any(|s| s.contains("offset 42")),
            "expected unresolved reason in verdict, got: {:?}",
            v.reasons
        );

        // limit_hit alone (even with empty unresolved) must yield Incomplete.
        let mut r_lim = base_report("big.bin", b"hello");
        r_lim
            .limits_hit
            .push("UTF-16 string scan limit (32 MiB) exceeded".to_string());
        let v_lim = compute_verdict(&r_lim);
        assert_eq!(v_lim.level, VerdictLevel::Incomplete);
        assert!(
            v_lim
                .reasons
                .iter()
                .any(|s| s.contains("Limit hit:") && s.contains("32 MiB")),
            "expected limit reason in verdict, got: {:?}",
            v_lim.reasons
        );

        // A worse verdict (Dangerous) must still override Incomplete.
        push_finding(
            &mut r_lim,
            "PDF /Launch action",
            Severity::High,
            "Launches external program",
            "/Launch",
        );
        assert_eq!(compute_verdict(&r_lim).level, VerdictLevel::Dangerous);

        // Depth / decode chain limit must yield Incomplete even when Suspicious findings exist.
        let mut r_depth = base_report("nested_15.gz", b"gz");
        push_finding(
            &mut r_depth,
            "Embedded GZIP stream at offset 0xf",
            Severity::High,
            "Nested stream",
            "1f 8b 08",
        );
        r_depth
            .limits_hit
            .push("Max decode chain depth (10) reached".to_string());
        r_depth.unresolved.push(crate::model::UnresolvedItem {
            artifact_id: crate::model::ArtifactId("A0011".to_string()),
            analyzer: "decode".to_string(),
            reason: "Max decode chain depth (10) reached; nested compressed stream was not decoded"
                .to_string(),
            offset: Some(0),
            limit_hit: true,
        });
        assert_eq!(compute_verdict(&r_depth).level, VerdictLevel::Incomplete);
    }

    #[test]
    fn empty_file_gets_incomplete_check() {
        let r = base_report("empty.pdf", &[]);
        let v = compute_verdict(&r);
        assert_eq!(v.level, VerdictLevel::Incomplete);
        assert!(
            v.reasons
                .iter()
                .any(|s| s.to_ascii_lowercase().contains("empty")),
            "expected empty-file reason, got: {:?}",
            v.reasons
        );
    }

    #[test]
    fn benign_extracted_macro_with_no_autorun_is_suspicious_not_dangerous() {
        let mut r = base_report("sample.ppt", b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1");
        push_finding(
            &mut r,
            "Office VBA macro source extracted (1 module(s))",
            Severity::Info,
            "Macro source was statically extracted (never executed). No auto-run or launch/download trigger detected.",
            "1 VBA module(s)",
        );
        let v = compute_verdict(&r);
        assert_eq!(v.level, VerdictLevel::Suspicious);
        assert!(
            v.reasons
                .iter()
                .any(|s| s.to_ascii_lowercase().contains("macros")
                    && s.to_ascii_lowercase().contains("run code")),
            "expected reason explaining macros can run code, got: {:?}",
            v.reasons
        );
        let (plain, _) = explain_finding(&r.findings[0]);
        assert!(
            !plain.to_ascii_lowercase().contains("automatically"),
            "benign macro must not be explained as auto-running: {plain}"
        );
    }

    #[test]
    fn ooxml_macro_container_without_autorun_is_suspicious_and_autorun_launch_is_dangerous() {
        let mut r_ooxml = base_report("book.xlsm", b"PK\x03\x04");
        push_finding(
            &mut r_ooxml,
            "Office macro container detected (xl/vbaProject.bin)",
            Severity::High,
            "The XLSX package contains macro/VBA code at 'xl/vbaProject.bin' (never executed).",
            "xl/vbaProject.bin",
        );
        let v_ooxml = compute_verdict(&r_ooxml);
        assert_eq!(v_ooxml.level, VerdictLevel::Suspicious);
        assert!(
            v_ooxml
                .reasons
                .iter()
                .any(|s| s.to_ascii_lowercase().contains("macros")
                    && s.to_ascii_lowercase().contains("run code")),
            "expected reason explaining macros can run code, got: {:?}",
            v_ooxml.reasons
        );

        let mut r_crit = base_report("evil.docm", b"PK\x03\x04");
        push_finding(
            &mut r_crit,
            "Office macro auto-run with program launch/download",
            Severity::Critical,
            "Extracted VBA source combines auto-run trigger 'autoopen' with launch/download API 'shell '.",
            "trigger=autoopen, action=shell ",
        );
        assert_eq!(compute_verdict(&r_crit).level, VerdictLevel::Dangerous);
    }
}
