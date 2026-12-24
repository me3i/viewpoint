use viewpoint_core::{
    Analyzer, AnalyzerContext, AnalyzerOutput, Confidence, EvidenceStatus, FindingDraft,
    FormatCategory, Severity,
};

/// Static-only analyzer for scripts and source code (never executes analyzed code).
pub struct ScriptAnalyzer;

impl Analyzer for ScriptAnalyzer {
    fn name(&self) -> &'static str {
        "script"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        ctx.identification.primary.category == FormatCategory::Code
            || matches!(ctx.identification.primary.id.as_str(), "html" | "svg")
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        let mut out = AnalyzerOutput::default();
        let Ok(text) = std::str::from_utf8(&ctx.data[..ctx.data.len().min(256 * 1024)]) else {
            return out;
        };

        let rules: &[(&str, &str, Severity)] = &[
            ("eval(", "Dynamic code evaluation (eval)", Severity::Medium),
            ("exec(", "Dynamic code execution (exec)", Severity::Medium),
            ("subprocess.", "Subprocess execution API", Severity::Medium),
            (
                "os.system",
                "OS command execution (os.system)",
                Severity::High,
            ),
            (
                "child_process",
                "Node.js child_process usage",
                Severity::Medium,
            ),
            (
                "Invoke-Expression",
                "PowerShell Invoke-Expression",
                Severity::High,
            ),
            (
                "FromBase64String",
                "Base64 decode routine",
                Severity::Medium,
            ),
            ("curl ", "Shell curl invocation", Severity::Low),
            ("wget ", "Shell wget invocation", Severity::Low),
            ("/bin/sh", "Hardcoded /bin/sh reference", Severity::Low),
            ("<script", "Embedded HTML <script> tag", Severity::Low),
        ];

        for &(needle, title, sev) in rules {
            if let Some(pos) = text.find(needle) {
                out.findings.push(FindingDraft {
                    title: title.to_string(),
                    category: "script_static".to_string(),
                    severity: sev,
                    confidence: Confidence::Confirmed,
                    status: EvidenceStatus::Heuristic,
                    description: format!("Static scan observed '{needle}' in text."),
                    evidence: needle.to_string(),
                    offset: Some(pos as u64),
                    extraction_hint: None,
                });
            }
        }

        out
    }
}
