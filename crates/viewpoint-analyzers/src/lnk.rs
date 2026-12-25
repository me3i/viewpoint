//! Static-only Windows Shell Link (`.lnk`) parser (MS-SHLLINK).
//!
//! Extracts target path, command-line arguments, working directory, relative path,
//! description, and window show state. Non-empty arguments are emitted as a child
//! artifact so the engine recursively analyzes them (script unmasking, decoding, YARA-X).

use viewpoint_core::{
    Analyzer, AnalyzerContext, AnalyzerOutput, Confidence, EvidenceStatus, ExtractedArtifact,
    FindingDraft, MetadataEntry, Severity, TransformationStep, UnresolvedDraft,
};

const LNK_HEADER_LEN: usize = 76;
const LNK_CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

const HAS_LINK_TARGET_ID_LIST: u32 = 1 << 0;
const HAS_LINK_INFO: u32 = 1 << 1;
const HAS_NAME: u32 = 1 << 2;
const HAS_RELATIVE_PATH: u32 = 1 << 3;
const HAS_WORKING_DIR: u32 = 1 << 4;
const HAS_ARGUMENTS: u32 = 1 << 5;
const HAS_ICON_LOCATION: u32 = 1 << 6;
const IS_UNICODE: u32 = 1 << 7;

const MAX_STRING_CHARS: usize = 16_384;
// Windows ShellLink caps working_dir at MAX_PATH (260); adversarial shortcuts
// set a larger CountCharacters to make naive parsers swallow command-line arguments.
const MAX_WORKING_DIR_CHARS: usize = 260;

const LOLBINS: &[&str] = &[
    "powershell",
    "pwsh",
    "cmd.exe",
    "mshta",
    "wscript",
    "cscript",
    "rundll32",
    "regsvr32",
    "certutil",
    "bitsadmin",
];

/// Static-only analyzer for Windows `.lnk` shortcut files.
pub struct LnkAnalyzer;

impl Analyzer for LnkAnalyzer {
    fn name(&self) -> &'static str {
        "lnk"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        ctx.identification.primary.id == "lnk"
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        let mut out = AnalyzerOutput::default();
        let data = ctx.data;
        if data.len() < LNK_HEADER_LEN {
            out.unresolved.push(UnresolvedDraft {
                reason: format!(
                    "Truncated Windows LNK header ({} bytes; expected at least {LNK_HEADER_LEN})",
                    data.len()
                ),
                offset: Some(0),
                limit_hit: false,
            });
            return out;
        }
        let header_size = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        if header_size != 0x4C || data[4..20] != LNK_CLSID {
            out.unresolved.push(UnresolvedDraft {
                reason: "Invalid Windows LNK header size or CLSID".to_string(),
                offset: Some(0),
                limit_hit: false,
            });
            return out;
        }

        let flags = u32::from_le_bytes([data[20], data[21], data[22], data[23]]);
        let file_size = u32::from_le_bytes([data[52], data[53], data[54], data[55]]);
        let show_cmd = u32::from_le_bytes([data[60], data[61], data[62], data[63]]);
        let is_unicode = (flags & IS_UNICODE) != 0;

        let mut pos = LNK_HEADER_LEN;

        // 1. Optional LinkTargetIDList
        if (flags & HAS_LINK_TARGET_ID_LIST) != 0 {
            if let Some(len_bytes) = data.get(pos..pos + 2) {
                let idlist_len = u16::from_le_bytes([len_bytes[0], len_bytes[1]]) as usize;
                pos = pos.saturating_add(2).saturating_add(idlist_len);
                if pos > data.len() {
                    out.unresolved.push(UnresolvedDraft {
                        reason: "Truncated Windows LNK LinkTargetIDList".to_string(),
                        offset: Some(LNK_HEADER_LEN as u64),
                        limit_hit: false,
                    });
                    return out;
                }
            } else {
                return out;
            }
        }

        // 2. Optional LinkInfo
        let mut target_path = None;
        if (flags & HAS_LINK_INFO) != 0 {
            if let Some(size_bytes) = data.get(pos..pos + 4) {
                let info_size = u32::from_le_bytes([
                    size_bytes[0],
                    size_bytes[1],
                    size_bytes[2],
                    size_bytes[3],
                ]) as usize;
                if info_size < 0x1C || pos.saturating_add(info_size) > data.len() {
                    out.unresolved.push(UnresolvedDraft {
                        reason: format!(
                            "Truncated Windows LNK LinkInfo structure at offset {pos} (declared {info_size} bytes, {} remaining)",
                            data.len().saturating_sub(pos)
                        ),
                        offset: Some(pos as u64),
                        limit_hit: false,
                    });
                    return out;
                }
                let info = &data[pos..pos + info_size];
                target_path = parse_link_info_target(info);
                pos += info_size;
            } else {
                out.unresolved.push(UnresolvedDraft {
                    reason: format!(
                        "Truncated Windows LNK LinkInfo header at offset {pos} ({} bytes remaining)",
                        data.len().saturating_sub(pos)
                    ),
                    offset: Some(pos as u64),
                    limit_hit: false,
                });
                return out;
            }
        }

        // 3. Optional StringData (strict MS-SHLLINK order)
        let mut description = None;
        let mut relative_path = None;
        let mut working_dir = None;
        let mut arguments = None;
        let mut icon_location = None;

        if (flags & HAS_NAME) != 0 {
            let (s, next) = read_string_data(data, pos, is_unicode);
            description = s;
            pos = next;
        }
        if (flags & HAS_RELATIVE_PATH) != 0 {
            let (s, next) = read_string_data(data, pos, is_unicode);
            relative_path = s;
            pos = next;
        }
        let mut working_dir_overflow = false;
        if (flags & HAS_WORKING_DIR) != 0 {
            let (s, next, declared) =
                read_string_data_capped(data, pos, is_unicode, MAX_WORKING_DIR_CHARS);
            if declared > MAX_WORKING_DIR_CHARS {
                working_dir_overflow = true;
            }
            working_dir = s;
            pos = next;
        }
        if (flags & HAS_ARGUMENTS) != 0 {
            let (s, next) = read_string_data(data, pos, is_unicode);
            arguments = s;
            pos = next;
        }
        if (flags & HAS_ICON_LOCATION) != 0 {
            let (s, _next) = read_string_data(data, pos, is_unicode);
            icon_location = s;
        }

        let effective_target = target_path.clone().or_else(|| relative_path.clone());
        if let Some(ref t) = effective_target {
            out.metadata.push(MetadataEntry {
                group: "lnk".to_string(),
                key: "target".to_string(),
                value: t.clone(),
                offset: None,
            });
        }
        if let Some(ref a) = arguments {
            out.metadata.push(MetadataEntry {
                group: "lnk".to_string(),
                key: "arguments".to_string(),
                value: a.clone(),
                offset: None,
            });
        }
        if let Some(ref w) = working_dir {
            out.metadata.push(MetadataEntry {
                group: "lnk".to_string(),
                key: "working_dir".to_string(),
                value: w.clone(),
                offset: None,
            });
        }
        if let Some(ref d) = description {
            out.metadata.push(MetadataEntry {
                group: "lnk".to_string(),
                key: "description".to_string(),
                value: d.clone(),
                offset: None,
            });
        }
        if let Some(ref i) = icon_location {
            out.metadata.push(MetadataEntry {
                group: "lnk".to_string(),
                key: "icon_location".to_string(),
                value: i.clone(),
                offset: None,
            });
        }
        out.metadata.push(MetadataEntry {
            group: "lnk".to_string(),
            key: "show_command".to_string(),
            value: match show_cmd {
                1 => "SW_SHOWNORMAL (1)".to_string(),
                3 => "SW_SHOWMAXIMIZED (3)".to_string(),
                7 => "SW_SHOWMINNOACTIVE (7)".to_string(),
                other => other.to_string(),
            },
            offset: Some(60),
        });
        out.metadata.push(MetadataEntry {
            group: "lnk".to_string(),
            key: "file_size".to_string(),
            value: file_size.to_string(),
            offset: Some(52),
        });

        if working_dir_overflow {
            out.findings.push(FindingDraft {
                title: "Windows shortcut working_dir length exceeds MAX_PATH (260)".to_string(),
                category: "obfuscation".to_string(),
                severity: Severity::Medium,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: "The shortcut's working directory declared more than 260 characters, a known evasion technique used to hide command-line arguments from parsers.".to_string(),
                evidence: working_dir
                    .as_deref()
                    .unwrap_or("")
                    .trim_end()
                    .chars()
                    .take(120)
                    .collect(),
                offset: None,
                extraction_hint: None,
            });
        }

        // 4. Risk assessment on target + arguments.
        let target_lc = effective_target
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();
        let args_lc = arguments.as_deref().unwrap_or("").to_ascii_lowercase();
        let is_lolbin = LOLBINS.iter().any(|b| target_lc.contains(b));
        let suspicious_args = args_lc.contains("-enc")
            || args_lc.contains("-encodedcommand")
            || args_lc.contains("downloadstring")
            || args_lc.contains("invoke-expression")
            || args_lc.contains("iex")
            || args_lc.contains("http://")
            || args_lc.contains("https://")
            || args_lc.contains("frombase64string");

        if is_lolbin && (suspicious_args || show_cmd == 7) {
            out.findings.push(FindingDraft {
                title: "Windows shortcut invokes system interpreter with suspicious options"
                    .to_string(),
                category: "phishing".to_string(),
                severity: Severity::High,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: format!(
                    "Shortcut targets '{}' with arguments '{}'.",
                    effective_target.as_deref().unwrap_or("(unknown)"),
                    arguments.as_deref().unwrap_or("(none)")
                ),
                evidence: format!(
                    "{} {}",
                    effective_target.as_deref().unwrap_or(""),
                    arguments.as_deref().unwrap_or("")
                )
                .trim()
                .to_string(),
                offset: Some(0),
                extraction_hint: None,
            });
        }

        // 5. Emit arguments as child artifact so the engine unmasks/analyzes them!
        if let Some(args) = arguments
            && !args.trim().is_empty()
        {
            let child_name = format!("{}.lnk_args.txt", ctx.name);
            out.extracted.push(ExtractedArtifact {
                name: child_name,
                data: args.into_bytes(),
                step: TransformationStep {
                    method: "lnk_arguments".to_string(),
                    detail: "Windows .lnk shortcut command-line arguments".to_string(),
                    offset: None,
                    length: None,
                },
                is_decode_step: true,
            });
        }

        out
    }
}

fn parse_link_info_target(info: &[u8]) -> Option<String> {
    if info.len() < 0x1C {
        return None;
    }
    let header_size = u32::from_le_bytes([info[4], info[5], info[6], info[7]]) as usize;
    let info_flags = u32::from_le_bytes([info[8], info[9], info[10], info[11]]);
    if (info_flags & 1) == 0 {
        return None;
    }
    // Prefer Unicode offsets when LinkInfoHeaderSize >= 0x24.
    if header_size >= 0x24 && info.len() >= 0x24 {
        let base_off =
            u32::from_le_bytes([info[0x1C], info[0x1D], info[0x1E], info[0x1F]]) as usize;
        let suffix_off =
            u32::from_le_bytes([info[0x20], info[0x21], info[0x22], info[0x23]]) as usize;
        if let Some(base) = read_nul_utf16le(info, base_off) {
            let suffix = read_nul_utf16le(info, suffix_off).unwrap_or_default();
            return Some(format!("{base}{suffix}"));
        }
    }
    let base_off = u32::from_le_bytes([info[0x10], info[0x11], info[0x12], info[0x13]]) as usize;
    let suffix_off = u32::from_le_bytes([info[0x18], info[0x19], info[0x1A], info[0x1B]]) as usize;
    let base = read_nul_ascii(info, base_off)?;
    let suffix = read_nul_ascii(info, suffix_off).unwrap_or_default();
    Some(format!("{base}{suffix}"))
}

fn read_nul_ascii(buf: &[u8], off: usize) -> Option<String> {
    if off == 0 || off >= buf.len() {
        return None;
    }
    let slice = &buf[off..buf.len().min(off.saturating_add(MAX_STRING_CHARS))];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    if end == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&slice[..end]).into_owned())
}

fn read_nul_utf16le(buf: &[u8], off: usize) -> Option<String> {
    if off == 0 || off + 1 >= buf.len() {
        return None;
    }
    let slice = &buf[off..buf.len().min(off.saturating_add(MAX_STRING_CHARS * 2))];
    let mut units = Vec::new();
    for pair in slice.chunks_exact(2) {
        let u = u16::from_le_bytes([pair[0], pair[1]]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    if units.is_empty() {
        return None;
    }
    Some(String::from_utf16_lossy(&units))
}

fn read_string_data(data: &[u8], pos: usize, is_unicode: bool) -> (Option<String>, usize) {
    let (s, next, _declared) = read_string_data_capped(data, pos, is_unicode, MAX_STRING_CHARS);
    (s, next)
}

fn read_string_data_capped(
    data: &[u8],
    pos: usize,
    is_unicode: bool,
    max_chars: usize,
) -> (Option<String>, usize, usize) {
    let Some(len_bytes) = data.get(pos..pos + 2) else {
        return (None, data.len(), 0);
    };
    let declared_count = u16::from_le_bytes([len_bytes[0], len_bytes[1]]) as usize;
    let capped_count = declared_count.min(max_chars).min(MAX_STRING_CHARS);
    let start = pos + 2;
    let unit_bytes = if is_unicode { 2usize } else { 1usize };
    let next_pos = start
        .saturating_add(capped_count.saturating_mul(unit_bytes))
        .min(data.len());
    let read_bytes = capped_count.saturating_mul(unit_bytes);
    let Some(slice) = data.get(start..start.saturating_add(read_bytes)) else {
        return (None, next_pos, declared_count);
    };
    let decoded = if is_unicode {
        let units: Vec<u16> = slice
            .chunks_exact(2)
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(slice).into_owned()
    };
    (Some(decoded), next_pos, declared_count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use viewpoint_core::{ArtifactId, InvestigationMode, Limits, identify::identify};

    fn build_lnk(target: &str, args: &str, show_cmd: u32) -> Vec<u8> {
        let mut buf = vec![0u8; LNK_HEADER_LEN];
        buf[0..4].copy_from_slice(&0x4Cu32.to_le_bytes());
        buf[4..20].copy_from_slice(&LNK_CLSID);
        let flags = HAS_LINK_INFO | HAS_ARGUMENTS | IS_UNICODE;
        buf[20..24].copy_from_slice(&flags.to_le_bytes());
        buf[60..64].copy_from_slice(&show_cmd.to_le_bytes());

        // Minimal LinkInfo with ANSI LocalBasePath
        let mut info = vec![0u8; 0x1C];
        let base_off = info.len() as u32;
        info.extend_from_slice(target.as_bytes());
        info.push(0);
        let suffix_off = info.len() as u32;
        info.push(0);
        let info_len = info.len() as u32;
        info[0..4].copy_from_slice(&info_len.to_le_bytes());
        info[4..8].copy_from_slice(&0x1Cu32.to_le_bytes());
        info[8..12].copy_from_slice(&1u32.to_le_bytes()); // VolumeIDAndLocalBasePath
        info[16..20].copy_from_slice(&base_off.to_le_bytes());
        info[24..28].copy_from_slice(&suffix_off.to_le_bytes());
        buf.extend_from_slice(&info);

        // StringData: COMMAND_LINE_ARGUMENTS (UTF-16LE)
        let args_u16: Vec<u16> = args.encode_utf16().collect();
        buf.extend_from_slice(&(args_u16.len() as u16).to_le_bytes());
        for u in args_u16 {
            buf.extend_from_slice(&u.to_le_bytes());
        }
        buf
    }

    fn run_lnk(name: &str, data: &[u8]) -> AnalyzerOutput {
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
        LnkAnalyzer.analyze(&ctx)
    }

    #[test]
    fn parses_suspicious_lnk_and_emits_arguments_child() {
        let data = build_lnk(
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "-NoProfile -EncodedCommand UAByAGkAbgB0AA==",
            7,
        );
        let out = run_lnk("invoice.lnk", &data);
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "target" && m.value.contains("powershell.exe"))
        );
        assert!(out.findings.iter().any(|f| f.severity == Severity::High));
        assert_eq!(out.extracted.len(), 1);
        assert!(String::from_utf8_lossy(&out.extracted[0].data).contains("-EncodedCommand"));
    }

    #[test]
    fn clean_lnk_has_no_high_or_medium_findings() {
        let data = build_lnk("C:\\Windows\\System32\\notepad.exe", "notes.txt", 1);
        let out = run_lnk("notes.lnk", &data);
        assert!(out.findings.iter().all(|f| f.severity <= Severity::Low));
        assert_eq!(out.extracted.len(), 1);
    }

    #[test]
    fn handles_empty_and_truncated_lnk() {
        assert!(run_lnk("empty.lnk", &[]).metadata.is_empty());
        assert!(
            run_lnk("short.lnk", &[0x4C, 0x00, 0x00, 0x00])
                .metadata
                .is_empty()
        );
    }

    #[test]
    fn recovers_arguments_when_working_dir_exceeds_max_path() {
        let mut buf = vec![0u8; LNK_HEADER_LEN];
        buf[0..4].copy_from_slice(&0x4Cu32.to_le_bytes());
        buf[4..20].copy_from_slice(&LNK_CLSID);
        let flags = HAS_WORKING_DIR | HAS_ARGUMENTS | IS_UNICODE;
        buf[20..24].copy_from_slice(&flags.to_le_bytes());
        buf[60..64].copy_from_slice(&7u32.to_le_bytes());

        // Adversarial working_dir: declares 280 chars covering 260 padded chars + args len + args.
        let wd = format!("{:<260}", "C:\\Windows\\System32");
        let args = "/c echo hello";
        let args_u16: Vec<u16> = args.encode_utf16().collect();
        let inflated_count = (260 + 1 + args_u16.len()) as u16;
        buf.extend_from_slice(&inflated_count.to_le_bytes());
        for u in wd.encode_utf16() {
            buf.extend_from_slice(&u.to_le_bytes());
        }
        buf.extend_from_slice(&(args_u16.len() as u16).to_le_bytes());
        for u in args_u16 {
            buf.extend_from_slice(&u.to_le_bytes());
        }

        let out = run_lnk("padded.lnk", &buf);
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "arguments" && m.value == args),
            "expected arguments to be recovered despite oversized working_dir count"
        );
        assert!(
            out.findings
                .iter()
                .any(|f| f.title.contains("MAX_PATH (260)")),
            "expected finding for oversized working_dir count"
        );
        assert_eq!(out.extracted.len(), 1);
    }
}
