//! Basic memory dump indicator extraction and carving (pure safe Rust).
//!
//! Explicitly scoped: **indicator extraction and carving only, not full
//! process/memory reconstruction** (no page-table walking, EPROCESS list
//! reconstruction, or Volatility-style kernel object parsing).

use std::collections::BTreeSet;

use viewpoint_core::{
    Analyzer, AnalyzerContext, AnalyzerOutput, Confidence, EvidenceStatus, ExtractedArtifact,
    FindingDraft, MetadataEntry, Severity, TransformationStep,
};

const MAX_SCAN_BYTES: usize = 1024 * 1024 * 1024;
const MAX_CARVED_PE: usize = 24;
const MAX_CARVED_ELF: usize = 24;
const MAX_CARVED_REGF: usize = 12;
const MAX_CARVED_SLICE: usize = 2 * 1024 * 1024;
const MAX_PROCESS_NAMES: usize = 50;
const MAX_NET_CONNS: usize = 40;
const MAX_MDMP_STREAMS: u32 = 256;
const MAX_MDMP_MODULES: usize = 256;
const MAX_PS_HITS: usize = 40;
const MAX_CRED_HITS: usize = 30;
const MAX_URL_HITS: usize = 40;

const POWERSHELL_KEYWORDS: &[&str] = &[
    "invoke-expression",
    "invoke-webrequest",
    "invoke-restmethod",
    "invoke-mimikatz",
    "invoke-command",
    "downloadstring",
    "downloaddata",
    "downloadfile",
    "frombase64string",
    "-encodedcommand",
    "net.webclient",
    "start-process",
    "amsiutils",
    "virtualalloc",
    "set-mppreference",
    "bypass",
    "hidden",
];

const CRED_KEYWORDS: &[&str] = &[
    "sekurlsa",
    "logonpasswords",
    "wdigest",
    "mimikatz",
    "kerberos",
    "lsasrv",
    "msv1_0",
    "tspkg",
    "ntlm",
    "procdump",
];

const KNOWN_PROCESS_SUBSTRS: &[&str] = &[
    "system.exe",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "explorer.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "mshta.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "wscript.exe",
    "cscript.exe",
    "wmic.exe",
    "taskmgr.exe",
    "mimikatz.exe",
    "procdump.exe",
    "psexec.exe",
    "winlogon.exe",
    "spoolsv.exe",
    "chrome.exe",
    "firefox.exe",
    "msedge.exe",
    "notepad.exe",
    "conhost.exe",
];

/// Basic memory dump indicator extractor and carver (not full memory reconstruction).
pub struct MemoryDumpAnalyzer;

impl Analyzer for MemoryDumpAnalyzer {
    fn name(&self) -> &'static str {
        "memory_dump"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        if matches!(
            ctx.identification.primary.id.as_str(),
            "win_minidump" | "win_crashdump" | "win_hiberfil" | "elf_core"
        ) {
            return true;
        }
        let lower = ctx.name.to_ascii_lowercase();
        let has_mem_ext = lower.ends_with(".vmem")
            || lower.ends_with(".dmp")
            || lower.ends_with(".mem")
            || (lower.ends_with(".raw") && ctx.data.len() >= 64 * 1024);
        has_mem_ext && ctx.data.len() >= 4096
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        let mut out = AnalyzerOutput::default();
        let max_scan = MAX_SCAN_BYTES;
        let data = &ctx.data[..ctx.data.len().min(max_scan)];
        if data.is_empty() {
            return out;
        }

        let is_mdmp = ctx.identification.primary.id == "win_minidump"
            || (data.len() >= 32 && data.starts_with(b"MDMP"));

        let dump_kind = if is_mdmp {
            "Windows minidump (MDMP)"
        } else if data.starts_with(b"PAGEDU64") {
            "Windows 64-bit crash dump (PAGEDU64)"
        } else if data.starts_with(b"PAGEDUMP") {
            "Windows 32-bit crash dump (PAGEDUMP)"
        } else if data.starts_with(b"HIBR") || data.starts_with(b"WAKE") {
            "Windows hibernation file (HIBR/WAKE)"
        } else if ctx.identification.primary.id == "elf_core" {
            "Linux ELF core dump (ET_CORE)"
        } else {
            "Raw memory image (extension heuristic)"
        };

        out.metadata.push(MetadataEntry {
            group: "memory".to_string(),
            key: "dump_format".to_string(),
            value: dump_kind.to_string(),
            offset: Some(0),
        });
        out.metadata.push(MetadataEntry {
            group: "memory".to_string(),
            key: "scope".to_string(),
            value: if is_mdmp {
                "structured MDMP header/streams + indicator extraction and carving".to_string()
            } else {
                "indicator extraction and carving only (not full memory reconstruction)".to_string()
            },
            offset: None,
        });

        if is_mdmp {
            parse_minidump(ctx.data, &mut out);
            scan_minidump_forensics(data, &mut out);
        }

        // 1. Extract process-name-like strings (ASCII)
        let proc_names = find_process_names(data);
        if !proc_names.is_empty() {
            let preview: Vec<String> = proc_names.iter().cloned().collect();
            out.metadata.push(MetadataEntry {
                group: "memory".to_string(),
                key: "process_name_hits".to_string(),
                value: preview.join(", "),
                offset: None,
            });
            out.findings.push(FindingDraft {
                title: format!("Memory dump contains {} process-name indicator(s)", proc_names.len()),
                category: "memory_dump".to_string(),
                severity: Severity::Info,
                confidence: Confidence::Medium,
                status: EvidenceStatus::Heuristic,
                description: format!(
                    "Found process-name-like strings (indicator extraction only, not EPROCESS reconstruction): {}",
                    preview.iter().take(20).cloned().collect::<Vec<_>>().join(", ")
                ),
                evidence: preview.iter().take(12).cloned().collect::<Vec<_>>().join(", "),
                offset: None,
                extraction_hint: None,
            });
        }

        // 2. Extract IPv4:port connection strings
        let conns = find_ipv4_port_strings(data);
        if !conns.is_empty() {
            let preview: Vec<String> = conns.iter().cloned().collect();
            out.metadata.push(MetadataEntry {
                group: "memory".to_string(),
                key: "network_conn_strings".to_string(),
                value: preview.join(", "),
                offset: None,
            });
            out.findings.push(FindingDraft {
                title: format!(
                    "Memory dump contains {} IP:port connection string(s)",
                    conns.len()
                ),
                category: "memory_dump".to_string(),
                severity: Severity::Low,
                confidence: Confidence::Medium,
                status: EvidenceStatus::Heuristic,
                description: format!(
                    "Matched IPv4:port strings inside memory image: {}",
                    preview
                        .iter()
                        .take(16)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                evidence: preview
                    .iter()
                    .take(10)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", "),
                offset: None,
                extraction_hint: None,
            });
        }

        // 3. Carve embedded PE headers (skip offset 0)
        let mut carved_pe = 0usize;
        let mut i = 1usize;
        while i + 64 < data.len() && carved_pe < MAX_CARVED_PE {
            if let Some(rel) = data[i..].windows(2).position(|w| w == b"MZ") {
                let off = i + rel;
                i = off + 2;
                if off + 64 >= data.len() {
                    break;
                }
                let pe_off = u32::from_le_bytes([
                    data[off + 60],
                    data[off + 61],
                    data[off + 62],
                    data[off + 63],
                ]) as usize;
                if (64..=1024).contains(&pe_off)
                    && off
                        .checked_add(pe_off)
                        .and_then(|p| p.checked_add(4))
                        .is_some_and(|end| end <= data.len())
                    && &data[off + pe_off..off + pe_off + 4] == b"PE\x00\x00"
                {
                    let len = (data.len() - off).min(MAX_CARVED_SLICE);
                    carved_pe += 1;
                    let name = format!("mem_carved_pe_{carved_pe}.exe");
                    out.extracted.push(ExtractedArtifact {
                        name: name.clone(),
                        data: data[off..off + len].to_vec(),
                        step: TransformationStep {
                            method: "memory_carve_pe".to_string(),
                            detail: format!("Carved PE header at offset 0x{off:x}"),
                            offset: Some(off as u64),
                            length: Some(len as u64),
                        },
                        is_decode_step: false,
                    });
                    i = off + pe_off + 4;
                }
            } else {
                break;
            }
        }

        // 4. Carve embedded ELF headers (skip offset 0)
        let mut carved_elf = 0usize;
        let mut j = 1usize;
        while j + 52 < data.len() && carved_elf < MAX_CARVED_ELF {
            if let Some(rel) = data[j..].windows(4).position(|w| w == b"\x7FELF") {
                let off = j + rel;
                j = off + 4;
                if off + 52 >= data.len() {
                    break;
                }
                let class = data[off + 4];
                let endian = data[off + 5];
                if matches!(class, 1 | 2) && matches!(endian, 1 | 2) {
                    let len = (data.len() - off).min(MAX_CARVED_SLICE);
                    carved_elf += 1;
                    let name = format!("mem_carved_elf_{carved_elf}.elf");
                    out.extracted.push(ExtractedArtifact {
                        name,
                        data: data[off..off + len].to_vec(),
                        step: TransformationStep {
                            method: "memory_carve_elf".to_string(),
                            detail: format!("Carved ELF header at offset 0x{off:x}"),
                            offset: Some(off as u64),
                            length: Some(len as u64),
                        },
                        is_decode_step: false,
                    });
                }
            } else {
                break;
            }
        }

        // 5. Carve embedded REGF registry hive fragments (fed to RegistryHiveAnalyzer)
        let mut carved_regf = 0usize;
        let mut k = 0usize;
        while k + 4096 <= data.len() && carved_regf < MAX_CARVED_REGF {
            if let Some(rel) = data[k..].windows(4).position(|w| w == b"regf") {
                let off = k + rel;
                k = off + 4;
                if off + 4096 > data.len() {
                    break;
                }
                // Basic sanity: major version 1..=2 at +20
                let major = u32::from_le_bytes([
                    data[off + 20],
                    data[off + 21],
                    data[off + 22],
                    data[off + 23],
                ]);
                if major == 1 {
                    let len = (data.len() - off).min(MAX_CARVED_SLICE);
                    carved_regf += 1;
                    let name = format!("mem_carved_hive_{carved_regf}.regf");
                    out.extracted.push(ExtractedArtifact {
                        name,
                        data: data[off..off + len].to_vec(),
                        step: TransformationStep {
                            method: "memory_carve_regf".to_string(),
                            detail: format!("Carved REGF registry fragment at offset 0x{off:x}"),
                            offset: Some(off as u64),
                            length: Some(len as u64),
                        },
                        is_decode_step: false,
                    });
                    k = off + 4096;
                }
            } else {
                break;
            }
        }

        if carved_pe > 0 {
            out.metadata.push(MetadataEntry {
                group: "memory".to_string(),
                key: "carved_pe_count".to_string(),
                value: carved_pe.to_string(),
                offset: None,
            });
        }
        if carved_elf > 0 {
            out.metadata.push(MetadataEntry {
                group: "memory".to_string(),
                key: "carved_elf_count".to_string(),
                value: carved_elf.to_string(),
                offset: None,
            });
        }
        if carved_regf > 0 {
            out.metadata.push(MetadataEntry {
                group: "memory".to_string(),
                key: "carved_regf_count".to_string(),
                value: carved_regf.to_string(),
                offset: None,
            });
        }

        out
    }
}

fn find_process_names(data: &[u8]) -> BTreeSet<String> {
    let mut hits = BTreeSet::new();
    let lower_bytes = data[..data.len().min(8 * 1024 * 1024)]
        .iter()
        .map(|b| b.to_ascii_lowercase())
        .collect::<Vec<u8>>();
    for &proc_name in KNOWN_PROCESS_SUBSTRS {
        if hits.len() >= MAX_PROCESS_NAMES {
            break;
        }
        let needle = proc_name.as_bytes();
        if lower_bytes.windows(needle.len()).any(|w| w == needle) {
            hits.insert(proc_name.to_string());
        }
    }
    hits
}

fn find_ipv4_port_strings(data: &[u8]) -> BTreeSet<String> {
    let mut hits = BTreeSet::new();
    let scan = &data[..data.len().min(8 * 1024 * 1024)];
    let mut i = 0usize;
    while i < scan.len() && hits.len() < MAX_NET_CONNS {
        if !scan[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        while i < scan.len() && (scan[i].is_ascii_digit() || scan[i] == b'.' || scan[i] == b':') {
            i += 1;
        }
        let slice = &scan[start..i];
        if (9..=21).contains(&slice.len())
            && let Ok(s) = std::str::from_utf8(slice)
            && is_valid_ipv4_port(s)
        {
            hits.insert(s.to_string());
        }
    }
    hits
}

fn is_valid_ipv4_port(s: &str) -> bool {
    let Some((ip, port_str)) = s.split_once(':') else {
        return false;
    };
    if port_str.contains(':') || port_str.is_empty() || port_str.len() > 5 {
        return false;
    }
    let Ok(port) = port_str.parse::<u16>() else {
        return false;
    };
    if port == 0 {
        return false;
    }
    let octets: Vec<&str> = ip.split('.').collect();
    if octets.len() != 4 {
        return false;
    }
    octets
        .iter()
        .all(|o| !o.is_empty() && o.parse::<u8>().is_ok())
}

fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let b = data.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let b = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64_le(data: &[u8], off: usize) -> Option<u64> {
    let b = data.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn read_mdmp_string(data: &[u8], rva: u32) -> Option<String> {
    let off = usize::try_from(rva).ok()?;
    let byte_len = usize::try_from(read_u32_le(data, off)?).ok()?;
    if byte_len == 0 || byte_len > 2048 {
        return None;
    }
    let start = off.checked_add(4)?;
    let end = start.checked_add(byte_len)?;
    let raw = data.get(start..end)?;
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let s = String::from_utf16_lossy(&units);
    let trimmed = s.trim_end_matches('\0').trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn parse_minidump(data: &[u8], out: &mut AnalyzerOutput) {
    if data.len() < 32 || !data.starts_with(b"MDMP") {
        return;
    }
    let version = read_u32_le(data, 4).unwrap_or(0);
    let num_streams = read_u32_le(data, 8).unwrap_or(0).min(MAX_MDMP_STREAMS);
    let dir_rva = read_u32_le(data, 12).unwrap_or(0) as usize;
    let timestamp = read_u32_le(data, 20).unwrap_or(0);
    let flags = read_u64_le(data, 24).unwrap_or(0);

    out.metadata.push(MetadataEntry {
        group: "minidump".to_string(),
        key: "version".to_string(),
        value: format!("0x{version:08x}"),
        offset: Some(4),
    });
    out.metadata.push(MetadataEntry {
        group: "minidump".to_string(),
        key: "stream_count".to_string(),
        value: num_streams.to_string(),
        offset: Some(8),
    });
    out.metadata.push(MetadataEntry {
        group: "minidump".to_string(),
        key: "flags".to_string(),
        value: format!("0x{flags:016x}"),
        offset: Some(24),
    });
    if timestamp > 0
        && let Some(dt) = chrono::DateTime::from_timestamp(i64::from(timestamp), 0)
    {
        out.metadata.push(MetadataEntry {
            group: "minidump".to_string(),
            key: "capture_timestamp".to_string(),
            value: dt.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
            offset: Some(20),
        });
    }

    for i in 0..num_streams as usize {
        let Some(entry_off) = dir_rva.checked_add(i.saturating_mul(12)) else {
            break;
        };
        let (Some(stream_type), Some(data_size), Some(rva)) = (
            read_u32_le(data, entry_off),
            read_u32_le(data, entry_off + 4),
            read_u32_le(data, entry_off + 8),
        ) else {
            break;
        };
        let Some(off) = usize::try_from(rva).ok() else {
            continue;
        };
        let Some(size) = usize::try_from(data_size).ok() else {
            continue;
        };
        if off.saturating_add(size) > data.len() {
            continue;
        }
        match stream_type {
            // ModuleListStream
            4 if size >= 4 => {
                let count = read_u32_le(data, off).unwrap_or(0) as usize;
                let mut modules = Vec::new();
                let mut unusual = Vec::new();
                for m in 0..count.min(MAX_MDMP_MODULES) {
                    let Some(m_off) = off.checked_add(4 + m.saturating_mul(108)) else {
                        break;
                    };
                    if m_off + 108 > data.len() {
                        break;
                    }
                    let base = read_u64_le(data, m_off).unwrap_or(0);
                    let img_size = read_u32_le(data, m_off + 8).unwrap_or(0);
                    let name_rva = read_u32_le(data, m_off + 20).unwrap_or(0);
                    if let Some(name) = read_mdmp_string(data, name_rva) {
                        let lc = name.to_ascii_lowercase();
                        if lc.contains("\\temp\\")
                            || lc.contains("\\appdata\\")
                            || lc.contains("\\programdata\\")
                            || lc.contains("\\users\\public\\")
                            || lc.contains("mimikatz")
                            || lc.contains("procdump")
                        {
                            unusual.push(format!("{name} (base=0x{base:x}, size={img_size})"));
                        }
                        modules.push(name);
                    }
                }
                if !modules.is_empty() {
                    out.metadata.push(MetadataEntry {
                        group: "minidump".to_string(),
                        key: "module_count".to_string(),
                        value: count.to_string(),
                        offset: Some(off as u64),
                    });
                    let sample = modules
                        .iter()
                        .take(25)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ");
                    out.metadata.push(MetadataEntry {
                        group: "minidump".to_string(),
                        key: "modules_sample".to_string(),
                        value: sample,
                        offset: Some(off as u64),
                    });
                    if !unusual.is_empty() {
                        out.findings.push(FindingDraft {
                            title: format!(
                                "Minidump loads {} module(s) from unusual path(s)",
                                unusual.len()
                            ),
                            category: "memory_dump".to_string(),
                            severity: Severity::High,
                            confidence: Confidence::High,
                            status: EvidenceStatus::Confirmed,
                            description: format!(
                                "Loaded modules from temp/user/suspicious locations: {}",
                                unusual
                                    .iter()
                                    .take(10)
                                    .cloned()
                                    .collect::<Vec<_>>()
                                    .join("; ")
                            ),
                            evidence: unusual
                                .iter()
                                .take(5)
                                .cloned()
                                .collect::<Vec<_>>()
                                .join("; "),
                            offset: Some(off as u64),
                            extraction_hint: None,
                        });
                    }
                }
            }
            // ExceptionStream
            6 if size >= 40 => {
                let thread_id = read_u32_le(data, off).unwrap_or(0);
                let exc_code = read_u32_le(data, off + 8).unwrap_or(0);
                let exc_addr = read_u64_le(data, off + 24).unwrap_or(0);
                out.metadata.push(MetadataEntry {
                    group: "minidump".to_string(),
                    key: "exception".to_string(),
                    value: format!(
                        "thread={thread_id}, code=0x{exc_code:08x}, addr=0x{exc_addr:016x}"
                    ),
                    offset: Some(off as u64),
                });
            }
            // SystemInfoStream
            7 if size >= 24 => {
                let arch = match read_u16_le(data, off).unwrap_or(0) {
                    0 => "x86",
                    5 => "ARM",
                    6 => "IA64",
                    9 => "AMD64 (x86_64)",
                    12 => "ARM64",
                    other => {
                        out.metadata.push(MetadataEntry {
                            group: "minidump".to_string(),
                            key: "architecture_id".to_string(),
                            value: other.to_string(),
                            offset: Some(off as u64),
                        });
                        "unknown"
                    }
                };
                let major = read_u32_le(data, off + 8).unwrap_or(0);
                let minor = read_u32_le(data, off + 12).unwrap_or(0);
                let build = read_u32_le(data, off + 16).unwrap_or(0);
                let csd_rva = read_u32_le(data, off + 24).unwrap_or(0);
                let csd = read_mdmp_string(data, csd_rva).unwrap_or_default();
                let os_info = if csd.is_empty() {
                    format!("Windows {major}.{minor} build {build} ({arch})")
                } else {
                    format!("Windows {major}.{minor} build {build} {csd} ({arch})")
                };
                out.metadata.push(MetadataEntry {
                    group: "minidump".to_string(),
                    key: "system_info".to_string(),
                    value: os_info,
                    offset: Some(off as u64),
                });
            }
            // Memory64ListStream
            9 if size >= 16 => {
                let num_ranges = read_u64_le(data, off).unwrap_or(0);
                out.metadata.push(MetadataEntry {
                    group: "minidump".to_string(),
                    key: "memory64_ranges".to_string(),
                    value: num_ranges.to_string(),
                    offset: Some(off as u64),
                });
                let max_walk = num_ranges.min(100_000) as usize;
                let mut total_va_bytes = 0u64;
                let mut largest_region = 0u64;
                for r in 0..max_walk {
                    let Some(r_off) = off.checked_add(16 + r.saturating_mul(16)) else {
                        break;
                    };
                    if let Some(region_size) = read_u64_le(data, r_off + 8) {
                        total_va_bytes = total_va_bytes.saturating_add(region_size);
                        if region_size > largest_region {
                            largest_region = region_size;
                        }
                    } else {
                        break;
                    }
                }
                if total_va_bytes > 0 {
                    out.metadata.push(MetadataEntry {
                        group: "minidump".to_string(),
                        key: "memory64_total_bytes".to_string(),
                        value: total_va_bytes.to_string(),
                        offset: Some(off as u64),
                    });
                    out.metadata.push(MetadataEntry {
                        group: "minidump".to_string(),
                        key: "memory64_largest_region_bytes".to_string(),
                        value: largest_region.to_string(),
                        offset: Some(off as u64),
                    });
                }
            }
            // MiscInfoStream
            15 if size >= 16 => {
                let misc_flags = read_u32_le(data, off + 4).unwrap_or(0);
                if (misc_flags & 0x1) != 0
                    && let Some(pid) = read_u32_le(data, off + 8)
                {
                    out.metadata.push(MetadataEntry {
                        group: "minidump".to_string(),
                        key: "process_id".to_string(),
                        value: pid.to_string(),
                        offset: Some((off + 8) as u64),
                    });
                }
                if (misc_flags & 0x2) != 0
                    && let Some(create_ts) = read_u32_le(data, off + 12)
                    && create_ts > 0
                    && let Some(dt) = chrono::DateTime::from_timestamp(i64::from(create_ts), 0)
                {
                    out.metadata.push(MetadataEntry {
                        group: "minidump".to_string(),
                        key: "process_create_time".to_string(),
                        value: dt.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
                        offset: Some((off + 12) as u64),
                    });
                }
            }
            _ => {}
        }
    }
}

fn record_mdmp_string(
    s: &str,
    ps_hits: &mut BTreeSet<String>,
    cred_hits: &mut BTreeSet<String>,
    url_hits: &mut BTreeSet<String>,
) {
    if s.len() < 8 {
        return;
    }
    let lc = s.to_ascii_lowercase();
    if ps_hits.len() < MAX_PS_HITS
        && POWERSHELL_KEYWORDS.iter().any(|kw| lc.contains(kw))
        && s.len() <= 320
    {
        ps_hits.insert(s.trim().to_string());
    }
    if cred_hits.len() < MAX_CRED_HITS && CRED_KEYWORDS.iter().any(|kw| lc.contains(kw)) {
        for kw in CRED_KEYWORDS {
            if lc.contains(kw) {
                cred_hits.insert((*kw).to_string());
            }
        }
    }
    if url_hits.len() < MAX_URL_HITS
        && let Some(pos) = lc.find("http://").or_else(|| lc.find("https://"))
    {
        let tail = &s[pos..];
        let end = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')'))
            .unwrap_or(tail.len())
            .min(200);
        if end >= 12 {
            url_hits.insert(tail[..end].to_string());
        }
    }
}

/// Chunked ASCII & UTF-16LE forensic keyword scan across large minidumps
/// (PowerShell script blocks/commands, credential tools, URLs) without copying the full dump.
fn scan_minidump_forensics(data: &[u8], out: &mut AnalyzerOutput) {
    let mut ps_hits: BTreeSet<String> = BTreeSet::new();
    let mut cred_hits: BTreeSet<String> = BTreeSet::new();
    let mut url_hits: BTreeSet<String> = BTreeSet::new();

    // Pass 1: ASCII printable runs across entire bounded dump
    let mut i = 0usize;
    while i < data.len() {
        if (0x20..=0x7E).contains(&data[i]) {
            let start = i;
            while i < data.len() && (0x20..=0x7E).contains(&data[i]) && i - start < 512 {
                i += 1;
            }
            if i - start >= 8
                && let Ok(s) = std::str::from_utf8(&data[start..i])
            {
                record_mdmp_string(s, &mut ps_hits, &mut cred_hits, &mut url_hits);
            }
        } else {
            i += 1;
        }
        if ps_hits.len() >= MAX_PS_HITS
            && cred_hits.len() >= MAX_CRED_HITS
            && url_hits.len() >= MAX_URL_HITS
        {
            break;
        }
    }

    // Pass 2: UTF-16LE printable ASCII runs (critical for PowerShell & LSASS memory dumps!)
    if ps_hits.len() < MAX_PS_HITS || url_hits.len() < MAX_URL_HITS {
        let mut j = 0usize;
        let mut buf = String::with_capacity(256);
        while j + 1 < data.len() {
            if (0x20..=0x7E).contains(&data[j]) && data[j + 1] == 0 {
                buf.clear();
                while j + 1 < data.len()
                    && (0x20..=0x7E).contains(&data[j])
                    && data[j + 1] == 0
                    && buf.len() < 512
                {
                    buf.push(data[j] as char);
                    j += 2;
                }
                if buf.len() >= 8 {
                    record_mdmp_string(&buf, &mut ps_hits, &mut cred_hits, &mut url_hits);
                }
            } else {
                j += 2;
            }
        }
    }

    if !ps_hits.is_empty() {
        let sample: Vec<String> = ps_hits.iter().take(15).cloned().collect();
        out.metadata.push(MetadataEntry {
            group: "minidump".to_string(),
            key: "powershell_hits".to_string(),
            value: format!("{} matched command/script string(s)", ps_hits.len()),
            offset: None,
        });
        out.findings.push(FindingDraft {
            title: format!(
                "Minidump contains {} PowerShell/script indicator string(s)",
                ps_hits.len()
            ),
            category: "memory_dump".to_string(),
            severity: Severity::High,
            confidence: Confidence::High,
            status: EvidenceStatus::Confirmed,
            description: format!(
                "Suspicious PowerShell/script strings in memory: {}",
                sample.join(" | ")
            ),
            evidence: sample
                .iter()
                .take(5)
                .cloned()
                .collect::<Vec<_>>()
                .join(" | "),
            offset: None,
            extraction_hint: None,
        });
        // Emit recovered PowerShell indicator lines as a child .ps1 artifact so
        // script deobfuscation, decoding, and YARA rules run automatically on them.
        let script_body = ps_hits.iter().cloned().collect::<Vec<_>>().join("\n");
        if script_body.len() >= 16 {
            out.extracted.push(ExtractedArtifact {
                name: "mdmp_recovered_ps_strings.ps1".to_string(),
                data: script_body.into_bytes(),
                step: TransformationStep {
                    method: "mdmp_powershell_extract".to_string(),
                    detail: format!(
                        "Extracted {} unique PowerShell/script indicator string(s) from MDMP memory",
                        ps_hits.len()
                    ),
                    offset: None,
                    length: None,
                },
                is_decode_step: false,
            });
        }
    }
    if !cred_hits.is_empty() {
        let list: Vec<String> = cred_hits.into_iter().collect();
        out.metadata.push(MetadataEntry {
            group: "minidump".to_string(),
            key: "credential_keywords".to_string(),
            value: list.join(", "),
            offset: None,
        });
    }
    if !url_hits.is_empty() {
        let list: Vec<String> = url_hits.iter().take(20).cloned().collect();
        out.metadata.push(MetadataEntry {
            group: "minidump".to_string(),
            key: "url_hits".to_string(),
            value: list.join(", "),
            offset: None,
        });
    }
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
    fn crashdump_extracts_indicators_and_carves_pe_and_regf() {
        let mut dump = vec![0u8; 8192];
        dump[0..8].copy_from_slice(b"PAGEDU64");
        let text = b"cmd.exe powershell.exe 192.168.10.25:4444 ";
        dump[64..64 + text.len()].copy_from_slice(text);
        // Embedded minimal PE header at offset 512
        dump[512..514].copy_from_slice(b"MZ");
        dump[512 + 60..512 + 64].copy_from_slice(&64u32.to_le_bytes());
        dump[512 + 64..512 + 68].copy_from_slice(b"PE\x00\x00");
        // Embedded minimal REGF fragment at offset 2048
        dump[2048..2052].copy_from_slice(b"regf");
        dump[2048 + 20..2048 + 24].copy_from_slice(&1u32.to_le_bytes());

        let id = ArtifactId("m1".to_string());
        let ident = identify(&dump, "MEMORY.DMP");
        assert_eq!(ident.primary.id, "win_crashdump");
        let limits = Limits::for_mode(InvestigationMode::Deep);
        let out = MemoryDumpAnalyzer.analyze(&ctx("MEMORY.DMP", &dump, &id, &ident, &limits));
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "process_name_hits" && m.value.contains("powershell.exe"))
        );
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "network_conn_strings" && m.value.contains("192.168.10.25:4444"))
        );
        assert!(out.extracted.iter().any(|a| a.name.ends_with(".exe")));
        assert!(out.extracted.iter().any(|a| a.name.ends_with(".regf")));
    }

    #[test]
    fn empty_and_truncated_memory_dumps_are_safe() {
        let id = ArtifactId("m2".to_string());
        let limits = Limits::for_mode(InvestigationMode::Deep);
        for data in [&[][..], b"PAGEDUMP", b"HIBR", b"\x7FELF"] {
            let ident = identify(data, "bad.dmp");
            let _ = MemoryDumpAnalyzer.analyze(&ctx("bad.dmp", data, &id, &ident, &limits));
        }
    }
}
