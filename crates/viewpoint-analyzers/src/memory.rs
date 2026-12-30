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

const MAX_SCAN_BYTES: usize = 64 * 1024 * 1024;
const MAX_CARVED_PE: usize = 6;
const MAX_CARVED_ELF: usize = 6;
const MAX_CARVED_REGF: usize = 4;
const MAX_CARVED_SLICE: usize = 2 * 1024 * 1024;
const MAX_PROCESS_NAMES: usize = 50;
const MAX_NET_CONNS: usize = 40;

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
            "win_crashdump" | "win_hiberfil" | "elf_core"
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
        let data = &ctx.data[..ctx.data.len().min(MAX_SCAN_BYTES)];
        if data.is_empty() {
            return out;
        }

        let dump_kind = if data.starts_with(b"PAGEDU64") {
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
            value: "indicator extraction and carving only (not full memory reconstruction)"
                .to_string(),
            offset: None,
        });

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
