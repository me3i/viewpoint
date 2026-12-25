use viewpoint_core::{
    Analyzer, AnalyzerContext, AnalyzerOutput, Confidence, EvidenceStatus, ExtractedArtifact,
    FindingDraft, MetadataEntry, Severity, StructureNode, TransformationStep, UnresolvedDraft,
    entropy::shannon_entropy,
};

use crate::binary_ext;

/// Static ELF, PE/COFF, Mach-O, and WebAssembly executable header, section, entropy, and anomaly analyzer.
pub struct BinaryAnalyzer;

impl Analyzer for BinaryAnalyzer {
    fn name(&self) -> &'static str {
        "binary"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        ctx.data.starts_with(b"\x7FELF")
            || (ctx.data.starts_with(b"MZ") && ctx.data.len() >= 64)
            || binary_ext::is_macho(ctx.data)
            || binary_ext::is_wasm(ctx.data)
            || binary_ext::is_java_class(ctx.data)
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        let mut out = AnalyzerOutput::default();
        if ctx.data.starts_with(b"\x7FELF") {
            analyze_elf(ctx.data, &mut out);
        } else if ctx.data.starts_with(b"MZ") {
            analyze_pe(ctx.data, ctx.name, &mut out);
        } else if binary_ext::is_macho(ctx.data) {
            binary_ext::analyze_macho(ctx.data, &mut out);
        } else if binary_ext::is_wasm(ctx.data) {
            binary_ext::analyze_wasm(ctx.data, &mut out);
        } else if binary_ext::is_java_class(ctx.data) {
            binary_ext::analyze_java_class(ctx.data, &mut out);
        }
        out
    }
}

fn analyze_elf(data: &[u8], out: &mut AnalyzerOutput) {
    if data.len() < 52 {
        out.unresolved.push(UnresolvedDraft {
            reason: format!(
                "Truncated ELF header ({} bytes; expected at least 52)",
                data.len()
            ),
            offset: Some(0),
            limit_hit: false,
        });
        return;
    }
    let class = data[4]; // 1=32, 2=64
    let endian = data[5]; // 1=LE, 2=BE
    let le = endian == 1;
    let is_64 = class == 2;

    let read_u16 = |off: usize| -> Option<u16> {
        let s = data.get(off..off + 2)?;
        Some(if le {
            u16::from_le_bytes([s[0], s[1]])
        } else {
            u16::from_be_bytes([s[0], s[1]])
        })
    };
    let read_u32 = |off: usize| -> Option<u32> {
        let s = data.get(off..off + 4)?;
        Some(if le {
            u32::from_le_bytes([s[0], s[1], s[2], s[3]])
        } else {
            u32::from_be_bytes([s[0], s[1], s[2], s[3]])
        })
    };
    let read_u64 = |off: usize| -> Option<u64> {
        let s = data.get(off..off + 8)?;
        Some(if le {
            u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
        } else {
            u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
        })
    };

    let e_type = read_u16(16).unwrap_or(0);
    let e_machine = read_u16(18).unwrap_or(0);
    let type_name = match e_type {
        1 => "REL (relocatable)",
        2 => "EXEC (executable)",
        3 => "DYN (shared/PIE)",
        4 => "CORE (core dump)",
        _ => "unknown",
    };
    let arch_name = match e_machine {
        0x03 => "x86",
        0x28 => "ARM",
        0x3E => "x86-64",
        0xB7 => "AArch64",
        0xF3 => "RISC-V",
        _ => "other",
    };

    out.metadata.push(MetadataEntry {
        group: "elf".to_string(),
        key: "class".to_string(),
        value: if is_64 { "ELF64" } else { "ELF32" }.to_string(),
        offset: Some(4),
    });
    out.metadata.push(MetadataEntry {
        group: "elf".to_string(),
        key: "endianness".to_string(),
        value: if le { "little-endian" } else { "big-endian" }.to_string(),
        offset: Some(5),
    });
    out.metadata.push(MetadataEntry {
        group: "elf".to_string(),
        key: "type".to_string(),
        value: type_name.to_string(),
        offset: Some(16),
    });
    out.metadata.push(MetadataEntry {
        group: "elf".to_string(),
        key: "machine".to_string(),
        value: format!("{arch_name} (0x{e_machine:x})"),
        offset: Some(18),
    });

    if is_64 && data.len() >= 64 {
        let entry = read_u64(24).unwrap_or(0);
        let shoff = read_u64(40).unwrap_or(0) as usize;
        let shentsize = read_u16(58).unwrap_or(0) as usize;
        let shnum = read_u16(60).unwrap_or(0) as usize;
        let shstrndx = read_u16(62).unwrap_or(0) as usize;

        out.metadata.push(MetadataEntry {
            group: "elf".to_string(),
            key: "entry_point".to_string(),
            value: format!("0x{entry:x}"),
            offset: Some(24),
        });

        let shstr_off = if shstrndx < shnum && shentsize >= 64 {
            let e = shoff.saturating_add(shstrndx.saturating_mul(shentsize));
            read_u64(e + 24).map(|v| v as usize)
        } else {
            None
        };

        for i in 0..shnum.min(128) {
            if shentsize < 64 {
                break;
            }
            let e = shoff.saturating_add(i.saturating_mul(shentsize));
            if e + 64 > data.len() {
                break;
            }
            let name_off = read_u32(e).unwrap_or(0) as usize;
            let flags = read_u64(e + 8).unwrap_or(0);
            let s_off = read_u64(e + 24).unwrap_or(0) as usize;
            let s_size = read_u64(e + 32).unwrap_or(0) as usize;
            let s_name = shstr_off
                .and_then(|so| data.get(so.saturating_add(name_off)..))
                .map(read_cstr)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("section_{i}"));

            let is_w = (flags & 0x1) != 0;
            let is_x = (flags & 0x4) != 0;
            let ent = if s_size > 0 && s_off.saturating_add(s_size) <= data.len() {
                shannon_entropy(&data[s_off..s_off + s_size.min(65536)])
            } else {
                0.0
            };

            if is_w && is_x {
                out.findings.push(FindingDraft {
                    title: format!("ELF writable+executable section '{s_name}'"),
                    category: "binary_security".to_string(),
                    severity: Severity::High,
                    confidence: Confidence::Confirmed,
                    status: EvidenceStatus::Confirmed,
                    description: "Section has both SHF_WRITE and SHF_EXECINSTR flags.".to_string(),
                    evidence: format!("flags=0x{flags:x}, offset=0x{s_off:x}"),
                    offset: Some(s_off as u64),
                    extraction_hint: None,
                });
            }
            if ent >= 7.4 && s_size >= 512 {
                out.findings.push(FindingDraft {
                    title: format!("High-entropy ELF section '{s_name}'"),
                    category: "binary_packing".to_string(),
                    severity: Severity::Medium,
                    confidence: Confidence::High,
                    status: EvidenceStatus::Heuristic,
                    description: format!("Section entropy is {ent:.3} bits/byte (possible packed/encrypted code or data)."),
                    evidence: format!("size={s_size}, entropy={ent:.3}"),
                    offset: Some(s_off as u64),
                    extraction_hint: None,
                });
            }

            out.structure.push(StructureNode {
                name: s_name,
                offset: s_off as u64,
                size: s_size as u64,
                detail: format!(
                    "flags={}{} ent={ent:.2}",
                    if is_w { "W" } else { "-" },
                    if is_x { "X" } else { "-" }
                ),
                status: Some("valid".to_string()),
                children: Vec::new(),
            });
        }
    } else if class == 1 && data.len() >= 52 {
        let entry = read_u32(24).unwrap_or(0);
        let shoff = read_u32(32).unwrap_or(0) as usize;
        let shentsize = read_u16(46).unwrap_or(0) as usize;
        let shnum = read_u16(48).unwrap_or(0) as usize;
        let shstrndx = read_u16(50).unwrap_or(0) as usize;

        out.metadata.push(MetadataEntry {
            group: "elf".to_string(),
            key: "entry_point".to_string(),
            value: format!("0x{entry:x}"),
            offset: Some(24),
        });

        let shstr_off = if shstrndx < shnum && shentsize >= 40 {
            let e = shoff.saturating_add(shstrndx.saturating_mul(shentsize));
            read_u32(e + 16).map(|v| v as usize)
        } else {
            None
        };

        for i in 0..shnum.min(128) {
            if shentsize < 40 {
                break;
            }
            let e = shoff.saturating_add(i.saturating_mul(shentsize));
            if e + 40 > data.len() {
                break;
            }
            let name_off = read_u32(e).unwrap_or(0) as usize;
            let flags = read_u32(e + 8).unwrap_or(0);
            let s_off = read_u32(e + 16).unwrap_or(0) as usize;
            let s_size = read_u32(e + 20).unwrap_or(0) as usize;
            let s_name = shstr_off
                .and_then(|so| data.get(so.saturating_add(name_off)..))
                .map(read_cstr)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("section_{i}"));

            let is_w = (flags & 0x1) != 0;
            let is_x = (flags & 0x4) != 0;
            let ent = if s_size > 0 && s_off.saturating_add(s_size) <= data.len() {
                shannon_entropy(&data[s_off..s_off + s_size.min(65536)])
            } else {
                0.0
            };

            if is_w && is_x {
                out.findings.push(FindingDraft {
                    title: format!("ELF writable+executable section '{s_name}'"),
                    category: "binary_security".to_string(),
                    severity: Severity::High,
                    confidence: Confidence::Confirmed,
                    status: EvidenceStatus::Confirmed,
                    description: "Section has both SHF_WRITE and SHF_EXECINSTR flags.".to_string(),
                    evidence: format!("flags=0x{flags:x}, offset=0x{s_off:x}"),
                    offset: Some(s_off as u64),
                    extraction_hint: None,
                });
            }
            if ent >= 7.4 && s_size >= 512 {
                out.findings.push(FindingDraft {
                    title: format!("High-entropy ELF section '{s_name}'"),
                    category: "binary_packing".to_string(),
                    severity: Severity::Medium,
                    confidence: Confidence::High,
                    status: EvidenceStatus::Heuristic,
                    description: format!(
                        "Section entropy is {ent:.3} bits/byte (possible packed/encrypted code or data)."
                    ),
                    evidence: format!("size={s_size}, entropy={ent:.3}"),
                    offset: Some(s_off as u64),
                    extraction_hint: None,
                });
            }

            out.structure.push(StructureNode {
                name: s_name,
                offset: s_off as u64,
                size: s_size as u64,
                detail: format!(
                    "flags={}{} ent={ent:.2}",
                    if is_w { "W" } else { "-" },
                    if is_x { "X" } else { "-" }
                ),
                status: Some("valid".to_string()),
                children: Vec::new(),
            });
        }
    }
}

fn analyze_pe(data: &[u8], root_name: &str, out: &mut AnalyzerOutput) {
    if data.len() < 64 {
        return;
    }
    let pe_off = u32::from_le_bytes([data[60], data[61], data[62], data[63]]) as usize;
    if pe_off + 24 > data.len() || &data[pe_off..pe_off + 4] != b"PE\x00\x00" {
        return;
    }
    let machine = u16::from_le_bytes([data[pe_off + 4], data[pe_off + 5]]);
    let num_sections = u16::from_le_bytes([data[pe_off + 6], data[pe_off + 7]]) as usize;
    let opt_size = u16::from_le_bytes([data[pe_off + 20], data[pe_off + 21]]) as usize;

    let arch = match machine {
        0x014c => "x86 (I386)",
        0x8664 => "x86-64 (AMD64)",
        0xAA64 => "ARM64",
        _ => "other",
    };
    out.metadata.push(MetadataEntry {
        group: "pe".to_string(),
        key: "machine".to_string(),
        value: format!("{arch} (0x{machine:04x})"),
        offset: Some((pe_off + 4) as u64),
    });
    out.metadata.push(MetadataEntry {
        group: "pe".to_string(),
        key: "sections".to_string(),
        value: num_sections.to_string(),
        offset: Some((pe_off + 6) as u64),
    });

    let Some(opt_off) = pe_off.checked_add(24) else {
        return;
    };
    let Some(sec_table) = opt_off.checked_add(opt_size) else {
        return;
    };
    let mut max_raw_end = sec_table;

    for i in 0..num_sections.min(96) {
        let Some(e) = i.checked_mul(40).and_then(|off| sec_table.checked_add(off)) else {
            break;
        };
        if e.saturating_add(40) > data.len() {
            break;
        }
        let s_name = read_cstr(&data[e..e + 8]);
        let raw_size =
            u32::from_le_bytes([data[e + 16], data[e + 17], data[e + 18], data[e + 19]]) as usize;
        let raw_ptr =
            u32::from_le_bytes([data[e + 20], data[e + 21], data[e + 22], data[e + 23]]) as usize;
        let chars = u32::from_le_bytes([data[e + 36], data[e + 37], data[e + 38], data[e + 39]]);
        let Some(end) = raw_ptr.checked_add(raw_size) else {
            continue;
        };
        if end > max_raw_end && end <= data.len() {
            max_raw_end = end;
        }

        let is_w = (chars & 0x8000_0000) != 0;
        let is_x = (chars & 0x2000_0000) != 0;
        let ent = if raw_size > 0 && end <= data.len() {
            shannon_entropy(&data[raw_ptr..end.min(raw_ptr.saturating_add(65536))])
        } else {
            0.0
        };

        if is_w && is_x {
            out.findings.push(FindingDraft {
                title: format!("PE writable+executable section '{s_name}'"),
                category: "binary_security".to_string(),
                severity: Severity::High,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: "PE section has both IMAGE_SCN_MEM_WRITE and IMAGE_SCN_MEM_EXECUTE."
                    .to_string(),
                evidence: format!("characteristics=0x{chars:08x}"),
                offset: Some(raw_ptr as u64),
                extraction_hint: None,
            });
        }
        if ent >= 7.4 && raw_size >= 512 {
            out.findings.push(FindingDraft {
                title: format!("High-entropy PE section '{s_name}'"),
                category: "binary_packing".to_string(),
                severity: Severity::Medium,
                confidence: Confidence::High,
                status: EvidenceStatus::Heuristic,
                description: format!(
                    "Section entropy is {ent:.3} bits/byte (possible packer such as UPX/VMProtect)."
                ),
                evidence: format!("size={raw_size}, entropy={ent:.3}"),
                offset: Some(raw_ptr as u64),
                extraction_hint: None,
            });
        }

        out.structure.push(StructureNode {
            name: s_name,
            offset: raw_ptr as u64,
            size: raw_size as u64,
            detail: format!("ent={ent:.2}, chars=0x{chars:08x}"),
            status: Some("valid".to_string()),
            children: Vec::new(),
        });
    }

    // Check IMAGE_DIRECTORY_ENTRY_SECURITY (data directory index 4) for Authenticode signatures.
    let security_range = pe_security_directory_range(data, opt_off, opt_size);
    if let Some((sec_off, sec_end)) = security_range {
        out.metadata.push(MetadataEntry {
            group: "pe".to_string(),
            key: "authenticode_signature".to_string(),
            value: format!("{} bytes at 0x{sec_off:x}", sec_end.saturating_sub(sec_off)),
            offset: Some(sec_off as u64),
        });
        out.structure.push(StructureNode {
            name: "SECURITY_DIRECTORY".to_string(),
            offset: sec_off as u64,
            size: sec_end.saturating_sub(sec_off) as u64,
            detail: "PE Authenticode signature table".to_string(),
            status: Some("valid".to_string()),
            children: Vec::new(),
        });
    }

    // Exclude Authenticode signature bytes from unknown overlay warnings.
    let overlay_start = match security_range {
        Some((sec_off, sec_end))
            if sec_off >= max_raw_end && sec_off.saturating_sub(max_raw_end) < 16 =>
        {
            sec_end
        }
        _ => max_raw_end,
    };

    if overlay_start < data.len() && data.len().saturating_sub(overlay_start) >= 16 {
        let overlay = &data[overlay_start..];
        let name = format!("{root_name}.overlay_at_{overlay_start}");
        out.findings.push(FindingDraft {
            title: "PE overlay data detected".to_string(),
            category: "embedded".to_string(),
            severity: Severity::Medium,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Extracted,
            description: format!(
                "Found {} bytes appended after the last PE section.",
                overlay.len()
            ),
            evidence: format!("offset=0x{overlay_start:x}, len={}", overlay.len()),
            offset: Some(overlay_start as u64),
            extraction_hint: Some(name.clone()),
        });
        out.extracted.push(ExtractedArtifact {
            name,
            data: overlay.to_vec(),
            step: TransformationStep {
                method: "pe_overlay".to_string(),
                detail: "Bytes after last PE section".to_string(),
                offset: Some(overlay_start as u64),
                length: Some(overlay.len() as u64),
            },
            is_decode_step: false,
        });
    }
}

/// Returns `(start, end)` file offsets of `IMAGE_DIRECTORY_ENTRY_SECURITY` (index 4) if present.
fn pe_security_directory_range(
    data: &[u8],
    opt_off: usize,
    opt_size: usize,
) -> Option<(usize, usize)> {
    let opt_end = opt_off.checked_add(opt_size)?;
    if opt_size < 2 || opt_end > data.len() {
        return None;
    }
    let magic = u16::from_le_bytes([data[opt_off], data[opt_off + 1]]);
    let (num_rva_rel, dd_rel) = match magic {
        0x010b => (92usize, 96usize),   // PE32
        0x020b => (108usize, 112usize), // PE32+
        _ => return None,
    };
    let num_rva_off = opt_off.checked_add(num_rva_rel)?;
    let sec_entry_off = opt_off.checked_add(dd_rel)?.checked_add(4 * 8)?;
    if num_rva_off.checked_add(4)? > opt_end || sec_entry_off.checked_add(8)? > opt_end {
        return None;
    }
    let num_rva = u32::from_le_bytes([
        data[num_rva_off],
        data[num_rva_off + 1],
        data[num_rva_off + 2],
        data[num_rva_off + 3],
    ]);
    if num_rva <= 4 {
        return None;
    }
    let sec_off = u32::from_le_bytes([
        data[sec_entry_off],
        data[sec_entry_off + 1],
        data[sec_entry_off + 2],
        data[sec_entry_off + 3],
    ]) as usize;
    let sec_size = u32::from_le_bytes([
        data[sec_entry_off + 4],
        data[sec_entry_off + 5],
        data[sec_entry_off + 6],
        data[sec_entry_off + 7],
    ]) as usize;
    if sec_off == 0 || sec_size == 0 {
        return None;
    }
    let sec_end = sec_off.checked_add(sec_size)?;
    if sec_end <= data.len() {
        Some((sec_off, sec_end))
    } else {
        None
    }
}

fn read_cstr(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use viewpoint_core::{ArtifactId, InvestigationMode, Limits, identify::identify};

    #[test]
    fn parses_minimal_elf64_header() {
        let mut elf = vec![0u8; 64];
        elf[0..4].copy_from_slice(b"\x7FELF");
        elf[4] = 2; // 64-bit
        elf[5] = 1; // LE
        elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // DYN
        elf[18..20].copy_from_slice(&0x3Eu16.to_le_bytes()); // x86-64
        elf[24..32].copy_from_slice(&0x401000u64.to_le_bytes());

        let id = ArtifactId("A0001".to_string());
        let ident = identify(&elf, "a.elf");
        let limits = Limits::for_mode(InvestigationMode::Default);
        let ctx = AnalyzerContext {
            id: &id,
            name: "a.elf",
            data: &elf,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Default,
            limits: &limits,
        };
        let out = BinaryAnalyzer.analyze(&ctx);
        assert!(out.metadata.iter().any(|m| m.value.contains("x86-64")));
        assert!(out.metadata.iter().any(|m| m.value == "0x401000"));
    }

    #[test]
    fn parses_elf32_section_headers_and_rwx_flag() {
        // ELF32 header (52B) + shstrtab (16B at 0x40) + 2 section headers (80B at 0x60)
        let mut elf = vec![0u8; 0xB0];
        elf[0..4].copy_from_slice(b"\x7FELF");
        elf[4] = 1; // 32-bit
        elf[5] = 1; // LE
        elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // EXEC
        elf[18..20].copy_from_slice(&0x03u16.to_le_bytes()); // x86
        elf[24..28].copy_from_slice(&0x0804_8000u32.to_le_bytes()); // entry
        elf[32..36].copy_from_slice(&0x60u32.to_le_bytes()); // e_shoff
        elf[46..48].copy_from_slice(&40u16.to_le_bytes()); // e_shentsize
        elf[48..50].copy_from_slice(&2u16.to_le_bytes()); // e_shnum
        elf[50..52].copy_from_slice(&1u16.to_le_bytes()); // e_shstrndx

        // shstrtab at 0x40: "\0.rwx\0.shstrtab\0"
        elf[0x40..0x50].copy_from_slice(b"\0.rwx\0.shstrtab\0");

        // Section 0: .rwx (offset 0x40, size 4, flags W|X = 0x5)
        let s0 = 0x60;
        elf[s0..s0 + 4].copy_from_slice(&1u32.to_le_bytes()); // sh_name
        elf[s0 + 8..s0 + 12].copy_from_slice(&0x5u32.to_le_bytes()); // SHF_WRITE | SHF_EXECINSTR
        elf[s0 + 16..s0 + 20].copy_from_slice(&0x40u32.to_le_bytes()); // sh_offset
        elf[s0 + 20..s0 + 24].copy_from_slice(&4u32.to_le_bytes()); // sh_size

        // Section 1: .shstrtab (offset 0x40, size 16)
        let s1 = 0x88;
        elf[s1..s1 + 4].copy_from_slice(&6u32.to_le_bytes()); // sh_name
        elf[s1 + 16..s1 + 20].copy_from_slice(&0x40u32.to_le_bytes()); // sh_offset
        elf[s1 + 20..s1 + 24].copy_from_slice(&16u32.to_le_bytes()); // sh_size

        let id = ArtifactId("A0001".to_string());
        let ident = identify(&elf, "a32.elf");
        let limits = Limits::for_mode(InvestigationMode::Default);
        let ctx = AnalyzerContext {
            id: &id,
            name: "a32.elf",
            data: &elf,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Default,
            limits: &limits,
        };
        let out = BinaryAnalyzer.analyze(&ctx);
        assert!(out.metadata.iter().any(|m| m.value == "ELF32"));
        assert!(out.metadata.iter().any(|m| m.value == "0x8048000"));
        assert!(out.structure.iter().any(|s| s.name == ".rwx"));
        assert!(
            out.findings
                .iter()
                .any(|f| f.title.contains("writable+executable") && f.title.contains(".rwx"))
        );
    }
}
