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

            if s_size > 0 && s_off.saturating_add(s_size) <= data.len() {
                extract_elf_section_metadata(
                    &s_name,
                    &data[s_off..s_off + s_size.min(65536)],
                    s_off as u64,
                    le,
                    out,
                );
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

            if s_size > 0 && s_off.saturating_add(s_size) <= data.len() {
                extract_elf_section_metadata(
                    &s_name,
                    &data[s_off..s_off + s_size.min(65536)],
                    s_off as u64,
                    le,
                    out,
                );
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

fn extract_elf_section_metadata(
    name: &str,
    bytes: &[u8],
    sec_off: u64,
    le: bool,
    out: &mut AnalyzerOutput,
) {
    let ru32 = |o: usize| -> Option<u32> {
        let s = bytes.get(o..o + 4)?;
        Some(if le {
            u32::from_le_bytes([s[0], s[1], s[2], s[3]])
        } else {
            u32::from_be_bytes([s[0], s[1], s[2], s[3]])
        })
    };
    match name {
        ".comment" => {
            let parts: Vec<String> = bytes
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .take(8)
                .map(|s| String::from_utf8_lossy(s).trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !parts.is_empty() {
                out.metadata.push(MetadataEntry {
                    group: "elf".to_string(),
                    key: "compiler_comment".to_string(),
                    value: parts.join(" | "),
                    offset: Some(sec_off),
                });
            }
        }
        ".interp" => {
            let interp = read_cstr(bytes);
            if !interp.is_empty() {
                out.metadata.push(MetadataEntry {
                    group: "elf".to_string(),
                    key: "interpreter".to_string(),
                    value: interp,
                    offset: Some(sec_off),
                });
            }
        }
        ".gnu_debuglink" => {
            let dbg = read_cstr(bytes);
            if !dbg.is_empty() {
                let crc_off = (dbg.len() + 1 + 3) & !3;
                let value = match ru32(crc_off) {
                    Some(crc) => format!("{dbg} (crc32=0x{crc:08x})"),
                    None => dbg,
                };
                out.metadata.push(MetadataEntry {
                    group: "elf".to_string(),
                    key: "debuglink".to_string(),
                    value,
                    offset: Some(sec_off),
                });
            }
        }
        ".note.gnu.build-id" if bytes.len() >= 12 => {
            let (Some(namesz), Some(descsz)) = (ru32(0), ru32(4)) else {
                return;
            };
            let desc_off = 12usize.saturating_add(((namesz as usize) + 3) & !3);
            let desc_end = desc_off.saturating_add(descsz as usize);
            if let Some(desc) = bytes.get(desc_off..desc_end)
                && !desc.is_empty()
                && desc.len() <= 64
            {
                let hex = viewpoint_core::hash::to_hex(desc);
                out.metadata.push(MetadataEntry {
                    group: "elf".to_string(),
                    key: "build_id".to_string(),
                    value: hex,
                    offset: Some(sec_off + desc_off as u64),
                });
            }
        }
        ".note.ABI-tag" if bytes.len() >= 32 => {
            let (Some(namesz), Some(descsz)) = (ru32(0), ru32(4)) else {
                return;
            };
            let desc_off = 12usize.saturating_add(((namesz as usize) + 3) & !3);
            if descsz >= 16
                && let (Some(os), Some(maj), Some(min), Some(sub)) = (
                    ru32(desc_off),
                    ru32(desc_off + 4),
                    ru32(desc_off + 8),
                    ru32(desc_off + 12),
                )
            {
                let os_name = match os {
                    0 => "Linux",
                    1 => "GNU/Hurd",
                    2 => "Solaris",
                    3 => "FreeBSD",
                    _ => "Other",
                };
                out.metadata.push(MetadataEntry {
                    group: "elf".to_string(),
                    key: "abi_tag".to_string(),
                    value: format!("{os_name} {maj}.{min}.{sub}"),
                    offset: Some(sec_off + desc_off as u64),
                });
            }
        }
        _ => {}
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
    let timestamp = u32::from_le_bytes([
        data[pe_off + 8],
        data[pe_off + 9],
        data[pe_off + 10],
        data[pe_off + 11],
    ]);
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
    if timestamp > 0 {
        let ts_str = match format_pe_timestamp(timestamp) {
            Some(iso) => format!("{iso} (0x{timestamp:08x})"),
            None => format!("0x{timestamp:08x}"),
        };
        out.metadata.push(MetadataEntry {
            group: "pe".to_string(),
            key: "build_timestamp".to_string(),
            value: ts_str,
            offset: Some((pe_off + 8) as u64),
        });
    }

    let Some(opt_off) = pe_off.checked_add(24) else {
        return;
    };
    if opt_size >= 70 && opt_off + opt_size <= data.len() {
        let opt = &data[opt_off..opt_off + opt_size];
        let magic = u16::from_le_bytes([opt[0], opt[1]]);
        let linker_maj = opt[2];
        let linker_min = opt[3];
        let entry_rva = u32::from_le_bytes([opt[16], opt[17], opt[18], opt[19]]);
        let subsystem = u16::from_le_bytes([opt[68], opt[69]]);
        let sub_name = match subsystem {
            1 => "Native",
            2 => "Windows GUI",
            3 => "Windows Console",
            9 => "Windows CE GUI",
            10 => "EFI Application",
            _ => "Other",
        };
        out.metadata.push(MetadataEntry {
            group: "pe".to_string(),
            key: "pe_format".to_string(),
            value: match magic {
                0x010b => "PE32",
                0x020b => "PE32+",
                _ => "unknown",
            }
            .to_string(),
            offset: Some(opt_off as u64),
        });
        out.metadata.push(MetadataEntry {
            group: "pe".to_string(),
            key: "linker_version".to_string(),
            value: format!("{linker_maj}.{linker_min}"),
            offset: Some((opt_off + 2) as u64),
        });
        out.metadata.push(MetadataEntry {
            group: "pe".to_string(),
            key: "entry_point_rva".to_string(),
            value: format!("0x{entry_rva:x}"),
            offset: Some((opt_off + 16) as u64),
        });
        out.metadata.push(MetadataEntry {
            group: "pe".to_string(),
            key: "subsystem".to_string(),
            value: format!("{sub_name} ({subsystem})"),
            offset: Some((opt_off + 68) as u64),
        });
    }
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

    // Extract CodeView PDB debug path, VS_VERSION_INFO strings, and embedded RT_MANIFEST XML.
    extract_pe_debug_and_rsrc_metadata(data, root_name, out);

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

fn format_pe_timestamp(ts: u32) -> Option<String> {
    let unix_secs = i64::from(ts);
    if unix_secs == 0 {
        return None;
    }
    let days = unix_secs / 86_400;
    let rem = unix_secs % 86_400;
    let h = rem / 3_600;
    let m = (rem % 3_600) / 60;
    let s = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if mo <= 2 { y + 1 } else { y };
    Some(format!("{yr:04}-{mo:02}-{d:02} {h:02}:{m:02}:{s:02} UTC"))
}

fn extract_pe_debug_and_rsrc_metadata(data: &[u8], root_name: &str, out: &mut AnalyzerOutput) {
    let scan = &data[..data.len().min(8 * 1024 * 1024)];

    // 1. CodeView RSDS PDB path: "RSDS" + GUID(16) + Age(4) + NUL-terminated path
    if let Some(pos) = memchr::memmem::find(scan, b"RSDS")
        && pos + 25 < scan.len()
    {
        let path_slice = &scan[pos + 24..scan.len().min(pos + 280)];
        if let Some(nul) = path_slice.iter().position(|&b| b == 0) {
            let pdb = String::from_utf8_lossy(&path_slice[..nul]).into_owned();
            if pdb.len() >= 5
                && pdb.to_ascii_lowercase().ends_with(".pdb")
                && pdb.bytes().all(|b| (0x20..=0x7E).contains(&b))
            {
                let age = u32::from_le_bytes([
                    scan[pos + 20],
                    scan[pos + 21],
                    scan[pos + 22],
                    scan[pos + 23],
                ]);
                out.metadata.push(MetadataEntry {
                    group: "pe_debug".to_string(),
                    key: "pdb_path".to_string(),
                    value: format!("{pdb} (age={age})"),
                    offset: Some(pos as u64),
                });
            }
        }
    }

    // 2. Embedded manifest XML (<assembly ... </assembly>)
    if let Some(start) = memchr::memmem::find(scan, b"<assembly")
        && let Some(end_rel) = memchr::memmem::find(
            &scan[start..scan.len().min(start + 32 * 1024)],
            b"</assembly>",
        )
    {
        let manifest = &scan[start..start + end_rel + 11];
        if let Ok(xml) = std::str::from_utf8(manifest)
            && xml.contains("xmlns")
        {
            let name = format!("{root_name}.manifest.xml");
            out.metadata.push(MetadataEntry {
                group: "pe".to_string(),
                key: "embedded_manifest".to_string(),
                value: format!("{} bytes (extracted)", manifest.len()),
                offset: Some(start as u64),
            });
            out.extracted.push(ExtractedArtifact {
                name,
                data: manifest.to_vec(),
                step: TransformationStep {
                    method: "pe_manifest".to_string(),
                    detail: "PE embedded RT_MANIFEST XML".to_string(),
                    offset: Some(start as u64),
                    length: Some(manifest.len() as u64),
                },
                is_decode_step: false,
            });
        }
    }

    // 3. VS_VERSION_INFO UTF-16LE StringFileInfo entries
    let vi_keys: &[(&str, &str)] = &[
        ("CompanyName", "company_name"),
        ("FileDescription", "file_description"),
        ("FileVersion", "file_version"),
        ("InternalName", "internal_name"),
        ("LegalCopyright", "legal_copyright"),
        ("OriginalFilename", "original_filename"),
        ("ProductName", "product_name"),
        ("ProductVersion", "product_version"),
    ];
    let marker_utf16: Vec<u8> = "StringFileInfo"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    if let Some(sfi_pos) = memchr::memmem::find(scan, &marker_utf16) {
        let win = &scan[sfi_pos..scan.len().min(sfi_pos + 4096)];
        for &(label, out_key) in vi_keys {
            let needle: Vec<u8> = label
                .encode_utf16()
                .chain(std::iter::once(0u16))
                .flat_map(u16::to_le_bytes)
                .collect();
            if let Some(kp) = memchr::memmem::find(win, &needle) {
                let mut vp = kp + needle.len();
                // Align to 4-byte boundary within VS_VERSION_INFO structure.
                let pad = (4 - (vp % 4)) % 4;
                vp = vp.saturating_add(pad);
                if vp + 2 <= win.len() {
                    let units: Vec<u16> = win[vp..]
                        .chunks_exact(2)
                        .take(128)
                        .map(|p| u16::from_le_bytes([p[0], p[1]]))
                        .take_while(|&u| u != 0)
                        .collect();
                    let val = String::from_utf16_lossy(&units).trim().to_string();
                    if !val.is_empty() && val.chars().all(|c| !c.is_control()) {
                        out.metadata.push(MetadataEntry {
                            group: "pe_version".to_string(),
                            key: out_key.to_string(),
                            value: val,
                            offset: Some((sfi_pos + kp) as u64),
                        });
                    }
                }
            }
        }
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
