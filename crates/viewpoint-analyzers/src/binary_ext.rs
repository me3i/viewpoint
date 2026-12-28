use viewpoint_core::{
    AnalyzerOutput, Confidence, EvidenceStatus, FindingDraft, MetadataEntry, Severity,
    StructureNode, entropy::shannon_entropy,
};

const MAX_LOAD_COMMANDS: usize = 256;
const MAX_FAT_ARCHES: usize = 16;
const MAX_SECTIONS: usize = 256;
const MAX_WASM_SECTIONS: usize = 256;
const MAX_WASM_ENTRIES: usize = 512;

/// Returns `true` if `data` starts with a recognized thin or fat Mach-O magic header.
#[must_use]
pub fn is_macho(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    let m = &data[0..4];
    if matches!(
        m,
        b"\xFE\xED\xFA\xCE" | b"\xFE\xED\xFA\xCF" | b"\xCE\xFA\xED\xFE" | b"\xCF\xFA\xED\xFE"
    ) {
        return true;
    }
    if matches!(m, b"\xCA\xFE\xBA\xBE" | b"\xCA\xFE\xBA\xBF") && data.len() >= 8 {
        let n = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        // Java class files have minor/major versions resulting in n >= 40; Mach-O fat binaries
        // have a small count of architecture slices (typically 1..=16).
        return (1..=39).contains(&n);
    }
    false
}

/// Returns `true` if `data` starts with the WebAssembly binary magic header `\0asm`.
#[must_use]
pub fn is_wasm(data: &[u8]) -> bool {
    data.len() >= 8 && &data[0..4] == b"\x00asm"
}

/// Returns `true` if `data` looks like a JVM `.class` bytecode file (`CAFEBABE` with major >= 45).
#[must_use]
pub fn is_java_class(data: &[u8]) -> bool {
    if data.len() < 10 || &data[0..4] != b"\xCA\xFE\xBA\xBE" {
        return false;
    }
    let major = u16::from_be_bytes([data[6], data[7]]);
    major >= 45
}

/// Parse JVM `.class` header metadata (class version, JDK release, constant pool size).
pub fn analyze_java_class(data: &[u8], out: &mut AnalyzerOutput) {
    if !is_java_class(data) {
        return;
    }
    let minor = u16::from_be_bytes([data[4], data[5]]);
    let major = u16::from_be_bytes([data[6], data[7]]);
    let cp_count = u16::from_be_bytes([data[8], data[9]]);
    let jdk = match major {
        45 => "JDK 1.1",
        46 => "JDK 1.2",
        47 => "JDK 1.3",
        48 => "JDK 1.4",
        49 => "Java 5",
        50 => "Java 6",
        51 => "Java 7",
        52 => "Java 8",
        55 => "Java 11",
        61 => "Java 17",
        65 => "Java 21",
        69 => "Java 25",
        _ => "other",
    };
    out.metadata.push(MetadataEntry {
        group: "java_class".to_string(),
        key: "version".to_string(),
        value: format!("{major}.{minor} ({jdk})"),
        offset: Some(4),
    });
    out.metadata.push(MetadataEntry {
        group: "java_class".to_string(),
        key: "constant_pool_entries".to_string(),
        value: cp_count.saturating_sub(1).to_string(),
        offset: Some(8),
    });
    out.structure.push(StructureNode {
        name: "class_header".to_string(),
        offset: 0,
        size: 10,
        detail: format!("{jdk} cp_count={cp_count}"),
        status: Some("valid".to_string()),
        children: Vec::new(),
    });
}

/// Analyze a thin or fat/universal Mach-O binary.
pub fn analyze_macho(data: &[u8], out: &mut AnalyzerOutput) {
    if data.len() < 8 {
        return;
    }
    let m = &data[0..4];
    if m == b"\xCA\xFE\xBA\xBE" || m == b"\xCA\xFE\xBA\xBF" {
        let is_fat64 = m == b"\xCA\xFE\xBA\xBF";
        analyze_macho_fat(data, is_fat64, out);
    } else {
        analyze_macho_thin(data, 0, out);
    }
}

fn analyze_macho_fat(data: &[u8], is_fat64: bool, out: &mut AnalyzerOutput) {
    let nfat = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as usize;
    out.metadata.push(MetadataEntry {
        group: "macho".to_string(),
        key: "format".to_string(),
        value: if is_fat64 {
            "Mach-O Fat64 (Universal)"
        } else {
            "Mach-O Fat (Universal)"
        }
        .to_string(),
        offset: Some(0),
    });
    out.metadata.push(MetadataEntry {
        group: "macho".to_string(),
        key: "arch_count".to_string(),
        value: nfat.to_string(),
        offset: Some(4),
    });

    let entry_size = if is_fat64 { 32 } else { 20 };
    let count = nfat.min(MAX_FAT_ARCHES);
    for i in 0..count {
        let e = 8usize.saturating_add(i.saturating_mul(entry_size));
        if e.saturating_add(entry_size) > data.len() {
            out.structure.push(StructureNode {
                name: format!("fat_arch_{i}"),
                offset: e as u64,
                size: 0,
                detail: "truncated fat_arch entry".to_string(),
                status: Some("truncated".to_string()),
                children: Vec::new(),
            });
            break;
        }
        let cputype = read_u32_be(data, e).unwrap_or(0);
        let cpusubtype = read_u32_be(data, e + 4).unwrap_or(0);
        let (slice_off, slice_size) = if is_fat64 {
            (
                read_u64_be(data, e + 8).unwrap_or(0) as usize,
                read_u64_be(data, e + 16).unwrap_or(0) as usize,
            )
        } else {
            (
                read_u32_be(data, e + 8).unwrap_or(0) as usize,
                read_u32_be(data, e + 12).unwrap_or(0) as usize,
            )
        };

        let cpu_name = macho_cpu_name(cputype);
        let mut children = Vec::new();
        let end = slice_off.saturating_add(slice_size);
        let status = if end <= data.len() && slice_size >= 28 {
            let mut sub_out = AnalyzerOutput::default();
            analyze_macho_thin(&data[slice_off..end], slice_off as u64, &mut sub_out);
            children = sub_out.structure;
            for f in sub_out.findings {
                out.findings.push(f);
            }
            for mut m in sub_out.metadata {
                m.key = format!("slice{i}_{}", m.key);
                out.metadata.push(m);
            }
            "valid"
        } else {
            "truncated"
        };

        out.structure.push(StructureNode {
            name: format!("slice_{i}_{cpu_name}"),
            offset: slice_off as u64,
            size: slice_size as u64,
            detail: format!("cputype=0x{cputype:x} subtype=0x{cpusubtype:x}"),
            status: Some(status.to_string()),
            children,
        });
    }
}

fn analyze_macho_thin(data: &[u8], base_off: u64, out: &mut AnalyzerOutput) {
    if data.len() < 28 {
        out.structure.push(StructureNode {
            name: "macho_header".to_string(),
            offset: base_off,
            size: data.len() as u64,
            detail: "truncated Mach-O header (< 28 bytes)".to_string(),
            status: Some("truncated".to_string()),
            children: Vec::new(),
        });
        return;
    }

    let m = &data[0..4];
    let (is_64, le) = match m {
        b"\xFE\xED\xFA\xCE" => (false, false),
        b"\xCE\xFA\xED\xFE" => (false, true),
        b"\xFE\xED\xFA\xCF" => (true, false),
        b"\xCF\xFA\xED\xFE" => (true, true),
        _ => return,
    };

    let header_size = if is_64 { 32 } else { 28 };
    if data.len() < header_size {
        out.structure.push(StructureNode {
            name: "macho_header".to_string(),
            offset: base_off,
            size: data.len() as u64,
            detail: "truncated Mach-O64 header (< 32 bytes)".to_string(),
            status: Some("truncated".to_string()),
            children: Vec::new(),
        });
        return;
    }

    let cputype = read_u32(data, 4, le).unwrap_or(0);
    let cpusubtype = read_u32(data, 8, le).unwrap_or(0);
    let filetype = read_u32(data, 12, le).unwrap_or(0);
    let ncmds = read_u32(data, 16, le).unwrap_or(0) as usize;
    let sizeofcmds = read_u32(data, 20, le).unwrap_or(0) as usize;
    let flags = read_u32(data, 24, le).unwrap_or(0);

    let cpu_name = macho_cpu_name(cputype);
    let file_type_name = match filetype {
        1 => "MH_OBJECT",
        2 => "MH_EXECUTE",
        3 => "MH_FVMLIB",
        4 => "MH_CORE",
        5 => "MH_PRELOAD",
        6 => "MH_DYLIB",
        7 => "MH_DYLINKER",
        8 => "MH_BUNDLE",
        9 => "MH_DYLIB_STUB",
        10 => "MH_DSYM",
        11 => "MH_KEXT_BUNDLE",
        _ => "unknown",
    };

    out.metadata.push(MetadataEntry {
        group: "macho".to_string(),
        key: "class".to_string(),
        value: if is_64 {
            "Mach-O 64-bit"
        } else {
            "Mach-O 32-bit"
        }
        .to_string(),
        offset: Some(base_off),
    });
    out.metadata.push(MetadataEntry {
        group: "macho".to_string(),
        key: "endianness".to_string(),
        value: if le { "little-endian" } else { "big-endian" }.to_string(),
        offset: Some(base_off),
    });
    out.metadata.push(MetadataEntry {
        group: "macho".to_string(),
        key: "cputype".to_string(),
        value: format!("{cpu_name} (0x{cputype:x}, subtype=0x{cpusubtype:x})"),
        offset: Some(base_off + 4),
    });
    out.metadata.push(MetadataEntry {
        group: "macho".to_string(),
        key: "filetype".to_string(),
        value: format!("{file_type_name} ({filetype})"),
        offset: Some(base_off + 12),
    });
    out.metadata.push(MetadataEntry {
        group: "macho".to_string(),
        key: "ncmds".to_string(),
        value: ncmds.to_string(),
        offset: Some(base_off + 16),
    });
    out.metadata.push(MetadataEntry {
        group: "macho".to_string(),
        key: "flags".to_string(),
        value: format!("0x{flags:08x}"),
        offset: Some(base_off + 24),
    });

    if (flags & 0x0002_0000) != 0 {
        out.findings.push(FindingDraft {
            title: "Mach-O allows executable stack".to_string(),
            category: "binary_security".to_string(),
            severity: Severity::Medium,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Confirmed,
            description: "MH_ALLOW_STACK_EXECUTION flag is set in Mach-O header.".to_string(),
            evidence: format!("flags=0x{flags:08x}"),
            offset: Some(base_off + 24),
            extraction_hint: None,
        });
    }

    let cmds_end = header_size.saturating_add(sizeofcmds).min(data.len());
    let mut off = header_size;
    let mut dylibs = Vec::new();
    let mut has_code_sig = false;

    for i in 0..ncmds.min(MAX_LOAD_COMMANDS) {
        if off.saturating_add(8) > cmds_end {
            out.structure.push(StructureNode {
                name: format!("load_cmd_{i}"),
                offset: base_off + off as u64,
                size: 0,
                detail: "truncated load command header".to_string(),
                status: Some("truncated".to_string()),
                children: Vec::new(),
            });
            break;
        }
        let cmd = read_u32(data, off, le).unwrap_or(0);
        let cmdsize = read_u32(data, off + 4, le).unwrap_or(0) as usize;
        if cmdsize < 8 || off.saturating_add(cmdsize) > cmds_end {
            out.structure.push(StructureNode {
                name: format!("load_cmd_{i}"),
                offset: base_off + off as u64,
                size: cmdsize as u64,
                detail: format!("invalid/truncated cmd=0x{cmd:x} cmdsize={cmdsize}"),
                status: Some("malformed".to_string()),
                children: Vec::new(),
            });
            break;
        }
        let cmd_slice = &data[off..off + cmdsize];
        match cmd {
            0x1 => parse_macho_segment(cmd_slice, false, le, data, base_off, out),
            0x19 => parse_macho_segment(cmd_slice, true, le, data, base_off, out),
            0x0C | 0x0D | 0x0E | 0x8000_0018 | 0x8000_001F => {
                // dylib_command / dylinker_command
                let str_off = read_u32(cmd_slice, 8, le).unwrap_or(0) as usize;
                if str_off < cmd_slice.len() {
                    let s = read_cstr(&cmd_slice[str_off..]);
                    if !s.is_empty() {
                        dylibs.push(s.clone());
                        let label = if cmd == 0x0E {
                            "LC_LOAD_DYLINKER"
                        } else if cmd == 0x0D {
                            "LC_ID_DYLIB"
                        } else {
                            "LC_LOAD_DYLIB"
                        };
                        out.structure.push(StructureNode {
                            name: label.to_string(),
                            offset: base_off + off as u64,
                            size: cmdsize as u64,
                            detail: s,
                            status: Some("valid".to_string()),
                            children: Vec::new(),
                        });
                    }
                }
            }
            0x8000_0028 => {
                // LC_MAIN
                if cmd_slice.len() >= 16 {
                    let entryoff = read_u64(cmd_slice, 8, le).unwrap_or(0);
                    out.metadata.push(MetadataEntry {
                        group: "macho".to_string(),
                        key: "entry_offset".to_string(),
                        value: format!("0x{entryoff:x}"),
                        offset: Some(base_off + off as u64 + 8),
                    });
                }
            }
            0x1B => {
                // LC_UUID
                if cmd_slice.len() >= 24 {
                    let u = &cmd_slice[8..24];
                    let uuid = format!(
                        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                        u[0],
                        u[1],
                        u[2],
                        u[3],
                        u[4],
                        u[5],
                        u[6],
                        u[7],
                        u[8],
                        u[9],
                        u[10],
                        u[11],
                        u[12],
                        u[13],
                        u[14],
                        u[15]
                    );
                    out.metadata.push(MetadataEntry {
                        group: "macho".to_string(),
                        key: "uuid".to_string(),
                        value: uuid,
                        offset: Some(base_off + off as u64 + 8),
                    });
                }
            }
            0x1D => {
                // LC_CODE_SIGNATURE
                if cmd_slice.len() >= 16 {
                    has_code_sig = true;
                    let dataoff = read_u32(cmd_slice, 8, le).unwrap_or(0);
                    let datasize = read_u32(cmd_slice, 12, le).unwrap_or(0);
                    out.structure.push(StructureNode {
                        name: "LC_CODE_SIGNATURE".to_string(),
                        offset: base_off + dataoff as u64,
                        size: datasize as u64,
                        detail: "code signature blob".to_string(),
                        status: Some("valid".to_string()),
                        children: Vec::new(),
                    });
                }
            }
            0x02 => {
                // LC_SYMTAB
                if cmd_slice.len() >= 24 {
                    let symoff = read_u32(cmd_slice, 8, le).unwrap_or(0);
                    let nsyms = read_u32(cmd_slice, 12, le).unwrap_or(0);
                    out.metadata.push(MetadataEntry {
                        group: "macho".to_string(),
                        key: "symbols".to_string(),
                        value: format!("{nsyms} (symoff=0x{symoff:x})"),
                        offset: Some(base_off + off as u64 + 8),
                    });
                }
            }
            0x2A => {
                // LC_SOURCE_VERSION
                if cmd_slice.len() >= 16 {
                    let ver = read_u64(cmd_slice, 8, le).unwrap_or(0);
                    let a = (ver >> 40) & 0xFF_FFFF;
                    let b = (ver >> 30) & 0x3FF;
                    let c = (ver >> 20) & 0x3FF;
                    let d = (ver >> 10) & 0x3FF;
                    let e = ver & 0x3FF;
                    out.metadata.push(MetadataEntry {
                        group: "macho".to_string(),
                        key: "source_version".to_string(),
                        value: format!("{a}.{b}.{c}.{d}.{e}"),
                        offset: Some(base_off + off as u64 + 8),
                    });
                }
            }
            0x32 => {
                // LC_BUILD_VERSION
                if cmd_slice.len() >= 24 {
                    let platform = read_u32(cmd_slice, 8, le).unwrap_or(0);
                    let minos = read_u32(cmd_slice, 12, le).unwrap_or(0);
                    let sdk = read_u32(cmd_slice, 16, le).unwrap_or(0);
                    let plat_name = match platform {
                        1 => "macOS",
                        2 => "iOS",
                        3 => "tvOS",
                        4 => "watchOS",
                        5 => "bridgeOS",
                        6 => "Mac Catalyst",
                        7 => "iOS Simulator",
                        _ => "Other",
                    };
                    let fmt_ver = |v: u32| format!("{}.{}.{}", v >> 16, (v >> 8) & 0xFF, v & 0xFF);
                    out.metadata.push(MetadataEntry {
                        group: "macho".to_string(),
                        key: "build_version".to_string(),
                        value: format!("{plat_name} minos={} sdk={}", fmt_ver(minos), fmt_ver(sdk)),
                        offset: Some(base_off + off as u64 + 8),
                    });
                }
            }
            0x24 | 0x25 | 0x2F | 0x30 => {
                // LC_VERSION_MIN_{MACOSX,IPHONEOS,TVOS,WATCHOS}
                if cmd_slice.len() >= 16 {
                    let ver = read_u32(cmd_slice, 8, le).unwrap_or(0);
                    let sdk = read_u32(cmd_slice, 12, le).unwrap_or(0);
                    let os = match cmd {
                        0x24 => "macOS",
                        0x25 => "iOS",
                        0x2F => "tvOS",
                        _ => "watchOS",
                    };
                    let fmt_ver = |v: u32| format!("{}.{}.{}", v >> 16, (v >> 8) & 0xFF, v & 0xFF);
                    out.metadata.push(MetadataEntry {
                        group: "macho".to_string(),
                        key: "version_min".to_string(),
                        value: format!("{os} min={} sdk={}", fmt_ver(ver), fmt_ver(sdk)),
                        offset: Some(base_off + off as u64 + 8),
                    });
                }
            }
            0x21 | 0x2C => {
                // LC_ENCRYPTION_INFO / LC_ENCRYPTION_INFO_64
                if cmd_slice.len() >= 20 {
                    let cryptoff = read_u32(cmd_slice, 8, le).unwrap_or(0);
                    let cryptsize = read_u32(cmd_slice, 12, le).unwrap_or(0);
                    let cryptid = read_u32(cmd_slice, 16, le).unwrap_or(0);
                    if cryptid != 0 {
                        out.findings.push(FindingDraft {
                            title: "Mach-O encrypted segment detected".to_string(),
                            category: "binary_packing".to_string(),
                            severity: Severity::Medium,
                            confidence: Confidence::Confirmed,
                            status: EvidenceStatus::Confirmed,
                            description: format!(
                                "LC_ENCRYPTION_INFO reports cryptid={cryptid} (e.g. App Store FairPlay)."
                            ),
                            evidence: format!("cryptoff=0x{cryptoff:x}, cryptsize={cryptsize}"),
                            offset: Some(base_off + cryptoff as u64),
                            extraction_hint: None,
                        });
                    }
                }
            }
            _ => {}
        }
        off = off.saturating_add(cmdsize);
    }

    if !dylibs.is_empty() {
        out.metadata.push(MetadataEntry {
            group: "macho".to_string(),
            key: "dylib_count".to_string(),
            value: dylibs.len().to_string(),
            offset: None,
        });
    }
    if has_code_sig {
        out.metadata.push(MetadataEntry {
            group: "macho".to_string(),
            key: "code_signed".to_string(),
            value: "true (LC_CODE_SIGNATURE present; signature not cryptographically verified)"
                .to_string(),
            offset: None,
        });
    }
}

fn parse_macho_segment(
    cmd: &[u8],
    is_64: bool,
    le: bool,
    full: &[u8],
    base_off: u64,
    out: &mut AnalyzerOutput,
) {
    let min_len = if is_64 { 72 } else { 56 };
    if cmd.len() < min_len {
        return;
    }
    let segname = read_cstr(&cmd[8..24]);
    let (fileoff, filesize, maxprot, initprot, nsects, sect_size) = if is_64 {
        (
            read_u64(cmd, 40, le).unwrap_or(0) as usize,
            read_u64(cmd, 48, le).unwrap_or(0) as usize,
            read_u32(cmd, 56, le).unwrap_or(0),
            read_u32(cmd, 60, le).unwrap_or(0),
            read_u32(cmd, 64, le).unwrap_or(0) as usize,
            80usize,
        )
    } else {
        (
            read_u32(cmd, 32, le).unwrap_or(0) as usize,
            read_u32(cmd, 36, le).unwrap_or(0) as usize,
            read_u32(cmd, 40, le).unwrap_or(0),
            read_u32(cmd, 44, le).unwrap_or(0),
            read_u32(cmd, 48, le).unwrap_or(0) as usize,
            68usize,
        )
    };

    let is_w = (initprot & 0x2) != 0;
    let is_x = (initprot & 0x4) != 0;
    let ent = if filesize > 0 && fileoff.saturating_add(filesize) <= full.len() {
        shannon_entropy(&full[fileoff..fileoff.saturating_add(filesize.min(65536))])
    } else {
        0.0
    };

    if is_w && is_x {
        out.findings.push(FindingDraft {
            title: format!("Mach-O writable+executable segment '{segname}'"),
            category: "binary_security".to_string(),
            severity: Severity::High,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Confirmed,
            description: "Segment initprot has both VM_PROT_WRITE and VM_PROT_EXECUTE.".to_string(),
            evidence: format!("initprot=0x{initprot:x}, maxprot=0x{maxprot:x}"),
            offset: Some(base_off + fileoff as u64),
            extraction_hint: None,
        });
    }
    if ent >= 7.4 && filesize >= 512 {
        out.findings.push(FindingDraft {
            title: format!("High-entropy Mach-O segment '{segname}'"),
            category: "binary_packing".to_string(),
            severity: Severity::Medium,
            confidence: Confidence::High,
            status: EvidenceStatus::Heuristic,
            description: format!(
                "Segment entropy is {ent:.3} bits/byte (possible packed/encrypted content)."
            ),
            evidence: format!("size={filesize}, entropy={ent:.3}"),
            offset: Some(base_off + fileoff as u64),
            extraction_hint: None,
        });
    }

    let mut children = Vec::new();
    for s in 0..nsects.min(MAX_SECTIONS) {
        let so = min_len.saturating_add(s.saturating_mul(sect_size));
        if so.saturating_add(sect_size) > cmd.len() {
            break;
        }
        let sname = read_cstr(&cmd[so..so + 16]);
        let (s_size, s_off) = if is_64 {
            (
                read_u64(cmd, so + 40, le).unwrap_or(0),
                read_u32(cmd, so + 48, le).unwrap_or(0) as u64,
            )
        } else {
            (
                read_u32(cmd, so + 36, le).unwrap_or(0) as u64,
                read_u32(cmd, so + 40, le).unwrap_or(0) as u64,
            )
        };
        children.push(StructureNode {
            name: sname,
            offset: base_off + s_off,
            size: s_size,
            detail: "section".to_string(),
            status: Some("valid".to_string()),
            children: Vec::new(),
        });
    }

    out.structure.push(StructureNode {
        name: if segname.is_empty() {
            "segment".to_string()
        } else {
            segname
        },
        offset: base_off + fileoff as u64,
        size: filesize as u64,
        detail: format!(
            "prot={}{}{} ent={ent:.2} nsects={nsects}",
            if (initprot & 1) != 0 { "R" } else { "-" },
            if is_w { "W" } else { "-" },
            if is_x { "X" } else { "-" },
        ),
        status: Some("valid".to_string()),
        children,
    });
}

fn macho_cpu_name(cputype: u32) -> &'static str {
    match cputype {
        7 => "x86",
        0x0100_0007 => "x86-64",
        12 => "ARM",
        0x0100_000C => "ARM64",
        18 => "PowerPC",
        0x0100_0012 => "PowerPC64",
        _ => "other",
    }
}

/// Analyze a WebAssembly binary module (`.wasm`).
pub fn analyze_wasm(data: &[u8], out: &mut AnalyzerOutput) {
    if !is_wasm(data) {
        return;
    }
    let version = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    out.metadata.push(MetadataEntry {
        group: "wasm".to_string(),
        key: "version".to_string(),
        value: version.to_string(),
        offset: Some(4),
    });
    if version != 1 {
        out.findings.push(FindingDraft {
            title: "Unusual WebAssembly binary version".to_string(),
            category: "format_anomaly".to_string(),
            severity: Severity::Low,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Confirmed,
            description: format!("Expected WASM version 1, found {version}."),
            evidence: format!("version={version}"),
            offset: Some(4),
            extraction_hint: None,
        });
    }

    let mut pos = 8usize;
    let mut section_count = 0usize;
    let mut import_count = 0usize;
    let mut export_count = 0usize;
    let mut func_count = 0usize;
    let mut custom_sections = Vec::new();

    while pos < data.len() && section_count < MAX_WASM_SECTIONS {
        let sec_start = pos;
        let sec_id = data[pos];
        pos += 1;
        let Some((sec_size, next_pos)) = read_leb128_u32(data, pos) else {
            out.structure.push(StructureNode {
                name: format!("wasm_section_id_{sec_id}"),
                offset: sec_start as u64,
                size: 0,
                detail: "truncated/invalid LEB128 section length".to_string(),
                status: Some("truncated".to_string()),
                children: Vec::new(),
            });
            break;
        };
        pos = next_pos;
        let sec_end = pos.saturating_add(sec_size as usize);
        if sec_end > data.len() {
            out.structure.push(StructureNode {
                name: wasm_section_name(sec_id).to_string(),
                offset: sec_start as u64,
                size: sec_size as u64,
                detail: "section extends past end of file".to_string(),
                status: Some("truncated".to_string()),
                children: Vec::new(),
            });
            break;
        }
        let body = &data[pos..sec_end];
        let mut detail = format!("id={sec_id}");

        match sec_id {
            0 => {
                // Custom section
                if let Some((name, after_name)) = read_wasm_name(body, 0) {
                    custom_sections.push(name.clone());
                    let payload = &body[after_name..];
                    detail = format!("custom name='{name}' payload={}B", payload.len());
                    let ent = if payload.len() >= 512 {
                        shannon_entropy(&payload[..payload.len().min(65536)])
                    } else {
                        0.0
                    };
                    if ent >= 7.4 && payload.len() >= 512 {
                        out.findings.push(FindingDraft {
                            title: format!("High-entropy WASM custom section '{name}'"),
                            category: "embedded".to_string(),
                            severity: Severity::Medium,
                            confidence: Confidence::High,
                            status: EvidenceStatus::Heuristic,
                            description: format!(
                                "Custom section entropy is {ent:.3} bits/byte (possible packed/encrypted payload)."
                            ),
                            evidence: format!("size={}, entropy={ent:.3}", payload.len()),
                            offset: Some((pos + after_name) as u64),
                            extraction_hint: None,
                        });
                    }
                }
            }
            1 => {
                if let Some((count, _)) = read_leb128_u32(body, 0) {
                    detail = format!("{count} types");
                }
            }
            2 => {
                if let Some((count, mut bp)) = read_leb128_u32(body, 0) {
                    import_count = count as usize;
                    let mut preview = Vec::new();
                    for _ in 0..(count as usize).min(MAX_WASM_ENTRIES) {
                        let Some((mod_name, p1)) = read_wasm_name(body, bp) else {
                            break;
                        };
                        let Some((field_name, p2)) = read_wasm_name(body, p1) else {
                            break;
                        };
                        let Some(&kind) = body.get(p2) else {
                            break;
                        };
                        bp = p2 + 1;
                        // Skip import descriptor
                        match kind {
                            0 => {
                                // func typeidx
                                let Some((_, p3)) = read_leb128_u32(body, bp) else {
                                    break;
                                };
                                bp = p3;
                            }
                            1 => {
                                // table: elemtype + limits
                                bp = skip_limits(body, bp.saturating_add(1));
                            }
                            2 => {
                                // memory: limits
                                bp = skip_limits(body, bp);
                            }
                            3 => {
                                // global: valtype + mut
                                bp = bp.saturating_add(2);
                            }
                            _ => break,
                        }
                        if preview.len() < 8 {
                            preview.push(format!("{mod_name}.{field_name}"));
                        }
                    }
                    detail = format!("{count} imports");
                    if !preview.is_empty() {
                        out.metadata.push(MetadataEntry {
                            group: "wasm".to_string(),
                            key: "imports_sample".to_string(),
                            value: preview.join(", "),
                            offset: Some(pos as u64),
                        });
                    }
                }
            }
            3 => {
                if let Some((count, _)) = read_leb128_u32(body, 0) {
                    func_count = count as usize;
                    detail = format!("{count} functions");
                }
            }
            5 => {
                if let Some((count, _)) = read_leb128_u32(body, 0) {
                    detail = format!("{count} memories");
                }
            }
            7 => {
                if let Some((count, mut bp)) = read_leb128_u32(body, 0) {
                    export_count = count as usize;
                    let mut preview = Vec::new();
                    for _ in 0..(count as usize).min(MAX_WASM_ENTRIES) {
                        let Some((exp_name, p1)) = read_wasm_name(body, bp) else {
                            break;
                        };
                        let Some(&kind) = body.get(p1) else {
                            break;
                        };
                        let Some((_, p2)) = read_leb128_u32(body, p1 + 1) else {
                            break;
                        };
                        bp = p2;
                        if preview.len() < 8 {
                            let k = match kind {
                                0 => "func",
                                1 => "table",
                                2 => "mem",
                                3 => "global",
                                _ => "other",
                            };
                            preview.push(format!("{exp_name}({k})"));
                        }
                    }
                    detail = format!("{count} exports");
                    if !preview.is_empty() {
                        out.metadata.push(MetadataEntry {
                            group: "wasm".to_string(),
                            key: "exports_sample".to_string(),
                            value: preview.join(", "),
                            offset: Some(pos as u64),
                        });
                    }
                }
            }
            8 => {
                if let Some((start_idx, _)) = read_leb128_u32(body, 0) {
                    detail = format!("start func index {start_idx}");
                }
            }
            10 => {
                if let Some((count, _)) = read_leb128_u32(body, 0) {
                    detail = format!("{count} code bodies");
                }
            }
            11 => {
                if let Some((count, _)) = read_leb128_u32(body, 0) {
                    detail = format!("{count} data segments");
                }
            }
            _ => {}
        }

        out.structure.push(StructureNode {
            name: wasm_section_name(sec_id).to_string(),
            offset: sec_start as u64,
            size: (sec_end - sec_start) as u64,
            detail,
            status: Some("valid".to_string()),
            children: Vec::new(),
        });

        pos = sec_end;
        section_count += 1;
    }

    out.metadata.push(MetadataEntry {
        group: "wasm".to_string(),
        key: "sections".to_string(),
        value: section_count.to_string(),
        offset: None,
    });
    out.metadata.push(MetadataEntry {
        group: "wasm".to_string(),
        key: "functions".to_string(),
        value: func_count.to_string(),
        offset: None,
    });
    out.metadata.push(MetadataEntry {
        group: "wasm".to_string(),
        key: "imports".to_string(),
        value: import_count.to_string(),
        offset: None,
    });
    out.metadata.push(MetadataEntry {
        group: "wasm".to_string(),
        key: "exports".to_string(),
        value: export_count.to_string(),
        offset: None,
    });
    if !custom_sections.is_empty() {
        out.metadata.push(MetadataEntry {
            group: "wasm".to_string(),
            key: "custom_sections".to_string(),
            value: custom_sections.join(", "),
            offset: None,
        });
    }
}

fn wasm_section_name(id: u8) -> &'static str {
    match id {
        0 => "Custom",
        1 => "Type",
        2 => "Import",
        3 => "Function",
        4 => "Table",
        5 => "Memory",
        6 => "Global",
        7 => "Export",
        8 => "Start",
        9 => "Element",
        10 => "Code",
        11 => "Data",
        12 => "DataCount",
        _ => "Unknown",
    }
}

fn read_leb128_u32(data: &[u8], mut pos: usize) -> Option<(u32, usize)> {
    let mut result = 0u32;
    let mut shift = 0u32;
    for _ in 0..5 {
        let &byte = data.get(pos)?;
        pos += 1;
        let low = u32::from(byte & 0x7F);
        if shift == 28 && (byte & 0x70) != 0 {
            return None; // overflow
        }
        result |= low << shift;
        if (byte & 0x80) == 0 {
            return Some((result, pos));
        }
        shift += 7;
    }
    None
}

fn read_wasm_name(data: &[u8], pos: usize) -> Option<(String, usize)> {
    let (len, start) = read_leb128_u32(data, pos)?;
    let end = start.checked_add(len as usize)?;
    if end > data.len() {
        return None;
    }
    let s = String::from_utf8_lossy(&data[start..end]).into_owned();
    Some((s, end))
}

fn skip_limits(data: &[u8], pos: usize) -> usize {
    let Some(&flags) = data.get(pos) else {
        return data.len();
    };
    let Some((_, p1)) = read_leb128_u32(data, pos + 1) else {
        return data.len();
    };
    if (flags & 0x01) != 0 {
        read_leb128_u32(data, p1)
            .map(|(_, p2)| p2)
            .unwrap_or(data.len())
    } else {
        p1
    }
}

fn read_u32(data: &[u8], off: usize, le: bool) -> Option<u32> {
    let s = data.get(off..off + 4)?;
    Some(if le {
        u32::from_le_bytes([s[0], s[1], s[2], s[3]])
    } else {
        u32::from_be_bytes([s[0], s[1], s[2], s[3]])
    })
}

fn read_u32_be(data: &[u8], off: usize) -> Option<u32> {
    let s = data.get(off..off + 4)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64(data: &[u8], off: usize, le: bool) -> Option<u64> {
    let s = data.get(off..off + 8)?;
    Some(if le {
        u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    } else {
        u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    })
}

fn read_u64_be(data: &[u8], off: usize) -> Option<u64> {
    let s = data.get(off..off + 8)?;
    Some(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_cstr(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_minimal_macho64(initprot: u32, dylib_path: &str) -> Vec<u8> {
        let seg_cmd_size = 72u32;
        let dylib_str_off = 24u32;
        let mut dylib_bytes = dylib_path.as_bytes().to_vec();
        dylib_bytes.push(0);
        while dylib_bytes.len() % 4 != 0 {
            dylib_bytes.push(0);
        }
        let dylib_cmd_size = dylib_str_off + dylib_bytes.len() as u32;
        let sizeofcmds = seg_cmd_size + dylib_cmd_size;

        let mut buf = Vec::new();
        // MH_MAGIC_64 LE
        buf.extend_from_slice(&0xFEED_FACFu32.to_le_bytes());
        buf.extend_from_slice(&0x0100_000Cu32.to_le_bytes()); // ARM64
        buf.extend_from_slice(&0u32.to_le_bytes()); // subtype
        buf.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        buf.extend_from_slice(&2u32.to_le_bytes()); // ncmds
        buf.extend_from_slice(&sizeofcmds.to_le_bytes());
        buf.extend_from_slice(&0x0020_0000u32.to_le_bytes()); // MH_PIE
        buf.extend_from_slice(&0u32.to_le_bytes()); // reserved

        // LC_SEGMENT_64
        buf.extend_from_slice(&0x19u32.to_le_bytes());
        buf.extend_from_slice(&seg_cmd_size.to_le_bytes());
        let mut segname = [0u8; 16];
        segname[..6].copy_from_slice(b"__TEXT");
        buf.extend_from_slice(&segname);
        buf.extend_from_slice(&0x1_0000_0000u64.to_le_bytes()); // vmaddr
        buf.extend_from_slice(&0x1000u64.to_le_bytes()); // vmsize
        buf.extend_from_slice(&0u64.to_le_bytes()); // fileoff
        buf.extend_from_slice(&0x100u64.to_le_bytes()); // filesize
        buf.extend_from_slice(&7u32.to_le_bytes()); // maxprot
        buf.extend_from_slice(&initprot.to_le_bytes()); // initprot
        buf.extend_from_slice(&0u32.to_le_bytes()); // nsects
        buf.extend_from_slice(&0u32.to_le_bytes()); // flags

        // LC_LOAD_DYLIB
        buf.extend_from_slice(&0x0Cu32.to_le_bytes());
        buf.extend_from_slice(&dylib_cmd_size.to_le_bytes());
        buf.extend_from_slice(&dylib_str_off.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // timestamp
        buf.extend_from_slice(&0u32.to_le_bytes()); // current_version
        buf.extend_from_slice(&0u32.to_le_bytes()); // compatibility_version
        buf.extend_from_slice(&dylib_bytes);

        buf
    }

    #[test]
    fn clean_macho64_has_no_high_findings() {
        let data = build_minimal_macho64(5, "/usr/lib/libSystem.B.dylib"); // R|X
        assert!(is_macho(&data));
        let mut out = AnalyzerOutput::default();
        analyze_macho(&data, &mut out);
        assert!(out.metadata.iter().any(|m| m.value.contains("ARM64")));
        assert!(
            out.structure
                .iter()
                .any(|s| s.name == "LC_LOAD_DYLIB" && s.detail.contains("libSystem"))
        );
        assert!(
            !out.findings.iter().any(|f| f.severity >= Severity::High),
            "clean Mach-O should not raise High findings: {:?}",
            out.findings
        );
    }

    #[test]
    fn macho64_flags_rwx_segment_and_handles_truncation() {
        let data = build_minimal_macho64(7, "/usr/lib/libSystem.B.dylib"); // R|W|X
        let mut out = AnalyzerOutput::default();
        analyze_macho(&data, &mut out);
        assert!(
            out.findings
                .iter()
                .any(|f| f.severity == Severity::High && f.title.contains("writable+executable"))
        );

        let mut trunc_out = AnalyzerOutput::default();
        analyze_macho(&data[..16], &mut trunc_out);
        assert!(
            trunc_out
                .structure
                .iter()
                .any(|s| s.status.as_deref() == Some("truncated"))
        );
    }

    #[test]
    fn parses_clean_wasm_module_and_handles_truncated_input() {
        // Minimal valid WASM with Type, Import, Function, Export, Custom("name") sections
        let mut wasm = Vec::new();
        wasm.extend_from_slice(b"\x00asm\x01\x00\x00\x00");
        // Type section (id=1): 1 func type () -> ()
        wasm.extend_from_slice(&[1, 4, 1, 0x60, 0, 0]);
        // Import section (id=2): 1 func env.log (type 0)
        wasm.extend_from_slice(&[2, 11, 1, 3, b'e', b'n', b'v', 3, b'l', b'o', b'g', 0, 0]);
        // Function section (id=3): 1 func of type 0
        wasm.extend_from_slice(&[3, 2, 1, 0]);
        // Export section (id=7): 1 export "run" func 1
        wasm.extend_from_slice(&[7, 7, 1, 3, b'r', b'u', b'n', 0, 1]);
        // Custom section (id=0): name "name", 2 bytes payload
        wasm.extend_from_slice(&[0, 7, 4, b'n', b'a', b'm', b'e', 0, 0]);

        assert!(is_wasm(&wasm));
        let mut out = AnalyzerOutput::default();
        analyze_wasm(&wasm, &mut out);
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "version" && m.value == "1")
        );
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "imports_sample" && m.value.contains("env.log"))
        );
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "exports_sample" && m.value.contains("run(func)"))
        );
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "custom_sections" && m.value == "name")
        );
        assert!(
            !out.findings.iter().any(|f| f.severity >= Severity::High),
            "clean WASM should not raise High findings: {:?}",
            out.findings
        );

        let mut trunc_out = AnalyzerOutput::default();
        analyze_wasm(&wasm[..12], &mut trunc_out);
        assert!(
            trunc_out
                .structure
                .iter()
                .any(|s| s.status.as_deref() == Some("truncated"))
        );
    }

    #[test]
    fn distinguishes_java_class_from_macho_fat() {
        let mut java = vec![0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x3D]; // Java 17 (61)
        java.resize(32, 0);
        assert!(!is_macho(&java));

        let mut fat = vec![0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x02]; // 2 arch slices
        fat.resize(48, 0);
        assert!(is_macho(&fat));
    }

    #[test]
    fn parses_java_class_header() {
        let cls = vec![0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x3D, 0x00, 0x10]; // Java 17, cp=16
        assert!(is_java_class(&cls));
        let mut out = AnalyzerOutput::default();
        analyze_java_class(&cls, &mut out);
        assert!(out.metadata.iter().any(|m| m.value.contains("Java 17")));
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "constant_pool_entries" && m.value == "15")
        );
        assert!(!out.findings.iter().any(|f| f.severity >= Severity::High));
    }
}
