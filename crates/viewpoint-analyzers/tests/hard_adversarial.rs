//! Hard adversarial stress tests across Round 6 & 7 capabilities.
//! Tests obfuscation, evasion, nested structures, spec edge cases, false-positive
//! controls, bombs/loops, and cross-artifact unified timeline correlation.

use std::io::{Cursor, Write};

use viewpoint_analyzers::default_engine;
use viewpoint_core::{InvestigationMode, Severity};

fn run_engine(name: &str, data: Vec<u8>) -> viewpoint_core::InvestigationReport {
    default_engine().investigate_bytes(name, None, data, InvestigationMode::Deep, None, None)
}

// ============================================================================
// 1. RTF hard evasion & false-positive controls
// ============================================================================

#[test]
fn rtf_objdata_with_injected_noise_groups_and_newlines_extracts_ole() {
    let mut payload = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1".to_vec();
    payload.extend_from_slice(b"HARD_EVASION_RTF_OLE_PAYLOAD_999");
    let mut obfuscated_hex = String::new();
    for (i, b) in payload.iter().enumerate() {
        let h = format!("{b:02x}");
        obfuscated_hex.push_str(&h);
        if i % 2 == 0 {
            obfuscated_hex.push_str("\r\n{\\*\\noiseword}\\bin0 ");
        }
    }
    let rtf =
        format!("{{\\rtf1\\ansi{{\\object\\objemb\\objupdate{{\\*\\objdata {obfuscated_hex}}}}}}}");
    let report = run_engine("evasion.rtf", rtf.into_bytes());
    let ole_children: Vec<_> = report
        .artifacts
        .iter()
        .filter(|a| a.name.ends_with(".ole"))
        .collect();
    assert!(
        !ole_children.is_empty(),
        "expected obfuscated \\objdata OLE payload to be extracted despite injected noise groups"
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.title.contains("auto-updating")),
        "expected \\objupdate auto-updating finding"
    );
}

#[test]
fn rtf_mixed_case_obfuscated_ddeauto_and_clean_page_field() {
    let evil = br"{\rtf1\ansi{\field{\*\fldinst \'64\u68?e\'41\'55\'54\'4f\~cmd.exe\~/c\~whoami}{\fldrslt x}}}";
    let r_evil = run_engine("dde.rtf", evil.to_vec());
    assert!(
        r_evil
            .findings
            .iter()
            .any(|f| f.severity == Severity::High && f.title.contains("DDEAUTO")),
        "expected High DDEAUTO finding for mixed hex/unicode/tilde obfuscation; got {:?}",
        r_evil.findings.iter().map(|f| &f.title).collect::<Vec<_>>()
    );

    let clean = br"{\rtf1\ansi{\field{\*\fldinst PAGE}{\fldrslt 1}} Clean document text.}";
    let r_clean = run_engine("clean.rtf", clean.to_vec());
    assert!(
        r_clean
            .findings
            .iter()
            .all(|f| f.category != "document_rtf"),
        "clean RTF PAGE field should not trigger any document_rtf finding"
    );
}

#[test]
fn rtf_deeply_nested_groups_hit_bound_safely() {
    let mut deep = b"{\\rtf1".to_vec();
    deep.extend(std::iter::repeat_n(b'{', 2500));
    deep.extend(std::iter::repeat_n(b'}', 2500));
    deep.push(b'}');
    let report = run_engine("deep.rtf", deep);
    assert!(
        report.unresolved.iter().any(|u| u.limit_hit),
        "expected RTF depth limit_hit unresolved entry"
    );
}

// ============================================================================
// 2. Android APK hard edge cases (UTF-8 string pool, multi-DEX, clean APK)
// ============================================================================

fn encode_len8(n: usize) -> Vec<u8> {
    if n < 0x80 {
        vec![n as u8]
    } else {
        vec![((n >> 8) | 0x80) as u8, (n & 0xFF) as u8]
    }
}

fn build_utf8_string_pool(strs: &[&str]) -> Vec<u8> {
    let mut offsets = Vec::new();
    let mut data = Vec::new();
    for s in strs {
        offsets.push(data.len() as u32);
        let u16_len = s.encode_utf16().count();
        data.extend(encode_len8(u16_len));
        data.extend(encode_len8(s.len()));
        data.extend_from_slice(s.as_bytes());
        data.push(0);
    }
    let hsz = 28u16;
    let sstart = hsz as usize + offsets.len() * 4;
    let csz = sstart + data.len();
    let mut out = Vec::with_capacity(csz);
    out.extend_from_slice(&0x0001u16.to_le_bytes());
    out.extend_from_slice(&hsz.to_le_bytes());
    out.extend_from_slice(&(csz as u32).to_le_bytes());
    out.extend_from_slice(&(strs.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0x0100u32.to_le_bytes()); // UTF-8 flag
    out.extend_from_slice(&(sstart as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    for o in offsets {
        out.extend_from_slice(&o.to_le_bytes());
    }
    out.extend_from_slice(&data);
    out
}

fn build_axml_start_elem(name_idx: u32, attrs: &[(u32, u8, u32)]) -> Vec<u8> {
    let hsz = 16u16;
    let ext_len = 20 + attrs.len() * 20;
    let csz = hsz as usize + ext_len;
    let mut out = Vec::with_capacity(csz);
    out.extend_from_slice(&0x0102u16.to_le_bytes());
    out.extend_from_slice(&hsz.to_le_bytes());
    out.extend_from_slice(&(csz as u32).to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&u32::MAX.to_le_bytes());
    out.extend_from_slice(&u32::MAX.to_le_bytes());
    out.extend_from_slice(&name_idx.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&(attrs.len() as u16).to_le_bytes());
    out.extend_from_slice(&[0u8; 6]);
    for &(aname, ty, val) in attrs {
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&aname.to_le_bytes());
        let raw = if ty == 0x03 { val } else { u32::MAX };
        out.extend_from_slice(&raw.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.push(0);
        out.push(ty);
        out.extend_from_slice(&val.to_le_bytes());
    }
    out
}

#[test]
fn apk_utf8_axml_multidex_and_clean_control() {
    let strs = [
        "manifest",
        "package",
        "com.hard.multidex",
        "service",
        "name",
        "com.hard.BgSvc",
        "exported",
    ];
    let pool = build_utf8_string_pool(&strs);
    let e1 = build_axml_start_elem(0, &[(1, 0x03, 2)]);
    let e2 = build_axml_start_elem(3, &[(4, 0x03, 5), (6, 0x12, 1)]);
    let total = 8 + pool.len() + e1.len() + e2.len();
    let mut axml = Vec::with_capacity(total);
    axml.extend_from_slice(&0x0008_0003u32.to_le_bytes());
    axml.extend_from_slice(&(total as u32).to_le_bytes());
    axml.extend_from_slice(&pool);
    axml.extend_from_slice(&e1);
    axml.extend_from_slice(&e2);

    let mut dex1 = vec![0u8; 256];
    dex1[0..8].copy_from_slice(b"dex\n035\0");
    dex1[56..60].copy_from_slice(&100u32.to_le_bytes());
    dex1[88..92].copy_from_slice(&20u32.to_le_bytes());
    dex1[96..100].copy_from_slice(&5u32.to_le_bytes());
    dex1[128..135].copy_from_slice(b"Runtime");

    let mut dex2 = vec![0u8; 256];
    dex2[0..8].copy_from_slice(b"dex\n037\0");
    dex2[56..60].copy_from_slice(&50u32.to_le_bytes());
    dex2[88..92].copy_from_slice(&10u32.to_le_bytes());
    dex2[96..100].copy_from_slice(&3u32.to_le_bytes());
    dex2[128..132].copy_from_slice(b"exec");

    let mut apk = Vec::new();
    {
        let mut z = zip::ZipWriter::new(Cursor::new(&mut apk));
        let opts = zip::write::SimpleFileOptions::default();
        z.start_file("AndroidManifest.xml", opts).unwrap();
        z.write_all(&axml).unwrap();
        z.start_file("classes.dex", opts).unwrap();
        z.write_all(&dex1).unwrap();
        z.start_file("classes2.dex", opts).unwrap();
        z.write_all(&dex2).unwrap();
        z.finish().unwrap();
    }

    let report = run_engine("hard.apk", apk);
    let root = &report.artifacts[0];
    assert!(
        root.metadata
            .iter()
            .any(|m| m.key == "package_name" && m.value == "com.hard.multidex")
    );
    assert!(
        root.metadata
            .iter()
            .any(|m| m.key == "dex_class_count" && m.value == "8")
    );
    assert!(
        root.metadata
            .iter()
            .any(|m| m.key == "dex_method_count" && m.value == "30")
    );
    assert!(
        root.metadata
            .iter()
            .any(|m| m.key == "exported_components" && m.value.contains("com.hard.BgSvc"))
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.category == "android_apk" && f.description.contains("exec")),
        "expected cross-DEX Runtime+exec detection"
    );

    // Clean APK control
    let c_strs = ["manifest", "package", "com.clean.app"];
    let c_pool = build_utf8_string_pool(&c_strs);
    let ce1 = build_axml_start_elem(0, &[(1, 0x03, 2)]);
    let c_total = 8 + c_pool.len() + ce1.len();
    let mut c_axml = Vec::with_capacity(c_total);
    c_axml.extend_from_slice(&0x0008_0003u32.to_le_bytes());
    c_axml.extend_from_slice(&(c_total as u32).to_le_bytes());
    c_axml.extend_from_slice(&c_pool);
    c_axml.extend_from_slice(&ce1);
    let mut c_dex = vec![0u8; 256];
    c_dex[0..8].copy_from_slice(b"dex\n035\0");
    let mut c_apk = Vec::new();
    {
        let mut z = zip::ZipWriter::new(Cursor::new(&mut c_apk));
        let opts = zip::write::SimpleFileOptions::default();
        z.start_file("AndroidManifest.xml", opts).unwrap();
        z.write_all(&c_axml).unwrap();
        z.start_file("classes.dex", opts).unwrap();
        z.write_all(&c_dex).unwrap();
        z.finish().unwrap();
    }
    let r_clean = run_engine("clean.apk", c_apk);
    assert!(
        r_clean.findings.iter().all(|f| f.category != "android_apk"),
        "clean APK must produce zero android_apk findings"
    );
}

// ============================================================================
// 3. Memory dump hard edge cases (invalid IPs rejected, ELF/PE/REGF carved)
// ============================================================================

#[test]
fn memory_dump_rejects_invalid_ip_ports_and_carves_elf_pe_regf() {
    let mut dump = vec![0u8; 16384];
    dump[0..8].copy_from_slice(b"PAGEDU64");
    let text = b"svchost.exe 10.0.0.5:4444 999.999.999.999:80 1.2.3.4:0 1.2.3.4:99999 ";
    dump[64..64 + text.len()].copy_from_slice(text);
    // Embedded PE at 512
    dump[512..514].copy_from_slice(b"MZ");
    dump[512 + 60..512 + 64].copy_from_slice(&64u32.to_le_bytes());
    dump[512 + 64..512 + 68].copy_from_slice(b"PE\x00\x00");
    // Embedded ELF at 2048
    dump[2048..2054].copy_from_slice(b"\x7FELF\x02\x01");
    // Embedded REGF at 4096
    dump[4096..4100].copy_from_slice(b"regf");
    dump[4096 + 20..4096 + 24].copy_from_slice(&1u32.to_le_bytes());

    let report = run_engine("hard.dmp", dump);
    let net = report.artifacts[0]
        .metadata
        .iter()
        .find(|m| m.key == "network_conn_strings")
        .map(|m| m.value.as_str())
        .unwrap_or("");
    assert!(net.contains("10.0.0.5:4444"));
    assert!(!net.contains("999.999.999.999"));
    assert!(!net.contains(":0"));
    assert!(!net.contains("99999"));
    assert!(report.artifacts.iter().any(|a| a.name.ends_with(".exe")));
    assert!(report.artifacts.iter().any(|a| a.name.ends_with(".elf")));
    assert!(report.artifacts.iter().any(|a| a.name.ends_with(".regf")));
}

// ============================================================================
// 4. MBR raw disk containing real FAT16 partition with nested flag file
// ============================================================================

#[test]
fn mbr_disk_walks_embedded_fat_partition_and_extracts_nested_file() {
    let part_lba = 2048usize;
    let part_bytes = 2 * 1024 * 1024;
    let total_bytes = part_lba * 512 + part_bytes;
    let mut disk = vec![0u8; total_bytes];

    // Build real FAT filesystem inside partition slice
    {
        let slice = &mut disk[part_lba * 512..];
        let mut cur = Cursor::new(slice);
        fatfs::format_volume(&mut cur, fatfs::FormatVolumeOptions::new()).unwrap();
        let fs = fatfs::FileSystem::new(cur, fatfs::FsOptions::new()).unwrap();
        let d = fs.root_dir().create_dir("evidence").unwrap();
        let mut f = d.create_file("flag.txt").unwrap();
        f.write_all(b"FLAG{mbr_fat_nested_success}").unwrap();
    }

    // Write MBR boot signature + partition entry 1 (type 0x06 FAT16)
    disk[510] = 0x55;
    disk[511] = 0xAA;
    let e = &mut disk[446..462];
    e[0] = 0x80;
    e[4] = 0x06;
    e[8..12].copy_from_slice(&(part_lba as u32).to_le_bytes());
    e[12..16].copy_from_slice(&((part_bytes / 512) as u32).to_le_bytes());

    let report = run_engine("hard_mbr.img", disk);
    assert!(
        report
            .artifacts
            .iter()
            .any(|a| a.name.contains("evidence/flag.txt") || a.name.contains("flag.txt")),
        "expected MBR->FAT nested evidence/flag.txt extraction; got {:?}",
        report.artifacts.iter().map(|a| &a.name).collect::<Vec<_>>()
    );
}

// ============================================================================
// 5. ISO9660 self-loop protection
// ============================================================================

#[test]
fn iso9660_directory_self_loop_terminates_cleanly() {
    let block = 2048usize;
    let mut iso = vec![0u8; block * 20];
    let pvd = &mut iso[16 * block..17 * block];
    pvd[0] = 0x01;
    pvd[1..6].copy_from_slice(b"CD001");
    pvd[6] = 0x01;
    pvd[80..84].copy_from_slice(&20u32.to_le_bytes());
    pvd[128..130].copy_from_slice(&(block as u16).to_le_bytes());
    pvd[156] = 34;
    pvd[158..162].copy_from_slice(&17u32.to_le_bytes());
    pvd[166..170].copy_from_slice(&(block as u32).to_le_bytes());
    pvd[181] = 0x02;
    pvd[188] = 1;
    // Root directory contains a subdirectory "LOOP" pointing back to LBA 17!
    let dir = &mut iso[17 * block..18 * block];
    let name = b"LOOP";
    dir[0] = (33 + name.len() + 1) as u8;
    dir[2..6].copy_from_slice(&17u32.to_le_bytes());
    dir[10..14].copy_from_slice(&(block as u32).to_le_bytes());
    dir[25] = 0x02; // directory
    dir[32] = name.len() as u8;
    dir[33..33 + name.len()].copy_from_slice(name);

    let report = run_engine("loop.iso", iso);
    assert!(!report.artifacts.is_empty());
}

// ============================================================================
// 6. JWT alg:none case variants vs valid HS256 control
// ============================================================================

#[test]
fn jwt_alg_none_case_variants_high_and_hs256_not_high() {
    use base64::Engine as _;
    let enc = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s.as_bytes());
    for alg in ["none", "None", "NONE"] {
        let tok = format!(
            "{}.{}.",
            enc(&format!(r#"{{"alg":"{alg}","typ":"JWT"}}"#)),
            enc(r#"{"sub":"bob"}"#)
        );
        let r = run_engine("t.jwt", tok.into_bytes());
        assert!(
            r.findings
                .iter()
                .any(|f| f.severity == Severity::High && f.title.contains("alg: none")),
            "expected High alg:none finding for alg={alg}"
        );
    }

    let hs = format!(
        "{}.{}.{}",
        enc(r#"{"alg":"HS256","typ":"JWT"}"#),
        enc(r#"{"sub":"bob"}"#),
        enc("fake-signature-bytes")
    );
    let r_hs = run_engine("hs.jwt", hs.into_bytes());
    assert!(
        r_hs.findings.iter().all(|f| !f.title.contains("alg: none")),
        "HS256 JWT must NOT be flagged as alg: none"
    );
}

// ============================================================================
// 7. Unified multi-source TIMELINE end-to-end
// ============================================================================

#[test]
fn unified_timeline_merges_and_sorts_multiple_artifact_sources() {
    fn u16_nul(s: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for u in s.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out.extend_from_slice(&[0, 0]);
        out
    }

    // 1. Recycle Bin $I v2 (2024-01-15T12:00:00Z)
    let p2 = u16_nul(r"C:\Users\alice\日本語\secret.txt");
    let ft1 = (1_705_320_000u64 + 11_644_473_600u64) * 10_000_000u64;
    let mut rec_i = Vec::new();
    rec_i.extend_from_slice(&2u64.to_le_bytes());
    rec_i.extend_from_slice(&999u64.to_le_bytes());
    rec_i.extend_from_slice(&ft1.to_le_bytes());
    rec_i.extend_from_slice(&((p2.len() / 2) as u32).to_le_bytes());
    rec_i.extend_from_slice(&p2);

    // 2. Prefetch SCCA v30 (2024-03-10T12:00:00Z)
    let ft2 = (1_710_072_000u64 + 11_644_473_600u64) * 10_000_000u64;
    let mut pf = vec![0u8; 512];
    pf[0..4].copy_from_slice(&30u32.to_le_bytes());
    pf[4..8].copy_from_slice(b"SCCA");
    let pf_len = pf.len() as u32;
    pf[12..16].copy_from_slice(&pf_len.to_le_bytes());
    let exe = u16_nul("CMD.EXE");
    pf[16..16 + exe.len()].copy_from_slice(&exe);
    pf[128..136].copy_from_slice(&ft2.to_le_bytes());
    pf[208..212].copy_from_slice(&3u32.to_le_bytes());

    // 3. Minimal PDF with /Info CreationDate (2024-07-01T10:00:00Z)
    let pdf = b"%PDF-1.4\n1 0 obj << /CreationDate (D:20240701100000Z) >> endobj\ntrailer << /Info 1 0 R >>\n%%EOF\n";

    let mut bundle = Vec::new();
    {
        let mut z = zip::ZipWriter::new(Cursor::new(&mut bundle));
        let opts = zip::write::SimpleFileOptions::default();
        z.start_file("$I999999.txt", opts).unwrap();
        z.write_all(&rec_i).unwrap();
        z.start_file("CMD.EXE-11112222.pf", opts).unwrap();
        z.write_all(&pf).unwrap();
        z.start_file("memo.pdf", opts).unwrap();
        z.write_all(pdf).unwrap();
        z.finish().unwrap();
    }

    let report = run_engine("case.zip", bundle);
    let ts: Vec<&str> = report
        .timeline
        .iter()
        .map(|e| e.timestamp.as_str())
        .collect();
    assert!(
        report.timeline.len() >= 2,
        "expected unified timeline to merge multiple artifact sources; got {ts:?}"
    );
    // Verify strictly non-decreasing chronological order!
    for w in ts.windows(2) {
        assert!(w[0] <= w[1], "timeline not sorted: {ts:?}");
    }
    assert!(
        ts.contains(&"2024-01-15T12:00:00Z"),
        "missing recycle bin ts; ts={ts:?}; artifacts={:?}",
        report
            .artifacts
            .iter()
            .map(|a| (&a.name, &a.identification.primary.id))
            .collect::<Vec<_>>()
    );
    assert!(ts.contains(&"2024-03-10T12:00:00Z"));
}
