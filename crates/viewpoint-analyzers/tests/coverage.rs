//! Integration tests for script, network, SQLite, TAR, GZIP, PE, LSB,
//! zip bomb, large inputs, and hostile/malformed inputs.

use std::io::Write;

use flate2::Compression;
use flate2::write::{DeflateEncoder, ZlibEncoder};
use viewpoint_analyzers::archive::ArchiveAnalyzer;
use viewpoint_analyzers::binary::BinaryAnalyzer;
use viewpoint_analyzers::default_engine;
use viewpoint_analyzers::network::NetworkAnalyzer;
use viewpoint_analyzers::png::PngAnalyzer;
use viewpoint_analyzers::script::ScriptAnalyzer;
use viewpoint_analyzers::sqlite::SqliteAnalyzer;
use viewpoint_core::identify::identify;
use viewpoint_core::{Analyzer, AnalyzerContext, ArtifactId, InvestigationMode, Limits};

fn make_ctx<'a>(
    id: &'a ArtifactId,
    name: &'a str,
    data: &'a [u8],
    ident: &'a viewpoint_core::Identification,
    limits: &'a Limits,
    mode: InvestigationMode,
) -> AnalyzerContext<'a> {
    AnalyzerContext {
        id,
        name,
        data,
        identification: ident,
        depth: 0,
        decode_depth: 0,
        mode,
        limits,
    }
}

fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + data.len());
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc_buf = Vec::with_capacity(4 + data.len());
    crc_buf.extend_from_slice(kind);
    crc_buf.extend_from_slice(data);
    out.extend_from_slice(&crc32fast::hash(&crc_buf).to_be_bytes());
    out
}

fn make_zip_entry(
    entry_name: &str,
    method: u16,
    flags: u16,
    comp: &[u8],
    uncomp_len: u32,
) -> Vec<u8> {
    let mut z = Vec::new();
    z.extend_from_slice(b"PK\x03\x04");
    z.extend_from_slice(&20u16.to_le_bytes()); // version needed
    z.extend_from_slice(&flags.to_le_bytes());
    z.extend_from_slice(&method.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes()); // time
    z.extend_from_slice(&0u16.to_le_bytes()); // date
    z.extend_from_slice(&0u32.to_le_bytes()); // crc
    z.extend_from_slice(&(comp.len() as u32).to_le_bytes());
    z.extend_from_slice(&uncomp_len.to_le_bytes());
    z.extend_from_slice(&(entry_name.len() as u16).to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes()); // extra len
    z.extend_from_slice(entry_name.as_bytes());
    z.extend_from_slice(comp);
    z
}

fn make_tar_entry(name: &str, payload: &[u8]) -> Vec<u8> {
    let mut hdr = [0u8; 512];
    let nb = name.as_bytes();
    hdr[..nb.len().min(99)].copy_from_slice(&nb[..nb.len().min(99)]);
    let mode = b"0000644\0";
    hdr[100..108].copy_from_slice(mode);
    let size_oct = format!("{:011o}\0", payload.len());
    hdr[124..136].copy_from_slice(size_oct.as_bytes());
    hdr[156] = b'0';
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let mut out = Vec::with_capacity(512 + payload.len().div_ceil(512) * 512 + 1024);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(payload);
    let pad = (512 - (payload.len() % 512)) % 512;
    out.resize(out.len() + pad + 1024, 0);
    out
}

#[test]
fn script_analyzer_detects_static_patterns_and_handles_binary() {
    let py = b"#!/usr/bin/env python3\nimport os, subprocess\nos.system('id')\nsubprocess.Popen(['curl http://x'])\neval('1+1')\n";
    let id = ArtifactId("A0001".to_string());
    let ident = identify(py, "evil.py");
    let limits = Limits::for_mode(InvestigationMode::Default);
    let ctx = make_ctx(
        &id,
        "evil.py",
        py,
        &ident,
        &limits,
        InvestigationMode::Default,
    );
    assert!(ScriptAnalyzer.applies_to(&ctx));
    let out = ScriptAnalyzer.analyze(&ctx);
    assert!(out.findings.iter().any(|f| f.title.contains("os.system")));
    assert!(
        out.findings
            .iter()
            .any(|f| f.title.to_ascii_lowercase().contains("subprocess"))
    );
    assert!(out.findings.iter().any(|f| f.title.contains("eval")));
    assert!(out.findings.iter().any(|f| f.title.contains("curl")));

    // Hostile non-UTF8 bytes must not panic.
    let bin = [0xffu8; 64];
    let ident_bin = identify(&bin, "bad.py");
    let ctx_bin = make_ctx(
        &id,
        "bad.py",
        &bin,
        &ident_bin,
        &limits,
        InvestigationMode::Default,
    );
    assert!(ScriptAnalyzer.analyze(&ctx_bin).findings.is_empty());
}

#[test]
fn network_analyzer_parses_pcap_packets_and_credential_markers() {
    let mut pcap = Vec::new();
    // Classic little-endian PCAP global header (24 bytes)
    pcap.extend_from_slice(b"\xD4\xC3\xB2\xA1");
    pcap.extend_from_slice(&2u16.to_le_bytes()); // major
    pcap.extend_from_slice(&4u16.to_le_bytes()); // minor
    pcap.extend_from_slice(&0i32.to_le_bytes()); // thiszone
    pcap.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
    pcap.extend_from_slice(&65535u32.to_le_bytes()); // snaplen
    pcap.extend_from_slice(&1u32.to_le_bytes()); // linktype Ethernet

    let pkt1 = b"GET / HTTP/1.1\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n";
    let pkt2 = b"USER admin\r\nPASS secret\r\n";
    for pkt in [pkt1.as_slice(), pkt2.as_slice()] {
        pcap.extend_from_slice(&0u32.to_le_bytes()); // ts_sec
        pcap.extend_from_slice(&0u32.to_le_bytes()); // ts_usec
        pcap.extend_from_slice(&(pkt.len() as u32).to_le_bytes()); // incl_len
        pcap.extend_from_slice(&(pkt.len() as u32).to_le_bytes()); // orig_len
        pcap.extend_from_slice(pkt);
    }

    let id = ArtifactId("A0001".to_string());
    let ident = identify(&pcap, "cap.pcap");
    let limits = Limits::for_mode(InvestigationMode::Default);
    let ctx = make_ctx(
        &id,
        "cap.pcap",
        &pcap,
        &ident,
        &limits,
        InvestigationMode::Default,
    );
    assert!(NetworkAnalyzer.applies_to(&ctx));
    let out = NetworkAnalyzer.analyze(&ctx);
    assert!(
        out.metadata
            .iter()
            .any(|m| m.key == "version" && m.value == "2.4")
    );
    assert!(
        out.metadata
            .iter()
            .any(|m| m.key == "packets" && m.value == "2")
    );
    assert!(out.findings.len() >= 2);
    assert!(
        out.findings
            .iter()
            .any(|f| f.evidence.contains("Authorization: Basic"))
    );

    // Truncated packet length beyond EOF must not panic.
    let mut bad = pcap[..24].to_vec();
    bad.extend_from_slice(&[0u8; 8]);
    bad.extend_from_slice(&u32::MAX.to_le_bytes());
    bad.extend_from_slice(&u32::MAX.to_le_bytes());
    let ctx_bad = make_ctx(
        &id,
        "bad.pcap",
        &bad,
        &ident,
        &limits,
        InvestigationMode::Default,
    );
    let out_bad = NetworkAnalyzer.analyze(&ctx_bad);
    assert!(
        out_bad
            .metadata
            .iter()
            .any(|m| m.key == "packets" && m.value == "0")
    );
}

#[test]
fn sqlite_analyzer_parses_header_metadata_and_64k_page_size() {
    let mut hdr = vec![0u8; 100];
    hdr[..16].copy_from_slice(b"SQLite format 3\x00");
    hdr[16..18].copy_from_slice(&4096u16.to_be_bytes());
    hdr[28..32].copy_from_slice(&17u32.to_be_bytes());
    hdr[56..60].copy_from_slice(&1u32.to_be_bytes()); // UTF-8

    let id = ArtifactId("A0001".to_string());
    let ident = identify(&hdr, "test.db");
    let limits = Limits::for_mode(InvestigationMode::Default);
    let ctx = make_ctx(
        &id,
        "test.db",
        &hdr,
        &ident,
        &limits,
        InvestigationMode::Default,
    );
    assert!(SqliteAnalyzer.applies_to(&ctx));
    let out = SqliteAnalyzer.analyze(&ctx);
    assert!(
        out.metadata
            .iter()
            .any(|m| m.key == "page_size" && m.value == "4096")
    );
    assert!(
        out.metadata
            .iter()
            .any(|m| m.key == "page_count" && m.value == "17")
    );
    assert!(
        out.metadata
            .iter()
            .any(|m| m.key == "text_encoding" && m.value == "UTF-8")
    );

    // SQLite represents 65536-byte pages as raw value 1.
    hdr[16..18].copy_from_slice(&1u16.to_be_bytes());
    let ctx64 = make_ctx(
        &id,
        "big.db",
        &hdr,
        &ident,
        &limits,
        InvestigationMode::Default,
    );
    let out64 = SqliteAnalyzer.analyze(&ctx64);
    assert!(
        out64
            .metadata
            .iter()
            .any(|m| m.key == "page_size" && m.value == "65536")
    );

    // Truncated header must not apply.
    let trunc = b"SQLite format 3\x00short";
    let ctx_t = make_ctx(
        &id,
        "t.db",
        trunc,
        &ident,
        &limits,
        InvestigationMode::Default,
    );
    assert!(!SqliteAnalyzer.applies_to(&ctx_t));
}

#[test]
fn tar_extracts_entry_flags_traversal_and_rejects_bad_octal() {
    let tar = make_tar_entry("hello.txt", b"tar_payload_ok");
    let id = ArtifactId("A0001".to_string());
    let ident = identify(&tar, "a.tar");
    let limits = Limits::for_mode(InvestigationMode::Default);
    let ctx = make_ctx(
        &id,
        "a.tar",
        &tar,
        &ident,
        &limits,
        InvestigationMode::Default,
    );
    let out = ArchiveAnalyzer.analyze(&ctx);
    assert!(out.extracted.iter().any(|e| e.data == b"tar_payload_ok"));
    assert!(
        out.metadata
            .iter()
            .any(|m| m.key == "tar_entries" && m.value == "1")
    );

    let evil = make_tar_entry("../../etc/passwd", b"root:x:0:0");
    let ctx_evil = make_ctx(
        &id,
        "evil.tar",
        &evil,
        &ident,
        &limits,
        InvestigationMode::Default,
    );
    let out_evil = ArchiveAnalyzer.analyze(&ctx_evil);
    assert!(
        out_evil
            .findings
            .iter()
            .any(|f| f.title.contains("traversal"))
    );

    let mut bad = make_tar_entry("bad.bin", b"abc");
    bad[124..136].copy_from_slice(b"ZZZZZZZZZZZ\0");
    let ctx_bad = make_ctx(
        &id,
        "bad.tar",
        &bad,
        &ident,
        &limits,
        InvestigationMode::Default,
    );
    let out_bad = ArchiveAnalyzer.analyze(&ctx_bad);
    assert!(
        out_bad
            .unresolved
            .iter()
            .any(|u| u.reason.contains("Malformed TAR"))
    );
}

#[test]
fn gzip_header_extracts_mtime_and_filename() {
    let mut gz = vec![0x1F, 0x8B, 0x08, 0x08]; // FNAME flag set
    gz.extend_from_slice(&1_700_000_000u32.to_le_bytes()); // mtime
    gz.extend_from_slice(&[0x00, 0x03]); // xfl, os
    gz.extend_from_slice(b"secret.txt\0");
    gz.extend_from_slice(&[0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);

    let id = ArtifactId("A0001".to_string());
    let ident = identify(&gz, "a.gz");
    let limits = Limits::for_mode(InvestigationMode::Default);
    let ctx = make_ctx(
        &id,
        "a.gz",
        &gz,
        &ident,
        &limits,
        InvestigationMode::Default,
    );
    let out = ArchiveAnalyzer.analyze(&ctx);
    assert!(
        out.metadata
            .iter()
            .any(|m| m.key == "original_filename" && m.value == "secret.txt")
    );
    assert!(
        out.metadata
            .iter()
            .any(|m| m.key == "mtime" && m.value == "1700000000")
    );
}

#[test]
fn zip_bomb_and_encrypted_flag_are_detected() {
    let zeros = vec![0u8; 2 * 1024 * 1024]; // 2 MiB
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
    enc.write_all(&zeros).expect("deflate");
    let comp = enc.finish().expect("finish");
    assert!(comp.len() < 10_000, "2 MiB zeros should compress tightly");

    let bomb = make_zip_entry("bomb.bin", 8, 0, &comp, zeros.len() as u32);
    let id = ArtifactId("A0001".to_string());
    let ident = identify(&bomb, "bomb.zip");
    let limits = Limits::for_mode(InvestigationMode::Default);
    let ctx = make_ctx(
        &id,
        "bomb.zip",
        &bomb,
        &ident,
        &limits,
        InvestigationMode::Default,
    );
    let out = ArchiveAnalyzer.analyze(&ctx);
    assert!(out.findings.iter().any(|f| f.title.contains("ZIP bomb")));

    let enc_zip = make_zip_entry("secret.bin", 8, 0x0001, &comp, 128);
    let ctx_enc = make_ctx(
        &id,
        "enc.zip",
        &enc_zip,
        &ident,
        &limits,
        InvestigationMode::Default,
    );
    let out_enc = ArchiveAnalyzer.analyze(&ctx_enc);
    assert!(
        out_enc
            .findings
            .iter()
            .any(|f| f.title.contains("Encrypted ZIP"))
    );
    assert!(
        out_enc
            .unresolved
            .iter()
            .any(|u| u.reason.contains("password required"))
    );
}

#[test]
fn pe_analyzer_parses_rwx_section_overlay_and_hostile_offset() {
    let mut pe = vec![0u8; 0x220];
    pe[0..2].copy_from_slice(b"MZ");
    let pe_off = 0x80usize;
    pe[60..64].copy_from_slice(&(pe_off as u32).to_le_bytes());
    pe[pe_off..pe_off + 4].copy_from_slice(b"PE\x00\x00");
    pe[pe_off + 4..pe_off + 6].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
    pe[pe_off + 6..pe_off + 8].copy_from_slice(&1u16.to_le_bytes()); // 1 section
    pe[pe_off + 20..pe_off + 22].copy_from_slice(&0xF0u16.to_le_bytes()); // optional hdr size

    let sec = pe_off + 24 + 0xF0;
    pe[sec..sec + 5].copy_from_slice(b".evil");
    pe[sec + 16..sec + 20].copy_from_slice(&0x40u32.to_le_bytes()); // raw_size
    pe[sec + 20..sec + 24].copy_from_slice(&0x1C0u32.to_le_bytes()); // raw_ptr (ends at 0x200)
    pe[sec + 36..sec + 40].copy_from_slice(&0xE000_0020u32.to_le_bytes()); // RWX
    // Overlay at 0x200..0x220 (32 bytes)
    pe[0x200..0x210].copy_from_slice(b"OVERLAY_MARKER!!");

    let id = ArtifactId("A0001".to_string());
    let ident = identify(&pe, "sample.exe");
    let limits = Limits::for_mode(InvestigationMode::Default);
    let ctx = make_ctx(
        &id,
        "sample.exe",
        &pe,
        &ident,
        &limits,
        InvestigationMode::Default,
    );
    let out = BinaryAnalyzer.analyze(&ctx);
    assert!(out.metadata.iter().any(|m| m.value.contains("AMD64")));
    assert!(
        out.findings
            .iter()
            .any(|f| f.title.contains("writable+executable"))
    );
    assert!(out.findings.iter().any(|f| f.title.contains("overlay")));
    assert!(
        out.extracted
            .iter()
            .any(|e| e.data.starts_with(b"OVERLAY_MARKER!!"))
    );

    // Hostile e_lfanew overflowing / pointing outside file.
    let mut bad_pe = vec![0u8; 80];
    bad_pe[0..2].copy_from_slice(b"MZ");
    bad_pe[60..64].copy_from_slice(&u32::MAX.to_le_bytes());
    let ctx_bad = make_ctx(
        &id,
        "bad.exe",
        &bad_pe,
        &ident,
        &limits,
        InvestigationMode::Default,
    );
    assert!(BinaryAnalyzer.analyze(&ctx_bad).metadata.is_empty());
}

#[test]
fn png_analyzer_extracts_lsb_plane_0_ascii_payload() {
    let secret = b"FLAG{lsb_ok}\0";
    // Build a 1xN grayscale? No, use 64x1 RGB (192 channel bytes -> holds 24 bytes in bit 0).
    let width = 64u32;
    let height = 1u32;
    let mut raw = Vec::with_capacity(1 + (width as usize * 3));
    raw.push(0); // filter type None
    let mut bits = Vec::new();
    for &b in secret {
        for bit in (0..8).rev() {
            bits.push((b >> bit) & 1);
        }
    }
    for i in 0..(width as usize * 3) {
        let base = 0x80u8;
        let lsb = bits.get(i).copied().unwrap_or(0);
        raw.push((base & 0xFE) | lsb);
    }

    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&raw).expect("zlib");
    let idat = enc.finish().expect("finish");

    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]); // 8-bit RGB

    let mut png = Vec::new();
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    png.extend_from_slice(&png_chunk(b"IHDR", &ihdr));
    png.extend_from_slice(&png_chunk(b"IDAT", &idat));
    png.extend_from_slice(&png_chunk(b"IEND", &[]));

    let id = ArtifactId("A0001".to_string());
    let ident = identify(&png, "lsb.png");
    let limits = Limits::for_mode(InvestigationMode::Default);
    let ctx = make_ctx(
        &id,
        "lsb.png",
        &png,
        &ident,
        &limits,
        InvestigationMode::Default,
    );
    let out = PngAnalyzer.analyze(&ctx);
    assert!(
        out.findings
            .iter()
            .any(|f| f.title.to_ascii_lowercase().contains("bit plane 0")),
        "expected LSB finding, got: {:?}",
        out.findings.iter().map(|f| &f.title).collect::<Vec<_>>()
    );
}

#[test]
fn engine_handles_large_10mib_and_hostile_truncated_inputs() {
    let engine = default_engine();

    // 10 MiB uniform buffer through the full default engine loop.
    let big = vec![b'A'; 10 * 1024 * 1024];
    let report =
        engine.investigate_bytes("big.bin", None, big, InvestigationMode::Default, None, None);
    assert_eq!(report.artifacts.len(), 1);
    assert_eq!(report.artifacts[0].size, 10 * 1024 * 1024);

    // Hostile/truncated magic-only inputs must never panic.
    let hostile: &[&[u8]] = &[
        b"",
        b"\x89PNG\r\n\x1a\n",
        b"\xFF\xD8\xFF",
        b"PK\x03\x04",
        b"%PDF-1.7\nstream\n\x78\x9c",
        b"\x7FELF",
        b"MZ",
        b"SQLite format 3\x00",
        b"\xD4\xC3\xB2\xA1",
        b"\x1F\x8B\x08",
        &[0xFF; 512],
        &[0x00; 512],
    ];
    for (i, &buf) in hostile.iter().enumerate() {
        let name = format!("hostile_{i}.bin");
        let r = engine.investigate_bytes(
            &name,
            None,
            buf.to_vec(),
            InvestigationMode::Deep,
            None,
            None,
        );
        assert!(!r.artifacts.is_empty());
    }
}

fn build_minimal_png() -> Vec<u8> {
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&1u32.to_be_bytes());
    ihdr.extend_from_slice(&1u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&[0, 0, 0, 0]).expect("zlib");
    let idat = enc.finish().expect("finish");
    let mut png = Vec::new();
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    png.extend_from_slice(&png_chunk(b"IHDR", &ihdr));
    png.extend_from_slice(&png_chunk(b"IDAT", &idat));
    png.extend_from_slice(&png_chunk(b"IEND", &[]));
    png
}

#[test]
fn end_to_end_png_with_appended_zip_flag() {
    let png = build_minimal_png();
    let trail_off = png.len() as u64;
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut w = zip::ZipWriter::new(&mut cursor);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        w.start_file("secret.txt", opts).expect("start file");
        w.write_all(b"flag{png_zip_e2e}").expect("write");
        w.finish().expect("finish");
    }
    let mut blob = png;
    blob.extend_from_slice(&cursor.into_inner());

    let engine = default_engine();
    let report = engine.investigate_bytes(
        "poly.png",
        None,
        blob,
        InvestigationMode::Default,
        None,
        None,
    );

    // 1. "Trailing data" and "Embedded ZIP" at the same offset are merged into 1 finding.
    let at_trail: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.artifact_id.0 == "A0001" && f.offset == Some(trail_off))
        .collect();
    assert_eq!(
        at_trail.len(),
        1,
        "expected 1 merged finding at offset {trail_off}, got: {:?}",
        at_trail.iter().map(|f| &f.title).collect::<Vec<_>>()
    );
    assert!(at_trail[0].title.contains("Trailing data"));
    assert!(at_trail[0].title.contains("Embedded ZIP"));

    // 2. Lowercase flag{...} inside extracted ZIP entry raises "Flag-like token detected".
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.title == "Flag-like token detected" && f.evidence == "flag{png_zip_e2e}"),
        "expected Flag-like token detected for flag{{png_zip_e2e}}, got: {:?}",
        report
            .findings
            .iter()
            .map(|f| (&f.title, &f.evidence))
            .collect::<Vec<_>>()
    );
}

#[test]
fn end_to_end_png_with_appended_gzip_flag() {
    use flate2::write::GzEncoder;

    let png = build_minimal_png();
    let trail_off = png.len() as u64;
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(b"flag{png_gz_e2e}").expect("gz write");
    let gz_bytes = gz.finish().expect("gz finish");

    let mut blob = png;
    blob.extend_from_slice(&gz_bytes);

    let engine = default_engine();
    let report = engine.investigate_bytes(
        "poly_gz.png",
        None,
        blob,
        InvestigationMode::Default,
        None,
        None,
    );

    // 1. "Trailing data" and "Embedded GZIP" at the same offset are merged into 1 finding.
    let at_trail: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.artifact_id.0 == "A0001" && f.offset == Some(trail_off))
        .collect();
    assert_eq!(
        at_trail.len(),
        1,
        "expected 1 merged finding at offset {trail_off}, got: {:?}",
        at_trail.iter().map(|f| &f.title).collect::<Vec<_>>()
    );
    assert!(at_trail[0].title.contains("Trailing data"));
    assert!(at_trail[0].title.contains("Embedded GZIP"));

    // 2. Lowercase flag{...} inside decompressed GZIP raises "Flag-like token detected".
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.title == "Flag-like token detected" && f.evidence == "flag{png_gz_e2e}"),
        "expected Flag-like token detected for flag{{png_gz_e2e}}, got: {:?}",
        report
            .findings
            .iter()
            .map(|f| (&f.title, &f.evidence))
            .collect::<Vec<_>>()
    );
}

fn build_multi_entry_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut w = zip::ZipWriter::new(&mut cursor);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for &(name, body) in entries {
            w.start_file(name, opts).expect("start file");
            w.write_all(body).expect("write body");
        }
        w.finish().expect("finish zip");
    }
    cursor.into_inner()
}

#[test]
fn clean_multi_entry_zip_containers_have_no_high_findings() {
    type ZipEntry<'a> = (&'a str, &'a [u8]);
    let engine = default_engine();
    let samples: &[(&str, &[ZipEntry<'_>])] = &[
        (
            "report.docx",
            &[
                ("[Content_Types].xml", b"<Types/>"),
                ("_rels/.rels", b"<Relationships/>"),
                ("word/document.xml", b"<w:document>hello</w:document>"),
            ],
        ),
        (
            "sheet.xlsx",
            &[
                ("[Content_Types].xml", b"<Types/>"),
                ("_rels/.rels", b"<Relationships/>"),
                ("xl/workbook.xml", b"<workbook/>"),
            ],
        ),
        (
            "deck.pptx",
            &[
                ("[Content_Types].xml", b"<Types/>"),
                ("_rels/.rels", b"<Relationships/>"),
                ("ppt/presentation.xml", b"<presentation/>"),
            ],
        ),
        (
            "book.epub",
            &[
                ("mimetype", b"application/epub+zip"),
                ("META-INF/container.xml", b"<container/>"),
                ("OEBPS/content.opf", b"<package/>"),
            ],
        ),
        (
            "app.jar",
            &[
                ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n"),
                (
                    "com/example/Main.class",
                    b"\xCA\xFE\xBA\xBE\x00\x00\x00\x3D",
                ),
                ("config.txt", b"mode=release\n"),
            ],
        ),
        (
            "archive.zip",
            &[
                ("one.txt", b"first entry"),
                ("two.txt", b"second entry"),
                ("three.txt", b"third entry"),
            ],
        ),
    ];

    for &(filename, entries) in samples {
        let data = build_multi_entry_zip(entries);
        let report =
            engine.investigate_bytes(filename, None, data, InvestigationMode::Default, None, None);
        let high_findings: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.severity >= viewpoint_core::Severity::High)
            .collect();
        assert!(
            high_findings.is_empty(),
            "{filename} should have 0 high findings, got: {:?}",
            high_findings
                .iter()
                .map(|f| (&f.title, f.offset))
                .collect::<Vec<_>>()
        );
        assert!(
            !report
                .unresolved
                .iter()
                .any(|u| u.reason.contains("Central Directory missing")),
            "{filename} reported false Central Directory missing: {:?}",
            report.unresolved
        );
    }
}

#[test]
fn png_with_appended_multi_entry_zip_skips_internal_entry_headers() {
    let png = build_minimal_png();
    let trail_off = png.len() as u64;
    let multi_zip = build_multi_entry_zip(&[
        ("a.txt", b"first"),
        ("b.txt", b"second"),
        ("c.txt", b"third"),
    ]);
    let mut blob = png;
    blob.extend_from_slice(&multi_zip);

    let engine = default_engine();
    let report = engine.investigate_bytes(
        "clean_poly.png",
        None,
        blob,
        InvestigationMode::Default,
        None,
        None,
    );

    let embedded_zips: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.title.contains("Embedded ZIP archive"))
        .collect();
    assert_eq!(
        embedded_zips.len(),
        1,
        "expected only 1 ZIP finding at offset {trail_off}, got: {:?}",
        embedded_zips
            .iter()
            .map(|f| (&f.title, f.offset))
            .collect::<Vec<_>>()
    );
    assert_eq!(embedded_zips[0].offset, Some(trail_off));
    assert!(
        !report
            .unresolved
            .iter()
            .any(|u| u.reason.contains("Central Directory missing")),
        "unexpected Central Directory missing error: {:?}",
        report.unresolved
    );
}

#[test]
fn detects_separate_zip_appended_after_multi_entry_docx() {
    let docx = build_multi_entry_zip(&[
        ("[Content_Types].xml", b"<Types/>"),
        ("_rels/.rels", b"<Relationships/>"),
        ("word/document.xml", b"<w:document>ok</w:document>"),
    ]);
    let second_off = docx.len() as u64;
    let hidden_zip = build_multi_entry_zip(&[
        ("hidden1.txt", b"secret one"),
        ("hidden2.txt", b"secret two"),
    ]);
    let mut blob = docx;
    blob.extend_from_slice(&hidden_zip);

    let engine = default_engine();
    let report = engine.investigate_bytes(
        "poly.docx",
        None,
        blob,
        InvestigationMode::Default,
        None,
        None,
    );

    let embedded_zips: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.title.contains("Embedded ZIP archive"))
        .collect();
    assert_eq!(
        embedded_zips.len(),
        1,
        "expected exactly 1 appended ZIP finding at offset {second_off}, got: {:?}",
        embedded_zips
            .iter()
            .map(|f| (&f.title, f.offset))
            .collect::<Vec<_>>()
    );
    assert_eq!(embedded_zips[0].offset, Some(second_off));
    assert!(
        report
            .artifacts
            .iter()
            .any(|a| a.name.contains("hidden1.txt")),
        "expected appended ZIP entries to be extracted"
    );
}

#[test]
fn clean_high_entropy_certificate_pdf_has_no_warnings_or_high_entropy_finding() {
    let mut pdf = Vec::new();
    pdf.extend_from_slice(
        b"%PDF-1.4\n1 0 obj\n<< /BaseFont /AAAAAA+DejaVuSans /OpenAction [3 0 R /Fit] >>\nendobj\n",
    );
    // Pseudo-random binary stream payload (>= 1 KiB -> overall entropy > 7.5).
    let mut bin = Vec::with_capacity(1200);
    let mut state: u32 = 0xDEAD_BEEF;
    for _ in 0..1200 {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        bin.push((state >> 16) as u8);
    }
    pdf.extend_from_slice(format!("2 0 obj\n<< /Length {} >>\nstream\n", bin.len()).as_bytes());
    pdf.extend_from_slice(&bin);
    pdf.extend_from_slice(b"\nendstream\nendobj\n3 0 obj\n<< /Type /Page >>\nendobj\n%%EOF");

    let engine = default_engine();
    let report = engine.investigate_bytes(
        "certificate.pdf",
        None,
        pdf,
        InvestigationMode::Default,
        None,
        None,
    );
    assert!(report.artifacts[0].entropy.overall >= 7.5);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.title == "High overall entropy"),
        "PDF should never emit High overall entropy finding"
    );
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.severity < viewpoint_core::Severity::Medium),
        "clean certificate PDF should have no medium/high findings, got: {:?}",
        report
            .findings
            .iter()
            .map(|f| (&f.title, f.severity))
            .collect::<Vec<_>>()
    );
}

#[test]
fn xor_hidden_ctflearn_and_custom_prefix_flags_are_reported() {
    let engine = default_engine();

    // 1. Single-byte XOR with CTFlearn{...} (short message, relies on known-prefix bonus).
    let ctflearn_plain = b"secret message CTFlearn{xor_ctflearn_ok}";
    let ctflearn_xor: Vec<u8> = ctflearn_plain.iter().map(|&b| b ^ 0x42).collect();
    let report_ctflearn = engine.investigate_bytes(
        "ctflearn.bin",
        None,
        ctflearn_xor,
        InvestigationMode::Deep,
        None,
        None,
    );
    assert!(
        report_ctflearn
            .findings
            .iter()
            .any(|f| f.title == "Flag-like token detected"
                && f.evidence == "CTFlearn{xor_ctflearn_ok}"),
        "expected CTFlearn flag finding from XOR decode, got: {:?}",
        report_ctflearn
            .findings
            .iter()
            .map(|f| (&f.title, &f.evidence))
            .collect::<Vec<_>>()
    );

    // 2. Single-byte XOR with a custom NAME{...} prefix in a high-scoring English decode.
    let custom_plain =
        b"This is a clear English message that hides a custom flag ACME{custom_xor_flag_99} inside it.";
    let custom_xor: Vec<u8> = custom_plain.iter().map(|&b| b ^ 0x2F).collect();
    let report_custom = engine.investigate_bytes(
        "custom.bin",
        None,
        custom_xor,
        InvestigationMode::Deep,
        None,
        None,
    );
    assert!(
        report_custom
            .findings
            .iter()
            .any(|f| f.title == "Flag-like token detected"
                && f.evidence == "ACME{custom_xor_flag_99}"),
        "expected custom-prefix flag finding from high-scoring XOR decode, got: {:?}",
        report_custom
            .findings
            .iter()
            .map(|f| (&f.title, &f.evidence))
            .collect::<Vec<_>>()
    );

    // 3. Repeating-key XOR with a custom NAME{...} prefix in a high-scoring English decode.
    let rxor_plain = b"This is a secret repeating XOR message for forensic testing that carries the token ZETA{rxor_custom_ok} with enough English letters.";
    let rxor_key = [0xA5u8, 0x3C, 0xF1];
    let rxor_bytes: Vec<u8> = rxor_plain
        .iter()
        .enumerate()
        .map(|(i, &b)| b ^ rxor_key[i % rxor_key.len()])
        .collect();
    let report_rxor = engine.investigate_bytes(
        "rxor_custom.bin",
        None,
        rxor_bytes,
        InvestigationMode::Deep,
        None,
        None,
    );
    assert!(
        report_rxor
            .findings
            .iter()
            .any(|f| f.title == "Flag-like token detected" && f.evidence == "ZETA{rxor_custom_ok}"),
        "expected custom-prefix flag finding from high-scoring repeating-key XOR decode, got: {:?}",
        report_rxor
            .findings
            .iter()
            .map(|f| (&f.title, &f.evidence))
            .collect::<Vec<_>>()
    );

    // 4. Clean document remains free of findings in Deep mode.
    let clean_doc = b"This is an ordinary document with normal prose and no hidden data.\n";
    let report_clean = engine.investigate_bytes(
        "notes.txt",
        None,
        clean_doc.to_vec(),
        InvestigationMode::Deep,
        None,
        None,
    );
    assert!(
        report_clean.findings.is_empty(),
        "expected clean document to have no findings in Deep mode, got: {:?}",
        report_clean
            .findings
            .iter()
            .map(|f| (&f.title, &f.evidence))
            .collect::<Vec<_>>()
    );
}
