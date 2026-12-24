use std::io::{BufReader, Cursor, Write};

use viewpoint_analyzers::default_engine;
use viewpoint_core::{InvestigationMode, Severity};

#[test]
fn recovers_flag_from_real_xz_and_detects_bomb_ratio() {
    let payload = b"FLAG{xz_pure_rust_lzma2_ok}";
    let mut xz = Vec::new();
    lzma_rs::xz_compress(&mut BufReader::new(Cursor::new(payload)), &mut xz).expect("xz_compress");

    let engine = default_engine();
    let report = engine.investigate_bytes(
        "secret.txt.xz",
        None,
        xz,
        InvestigationMode::Default,
        None,
        None,
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.evidence.contains("FLAG{xz_pure_rust_lzma2_ok}")
                || f.description.contains("FLAG{xz_pure_rust_lzma2_ok}"))
            || report.artifacts.iter().any(|a| a
                .sample_strings
                .iter()
                .any(|s| s.value.contains("FLAG{xz_pure_rust_lzma2_ok}"))
                || a.text_preview
                    .as_deref()
                    .is_some_and(|t| t.contains("FLAG{xz_pure_rust_lzma2_ok}"))),
        "expected XZ flag recovery, artifacts={:?}, findings={:?}",
        report.artifacts.len(),
        report.findings
    );

    // Test bomb ratio detection with a real high-ratio XZ stream (2 MiB of zeroes)
    // produced by checking `xz_compress` ratio; if `lzma_rs::xz_compress` produces a
    // ratio below 100x (naive encoder), verify extraction stays bounded and clean.
    let zeros = vec![0u8; 2 * 1024 * 1024];
    let mut bomb_xz = Vec::new();
    lzma_rs::xz_compress(&mut BufReader::new(Cursor::new(&zeros)), &mut bomb_xz)
        .expect("xz bomb compress");
    let ratio = (zeros.len() as u64) / (bomb_xz.len().max(1) as u64);
    let bomb_report = engine.investigate_bytes(
        "bomb.xz",
        None,
        bomb_xz,
        InvestigationMode::Default,
        None,
        None,
    );
    if ratio >= 100 {
        assert!(
            bomb_report
                .findings
                .iter()
                .any(|f| f.severity == Severity::High && f.title.contains("decompression bomb")),
            "expected bomb finding for ratio {ratio}x: {:?}",
            bomb_report.findings
        );
        assert!(bomb_report.unresolved.iter().any(|u| u.limit_hit));
    } else {
        assert!(
            bomb_report
                .artifacts
                .iter()
                .any(|a| a.size == zeros.len() as u64),
            "expected 2 MiB extraction (encoder ratio was {ratio}x)"
        );
    }
}

#[test]
fn recovers_flag_from_real_7z_archive_and_clean_has_no_high_findings() {
    let mut cur = Cursor::new(Vec::new());
    let mut writer = sevenz_rust2::ArchiveWriter::new(&mut cur).expect("7z writer");
    let entry = sevenz_rust2::ArchiveEntry::new_file("secret/flag.txt");
    writer
        .push_archive_entry(entry, Some(Cursor::new(b"FLAG{7z_pure_rust_ok}")))
        .expect("push 7z entry");
    writer.finish().expect("finish 7z");
    let data = cur.into_inner();

    let engine = default_engine();
    let report = engine.investigate_bytes(
        "bundle.7z",
        None,
        data,
        InvestigationMode::Default,
        None,
        None,
    );
    assert!(
        report.artifacts.iter().any(|a| a
            .sample_strings
            .iter()
            .any(|s| s.value.contains("FLAG{7z_pure_rust_ok}"))
            || a.text_preview
                .as_deref()
                .is_some_and(|t| t.contains("FLAG{7z_pure_rust_ok}"))),
        "expected 7z flag recovery"
    );

    // Clean non-flag 7z should raise zero High findings
    let mut cur2 = Cursor::new(Vec::new());
    let mut w2 = sevenz_rust2::ArchiveWriter::new(&mut cur2).expect("7z writer 2");
    w2.push_archive_entry(
        sevenz_rust2::ArchiveEntry::new_file("readme.txt"),
        Some(Cursor::new(b"Just a normal documentation file.")),
    )
    .expect("push clean");
    w2.finish().expect("finish clean");
    let clean_report = engine.investigate_bytes(
        "clean.7z",
        None,
        cur2.into_inner(),
        InvestigationMode::Default,
        None,
        None,
    );
    assert!(
        !clean_report
            .findings
            .iter()
            .any(|f| f.severity >= Severity::High),
        "clean 7z raised High findings: {:?}",
        clean_report.findings
    );
}

#[test]
fn recovers_flag_from_real_cab_archive_and_clean_has_no_high_findings() {
    let mut builder = cab::CabinetBuilder::new();
    builder
        .add_folder(cab::CompressionType::MsZip)
        .add_file("flag.txt");
    let mut cur = Cursor::new(Vec::new());
    let mut cab_writer = builder.build(&mut cur).expect("cab build");
    while let Some(mut f) = cab_writer.next_file().expect("next file") {
        f.write_all(b"FLAG{cab_mszip_ok}").expect("write cab entry");
    }
    cab_writer.finish().expect("cab finish");
    let data = cur.into_inner();

    let engine = default_engine();
    let report = engine.investigate_bytes(
        "archive.cab",
        None,
        data,
        InvestigationMode::Default,
        None,
        None,
    );
    assert!(
        report.artifacts.iter().any(|a| a
            .sample_strings
            .iter()
            .any(|s| s.value.contains("FLAG{cab_mszip_ok}"))
            || a.text_preview
                .as_deref()
                .is_some_and(|t| t.contains("FLAG{cab_mszip_ok}"))),
        "expected CAB flag recovery"
    );

    // Clean CAB should raise zero High findings
    let mut b2 = cab::CabinetBuilder::new();
    b2.add_folder(cab::CompressionType::MsZip)
        .add_file("notes.txt");
    let mut c2 = Cursor::new(Vec::new());
    let mut cw2 = b2.build(&mut c2).expect("cab build clean");
    while let Some(mut f) = cw2.next_file().expect("next file clean") {
        f.write_all(b"Normal cabinet archive contents.")
            .expect("write");
    }
    cw2.finish().expect("finish");
    let clean_report = engine.investigate_bytes(
        "clean.cab",
        None,
        c2.into_inner(),
        InvestigationMode::Default,
        None,
        None,
    );
    assert!(
        !clean_report
            .findings
            .iter()
            .any(|f| f.severity >= Severity::High),
        "clean CAB raised High findings: {:?}",
        clean_report.findings
    );
}
