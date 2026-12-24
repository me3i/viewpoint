use std::io::Write;

use flate2::{Compression, write::GzEncoder, write::ZlibEncoder};
use viewpoint_analyzers::default_engine;
use viewpoint_core::InvestigationMode;

fn make_9mib_gzip() -> Vec<u8> {
    let payload = vec![b'A'; 9 * 1024 * 1024];
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(&payload).expect("gz write");
    enc.finish().expect("gz finish")
}

fn make_9mib_zlib() -> Vec<u8> {
    let payload = vec![b'B'; 9 * 1024 * 1024];
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(&payload).expect("zlib write");
    enc.finish().expect("zlib finish")
}

fn make_9mib_stored_zip() -> Vec<u8> {
    let payload = vec![b'Z'; 9 * 1024 * 1024];
    let mut buf = Vec::new();
    {
        let mut w = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        w.start_file("big.bin", opts).expect("start");
        w.write_all(&payload).expect("write");
        w.finish().expect("finish");
    }
    buf
}

fn make_9mib_tar() -> Vec<u8> {
    let size = 9 * 1024 * 1024;
    let mut tar = vec![0u8; 512 + size + 1024];
    tar[..7].copy_from_slice(b"big.bin");
    let size_oct = format!("{size:011o}");
    tar[124..135].copy_from_slice(size_oct.as_bytes());
    tar[156] = b'0';
    tar[257..263].copy_from_slice(b"ustar\x00");
    tar[512..516].copy_from_slice(b"DATA");
    tar
}

fn make_9mib_gif_trailing() -> Vec<u8> {
    let mut gif = b"GIF89a\x01\x00\x01\x00\x00\x00\x00;".to_vec();
    gif.resize(gif.len() + 9 * 1024 * 1024, b'T');
    gif
}

#[test]
fn reports_8mib_limits_and_deep_raises_them() {
    let engine = default_engine();

    // 1. GZIP > 8 MiB reports limit clearly in Default mode.
    let gz = make_9mib_gzip();
    let r_gz = engine.investigate_bytes("big.gz", None, gz, InvestigationMode::Default, None, None);
    assert!(
        r_gz.unresolved
            .iter()
            .any(|u| u.limit_hit && u.reason.contains("8 MiB") && u.reason.contains("--deep")),
        "expected GZIP 8 MiB limit_hit with --deep hint, got: {:?}",
        r_gz.unresolved
    );

    // 2. ZLIB > 8 MiB reports limit clearly (previously silent!).
    let zl = make_9mib_zlib();
    let r_zl =
        engine.investigate_bytes("big.zlib", None, zl, InvestigationMode::Default, None, None);
    assert!(
        r_zl.unresolved
            .iter()
            .any(|u| u.limit_hit && u.reason.contains("8 MiB") && u.reason.contains("--deep")),
        "expected ZLIB 8 MiB limit_hit with --deep hint, got: {:?}",
        r_zl.unresolved
    );

    // 3. ZIP with 9 MiB stored entry: Default reports limit, Deep extracts it.
    let zp = make_9mib_stored_zip();
    let r_zip_def = engine.investigate_bytes(
        "big.zip",
        None,
        zp.clone(),
        InvestigationMode::Default,
        None,
        None,
    );
    assert!(
        r_zip_def
            .unresolved
            .iter()
            .any(|u| u.limit_hit && u.reason.contains("8 MiB") && u.reason.contains("--deep")),
        "expected ZIP 8 MiB limit_hit with --deep hint, got: {:?}",
        r_zip_def.unresolved
    );
    let r_zip_deep =
        engine.investigate_bytes("big.zip", None, zp, InvestigationMode::Deep, None, None);
    assert!(
        r_zip_deep
            .artifacts
            .iter()
            .any(|a| a.name.contains("big.bin") && a.size == 9 * 1024 * 1024),
        "expected --deep to extract 9 MiB ZIP entry"
    );

    // 4. TAR with 9 MiB entry: Default reports limit, Deep extracts it.
    let tar = make_9mib_tar();
    let r_tar_def = engine.investigate_bytes(
        "big.tar",
        None,
        tar.clone(),
        InvestigationMode::Default,
        None,
        None,
    );
    assert!(
        r_tar_def
            .unresolved
            .iter()
            .any(|u| u.limit_hit && u.reason.contains("8 MiB") && u.reason.contains("--deep")),
        "expected TAR 8 MiB limit_hit with --deep hint, got: {:?}",
        r_tar_def.unresolved
    );
    let r_tar_deep =
        engine.investigate_bytes("big.tar", None, tar, InvestigationMode::Deep, None, None);
    assert!(
        r_tar_deep
            .artifacts
            .iter()
            .any(|a| a.name.contains("big.bin") && a.size == 9 * 1024 * 1024),
        "expected --deep to extract 9 MiB TAR entry"
    );

    // 5. UTF-16LE string scan & hex retention on 9 MiB file: Default reports limits, Deep finds UTF-16.
    let mut big_txt = vec![0x00u8; 9 * 1024 * 1024];
    for (i, ch) in "SECRET_UTF16_TEST".encode_utf16().enumerate() {
        let b = ch.to_le_bytes();
        big_txt[16 + i * 2] = b[0];
        big_txt[16 + i * 2 + 1] = b[1];
    }
    let r_str_def = engine.investigate_bytes(
        "big.bin",
        None,
        big_txt.clone(),
        InvestigationMode::Default,
        None,
        None,
    );
    assert!(
        r_str_def
            .unresolved
            .iter()
            .any(|u| u.limit_hit && u.analyzer == "strings" && u.reason.contains("8 MiB")),
        "expected UTF-16 8 MiB limit_hit, got: {:?}",
        r_str_def.unresolved
    );
    assert!(
        r_str_def.artifacts[0].retained_bytes.is_none(),
        "expected Default mode not to retain >8 MiB bytes"
    );
    assert!(
        r_str_def
            .unresolved
            .iter()
            .any(|u| u.limit_hit && u.analyzer == "engine" && u.reason.contains("8 MiB")),
        "expected hex retention 8 MiB limit_hit"
    );

    let r_str_deep = engine.investigate_bytes(
        "big.bin",
        None,
        big_txt,
        InvestigationMode::Deep,
        None,
        None,
    );
    assert!(
        r_str_deep.artifacts[0]
            .sample_strings
            .iter()
            .any(|s| s.value.contains("SECRET_UTF16_TEST")),
        "expected --deep to scan UTF-16 strings in 9 MiB file"
    );
    assert!(
        r_str_deep.artifacts[0].retained_bytes.is_some(),
        "expected --deep to retain 9 MiB bytes for hex view"
    );

    // 6. GIF trailing data > 8 MiB: Default reports truncation, Deep extracts full 9 MiB.
    let gif = make_9mib_gif_trailing();
    let r_gif_def = engine.investigate_bytes(
        "big.gif",
        None,
        gif.clone(),
        InvestigationMode::Default,
        None,
        None,
    );
    assert!(
        r_gif_def.unresolved.iter().any(|u| u.limit_hit
            && u.reason.contains("GIF trailing data")
            && u.reason.contains("8 MiB")),
        "expected GIF trailing 8 MiB truncation report, got: {:?}",
        r_gif_def.unresolved
    );
    let r_gif_deep =
        engine.investigate_bytes("big.gif", None, gif, InvestigationMode::Deep, None, None);
    assert!(
        r_gif_deep
            .artifacts
            .iter()
            .any(|a| a.name.contains("trailing_at_") && a.size == 9 * 1024 * 1024),
        "expected --deep to extract full 9 MiB GIF trailing data"
    );
}
