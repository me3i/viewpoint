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
fn always_runs_at_full_power_above_8mib() {
    let engine = default_engine();

    // 1. GZIP 9 MiB is decompressed with no artificial 8 MiB gate.
    let gz = make_9mib_gzip();
    let r_gz = engine.investigate_bytes("big.gz", None, gz, InvestigationMode::Default, None, None);
    assert!(
        !r_gz
            .unresolved
            .iter()
            .any(|u| u.limit_hit && u.reason.contains("--deep")),
        "must not emit --deep hints: {:?}",
        r_gz.unresolved
    );

    // 2. ZLIB 9 MiB is processed with no artificial 8 MiB gate.
    let zl = make_9mib_zlib();
    let r_zl =
        engine.investigate_bytes("big.zlib", None, zl, InvestigationMode::Default, None, None);
    assert!(
        !r_zl
            .unresolved
            .iter()
            .any(|u| u.limit_hit && u.reason.contains("--deep")),
        "must not emit --deep hints: {:?}",
        r_zl.unresolved
    );

    // 3. ZIP with 9 MiB stored entry is extracted immediately.
    let zp = make_9mib_stored_zip();
    let r_zip =
        engine.investigate_bytes("big.zip", None, zp, InvestigationMode::Default, None, None);
    assert!(
        r_zip
            .artifacts
            .iter()
            .any(|a| a.name.contains("big.bin") && a.size == 9 * 1024 * 1024),
        "expected full-power extraction of 9 MiB ZIP entry"
    );

    // 4. TAR with 9 MiB entry is extracted immediately.
    let tar = make_9mib_tar();
    let r_tar =
        engine.investigate_bytes("big.tar", None, tar, InvestigationMode::Default, None, None);
    assert!(
        r_tar
            .artifacts
            .iter()
            .any(|a| a.name.contains("big.bin") && a.size == 9 * 1024 * 1024),
        "expected full-power extraction of 9 MiB TAR entry"
    );

    // 5. UTF-16LE string scan & hex retention work on 9 MiB file immediately.
    let mut big_txt = vec![0x00u8; 9 * 1024 * 1024];
    for (i, ch) in "SECRET_UTF16_TEST".encode_utf16().enumerate() {
        let b = ch.to_le_bytes();
        big_txt[16 + i * 2] = b[0];
        big_txt[16 + i * 2 + 1] = b[1];
    }
    let r_str = engine.investigate_bytes(
        "big.bin",
        None,
        big_txt,
        InvestigationMode::Default,
        None,
        None,
    );
    assert!(
        r_str.artifacts[0]
            .sample_strings
            .iter()
            .any(|s| s.value.contains("SECRET_UTF16_TEST")),
        "expected full-power UTF-16 scan in 9 MiB file"
    );
    assert!(
        r_str.artifacts[0].retained_bytes.is_some(),
        "expected full-power byte retention for 9 MiB file"
    );

    // 6. GIF trailing data > 8 MiB is extracted immediately.
    let gif = make_9mib_gif_trailing();
    let r_gif =
        engine.investigate_bytes("big.gif", None, gif, InvestigationMode::Default, None, None);
    assert!(
        r_gif
            .artifacts
            .iter()
            .any(|a| a.name.contains("trailing_at_") && a.size == 9 * 1024 * 1024),
        "expected full-power extraction of 9 MiB GIF trailing data"
    );
}
