//! Reproducible offline benchmarks for core VIEWPOINT hot paths.
//! Run with: `cargo run --release --offline -p viewpoint-analyzers --example bench`

use std::time::Instant;

use viewpoint_analyzers::default_engine;
use viewpoint_core::{
    InvestigationMode, entropy::entropy_profile, hash::compute_hashes, strings::extract_strings,
};

fn main() {
    println!("VIEWPOINT Benchmark Suite (release)");
    println!("------------------------------------");

    // Deterministic pseudo-random 10 MiB payload
    let size_10m = 10 * 1024 * 1024;
    let mut buf = vec![0u8; size_10m];
    let mut s = 0x1234_5678_9ABC_DEF0u64;
    for b in &mut buf {
        s = s
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *b = (s >> 33) as u8;
    }

    // 1. Hashing (CRC32 + MD5 + SHA-1 + SHA-256 + SHA-512 + SHA3-256 + BLAKE2b + BLAKE3)
    let t0 = Instant::now();
    let hashes = compute_hashes(&buf);
    let dt = t0.elapsed();
    let mbps = (size_10m as f64 / (1024.0 * 1024.0)) / dt.as_secs_f64();
    println!(
        "hashes (8 algos, 10 MiB):     {:>7.2} ms  ({:>7.1} MiB/s)  sha256={}..",
        dt.as_secs_f64() * 1000.0,
        mbps,
        &hashes.sha256[..8]
    );

    // 2. Entropy profile (10 MiB)
    let t0 = Instant::now();
    let prof = entropy_profile(&buf);
    let dt = t0.elapsed();
    let mbps = (size_10m as f64 / (1024.0 * 1024.0)) / dt.as_secs_f64();
    println!(
        "entropy_profile (10 MiB, {} blks): {:>6.2} ms  ({:>7.1} MiB/s)",
        prof.blocks.len(),
        dt.as_secs_f64() * 1000.0,
        mbps
    );

    // 3. String extraction (1 MiB mixed text)
    let text_1m: Vec<u8> = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\x00\xff\x01\xfe"
        .iter()
        .copied()
        .cycle()
        .take(1024 * 1024)
        .collect();
    let t0 = Instant::now();
    let strings = extract_strings(&text_1m, 4, 2000);
    let dt = t0.elapsed();
    let mbps = 1.0 / dt.as_secs_f64();
    println!(
        "extract_strings (1 MiB):      {:>7.2} ms  ({:>7.1} MiB/s)  found={}",
        dt.as_secs_f64() * 1000.0,
        mbps,
        strings.hits.len()
    );

    // 4. Full engine investigation on 1 MiB binary
    let engine = default_engine();
    let t0 = Instant::now();
    let report = engine.investigate_bytes(
        "bench_1m.bin",
        None,
        buf[..1024 * 1024].to_vec(),
        InvestigationMode::Default,
        None,
        None,
    );
    let dt = t0.elapsed();
    println!(
        "engine Default (1 MiB bin):   {:>7.2} ms  artifacts={} findings={}",
        dt.as_secs_f64() * 1000.0,
        report.artifacts.len(),
        report.findings.len()
    );

    // 5. Full engine investigation on small WAV
    let mut wav = Vec::new();
    let fmt = [
        1u8, 0, 2, 0, 0x44, 0xAC, 0, 0, 0x10, 0xB1, 0x02, 0, 4, 0, 16, 0,
    ];
    let audio = vec![0u8; 4410];
    let riff_sz = (4 + 8 + fmt.len() + 8 + audio.len()) as u32;
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&riff_sz.to_le_bytes());
    wav.extend_from_slice(b"WAVEfmt ");
    wav.extend_from_slice(&(fmt.len() as u32).to_le_bytes());
    wav.extend_from_slice(&fmt);
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&(audio.len() as u32).to_le_bytes());
    wav.extend_from_slice(&audio);
    let t0 = Instant::now();
    let r2 = engine.investigate_bytes(
        "bench.wav",
        None,
        wav,
        InvestigationMode::Default,
        None,
        None,
    );
    let dt = t0.elapsed();
    println!(
        "engine Default (clean WAV):   {:>7.2} ms  artifacts={} findings={}",
        dt.as_secs_f64() * 1000.0,
        r2.artifacts.len(),
        r2.findings.len()
    );
}
