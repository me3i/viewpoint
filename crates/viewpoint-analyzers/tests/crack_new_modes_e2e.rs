//! Real end-to-end tests confirming Combinator, Hybrid (suffix & prefix), Context,
//! and Wordlist (with BloomDeduper) actually crack real encrypted ZIPs and decrypt their payloads.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::write::DeflateEncoder;
use viewpoint_analyzers::crack::primitives::ZipCryptoKeys;
use viewpoint_analyzers::crack::{
    BloomDeduper, CrackConfig, CrackFormat, CrackMode, CrackState, decrypt_with_password,
    extract_target, spawn_crack_job,
};

fn temp_file(name: &str, contents: &[u8]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vp_crack_new_modes_{}", std::process::id()));
    let _ = fs::create_dir_all(&dir);
    let path = dir.join(name);
    fs::write(&path, contents).expect("write temp file");
    path
}

fn build_zip_zipcrypto(entry_name: &str, payload: &[u8], password: &str) -> Vec<u8> {
    let crc = crc32fast::hash(payload);
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
    enc.write_all(payload).expect("deflate");
    let compressed = enc.finish().expect("finish deflate");

    let mut keys = ZipCryptoKeys::from_password(password.as_bytes());
    let mut header = [
        0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0,
    ];
    header[11] = (crc >> 24) as u8;
    let mut enc_data = Vec::with_capacity(12 + compressed.len());
    for &b in &header {
        enc_data.push(b ^ keys.keystream_byte());
        keys.update(b);
    }
    for &b in &compressed {
        enc_data.push(b ^ keys.keystream_byte());
        keys.update(b);
    }

    let name = entry_name.as_bytes();
    let mut zip = Vec::new();
    zip.extend_from_slice(b"PK\x03\x04");
    zip.extend_from_slice(&20u16.to_le_bytes());
    zip.extend_from_slice(&1u16.to_le_bytes());
    zip.extend_from_slice(&8u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&crc.to_le_bytes());
    zip.extend_from_slice(&(enc_data.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(name);
    zip.extend_from_slice(&enc_data);

    let cd_off = zip.len() as u32;
    zip.extend_from_slice(b"PK\x01\x02");
    zip.extend_from_slice(&20u16.to_le_bytes());
    zip.extend_from_slice(&20u16.to_le_bytes());
    zip.extend_from_slice(&1u16.to_le_bytes());
    zip.extend_from_slice(&8u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&crc.to_le_bytes());
    zip.extend_from_slice(&(enc_data.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u32.to_le_bytes());
    zip.extend_from_slice(&0u32.to_le_bytes());
    zip.extend_from_slice(name);

    let cd_size = (zip.len() as u32) - cd_off;
    zip.extend_from_slice(b"PK\x05\x06");
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&1u16.to_le_bytes());
    zip.extend_from_slice(&1u16.to_le_bytes());
    zip.extend_from_slice(&cd_size.to_le_bytes());
    zip.extend_from_slice(&cd_off.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip
}

fn wait_for_outcome(mut handle: viewpoint_analyzers::crack::CrackHandle) -> CrackState {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let _ = handle.drain_logs(64);
        let snap = handle.poll();
        if snap.state != CrackState::Running {
            return snap.state;
        }
        assert!(Instant::now() < deadline, "crack job timed out");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn combinator_hybrid_context_and_bloom_crack_real_encrypted_zips() {
    let secret = b"FLAG{all_new_modes_verified}";

    // 1. Combinator mode: finds `crimson_eye` from left.txt + "_" + right.txt and decrypts!
    let comb_zip = build_zip_zipcrypto("secret.txt", secret, "crimson_eye");
    let left_path = temp_file("left.txt", b"alpha\nbeta\ncrimson\ndelta\n");
    let right_path = temp_file("right.txt", b"moon\nstar\neye\nwolf\n");
    let verifier = extract_target(&comb_zip).expect("extract combinator zip");
    let handle = spawn_crack_job(
        verifier,
        CrackConfig {
            mode: CrackMode::Combinator {
                left_path,
                right_path,
                separator: "_".to_string(),
            },
            threads: Some(2),
            target_sha256: None,
            resume_from: None,
        },
    )
    .expect("spawn combinator");
    let state = wait_for_outcome(handle);
    assert_eq!(state, CrackState::Found("crimson_eye".to_string()));
    let entries = decrypt_with_password(&comb_zip, CrackFormat::Zip, "crimson_eye")
        .expect("decrypt combinator");
    assert_eq!(entries[0].1, secret);
    eprintln!(
        "COMBINATOR_OK: found='crimson_eye' decrypted='{}'",
        String::from_utf8_lossy(&entries[0].1)
    );

    // 2. Hybrid suffix mode: finds `vault42` from base.txt + `?d?d` and decrypts!
    let hyb_zip = build_zip_zipcrypto("secret.txt", secret, "vault42");
    let base_path = temp_file("base.txt", b"other\nvault\nignore\n");
    let verifier = extract_target(&hyb_zip).expect("extract hybrid suffix zip");
    let handle = spawn_crack_job(
        verifier,
        CrackConfig {
            mode: CrackMode::Hybrid {
                wordlist_path: base_path.clone(),
                pattern: "?d?d".to_string(),
                prepend: false,
            },
            threads: Some(2),
            target_sha256: None,
            resume_from: None,
        },
    )
    .expect("spawn hybrid suffix");
    let state = wait_for_outcome(handle);
    assert_eq!(state, CrackState::Found("vault42".to_string()));
    let entries = decrypt_with_password(&hyb_zip, CrackFormat::Zip, "vault42")
        .expect("decrypt hybrid suffix");
    assert_eq!(entries[0].1, secret);
    eprintln!(
        "HYBRID_SUFFIX_OK: found='vault42' decrypted='{}'",
        String::from_utf8_lossy(&entries[0].1)
    );

    // 3. Hybrid prefix mode: finds `99vault` from `?d?d` + base.txt and decrypts!
    let pre_zip = build_zip_zipcrypto("secret.txt", secret, "99vault");
    let verifier = extract_target(&pre_zip).expect("extract hybrid prefix zip");
    let handle = spawn_crack_job(
        verifier,
        CrackConfig {
            mode: CrackMode::Hybrid {
                wordlist_path: base_path,
                pattern: "?d?d".to_string(),
                prepend: true,
            },
            threads: Some(2),
            target_sha256: None,
            resume_from: None,
        },
    )
    .expect("spawn hybrid prefix");
    let state = wait_for_outcome(handle);
    assert_eq!(state, CrackState::Found("99vault".to_string()));
    let entries = decrypt_with_password(&pre_zip, CrackFormat::Zip, "99vault")
        .expect("decrypt hybrid prefix");
    assert_eq!(entries[0].1, secret);
    eprintln!(
        "HYBRID_PREFIX_OK: found='99vault' decrypted='{}'",
        String::from_utf8_lossy(&entries[0].1)
    );

    // 4. Context mode: harvests `ObsidianKey` from investigation metadata strings and decrypts!
    let ctx_zip = build_zip_zipcrypto("secret.txt", secret, "obsidiankey");
    let verifier = extract_target(&ctx_zip).expect("extract context zip");
    let handle = spawn_crack_job(
        verifier,
        CrackConfig {
            mode: CrackMode::Context {
                strings: vec![
                    "author=alice".to_string(),
                    "X-Secret=ObsidianKey".to_string(),
                    "https://example.com/archive.zip".to_string(),
                ],
                apply_rules: false,
            },
            threads: Some(2),
            target_sha256: None,
            resume_from: None,
        },
    )
    .expect("spawn context");
    let state = wait_for_outcome(handle);
    assert_eq!(state, CrackState::Found("obsidiankey".to_string()));
    let entries =
        decrypt_with_password(&ctx_zip, CrackFormat::Zip, "obsidiankey").expect("decrypt context");
    assert_eq!(entries[0].1, secret);
    eprintln!(
        "CONTEXT_OK: found='obsidiankey' decrypted='{}'",
        String::from_utf8_lossy(&entries[0].1)
    );

    // 5. BloomDeduper directly suppresses duplicates at high volume with bounded memory!
    let mut bloom = BloomDeduper::with_bytes(1024 * 1024);
    let mut unique = 0usize;
    let mut dups = 0usize;
    for i in 0..5_000 {
        let w = format!("cand_{}", i % 2_500);
        if bloom.insert(&w) {
            unique += 1;
        } else {
            dups += 1;
        }
    }
    assert_eq!(unique, 2_500);
    assert_eq!(dups, 2_500);
    eprintln!("BLOOM_DEDUP_OK: unique={unique} dups_suppressed={dups}");
}
