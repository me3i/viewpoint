//! Real-world benchmark & bug-hunt harness for the VIEWPOINT crack engine
//! using the locally installed `/usr/share/wordlists/rockyou.txt`.
//!
//! Run with:
//! `cargo run --release -p viewpoint-analyzers --example crack_realworld_bench`

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::time::Instant;

use hmac::{Hmac, KeyInit, Mac};
use md5::{Digest as _, Md5};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use viewpoint_analyzers::crack::primitives::{
    AesCipher, ZipCryptoKeys, pbkdf2_hmac_sha1_4x, pbkdf2_hmac_sha1_fast,
};
use viewpoint_analyzers::crack::{
    CrackConfig, CrackMode, CrackState, MarkovModel, extract_target, spawn_crack_job,
};

const ROCKYOU_PATH: &str = "/usr/share/wordlists/rockyou.txt";

fn ieee_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                0xEDB8_8320 ^ (crc >> 1)
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn build_zip_zipcrypto(entry_name: &str, payload: &[u8], password: &str) -> Vec<u8> {
    let crc = ieee_crc32(payload);
    let mut keys = ZipCryptoKeys::from_password(password.as_bytes());
    let mut hdr = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, (crc >> 24) as u8];
    let mut enc = Vec::with_capacity(12 + payload.len());
    for b in &mut hdr {
        enc.push(*b ^ keys.keystream_byte());
        keys.update(*b);
    }
    for &b in payload {
        enc.push(b ^ keys.keystream_byte());
        keys.update(b);
    }
    let name = entry_name.as_bytes();
    let mut z = Vec::new();
    z.extend_from_slice(b"PK\x03\x04");
    z.extend_from_slice(&20u16.to_le_bytes());
    z.extend_from_slice(&1u16.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&crc.to_le_bytes());
    z.extend_from_slice(&(enc.len() as u32).to_le_bytes());
    z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    z.extend_from_slice(&(name.len() as u16).to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(name);
    z.extend_from_slice(&enc);

    let cd_off = z.len() as u32;
    z.extend_from_slice(b"PK\x01\x02");
    z.extend_from_slice(&20u16.to_le_bytes());
    z.extend_from_slice(&20u16.to_le_bytes());
    z.extend_from_slice(&1u16.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&crc.to_le_bytes());
    z.extend_from_slice(&(enc.len() as u32).to_le_bytes());
    z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    z.extend_from_slice(&(name.len() as u16).to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&0u32.to_le_bytes());
    z.extend_from_slice(&0u32.to_le_bytes());
    z.extend_from_slice(name);
    let cd_size = (z.len() as u32) - cd_off;

    z.extend_from_slice(b"PK\x05\x06");
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&1u16.to_le_bytes());
    z.extend_from_slice(&1u16.to_le_bytes());
    z.extend_from_slice(&cd_size.to_le_bytes());
    z.extend_from_slice(&cd_off.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z
}

fn build_zip_winzip_aes256(entry_name: &str, payload: &[u8], password: &str) -> Vec<u8> {
    let salt: [u8; 16] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xf0,
        0x01,
    ];
    let mut dk = [0u8; 66];
    let _ = pbkdf2_hmac_sha1_fast(password.as_bytes(), &salt, 1000, &mut dk);
    let enc_key = &dk[0..32];
    let mac_key = &dk[32..64];
    let pw_ver = &dk[64..66];

    let aes = AesCipher::new(enc_key).unwrap();
    let mut ct = Vec::with_capacity(payload.len());
    for (idx, chunk) in payload.chunks(16).enumerate() {
        let mut ctr = [0u8; 16];
        ctr[0..8].copy_from_slice(&((idx + 1) as u64).to_le_bytes());
        let ks = aes.encrypt_block(ctr);
        for (i, &b) in chunk.iter().enumerate() {
            ct.push(b ^ ks[i]);
        }
    }
    let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(mac_key).unwrap();
    mac.update(&ct);
    let auth_code = mac.finalize().into_bytes();

    let mut aes_payload = Vec::new();
    aes_payload.extend_from_slice(&salt);
    aes_payload.extend_from_slice(pw_ver);
    aes_payload.extend_from_slice(&ct);
    aes_payload.extend_from_slice(&auth_code[..10]);

    let mut extra = Vec::new();
    extra.extend_from_slice(&0x9901u16.to_le_bytes());
    extra.extend_from_slice(&7u16.to_le_bytes());
    extra.extend_from_slice(&2u16.to_le_bytes());
    extra.extend_from_slice(b"AE");
    extra.push(3);
    extra.extend_from_slice(&0u16.to_le_bytes());

    let name = entry_name.as_bytes();
    let mut z = Vec::new();
    z.extend_from_slice(b"PK\x03\x04");
    z.extend_from_slice(&51u16.to_le_bytes());
    z.extend_from_slice(&1u16.to_le_bytes());
    z.extend_from_slice(&99u16.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&0u32.to_le_bytes());
    z.extend_from_slice(&(aes_payload.len() as u32).to_le_bytes());
    z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    z.extend_from_slice(&(name.len() as u16).to_le_bytes());
    z.extend_from_slice(&(extra.len() as u16).to_le_bytes());
    z.extend_from_slice(name);
    z.extend_from_slice(&extra);
    z.extend_from_slice(&aes_payload);

    let cd_off = z.len() as u32;
    z.extend_from_slice(b"PK\x01\x02");
    z.extend_from_slice(&51u16.to_le_bytes());
    z.extend_from_slice(&51u16.to_le_bytes());
    z.extend_from_slice(&1u16.to_le_bytes());
    z.extend_from_slice(&99u16.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&0u32.to_le_bytes());
    z.extend_from_slice(&(aes_payload.len() as u32).to_le_bytes());
    z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    z.extend_from_slice(&(name.len() as u16).to_le_bytes());
    z.extend_from_slice(&(extra.len() as u16).to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&0u32.to_le_bytes());
    z.extend_from_slice(&0u32.to_le_bytes());
    z.extend_from_slice(name);
    z.extend_from_slice(&extra);
    let cd_size = (z.len() as u32) - cd_off;

    z.extend_from_slice(b"PK\x05\x06");
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&1u16.to_le_bytes());
    z.extend_from_slice(&1u16.to_le_bytes());
    z.extend_from_slice(&cd_size.to_le_bytes());
    z.extend_from_slice(&cd_off.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z
}

fn encode_7z_varint(mut v: u64, out: &mut Vec<u8>) {
    if v < 0x80 {
        out.push(v as u8);
        return;
    }
    let mut n = 1usize;
    let tmp = v;
    while tmp >= (1u64 << (7 * (n + 1) - n)) && n < 8 {
        n += 1;
    }
    let first_bits = 8u32.saturating_sub(n as u32);
    let mask = ((1u8 << n) - 1) << first_bits;
    let top = if n == 8 { 0 } else { (v >> (8 * n)) as u8 };
    out.push(mask | top);
    for _ in 0..n {
        out.push((v & 0xFF) as u8);
        v >>= 8;
    }
}

fn build_7z_encrypted_header(password: &str, num_cycles_power: u8) -> Vec<u8> {
    let salt = [0x12u8, 0x34, 0x56, 0x78];
    let iv = [0xAAu8; 16];
    let inner_header = vec![0x01, 0x00]; // kHeader, kEnd
    let mut padded = inner_header.clone();
    let rem = padded.len() % 16;
    if rem != 0 {
        padded.resize(padded.len() + (16 - rem), 0);
    }

    let rounds = 1u64 << num_cycles_power;
    let mut h = Sha256::new();
    let pw16: Vec<u8> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
    for i in 0..rounds {
        h.update(salt);
        h.update(&pw16);
        h.update(i.to_le_bytes());
    }
    let key: [u8; 32] = h.finalize().into();
    let ct = AesCipher::new(&key)
        .unwrap()
        .encrypt_cbc_no_pad(iv, &padded);

    let mut props = Vec::new();
    props.push(num_cycles_power | 0xC0); // salt + iv present
    props.push((((salt.len() - 1) as u8) << 4) | ((iv.len() - 1) as u8));
    props.extend_from_slice(&salt);
    props.extend_from_slice(&iv);

    let mut enc_hdr = Vec::new();
    enc_hdr.push(0x17); // kEncodedHeader
    enc_hdr.push(0x06); // kPackInfo
    encode_7z_varint(0, &mut enc_hdr);
    encode_7z_varint(1, &mut enc_hdr);
    enc_hdr.push(0x09); // kSize
    encode_7z_varint(ct.len() as u64, &mut enc_hdr);
    enc_hdr.push(0x00); // kEnd PackInfo

    enc_hdr.push(0x07); // kUnpackInfo
    enc_hdr.push(0x0B); // kFolder
    encode_7z_varint(1, &mut enc_hdr);
    enc_hdr.push(0x00);
    encode_7z_varint(1, &mut enc_hdr);
    enc_hdr.push(0x20 | 4); // props present, id len = 4
    enc_hdr.extend_from_slice(&[0x06, 0xF1, 0x07, 0x01]);
    encode_7z_varint(props.len() as u64, &mut enc_hdr);
    enc_hdr.extend_from_slice(&props);
    enc_hdr.push(0x0C); // kCodersUnpackSize
    encode_7z_varint(inner_header.len() as u64, &mut enc_hdr);
    enc_hdr.push(0x00); // kEnd UnpackInfo
    enc_hdr.push(0x00); // kEnd EncodedHeader

    let mut file = Vec::new();
    file.extend_from_slice(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]);
    file.extend_from_slice(&[0x00, 0x04]);
    let start_hdr_crc_pos = file.len();
    file.extend_from_slice(&0u32.to_le_bytes());
    let next_hdr_off = ct.len() as u64;
    let next_hdr_size = enc_hdr.len() as u64;
    let next_hdr_crc = ieee_crc32(&enc_hdr);
    let mut start_hdr = Vec::new();
    start_hdr.extend_from_slice(&next_hdr_off.to_le_bytes());
    start_hdr.extend_from_slice(&next_hdr_size.to_le_bytes());
    start_hdr.extend_from_slice(&next_hdr_crc.to_le_bytes());
    let start_crc = ieee_crc32(&start_hdr);
    file[start_hdr_crc_pos..start_hdr_crc_pos + 4].copy_from_slice(&start_crc.to_le_bytes());
    file.extend_from_slice(&start_hdr);
    file.extend_from_slice(&ct);
    file.extend_from_slice(&enc_hdr);
    file
}

const PDF_PADDING: [u8; 32] = [
    0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
    0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
];

fn pad_pdf_pw(pw: &str) -> [u8; 32] {
    let mut out = PDF_PADDING;
    let b = pw.as_bytes();
    let n = b.len().min(32);
    out[..n].copy_from_slice(&b[..n]);
    if n < 32 {
        out[n..].copy_from_slice(&PDF_PADDING[..32 - n]);
    }
    out
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

fn build_pdf_r4_rc4(user_pw: &str, owner_pw: &str) -> Vec<u8> {
    let id0 = [0x01u8, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];
    let p_val: i32 = -4;
    let p_bytes = p_val.to_le_bytes();

    // Owner hash (R3/R4)
    let mut h = Md5::digest(pad_pdf_pw(owner_pw));
    for _ in 0..50 {
        h = Md5::digest(h);
    }
    let mut o_val = pad_pdf_pw(user_pw);
    for i in 0..20u8 {
        let k: Vec<u8> = h.iter().map(|&b| b ^ i).collect();
        let mut rc4 = viewpoint_analyzers::crack::primitives::Rc4::new(&k);
        rc4.apply_keystream(&mut o_val);
    }

    // Encryption key (R3/R4 128-bit)
    let mut ctx = Md5::new();
    ctx.update(pad_pdf_pw(user_pw));
    ctx.update(o_val);
    ctx.update(p_bytes);
    ctx.update(id0);
    let mut key: [u8; 16] = ctx.finalize().into();
    for _ in 0..50 {
        key = Md5::digest(key).into();
    }

    // User hash (Algorithm 5)
    let mut u_ctx = Md5::new();
    u_ctx.update(PDF_PADDING);
    u_ctx.update(id0);
    let mut u_buf: [u8; 16] = u_ctx.finalize().into();
    for i in 0..20u8 {
        let k: [u8; 16] = core::array::from_fn(|j| key[j] ^ i);
        let mut rc4 = viewpoint_analyzers::crack::primitives::Rc4::new(&k);
        rc4.apply_keystream(&mut u_buf);
    }
    let mut u_val = [0u8; 32];
    u_val[..16].copy_from_slice(&u_buf);

    format!(
        "%PDF-1.6\n1 0 obj\n<< /Filter /Standard /V 4 /R 4 /Length 128 /P {p_val} /O <{}> /U <{}> >>\nendobj\ntrailer\n<< /Encrypt 1 0 R /ID [<{}> <{}>] >>\n%%EOF\n",
        to_hex(&o_val),
        to_hex(&u_val),
        to_hex(&id0),
        to_hex(&id0)
    )
    .into_bytes()
}

fn build_pdf_r6_hash_fixture(password: &str) -> Vec<u8> {
    let user_val_salt = [0x11u8; 8];
    let user_key_salt = [0x22u8; 8];
    let owner_val_salt = [0x33u8; 8];
    let owner_key_salt = [0x44u8; 8];

    // Simplified ISO 32000-2 Algorithm 2.B for test fixture generation
    let pw = password.as_bytes();
    let alg2b = |pw_b: &[u8], salt: &[u8], udata: &[u8]| -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(pw_b);
        h.update(salt);
        h.update(udata);
        let mut k: Vec<u8> = h.finalize().to_vec();
        let mut round = 0usize;
        loop {
            let mut k1 = Vec::with_capacity((pw_b.len() + k.len() + udata.len()) * 64);
            for _ in 0..64 {
                k1.extend_from_slice(pw_b);
                k1.extend_from_slice(&k);
                k1.extend_from_slice(udata);
            }
            let aes = AesCipher::new(&k[0..16]).unwrap();
            let mut iv = [0u8; 16];
            iv.copy_from_slice(&k[16..32]);
            let e = aes.encrypt_cbc_no_pad(iv, &k1);
            let mut rem = 0u32;
            for &b in &e[..16] {
                rem = (rem * 256 + u32::from(b)) % 3;
            }
            k = match rem {
                0 => Sha256::digest(&e).to_vec(),
                1 => sha2::Sha384::digest(&e).to_vec(),
                _ => Sha512::digest(&e).to_vec(),
            };
            round += 1;
            if round >= 64 && usize::from(*e.last().unwrap_or(&255)) <= round - 32 {
                break;
            }
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&k[..32]);
        out
    };

    let u_hash = alg2b(pw, &user_val_salt, &[]);
    let mut u_entry = Vec::with_capacity(48);
    u_entry.extend_from_slice(&u_hash);
    u_entry.extend_from_slice(&user_val_salt);
    u_entry.extend_from_slice(&user_key_salt);

    let o_hash = alg2b(pw, &owner_val_salt, &u_entry);
    let mut o_entry = Vec::with_capacity(48);
    o_entry.extend_from_slice(&o_hash);
    o_entry.extend_from_slice(&owner_val_salt);
    o_entry.extend_from_slice(&owner_key_salt);

    let ue = [0u8; 32];
    let oe = [0u8; 32];
    let perms = [0u8; 16];
    format!(
        "%PDF-1.7\n1 0 obj\n<< /Filter /Standard /V 5 /R 6 /Length 256 /P -4 /U <{}> /O <{}> /UE <{}> /OE <{}> /Perms <{}> >>\nendobj\ntrailer\n<< /Encrypt 1 0 R >>\n%%EOF\n",
        to_hex(&u_entry),
        to_hex(&o_entry),
        to_hex(&ue),
        to_hex(&oe),
        to_hex(&perms),
    )
    .into_bytes()
}

fn run_case(label: &str, data: &[u8], wl: &Path, apply_rules: bool, expected: Option<&str>) {
    let target = match extract_target(data) {
        Ok(t) => t,
        Err(e) => {
            println!("[FAIL] {label}: extract_target error: {e}");
            return;
        }
    };
    let t0 = Instant::now();
    let mut handle = spawn_crack_job(
        target,
        CrackConfig {
            mode: CrackMode::Wordlist {
                path: wl.to_path_buf(),
                apply_rules,
                rule_file: None,
                use_markov: false,
            },
            threads: None,
            target_sha256: None,
            resume_from: None,
        },
    )
    .expect("spawn");
    let snap = handle.wait();
    let dt = t0.elapsed().as_secs_f64();
    let rate = if dt > 0.0 {
        snap.attempts as f64 / dt
    } else {
        0.0
    };
    let ok = match (&snap.state, expected) {
        (CrackState::Found(pw), Some(exp)) => pw == exp,
        (CrackState::Exhausted, None) => true,
        _ => false,
    };
    let tag = if ok { "OK" } else { "BUG!" };
    println!(
        "[{tag}] {label:<38} | rules={apply_rules:<5} | state={:<24} | attempts={:>8} | {:>6.3}s | {:>9.0}/s",
        format!("{:?}", snap.state),
        snap.attempts,
        dt,
        rate
    );
}

fn main() {
    let rockyou = Path::new(ROCKYOU_PATH);
    if !rockyou.is_file() {
        eprintln!("Missing {ROCKYOU_PATH}");
        std::process::exit(1);
    }

    // Create a bounded 10,000-line slice for slower KDFs and negative testing.
    let slice_path = std::env::temp_dir().join("vp_rockyou_10k.txt");
    {
        let src = BufReader::new(File::open(rockyou).expect("open rockyou"));
        let mut dst = File::create(&slice_path).expect("create slice");
        let mut buf = Vec::new();
        let mut r = src;
        for _ in 0..10_000 {
            buf.clear();
            let n = r.read_until(b'\n', &mut buf).expect("read");
            if n == 0 {
                break;
            }
            dst.write_all(&buf).expect("write");
        }
    }

    println!("=== VIEWPOINT Real-World Crack Benchmark (rockyou.txt) ===");
    println!(
        "Wordlist: {ROCKYOU_PATH} ({} bytes)",
        fs::metadata(rockyou).unwrap().len()
    );

    // 1. ZIP ZipCrypto (full rockyou + rules + negative test)
    run_case(
        "ZIP ZipCrypto 'princesa' (#100)",
        &build_zip_zipcrypto("a.txt", b"FLAG{1}", "princesa"),
        rockyou,
        false,
        Some("princesa"),
    );
    run_case(
        "ZIP ZipCrypto 'cassandra' (#1000)",
        &build_zip_zipcrypto("a.txt", b"FLAG{2}", "cassandra"),
        rockyou,
        false,
        Some("cassandra"),
    );
    run_case(
        "ZIP ZipCrypto 'alex2004' (#50000)",
        &build_zip_zipcrypto("a.txt", b"FLAG{3}", "alex2004"),
        rockyou,
        false,
        Some("alex2004"),
    );
    run_case(
        "ZIP ZipCrypto 'Princess!' (rules)",
        &build_zip_zipcrypto("a.txt", b"FLAG{4}", "Princess!"),
        &slice_path,
        true,
        Some("Princess!"),
    );
    run_case(
        "ZIP ZipCrypto 'Rockyou2025' (rules)",
        &build_zip_zipcrypto("a.txt", b"FLAG{5}", "Rockyou2025"),
        &slice_path,
        true,
        Some("Rockyou2025"),
    );
    run_case(
        "ZIP ZipCrypto WRONG (10k exhaust)",
        &build_zip_zipcrypto("a.txt", b"FLAG{x}", "definitely_not_in_10k_xyz987"),
        &slice_path,
        false,
        None,
    );

    // 2. ZIP WinZip AES-256
    run_case(
        "ZIP AES-256 'princesa' (#100)",
        &build_zip_winzip_aes256("a.txt", b"FLAG{a1}", "princesa"),
        &slice_path,
        false,
        Some("princesa"),
    );
    run_case(
        "ZIP AES-256 'cassandra' (#1000)",
        &build_zip_winzip_aes256("a.txt", b"FLAG{a2}", "cassandra"),
        &slice_path,
        false,
        Some("cassandra"),
    );

    // 3. 7z 7zAES
    run_case(
        "7z AES-256 (2^12) 'password' (#4)",
        &build_7z_encrypted_header("password", 12),
        &slice_path,
        false,
        Some("password"),
    );
    run_case(
        "7z AES-256 (2^16) 'princesa' (#100)",
        &build_7z_encrypted_header("princesa", 16),
        &slice_path,
        false,
        Some("princesa"),
    );

    // 4. PDF R4 RC4-128 & R6 AES-256
    run_case(
        "PDF R4 RC4-128 'princesa' (#100)",
        &build_pdf_r4_rc4("princesa", "owner_pw"),
        &slice_path,
        false,
        Some("princesa"),
    );
    run_case(
        "PDF R4 RC4-128 'cassandra' (#1000)",
        &build_pdf_r4_rc4("cassandra", "owner_pw"),
        &slice_path,
        false,
        Some("cassandra"),
    );
    run_case(
        "PDF R6 AES-256 'password' (#4)",
        &build_pdf_r6_hash_fixture("password"),
        &slice_path,
        false,
        Some("password"),
    );

    // 5. PBKDF2-HMAC-SHA1 1-lane vs 4-lane microbenchmark (1000 iterations)
    let pws: [&[u8]; 4] = [b"password", b"letmein", b"123456", b"ViewPoint!"];
    let salt = b"salt1234salt5678";
    let iters = 1000u32;
    let batches = 500usize;
    let mut single_out = [0u8; 20];
    let t1 = Instant::now();
    for _ in 0..batches {
        for pw in pws {
            let _ = pbkdf2_hmac_sha1_fast(pw, salt, iters, &mut single_out);
        }
    }
    let dt1 = t1.elapsed().as_secs_f64();
    let total_derivs = (batches * 4) as f64;
    let mut out_4x = [[0u8; 20]; 4];
    let t4 = Instant::now();
    for _ in 0..batches {
        let _ = pbkdf2_hmac_sha1_4x(pws, salt, iters, &mut out_4x);
    }
    let dt4 = t4.elapsed().as_secs_f64();
    println!(
        "\n=== PBKDF2-HMAC-SHA1 (1000 iters, single thread) ===\n  1-lane fast: {:>8.0} deriv/s ({dt1:.3}s)\n  4-lane SoA : {:>8.0} deriv/s ({dt4:.3}s)  [{:.2}x speedup]",
        total_derivs / dt1,
        total_derivs / dt4,
        dt1 / dt4
    );

    // 6. Markov model training on first 100,000 lines of rockyou.txt
    let tm = Instant::now();
    let model =
        MarkovModel::train_from_reader(BufReader::new(File::open(rockyou).unwrap()), 100_000)
            .expect("train markov");
    let dtm = tm.elapsed().as_secs_f64();
    let top8 = model.top_candidates(6, 8);
    println!(
        "\n=== Markov Model (100,000 rockyou lines) ===\n  train time: {dtm:.3}s | trained_lines={}\n  cost('password')={:.2} vs cost('Q!x#9@v~')={:.2}\n  top 8 len-6: {:?}",
        model.trained_lines,
        model.cost("password"),
        model.cost("Q!x#9@v~"),
        top8
    );

    let _ = fs::remove_file(&slice_path);
}
