//! End-to-end tests for the multi-threaded offline crack engine across all 4 formats.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::write::DeflateEncoder;
use hmac::{Hmac, KeyInit, Mac};
use md5::{Digest as _, Md5};
use sha1::Sha1;
use sha2::{Sha256, Sha384, Sha512};
use viewpoint_analyzers::crack::primitives::{
    AesCipher, Rc4, ZipCryptoKeys, encode_utf16le_into, pbkdf2_hmac_sha1_fast,
};
use viewpoint_analyzers::crack::{
    CrackConfig, CrackError, CrackFormat, CrackMode, CrackState, decrypt_with_password,
    detect_crack_info, extract_target, spawn_crack_job,
};
use viewpoint_analyzers::default_engine;
use viewpoint_core::InvestigationMode;

type HmacSha1 = Hmac<Sha1>;

fn temp_file(name: &str, contents: &[u8]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vp_crack_e2e_{}", std::process::id()));
    let _ = fs::create_dir_all(&dir);
    let path = dir.join(name);
    fs::write(&path, contents).expect("write temp file");
    path
}

// ---------------------------------------------------------------------------
// Minimal pure-Rust fixture builders for ZIP, 7z, PDF, Office
// ---------------------------------------------------------------------------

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
    zip.extend_from_slice(&1u16.to_le_bytes()); // encrypted
    zip.extend_from_slice(&8u16.to_le_bytes()); // deflate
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
    zip.extend_from_slice(&0u16.to_le_bytes()); // extra len
    zip.extend_from_slice(&0u16.to_le_bytes()); // comment len
    zip.extend_from_slice(&0u16.to_le_bytes()); // disk start
    zip.extend_from_slice(&0u16.to_le_bytes()); // int attr
    zip.extend_from_slice(&0u32.to_le_bytes()); // ext attr
    zip.extend_from_slice(&0u32.to_le_bytes()); // local header offset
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

fn build_zip_winzip_aes256(entry_name: &str, payload: &[u8], password: &str) -> Vec<u8> {
    let salt = [0x42u8; 16];
    let mut dk = [0u8; 66];
    assert!(pbkdf2_hmac_sha1_fast(
        password.as_bytes(),
        &salt,
        1000,
        &mut dk
    ));
    let cipher = AesCipher::new(&dk[..32]).expect("aes256");
    let mut ct = payload.to_vec();
    for (counter, chunk) in (1u128..).zip(ct.chunks_mut(16)) {
        let ks = cipher.encrypt_block(counter.to_le_bytes());
        for (p, &k) in chunk.iter_mut().zip(ks.iter()) {
            *p ^= k;
        }
    }
    let mut mac = HmacSha1::new_from_slice(&dk[32..64]).expect("hmac");
    mac.update(&ct);
    let auth = mac.finalize().into_bytes();

    let mut enc_data = Vec::new();
    enc_data.extend_from_slice(&salt);
    enc_data.extend_from_slice(&dk[64..66]);
    enc_data.extend_from_slice(&ct);
    enc_data.extend_from_slice(&auth[..10]);

    let extra = [
        0x01, 0x99, 0x07, 0x00, 0x02, 0x00, b'A', b'E', 0x03, 0x00,
        0x00, // AE-2, AES-256, Stored
    ];
    let name = entry_name.as_bytes();
    let mut zip = Vec::new();
    zip.extend_from_slice(b"PK\x03\x04");
    zip.extend_from_slice(&51u16.to_le_bytes());
    zip.extend_from_slice(&1u16.to_le_bytes());
    zip.extend_from_slice(&99u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u32.to_le_bytes());
    zip.extend_from_slice(&(enc_data.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
    zip.extend_from_slice(&(extra.len() as u16).to_le_bytes());
    zip.extend_from_slice(name);
    zip.extend_from_slice(&extra);
    zip.extend_from_slice(&enc_data);

    let cd_off = zip.len() as u32;
    zip.extend_from_slice(b"PK\x01\x02");
    zip.extend_from_slice(&51u16.to_le_bytes());
    zip.extend_from_slice(&51u16.to_le_bytes());
    zip.extend_from_slice(&1u16.to_le_bytes());
    zip.extend_from_slice(&99u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u32.to_le_bytes());
    zip.extend_from_slice(&(enc_data.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
    zip.extend_from_slice(&(extra.len() as u16).to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes()); // comment len
    zip.extend_from_slice(&0u16.to_le_bytes()); // disk start
    zip.extend_from_slice(&0u16.to_le_bytes()); // int attr
    zip.extend_from_slice(&0u32.to_le_bytes()); // ext attr
    zip.extend_from_slice(&0u32.to_le_bytes()); // local header offset
    zip.extend_from_slice(name);
    zip.extend_from_slice(&extra);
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

fn push_7z_u64(out: &mut Vec<u8>, v: u64) {
    if v < 0x80 {
        out.push(v as u8);
    } else if v < 0x4000 {
        out.push(0x80 | ((v >> 8) as u8));
        out.push((v & 0xff) as u8);
    } else {
        out.push(0xC0 | ((v >> 16) as u8));
        out.push((v & 0xff) as u8);
        out.push(((v >> 8) & 0xff) as u8);
    }
}

fn derive_7z_key(password: &str, salt: &[u8], power: u8) -> [u8; 32] {
    let mut pw16 = Vec::new();
    encode_utf16le_into(password, &mut pw16);
    let mut h = Sha256::new();
    let rounds = 1u64 << power;
    let mut buf = Vec::with_capacity(salt.len() + pw16.len() + 8);
    buf.extend_from_slice(salt);
    buf.extend_from_slice(&pw16);
    let prefix = buf.len();
    buf.extend_from_slice(&[0u8; 8]);
    for r in 0..rounds {
        buf[prefix..prefix + 8].copy_from_slice(&r.to_le_bytes());
        h.update(&buf);
    }
    h.finalize().into()
}

fn build_7z_encrypted_header(
    file_name: &str,
    content: &[u8],
    password: &str,
    power: u8,
) -> Vec<u8> {
    let salt = [0x12u8; 8];
    let iv = [0x34u8; 16];
    let key = derive_7z_key(password, &salt, power);
    let cipher = AesCipher::new(&key).expect("aes256");

    // Plain inner kHeader describing one stored file `file_name` at pack offset 0.
    let mut name_utf16 = Vec::new();
    encode_utf16le_into(file_name, &mut name_utf16);
    name_utf16.extend_from_slice(&[0u8, 0u8]);

    let mut plain_hdr = Vec::new();
    plain_hdr.push(0x01); // kHeader
    plain_hdr.push(0x04); // kMainStreamsInfo
    plain_hdr.push(0x06); // kPackInfo
    push_7z_u64(&mut plain_hdr, 0); // packPos
    push_7z_u64(&mut plain_hdr, 1); // numPackStreams
    plain_hdr.push(0x09); // kSize
    push_7z_u64(&mut plain_hdr, content.len() as u64);
    plain_hdr.push(0x00); // kEnd packinfo
    plain_hdr.push(0x07); // kUnpackInfo
    plain_hdr.push(0x0B); // kFolder
    push_7z_u64(&mut plain_hdr, 1); // numFolders
    plain_hdr.push(0x00); // external
    push_7z_u64(&mut plain_hdr, 1); // 1 coder (Copy)
    plain_hdr.push(0x01); // id len 1
    plain_hdr.push(0x00); // Copy
    plain_hdr.push(0x0C); // kCodersUnpackSize
    push_7z_u64(&mut plain_hdr, content.len() as u64);
    plain_hdr.push(0x00); // kEnd unpackinfo
    plain_hdr.push(0x08); // kSubStreamsInfo
    plain_hdr.push(0x0A); // kCRC
    plain_hdr.push(0x01); // allDefined
    plain_hdr.extend_from_slice(&crc32fast::hash(content).to_le_bytes());
    plain_hdr.push(0x00); // kEnd substreamsinfo
    plain_hdr.push(0x00); // kEnd mainstreamsinfo
    plain_hdr.push(0x05); // kFilesInfo
    push_7z_u64(&mut plain_hdr, 1); // numFiles
    plain_hdr.push(0x11); // kName
    push_7z_u64(&mut plain_hdr, (1 + name_utf16.len()) as u64);
    plain_hdr.push(0x00); // external
    plain_hdr.extend_from_slice(&name_utf16);
    plain_hdr.push(0x00); // kEnd filesinfo
    plain_hdr.push(0x00); // kEnd header

    let hdr_crc = crc32fast::hash(&plain_hdr);
    let unpack_len = plain_hdr.len();
    while plain_hdr.len() % 16 != 0 {
        plain_hdr.push(0);
    }
    let enc_hdr = cipher.encrypt_cbc_no_pad(iv, &plain_hdr);

    // 7zAES properties: 8-byte salt, 16-byte IV.
    let mut props = Vec::new();
    props.push(0xC0 | power);
    props.push(0x7F); // saltSize = 1+7=8, ivSize = 1+15=16
    props.extend_from_slice(&salt);
    props.extend_from_slice(&iv);

    let mut next_hdr = Vec::new();
    next_hdr.push(0x17); // kEncodedHeader
    next_hdr.push(0x06); // kPackInfo
    push_7z_u64(&mut next_hdr, content.len() as u64); // packPos
    push_7z_u64(&mut next_hdr, 1); // numPackStreams
    next_hdr.push(0x09); // kSize
    push_7z_u64(&mut next_hdr, enc_hdr.len() as u64);
    next_hdr.push(0x00); // kEnd
    next_hdr.push(0x07); // kUnpackInfo
    next_hdr.push(0x0B); // kFolder
    push_7z_u64(&mut next_hdr, 1);
    next_hdr.push(0x00);
    push_7z_u64(&mut next_hdr, 1);
    next_hdr.push(0x24); // id len 4 + has attrs
    next_hdr.extend_from_slice(&[0x06, 0xF1, 0x07, 0x01]);
    push_7z_u64(&mut next_hdr, props.len() as u64);
    next_hdr.extend_from_slice(&props);
    next_hdr.push(0x0C); // kCodersUnpackSize
    push_7z_u64(&mut next_hdr, unpack_len as u64);
    next_hdr.push(0x0A); // kCRC
    next_hdr.push(0x01);
    next_hdr.extend_from_slice(&hdr_crc.to_le_bytes());
    next_hdr.push(0x00); // kEnd unpackinfo
    next_hdr.push(0x00); // kEnd encodedheader

    let next_hdr_off = (content.len() + enc_hdr.len()) as u64;
    let next_hdr_size = next_hdr.len() as u64;
    let next_hdr_crc = crc32fast::hash(&next_hdr);

    let mut start_hdr = Vec::with_capacity(20);
    start_hdr.extend_from_slice(&next_hdr_off.to_le_bytes());
    start_hdr.extend_from_slice(&next_hdr_size.to_le_bytes());
    start_hdr.extend_from_slice(&next_hdr_crc.to_le_bytes());
    let start_crc = crc32fast::hash(&start_hdr);

    let mut out = Vec::new();
    out.extend_from_slice(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x04]);
    out.extend_from_slice(&start_crc.to_le_bytes());
    out.extend_from_slice(&start_hdr);
    out.extend_from_slice(content);
    out.extend_from_slice(&enc_hdr);
    out.extend_from_slice(&next_hdr);
    out
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

fn build_pdf_r4_rc4(user_pw: &str, owner_pw: &str, stream_plain: &[u8]) -> Vec<u8> {
    const PADDING: [u8; 32] = [
        0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01,
        0x08, 0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53,
        0x69, 0x7A,
    ];
    let pad_pw = |pw: &str| -> [u8; 32] {
        let mut out = PADDING;
        let b = pw.as_bytes();
        let n = b.len().min(32);
        out[..n].copy_from_slice(&b[..n]);
        if n < 32 {
            out[n..].copy_from_slice(&PADDING[..32 - n]);
        }
        out
    };
    let id0 = [0xA1u8; 16];
    let perm: i32 = -4;
    let owner_p = pad_pw(owner_pw);
    let user_p = pad_pw(user_pw);

    let mut md = Md5::new();
    md.update(owner_p);
    let mut ok = md.finalize().to_vec();
    for _ in 0..50 {
        let mut m = Md5::new();
        m.update(&ok);
        ok = m.finalize().to_vec();
    }
    let mut o = user_p;
    for i in 0..20u8 {
        let k: Vec<u8> = ok.iter().map(|&x| x ^ i).collect();
        Rc4::new(&k).apply_keystream(&mut o);
    }

    let mut m = Md5::new();
    m.update(user_p);
    m.update(o);
    m.update(perm.to_le_bytes());
    m.update(id0);
    let mut fk = m.finalize().to_vec();
    for _ in 0..50 {
        let mut m2 = Md5::new();
        m2.update(&fk);
        fk = m2.finalize().to_vec();
    }

    let mut m3 = Md5::new();
    m3.update(PADDING);
    m3.update(id0);
    let mut u16 = m3.finalize().to_vec();
    for i in 0..20u8 {
        let k: Vec<u8> = fk.iter().map(|&x| x ^ i).collect();
        Rc4::new(&k).apply_keystream(&mut u16);
    }
    let mut u = [0u8; 32];
    u[..16].copy_from_slice(&u16);

    // Encrypt object 2 stream with RC4
    let mut okm = Md5::new();
    okm.update(&fk);
    okm.update([2, 0, 0, 0, 0]);
    let obj_key = okm.finalize();
    let enc_stream = Rc4::new(&obj_key[..16]).process(stream_plain);

    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.6\n");
    pdf.extend_from_slice(
        format!(
            "1 0 obj\n<< /Filter /Standard /V 2 /R 3 /Length 128 /P {perm} /O <{}> /U <{}> >>\nendobj\n",
            hex(&o),
            hex(&u)
        )
        .as_bytes(),
    );
    pdf.extend_from_slice(
        format!("2 0 obj\n<< /Length {} >>\nstream\n", enc_stream.len()).as_bytes(),
    );
    pdf.extend_from_slice(&enc_stream);
    pdf.extend_from_slice(
        format!(
            "\nendstream\nendobj\ntrailer\n<< /Encrypt 1 0 R /ID [ <{}> <{}> ] >>\n%%EOF\n",
            hex(&id0),
            hex(&id0)
        )
        .as_bytes(),
    );
    pdf
}

fn build_pdf_r6_aes256(user_pw: &str, stream_plain: &[u8]) -> Vec<u8> {
    fn alg2b(pw: &[u8], salt: &[u8], u_bytes: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(pw);
        h.update(salt);
        h.update(u_bytes);
        let mut k: Vec<u8> = h.finalize().to_vec();
        for round in 0usize..4096 {
            let mut unit = Vec::with_capacity(pw.len() + k.len() + u_bytes.len());
            unit.extend_from_slice(pw);
            unit.extend_from_slice(&k);
            unit.extend_from_slice(u_bytes);
            let mut k1 = Vec::with_capacity(unit.len() * 64);
            for _ in 0..64 {
                k1.extend_from_slice(&unit);
            }
            let aes = AesCipher::new(&k[0..16]).expect("aes128");
            let mut iv = [0u8; 16];
            iv.copy_from_slice(&k[16..32]);
            let e = aes.encrypt_cbc_no_pad(iv, &k1);
            let rem = u128::from_be_bytes(e[0..16].try_into().expect("16b")) % 3;
            k = match rem {
                0 => Sha256::digest(&e).to_vec(),
                1 => Sha384::digest(&e).to_vec(),
                _ => Sha512::digest(&e).to_vec(),
            };
            if round >= 63 && usize::from(*e.last().expect("nonempty")) <= round - 31 {
                break;
            }
        }
        k[0..32].try_into().expect("32b")
    }
    let pw = user_pw.as_bytes();
    let file_key = [0x77u8; 32];
    let u_val_salt = [0x11u8; 8];
    let u_key_salt = [0x22u8; 8];
    let mut u = [0u8; 48];
    u[..32].copy_from_slice(&alg2b(pw, &u_val_salt, &[]));
    u[32..40].copy_from_slice(&u_val_salt);
    u[40..48].copy_from_slice(&u_key_salt);

    let ue_key = alg2b(pw, &u_key_salt, &[]);
    let ue = AesCipher::new(&ue_key)
        .expect("aes256")
        .encrypt_cbc_no_pad([0u8; 16], &file_key);

    let o_val_salt = [0x33u8; 8];
    let o_key_salt = [0x44u8; 8];
    let mut o = [0u8; 48];
    o[..32].copy_from_slice(&alg2b(b"owner_pw_unused", &o_val_salt, &u));
    o[32..40].copy_from_slice(&o_val_salt);
    o[40..48].copy_from_slice(&o_key_salt);
    let oe_key = alg2b(b"owner_pw_unused", &o_key_salt, &u);
    let oe = AesCipher::new(&oe_key)
        .expect("aes256")
        .encrypt_cbc_no_pad([0u8; 16], &file_key);

    let iv = [0x99u8; 16];
    let mut padded = stream_plain.to_vec();
    let pad = 16 - (padded.len() % 16);
    padded.resize(padded.len() + pad, pad as u8);
    let mut enc_stream = iv.to_vec();
    enc_stream.extend_from_slice(
        &AesCipher::new(&file_key)
            .expect("aes256")
            .encrypt_cbc_no_pad(iv, &padded),
    );

    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.7\n");
    pdf.extend_from_slice(
        format!(
            "1 0 obj\n<< /Filter /Standard /V 5 /R 6 /Length 256 /P -4 /O <{}> /U <{}> /OE <{}> /UE <{}> /StmF /StdCF /CF << /StdCF << /CFM /AESV3 /Length 32 >> >> >>\nendobj\n",
            hex(&o), hex(&u), hex(&oe), hex(&ue)
        )
        .as_bytes(),
    );
    pdf.extend_from_slice(
        format!("2 0 obj\n<< /Length {} >>\nstream\n", enc_stream.len()).as_bytes(),
    );
    pdf.extend_from_slice(&enc_stream);
    pdf.extend_from_slice(
        b"\nendstream\nendobj\ntrailer\n<< /Encrypt 1 0 R /ID [ <00112233445566778899aabbccddeeff> <00112233445566778899aabbccddeeff> ] >>\n%%EOF\n",
    );
    pdf
}

fn build_ole_container(streams: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let sec_size = 512usize;
    let mut sector_data: Vec<u8> = Vec::new();
    let mut fat: Vec<u32> = Vec::new();
    let mut dir_entries: Vec<(String, u8, u32, u32)> = Vec::new();
    dir_entries.push(("Root Entry".to_string(), 5, 0xFFFF_FFFE, 0));

    let mut push_stream = |data: &[u8]| -> (u32, u32) {
        if data.is_empty() {
            return (0xFFFF_FFFE, 0);
        }
        let start = fat.len() as u32;
        let num_secs = data.len().div_ceil(sec_size);
        for i in 0..num_secs {
            let chunk_start = i * sec_size;
            let chunk_end = (chunk_start + sec_size).min(data.len());
            let mut sec = vec![0u8; sec_size];
            sec[..chunk_end - chunk_start].copy_from_slice(&data[chunk_start..chunk_end]);
            sector_data.extend_from_slice(&sec);
            let next = if i + 1 < num_secs {
                fat.len() as u32 + 1
            } else {
                0xFFFF_FFFE
            };
            fat.push(next);
        }
        (start, data.len() as u32)
    };

    for (name, bytes) in streams {
        let (start, size) = push_stream(bytes);
        dir_entries.push(((*name).to_string(), 2, start, size));
    }

    let mut dir_bytes = Vec::new();
    for (name, obj_type, start, size) in &dir_entries {
        let mut entry = [0u8; 128];
        let mut name16 = Vec::new();
        encode_utf16le_into(name, &mut name16);
        name16.extend_from_slice(&[0, 0]);
        let nlen = name16.len().min(64);
        entry[..nlen].copy_from_slice(&name16[..nlen]);
        entry[0x40..0x42].copy_from_slice(&(nlen as u16).to_le_bytes());
        entry[0x42] = *obj_type;
        entry[0x74..0x78].copy_from_slice(&start.to_le_bytes());
        entry[0x78..0x7C].copy_from_slice(&size.to_le_bytes());
        dir_bytes.extend_from_slice(&entry);
    }
    while dir_bytes.len() % sec_size != 0 {
        dir_bytes.push(0);
    }
    let dir_start = fat.len() as u32;
    let dir_secs = dir_bytes.len() / sec_size;
    for i in 0..dir_secs {
        sector_data.extend_from_slice(&dir_bytes[i * sec_size..(i + 1) * sec_size]);
        fat.push(if i + 1 < dir_secs {
            fat.len() as u32 + 1
        } else {
            0xFFFF_FFFE
        });
    }

    let fat_sector_idx = fat.len() as u32;
    fat.push(0xFFFF_FFFD); // FATSECT
    let mut fat_sec = vec![0xFFu8; sec_size];
    for (i, &v) in fat.iter().enumerate() {
        fat_sec[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    sector_data.extend_from_slice(&fat_sec);

    let mut hdr = vec![0u8; 512];
    hdr[..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    hdr[0x1C..0x1E].copy_from_slice(&0xFFFEu16.to_le_bytes());
    hdr[0x1E..0x20].copy_from_slice(&9u16.to_le_bytes()); // 512
    hdr[0x20..0x22].copy_from_slice(&6u16.to_le_bytes()); // 64
    hdr[0x2C..0x30].copy_from_slice(&1u32.to_le_bytes()); // num_fat_sectors
    hdr[0x30..0x34].copy_from_slice(&dir_start.to_le_bytes());
    hdr[0x38..0x3C].copy_from_slice(&0u32.to_le_bytes()); // mini_cutoff = 0 (all in regular FAT)
    hdr[0x3C..0x40].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
    hdr[0x44..0x48].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
    hdr[0x4C..0x50].copy_from_slice(&fat_sector_idx.to_le_bytes());
    hdr.extend_from_slice(&sector_data);
    hdr
}

fn build_office_agile_aes256(password: &str, payload: &[u8], spin_count: u32) -> Vec<u8> {
    use base64::Engine as _;
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let key_salt = [0xA5u8; 16];
    let pw_salt = [0x5Au8; 16];
    let mut pw16 = Vec::new();
    encode_utf16le_into(password, &mut pw16);

    let mut h = Sha512::new();
    h.update(pw_salt);
    h.update(&pw16);
    let mut hn: [u8; 64] = h.finalize().into();
    for i in 0..spin_count {
        let mut s = Sha512::new();
        s.update(i.to_le_bytes());
        s.update(hn);
        hn = s.finalize().into();
    }
    let derive_blk = |blk: &[u8; 8]| -> [u8; 32] {
        let mut s = Sha512::new();
        s.update(hn);
        s.update(blk);
        let d: [u8; 64] = s.finalize().into();
        d[..32].try_into().expect("32b")
    };
    let k_in = derive_blk(&[0xfe, 0xa7, 0xd2, 0x76, 0x3b, 0x4b, 0x9e, 0x79]);
    let k_val = derive_blk(&[0xd7, 0xaa, 0x0f, 0x6d, 0x30, 0x61, 0x34, 0x4e]);
    let k_key = derive_blk(&[0x14, 0x6e, 0x0b, 0xe7, 0xab, 0xac, 0xd0, 0xd6]);

    let verifier_in = [0x33u8; 16];
    let enc_in = AesCipher::new(&k_in)
        .expect("aes")
        .encrypt_cbc_no_pad(pw_salt, &verifier_in);
    let v_hash: [u8; 64] = Sha512::digest(verifier_in).into();
    let enc_hash = AesCipher::new(&k_val)
        .expect("aes")
        .encrypt_cbc_no_pad(pw_salt, &v_hash);
    let pkg_key = [0x88u8; 32];
    let enc_key = AesCipher::new(&k_key)
        .expect("aes")
        .encrypt_cbc_no_pad(pw_salt, &pkg_key);

    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<encryption xmlns="http://schemas.microsoft.com/office/2006/encryption" xmlns:p="http://schemas.microsoft.com/office/2006/keyEncryptor/password">
  <keyData saltSize="16" blockSize="16" keyBits="256" hashSize="64" cipherAlgorithm="AES" cipherChaining="ChainingModeCBC" hashAlgorithm="SHA512" saltValue="{}"/>
  <keyEncryptors>
    <keyEncryptor uri="http://schemas.microsoft.com/office/2006/keyEncryptor/password">
      <p:encryptedKey spinCount="{spin_count}" saltSize="16" blockSize="16" keyBits="256" hashSize="64" cipherAlgorithm="AES" cipherChaining="ChainingModeCBC" hashAlgorithm="SHA512" saltValue="{}" encryptedVerifierHashInput="{}" encryptedVerifierHashValue="{}" encryptedKeyValue="{}"/>
    </keyEncryptor>
  </keyEncryptors>
</encryption>"#,
        b64(&key_salt),
        b64(&pw_salt),
        b64(&enc_in),
        b64(&enc_hash),
        b64(&enc_key)
    );
    let mut enc_info = Vec::new();
    enc_info.extend_from_slice(&4u16.to_le_bytes());
    enc_info.extend_from_slice(&4u16.to_le_bytes());
    enc_info.extend_from_slice(&0x40u32.to_le_bytes());
    enc_info.extend_from_slice(xml.as_bytes());

    let mut enc_pkg = Vec::new();
    enc_pkg.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    let pkg_cipher = AesCipher::new(&pkg_key).expect("aes");
    for (seg, chunk) in payload.chunks(4096).enumerate() {
        let mut s = Sha512::new();
        s.update(key_salt);
        s.update((seg as u32).to_le_bytes());
        let iv_full = s.finalize();
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&iv_full[..16]);
        let mut blk = chunk.to_vec();
        if blk.len() % 16 != 0 {
            blk.resize(blk.len() + (16 - blk.len() % 16), 0);
        }
        enc_pkg.extend_from_slice(&pkg_cipher.encrypt_cbc_no_pad(iv, &blk));
    }

    build_ole_container(&[("EncryptionInfo", enc_info), ("EncryptedPackage", enc_pkg)])
}

// ---------------------------------------------------------------------------
// End-to-End Multi-Threaded Tests
// ---------------------------------------------------------------------------

#[test]
fn cracks_zip_zipcrypto_wordlist_rules_and_mask_and_continues_investigation() {
    let payload = b"FLAG{zipcrypto_e2e_cracked}";
    let zip = build_zip_zipcrypto("secret.txt", payload, "S3cr3t!");
    let info = detect_crack_info(&zip).expect("detect zip");
    assert_eq!(info.format, CrackFormat::Zip);
    assert!(info.supported);

    // Wordlist with base word "secret" -> mangling rules find "S3cr3t!" or test "Secret!"
    let zip2 = build_zip_zipcrypto("secret.txt", payload, "Secret!");
    let wl = temp_file("wl_zip.txt", b"alpha\nbeta\ngamma\nsecret\nsecret\ndelta\n");
    let verifier = extract_target(&zip2).expect("extract zip");
    let mut handle = spawn_crack_job(
        verifier,
        CrackConfig {
            mode: CrackMode::Wordlist {
                path: wl.clone(),
                apply_rules: true,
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
    assert_eq!(snap.state, CrackState::Found("Secret!".to_string()));
    assert!(snap.attempts > 0);
    assert!(snap.attempts_per_sec > 0.0);
    // Logging must be completely stopped after success.
    assert!(handle.drain_logs(100).is_empty());

    // Decrypt and continue investigation into the unlocked entry!
    let entries = decrypt_with_password(&zip2, CrackFormat::Zip, "Secret!").expect("decrypt");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].0, "secret.txt");
    assert_eq!(entries[0].1, payload);
    let report = default_engine().investigate_bytes(
        &entries[0].0,
        None,
        entries[0].1.clone(),
        InvestigationMode::Default,
        None,
        None,
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.evidence.contains("FLAG{zipcrypto_e2e_cracked}"))
    );

    // Mask mode test
    let zip_mask = build_zip_zipcrypto("flag.txt", payload, "ab12");
    let v_mask = extract_target(&zip_mask).expect("extract zip mask");
    let mut h_mask = spawn_crack_job(
        v_mask,
        CrackConfig {
            mode: CrackMode::Mask {
                charset: "ab12".to_string(),
                pattern: "?c?c?d?d".to_string(),
                max_length: 4,
            },
            threads: None,
            target_sha256: None,
            resume_from: None,
        },
    )
    .expect("spawn mask");
    let snap_mask = h_mask.wait();
    assert_eq!(snap_mask.state, CrackState::Found("ab12".to_string()));
    let _ = fs::remove_file(wl);
}

#[test]
fn cracks_zip_winzip_aes256_mask_mode() {
    let payload = b"FLAG{aes256_zip_ok}";
    let zip = build_zip_winzip_aes256("aes.txt", payload, "z9");
    let verifier = extract_target(&zip).expect("extract aes zip");
    assert!(verifier.info().cipher.contains("AES-256"));
    let mut handle = spawn_crack_job(
        verifier,
        CrackConfig {
            mode: CrackMode::Mask {
                charset: "xyz0129".to_string(),
                pattern: "?c?d".to_string(),
                max_length: 2,
            },
            threads: None,
            target_sha256: None,
            resume_from: None,
        },
    )
    .expect("spawn");
    let snap = handle.wait();
    assert_eq!(snap.state, CrackState::Found("z9".to_string()));
    let entries = decrypt_with_password(&zip, CrackFormat::Zip, "z9").expect("decrypt aes");
    assert_eq!(entries[0].1, payload);
}

#[test]
fn cracks_7z_encrypted_header_and_decrypts() {
    let payload = b"FLAG{7z_e2e_ok}";
    let sz = build_7z_encrypted_header("note.txt", payload, "pass2025", 8);
    let info = detect_crack_info(&sz).expect("detect 7z");
    assert_eq!(info.format, CrackFormat::SevenZip);
    assert!(info.supported);

    let wl = temp_file("wl_7z.txt", b"wrong1\nwrong2\npass\nwrong3\n");
    let verifier = extract_target(&sz).expect("extract 7z");
    let mut handle = spawn_crack_job(
        verifier,
        CrackConfig {
            mode: CrackMode::Wordlist {
                path: wl.clone(),
                apply_rules: true,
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
    assert_eq!(snap.state, CrackState::Found("pass2025".to_string()));
    let entries = decrypt_with_password(&sz, CrackFormat::SevenZip, "pass2025").expect("dec 7z");
    assert_eq!(entries[0].0, "note.txt");
    assert_eq!(entries[0].1, payload);
    let _ = fs::remove_file(wl);
}

#[test]
fn cracks_pdf_r3_and_r6_and_decrypts_streams() {
    let secret = b"FLAG{pdf_stream_ok}";
    let pdf_r3 = build_pdf_r4_rc4("Pass!", "Owner!", secret);
    let wl = temp_file("wl_pdf.txt", b"nope\npass\nother\n");
    let v3 = extract_target(&pdf_r3).expect("extract pdf r3");
    assert!(
        v3.verify("Pass!"),
        "direct verify of Pass! failed on pdf_r3 fixture"
    );
    assert!(
        v3.verify("Owner!"),
        "direct verify of Owner! failed on pdf_r3 fixture"
    );
    let mut h3 = spawn_crack_job(
        v3,
        CrackConfig {
            mode: CrackMode::Wordlist {
                path: wl.clone(),
                apply_rules: true,
                rule_file: None,
                use_markov: false,
            },
            threads: None,
            target_sha256: None,
            resume_from: None,
        },
    )
    .expect("spawn pdf r3");
    let s3 = h3.wait();
    assert_eq!(s3.state, CrackState::Found("Pass!".to_string()));
    let dec3 = decrypt_with_password(&pdf_r3, CrackFormat::Pdf, "Pass!").expect("dec pdf r3");
    assert!(dec3.iter().any(|(_, b)| b == secret));

    // R6 AES-256 (Algorithm 2.B)
    let pdf_r6 = build_pdf_r6_aes256("k3", secret);
    let v6 = extract_target(&pdf_r6).expect("extract pdf r6");
    assert!(v6.info().cipher.contains("R6"));
    let mut h6 = spawn_crack_job(
        v6,
        CrackConfig {
            mode: CrackMode::Mask {
                charset: "jk".to_string(),
                pattern: "?c?d".to_string(),
                max_length: 2,
            },
            threads: None,
            target_sha256: None,
            resume_from: None,
        },
    )
    .expect("spawn pdf r6");
    let s6 = h6.wait();
    assert_eq!(s6.state, CrackState::Found("k3".to_string()));
    let dec6 = decrypt_with_password(&pdf_r6, CrackFormat::Pdf, "k3").expect("dec pdf r6");
    assert!(dec6.iter().any(|(_, b)| b == secret));
    let _ = fs::remove_file(wl);
}

#[test]
fn cracks_office_agile_aes256_and_decrypts_package() {
    let inner_payload = b"PK\x03\x04_fake_ooxml_payload_for_e2e";
    let doc = build_office_agile_aes256("sun123", inner_payload, 50);
    let info = detect_crack_info(&doc).expect("detect office");
    assert_eq!(info.format, CrackFormat::Office);
    assert!(info.supported);

    let wl = temp_file("wl_office.txt", b"moon\nstar\nsun\n");
    let verifier = extract_target(&doc).expect("extract office");
    let mut handle = spawn_crack_job(
        verifier,
        CrackConfig {
            mode: CrackMode::Wordlist {
                path: wl.clone(),
                apply_rules: true,
                rule_file: None,
                use_markov: false,
            },
            threads: None,
            target_sha256: None,
            resume_from: None,
        },
    )
    .expect("spawn office");
    let snap = handle.wait();
    assert_eq!(snap.state, CrackState::Found("sun123".to_string()));
    let dec = decrypt_with_password(&doc, CrackFormat::Office, "sun123").expect("dec office");
    assert_eq!(dec[0].1, inner_payload);
    let _ = fs::remove_file(wl);
}

#[test]
fn cancellation_mid_run_and_exhaustion_and_deduplication() {
    // 1. Cancellation on a huge keyspace finishes quickly with CrackState::Cancelled.
    let zip = build_zip_winzip_aes256("big.bin", b"never_found_payload", "ZZZZZZ");
    let verifier = extract_target(&zip).expect("extract");
    let mut handle = spawn_crack_job(
        Arc::clone(&verifier),
        CrackConfig {
            mode: CrackMode::Mask {
                charset: "abcde".to_string(),
                pattern: "?a?a?a?a".to_string(),
                max_length: 4,
            },
            threads: None,
            target_sha256: None,
            resume_from: None,
        },
    )
    .expect("spawn cancel test");
    std::thread::sleep(Duration::from_millis(80));
    let start_cancel = Instant::now();
    handle.cancel();
    let snap = handle.wait();
    assert_eq!(snap.state, CrackState::Cancelled);
    assert!(start_cancel.elapsed() < Duration::from_secs(5));

    // 2. Duplicate wordlist entries are attempted only once (exact zero duplicates).
    let dup_wl = temp_file(
        "wl_dups.txt",
        b"one\none\ntwo\ntwo\ntwo\nthree\none\nthree\n",
    );
    let mut h_dup = spawn_crack_job(
        verifier,
        CrackConfig {
            mode: CrackMode::Wordlist {
                path: dup_wl.clone(),
                apply_rules: false,
                rule_file: None,
                use_markov: false,
            },
            threads: None,
            target_sha256: None,
            resume_from: None,
        },
    )
    .expect("spawn dup test");
    let s_dup = h_dup.wait();
    assert_eq!(s_dup.state, CrackState::Exhausted);
    assert_eq!(s_dup.attempts, 3, "duplicates must not be re-attempted");
    let _ = fs::remove_file(dup_wl);
}

#[test]
fn unsupported_cipher_returns_honest_error() {
    let pubsec_pdf = b"%PDF-1.7\n1 0 obj\n<< /Filter /Adobe.PubSec /V 4 /R 4 >>\nendobj\ntrailer\n<< /Encrypt 1 0 R >>\n%%EOF";
    assert!(matches!(
        extract_target(pubsec_pdf),
        Err(CrackError::UnsupportedCipher(_))
    ));
    let info = detect_crack_info(pubsec_pdf).expect("detect unsupported pdf");
    assert!(!info.supported);
    assert!(info.unsupported_reason.is_some());
}

#[test]
#[ignore]
fn measure_release_throughput() {
    let cases: Vec<(&str, Vec<u8>, CrackMode)> = vec![
        (
            "ZIP ZipCrypto (Deflate)",
            build_zip_zipcrypto("s.txt", b"FLAG{bench_zip_crypto}", "ZZZZZZ"),
            CrackMode::Mask {
                charset: String::new(),
                pattern: "?a?a?a?a".to_string(),
                max_length: 0,
            },
        ),
        (
            "ZIP WinZip AES-256 (1000 PBKDF2-SHA1)",
            build_zip_winzip_aes256("s.txt", b"FLAG{bench_zip_aes}", "ZZZZZZ"),
            CrackMode::Mask {
                charset: String::new(),
                pattern: "?a?a?a".to_string(),
                max_length: 0,
            },
        ),
        (
            "7z 7zAES (2^19 SHA-256 rounds, Copy)",
            build_7z_encrypted_header("s.txt", b"FLAG{bench_7z}", "ZZZZZZ", 19),
            CrackMode::Mask {
                charset: String::new(),
                pattern: "?d?d?d?d".to_string(),
                max_length: 0,
            },
        ),
        (
            "PDF R3 RC4-128",
            build_pdf_r4_rc4("ZZZZZZ", "OWNER!", b"FLAG{bench_pdf_r3}"),
            CrackMode::Mask {
                charset: String::new(),
                pattern: "?a?a?a".to_string(),
                max_length: 0,
            },
        ),
        (
            "PDF R6 AES-256 (Alg 2.B)",
            build_pdf_r6_aes256("ZZZZZZ", b"FLAG{bench_pdf_r6}"),
            CrackMode::Mask {
                charset: String::new(),
                pattern: "?d?d?d?d".to_string(),
                max_length: 0,
            },
        ),
        (
            "Office Agile AES-256/SHA-512 (100k spinCount)",
            build_office_agile_aes256("ZZZZZZ", b"PK\x03\x04bench", 100_000),
            CrackMode::Mask {
                charset: String::new(),
                pattern: "?d?d?d?d".to_string(),
                max_length: 0,
            },
        ),
    ];

    for (label, bytes, mode) in cases {
        let verifier = extract_target(&bytes).expect("extract");
        let mut handle = spawn_crack_job(
            verifier,
            CrackConfig {
                mode,
                threads: None,
                target_sha256: None,
                resume_from: None,
            },
        )
        .expect("spawn");
        std::thread::sleep(Duration::from_millis(1500));
        handle.cancel();
        let snap = handle.wait();
        println!(
            "BENCH | {label:<46} | attempts={:>10} | elapsed={:.3}s | rate={:.1} attempts/sec",
            snap.attempts, snap.elapsed_secs, snap.attempts_per_sec
        );
    }
}

#[test]
fn session_pause_save_resume_and_rule_file_and_markov() {
    // 1. Mask job: pause, save session, load, resume, and finish finding target.
    let zip = build_zip_winzip_aes256("s.txt", b"FLAG{resume_ok}", "z99");
    let sha = viewpoint_core::hash::compute_hashes(&zip).sha256;
    let sess_path = temp_file("mask_resume.session.json", b"");
    let _ = fs::remove_file(&sess_path);

    let v1 = extract_target(&zip).expect("extract");
    let mut h1 = spawn_crack_job(
        v1,
        CrackConfig {
            mode: CrackMode::Mask {
                charset: "abcxyz".to_string(),
                pattern: "?c?d?d".to_string(),
                max_length: 3,
            },
            threads: Some(1),
            target_sha256: Some(sha.clone()),
            resume_from: None,
        },
    )
    .expect("spawn 1");
    std::thread::sleep(Duration::from_millis(15));
    h1.cancel();
    let _ = h1.wait();
    let saved = h1.save_session(&sess_path).expect("save session");
    assert_eq!(saved.target_sha256, sha);

    let loaded =
        viewpoint_analyzers::crack::CrackSession::load_from_path(&sess_path).expect("load session");
    // Mismatched target SHA must be rejected.
    let v_bad = extract_target(&zip).expect("extract");
    let err = spawn_crack_job(
        v_bad,
        CrackConfig {
            mode: CrackMode::Mask {
                charset: "abcxyz".to_string(),
                pattern: "?c?d?d".to_string(),
                max_length: 3,
            },
            threads: Some(1),
            target_sha256: Some("0".repeat(64)),
            resume_from: Some(loaded.clone()),
        },
    );
    assert!(err.is_err());

    let v2 = extract_target(&zip).expect("extract");
    let mut h2 = spawn_crack_job(
        v2,
        CrackConfig {
            mode: CrackMode::Mask {
                charset: "abcxyz".to_string(),
                pattern: "?c?d?d".to_string(),
                max_length: 3,
            },
            threads: Some(1),
            target_sha256: Some(sha),
            resume_from: Some(loaded),
        },
    )
    .expect("spawn resumed");
    let snap2 = h2.wait();
    assert_eq!(snap2.state, CrackState::Found("z99".to_string()));
    assert!(snap2.attempts >= saved.attempts);
    let _ = fs::remove_file(&sess_path);

    // 2. Wordlist + custom .rule file (RuleChain) + Markov ranking.
    let zip_rule = build_zip_zipcrypto("r.txt", b"FLAG{rule_chain}", "M4ngl3_x");
    let wl = temp_file("wl_rule_markov.txt", b"alpha\nmangle\nomega\n");
    let rf = temp_file("custom.rule", b"# comment\nsa4 se3 c $_ $x\n");
    let vr = extract_target(&zip_rule).expect("extract rule zip");
    let mut hr = spawn_crack_job(
        vr,
        CrackConfig {
            mode: CrackMode::Wordlist {
                path: wl.clone(),
                apply_rules: false,
                rule_file: Some(rf.clone()),
                use_markov: true,
            },
            threads: None,
            target_sha256: None,
            resume_from: None,
        },
    )
    .expect("spawn rule+markov");
    let sr = hr.wait();
    assert_eq!(sr.state, CrackState::Found("M4ngl3_x".to_string()));
    let _ = fs::remove_file(wl);
    let _ = fs::remove_file(rf);
}
