#![forbid(unsafe_code)]
//! Pure-Rust PDF Standard Security Handler password verification and stream decryption.
//!
//! Implements ISO 32000-1 §7.6.3 (revisions R=2, R=3, R=4, R=5) and ISO 32000-2 §7.6.4
//! (revision R=6, Algorithm 2.B) strictly in safe Rust with explicit bounds on every
//! parse, allocation, loop, and decompression step.

use std::io::Read;

use flate2::read::ZlibDecoder;
use md5::Md5;
use memchr::memmem;
use sha2::{Digest, Sha256, Sha384, Sha512};

use super::primitives::{AesCipher, Rc4, ct_eq, strip_pkcs7_padding};
use super::types::{CrackError, CrackFormat, CrackTargetInfo, PasswordVerifier};

/// Standard 32-byte PDF padding string (ISO 32000-1 §7.6.3.3, Algorithm 2 step a).
const PDF_PADDING: [u8; 32] = [
    0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
    0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
];

/// Hard bounds to defend against hostile or malformed PDFs.
const MAX_DICT_BYTES: usize = 64 * 1024;
const MAX_DICT_DEPTH: usize = 32;
const MAX_STRING_BYTES: usize = 4096;
const MAX_OBJ_SCAN_BYTES: usize = 256 * 1024;
const MAX_OBJ_MATCHES: usize = 64;
const MAX_TRAILER_SCANS: usize = 32;
const MAX_R6_ROUNDS: usize = 4096;
const MAX_PDF_PW_BYTES_V5: usize = 127;
const MAX_STREAM_BYTES: usize = 4 * 1024 * 1024;
const MAX_TOTAL_DECRYPTED_BYTES: usize = 32 * 1024 * 1024;
const MAX_DECRYPTED_STREAMS: usize = 256;

/// Stream cipher mode derived from `/V`, `/R`, `/CF`, and `/StmF`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamCipher {
    Rc4,
    Aes128,
    Aes256,
    Identity,
}

/// Parsed PDF Standard Security Handler encryption metadata ready for fast verification.
#[derive(Debug, Clone)]
pub struct PdfCrackTarget {
    info: CrackTargetInfo,
    revision: u32,
    key_len: usize,
    permissions: i32,
    encrypt_metadata: bool,
    id0: Vec<u8>,
    o: Vec<u8>,
    u: Vec<u8>,
    oe: Option<Vec<u8>>,
    ue: Option<Vec<u8>>,
    stream_cipher: StreamCipher,
    encrypt_obj_num: Option<u32>,
}

impl PdfCrackTarget {
    /// Parse a PDF document and extract its `/Encrypt` security parameters.
    pub fn from_bytes(data: &[u8]) -> Result<Self, CrackError> {
        if data.is_empty() {
            return Err(CrackError::Malformed("empty PDF input".to_string()));
        }
        let header_window = &data[..data.len().min(1024)];
        if memmem::find(header_window, b"%PDF-").is_none() {
            return Err(CrackError::Malformed("missing %PDF- header".to_string()));
        }

        let (trailer_dict, encrypt_val_slice, encrypt_obj_num_hint) = find_encrypt_entry(data)?;

        let (encrypt_dict, encrypt_obj_num) = if encrypt_val_slice.starts_with(b"<<") {
            let dict = extract_dict_bytes(encrypt_val_slice).ok_or_else(|| {
                CrackError::Malformed("unterminated inline /Encrypt dict".to_string())
            })?;
            (dict, encrypt_obj_num_hint)
        } else if let Some((obj_num, gen_num)) = parse_indirect_ref(encrypt_val_slice) {
            let obj_body = find_indirect_object(data, obj_num, gen_num).ok_or_else(|| {
                CrackError::Malformed(format!(
                    "cannot locate /Encrypt object {obj_num} {gen_num} R"
                ))
            })?;
            let dict_start = find_top_dict_start(obj_body).ok_or_else(|| {
                CrackError::Malformed(format!("missing dictionary in /Encrypt object {obj_num}"))
            })?;
            let dict = extract_dict_bytes(&obj_body[dict_start..]).ok_or_else(|| {
                CrackError::Malformed(format!(
                    "unterminated dictionary in /Encrypt object {obj_num}"
                ))
            })?;
            (dict, Some(obj_num))
        } else {
            return Err(CrackError::Malformed(
                "/Encrypt value is neither a dictionary nor an indirect reference".to_string(),
            ));
        };

        let filter = find_dict_value(encrypt_dict, b"/Filter")
            .and_then(parse_pdf_name)
            .ok_or_else(|| {
                CrackError::Malformed("missing /Filter in /Encrypt dictionary".to_string())
            })?;
        if filter != "/Standard" {
            return Err(CrackError::UnsupportedCipher(format!(
                "PDF security handler {filter} is not supported (only /Standard)"
            )));
        }

        let version = find_dict_value(encrypt_dict, b"/V")
            .and_then(parse_pdf_int)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| {
                CrackError::Malformed("missing or invalid /V in /Encrypt".to_string())
            })?;

        let revision = find_dict_value(encrypt_dict, b"/R")
            .and_then(parse_pdf_int)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| {
                CrackError::Malformed("missing or invalid /R in /Encrypt".to_string())
            })?;

        if !matches!(version, 1 | 2 | 4 | 5) {
            return Err(CrackError::UnsupportedCipher(format!(
                "unsupported PDF encryption algorithm /V {version}"
            )));
        }
        if !matches!(revision, 2..=6) {
            return Err(CrackError::UnsupportedCipher(format!(
                "unsupported PDF security handler revision /R {revision}"
            )));
        }
        if (revision <= 4 && version == 5) || (revision >= 5 && version != 5) {
            return Err(CrackError::Malformed(format!(
                "inconsistent PDF /V {version} and /R {revision}"
            )));
        }

        let stream_cipher = resolve_stream_cipher(data, encrypt_dict, version, revision);
        let default_bits = match (version, stream_cipher) {
            (5, _) => 256u32,
            (4, StreamCipher::Aes128) => 128u32,
            _ => 40u32,
        };
        let cf_length_bits = if revision == 4 {
            resolve_cf_length_bits(data, encrypt_dict)
        } else {
            None
        };
        let length_bits = find_dict_value(encrypt_dict, b"/Length")
            .and_then(parse_pdf_int)
            .and_then(|v| u32::try_from(v).ok())
            .or(cf_length_bits)
            .unwrap_or(default_bits);

        let key_len = match revision {
            2 => 5usize,
            3 | 4 => ((length_bits / 8) as usize).clamp(5, 16),
            5 | 6 => 32usize,
            _ => {
                return Err(CrackError::UnsupportedCipher(format!(
                    "unsupported PDF security handler revision /R {revision}"
                )));
            }
        };

        let permissions = find_dict_value(encrypt_dict, b"/P")
            .and_then(parse_pdf_i32)
            .ok_or_else(|| {
                CrackError::Malformed("missing or invalid /P in /Encrypt".to_string())
            })?;

        let encrypt_metadata = match find_dict_value(encrypt_dict, b"/EncryptMetadata") {
            Some(v) => parse_pdf_bool(v).ok_or_else(|| {
                CrackError::Malformed("invalid /EncryptMetadata boolean in /Encrypt".to_string())
            })?,
            None => true,
        };

        let o = parse_dict_string_field(data, encrypt_dict, b"/O")?
            .ok_or_else(|| CrackError::Malformed("missing /O in /Encrypt".to_string()))?;
        let u = parse_dict_string_field(data, encrypt_dict, b"/U")?
            .ok_or_else(|| CrackError::Malformed("missing /U in /Encrypt".to_string()))?;

        let (oe, ue) = if revision >= 5 {
            if o.len() < 48 || u.len() < 48 {
                return Err(CrackError::Malformed(format!(
                    "PDF R{revision} requires /O and /U of at least 48 bytes (got {} and {})",
                    o.len(),
                    u.len()
                )));
            }
            let oe = parse_dict_string_field(data, encrypt_dict, b"/OE")?;
            let ue = parse_dict_string_field(data, encrypt_dict, b"/UE")?;
            (oe, ue)
        } else {
            if o.len() != 32 || u.len() != 32 {
                return Err(CrackError::Malformed(format!(
                    "PDF R{revision} requires 32-byte /O and /U (got {} and {})",
                    o.len(),
                    u.len()
                )));
            }
            (None, None)
        };

        let id0 = parse_trailer_id0(data, trailer_dict)?;
        if revision <= 4 && id0.is_empty() {
            return Err(CrackError::Malformed(
                "missing /ID array in PDF trailer (required for R2-R4)".to_string(),
            ));
        }

        let cipher_label = match (revision, stream_cipher) {
            (2, _) => "PDF R2 RC4-40".to_string(),
            (3, _) => format!("PDF R3 RC4-{}", key_len * 8),
            (4, StreamCipher::Aes128) => "PDF R4 AES-128".to_string(),
            (4, _) => format!("PDF R4 RC4-{}", key_len * 8),
            (5, _) => "PDF R5 AES-256".to_string(),
            (6, _) => "PDF R6 AES-256".to_string(),
            _ => format!("PDF R{revision}"),
        };

        Ok(Self {
            info: CrackTargetInfo {
                format: CrackFormat::Pdf,
                cipher: cipher_label,
                supported: true,
                unsupported_reason: None,
            },
            revision,
            key_len,
            permissions,
            encrypt_metadata,
            id0,
            o,
            u,
            oe,
            ue,
            stream_cipher,
            encrypt_obj_num,
        })
    }

    /// Derive the file encryption key if `password` is valid (user or owner).
    fn derive_file_key(&self, password: &str) -> Option<[u8; 32]> {
        match self.revision {
            2 => self.derive_key_r2(password.as_bytes()),
            3 | 4 => self.derive_key_r3_r4(password.as_bytes()),
            5 => self.derive_key_r5(password.as_bytes()),
            6 => self.derive_key_r6(password.as_bytes()),
            _ => None,
        }
    }

    fn derive_key_r2(&self, pw: &[u8]) -> Option<[u8; 32]> {
        let mut out = [0u8; 32];
        let key = self.algorithm2_key(pw);
        if self.check_u_r2(&key) {
            out[..self.key_len].copy_from_slice(&key[..self.key_len]);
            return Some(out);
        }
        // Owner password fallback: Algorithm 3 decrypts /O to recover the padded user password.
        let recovered = self.recover_user_pw_from_owner(pw)?;
        let owner_key = self.algorithm2_key(&recovered);
        if self.check_u_r2(&owner_key) {
            out[..self.key_len].copy_from_slice(&owner_key[..self.key_len]);
            return Some(out);
        }
        None
    }

    fn derive_key_r3_r4(&self, pw: &[u8]) -> Option<[u8; 32]> {
        let mut out = [0u8; 32];
        let key = self.algorithm2_key(pw);
        if self.check_u_r3_r4(&key) {
            out[..self.key_len].copy_from_slice(&key[..self.key_len]);
            return Some(out);
        }
        let recovered = self.recover_user_pw_from_owner(pw)?;
        let owner_key = self.algorithm2_key(&recovered);
        if self.check_u_r3_r4(&owner_key) {
            out[..self.key_len].copy_from_slice(&owner_key[..self.key_len]);
            return Some(out);
        }
        None
    }

    fn derive_key_r5(&self, raw_pw: &[u8]) -> Option<[u8; 32]> {
        let pw = &raw_pw[..raw_pw.len().min(MAX_PDF_PW_BYTES_V5)];
        let u_hash = self.u.get(0..32)?;
        let u_val_salt = self.u.get(32..40)?;
        let u_key_salt = self.u.get(40..48)?;
        let u48 = self.u.get(0..48)?;

        let mut h = Sha256::new();
        h.update(pw);
        h.update(u_val_salt);
        let calc: [u8; 32] = h.finalize().into();
        if ct_eq(&calc, u_hash) {
            let ue = self.ue.as_deref().filter(|s| s.len() >= 32)?;
            let mut kh = Sha256::new();
            kh.update(pw);
            kh.update(u_key_salt);
            let kek: [u8; 32] = kh.finalize().into();
            return decrypt_v5_file_key(&kek, &ue[..32]);
        }

        let o_hash = self.o.get(0..32)?;
        let o_val_salt = self.o.get(32..40)?;
        let o_key_salt = self.o.get(40..48)?;
        let mut oh = Sha256::new();
        oh.update(pw);
        oh.update(o_val_salt);
        oh.update(u48);
        let o_calc: [u8; 32] = oh.finalize().into();
        if ct_eq(&o_calc, o_hash) {
            let oe = self.oe.as_deref().filter(|s| s.len() >= 32)?;
            let mut kh = Sha256::new();
            kh.update(pw);
            kh.update(o_key_salt);
            kh.update(u48);
            let kek: [u8; 32] = kh.finalize().into();
            return decrypt_v5_file_key(&kek, &oe[..32]);
        }
        None
    }

    fn derive_key_r6(&self, raw_pw: &[u8]) -> Option<[u8; 32]> {
        let pw = &raw_pw[..raw_pw.len().min(MAX_PDF_PW_BYTES_V5)];
        let u_hash = self.u.get(0..32)?;
        let u_val_salt = self.u.get(32..40)?;
        let u_key_salt = self.u.get(40..48)?;
        let u48 = self.u.get(0..48)?;
        let o_hash = self.o.get(0..32)?;
        let o_val_salt = self.o.get(32..40)?;
        let o_key_salt = self.o.get(40..48)?;

        let mut k1 = Vec::new();
        let mut e_buf = Vec::new();

        let calc = hash_r6(pw, u_val_salt, &[], &mut k1, &mut e_buf)?;
        if ct_eq(&calc, u_hash) {
            let ue = self.ue.as_deref().filter(|s| s.len() >= 32)?;
            let kek = hash_r6(pw, u_key_salt, &[], &mut k1, &mut e_buf)?;
            return decrypt_v5_file_key(&kek, &ue[..32]);
        }

        let o_calc = hash_r6(pw, o_val_salt, u48, &mut k1, &mut e_buf)?;
        if ct_eq(&o_calc, o_hash) {
            let oe = self.oe.as_deref().filter(|s| s.len() >= 32)?;
            let kek = hash_r6(pw, o_key_salt, u48, &mut k1, &mut e_buf)?;
            return decrypt_v5_file_key(&kek, &oe[..32]);
        }
        None
    }

    /// ISO 32000-1 Algorithm 2: derive encryption key for R2, R3, or R4.
    fn algorithm2_key(&self, pw: &[u8]) -> [u8; 16] {
        let padded = pad_password(pw);
        let mut h = Md5::new();
        h.update(padded);
        h.update(&self.o);
        h.update(self.permissions.to_le_bytes());
        h.update(&self.id0);
        if self.revision >= 4 && !self.encrypt_metadata {
            h.update([0xff, 0xff, 0xff, 0xff]);
        }
        let mut digest: [u8; 16] = h.finalize().into();
        if self.revision >= 3 {
            let len = self.key_len.min(16);
            for _ in 0..50 {
                digest = Md5::digest(&digest[..len]).into();
            }
        }
        digest
    }

    /// ISO 32000-1 Algorithm 4: verify computed `/U` against stored `/U` for R2.
    fn check_u_r2(&self, file_key: &[u8; 16]) -> bool {
        let Some(u32_bytes) = self.u.get(0..32) else {
            return false;
        };
        let mut buf = PDF_PADDING;
        Rc4::new(&file_key[..self.key_len.min(16)]).apply_keystream(&mut buf);
        ct_eq(&buf, u32_bytes)
    }

    /// ISO 32000-1 Algorithm 5: verify computed `/U[0..16]` for R3 and R4.
    fn check_u_r3_r4(&self, file_key: &[u8; 16]) -> bool {
        let Some(u16_bytes) = self.u.get(0..16) else {
            return false;
        };
        let len = self.key_len.min(16);
        let mut h = Md5::new();
        h.update(PDF_PADDING);
        h.update(&self.id0);
        let mut buf: [u8; 16] = h.finalize().into();

        Rc4::new(&file_key[..len]).apply_keystream(&mut buf);
        let mut temp_key = [0u8; 16];
        for i in 1u8..=19 {
            for j in 0..len {
                temp_key[j] = file_key[j] ^ i;
            }
            Rc4::new(&temp_key[..len]).apply_keystream(&mut buf);
        }
        ct_eq(&buf, u16_bytes)
    }

    /// ISO 32000-1 Algorithm 3 (reversed): decrypt `/O` with owner password to recover user password.
    fn recover_user_pw_from_owner(&self, owner_pw: &[u8]) -> Option<[u8; 32]> {
        let o32 = self.o.get(0..32)?;
        let padded = pad_password(owner_pw);
        let mut digest: [u8; 16] = Md5::digest(padded).into();
        if self.revision >= 3 {
            for _ in 0..50 {
                digest = Md5::digest(digest).into();
            }
        }
        let len = self.key_len.min(16);
        let mut buf = [0u8; 32];
        buf.copy_from_slice(o32);
        if self.revision == 2 {
            Rc4::new(&digest[..len]).apply_keystream(&mut buf);
        } else {
            let mut temp_key = [0u8; 16];
            for i in (0u8..=19).rev() {
                for j in 0..len {
                    temp_key[j] = digest[j] ^ i;
                }
                Rc4::new(&temp_key[..len]).apply_keystream(&mut buf);
            }
        }
        Some(buf)
    }

    fn verify_r5(&self, raw_pw: &[u8]) -> bool {
        let pw = &raw_pw[..raw_pw.len().min(MAX_PDF_PW_BYTES_V5)];
        let (Some(u_hash), Some(u_salt), Some(u48)) =
            (self.u.get(0..32), self.u.get(32..40), self.u.get(0..48))
        else {
            return false;
        };
        let mut h = Sha256::new();
        h.update(pw);
        h.update(u_salt);
        let calc: [u8; 32] = h.finalize().into();
        if ct_eq(&calc, u_hash) {
            return true;
        }
        let (Some(o_hash), Some(o_salt)) = (self.o.get(0..32), self.o.get(32..40)) else {
            return false;
        };
        let mut oh = Sha256::new();
        oh.update(pw);
        oh.update(o_salt);
        oh.update(u48);
        let o_calc: [u8; 32] = oh.finalize().into();
        ct_eq(&o_calc, o_hash)
    }

    fn verify_r6(&self, raw_pw: &[u8]) -> bool {
        let pw = &raw_pw[..raw_pw.len().min(MAX_PDF_PW_BYTES_V5)];
        let (Some(u_hash), Some(u_salt), Some(u48)) =
            (self.u.get(0..32), self.u.get(32..40), self.u.get(0..48))
        else {
            return false;
        };
        let (Some(o_hash), Some(o_salt)) = (self.o.get(0..32), self.o.get(32..40)) else {
            return false;
        };
        let mut k1 = Vec::new();
        let mut e_buf = Vec::new();
        if let Some(calc) = hash_r6(pw, u_salt, &[], &mut k1, &mut e_buf)
            && ct_eq(&calc, u_hash)
        {
            return true;
        }
        if let Some(o_calc) = hash_r6(pw, o_salt, u48, &mut k1, &mut e_buf)
            && ct_eq(&o_calc, o_hash)
        {
            return true;
        }
        false
    }
}

impl PasswordVerifier for PdfCrackTarget {
    fn info(&self) -> &CrackTargetInfo {
        &self.info
    }

    fn verify(&self, password: &str) -> bool {
        let pw = password.as_bytes();
        match self.revision {
            2 => {
                let key = self.algorithm2_key(pw);
                if self.check_u_r2(&key) {
                    return true;
                }
                if let Some(recovered) = self.recover_user_pw_from_owner(pw) {
                    let owner_key = self.algorithm2_key(&recovered);
                    return self.check_u_r2(&owner_key);
                }
                false
            }
            3 | 4 => {
                let key = self.algorithm2_key(pw);
                if self.check_u_r3_r4(&key) {
                    return true;
                }
                if let Some(recovered) = self.recover_user_pw_from_owner(pw) {
                    let owner_key = self.algorithm2_key(&recovered);
                    return self.check_u_r3_r4(&owner_key);
                }
                false
            }
            5 => self.verify_r5(pw),
            6 => self.verify_r6(pw),
            _ => false,
        }
    }
}

/// Decrypt (and inflate if `/FlateDecode`) indirect PDF streams using a recovered password.
///
/// Returns `(format!("decrypted_obj_{obj_num}.bin"), bytes)` entries suitable for
/// continued recursive investigation.
pub fn decrypt_pdf_streams(data: &[u8], password: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
    let target = PdfCrackTarget::from_bytes(data).map_err(|e| e.to_string())?;
    let file_key = target
        .derive_file_key(password)
        .ok_or_else(|| "incorrect PDF password or missing /UE//OE encryption key".to_string())?;

    if target.stream_cipher == StreamCipher::Identity {
        return Ok(Vec::new());
    }

    let mut results = Vec::new();
    let mut total_bytes = 0usize;
    let mut pos = 0usize;

    while pos < data.len() && results.len() < MAX_DECRYPTED_STREAMS {
        let Some((obj_num, gen_num, header_end)) = find_next_obj_header(data, pos) else {
            break;
        };
        pos = header_end;

        // Bound scan for endobj / dict / stream.
        let body_start = skip_ws_and_comments(data, header_end);
        let Some(dict_rel) = data.get(body_start..).and_then(|s| {
            if s.starts_with(b"<<") {
                Some(0usize)
            } else {
                None
            }
        }) else {
            continue;
        };
        let dict_slice = &data[body_start + dict_rel..];
        let Some(dict_bytes) = extract_dict_bytes(dict_slice) else {
            continue;
        };
        let after_dict = skip_ws_and_comments(data, body_start + dict_rel + dict_bytes.len());
        let Some(after_stream_kw) = data
            .get(after_dict..)
            .and_then(|s| s.strip_prefix(b"stream"))
        else {
            continue;
        };
        // Skip single EOL marker after `stream` keyword (ISO 32000-1 §7.3.8.1).
        let stream_start = if after_stream_kw.starts_with(b"\r\n") {
            after_dict + 8
        } else if after_stream_kw.starts_with(b"\n") {
            after_dict + 7
        } else {
            continue;
        };

        // Never decrypt the /Encrypt dictionary object itself or /Type /XRef streams.
        if target.encrypt_obj_num == Some(obj_num) {
            pos = stream_start;
            continue;
        }
        let obj_type = find_dict_value(dict_bytes, b"/Type").and_then(parse_pdf_name);
        if obj_type.as_deref() == Some("/XRef") {
            pos = stream_start;
            continue;
        }
        if !target.encrypt_metadata && obj_type.as_deref() == Some("/Metadata") {
            pos = stream_start;
            continue;
        }
        if is_crypt_identity_stream(dict_bytes) {
            pos = stream_start;
            continue;
        }

        let Some((raw_stream, next_pos)) = locate_stream_data(data, dict_bytes, stream_start)
        else {
            pos = stream_start;
            continue;
        };
        pos = next_pos;

        if raw_stream.len() > MAX_STREAM_BYTES {
            continue;
        }

        let Some(decrypted) =
            decrypt_single_stream(&target, &file_key, obj_num, gen_num, raw_stream)
        else {
            continue;
        };

        let payload = if has_flate_filter(dict_bytes) {
            inflate_bounded(&decrypted).unwrap_or(decrypted)
        } else {
            decrypted
        };

        if total_bytes.saturating_add(payload.len()) > MAX_TOTAL_DECRYPTED_BYTES {
            break;
        }
        total_bytes = total_bytes.saturating_add(payload.len());
        results.push((format!("decrypted_obj_{obj_num}.bin"), payload));
    }

    Ok(results)
}

fn decrypt_single_stream(
    target: &PdfCrackTarget,
    file_key: &[u8; 32],
    obj_num: u32,
    gen_num: u16,
    raw: &[u8],
) -> Option<Vec<u8>> {
    match target.stream_cipher {
        StreamCipher::Rc4 => {
            let mut h = Md5::new();
            h.update(&file_key[..target.key_len.min(16)]);
            h.update(&obj_num.to_le_bytes()[..3]);
            h.update(gen_num.to_le_bytes());
            let digest: [u8; 16] = h.finalize().into();
            let obj_key_len = (target.key_len + 5).min(16);
            let mut out = raw.to_vec();
            Rc4::new(&digest[..obj_key_len]).apply_keystream(&mut out);
            Some(out)
        }
        StreamCipher::Aes128 => {
            if raw.len() < 32 || (raw.len() - 16) % 16 != 0 {
                return None;
            }
            let iv: [u8; 16] = raw.get(0..16)?.try_into().ok()?;
            let mut h = Md5::new();
            h.update(&file_key[..target.key_len.min(16)]);
            h.update(&obj_num.to_le_bytes()[..3]);
            h.update(gen_num.to_le_bytes());
            h.update(b"sAlT");
            let digest: [u8; 16] = h.finalize().into();
            let cipher = AesCipher::new(&digest)?;
            let pt = cipher.decrypt_cbc_no_pad(iv, raw.get(16..)?);
            let unpadded = strip_pkcs7_padding(&pt)?;
            Some(unpadded.to_vec())
        }
        StreamCipher::Aes256 => {
            if raw.len() < 32 || (raw.len() - 16) % 16 != 0 {
                return None;
            }
            let iv: [u8; 16] = raw.get(0..16)?.try_into().ok()?;
            let cipher = AesCipher::new(file_key)?;
            let pt = cipher.decrypt_cbc_no_pad(iv, raw.get(16..)?);
            let unpadded = strip_pkcs7_padding(&pt)?;
            Some(unpadded.to_vec())
        }
        StreamCipher::Identity => None,
    }
}

fn decrypt_v5_file_key(kek: &[u8; 32], wrapped_key: &[u8]) -> Option<[u8; 32]> {
    if wrapped_key.len() < 32 {
        return None;
    }
    let cipher = AesCipher::new(kek)?;
    let pt = cipher.decrypt_cbc_no_pad([0u8; 16], &wrapped_key[..32]);
    pt.try_into().ok()
}

fn pad_password(pw: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let n = pw.len().min(32);
    out[..n].copy_from_slice(&pw[..n]);
    if n < 32 {
        out[n..].copy_from_slice(&PDF_PADDING[..32 - n]);
    }
    out
}

/// ISO 32000-2 §7.6.4.3.4 Algorithm 2.B hardened hash for PDF R=6.
///
/// Reuses `k1` and `e_buf` across calls to minimize allocations in the hot loop.
fn hash_r6(
    pw: &[u8],
    salt: &[u8],
    u_bytes: &[u8],
    k1: &mut Vec<u8>,
    e_buf: &mut Vec<u8>,
) -> Option<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(pw);
    h.update(salt);
    h.update(u_bytes);
    let mut k_buf = [0u8; 64];
    let init: [u8; 32] = h.finalize().into();
    k_buf[..32].copy_from_slice(&init);
    let mut k_len = 32usize;

    let max_unit = pw.len().saturating_add(64).saturating_add(u_bytes.len());
    let max_k1 = max_unit.saturating_mul(64);
    if k1.capacity() < max_k1 {
        k1.reserve(max_k1 - k1.capacity());
    }
    if e_buf.capacity() < max_k1 {
        e_buf.reserve(max_k1 - e_buf.capacity());
    }

    for round in 0usize..MAX_R6_ROUNDS {
        let k = &k_buf[..k_len];
        k1.clear();
        for _ in 0..64 {
            k1.extend_from_slice(pw);
            k1.extend_from_slice(k);
            k1.extend_from_slice(u_bytes);
        }

        let aes_key = k.get(0..16)?;
        let iv: [u8; 16] = k.get(16..32)?.try_into().ok()?;
        let cipher = AesCipher::new(aes_key)?;
        encrypt_cbc_into(&cipher, iv, k1, e_buf);

        let first16: [u8; 16] = e_buf.get(0..16)?.try_into().ok()?;
        let selector = u128::from_be_bytes(first16) % 3;
        match selector {
            0 => {
                let d: [u8; 32] = Sha256::digest(e_buf.as_slice()).into();
                k_buf[..32].copy_from_slice(&d);
                k_len = 32;
            }
            1 => {
                let d: [u8; 48] = Sha384::digest(e_buf.as_slice()).into();
                k_buf[..48].copy_from_slice(&d);
                k_len = 48;
            }
            _ => {
                let d: [u8; 64] = Sha512::digest(e_buf.as_slice()).into();
                k_buf[..64].copy_from_slice(&d);
                k_len = 64;
            }
        }

        // ISO 32000-2: 1-indexed round >= 64 && E.last() <= round - 32.
        // With 0-indexed `round`: round >= 63 && usize::from(last) <= round - 31.
        if round >= 63
            && let Some(&last) = e_buf.last()
            && usize::from(last) <= round - 31
        {
            break;
        }
    }

    let mut out = [0u8; 32];
    out.copy_from_slice(&k_buf[..32]);
    Some(out)
}

fn encrypt_cbc_into(cipher: &AesCipher, iv: [u8; 16], data: &[u8], out: &mut Vec<u8>) {
    out.clear();
    let mut prev = iv;
    for chunk in data.chunks_exact(16) {
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = chunk[i] ^ prev[i];
        }
        let enc = cipher.encrypt_block(block);
        out.extend_from_slice(&enc);
        prev = enc;
    }
}

fn inflate_bounded(data: &[u8]) -> Option<Vec<u8>> {
    let mut decoder = ZlibDecoder::new(data).take((MAX_STREAM_BYTES + 1) as u64);
    let mut out = Vec::new();
    decoder.read_to_end(&mut out).ok()?;
    if out.len() > MAX_STREAM_BYTES {
        return None;
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Bounded PDF dictionary & object parser helpers
// ---------------------------------------------------------------------------

#[inline]
fn is_pdf_ws(b: u8) -> bool {
    matches!(b, b'\x00' | b'\t' | b'\n' | b'\x0c' | b'\r' | b' ')
}

#[inline]
fn is_pdf_delim(b: u8) -> bool {
    matches!(
        b,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

#[inline]
fn is_pdf_boundary(b: u8) -> bool {
    is_pdf_ws(b) || is_pdf_delim(b)
}

fn skip_ws_and_comments(data: &[u8], mut pos: usize) -> usize {
    while let Some(&b) = data.get(pos) {
        if is_pdf_ws(b) {
            pos += 1;
        } else if b == b'%' {
            while let Some(&c) = data.get(pos) {
                pos += 1;
                if c == b'\n' || c == b'\r' {
                    break;
                }
            }
        } else {
            break;
        }
    }
    pos
}

type EncryptEntry<'a> = (&'a [u8], &'a [u8], Option<u32>);

/// Locate the active trailer dictionary (classic `trailer << ... >>` or PDF 1.5+ XRef stream)
/// containing `/Encrypt`. Returns `(trailer_dict, encrypt_value_slice, optional_encrypt_obj_num)`.
fn find_encrypt_entry(data: &[u8]) -> Result<EncryptEntry<'_>, CrackError> {
    // 1. Scan classic `trailer` keywords from end of file (handles incremental updates).
    let mut search_end = data.len();
    let mut scans = 0usize;
    while scans < MAX_TRAILER_SCANS {
        let Some(pos) = memmem::rfind(&data[..search_end], b"trailer") else {
            break;
        };
        scans += 1;
        search_end = pos;

        let prev_ok = pos == 0 || is_pdf_boundary(data[pos - 1]);
        let next_pos = pos + 7;
        let next_ok = data.get(next_pos).is_none_or(|&b| is_pdf_boundary(b));
        if !prev_ok || !next_ok {
            continue;
        }
        let dict_start = skip_ws_and_comments(data, next_pos);
        if let Some(dict_slice) = data.get(dict_start..)
            && dict_slice.starts_with(b"<<")
            && let Some(dict) = extract_dict_bytes(dict_slice)
            && let Some(enc_val) = find_dict_value(dict, b"/Encrypt")
        {
            return Ok((dict, enc_val, None));
        }
    }

    // 2. PDF 1.5+ cross-reference stream trailer (`N G obj << /Type /XRef /Encrypt ... >> stream`).
    let mut enc_search_end = data.len();
    scans = 0;
    while scans < MAX_TRAILER_SCANS {
        let Some(pos) = memmem::rfind(&data[..enc_search_end], b"/Encrypt") else {
            break;
        };
        scans += 1;
        enc_search_end = pos;

        // Enforce exact name token boundary so `/EncryptMetadata` is never mistaken for `/Encrypt`.
        let next_ok = data.get(pos + 8).is_none_or(|&b| is_pdf_boundary(b));
        if !next_ok {
            continue;
        }
        // Scan backward to find an enclosing `<< ... >>` dict containing `/Encrypt` at top level.
        let win_start = pos.saturating_sub(MAX_DICT_BYTES);
        let mut dict_search_end = pos;
        let mut dict_tries = 0usize;
        while dict_tries < 64
            && let Some(rel) = memmem::rfind(&data[win_start..dict_search_end], b"<<")
        {
            dict_tries += 1;
            let abs = win_start + rel;
            if let Some(dict) = extract_dict_bytes(&data[abs..])
                && abs + dict.len() > pos
                && let Some(enc_val) = find_dict_value(dict, b"/Encrypt")
            {
                let obj_num = find_enclosing_obj_num(data, abs);
                return Ok((dict, enc_val, obj_num));
            }
            dict_search_end = abs;
        }
    }

    Err(CrackError::NotEncrypted)
}

/// Extract a balanced PDF dictionary starting at `<<`, respecting nested dicts, strings, and comments.
fn extract_dict_bytes(data: &[u8]) -> Option<&[u8]> {
    if !data.starts_with(b"<<") {
        return None;
    }
    let limit = data.len().min(MAX_DICT_BYTES);
    let mut pos = 0usize;
    let mut depth = 0usize;

    while pos < limit {
        let b = data[pos];
        if b == b'%' {
            while pos < limit && data[pos] != b'\n' && data[pos] != b'\r' {
                pos += 1;
            }
            continue;
        }
        if b == b'(' {
            pos = skip_literal_string(data, pos, limit)?;
            continue;
        }
        if b == b'<' {
            if data.get(pos + 1) == Some(&b'<') {
                depth += 1;
                if depth > MAX_DICT_DEPTH {
                    return None;
                }
                pos += 2;
                continue;
            }
            // Hex string `<...>`
            pos = skip_hex_string(data, pos, limit)?;
            continue;
        }
        if b == b'>' && data.get(pos + 1) == Some(&b'>') {
            depth = depth.checked_sub(1)?;
            pos += 2;
            if depth == 0 {
                return Some(&data[..pos]);
            }
            continue;
        }
        pos += 1;
    }
    None
}

fn skip_literal_string(data: &[u8], start: usize, limit: usize) -> Option<usize> {
    let mut pos = start + 1;
    let mut paren_depth = 1usize;
    while pos < limit {
        match data[pos] {
            b'\\' => {
                pos += 2;
            }
            b'(' => {
                paren_depth += 1;
                if paren_depth > MAX_DICT_DEPTH * 4 {
                    return None;
                }
                pos += 1;
            }
            b')' => {
                paren_depth -= 1;
                pos += 1;
                if paren_depth == 0 {
                    return Some(pos);
                }
            }
            _ => pos += 1,
        }
    }
    None
}

fn skip_hex_string(data: &[u8], start: usize, limit: usize) -> Option<usize> {
    let mut pos = start + 1;
    while pos < limit {
        if data[pos] == b'>' {
            return Some(pos + 1);
        }
        pos += 1;
    }
    None
}

/// Find the value slice for a top-level dictionary key (ignores keys inside nested dicts/arrays).
fn find_dict_value<'a>(dict: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    if !dict.starts_with(b"<<") || !dict.ends_with(b">>") || dict.len() < 4 {
        return None;
    }
    let mut pos = 2usize;
    let end = dict.len() - 2;
    let mut dict_depth = 0usize;
    let mut array_depth = 0usize;

    while pos < end {
        pos = skip_ws_and_comments(&dict[..end], pos);
        if pos >= end {
            break;
        }
        let b = dict[pos];
        if b == b'(' {
            pos = skip_literal_string(dict, pos, end)?;
            continue;
        }
        if b == b'<' {
            if dict.get(pos + 1) == Some(&b'<') {
                dict_depth += 1;
                if dict_depth > MAX_DICT_DEPTH {
                    return None;
                }
                pos += 2;
            } else {
                pos = skip_hex_string(dict, pos, end)?;
            }
            continue;
        }
        if b == b'>' && dict.get(pos + 1) == Some(&b'>') {
            dict_depth = dict_depth.saturating_sub(1);
            pos += 2;
            continue;
        }
        if b == b'[' {
            array_depth += 1;
            pos += 1;
            continue;
        }
        if b == b']' {
            array_depth = array_depth.saturating_sub(1);
            pos += 1;
            continue;
        }
        if b == b'/' {
            let name_start = pos;
            pos += 1;
            while pos < end && !is_pdf_boundary(dict[pos]) {
                pos += 1;
            }
            if dict_depth == 0 && array_depth == 0 && &dict[name_start..pos] == key {
                let val_start = skip_ws_and_comments(&dict[..end], pos);
                return Some(&dict[val_start..end]);
            }
            continue;
        }
        pos += 1;
    }
    None
}

fn find_top_dict_start(obj_body: &[u8]) -> Option<usize> {
    let mut pos = skip_ws_and_comments(obj_body, 0);
    while let Some(&b) = obj_body.get(pos) {
        if b == b'<' && obj_body.get(pos + 1) == Some(&b'<') {
            return Some(pos);
        }
        if b == b'%' {
            pos = skip_ws_and_comments(obj_body, pos);
        } else {
            return None;
        }
    }
    None
}

fn parse_indirect_ref(input: &[u8]) -> Option<(u32, u16)> {
    let mut pos = skip_ws_and_comments(input, 0);
    let (obj_num, next) = parse_u32_digits(input, pos)?;
    pos = skip_ws_and_comments(input, next);
    if pos == next {
        return None;
    }
    let (gen_num, next2) = parse_u32_digits(input, pos)?;
    let gen_u16 = u16::try_from(gen_num).ok()?;
    pos = skip_ws_and_comments(input, next2);
    if pos == next2 {
        return None;
    }
    if input.get(pos) == Some(&b'R') && input.get(pos + 1).is_none_or(|&b| is_pdf_boundary(b)) {
        Some((obj_num, gen_u16))
    } else {
        None
    }
}

fn parse_u32_digits(data: &[u8], start: usize) -> Option<(u32, usize)> {
    let mut pos = start;
    let mut val = 0u32;
    while let Some(&b) = data.get(pos) {
        if !b.is_ascii_digit() {
            break;
        }
        val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
        pos += 1;
    }
    if pos == start { None } else { Some((val, pos)) }
}

fn find_indirect_object(data: &[u8], obj_num: u32, gen_num: u16) -> Option<&[u8]> {
    let needle = format!("{obj_num} {gen_num} obj");
    let needle_bytes = needle.as_bytes();
    let mut search_end = data.len();
    let mut matches = 0usize;

    while matches < MAX_OBJ_MATCHES {
        let pos = memmem::rfind(&data[..search_end], needle_bytes)?;
        matches += 1;
        search_end = pos;

        let prev_ok = pos == 0 || is_pdf_boundary(data[pos - 1]);
        let after = pos + needle_bytes.len();
        let next_ok = data.get(after).is_none_or(|&b| is_pdf_boundary(b));
        if !prev_ok || !next_ok {
            continue;
        }
        let scan_end = after.saturating_add(MAX_OBJ_SCAN_BYTES).min(data.len());
        let tail = &data[after..scan_end];
        if let Some(end_rel) = memmem::find(tail, b"endobj") {
            return Some(&tail[..end_rel]);
        }
        return Some(tail);
    }
    None
}

fn find_enclosing_obj_num(data: &[u8], dict_pos: usize) -> Option<u32> {
    let win_start = dict_pos.saturating_sub(128);
    let prefix = &data[win_start..dict_pos];
    let obj_rel = memmem::rfind(prefix, b"obj")?;
    let obj_abs = win_start + obj_rel;
    let after = obj_abs + 3;
    if !data.get(after).is_none_or(|&b| is_pdf_boundary(b)) {
        return None;
    }
    let header_slice = data[win_start..obj_abs].trim_ascii_end();
    let mut parts = header_slice
        .split(|&b| is_pdf_ws(b))
        .filter(|s| !s.is_empty())
        .rev();
    let _gen = parts.next()?;
    let num_bytes = parts.next()?;
    let s = std::str::from_utf8(num_bytes).ok()?;
    s.parse::<u32>().ok()
}

fn find_next_obj_header(data: &[u8], from: usize) -> Option<(u32, u16, usize)> {
    let mut pos = from;
    while pos < data.len() {
        let rel = memmem::find(&data[pos..], b"obj")?;
        let obj_pos = pos + rel;
        pos = obj_pos + 3;

        let prev_ws = obj_pos > 0 && is_pdf_ws(data[obj_pos - 1]);
        let next_ok = data.get(pos).is_none_or(|&b| is_pdf_boundary(b));
        if !prev_ws || !next_ok {
            continue;
        }
        let win_start = obj_pos.saturating_sub(32);
        let prefix = &data[win_start..obj_pos];
        let trimmed = prefix.trim_ascii_end();
        let mut iter = trimmed
            .split(|&b| is_pdf_ws(b))
            .filter(|s| !s.is_empty())
            .rev();
        let (Some(gen_bytes), Some(num_bytes)) = (iter.next(), iter.next()) else {
            continue;
        };
        if !gen_bytes.iter().all(u8::is_ascii_digit) || !num_bytes.iter().all(u8::is_ascii_digit) {
            continue;
        }
        let Some(gen_num) = std::str::from_utf8(gen_bytes)
            .ok()
            .and_then(|s| s.parse::<u16>().ok())
        else {
            continue;
        };
        let Some(obj_num) = std::str::from_utf8(num_bytes)
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        return Some((obj_num, gen_num, pos));
    }
    None
}

fn locate_stream_data<'a>(
    data: &'a [u8],
    dict_bytes: &[u8],
    stream_start: usize,
) -> Option<(&'a [u8], usize)> {
    // Prefer exact direct /Length when it agrees with `endstream`.
    if let Some(len_val) = find_dict_value(dict_bytes, b"/Length")
        && parse_indirect_ref(len_val).is_none()
        && let Some(declared_len) = parse_pdf_int(len_val).and_then(|v| usize::try_from(v).ok())
        && declared_len <= MAX_STREAM_BYTES
        && let Some(end_pos) = stream_start.checked_add(declared_len)
        && end_pos <= data.len()
    {
        let after = skip_ws_and_comments(data, end_pos);
        if data
            .get(after..)
            .is_some_and(|s| s.starts_with(b"endstream"))
        {
            return Some((&data[stream_start..end_pos], after + 9));
        }
    }

    let search_slice = data.get(stream_start..)?;
    let end_rel = memmem::find(search_slice, b"endstream")?;
    let raw = &search_slice[..end_rel];
    let stripped = raw
        .strip_suffix(b"\r\n")
        .or_else(|| raw.strip_suffix(b"\n"))
        .unwrap_or(raw);
    Some((stripped, stream_start + end_rel + 9))
}

fn parse_pdf_int(input: &[u8]) -> Option<i64> {
    let start = skip_ws_and_comments(input, 0);
    let bytes = input.get(start..)?;
    let mut pos = 0usize;
    let negative = match bytes.first()? {
        b'-' => {
            pos = 1;
            true
        }
        b'+' => {
            pos = 1;
            false
        }
        _ => false,
    };
    let digits_start = pos;
    let mut val = 0i64;
    while let Some(&b) = bytes.get(pos) {
        if !b.is_ascii_digit() {
            break;
        }
        let d = i64::from(b - b'0');
        val = val.checked_mul(10)?.checked_add(d)?;
        pos += 1;
    }
    if pos == digits_start {
        return None;
    }
    if bytes.get(pos).is_some_and(|&b| !is_pdf_boundary(b)) {
        return None;
    }
    Some(if negative { -val } else { val })
}

fn parse_pdf_i32(input: &[u8]) -> Option<i32> {
    let v = parse_pdf_int(input)?;
    i32::try_from(v)
        .ok()
        .or_else(|| u32::try_from(v).ok().map(|u| u as i32))
}

fn parse_pdf_bool(input: &[u8]) -> Option<bool> {
    let start = skip_ws_and_comments(input, 0);
    let bytes = input.get(start..)?;
    if let Some(rest) = bytes.strip_prefix(b"true")
        && rest.first().is_none_or(|&b| is_pdf_boundary(b))
    {
        return Some(true);
    }
    if let Some(rest) = bytes.strip_prefix(b"false")
        && rest.first().is_none_or(|&b| is_pdf_boundary(b))
    {
        return Some(false);
    }
    None
}

fn parse_pdf_name(input: &[u8]) -> Option<String> {
    let start = skip_ws_and_comments(input, 0);
    let bytes = input.get(start..)?;
    if bytes.first() != Some(&b'/') {
        return None;
    }
    let mut out = Vec::with_capacity(16);
    out.push(b'/');
    let mut pos = 1usize;
    while let Some(&b) = bytes.get(pos) {
        if is_pdf_boundary(b) {
            break;
        }
        if b == b'#'
            && let (Some(&h1), Some(&h2)) = (bytes.get(pos + 1), bytes.get(pos + 2))
            && let (Some(n1), Some(n2)) = (hex_nibble(h1), hex_nibble(h2))
        {
            out.push((n1 << 4) | n2);
            pos += 3;
            continue;
        }
        out.push(b);
        pos += 1;
        if out.len() > 128 {
            return None;
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parse a PDF literal string `(...)` or hex string `<...>`.
fn parse_pdf_string(input: &[u8]) -> Result<Vec<u8>, CrackError> {
    let start = skip_ws_and_comments(input, 0);
    let bytes = input
        .get(start..)
        .ok_or_else(|| CrackError::Malformed("unexpected EOF reading PDF string".to_string()))?;
    match bytes.first() {
        Some(b'<') if bytes.get(1) != Some(&b'<') => parse_pdf_hex_string(&bytes[1..]),
        Some(b'(') => parse_pdf_literal_string(&bytes[1..]),
        _ => Err(CrackError::Malformed(
            "expected PDF string (<...> or (...))".to_string(),
        )),
    }
}

fn parse_pdf_hex_string(bytes: &[u8]) -> Result<Vec<u8>, CrackError> {
    let mut out = Vec::new();
    let mut pending: Option<u8> = None;

    for &b in bytes {
        if b == b'>' {
            if let Some(hi) = pending {
                if out.len() >= MAX_STRING_BYTES {
                    return Err(CrackError::Malformed(
                        "PDF hex string exceeds limit".to_string(),
                    ));
                }
                out.push(hi << 4);
            }
            return Ok(out);
        }
        if is_pdf_ws(b) {
            continue;
        }
        let nibble = hex_nibble(b).ok_or_else(|| {
            CrackError::Malformed(format!("invalid hex digit 0x{b:02x} in PDF string"))
        })?;
        if let Some(hi) = pending.take() {
            if out.len() >= MAX_STRING_BYTES {
                return Err(CrackError::Malformed(
                    "PDF hex string exceeds limit".to_string(),
                ));
            }
            out.push((hi << 4) | nibble);
        } else {
            pending = Some(nibble);
        }
    }
    Err(CrackError::Malformed(
        "unterminated PDF hex string".to_string(),
    ))
}

fn parse_pdf_literal_string(bytes: &[u8]) -> Result<Vec<u8>, CrackError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut depth = 1usize;

    while let Some(&b) = bytes.get(pos) {
        if out.len() >= MAX_STRING_BYTES {
            return Err(CrackError::Malformed(
                "PDF literal string exceeds limit".to_string(),
            ));
        }
        match b {
            b'\\' => {
                pos += 1;
                let &esc = bytes.get(pos).ok_or_else(|| {
                    CrackError::Malformed("trailing backslash in PDF literal string".to_string())
                })?;
                match esc {
                    b'n' => {
                        out.push(b'\n');
                        pos += 1;
                    }
                    b'r' => {
                        out.push(b'\r');
                        pos += 1;
                    }
                    b't' => {
                        out.push(b'\t');
                        pos += 1;
                    }
                    b'b' => {
                        out.push(0x08);
                        pos += 1;
                    }
                    b'f' => {
                        out.push(0x0c);
                        pos += 1;
                    }
                    b'(' => {
                        out.push(b'(');
                        pos += 1;
                    }
                    b')' => {
                        out.push(b')');
                        pos += 1;
                    }
                    b'\\' => {
                        out.push(b'\\');
                        pos += 1;
                    }
                    b'\r' => {
                        pos += 1;
                        if bytes.get(pos) == Some(&b'\n') {
                            pos += 1;
                        }
                    }
                    b'\n' => {
                        pos += 1;
                    }
                    b'0'..=b'7' => {
                        let mut val = u16::from(esc - b'0');
                        pos += 1;
                        for _ in 0..2 {
                            if let Some(&d @ b'0'..=b'7') = bytes.get(pos) {
                                val = val * 8 + u16::from(d - b'0');
                                pos += 1;
                            } else {
                                break;
                            }
                        }
                        out.push((val & 0xff) as u8);
                    }
                    other => {
                        out.push(other);
                        pos += 1;
                    }
                }
            }
            b'(' => {
                depth += 1;
                if depth > MAX_DICT_DEPTH * 4 {
                    return Err(CrackError::Malformed(
                        "PDF literal string paren nesting too deep".to_string(),
                    ));
                }
                out.push(b'(');
                pos += 1;
            }
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Ok(out);
                }
                out.push(b')');
                pos += 1;
            }
            b'\r' => {
                // ISO 32000-1 §7.3.4.2: unescaped CR or CRLF normalizes to LF.
                out.push(b'\n');
                pos += 1;
                if bytes.get(pos) == Some(&b'\n') {
                    pos += 1;
                }
            }
            other => {
                out.push(other);
                pos += 1;
            }
        }
    }
    Err(CrackError::Malformed(
        "unterminated PDF literal string".to_string(),
    ))
}

fn parse_dict_string_field(
    data: &[u8],
    dict: &[u8],
    key: &[u8],
) -> Result<Option<Vec<u8>>, CrackError> {
    let Some(val) = find_dict_value(dict, key) else {
        return Ok(None);
    };
    if let Some((obj_num, gen_num)) = parse_indirect_ref(val) {
        let obj_body = find_indirect_object(data, obj_num, gen_num).ok_or_else(|| {
            CrackError::Malformed(format!("cannot locate indirect string object {obj_num}"))
        })?;
        return Ok(Some(parse_pdf_string(obj_body)?));
    }
    Ok(Some(parse_pdf_string(val)?))
}

fn parse_trailer_id0(data: &[u8], trailer_dict: &[u8]) -> Result<Vec<u8>, CrackError> {
    let Some(id_val) = find_dict_value(trailer_dict, b"/ID") else {
        return Ok(Vec::new());
    };
    let array_slice = if let Some((obj_num, gen_num)) = parse_indirect_ref(id_val) {
        let body = find_indirect_object(data, obj_num, gen_num).ok_or_else(|| {
            CrackError::Malformed(format!("cannot locate /ID object {obj_num} {gen_num} R"))
        })?;
        let s = skip_ws_and_comments(body, 0);
        body.get(s..).unwrap_or(&[])
    } else {
        id_val
    };
    let Some(inner) = array_slice.strip_prefix(b"[") else {
        return Err(CrackError::Malformed(
            "invalid /ID entry (expected array)".to_string(),
        ));
    };
    parse_pdf_string(inner)
}

fn resolve_cf_length_bits(data: &[u8], encrypt_dict: &[u8]) -> Option<u32> {
    let stmf = find_dict_value(encrypt_dict, b"/StmF").and_then(parse_pdf_name)?;
    if stmf == "/Identity" {
        return None;
    }
    let cf_val = find_dict_value(encrypt_dict, b"/CF")?;
    let cf_dict = if cf_val.starts_with(b"<<") {
        extract_dict_bytes(cf_val)
    } else if let Some((obj_num, gen_num)) = parse_indirect_ref(cf_val) {
        find_indirect_object(data, obj_num, gen_num)
            .and_then(|body| find_top_dict_start(body).and_then(|s| extract_dict_bytes(&body[s..])))
    } else {
        None
    }?;
    let filter_val = find_dict_value(cf_dict, stmf.as_bytes())?;
    let filter_dict = if filter_val.starts_with(b"<<") {
        extract_dict_bytes(filter_val)
    } else if let Some((obj_num, gen_num)) = parse_indirect_ref(filter_val) {
        find_indirect_object(data, obj_num, gen_num)
            .and_then(|body| find_top_dict_start(body).and_then(|s| extract_dict_bytes(&body[s..])))
    } else {
        None
    }?;
    let raw_len = find_dict_value(filter_dict, b"/Length")
        .and_then(parse_pdf_int)
        .and_then(|v| u32::try_from(v).ok())?;
    // Per ISO 32000-1 §7.6.5 Table 25, crypt filter `/Length` is in bytes (e.g. 16),
    // though some writers emit bits (e.g. 128). Normalize cleanly.
    if (5..=32).contains(&raw_len) {
        Some(raw_len * 8)
    } else if (40..=256).contains(&raw_len) {
        Some(raw_len)
    } else {
        None
    }
}

fn resolve_stream_cipher(
    data: &[u8],
    encrypt_dict: &[u8],
    version: u32,
    revision: u32,
) -> StreamCipher {
    if revision >= 5 || version == 5 {
        return StreamCipher::Aes256;
    }
    if version < 4 {
        return StreamCipher::Rc4;
    }
    let stmf = find_dict_value(encrypt_dict, b"/StmF")
        .and_then(parse_pdf_name)
        .unwrap_or_else(|| "/Identity".to_string());
    if stmf == "/Identity" {
        return StreamCipher::Identity;
    }
    let Some(cf_val) = find_dict_value(encrypt_dict, b"/CF") else {
        return StreamCipher::Rc4;
    };
    let cf_dict = if cf_val.starts_with(b"<<") {
        extract_dict_bytes(cf_val)
    } else if let Some((obj_num, gen_num)) = parse_indirect_ref(cf_val) {
        find_indirect_object(data, obj_num, gen_num)
            .and_then(|body| find_top_dict_start(body).and_then(|s| extract_dict_bytes(&body[s..])))
    } else {
        None
    };
    let Some(cf_dict) = cf_dict else {
        return StreamCipher::Rc4;
    };
    let Some(filter_val) = find_dict_value(cf_dict, stmf.as_bytes()) else {
        return StreamCipher::Rc4;
    };
    let filter_dict = if filter_val.starts_with(b"<<") {
        extract_dict_bytes(filter_val)
    } else if let Some((obj_num, gen_num)) = parse_indirect_ref(filter_val) {
        find_indirect_object(data, obj_num, gen_num)
            .and_then(|body| find_top_dict_start(body).and_then(|s| extract_dict_bytes(&body[s..])))
    } else {
        None
    };
    let Some(filter_dict) = filter_dict else {
        return StreamCipher::Rc4;
    };
    match find_dict_value(filter_dict, b"/CFM")
        .and_then(parse_pdf_name)
        .as_deref()
    {
        Some("/AESV2") => StreamCipher::Aes128,
        Some("/AESV3") => StreamCipher::Aes256,
        Some("/None") => StreamCipher::Identity,
        _ => StreamCipher::Rc4,
    }
}

fn has_flate_filter(dict: &[u8]) -> bool {
    let Some(val) = find_dict_value(dict, b"/Filter") else {
        return false;
    };
    if let Some(name) = parse_pdf_name(val) {
        return name == "/FlateDecode" || name == "/Fl";
    }
    if let Some(inner) = val.strip_prefix(b"[") {
        let mut pos = 0usize;
        while let Some(&b) = inner.get(pos) {
            if b == b']' {
                break;
            }
            if b == b'/' {
                if let Some(name) = parse_pdf_name(&inner[pos..])
                    && (name == "/FlateDecode" || name == "/Fl")
                {
                    return true;
                }
                pos += 1;
                while inner.get(pos).is_some_and(|&c| !is_pdf_boundary(c)) {
                    pos += 1;
                }
                continue;
            }
            pos += 1;
        }
    }
    false
}

fn is_crypt_identity_stream(dict: &[u8]) -> bool {
    let Some(filter_val) = find_dict_value(dict, b"/Filter") else {
        return false;
    };
    let is_crypt = parse_pdf_name(filter_val).as_deref() == Some("/Crypt");
    if !is_crypt {
        return false;
    }
    let Some(dp) = find_dict_value(dict, b"/DecodeParms") else {
        return true;
    };
    let Some(dp_dict) = extract_dict_bytes(dp) else {
        return false;
    };
    match find_dict_value(dp_dict, b"/Name").and_then(parse_pdf_name) {
        Some(n) => n == "/Identity",
        None => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::io::Write;

    fn hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    fn pkcs7_pad(data: &[u8]) -> Vec<u8> {
        let pad_len = 16 - (data.len() % 16);
        let mut out = data.to_vec();
        out.extend(std::iter::repeat_n(pad_len as u8, pad_len));
        out
    }

    fn build_o_r2_to_r4(
        owner_pw: &[u8],
        user_pw: &[u8],
        key_len: usize,
        revision: u32,
    ) -> [u8; 32] {
        let mut digest: [u8; 16] = Md5::digest(pad_password(owner_pw)).into();
        if revision >= 3 {
            for _ in 0..50 {
                digest = Md5::digest(digest).into();
            }
        }
        let mut buf = pad_password(user_pw);
        Rc4::new(&digest[..key_len]).apply_keystream(&mut buf);
        if revision >= 3 {
            let mut tmp = [0u8; 16];
            for i in 1u8..=19 {
                for j in 0..key_len {
                    tmp[j] = digest[j] ^ i;
                }
                Rc4::new(&tmp[..key_len]).apply_keystream(&mut buf);
            }
        }
        buf
    }

    fn build_key_r2_to_r4(
        user_pw: &[u8],
        o: &[u8; 32],
        p: i32,
        id0: &[u8],
        key_len: usize,
        revision: u32,
        encrypt_metadata: bool,
    ) -> [u8; 16] {
        let mut h = Md5::new();
        h.update(pad_password(user_pw));
        h.update(o);
        h.update(p.to_le_bytes());
        h.update(id0);
        if revision >= 4 && !encrypt_metadata {
            h.update([0xff; 4]);
        }
        let mut d: [u8; 16] = h.finalize().into();
        if revision >= 3 {
            for _ in 0..50 {
                d = Md5::digest(&d[..key_len]).into();
            }
        }
        d
    }

    fn build_u_r2(file_key: &[u8; 16]) -> [u8; 32] {
        let mut buf = PDF_PADDING;
        Rc4::new(&file_key[..5]).apply_keystream(&mut buf);
        buf
    }

    fn build_u_r3_r4(file_key: &[u8; 16], key_len: usize, id0: &[u8]) -> [u8; 32] {
        let mut h = Md5::new();
        h.update(PDF_PADDING);
        h.update(id0);
        let mut buf: [u8; 16] = h.finalize().into();
        Rc4::new(&file_key[..key_len]).apply_keystream(&mut buf);
        let mut tmp = [0u8; 16];
        for i in 1u8..=19 {
            for j in 0..key_len {
                tmp[j] = file_key[j] ^ i;
            }
            Rc4::new(&tmp[..key_len]).apply_keystream(&mut buf);
        }
        let mut u = [0u8; 32];
        u[..16].copy_from_slice(&buf);
        u[16..].fill(0xaa);
        u
    }

    fn build_pdf_classic(
        encrypt_dict: &str,
        id0: &[u8],
        extra_obj: Option<(&str, &[u8])>,
    ) -> Vec<u8> {
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.7\n");
        pdf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
        pdf.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Count 0 /Kids [] >>\nendobj\n");
        pdf.extend_from_slice(format!("3 0 obj\n{encrypt_dict}\nendobj\n").as_bytes());
        if let Some((dict, stream)) = extra_obj {
            pdf.extend_from_slice(format!("4 0 obj\n{dict}\nstream\n").as_bytes());
            pdf.extend_from_slice(stream);
            pdf.extend_from_slice(b"\nendstream\nendobj\n");
        }
        pdf.extend_from_slice(
            format!(
                "trailer\n<< /Size 5 /Root 1 0 R /Encrypt 3 0 R /ID [<{id_hex}> <{id_hex}>] >>\n%%EOF\n",
                id_hex = hex(id0),
            )
            .as_bytes(),
        );
        pdf
    }

    fn encrypt_stream_rc4(file_key: &[u8], key_len: usize, obj_num: u32, pt: &[u8]) -> Vec<u8> {
        let mut h = Md5::new();
        h.update(&file_key[..key_len]);
        h.update(&obj_num.to_le_bytes()[..3]);
        h.update(0u16.to_le_bytes());
        let d: [u8; 16] = h.finalize().into();
        let mut out = pt.to_vec();
        Rc4::new(&d[..(key_len + 5).min(16)]).apply_keystream(&mut out);
        out
    }

    fn encrypt_stream_aes128(file_key: &[u8], obj_num: u32, iv: [u8; 16], pt: &[u8]) -> Vec<u8> {
        let mut h = Md5::new();
        h.update(&file_key[..16]);
        h.update(&obj_num.to_le_bytes()[..3]);
        h.update(0u16.to_le_bytes());
        h.update(b"sAlT");
        let d: [u8; 16] = h.finalize().into();
        let cipher = AesCipher::new(&d).unwrap();
        let mut out = iv.to_vec();
        out.extend_from_slice(&cipher.encrypt_cbc_no_pad(iv, &pkcs7_pad(pt)));
        out
    }

    fn encrypt_stream_aes256(file_key: &[u8; 32], iv: [u8; 16], pt: &[u8]) -> Vec<u8> {
        let cipher = AesCipher::new(file_key).unwrap();
        let mut out = iv.to_vec();
        out.extend_from_slice(&cipher.encrypt_cbc_no_pad(iv, &pkcs7_pad(pt)));
        out
    }

    #[test]
    fn pdf_crack_target_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<PdfCrackTarget>();
    }

    #[test]
    fn r2_rc4_40_user_and_owner_and_decrypt_flate_stream() {
        let id0 = b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10";
        let user_pw = b"user2";
        let owner_pw = b"owner2";
        let p = -4i32;
        let o = build_o_r2_to_r4(owner_pw, user_pw, 5, 2);
        let key = build_key_r2_to_r4(user_pw, &o, p, id0, 5, 2, true);
        let u = build_u_r2(&key);

        let plaintext = b"Secret R2 PDF payload!";
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(plaintext).unwrap();
        let compressed = enc.finish().unwrap();
        let ct = encrypt_stream_rc4(&key, 5, 4, &compressed);

        let ed = format!(
            "<< /Filter /Standard /V 1 /R 2 /Length 40 /P {p} /O <{}> /U <{}> >>",
            hex(&o),
            hex(&u)
        );
        let sdict = format!("<< /Filter /FlateDecode /Length {} >>", ct.len());
        let pdf = build_pdf_classic(&ed, id0, Some((&sdict, &ct)));

        let target = PdfCrackTarget::from_bytes(&pdf).unwrap();
        assert_eq!(target.info().format, CrackFormat::Pdf);
        assert!(target.info().supported);
        assert!(target.info().cipher.contains("R2"));
        assert!(target.verify("user2"));
        assert!(target.verify("owner2"));
        assert!(!target.verify("wrong"));

        let streams = decrypt_pdf_streams(&pdf, "user2").unwrap();
        assert_eq!(
            streams,
            vec![("decrypted_obj_4.bin".to_string(), plaintext.to_vec())]
        );
        let streams_owner = decrypt_pdf_streams(&pdf, "owner2").unwrap();
        assert_eq!(streams_owner, streams);
        assert!(decrypt_pdf_streams(&pdf, "wrong").is_err());
    }

    #[test]
    fn r3_rc4_128_user_and_owner_and_wrong() {
        let id0 = b"0123456789abcdef";
        let user_pw = b"alpha128";
        let owner_pw = b"master128";
        let p = -3904i32;
        let o = build_o_r2_to_r4(owner_pw, user_pw, 16, 3);
        let key = build_key_r2_to_r4(user_pw, &o, p, id0, 16, 3, true);
        let u = build_u_r3_r4(&key, 16, id0);

        let ed = format!(
            "<< /Filter /Standard /V 2 /R 3 /Length 128 /P {p} /O <{}> /U <{}> >>",
            hex(&o),
            hex(&u)
        );
        let pdf = build_pdf_classic(&ed, id0, None);
        let target = PdfCrackTarget::from_bytes(&pdf).unwrap();
        assert!(target.info().cipher.contains("R3"));
        assert!(target.verify("alpha128"));
        assert!(target.verify("master128"));
        assert!(!target.verify("nope"));
    }

    #[test]
    fn r4_rc4_128_user_and_owner() {
        let id0 = b"fedcba9876543210";
        let user_pw = b"rc4v4u";
        let owner_pw = b"rc4v4o";
        let p = -4i32;
        let o = build_o_r2_to_r4(owner_pw, user_pw, 16, 4);
        let key = build_key_r2_to_r4(user_pw, &o, p, id0, 16, 4, true);
        let u = build_u_r3_r4(&key, 16, id0);

        let ed = format!(
            "<< /Filter /Standard /V 4 /R 4 /Length 128 /P {p} /StmF /StdCF /StrF /StdCF /CF << /StdCF << /CFM /V2 /Length 16 >> >> /O <{}> /U <{}> >>",
            hex(&o),
            hex(&u)
        );
        let pdf = build_pdf_classic(&ed, id0, None);
        let target = PdfCrackTarget::from_bytes(&pdf).unwrap();
        assert!(target.info().cipher.contains("RC4-128"));
        assert!(target.verify("rc4v4u"));
        assert!(target.verify("rc4v4o"));
        assert!(!target.verify("rc4v4x"));
    }

    #[test]
    fn r4_aes_128_without_top_level_length_defaults_to_128_bits() {
        let id0 = b"0123456789abcdef";
        let user_pw = b"nolentest";
        let owner_pw = b"nolenown";
        let p = -4i32;
        let o = build_o_r2_to_r4(owner_pw, user_pw, 16, 4);
        let key = build_key_r2_to_r4(user_pw, &o, p, id0, 16, 4, true);
        let u = build_u_r3_r4(&key, 16, id0);

        let ed = format!(
            "<< /Filter /Standard /V 4 /R 4 /P {p} /StmF /StdCF /StrF /StdCF /CF << /StdCF << /CFM /AESV2 /Length 16 >> >> /O <{}> /U <{}> >>",
            hex(&o),
            hex(&u)
        );
        let pdf = build_pdf_classic(&ed, id0, None);
        let target = PdfCrackTarget::from_bytes(&pdf).unwrap();
        assert_eq!(target.key_len, 16);
        assert!(target.verify("nolentest"));
        assert!(target.verify("nolenown"));
        assert!(!target.verify("wrong"));
    }

    #[test]
    fn r4_aes_128_encrypt_metadata_false_and_decrypt_stream() {
        let id0 = b"\xde\xad\xbe\xef\xca\xfe\xba\xbe\x11\x22\x33\x44\x55\x66\x77\x88";
        let user_pw = b"aes128user";
        let owner_pw = b"aes128owner";
        let p = -1028i32;
        let o = build_o_r2_to_r4(owner_pw, user_pw, 16, 4);
        let key = build_key_r2_to_r4(user_pw, &o, p, id0, 16, 4, false);
        let u = build_u_r3_r4(&key, 16, id0);

        let plaintext = b"Confidential AES-128 R4 stream content!";
        let iv = [0x12u8; 16];
        let ct = encrypt_stream_aes128(&key, 4, iv, plaintext);

        // Put nested /Length 16 inside /CF to ensure it never overrides top-level /Length 128!
        let ed = format!(
            "<< /Filter /Standard /V 4 /R 4 /CF << /StdCF << /AuthEvent /DocOpen /CFM /AESV2 /Length 16 >> >> /Length 128 /EncryptMetadata false /StmF /StdCF /StrF /StdCF /P {p} /O <{}> /U <{}> >>",
            hex(&o),
            hex(&u)
        );
        let sdict = format!("<< /Length {} >>", ct.len());
        let pdf = build_pdf_classic(&ed, id0, Some((&sdict, &ct)));

        let target = PdfCrackTarget::from_bytes(&pdf).unwrap();
        assert_eq!(target.key_len, 16);
        assert!(!target.encrypt_metadata);
        assert_eq!(target.info().cipher, "PDF R4 AES-128");
        assert!(target.verify("aes128user"));
        assert!(target.verify("aes128owner"));
        assert!(!target.verify("wrongpass"));

        let streams = decrypt_pdf_streams(&pdf, "aes128user").unwrap();
        assert_eq!(
            streams,
            vec![("decrypted_obj_4.bin".to_string(), plaintext.to_vec())]
        );
        let streams_owner = decrypt_pdf_streams(&pdf, "aes128owner").unwrap();
        assert_eq!(streams_owner, streams);
    }

    #[test]
    fn r5_aes_256_user_owner_wrong_and_decrypt_stream() {
        let user_pw = b"pdf-r5-user";
        let owner_pw = b"pdf-r5-owner";
        let file_key: [u8; 32] = core::array::from_fn(|i| (i * 7 + 3) as u8);
        let u_val_salt = *b"UVS_1234";
        let u_key_salt = *b"UKS_5678";
        let o_val_salt = *b"OVS_abcd";
        let o_key_salt = *b"OKS_efgh";

        let mut u = vec![0u8; 48];
        let mut h = Sha256::new();
        h.update(user_pw);
        h.update(u_val_salt);
        u[..32].copy_from_slice(&h.finalize());
        u[32..40].copy_from_slice(&u_val_salt);
        u[40..48].copy_from_slice(&u_key_salt);

        let mut h_ue = Sha256::new();
        h_ue.update(user_pw);
        h_ue.update(u_key_salt);
        let ue_kek: [u8; 32] = h_ue.finalize().into();
        let ue = AesCipher::new(&ue_kek)
            .unwrap()
            .encrypt_cbc_no_pad([0u8; 16], &file_key);

        let mut o = vec![0u8; 48];
        let mut h_o = Sha256::new();
        h_o.update(owner_pw);
        h_o.update(o_val_salt);
        h_o.update(&u);
        o[..32].copy_from_slice(&h_o.finalize());
        o[32..40].copy_from_slice(&o_val_salt);
        o[40..48].copy_from_slice(&o_key_salt);

        let mut h_oe = Sha256::new();
        h_oe.update(owner_pw);
        h_oe.update(o_key_salt);
        h_oe.update(&u);
        let oe_kek: [u8; 32] = h_oe.finalize().into();
        let oe = AesCipher::new(&oe_kek)
            .unwrap()
            .encrypt_cbc_no_pad([0u8; 16], &file_key);

        let plaintext = b"Top secret PDF R5 AES-256 stream!";
        let ct = encrypt_stream_aes256(&file_key, [0x44u8; 16], plaintext);
        let ed = format!(
            "<< /Filter /Standard /V 5 /R 5 /Length 256 /P -4 /O <{}> /U <{}> /OE <{}> /UE <{}> >>",
            hex(&o),
            hex(&u),
            hex(&oe),
            hex(&ue)
        );
        let sdict = format!("<< /Length {} >>", ct.len());
        let pdf = build_pdf_classic(&ed, b"1122334455667788", Some((&sdict, &ct)));

        let target = PdfCrackTarget::from_bytes(&pdf).unwrap();
        assert_eq!(target.info().cipher, "PDF R5 AES-256");
        assert!(target.verify("pdf-r5-user"));
        assert!(target.verify("pdf-r5-owner"));
        assert!(!target.verify("wrong"));

        let s_u = decrypt_pdf_streams(&pdf, "pdf-r5-user").unwrap();
        assert_eq!(
            s_u,
            vec![("decrypted_obj_4.bin".to_string(), plaintext.to_vec())]
        );
        let s_o = decrypt_pdf_streams(&pdf, "pdf-r5-owner").unwrap();
        assert_eq!(s_o, s_u);
    }

    #[test]
    fn r6_aes_256_user_owner_wrong_and_decrypt_stream() {
        let user_pw = b"pdf-r6-user!";
        let owner_pw = b"pdf-r6-owner!";
        let file_key: [u8; 32] = core::array::from_fn(|i| (i * 11 + 5) as u8);
        let u_val_salt = *b"R6UV0001";
        let u_key_salt = *b"R6UK0002";
        let o_val_salt = *b"R6OV0003";
        let o_key_salt = *b"R6OK0004";

        let mut k1 = Vec::new();
        let mut e_buf = Vec::new();

        let mut u = vec![0u8; 48];
        let u_hash = hash_r6(user_pw, &u_val_salt, &[], &mut k1, &mut e_buf).unwrap();
        u[..32].copy_from_slice(&u_hash);
        u[32..40].copy_from_slice(&u_val_salt);
        u[40..48].copy_from_slice(&u_key_salt);

        let ue_kek = hash_r6(user_pw, &u_key_salt, &[], &mut k1, &mut e_buf).unwrap();
        let ue = AesCipher::new(&ue_kek)
            .unwrap()
            .encrypt_cbc_no_pad([0u8; 16], &file_key);

        let mut o = vec![0u8; 48];
        let o_hash = hash_r6(owner_pw, &o_val_salt, &u, &mut k1, &mut e_buf).unwrap();
        o[..32].copy_from_slice(&o_hash);
        o[32..40].copy_from_slice(&o_val_salt);
        o[40..48].copy_from_slice(&o_key_salt);

        let oe_kek = hash_r6(owner_pw, &o_key_salt, &u, &mut k1, &mut e_buf).unwrap();
        let oe = AesCipher::new(&oe_kek)
            .unwrap()
            .encrypt_cbc_no_pad([0u8; 16], &file_key);

        let plaintext = b"Hardened PDF R6 Algorithm 2.B payload!";
        let ct = encrypt_stream_aes256(&file_key, [0x99u8; 16], plaintext);
        let ed = format!(
            "<< /Filter /Standard /V 5 /R 6 /Length 256 /P -1 /O <{}> /U <{}> /OE <{}> /UE <{}> >>",
            hex(&o),
            hex(&u),
            hex(&oe),
            hex(&ue)
        );
        let sdict = format!("<< /Length {} >>", ct.len());
        let pdf = build_pdf_classic(&ed, b"aabbccddeeff0011", Some((&sdict, &ct)));

        let target = PdfCrackTarget::from_bytes(&pdf).unwrap();
        assert_eq!(target.info().cipher, "PDF R6 AES-256");
        assert!(target.verify("pdf-r6-user!"));
        assert!(target.verify("pdf-r6-owner!"));
        assert!(!target.verify("badpass"));

        let s_u = decrypt_pdf_streams(&pdf, "pdf-r6-user!").unwrap();
        assert_eq!(
            s_u,
            vec![("decrypted_obj_4.bin".to_string(), plaintext.to_vec())]
        );
        let s_o = decrypt_pdf_streams(&pdf, "pdf-r6-owner!").unwrap();
        assert_eq!(s_o, s_u);
    }

    #[test]
    fn literal_and_hex_string_parsing_edge_cases() {
        // Escapes, octal, line continuations, and balanced nested parens.
        let lit = b"(a\\n\\r\\t\\b\\f\\(\\)\\\\b\\101\\\n\\\r\n(nested)z)";
        assert_eq!(
            parse_pdf_string(lit).unwrap(),
            b"a\n\r\t\x08\x0c()\\bA(nested)z"
        );
        // Hex string with whitespace and odd nibble trailing 0.
        assert_eq!(
            parse_pdf_string(b"< 4a 6f\n68 7 >").unwrap(),
            vec![0x4a, 0x6f, 0x68, 0x70]
        );
        assert!(parse_pdf_string(b"<zz>").is_err());
        assert!(parse_pdf_string(b"(unterminated").is_err());
        assert!(parse_pdf_string(b"<1234").is_err());
    }

    #[test]
    fn inline_encrypt_dict_and_literal_o_u() {
        let id0 = b"0123456789abcdef";
        let o = build_o_r2_to_r4(b"own", b"usr", 5, 2);
        let key = build_key_r2_to_r4(b"usr", &o, -4, id0, 5, 2, true);
        let u = build_u_r2(&key);

        let escape_lit = |bytes: &[u8]| -> Vec<u8> {
            let mut out = vec![b'('];
            for &b in bytes {
                match b {
                    b'\\' | b'(' | b')' => {
                        out.push(b'\\');
                        out.push(b);
                    }
                    b'\r' => out.extend_from_slice(b"\\r"),
                    b'\n' => out.extend_from_slice(b"\\n"),
                    other => out.push(other),
                }
            }
            out.push(b')');
            out
        };

        let mut pdf = Vec::new();
        pdf.extend_from_slice(
            b"%PDF-1.4\ntrailer\n<< /Size 1 /Encrypt << /Filter /Standard /V 1 /R 2 /P -4 /O ",
        );
        pdf.extend_from_slice(&escape_lit(&o));
        pdf.extend_from_slice(b" /U ");
        pdf.extend_from_slice(&escape_lit(&u));
        pdf.extend_from_slice(b" >> /ID [(0123456789abcdef) (0123456789abcdef)] >>\n%%EOF\n");

        let target = PdfCrackTarget::from_bytes(&pdf).unwrap();
        assert!(target.verify("usr"));
        assert!(target.verify("own"));
        assert!(!target.verify("nope"));
    }

    #[test]
    fn empty_truncated_malformed_unencrypted_and_pubsec_errors() {
        assert!(matches!(
            PdfCrackTarget::from_bytes(b""),
            Err(CrackError::Malformed(_))
        ));
        assert!(matches!(
            PdfCrackTarget::from_bytes(b"not a pdf"),
            Err(CrackError::Malformed(_))
        ));
        assert!(matches!(
            PdfCrackTarget::from_bytes(b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"),
            Err(CrackError::NotEncrypted)
        ));
        // `/EncryptMetadata` must NOT be mistaken for `/Encrypt`!
        assert!(matches!(
            PdfCrackTarget::from_bytes(b"%PDF-1.7\n<< /EncryptMetadata false >>\n%%EOF\n"),
            Err(CrackError::NotEncrypted)
        ));
        // Truncated indirect ref target
        assert!(matches!(
            PdfCrackTarget::from_bytes(
                b"%PDF-1.4\ntrailer\n<< /Encrypt 99 0 R /ID [<00> <00>] >>\n%%EOF\n"
            ),
            Err(CrackError::Malformed(_))
        ));
        // Unsupported /Filter /Adobe.PubSec
        let pubsec = b"%PDF-1.7\n1 0 obj\n<< /Filter /Adobe.PubSec /V 4 /R 4 >>\nendobj\ntrailer\n<< /Encrypt 1 0 R /ID [<00> <00>] >>\n%%EOF\n";
        assert!(matches!(
            PdfCrackTarget::from_bytes(pubsec),
            Err(CrackError::UnsupportedCipher(_))
        ));
        // Wrong /O length
        let bad_len = b"%PDF-1.4\ntrailer\n<< /Encrypt << /Filter /Standard /V 1 /R 2 /P -4 /O <0011> /U <0011> >> /ID [<0011> <0011>] >>\n%%EOF\n";
        assert!(matches!(
            PdfCrackTarget::from_bytes(bad_len),
            Err(CrackError::Malformed(_))
        ));
    }

    #[test]
    fn xref_stream_style_trailer_with_encrypt() {
        let id0 = b"fedcba0123456789";
        let o = build_o_r2_to_r4(b"o6", b"u6", 16, 3);
        let key = build_key_r2_to_r4(b"u6", &o, -4, id0, 16, 3, true);
        let u = build_u_r3_r4(&key, 16, id0);

        let pdf = format!(
            "%PDF-1.6\n3 0 obj\n<< /Filter /Standard /V 2 /R 3 /Length 128 /P -4 /O <{}> /U <{}> >>\nendobj\n5 0 obj\n<< /Type /XRef /Size 6 /Encrypt 3 0 R /ID [<{id}> <{id}>] /Length 0 >>\nstream\n\nendstream\nendobj\n%%EOF\n",
            hex(&o),
            hex(&u),
            id = hex(id0),
        );
        let target = PdfCrackTarget::from_bytes(pdf.as_bytes()).unwrap();
        assert!(target.verify("u6"));
        assert!(target.verify("o6"));
        assert!(!target.verify("bad"));
    }
}
