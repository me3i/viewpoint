//! Pure-Rust WinZip AES (AE-1 / AE-2) decryption for encrypted ZIP entries.
//!
//! Zero external crypto dependencies beyond the workspace `hmac` and `sha1` crates.
//! Implements FIPS 197 AES-128/192/256 block encryption, little-endian CTR mode
//! (counter starting at 1 per WinZip AES specification), and PBKDF2-HMAC-SHA1
//! with 1000 iterations.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

use crate::decode::bounded_deflate;

type HmacSha1 = Hmac<Sha1>;

const PBKDF2_ITERATIONS: u32 = 1000;
const AUTH_CODE_LEN: usize = 10;
const PW_VERIFY_LEN: usize = 2;

const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

struct AesEnc {
    round_keys: Vec<[u8; 16]>,
}

impl AesEnc {
    fn new(key: &[u8]) -> Option<Self> {
        let (nk, nr) = match key.len() {
            16 => (4usize, 10usize),
            24 => (6usize, 12usize),
            32 => (8usize, 14usize),
            _ => return None,
        };
        let total_words = 4 * (nr + 1);
        let mut w = vec![[0u8; 4]; total_words];
        for i in 0..nk {
            w[i].copy_from_slice(&key[i * 4..i * 4 + 4]);
        }
        for i in nk..total_words {
            let mut temp = w[i - 1];
            if i % nk == 0 {
                temp = [
                    SBOX[temp[1] as usize] ^ RCON[i / nk - 1],
                    SBOX[temp[2] as usize],
                    SBOX[temp[3] as usize],
                    SBOX[temp[0] as usize],
                ];
            } else if nk > 6 && i % nk == 4 {
                temp = [
                    SBOX[temp[0] as usize],
                    SBOX[temp[1] as usize],
                    SBOX[temp[2] as usize],
                    SBOX[temp[3] as usize],
                ];
            }
            for j in 0..4 {
                w[i][j] = w[i - nk][j] ^ temp[j];
            }
        }
        let mut round_keys = Vec::with_capacity(nr + 1);
        for r in 0..=nr {
            let mut rk = [0u8; 16];
            for c in 0..4 {
                rk[c * 4..c * 4 + 4].copy_from_slice(&w[r * 4 + c]);
            }
            round_keys.push(rk);
        }
        Some(Self { round_keys })
    }

    fn encrypt_block(&self, input: [u8; 16]) -> [u8; 16] {
        let mut s = input;
        add_round_key(&mut s, &self.round_keys[0]);
        let nr = self.round_keys.len() - 1;
        for rk in self.round_keys.iter().take(nr).skip(1) {
            sub_bytes(&mut s);
            shift_rows(&mut s);
            mix_columns(&mut s);
            add_round_key(&mut s, rk);
        }
        sub_bytes(&mut s);
        shift_rows(&mut s);
        add_round_key(&mut s, &self.round_keys[nr]);
        s
    }
}

fn add_round_key(s: &mut [u8; 16], rk: &[u8; 16]) {
    for i in 0..16 {
        s[i] ^= rk[i];
    }
}

fn sub_bytes(s: &mut [u8; 16]) {
    for b in s.iter_mut() {
        *b = SBOX[*b as usize];
    }
}

fn shift_rows(s: &mut [u8; 16]) {
    let t = *s;
    // row 1 shift left by 1
    s[1] = t[5];
    s[5] = t[9];
    s[9] = t[13];
    s[13] = t[1];
    // row 2 shift left by 2
    s[2] = t[10];
    s[6] = t[14];
    s[10] = t[2];
    s[14] = t[6];
    // row 3 shift left by 3
    s[3] = t[15];
    s[7] = t[3];
    s[11] = t[7];
    s[15] = t[11];
}

fn xtime(a: u8) -> u8 {
    (a << 1) ^ (((a >> 7) & 1) * 0x1b)
}

fn mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let i = c * 4;
        let a0 = s[i];
        let a1 = s[i + 1];
        let a2 = s[i + 2];
        let a3 = s[i + 3];
        let t = a0 ^ a1 ^ a2 ^ a3;
        s[i] ^= t ^ xtime(a0 ^ a1);
        s[i + 1] ^= t ^ xtime(a1 ^ a2);
        s[i + 2] ^= t ^ xtime(a2 ^ a3);
        s[i + 3] ^= t ^ xtime(a3 ^ a0);
    }
}

fn pbkdf2_hmac_sha1(password: &[u8], salt: &[u8], iterations: u32, dk_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(dk_len);
    let mut block_index = 1u32;
    while out.len() < dk_len {
        let Ok(mut mac) = HmacSha1::new_from_slice(password) else {
            return Vec::new();
        };
        mac.update(salt);
        mac.update(&block_index.to_be_bytes());
        let mut u = mac.finalize().into_bytes();
        let mut t = u;
        for _ in 1..iterations {
            let Ok(mut inner) = HmacSha1::new_from_slice(password) else {
                return Vec::new();
            };
            inner.update(&u);
            u = inner.finalize().into_bytes();
            for i in 0..t.len() {
                t[i] ^= u[i];
            }
        }
        let take = (dk_len - out.len()).min(t.len());
        out.extend_from_slice(&t[..take]);
        block_index = block_index.saturating_add(1);
    }
    out
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Parse the WinZip AES extra field (`0x9901`) from a local file header extra slice.
/// Returns `(aes_strength, actual_compression_method)`.
fn parse_aes_extra(extra: &[u8]) -> Option<(u8, u16)> {
    let mut off = 0usize;
    while off + 4 <= extra.len() {
        let tag = u16::from_le_bytes([extra[off], extra[off + 1]]);
        let len = u16::from_le_bytes([extra[off + 2], extra[off + 3]]) as usize;
        off += 4;
        if off + len > extra.len() {
            break;
        }
        if tag == 0x9901 && len >= 7 {
            let field = &extra[off..off + len];
            if &field[2..4] == b"AE" {
                let strength = field[4];
                let method = u16::from_le_bytes([field[5], field[6]]);
                return Some((strength, method));
            }
        }
        off += len;
    }
    None
}

/// Attempt to decrypt a WinZip AES (AE-1/AE-2) entry directly from the raw ZIP bytes.
///
/// `local_header_off` is the byte offset of the entry's local file header (`PK\x03\x04`).
/// `comp_size` is the compressed payload size from the Central Directory (important when
/// data descriptors are used).
pub fn decrypt_winzip_aes_entry(
    zip_data: &[u8],
    local_header_off: u64,
    comp_size: u64,
    password: &str,
    max_entry_bytes: usize,
) -> Result<Vec<u8>, String> {
    let off = usize::try_from(local_header_off)
        .map_err(|_| "local header offset out of range".to_string())?;
    let header_end = off
        .checked_add(30)
        .ok_or_else(|| "local header overflow".to_string())?;
    if header_end > zip_data.len() || &zip_data[off..off + 4] != b"PK\x03\x04" {
        return Err("invalid ZIP local file header".to_string());
    }
    let method = u16::from_le_bytes([zip_data[off + 8], zip_data[off + 9]]);
    if method != 99 {
        return Err("not a WinZip AES entry".to_string());
    }
    let name_len = u16::from_le_bytes([zip_data[off + 26], zip_data[off + 27]]) as usize;
    let extra_len = u16::from_le_bytes([zip_data[off + 28], zip_data[off + 29]]) as usize;
    let extra_start = header_end
        .checked_add(name_len)
        .ok_or_else(|| "ZIP header overflow".to_string())?;
    let data_start = extra_start
        .checked_add(extra_len)
        .ok_or_else(|| "ZIP header overflow".to_string())?;
    if data_start > zip_data.len() {
        return Err("truncated ZIP local header".to_string());
    }
    let (strength, actual_method) = parse_aes_extra(&zip_data[extra_start..data_start])
        .ok_or_else(|| "missing WinZip AES extra field (0x9901)".to_string())?;
    let (salt_len, key_len) = match strength {
        1 => (8usize, 16usize),
        2 => (12usize, 24usize),
        3 => (16usize, 32usize),
        _ => return Err("unsupported WinZip AES strength".to_string()),
    };
    let comp_len =
        usize::try_from(comp_size).map_err(|_| "compressed entry size too large".to_string())?;
    let data_end = data_start
        .checked_add(comp_len)
        .ok_or_else(|| "ZIP entry size overflow".to_string())?;
    if data_end > zip_data.len() {
        return Err("truncated encrypted ZIP entry".to_string());
    }
    let payload = &zip_data[data_start..data_end];
    if payload.len() < salt_len + PW_VERIFY_LEN + AUTH_CODE_LEN {
        return Err("truncated WinZip AES payload".to_string());
    }
    let salt = &payload[..salt_len];
    let pw_verify = &payload[salt_len..salt_len + PW_VERIFY_LEN];
    let ct_start = salt_len + PW_VERIFY_LEN;
    let ct_end = payload.len() - AUTH_CODE_LEN;
    let ciphertext = &payload[ct_start..ct_end];
    let auth_code = &payload[ct_end..];

    let dk_len = 2 * key_len + PW_VERIFY_LEN;
    let dk = pbkdf2_hmac_sha1(password.as_bytes(), salt, PBKDF2_ITERATIONS, dk_len);
    if dk.len() != dk_len {
        return Err("key derivation failed".to_string());
    }
    let enc_key = &dk[..key_len];
    let mac_key = &dk[key_len..2 * key_len];
    let derived_verify = &dk[2 * key_len..];

    if !ct_eq(derived_verify, pw_verify) {
        return Err("incorrect password".to_string());
    }

    let mut mac = HmacSha1::new_from_slice(mac_key).map_err(|_| "HMAC init failed".to_string())?;
    mac.update(ciphertext);
    let tag = mac.finalize().into_bytes();
    if !ct_eq(&tag[..AUTH_CODE_LEN], auth_code) {
        return Err("incorrect password or authentication failed".to_string());
    }

    if ciphertext.len() > max_entry_bytes {
        return Err("encrypted entry exceeds extraction limit".to_string());
    }

    let cipher = AesEnc::new(enc_key).ok_or_else(|| "invalid AES key length".to_string())?;
    let mut plain = ciphertext.to_vec();
    let mut counter: u128 = 1;
    for chunk in plain.chunks_mut(16) {
        let keystream = cipher.encrypt_block(counter.to_le_bytes());
        for (p, &k) in chunk.iter_mut().zip(keystream.iter()) {
            *p ^= k;
        }
        counter = counter.wrapping_add(1);
    }

    match actual_method {
        0 => Ok(plain),
        8 => bounded_deflate(&plain, max_entry_bytes)
            .ok_or_else(|| "failed to inflate decrypted entry or limit exceeded".to_string()),
        _ => Err(format!(
            "unsupported compression method ({actual_method}) inside AES ZIP entry"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes256_block_matches_fips197_test_vector() {
        let key: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let pt: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let expected: [u8; 16] = [
            0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
            0x60, 0x89,
        ];
        let cipher = AesEnc::new(&key).unwrap();
        assert_eq!(cipher.encrypt_block(pt), expected);
    }

    #[test]
    fn pbkdf2_hmac_sha1_matches_rfc6070_vector() {
        let dk = pbkdf2_hmac_sha1(b"password", b"salt", 2, 20);
        let expected = [
            0xea, 0x6c, 0x01, 0x4d, 0xc7, 0x2d, 0x6f, 0x8c, 0xcd, 0x1e, 0xd9, 0x2a, 0xce, 0x1d,
            0x41, 0xf0, 0xd8, 0xde, 0x89, 0x57,
        ];
        assert_eq!(dk.as_slice(), &expected);
    }

    #[test]
    fn decrypts_winzip_aes256_entry_and_rejects_wrong_password() {
        let password = "password123";
        let salt = [0x11u8; 16];
        let plaintext = b"FLAG{winzip_aes256_ok}";
        let dk = pbkdf2_hmac_sha1(password.as_bytes(), &salt, PBKDF2_ITERATIONS, 66);
        let cipher = AesEnc::new(&dk[..32]).unwrap();
        let mut ct = plaintext.to_vec();
        for (counter, chunk) in (1u128..).zip(ct.chunks_mut(16)) {
            let ks = cipher.encrypt_block(counter.to_le_bytes());
            for (p, &k) in chunk.iter_mut().zip(ks.iter()) {
                *p ^= k;
            }
        }
        let mut mac = HmacSha1::new_from_slice(&dk[32..64]).unwrap();
        mac.update(&ct);
        let auth = mac.finalize().into_bytes();

        let mut payload = Vec::new();
        payload.extend_from_slice(&salt);
        payload.extend_from_slice(&dk[64..66]);
        payload.extend_from_slice(&ct);
        payload.extend_from_slice(&auth[..10]);

        let extra = [
            0x01, 0x99, 0x07, 0x00, 0x02, 0x00, b'A', b'E', 0x03, 0x00, 0x00,
        ];
        let name = b"secret.txt";
        let mut zip = Vec::new();
        zip.extend_from_slice(b"PK\x03\x04");
        zip.extend_from_slice(&51u16.to_le_bytes());
        zip.extend_from_slice(&1u16.to_le_bytes()); // encrypted
        zip.extend_from_slice(&99u16.to_le_bytes()); // AES
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(plaintext.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
        zip.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        zip.extend_from_slice(name);
        zip.extend_from_slice(&extra);
        zip.extend_from_slice(&payload);

        let got = decrypt_winzip_aes_entry(&zip, 0, payload.len() as u64, password, 1024).unwrap();
        assert_eq!(got, plaintext);
        assert!(decrypt_winzip_aes_entry(&zip, 0, payload.len() as u64, "wrong", 1024).is_err());
    }
}
