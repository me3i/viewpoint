//! Pure-Rust, zero-`unsafe` cryptographic primitives shared across crack modules.
//!
//! Includes FIPS 197 AES-128/192/256 (encrypt & decrypt, ECB/CBC/CTR), RC4,
//! cloned-state PBKDF2-HMAC-SHA1, PKZIP ZipCrypto stream cipher, and helpers.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

type HmacSha1 = Hmac<Sha1>;

pub(crate) const SBOX: [u8; 256] = [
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

const INV_SBOX: [u8; 256] = {
    let mut inv = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        inv[SBOX[i] as usize] = i as u8;
        i += 1;
    }
    inv
};

const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    let mut i = 0;
    while i < 8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
        i += 1;
    }
    p
}

const fn build_enc_table(shift: u32) -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let s = SBOX[i];
        let s2 = gf_mul(s, 2);
        let s3 = s2 ^ s;
        let v = u32::from_be_bytes([s2, s, s, s3]);
        t[i] = v.rotate_right(shift);
        i += 1;
    }
    t
}

const fn build_dec_table(shift: u32) -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let s = INV_SBOX[i];
        let v = u32::from_be_bytes([
            gf_mul(s, 0x0e),
            gf_mul(s, 0x09),
            gf_mul(s, 0x0d),
            gf_mul(s, 0x0b),
        ]);
        t[i] = v.rotate_right(shift);
        i += 1;
    }
    t
}

const TE0: [u32; 256] = build_enc_table(0);
const TE1: [u32; 256] = build_enc_table(8);
const TE2: [u32; 256] = build_enc_table(16);
const TE3: [u32; 256] = build_enc_table(24);

const TD0: [u32; 256] = build_dec_table(0);
const TD1: [u32; 256] = build_dec_table(8);
const TD2: [u32; 256] = build_dec_table(16);
const TD3: [u32; 256] = build_dec_table(24);

/// Fast pure-Rust FIPS 197 AES-128 / AES-192 / AES-256 cipher (encrypt & decrypt).
#[derive(Clone)]
pub struct AesCipher {
    enc_rk: [[u32; 4]; 15],
    dec_rk: [[u32; 4]; 15],
    rounds: usize,
}

impl AesCipher {
    /// Expand a 16-, 24-, or 32-byte key into encryption and decryption round keys.
    #[must_use]
    pub fn new(key: &[u8]) -> Option<Self> {
        let (nk, rounds) = match key.len() {
            16 => (4usize, 10usize),
            24 => (6usize, 12usize),
            32 => (8usize, 14usize),
            _ => return None,
        };
        let total_words = 4 * (rounds + 1);
        let mut w = [0u32; 60];
        for i in 0..nk {
            w[i] = u32::from_be_bytes([key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]]);
        }
        for i in nk..total_words {
            let mut temp = w[i - 1];
            if i % nk == 0 {
                let b = temp.rotate_left(8).to_be_bytes();
                temp = u32::from_be_bytes([
                    SBOX[b[0] as usize] ^ RCON[i / nk - 1],
                    SBOX[b[1] as usize],
                    SBOX[b[2] as usize],
                    SBOX[b[3] as usize],
                ]);
            } else if nk > 6 && i % nk == 4 {
                let b = temp.to_be_bytes();
                temp = u32::from_be_bytes([
                    SBOX[b[0] as usize],
                    SBOX[b[1] as usize],
                    SBOX[b[2] as usize],
                    SBOX[b[3] as usize],
                ]);
            }
            w[i] = w[i - nk] ^ temp;
        }
        let mut enc_rk = [[0u32; 4]; 15];
        for r in 0..=rounds {
            enc_rk[r] = [w[r * 4], w[r * 4 + 1], w[r * 4 + 2], w[r * 4 + 3]];
        }
        // Equivalent inverse cipher round keys.
        let mut dec_rk = [[0u32; 4]; 15];
        dec_rk[0] = enc_rk[rounds];
        dec_rk[rounds] = enc_rk[0];
        for r in 1..rounds {
            let src = enc_rk[rounds - r];
            let mut dst = [0u32; 4];
            for c in 0..4 {
                let b = src[c].to_be_bytes();
                dst[c] = TD0[SBOX[b[0] as usize] as usize]
                    ^ TD1[SBOX[b[1] as usize] as usize]
                    ^ TD2[SBOX[b[2] as usize] as usize]
                    ^ TD3[SBOX[b[3] as usize] as usize];
            }
            dec_rk[r] = dst;
        }
        Some(Self {
            enc_rk,
            dec_rk,
            rounds,
        })
    }

    /// Encrypt a single 16-byte block.
    #[must_use]
    pub fn encrypt_block(&self, input: [u8; 16]) -> [u8; 16] {
        let mut s0 =
            u32::from_be_bytes([input[0], input[1], input[2], input[3]]) ^ self.enc_rk[0][0];
        let mut s1 =
            u32::from_be_bytes([input[4], input[5], input[6], input[7]]) ^ self.enc_rk[0][1];
        let mut s2 =
            u32::from_be_bytes([input[8], input[9], input[10], input[11]]) ^ self.enc_rk[0][2];
        let mut s3 =
            u32::from_be_bytes([input[12], input[13], input[14], input[15]]) ^ self.enc_rk[0][3];

        for &rk in &self.enc_rk[1..self.rounds] {
            let t0 = TE0[(s0 >> 24) as usize]
                ^ TE1[((s1 >> 16) & 0xff) as usize]
                ^ TE2[((s2 >> 8) & 0xff) as usize]
                ^ TE3[(s3 & 0xff) as usize]
                ^ rk[0];
            let t1 = TE0[(s1 >> 24) as usize]
                ^ TE1[((s2 >> 16) & 0xff) as usize]
                ^ TE2[((s3 >> 8) & 0xff) as usize]
                ^ TE3[(s0 & 0xff) as usize]
                ^ rk[1];
            let t2 = TE0[(s2 >> 24) as usize]
                ^ TE1[((s3 >> 16) & 0xff) as usize]
                ^ TE2[((s0 >> 8) & 0xff) as usize]
                ^ TE3[(s1 & 0xff) as usize]
                ^ rk[2];
            let t3 = TE0[(s3 >> 24) as usize]
                ^ TE1[((s0 >> 16) & 0xff) as usize]
                ^ TE2[((s1 >> 8) & 0xff) as usize]
                ^ TE3[(s2 & 0xff) as usize]
                ^ rk[3];
            s0 = t0;
            s1 = t1;
            s2 = t2;
            s3 = t3;
        }

        let rk = self.enc_rk[self.rounds];
        let o0 = u32::from_be_bytes([
            SBOX[(s0 >> 24) as usize],
            SBOX[((s1 >> 16) & 0xff) as usize],
            SBOX[((s2 >> 8) & 0xff) as usize],
            SBOX[(s3 & 0xff) as usize],
        ]) ^ rk[0];
        let o1 = u32::from_be_bytes([
            SBOX[(s1 >> 24) as usize],
            SBOX[((s2 >> 16) & 0xff) as usize],
            SBOX[((s3 >> 8) & 0xff) as usize],
            SBOX[(s0 & 0xff) as usize],
        ]) ^ rk[1];
        let o2 = u32::from_be_bytes([
            SBOX[(s2 >> 24) as usize],
            SBOX[((s3 >> 16) & 0xff) as usize],
            SBOX[((s0 >> 8) & 0xff) as usize],
            SBOX[(s1 & 0xff) as usize],
        ]) ^ rk[2];
        let o3 = u32::from_be_bytes([
            SBOX[(s3 >> 24) as usize],
            SBOX[((s0 >> 16) & 0xff) as usize],
            SBOX[((s1 >> 8) & 0xff) as usize],
            SBOX[(s2 & 0xff) as usize],
        ]) ^ rk[3];

        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&o0.to_be_bytes());
        out[4..8].copy_from_slice(&o1.to_be_bytes());
        out[8..12].copy_from_slice(&o2.to_be_bytes());
        out[12..16].copy_from_slice(&o3.to_be_bytes());
        out
    }

    /// Decrypt a single 16-byte block.
    #[must_use]
    pub fn decrypt_block(&self, input: [u8; 16]) -> [u8; 16] {
        let mut s0 =
            u32::from_be_bytes([input[0], input[1], input[2], input[3]]) ^ self.dec_rk[0][0];
        let mut s1 =
            u32::from_be_bytes([input[4], input[5], input[6], input[7]]) ^ self.dec_rk[0][1];
        let mut s2 =
            u32::from_be_bytes([input[8], input[9], input[10], input[11]]) ^ self.dec_rk[0][2];
        let mut s3 =
            u32::from_be_bytes([input[12], input[13], input[14], input[15]]) ^ self.dec_rk[0][3];

        for &rk in &self.dec_rk[1..self.rounds] {
            let t0 = TD0[(s0 >> 24) as usize]
                ^ TD1[((s3 >> 16) & 0xff) as usize]
                ^ TD2[((s2 >> 8) & 0xff) as usize]
                ^ TD3[(s1 & 0xff) as usize]
                ^ rk[0];
            let t1 = TD0[(s1 >> 24) as usize]
                ^ TD1[((s0 >> 16) & 0xff) as usize]
                ^ TD2[((s3 >> 8) & 0xff) as usize]
                ^ TD3[(s2 & 0xff) as usize]
                ^ rk[1];
            let t2 = TD0[(s2 >> 24) as usize]
                ^ TD1[((s1 >> 16) & 0xff) as usize]
                ^ TD2[((s0 >> 8) & 0xff) as usize]
                ^ TD3[(s3 & 0xff) as usize]
                ^ rk[2];
            let t3 = TD0[(s3 >> 24) as usize]
                ^ TD1[((s2 >> 16) & 0xff) as usize]
                ^ TD2[((s1 >> 8) & 0xff) as usize]
                ^ TD3[(s0 & 0xff) as usize]
                ^ rk[3];
            s0 = t0;
            s1 = t1;
            s2 = t2;
            s3 = t3;
        }

        let rk = self.dec_rk[self.rounds];
        let o0 = u32::from_be_bytes([
            INV_SBOX[(s0 >> 24) as usize],
            INV_SBOX[((s3 >> 16) & 0xff) as usize],
            INV_SBOX[((s2 >> 8) & 0xff) as usize],
            INV_SBOX[(s1 & 0xff) as usize],
        ]) ^ rk[0];
        let o1 = u32::from_be_bytes([
            INV_SBOX[(s1 >> 24) as usize],
            INV_SBOX[((s0 >> 16) & 0xff) as usize],
            INV_SBOX[((s3 >> 8) & 0xff) as usize],
            INV_SBOX[(s2 & 0xff) as usize],
        ]) ^ rk[1];
        let o2 = u32::from_be_bytes([
            INV_SBOX[(s2 >> 24) as usize],
            INV_SBOX[((s1 >> 16) & 0xff) as usize],
            INV_SBOX[((s0 >> 8) & 0xff) as usize],
            INV_SBOX[(s3 & 0xff) as usize],
        ]) ^ rk[2];
        let o3 = u32::from_be_bytes([
            INV_SBOX[(s3 >> 24) as usize],
            INV_SBOX[((s2 >> 16) & 0xff) as usize],
            INV_SBOX[((s1 >> 8) & 0xff) as usize],
            INV_SBOX[(s0 & 0xff) as usize],
        ]) ^ rk[3];

        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&o0.to_be_bytes());
        out[4..8].copy_from_slice(&o1.to_be_bytes());
        out[8..12].copy_from_slice(&o2.to_be_bytes());
        out[12..16].copy_from_slice(&o3.to_be_bytes());
        out
    }

    /// AES-CBC encrypt in place (buffer length must be a multiple of 16).
    pub fn encrypt_cbc_no_pad(&self, iv: [u8; 16], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        let mut prev = iv;
        for chunk in data.chunks_exact(16) {
            let mut block = [0u8; 16];
            for i in 0..16 {
                block[i] = chunk[i] ^ prev[i];
            }
            let enc = self.encrypt_block(block);
            out.extend_from_slice(&enc);
            prev = enc;
        }
        out
    }

    /// AES-CBC decrypt (processes complete 16-byte blocks; trailing bytes ignored if unaligned).
    pub fn decrypt_cbc_no_pad(&self, iv: [u8; 16], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        let mut prev = iv;
        for chunk in data.chunks_exact(16) {
            let mut ct = [0u8; 16];
            ct.copy_from_slice(chunk);
            let mut pt = self.decrypt_block(ct);
            for i in 0..16 {
                pt[i] ^= prev[i];
            }
            out.extend_from_slice(&pt);
            prev = ct;
        }
        out
    }

    /// AES-CBC decrypt into a caller-supplied buffer (zero allocation per block).
    pub fn decrypt_cbc_into(&self, iv: [u8; 16], data: &[u8], out: &mut [u8]) -> usize {
        let mut prev = iv;
        let mut written = 0usize;
        for (chunk, dst) in data.chunks_exact(16).zip(out.chunks_exact_mut(16)) {
            let mut ct = [0u8; 16];
            ct.copy_from_slice(chunk);
            let mut pt = self.decrypt_block(ct);
            for i in 0..16 {
                pt[i] ^= prev[i];
            }
            dst.copy_from_slice(&pt);
            prev = ct;
            written += 16;
        }
        written
    }

    /// AES-ECB decrypt (processes complete 16-byte blocks).
    pub fn decrypt_ecb_no_pad(&self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        for chunk in data.chunks_exact(16) {
            let mut ct = [0u8; 16];
            ct.copy_from_slice(chunk);
            out.extend_from_slice(&self.decrypt_block(ct));
        }
        out
    }
}

/// Remove PKCS#7 padding if valid; returns `None` on invalid padding.
#[must_use]
pub fn strip_pkcs7_padding(data: &[u8]) -> Option<&[u8]> {
    let &pad = data.last()?;
    let pad_len = pad as usize;
    if pad_len == 0 || pad_len > 16 || pad_len > data.len() {
        return None;
    }
    let start = data.len() - pad_len;
    if data[start..].iter().all(|&b| b == pad) {
        Some(&data[..start])
    } else {
        None
    }
}

/// RC4 (ARC4) stream cipher (used by PDF R2–R4 and legacy Office encryption).
#[derive(Clone)]
pub struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    #[must_use]
    pub fn new(key: &[u8]) -> Self {
        let mut s = [0u8; 256];
        for (idx, v) in s.iter_mut().enumerate() {
            *v = idx as u8;
        }
        if !key.is_empty() {
            let mut j = 0u8;
            for i in 0..256 {
                j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
                s.swap(i, j as usize);
            }
        }
        Self { s, i: 0, j: 0 }
    }

    pub fn apply_keystream(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            self.i = self.i.wrapping_add(1);
            self.j = self.j.wrapping_add(self.s[self.i as usize]);
            self.s.swap(self.i as usize, self.j as usize);
            let k = self.s[self.s[self.i as usize].wrapping_add(self.s[self.j as usize]) as usize];
            *b ^= k;
        }
    }

    #[must_use]
    pub fn process(&mut self, input: &[u8]) -> Vec<u8> {
        let mut out = input.to_vec();
        self.apply_keystream(&mut out);
        out
    }
}

/// Standard SHA-256 round constants (FIPS 180-4 §4.2.2).
const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// SIMD-friendly 4-lane Structure-of-Arrays (SoA) SHA-1 compression in pure safe Rust.
///
/// Laying out each working variable as `[u32; 4]` enables LLVM auto-vectorization
/// across 4 independent candidates without `unsafe` or platform-specific intrinsics.
pub fn sha1_compress_4x(states: &mut [[u32; 5]; 4], blocks: &[[u8; 64]; 4]) {
    let mut w = [[0u32; 4]; 80];
    for (t, wt) in w.iter_mut().enumerate().take(16) {
        let o = t * 4;
        for lane in 0..4 {
            let b = &blocks[lane];
            wt[lane] = u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        }
    }
    for t in 16..80 {
        for lane in 0..4 {
            w[t][lane] = (w[t - 3][lane] ^ w[t - 8][lane] ^ w[t - 14][lane] ^ w[t - 16][lane])
                .rotate_left(1);
        }
    }

    let mut a = [states[0][0], states[1][0], states[2][0], states[3][0]];
    let mut b = [states[0][1], states[1][1], states[2][1], states[3][1]];
    let mut c = [states[0][2], states[1][2], states[2][2], states[3][2]];
    let mut d = [states[0][3], states[1][3], states[2][3], states[3][3]];
    let mut e = [states[0][4], states[1][4], states[2][4], states[3][4]];

    for (t, wt) in w.iter().enumerate() {
        let (f, k): ([u32; 4], u32) = if t < 20 {
            (
                core::array::from_fn(|l| (b[l] & c[l]) | ((!b[l]) & d[l])),
                0x5a82_7999,
            )
        } else if t < 40 {
            (core::array::from_fn(|l| b[l] ^ c[l] ^ d[l]), 0x6ed9_eba1)
        } else if t < 60 {
            (
                core::array::from_fn(|l| (b[l] & c[l]) | (b[l] & d[l]) | (c[l] & d[l])),
                0x8f1b_bcdc,
            )
        } else {
            (core::array::from_fn(|l| b[l] ^ c[l] ^ d[l]), 0xca62_c1d6)
        };
        let mut temp = [0u32; 4];
        for l in 0..4 {
            temp[l] = a[l]
                .rotate_left(5)
                .wrapping_add(f[l])
                .wrapping_add(e[l])
                .wrapping_add(k)
                .wrapping_add(wt[l]);
            e[l] = d[l];
            d[l] = c[l];
            c[l] = b[l].rotate_left(30);
            b[l] = a[l];
            a[l] = temp[l];
        }
    }

    for l in 0..4 {
        states[l][0] = states[l][0].wrapping_add(a[l]);
        states[l][1] = states[l][1].wrapping_add(b[l]);
        states[l][2] = states[l][2].wrapping_add(c[l]);
        states[l][3] = states[l][3].wrapping_add(d[l]);
        states[l][4] = states[l][4].wrapping_add(e[l]);
    }
}

/// SIMD-friendly 4-lane Structure-of-Arrays (SoA) SHA-256 compression in pure safe Rust.
pub fn sha256_compress_4x(states: &mut [[u32; 8]; 4], blocks: &[[u8; 64]; 4]) {
    let mut w = [[0u32; 4]; 64];
    for (t, wt) in w.iter_mut().enumerate().take(16) {
        let o = t * 4;
        for l in 0..4 {
            let b = &blocks[l];
            wt[l] = u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        }
    }
    for t in 16..64 {
        for l in 0..4 {
            let x = w[t - 15][l];
            let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
            let y = w[t - 2][l];
            let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
            w[t][l] = w[t - 16][l]
                .wrapping_add(s0)
                .wrapping_add(w[t - 7][l])
                .wrapping_add(s1);
        }
    }

    let mut a = [states[0][0], states[1][0], states[2][0], states[3][0]];
    let mut b = [states[0][1], states[1][1], states[2][1], states[3][1]];
    let mut c = [states[0][2], states[1][2], states[2][2], states[3][2]];
    let mut d = [states[0][3], states[1][3], states[2][3], states[3][3]];
    let mut e = [states[0][4], states[1][4], states[2][4], states[3][4]];
    let mut f = [states[0][5], states[1][5], states[2][5], states[3][5]];
    let mut g = [states[0][6], states[1][6], states[2][6], states[3][6]];
    let mut h = [states[0][7], states[1][7], states[2][7], states[3][7]];

    for t in 0..64 {
        let k = SHA256_K[t];
        let wt = w[t];
        for l in 0..4 {
            let big_s1 = e[l].rotate_right(6) ^ e[l].rotate_right(11) ^ e[l].rotate_right(25);
            let ch = (e[l] & f[l]) ^ ((!e[l]) & g[l]);
            let t1 = h[l]
                .wrapping_add(big_s1)
                .wrapping_add(ch)
                .wrapping_add(k)
                .wrapping_add(wt[l]);
            let big_s0 = a[l].rotate_right(2) ^ a[l].rotate_right(13) ^ a[l].rotate_right(22);
            let maj = (a[l] & b[l]) ^ (a[l] & c[l]) ^ (b[l] & c[l]);
            let t2 = big_s0.wrapping_add(maj);

            h[l] = g[l];
            g[l] = f[l];
            f[l] = e[l];
            e[l] = d[l].wrapping_add(t1);
            d[l] = c[l];
            c[l] = b[l];
            b[l] = a[l];
            a[l] = t1.wrapping_add(t2);
        }
    }

    for l in 0..4 {
        states[l][0] = states[l][0].wrapping_add(a[l]);
        states[l][1] = states[l][1].wrapping_add(b[l]);
        states[l][2] = states[l][2].wrapping_add(c[l]);
        states[l][3] = states[l][3].wrapping_add(d[l]);
        states[l][4] = states[l][4].wrapping_add(e[l]);
        states[l][5] = states[l][5].wrapping_add(f[l]);
        states[l][6] = states[l][6].wrapping_add(g[l]);
        states[l][7] = states[l][7].wrapping_add(h[l]);
    }
}

const SHA1_IV: [u32; 5] = [
    0x6745_2301,
    0xefcd_ab89,
    0x98ba_dcfe,
    0x1032_5476,
    0xc3d2_e1f0,
];

fn sha1_hmac_pad_state(key_block: &[u8; 64], pad: u8) -> [u32; 5] {
    let mut padded = [0u8; 64];
    for i in 0..64 {
        padded[i] = key_block[i] ^ pad;
    }
    let mut states = [SHA1_IV; 4];
    let blocks = [padded; 4];
    sha1_compress_4x(&mut states, &blocks);
    states[0]
}

/// 4-lane batched PBKDF2-HMAC-SHA1 (block 1, 20 bytes per candidate) using
/// pre-computed ipad/opad midstates and [`sha1_compress_4x`].
#[must_use]
pub fn pbkdf2_hmac_sha1_4x(
    passwords: [&[u8]; 4],
    salt: &[u8],
    iterations: u32,
    out: &mut [[u8; 20]; 4],
) -> bool {
    if iterations == 0 {
        return false;
    }
    let mut ipad_states = [[0u32; 5]; 4];
    let mut opad_states = [[0u32; 5]; 4];
    let mut u_blocks = [[0u8; 64]; 4];
    let mut t_acc = [[0u32; 5]; 4];

    for l in 0..4 {
        let mut key_block = [0u8; 64];
        if passwords[l].len() <= 64 {
            key_block[..passwords[l].len()].copy_from_slice(passwords[l]);
        } else {
            use sha1::Digest;
            let digest = sha1::Sha1::digest(passwords[l]);
            key_block[..20].copy_from_slice(&digest);
        }
        ipad_states[l] = sha1_hmac_pad_state(&key_block, 0x36);
        opad_states[l] = sha1_hmac_pad_state(&key_block, 0x5c);

        // Compute U_1 = HMAC(password, salt || BE32(1))
        let mut mac = match HmacSha1::new_from_slice(passwords[l]) {
            Ok(m) => m,
            Err(_) => return false,
        };
        mac.update(salt);
        mac.update(&1u32.to_be_bytes());
        let u1 = mac.finalize().into_bytes();
        let mut blk = [0u8; 64];
        blk[..20].copy_from_slice(&u1);
        blk[20] = 0x80;
        // Total inner message length = 64 (ipad) + 20 (digest) = 84 bytes = 672 bits.
        blk[56..64].copy_from_slice(&672u64.to_be_bytes());
        u_blocks[l] = blk;
        for w in 0..5 {
            t_acc[l][w] =
                u32::from_be_bytes([u1[w * 4], u1[w * 4 + 1], u1[w * 4 + 2], u1[w * 4 + 3]]);
        }
    }

    let mut outer_blocks = [[0u8; 64]; 4];
    for blk in &mut outer_blocks {
        blk[20] = 0x80;
        blk[56..64].copy_from_slice(&672u64.to_be_bytes());
    }

    for _ in 1..iterations {
        let mut inner_states = ipad_states;
        sha1_compress_4x(&mut inner_states, &u_blocks);
        for l in 0..4 {
            for w in 0..5 {
                let b = inner_states[l][w].to_be_bytes();
                outer_blocks[l][w * 4..w * 4 + 4].copy_from_slice(&b);
            }
        }
        let mut outer_states = opad_states;
        sha1_compress_4x(&mut outer_states, &outer_blocks);
        for l in 0..4 {
            for w in 0..5 {
                t_acc[l][w] ^= outer_states[l][w];
                let b = outer_states[l][w].to_be_bytes();
                u_blocks[l][w * 4..w * 4 + 4].copy_from_slice(&b);
            }
        }
    }

    for l in 0..4 {
        for w in 0..5 {
            out[l][w * 4..w * 4 + 4].copy_from_slice(&t_acc[l][w].to_be_bytes());
        }
    }
    true
}

/// Fast PBKDF2-HMAC-SHA1 that clones the pre-keyed HMAC state once per candidate
/// instead of re-deriving ipad/opad on every iteration.
#[must_use]
pub fn pbkdf2_hmac_sha1_fast(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8],
) -> bool {
    let Ok(base_mac) = HmacSha1::new_from_slice(password) else {
        return false;
    };
    let mut written = 0usize;
    let mut block_index = 1u32;
    while written < out.len() {
        let mut mac = base_mac.clone();
        mac.update(salt);
        mac.update(&block_index.to_be_bytes());
        let mut u = mac.finalize().into_bytes();
        let mut t = u;
        for _ in 1..iterations {
            let mut inner = base_mac.clone();
            inner.update(&u);
            u = inner.finalize().into_bytes();
            for i in 0..t.len() {
                t[i] ^= u[i];
            }
        }
        let take = (out.len() - written).min(t.len());
        out[written..written + take].copy_from_slice(&t[..take]);
        written += take;
        block_index = block_index.saturating_add(1);
    }
    true
}

/// Standard IEEE CRC-32 lookup table used by ZipCrypto key schedule.
const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut j = 0;
        while j < 8 {
            if (c & 1) != 0 {
                c = 0xedb8_8320 ^ (c >> 1);
            } else {
                c >>= 1;
            }
            j += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

/// Traditional PKWARE ZipCrypto stream cipher state (APPNOTE §6.1).
#[derive(Clone, Copy)]
pub struct ZipCryptoKeys {
    k0: u32,
    k1: u32,
    k2: u32,
}

impl ZipCryptoKeys {
    #[inline]
    #[must_use]
    pub fn from_password(password: &[u8]) -> Self {
        let mut keys = Self {
            k0: 0x1234_5678,
            k1: 0x2345_6789,
            k2: 0x3456_7890,
        };
        for &b in password {
            keys.update(b);
        }
        keys
    }

    #[inline]
    pub fn update(&mut self, b: u8) {
        self.k0 = (self.k0 >> 8) ^ CRC32_TABLE[((self.k0 ^ u32::from(b)) & 0xff) as usize];
        self.k1 = self
            .k1
            .wrapping_add(self.k0 & 0xff)
            .wrapping_mul(134_775_813)
            .wrapping_add(1);
        let hi = (self.k1 >> 24) as u8;
        self.k2 = (self.k2 >> 8) ^ CRC32_TABLE[((self.k2 ^ u32::from(hi)) & 0xff) as usize];
    }

    #[inline]
    #[must_use]
    pub fn keystream_byte(&self) -> u8 {
        let temp = (self.k2 | 2) as u16;
        ((temp.wrapping_mul(temp ^ 1)) >> 8) as u8
    }

    #[inline]
    pub fn decrypt_byte(&mut self, ct: u8) -> u8 {
        let pt = ct ^ self.keystream_byte();
        self.update(pt);
        pt
    }

    /// Decrypt the 12-byte ZipCrypto header and return the 12th byte (check byte).
    #[inline]
    pub fn decrypt_header(&mut self, header: &[u8; 12]) -> u8 {
        let mut last = 0u8;
        for &ct in header {
            last = self.decrypt_byte(ct);
        }
        last
    }
}

/// Constant-time slice equality check.
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Encode a UTF-8 string into UTF-16LE bytes (used by 7zAES and MS-OFFCRYPTO).
pub fn encode_utf16le_into(s: &str, out: &mut Vec<u8>) {
    out.clear();
    out.reserve(s.len().saturating_mul(2));
    for unit in s.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_encrypt_decrypt_roundtrip_all_key_sizes() {
        let pt = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        // FIPS 197 Appendix C.3 AES-256 vector
        let key256: [u8; 32] = core::array::from_fn(|i| i as u8);
        let c256 = AesCipher::new(&key256).unwrap();
        let ct = c256.encrypt_block(pt);
        assert_eq!(
            ct,
            [
                0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
                0x60, 0x89
            ]
        );
        assert_eq!(c256.decrypt_block(ct), pt);

        // AES-128 & AES-192 roundtrip
        let key128: [u8; 16] = core::array::from_fn(|i| i as u8);
        let c128 = AesCipher::new(&key128).unwrap();
        assert_eq!(c128.decrypt_block(c128.encrypt_block(pt)), pt);
        // FIPS 197 Appendix C.1 AES-128 vector
        assert_eq!(
            c128.encrypt_block(pt),
            [
                0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
                0xc5, 0x5a
            ]
        );

        let key192: [u8; 24] = core::array::from_fn(|i| i as u8);
        let c192 = AesCipher::new(&key192).unwrap();
        assert_eq!(c192.decrypt_block(c192.encrypt_block(pt)), pt);
        // FIPS 197 Appendix C.2 AES-192 vector
        assert_eq!(
            c192.encrypt_block(pt),
            [
                0xdd, 0xa9, 0x7c, 0xa4, 0x86, 0x4c, 0xdf, 0xe0, 0x6e, 0xaf, 0x70, 0xa0, 0xec, 0x0d,
                0x71, 0x91
            ]
        );
    }

    #[test]
    fn rc4_matches_rfc6229_vector() {
        let mut rc4 = Rc4::new(b"Key");
        let mut buf = *b"Plaintext";
        rc4.apply_keystream(&mut buf);
        assert_eq!(buf, [0xbb, 0xf3, 0x16, 0xe8, 0xd9, 0x40, 0xaf, 0x0a, 0xd3]);
    }

    #[test]
    fn pbkdf2_fast_matches_rfc6070() {
        let mut dk = [0u8; 20];
        assert!(pbkdf2_hmac_sha1_fast(b"password", b"salt", 2, &mut dk));
        assert_eq!(
            dk,
            [
                0xea, 0x6c, 0x01, 0x4d, 0xc7, 0x2d, 0x6f, 0x8c, 0xcd, 0x1e, 0xd9, 0x2a, 0xce, 0x1d,
                0x41, 0xf0, 0xd8, 0xde, 0x89, 0x57
            ]
        );
    }

    #[test]
    fn zipcrypto_header_roundtrip() {
        let pw = b"secret";
        let plain_hdr = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0xAB];
        let mut enc_k = ZipCryptoKeys::from_password(pw);
        let mut enc_hdr = [0u8; 12];
        for i in 0..12 {
            enc_hdr[i] = plain_hdr[i] ^ enc_k.keystream_byte();
            enc_k.update(plain_hdr[i]);
        }
        let mut dec_k = ZipCryptoKeys::from_password(pw);
        assert_eq!(dec_k.decrypt_header(&enc_hdr), 0xAB);
    }

    #[test]
    fn sha1_sha256_and_pbkdf2_4x_match_reference() {
        use sha1::Digest as _;

        // SHA-1 4x on single-block padded messages
        let msgs: [&[u8]; 4] = [b"", b"abc", b"password", b"viewpoint-4x-lane"];
        let mut sha1_states = [SHA1_IV; 4];
        let mut blocks = [[0u8; 64]; 4];
        for l in 0..4 {
            blocks[l][..msgs[l].len()].copy_from_slice(msgs[l]);
            blocks[l][msgs[l].len()] = 0x80;
            let bit_len = (msgs[l].len() as u64) * 8;
            blocks[l][56..64].copy_from_slice(&bit_len.to_be_bytes());
        }
        sha1_compress_4x(&mut sha1_states, &blocks);
        for l in 0..4 {
            let mut got = [0u8; 20];
            for w in 0..5 {
                got[w * 4..w * 4 + 4].copy_from_slice(&sha1_states[l][w].to_be_bytes());
            }
            let expected = sha1::Sha1::digest(msgs[l]);
            assert_eq!(&got[..], expected.as_slice(), "sha1_4x mismatch lane {l}");
        }

        // SHA-256 4x on the same single-block padded messages
        let sha256_iv: [u32; 8] = [
            0x6a09_e667,
            0xbb67_ae85,
            0x3c6e_f372,
            0xa54f_f53a,
            0x510e_527f,
            0x9b05_688c,
            0x1f83_d9ab,
            0x5be0_cd19,
        ];
        let mut sha256_states = [sha256_iv; 4];
        sha256_compress_4x(&mut sha256_states, &blocks);
        for l in 0..4 {
            let mut got = [0u8; 32];
            for w in 0..8 {
                got[w * 4..w * 4 + 4].copy_from_slice(&sha256_states[l][w].to_be_bytes());
            }
            let expected = sha2::Sha256::digest(msgs[l]);
            assert_eq!(&got[..], expected.as_slice(), "sha256_4x mismatch lane {l}");
        }

        // PBKDF2-HMAC-SHA1 4x (RFC 6070 + 1000-iteration WinZip AES case)
        let pws: [&[u8]; 4] = [b"password", b"letmein", b"123456", b"ViewPoint!"];
        let mut out_4x = [[0u8; 20]; 4];
        assert!(pbkdf2_hmac_sha1_4x(
            pws,
            b"salt1234salt5678",
            1000,
            &mut out_4x
        ));
        for l in 0..4 {
            let mut expected = [0u8; 20];
            assert!(pbkdf2_hmac_sha1_fast(
                pws[l],
                b"salt1234salt5678",
                1000,
                &mut expected
            ));
            assert_eq!(out_4x[l], expected, "pbkdf2_4x mismatch lane {l}");
        }
    }
}
