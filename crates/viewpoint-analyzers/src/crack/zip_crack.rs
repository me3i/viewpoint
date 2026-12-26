//! Pure-Rust offline password verifier for encrypted ZIP archives.
//!
//! Supports:
//! - **WinZip AES (method 99, extra field `0x9901`)**: AES-128 / AES-192 / AES-256
//!   via PBKDF2-HMAC-SHA1 (1000 iterations), 2-byte password verification early
//!   rejection, and full 10-byte HMAC-SHA1 authentication tag check (zero false positives).
//! - **Traditional PKWARE ZipCrypto**: multi-entry 12-byte header check-byte early
//!   rejection (up to 4 smallest encrypted entries) followed by full CRC-32 and exact
//!   uncompressed length verification for Stored (method 0) and Deflate (method 8)
//!   entries (zero false positives).
//!
//! PKWARE Strong Encryption (general purpose bit flag bit 6) and unsupported ZipCrypto
//! compression methods are honestly reported as `CrackError::UnsupportedCipher`.

#![forbid(unsafe_code)]

use std::io::Read;

use crc32fast::Hasher as Crc32Hasher;
use flate2::read::DeflateDecoder;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

use super::primitives::{ZipCryptoKeys, ct_eq, pbkdf2_hmac_sha1_fast};
use super::types::{CrackError, CrackFormat, CrackTargetInfo, PasswordVerifier};

type HmacSha1 = Hmac<Sha1>;

const MAX_EOCD_SCAN: usize = 65_557;
const MAX_CD_ENTRIES: usize = 4_096;
const MAX_ZIPCRYPTO_CHECKS: usize = 4;
const MAX_ZIPCRYPTO_VERIFY_BYTES: usize = 4 * 1024 * 1024;
const MAX_ZIPCRYPTO_UNCOMP_BYTES: usize = 16 * 1024 * 1024;
const MAX_AES_TARGET_BYTES: usize = 64 * 1024 * 1024;

const PBKDF2_ITERATIONS: u32 = 1_000;
const PW_VERIFY_LEN: usize = 2;
const AUTH_CODE_LEN: usize = 10;
const ZIPCRYPTO_HEADER_LEN: usize = 12;

const FLAG_ENCRYPTED: u16 = 0x0001;
const FLAG_DATA_DESCRIPTOR: u16 = 0x0008;
const FLAG_STRONG_ENCRYPTION: u16 = 0x0040;

const METHOD_STORED: u16 = 0;
const METHOD_DEFLATE: u16 = 8;
const METHOD_WINZIP_AES: u16 = 99;

const EXTRA_ZIP64: u16 = 0x0001;
const EXTRA_WINZIP_AES: u16 = 0x9901;

const SIG_LFH: &[u8; 4] = b"PK\x03\x04";
const SIG_CDH: &[u8; 4] = b"PK\x01\x02";
const SIG_EOCD: &[u8; 4] = b"PK\x05\x06";
const SIG_ZIP64_LOC: &[u8; 4] = b"PK\x06\x07";
const SIG_ZIP64_EOCD: &[u8; 4] = b"PK\x06\x06";

/// Extracted verification target for an encrypted ZIP archive.
#[derive(Debug, Clone)]
pub struct ZipCrackTarget {
    info: CrackTargetInfo,
    kind: ZipTargetKind,
}

#[derive(Debug, Clone)]
enum ZipTargetKind {
    WinZipAes(WinZipAesData),
    ZipCrypto(ZipCryptoData),
}

#[derive(Debug, Clone)]
struct WinZipAesData {
    salt: Vec<u8>,
    key_len: usize,
    pw_verify: [u8; PW_VERIFY_LEN],
    ciphertext: Vec<u8>,
    auth_code: [u8; AUTH_CODE_LEN],
}

#[derive(Debug, Clone)]
struct ZipCryptoCheck {
    header: [u8; ZIPCRYPTO_HEADER_LEN],
    check_byte: u8,
}

#[derive(Debug, Clone)]
struct ZipCryptoData {
    /// Up to 4 smallest encrypted ZipCrypto entries for fast header check-byte rejection.
    /// `checks[0]` is always the primary verifiable entry used for CRC-32 confirmation.
    checks: Vec<ZipCryptoCheck>,
    primary_method: u16,
    primary_payload: Vec<u8>,
    primary_crc32: u32,
    primary_uncomp_size: u64,
}

struct CentralDirectoryInfo {
    cd_offset: usize,
    cd_size: usize,
    eocd_offset: usize,
    total_entries: u64,
}

struct AesCandidate {
    strength: u8,
    salt_len: usize,
    key_len: usize,
    payload_start: usize,
    payload_end: usize,
    ct_len: usize,
}

struct ZipCryptoCandidate {
    method: u16,
    header: [u8; ZIPCRYPTO_HEADER_LEN],
    check_byte: u8,
    payload_start: usize,
    payload_end: usize,
    crc32: u32,
    uncomp_size: u64,
    verifiable: bool,
}

struct ZipCryptoReader<'a> {
    keys: ZipCryptoKeys,
    src: &'a [u8],
    pos: usize,
}

impl Read for ZipCryptoReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let remaining = self.src.len().saturating_sub(self.pos);
        let n = out.len().min(remaining);
        for (dst, &ct) in out[..n].iter_mut().zip(&self.src[self.pos..self.pos + n]) {
            *dst = self.keys.decrypt_byte(ct);
        }
        self.pos += n;
        Ok(n)
    }
}

impl ZipCrackTarget {
    /// Inspect raw ZIP archive bytes and build a lock-free password verifier for the
    /// best supported encrypted entry.
    pub fn from_bytes(data: &[u8]) -> Result<Self, CrackError> {
        let cd = find_central_directory(data)?;
        let cd_end = cd
            .cd_offset
            .checked_add(cd.cd_size)
            .filter(|&end| end <= cd.eocd_offset && end <= data.len())
            .ok_or_else(|| {
                CrackError::Malformed("ZIP Central Directory range is out of bounds".to_string())
            })?;

        let max_entries = usize::try_from(cd.total_entries)
            .unwrap_or(MAX_CD_ENTRIES)
            .min(MAX_CD_ENTRIES);

        let mut best_aes: Option<AesCandidate> = None;
        let mut zipcrypto_entries: Vec<ZipCryptoCandidate> = Vec::new();
        let mut encrypted_count = 0usize;
        let mut first_unsupported: Option<String> = None;
        let mut first_malformed: Option<String> = None;

        let mut pos = cd.cd_offset;
        let mut seen = 0usize;
        while seen < max_entries && pos < cd_end {
            let Some(sig) = data.get(pos..pos + 4) else {
                break;
            };
            if sig != SIG_CDH {
                return Err(CrackError::Malformed(format!(
                    "invalid Central Directory header signature at offset {pos}"
                )));
            }
            let Some(hdr_end) = pos.checked_add(46).filter(|&v| v <= cd_end) else {
                return Err(CrackError::Malformed(format!(
                    "truncated Central Directory header at offset {pos}"
                )));
            };

            let flags = read_u16(data, pos + 8).unwrap_or(0);
            let method = read_u16(data, pos + 10).unwrap_or(0);
            let dos_time = read_u16(data, pos + 12).unwrap_or(0);
            let crc32 = read_u32(data, pos + 16).unwrap_or(0);
            let comp_size_32 = read_u32(data, pos + 20).unwrap_or(0);
            let uncomp_size_32 = read_u32(data, pos + 24).unwrap_or(0);
            let name_len = usize::from(read_u16(data, pos + 28).unwrap_or(0));
            let extra_len = usize::from(read_u16(data, pos + 30).unwrap_or(0));
            let comment_len = usize::from(read_u16(data, pos + 32).unwrap_or(0));
            let local_off_32 = read_u32(data, pos + 42).unwrap_or(0);

            let name_end = hdr_end
                .checked_add(name_len)
                .filter(|&v| v <= cd_end)
                .ok_or_else(|| {
                    CrackError::Malformed(format!(
                        "truncated Central Directory filename at offset {pos}"
                    ))
                })?;
            let extra_end = name_end
                .checked_add(extra_len)
                .filter(|&v| v <= cd_end)
                .ok_or_else(|| {
                    CrackError::Malformed(format!(
                        "truncated Central Directory extra field at offset {pos}"
                    ))
                })?;
            let entry_end = extra_end
                .checked_add(comment_len)
                .filter(|&v| v <= cd_end)
                .ok_or_else(|| {
                    CrackError::Malformed(format!(
                        "truncated Central Directory comment at offset {pos}"
                    ))
                })?;

            let name = &data[hdr_end..name_end];
            let cd_extra = &data[name_end..extra_end];
            pos = entry_end;
            seen += 1;

            // Skip directory entries.
            if name.ends_with(b"/") || name.ends_with(b"\\") {
                continue;
            }
            if (flags & FLAG_ENCRYPTED) == 0 {
                continue;
            }
            encrypted_count += 1;

            if (flags & FLAG_STRONG_ENCRYPTION) != 0 {
                first_unsupported.get_or_insert_with(|| {
                    "PKWARE Strong Encryption (flag bit 6) is not supported".to_string()
                });
                continue;
            }

            // Resolve Zip64 sentinel values from extra field 0x0001 when present.
            let need_uncomp = uncomp_size_32 == u32::MAX;
            let need_comp = comp_size_32 == u32::MAX;
            let need_local_off = local_off_32 == u32::MAX;
            let (uncomp_size, comp_size, local_off_u64) =
                if need_uncomp || need_comp || need_local_off {
                    match parse_zip64_extra(cd_extra, need_uncomp, need_comp, need_local_off) {
                        Ok((z_uncomp, z_comp, z_off)) => (
                            z_uncomp.unwrap_or(u64::from(uncomp_size_32)),
                            z_comp.unwrap_or(u64::from(comp_size_32)),
                            z_off.unwrap_or(u64::from(local_off_32)),
                        ),
                        Err(CrackError::Malformed(msg)) => {
                            first_malformed.get_or_insert(msg);
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                } else {
                    (
                        u64::from(uncomp_size_32),
                        u64::from(comp_size_32),
                        u64::from(local_off_32),
                    )
                };

            let Ok(local_off) = usize::try_from(local_off_u64) else {
                first_malformed
                    .get_or_insert_with(|| "local file header offset out of range".to_string());
                continue;
            };
            let Ok(comp_len) = usize::try_from(comp_size) else {
                first_unsupported.get_or_insert_with(|| {
                    "encrypted ZIP entry exceeds platform size limit".to_string()
                });
                continue;
            };

            let (lfh_extra, data_start) = match parse_local_header(data, local_off) {
                Ok(v) => v,
                Err(msg) => {
                    first_malformed.get_or_insert(msg);
                    continue;
                }
            };
            let Some(data_end) = data_start
                .checked_add(comp_len)
                .filter(|&v| v <= data.len())
            else {
                first_malformed
                    .get_or_insert_with(|| "truncated encrypted ZIP entry payload".to_string());
                continue;
            };

            if method == METHOD_WINZIP_AES {
                let Some((strength, _actual_method)) =
                    parse_aes_extra(lfh_extra).or_else(|| parse_aes_extra(cd_extra))
                else {
                    first_malformed.get_or_insert_with(|| {
                        "missing or invalid WinZip AES extra field (0x9901)".to_string()
                    });
                    continue;
                };
                let (salt_len, key_len) = match strength {
                    1 => (8usize, 16usize),
                    2 => (12usize, 24usize),
                    3 => (16usize, 32usize),
                    _ => {
                        first_unsupported.get_or_insert_with(|| {
                            format!("unsupported WinZip AES strength ({strength})")
                        });
                        continue;
                    }
                };
                let min_overhead = salt_len + PW_VERIFY_LEN + AUTH_CODE_LEN;
                if comp_len < min_overhead {
                    first_malformed
                        .get_or_insert_with(|| "truncated WinZip AES entry payload".to_string());
                    continue;
                }
                let ct_len = comp_len - min_overhead;
                if ct_len > MAX_AES_TARGET_BYTES {
                    first_unsupported.get_or_insert_with(|| {
                        format!(
                            "WinZip AES entry ciphertext ({ct_len} bytes) exceeds {} MiB verification limit",
                            MAX_AES_TARGET_BYTES / (1024 * 1024)
                        )
                    });
                    continue;
                }
                let replace = best_aes
                    .as_ref()
                    .is_none_or(|current| ct_len < current.ct_len);
                if replace {
                    best_aes = Some(AesCandidate {
                        strength,
                        salt_len,
                        key_len,
                        payload_start: data_start,
                        payload_end: data_end,
                        ct_len,
                    });
                }
            } else {
                if comp_len < ZIPCRYPTO_HEADER_LEN {
                    first_malformed
                        .get_or_insert_with(|| "truncated ZipCrypto encryption header".to_string());
                    continue;
                }
                let mut header = [0u8; ZIPCRYPTO_HEADER_LEN];
                header.copy_from_slice(&data[data_start..data_start + ZIPCRYPTO_HEADER_LEN]);
                let check_byte = if (flags & FLAG_DATA_DESCRIPTOR) != 0 {
                    ((dos_time >> 8) & 0xff) as u8
                } else {
                    ((crc32 >> 24) & 0xff) as u8
                };
                let payload_start = data_start + ZIPCRYPTO_HEADER_LEN;
                let payload_len = data_end - payload_start;

                let verifiable = match method {
                    METHOD_STORED => {
                        if payload_len > MAX_ZIPCRYPTO_VERIFY_BYTES {
                            first_unsupported.get_or_insert_with(|| {
                                format!(
                                    "ZipCrypto entry ({payload_len} bytes) exceeds {} MiB verification limit",
                                    MAX_ZIPCRYPTO_VERIFY_BYTES / (1024 * 1024)
                                )
                            });
                            false
                        } else if payload_len as u64 != uncomp_size {
                            first_malformed.get_or_insert_with(|| {
                                "Stored ZipCrypto entry size does not match uncompressed size"
                                    .to_string()
                            });
                            false
                        } else {
                            true
                        }
                    }
                    METHOD_DEFLATE => {
                        if payload_len > MAX_ZIPCRYPTO_VERIFY_BYTES {
                            first_unsupported.get_or_insert_with(|| {
                                format!(
                                    "ZipCrypto entry ({payload_len} bytes) exceeds {} MiB verification limit",
                                    MAX_ZIPCRYPTO_VERIFY_BYTES / (1024 * 1024)
                                )
                            });
                            false
                        } else if uncomp_size > MAX_ZIPCRYPTO_UNCOMP_BYTES as u64 {
                            first_unsupported.get_or_insert_with(|| {
                                format!(
                                    "ZipCrypto Deflate entry ({uncomp_size} bytes uncompressed) exceeds {} MiB verification limit",
                                    MAX_ZIPCRYPTO_UNCOMP_BYTES / (1024 * 1024)
                                )
                            });
                            false
                        } else {
                            true
                        }
                    }
                    other => {
                        first_unsupported.get_or_insert_with(|| {
                            format!(
                                "ZipCrypto with compression method {other} cannot be verified without decompression"
                            )
                        });
                        false
                    }
                };

                zipcrypto_entries.push(ZipCryptoCandidate {
                    method,
                    header,
                    check_byte,
                    payload_start,
                    payload_end: data_end,
                    crc32,
                    uncomp_size,
                    verifiable,
                });
            }
        }

        if let Some(aes) = best_aes {
            let payload = &data[aes.payload_start..aes.payload_end];
            let salt = payload[..aes.salt_len].to_vec();
            let mut pw_verify = [0u8; PW_VERIFY_LEN];
            pw_verify.copy_from_slice(&payload[aes.salt_len..aes.salt_len + PW_VERIFY_LEN]);
            let ct_start = aes.salt_len + PW_VERIFY_LEN;
            let ct_end = payload.len() - AUTH_CODE_LEN;
            let ciphertext = payload[ct_start..ct_end].to_vec();
            let mut auth_code = [0u8; AUTH_CODE_LEN];
            auth_code.copy_from_slice(&payload[ct_end..]);

            let cipher_name = match aes.strength {
                1 => "WinZip AES-128",
                2 => "WinZip AES-192",
                _ => "WinZip AES-256",
            };
            return Ok(Self {
                info: CrackTargetInfo {
                    format: CrackFormat::Zip,
                    cipher: cipher_name.to_string(),
                    supported: true,
                    unsupported_reason: None,
                },
                kind: ZipTargetKind::WinZipAes(WinZipAesData {
                    salt,
                    key_len: aes.key_len,
                    pw_verify,
                    ciphertext,
                    auth_code,
                }),
            });
        }

        // Prefer smallest non-empty verifiable ZipCrypto entry as the primary CRC-32 verifier.
        if let Some(primary_idx) = zipcrypto_entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.verifiable)
            .min_by_key(|(_, entry)| {
                let len = entry.payload_end - entry.payload_start;
                (len == 0, len)
            })
            .map(|(idx, _)| idx)
        {
            let primary = zipcrypto_entries.swap_remove(primary_idx);
            let mut checks = Vec::with_capacity(MAX_ZIPCRYPTO_CHECKS);
            checks.push(ZipCryptoCheck {
                header: primary.header,
                check_byte: primary.check_byte,
            });
            // Sort remaining ZipCrypto entries by smallest payload to add up to 3 extra check bytes.
            zipcrypto_entries.sort_by_key(|entry| entry.payload_end - entry.payload_start);
            for entry in zipcrypto_entries.into_iter().take(MAX_ZIPCRYPTO_CHECKS - 1) {
                checks.push(ZipCryptoCheck {
                    header: entry.header,
                    check_byte: entry.check_byte,
                });
            }
            let primary_payload = data[primary.payload_start..primary.payload_end].to_vec();
            let method_label = match primary.method {
                METHOD_STORED => "ZipCrypto (Stored)",
                METHOD_DEFLATE => "ZipCrypto (Deflate)",
                _ => "ZipCrypto",
            };
            return Ok(Self {
                info: CrackTargetInfo {
                    format: CrackFormat::Zip,
                    cipher: method_label.to_string(),
                    supported: true,
                    unsupported_reason: None,
                },
                kind: ZipTargetKind::ZipCrypto(ZipCryptoData {
                    checks,
                    primary_method: primary.method,
                    primary_payload,
                    primary_crc32: primary.crc32,
                    primary_uncomp_size: primary.uncomp_size,
                }),
            });
        }

        if encrypted_count == 0 {
            Err(CrackError::NotEncrypted)
        } else if let Some(reason) = first_unsupported {
            Err(CrackError::UnsupportedCipher(reason))
        } else if let Some(reason) = first_malformed {
            Err(CrackError::Malformed(reason))
        } else {
            Err(CrackError::NotEncrypted)
        }
    }
}

impl PasswordVerifier for ZipCrackTarget {
    fn info(&self) -> &CrackTargetInfo {
        &self.info
    }

    fn verify(&self, password: &str) -> bool {
        match &self.kind {
            ZipTargetKind::WinZipAes(aes) => verify_winzip_aes(aes, password),
            ZipTargetKind::ZipCrypto(zc) => verify_zipcrypto(zc, password),
        }
    }
}

fn verify_winzip_aes(aes: &WinZipAesData, password: &str) -> bool {
    let dk_len = 2 * aes.key_len + PW_VERIFY_LEN;
    let mut dk = [0u8; 66];
    let Some(dk_slice) = dk.get_mut(..dk_len) else {
        return false;
    };
    if !pbkdf2_hmac_sha1_fast(password.as_bytes(), &aes.salt, PBKDF2_ITERATIONS, dk_slice) {
        return false;
    }
    let derived_verify = &dk_slice[2 * aes.key_len..dk_len];
    if !ct_eq(derived_verify, &aes.pw_verify) {
        return false;
    }
    let mac_key = &dk_slice[aes.key_len..2 * aes.key_len];
    let Ok(mut mac) = HmacSha1::new_from_slice(mac_key) else {
        return false;
    };
    mac.update(&aes.ciphertext);
    let tag = mac.finalize().into_bytes();
    ct_eq(&tag[..AUTH_CODE_LEN], &aes.auth_code)
}

fn verify_zipcrypto(zc: &ZipCryptoData, password: &str) -> bool {
    let Some(primary) = zc.checks.first() else {
        return false;
    };
    let base_keys = ZipCryptoKeys::from_password(password.as_bytes());
    let mut primary_keys = base_keys;
    if primary_keys.decrypt_header(&primary.header) != primary.check_byte {
        return false;
    }
    for check in &zc.checks[1..] {
        let mut keys = base_keys;
        if keys.decrypt_header(&check.header) != check.check_byte {
            return false;
        }
    }

    match zc.primary_method {
        METHOD_STORED => {
            if zc.primary_payload.len() as u64 != zc.primary_uncomp_size {
                return false;
            }
            let mut hasher = Crc32Hasher::new();
            let mut buf = [0u8; 4096];
            let mut off = 0usize;
            while off < zc.primary_payload.len() {
                let n = (zc.primary_payload.len() - off).min(buf.len());
                for (dst, &ct) in buf[..n].iter_mut().zip(&zc.primary_payload[off..off + n]) {
                    *dst = primary_keys.decrypt_byte(ct);
                }
                hasher.update(&buf[..n]);
                off += n;
            }
            hasher.finalize() == zc.primary_crc32
        }
        METHOD_DEFLATE => {
            let reader = ZipCryptoReader {
                keys: primary_keys,
                src: &zc.primary_payload,
                pos: 0,
            };
            let cap = zc.primary_uncomp_size.saturating_add(1);
            let mut decoder = DeflateDecoder::new(reader).take(cap);
            let mut hasher = Crc32Hasher::new();
            let mut buf = [0u8; 8192];
            let mut total_out = 0u64;
            loop {
                match decoder.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        total_out = total_out.saturating_add(n as u64);
                        if total_out > zc.primary_uncomp_size {
                            return false;
                        }
                        hasher.update(&buf[..n]);
                    }
                    Err(_) => return false,
                }
            }
            total_out == zc.primary_uncomp_size && hasher.finalize() == zc.primary_crc32
        }
        _ => false,
    }
}

fn find_central_directory(data: &[u8]) -> Result<CentralDirectoryInfo, CrackError> {
    if data.len() < 22 {
        return Err(CrackError::Malformed(
            "ZIP archive too small for End of Central Directory".to_string(),
        ));
    }
    let start = data.len() - 22;
    let min_pos = data.len().saturating_sub(MAX_EOCD_SCAN);
    let mut eocd_off = None;
    for pos in (min_pos..=start).rev() {
        if data.get(pos..pos + 4) == Some(SIG_EOCD.as_slice()) {
            let Some(comment_len) = read_u16(data, pos + 20).map(usize::from) else {
                continue;
            };
            if pos.checked_add(22).and_then(|v| v.checked_add(comment_len)) == Some(data.len()) {
                eocd_off = Some(pos);
                break;
            }
        }
    }
    let Some(eocd_off) = eocd_off else {
        return Err(CrackError::Malformed(
            "missing or invalid ZIP End of Central Directory".to_string(),
        ));
    };

    let total_entries_16 = read_u16(data, eocd_off + 10)
        .ok_or_else(|| CrackError::Malformed("truncated ZIP EOCD".to_string()))?;
    let cd_size_32 = read_u32(data, eocd_off + 12)
        .ok_or_else(|| CrackError::Malformed("truncated ZIP EOCD".to_string()))?;
    let cd_off_32 = read_u32(data, eocd_off + 16)
        .ok_or_else(|| CrackError::Malformed("truncated ZIP EOCD".to_string()))?;

    // Check for Zip64 EOCD Locator immediately preceding EOCD.
    let has_zip64_loc =
        eocd_off >= 20 && data.get(eocd_off - 20..eocd_off - 16) == Some(SIG_ZIP64_LOC.as_slice());

    if has_zip64_loc {
        let loc_off = eocd_off - 20;
        let z64_off_u64 = read_u64(data, loc_off + 8)
            .ok_or_else(|| CrackError::Malformed("truncated Zip64 EOCD locator".to_string()))?;
        let z64_off = usize::try_from(z64_off_u64)
            .map_err(|_| CrackError::Malformed("Zip64 EOCD offset out of range".to_string()))?;
        let z64_fixed_end = z64_off
            .checked_add(56)
            .filter(|&v| v <= loc_off)
            .ok_or_else(|| CrackError::Malformed("Zip64 EOCD out of bounds".to_string()))?;
        if data.get(z64_off..z64_off + 4) != Some(SIG_ZIP64_EOCD.as_slice()) {
            return Err(CrackError::Malformed(
                "invalid Zip64 EOCD signature".to_string(),
            ));
        }
        let rec_size = read_u64(data, z64_off + 4)
            .ok_or_else(|| CrackError::Malformed("truncated Zip64 EOCD".to_string()))?;
        if rec_size < 44 {
            return Err(CrackError::Malformed(
                "invalid Zip64 EOCD record size".to_string(),
            ));
        }
        let rec_size_usize = usize::try_from(rec_size)
            .map_err(|_| CrackError::Malformed("Zip64 EOCD record size overflow".to_string()))?;
        let _rec_end = z64_off
            .checked_add(12)
            .and_then(|v| v.checked_add(rec_size_usize))
            .filter(|&v| v <= loc_off && v >= z64_fixed_end)
            .ok_or_else(|| {
                CrackError::Malformed("Zip64 EOCD exceeds archive bounds".to_string())
            })?;

        let total_entries = read_u64(data, z64_off + 32)
            .ok_or_else(|| CrackError::Malformed("truncated Zip64 EOCD".to_string()))?;
        let cd_size_u64 = read_u64(data, z64_off + 40)
            .ok_or_else(|| CrackError::Malformed("truncated Zip64 EOCD".to_string()))?;
        let cd_off_u64 = read_u64(data, z64_off + 48)
            .ok_or_else(|| CrackError::Malformed("truncated Zip64 EOCD".to_string()))?;

        let cd_offset = usize::try_from(cd_off_u64).map_err(|_| {
            CrackError::Malformed("Zip64 Central Directory offset out of range".to_string())
        })?;
        let cd_size = usize::try_from(cd_size_u64).map_err(|_| {
            CrackError::Malformed("Zip64 Central Directory size out of range".to_string())
        })?;
        return Ok(CentralDirectoryInfo {
            cd_offset,
            cd_size,
            eocd_offset: z64_off,
            total_entries,
        });
    }

    if total_entries_16 == u16::MAX || cd_size_32 == u32::MAX || cd_off_32 == u32::MAX {
        return Err(CrackError::Malformed(
            "Zip64 sentinel encountered without Zip64 EOCD locator".to_string(),
        ));
    }

    let cd_offset = usize::try_from(cd_off_32)
        .map_err(|_| CrackError::Malformed("Central Directory offset out of range".to_string()))?;
    let cd_size = usize::try_from(cd_size_32)
        .map_err(|_| CrackError::Malformed("Central Directory size out of range".to_string()))?;

    Ok(CentralDirectoryInfo {
        cd_offset,
        cd_size,
        eocd_offset: eocd_off,
        total_entries: u64::from(total_entries_16),
    })
}

fn parse_local_header(data: &[u8], local_off: usize) -> Result<(&[u8], usize), String> {
    let hdr_end = local_off
        .checked_add(30)
        .filter(|&v| v <= data.len())
        .ok_or_else(|| "truncated ZIP local file header".to_string())?;
    if data.get(local_off..local_off + 4) != Some(SIG_LFH.as_slice()) {
        return Err("invalid ZIP local file header signature".to_string());
    }
    let name_len = usize::from(read_u16(data, local_off + 26).unwrap_or(0));
    let extra_len = usize::from(read_u16(data, local_off + 28).unwrap_or(0));
    let extra_start = hdr_end
        .checked_add(name_len)
        .filter(|&v| v <= data.len())
        .ok_or_else(|| "truncated ZIP local file header filename".to_string())?;
    let data_start = extra_start
        .checked_add(extra_len)
        .filter(|&v| v <= data.len())
        .ok_or_else(|| "truncated ZIP local file header extra field".to_string())?;
    Ok((&data[extra_start..data_start], data_start))
}

type Zip64ExtraFields = (Option<u64>, Option<u64>, Option<u64>);

fn parse_zip64_extra(
    extra: &[u8],
    need_uncomp: bool,
    need_comp: bool,
    need_local_off: bool,
) -> Result<Zip64ExtraFields, CrackError> {
    let mut off = 0usize;
    while off + 4 <= extra.len() {
        let Some(tag) = read_u16(extra, off) else {
            break;
        };
        let Some(len) = read_u16(extra, off + 2).map(usize::from) else {
            break;
        };
        let Some(field_start) = off.checked_add(4) else {
            break;
        };
        let Some(field_end) = field_start.checked_add(len).filter(|&v| v <= extra.len()) else {
            break;
        };
        if tag == EXTRA_ZIP64 {
            let field = &extra[field_start..field_end];
            let mut cur = 0usize;
            let uncomp = if need_uncomp {
                let v = read_u64(field, cur).ok_or_else(|| {
                    CrackError::Malformed("truncated Zip64 uncompressed size".to_string())
                })?;
                cur += 8;
                Some(v)
            } else {
                None
            };
            let comp = if need_comp {
                let v = read_u64(field, cur).ok_or_else(|| {
                    CrackError::Malformed("truncated Zip64 compressed size".to_string())
                })?;
                cur += 8;
                Some(v)
            } else {
                None
            };
            let local_off = if need_local_off {
                let v = read_u64(field, cur).ok_or_else(|| {
                    CrackError::Malformed("truncated Zip64 local header offset".to_string())
                })?;
                Some(v)
            } else {
                None
            };
            return Ok((uncomp, comp, local_off));
        }
        off = field_end;
    }
    Err(CrackError::Malformed(
        "missing Zip64 extended information extra field (0x0001)".to_string(),
    ))
}

/// Parse the WinZip AES extra field (`0x9901`). Returns `(strength, actual_method)`.
fn parse_aes_extra(extra: &[u8]) -> Option<(u8, u16)> {
    let mut off = 0usize;
    while off + 4 <= extra.len() {
        let tag = read_u16(extra, off)?;
        let len = usize::from(read_u16(extra, off + 2)?);
        let field_start = off.checked_add(4)?;
        let field_end = field_start.checked_add(len).filter(|&v| v <= extra.len())?;
        if tag == EXTRA_WINZIP_AES && len >= 7 {
            let field = &extra[field_start..field_end];
            if &field[2..4] == b"AE" {
                let strength = field[4];
                let method = u16::from_le_bytes([field[5], field[6]]);
                return Some((strength, method));
            }
        }
        off = field_end;
    }
    None
}

#[inline]
fn read_u16(data: &[u8], off: usize) -> Option<u16> {
    let bytes = data.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

#[inline]
fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    let bytes = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

#[inline]
fn read_u64(data: &[u8], off: usize) -> Option<u64> {
    let bytes = data.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::DeflateEncoder;

    use super::*;
    use crate::crack::primitives::AesCipher;

    fn assert_send_sync<T: Send + Sync>() {}

    struct TestEntry {
        name: Vec<u8>,
        flags: u16,
        method: u16,
        dos_time: u16,
        crc32: u32,
        uncomp_size: u64,
        lfh_extra: Vec<u8>,
        cd_extra: Vec<u8>,
        payload: Vec<u8>,
        zero_lfh_descriptor_fields: bool,
    }

    fn build_zip(entries: &[TestEntry]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd_records = Vec::new();

        for entry in entries {
            let local_off = out.len() as u32;
            let comp_size = entry.payload.len() as u32;
            let (lfh_crc, lfh_comp, lfh_uncomp) = if entry.zero_lfh_descriptor_fields {
                (0u32, 0u32, 0u32)
            } else {
                (entry.crc32, comp_size, entry.uncomp_size as u32)
            };

            out.extend_from_slice(SIG_LFH);
            out.extend_from_slice(&51u16.to_le_bytes()); // version needed
            out.extend_from_slice(&entry.flags.to_le_bytes());
            out.extend_from_slice(&entry.method.to_le_bytes());
            out.extend_from_slice(&entry.dos_time.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // dos date
            out.extend_from_slice(&lfh_crc.to_le_bytes());
            out.extend_from_slice(&lfh_comp.to_le_bytes());
            out.extend_from_slice(&lfh_uncomp.to_le_bytes());
            out.extend_from_slice(&(entry.name.len() as u16).to_le_bytes());
            out.extend_from_slice(&(entry.lfh_extra.len() as u16).to_le_bytes());
            out.extend_from_slice(&entry.name);
            out.extend_from_slice(&entry.lfh_extra);
            out.extend_from_slice(&entry.payload);

            cd_records.push((local_off, entry));
        }

        let cd_offset = out.len() as u32;
        for (local_off, entry) in cd_records {
            out.extend_from_slice(SIG_CDH);
            out.extend_from_slice(&51u16.to_le_bytes()); // version made by
            out.extend_from_slice(&51u16.to_le_bytes()); // version needed
            out.extend_from_slice(&entry.flags.to_le_bytes());
            out.extend_from_slice(&entry.method.to_le_bytes());
            out.extend_from_slice(&entry.dos_time.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // dos date
            out.extend_from_slice(&entry.crc32.to_le_bytes());
            out.extend_from_slice(&(entry.payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&(entry.uncomp_size as u32).to_le_bytes());
            out.extend_from_slice(&(entry.name.len() as u16).to_le_bytes());
            out.extend_from_slice(&(entry.cd_extra.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // comment len
            out.extend_from_slice(&0u16.to_le_bytes()); // disk start
            out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            out.extend_from_slice(&local_off.to_le_bytes());
            out.extend_from_slice(&entry.name);
            out.extend_from_slice(&entry.cd_extra);
        }
        let cd_size = (out.len() as u32) - cd_offset;
        let count = entries.len() as u16;

        out.extend_from_slice(SIG_EOCD);
        out.extend_from_slice(&0u16.to_le_bytes()); // disk num
        out.extend_from_slice(&0u16.to_le_bytes()); // cd disk num
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len
        out
    }

    fn make_winzip_aes_entry(
        name: &[u8],
        plaintext: &[u8],
        password: &str,
        strength: u8,
        salt_seed: u8,
    ) -> TestEntry {
        let (salt_len, key_len) = match strength {
            1 => (8usize, 16usize),
            2 => (12usize, 24usize),
            3 => (16usize, 32usize),
            _ => panic!("invalid strength"),
        };
        let salt: Vec<u8> = (0..salt_len)
            .map(|i| salt_seed.wrapping_add(i as u8))
            .collect();
        let dk_len = 2 * key_len + PW_VERIFY_LEN;
        let mut dk = [0u8; 66];
        assert!(pbkdf2_hmac_sha1_fast(
            password.as_bytes(),
            &salt,
            PBKDF2_ITERATIONS,
            &mut dk[..dk_len]
        ));
        let cipher = AesCipher::new(&dk[..key_len]).unwrap();
        let mut ct = plaintext.to_vec();
        for (counter, chunk) in (1u128..).zip(ct.chunks_mut(16)) {
            let ks = cipher.encrypt_block(counter.to_le_bytes());
            for (p, &k) in chunk.iter_mut().zip(ks.iter()) {
                *p ^= k;
            }
        }
        let mut mac = HmacSha1::new_from_slice(&dk[key_len..2 * key_len]).unwrap();
        mac.update(&ct);
        let auth = mac.finalize().into_bytes();

        let mut payload = Vec::new();
        payload.extend_from_slice(&salt);
        payload.extend_from_slice(&dk[2 * key_len..dk_len]);
        payload.extend_from_slice(&ct);
        payload.extend_from_slice(&auth[..AUTH_CODE_LEN]);

        let extra = vec![
            0x01, 0x99, 0x07, 0x00, 0x02, 0x00, b'A', b'E', strength, 0x00, 0x00,
        ];
        TestEntry {
            name: name.to_vec(),
            flags: FLAG_ENCRYPTED,
            method: METHOD_WINZIP_AES,
            dos_time: 0,
            crc32: 0, // AE-2 omits CRC-32
            uncomp_size: plaintext.len() as u64,
            lfh_extra: extra.clone(),
            cd_extra: extra,
            payload,
            zero_lfh_descriptor_fields: false,
        }
    }

    fn make_zipcrypto_entry(
        name: &[u8],
        plaintext: &[u8],
        password: &str,
        deflate: bool,
        use_data_descriptor: bool,
        dos_time: u16,
    ) -> TestEntry {
        let crc32 = crc32fast::hash(plaintext);
        let (method, compressed) = if deflate {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            enc.write_all(plaintext).unwrap();
            (METHOD_DEFLATE, enc.finish().unwrap())
        } else {
            (METHOD_STORED, plaintext.to_vec())
        };
        let flags = if use_data_descriptor {
            FLAG_ENCRYPTED | FLAG_DATA_DESCRIPTOR
        } else {
            FLAG_ENCRYPTED
        };
        let check_byte = if use_data_descriptor {
            ((dos_time >> 8) & 0xff) as u8
        } else {
            ((crc32 >> 24) & 0xff) as u8
        };

        let mut keys = ZipCryptoKeys::from_password(password.as_bytes());
        let plain_hdr = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, check_byte];
        let mut payload = Vec::with_capacity(12 + compressed.len());
        for &b in &plain_hdr {
            payload.push(b ^ keys.keystream_byte());
            keys.update(b);
        }
        for &b in &compressed {
            payload.push(b ^ keys.keystream_byte());
            keys.update(b);
        }

        TestEntry {
            name: name.to_vec(),
            flags,
            method,
            dos_time,
            crc32,
            uncomp_size: plaintext.len() as u64,
            lfh_extra: Vec::new(),
            cd_extra: Vec::new(),
            payload,
            zero_lfh_descriptor_fields: use_data_descriptor,
        }
    }

    #[test]
    fn target_is_send_and_sync() {
        assert_send_sync::<ZipCrackTarget>();
    }

    #[test]
    fn verifies_winzip_aes_128_192_256_and_picks_smallest() {
        for (strength, label) in [
            (1u8, "WinZip AES-128"),
            (2u8, "WinZip AES-192"),
            (3u8, "WinZip AES-256"),
        ] {
            let big = make_winzip_aes_entry(b"big.bin", &[0x55; 256], "hunter2", strength, 0x10);
            let small = make_winzip_aes_entry(b"small.txt", b"hi", "hunter2", strength, 0x20);
            let zip = build_zip(&[big, small]);
            let target = ZipCrackTarget::from_bytes(&zip).unwrap();
            assert_eq!(target.info().format, CrackFormat::Zip);
            assert_eq!(target.info().cipher, label);
            assert!(target.info().supported);
            assert!(target.verify("hunter2"));
            assert!(!target.verify("hunter3"));
            assert!(!target.verify(""));
            if let ZipTargetKind::WinZipAes(aes) = &target.kind {
                assert_eq!(aes.ciphertext.len(), 2);
            } else {
                panic!("expected WinZipAes target");
            }
        }
    }

    #[test]
    fn verifies_zipcrypto_stored_and_deflate_both_check_bytes() {
        // Stored, bit 3 = 0 (CRC check byte)
        let e1 = make_zipcrypto_entry(b"s.txt", b"hello zipcrypto stored", "pw1", false, false, 0);
        let z1 = build_zip(&[e1]);
        let t1 = ZipCrackTarget::from_bytes(&z1).unwrap();
        assert_eq!(t1.info().cipher, "ZipCrypto (Stored)");
        assert!(t1.verify("pw1"));
        assert!(!t1.verify("pw2"));

        // Deflate, bit 3 = 0 (CRC check byte)
        let plaintext = b"repeating deflate payload repeating deflate payload 12345";
        let e2 = make_zipcrypto_entry(b"d.txt", plaintext, "pw2", true, false, 0);
        let z2 = build_zip(&[e2]);
        let t2 = ZipCrackTarget::from_bytes(&z2).unwrap();
        assert_eq!(t2.info().cipher, "ZipCrypto (Deflate)");
        assert!(t2.verify("pw2"));
        assert!(!t2.verify("pw1"));

        // Deflate, bit 3 = 1 (mod-time check byte, LFH fields zeroed)
        let e3 = make_zipcrypto_entry(b"dd.txt", plaintext, "pw3", true, true, 0xAB12);
        let z3 = build_zip(&[e3]);
        let t3 = ZipCrackTarget::from_bytes(&z3).unwrap();
        assert_eq!(t3.info().cipher, "ZipCrypto (Deflate)");
        assert!(t3.verify("pw3"));
        assert!(!t3.verify("wrong"));
    }

    #[test]
    fn rejects_zipcrypto_check_byte_collision_via_crc32() {
        let entry = make_zipcrypto_entry(
            b"flag.txt",
            b"FLAG{no_false_positive}",
            "secret",
            false,
            false,
            0,
        );
        let zip = build_zip(&[entry]);
        let target = ZipCrackTarget::from_bytes(&zip).unwrap();

        let (header, expected_check) = match &target.kind {
            ZipTargetKind::ZipCrypto(zc) => (zc.checks[0].header, zc.checks[0].check_byte),
            ZipTargetKind::WinZipAes(_) => panic!("expected ZipCrypto"),
        };

        // Find a wrong password whose 12th decrypted header byte collides with `expected_check`.
        let mut collider = None;
        for i in 0..10_000u32 {
            let cand = format!("collide_{i}");
            let mut keys = ZipCryptoKeys::from_password(cand.as_bytes());
            if keys.decrypt_header(&header) == expected_check {
                collider = Some(cand);
                break;
            }
        }
        let collider = collider.expect("expected to find a 1-byte check collision in 10000 tries");
        assert!(
            !target.verify(&collider),
            "check-byte collider '{collider}' must be rejected by CRC-32"
        );
        assert!(target.verify("secret"));
    }

    #[test]
    fn zipcrypto_stores_up_to_four_checks_and_uses_multi_entry_rejection() {
        let entries: Vec<TestEntry> = (0..6)
            .map(|i| {
                let data = format!("entry-{i}-{}", "x".repeat(i * 4));
                make_zipcrypto_entry(
                    format!("f{i}.txt").as_bytes(),
                    data.as_bytes(),
                    "multi!",
                    false,
                    false,
                    0,
                )
            })
            .collect();
        let zip = build_zip(&entries);
        let target = ZipCrackTarget::from_bytes(&zip).unwrap();
        match &target.kind {
            ZipTargetKind::ZipCrypto(zc) => assert_eq!(zc.checks.len(), 4),
            ZipTargetKind::WinZipAes(_) => panic!("expected ZipCrypto"),
        }
        assert!(target.verify("multi!"));
        assert!(!target.verify("multi?"));
    }

    #[test]
    fn supports_zip64_locator_and_eocd() {
        let entry = make_winzip_aes_entry(b"z64.txt", b"zip64-secret", "z64pw", 3, 0x77);
        let mut out = Vec::new();
        let local_off = out.len() as u64;
        out.extend_from_slice(SIG_LFH);
        out.extend_from_slice(&51u16.to_le_bytes());
        out.extend_from_slice(&entry.flags.to_le_bytes());
        out.extend_from_slice(&entry.method.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&(entry.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entry.lfh_extra.len() as u16).to_le_bytes());
        out.extend_from_slice(&entry.name);
        out.extend_from_slice(&entry.lfh_extra);
        out.extend_from_slice(&entry.payload);

        let cd_offset = out.len() as u64;
        let mut cd_extra = entry.cd_extra.clone();
        cd_extra.extend_from_slice(&EXTRA_ZIP64.to_le_bytes());
        cd_extra.extend_from_slice(&24u16.to_le_bytes());
        cd_extra.extend_from_slice(&entry.uncomp_size.to_le_bytes());
        cd_extra.extend_from_slice(&(entry.payload.len() as u64).to_le_bytes());
        cd_extra.extend_from_slice(&local_off.to_le_bytes());

        out.extend_from_slice(SIG_CDH);
        out.extend_from_slice(&51u16.to_le_bytes());
        out.extend_from_slice(&51u16.to_le_bytes());
        out.extend_from_slice(&entry.flags.to_le_bytes());
        out.extend_from_slice(&entry.method.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&(entry.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&(cd_extra.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&entry.name);
        out.extend_from_slice(&cd_extra);
        let cd_size = (out.len() as u64) - cd_offset;

        let z64_eocd_off = out.len() as u64;
        out.extend_from_slice(SIG_ZIP64_EOCD);
        out.extend_from_slice(&44u64.to_le_bytes());
        out.extend_from_slice(&51u16.to_le_bytes());
        out.extend_from_slice(&51u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&1u64.to_le_bytes());
        out.extend_from_slice(&1u64.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());

        out.extend_from_slice(SIG_ZIP64_LOC);
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&z64_eocd_off.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());

        out.extend_from_slice(SIG_EOCD);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&u16::MAX.to_le_bytes());
        out.extend_from_slice(&u16::MAX.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());

        let target = ZipCrackTarget::from_bytes(&out).unwrap();
        assert_eq!(target.info().cipher, "WinZip AES-256");
        assert!(target.verify("z64pw"));
        assert!(!target.verify("nope"));
    }

    #[test]
    fn handles_empty_truncated_malformed_unencrypted_and_unsupported() {
        assert!(matches!(
            ZipCrackTarget::from_bytes(&[]),
            Err(CrackError::Malformed(_))
        ));
        assert!(matches!(
            ZipCrackTarget::from_bytes(b"PK\x03\x04\x14\x00"),
            Err(CrackError::Malformed(_))
        ));
        assert!(matches!(
            ZipCrackTarget::from_bytes(&[0u8; 64]),
            Err(CrackError::Malformed(_))
        ));

        // Unencrypted ZIP -> NotEncrypted
        let plain = TestEntry {
            name: b"plain.txt".to_vec(),
            flags: 0,
            method: METHOD_STORED,
            dos_time: 0,
            crc32: crc32fast::hash(b"hello"),
            uncomp_size: 5,
            lfh_extra: Vec::new(),
            cd_extra: Vec::new(),
            payload: b"hello".to_vec(),
            zero_lfh_descriptor_fields: false,
        };
        assert!(matches!(
            ZipCrackTarget::from_bytes(&build_zip(&[plain])),
            Err(CrackError::NotEncrypted)
        ));

        // Strong Encryption bit 6 -> UnsupportedCipher
        let strong = TestEntry {
            name: b"strong.bin".to_vec(),
            flags: FLAG_ENCRYPTED | FLAG_STRONG_ENCRYPTION,
            method: METHOD_STORED,
            dos_time: 0,
            crc32: 0,
            uncomp_size: 4,
            lfh_extra: Vec::new(),
            cd_extra: Vec::new(),
            payload: vec![0u8; 16],
            zero_lfh_descriptor_fields: false,
        };
        assert!(matches!(
            ZipCrackTarget::from_bytes(&build_zip(&[strong])),
            Err(CrackError::UnsupportedCipher(_))
        ));

        // Mixed: strong encryption entry + supported ZipCrypto entry -> uses supported entry
        let strong2 = TestEntry {
            name: b"strong.bin".to_vec(),
            flags: FLAG_ENCRYPTED | FLAG_STRONG_ENCRYPTION,
            method: METHOD_STORED,
            dos_time: 0,
            crc32: 0,
            uncomp_size: 4,
            lfh_extra: Vec::new(),
            cd_extra: Vec::new(),
            payload: vec![0u8; 16],
            zero_lfh_descriptor_fields: false,
        };
        let supported = make_zipcrypto_entry(b"ok.txt", b"ok!", "pass", false, false, 0);
        let mixed_target = ZipCrackTarget::from_bytes(&build_zip(&[strong2, supported])).unwrap();
        assert!(mixed_target.verify("pass"));

        // ZipCrypto with unsupported compression method (BZip2 = 12) -> UnsupportedCipher
        let bzip = TestEntry {
            name: b"bz.bin".to_vec(),
            flags: FLAG_ENCRYPTED,
            method: 12,
            dos_time: 0,
            crc32: 0,
            uncomp_size: 10,
            lfh_extra: Vec::new(),
            cd_extra: Vec::new(),
            payload: vec![0u8; 20],
            zero_lfh_descriptor_fields: false,
        };
        assert!(matches!(
            ZipCrackTarget::from_bytes(&build_zip(&[bzip])),
            Err(CrackError::UnsupportedCipher(_))
        ));
    }

    #[test]
    fn rejects_truncated_aes_payload_and_unknown_strength() {
        let bad_extra = vec![
            0x01, 0x99, 0x07, 0x00, 0x02, 0x00, b'A', b'E', 0x09, 0x00, 0x00,
        ];
        let unknown_strength = TestEntry {
            name: b"bad.bin".to_vec(),
            flags: FLAG_ENCRYPTED,
            method: METHOD_WINZIP_AES,
            dos_time: 0,
            crc32: 0,
            uncomp_size: 10,
            lfh_extra: bad_extra.clone(),
            cd_extra: bad_extra,
            payload: vec![0u8; 32],
            zero_lfh_descriptor_fields: false,
        };
        assert!(matches!(
            ZipCrackTarget::from_bytes(&build_zip(&[unknown_strength])),
            Err(CrackError::UnsupportedCipher(_))
        ));

        let aes_extra = vec![
            0x01, 0x99, 0x07, 0x00, 0x02, 0x00, b'A', b'E', 0x03, 0x00, 0x00,
        ];
        let truncated_aes = TestEntry {
            name: b"trunc.bin".to_vec(),
            flags: FLAG_ENCRYPTED,
            method: METHOD_WINZIP_AES,
            dos_time: 0,
            crc32: 0,
            uncomp_size: 10,
            lfh_extra: aes_extra.clone(),
            cd_extra: aes_extra,
            payload: vec![0u8; 10],
            zero_lfh_descriptor_fields: false,
        };
        assert!(matches!(
            ZipCrackTarget::from_bytes(&build_zip(&[truncated_aes])),
            Err(CrackError::Malformed(_))
        ));
    }
}
