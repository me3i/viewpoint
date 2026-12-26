//! Pure-Rust offline password-recovery target for 7z (`7zAES` / SHA-256 + AES-256-CBC) archives.
//!
//! Handles both 7z encryption modes:
//! 1. **Encrypted header** (`kEncodedHeader` with `7zAES`, i.e., `7z a -mhe=on`).
//! 2. **Unencrypted header (plain or compressed) with encrypted file streams** (`7z a -mhe=off`).
//!
//! Note: `sevenz-rust2` in this workspace is built without the `aes256` feature, so all
//! key derivation, AES-256-CBC decryption, header parsing, and entry extraction are
//! implemented directly in pure Rust using [`AesCipher`], `sha2::Sha256`, `lzma_rs`,
//! `flate2`, `bzip2_rs`, and `crc32fast`.

#![forbid(unsafe_code)]

use std::io::{self, BufReader, Cursor, Read, Write};

use sha2::{Digest, Sha256};

use super::primitives::{AesCipher, encode_utf16le_into};
use super::types::{CrackError, CrackFormat, CrackTargetInfo, PasswordVerifier};

const SEVENZ_MAGIC: [u8; 6] = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];
const SIGNATURE_HEADER_LEN: usize = 32;

// Explicit safety bounds enforced before allocating or decoding hostile inputs.
const MAX_NEXT_HEADER_BYTES: usize = 16 * 1024 * 1024; // 16 MiB
const MAX_DECOMPRESSED_HEADER_BYTES: usize = 16 * 1024 * 1024; // 16 MiB
const MAX_VERIFY_STREAM_PACKED_BYTES: usize = 4 * 1024 * 1024; // 4 MiB
const MAX_VERIFY_STREAM_UNPACKED_BYTES: usize = 16 * 1024 * 1024; // 16 MiB
const MAX_LZMA_DICT_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB
const MAX_NUM_CYCLES_POWER: u8 = 24;
const MAX_FOLDERS: usize = 4096;
const MAX_CODERS_PER_FOLDER: usize = 16;
const MAX_PACK_STREAMS: usize = 65_536;
const MAX_SUBSTREAMS: usize = 65_536;
const MAX_HEADER_NESTING: usize = 4;
const MAX_PROPS_BYTES: usize = 256;
const MAX_EXTRACT_TOTAL_BYTES: usize = 128 * 1024 * 1024; // 128 MiB
const MAX_EXTRACT_ENTRY_BYTES: usize = 64 * 1024 * 1024; // 64 MiB
const MAX_EXTRACT_ENTRIES: usize = 10_000;

// 7z header property IDs.
const K_END: u8 = 0x00;
const K_HEADER: u8 = 0x01;
const K_ARCHIVE_PROPERTIES: u8 = 0x02;
const K_ADDITIONAL_STREAMS_INFO: u8 = 0x03;
const K_MAIN_STREAMS_INFO: u8 = 0x04;
const K_FILES_INFO: u8 = 0x05;
const K_PACK_INFO: u8 = 0x06;
const K_UNPACK_INFO: u8 = 0x07;
const K_SUB_STREAMS_INFO: u8 = 0x08;
const K_SIZE: u8 = 0x09;
const K_CRC: u8 = 0x0A;
const K_FOLDER: u8 = 0x0B;
const K_CODERS_UNPACK_SIZE: u8 = 0x0C;
const K_NUM_UNPACK_STREAM: u8 = 0x0D;
const K_EMPTY_STREAM: u8 = 0x0E;
const K_EMPTY_FILE: u8 = 0x0F;
const K_ANTI: u8 = 0x10;
const K_NAME: u8 = 0x11;
const K_ENCODED_HEADER: u8 = 0x17;

// 7z codec method IDs.
const CODEC_7ZAES: &[u8] = &[0x06, 0xF1, 0x07, 0x01];
const CODEC_COPY: &[u8] = &[0x00];
const CODEC_LZMA: &[u8] = &[0x03, 0x01, 0x01];
const CODEC_LZMA2: &[u8] = &[0x21];
const CODEC_DEFLATE: &[u8] = &[0x04, 0x01, 0x08];
const CODEC_BZIP2: &[u8] = &[0x04, 0x02, 0x02];

#[derive(Debug, Clone, PartialEq, Eq)]
enum InnerCodec {
    Copy,
    Lzma { props: [u8; 5] },
    Lzma2 { props: u8 },
    Deflate,
    Bzip2,
}

impl InnerCodec {
    fn label(&self) -> &'static str {
        match self {
            Self::Copy => "Copy",
            Self::Lzma { .. } => "LZMA",
            Self::Lzma2 { .. } => "LZMA2",
            Self::Deflate => "Deflate",
            Self::Bzip2 => "BZIP2",
        }
    }

    fn from_id_and_props(id: &[u8], props: &[u8]) -> Result<Self, CrackError> {
        match id {
            CODEC_COPY => Ok(Self::Copy),
            CODEC_LZMA => {
                if props.len() != 5 {
                    return Err(CrackError::Malformed(
                        "LZMA coder requires 5-byte properties".to_string(),
                    ));
                }
                let p: [u8; 5] = [props[0], props[1], props[2], props[3], props[4]];
                if p[0] >= 225 {
                    return Err(CrackError::Malformed(
                        "invalid LZMA property byte (>= 225)".to_string(),
                    ));
                }
                let dict_size = u64::from(u32::from_le_bytes([p[1], p[2], p[3], p[4]]));
                if dict_size > MAX_LZMA_DICT_BYTES {
                    return Err(CrackError::UnsupportedCipher(format!(
                        "LZMA dictionary size ({dict_size} bytes) exceeds 64 MiB safety cap"
                    )));
                }
                Ok(Self::Lzma { props: p })
            }
            CODEC_LZMA2 => {
                let &p = props.first().ok_or_else(|| {
                    CrackError::Malformed("LZMA2 coder requires 1-byte property".to_string())
                })?;
                if props.len() != 1 || p > 39 {
                    return Err(CrackError::Malformed(
                        "invalid LZMA2 dictionary property".to_string(),
                    ));
                }
                let dict_size = (2u64 | u64::from(p & 1)) << (u32::from(p / 2) + 11);
                if dict_size > MAX_LZMA_DICT_BYTES {
                    return Err(CrackError::UnsupportedCipher(format!(
                        "LZMA2 dictionary size ({dict_size} bytes) exceeds 64 MiB safety cap"
                    )));
                }
                Ok(Self::Lzma2 { props: p })
            }
            CODEC_DEFLATE => Ok(Self::Deflate),
            CODEC_BZIP2 => Ok(Self::Bzip2),
            other => Err(CrackError::UnsupportedCipher(format!(
                "unsupported 7z codec ID {}",
                hex_slice(other)
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetKind {
    EncryptedHeader,
    EncryptedStream,
}

#[derive(Debug, Clone)]
struct AesParams {
    num_cycles_power: u8,
    salt: Vec<u8>,
    iv: [u8; 16],
}

/// Offline password verifier for 7z archives encrypted with `7zAES`.
#[derive(Debug, Clone)]
pub struct SevenZipCrackTarget {
    info: CrackTargetInfo,
    kind: TargetKind,
    aes: AesParams,
    packed_data: Vec<u8>,
    aes_unpack_size: u64,
    inner_codec: InnerCodec,
    inner_unpack_size: u64,
    expected_crc: Option<u32>,
    /// When verifying a solid folder via its first substream CRC instead of folder CRC.
    first_substream_len: Option<usize>,
    /// When `expected_crc` is `None` for an encrypted stream, require exact length match.
    require_folder_crc: bool,
}

impl SevenZipCrackTarget {
    /// Parse a 7z archive from bytes and extract its password-verification target.
    pub fn from_bytes(data: &[u8]) -> Result<Self, CrackError> {
        let header_slice = parse_next_header_slice(data)?;
        let mut current_header = header_slice.to_vec();

        for _depth in 0..MAX_HEADER_NESTING {
            let first = *current_header
                .first()
                .ok_or_else(|| CrackError::Malformed("empty 7z NextHeader".to_string()))?;

            if first == K_ENCODED_HEADER {
                let mut r = Reader::new(&current_header[1..]);
                let streams = parse_streams_info(&mut r)?;
                if streams.folders.is_empty() {
                    return Err(CrackError::Malformed(
                        "kEncodedHeader contains no folders".to_string(),
                    ));
                }
                let plan = resolve_folder_plan(data, &streams, 0)?;

                if let Some(aes) = plan.aes {
                    validate_cycles_power(aes.num_cycles_power)?;
                    if plan.packed_data.is_empty() || plan.packed_data.len() % 16 != 0 {
                        return Err(CrackError::Malformed(
                            "7zAES encrypted header length is not a non-empty multiple of 16"
                                .to_string(),
                        ));
                    }
                    if plan.packed_data.len() > MAX_NEXT_HEADER_BYTES {
                        return Err(CrackError::UnsupportedCipher(format!(
                            "encrypted 7z header ({} bytes) exceeds 16 MiB verification cap",
                            plan.packed_data.len()
                        )));
                    }
                    if plan.inner_unpack_size > MAX_DECOMPRESSED_HEADER_BYTES as u64 {
                        return Err(CrackError::UnsupportedCipher(format!(
                            "decompressed 7z header ({} bytes) exceeds 16 MiB verification cap",
                            plan.inner_unpack_size
                        )));
                    }
                    if plan.aes_unpack_size > plan.packed_data.len() as u64 {
                        return Err(CrackError::Malformed(
                            "7zAES header unpack size exceeds packed size".to_string(),
                        ));
                    }

                    let cipher = format_cipher_label(&aes, &plan.inner_codec, "encrypted header");
                    return Ok(Self {
                        info: CrackTargetInfo {
                            format: CrackFormat::SevenZip,
                            cipher,
                            supported: true,
                            unsupported_reason: None,
                        },
                        kind: TargetKind::EncryptedHeader,
                        aes,
                        packed_data: plan.packed_data,
                        aes_unpack_size: plan.aes_unpack_size,
                        inner_codec: plan.inner_codec,
                        inner_unpack_size: plan.inner_unpack_size,
                        expected_crc: plan.folder_crc,
                        first_substream_len: None,
                        require_folder_crc: false,
                    });
                }

                // Unencrypted compressed header (`7z a -mhe=off` always compresses the header).
                let max_hdr = usize::try_from(plan.inner_unpack_size)
                    .ok()
                    .filter(|&n| n <= MAX_DECOMPRESSED_HEADER_BYTES)
                    .ok_or_else(|| {
                        CrackError::UnsupportedCipher(
                            "compressed 7z header exceeds 16 MiB limit".to_string(),
                        )
                    })?;
                let decoded = decompress_inner(&plan.inner_codec, &plan.packed_data, max_hdr)
                    .map_err(|e| {
                        CrackError::Malformed(format!("failed to decompress 7z header: {e}"))
                    })?;
                if let Some(crc) = plan.folder_crc
                    && crc32fast::hash(&decoded) != crc
                {
                    return Err(CrackError::Malformed(
                        "decompressed 7z header CRC-32 mismatch".to_string(),
                    ));
                }
                current_header = decoded;
                continue;
            }

            if first == K_HEADER {
                let parsed = parse_kheader(&current_header)?;
                let Some(streams) = parsed.main_streams else {
                    return Err(CrackError::NotEncrypted);
                };
                return select_encrypted_stream_target(data, &streams);
            }

            return Err(CrackError::Malformed(format!(
                "unexpected 7z header property ID 0x{first:02x}"
            )));
        }

        Err(CrackError::Malformed(
            "7z kEncodedHeader nesting limit exceeded".to_string(),
        ))
    }
}

impl PasswordVerifier for SevenZipCrackTarget {
    fn info(&self) -> &CrackTargetInfo {
        &self.info
    }

    fn verify(&self, password: &str) -> bool {
        let mut pw_utf16le = Vec::new();
        encode_utf16le_into(password, &mut pw_utf16le);
        let key = derive_7zaes_key(&self.aes.salt, &pw_utf16le, self.aes.num_cycles_power);
        let Some(cipher) = AesCipher::new(&key) else {
            return false;
        };

        let mut decrypted = cipher.decrypt_cbc_no_pad(self.aes.iv, &self.packed_data);
        let Ok(aes_len) = usize::try_from(self.aes_unpack_size) else {
            return false;
        };
        if aes_len > decrypted.len() {
            return false;
        }
        decrypted.truncate(aes_len);

        // Fast early rejection before invoking any decompressor.
        if !fast_reject_inner(&self.inner_codec, &decrypted, self.inner_unpack_size) {
            return false;
        }

        let Ok(expected_len) = usize::try_from(self.inner_unpack_size) else {
            return false;
        };

        match self.kind {
            TargetKind::EncryptedHeader => {
                if matches!(self.inner_codec, InnerCodec::Copy)
                    && decrypted.first() != Some(&K_HEADER)
                {
                    return false;
                }
                let Ok(decompressed) =
                    decompress_inner(&self.inner_codec, &decrypted, expected_len)
                else {
                    return false;
                };
                if decompressed.len() != expected_len {
                    return false;
                }
                if let Some(crc) = self.expected_crc
                    && crc32fast::hash(&decompressed) != crc
                {
                    return false;
                }
                validate_kheader(&decompressed)
            }
            TargetKind::EncryptedStream => {
                let Ok(decompressed) =
                    decompress_inner(&self.inner_codec, &decrypted, expected_len)
                else {
                    return false;
                };
                if decompressed.len() != expected_len {
                    return false;
                }
                if let Some(crc) = self.expected_crc {
                    if self.require_folder_crc {
                        return crc32fast::hash(&decompressed) == crc;
                    }
                    if let Some(sub_len) = self.first_substream_len {
                        let Some(slice) = decompressed.get(..sub_len) else {
                            return false;
                        };
                        return crc32fast::hash(slice) == crc;
                    }
                    return crc32fast::hash(&decompressed) == crc;
                }
                // No CRC available: only reached for non-Copy codecs where exact
                // decompression to `expected_len` succeeded.
                !matches!(self.inner_codec, InnerCodec::Copy)
            }
        }
    }
}

/// Decrypt and extract files from a `7zAES`-encrypted 7z archive in pure Rust.
///
/// Enforces strict entry count, path-traversal, per-entry size, and total extraction
/// size bounds. Returns `(safe_leaf_name, bytes)` pairs.
pub fn decrypt_7z_entries(data: &[u8], password: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
    let header_slice = parse_next_header_slice(data).map_err(|e| e.to_string())?;
    let mut current_header = header_slice.to_vec();
    let mut pw_utf16le = Vec::new();
    encode_utf16le_into(password, &mut pw_utf16le);

    for _depth in 0..MAX_HEADER_NESTING {
        let first = *current_header
            .first()
            .ok_or_else(|| "empty 7z NextHeader".to_string())?;

        if first == K_ENCODED_HEADER {
            let mut r = Reader::new(&current_header[1..]);
            let streams = parse_streams_info(&mut r).map_err(|e| e.to_string())?;
            if streams.folders.is_empty() {
                return Err("kEncodedHeader contains no folders".to_string());
            }
            let plan = resolve_folder_plan(data, &streams, 0).map_err(|e| e.to_string())?;
            let max_hdr = usize::try_from(plan.inner_unpack_size)
                .ok()
                .filter(|&n| n <= MAX_DECOMPRESSED_HEADER_BYTES)
                .ok_or_else(|| "7z header exceeds 16 MiB limit".to_string())?;

            let inner_bytes = if let Some(aes) = plan.aes {
                validate_cycles_power(aes.num_cycles_power).map_err(|e| e.to_string())?;
                decrypt_aes_stream(&aes, &pw_utf16le, &plan.packed_data, plan.aes_unpack_size)?
            } else {
                plan.packed_data
            };
            let decoded = decompress_inner(&plan.inner_codec, &inner_bytes, max_hdr)?;
            if let Some(crc) = plan.folder_crc
                && crc32fast::hash(&decoded) != crc
            {
                return Err("7z header CRC-32 mismatch (wrong password or corrupt)".to_string());
            }
            current_header = decoded;
            continue;
        }

        if first == K_HEADER {
            let parsed = parse_kheader(&current_header).map_err(|e| e.to_string())?;
            let Some(streams) = parsed.main_streams else {
                return Err("7z archive contains no file streams".to_string());
            };
            let files = parsed.files_info.unwrap_or_default();
            return extract_all_entries(data, &streams, &files, &pw_utf16le);
        }

        return Err(format!("unexpected 7z header property ID 0x{first:02x}"));
    }

    Err("7z kEncodedHeader nesting limit exceeded".to_string())
}

fn extract_all_entries(
    data: &[u8],
    streams: &StreamsInfo,
    files: &FilesInfo,
    pw_utf16le: &[u8],
) -> Result<Vec<(String, Vec<u8>)>, String> {
    // Identify non-empty files (streams stored in folders).
    let mut non_empty_names: Vec<String> = Vec::new();
    for i in 0..files.num_files {
        let is_empty = files.empty_stream.get(i).copied().unwrap_or(false);
        if !is_empty {
            let name = files
                .names
                .get(i)
                .cloned()
                .unwrap_or_else(|| format!("entry_{i}"));
            non_empty_names.push(name);
        }
    }

    let mut out = Vec::new();
    let mut total_extracted = 0usize;
    let mut stream_cursor = 0usize;

    for folder_idx in 0..streams.folders.len() {
        let plan = resolve_folder_plan(data, streams, folder_idx).map_err(|e| e.to_string())?;
        let max_folder = usize::try_from(plan.inner_unpack_size)
            .ok()
            .filter(|&n| n <= MAX_EXTRACT_ENTRY_BYTES)
            .ok_or_else(|| "7z folder exceeds 64 MiB extraction limit".to_string())?;

        let inner_bytes = if let Some(aes) = plan.aes {
            validate_cycles_power(aes.num_cycles_power).map_err(|e| e.to_string())?;
            decrypt_aes_stream(&aes, pw_utf16le, &plan.packed_data, plan.aes_unpack_size)?
        } else {
            plan.packed_data
        };
        let unpacked = decompress_inner(&plan.inner_codec, &inner_bytes, max_folder)?;
        if unpacked.len() != max_folder {
            return Err("7z folder unpacked size mismatch".to_string());
        }
        if let Some(crc) = plan.folder_crc
            && crc32fast::hash(&unpacked) != crc
        {
            return Err("7z folder CRC-32 mismatch (wrong password or corrupt)".to_string());
        }

        let sub_count = streams
            .num_unpack_streams
            .get(folder_idx)
            .copied()
            .unwrap_or(1);
        let mut offset = 0usize;
        for _ in 0..sub_count {
            if out.len() >= MAX_EXTRACT_ENTRIES {
                return Err(format!("7z entry limit reached ({MAX_EXTRACT_ENTRIES})"));
            }
            let sub_size_u64 = streams
                .substream_sizes
                .get(stream_cursor)
                .copied()
                .unwrap_or(plan.inner_unpack_size);
            let sub_size = usize::try_from(sub_size_u64)
                .map_err(|_| "7z substream size overflow".to_string())?;
            let end = offset
                .checked_add(sub_size)
                .filter(|&e| e <= unpacked.len())
                .ok_or_else(|| "7z substream extends past folder data".to_string())?;
            let slice = &unpacked[offset..end];
            offset = end;

            if let Some(crc) = streams.substream_crcs.get(stream_cursor).copied().flatten()
                && crc32fast::hash(slice) != crc
            {
                return Err("7z entry CRC-32 mismatch (wrong password or corrupt)".to_string());
            }

            let entry_name = non_empty_names
                .get(stream_cursor)
                .cloned()
                .unwrap_or_else(|| format!("entry_{stream_cursor}"));
            stream_cursor += 1;

            if is_traversal_path(&entry_name) {
                continue;
            }
            if total_extracted.saturating_add(slice.len()) > MAX_EXTRACT_TOTAL_BYTES {
                return Err("7z total extraction limit reached (128 MiB)".to_string());
            }
            total_extracted += slice.len();
            let safe_leaf = entry_name
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or("entry")
                .to_string();
            out.push((safe_leaf, slice.to_vec()));
        }
    }

    Ok(out)
}

fn select_encrypted_stream_target(
    data: &[u8],
    streams: &StreamsInfo,
) -> Result<SevenZipCrackTarget, CrackError> {
    let mut saw_aes = false;
    let mut last_reason: Option<CrackError> = None;
    let mut fallback: Option<SevenZipCrackTarget> = None;
    let mut substream_base = 0usize;

    for folder_idx in 0..streams.folders.len() {
        let num_sub = streams
            .num_unpack_streams
            .get(folder_idx)
            .copied()
            .unwrap_or(1);
        let plan = match resolve_folder_plan(data, streams, folder_idx) {
            Ok(p) => p,
            Err(e) => {
                if folder_has_aes(&streams.folders[folder_idx]) {
                    saw_aes = true;
                    last_reason = Some(e);
                }
                substream_base = substream_base.saturating_add(num_sub);
                continue;
            }
        };

        let Some(aes) = plan.aes else {
            substream_base = substream_base.saturating_add(num_sub);
            continue;
        };
        saw_aes = true;

        if let Err(e) = validate_cycles_power(aes.num_cycles_power) {
            last_reason = Some(e);
            substream_base = substream_base.saturating_add(num_sub);
            continue;
        }
        if plan.packed_data.is_empty() || plan.packed_data.len() % 16 != 0 {
            last_reason = Some(CrackError::Malformed(
                "7zAES stream length is not a non-empty multiple of 16".to_string(),
            ));
            substream_base = substream_base.saturating_add(num_sub);
            continue;
        }
        if plan.packed_data.len() > MAX_VERIFY_STREAM_PACKED_BYTES {
            last_reason = Some(CrackError::UnsupportedCipher(format!(
                "7zAES stream ({} bytes) exceeds 4 MiB verification cap",
                plan.packed_data.len()
            )));
            substream_base = substream_base.saturating_add(num_sub);
            continue;
        }
        if plan.inner_unpack_size > MAX_VERIFY_STREAM_UNPACKED_BYTES as u64 {
            last_reason = Some(CrackError::UnsupportedCipher(format!(
                "7zAES unpacked stream ({} bytes) exceeds 16 MiB verification cap",
                plan.inner_unpack_size
            )));
            substream_base = substream_base.saturating_add(num_sub);
            continue;
        }
        if plan.aes_unpack_size > plan.packed_data.len() as u64 {
            last_reason = Some(CrackError::Malformed(
                "7zAES stream unpack size exceeds packed size".to_string(),
            ));
            substream_base = substream_base.saturating_add(num_sub);
            continue;
        }

        let first_sub_crc = streams
            .substream_crcs
            .get(substream_base)
            .copied()
            .flatten();
        let first_sub_len = streams
            .substream_sizes
            .get(substream_base)
            .copied()
            .and_then(|n| usize::try_from(n).ok());

        let (expected_crc, require_folder_crc, sub_slice_len) = if let Some(fcrc) = plan.folder_crc
        {
            (Some(fcrc), true, None)
        } else if let (Some(scrc), Some(slen)) = (first_sub_crc, first_sub_len)
            && u64::try_from(slen).is_ok_and(|s| s <= plan.inner_unpack_size)
        {
            (Some(scrc), false, Some(slen))
        } else {
            (None, false, None)
        };

        let is_copy = matches!(plan.inner_codec, InnerCodec::Copy);
        let cipher = format_cipher_label(&aes, &plan.inner_codec, "encrypted stream");
        let candidate = SevenZipCrackTarget {
            info: CrackTargetInfo {
                format: CrackFormat::SevenZip,
                cipher,
                supported: true,
                unsupported_reason: None,
            },
            kind: TargetKind::EncryptedStream,
            aes,
            packed_data: plan.packed_data,
            aes_unpack_size: plan.aes_unpack_size,
            inner_codec: plan.inner_codec,
            inner_unpack_size: plan.inner_unpack_size,
            expected_crc,
            first_substream_len: sub_slice_len,
            require_folder_crc,
        };

        // Prefer a folder that has a CRC-32 digest for near-zero false-positive rate.
        if expected_crc.is_some() {
            return Ok(candidate);
        }
        if !is_copy && fallback.is_none() {
            fallback = Some(candidate);
        } else if is_copy && last_reason.is_none() {
            last_reason = Some(CrackError::UnsupportedCipher(
                "7zAES Copy stream has no CRC-32 digest for reliable verification".to_string(),
            ));
        }

        substream_base = substream_base.saturating_add(num_sub);
    }

    if let Some(target) = fallback {
        return Ok(target);
    }
    if saw_aes {
        return Err(last_reason.unwrap_or_else(|| {
            CrackError::UnsupportedCipher(
                "no supported 7zAES folder found for verification".to_string(),
            )
        }));
    }
    Err(CrackError::NotEncrypted)
}

fn folder_has_aes(folder: &Folder) -> bool {
    folder.coders.iter().any(|c| c.id == CODEC_7ZAES)
}

fn format_cipher_label(aes: &AesParams, inner: &InnerCodec, mode: &str) -> String {
    if aes.num_cycles_power == 63 {
        format!("7zAES (direct key, {}, {mode})", inner.label())
    } else {
        format!(
            "7zAES (2^{} SHA-256 rounds, {}, {mode})",
            aes.num_cycles_power,
            inner.label()
        )
    }
}

fn validate_cycles_power(power: u8) -> Result<(), CrackError> {
    if power == 63 || power <= MAX_NUM_CYCLES_POWER {
        Ok(())
    } else {
        Err(CrackError::UnsupportedCipher(format!(
            "7zAES 2^{power} SHA-256 rounds exceeds CPU limit (max 2^{MAX_NUM_CYCLES_POWER})"
        )))
    }
}

/// Derive the 32-byte AES-256 key per 7-Zip's `7zAes.cpp` specification.
fn derive_7zaes_key(salt: &[u8], pw_utf16le: &[u8], num_cycles_power: u8) -> [u8; 32] {
    if num_cycles_power == 63 {
        let mut key = [0u8; 32];
        let salt_take = salt.len().min(32);
        key[..salt_take].copy_from_slice(&salt[..salt_take]);
        let pw_take = pw_utf16le.len().min(32 - salt_take);
        key[salt_take..salt_take + pw_take].copy_from_slice(&pw_utf16le[..pw_take]);
        return key;
    }
    let num_rounds = 1u64 << num_cycles_power;
    let base_len = salt.len() + pw_utf16le.len();
    let mut block = Vec::with_capacity(base_len + 8);
    block.extend_from_slice(salt);
    block.extend_from_slice(pw_utf16le);
    block.extend_from_slice(&[0u8; 8]);
    let mut hasher = Sha256::new();
    for round in 0..num_rounds {
        block[base_len..].copy_from_slice(&round.to_le_bytes());
        hasher.update(&block);
    }
    hasher.finalize().into()
}

fn decrypt_aes_stream(
    aes: &AesParams,
    pw_utf16le: &[u8],
    packed: &[u8],
    aes_unpack_size: u64,
) -> Result<Vec<u8>, String> {
    if packed.is_empty() || packed.len() % 16 != 0 {
        return Err("7zAES ciphertext length is not a non-empty multiple of 16".to_string());
    }
    let key = derive_7zaes_key(&aes.salt, pw_utf16le, aes.num_cycles_power);
    let cipher = AesCipher::new(&key).ok_or_else(|| "invalid AES key size".to_string())?;
    let mut decrypted = cipher.decrypt_cbc_no_pad(aes.iv, packed);
    let aes_len =
        usize::try_from(aes_unpack_size).map_err(|_| "7zAES unpack size overflow".to_string())?;
    if aes_len > decrypted.len() {
        return Err("7zAES unpack size exceeds decrypted buffer".to_string());
    }
    decrypted.truncate(aes_len);
    Ok(decrypted)
}

fn parse_7zaes_props(props: &[u8]) -> Result<AesParams, CrackError> {
    let &b0 = props
        .first()
        .ok_or_else(|| CrackError::Malformed("empty 7zAES properties".to_string()))?;
    let num_cycles_power = b0 & 0x3F;
    let (salt, iv) = if (b0 & 0xC0) == 0 {
        (Vec::new(), [0u8; 16])
    } else {
        let &b1 = props
            .get(1)
            .ok_or_else(|| CrackError::Malformed("truncated 7zAES properties".to_string()))?;
        // Per 7-Zip `C7zAesHeader`:
        // saltSize = ((b0 >> 7) & 1) + (b1 >> 4)
        // ivSize   = ((b0 >> 6) & 1) + (b1 & 0x0F)
        let salt_size = usize::from(((b0 >> 7) & 1) + (b1 >> 4));
        let iv_size = usize::from(((b0 >> 6) & 1) + (b1 & 0x0F));
        if salt_size > 16 || iv_size > 16 {
            return Err(CrackError::Malformed(
                "7zAES salt or IV size exceeds 16 bytes".to_string(),
            ));
        }
        let need = 2usize
            .checked_add(salt_size)
            .and_then(|n| n.checked_add(iv_size))
            .ok_or_else(|| CrackError::Malformed("7zAES property size overflow".to_string()))?;
        if props.len() < need {
            return Err(CrackError::Malformed(
                "truncated 7zAES salt/IV bytes".to_string(),
            ));
        }
        let salt = props[2..2 + salt_size].to_vec();
        let mut iv = [0u8; 16];
        iv[..iv_size].copy_from_slice(&props[2 + salt_size..2 + salt_size + iv_size]);
        (salt, iv)
    };
    Ok(AesParams {
        num_cycles_power,
        salt,
        iv,
    })
}

fn fast_reject_inner(codec: &InnerCodec, data: &[u8], expected_len: u64) -> bool {
    match codec {
        InnerCodec::Copy => data.len() as u64 >= expected_len,
        InnerCodec::Lzma { .. } => {
            if expected_len == 0 {
                return true;
            }
            // Every valid LZMA1 range-coded stream begins with 0x00.
            data.first() == Some(&0x00)
        }
        InnerCodec::Lzma2 { .. } => lzma2_quick_header_ok(data, expected_len),
        InnerCodec::Deflate => expected_len == 0 || !data.is_empty(),
        InnerCodec::Bzip2 => {
            expected_len == 0
                || (data.len() >= 4 && &data[..3] == b"BZh" && (b'1'..=b'9').contains(&data[3]))
        }
    }
}

fn lzma2_quick_header_ok(data: &[u8], expected_len: u64) -> bool {
    let Some(&ctrl) = data.first() else {
        return false;
    };
    match ctrl {
        0x00 => expected_len == 0,
        0x01 | 0x02 => {
            if data.len() < 3 {
                return false;
            }
            let chunk_len = usize::from(u16::from_be_bytes([data[1], data[2]])) + 1;
            data.len() >= 3 + chunk_len
        }
        0x80..=0xFF => {
            if data.len() < 6 {
                return false;
            }
            let pack_len = usize::from(u16::from_be_bytes([data[3], data[4]])) + 1;
            let has_props = (ctrl & 0x60) >= 0x40;
            let hdr_len = if has_props { 6 } else { 5 };
            if has_props && data[5] >= 225 {
                return false;
            }
            if data.len() < hdr_len + pack_len {
                return false;
            }
            // First byte of the embedded LZMA1 range-coder payload must be 0x00.
            data[hdr_len] == 0x00
        }
        _ => false,
    }
}

fn decompress_inner(codec: &InnerCodec, data: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    if max_out == 0 {
        return Ok(Vec::new());
    }
    match codec {
        InnerCodec::Copy => {
            if data.len() < max_out {
                return Err("Copy stream shorter than unpacked size".to_string());
            }
            Ok(data[..max_out].to_vec())
        }
        InnerCodec::Lzma { props } => {
            // Standard .lzma header: 5-byte props + 8-byte LE unpacked size.
            let mut framed = Vec::with_capacity(13usize.saturating_add(data.len()));
            framed.extend_from_slice(props);
            framed.extend_from_slice(&(max_out as u64).to_le_bytes());
            framed.extend_from_slice(data);
            let mut reader = BufReader::new(Cursor::new(framed));
            let mut writer = BoundedBufWriter::new(max_out);
            lzma_rs::lzma_decompress(&mut reader, &mut writer)
                .map_err(|e| format!("LZMA decompress failed: {e}"))?;
            Ok(writer.buf)
        }
        InnerCodec::Lzma2 { .. } => {
            let mut reader = BufReader::new(Cursor::new(data));
            let mut writer = BoundedBufWriter::new(max_out);
            lzma_rs::lzma2_decompress(&mut reader, &mut writer)
                .map_err(|e| format!("LZMA2 decompress failed: {e}"))?;
            Ok(writer.buf)
        }
        InnerCodec::Deflate => {
            let decoder = flate2::read::DeflateDecoder::new(Cursor::new(data));
            read_exact_bounded(decoder, max_out, "Deflate")
        }
        InnerCodec::Bzip2 => {
            let decoder = bzip2_rs::DecoderReader::new(Cursor::new(data));
            read_exact_bounded(decoder, max_out, "BZIP2")
        }
    }
}

fn read_exact_bounded<R: Read>(
    mut reader: R,
    max_out: usize,
    label: &str,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(max_out.min(64 * 1024));
    let cap = (max_out as u64).saturating_add(1);
    reader
        .by_ref()
        .take(cap)
        .read_to_end(&mut out)
        .map_err(|e| format!("{label} decompress failed: {e}"))?;
    if out.len() > max_out {
        return Err(format!("{label} output exceeded expected size"));
    }
    Ok(out)
}

struct BoundedBufWriter {
    buf: Vec<u8>,
    max_len: usize,
}

impl BoundedBufWriter {
    fn new(max_len: usize) -> Self {
        Self {
            buf: Vec::with_capacity(max_len.min(64 * 1024)),
            max_len,
        }
    }
}

impl Write for BoundedBufWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decompressed output exceeded safety limit",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 7z signature header & binary structure parser
// ---------------------------------------------------------------------------

fn parse_next_header_slice(data: &[u8]) -> Result<&[u8], CrackError> {
    if data.len() < SIGNATURE_HEADER_LEN {
        return Err(CrackError::Malformed(
            "file too short for 32-byte 7z signature header".to_string(),
        ));
    }
    if data[..6] != SEVENZ_MAGIC {
        return Err(CrackError::Malformed(
            "invalid 7z signature magic".to_string(),
        ));
    }
    let start_crc_stored = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
    let start_crc_calc = crc32fast::hash(&data[12..32]);
    if start_crc_stored != start_crc_calc {
        return Err(CrackError::Malformed(
            "7z StartHeaderCRC mismatch".to_string(),
        ));
    }
    let next_hdr_off = u64::from_le_bytes([
        data[12], data[13], data[14], data[15], data[16], data[17], data[18], data[19],
    ]);
    let next_hdr_size = u64::from_le_bytes([
        data[20], data[21], data[22], data[23], data[24], data[25], data[26], data[27],
    ]);
    let next_hdr_crc = u32::from_le_bytes([data[28], data[29], data[30], data[31]]);

    let size_usize = usize::try_from(next_hdr_size)
        .ok()
        .filter(|&n| n > 0 && n <= MAX_NEXT_HEADER_BYTES)
        .ok_or_else(|| {
            CrackError::Malformed("7z NextHeaderSize is zero or exceeds 16 MiB".to_string())
        })?;
    let start = usize::try_from(next_hdr_off)
        .ok()
        .and_then(|off| SIGNATURE_HEADER_LEN.checked_add(off))
        .ok_or_else(|| CrackError::Malformed("7z NextHeaderOffset overflow".to_string()))?;
    let end = start
        .checked_add(size_usize)
        .filter(|&e| e <= data.len())
        .ok_or_else(|| {
            CrackError::Malformed("7z NextHeader extends past end of file".to_string())
        })?;

    let slice = &data[start..end];
    if crc32fast::hash(slice) != next_hdr_crc {
        return Err(CrackError::Malformed(
            "7z NextHeaderCRC mismatch".to_string(),
        ));
    }
    Ok(slice)
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_u8(&mut self) -> Result<u8, CrackError> {
        let &b = self
            .data
            .get(self.pos)
            .ok_or_else(|| CrackError::Malformed("unexpected EOF in 7z header".to_string()))?;
        self.pos += 1;
        Ok(b)
    }

    fn read_u32_le(&mut self) -> Result<u32, CrackError> {
        let s = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], CrackError> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|&e| e <= self.data.len())
            .ok_or_else(|| CrackError::Malformed("truncated bytes in 7z header".to_string()))?;
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_7z_u64(&mut self) -> Result<u64, CrackError> {
        let &first = self
            .data
            .get(self.pos)
            .ok_or_else(|| CrackError::Malformed("unexpected EOF reading 7z varint".to_string()))?;
        let mut mask = 0x80u8;
        let mut value = 0u64;
        for i in 0..8 {
            if (first & mask) == 0 {
                let high = u64::from(first & (mask - 1));
                value |= high << (8 * i);
                self.pos += 1 + i;
                return Ok(value);
            }
            let &b = self.data.get(self.pos + 1 + i).ok_or_else(|| {
                CrackError::Malformed("truncated 7z variable-length integer".to_string())
            })?;
            value |= u64::from(b) << (8 * i);
            mask >>= 1;
        }
        self.pos += 9;
        Ok(value)
    }

    fn read_bounded_count(&mut self, max: usize, label: &str) -> Result<usize, CrackError> {
        let raw = self.read_7z_u64()?;
        usize::try_from(raw)
            .ok()
            .filter(|&n| n <= max)
            .ok_or_else(|| CrackError::Malformed(format!("7z {label} count exceeds limit ({max})")))
    }

    fn read_bool_vector(&mut self, count: usize) -> Result<Vec<bool>, CrackError> {
        let mut out = Vec::with_capacity(count);
        let mut mask = 0u8;
        let mut cur = 0u8;
        for _ in 0..count {
            if mask == 0 {
                cur = self.read_u8()?;
                mask = 0x80;
            }
            out.push((cur & mask) != 0);
            mask >>= 1;
        }
        Ok(out)
    }

    fn read_digests(&mut self, count: usize) -> Result<Vec<Option<u32>>, CrackError> {
        let all_defined = self.read_u8()?;
        let defined = if all_defined == 0 {
            self.read_bool_vector(count)?
        } else {
            vec![true; count]
        };
        let mut out = Vec::with_capacity(count);
        for is_def in defined {
            if is_def {
                out.push(Some(self.read_u32_le()?));
            } else {
                out.push(None);
            }
        }
        Ok(out)
    }
}

#[derive(Debug, Default)]
struct StreamsInfo {
    pack_pos: u64,
    pack_sizes: Vec<u64>,
    folders: Vec<Folder>,
    folder_crcs: Vec<Option<u32>>,
    num_unpack_streams: Vec<usize>,
    substream_sizes: Vec<u64>,
    substream_crcs: Vec<Option<u32>>,
}

#[derive(Debug)]
struct Coder {
    id: Vec<u8>,
    num_in: usize,
    num_out: usize,
    props: Vec<u8>,
}

#[derive(Debug)]
struct Folder {
    coders: Vec<Coder>,
    bind_pairs: Vec<(usize, usize)>,
    total_in: usize,
    total_out: usize,
    unpack_sizes: Vec<u64>,
    packed_indices: Vec<usize>,
}

struct FolderPlan {
    aes: Option<AesParams>,
    packed_data: Vec<u8>,
    aes_unpack_size: u64,
    inner_codec: InnerCodec,
    inner_unpack_size: u64,
    folder_crc: Option<u32>,
}

fn resolve_folder_plan(
    archive: &[u8],
    streams: &StreamsInfo,
    folder_idx: usize,
) -> Result<FolderPlan, CrackError> {
    let folder = streams
        .folders
        .get(folder_idx)
        .ok_or_else(|| CrackError::Malformed("folder index out of bounds".to_string()))?;

    // Compute packed stream index offset preceding this folder.
    let mut pack_stream_base = 0usize;
    for f in &streams.folders[..folder_idx] {
        let count = f.packed_indices.len().max(1);
        pack_stream_base = pack_stream_base.saturating_add(count);
    }
    let pack_stream_count = folder.packed_indices.len().max(1);
    if pack_stream_count != 1 {
        return Err(CrackError::UnsupportedCipher(format!(
            "multi-input 7z folder ({pack_stream_count} packed streams) is not supported"
        )));
    }
    let pack_size = *streams
        .pack_sizes
        .get(pack_stream_base)
        .ok_or_else(|| CrackError::Malformed("missing PackSize for 7z folder".to_string()))?;

    let mut rel_pack_off = streams.pack_pos;
    for &sz in streams.pack_sizes.iter().take(pack_stream_base) {
        rel_pack_off = rel_pack_off
            .checked_add(sz)
            .ok_or_else(|| CrackError::Malformed("7z PackInfo offset overflow".to_string()))?;
    }
    let start = usize::try_from(rel_pack_off)
        .ok()
        .and_then(|off| SIGNATURE_HEADER_LEN.checked_add(off))
        .ok_or_else(|| CrackError::Malformed("7z packed stream offset overflow".to_string()))?;
    let size_usize = usize::try_from(pack_size)
        .ok()
        .ok_or_else(|| CrackError::Malformed("7z packed stream size overflow".to_string()))?;
    let end = start
        .checked_add(size_usize)
        .filter(|&e| e <= archive.len())
        .ok_or_else(|| {
            CrackError::Malformed("7z packed stream extends past end of file".to_string())
        })?;
    let packed_data = archive[start..end].to_vec();

    // Trace decoding pipeline from the unbound input stream through bind pairs.
    let pipeline = trace_decoder_pipeline(folder)?;
    let folder_crc = streams.folder_crcs.get(folder_idx).copied().flatten();

    match pipeline.as_slice() {
        [(coder_idx, out_size)] => {
            let coder = &folder.coders[*coder_idx];
            if coder.id == CODEC_7ZAES {
                let aes = parse_7zaes_props(&coder.props)?;
                Ok(FolderPlan {
                    aes: Some(aes),
                    packed_data,
                    aes_unpack_size: *out_size,
                    inner_codec: InnerCodec::Copy,
                    inner_unpack_size: *out_size,
                    folder_crc,
                })
            } else {
                let inner_codec = InnerCodec::from_id_and_props(&coder.id, &coder.props)?;
                Ok(FolderPlan {
                    aes: None,
                    packed_data,
                    aes_unpack_size: *out_size,
                    inner_codec,
                    inner_unpack_size: *out_size,
                    folder_crc,
                })
            }
        }
        [(first_idx, first_out), (second_idx, second_out)] => {
            let first = &folder.coders[*first_idx];
            let second = &folder.coders[*second_idx];
            if first.id == CODEC_7ZAES {
                let aes = parse_7zaes_props(&first.props)?;
                let inner_codec = InnerCodec::from_id_and_props(&second.id, &second.props)?;
                Ok(FolderPlan {
                    aes: Some(aes),
                    packed_data,
                    aes_unpack_size: *first_out,
                    inner_codec,
                    inner_unpack_size: *second_out,
                    folder_crc,
                })
            } else {
                Err(CrackError::UnsupportedCipher(format!(
                    "unsupported 7z coder chain [{} -> {}]",
                    hex_slice(&first.id),
                    hex_slice(&second.id)
                )))
            }
        }
        _ => Err(CrackError::UnsupportedCipher(format!(
            "unsupported 7z coder pipeline length ({})",
            pipeline.len()
        ))),
    }
}

/// Return `(coder_index, output_unpack_size)` in decoding order (packed -> output).
fn trace_decoder_pipeline(folder: &Folder) -> Result<Vec<(usize, u64)>, CrackError> {
    if folder.coders.is_empty() {
        return Err(CrackError::Malformed("7z folder has no coders".to_string()));
    }
    if folder
        .coders
        .iter()
        .any(|c| c.num_in != 1 || c.num_out != 1)
    {
        return Err(CrackError::UnsupportedCipher(
            "complex multi-stream 7z coder is not supported".to_string(),
        ));
    }

    // Find the single unbound input stream index.
    let mut unbound_in: Option<usize> = None;
    for idx in 0..folder.total_in {
        if !folder.bind_pairs.iter().any(|&(in_i, _)| in_i == idx) {
            if unbound_in.is_some() {
                return Err(CrackError::UnsupportedCipher(
                    "multiple unbound input streams in 7z folder".to_string(),
                ));
            }
            unbound_in = Some(idx);
        }
    }
    let mut cur_coder = unbound_in
        .filter(|&i| i < folder.coders.len())
        .ok_or_else(|| CrackError::Malformed("no unbound input stream in 7z folder".to_string()))?;

    let mut pipeline = Vec::with_capacity(folder.coders.len());
    let mut visited = vec![false; folder.coders.len()];
    loop {
        if visited[cur_coder] {
            return Err(CrackError::Malformed(
                "cycle detected in 7z folder bind pairs".to_string(),
            ));
        }
        visited[cur_coder] = true;
        let out_size = *folder
            .unpack_sizes
            .get(cur_coder)
            .ok_or_else(|| CrackError::Malformed("missing coder unpack size".to_string()))?;
        pipeline.push((cur_coder, out_size));

        // Follow bind pair where this coder's output feeds another coder's input.
        if let Some(&(next_in, _)) = folder
            .bind_pairs
            .iter()
            .find(|&&(_, out_i)| out_i == cur_coder)
        {
            if next_in >= folder.coders.len() {
                return Err(CrackError::Malformed(
                    "7z bind pair index out of range".to_string(),
                ));
            }
            cur_coder = next_in;
        } else {
            break;
        }
    }
    Ok(pipeline)
}

fn folder_final_unpack_size(folder: &Folder) -> Result<u64, CrackError> {
    if let Ok(pipe) = trace_decoder_pipeline(folder)
        && let Some(&(_, sz)) = pipe.last()
    {
        return Ok(sz);
    }
    // Fallback for complex folders when only validating kHeader structure.
    for out_idx in 0..folder.total_out {
        if !folder.bind_pairs.iter().any(|&(_, o)| o == out_idx) {
            return folder
                .unpack_sizes
                .get(out_idx)
                .copied()
                .ok_or_else(|| CrackError::Malformed("missing folder unpack size".to_string()));
        }
    }
    folder
        .unpack_sizes
        .first()
        .copied()
        .ok_or_else(|| CrackError::Malformed("missing folder unpack size".to_string()))
}

fn parse_streams_info(r: &mut Reader<'_>) -> Result<StreamsInfo, CrackError> {
    let mut info = StreamsInfo::default();
    let mut id = r.read_u8()?;

    if id == K_PACK_INFO {
        info.pack_pos = r.read_7z_u64()?;
        let num_pack = r.read_bounded_count(MAX_PACK_STREAMS, "pack stream")?;
        loop {
            let sub = r.read_u8()?;
            match sub {
                K_END => break,
                K_SIZE => {
                    info.pack_sizes.reserve(num_pack);
                    for _ in 0..num_pack {
                        info.pack_sizes.push(r.read_7z_u64()?);
                    }
                }
                K_CRC => {
                    let _ = r.read_digests(num_pack)?;
                }
                other => {
                    return Err(CrackError::Malformed(format!(
                        "unexpected PackInfo property 0x{other:02x}"
                    )));
                }
            }
        }
        id = r.read_u8()?;
    }

    if id == K_UNPACK_INFO {
        let folder_id = r.read_u8()?;
        if folder_id != K_FOLDER {
            return Err(CrackError::Malformed(format!(
                "expected kFolder (0x0b), got 0x{folder_id:02x}"
            )));
        }
        let num_folders = r.read_bounded_count(MAX_FOLDERS, "folder")?;
        let external = r.read_u8()?;
        if external != 0 {
            return Err(CrackError::UnsupportedCipher(
                "external 7z folder descriptors are not supported".to_string(),
            ));
        }

        info.folders.reserve(num_folders);
        for _ in 0..num_folders {
            let num_coders = r.read_bounded_count(MAX_CODERS_PER_FOLDER, "coder")?;
            if num_coders == 0 {
                return Err(CrackError::Malformed("7z folder has 0 coders".to_string()));
            }
            let mut coders = Vec::with_capacity(num_coders);
            let mut total_in = 0usize;
            let mut total_out = 0usize;
            for _ in 0..num_coders {
                let flags = r.read_u8()?;
                let id_size = usize::from(flags & 0x0F);
                let is_complex = (flags & 0x10) != 0;
                let has_attrs = (flags & 0x20) != 0;
                let has_more_alt = (flags & 0x80) != 0;
                if has_more_alt {
                    return Err(CrackError::UnsupportedCipher(
                        "7z alternative coders are not supported".to_string(),
                    ));
                }
                let cid = r.read_bytes(id_size)?.to_vec();
                let (num_in, num_out) = if is_complex {
                    let ni = r.read_bounded_count(MAX_CODERS_PER_FOLDER, "coder in_streams")?;
                    let no = r.read_bounded_count(MAX_CODERS_PER_FOLDER, "coder out_streams")?;
                    (ni, no)
                } else {
                    (1, 1)
                };
                total_in = total_in
                    .checked_add(num_in)
                    .ok_or_else(|| CrackError::Malformed("7z total_in overflow".to_string()))?;
                total_out = total_out
                    .checked_add(num_out)
                    .ok_or_else(|| CrackError::Malformed("7z total_out overflow".to_string()))?;
                let props = if has_attrs {
                    let prop_len = r.read_bounded_count(MAX_PROPS_BYTES, "coder props")?;
                    r.read_bytes(prop_len)?.to_vec()
                } else {
                    Vec::new()
                };
                coders.push(Coder {
                    id: cid,
                    num_in,
                    num_out,
                    props,
                });
            }

            let num_bind_pairs = total_out.checked_sub(1).ok_or_else(|| {
                CrackError::Malformed("7z folder has 0 output streams".to_string())
            })?;
            let mut bind_pairs = Vec::with_capacity(num_bind_pairs);
            for _ in 0..num_bind_pairs {
                let in_i = r.read_bounded_count(total_in, "bind in_index")?;
                let out_i = r.read_bounded_count(total_out, "bind out_index")?;
                bind_pairs.push((in_i, out_i));
            }

            let num_packed = total_in.checked_sub(num_bind_pairs).ok_or_else(|| {
                CrackError::Malformed("7z folder bind pairs exceed input streams".to_string())
            })?;
            let mut packed_indices = Vec::new();
            if num_packed > 1 {
                packed_indices.reserve(num_packed);
                for _ in 0..num_packed {
                    packed_indices.push(r.read_bounded_count(total_in, "packed_index")?);
                }
            }

            info.folders.push(Folder {
                coders,
                bind_pairs,
                total_in,
                total_out,
                unpack_sizes: Vec::new(),
                packed_indices,
            });
        }

        let unpack_sz_id = r.read_u8()?;
        if unpack_sz_id != K_CODERS_UNPACK_SIZE {
            return Err(CrackError::Malformed(format!(
                "expected kCodersUnpackSize (0x0c), got 0x{unpack_sz_id:02x}"
            )));
        }
        for folder in &mut info.folders {
            folder.unpack_sizes.reserve(folder.total_out);
            for _ in 0..folder.total_out {
                folder.unpack_sizes.push(r.read_7z_u64()?);
            }
        }

        info.folder_crcs = vec![None; num_folders];
        let mut next = r.read_u8()?;
        if next == K_CRC {
            info.folder_crcs = r.read_digests(num_folders)?;
            next = r.read_u8()?;
        }
        if next != K_END {
            return Err(CrackError::Malformed(format!(
                "expected kEnd at end of UnpackInfo, got 0x{next:02x}"
            )));
        }
        id = r.read_u8()?;
    }

    let num_folders = info.folders.len();
    info.num_unpack_streams = vec![1usize; num_folders];

    if id == K_SUB_STREAMS_INFO {
        let mut saw_sizes = false;
        let mut saw_crcs = false;
        let mut raw_digests: Vec<Option<u32>> = Vec::new();

        loop {
            let sub = r.read_u8()?;
            match sub {
                K_END => break,
                K_NUM_UNPACK_STREAM => {
                    let mut total = 0usize;
                    info.num_unpack_streams.clear();
                    info.num_unpack_streams.reserve(num_folders);
                    for _ in 0..num_folders {
                        let n = r.read_bounded_count(MAX_SUBSTREAMS, "unpack substream")?;
                        total = total
                            .checked_add(n)
                            .filter(|&t| t <= MAX_SUBSTREAMS)
                            .ok_or_else(|| {
                                CrackError::Malformed(
                                    "total 7z substreams exceeds limit".to_string(),
                                )
                            })?;
                        info.num_unpack_streams.push(n);
                    }
                }
                K_SIZE => {
                    saw_sizes = true;
                    info.substream_sizes.clear();
                    for (fi, folder) in info.folders.iter().enumerate() {
                        let n = info.num_unpack_streams.get(fi).copied().unwrap_or(1);
                        if n == 0 {
                            continue;
                        }
                        let folder_total = folder_final_unpack_size(folder)?;
                        let mut sum = 0u64;
                        for _ in 0..(n - 1) {
                            let s = r.read_7z_u64()?;
                            sum = sum.checked_add(s).ok_or_else(|| {
                                CrackError::Malformed("7z substream size overflow".to_string())
                            })?;
                            info.substream_sizes.push(s);
                        }
                        let last = folder_total.checked_sub(sum).ok_or_else(|| {
                            CrackError::Malformed(
                                "7z substream sizes exceed folder unpack size".to_string(),
                            )
                        })?;
                        info.substream_sizes.push(last);
                    }
                }
                K_CRC => {
                    saw_crcs = true;
                    let mut num_digests = 0usize;
                    for fi in 0..num_folders {
                        let n = info.num_unpack_streams.get(fi).copied().unwrap_or(1);
                        let fcrc = info.folder_crcs.get(fi).copied().flatten();
                        if n != 1 || fcrc.is_none() {
                            num_digests = num_digests
                                .checked_add(n)
                                .filter(|&t| t <= MAX_SUBSTREAMS)
                                .ok_or_else(|| {
                                    CrackError::Malformed(
                                        "7z substream digest count exceeds limit".to_string(),
                                    )
                                })?;
                        }
                    }
                    raw_digests = r.read_digests(num_digests)?;
                }
                other => {
                    return Err(CrackError::Malformed(format!(
                        "unexpected SubStreamsInfo property 0x{other:02x}"
                    )));
                }
            }
        }

        if !saw_sizes {
            for (fi, folder) in info.folders.iter().enumerate() {
                let n = info.num_unpack_streams.get(fi).copied().unwrap_or(1);
                if n == 1 {
                    info.substream_sizes.push(folder_final_unpack_size(folder)?);
                } else if n > 1 {
                    return Err(CrackError::Malformed(
                        "missing SubStreamsInfo sizes for multi-stream folder".to_string(),
                    ));
                }
            }
        }

        if saw_crcs {
            let mut dig_idx = 0usize;
            for fi in 0..num_folders {
                let n = info.num_unpack_streams.get(fi).copied().unwrap_or(1);
                let fcrc = info.folder_crcs.get(fi).copied().flatten();
                if n != 1 || fcrc.is_none() {
                    for _ in 0..n {
                        info.substream_crcs
                            .push(raw_digests.get(dig_idx).copied().flatten());
                        dig_idx += 1;
                    }
                } else {
                    info.substream_crcs.push(fcrc);
                }
            }
        } else {
            for fi in 0..num_folders {
                let n = info.num_unpack_streams.get(fi).copied().unwrap_or(1);
                let fcrc = info.folder_crcs.get(fi).copied().flatten();
                for _ in 0..n {
                    info.substream_crcs.push(if n == 1 { fcrc } else { None });
                }
            }
        }

        id = r.read_u8()?;
    } else {
        for (fi, folder) in info.folders.iter().enumerate() {
            if let Ok(sz) = folder_final_unpack_size(folder) {
                info.substream_sizes.push(sz);
            }
            info.substream_crcs
                .push(info.folder_crcs.get(fi).copied().flatten());
        }
    }

    if id != K_END {
        return Err(CrackError::Malformed(format!(
            "expected kEnd at end of StreamsInfo, got 0x{id:02x}"
        )));
    }
    Ok(info)
}

#[derive(Debug, Default)]
struct FilesInfo {
    num_files: usize,
    empty_stream: Vec<bool>,
    names: Vec<String>,
}

fn parse_files_info(r: &mut Reader<'_>) -> Result<FilesInfo, CrackError> {
    let num_files = r.read_bounded_count(MAX_EXTRACT_ENTRIES, "file")?;
    let mut info = FilesInfo {
        num_files,
        empty_stream: vec![false; num_files],
        names: Vec::new(),
    };
    let mut num_empty = 0usize;

    loop {
        let prop_id = r.read_u8()?;
        if prop_id == K_END {
            break;
        }
        let size_u64 = r.read_7z_u64()?;
        let size = usize::try_from(size_u64)
            .ok()
            .filter(|&n| n <= MAX_DECOMPRESSED_HEADER_BYTES)
            .ok_or_else(|| CrackError::Malformed("7z FilesInfo property too large".to_string()))?;
        let payload = r.read_bytes(size)?;

        match prop_id {
            K_EMPTY_STREAM => {
                let mut pr = Reader::new(payload);
                let vec = pr.read_bool_vector(num_files)?;
                num_empty = vec.iter().filter(|&&b| b).count();
                info.empty_stream = vec;
            }
            K_EMPTY_FILE | K_ANTI => {
                let mut pr = Reader::new(payload);
                let _ = pr.read_bool_vector(num_empty)?;
            }
            K_NAME => {
                let mut pr = Reader::new(payload);
                let external = pr.read_u8()?;
                if external != 0 {
                    continue;
                }
                let raw = &payload[1..];
                let mut names = Vec::with_capacity(num_files);
                let mut cur = Vec::new();
                let mut i = 0usize;
                while i + 1 < raw.len() && names.len() < num_files {
                    let ch = u16::from_le_bytes([raw[i], raw[i + 1]]);
                    i += 2;
                    if ch == 0 {
                        names.push(String::from_utf16_lossy(&cur));
                        cur.clear();
                    } else {
                        cur.push(ch);
                    }
                }
                info.names = names;
            }
            _ => {
                // Skip optional metadata properties (attributes, timestamps, etc.).
            }
        }
    }
    Ok(info)
}

struct ParsedHeader {
    main_streams: Option<StreamsInfo>,
    files_info: Option<FilesInfo>,
}

fn parse_kheader(buf: &[u8]) -> Result<ParsedHeader, CrackError> {
    if buf.first() != Some(&K_HEADER) {
        return Err(CrackError::Malformed(
            "expected kHeader marker (0x01)".to_string(),
        ));
    }
    let mut r = Reader::new(&buf[1..]);
    let mut main_streams = None;
    let mut files_info = None;

    loop {
        let id = r.read_u8()?;
        match id {
            K_END => break,
            K_ARCHIVE_PROPERTIES => loop {
                let pid = r.read_u8()?;
                if pid == K_END {
                    break;
                }
                let sz_u64 = r.read_7z_u64()?;
                let sz = usize::try_from(sz_u64)
                    .ok()
                    .filter(|&n| n <= MAX_DECOMPRESSED_HEADER_BYTES)
                    .ok_or_else(|| {
                        CrackError::Malformed("7z archive property too large".to_string())
                    })?;
                let _ = r.read_bytes(sz)?;
            },
            K_ADDITIONAL_STREAMS_INFO => {
                let _ = parse_streams_info(&mut r)?;
            }
            K_MAIN_STREAMS_INFO => {
                main_streams = Some(parse_streams_info(&mut r)?);
            }
            K_FILES_INFO => {
                files_info = Some(parse_files_info(&mut r)?);
            }
            other => {
                return Err(CrackError::Malformed(format!(
                    "unexpected kHeader section ID 0x{other:02x}"
                )));
            }
        }
    }
    if r.pos != r.data.len() {
        return Err(CrackError::Malformed(
            "trailing bytes after kHeader kEnd".to_string(),
        ));
    }
    Ok(ParsedHeader {
        main_streams,
        files_info,
    })
}

fn validate_kheader(buf: &[u8]) -> bool {
    parse_kheader(buf).is_ok()
}

fn is_traversal_path(name: &str) -> bool {
    if name.starts_with('/') || name.starts_with('\\') {
        return true;
    }
    name.split(['/', '\\']).any(|seg| seg == "..")
}

fn hex_slice(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::DeflateEncoder;

    fn write_7z_u64(out: &mut Vec<u8>, value: u64) {
        let mut mask = 0u8;
        for i in 0..8 {
            if value < (1u64 << (7 * (i + 1))) {
                let mut v = value;
                let mut tail = Vec::with_capacity(i);
                for _ in 0..i {
                    tail.push((v & 0xFF) as u8);
                    v >>= 8;
                }
                out.push(mask | (v as u8));
                out.extend_from_slice(&tail);
                return;
            }
            mask |= 0x80u8 >> i;
        }
        out.push(0xFF);
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn encode_7zaes_props(num_cycles_power: u8, salt: &[u8], iv: &[u8]) -> Vec<u8> {
        let mut props = Vec::new();
        let mut b0 = num_cycles_power & 0x3F;
        if !salt.is_empty() {
            b0 |= 0x80;
        }
        if !iv.is_empty() {
            b0 |= 0x40;
        }
        props.push(b0);
        if !salt.is_empty() || !iv.is_empty() {
            let s = if salt.is_empty() {
                0
            } else {
                (salt.len() - 1) as u8
            };
            let v = if iv.is_empty() {
                0
            } else {
                (iv.len() - 1) as u8
            };
            props.push((s << 4) | v);
            props.extend_from_slice(salt);
            props.extend_from_slice(iv);
        }
        props
    }

    fn encrypt_7zaes(
        plain: &[u8],
        password: &str,
        num_cycles_power: u8,
        salt: &[u8],
        iv_bytes: &[u8],
    ) -> Vec<u8> {
        let mut pw_utf16le = Vec::new();
        encode_utf16le_into(password, &mut pw_utf16le);
        let key = derive_7zaes_key(salt, &pw_utf16le, num_cycles_power);
        let cipher = AesCipher::new(&key).expect("AES-256 key");
        let mut iv = [0u8; 16];
        iv[..iv_bytes.len()].copy_from_slice(iv_bytes);
        let mut padded = plain.to_vec();
        let rem = padded.len() % 16;
        if rem != 0 {
            padded.resize(padded.len() + (16 - rem), 0);
        }
        cipher.encrypt_cbc_no_pad(iv, &padded)
    }

    fn build_7z_archive(packed_body: &[u8], next_header: &[u8]) -> Vec<u8> {
        let next_hdr_off = packed_body.len() as u64;
        let next_hdr_size = next_header.len() as u64;
        let next_hdr_crc = crc32fast::hash(next_header);

        let mut start_hdr = Vec::with_capacity(20);
        start_hdr.extend_from_slice(&next_hdr_off.to_le_bytes());
        start_hdr.extend_from_slice(&next_hdr_size.to_le_bytes());
        start_hdr.extend_from_slice(&next_hdr_crc.to_le_bytes());
        let start_crc = crc32fast::hash(&start_hdr);

        let mut arc = Vec::new();
        arc.extend_from_slice(&SEVENZ_MAGIC);
        arc.extend_from_slice(&[0x00, 0x04]); // version 0.4
        arc.extend_from_slice(&start_crc.to_le_bytes());
        arc.extend_from_slice(&start_hdr);
        arc.extend_from_slice(packed_body);
        arc.extend_from_slice(next_header);
        arc
    }

    #[allow(clippy::too_many_arguments)]
    fn build_kheader_for_single_file(
        name: &str,
        pack_pos: u64,
        pack_size: u64,
        aes_props: Option<&[u8]>,
        inner_id: &[u8],
        inner_props: &[u8],
        mid_unpack_size: u64,
        final_unpack_size: u64,
        folder_crc: Option<u32>,
    ) -> Vec<u8> {
        let mut h = vec![K_HEADER, K_MAIN_STREAMS_INFO];
        // PackInfo
        h.push(K_PACK_INFO);
        write_7z_u64(&mut h, pack_pos);
        write_7z_u64(&mut h, 1);
        h.push(K_SIZE);
        write_7z_u64(&mut h, pack_size);
        h.push(K_END);

        // UnpackInfo
        h.push(K_UNPACK_INFO);
        h.push(K_FOLDER);
        write_7z_u64(&mut h, 1); // num_folders
        h.push(0x00); // external = 0
        if let Some(ap) = aes_props {
            write_7z_u64(&mut h, 2); // 2 coders: inner + 7zAES (7-Zip decoder order)
            // Coder 0: inner codec (in=0 bound to coder 1's out=1)
            let f0 = (inner_id.len() as u8) | if inner_props.is_empty() { 0 } else { 0x20 };
            h.push(f0);
            h.extend_from_slice(inner_id);
            if !inner_props.is_empty() {
                write_7z_u64(&mut h, inner_props.len() as u64);
                h.extend_from_slice(inner_props);
            }
            // Coder 1: 7zAES (out=1 feeds coder 0's in=0; in=1 is packed input)
            let f1 = (CODEC_7ZAES.len() as u8) | 0x20;
            h.push(f1);
            h.extend_from_slice(CODEC_7ZAES);
            write_7z_u64(&mut h, ap.len() as u64);
            h.extend_from_slice(ap);
            // Bind pair: in=0 <- out=1
            write_7z_u64(&mut h, 0);
            write_7z_u64(&mut h, 1);
            // kCodersUnpackSize: coder 0 (final), coder 1 (mid/decrypted)
            h.push(K_CODERS_UNPACK_SIZE);
            write_7z_u64(&mut h, final_unpack_size);
            write_7z_u64(&mut h, mid_unpack_size);
        } else {
            write_7z_u64(&mut h, 1);
            let f0 = (inner_id.len() as u8) | if inner_props.is_empty() { 0 } else { 0x20 };
            h.push(f0);
            h.extend_from_slice(inner_id);
            if !inner_props.is_empty() {
                write_7z_u64(&mut h, inner_props.len() as u64);
                h.extend_from_slice(inner_props);
            }
            h.push(K_CODERS_UNPACK_SIZE);
            write_7z_u64(&mut h, final_unpack_size);
        }
        if let Some(crc) = folder_crc {
            h.push(K_CRC);
            h.push(0x01); // all defined
            h.extend_from_slice(&crc.to_le_bytes());
        }
        h.push(K_END); // end UnpackInfo
        h.push(K_END); // end StreamsInfo

        // FilesInfo
        h.push(K_FILES_INFO);
        write_7z_u64(&mut h, 1);
        let mut name_utf16 = Vec::new();
        for u in name.encode_utf16().chain(std::iter::once(0u16)) {
            name_utf16.extend_from_slice(&u.to_le_bytes());
        }
        h.push(K_NAME);
        write_7z_u64(&mut h, (1 + name_utf16.len()) as u64);
        h.push(0x00); // external = 0
        h.extend_from_slice(&name_utf16);
        h.push(K_END); // end FilesInfo
        h.push(K_END); // end kHeader
        h
    }

    #[allow(clippy::too_many_arguments)]
    fn build_encoded_header_7zaes(
        pack_pos: u64,
        pack_size: u64,
        aes_props: &[u8],
        inner_id: &[u8],
        inner_props: &[u8],
        mid_unpack_size: u64,
        final_unpack_size: u64,
        crc: Option<u32>,
    ) -> Vec<u8> {
        let mut h = vec![K_ENCODED_HEADER, K_PACK_INFO];
        write_7z_u64(&mut h, pack_pos);
        write_7z_u64(&mut h, 1);
        h.push(K_SIZE);
        write_7z_u64(&mut h, pack_size);
        h.push(K_END);

        h.push(K_UNPACK_INFO);
        h.push(K_FOLDER);
        write_7z_u64(&mut h, 1);
        h.push(0x00);
        write_7z_u64(&mut h, 2);
        // Coder 0: inner codec
        let f0 = (inner_id.len() as u8) | if inner_props.is_empty() { 0 } else { 0x20 };
        h.push(f0);
        h.extend_from_slice(inner_id);
        if !inner_props.is_empty() {
            write_7z_u64(&mut h, inner_props.len() as u64);
            h.extend_from_slice(inner_props);
        }
        // Coder 1: 7zAES
        h.push((CODEC_7ZAES.len() as u8) | 0x20);
        h.extend_from_slice(CODEC_7ZAES);
        write_7z_u64(&mut h, aes_props.len() as u64);
        h.extend_from_slice(aes_props);
        // Bind pair: in=0 <- out=1
        write_7z_u64(&mut h, 0);
        write_7z_u64(&mut h, 1);
        h.push(K_CODERS_UNPACK_SIZE);
        write_7z_u64(&mut h, final_unpack_size);
        write_7z_u64(&mut h, mid_unpack_size);
        if let Some(c) = crc {
            h.push(K_CRC);
            h.push(0x01);
            h.extend_from_slice(&c.to_le_bytes());
        }
        h.push(K_END); // end UnpackInfo
        h.push(K_END); // end StreamsInfo
        h
    }

    #[test]
    fn sevenz_crack_target_is_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<SevenZipCrackTarget>();
    }

    #[test]
    fn verifies_encrypted_header_mhe_on_deflate() {
        let secret = "S3cr3t!";
        let payload = b"top secret payload inside 7z";
        let payload_crc = crc32fast::hash(payload);
        let plain_hdr = build_kheader_for_single_file(
            "secret.txt",
            0,
            payload.len() as u64,
            None,
            CODEC_COPY,
            &[],
            payload.len() as u64,
            payload.len() as u64,
            Some(payload_crc),
        );
        let hdr_crc = crc32fast::hash(&plain_hdr);

        let mut def = DeflateEncoder::new(Vec::new(), Compression::default());
        def.write_all(&plain_hdr).expect("deflate write");
        let compressed_hdr = def.finish().expect("deflate finish");

        let salt = b"\x01\x02\x03\x04";
        let iv = b"\x11\x12\x13\x14\x15\x16\x17\x18";
        let power = 10u8;
        let enc_hdr = encrypt_7zaes(&compressed_hdr, secret, power, salt, iv);
        let aes_props = encode_7zaes_props(power, salt, iv);

        let mut body = Vec::new();
        body.extend_from_slice(payload);
        let enc_hdr_pos = body.len() as u64;
        body.extend_from_slice(&enc_hdr);

        let next_hdr = build_encoded_header_7zaes(
            enc_hdr_pos,
            enc_hdr.len() as u64,
            &aes_props,
            CODEC_DEFLATE,
            &[],
            compressed_hdr.len() as u64,
            plain_hdr.len() as u64,
            Some(hdr_crc),
        );
        let archive = build_7z_archive(&body, &next_hdr);

        let target = SevenZipCrackTarget::from_bytes(&archive).expect("parse encrypted header 7z");
        assert!(target.info().supported);
        assert!(target.info().cipher.contains("encrypted header"));
        assert!(target.info().cipher.contains("2^10"));
        assert!(target.verify(secret));
        assert!(!target.verify("wrong-password"));
        assert!(!target.verify(""));

        let entries = decrypt_7z_entries(&archive, secret).expect("decrypt entries");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, "secret.txt");
        assert_eq!(entries[0].1, payload);
        assert!(decrypt_7z_entries(&archive, "wrong").is_err());
    }

    #[test]
    fn verifies_encrypted_header_mhe_on_copy_without_crc() {
        let secret = "open-sesame";
        let payload = b"hello copy";
        let plain_hdr = build_kheader_for_single_file(
            "a.txt",
            0,
            payload.len() as u64,
            None,
            CODEC_COPY,
            &[],
            payload.len() as u64,
            payload.len() as u64,
            Some(crc32fast::hash(payload)),
        );
        let salt = b"";
        let iv = b"\xaa\xbb\xcc\xdd\xee\xff\x00\x11";
        let enc_hdr = encrypt_7zaes(&plain_hdr, secret, 8, salt, iv);
        let aes_props = encode_7zaes_props(8, salt, iv);

        let mut body = payload.to_vec();
        let hdr_pos = body.len() as u64;
        body.extend_from_slice(&enc_hdr);

        let next_hdr = build_encoded_header_7zaes(
            hdr_pos,
            enc_hdr.len() as u64,
            &aes_props,
            CODEC_COPY,
            &[],
            plain_hdr.len() as u64,
            plain_hdr.len() as u64,
            None,
        );
        let archive = build_7z_archive(&body, &next_hdr);
        let target = SevenZipCrackTarget::from_bytes(&archive).expect("parse 7z");
        assert!(target.verify(secret));
        assert!(!target.verify("nope"));
    }

    #[test]
    fn verifies_unencrypted_compressed_header_with_encrypted_stream() {
        let secret = "hunter2";
        let payload = b"confidential file stream bytes inside 7z archive!";
        let payload_crc = crc32fast::hash(payload);

        let mut def = DeflateEncoder::new(Vec::new(), Compression::default());
        def.write_all(payload).expect("deflate write");
        let comp_payload = def.finish().expect("deflate finish");

        let salt = b"\xde\xad\xbe\xef";
        let iv = b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10";
        let enc_payload = encrypt_7zaes(&comp_payload, secret, 9, salt, iv);
        let aes_props = encode_7zaes_props(9, salt, iv);

        let inner_hdr = build_kheader_for_single_file(
            "notes.txt",
            0,
            enc_payload.len() as u64,
            Some(&aes_props),
            CODEC_DEFLATE,
            &[],
            comp_payload.len() as u64,
            payload.len() as u64,
            Some(payload_crc),
        );

        // Compress the unencrypted header with Deflate inside kEncodedHeader.
        let mut hdef = DeflateEncoder::new(Vec::new(), Compression::default());
        hdef.write_all(&inner_hdr).expect("header deflate write");
        let comp_hdr = hdef.finish().expect("header deflate finish");

        let mut body = enc_payload;
        let hdr_pos = body.len() as u64;
        body.extend_from_slice(&comp_hdr);

        let mut next_hdr = vec![K_ENCODED_HEADER, K_PACK_INFO];
        write_7z_u64(&mut next_hdr, hdr_pos);
        write_7z_u64(&mut next_hdr, 1);
        next_hdr.push(K_SIZE);
        write_7z_u64(&mut next_hdr, comp_hdr.len() as u64);
        next_hdr.push(K_END);
        next_hdr.push(K_UNPACK_INFO);
        next_hdr.push(K_FOLDER);
        write_7z_u64(&mut next_hdr, 1);
        next_hdr.push(0x00);
        write_7z_u64(&mut next_hdr, 1);
        next_hdr.push(CODEC_DEFLATE.len() as u8);
        next_hdr.extend_from_slice(CODEC_DEFLATE);
        next_hdr.push(K_CODERS_UNPACK_SIZE);
        write_7z_u64(&mut next_hdr, inner_hdr.len() as u64);
        next_hdr.push(K_CRC);
        next_hdr.push(0x01);
        next_hdr.extend_from_slice(&crc32fast::hash(&inner_hdr).to_le_bytes());
        next_hdr.push(K_END);
        next_hdr.push(K_END);

        let archive = build_7z_archive(&body, &next_hdr);
        let target = SevenZipCrackTarget::from_bytes(&archive).expect("parse stream-encrypted 7z");
        assert!(target.info().supported);
        assert!(target.info().cipher.contains("encrypted stream"));
        assert!(target.verify(secret));
        assert!(!target.verify("hunter3"));

        let entries = decrypt_7z_entries(&archive, secret).expect("decrypt stream entries");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, "notes.txt");
        assert_eq!(entries[0].1, payload);
    }

    #[test]
    fn parses_standard_power_19_and_rejects_excessive_power() {
        let dummy = vec![0u8; 32];
        let aes_19 = encode_7zaes_props(
            19,
            b"\x01\x02\x03\x04\x05\x06\x07\x08",
            b"\x01\x02\x03\x04\x05\x06\x07\x08",
        );
        let hdr_19 = build_encoded_header_7zaes(0, 32, &aes_19, CODEC_COPY, &[], 32, 32, None);
        let arc_19 = build_7z_archive(&dummy, &hdr_19);
        let target = SevenZipCrackTarget::from_bytes(&arc_19).expect("power 19 accepted");
        assert!(target.info().cipher.contains("2^19"));

        let aes_25 = encode_7zaes_props(25, b"\x01", b"\x02");
        let hdr_25 = build_encoded_header_7zaes(0, 32, &aes_25, CODEC_COPY, &[], 32, 32, None);
        let arc_25 = build_7z_archive(&dummy, &hdr_25);
        assert!(matches!(
            SevenZipCrackTarget::from_bytes(&arc_25),
            Err(CrackError::UnsupportedCipher(_))
        ));
    }

    #[test]
    fn handles_direct_key_mode_63() {
        let secret = "direct!";
        let payload = b"direct key test";
        let plain_hdr = build_kheader_for_single_file(
            "d.bin",
            0,
            payload.len() as u64,
            None,
            CODEC_COPY,
            &[],
            payload.len() as u64,
            payload.len() as u64,
            Some(crc32fast::hash(payload)),
        );
        let salt = b"\x55\x66";
        let iv = b"\x77\x88\x99\xaa";
        let enc_hdr = encrypt_7zaes(&plain_hdr, secret, 63, salt, iv);
        let aes_props = encode_7zaes_props(63, salt, iv);
        let mut body = payload.to_vec();
        let pos = body.len() as u64;
        body.extend_from_slice(&enc_hdr);
        let next_hdr = build_encoded_header_7zaes(
            pos,
            enc_hdr.len() as u64,
            &aes_props,
            CODEC_COPY,
            &[],
            plain_hdr.len() as u64,
            plain_hdr.len() as u64,
            Some(crc32fast::hash(&plain_hdr)),
        );
        let arc = build_7z_archive(&body, &next_hdr);
        let target = SevenZipCrackTarget::from_bytes(&arc).expect("parse direct mode 63");
        assert!(target.info().cipher.contains("direct key"));
        assert!(target.verify(secret));
        assert!(!target.verify("other"));
    }

    #[test]
    fn rejects_empty_truncated_malformed_and_unencrypted() {
        assert!(matches!(
            SevenZipCrackTarget::from_bytes(&[]),
            Err(CrackError::Malformed(_))
        ));
        assert!(matches!(
            SevenZipCrackTarget::from_bytes(&SEVENZ_MAGIC),
            Err(CrackError::Malformed(_))
        ));
        let mut bad_crc = build_7z_archive(b"abcd", &[K_HEADER, K_END]);
        bad_crc[8] ^= 0xFF;
        assert!(matches!(
            SevenZipCrackTarget::from_bytes(&bad_crc),
            Err(CrackError::Malformed(_))
        ));

        let payload = b"plain";
        let unenc_hdr = build_kheader_for_single_file(
            "plain.txt",
            0,
            payload.len() as u64,
            None,
            CODEC_COPY,
            &[],
            payload.len() as u64,
            payload.len() as u64,
            Some(crc32fast::hash(payload)),
        );
        let unenc_arc = build_7z_archive(payload, &unenc_hdr);
        assert!(matches!(
            SevenZipCrackTarget::from_bytes(&unenc_arc),
            Err(CrackError::NotEncrypted)
        ));
    }

    #[test]
    fn varint_roundtrip_and_7zaes_prop_edge_cases() {
        for &v in &[
            0u64,
            1,
            127,
            128,
            255,
            256,
            16_383,
            16_384,
            0x1234_5678,
            u64::MAX,
        ] {
            let mut buf = Vec::new();
            write_7z_u64(&mut buf, v);
            let mut r = Reader::new(&buf);
            assert_eq!(r.read_7z_u64().expect("decode varint"), v);
            assert_eq!(r.pos, buf.len());
        }

        // 16-byte salt + 16-byte IV: b0 = 19 | 0xC0, b1 = 0xFF
        let props = encode_7zaes_props(19, &[0xAA; 16], &[0xBB; 16]);
        assert_eq!(props[0], 19 | 0xC0);
        assert_eq!(props[1], 0xFF);
        let parsed = parse_7zaes_props(&props).expect("parse 16/16");
        assert_eq!(parsed.num_cycles_power, 19);
        assert_eq!(parsed.salt, vec![0xAA; 16]);
        assert_eq!(parsed.iv, [0xBB; 16]);

        // No salt, no IV: b0 = 12
        let parsed_empty = parse_7zaes_props(&[12]).expect("parse empty salt/iv");
        assert!(parsed_empty.salt.is_empty());
        assert_eq!(parsed_empty.iv, [0u8; 16]);
    }
}
