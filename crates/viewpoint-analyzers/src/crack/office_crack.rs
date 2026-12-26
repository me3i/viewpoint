#![forbid(unsafe_code)]
//! Pure-Rust offline password verifier and decryptor for Microsoft Office documents.
//!
//! Supports three MS-OFFCRYPTO encryption families:
//! - **ECMA-376 Agile Encryption** (`.docx`/`.xlsx`/`.pptx`, Office 2010+):
//!   AES-128/192/256-CBC with SHA-1/SHA-256/SHA-384/SHA-512 (full verify + package decrypt).
//! - **ECMA-376 Standard Encryption** (`.docx`/`.xlsx`/`.pptx`, Office 2007):
//!   AES-128/192/256-ECB + SHA-1 with 50,000 iterations (full verify + package decrypt),
//!   and RC4 CryptoAPI + SHA-1 (verify only).
//! - **Legacy Office 97–2003 RC4** (`.doc`/`.xls`):
//!   Standard RC4 v1.1 (MD5-40bit) and RC4 CryptoAPI v2–4.2 (verify only).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

use super::primitives::{AesCipher, Rc4, ct_eq, encode_utf16le_into};
use super::types::{CrackError, CrackFormat, CrackTargetInfo, PasswordVerifier};
use crate::office_vba::read_ole_streams;

const MAX_XML_BYTES: usize = 1024 * 1024;
const MAX_SPIN_COUNT: u32 = 10_000_000;
const MAX_KEY_DATA_BYTES: usize = 256;
const MAX_ENCRYPTED_VALUE_BYTES: usize = 256;
const MAX_DECRYPTED_PACKAGE_BYTES: usize = 32 * 1024 * 1024;
const MAX_BIFF_RECORDS: usize = 100_000;
const AGILE_SEGMENT_SIZE: usize = 4096;
const STANDARD_AES_ITERATIONS: u32 = 50_000;

const BLK_VERIFIER_HASH_INPUT: [u8; 8] = [0xfe, 0xa7, 0xd2, 0x76, 0x3b, 0x4b, 0x9e, 0x79];
const BLK_VERIFIER_HASH_VALUE: [u8; 8] = [0xd7, 0xaa, 0x0f, 0x6d, 0x30, 0x61, 0x34, 0x4e];
const BLK_ENCRYPTED_KEY_VALUE: [u8; 8] = [0x14, 0x6e, 0x0b, 0xe7, 0xab, 0xac, 0xd0, 0xd6];

const ALG_ID_AES_128: u32 = 0x0000_660E;
const ALG_ID_AES_192: u32 = 0x0000_660F;
const ALG_ID_AES_256: u32 = 0x0000_6610;
const ALG_ID_RC4: u32 = 0x0000_6801;
const ALG_ID_HASH_SHA1: u32 = 0x0000_8004;

const STD_FLAG_CRYPTOAPI: u32 = 0x0000_0004;
const STD_FLAG_EXTERNAL: u32 = 0x0000_0010;
const STD_FLAG_AES: u32 = 0x0000_0020;

const PROV_RSA_FULL: u32 = 0x0000_0001;
const PROV_RSA_AES: u32 = 0x0000_0018;

const WORD_FLAG_ENCRYPTED: u16 = 0x0100;
const WORD_FLAG_WHICH_TBL_STM: u16 = 0x0200;
const WORD_FLAG_OBFUSCATION: u16 = 0x8000;

const BIFF_REC_EOF: u16 = 0x000A;
const BIFF_REC_FILEPASS: u16 = 0x002F;

/// Fixed-capacity digest buffer holding up to a SHA-512 output (64 bytes).
#[derive(Clone, Copy)]
struct HashBuf {
    bytes: [u8; 64],
    len: usize,
}

impl HashBuf {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AgileHashAlg {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl AgileHashAlg {
    fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_uppercase().as_str() {
            "SHA1" | "SHA-1" => Some(Self::Sha1),
            "SHA256" | "SHA-256" => Some(Self::Sha256),
            "SHA384" | "SHA-384" => Some(Self::Sha384),
            "SHA512" | "SHA-512" => Some(Self::Sha512),
            _ => None,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA-1",
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
        }
    }

    const fn output_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    #[inline]
    fn hash_two(self, a: &[u8], b: &[u8]) -> HashBuf {
        let mut bytes = [0u8; 64];
        let len = self.output_len();
        match self {
            Self::Sha1 => {
                let mut h = Sha1::new();
                h.update(a);
                h.update(b);
                bytes[..20].copy_from_slice(h.finalize().as_slice());
            }
            Self::Sha256 => {
                let mut h = Sha256::new();
                h.update(a);
                h.update(b);
                bytes[..32].copy_from_slice(h.finalize().as_slice());
            }
            Self::Sha384 => {
                let mut h = Sha384::new();
                h.update(a);
                h.update(b);
                bytes[..48].copy_from_slice(h.finalize().as_slice());
            }
            Self::Sha512 => {
                let mut h = Sha512::new();
                h.update(a);
                h.update(b);
                bytes[..64].copy_from_slice(h.finalize().as_slice());
            }
        }
        HashBuf { bytes, len }
    }

    #[inline]
    fn hash_one(self, a: &[u8]) -> HashBuf {
        self.hash_two(a, &[])
    }

    fn spin_hash(self, salt: &[u8], pw_utf16le: &[u8], spin_count: u32) -> HashBuf {
        let mut h = self.hash_two(salt, pw_utf16le);
        let len = self.output_len();
        for i in 0..spin_count {
            let iter = i.to_le_bytes();
            let next = self.hash_two(&iter, &h.bytes[..len]);
            h = next;
        }
        h
    }
}

#[derive(Clone)]
struct AgileParams {
    key_data_key_len: usize,
    key_data_hash: AgileHashAlg,
    key_data_salt: Vec<u8>,

    spin_count: u32,
    pw_salt_size: usize,
    pw_key_len: usize,
    pw_hash: AgileHashAlg,
    pw_salt: Vec<u8>,
    encrypted_verifier_hash_input: Vec<u8>,
    encrypted_verifier_hash_value: Vec<u8>,
    encrypted_key_value: Vec<u8>,
}

#[derive(Clone)]
struct StandardAesParams {
    key_len: usize,
    salt: [u8; 16],
    encrypted_verifier: [u8; 16],
    encrypted_verifier_hash: [u8; 32],
}

#[derive(Clone)]
struct Rc4CryptoApiParams {
    key_bits: u32,
    salt: [u8; 16],
    encrypted_verifier: [u8; 16],
    encrypted_verifier_hash: [u8; 20],
}

#[derive(Clone)]
struct LegacyRc4Params {
    salt: [u8; 16],
    encrypted_verifier: [u8; 16],
    encrypted_verifier_hash: [u8; 16],
}

#[derive(Clone)]
enum OfficeScheme {
    Agile(AgileParams),
    StandardAes(StandardAesParams),
    Rc4CryptoApi(Rc4CryptoApiParams),
    LegacyRc4(LegacyRc4Params),
}

/// Password verifier for encrypted Microsoft Office OLE2/OOXML containers.
#[derive(Clone)]
pub struct OfficeCrackTarget {
    info: CrackTargetInfo,
    scheme: OfficeScheme,
}

impl OfficeCrackTarget {
    /// Parse an encrypted Microsoft Office file (`.docx`/`.xlsx`/`.pptx`/`.doc`/`.xls`)
    /// from raw OLE2/CFBF bytes.
    pub fn from_bytes(data: &[u8]) -> Result<Self, CrackError> {
        let Some(streams) = read_ole_streams(data) else {
            return Err(CrackError::NotEncrypted);
        };

        if let Some(enc_info) = find_stream_ci(&streams, "encryptioninfo") {
            return parse_encryption_info(enc_info);
        }

        if let Some(word_doc) = find_stream_ci(&streams, "worddocument") {
            match parse_word_legacy_encryption(word_doc, &streams) {
                Ok(Some(target)) => return Ok(target),
                Ok(None) => {}
                Err(e) => return Err(e),
            }
        }

        if let Some(workbook) =
            find_stream_ci(&streams, "workbook").or_else(|| find_stream_ci(&streams, "book"))
        {
            match parse_excel_legacy_encryption(workbook) {
                Ok(Some(target)) => return Ok(target),
                Ok(None) => {}
                Err(e) => return Err(e),
            }
        }

        Err(CrackError::NotEncrypted)
    }

    #[must_use]
    pub fn info(&self) -> &CrackTargetInfo {
        &self.info
    }

    #[must_use]
    pub fn verify(&self, password: &str) -> bool {
        let mut pw_utf16le = Vec::with_capacity(password.len().saturating_mul(2));
        encode_utf16le_into(password, &mut pw_utf16le);

        match &self.scheme {
            OfficeScheme::Agile(p) => verify_agile(p, &pw_utf16le),
            OfficeScheme::StandardAes(p) => verify_standard_aes(p, &pw_utf16le),
            OfficeScheme::Rc4CryptoApi(p) => verify_rc4_cryptoapi(p, &pw_utf16le),
            OfficeScheme::LegacyRc4(p) => verify_legacy_rc4(p, &pw_utf16le),
        }
    }
}

impl PasswordVerifier for OfficeCrackTarget {
    fn info(&self) -> &CrackTargetInfo {
        OfficeCrackTarget::info(self)
    }

    fn verify(&self, password: &str) -> bool {
        OfficeCrackTarget::verify(self, password)
    }
}

/// Decrypt an encrypted Microsoft Office package given the verified password.
///
/// For ECMA-376 Agile and Standard AES documents, returns
/// `Ok(vec![("decrypted_office_package.zip", plaintext_bytes)])`.
/// For legacy RC4 schemes, honestly reports that full stream decryption is not yet implemented.
pub fn decrypt_office_package(
    data: &[u8],
    password: &str,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let target = OfficeCrackTarget::from_bytes(data).map_err(|e| e.to_string())?;
    let mut pw_utf16le = Vec::with_capacity(password.len().saturating_mul(2));
    encode_utf16le_into(password, &mut pw_utf16le);

    match &target.scheme {
        OfficeScheme::Agile(p) => {
            let streams = read_ole_streams(data)
                .ok_or_else(|| "failed to read OLE2 container".to_string())?;
            let pkg = find_stream_ci(&streams, "encryptedpackage")
                .ok_or_else(|| "missing EncryptedPackage stream".to_string())?;
            let plain = decrypt_agile_package(p, &pw_utf16le, pkg)?;
            Ok(vec![("decrypted_office_package.zip".to_string(), plain)])
        }
        OfficeScheme::StandardAes(p) => {
            let streams = read_ole_streams(data)
                .ok_or_else(|| "failed to read OLE2 container".to_string())?;
            let pkg = find_stream_ci(&streams, "encryptedpackage")
                .ok_or_else(|| "missing EncryptedPackage stream".to_string())?;
            let plain = decrypt_standard_aes_package(p, &pw_utf16le, pkg)?;
            Ok(vec![("decrypted_office_package.zip".to_string(), plain)])
        }
        OfficeScheme::Rc4CryptoApi(p) => {
            if !verify_rc4_cryptoapi(p, &pw_utf16le) {
                return Err("invalid password".to_string());
            }
            Err(
                "password verified, but full legacy RC4 document stream decryption is not implemented yet"
                    .to_string(),
            )
        }
        OfficeScheme::LegacyRc4(p) => {
            if !verify_legacy_rc4(p, &pw_utf16le) {
                return Err("invalid password".to_string());
            }
            Err(
                "password verified, but full legacy RC4 document stream decryption is not implemented yet"
                    .to_string(),
            )
        }
    }
}

fn find_stream_ci<'a>(streams: &'a [(String, Vec<u8>)], target: &str) -> Option<&'a [u8]> {
    streams
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(target))
        .map(|(_, bytes)| bytes.as_slice())
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let b = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let b = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let b = buf.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn parse_encryption_info(info_stream: &[u8]) -> Result<OfficeCrackTarget, CrackError> {
    let v_major = read_u16_le(info_stream, 0)
        .ok_or_else(|| CrackError::Malformed("EncryptionInfo truncated".to_string()))?;
    let v_minor = read_u16_le(info_stream, 2)
        .ok_or_else(|| CrackError::Malformed("EncryptionInfo truncated".to_string()))?;
    let flags = read_u32_le(info_stream, 4)
        .ok_or_else(|| CrackError::Malformed("EncryptionInfo missing flags".to_string()))?;

    if v_major == 4 && v_minor == 4 && flags == 0x40 {
        let xml_raw = info_stream
            .get(8..)
            .ok_or_else(|| CrackError::Malformed("Agile EncryptionInfo missing XML".to_string()))?;
        return parse_agile_xml(xml_raw);
    }

    if (2..=4).contains(&v_major) && v_minor == 2 {
        return parse_standard_header(info_stream, flags);
    }

    Err(CrackError::UnsupportedCipher(format!(
        "unsupported Office EncryptionInfo version {v_major}.{v_minor} (flags 0x{flags:x})"
    )))
}

// ---------------------------------------------------------------------------
// ECMA-376 Agile Encryption
// ---------------------------------------------------------------------------

fn parse_agile_xml(xml_raw: &[u8]) -> Result<OfficeCrackTarget, CrackError> {
    if xml_raw.len() > MAX_XML_BYTES {
        return Err(CrackError::Malformed(
            "Agile EncryptionInfo XML exceeds maximum size".to_string(),
        ));
    }
    let mut trimmed = xml_raw;
    while trimmed.last() == Some(&0) {
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    let xml = std::str::from_utf8(trimmed).map_err(|_| {
        CrackError::Malformed("Agile EncryptionInfo XML is not valid UTF-8".to_string())
    })?;
    let xml = xml.strip_prefix('\u{feff}').unwrap_or(xml);

    let key_data_attrs = find_xml_elements(xml, "keyData")
        .into_iter()
        .next()
        .ok_or_else(|| CrackError::Malformed("Agile XML missing <keyData>".to_string()))?;

    let enc_key_attrs = find_xml_elements(xml, "encryptedKey")
        .into_iter()
        .find(|attrs| {
            get_attr(attrs, "encryptedVerifierHashInput").is_some()
                && get_attr(attrs, "encryptedVerifierHashValue").is_some()
                && get_attr(attrs, "encryptedKeyValue").is_some()
        })
        .ok_or_else(|| {
            CrackError::Malformed("Agile XML missing password <encryptedKey>".to_string())
        })?;

    // Validate <keyData>
    let kd_cipher = get_attr(&key_data_attrs, "cipherAlgorithm").unwrap_or("");
    if !kd_cipher.eq_ignore_ascii_case("AES") {
        return Err(CrackError::UnsupportedCipher(format!(
            "Office Agile keyData cipher '{kd_cipher}' is not supported"
        )));
    }
    let kd_chain = get_attr(&key_data_attrs, "cipherChaining").unwrap_or("");
    if !kd_chain.eq_ignore_ascii_case("ChainingModeCBC") {
        return Err(CrackError::UnsupportedCipher(format!(
            "Office Agile keyData chaining '{kd_chain}' is not supported"
        )));
    }
    let kd_block_size = parse_attr_usize(&key_data_attrs, "blockSize")?;
    if kd_block_size != 16 {
        return Err(CrackError::UnsupportedCipher(format!(
            "Office Agile keyData blockSize {kd_block_size} is not supported"
        )));
    }
    let kd_key_bits = parse_attr_usize(&key_data_attrs, "keyBits")?;
    let kd_key_len = aes_key_len_from_bits(kd_key_bits)?;
    let kd_hash_name = get_attr(&key_data_attrs, "hashAlgorithm").unwrap_or("");
    let kd_hash = AgileHashAlg::from_name(kd_hash_name).ok_or_else(|| {
        CrackError::UnsupportedCipher(format!(
            "Office Agile keyData hash '{kd_hash_name}' is not supported"
        ))
    })?;
    let kd_hash_size = parse_attr_usize(&key_data_attrs, "hashSize")?;
    if kd_hash_size != kd_hash.output_len() {
        return Err(CrackError::Malformed(
            "Agile keyData hashSize mismatch".to_string(),
        ));
    }
    let kd_salt = decode_b64_attr(&key_data_attrs, "saltValue", MAX_KEY_DATA_BYTES)?;
    if kd_salt.is_empty() {
        return Err(CrackError::Malformed(
            "Agile keyData saltValue is empty".to_string(),
        ));
    }

    // Validate <encryptedKey>
    let pw_cipher = get_attr(&enc_key_attrs, "cipherAlgorithm").unwrap_or("");
    if !pw_cipher.eq_ignore_ascii_case("AES") {
        return Err(CrackError::UnsupportedCipher(format!(
            "Office Agile cipher '{pw_cipher}' is not supported"
        )));
    }
    let pw_chain = get_attr(&enc_key_attrs, "cipherChaining").unwrap_or("");
    if !pw_chain.eq_ignore_ascii_case("ChainingModeCBC") {
        return Err(CrackError::UnsupportedCipher(format!(
            "Office Agile cipher chaining '{pw_chain}' is not supported"
        )));
    }
    let pw_block_size = parse_attr_usize(&enc_key_attrs, "blockSize")?;
    if pw_block_size != 16 {
        return Err(CrackError::UnsupportedCipher(format!(
            "Office Agile blockSize {pw_block_size} is not supported"
        )));
    }
    let pw_key_bits = parse_attr_usize(&enc_key_attrs, "keyBits")?;
    let pw_key_len = aes_key_len_from_bits(pw_key_bits)?;
    let pw_hash_name = get_attr(&enc_key_attrs, "hashAlgorithm").unwrap_or("");
    let pw_hash = AgileHashAlg::from_name(pw_hash_name).ok_or_else(|| {
        CrackError::UnsupportedCipher(format!(
            "Office Agile hash '{pw_hash_name}' is not supported"
        ))
    })?;
    let pw_hash_size = parse_attr_usize(&enc_key_attrs, "hashSize")?;
    if pw_hash_size != pw_hash.output_len() {
        return Err(CrackError::Malformed(
            "Agile encryptedKey hashSize mismatch".to_string(),
        ));
    }

    let spin_count = get_attr(&enc_key_attrs, "spinCount")
        .ok_or_else(|| CrackError::Malformed("Agile XML missing spinCount".to_string()))?
        .trim()
        .parse::<u32>()
        .map_err(|_| CrackError::Malformed("Agile XML invalid spinCount".to_string()))?;
    if spin_count > MAX_SPIN_COUNT {
        return Err(CrackError::UnsupportedCipher(format!(
            "Office Agile spinCount {spin_count} exceeds safety limit ({MAX_SPIN_COUNT})"
        )));
    }

    let pw_salt_size = parse_attr_usize(&enc_key_attrs, "saltSize")?;
    let pw_salt = decode_b64_attr(&enc_key_attrs, "saltValue", MAX_KEY_DATA_BYTES)?;
    if pw_salt.is_empty() || pw_salt_size == 0 || pw_salt_size > MAX_ENCRYPTED_VALUE_BYTES {
        return Err(CrackError::Malformed(
            "Agile encryptedKey salt is invalid".to_string(),
        ));
    }

    let enc_vh_input = decode_b64_attr(
        &enc_key_attrs,
        "encryptedVerifierHashInput",
        MAX_ENCRYPTED_VALUE_BYTES,
    )?;
    let enc_vh_value = decode_b64_attr(
        &enc_key_attrs,
        "encryptedVerifierHashValue",
        MAX_ENCRYPTED_VALUE_BYTES,
    )?;
    let enc_key_value = decode_b64_attr(
        &enc_key_attrs,
        "encryptedKeyValue",
        MAX_ENCRYPTED_VALUE_BYTES,
    )?;

    if enc_vh_input.is_empty() || enc_vh_input.len() % 16 != 0 || pw_salt_size > enc_vh_input.len()
    {
        return Err(CrackError::Malformed(
            "Agile encryptedVerifierHashInput has invalid length".to_string(),
        ));
    }
    if enc_vh_value.is_empty()
        || enc_vh_value.len() % 16 != 0
        || pw_hash.output_len() > enc_vh_value.len()
    {
        return Err(CrackError::Malformed(
            "Agile encryptedVerifierHashValue has invalid length".to_string(),
        ));
    }
    if enc_key_value.is_empty() || enc_key_value.len() % 16 != 0 || kd_key_len > enc_key_value.len()
    {
        return Err(CrackError::Malformed(
            "Agile encryptedKeyValue has invalid length".to_string(),
        ));
    }

    let info = CrackTargetInfo {
        format: CrackFormat::Office,
        cipher: format!(
            "Office Agile AES-{pw_key_bits} / {} ({spin_count} rounds)",
            pw_hash.label()
        ),
        supported: true,
        unsupported_reason: None,
    };

    Ok(OfficeCrackTarget {
        info,
        scheme: OfficeScheme::Agile(AgileParams {
            key_data_key_len: kd_key_len,
            key_data_hash: kd_hash,
            key_data_salt: kd_salt,
            spin_count,
            pw_salt_size,
            pw_key_len,
            pw_hash,
            pw_salt,
            encrypted_verifier_hash_input: enc_vh_input,
            encrypted_verifier_hash_value: enc_vh_value,
            encrypted_key_value: enc_key_value,
        }),
    })
}

fn aes_key_len_from_bits(bits: usize) -> Result<usize, CrackError> {
    match bits {
        128 => Ok(16),
        192 => Ok(24),
        256 => Ok(32),
        _ => Err(CrackError::UnsupportedCipher(format!(
            "AES key size {bits} bits is not supported"
        ))),
    }
}

fn agile_iv_from_bytes(src: &[u8]) -> [u8; 16] {
    let mut iv = [0x36u8; 16];
    let n = src.len().min(16);
    iv[..n].copy_from_slice(&src[..n]);
    iv
}

fn agile_derive_key(
    hash_alg: AgileHashAlg,
    h_spin: &HashBuf,
    block_key: &[u8; 8],
    key_len: usize,
) -> [u8; 32] {
    let h_final = hash_alg.hash_two(h_spin.as_slice(), block_key);
    let mut key = [0x36u8; 32];
    let take = h_final.len.min(key_len);
    key[..take].copy_from_slice(&h_final.bytes[..take]);
    key
}

fn verify_agile(p: &AgileParams, pw_utf16le: &[u8]) -> bool {
    let h_spin = p.pw_hash.spin_hash(&p.pw_salt, pw_utf16le, p.spin_count);
    verify_agile_with_spin(p, &h_spin)
}

fn verify_agile_with_spin(p: &AgileParams, h_spin: &HashBuf) -> bool {
    let k_input = agile_derive_key(p.pw_hash, h_spin, &BLK_VERIFIER_HASH_INPUT, p.pw_key_len);
    let k_value = agile_derive_key(p.pw_hash, h_spin, &BLK_VERIFIER_HASH_VALUE, p.pw_key_len);
    let Some(cipher_in) = AesCipher::new(&k_input[..p.pw_key_len]) else {
        return false;
    };
    let Some(cipher_val) = AesCipher::new(&k_value[..p.pw_key_len]) else {
        return false;
    };

    let iv = agile_iv_from_bytes(&p.pw_salt);

    let mut dec_input = [0u8; MAX_ENCRYPTED_VALUE_BYTES];
    let in_len = p.encrypted_verifier_hash_input.len();
    if in_len > dec_input.len() {
        return false;
    }
    cipher_in.decrypt_cbc_into(
        iv,
        &p.encrypted_verifier_hash_input,
        &mut dec_input[..in_len],
    );

    let mut dec_value = [0u8; MAX_ENCRYPTED_VALUE_BYTES];
    let val_len = p.encrypted_verifier_hash_value.len();
    if val_len > dec_value.len() {
        return false;
    }
    cipher_val.decrypt_cbc_into(
        iv,
        &p.encrypted_verifier_hash_value,
        &mut dec_value[..val_len],
    );

    let hash_len = p.pw_hash.output_len();
    let computed = p.pw_hash.hash_one(&dec_input[..p.pw_salt_size]);
    ct_eq(computed.as_slice(), &dec_value[..hash_len])
}

fn decrypt_agile_package(
    p: &AgileParams,
    pw_utf16le: &[u8],
    encrypted_package: &[u8],
) -> Result<Vec<u8>, String> {
    let h_spin = p.pw_hash.spin_hash(&p.pw_salt, pw_utf16le, p.spin_count);
    if !verify_agile_with_spin(p, &h_spin) {
        return Err("invalid password".to_string());
    }

    let original_size = read_u64_le(encrypted_package, 0)
        .ok_or_else(|| "EncryptedPackage stream is truncated".to_string())?;
    if original_size > MAX_DECRYPTED_PACKAGE_BYTES as u64 {
        return Err(format!(
            "EncryptedPackage declared size ({original_size} bytes) exceeds safety limit ({MAX_DECRYPTED_PACKAGE_BYTES})"
        ));
    }
    let original_len = original_size as usize;

    let k_enc = agile_derive_key(p.pw_hash, &h_spin, &BLK_ENCRYPTED_KEY_VALUE, p.pw_key_len);
    let cipher_key = AesCipher::new(&k_enc[..p.pw_key_len])
        .ok_or_else(|| "invalid Agile key length".to_string())?;
    let iv = agile_iv_from_bytes(&p.pw_salt);
    let pkg_key_buf = cipher_key.decrypt_cbc_no_pad(iv, &p.encrypted_key_value);
    let pkg_key = pkg_key_buf
        .get(..p.key_data_key_len)
        .ok_or_else(|| "decrypted Agile package key is too short".to_string())?;
    let pkg_cipher =
        AesCipher::new(pkg_key).ok_or_else(|| "invalid Agile package key length".to_string())?;

    let ciphertext = &encrypted_package[8..];
    if ciphertext.len() < original_len || ciphertext.len() % 16 != 0 {
        return Err("EncryptedPackage payload is truncated or misaligned".to_string());
    }

    let mut plain = Vec::with_capacity(original_len);
    for (seg_idx, segment) in ciphertext.chunks(AGILE_SEGMENT_SIZE).enumerate() {
        if plain.len() >= original_len {
            break;
        }
        let seg_num = u32::try_from(seg_idx)
            .map_err(|_| "EncryptedPackage segment index overflow".to_string())?;
        let seg_iv_hash = p
            .key_data_hash
            .hash_two(&p.key_data_salt, &seg_num.to_le_bytes());
        let seg_iv = agile_iv_from_bytes(seg_iv_hash.as_slice());
        let dec = pkg_cipher.decrypt_cbc_no_pad(seg_iv, segment);
        let remaining = original_len - plain.len();
        let take = remaining.min(dec.len());
        plain.extend_from_slice(&dec[..take]);
    }

    if plain.len() < original_len {
        return Err("EncryptedPackage ended before declared plaintext size".to_string());
    }
    Ok(plain)
}

// ---------------------------------------------------------------------------
// Minimal bounded XML attribute extractor for Agile EncryptionInfo
// ---------------------------------------------------------------------------

fn find_xml_elements<'a>(xml: &'a str, local_name: &str) -> Vec<Vec<(&'a str, &'a str)>> {
    let bytes = xml.as_bytes();
    let mut results = Vec::new();
    let mut pos = 0usize;

    while pos < bytes.len() && results.len() < 16 {
        let Some(rel_lt) = bytes[pos..].iter().position(|&b| b == b'<') else {
            break;
        };
        let lt = pos + rel_lt;
        if lt + 1 >= bytes.len() {
            break;
        }

        // Skip XML comments <!-- ... -->
        if bytes[lt..].starts_with(b"<!--") {
            match find_subslice(&bytes[lt + 4..], b"-->") {
                Some(end) => {
                    pos = lt + 4 + end + 3;
                    continue;
                }
                None => break,
            }
        }
        // Skip processing instructions <? ... ?>
        if bytes[lt + 1] == b'?' {
            match find_subslice(&bytes[lt + 2..], b"?>") {
                Some(end) => {
                    pos = lt + 2 + end + 2;
                    continue;
                }
                None => break,
            }
        }
        // Skip closing tags and doctype/cdata declarations
        if bytes[lt + 1] == b'/' || bytes[lt + 1] == b'!' {
            pos = lt + 2;
            continue;
        }

        let name_start = lt + 1;
        let mut name_end = name_start;
        while name_end < bytes.len()
            && !matches!(bytes[name_end], b' ' | b'\t' | b'\r' | b'\n' | b'/' | b'>')
        {
            name_end += 1;
        }
        let full_name = &xml[name_start..name_end];
        let elem_local = full_name
            .rsplit_once(':')
            .map_or(full_name, |(_, local)| local);

        let (attrs, next_pos) = parse_xml_tag_attrs(xml, name_end);
        pos = next_pos;

        if elem_local == local_name {
            results.push(attrs);
        }
    }

    results
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_xml_tag_attrs(xml: &str, start: usize) -> (Vec<(&str, &str)>, usize) {
    let bytes = xml.as_bytes();
    let mut attrs = Vec::new();
    let mut pos = start;

    while pos < bytes.len() && attrs.len() < 64 {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        if bytes[pos] == b'>' {
            return (attrs, pos + 1);
        }
        if bytes[pos] == b'/' {
            pos += 1;
            if pos < bytes.len() && bytes[pos] == b'>' {
                return (attrs, pos + 1);
            }
            continue;
        }

        let key_start = pos;
        while pos < bytes.len()
            && !matches!(
                bytes[pos],
                b'=' | b' ' | b'\t' | b'\r' | b'\n' | b'/' | b'>'
            )
        {
            pos += 1;
        }
        let key = &xml[key_start..pos];
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() || bytes[pos] != b'=' {
            continue;
        }
        pos += 1;
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() || (bytes[pos] != b'"' && bytes[pos] != b'\'') {
            continue;
        }
        let quote = bytes[pos];
        pos += 1;
        let val_start = pos;
        while pos < bytes.len() && bytes[pos] != quote {
            pos += 1;
        }
        let val = &xml[val_start..pos];
        if pos < bytes.len() {
            pos += 1;
        }
        if !key.is_empty() {
            attrs.push((key, val));
        }
    }

    (attrs, pos)
}

fn get_attr<'a>(attrs: &[(&'a str, &'a str)], name: &str) -> Option<&'a str> {
    attrs.iter().find(|(k, _)| *k == name).map(|(_, v)| *v)
}

fn parse_attr_usize(attrs: &[(&str, &str)], name: &str) -> Result<usize, CrackError> {
    let raw = get_attr(attrs, name)
        .ok_or_else(|| CrackError::Malformed(format!("Agile XML missing attribute '{name}'")))?;
    raw.trim()
        .parse::<usize>()
        .map_err(|_| CrackError::Malformed(format!("Agile XML invalid integer for '{name}'")))
}

fn decode_b64_attr(
    attrs: &[(&str, &str)],
    name: &str,
    max_decoded_bytes: usize,
) -> Result<Vec<u8>, CrackError> {
    let raw = get_attr(attrs, name)
        .ok_or_else(|| CrackError::Malformed(format!("Agile XML missing attribute '{name}'")))?;
    let max_b64 = max_decoded_bytes.saturating_mul(2).saturating_add(16);
    let mut cleaned = Vec::with_capacity(raw.len().min(max_b64));
    for b in raw.bytes() {
        if !b.is_ascii_whitespace() {
            if cleaned.len() >= max_b64 {
                return Err(CrackError::Malformed(format!(
                    "Agile XML attribute '{name}' exceeds size limit"
                )));
            }
            cleaned.push(b);
        }
    }
    let decoded = BASE64_STD
        .decode(&cleaned)
        .map_err(|_| CrackError::Malformed(format!("Agile XML invalid base64 for '{name}'")))?;
    if decoded.len() > max_decoded_bytes {
        return Err(CrackError::Malformed(format!(
            "Agile XML decoded '{name}' exceeds size limit"
        )));
    }
    Ok(decoded)
}

// ---------------------------------------------------------------------------
// ECMA-376 Standard Encryption (AES & RC4 CryptoAPI)
// ---------------------------------------------------------------------------

fn parse_standard_header(buf: &[u8], flags: u32) -> Result<OfficeCrackTarget, CrackError> {
    if (flags & STD_FLAG_EXTERNAL) != 0 {
        return Err(CrackError::UnsupportedCipher(
            "Office external encryption provider is not supported".to_string(),
        ));
    }

    let header_size = read_u32_le(buf, 8).ok_or_else(|| {
        CrackError::Malformed("Standard EncryptionInfo missing headerSize".to_string())
    })? as usize;
    if header_size < 32 {
        return Err(CrackError::Malformed(
            "Standard EncryptionHeader too small".to_string(),
        ));
    }
    let hdr_end = 12usize.checked_add(header_size).ok_or_else(|| {
        CrackError::Malformed("Standard EncryptionHeader size overflow".to_string())
    })?;
    let hdr = buf
        .get(12..hdr_end)
        .ok_or_else(|| CrackError::Malformed("Standard EncryptionHeader truncated".to_string()))?;

    let alg_id = read_u32_le(hdr, 8).unwrap_or(0);
    let alg_id_hash = read_u32_le(hdr, 12).unwrap_or(0);
    let key_size = read_u32_le(hdr, 16).unwrap_or(0);
    let provider_type = read_u32_le(hdr, 20).unwrap_or(0);

    if alg_id_hash != 0 && alg_id_hash != ALG_ID_HASH_SHA1 {
        return Err(CrackError::UnsupportedCipher(format!(
            "Office Standard hash algId 0x{alg_id_hash:x} is not supported"
        )));
    }

    let verifier = buf
        .get(hdr_end..)
        .ok_or_else(|| CrackError::Malformed("Standard EncryptionVerifier missing".to_string()))?;
    let salt_size = read_u32_le(verifier, 0).ok_or_else(|| {
        CrackError::Malformed("Standard EncryptionVerifier truncated".to_string())
    })?;
    if salt_size != 16 {
        return Err(CrackError::UnsupportedCipher(format!(
            "Office Standard saltSize {salt_size} is not supported"
        )));
    }
    let salt_slice = verifier
        .get(4..20)
        .ok_or_else(|| CrackError::Malformed("Standard verifier missing salt".to_string()))?;
    let enc_ver_slice = verifier.get(20..36).ok_or_else(|| {
        CrackError::Malformed("Standard verifier missing encryptedVerifier".to_string())
    })?;
    let verifier_hash_size = read_u32_le(verifier, 36)
        .ok_or_else(|| CrackError::Malformed("Standard verifier missing hash size".to_string()))?;
    if verifier_hash_size != 0 && verifier_hash_size != 20 {
        return Err(CrackError::UnsupportedCipher(format!(
            "Office Standard verifierHashSize {verifier_hash_size} is not supported"
        )));
    }

    let mut salt = [0u8; 16];
    salt.copy_from_slice(salt_slice);
    let mut encrypted_verifier = [0u8; 16];
    encrypted_verifier.copy_from_slice(enc_ver_slice);

    let is_aes = matches!(alg_id, ALG_ID_AES_128 | ALG_ID_AES_192 | ALG_ID_AES_256)
        || (alg_id == 0 && ((flags & STD_FLAG_AES) != 0 || provider_type == PROV_RSA_AES));

    let is_rc4 = alg_id == ALG_ID_RC4
        || (alg_id == 0
            && !is_aes
            && ((flags & STD_FLAG_CRYPTOAPI) != 0 || provider_type == PROV_RSA_FULL));

    if is_aes {
        let bits = match (alg_id, key_size) {
            (_, 128 | 192 | 256) => key_size,
            (ALG_ID_AES_192, 0) => 192,
            (ALG_ID_AES_256, 0) => 256,
            (ALG_ID_AES_128 | 0, 0) => 128,
            _ => {
                return Err(CrackError::UnsupportedCipher(format!(
                    "Office Standard AES keySize {key_size} is not supported"
                )));
            }
        };
        let key_len = (bits / 8) as usize;
        let enc_hash_slice = verifier.get(40..72).ok_or_else(|| {
            CrackError::Malformed(
                "Standard AES verifier missing 32-byte encryptedVerifierHash".to_string(),
            )
        })?;
        let mut encrypted_verifier_hash = [0u8; 32];
        encrypted_verifier_hash.copy_from_slice(enc_hash_slice);

        let info = CrackTargetInfo {
            format: CrackFormat::Office,
            cipher: format!("Office Standard AES-{bits} / SHA-1 (50000 rounds)"),
            supported: true,
            unsupported_reason: None,
        };
        return Ok(OfficeCrackTarget {
            info,
            scheme: OfficeScheme::StandardAes(StandardAesParams {
                key_len,
                salt,
                encrypted_verifier,
                encrypted_verifier_hash,
            }),
        });
    }

    if is_rc4 {
        let bits = if key_size == 0 { 40 } else { key_size };
        if !(40..=128).contains(&bits) || bits % 8 != 0 {
            return Err(CrackError::UnsupportedCipher(format!(
                "Office RC4 CryptoAPI keySize {bits} is not supported"
            )));
        }
        let enc_hash_slice = verifier.get(40..60).ok_or_else(|| {
            CrackError::Malformed(
                "RC4 CryptoAPI verifier missing 20-byte encryptedVerifierHash".to_string(),
            )
        })?;
        let mut encrypted_verifier_hash = [0u8; 20];
        encrypted_verifier_hash.copy_from_slice(enc_hash_slice);

        let info = CrackTargetInfo {
            format: CrackFormat::Office,
            cipher: format!("Office RC4 CryptoAPI ({bits}-bit / SHA-1)"),
            supported: true,
            unsupported_reason: None,
        };
        return Ok(OfficeCrackTarget {
            info,
            scheme: OfficeScheme::Rc4CryptoApi(Rc4CryptoApiParams {
                key_bits: bits,
                salt,
                encrypted_verifier,
                encrypted_verifier_hash,
            }),
        });
    }

    Err(CrackError::UnsupportedCipher(format!(
        "Office Standard algId 0x{alg_id:x} is not supported"
    )))
}

fn derive_standard_aes_key(salt: &[u8; 16], pw_utf16le: &[u8], key_len: usize) -> [u8; 32] {
    let mut h = Sha1::new();
    h.update(salt);
    h.update(pw_utf16le);
    let mut digest = [0u8; 20];
    digest.copy_from_slice(h.finalize().as_slice());

    for i in 0..STANDARD_AES_ITERATIONS {
        let mut iter_h = Sha1::new();
        iter_h.update(i.to_le_bytes());
        iter_h.update(digest);
        digest.copy_from_slice(iter_h.finalize().as_slice());
    }

    let mut block_h = Sha1::new();
    block_h.update(digest);
    block_h.update(0u32.to_le_bytes());
    let h_block = block_h.finalize();

    let mut buf1 = [0x36u8; 64];
    for (dst, &b) in buf1.iter_mut().zip(h_block.as_slice().iter()) {
        *dst ^= b;
    }
    let x1 = Sha1::digest(buf1);

    let mut buf2 = [0x5cu8; 64];
    for (dst, &b) in buf2.iter_mut().zip(h_block.as_slice().iter()) {
        *dst ^= b;
    }
    let x2 = Sha1::digest(buf2);

    let mut x3 = [0u8; 40];
    x3[..20].copy_from_slice(x1.as_slice());
    x3[20..40].copy_from_slice(x2.as_slice());

    let mut out = [0u8; 32];
    let take = key_len.min(32);
    out[..take].copy_from_slice(&x3[..take]);
    out
}

fn verify_standard_aes_with_key(p: &StandardAesParams, key: &[u8]) -> bool {
    let Some(cipher) = AesCipher::new(key) else {
        return false;
    };
    let dec_ver = cipher.decrypt_block(p.encrypted_verifier);
    let mut vh_b0 = [0u8; 16];
    let mut vh_b1 = [0u8; 16];
    vh_b0.copy_from_slice(&p.encrypted_verifier_hash[..16]);
    vh_b1.copy_from_slice(&p.encrypted_verifier_hash[16..32]);
    let dec_h0 = cipher.decrypt_block(vh_b0);
    let dec_h1 = cipher.decrypt_block(vh_b1);
    let mut dec_hash = [0u8; 32];
    dec_hash[..16].copy_from_slice(&dec_h0);
    dec_hash[16..32].copy_from_slice(&dec_h1);

    let computed = Sha1::digest(dec_ver);
    ct_eq(computed.as_slice(), &dec_hash[..20])
}

fn verify_standard_aes(p: &StandardAesParams, pw_utf16le: &[u8]) -> bool {
    let key = derive_standard_aes_key(&p.salt, pw_utf16le, p.key_len);
    verify_standard_aes_with_key(p, &key[..p.key_len])
}

fn decrypt_standard_aes_package(
    p: &StandardAesParams,
    pw_utf16le: &[u8],
    encrypted_package: &[u8],
) -> Result<Vec<u8>, String> {
    let key = derive_standard_aes_key(&p.salt, pw_utf16le, p.key_len);
    let key_slice = &key[..p.key_len];
    if !verify_standard_aes_with_key(p, key_slice) {
        return Err("invalid password".to_string());
    }

    let original_size = read_u64_le(encrypted_package, 0)
        .ok_or_else(|| "EncryptedPackage stream is truncated".to_string())?;
    if original_size > MAX_DECRYPTED_PACKAGE_BYTES as u64 {
        return Err(format!(
            "EncryptedPackage declared size ({original_size} bytes) exceeds safety limit ({MAX_DECRYPTED_PACKAGE_BYTES})"
        ));
    }
    let original_len = original_size as usize;

    let ciphertext = &encrypted_package[8..];
    if ciphertext.len() < original_len || ciphertext.len() % 16 != 0 {
        return Err("EncryptedPackage payload is truncated or misaligned".to_string());
    }

    let cipher =
        AesCipher::new(key_slice).ok_or_else(|| "invalid Standard AES key length".to_string())?;
    let mut plain = cipher.decrypt_ecb_no_pad(ciphertext);
    if plain.len() < original_len {
        return Err("EncryptedPackage ended before declared plaintext size".to_string());
    }
    plain.truncate(original_len);
    Ok(plain)
}

fn verify_rc4_cryptoapi(p: &Rc4CryptoApiParams, pw_utf16le: &[u8]) -> bool {
    let mut h0 = Sha1::new();
    h0.update(p.salt);
    h0.update(pw_utf16le);
    let h0_bytes = h0.finalize();

    let mut hf = Sha1::new();
    hf.update(h0_bytes.as_slice());
    hf.update(0u32.to_le_bytes());
    let hf_bytes = hf.finalize();

    let key_bytes = (p.key_bits / 8) as usize;
    let mut key_buf = [0u8; 16];
    let rc4_key: &[u8] = if p.key_bits == 40 {
        key_buf[..5].copy_from_slice(&hf_bytes.as_slice()[..5]);
        &key_buf
    } else if key_bytes <= hf_bytes.len() {
        &hf_bytes.as_slice()[..key_bytes]
    } else {
        return false;
    };

    let mut rc4 = Rc4::new(rc4_key);
    let mut dec_ver = p.encrypted_verifier;
    rc4.apply_keystream(&mut dec_ver);
    let mut dec_hash = p.encrypted_verifier_hash;
    rc4.apply_keystream(&mut dec_hash);

    let computed = Sha1::digest(dec_ver);
    ct_eq(computed.as_slice(), &dec_hash)
}

// ---------------------------------------------------------------------------
// Legacy Office 97–2003 (Word .doc & Excel .xls)
// ---------------------------------------------------------------------------

fn parse_word_legacy_encryption(
    word_doc: &[u8],
    streams: &[(String, Vec<u8>)],
) -> Result<Option<OfficeCrackTarget>, CrackError> {
    let Some(flags) = read_u16_le(word_doc, 0x0A) else {
        return Ok(None);
    };
    if (flags & WORD_FLAG_ENCRYPTED) == 0 {
        return Ok(None);
    }
    if (flags & WORD_FLAG_OBFUSCATION) != 0 {
        return Err(CrackError::UnsupportedCipher(
            "Word 97 XOR obfuscation is not supported".to_string(),
        ));
    }

    let table_name = if (flags & WORD_FLAG_WHICH_TBL_STM) != 0 {
        "1table"
    } else {
        "0table"
    };
    let table = find_stream_ci(streams, table_name).ok_or_else(|| {
        CrackError::Malformed(format!(
            "encrypted Word document missing '{table_name}' stream"
        ))
    })?;
    parse_legacy_office_rc4_header(table, "Word").map(Some)
}

fn parse_excel_legacy_encryption(workbook: &[u8]) -> Result<Option<OfficeCrackTarget>, CrackError> {
    let mut pos = 0usize;
    for _ in 0..MAX_BIFF_RECORDS {
        let Some(rec_id) = read_u16_le(workbook, pos) else {
            break;
        };
        let Some(rec_len) = read_u16_le(workbook, pos + 2) else {
            break;
        };
        let start = pos + 4;
        let Some(end) = start.checked_add(rec_len as usize) else {
            break;
        };
        let Some(payload) = workbook.get(start..end) else {
            break;
        };
        pos = end;

        if rec_id == BIFF_REC_EOF {
            break;
        }
        if rec_id == BIFF_REC_FILEPASS {
            let enc_type = read_u16_le(payload, 0).ok_or_else(|| {
                CrackError::Malformed("Excel FILEPASS record truncated".to_string())
            })?;
            return match enc_type {
                0x0000 => Err(CrackError::UnsupportedCipher(
                    "Excel XOR obfuscation is not supported".to_string(),
                )),
                0x0001 => {
                    let hdr = payload.get(2..).ok_or_else(|| {
                        CrackError::Malformed("Excel FILEPASS RC4 header truncated".to_string())
                    })?;
                    parse_legacy_office_rc4_header(hdr, "Excel").map(Some)
                }
                _ => Err(CrackError::UnsupportedCipher(format!(
                    "Excel FILEPASS encryption type 0x{enc_type:x} is not supported"
                ))),
            };
        }
    }
    Ok(None)
}

fn parse_legacy_office_rc4_header(hdr: &[u8], app: &str) -> Result<OfficeCrackTarget, CrackError> {
    let v_major = read_u16_le(hdr, 0)
        .ok_or_else(|| CrackError::Malformed(format!("{app} encryption header truncated")))?;
    let v_minor = read_u16_le(hdr, 2)
        .ok_or_else(|| CrackError::Malformed(format!("{app} encryption header truncated")))?;

    if v_major == 1 && v_minor == 1 {
        let body = hdr
            .get(4..52)
            .ok_or_else(|| CrackError::Malformed(format!("{app} RC4 v1.1 header truncated")))?;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&body[0..16]);
        let mut encrypted_verifier = [0u8; 16];
        encrypted_verifier.copy_from_slice(&body[16..32]);
        let mut encrypted_verifier_hash = [0u8; 16];
        encrypted_verifier_hash.copy_from_slice(&body[32..48]);

        let info = CrackTargetInfo {
            format: CrackFormat::Office,
            cipher: format!("Office 97–2000 {app} RC4 (40-bit MD5)"),
            supported: true,
            unsupported_reason: None,
        };
        return Ok(OfficeCrackTarget {
            info,
            scheme: OfficeScheme::LegacyRc4(LegacyRc4Params {
                salt,
                encrypted_verifier,
                encrypted_verifier_hash,
            }),
        });
    }

    if (2..=4).contains(&v_major) && v_minor == 2 {
        let flags = read_u32_le(hdr, 4).ok_or_else(|| {
            CrackError::Malformed(format!("{app} RC4 CryptoAPI header truncated"))
        })?;
        return parse_standard_header(hdr, flags);
    }

    Err(CrackError::UnsupportedCipher(format!(
        "{app} encryption header version {v_major}.{v_minor} is not supported"
    )))
}

fn verify_legacy_rc4(p: &LegacyRc4Params, pw_utf16le: &[u8]) -> bool {
    // MS-OFFCRYPTO 2.3.6.2: truncate password to 16 UTF-16 code units (32 bytes).
    let pw_trunc = if pw_utf16le.len() > 32 {
        &pw_utf16le[..32]
    } else {
        pw_utf16le
    };

    let h0 = Md5::digest(pw_trunc);
    let t5 = &h0.as_slice()[..5];

    let mut mid = Md5::new();
    for _ in 0..16 {
        mid.update(t5);
        mid.update(p.salt);
    }
    let h1 = mid.finalize();

    let mut final_md5 = Md5::new();
    final_md5.update(&h1.as_slice()[..5]);
    final_md5.update(0u32.to_le_bytes());
    let rc4_key = final_md5.finalize();

    let mut rc4 = Rc4::new(rc4_key.as_slice());
    let mut dec_ver = p.encrypted_verifier;
    rc4.apply_keystream(&mut dec_ver);
    let mut dec_hash = p.encrypted_verifier_hash;
    rc4.apply_keystream(&mut dec_hash);

    let computed = Md5::digest(dec_ver);
    ct_eq(computed.as_slice(), &dec_hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal pure-Rust CFBF/OLE2 writer (512-byte sectors) supporting any number of streams.
    /// Streams smaller than 4096 bytes are placed directly into full 512-byte sectors by setting
    /// `mini_cutoff = 0`, which `read_ole_streams` handles cleanly without needing a mini-FAT.
    fn build_ole_container(streams: &[(&str, &[u8])]) -> Vec<u8> {
        const SECTOR: usize = 512;
        const ENDOFCHAIN: u32 = 0xFFFF_FFFE;
        const FREESECT: u32 = 0xFFFF_FFFF;
        const FATSECT: u32 = 0xFFFF_FFFD;

        let mut fat: Vec<u32> = Vec::new();
        let mut sector_data: Vec<[u8; SECTOR]> = Vec::new();

        // Reserve sector 0 for Directory (1 sector holds up to 4 entries; allocate more if needed).
        let total_entries = 1 + streams.len();
        let dir_sectors = total_entries.div_ceil(4);
        for i in 0..dir_sectors {
            sector_data.push([0u8; SECTOR]);
            let next = if i + 1 < dir_sectors {
                (i + 1) as u32
            } else {
                ENDOFCHAIN
            };
            fat.push(next);
        }

        // Write each stream's sectors.
        let mut stream_meta: Vec<(u32, usize)> = Vec::with_capacity(streams.len());
        for &(_, data) in streams {
            if data.is_empty() {
                stream_meta.push((ENDOFCHAIN, 0));
                continue;
            }
            let first = sector_data.len() as u32;
            let count = data.len().div_ceil(SECTOR);
            for i in 0..count {
                let mut sec = [0u8; SECTOR];
                let start = i * SECTOR;
                let end = (start + SECTOR).min(data.len());
                sec[..end - start].copy_from_slice(&data[start..end]);
                sector_data.push(sec);
                let next = if i + 1 < count {
                    (first as usize + i + 1) as u32
                } else {
                    ENDOFCHAIN
                };
                fat.push(next);
            }
            stream_meta.push((first, data.len()));
        }

        // Allocate FAT sectors.
        let entries_per_fat = SECTOR / 4;
        let mut fat_sector_indices: Vec<u32> = Vec::new();
        loop {
            let needed = fat.len().div_ceil(entries_per_fat);
            if fat_sector_indices.len() >= needed {
                break;
            }
            let idx = sector_data.len() as u32;
            sector_data.push([0u8; SECTOR]);
            fat.push(FATSECT);
            fat_sector_indices.push(idx);
        }

        // Populate directory entries (Root Entry + streams).
        let write_dir_entry = |secs: &mut [[u8; SECTOR]],
                               idx: usize,
                               name: &str,
                               obj_type: u8,
                               start_sec: u32,
                               size: usize| {
            let sec_i = idx / 4;
            let off = (idx % 4) * 128;
            let e = &mut secs[sec_i][off..off + 128];
            let utf16: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            for (i, unit) in utf16.iter().take(32).enumerate() {
                e[i * 2..i * 2 + 2].copy_from_slice(&unit.to_le_bytes());
            }
            let name_bytes = (utf16.len().min(32) * 2) as u16;
            e[64..66].copy_from_slice(&name_bytes.to_le_bytes());
            e[66] = obj_type;
            e[67] = 1; // black
            e[68..72].copy_from_slice(&FREESECT.to_le_bytes());
            e[72..76].copy_from_slice(&FREESECT.to_le_bytes());
            e[76..80].copy_from_slice(&FREESECT.to_le_bytes());
            e[116..120].copy_from_slice(&start_sec.to_le_bytes());
            e[120..124].copy_from_slice(&(size as u32).to_le_bytes());
        };

        write_dir_entry(&mut sector_data, 0, "Root Entry", 5, ENDOFCHAIN, 0);
        if !streams.is_empty() {
            // Point Root Entry child to entry 1; chain siblings via right-sibling.
            sector_data[0][76..80].copy_from_slice(&1u32.to_le_bytes());
        }
        for (i, &(name, _)) in streams.iter().enumerate() {
            let (start_sec, size) = stream_meta[i];
            let entry_idx = i + 1;
            write_dir_entry(&mut sector_data, entry_idx, name, 2, start_sec, size);
            if i + 1 < streams.len() {
                let sec_i = entry_idx / 4;
                let off = (entry_idx % 4) * 128;
                sector_data[sec_i][off + 72..off + 76]
                    .copy_from_slice(&((entry_idx + 1) as u32).to_le_bytes());
            }
        }

        // Write FAT tables into their reserved sectors.
        while fat.len() < fat_sector_indices.len() * entries_per_fat {
            fat.push(FREESECT);
        }
        for (fi, &sec_idx) in fat_sector_indices.iter().enumerate() {
            let sec = &mut sector_data[sec_idx as usize];
            for j in 0..entries_per_fat {
                let v = fat[fi * entries_per_fat + j];
                sec[j * 4..j * 4 + 4].copy_from_slice(&v.to_le_bytes());
            }
        }

        // Build 512-byte CFBF header.
        let mut out = vec![0u8; SECTOR * (1 + sector_data.len())];
        out[0..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
        out[0x18..0x1A].copy_from_slice(&0x003Eu16.to_le_bytes());
        out[0x1A..0x1C].copy_from_slice(&0x0003u16.to_le_bytes());
        out[0x1C..0x1E].copy_from_slice(&0xFFFEu16.to_le_bytes());
        out[0x1E..0x20].copy_from_slice(&9u16.to_le_bytes()); // 512-byte sectors
        out[0x20..0x22].copy_from_slice(&6u16.to_le_bytes()); // 64-byte mini sectors
        out[0x2C..0x30].copy_from_slice(&(fat_sector_indices.len() as u32).to_le_bytes());
        out[0x30..0x34].copy_from_slice(&0u32.to_le_bytes()); // first dir sector = 0
        out[0x38..0x3C].copy_from_slice(&0u32.to_le_bytes()); // mini cutoff = 0 (all regular sectors)
        out[0x3C..0x40].copy_from_slice(&ENDOFCHAIN.to_le_bytes());
        out[0x44..0x48].copy_from_slice(&ENDOFCHAIN.to_le_bytes());
        for i in 0..109 {
            let v = if i < fat_sector_indices.len() {
                fat_sector_indices[i]
            } else {
                FREESECT
            };
            out[0x4C + i * 4..0x4C + (i + 1) * 4].copy_from_slice(&v.to_le_bytes());
        }

        for (i, sec) in sector_data.iter().enumerate() {
            let off = (i + 1) * SECTOR;
            out[off..off + SECTOR].copy_from_slice(sec);
        }
        out
    }

    fn build_agile_fixture(
        password: &str,
        key_bits: usize,
        hash_alg: AgileHashAlg,
        hash_name: &str,
        spin_count: u32,
        plaintext: &[u8],
    ) -> Vec<u8> {
        let key_len = key_bits / 8;
        let hash_len = hash_alg.output_len();
        let kd_salt: Vec<u8> = (0..16u8)
            .map(|i| i.wrapping_mul(3).wrapping_add(1))
            .collect();
        let pw_salt: Vec<u8> = (0..16u8)
            .map(|i| i.wrapping_mul(5).wrapping_add(7))
            .collect();
        let verifier_plain: [u8; 16] = core::array::from_fn(|i| 0xA0 + i as u8);
        let package_key: Vec<u8> = (0..key_len).map(|i| 0x42u8.wrapping_add(i as u8)).collect();

        let mut pw_u16 = Vec::new();
        encode_utf16le_into(password, &mut pw_u16);
        let h_spin = hash_alg.spin_hash(&pw_salt, &pw_u16, spin_count);

        let k_in = agile_derive_key(hash_alg, &h_spin, &BLK_VERIFIER_HASH_INPUT, key_len);
        let k_val = agile_derive_key(hash_alg, &h_spin, &BLK_VERIFIER_HASH_VALUE, key_len);
        let k_ek = agile_derive_key(hash_alg, &h_spin, &BLK_ENCRYPTED_KEY_VALUE, key_len);
        let iv = agile_iv_from_bytes(&pw_salt);

        let enc_vh_input = AesCipher::new(&k_in[..key_len])
            .unwrap()
            .encrypt_cbc_no_pad(iv, &verifier_plain);
        let vh_plain = hash_alg.hash_one(&verifier_plain);
        let vh_padded_len = hash_len.div_ceil(16) * 16;
        let mut vh_padded = vec![0u8; vh_padded_len];
        vh_padded[..hash_len].copy_from_slice(vh_plain.as_slice());
        let enc_vh_value = AesCipher::new(&k_val[..key_len])
            .unwrap()
            .encrypt_cbc_no_pad(iv, &vh_padded);
        let enc_key_value = AesCipher::new(&k_ek[..key_len])
            .unwrap()
            .encrypt_cbc_no_pad(iv, &package_key);

        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<encryption xmlns="http://schemas.microsoft.com/office/2006/encryption" xmlns:p="http://schemas.microsoft.com/office/2006/keyEncryptor/password">
  <keyData saltSize="16" blockSize="16" keyBits="{key_bits}" hashSize="{hash_len}" cipherAlgorithm="AES" cipherChaining="ChainingModeCBC" hashAlgorithm="{hash_name}" saltValue="{kd_salt_b64}"/>
  <keyEncryptors>
    <keyEncryptor uri="http://schemas.microsoft.com/office/2006/keyEncryptor/password">
      <p:encryptedKey spinCount="{spin_count}" saltSize="16" blockSize="16" keyBits="{key_bits}" hashSize="{hash_len}" cipherAlgorithm="AES" cipherChaining="ChainingModeCBC" hashAlgorithm="{hash_name}" saltValue="{pw_salt_b64}" encryptedVerifierHashInput="{in_b64}" encryptedVerifierHashValue="{val_b64}" encryptedKeyValue="{ek_b64}"/>
    </keyEncryptor>
  </keyEncryptors>
</encryption>"#,
            kd_salt_b64 = BASE64_STD.encode(&kd_salt),
            pw_salt_b64 = BASE64_STD.encode(&pw_salt),
            in_b64 = BASE64_STD.encode(&enc_vh_input),
            val_b64 = BASE64_STD.encode(&enc_vh_value),
            ek_b64 = BASE64_STD.encode(&enc_key_value),
        );

        let mut enc_info = Vec::new();
        enc_info.extend_from_slice(&4u16.to_le_bytes());
        enc_info.extend_from_slice(&4u16.to_le_bytes());
        enc_info.extend_from_slice(&0x40u32.to_le_bytes());
        enc_info.extend_from_slice(xml.as_bytes());

        // Encrypt package in 4096-byte segments.
        let pkg_cipher = AesCipher::new(&package_key).unwrap();
        let mut enc_pkg = Vec::new();
        enc_pkg.extend_from_slice(&(plaintext.len() as u64).to_le_bytes());
        for (seg_idx, seg) in plaintext.chunks(AGILE_SEGMENT_SIZE).enumerate() {
            let padded_len = seg.len().div_ceil(16) * 16;
            let mut buf = vec![0u8; padded_len];
            buf[..seg.len()].copy_from_slice(seg);
            let seg_iv_hash = hash_alg.hash_two(&kd_salt, &(seg_idx as u32).to_le_bytes());
            let seg_iv = agile_iv_from_bytes(seg_iv_hash.as_slice());
            enc_pkg.extend_from_slice(&pkg_cipher.encrypt_cbc_no_pad(seg_iv, &buf));
        }

        build_ole_container(&[
            ("EncryptionInfo", &enc_info),
            ("EncryptedPackage", &enc_pkg),
        ])
    }

    fn build_standard_aes_fixture(password: &str, key_bits: u32, plaintext: &[u8]) -> Vec<u8> {
        let key_len = (key_bits / 8) as usize;
        let alg_id = match key_bits {
            128 => ALG_ID_AES_128,
            192 => ALG_ID_AES_192,
            256 => ALG_ID_AES_256,
            _ => panic!("bad key_bits"),
        };
        let salt: [u8; 16] = core::array::from_fn(|i| 0x11 + i as u8);
        let verifier_plain: [u8; 16] = core::array::from_fn(|i| 0x55 + i as u8);

        let mut pw_u16 = Vec::new();
        encode_utf16le_into(password, &mut pw_u16);
        let key = derive_standard_aes_key(&salt, &pw_u16, key_len);
        let cipher = AesCipher::new(&key[..key_len]).unwrap();

        let enc_ver = cipher.encrypt_block(verifier_plain);
        let vh = Sha1::digest(verifier_plain);
        let mut vh_padded = [0u8; 32];
        vh_padded[..20].copy_from_slice(vh.as_slice());
        let mut b0 = [0u8; 16];
        let mut b1 = [0u8; 16];
        b0.copy_from_slice(&vh_padded[..16]);
        b1.copy_from_slice(&vh_padded[16..32]);
        let enc_vh0 = cipher.encrypt_block(b0);
        let enc_vh1 = cipher.encrypt_block(b1);

        let mut enc_info = Vec::new();
        enc_info.extend_from_slice(&3u16.to_le_bytes()); // vMajor
        enc_info.extend_from_slice(&2u16.to_le_bytes()); // vMinor
        enc_info.extend_from_slice(&(STD_FLAG_CRYPTOAPI | STD_FLAG_AES).to_le_bytes());
        enc_info.extend_from_slice(&32u32.to_le_bytes()); // headerSize
        enc_info.extend_from_slice(&(STD_FLAG_CRYPTOAPI | STD_FLAG_AES).to_le_bytes());
        enc_info.extend_from_slice(&0u32.to_le_bytes()); // sizeExtra
        enc_info.extend_from_slice(&alg_id.to_le_bytes());
        enc_info.extend_from_slice(&ALG_ID_HASH_SHA1.to_le_bytes());
        enc_info.extend_from_slice(&key_bits.to_le_bytes());
        enc_info.extend_from_slice(&PROV_RSA_AES.to_le_bytes());
        enc_info.extend_from_slice(&0u32.to_le_bytes()); // reserved1
        enc_info.extend_from_slice(&0u32.to_le_bytes()); // reserved2
        // EncryptionVerifier
        enc_info.extend_from_slice(&16u32.to_le_bytes()); // saltSize
        enc_info.extend_from_slice(&salt);
        enc_info.extend_from_slice(&enc_ver);
        enc_info.extend_from_slice(&20u32.to_le_bytes()); // verifierHashSize
        enc_info.extend_from_slice(&enc_vh0);
        enc_info.extend_from_slice(&enc_vh1);

        // Encrypt package with AES-ECB.
        let mut enc_pkg = Vec::new();
        enc_pkg.extend_from_slice(&(plaintext.len() as u64).to_le_bytes());
        let padded_len = plaintext.len().div_ceil(16) * 16;
        let mut buf = vec![0u8; padded_len];
        buf[..plaintext.len()].copy_from_slice(plaintext);
        for chunk in buf.chunks_exact(16) {
            let mut blk = [0u8; 16];
            blk.copy_from_slice(chunk);
            enc_pkg.extend_from_slice(&cipher.encrypt_block(blk));
        }

        build_ole_container(&[
            ("EncryptionInfo", &enc_info),
            ("EncryptedPackage", &enc_pkg),
        ])
    }

    fn build_legacy_rc4_header(password: &str) -> Vec<u8> {
        let salt: [u8; 16] = core::array::from_fn(|i| 0x22 + i as u8);
        let verifier_plain: [u8; 16] = core::array::from_fn(|i| 0x77 + i as u8);
        let mut pw_u16 = Vec::new();
        encode_utf16le_into(password, &mut pw_u16);
        let h0 = Md5::digest(&pw_u16);
        let t5 = &h0.as_slice()[..5];
        let mut mid = Md5::new();
        for _ in 0..16 {
            mid.update(t5);
            mid.update(salt);
        }
        let h1 = mid.finalize();
        let mut final_md5 = Md5::new();
        final_md5.update(&h1.as_slice()[..5]);
        final_md5.update(0u32.to_le_bytes());
        let rc4_key = final_md5.finalize();

        let mut rc4 = Rc4::new(rc4_key.as_slice());
        let mut enc_ver = verifier_plain;
        rc4.apply_keystream(&mut enc_ver);
        let vh = Md5::digest(verifier_plain);
        let mut enc_vh = [0u8; 16];
        enc_vh.copy_from_slice(vh.as_slice());
        rc4.apply_keystream(&mut enc_vh);

        let mut hdr = Vec::new();
        hdr.extend_from_slice(&1u16.to_le_bytes());
        hdr.extend_from_slice(&1u16.to_le_bytes());
        hdr.extend_from_slice(&salt);
        hdr.extend_from_slice(&enc_ver);
        hdr.extend_from_slice(&enc_vh);
        hdr
    }

    #[test]
    fn agile_aes256_sha512_verify_and_decrypt_roundtrip() {
        let payload = b"PK\x03\x04fake-ooxml-zip-payload-spanning-test";
        let mut big_payload = payload.to_vec();
        big_payload.resize(5000, b'Z'); // crosses 4096-byte segment boundary!

        let ole = build_agile_fixture(
            "OpenSesame!",
            256,
            AgileHashAlg::Sha512,
            "SHA512",
            100,
            &big_payload,
        );
        let target = OfficeCrackTarget::from_bytes(&ole).expect("parse agile 256");
        assert!(target.info().supported);
        assert!(target.info().cipher.contains("AES-256"));
        assert!(target.info().cipher.contains("SHA-512"));
        assert!(target.verify("OpenSesame!"));
        assert!(!target.verify("WrongPassword"));

        let dec = decrypt_office_package(&ole, "OpenSesame!").expect("decrypt agile 256");
        assert_eq!(dec.len(), 1);
        assert_eq!(dec[0].0, "decrypted_office_package.zip");
        assert_eq!(dec[0].1, big_payload);
        assert!(decrypt_office_package(&ole, "WrongPassword").is_err());
    }

    #[test]
    fn agile_aes128_sha256_and_100k_parse() {
        let payload = b"PK\x03\x04agile128";
        let ole = build_agile_fixture("hunter2", 128, AgileHashAlg::Sha256, "SHA256", 50, payload);
        let target = OfficeCrackTarget::from_bytes(&ole).expect("parse agile 128");
        assert!(target.verify("hunter2"));
        assert!(!target.verify("hunter3"));
        let dec = decrypt_office_package(&ole, "hunter2").expect("decrypt agile 128");
        assert_eq!(dec[0].1, payload);

        // Verify standard 100,000 spinCount parses cleanly without exceeding MAX_SPIN_COUNT.
        let ole_100k =
            build_agile_fixture("pw", 256, AgileHashAlg::Sha512, "SHA512", 100_000, b"x");
        let t_100k = OfficeCrackTarget::from_bytes(&ole_100k).expect("parse 100k agile");
        assert!(t_100k.info().cipher.contains("100000 rounds"));
    }

    #[test]
    fn standard_aes128_sha1_verify_and_decrypt_roundtrip() {
        let payload = b"PK\x03\x04standard-aes-128-content";
        let ole = build_standard_aes_fixture("Secret99", 128, payload);
        let target = OfficeCrackTarget::from_bytes(&ole).expect("parse standard aes");
        assert!(target.info().supported);
        assert!(target.info().cipher.contains("AES-128"));
        assert!(target.verify("Secret99"));
        assert!(!target.verify("Secret98"));

        let dec = decrypt_office_package(&ole, "Secret99").expect("decrypt standard aes");
        assert_eq!(dec.len(), 1);
        assert_eq!(dec[0].0, "decrypted_office_package.zip");
        assert_eq!(dec[0].1, payload);
        assert!(decrypt_office_package(&ole, "Nope").is_err());
    }

    #[test]
    fn legacy_word_and_excel_rc4_verify() {
        let hdr = build_legacy_rc4_header("Velvet");

        // Word .doc using 1Table
        let mut word_doc = vec![0u8; 32];
        let wflags = WORD_FLAG_ENCRYPTED | WORD_FLAG_WHICH_TBL_STM;
        word_doc[0x0A..0x0C].copy_from_slice(&wflags.to_le_bytes());
        let doc_ole = build_ole_container(&[("WordDocument", &word_doc), ("1Table", &hdr)]);
        let wt = OfficeCrackTarget::from_bytes(&doc_ole).expect("parse word rc4");
        assert!(wt.info().cipher.contains("Word"));
        assert!(wt.verify("Velvet"));
        assert!(!wt.verify("velvet"));
        let err = decrypt_office_package(&doc_ole, "Velvet").unwrap_err();
        assert!(err.contains("not implemented"));

        // Excel .xls BIFF8 FILEPASS record
        let mut workbook = Vec::new();
        let fp_len = (2 + hdr.len()) as u16;
        workbook.extend_from_slice(&BIFF_REC_FILEPASS.to_le_bytes());
        workbook.extend_from_slice(&fp_len.to_le_bytes());
        workbook.extend_from_slice(&1u16.to_le_bytes()); // RC4
        workbook.extend_from_slice(&hdr);
        workbook.extend_from_slice(&BIFF_REC_EOF.to_le_bytes());
        workbook.extend_from_slice(&0u16.to_le_bytes());
        let xls_ole = build_ole_container(&[("Workbook", &workbook)]);
        let xt = OfficeCrackTarget::from_bytes(&xls_ole).expect("parse excel rc4");
        assert!(xt.info().cipher.contains("Excel"));
        assert!(xt.verify("Velvet"));
        assert!(!xt.verify("Wrong"));
    }

    #[test]
    fn empty_truncated_malformed_and_unsupported_inputs() {
        assert_eq!(
            OfficeCrackTarget::from_bytes(&[]).err(),
            Some(CrackError::NotEncrypted)
        );
        assert_eq!(
            OfficeCrackTarget::from_bytes(b"not an ole file").err(),
            Some(CrackError::NotEncrypted)
        );

        // Unencrypted OLE container
        let plain_ole = build_ole_container(&[("WordDocument", &[0u8; 32])]);
        assert_eq!(
            OfficeCrackTarget::from_bytes(&plain_ole).err(),
            Some(CrackError::NotEncrypted)
        );

        // Truncated EncryptionInfo
        let trunc_ole = build_ole_container(&[("EncryptionInfo", &[4, 0, 4, 0])]);
        assert!(matches!(
            OfficeCrackTarget::from_bytes(&trunc_ole),
            Err(CrackError::Malformed(_))
        ));

        // Word XOR obfuscation
        let mut obf_word = vec![0u8; 32];
        let flags = WORD_FLAG_ENCRYPTED | WORD_FLAG_OBFUSCATION;
        obf_word[0x0A..0x0C].copy_from_slice(&flags.to_le_bytes());
        let obf_ole = build_ole_container(&[("WordDocument", &obf_word)]);
        assert!(matches!(
            OfficeCrackTarget::from_bytes(&obf_ole),
            Err(CrackError::UnsupportedCipher(_))
        ));

        // Unsupported Agile cipher (TripleDES)
        let xml_3des = r#"<encryption><keyData saltSize="16" blockSize="8" keyBits="192" hashSize="20" cipherAlgorithm="3DES" cipherChaining="ChainingModeCBC" hashAlgorithm="SHA1" saltValue="AAAAAAAAAAAAAAAAAAAAAA=="/><keyEncryptors><keyEncryptor uri="http://schemas.microsoft.com/office/2006/keyEncryptor/password"><p:encryptedKey spinCount="10" saltSize="16" blockSize="8" keyBits="192" hashSize="20" cipherAlgorithm="3DES" cipherChaining="ChainingModeCBC" hashAlgorithm="SHA1" saltValue="AAAAAAAAAAAAAAAAAAAAAA==" encryptedVerifierHashInput="AAAAAAAAAAAAAAAAAAAAAA==" encryptedVerifierHashValue="AAAAAAAAAAAAAAAAAAAAAAAAAAA=" encryptedKeyValue="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"/></keyEncryptor></keyEncryptors></encryption>"#;
        let mut ei_3des = vec![4, 0, 4, 0, 0x40, 0, 0, 0];
        ei_3des.extend_from_slice(xml_3des.as_bytes());
        let ole_3des = build_ole_container(&[("EncryptionInfo", &ei_3des)]);
        assert!(matches!(
            OfficeCrackTarget::from_bytes(&ole_3des),
            Err(CrackError::UnsupportedCipher(_))
        ));
    }

    #[test]
    fn rc4_cryptoapi_40_and_128_bit_verify() {
        for key_bits in [40u32, 128u32] {
            let password = "cryptoapi";
            let mut pw16 = Vec::new();
            encode_utf16le_into(password, &mut pw16);
            let salt = [0x31u8; 16];
            let mut h0 = Sha1::new();
            h0.update(salt);
            h0.update(&pw16);
            let h0 = h0.finalize();
            let mut h_blk = Sha1::new();
            h_blk.update(h0);
            h_blk.update(0u32.to_le_bytes());
            let h_blk = h_blk.finalize();
            let mut key = [0u8; 16];
            let key_len = (key_bits / 8) as usize;
            key[..key_len].copy_from_slice(&h_blk[..key_len]);
            let rc4_key = if key_bits == 40 {
                &key[..16]
            } else {
                &key[..key_len]
            };

            let plain_verifier = [0x5Au8; 16];
            let plain_hash = Sha1::digest(plain_verifier);
            let mut rc4 = Rc4::new(rc4_key);
            let enc_verifier = rc4.process(&plain_verifier);
            let enc_hash = rc4.process(plain_hash.as_slice());

            let header_size = 32u32;
            let mut enc_info = Vec::new();
            enc_info.extend_from_slice(&3u16.to_le_bytes()); // vMajor = 3
            enc_info.extend_from_slice(&2u16.to_le_bytes()); // vMinor = 2
            enc_info.extend_from_slice(&STD_FLAG_CRYPTOAPI.to_le_bytes());
            enc_info.extend_from_slice(&header_size.to_le_bytes());
            enc_info.extend_from_slice(&STD_FLAG_CRYPTOAPI.to_le_bytes());
            enc_info.extend_from_slice(&0u32.to_le_bytes()); // sizeExtra
            enc_info.extend_from_slice(&ALG_ID_RC4.to_le_bytes());
            enc_info.extend_from_slice(&ALG_ID_HASH_SHA1.to_le_bytes());
            enc_info.extend_from_slice(&key_bits.to_le_bytes());
            enc_info.extend_from_slice(&PROV_RSA_FULL.to_le_bytes());
            enc_info.extend_from_slice(&0u32.to_le_bytes());
            enc_info.extend_from_slice(&0u32.to_le_bytes());
            // EncryptionVerifier
            enc_info.extend_from_slice(&16u32.to_le_bytes());
            enc_info.extend_from_slice(&salt);
            enc_info.extend_from_slice(&enc_verifier);
            enc_info.extend_from_slice(&20u32.to_le_bytes());
            enc_info.extend_from_slice(&enc_hash);

            let ole = build_ole_container(&[("EncryptionInfo", &enc_info)]);
            let target = OfficeCrackTarget::from_bytes(&ole).expect("parse rc4 cryptoapi");
            assert!(target.info().supported);
            assert!(target.verify(password));
            assert!(!target.verify("wrong"));
        }
    }

    #[test]
    fn target_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<OfficeCrackTarget>();
    }
}
