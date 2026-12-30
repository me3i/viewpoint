//! Static-only Android APK analyzer (pure safe Rust, zero external crates).
//!
//! - Parses binary `AndroidManifest.xml` (AXML string pool + start-element attrs):
//!   package name, permissions, exported components, `debuggable`, `usesCleartextTraffic`
//! - Parses `classes*.dex` headers: class/method/string/type counts + suspicious API strings
//! - Lists native `.so` libraries under `lib/` (extracted for ELF analysis by `ArchiveAnalyzer`)

use std::collections::BTreeSet;
use std::io::{Cursor, Read};

use viewpoint_core::{
    Analyzer, AnalyzerContext, AnalyzerOutput, Confidence, EvidenceStatus, FindingDraft,
    MetadataEntry, Severity,
};

const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
const MAX_DEX_BYTES: usize = 16 * 1024 * 1024;
const MAX_STRING_POOL: usize = 20_000;

const AXML_MAGIC: u32 = 0x0008_0003;
const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
const TYPE_STRING: u8 = 0x03;
const TYPE_INT_BOOLEAN: u8 = 0x12;

const DANGEROUS_PERMS: &[&str] = &[
    "READ_SMS",
    "SEND_SMS",
    "RECEIVE_SMS",
    "READ_CONTACTS",
    "READ_CALL_LOG",
    "RECORD_AUDIO",
    "CAMERA",
    "ACCESS_FINE_LOCATION",
    "SYSTEM_ALERT_WINDOW",
    "REQUEST_INSTALL_PACKAGES",
    "BIND_ACCESSIBILITY_SERVICE",
];

const SUSPICIOUS_DEX_APIS: &[&str] = &[
    "DexClassLoader",
    "InMemoryDexClassLoader",
    "PathClassLoader",
    "Runtime",
    "exec",
    "ProcessBuilder",
    "SmsManager",
    "getDeviceId",
    "TelephonyManager",
];

/// Static-only analyzer for Android APK packages.
pub struct ApkAnalyzer;

impl Analyzer for ApkAnalyzer {
    fn name(&self) -> &'static str {
        "apk"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        ctx.identification.primary.id == "apk"
            || (ctx.identification.primary.id == "zip"
                && ctx.name.to_ascii_lowercase().ends_with(".apk"))
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        let mut out = AnalyzerOutput::default();
        let mut archive = match zip::ZipArchive::new(Cursor::new(ctx.data)) {
            Ok(a) => a,
            Err(_) => return out,
        };

        let mut native_libs: Vec<String> = Vec::new();
        let mut dex_names: Vec<String> = Vec::new();
        let mut has_manifest = false;

        for i in 0..archive.len().min(2048) {
            if let Ok(file) = archive.by_index(i) {
                let Ok(name_cow) = file.name() else {
                    continue;
                };
                let name = name_cow.into_owned();
                if name == "AndroidManifest.xml" {
                    has_manifest = true;
                } else if name.ends_with(".dex") && !name.contains('/') {
                    dex_names.push(name);
                } else if name.starts_with("lib/") && name.ends_with(".so") {
                    native_libs.push(name);
                }
            }
        }

        if !has_manifest && dex_names.is_empty() {
            return out;
        }

        if has_manifest
            && let Ok(f) = archive.by_name("AndroidManifest.xml")
            && let Some(bytes) = read_entry_capped(f, MAX_MANIFEST_BYTES)
        {
            parse_axml_manifest(&bytes, &mut out);
        }

        let mut total_classes = 0u64;
        let mut total_methods = 0u64;
        let mut total_strings = 0u64;
        let mut api_hits: BTreeSet<String> = BTreeSet::new();
        let mut dex_parsed = 0usize;

        for dex_name in dex_names.iter().take(16) {
            if let Ok(f) = archive.by_name(dex_name)
                && let Some(bytes) = read_entry_capped(f, MAX_DEX_BYTES)
                && let Some(hdr) = parse_dex_header(&bytes)
            {
                dex_parsed += 1;
                total_strings = total_strings.saturating_add(hdr.string_ids_size as u64);
                total_methods = total_methods.saturating_add(hdr.method_ids_size as u64);
                total_classes = total_classes.saturating_add(hdr.class_defs_size as u64);
                for &api in SUSPICIOUS_DEX_APIS {
                    if bytes.windows(api.len()).any(|w| w == api.as_bytes()) {
                        api_hits.insert(api.to_string());
                    }
                }
            }
        }

        if dex_parsed > 0 {
            out.metadata.push(MetadataEntry {
                group: "apk".to_string(),
                key: "dex_files".to_string(),
                value: dex_parsed.to_string(),
                offset: None,
            });
            out.metadata.push(MetadataEntry {
                group: "apk".to_string(),
                key: "dex_class_count".to_string(),
                value: total_classes.to_string(),
                offset: None,
            });
            out.metadata.push(MetadataEntry {
                group: "apk".to_string(),
                key: "dex_method_count".to_string(),
                value: total_methods.to_string(),
                offset: None,
            });
            out.metadata.push(MetadataEntry {
                group: "apk".to_string(),
                key: "dex_string_count".to_string(),
                value: total_strings.to_string(),
                offset: None,
            });
            // Require meaningful hits (avoid flagging generic "exec" alone without Runtime/DexClassLoader/SmsManager)
            let strong_hits: Vec<String> = api_hits
                .iter()
                .filter(|s| {
                    matches!(
                        s.as_str(),
                        "DexClassLoader"
                            | "InMemoryDexClassLoader"
                            | "ProcessBuilder"
                            | "SmsManager"
                            | "getDeviceId"
                    ) || (*s == "exec" && api_hits.contains("Runtime"))
                })
                .cloned()
                .collect();
            if !strong_hits.is_empty() {
                out.metadata.push(MetadataEntry {
                    group: "apk".to_string(),
                    key: "suspicious_dex_apis".to_string(),
                    value: strong_hits.join(", "),
                    offset: None,
                });
                out.findings.push(FindingDraft {
                    title: format!("APK DEX references {} notable API(s)", strong_hits.len()),
                    category: "android_apk".to_string(),
                    severity: Severity::Medium,
                    confidence: Confidence::Medium,
                    status: EvidenceStatus::Heuristic,
                    description: format!(
                        "DEX bytecode string scan matched: {}",
                        strong_hits.join(", ")
                    ),
                    evidence: strong_hits.join(", "),
                    offset: None,
                    extraction_hint: None,
                });
            }
        }

        if !native_libs.is_empty() {
            out.metadata.push(MetadataEntry {
                group: "apk".to_string(),
                key: "native_libs".to_string(),
                value: native_libs
                    .iter()
                    .take(20)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", "),
                offset: None,
            });
        }

        out
    }
}

fn read_entry_capped<R: Read>(reader: R, max: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut limited = reader.take((max as u64) + 1);
    limited.read_to_end(&mut out).ok()?;
    if out.len() > max {
        out.truncate(max);
    }
    Some(out)
}

struct DexHeader {
    string_ids_size: u32,
    method_ids_size: u32,
    class_defs_size: u32,
}

fn parse_dex_header(data: &[u8]) -> Option<DexHeader> {
    if data.len() < 112 || !data.starts_with(b"dex\n") || data[7] != 0 {
        return None;
    }
    let string_ids_size = u32::from_le_bytes([data[56], data[57], data[58], data[59]]);
    let method_ids_size = u32::from_le_bytes([data[88], data[89], data[90], data[91]]);
    let class_defs_size = u32::from_le_bytes([data[96], data[97], data[98], data[99]]);
    Some(DexHeader {
        string_ids_size,
        method_ids_size,
        class_defs_size,
    })
}

fn rd_u16(d: &[u8], off: usize) -> Option<u16> {
    let s = d.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn rd_u32(d: &[u8], off: usize) -> Option<u32> {
    let s = d.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn parse_axml_manifest(data: &[u8], out: &mut AnalyzerOutput) {
    if data.len() < 8 {
        return;
    }
    let Some(magic) = rd_u32(data, 0) else {
        return;
    };
    if magic != AXML_MAGIC {
        return;
    }
    let mut strings: Vec<String> = Vec::new();
    let mut package_name: Option<String> = None;
    let mut permissions: BTreeSet<String> = BTreeSet::new();
    let mut exported_components: Vec<String> = Vec::new();
    let mut debuggable = false;
    let mut cleartext = false;

    let mut pos = 8usize;
    while pos + 8 <= data.len() {
        let Some(chunk_type) = rd_u16(data, pos) else {
            break;
        };
        let Some(header_size) = rd_u16(data, pos + 2) else {
            break;
        };
        let Some(chunk_size) = rd_u32(data, pos + 4) else {
            break;
        };
        let csize = chunk_size as usize;
        if csize < 8 || pos.checked_add(csize).is_none_or(|e| e > data.len()) {
            break;
        }
        let chunk = &data[pos..pos + csize];
        let hlen = header_size as usize;

        if chunk_type == RES_STRING_POOL_TYPE && hlen >= 28 && chunk.len() >= hlen {
            strings = parse_string_pool(chunk);
        } else if chunk_type == RES_XML_START_ELEMENT_TYPE && chunk.len() >= hlen + 20 {
            let ext = &chunk[hlen..];
            let name_idx = rd_u32(ext, 4).unwrap_or(u32::MAX) as usize;
            let attr_start = rd_u16(ext, 8).unwrap_or(0) as usize;
            let attr_size = rd_u16(ext, 10).unwrap_or(20) as usize;
            let attr_count = rd_u16(ext, 12).unwrap_or(0) as usize;
            let elem_name = strings.get(name_idx).map(String::as_str).unwrap_or("");

            let mut comp_name: Option<String> = None;
            let mut is_exported = false;

            if attr_size >= 20 {
                for ai in 0..attr_count.min(128) {
                    let aoff = attr_start + ai * attr_size;
                    let Some(attr) = ext.get(aoff..aoff + 20) else {
                        break;
                    };
                    let aname_idx = rd_u32(attr, 4).unwrap_or(u32::MAX) as usize;
                    let raw_val_idx = rd_u32(attr, 8).unwrap_or(u32::MAX) as usize;
                    let val_type = attr[15];
                    let val_data = rd_u32(attr, 16).unwrap_or(0);
                    let aname = strings.get(aname_idx).map(String::as_str).unwrap_or("");
                    let sval = if val_type == TYPE_STRING {
                        strings.get(val_data as usize).map(String::as_str)
                    } else if raw_val_idx != u32::MAX as usize {
                        strings.get(raw_val_idx).map(String::as_str)
                    } else {
                        None
                    };
                    let bval = val_type == TYPE_INT_BOOLEAN && val_data != 0;

                    match (elem_name, aname) {
                        ("manifest", "package") => {
                            if let Some(p) = sval {
                                package_name = Some(p.to_string());
                            }
                        }
                        ("uses-permission" | "uses-permission-sdk-23", "name") => {
                            if let Some(p) = sval {
                                permissions.insert(p.to_string());
                            }
                        }
                        ("application", "debuggable") => {
                            if bval {
                                debuggable = true;
                            }
                        }
                        ("application", "usesCleartextTraffic") => {
                            if bval {
                                cleartext = true;
                            }
                        }
                        ("activity" | "service" | "receiver" | "provider", "name") => {
                            if let Some(n) = sval {
                                comp_name = Some(n.to_string());
                            }
                        }
                        ("activity" | "service" | "receiver" | "provider", "exported") if bval => {
                            is_exported = true;
                        }
                        _ => {}
                    }
                }
            }

            if is_exported {
                exported_components.push(format!(
                    "{elem_name}:{}",
                    comp_name.unwrap_or_else(|| "<unnamed>".to_string())
                ));
            }
        }

        pos += csize;
    }

    if let Some(pkg) = package_name {
        out.metadata.push(MetadataEntry {
            group: "apk".to_string(),
            key: "package_name".to_string(),
            value: pkg,
            offset: None,
        });
    }
    if !permissions.is_empty() {
        let perms_vec: Vec<String> = permissions.iter().cloned().collect();
        out.metadata.push(MetadataEntry {
            group: "apk".to_string(),
            key: "permissions".to_string(),
            value: perms_vec.join(", "),
            offset: None,
        });
        let dangerous: Vec<String> = perms_vec
            .iter()
            .filter(|p| DANGEROUS_PERMS.iter().any(|d| p.ends_with(d)))
            .cloned()
            .collect();
        if !dangerous.is_empty() {
            out.findings.push(FindingDraft {
                title: format!("APK requests {} sensitive permission(s)", dangerous.len()),
                category: "android_apk".to_string(),
                severity: Severity::Medium,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: format!(
                    "AndroidManifest.xml declares sensitive permissions: {}",
                    dangerous.join(", ")
                ),
                evidence: dangerous.join(", "),
                offset: None,
                extraction_hint: None,
            });
        }
    }
    if !exported_components.is_empty() {
        out.metadata.push(MetadataEntry {
            group: "apk".to_string(),
            key: "exported_components".to_string(),
            value: exported_components.join(", "),
            offset: None,
        });
    }
    if debuggable {
        out.findings.push(FindingDraft {
            title: "APK has android:debuggable=\"true\"".to_string(),
            category: "android_apk".to_string(),
            severity: Severity::Medium,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Confirmed,
            description: "Application manifest enables debugging (android:debuggable=true)."
                .to_string(),
            evidence: "application@debuggable=true".to_string(),
            offset: None,
            extraction_hint: None,
        });
    }
    if cleartext {
        out.findings.push(FindingDraft {
            title: "APK allows cleartext HTTP traffic (usesCleartextTraffic=true)".to_string(),
            category: "android_apk".to_string(),
            severity: Severity::Medium,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Confirmed,
            description: "Application manifest permits unencrypted HTTP network traffic."
                .to_string(),
            evidence: "application@usesCleartextTraffic=true".to_string(),
            offset: None,
            extraction_hint: None,
        });
    }
}

fn parse_string_pool(chunk: &[u8]) -> Vec<String> {
    let string_count = rd_u32(chunk, 8).unwrap_or(0) as usize;
    let flags = rd_u32(chunk, 16).unwrap_or(0);
    let strings_start = rd_u32(chunk, 20).unwrap_or(0) as usize;
    let is_utf8 = (flags & 0x100) != 0;
    let count = string_count.min(MAX_STRING_POOL);
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let Some(rel_off) = rd_u32(chunk, 28 + i * 4) else {
            break;
        };
        let off = strings_start.saturating_add(rel_off as usize);
        if off >= chunk.len() {
            out.push(String::new());
            continue;
        }
        if is_utf8 {
            // Two length-encoded varints (UTF-16 len, UTF-8 byte len)
            let mut p = off;
            let _u16_len = read_len8(&chunk[p..], &mut p);
            let byte_len = read_len8(chunk.get(p..).unwrap_or(&[]), &mut p);
            let s = chunk
                .get(p..p.saturating_add(byte_len).min(chunk.len()))
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .unwrap_or_default();
            out.push(s);
        } else {
            let char_len = rd_u16(chunk, off).unwrap_or(0) as usize;
            let p = off + 2;
            let byte_len = char_len.saturating_mul(2);
            let s = chunk
                .get(p..p.saturating_add(byte_len).min(chunk.len()))
                .map(|b| {
                    let units: Vec<u16> = b
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect();
                    String::from_utf16_lossy(&units)
                })
                .unwrap_or_default();
            out.push(s);
        }
    }
    out
}

fn read_len8(slice: &[u8], pos: &mut usize) -> usize {
    if slice.is_empty() {
        return 0;
    }
    let first = slice[0] as usize;
    if (first & 0x80) != 0 && slice.len() >= 2 {
        *pos += 2;
        ((first & 0x7F) << 8) | (slice[1] as usize)
    } else {
        *pos += 1;
        first
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use viewpoint_core::{ArtifactId, InvestigationMode, Limits, identify::identify};

    fn build_utf16_string_pool(strs: &[&str]) -> Vec<u8> {
        let mut offsets = Vec::new();
        let mut data = Vec::new();
        for s in strs {
            offsets.push(data.len() as u32);
            let units: Vec<u16> = s.encode_utf16().collect();
            data.extend_from_slice(&(units.len() as u16).to_le_bytes());
            for u in units {
                data.extend_from_slice(&u.to_le_bytes());
            }
            data.extend_from_slice(&[0, 0]);
        }
        let header_size = 28u16;
        let strings_start = header_size as usize + offsets.len() * 4;
        let chunk_size = strings_start + data.len();
        let mut out = Vec::with_capacity(chunk_size);
        out.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
        out.extend_from_slice(&header_size.to_le_bytes());
        out.extend_from_slice(&(chunk_size as u32).to_le_bytes());
        out.extend_from_slice(&(strs.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // style_count
        out.extend_from_slice(&0u32.to_le_bytes()); // flags (UTF-16)
        out.extend_from_slice(&(strings_start as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // styles_start
        for off in offsets {
            out.extend_from_slice(&off.to_le_bytes());
        }
        out.extend_from_slice(&data);
        out
    }

    fn build_start_elem(name_idx: u32, attrs: &[(u32, u8, u32)]) -> Vec<u8> {
        let header_size = 16u16;
        let ext_len = 20 + attrs.len() * 20;
        let chunk_size = header_size as usize + ext_len;
        let mut out = Vec::with_capacity(chunk_size);
        out.extend_from_slice(&RES_XML_START_ELEMENT_TYPE.to_le_bytes());
        out.extend_from_slice(&header_size.to_le_bytes());
        out.extend_from_slice(&(chunk_size as u32).to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes()); // line
        out.extend_from_slice(&u32::MAX.to_le_bytes()); // comment
        // ext
        out.extend_from_slice(&u32::MAX.to_le_bytes()); // ns
        out.extend_from_slice(&name_idx.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // attr_start
        out.extend_from_slice(&20u16.to_le_bytes()); // attr_size
        out.extend_from_slice(&(attrs.len() as u16).to_le_bytes());
        out.extend_from_slice(&[0u8; 6]);
        for &(aname, ty, val) in attrs {
            out.extend_from_slice(&u32::MAX.to_le_bytes()); // ns
            out.extend_from_slice(&aname.to_le_bytes());
            let raw = if ty == TYPE_STRING { val } else { u32::MAX };
            out.extend_from_slice(&raw.to_le_bytes());
            out.extend_from_slice(&8u16.to_le_bytes()); // typed value size
            out.push(0);
            out.push(ty);
            out.extend_from_slice(&val.to_le_bytes());
        }
        out
    }

    #[test]
    fn parses_synthetic_apk_axml_and_dex() {
        let strs = [
            "manifest",
            "package",
            "com.example.vuln",
            "uses-permission",
            "name",
            "android.permission.SEND_SMS",
            "application",
            "debuggable",
            "usesCleartextTraffic",
            "activity",
            "com.example.Main",
            "exported",
        ];
        let pool = build_utf16_string_pool(&strs);
        let e1 = build_start_elem(0, &[(1, TYPE_STRING, 2)]);
        let e2 = build_start_elem(3, &[(4, TYPE_STRING, 5)]);
        let e3 = build_start_elem(6, &[(7, TYPE_INT_BOOLEAN, 1), (8, TYPE_INT_BOOLEAN, 1)]);
        let e4 = build_start_elem(9, &[(4, TYPE_STRING, 10), (11, TYPE_INT_BOOLEAN, 1)]);
        let total = 8 + pool.len() + e1.len() + e2.len() + e3.len() + e4.len();
        let mut axml = Vec::with_capacity(total);
        axml.extend_from_slice(&AXML_MAGIC.to_le_bytes());
        axml.extend_from_slice(&(total as u32).to_le_bytes());
        axml.extend_from_slice(&pool);
        axml.extend_from_slice(&e1);
        axml.extend_from_slice(&e2);
        axml.extend_from_slice(&e3);
        axml.extend_from_slice(&e4);

        let mut dex = vec![0u8; 256];
        dex[0..8].copy_from_slice(b"dex\n035\0");
        dex[56..60].copy_from_slice(&42u32.to_le_bytes()); // strings
        dex[88..92].copy_from_slice(&17u32.to_le_bytes()); // methods
        dex[96..100].copy_from_slice(&5u32.to_le_bytes()); // classes
        dex[128..142].copy_from_slice(b"DexClassLoader");

        let mut apk_bytes = Vec::new();
        {
            let mut z = zip::ZipWriter::new(Cursor::new(&mut apk_bytes));
            let opts = zip::write::SimpleFileOptions::default();
            z.start_file("AndroidManifest.xml", opts).unwrap();
            z.write_all(&axml).unwrap();
            z.start_file("classes.dex", opts).unwrap();
            z.write_all(&dex).unwrap();
            z.finish().unwrap();
        }

        let id = ArtifactId("apk1".to_string());
        let ident = identify(&apk_bytes, "app.apk");
        assert_eq!(ident.primary.id, "apk");
        let limits = Limits::for_mode(InvestigationMode::Deep);
        let out = ApkAnalyzer.analyze(&AnalyzerContext {
            id: &id,
            name: "app.apk",
            data: &apk_bytes,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Deep,
            limits: &limits,
        });
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "package_name" && m.value == "com.example.vuln")
        );
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "dex_class_count" && m.value == "5")
        );
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "dex_method_count" && m.value == "17")
        );
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "exported_components" && m.value.contains("com.example.Main"))
        );
        assert!(out.findings.iter().any(|f| f.title.contains("debuggable")));
        assert!(out.findings.iter().any(|f| f.title.contains("cleartext")));
        assert!(
            out.findings
                .iter()
                .any(|f| f.title.contains("sensitive permission"))
        );
        assert!(
            out.findings
                .iter()
                .any(|f| f.description.contains("DexClassLoader"))
        );
    }

    #[test]
    fn empty_and_truncated_apk_inputs_are_safe() {
        let id = ArtifactId("apk2".to_string());
        let limits = Limits::for_mode(InvestigationMode::Deep);
        for data in [&[][..], b"PK\x03\x04", b"\x03\x00\x08\x00"] {
            let ident = identify(data, "bad.apk");
            let _ = ApkAnalyzer.analyze(&AnalyzerContext {
                id: &id,
                name: "bad.apk",
                data,
                identification: &ident,
                depth: 0,
                decode_depth: 0,
                mode: InvestigationMode::Deep,
                limits: &limits,
            });
        }
    }
}
