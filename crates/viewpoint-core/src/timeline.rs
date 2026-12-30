//! Unified chronological timeline built strictly by aggregating timestamps
//! already extracted across an investigation (no extra parsing).

use std::collections::HashSet;

use crate::model::{ArtifactRecord, Finding, TimelineEntry};

const MAX_TIMELINE_ENTRIES: usize = 1_000;

/// Aggregate and chronologically sort all recognized timestamps across artifacts and findings.
#[must_use]
pub fn build_timeline(artifacts: &[ArtifactRecord], findings: &[Finding]) -> Vec<TimelineEntry> {
    let mut entries: Vec<TimelineEntry> = Vec::new();
    let mut seen: HashSet<(String, String, String)> = HashSet::new();

    for art in artifacts {
        for m in &art.metadata {
            if entries.len() >= MAX_TIMELINE_ENTRIES {
                break;
            }
            if !is_timestamp_key(&m.group, &m.key) {
                continue;
            }
            let Some(ts) = normalize_timestamp(&m.value) else {
                continue;
            };
            let source = normalize_source(&m.group);
            let label = format!("{} = {}", m.key, m.value.trim());
            let dedup_key = (ts.clone(), art.id.0.clone(), label.clone());
            if seen.insert(dedup_key) {
                entries.push(TimelineEntry {
                    timestamp: ts,
                    source,
                    artifact_id: art.id.clone(),
                    artifact_name: art.name.clone(),
                    label,
                    offset: m.offset,
                });
            }
        }
    }

    // Surface EVTX event timestamps embedded in findings descriptions (already parsed by evtx analyzer).
    for f in findings {
        if entries.len() >= MAX_TIMELINE_ENTRIES {
            break;
        }
        if f.category != "windows_evtx" {
            continue;
        }
        if let Some(ts_raw) = extract_evtx_timestamp(&f.description)
            && let Some(ts) = normalize_timestamp(ts_raw)
        {
            let label = f.title.clone();
            let art_id = f.artifact_id.clone();
            let dedup_key = (ts.clone(), art_id.0.clone(), label.clone());
            if seen.insert(dedup_key) {
                let art_name = artifacts
                    .iter()
                    .find(|a| a.id == art_id)
                    .map(|a| a.name.clone())
                    .unwrap_or_else(|| art_id.0.clone());
                entries.push(TimelineEntry {
                    timestamp: ts,
                    source: "evtx".to_string(),
                    artifact_id: art_id,
                    artifact_name: art_name,
                    label,
                    offset: f.offset,
                });
            }
        }
    }

    entries.sort_by(|a, b| {
        a.timestamp
            .cmp(&b.timestamp)
            .then_with(|| a.source.cmp(&b.source))
            .then_with(|| a.artifact_id.cmp(&b.artifact_id))
            .then_with(|| a.label.cmp(&b.label))
    });
    entries
}

fn normalize_source(group: &str) -> String {
    let g = group.to_ascii_lowercase();
    if g.contains("exif") || g.contains("xmp") || g.contains("image") {
        "exif".to_string()
    } else if g.contains("pdf") {
        "pdf".to_string()
    } else if g.contains("office") || g.contains("ooxml") || g.contains("ole") {
        "office".to_string()
    } else if g.contains("registry") {
        "registry".to_string()
    } else if g.contains("evtx") {
        "evtx".to_string()
    } else if g.contains("prefetch") {
        "prefetch".to_string()
    } else if g.contains("recycle") {
        "recycle_bin".to_string()
    } else if g.contains("browser") {
        "browser".to_string()
    } else if g.contains("pcap") || g.contains("network") {
        "pcap".to_string()
    } else if g.contains("crypto") || g.contains("cert") {
        "cert".to_string()
    } else if g.contains("ntfs") || g.contains("fat") || g.contains("iso") || g.contains("fs") {
        "fs".to_string()
    } else {
        g
    }
}

fn is_timestamp_key(group: &str, key: &str) -> bool {
    let g = group.to_ascii_lowercase();
    let k = key.to_ascii_lowercase();
    if k.contains("timestamp")
        || k.contains("date")
        || k.contains("created")
        || k.contains("modified")
        || k.contains("last_run_time")
        || k.contains("deletion_time")
        || k.contains("last_write")
        || k.contains("visit_time")
        || k.contains("download_time")
        || k.contains("not_before")
        || k.contains("not_after")
        || k.contains("first_packet")
        || k.contains("last_packet")
        || k.ends_with("_time")
    {
        return true;
    }
    g.contains("exif") && k.contains("time")
}

fn extract_evtx_timestamp(desc: &str) -> Option<&str> {
    let pos = desc.find(" at ")?;
    let rest = &desc[pos + 4..];
    let end = rest.find(':')?;
    // Allow colons inside HH:MM:SS by searching for ": "
    let _ = end;
    let end2 = rest.find(": ")?;
    let cand = rest[..end2].trim();
    if cand.len() >= 19 && cand.as_bytes()[4] == b'-' {
        Some(cand)
    } else {
        None
    }
}

/// Normalize common forensic timestamp formats to canonical `YYYY-MM-DDTHH:MM:SSZ` when valid.
#[must_use]
pub fn normalize_timestamp(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.len() < 10 {
        return None;
    }

    // PDF date format: D:YYYYMMDDHHMMSS...
    if let Some(rest) = s.strip_prefix("D:")
        && rest.len() >= 14
        && rest[..14].bytes().all(|b| b.is_ascii_digit())
    {
        let (y, mo, d) = (&rest[0..4], &rest[4..6], &rest[6..8]);
        let (h, mi, se) = (&rest[8..10], &rest[10..12], &rest[12..14]);
        return validate_and_fmt(y, mo, d, h, mi, se);
    }

    // RFC-3339 / ISO-8601 (via chrono)
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(s) {
        return Some(
            dt.with_timezone(&chrono::Utc)
                .format("%Y-%m-%dT%H:%M:%SZ")
                .to_string(),
        );
    }

    // RFC-2822 (e.g., X.509 cert dates, EML Date headers)
    if let Ok(dt) = chrono::DateTime::parse_from_rfc2822(s) {
        return Some(
            dt.with_timezone(&chrono::Utc)
                .format("%Y-%m-%dT%H:%M:%SZ")
                .to_string(),
        );
    }

    // EXIF format: YYYY:MM:DD HH:MM:SS or SQL/text YYYY-MM-DD HH:MM:SS
    if s.len() >= 19 {
        let b = s.as_bytes();
        let sep_date = (b[4] == b':' && b[7] == b':') || (b[4] == b'-' && b[7] == b'-');
        let sep_mid = b[10] == b' ' || b[10] == b'T';
        let sep_time = b[13] == b':' && b[16] == b':';
        if sep_date && sep_mid && sep_time {
            return validate_and_fmt(
                &s[0..4],
                &s[5..7],
                &s[8..10],
                &s[11..13],
                &s[14..16],
                &s[17..19],
            );
        }
    }

    None
}

fn validate_and_fmt(y: &str, mo: &str, d: &str, h: &str, mi: &str, se: &str) -> Option<String> {
    let year: i32 = y.parse().ok()?;
    let month: u32 = mo.parse().ok()?;
    let day: u32 = d.parse().ok()?;
    let hour: u32 = h.parse().ok()?;
    let min: u32 = mi.parse().ok()?;
    let sec: u32 = se.parse().ok()?;
    if !(1970..=2100).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || min > 59
        || sec > 59
    {
        return None;
    }
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        ArtifactId, Confidence, EntropyProfile, EvidenceStatus, FormatCategory, FormatDetection,
        Hashes, Identification, MetadataEntry, Severity,
    };

    fn dummy_art(id: &str, name: &str, meta: Vec<MetadataEntry>) -> ArtifactRecord {
        ArtifactRecord {
            id: ArtifactId(id.to_string()),
            parent_id: None,
            name: name.to_string(),
            origin_path: None,
            size: 0,
            depth: 0,
            identification: Identification {
                primary: FormatDetection {
                    id: "test".to_string(),
                    label: "test".to_string(),
                    mime: "application/octet-stream".to_string(),
                    category: FormatCategory::Unknown,
                    confidence: 100,
                    evidence: String::new(),
                },
                alternatives: Vec::new(),
                extension_mismatch: None,
                is_polyglot: false,
            },
            hashes: Hashes {
                crc32: String::new(),
                md5: String::new(),
                sha1: String::new(),
                sha256: String::new(),
                sha512: String::new(),
                sha3_256: String::new(),
                blake2b_256: String::new(),
                blake3: String::new(),
            },
            entropy: EntropyProfile {
                overall: 0.0,
                block_size: 4096,
                max_block: 0.0,
                min_block: 0.0,
                high_entropy_blocks: 0,
                classification: "low".to_string(),
                blocks: Vec::new(),
            },
            strings_count: 0,
            sample_strings: Vec::new(),
            metadata: meta,
            structure: Vec::new(),
            indicators: Vec::new(),
            transformation_chain: Vec::new(),
            text_preview: None,
            retained_bytes: None,
        }
    }

    #[test]
    fn normalizes_multiple_forensic_timestamp_formats() {
        assert_eq!(
            normalize_timestamp("2024:05:10 08:30:15"),
            Some("2024-05-10T08:30:15Z".to_string())
        );
        assert_eq!(
            normalize_timestamp("D:20230102030405Z"),
            Some("2023-01-02T03:04:05Z".to_string())
        );
        assert_eq!(
            normalize_timestamp("2025-07-01T12:00:00Z"),
            Some("2025-07-01T12:00:00Z".to_string())
        );
        assert_eq!(normalize_timestamp("not-a-date"), None);
        assert_eq!(normalize_timestamp(""), None);
    }

    #[test]
    fn builds_sorted_unified_timeline() {
        let a1 = dummy_art(
            "a1",
            "photo.jpg",
            vec![MetadataEntry {
                group: "exif".to_string(),
                key: "DateTimeOriginal".to_string(),
                value: "2024:01-01 00:00:00".to_string(), // invalid separator ignored
                offset: None,
            }],
        );
        let a2 = dummy_art(
            "a2",
            "doc.pdf",
            vec![
                MetadataEntry {
                    group: "pdf".to_string(),
                    key: "CreationDate".to_string(),
                    value: "D:20240601100000Z".to_string(),
                    offset: None,
                },
                MetadataEntry {
                    group: "recycle_bin".to_string(),
                    key: "deletion_time".to_string(),
                    value: "2024-01-15T12:00:00Z".to_string(),
                    offset: Some(16),
                },
            ],
        );
        let f1 = Finding {
            id: "f1".to_string(),
            artifact_id: ArtifactId("a2".to_string()),
            title: "EVTX 4688: Process creation (cmd.exe)".to_string(),
            category: "windows_evtx".to_string(),
            severity: Severity::Info,
            confidence: Confidence::Confirmed,
            status: EvidenceStatus::Confirmed,
            description: "Record 5 on HOST at 2024-03-01T09:00:00Z: NewProcessName=cmd.exe"
                .to_string(),
            evidence: String::new(),
            offset: None,
            extraction_ref: None,
            analyzer: "evtx".to_string(),
        };
        let tl = build_timeline(&[a1, a2], &[f1]);
        assert_eq!(tl.len(), 3);
        assert_eq!(tl[0].timestamp, "2024-01-15T12:00:00Z");
        assert_eq!(tl[0].source, "recycle_bin");
        assert_eq!(tl[1].timestamp, "2024-03-01T09:00:00Z");
        assert_eq!(tl[1].source, "evtx");
        assert_eq!(tl[2].timestamp, "2024-06-01T10:00:00Z");
        assert_eq!(tl[2].source, "pdf");
    }
}
