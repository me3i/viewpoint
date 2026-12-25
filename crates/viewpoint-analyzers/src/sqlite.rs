use viewpoint_core::{
    Analyzer, AnalyzerContext, AnalyzerOutput, MetadataEntry, UnresolvedDraft,
};

/// SQLite 3 database header metadata analyzer (never opens read-write or executes SQL).
pub struct SqliteAnalyzer;

impl Analyzer for SqliteAnalyzer {
    fn name(&self) -> &'static str {
        "sqlite"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        ctx.data.starts_with(b"SQLite format 3\x00") && ctx.data.len() >= 100
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        let mut out = AnalyzerOutput::default();
        let d = ctx.data;
        if d.len() < 100 {
            out.unresolved.push(UnresolvedDraft {
                reason: format!(
                    "Truncated SQLite 3 header ({} bytes; expected at least 100)",
                    d.len()
                ),
                offset: Some(0),
                limit_hit: false,
            });
            return out;
        }
        let raw_ps = u16::from_be_bytes([d[16], d[17]]);
        let page_size = if raw_ps == 1 { 65536u32 } else { raw_ps as u32 };
        let valid_page_size = raw_ps == 1
            || ((512..=32768).contains(&raw_ps) && raw_ps.is_power_of_two());
        let pages = u32::from_be_bytes([d[28], d[29], d[30], d[31]]);
        let write_ver = d[18];
        let read_ver = d[19];
        let enc_raw = u32::from_be_bytes([d[56], d[57], d[58], d[59]]);
        let encoding = match enc_raw {
            1 => "UTF-8",
            2 => "UTF-16le",
            3 => "UTF-16be",
            _ => "unknown",
        };
        if !valid_page_size {
            out.unresolved.push(UnresolvedDraft {
                reason: format!("Invalid SQLite page size ({raw_ps})"),
                offset: Some(16),
                limit_hit: false,
            });
            return out;
        }
        if !matches!(write_ver, 1 | 2) || !matches!(read_ver, 1 | 2) {
            if write_ver != 0 || read_ver != 0 {
                out.unresolved.push(UnresolvedDraft {
                    reason: format!(
                        "Invalid SQLite format version (write={write_ver}, read={read_ver})"
                    ),
                    offset: Some(18),
                    limit_hit: false,
                });
            }
        }
        let expected_bytes = (pages as u64).saturating_mul(page_size as u64);
        if pages > 0 && expected_bytes > d.len() as u64 {
            out.unresolved.push(UnresolvedDraft {
                reason: format!(
                    "SQLite database appears truncated ({} bytes present; header declares {pages} pages x {page_size} bytes = {expected_bytes})",
                    d.len()
                ),
                offset: Some(28),
                limit_hit: false,
            });
        }
        if enc_raw > 3 {
            out.unresolved.push(UnresolvedDraft {
                reason: format!("Invalid SQLite text encoding value ({enc_raw})"),
                offset: Some(56),
                limit_hit: false,
            });
        }
        out.metadata.push(MetadataEntry {
            group: "sqlite".to_string(),
            key: "page_size".to_string(),
            value: page_size.to_string(),
            offset: Some(16),
        });
        out.metadata.push(MetadataEntry {
            group: "sqlite".to_string(),
            key: "page_count".to_string(),
            value: pages.to_string(),
            offset: Some(28),
        });
        out.metadata.push(MetadataEntry {
            group: "sqlite".to_string(),
            key: "text_encoding".to_string(),
            value: encoding.to_string(),
            offset: Some(56),
        });
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use viewpoint_core::{ArtifactId, InvestigationMode, Limits, identify::identify};

    #[test]
    fn rejects_invalid_or_truncated_sqlite_header() {
        let trunc = b"SQLite format 3\x00short";
        let id = ArtifactId("A0001".to_string());
        let ident = identify(trunc, "trunc.sqlite");
        let limits = Limits::for_mode(InvestigationMode::Default);
        let ctx = AnalyzerContext {
            id: &id,
            name: "trunc.sqlite",
            data: trunc,
            identification: &ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Default,
            limits: &limits,
        };
        assert!(!SqliteAnalyzer.applies_to(&ctx));
        assert!(!SqliteAnalyzer.analyze(&ctx).unresolved.is_empty());

        let mut bad = vec![0u8; 100];
        bad[..16].copy_from_slice(b"SQLite format 3\x00");
        bad[16..18].copy_from_slice(&0xFFFFu16.to_be_bytes());
        bad[28..32].copy_from_slice(&u32::MAX.to_be_bytes());
        let ident2 = identify(&bad, "bad.sqlite");
        let ctx2 = AnalyzerContext {
            id: &id,
            name: "bad.sqlite",
            data: &bad,
            identification: &ident2,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Default,
            limits: &limits,
        };
        let out = SqliteAnalyzer.analyze(&ctx2);
        assert!(!out.unresolved.is_empty());
        assert!(out.metadata.is_empty());
    }
}
