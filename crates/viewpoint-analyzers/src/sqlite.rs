use viewpoint_core::{Analyzer, AnalyzerContext, AnalyzerOutput, MetadataEntry};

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
        let raw_ps = u16::from_be_bytes([d[16], d[17]]);
        let page_size = if raw_ps == 1 { 65536u32 } else { raw_ps as u32 };
        let pages = u32::from_be_bytes([d[28], d[29], d[30], d[31]]);
        let encoding = match u32::from_be_bytes([d[56], d[57], d[58], d[59]]) {
            1 => "UTF-8",
            2 => "UTF-16le",
            3 => "UTF-16be",
            _ => "unknown",
        };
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
