use viewpoint_core::{
    Analyzer, AnalyzerContext, AnalyzerOutput, Confidence, EvidenceStatus, FindingDraft,
    MetadataEntry, Severity,
};

const MAX_PACKETS: usize = 50_000;

/// PCAP / PCAPNG packet inventory, link-type, protocol hint, and plaintext credential scanner.
pub struct NetworkAnalyzer;

impl Analyzer for NetworkAnalyzer {
    fn name(&self) -> &'static str {
        "network"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        matches!(ctx.identification.primary.id.as_str(), "pcap" | "pcapng")
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        let mut out = AnalyzerOutput::default();
        let data = ctx.data;

        if data.len() >= 24 && ctx.identification.primary.id == "pcap" {
            let le = matches!(&data[0..4], b"\xD4\xC3\xB2\xA1" | b"\x4D\x3C\xB2\xA1");
            let read_u16 = |o: usize| -> u16 {
                if le {
                    u16::from_le_bytes([data[o], data[o + 1]])
                } else {
                    u16::from_be_bytes([data[o], data[o + 1]])
                }
            };
            let read_u32 = |o: usize| -> u32 {
                if le {
                    u32::from_le_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]])
                } else {
                    u32::from_be_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]])
                }
            };
            let maj = read_u16(4);
            let min = read_u16(6);
            let snaplen = read_u32(16);
            let linktype = read_u32(20);
            out.metadata.push(MetadataEntry {
                group: "pcap".to_string(),
                key: "version".to_string(),
                value: format!("{maj}.{min}"),
                offset: Some(4),
            });
            out.metadata.push(MetadataEntry {
                group: "pcap".to_string(),
                key: "snaplen".to_string(),
                value: snaplen.to_string(),
                offset: Some(16),
            });
            out.metadata.push(MetadataEntry {
                group: "pcap".to_string(),
                key: "linktype".to_string(),
                value: linktype.to_string(),
                offset: Some(20),
            });

            let mut off = 24usize;
            let mut pkt_count = 0usize;
            let mut total_bytes = 0u64;
            while off + 16 <= data.len() && pkt_count < MAX_PACKETS {
                let incl_len = read_u32(off + 8) as usize;
                let end = match off.checked_add(16).and_then(|v| v.checked_add(incl_len)) {
                    Some(e) if e <= data.len() => e,
                    _ => break,
                };
                total_bytes = total_bytes.saturating_add(incl_len as u64);
                off = end;
                pkt_count += 1;
            }
            out.metadata.push(MetadataEntry {
                group: "pcap".to_string(),
                key: "packets".to_string(),
                value: pkt_count.to_string(),
                offset: None,
            });
            out.metadata.push(MetadataEntry {
                group: "pcap".to_string(),
                key: "captured_bytes".to_string(),
                value: total_bytes.to_string(),
                offset: None,
            });
        }

        // Plaintext HTTP Authorization / Basic / credential scan (bounded)
        let text = String::from_utf8_lossy(&data[..data.len().min(256 * 1024)]);
        for needle in ["Authorization: Basic ", "USER ", "PASS "] {
            if let Some(pos) = text.find(needle) {
                out.findings.push(FindingDraft {
                    title: "Plaintext credential marker in packet capture".to_string(),
                    category: "network".to_string(),
                    severity: Severity::High,
                    confidence: Confidence::Medium,
                    status: EvidenceStatus::Heuristic,
                    description: format!("Observed '{needle}' inside capture payload bytes."),
                    evidence: needle.trim().to_string(),
                    offset: Some(pos as u64),
                    extraction_hint: None,
                });
            }
        }

        out
    }
}
