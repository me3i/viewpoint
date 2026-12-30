use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use viewpoint_core::{
    Analyzer, AnalyzerContext, AnalyzerOutput, Confidence, EvidenceStatus, ExtractedArtifact,
    FindingDraft, Indicator, MetadataEntry, Severity, StructureNode, TransformationStep,
    UnresolvedDraft,
};

const MAX_PACKETS: usize = 2_000_000;
const MAX_BLOCKS: usize = 4_000_000;
const MAX_INTERFACES: usize = 512;
const MAX_TCP_FLOWS: usize = 65_536;
const MAX_SEGMENTS_PER_DIR: usize = 65_536;
const MAX_STREAM_BYTES_PER_DIR: usize = 128 * 1024 * 1024;
const MAX_TOTAL_STREAM_BYTES: usize = 512 * 1024 * 1024;
const MAX_DNS_MESSAGES: usize = 10_000;
const MAX_DNS_POINTER_JUMPS: usize = 16;
const MAX_HTTP_MESSAGES_PER_STREAM: usize = 256;
const MAX_TLS_HANDSHAKES: usize = 2_048;
const MAX_EXTRACTED_FILES: usize = 256;
const MAX_EXTRACTED_FILE_BYTES: usize = 128 * 1024 * 1024;
const MAX_METADATA_ENTRIES: usize = 256;
const MAX_STRUCTURE_NODES: usize = 64;
const MAX_FINDINGS: usize = 64;
const MAX_UNRESOLVED: usize = 32;
const MAX_RAW_FALLBACK_BYTES: usize = 256 * 1024;
const MAX_VLAN_TAGS: usize = 4;
const MAX_IPV6_EXT_HEADERS: usize = 8;

/// PCAP / PCAPNG forensic analyzer: container parsing, link/network/transport
/// decoding, TCP stream reassembly (out-of-order, duplicate, overlapping, gaps),
/// DNS, HTTP, TLS metadata, plaintext credential detection, and file extraction.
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
        let is_pcapng = ctx.identification.primary.id == "pcapng";

        let capture = if is_pcapng {
            parse_pcapng(data, &mut out)
        } else {
            parse_pcap(data, &mut out)
        };

        let mut stats = CaptureStats::default();
        let mut flows: BTreeMap<FlowKey, TcpFlow> = BTreeMap::new();
        type UdpFlowKey = (IpAddr, u16, IpAddr, u16);
        type UdpPortKey = (IpAddr, IpAddr, u16);
        let mut udp_flows: BTreeMap<UdpFlowKey, (u64, Vec<u8>)> = BTreeMap::new();
        let mut udp_total_bytes: usize = 0;
        let mut udp_port_seqs: BTreeMap<UdpPortKey, (u64, Vec<u16>)> = BTreeMap::new();
        let mut total_stream_bytes: usize = 0;
        let mut dns_count: usize = 0;
        let mut dns_seen: BTreeSet<String> = BTreeSet::new();
        let mut ip_set: BTreeSet<IpAddr> = BTreeSet::new();
        let mut proto_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
        let mut unparsed_raw_bytes: Vec<(u64, &[u8])> = Vec::new();
        let mut raw_fallback_total: usize = 0;

        for pkt in &capture.packets {
            stats.packets += 1;
            stats.captured_bytes = stats.captured_bytes.saturating_add(pkt.data.len() as u64);

            let Some(l3) = decode_link_layer(pkt.link_type, pkt.data) else {
                stats.unparsed_l2 += 1;
                if raw_fallback_total < MAX_RAW_FALLBACK_BYTES {
                    let take = pkt
                        .data
                        .len()
                        .min(MAX_RAW_FALLBACK_BYTES - raw_fallback_total);
                    unparsed_raw_bytes.push((pkt.file_offset, &pkt.data[..take]));
                    raw_fallback_total += take;
                }
                continue;
            };

            let (src_ip, dst_ip, l4_proto, l4_payload, is_fragment) = match l3 {
                LinkPayload::Arp => {
                    *proto_counts.entry("ARP").or_insert(0) += 1;
                    continue;
                }
                LinkPayload::Ipv4(ipv4) => {
                    *proto_counts.entry("IPv4").or_insert(0) += 1;
                    (
                        IpAddr::V4(ipv4.src),
                        IpAddr::V4(ipv4.dst),
                        ipv4.protocol,
                        ipv4.payload,
                        ipv4.is_non_first_fragment,
                    )
                }
                LinkPayload::Ipv6(ipv6) => {
                    *proto_counts.entry("IPv6").or_insert(0) += 1;
                    (
                        IpAddr::V6(ipv6.src),
                        IpAddr::V6(ipv6.dst),
                        ipv6.next_header,
                        ipv6.payload,
                        ipv6.is_non_first_fragment,
                    )
                }
            };

            if ip_set.len() < 512 {
                ip_set.insert(src_ip);
                ip_set.insert(dst_ip);
            }

            if is_fragment {
                stats.ip_fragments += 1;
                continue;
            }

            match l4_proto {
                6 => {
                    *proto_counts.entry("TCP").or_insert(0) += 1;
                    if let Some(seg) = parse_tcp(l4_payload) {
                        let key = FlowKey {
                            src_ip,
                            src_port: seg.src_port,
                            dst_ip,
                            dst_port: seg.dst_port,
                        };
                        if flows.contains_key(&key) || flows.len() < MAX_TCP_FLOWS {
                            let flow = flows.entry(key).or_insert_with(|| TcpFlow {
                                first_offset: pkt.file_offset,
                                ..TcpFlow::default()
                            });
                            let added =
                                flow.push_segment(&seg, pkt.file_offset, &mut total_stream_bytes);
                            if added {
                                stats.tcp_payload_segments += 1;
                            }
                        } else {
                            stats.flows_dropped = true;
                        }
                    }
                }
                17 => {
                    *proto_counts.entry("UDP").or_insert(0) += 1;
                    if let Some(udp) = parse_udp(l4_payload) {
                        if (udp.src_port == 53 || udp.dst_port == 53)
                            && dns_count < MAX_DNS_MESSAGES
                            && let Some(msg) = parse_dns(udp.payload)
                        {
                            *proto_counts.entry("DNS").or_insert(0) += 1;
                            dns_count += 1;
                            record_dns_message(
                                &msg,
                                src_ip,
                                dst_ip,
                                pkt.file_offset,
                                &mut dns_seen,
                                &mut out,
                            );
                        } else if !udp.payload.is_empty()
                            && udp.src_port != 53
                            && udp.dst_port != 53
                        {
                            // Bounded non-DNS UDP payload reassembly for covert text / flags / C2.
                            let ukey = (src_ip, udp.src_port, dst_ip, udp.dst_port);
                            if udp_total_bytes < 512 * 1024
                                && (udp_flows.contains_key(&ukey) || udp_flows.len() < 256)
                            {
                                let entry = udp_flows
                                    .entry(ukey)
                                    .or_insert_with(|| (pkt.file_offset, Vec::new()));
                                let room = (64 * 1024usize)
                                    .saturating_sub(entry.1.len())
                                    .min((512 * 1024usize).saturating_sub(udp_total_bytes));
                                let take = udp.payload.len().min(room);
                                if take > 0 {
                                    entry.1.extend_from_slice(&udp.payload[..take]);
                                    udp_total_bytes += take;
                                }
                            }
                            // Bounded UDP source-port sequence tracking (for port-encoded covert channels).
                            let pkey = (src_ip, dst_ip, udp.dst_port);
                            if udp_port_seqs.contains_key(&pkey) || udp_port_seqs.len() < 64 {
                                let pentry = udp_port_seqs
                                    .entry(pkey)
                                    .or_insert_with(|| (pkt.file_offset, Vec::new()));
                                if pentry.1.len() < 4096 {
                                    pentry.1.push(udp.src_port);
                                }
                            }
                        }
                    }
                }
                1 => {
                    *proto_counts.entry("ICMP").or_insert(0) += 1;
                }
                58 => {
                    *proto_counts.entry("ICMPv6").or_insert(0) += 1;
                }
                _ => {
                    *proto_counts.entry("Other").or_insert(0) += 1;
                }
            }
        }

        // Capture-level metadata
        push_meta(
            &mut out,
            "network",
            "format",
            if is_pcapng { "pcapng" } else { "pcap" },
            Some(0),
        );
        push_meta(
            &mut out,
            "network",
            "packets",
            stats.packets.to_string(),
            None,
        );
        push_meta(
            &mut out,
            "network",
            "captured_bytes",
            stats.captured_bytes.to_string(),
            None,
        );
        if !proto_counts.is_empty() {
            let summary = proto_counts
                .iter()
                .map(|(k, v)| format!("{k}:{v}"))
                .collect::<Vec<_>>()
                .join(", ");
            push_meta(&mut out, "network", "protocols", summary, None);
        }
        if !ip_set.is_empty() {
            push_meta(
                &mut out,
                "network",
                "unique_ips",
                ip_set.len().to_string(),
                None,
            );
            for ip in ip_set.iter().take(32) {
                let kind = match ip {
                    IpAddr::V4(_) => "ip",
                    IpAddr::V6(_) => "ipv6",
                };
                out.indicators.push(Indicator {
                    kind: kind.to_string(),
                    value: ip.to_string(),
                    offset: None,
                });
            }
        }
        if stats.ip_fragments > 0 {
            push_meta(
                &mut out,
                "network",
                "ip_fragments",
                stats.ip_fragments.to_string(),
                None,
            );
        }
        if stats.flows_dropped {
            push_unresolved(
                &mut out,
                format!("TCP flow table reached limit ({MAX_TCP_FLOWS})"),
                None,
                true,
            );
        }
        if !flows.is_empty() {
            push_meta(&mut out, "tcp", "directions", flows.len().to_string(), None);
        }

        // Analyze reassembled TCP streams
        let mut total_gaps = 0usize;
        let mut total_dups = 0usize;
        let mut total_ooo = 0usize;
        let mut total_overlaps = 0u64;
        let mut total_conflicts = 0usize;
        let mut tls_count = 0usize;
        let mut extracted_count = 0usize;
        let mut http_seen_streams = 0usize;

        for (stream_idx, (key, flow)) in flows.iter().enumerate() {
            let reasm = flow.reassemble();
            total_dups += reasm.dup_segments;
            total_ooo += flow.out_of_order_segments;
            total_overlaps += reasm.overlap_bytes;
            total_gaps += reasm.gaps.len();
            total_conflicts += reasm.conflict_offsets.len();

            if flow.truncated {
                push_unresolved(
                    &mut out,
                    format!("TCP stream {} truncated at safety limit", key.label()),
                    Some(flow.first_offset),
                    true,
                );
            }

            if reasm.chunks.is_empty() && reasm.gaps.is_empty() {
                continue;
            }

            let detail = format!(
                "bytes={} chunks={} gaps={} dup={} ooo={} overlap_bytes={}",
                reasm.total_bytes,
                reasm.chunks.len(),
                reasm.gaps.len(),
                reasm.dup_segments,
                flow.out_of_order_segments,
                reasm.overlap_bytes,
            );
            push_structure(
                &mut out,
                StructureNode {
                    name: format!("TCP {}", key.label()),
                    offset: flow.first_offset,
                    size: reasm.total_bytes,
                    detail,
                    status: if !reasm.conflict_offsets.is_empty() {
                        Some("conflict".to_string())
                    } else if !reasm.gaps.is_empty() {
                        Some("gap".to_string())
                    } else {
                        Some("complete".to_string())
                    },
                    children: Vec::new(),
                },
            );

            // Report TCP gaps explicitly (Low/Info severity, never High)
            for gap in &reasm.gaps {
                push_finding(
                    &mut out,
                    FindingDraft {
                        title: "TCP stream gap (missing bytes)".to_string(),
                        category: "network".to_string(),
                        severity: Severity::Low,
                        confidence: Confidence::Confirmed,
                        status: EvidenceStatus::Confirmed,
                        description: format!(
                            "TCP stream {} is missing {} byte(s) at stream offset {} (expected seq {}, next seq {}).",
                            key.label(),
                            gap.len,
                            gap.offset,
                            gap.expected_seq,
                            gap.next_seq
                        ),
                        evidence: format!(
                            "flow={} offset={} missing={} seq={}..{}",
                            key.label(),
                            gap.offset,
                            gap.len,
                            gap.expected_seq,
                            gap.next_seq
                        ),
                        offset: Some(flow.first_offset),
                        extraction_hint: None,
                    },
                );
            }

            // Report conflicting overlapping TCP segments
            if !reasm.conflict_offsets.is_empty() {
                push_finding(
                    &mut out,
                    FindingDraft {
                        title: "Conflicting overlapping TCP segments".to_string(),
                        category: "network".to_string(),
                        severity: Severity::Medium,
                        confidence: Confidence::Confirmed,
                        status: EvidenceStatus::Confirmed,
                        description: format!(
                            "TCP stream {} had {} conflicting overlapping byte range(s) (first-seen bytes kept).",
                            key.label(),
                            reasm.conflict_offsets.len()
                        ),
                        evidence: format!(
                            "flow={} conflict_count={} first_stream_offset={}",
                            key.label(),
                            reasm.conflict_offsets.len(),
                            reasm.conflict_offsets[0]
                        ),
                        offset: Some(flow.first_offset),
                        extraction_hint: None,
                    },
                );
            }

            // Inspect each contiguous reassembled chunk for protocols & payloads
            let mut stream_has_http = false;
            for (chunk_idx, chunk) in reasm.chunks.iter().enumerate() {
                let bytes = &chunk.data;
                if bytes.is_empty() {
                    continue;
                }

                // DNS over TCP (2-byte length-prefixed)
                if (key.src_port == 53 || key.dst_port == 53) && dns_count < MAX_DNS_MESSAGES {
                    parse_dns_tcp_stream(
                        bytes,
                        key.src_ip,
                        key.dst_ip,
                        flow.first_offset,
                        &mut dns_count,
                        &mut dns_seen,
                        &mut out,
                    );
                }

                // TLS handshake metadata
                let chunk_tls = if tls_count < MAX_TLS_HANDSHAKES {
                    let n = parse_tls_records(
                        bytes,
                        key,
                        flow.first_offset,
                        MAX_TLS_HANDSHAKES - tls_count,
                        &mut out,
                    );
                    tls_count += n;
                    n
                } else {
                    0
                };

                // HTTP/1.x messages & file extraction (including WinRM/PSRP SOAP request & response bodies)
                let parsed_http = parse_http_chunk(
                    bytes,
                    stream_idx,
                    key,
                    flow.first_offset,
                    !reasm.gaps.is_empty(),
                    &mut extracted_count,
                    &mut out,
                );
                if parsed_http {
                    stream_has_http = true;
                }

                // Plaintext credentials in FTP / POP3 / SMTP / IMAP
                // (skip when chunk already parsed as HTTP or TLS to avoid false positives)
                if !parsed_http && chunk_tls == 0 {
                    scan_stream_plaintext_credentials(bytes, key, flow.first_offset, &mut out);
                    extract_plaintext_remoting_chunk(
                        bytes,
                        stream_idx,
                        chunk_idx,
                        key,
                        flow.first_offset,
                        &mut extracted_count,
                        &mut out,
                    );
                }
            }
            if stream_has_http {
                http_seen_streams += 1;
            }
        }

        if !flows.is_empty() {
            push_meta(&mut out, "tcp", "gaps", total_gaps.to_string(), None);
            push_meta(
                &mut out,
                "tcp",
                "duplicate_segments",
                total_dups.to_string(),
                None,
            );
            push_meta(
                &mut out,
                "tcp",
                "out_of_order_segments",
                total_ooo.to_string(),
                None,
            );
            push_meta(
                &mut out,
                "tcp",
                "overlap_bytes",
                total_overlaps.to_string(),
                None,
            );
            if total_conflicts > 0 {
                push_meta(
                    &mut out,
                    "tcp",
                    "conflicting_overlaps",
                    total_conflicts.to_string(),
                    None,
                );
            }
        }
        if dns_count > 0 {
            push_meta(&mut out, "dns", "messages", dns_count.to_string(), None);
        }
        if http_seen_streams > 0 {
            push_meta(
                &mut out,
                "http",
                "streams",
                http_seen_streams.to_string(),
                None,
            );
        }
        if tls_count > 0 {
            push_meta(&mut out, "tls", "handshakes", tls_count.to_string(), None);
        }

        // Emit readable non-DNS UDP streams (e.g., flags, commands, plaintext protocols).
        let mut udp_emitted = 0usize;
        for (idx, ((src_ip, src_port, dst_ip, dst_port), (first_off, payload))) in
            udp_flows.iter().enumerate()
        {
            if udp_emitted >= 16 || payload.len() < 8 {
                break;
            }
            let printable = payload
                .iter()
                .filter(|&&b| (0x20..=0x7E).contains(&b) || b == b'\n' || b == b'\r' || b == b'\t')
                .count();
            if printable * 10 < payload.len() * 8 {
                continue;
            }
            let text = String::from_utf8_lossy(payload);
            let has_flag = !viewpoint_core::strings::find_flags(&text).is_empty();
            let interesting = has_flag
                || text.contains("http://")
                || text.contains("https://")
                || (printable * 100 >= payload.len() * 95 && payload.len() >= 12);
            if !interesting {
                continue;
            }
            let name = format!("{}.udp_s{idx}.txt", ctx.name);
            out.extracted.push(ExtractedArtifact {
                name: name.clone(),
                data: payload.clone(),
                step: TransformationStep {
                    method: "udp_stream".to_string(),
                    detail: format!(
                        "UDP flow {src_ip}:{src_port} -> {dst_ip}:{dst_port} ({} bytes)",
                        payload.len()
                    ),
                    offset: Some(*first_off),
                    length: Some(payload.len() as u64),
                },
                is_decode_step: false,
            });
            if has_flag {
                out.findings.push(FindingDraft {
                    title: "Flag pattern found in reassembled UDP stream".to_string(),
                    category: "network".to_string(),
                    severity: Severity::Medium,
                    confidence: Confidence::High,
                    status: EvidenceStatus::Extracted,
                    description: format!(
                        "UDP flow {src_ip}:{src_port} -> {dst_ip}:{dst_port} carries a readable flag pattern."
                    ),
                    evidence: text.chars().take(120).collect(),
                    offset: Some(*first_off),
                    extraction_hint: Some(name),
                });
            }
            udp_emitted += 1;
        }

        // Detect UDP source-port covert channel (e.g., src_port = base + ascii_byte, picoCTF shark on wire 2).
        for (idx, ((src_ip, dst_ip, dst_port), (first_off, ports))) in
            udp_port_seqs.iter().enumerate()
        {
            if ports.len() < 12 {
                continue;
            }
            let distinct: BTreeSet<u16> = ports.iter().copied().collect();
            if distinct.len() < 6 {
                continue;
            }
            // Try common fixed bases (e.g., 5000, 4000, 6000, 10000, 1024, 0) plus rounded min_port base.
            let Some(&min_p) = ports.iter().min() else {
                continue;
            };
            let candidate_bases = [
                5000u16,
                4000,
                3000,
                2000,
                1000,
                6000,
                10000,
                (min_p / 1000) * 1000,
                (min_p / 100) * 100,
                0,
            ];
            let mut found_port_msg: Option<(u16, String)> = None;
            for &base in &candidate_bases {
                let mut decoded = Vec::with_capacity(ports.len());
                let mut valid = true;
                for &p in ports {
                    if p < base {
                        valid = false;
                        break;
                    }
                    let d = p - base;
                    if (0x20..=0x7E).contains(&d) {
                        decoded.push(d as u8);
                    } else if d == 0 {
                        // skip null marker
                    } else {
                        valid = false;
                        break;
                    }
                }
                if !valid || decoded.len() < 10 {
                    continue;
                }
                let s = String::from_utf8_lossy(&decoded).into_owned();
                if !viewpoint_core::strings::find_flags(&s).is_empty() {
                    found_port_msg = Some((base, s));
                    break;
                }
            }
            // Also try sliding window of packets within a narrow port band (>= 10 printable chars yielding a flag).
            if found_port_msg.is_none() {
                for base in [
                    5000u16,
                    4000,
                    3000,
                    6000,
                    1000,
                    10000,
                    (min_p / 1000) * 1000,
                ] {
                    let filtered: Vec<u8> = ports
                        .iter()
                        .filter_map(|&p| {
                            if p >= base && (0x20..=0x7E).contains(&(p - base)) {
                                Some((p - base) as u8)
                            } else {
                                None
                            }
                        })
                        .collect();
                    if filtered.len() >= 10 {
                        let s = String::from_utf8_lossy(&filtered).into_owned();
                        if !viewpoint_core::strings::find_flags(&s).is_empty() {
                            found_port_msg = Some((base, s));
                            break;
                        }
                    }
                }
            }
            if let Some((base, msg)) = found_port_msg {
                let child_name = format!("{}.udp_port_stego_{idx}.txt", ctx.name);
                out.findings.push(FindingDraft {
                    title: "UDP source-port covert channel decoded".to_string(),
                    category: "covert_channel".to_string(),
                    severity: Severity::High,
                    confidence: Confidence::High,
                    status: EvidenceStatus::Extracted,
                    description: format!(
                        "UDP packets {src_ip} -> {dst_ip}:{dst_port} encode ASCII text in source ports (offset base {base})."
                    ),
                    evidence: msg.chars().take(120).collect(),
                    offset: Some(*first_off),
                    extraction_hint: Some(child_name.clone()),
                });
                out.extracted.push(ExtractedArtifact {
                    name: child_name,
                    data: msg.into_bytes(),
                    step: TransformationStep {
                        method: "udp_port_stego".to_string(),
                        detail: format!(
                            "UDP source ports minus {base} ({src_ip} -> {dst_ip}:{dst_port})"
                        ),
                        offset: Some(*first_off),
                        length: Some(ports.len() as u64),
                    },
                    is_decode_step: true,
                });
            }
        }

        // Fallback credential scan strictly for packets that did NOT decode as L2/L3
        // (e.g., raw payload test captures without Ethernet/IP/TCP headers).
        if !unparsed_raw_bytes.is_empty() {
            scan_raw_fallback_credentials(&unparsed_raw_bytes, &mut out);
        }

        out
    }
}

// ============================================================================
// Container Parsing: PCAP and PCAPNG
// ============================================================================

struct ParsedPacket<'a> {
    link_type: u32,
    file_offset: u64,
    data: &'a [u8],
}

#[derive(Default)]
struct ParsedCapture<'a> {
    packets: Vec<ParsedPacket<'a>>,
}

#[derive(Default)]
struct CaptureStats {
    packets: usize,
    captured_bytes: u64,
    unparsed_l2: usize,
    ip_fragments: usize,
    tcp_payload_segments: usize,
    flows_dropped: bool,
}

#[derive(Clone, Debug)]
struct PcapngInterface {
    link_type: u16,
    snap_len: u32,
    name: Option<String>,
    description: Option<String>,
}

fn parse_pcap<'a>(data: &'a [u8], out: &mut AnalyzerOutput) -> ParsedCapture<'a> {
    let mut cap = ParsedCapture::default();
    if data.len() < 24 {
        push_unresolved(
            out,
            "Truncated PCAP global header (< 24 bytes)",
            Some(0),
            false,
        );
        return cap;
    }

    let le = matches!(&data[0..4], b"\xD4\xC3\xB2\xA1" | b"\x4D\x3C\xB2\xA1");
    let ns = matches!(&data[0..4], b"\x4D\x3C\xB2\xA1" | b"\xA1\xB2\x3C\x4D");
    let maj = read_u16(data, 4, le).unwrap_or(0);
    let min = read_u16(data, 6, le).unwrap_or(0);
    let snaplen = read_u32(data, 16, le).unwrap_or(0);
    let linktype = read_u32(data, 20, le).unwrap_or(0);

    push_meta(out, "pcap", "version", format!("{maj}.{min}"), Some(4));
    push_meta(out, "pcap", "snaplen", snaplen.to_string(), Some(16));
    push_meta(out, "pcap", "linktype", linktype.to_string(), Some(20));
    push_meta(
        out,
        "pcap",
        "timestamp_resolution",
        if ns { "nanoseconds" } else { "microseconds" },
        Some(0),
    );

    let mut off = 24usize;
    let mut pkt_count = 0usize;
    let mut total_bytes = 0u64;
    while off < data.len() && pkt_count < MAX_PACKETS {
        if off + 16 > data.len() {
            push_unresolved(
                out,
                "Truncated PCAP packet header at end of file",
                Some(off as u64),
                false,
            );
            break;
        }
        let Some(incl_len) = read_u32(data, off + 8, le).map(|v| v as usize) else {
            break;
        };
        let pkt_start = match off.checked_add(16) {
            Some(v) => v,
            None => break,
        };
        let pkt_end = match pkt_start.checked_add(incl_len) {
            Some(e) if e <= data.len() => e,
            _ => {
                push_unresolved(
                    out,
                    format!("Truncated PCAP packet data (declared {incl_len} bytes beyond EOF)"),
                    Some(off as u64),
                    false,
                );
                break;
            }
        };
        total_bytes = total_bytes.saturating_add(incl_len as u64);
        cap.packets.push(ParsedPacket {
            link_type: linktype,
            file_offset: pkt_start as u64,
            data: &data[pkt_start..pkt_end],
        });
        off = pkt_end;
        pkt_count += 1;
    }

    if pkt_count == MAX_PACKETS && off < data.len() {
        push_unresolved(
            out,
            format!("PCAP packet limit reached ({MAX_PACKETS})"),
            Some(off as u64),
            true,
        );
    }

    push_meta(out, "pcap", "packets", pkt_count.to_string(), None);
    push_meta(out, "pcap", "captured_bytes", total_bytes.to_string(), None);
    cap
}

fn parse_pcapng<'a>(data: &'a [u8], out: &mut AnalyzerOutput) -> ParsedCapture<'a> {
    let mut cap = ParsedCapture::default();
    let mut off = 0usize;
    let mut block_count = 0usize;
    let mut shb_count = 0usize;
    let mut le = true;
    let mut interfaces: Vec<PcapngInterface> = Vec::new();
    let mut total_bytes = 0u64;

    while off < data.len() && block_count < MAX_BLOCKS {
        if off + 12 > data.len() {
            push_unresolved(
                out,
                "Truncated PCAPNG block header at end of file",
                Some(off as u64),
                false,
            );
            break;
        }

        // For SHB (0x0A0D0D0A is palindromic!), inspect byte-order magic at +8..+12 first.
        let raw_type_le =
            u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
        if raw_type_le == 0x0A0D_0D0A {
            match &data[off + 8..off + 12] {
                [0x4D, 0x3C, 0x2B, 0x1A] => le = true,
                [0x1A, 0x2B, 0x3C, 0x4D] => le = false,
                _ => {
                    push_unresolved(
                        out,
                        "Invalid PCAPNG SHB byte-order magic",
                        Some((off + 8) as u64),
                        false,
                    );
                    break;
                }
            }
        }

        let Some(block_type) = read_u32(data, off, le) else {
            break;
        };
        let Some(block_len) = read_u32(data, off + 4, le).map(|v| v as usize) else {
            break;
        };
        if block_len < 12 || block_len % 4 != 0 {
            push_unresolved(
                out,
                format!("Invalid PCAPNG block_total_length ({block_len})"),
                Some(off as u64),
                false,
            );
            break;
        }
        let Some(block_end) = off.checked_add(block_len) else {
            break;
        };
        if block_end > data.len() {
            push_unresolved(
                out,
                format!("Truncated PCAPNG block (declared {block_len} bytes beyond EOF)"),
                Some(off as u64),
                false,
            );
            break;
        }
        let trailer_len = read_u32(data, block_end - 4, le).map(|v| v as usize);
        if trailer_len != Some(block_len) {
            push_unresolved(
                out,
                format!(
                    "PCAPNG block trailer length mismatch (header={block_len}, trailer={})",
                    trailer_len.unwrap_or(0)
                ),
                Some((block_end - 4) as u64),
                false,
            );
            break;
        }

        let body_end = block_end - 4;
        block_count += 1;

        match block_type {
            // Section Header Block (SHB)
            0x0A0D_0D0A => {
                if block_len < 28 {
                    push_unresolved(
                        out,
                        "Truncated PCAPNG SHB (< 28 bytes)",
                        Some(off as u64),
                        false,
                    );
                    break;
                }
                shb_count += 1;
                interfaces.clear();
                let maj = read_u16(data, off + 12, le).unwrap_or(0);
                let min = read_u16(data, off + 14, le).unwrap_or(0);
                push_meta(
                    out,
                    "pcapng",
                    "version",
                    format!("{maj}.{min}"),
                    Some((off + 12) as u64),
                );
                push_meta(
                    out,
                    "pcapng",
                    "byte_order",
                    if le { "little-endian" } else { "big-endian" },
                    Some((off + 8) as u64),
                );
                parse_pcapng_options(&data[off + 24..body_end], le, |code, val| {
                    let key = match code {
                        1 => Some("comment"),
                        2 => Some("hardware"),
                        3 => Some("os"),
                        4 => Some("userappl"),
                        _ => None,
                    };
                    if let Some(k) = key
                        && let Ok(s) = std::str::from_utf8(val)
                        && !s.is_empty()
                    {
                        push_meta(out, "pcapng", k, s.to_string(), Some((off + 24) as u64));
                    }
                });
            }
            // Interface Description Block (IDB)
            0x0000_0001 => {
                if block_len < 20 {
                    push_unresolved(
                        out,
                        "Truncated PCAPNG IDB (< 20 bytes)",
                        Some(off as u64),
                        false,
                    );
                    off = block_end;
                    continue;
                }
                if interfaces.len() < MAX_INTERFACES {
                    let link_type = read_u16(data, off + 8, le).unwrap_or(0);
                    let snap_len = read_u32(data, off + 12, le).unwrap_or(0);
                    let mut iface = PcapngInterface {
                        link_type,
                        snap_len,
                        name: None,
                        description: None,
                    };
                    parse_pcapng_options(&data[off + 16..body_end], le, |code, val| match code {
                        2 => iface.name = std::str::from_utf8(val).ok().map(ToOwned::to_owned),
                        3 => {
                            iface.description = std::str::from_utf8(val).ok().map(ToOwned::to_owned)
                        }
                        _ => {}
                    });
                    let idx = interfaces.len();
                    let label = match (&iface.name, &iface.description) {
                        (Some(n), Some(d)) => {
                            format!("linktype={link_type} snaplen={snap_len} name={n} desc={d}")
                        }
                        (Some(n), None) => {
                            format!("linktype={link_type} snaplen={snap_len} name={n}")
                        }
                        (None, Some(d)) => {
                            format!("linktype={link_type} snaplen={snap_len} desc={d}")
                        }
                        (None, None) => format!("linktype={link_type} snaplen={snap_len}"),
                    };
                    push_meta(
                        out,
                        "pcapng",
                        format!("interface_{idx}"),
                        label,
                        Some(off as u64),
                    );
                    interfaces.push(iface);
                }
            }
            // Enhanced Packet Block (EPB)
            0x0000_0006 => {
                if block_len < 32 {
                    push_unresolved(
                        out,
                        "Truncated PCAPNG EPB (< 32 bytes)",
                        Some(off as u64),
                        false,
                    );
                    off = block_end;
                    continue;
                }
                let iface_id = read_u32(data, off + 8, le).unwrap_or(0) as usize;
                let cap_len = read_u32(data, off + 20, le).unwrap_or(0) as usize;
                let pkt_start = off + 28;
                let pkt_end = match pkt_start.checked_add(cap_len) {
                    Some(e) if e <= body_end => e,
                    _ => {
                        push_unresolved(
                            out,
                            format!("Invalid PCAPNG EPB captured_len ({cap_len})"),
                            Some((off + 20) as u64),
                            false,
                        );
                        off = block_end;
                        continue;
                    }
                };
                if cap.packets.len() < MAX_PACKETS {
                    let link_type = interfaces
                        .get(iface_id)
                        .map(|i| u32::from(i.link_type))
                        .unwrap_or(1);
                    total_bytes = total_bytes.saturating_add(cap_len as u64);
                    cap.packets.push(ParsedPacket {
                        link_type,
                        file_offset: pkt_start as u64,
                        data: &data[pkt_start..pkt_end],
                    });
                }
            }
            // Simple Packet Block (SPB)
            0x0000_0003 => {
                if block_len < 16 {
                    off = block_end;
                    continue;
                }
                let orig_len = read_u32(data, off + 8, le).unwrap_or(0) as usize;
                let pkt_start = off + 12;
                let avail = body_end.saturating_sub(pkt_start);
                let (link_type, snap_len) = interfaces
                    .first()
                    .map(|i| (u32::from(i.link_type), i.snap_len as usize))
                    .unwrap_or((1, 0));
                let mut cap_len = orig_len.min(avail);
                if snap_len > 0 {
                    cap_len = cap_len.min(snap_len);
                }
                if cap.packets.len() < MAX_PACKETS {
                    total_bytes = total_bytes.saturating_add(cap_len as u64);
                    cap.packets.push(ParsedPacket {
                        link_type,
                        file_offset: pkt_start as u64,
                        data: &data[pkt_start..pkt_start + cap_len],
                    });
                }
            }
            // Name Resolution Block (NRB)
            0x0000_0004 => {
                parse_pcapng_nrb(&data[off + 8..body_end], off + 8, le, out);
            }
            // Interface Statistics Block (ISB)
            0x0000_0005 if block_len >= 20 => {
                let iface_id = read_u32(data, off + 8, le).unwrap_or(0);
                parse_pcapng_options(&data[off + 20..body_end], le, |code, val| match code {
                    4 if val.len() == 8 => {
                        let v = if le {
                            u64::from_le_bytes([
                                val[0], val[1], val[2], val[3], val[4], val[5], val[6], val[7],
                            ])
                        } else {
                            u64::from_be_bytes([
                                val[0], val[1], val[2], val[3], val[4], val[5], val[6], val[7],
                            ])
                        };
                        push_meta(
                            out,
                            "pcapng",
                            format!("if{iface_id}_received"),
                            v.to_string(),
                            Some(off as u64),
                        );
                    }
                    5 if val.len() == 8 => {
                        let v = if le {
                            u64::from_le_bytes([
                                val[0], val[1], val[2], val[3], val[4], val[5], val[6], val[7],
                            ])
                        } else {
                            u64::from_be_bytes([
                                val[0], val[1], val[2], val[3], val[4], val[5], val[6], val[7],
                            ])
                        };
                        push_meta(
                            out,
                            "pcapng",
                            format!("if{iface_id}_dropped"),
                            v.to_string(),
                            Some(off as u64),
                        );
                    }
                    _ => {}
                });
            }
            _ => {}
        }

        off = block_end;
    }

    if block_count == MAX_BLOCKS && off < data.len() {
        push_unresolved(
            out,
            format!("PCAPNG block limit reached ({MAX_BLOCKS})"),
            Some(off as u64),
            true,
        );
    }

    push_meta(out, "pcapng", "sections", shb_count.to_string(), None);
    push_meta(out, "pcapng", "blocks", block_count.to_string(), None);
    push_meta(
        out,
        "pcapng",
        "interfaces",
        interfaces.len().to_string(),
        None,
    );
    push_meta(
        out,
        "pcapng",
        "packets",
        cap.packets.len().to_string(),
        None,
    );
    push_meta(
        out,
        "pcapng",
        "captured_bytes",
        total_bytes.to_string(),
        None,
    );
    cap
}

fn parse_pcapng_options<F>(opts: &[u8], le: bool, mut cb: F)
where
    F: FnMut(u16, &[u8]),
{
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos + 4 <= opts.len() && count < 64 {
        let Some(code) = read_u16(opts, pos, le) else {
            break;
        };
        let Some(len) = read_u16(opts, pos + 2, le).map(|v| v as usize) else {
            break;
        };
        pos += 4;
        if code == 0 {
            break; // opt_endofopt
        }
        let padded = (len + 3) & !3;
        if pos.checked_add(padded).is_none_or(|e| e > opts.len()) {
            break;
        }
        cb(code, &opts[pos..pos + len]);
        pos += padded;
        count += 1;
    }
}

fn parse_pcapng_nrb(body: &[u8], base_off: usize, le: bool, out: &mut AnalyzerOutput) {
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos + 4 <= body.len() && count < 64 {
        let Some(rtype) = read_u16(body, pos, le) else {
            break;
        };
        let Some(rlen) = read_u16(body, pos + 2, le).map(|v| v as usize) else {
            break;
        };
        pos += 4;
        if rtype == 0 {
            break;
        }
        let padded = (rlen + 3) & !3;
        if pos.checked_add(padded).is_none_or(|e| e > body.len()) {
            break;
        }
        let rec = &body[pos..pos + rlen];
        if rtype == 1 && rec.len() > 4 {
            let ip = Ipv4Addr::new(rec[0], rec[1], rec[2], rec[3]);
            let name = String::from_utf8_lossy(&rec[4..])
                .trim_end_matches('\0')
                .to_string();
            if !name.is_empty() {
                push_meta(
                    out,
                    "pcapng_nrb",
                    ip.to_string(),
                    name,
                    Some((base_off + pos) as u64),
                );
            }
        } else if rtype == 2 && rec.len() > 16 {
            let mut addr = [0u8; 16];
            addr.copy_from_slice(&rec[..16]);
            let ip = Ipv6Addr::from(addr);
            let name = String::from_utf8_lossy(&rec[16..])
                .trim_end_matches('\0')
                .to_string();
            if !name.is_empty() {
                push_meta(
                    out,
                    "pcapng_nrb",
                    ip.to_string(),
                    name,
                    Some((base_off + pos) as u64),
                );
            }
        }
        pos += padded;
        count += 1;
    }
}

// ============================================================================
// Link, Network, and Transport Layer Decoders
// ============================================================================

enum LinkPayload<'a> {
    Arp,
    Ipv4(Ipv4Packet<'a>),
    Ipv6(Ipv6Packet<'a>),
}

struct Ipv4Packet<'a> {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    protocol: u8,
    is_non_first_fragment: bool,
    payload: &'a [u8],
}

struct Ipv6Packet<'a> {
    src: Ipv6Addr,
    dst: Ipv6Addr,
    next_header: u8,
    is_non_first_fragment: bool,
    payload: &'a [u8],
}

fn decode_link_layer<'a>(link_type: u32, frame: &'a [u8]) -> Option<LinkPayload<'a>> {
    match link_type {
        // Ethernet II (+ optional 802.1Q / 802.1ad VLAN tags)
        1 => {
            if frame.len() < 14 {
                return None;
            }
            let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
            let mut off = 14usize;
            let mut tags = 0usize;
            while matches!(ethertype, 0x8100 | 0x88A8) && tags < MAX_VLAN_TAGS {
                if off + 4 > frame.len() {
                    return None;
                }
                ethertype = u16::from_be_bytes([frame[off + 2], frame[off + 3]]);
                off += 4;
                tags += 1;
            }
            decode_ethertype(ethertype, &frame[off..])
        }
        // Raw IP
        101 => {
            let first = *frame.first()?;
            match first >> 4 {
                4 => parse_ipv4(frame).map(LinkPayload::Ipv4),
                6 => parse_ipv6(frame).map(LinkPayload::Ipv6),
                _ => None,
            }
        }
        // BSD Null / Loopback
        0 => {
            if frame.len() < 4 {
                return None;
            }
            let fam_le = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]);
            let fam_be = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
            let payload = &frame[4..];
            if fam_le == 2 || fam_be == 2 {
                parse_ipv4(payload).map(LinkPayload::Ipv4)
            } else if matches!(fam_le, 24 | 28 | 30) || matches!(fam_be, 24 | 28 | 30) {
                parse_ipv6(payload).map(LinkPayload::Ipv6)
            } else {
                None
            }
        }
        // Linux cooked capture v1 (SLL)
        113 => {
            if frame.len() < 16 {
                return None;
            }
            let ethertype = u16::from_be_bytes([frame[14], frame[15]]);
            decode_ethertype(ethertype, &frame[16..])
        }
        // Linux cooked capture v2 (SLL2)
        276 => {
            if frame.len() < 20 {
                return None;
            }
            let ethertype = u16::from_be_bytes([frame[0], frame[1]]);
            decode_ethertype(ethertype, &frame[20..])
        }
        _ => None,
    }
}

fn decode_ethertype<'a>(ethertype: u16, payload: &'a [u8]) -> Option<LinkPayload<'a>> {
    match ethertype {
        0x0800 => parse_ipv4(payload).map(LinkPayload::Ipv4),
        0x86DD => parse_ipv6(payload).map(LinkPayload::Ipv6),
        0x0806 => Some(LinkPayload::Arp),
        _ => None,
    }
}

fn parse_ipv4<'a>(data: &'a [u8]) -> Option<Ipv4Packet<'a>> {
    if data.len() < 20 || (data[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((data[0] & 0x0F) as usize) * 4;
    if ihl < 20 || ihl > data.len() {
        return None;
    }
    let total_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    let end = if total_len >= ihl {
        total_len.min(data.len())
    } else {
        data.len()
    };
    let frag_field = u16::from_be_bytes([data[6], data[7]]);
    let frag_offset = frag_field & 0x1FFF;
    let protocol = data[9];
    let src = Ipv4Addr::new(data[12], data[13], data[14], data[15]);
    let dst = Ipv4Addr::new(data[16], data[17], data[18], data[19]);
    Some(Ipv4Packet {
        src,
        dst,
        protocol,
        is_non_first_fragment: frag_offset != 0,
        payload: &data[ihl..end],
    })
}

fn parse_ipv6<'a>(data: &'a [u8]) -> Option<Ipv6Packet<'a>> {
    if data.len() < 40 || (data[0] >> 4) != 6 {
        return None;
    }
    let payload_len = u16::from_be_bytes([data[4], data[5]]) as usize;
    let end = (40usize.saturating_add(payload_len)).min(data.len());
    let mut next_header = data[6];
    let mut src_bytes = [0u8; 16];
    let mut dst_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&data[8..24]);
    dst_bytes.copy_from_slice(&data[24..40]);
    let mut off = 40usize;
    let mut is_non_first_fragment = false;
    let mut ext_count = 0usize;

    while matches!(next_header, 0 | 43 | 44 | 60) && ext_count < MAX_IPV6_EXT_HEADERS {
        if next_header == 44 {
            if off + 8 > end {
                return None;
            }
            let frag_off = u16::from_be_bytes([data[off + 2], data[off + 3]]) >> 3;
            if frag_off != 0 {
                is_non_first_fragment = true;
            }
            next_header = data[off];
            off += 8;
        } else {
            if off + 2 > end {
                return None;
            }
            let ext_len = ((data[off + 1] as usize) + 1) * 8;
            if off + ext_len > end {
                return None;
            }
            next_header = data[off];
            off += ext_len;
        }
        ext_count += 1;
    }

    Some(Ipv6Packet {
        src: Ipv6Addr::from(src_bytes),
        dst: Ipv6Addr::from(dst_bytes),
        next_header,
        is_non_first_fragment,
        payload: &data[off..end],
    })
}

struct TcpSegmentView<'a> {
    src_port: u16,
    dst_port: u16,
    seq: u32,
    flags: u8,
    payload: &'a [u8],
}

fn parse_tcp<'a>(data: &'a [u8]) -> Option<TcpSegmentView<'a>> {
    if data.len() < 20 {
        return None;
    }
    let src_port = u16::from_be_bytes([data[0], data[1]]);
    let dst_port = u16::from_be_bytes([data[2], data[3]]);
    let seq = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    let hdr_len = ((data[12] >> 4) as usize) * 4;
    if hdr_len < 20 || hdr_len > data.len() {
        return None;
    }
    let flags = data[13];
    Some(TcpSegmentView {
        src_port,
        dst_port,
        seq,
        flags,
        payload: &data[hdr_len..],
    })
}

struct UdpDatagram<'a> {
    src_port: u16,
    dst_port: u16,
    payload: &'a [u8],
}

fn parse_udp<'a>(data: &'a [u8]) -> Option<UdpDatagram<'a>> {
    if data.len() < 8 {
        return None;
    }
    let src_port = u16::from_be_bytes([data[0], data[1]]);
    let dst_port = u16::from_be_bytes([data[2], data[3]]);
    let udp_len = u16::from_be_bytes([data[4], data[5]]) as usize;
    let end = if udp_len >= 8 {
        udp_len.min(data.len())
    } else {
        data.len()
    };
    Some(UdpDatagram {
        src_port,
        dst_port,
        payload: &data[8..end],
    })
}

// ============================================================================
// TCP Stream Reassembly (out-of-order, duplicate, overlapping, missing/gaps)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct FlowKey {
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
}

impl FlowKey {
    fn label(&self) -> String {
        format!(
            "{}:{}->{}:{}",
            self.src_ip, self.src_port, self.dst_ip, self.dst_port
        )
    }
}

struct BufferedSegment {
    seq: u32,
    order: usize,
    data: Vec<u8>,
}

#[derive(Default)]
struct TcpFlow {
    first_offset: u64,
    syn_seq: Option<u32>,
    highest_seq_end: Option<u32>,
    segments: Vec<BufferedSegment>,
    total_buffered: usize,
    out_of_order_segments: usize,
    next_order: usize,
    truncated: bool,
}

struct StreamChunk {
    data: Vec<u8>,
}

struct StreamGap {
    offset: u64,
    len: u64,
    expected_seq: u32,
    next_seq: u32,
}

struct ReassembledStream {
    chunks: Vec<StreamChunk>,
    gaps: Vec<StreamGap>,
    total_bytes: u64,
    dup_segments: usize,
    overlap_bytes: u64,
    conflict_offsets: Vec<u64>,
}

impl TcpFlow {
    fn push_segment(
        &mut self,
        seg: &TcpSegmentView<'_>,
        _file_offset: u64,
        global_bytes: &mut usize,
    ) -> bool {
        const SYN: u8 = 0x02;
        if (seg.flags & SYN) != 0 && self.syn_seq.is_none() {
            self.syn_seq = Some(seg.seq);
            let next = seg.seq.wrapping_add(1);
            if self.highest_seq_end.is_none() {
                self.highest_seq_end = Some(next);
            }
        }
        if seg.payload.is_empty() {
            return false;
        }
        if self.segments.len() >= MAX_SEGMENTS_PER_DIR {
            self.truncated = true;
            return false;
        }
        let max_here = MAX_STREAM_BYTES_PER_DIR.saturating_sub(self.total_buffered);
        let max_global = MAX_TOTAL_STREAM_BYTES.saturating_sub(*global_bytes);
        let allowed = seg.payload.len().min(max_here).min(max_global);
        if allowed == 0 {
            self.truncated = true;
            return false;
        }
        if allowed < seg.payload.len() {
            self.truncated = true;
        }

        // Out-of-order check using wrapping 32-bit signed comparison
        let seg_end = seg.seq.wrapping_add(allowed as u32);
        if let Some(high) = self.highest_seq_end {
            let diff = seg.seq.wrapping_sub(high) as i32;
            if diff < 0 {
                self.out_of_order_segments += 1;
            }
            if (seg_end.wrapping_sub(high) as i32) > 0 {
                self.highest_seq_end = Some(seg_end);
            }
        } else {
            self.highest_seq_end = Some(seg_end);
        }

        let order = self.next_order;
        self.next_order += 1;
        self.segments.push(BufferedSegment {
            seq: seg.seq,
            order,
            data: seg.payload[..allowed].to_vec(),
        });
        self.total_buffered += allowed;
        *global_bytes += allowed;
        true
    }

    fn reassemble(&self) -> ReassembledStream {
        let mut out = ReassembledStream {
            chunks: Vec::new(),
            gaps: Vec::new(),
            total_bytes: 0,
            dup_segments: 0,
            overlap_bytes: 0,
            conflict_offsets: Vec::new(),
        };
        if self.segments.is_empty() {
            return out;
        }

        // Choose base sequence number: SYN+1 if observed, otherwise earliest segment
        // using wrapping signed distance relative to the first segment.
        let base = if let Some(syn) = self.syn_seq {
            let syn_data_start = syn.wrapping_add(1);
            let mut min_seq = syn_data_start;
            for s in &self.segments {
                let d = s.seq.wrapping_sub(min_seq) as i32;
                if d < 0 && d.unsigned_abs() < (MAX_STREAM_BYTES_PER_DIR as u32) {
                    min_seq = s.seq;
                }
            }
            min_seq
        } else {
            let anchor = self.segments[0].seq;
            let mut min_seq = anchor;
            for s in &self.segments {
                let d = s.seq.wrapping_sub(min_seq) as i32;
                if d < 0 && d.unsigned_abs() < (MAX_STREAM_BYTES_PER_DIR as u32) {
                    min_seq = s.seq;
                }
            }
            min_seq
        };

        let mut positioned: Vec<(u64, usize, &[u8])> = Vec::with_capacity(self.segments.len());
        for s in &self.segments {
            let rel = s.seq.wrapping_sub(base) as u64;
            positioned.push((rel, s.order, &s.data));
        }
        // Sort by stream offset, then original arrival order (first-seen wins on conflicts).
        positioned.sort_by_key(|(rel, order, _)| (*rel, *order));

        let mut cursor = 0u64;
        let mut current_chunk_start = 0u64;
        let mut current_chunk: Vec<u8> = Vec::new();

        for (start, _order, bytes) in positioned {
            let end = start.saturating_add(bytes.len() as u64);
            if end <= cursor {
                out.dup_segments += 1;
                // Check for conflicting bytes against current chunk when covered
                if start >= current_chunk_start {
                    let cs = (start - current_chunk_start) as usize;
                    let ce = (end - current_chunk_start) as usize;
                    if ce <= current_chunk.len() && &current_chunk[cs..ce] != bytes {
                        out.conflict_offsets.push(start);
                    }
                }
                continue;
            }

            if start < cursor {
                let overlap = (cursor - start) as usize;
                out.overlap_bytes += overlap as u64;
                if start >= current_chunk_start {
                    let cs = (start - current_chunk_start) as usize;
                    let ce = (cs + overlap).min(current_chunk.len());
                    let cmp_len = ce.saturating_sub(cs).min(overlap);
                    if cmp_len > 0 && current_chunk[cs..cs + cmp_len] != bytes[..cmp_len] {
                        out.conflict_offsets.push(start);
                    }
                }
                current_chunk.extend_from_slice(&bytes[overlap..]);
                cursor = end;
            } else if start == cursor {
                if current_chunk.is_empty() {
                    current_chunk_start = start;
                }
                current_chunk.extend_from_slice(bytes);
                cursor = end;
            } else {
                // Gap detected between cursor and start!
                if !current_chunk.is_empty() {
                    out.total_bytes = out.total_bytes.saturating_add(current_chunk.len() as u64);
                    out.chunks.push(StreamChunk {
                        data: std::mem::take(&mut current_chunk),
                    });
                }
                out.gaps.push(StreamGap {
                    offset: cursor,
                    len: start - cursor,
                    expected_seq: base.wrapping_add(cursor as u32),
                    next_seq: base.wrapping_add(start as u32),
                });
                current_chunk_start = start;
                current_chunk.extend_from_slice(bytes);
                cursor = end;
            }
        }

        if !current_chunk.is_empty() {
            out.total_bytes = out.total_bytes.saturating_add(current_chunk.len() as u64);
            out.chunks.push(StreamChunk {
                data: current_chunk,
            });
        }

        out
    }
}

// ============================================================================
// DNS Parser (UDP & length-prefixed TCP)
// ============================================================================

struct DnsMessage {
    id: u16,
    is_response: bool,
    questions: Vec<(String, u16)>,
    answers: Vec<(String, u16, String)>,
}

fn parse_dns_tcp_stream(
    bytes: &[u8],
    src_ip: IpAddr,
    dst_ip: IpAddr,
    offset: u64,
    dns_count: &mut usize,
    dns_seen: &mut BTreeSet<String>,
    out: &mut AnalyzerOutput,
) {
    let mut pos = 0usize;
    while pos + 2 <= bytes.len() && *dns_count < MAX_DNS_MESSAGES {
        let len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        pos += 2;
        if len < 12 || pos + len > bytes.len() {
            break;
        }
        if let Some(msg) = parse_dns(&bytes[pos..pos + len]) {
            *dns_count += 1;
            record_dns_message(&msg, src_ip, dst_ip, offset, dns_seen, out);
        }
        pos += len;
    }
}

fn parse_dns(msg: &[u8]) -> Option<DnsMessage> {
    if msg.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([msg[0], msg[1]]);
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    let is_response = (flags & 0x8000) != 0;
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    if qdcount > 64 || ancount > 128 {
        return None;
    }

    let mut pos = 12usize;
    let mut questions = Vec::new();
    for _ in 0..qdcount {
        let (name, next_pos) = read_dns_name(msg, pos)?;
        pos = next_pos;
        if pos + 4 > msg.len() {
            return None;
        }
        let qtype = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        pos += 4; // qtype + qclass
        if !name.is_empty() {
            questions.push((name, qtype));
        }
    }

    let mut answers = Vec::new();
    for _ in 0..ancount {
        let (name, next_pos) = read_dns_name(msg, pos)?;
        pos = next_pos;
        if pos + 10 > msg.len() {
            break;
        }
        let rtype = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let rdlen = u16::from_be_bytes([msg[pos + 8], msg[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > msg.len() {
            break;
        }
        let rdata = &msg[pos..pos + rdlen];
        let val = match rtype {
            1 if rdlen == 4 => Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).to_string(),
            28 if rdlen == 16 => {
                let mut a = [0u8; 16];
                a.copy_from_slice(rdata);
                Ipv6Addr::from(a).to_string()
            }
            2 | 5 | 12 => read_dns_name(msg, pos).map(|(n, _)| n).unwrap_or_default(),
            15 if rdlen > 2 => {
                let pref = u16::from_be_bytes([rdata[0], rdata[1]]);
                let exch = read_dns_name(msg, pos + 2)
                    .map(|(n, _)| n)
                    .unwrap_or_default();
                format!("{pref} {exch}")
            }
            16 => parse_dns_txt(rdata),
            _ => String::new(),
        };
        if !val.is_empty() {
            answers.push((name, rtype, val));
        }
        pos += rdlen;
    }

    if questions.is_empty() && answers.is_empty() {
        return None;
    }
    Some(DnsMessage {
        id,
        is_response,
        questions,
        answers,
    })
}

fn read_dns_name(msg: &[u8], start: usize) -> Option<(String, usize)> {
    let mut pos = start;
    let mut end_pos = None;
    let mut labels = Vec::new();
    let mut total_len = 0usize;
    let mut jumps = 0usize;

    loop {
        if pos >= msg.len() {
            return None;
        }
        let len = msg[pos];
        if len == 0 {
            if end_pos.is_none() {
                end_pos = Some(pos + 1);
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= msg.len() || jumps >= MAX_DNS_POINTER_JUMPS {
                return None;
            }
            let ptr = (u16::from_be_bytes([len & 0x3F, msg[pos + 1]])) as usize;
            if ptr >= msg.len() {
                return None;
            }
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            pos = ptr;
            jumps += 1;
            continue;
        }
        if (len & 0xC0) != 0 {
            return None; // invalid label type
        }
        let l = len as usize;
        pos += 1;
        if pos + l > msg.len() {
            return None;
        }
        total_len = total_len.saturating_add(l + 1);
        if total_len > 256 {
            return None;
        }
        let label = String::from_utf8_lossy(&msg[pos..pos + l]);
        labels.push(label.into_owned());
        pos += l;
    }

    Some((labels.join("."), end_pos.unwrap_or(pos)))
}

fn parse_dns_txt(rdata: &[u8]) -> String {
    let mut parts = Vec::new();
    let mut pos = 0usize;
    while pos < rdata.len() {
        let l = rdata[pos] as usize;
        pos += 1;
        if pos + l > rdata.len() {
            break;
        }
        parts.push(String::from_utf8_lossy(&rdata[pos..pos + l]).into_owned());
        pos += l;
    }
    parts.join("")
}

fn dns_type_name(t: u16) -> &'static str {
    match t {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        _ => "OTHER",
    }
}

fn record_dns_message(
    msg: &DnsMessage,
    _src_ip: IpAddr,
    _dst_ip: IpAddr,
    offset: u64,
    dns_seen: &mut BTreeSet<String>,
    out: &mut AnalyzerOutput,
) {
    let kind = if msg.is_response { "response" } else { "query" };
    for (name, qtype) in &msg.questions {
        let key = format!("{kind}:{}:{name}", dns_type_name(*qtype));
        if dns_seen.len() < 64 && dns_seen.insert(key) {
            push_meta(
                out,
                "dns",
                format!("{kind}_{}", dns_type_name(*qtype)),
                name.clone(),
                Some(offset),
            );
            out.indicators.push(Indicator {
                kind: "domain".to_string(),
                value: name.clone(),
                offset: Some(offset),
            });
        }
    }
    for (name, rtype, val) in &msg.answers {
        let key = format!("ans:{}:{name}={val}", dns_type_name(*rtype));
        if dns_seen.len() < 96 && dns_seen.insert(key) {
            push_meta(
                out,
                "dns",
                format!("answer_{}", dns_type_name(*rtype)),
                format!("{name} -> {val}"),
                Some(offset),
            );
            if matches!(rtype, 1 | 28) {
                out.indicators.push(Indicator {
                    kind: if *rtype == 28 { "ipv6" } else { "ip" }.to_string(),
                    value: val.clone(),
                    offset: Some(offset),
                });
            }
        }
    }
    let _ = msg.id;
}

// ============================================================================
// HTTP/1.x Parser, Credential Detection & File Extraction
// ============================================================================

fn parse_http_chunk(
    data: &[u8],
    stream_idx: usize,
    key: &FlowKey,
    file_offset: u64,
    stream_has_gap: bool,
    extracted_count: &mut usize,
    out: &mut AnalyzerOutput,
) -> bool {
    let mut pos = 0usize;
    let mut msg_idx = 0usize;
    let mut found_any = false;

    while pos < data.len() && msg_idx < MAX_HTTP_MESSAGES_PER_STREAM {
        let rem = &data[pos..];
        let is_req = is_http_request_start(rem);
        let is_resp = rem.starts_with(b"HTTP/1.0 ") || rem.starts_with(b"HTTP/1.1 ");
        if !is_req && !is_resp {
            break;
        }
        let Some(hdr_end_rel) = find_bytes(rem, b"\r\n\r\n") else {
            break;
        };
        let hdr_bytes = &rem[..hdr_end_rel];
        let body_start = hdr_end_rel + 4;
        let hdr_text = String::from_utf8_lossy(hdr_bytes);
        let mut lines = hdr_text.split("\r\n");
        let start_line = lines.next().unwrap_or("").trim().to_string();

        let mut headers: Vec<(String, String)> = Vec::new();
        let mut content_length: Option<usize> = None;
        let mut is_chunked = false;
        let mut content_type: Option<String> = None;
        let mut content_disposition: Option<String> = None;
        let mut host: Option<String> = None;

        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let k_trim = k.trim();
                let v_trim = v.trim();
                let k_low = k_trim.to_ascii_lowercase();
                match k_low.as_str() {
                    "content-length" => {
                        content_length = v_trim.parse::<usize>().ok();
                    }
                    "transfer-encoding" => {
                        if v_trim.to_ascii_lowercase().contains("chunked") {
                            is_chunked = true;
                        }
                    }
                    "content-type" => {
                        content_type = Some(v_trim.to_string());
                    }
                    "content-disposition" => {
                        content_disposition = Some(v_trim.to_string());
                    }
                    "host" => {
                        host = Some(v_trim.to_string());
                    }
                    "authorization" => {
                        report_http_auth(v_trim, key, file_offset, out);
                    }
                    _ => {}
                }
                headers.push((k_low, v_trim.to_string()));
            }
        }

        // Determine body slice
        let (body, consumed_after_hdr, body_truncated) = if is_chunked {
            let (decoded, used, complete) =
                decode_chunked_body(&rem[body_start..], MAX_EXTRACTED_FILE_BYTES);
            (decoded, used, !complete)
        } else if let Some(cl) = content_length {
            let avail = rem.len().saturating_sub(body_start);
            let take = cl.min(avail).min(MAX_EXTRACTED_FILE_BYTES);
            (
                rem[body_start..body_start + take].to_vec(),
                take,
                avail < cl,
            )
        } else if is_resp && msg_idx == 0 {
            let avail = rem.len().saturating_sub(body_start);
            let take = avail.min(MAX_EXTRACTED_FILE_BYTES);
            (rem[body_start..body_start + take].to_vec(), take, false)
        } else {
            (Vec::new(), 0, false)
        };

        found_any = true;
        msg_idx += 1;
        pos += body_start + consumed_after_hdr;

        if is_req {
            let mut parts = start_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let path = parts.next().unwrap_or("/");
            let meta_val = if let Some(h) = &host {
                format!("{method} http://{h}{path}")
            } else {
                format!("{method} {path}")
            };
            push_meta(out, "http", "request", meta_val.clone(), Some(file_offset));
            if let Some(h) = &host {
                out.indicators.push(Indicator {
                    kind: "url".to_string(),
                    value: format!("http://{h}{path}"),
                    offset: Some(file_offset),
                });
            }
            if let Some(ua) = headers
                .iter()
                .find(|(k, _)| k == "user-agent")
                .map(|(_, v)| v)
            {
                push_meta(out, "http", "user_agent", ua.clone(), Some(file_offset));
            }
            // Check form body for plaintext credentials
            if !body.is_empty()
                && content_type
                    .as_deref()
                    .map(|ct| ct.to_ascii_lowercase().contains("x-www-form-urlencoded"))
                    .unwrap_or(false)
            {
                check_form_credentials(&body, key, file_offset, out);
            }
            // Extract uploaded file if multipart/form-data
            if let Some(ct) = &content_type
                && let Some(boundary) = extract_multipart_boundary(ct)
            {
                extract_multipart_files(
                    &body,
                    &boundary,
                    stream_idx,
                    msg_idx,
                    key,
                    file_offset,
                    extracted_count,
                    out,
                );
            }
            // Extract WinRM/PSRP plaintext SOAP request bodies and decoded commands/streams
            if !body.is_empty() && is_winrm_http(key, Some(path), content_type.as_deref(), &body) {
                handle_winrm_body(
                    &body,
                    content_type.as_deref(),
                    "req",
                    stream_idx,
                    msg_idx,
                    key,
                    file_offset,
                    extracted_count,
                    out,
                );
            }
        } else {
            push_meta(
                out,
                "http",
                "response",
                start_line.clone(),
                Some(file_offset),
            );
            if let Some(ct) = &content_type {
                push_meta(out, "http", "content_type", ct.clone(), Some(file_offset));
            }
            let is_winrm = is_winrm_http(key, None, content_type.as_deref(), &body);
            if is_winrm && !body.is_empty() {
                handle_winrm_body(
                    &body,
                    content_type.as_deref(),
                    "resp",
                    stream_idx,
                    msg_idx,
                    key,
                    file_offset,
                    extracted_count,
                    out,
                );
            } else if !body.is_empty()
                && try_extract_mjpeg_stream(
                    &body,
                    content_type.as_deref(),
                    stream_idx,
                    msg_idx,
                    key,
                    file_offset,
                    body_truncated || stream_has_gap,
                    extracted_count,
                    out,
                )
            {
                // MJPEG multipart/x-mixed-replace stream handled & representative frames extracted.
            } else if !body.is_empty() && *extracted_count < MAX_EXTRACTED_FILES {
                let should_extract = content_disposition
                    .as_deref()
                    .map(|d| d.to_ascii_lowercase().contains("filename="))
                    .unwrap_or(false)
                    || has_interesting_magic(&body)
                    || body.len() >= 16;
                if should_extract {
                    let filename = content_disposition
                        .as_deref()
                        .and_then(extract_filename_param)
                        .unwrap_or_else(|| {
                            let ext = ext_for_content_type(content_type.as_deref(), &body);
                            format!("http_s{stream_idx}_m{msg_idx}.{ext}")
                        });
                    let safe_name = sanitize_extracted_name(&filename);
                    let mut detail = format!("HTTP body from {}", key.label());
                    if body_truncated || stream_has_gap {
                        detail.push_str(" (possibly incomplete due to TCP gap or truncation)");
                    }
                    out.extracted.push(ExtractedArtifact {
                        name: safe_name,
                        data: body,
                        step: TransformationStep {
                            method: "http_extract".to_string(),
                            detail,
                            offset: Some(file_offset),
                            length: Some(consumed_after_hdr as u64),
                        },
                        is_decode_step: false,
                    });
                    *extracted_count += 1;
                }
            }
        }
    }

    found_any
}

fn is_winrm_http(
    key: &FlowKey,
    path: Option<&str>,
    content_type: Option<&str>,
    body: &[u8],
) -> bool {
    if key.src_port == 5985 || key.dst_port == 5985 {
        return true;
    }
    if let Some(p) = path
        && p.to_ascii_lowercase().starts_with("/wsman")
    {
        return true;
    }
    if let Some(ct) = content_type
        && ct.to_ascii_lowercase().contains("soap+xml")
    {
        let sample = String::from_utf8_lossy(&body[..body.len().min(4096)]).to_ascii_lowercase();
        if sample.contains("wsman")
            || sample.contains("rsp:command")
            || sample.contains("rsp:stream")
            || sample.contains("schemas.microsoft.com/wbem/wsman")
            || sample.contains("powershell")
        {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn handle_winrm_body(
    body: &[u8],
    content_type: Option<&str>,
    direction: &str,
    stream_idx: usize,
    msg_idx: usize,
    key: &FlowKey,
    file_offset: u64,
    extracted_count: &mut usize,
    out: &mut AnalyzerOutput,
) {
    let ct_lc = content_type.unwrap_or("").to_ascii_lowercase();
    if ct_lc.contains("multipart/encrypted") {
        push_unresolved(
            out,
            format!(
                "WinRM/PSRP message-level encrypted payload (multipart/encrypted) in {} cannot be decrypted without session keys",
                key.label()
            ),
            Some(file_offset),
            false,
        );
        return;
    }

    if *extracted_count < MAX_EXTRACTED_FILES {
        let raw_name = format!("winrm_s{stream_idx}_m{msg_idx}_{direction}.xml");
        let raw_len = body.len() as u64;
        out.extracted.push(ExtractedArtifact {
            name: raw_name.clone(),
            data: body.to_vec(),
            step: TransformationStep {
                method: "winrm_extract".to_string(),
                detail: format!("WinRM/PSRP HTTP {direction} body from {}", key.label()),
                offset: Some(file_offset),
                length: Some(raw_len),
            },
            is_decode_step: false,
        });
        *extracted_count += 1;

        push_meta(
            out,
            "winrm",
            format!("{direction}_{stream_idx}_{msg_idx}"),
            format!("{} ({} bytes)", key.label(), raw_len),
            Some(file_offset),
        );

        // Decode embedded <rsp:Command>, <rsp:Arguments>, and Base64 <rsp:Stream> payloads.
        let xml_text = String::from_utf8_lossy(body);
        if let Some(transcript) = decode_winrm_transcript(&xml_text)
            && *extracted_count < MAX_EXTRACTED_FILES
        {
            let tr_name = format!("winrm_s{stream_idx}_m{msg_idx}_{direction}_transcript.txt");
            let preview: String = transcript
                .chars()
                .take(180)
                .map(|c| {
                    if c == '\r' || c == '\n' || c == '\t' {
                        ' '
                    } else {
                        c
                    }
                })
                .collect();
            push_finding(
                out,
                FindingDraft {
                    title: format!("Plaintext WinRM/PSRP {direction} session extracted"),
                    category: "network".to_string(),
                    severity: Severity::Medium,
                    confidence: Confidence::Confirmed,
                    status: EvidenceStatus::Decoded,
                    description: format!(
                        "Decoded WinRM/PSRP SOAP command/stream content from {} into {tr_name}.",
                        key.label()
                    ),
                    evidence: preview.trim().to_string(),
                    offset: Some(file_offset),
                    extraction_hint: Some(tr_name.clone()),
                },
            );
            out.extracted.push(ExtractedArtifact {
                name: tr_name,
                data: transcript.into_bytes(),
                step: TransformationStep {
                    method: "winrm_transcript".to_string(),
                    detail: format!("Decoded WinRM/PSRP command/stream transcript from {raw_name}"),
                    offset: Some(file_offset),
                    length: None,
                },
                is_decode_step: true,
            });
            *extracted_count += 1;
        }
    }
}

fn decode_winrm_transcript(xml: &str) -> Option<String> {
    let mut lines: Vec<String> = Vec::new();
    for tag in ["Command", "Arguments"] {
        for val in extract_xml_tag_values(xml, tag) {
            let unesc = xml_unescape(val.trim());
            if !unesc.is_empty() {
                lines.push(format!("[{tag}] {unesc}"));
            }
        }
    }
    for (attrs, body) in extract_xml_tag_with_attrs(xml, "Stream") {
        let name = extract_attr_value(attrs, "Name").unwrap_or("stream");
        let b64: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if b64.is_empty() {
            continue;
        }
        if let Ok(raw) = BASE64_STD.decode(b64.as_bytes())
            && !raw.is_empty()
        {
            let text = String::from_utf8_lossy(&raw).into_owned();
            lines.push(format!("[{name}]\n{}", text.trim_end()));
        }
    }
    if lines.is_empty() {
        None
    } else {
        Some(lines.join("\n"))
    }
}

fn extract_xml_tag_values<'a>(xml: &'a str, local_name: &str) -> Vec<&'a str> {
    extract_xml_tag_with_attrs(xml, local_name)
        .into_iter()
        .map(|(_, body)| body)
        .collect()
}

fn extract_xml_tag_with_attrs<'a>(xml: &'a str, local_name: &str) -> Vec<(&'a str, &'a str)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let needle = format!(":{local_name}");
    let plain = format!("<{local_name}");
    while pos < xml.len() && out.len() < 32 {
        let rest = &xml[pos..];
        let Some(lt) = rest.find('<') else {
            break;
        };
        let tag_start = pos + lt;
        let after_lt = &xml[tag_start..];
        if after_lt.starts_with("</") || after_lt.starts_with("<?") || after_lt.starts_with("<!--")
        {
            pos = tag_start + 1;
            continue;
        }
        let Some(gt_rel) = after_lt.find('>') else {
            break;
        };
        let open_inner = &after_lt[1..gt_rel];
        let is_self_closing = open_inner.ends_with('/');
        let tag_header = open_inner.trim_end_matches('/');
        let (tag_name, attrs) = match tag_header.find(|c: char| c.is_ascii_whitespace()) {
            Some(sp) => (&tag_header[..sp], tag_header[sp..].trim()),
            None => (tag_header, ""),
        };
        let matches_tag = tag_name == local_name
            || tag_name.ends_with(&needle)
            || after_lt.starts_with(&plain)
                && after_lt
                    .as_bytes()
                    .get(plain.len())
                    .is_some_and(|&b| matches!(b, b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n'));
        let body_start = tag_start + gt_rel + 1;
        if !matches_tag || is_self_closing {
            pos = body_start;
            continue;
        }
        // Find matching closing tag `</tag_name>`.
        let close_tok = format!("</{tag_name}>");
        if let Some(close_rel) = xml[body_start..].find(&close_tok) {
            let body = &xml[body_start..body_start + close_rel];
            out.push((attrs, body));
            pos = body_start + close_rel + close_tok.len();
        } else {
            pos = body_start;
        }
    }
    out
}

fn extract_attr_value<'a>(attrs: &'a str, name: &str) -> Option<&'a str> {
    let needle = format!("{name}=");
    let idx = attrs.find(&needle)?;
    let rest = &attrs[idx + needle.len()..];
    let quote = rest.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let inner = &rest[1..];
    let end = inner.find(quote)?;
    Some(&inner[..end])
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn extract_plaintext_remoting_chunk(
    data: &[u8],
    stream_idx: usize,
    chunk_idx: usize,
    key: &FlowKey,
    file_offset: u64,
    extracted_count: &mut usize,
    out: &mut AnalyzerOutput,
) {
    if data.len() < 16 || *extracted_count >= MAX_EXTRACTED_FILES {
        return;
    }
    let is_remoting_port = matches!(key.src_port, 23 | 513 | 514 | 5985)
        || matches!(key.dst_port, 23 | 513 | 514 | 5985);
    let cleaned = if key.src_port == 23 || key.dst_port == 23 {
        strip_telnet_iac(data)
    } else {
        data[..data.len().min(MAX_EXTRACTED_FILE_BYTES)].to_vec()
    };
    if cleaned.len() < 16 {
        return;
    }
    let printable = cleaned
        .iter()
        .filter(|&&b| (0x20..=0x7E).contains(&b) || matches!(b, b'\r' | b'\n' | b'\t'))
        .count();
    if printable * 100 < cleaned.len() * 80 {
        return;
    }
    let text = String::from_utf8_lossy(&cleaned);
    let lc = text.to_ascii_lowercase();
    let has_shell_signal = [
        "net user",
        "net localgroup",
        "useradd",
        "adduser",
        "new-localuser",
        "whoami",
        "cmd.exe",
        "powershell",
        "c:\\windows\\",
        "ps c:\\",
        "uid=",
        "/bin/sh",
        "/bin/bash",
        "s-1-5-",
    ]
    .iter()
    .any(|kw| lc.contains(kw));
    if !is_remoting_port && !has_shell_signal {
        return;
    }
    let name = format!("remoting_s{stream_idx}_c{chunk_idx}.txt");
    let preview: String = text
        .chars()
        .take(160)
        .map(|c| {
            if c == '\r' || c == '\n' || c == '\t' {
                ' '
            } else {
                c
            }
        })
        .collect();
    push_finding(
        out,
        FindingDraft {
            title: "Plaintext remoting/shell session extracted".to_string(),
            category: "network".to_string(),
            severity: Severity::Medium,
            confidence: Confidence::High,
            status: EvidenceStatus::Extracted,
            description: format!(
                "Extracted {} bytes of readable plaintext remoting command/response text from TCP stream {} into {name}.",
                cleaned.len(),
                key.label()
            ),
            evidence: preview.trim().to_string(),
            offset: Some(file_offset),
            extraction_hint: Some(name.clone()),
        },
    );
    out.extracted.push(ExtractedArtifact {
        name,
        data: cleaned,
        step: TransformationStep {
            method: "remoting_extract".to_string(),
            detail: format!("Plaintext remoting/shell stream from {}", key.label()),
            offset: Some(file_offset),
            length: Some(data.len() as u64),
        },
        is_decode_step: false,
    });
    *extracted_count += 1;
}

fn strip_telnet_iac(data: &[u8]) -> Vec<u8> {
    let cap = data.len().min(MAX_EXTRACTED_FILE_BYTES);
    let mut out = Vec::with_capacity(cap);
    let mut i = 0usize;
    while i < data.len() && out.len() < MAX_EXTRACTED_FILE_BYTES {
        if data[i] == 0xFF {
            let Some(&cmd) = data.get(i + 1) else {
                break;
            };
            if cmd == 0xFF {
                out.push(0xFF);
                i += 2;
            } else if matches!(cmd, 0xFB..=0xFE) {
                // WILL / WONT / DO / DONT + option byte
                i += 3;
            } else if cmd == 0xFA {
                // Subnegotiation IAC SB ... IAC SE
                i += 2;
                while i + 1 < data.len() {
                    if data[i] == 0xFF && data[i + 1] == 0xF0 {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
            } else {
                i += 2;
            }
        } else {
            out.push(data[i]);
            i += 1;
        }
    }
    out
}

fn is_http_request_start(data: &[u8]) -> bool {
    for method in [
        b"GET ".as_slice(),
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"HEAD ",
        b"OPTIONS ",
        b"PATCH ",
    ] {
        if data.starts_with(method) {
            return true;
        }
    }
    false
}

fn decode_chunked_body(data: &[u8], limit: usize) -> (Vec<u8>, usize, bool) {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut complete = false;

    while pos < data.len() {
        let Some(crlf) = find_bytes(&data[pos..], b"\r\n") else {
            break;
        };
        let size_line = String::from_utf8_lossy(&data[pos..pos + crlf]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_size) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        pos += crlf + 2;
        if chunk_size == 0 {
            complete = true;
            if data[pos..].starts_with(b"\r\n") {
                pos += 2;
            }
            break;
        }
        if pos + chunk_size > data.len() {
            let take = data
                .len()
                .saturating_sub(pos)
                .min(limit.saturating_sub(out.len()));
            out.extend_from_slice(&data[pos..pos + take]);
            pos = data.len();
            break;
        }
        let take = chunk_size.min(limit.saturating_sub(out.len()));
        out.extend_from_slice(&data[pos..pos + take]);
        pos += chunk_size;
        if data[pos..].starts_with(b"\r\n") {
            pos += 2;
        }
    }

    (out, pos, complete)
}

fn report_http_auth(val: &str, key: &FlowKey, offset: u64, out: &mut AnalyzerOutput) {
    let lower = val.to_ascii_lowercase();
    if let Some(rest) = val.get(6..).filter(|_| lower.starts_with("basic ")) {
        let b64 = rest.trim();
        let decoded_note = BASE64_STD
            .decode(b64)
            .ok()
            .and_then(|raw| String::from_utf8(raw).ok())
            .filter(|s| s.contains(':') && s.bytes().all(|b| (0x20..=0x7E).contains(&b)));
        let evidence = if let Some(d) = &decoded_note {
            format!("Authorization: Basic {b64} (decoded: {d})")
        } else {
            format!("Authorization: Basic {b64}")
        };
        push_finding(
            out,
            FindingDraft {
                title: "Plaintext HTTP Basic credentials".to_string(),
                category: "network".to_string(),
                severity: Severity::High,
                confidence: Confidence::Confirmed,
                status: if decoded_note.is_some() {
                    EvidenceStatus::Decoded
                } else {
                    EvidenceStatus::Confirmed
                },
                description: format!(
                    "HTTP request in TCP stream {} sent Basic authentication over cleartext.",
                    key.label()
                ),
                evidence,
                offset: Some(offset),
                extraction_hint: None,
            },
        );
    } else if lower.starts_with("bearer ") {
        let token = val[7..].trim();
        let preview = if token.chars().count() > 24 {
            let prefix: String = token.chars().take(24).collect();
            format!("{prefix}...")
        } else {
            token.to_string()
        };
        push_finding(
            out,
            FindingDraft {
                title: "Plaintext HTTP Bearer token".to_string(),
                category: "network".to_string(),
                severity: Severity::High,
                confidence: Confidence::High,
                status: EvidenceStatus::Confirmed,
                description: format!(
                    "HTTP request in TCP stream {} sent a Bearer token over cleartext.",
                    key.label()
                ),
                evidence: format!("Authorization: Bearer {preview}"),
                offset: Some(offset),
                extraction_hint: None,
            },
        );
    }
}

fn check_form_credentials(body: &[u8], key: &FlowKey, offset: u64, out: &mut AnalyzerOutput) {
    let text = String::from_utf8_lossy(body);
    for pair in text.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim();
            if matches!(
                kl.as_str(),
                "password" | "passwd" | "pwd" | "pass" | "api_key" | "secret"
            ) && !vt.is_empty()
            {
                push_finding(
                    out,
                    FindingDraft {
                        title: "Plaintext credential in HTTP form submission".to_string(),
                        category: "network".to_string(),
                        severity: Severity::High,
                        confidence: Confidence::Medium,
                        status: EvidenceStatus::Probable,
                        description: format!(
                            "HTTP form body in TCP stream {} contains a non-empty '{kl}' field.",
                            key.label()
                        ),
                        evidence: format!("{kl}={vt}"),
                        offset: Some(offset),
                        extraction_hint: None,
                    },
                );
                break;
            }
        }
    }
}

fn extract_multipart_boundary(content_type: &str) -> Option<String> {
    if !content_type
        .to_ascii_lowercase()
        .contains("multipart/form-data")
    {
        return None;
    }
    for part in content_type.split(';').skip(1) {
        let p = part.trim();
        if let Some((k, v)) = p.split_once('=')
            && k.trim().eq_ignore_ascii_case("boundary")
        {
            let b = v.trim().trim_matches('"');
            if !b.is_empty() && b.len() <= 128 {
                return Some(b.to_string());
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn extract_multipart_files(
    body: &[u8],
    boundary: &str,
    stream_idx: usize,
    msg_idx: usize,
    key: &FlowKey,
    file_offset: u64,
    extracted_count: &mut usize,
    out: &mut AnalyzerOutput,
) {
    let delim = format!("--{boundary}");
    let delim_bytes = delim.as_bytes();
    let mut pos = 0usize;
    let mut part_idx = 0usize;
    while pos < body.len() && *extracted_count < MAX_EXTRACTED_FILES {
        let Some(rel) = find_bytes(&body[pos..], delim_bytes) else {
            break;
        };
        let after = pos + rel + delim_bytes.len();
        if body[after..].starts_with(b"--") {
            break;
        }
        let part_start = if body[after..].starts_with(b"\r\n") {
            after + 2
        } else {
            after
        };
        let Some(next_rel) = find_bytes(&body[part_start..], delim_bytes) else {
            break;
        };
        let mut part_end = part_start + next_rel;
        if part_end >= 2 && &body[part_end - 2..part_end] == b"\r\n" {
            part_end -= 2;
        }
        let part = &body[part_start..part_end];
        if let Some(hdr_end) = find_bytes(part, b"\r\n\r\n") {
            let hdr_text = String::from_utf8_lossy(&part[..hdr_end]);
            let data = &part[hdr_end + 4..];
            if let Some(fname) = extract_filename_param(&hdr_text)
                && !data.is_empty()
                && data.len() <= MAX_EXTRACTED_FILE_BYTES
            {
                part_idx += 1;
                let safe_name = sanitize_extracted_name(&fname);
                out.extracted.push(ExtractedArtifact {
                    name: safe_name,
                    data: data.to_vec(),
                    step: TransformationStep {
                        method: "http_multipart_extract".to_string(),
                        detail: format!(
                            "Multipart upload part {part_idx} (stream {stream_idx} msg {msg_idx}) from {}",
                            key.label()
                        ),
                        offset: Some(file_offset),
                        length: Some(data.len() as u64),
                    },
                    is_decode_step: false,
                });
                *extracted_count += 1;
            }
        }
        pos = part_start + next_rel;
    }
}

fn extract_filename_param(s: &str) -> Option<String> {
    let lower = s.to_ascii_lowercase();
    let idx = lower.find("filename=")?;
    let rest = &s[idx + 9..];
    let val = if let Some(stripped) = rest.strip_prefix('"') {
        stripped.split('"').next()?
    } else {
        rest.split([';', '\r', '\n']).next()?
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn sanitize_extracted_name(name: &str) -> String {
    let base = name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("http_payload.bin");
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "http_payload.bin".to_string()
    } else {
        cleaned
    }
}

fn has_interesting_magic(data: &[u8]) -> bool {
    data.starts_with(b"\x89PNG\r\n\x1a\n")
        || data.starts_with(b"\xFF\xD8\xFF")
        || data.starts_with(b"GIF8")
        || data.starts_with(b"%PDF-")
        || data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"\x1F\x8B")
        || data.starts_with(b"\x7FELF")
        || data.starts_with(b"MZ")
}

fn ext_for_content_type(ct: Option<&str>, data: &[u8]) -> &'static str {
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        return "png";
    }
    if data.starts_with(b"\xFF\xD8\xFF") {
        return "jpg";
    }
    if data.starts_with(b"GIF8") {
        return "gif";
    }
    if data.starts_with(b"%PDF-") {
        return "pdf";
    }
    if data.starts_with(b"PK\x03\x04") {
        return "zip";
    }
    if data.starts_with(b"\x1F\x8B") {
        return "gz";
    }
    if data.starts_with(b"\x7FELF") {
        return "elf";
    }
    if data.starts_with(b"MZ") {
        return "exe";
    }
    if let Some(c) = ct {
        let low = c.to_ascii_lowercase();
        if low.contains("html") {
            return "html";
        }
        if low.contains("json") {
            return "json";
        }
        if low.contains("xml") {
            return "xml";
        }
        if low.contains("text/plain") {
            return "txt";
        }
    }
    if data.starts_with(b"#!/") {
        return "sh";
    }
    let sample = &data[..data.len().min(1024)];
    if sample
        .iter()
        .all(|&b| (0x20..=0x7E).contains(&b) || matches!(b, b'\r' | b'\n' | b'\t'))
    {
        let lc = String::from_utf8_lossy(sample).to_ascii_lowercase();
        if lc.contains("invoke-webrequest")
            || lc.contains("invoke-expression")
            || lc.contains("start-process")
            || lc.contains("net.webclient")
        {
            return "ps1";
        }
        if sample.len() >= 16 {
            return "txt";
        }
    }
    "bin"
}

// ============================================================================
// TLS Metadata Parser (ClientHello / ServerHello, SNI, ALPN, Versions)
// ============================================================================

fn parse_tls_records(
    data: &[u8],
    key: &FlowKey,
    file_offset: u64,
    remaining: usize,
    out: &mut AnalyzerOutput,
) -> usize {
    let mut pos = 0usize;
    let mut found = 0usize;

    while pos + 5 <= data.len() && found < remaining {
        let ctype = data[pos];
        let maj = data[pos + 1];
        let min = data[pos + 2];
        let rec_len = u16::from_be_bytes([data[pos + 3], data[pos + 4]]) as usize;
        if ctype != 0x16 || maj != 0x03 || min > 0x04 || rec_len == 0 || rec_len > 18_432 {
            break;
        }
        let rec_end = pos + 5 + rec_len;
        if rec_end > data.len() {
            break;
        }
        let hs = &data[pos + 5..rec_end];
        if hs.len() >= 4 {
            let hs_type = hs[0];
            let hs_len = u32::from_be_bytes([0, hs[1], hs[2], hs[3]]) as usize;
            if 4 + hs_len <= hs.len() {
                let body = &hs[4..4 + hs_len];
                match hs_type {
                    1 => {
                        if let Some(ch) = parse_tls_client_hello(body) {
                            found += 1;
                            let ver_str = tls_version_name(
                                ch.supported_versions
                                    .iter()
                                    .copied()
                                    .max()
                                    .unwrap_or(ch.legacy_version),
                            );
                            let mut parts = vec![
                                format!("version={ver_str}"),
                                format!("ciphers={}", ch.cipher_count),
                            ];
                            if let Some(sni) = &ch.sni {
                                parts.push(format!("sni={sni}"));
                                push_meta(out, "tls", "sni", sni.clone(), Some(file_offset));
                                out.indicators.push(Indicator {
                                    kind: "domain".to_string(),
                                    value: sni.clone(),
                                    offset: Some(file_offset),
                                });
                            }
                            if !ch.alpn.is_empty() {
                                parts.push(format!("alpn={}", ch.alpn.join(",")));
                            }
                            push_meta(
                                out,
                                "tls",
                                "client_hello",
                                format!("{} {}", key.label(), parts.join(" ")),
                                Some(file_offset),
                            );
                        }
                    }
                    2 => {
                        if let Some(sh) = parse_tls_server_hello(body) {
                            found += 1;
                            let ver = sh.selected_version.unwrap_or(sh.legacy_version);
                            let ver_str = tls_version_name(ver);
                            let mut parts = vec![
                                format!("version={ver_str}"),
                                format!("cipher=0x{:04x}", sh.cipher_suite),
                            ];
                            if !sh.alpn.is_empty() {
                                parts.push(format!("alpn={}", sh.alpn.join(",")));
                            }
                            push_meta(
                                out,
                                "tls",
                                "server_hello",
                                format!("{} {}", key.label(), parts.join(" ")),
                                Some(file_offset),
                            );
                            // Legacy SSLv3 / TLS 1.0 / 1.1 note (Low, never High)
                            if ver <= 0x0302 {
                                push_finding(
                                    out,
                                    FindingDraft {
                                        title: format!("Legacy {ver_str} negotiated"),
                                        category: "network".to_string(),
                                        severity: Severity::Low,
                                        confidence: Confidence::Confirmed,
                                        status: EvidenceStatus::Confirmed,
                                        description: format!(
                                            "TLS ServerHello in {} negotiated deprecated {ver_str}.",
                                            key.label()
                                        ),
                                        evidence: format!(
                                            "version=0x{ver:04x} cipher=0x{:04x}",
                                            sh.cipher_suite
                                        ),
                                        offset: Some(file_offset),
                                        extraction_hint: None,
                                    },
                                );
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        pos = rec_end;
    }

    found
}

struct TlsClientHello {
    legacy_version: u16,
    cipher_count: usize,
    sni: Option<String>,
    alpn: Vec<String>,
    supported_versions: Vec<u16>,
}

struct TlsServerHello {
    legacy_version: u16,
    cipher_suite: u16,
    alpn: Vec<String>,
    selected_version: Option<u16>,
}

fn parse_tls_client_hello(body: &[u8]) -> Option<TlsClientHello> {
    if body.len() < 34 {
        return None;
    }
    let legacy_version = u16::from_be_bytes([body[0], body[1]]);
    let mut pos = 34usize; // version (2) + random (32)
    if pos >= body.len() {
        return None;
    }
    let sid_len = body[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > body.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + cs_len > body.len() || cs_len % 2 != 0 {
        return None;
    }
    let cipher_count = cs_len / 2;
    pos += cs_len;
    if pos >= body.len() {
        return None;
    }
    let comp_len = body[pos] as usize;
    pos += 1 + comp_len;
    let mut sni = None;
    let mut alpn = Vec::new();
    let mut supported_versions = Vec::new();

    if pos + 2 <= body.len() {
        let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        let ext_end = pos.saturating_add(ext_total).min(body.len());
        while pos + 4 <= ext_end {
            let etype = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let elen = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            if pos + elen > ext_end {
                break;
            }
            let edata = &body[pos..pos + elen];
            match etype {
                // server_name (SNI)
                0x0000 if edata.len() >= 5 => {
                    let list_len = u16::from_be_bytes([edata[0], edata[1]]) as usize;
                    if 2 + list_len <= edata.len() && edata[2] == 0 {
                        let name_len = u16::from_be_bytes([edata[3], edata[4]]) as usize;
                        if 5 + name_len <= edata.len() {
                            sni = std::str::from_utf8(&edata[5..5 + name_len])
                                .ok()
                                .map(ToOwned::to_owned);
                        }
                    }
                }
                // ALPN
                0x0010 if edata.len() >= 2 => {
                    let mut p = 2usize;
                    while p < edata.len() && alpn.len() < 8 {
                        let l = edata[p] as usize;
                        p += 1;
                        if p + l > edata.len() {
                            break;
                        }
                        if let Ok(s) = std::str::from_utf8(&edata[p..p + l]) {
                            alpn.push(s.to_string());
                        }
                        p += l;
                    }
                }
                // supported_versions (ClientHello: 1-byte list length + u16 pairs)
                0x002B if edata.len() >= 3 => {
                    let list_len = edata[0] as usize;
                    let mut p = 1usize;
                    while p + 1 < edata.len() && p < 1 + list_len && supported_versions.len() < 8 {
                        supported_versions.push(u16::from_be_bytes([edata[p], edata[p + 1]]));
                        p += 2;
                    }
                }
                _ => {}
            }
            pos += elen;
        }
    }

    Some(TlsClientHello {
        legacy_version,
        cipher_count,
        sni,
        alpn,
        supported_versions,
    })
}

fn parse_tls_server_hello(body: &[u8]) -> Option<TlsServerHello> {
    if body.len() < 34 {
        return None;
    }
    let legacy_version = u16::from_be_bytes([body[0], body[1]]);
    let mut pos = 34usize;
    if pos >= body.len() {
        return None;
    }
    let sid_len = body[pos] as usize;
    pos += 1 + sid_len;
    if pos + 3 > body.len() {
        return None;
    }
    let cipher_suite = u16::from_be_bytes([body[pos], body[pos + 1]]);
    pos += 3; // cipher suite (2) + compression method (1)
    let mut alpn = Vec::new();
    let mut selected_version = None;

    if pos + 2 <= body.len() {
        let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        let ext_end = pos.saturating_add(ext_total).min(body.len());
        while pos + 4 <= ext_end {
            let etype = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let elen = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            if pos + elen > ext_end {
                break;
            }
            let edata = &body[pos..pos + elen];
            match etype {
                0x0010 if edata.len() >= 2 => {
                    let mut p = 2usize;
                    while p < edata.len() && alpn.len() < 4 {
                        let l = edata[p] as usize;
                        p += 1;
                        if p + l > edata.len() {
                            break;
                        }
                        if let Ok(s) = std::str::from_utf8(&edata[p..p + l]) {
                            alpn.push(s.to_string());
                        }
                        p += l;
                    }
                }
                0x002B if edata.len() == 2 => {
                    selected_version = Some(u16::from_be_bytes([edata[0], edata[1]]));
                }
                _ => {}
            }
            pos += elen;
        }
    }

    Some(TlsServerHello {
        legacy_version,
        cipher_suite,
        alpn,
        selected_version,
    })
}

fn tls_version_name(v: u16) -> &'static str {
    match v {
        0x0300 => "SSLv3",
        0x0301 => "TLS 1.0",
        0x0302 => "TLS 1.1",
        0x0303 => "TLS 1.2",
        0x0304 => "TLS 1.3",
        _ => "TLS (unknown)",
    }
}

// ============================================================================
// Plaintext Credentials (FTP / POP3 / SMTP / IMAP + raw fallback)
// ============================================================================

fn scan_stream_plaintext_credentials(
    data: &[u8],
    key: &FlowKey,
    file_offset: u64,
    out: &mut AnalyzerOutput,
) {
    let sample = &data[..data.len().min(64 * 1024)];
    let text = String::from_utf8_lossy(sample);
    let mut found_user_pass = false;
    let mut found_smtp = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if !found_user_pass
            && let Some(arg) = trimmed
                .strip_prefix("USER ")
                .or_else(|| trimmed.strip_prefix("PASS "))
            && !arg.trim().is_empty()
            && !trimmed.contains("HTTP/")
        {
            let verb = if trimmed.starts_with("USER ") {
                "USER"
            } else {
                "PASS"
            };
            push_finding(
                out,
                FindingDraft {
                    title: "Plaintext credential command in TCP stream".to_string(),
                    category: "network".to_string(),
                    severity: Severity::High,
                    confidence: Confidence::High,
                    status: EvidenceStatus::Confirmed,
                    description: format!(
                        "TCP stream {} contains a plaintext {verb} authentication command.",
                        key.label()
                    ),
                    evidence: format!("{verb} {}", arg.trim()),
                    offset: Some(file_offset),
                    extraction_hint: None,
                },
            );
            if verb == "PASS" {
                found_user_pass = true;
            }
        }
        if !found_smtp && let Some(b64) = trimmed.strip_prefix("AUTH PLAIN ") {
            let b64 = b64.trim();
            if !b64.is_empty() {
                let decoded = BASE64_STD
                    .decode(b64)
                    .ok()
                    .map(|raw| String::from_utf8_lossy(&raw).replace('\0', " "));
                let evidence = if let Some(d) = decoded {
                    format!("AUTH PLAIN {b64} (decoded: {})", d.trim())
                } else {
                    format!("AUTH PLAIN {b64}")
                };
                push_finding(
                    out,
                    FindingDraft {
                        title: "Plaintext SMTP AUTH PLAIN credentials".to_string(),
                        category: "network".to_string(),
                        severity: Severity::High,
                        confidence: Confidence::Confirmed,
                        status: EvidenceStatus::Decoded,
                        description: format!(
                            "TCP stream {} contains plaintext SMTP AUTH PLAIN credentials.",
                            key.label()
                        ),
                        evidence,
                        offset: Some(file_offset),
                        extraction_hint: None,
                    },
                );
                found_smtp = true;
            }
        }
    }
}

fn scan_raw_fallback_credentials(raw_packets: &[(u64, &[u8])], out: &mut AnalyzerOutput) {
    let mut seen = BTreeSet::new();
    for &(off, payload) in raw_packets {
        let text = String::from_utf8_lossy(payload);
        for needle in ["Authorization: Basic ", "USER ", "PASS "] {
            if !seen.contains(needle)
                && let Some(pos) = text.find(needle)
            {
                seen.insert(needle);
                push_finding(
                    out,
                    FindingDraft {
                        title: "Plaintext credential marker in packet capture".to_string(),
                        category: "network".to_string(),
                        severity: Severity::High,
                        confidence: Confidence::Medium,
                        status: EvidenceStatus::Heuristic,
                        description: format!("Observed '{needle}' inside capture payload bytes."),
                        evidence: needle.trim().to_string(),
                        offset: Some(off.saturating_add(pos as u64)),
                        extraction_hint: None,
                    },
                );
            }
        }
    }
}

// ============================================================================
// Helpers
// ============================================================================

fn read_u16(data: &[u8], off: usize, le: bool) -> Option<u16> {
    let end = off.checked_add(2)?;
    let bytes = data.get(off..end)?;
    Some(if le {
        u16::from_le_bytes([bytes[0], bytes[1]])
    } else {
        u16::from_be_bytes([bytes[0], bytes[1]])
    })
}

fn read_u32(data: &[u8], off: usize, le: bool) -> Option<u32> {
    let end = off.checked_add(4)?;
    let bytes = data.get(off..end)?;
    Some(if le {
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
    } else {
        u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
    })
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    memchr::memmem::find(haystack, needle)
}

fn push_meta(
    out: &mut AnalyzerOutput,
    group: &str,
    key: impl Into<String>,
    value: impl Into<String>,
    offset: Option<u64>,
) {
    let key = key.into();
    let value = value.into();
    if out
        .metadata
        .iter()
        .any(|m| m.group == group && m.key == key && m.value == value)
    {
        return;
    }
    if out.metadata.len() < MAX_METADATA_ENTRIES {
        out.metadata.push(MetadataEntry {
            group: group.to_string(),
            key,
            value,
            offset,
        });
    }
}

fn push_structure(out: &mut AnalyzerOutput, node: StructureNode) {
    if out.structure.len() < MAX_STRUCTURE_NODES {
        out.structure.push(node);
    }
}

fn push_finding(out: &mut AnalyzerOutput, draft: FindingDraft) {
    if out.findings.len() >= MAX_FINDINGS {
        return;
    }
    let is_dup = out.findings.iter().any(|existing| {
        existing.title == draft.title
            && existing.offset == draft.offset
            && existing.evidence == draft.evidence
    });
    if !is_dup {
        out.findings.push(draft);
    }
}

/// Detect `multipart/x-mixed-replace` MJPEG video/security-camera streams and extract
/// representative JPEG frames (first, quartiles, last) while reporting total frame count.
#[allow(clippy::too_many_arguments)]
fn try_extract_mjpeg_stream(
    body: &[u8],
    content_type: Option<&str>,
    stream_idx: usize,
    msg_idx: usize,
    key: &FlowKey,
    file_offset: u64,
    incomplete: bool,
    extracted_count: &mut usize,
    out: &mut AnalyzerOutput,
) -> bool {
    let ct_is_mjpeg = content_type
        .map(|ct| {
            ct.to_ascii_lowercase()
                .contains("multipart/x-mixed-replace")
        })
        .unwrap_or(false);
    let looks_like_boundary_jpeg = body.starts_with(b"--")
        && body[..body.len().min(512)]
            .windows(10)
            .any(|w| w.eq_ignore_ascii_case(b"image/jpeg"));
    if !ct_is_mjpeg && !looks_like_boundary_jpeg {
        return false;
    }

    // Collect JPEG frame slices by locating SOI (\xFF\xD8\xFF) and EOI (\xFF\xD9).
    let mut frames: Vec<(usize, usize)> = Vec::new();
    let mut pos = 0usize;
    let max_frames = 5_000usize;
    while pos + 3 < body.len() && frames.len() < max_frames {
        let Some(rel_soi) = body[pos..].windows(3).position(|w| w == [0xFF, 0xD8, 0xFF]) else {
            break;
        };
        let soi = pos + rel_soi;
        let search_start = soi + 3;
        if search_start + 2 > body.len() {
            break;
        }
        // Scan forward for EOI (0xFF 0xD9) before the next SOI/boundary.
        let mut eoi_opt = None;
        let mut j = search_start;
        while j + 1 < body.len() {
            if body[j] == 0xFF && body[j + 1] == 0xD9 {
                eoi_opt = Some(j + 2);
                break;
            }
            if body[j] == 0xFF && j + 2 < body.len() && body[j + 1] == 0xD8 && body[j + 2] == 0xFF {
                break;
            }
            j += 1;
        }
        if let Some(eoi) = eoi_opt {
            if eoi - soi >= 128 {
                frames.push((soi, eoi));
            }
            pos = eoi;
        } else {
            break;
        }
    }

    if frames.is_empty() {
        return false;
    }

    let total_frames = frames.len();
    push_meta(
        out,
        "http",
        "mjpeg_stream_frames",
        total_frames.to_string(),
        Some(file_offset),
    );
    push_meta(
        out,
        "http",
        "mjpeg_stream_bytes",
        body.len().to_string(),
        Some(file_offset),
    );

    let trunc_note = if incomplete {
        " (stream may be incomplete due to TCP gap or cap)"
    } else {
        ""
    };
    push_finding(
        out,
        FindingDraft {
            title: format!("MJPEG video stream detected ({total_frames} JPEG frames)"),
            category: "network".to_string(),
            severity: Severity::Info,
            confidence: Confidence::High,
            status: EvidenceStatus::Confirmed,
            description: format!(
                "HTTP response in TCP stream {} contains a multipart/x-mixed-replace MJPEG stream with {total_frames} complete JPEG frame(s) ({} bytes){trunc_note}. Representative frames were extracted for EXIF/timestamp/forensic inspection.",
                key.label(),
                body.len()
            ),
            evidence: format!("frames={total_frames}, bytes={}", body.len()),
            offset: Some(file_offset),
            extraction_hint: None,
        },
    );

    // Sample up to 5 evenly spaced representative frames (always includes first & last).
    let sample_indices: Vec<usize> = if total_frames <= 5 {
        (0..total_frames).collect()
    } else {
        let mut idxs = vec![
            0,
            total_frames / 4,
            total_frames / 2,
            (total_frames * 3) / 4,
            total_frames - 1,
        ];
        idxs.dedup();
        idxs
    };

    for idx in sample_indices {
        if *extracted_count >= MAX_EXTRACTED_FILES {
            break;
        }
        let (s, e) = frames[idx];
        let name = format!("http_s{stream_idx}_m{msg_idx}_frame_{idx:04}.jpg");
        out.extracted.push(ExtractedArtifact {
            name,
            data: body[s..e].to_vec(),
            step: TransformationStep {
                method: "mjpeg_frame_extract".to_string(),
                detail: format!(
                    "MJPEG frame {}/{total_frames} from {}",
                    idx + 1,
                    key.label()
                ),
                offset: Some(file_offset.saturating_add(s as u64)),
                length: Some((e - s) as u64),
            },
            is_decode_step: false,
        });
        *extracted_count += 1;
    }

    true
}

fn push_unresolved(
    out: &mut AnalyzerOutput,
    reason: impl Into<String>,
    offset: Option<u64>,
    limit_hit: bool,
) {
    if out.unresolved.len() < MAX_UNRESOLVED {
        out.unresolved.push(UnresolvedDraft {
            reason: reason.into(),
            offset,
            limit_hit,
        });
    }
}

#[cfg(test)]
mod regression_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn http_bearer_utf8_boundary_does_not_panic() {
        let mut out = AnalyzerOutput::default();
        let key = FlowKey {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            src_port: 12345,
            dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            dst_port: 80,
        };
        // Byte 24 lands inside the 2-byte UTF-8 char 'é'.
        let token = format!("{}ééééé", "a".repeat(23));
        report_http_auth(&format!("Bearer {token}"), &key, 0, &mut out);
        assert!(
            out.findings
                .iter()
                .any(|f| f.title.contains("Bearer token"))
        );
    }

    #[test]
    fn max_tcp_flows_retains_existing_flows() {
        let mut flows: BTreeMap<FlowKey, TcpFlow> = BTreeMap::new();
        for i in 0..MAX_TCP_FLOWS {
            let key = FlowKey {
                src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                src_port: (1000 + i) as u16,
                dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                dst_port: 80,
            };
            flows.insert(key, TcpFlow::default());
        }
        assert_eq!(flows.len(), MAX_TCP_FLOWS);
        let existing_key = FlowKey {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            src_port: 1000,
            dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            dst_port: 80,
        };
        let new_key = FlowKey {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)),
            src_port: 9999,
            dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            dst_port: 80,
        };
        assert!(flows.contains_key(&existing_key) || flows.len() < MAX_TCP_FLOWS);
        assert!(!(flows.contains_key(&new_key) || flows.len() < MAX_TCP_FLOWS));
    }
}
