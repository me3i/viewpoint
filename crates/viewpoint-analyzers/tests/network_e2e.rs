//! End-to-end synthetic capture tests for PCAP/PCAPNG parsing, TCP stream
//! reassembly (out-of-order, duplicate, overlapping, gaps), DNS, HTTP, TLS
//! metadata, plaintext credentials, and file extraction.

use std::net::Ipv4Addr;

use viewpoint_analyzers::default_engine;
use viewpoint_analyzers::network::NetworkAnalyzer;
use viewpoint_core::identify::identify;
use viewpoint_core::{Analyzer, AnalyzerContext, ArtifactId, InvestigationMode, Limits, Severity};

// ============================================================================
// Synthetic packet & PCAPNG builders
// ============================================================================

fn build_eth_ipv4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, l4: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(14 + 20 + l4.len());
    // Ethernet header (14 bytes)
    frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]); // dst mac
    frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]); // src mac
    frame.extend_from_slice(&0x0800u16.to_be_bytes()); // IPv4

    // IPv4 header (20 bytes)
    let total_len = (20 + l4.len()) as u16;
    frame.push(0x45); // v4, IHL=5
    frame.push(0); // DSCP/ECN
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes()); // id
    frame.extend_from_slice(&0u16.to_be_bytes()); // flags/frag
    frame.push(64); // TTL
    frame.push(proto);
    frame.extend_from_slice(&0u16.to_be_bytes()); // checksum (ignored)
    frame.extend_from_slice(&src.octets());
    frame.extend_from_slice(&dst.octets());
    frame.extend_from_slice(l4);
    frame
}

fn build_tcp(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    seq: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut seg = Vec::with_capacity(20 + payload.len());
    seg.extend_from_slice(&src_port.to_be_bytes());
    seg.extend_from_slice(&dst_port.to_be_bytes());
    seg.extend_from_slice(&seq.to_be_bytes());
    seg.extend_from_slice(&0u32.to_be_bytes()); // ack
    seg.push(0x50); // data offset = 5 (20 bytes)
    seg.push(flags);
    seg.extend_from_slice(&65535u16.to_be_bytes()); // window
    seg.extend_from_slice(&0u16.to_be_bytes()); // checksum
    seg.extend_from_slice(&0u16.to_be_bytes()); // urgent
    seg.extend_from_slice(payload);
    build_eth_ipv4(src_ip, dst_ip, 6, &seg)
}

fn build_udp(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut dgram = Vec::with_capacity(8 + payload.len());
    dgram.extend_from_slice(&src_port.to_be_bytes());
    dgram.extend_from_slice(&dst_port.to_be_bytes());
    dgram.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    dgram.extend_from_slice(&0u16.to_be_bytes()); // checksum
    dgram.extend_from_slice(payload);
    build_eth_ipv4(src_ip, dst_ip, 17, &dgram)
}

fn build_dns_query_and_response(domain: &str, ip: Ipv4Addr) -> (Vec<u8>, Vec<u8>) {
    let mut qname = Vec::new();
    for label in domain.split('.') {
        qname.push(label.len() as u8);
        qname.extend_from_slice(label.as_bytes());
    }
    qname.push(0);

    let mut q = Vec::new();
    q.extend_from_slice(&0x1234u16.to_be_bytes()); // id
    q.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query RD=1
    q.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    q.extend_from_slice(&0u16.to_be_bytes()); // ancount
    q.extend_from_slice(&0u16.to_be_bytes()); // nscount
    q.extend_from_slice(&0u16.to_be_bytes()); // arcount
    q.extend_from_slice(&qname);
    q.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
    q.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN

    let mut r = Vec::new();
    r.extend_from_slice(&0x1234u16.to_be_bytes());
    r.extend_from_slice(&0x8180u16.to_be_bytes()); // response QR=1
    r.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    r.extend_from_slice(&1u16.to_be_bytes()); // ancount
    r.extend_from_slice(&0u16.to_be_bytes());
    r.extend_from_slice(&0u16.to_be_bytes());
    r.extend_from_slice(&qname);
    r.extend_from_slice(&1u16.to_be_bytes()); // A
    r.extend_from_slice(&1u16.to_be_bytes()); // IN
    // Answer using DNS compression pointer to offset 12 (0xC00C)
    r.extend_from_slice(&[0xC0, 0x0C]);
    r.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
    r.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    r.extend_from_slice(&300u32.to_be_bytes()); // TTL
    r.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
    r.extend_from_slice(&ip.octets());
    (q, r)
}

fn build_tls_client_hello(sni: &str, alpn: &str, tls13: bool) -> Vec<u8> {
    let mut exts = Vec::new();
    // SNI extension (0x0000)
    let name = sni.as_bytes();
    let sni_list_len = 3 + name.len();
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&((2 + sni_list_len) as u16).to_be_bytes());
    exts.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
    exts.push(0); // host_name
    exts.extend_from_slice(&(name.len() as u16).to_be_bytes());
    exts.extend_from_slice(name);

    // ALPN extension (0x0010)
    let alpn_b = alpn.as_bytes();
    let alpn_list_len = 1 + alpn_b.len();
    exts.extend_from_slice(&0x0010u16.to_be_bytes());
    exts.extend_from_slice(&((2 + alpn_list_len) as u16).to_be_bytes());
    exts.extend_from_slice(&(alpn_list_len as u16).to_be_bytes());
    exts.push(alpn_b.len() as u8);
    exts.extend_from_slice(alpn_b);

    // supported_versions (0x002B)
    if tls13 {
        exts.extend_from_slice(&0x002Bu16.to_be_bytes());
        exts.extend_from_slice(&5u16.to_be_bytes());
        exts.push(4);
        exts.extend_from_slice(&0x0304u16.to_be_bytes()); // TLS 1.3
        exts.extend_from_slice(&0x0303u16.to_be_bytes()); // TLS 1.2
    }

    let mut ch = Vec::new();
    ch.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy version TLS 1.2
    ch.extend_from_slice(&[0xAA; 32]); // random
    ch.push(0); // session_id len
    ch.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
    ch.extend_from_slice(&0x1301u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
    ch.push(1); // compression methods len
    ch.push(0); // null
    ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    ch.extend_from_slice(&exts);

    let mut hs = Vec::new();
    hs.push(1); // ClientHello
    let len = ch.len();
    hs.push(((len >> 16) & 0xFF) as u8);
    hs.push(((len >> 8) & 0xFF) as u8);
    hs.push((len & 0xFF) as u8);
    hs.extend_from_slice(&ch);

    let mut rec = Vec::new();
    rec.push(0x16); // Handshake
    rec.extend_from_slice(&0x0301u16.to_be_bytes());
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn build_tls_server_hello(version: u16, cipher: u16, use_supported_versions_ext: bool) -> Vec<u8> {
    let mut exts = Vec::new();
    if use_supported_versions_ext {
        exts.extend_from_slice(&0x002Bu16.to_be_bytes());
        exts.extend_from_slice(&2u16.to_be_bytes());
        exts.extend_from_slice(&version.to_be_bytes());
    }
    let mut sh = Vec::new();
    let legacy = if use_supported_versions_ext {
        0x0303
    } else {
        version
    };
    sh.extend_from_slice(&legacy.to_be_bytes());
    sh.extend_from_slice(&[0xBB; 32]);
    sh.push(0); // session_id len
    sh.extend_from_slice(&cipher.to_be_bytes());
    sh.push(0); // compression
    if !exts.is_empty() {
        sh.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        sh.extend_from_slice(&exts);
    }

    let mut hs = Vec::new();
    hs.push(2); // ServerHello
    let len = sh.len();
    hs.push(((len >> 16) & 0xFF) as u8);
    hs.push(((len >> 8) & 0xFF) as u8);
    hs.push((len & 0xFF) as u8);
    hs.extend_from_slice(&sh);

    let mut rec = Vec::new();
    rec.push(0x16);
    rec.extend_from_slice(&0x0303u16.to_be_bytes());
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn push_u16(buf: &mut Vec<u8>, v: u16, le: bool) {
    if le {
        buf.extend_from_slice(&v.to_le_bytes());
    } else {
        buf.extend_from_slice(&v.to_be_bytes());
    }
}

fn push_u32(buf: &mut Vec<u8>, v: u32, le: bool) {
    if le {
        buf.extend_from_slice(&v.to_le_bytes());
    } else {
        buf.extend_from_slice(&v.to_be_bytes());
    }
}

fn push_pcapng_block(buf: &mut Vec<u8>, block_type: u32, body: &[u8], le: bool) {
    let total = 12 + body.len();
    assert_eq!(total % 4, 0, "block body must be 4-byte aligned");
    push_u32(buf, block_type, le);
    push_u32(buf, total as u32, le);
    buf.extend_from_slice(body);
    push_u32(buf, total as u32, le);
}

fn push_pcapng_option(buf: &mut Vec<u8>, code: u16, val: &[u8], le: bool) {
    push_u16(buf, code, le);
    push_u16(buf, val.len() as u16, le);
    buf.extend_from_slice(val);
    let pad = (4 - (val.len() % 4)) % 4;
    buf.extend(std::iter::repeat_n(0u8, pad));
}

fn build_pcapng(packets: &[&[u8]], le: bool, link_type: u16) -> Vec<u8> {
    let mut buf = Vec::new();
    // SHB
    let mut shb = Vec::new();
    if le {
        shb.extend_from_slice(&[0x4D, 0x3C, 0x2B, 0x1A]);
    } else {
        shb.extend_from_slice(&[0x1A, 0x2B, 0x3C, 0x4D]);
    }
    push_u16(&mut shb, 1, le);
    push_u16(&mut shb, 0, le);
    shb.extend_from_slice(&(-1i64).to_le_bytes());
    push_pcapng_option(&mut shb, 4, b"viewpoint-test", le);
    push_pcapng_option(&mut shb, 0, &[], le);
    push_pcapng_block(&mut buf, 0x0A0D_0D0A, &shb, le);

    // IDB
    let mut idb = Vec::new();
    push_u16(&mut idb, link_type, le);
    push_u16(&mut idb, 0, le);
    push_u32(&mut idb, 65535, le);
    push_pcapng_option(&mut idb, 2, b"eth0", le);
    push_pcapng_option(&mut idb, 0, &[], le);
    push_pcapng_block(&mut buf, 0x0000_0001, &idb, le);

    // EPBs
    for (i, pkt) in packets.iter().enumerate() {
        let mut epb = Vec::new();
        push_u32(&mut epb, 0, le); // interface_id
        push_u32(&mut epb, 0, le); // ts_high
        push_u32(&mut epb, (i as u32) * 1000, le); // ts_low
        push_u32(&mut epb, pkt.len() as u32, le);
        push_u32(&mut epb, pkt.len() as u32, le);
        epb.extend_from_slice(pkt);
        let pad = (4 - (pkt.len() % 4)) % 4;
        epb.extend(std::iter::repeat_n(0u8, pad));
        push_pcapng_block(&mut buf, 0x0000_0006, &epb, le);
    }
    buf
}

fn analyze_capture(name: &str, data: &[u8]) -> viewpoint_core::AnalyzerOutput {
    let id = ArtifactId("A0001".to_string());
    let ident = identify(data, name);
    let limits = Limits::for_mode(InvestigationMode::Default);
    let ctx = AnalyzerContext {
        id: &id,
        name,
        data,
        identification: &ident,
        limits: &limits,
        mode: InvestigationMode::Default,
        depth: 0,
        decode_depth: 0,
    };
    assert!(NetworkAnalyzer.applies_to(&ctx));
    NetworkAnalyzer.analyze(&ctx)
}

// ============================================================================
// Tests
// ============================================================================

#[test]
fn ordinary_pcapng_traffic_raises_no_high_findings() {
    let client = Ipv4Addr::new(10, 0, 0, 2);
    let dns_srv = Ipv4Addr::new(10, 0, 0, 53);
    let web_srv = Ipv4Addr::new(93, 184, 216, 34);

    let (dns_q, dns_r) = build_dns_query_and_response("example.com", web_srv);
    let p_dns_q = build_udp(client, 53000, dns_srv, 53, &dns_q);
    let p_dns_r = build_udp(dns_srv, 53, client, 53000, &dns_r);

    let p_http_syn = build_tcp(client, 40000, web_srv, 80, 1000, 0x02, b"");
    let p_http_req = build_tcp(
        client,
        40000,
        web_srv,
        80,
        1001,
        0x18,
        b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8.0\r\n\r\n",
    );
    let p_http_synack = build_tcp(web_srv, 80, client, 40000, 5000, 0x12, b"");
    let http_body = b"<!doctype html><html><head><title>Example</title></head><body><p>Hello world.</p></body></html>";
    let http_resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n",
        http_body.len()
    );
    let mut http_resp_bytes = http_resp.into_bytes();
    http_resp_bytes.extend_from_slice(http_body);
    let p_http_resp = build_tcp(web_srv, 80, client, 40000, 5001, 0x18, &http_resp_bytes);

    let ch = build_tls_client_hello("example.com", "h2", true);
    let sh = build_tls_server_hello(0x0304, 0x1301, true);
    let p_tls_ch = build_tcp(client, 40001, web_srv, 443, 2000, 0x18, &ch);
    let p_tls_sh = build_tcp(web_srv, 443, client, 40001, 6000, 0x18, &sh);

    let cap = build_pcapng(
        &[
            &p_dns_q,
            &p_dns_r,
            &p_http_syn,
            &p_http_req,
            &p_http_synack,
            &p_http_resp,
            &p_tls_ch,
            &p_tls_sh,
        ],
        true,
        1,
    );

    let engine = default_engine();
    let report = engine.investigate_bytes(
        "ordinary.pcapng",
        None,
        cap,
        InvestigationMode::Default,
        None,
        None,
    );

    let high_or_crit: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.severity >= Severity::High)
        .collect();
    assert!(
        high_or_crit.is_empty(),
        "ordinary traffic must not raise high/critical findings, got: {high_or_crit:?}"
    );

    let root = &report.artifacts[0];
    assert!(
        root.metadata
            .iter()
            .any(|m| m.group == "pcapng" && m.key == "userappl" && m.value == "viewpoint-test")
    );
    assert!(
        root.metadata
            .iter()
            .any(|m| m.group == "dns" && m.value.contains("example.com"))
    );
    assert!(
        root.metadata
            .iter()
            .any(|m| m.group == "tls" && m.key == "sni" && m.value == "example.com")
    );
    assert!(
        root.metadata
            .iter()
            .any(|m| m.group == "tls" && m.value.contains("TLS 1.3"))
    );
    assert!(
        root.metadata
            .iter()
            .any(|m| m.group == "http" && m.value.contains("http://example.com/index.html"))
    );
}

#[test]
fn tcp_reassembly_handles_out_of_order_duplicates_overlaps_and_extracts_file() {
    let srv = Ipv4Addr::new(192, 168, 1, 10);
    let cli = Ipv4Addr::new(192, 168, 1, 20);

    let payload = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename=\"secret.txt\"\r\nContent-Length: 24\r\n\r\n0123456789ABCDEFGHIJKLMN";
    // Split into overlapping/out-of-order/duplicate segments
    let seg1 = &payload[0..40];
    let seg2 = &payload[30..80]; // overlaps 10 bytes with seg1
    let seg3 = &payload[80..];
    let base = 10_000u32;

    let p_syn = build_tcp(srv, 80, cli, 5555, base - 1, 0x02, b"");
    let p_s3 = build_tcp(srv, 80, cli, 5555, base + 80, 0x18, seg3); // out of order!
    let p_s1 = build_tcp(srv, 80, cli, 5555, base, 0x18, seg1);
    let p_s1_dup = build_tcp(srv, 80, cli, 5555, base, 0x18, seg1); // duplicate!
    let p_s2 = build_tcp(srv, 80, cli, 5555, base + 30, 0x18, seg2); // overlap!

    let cap = build_pcapng(&[&p_syn, &p_s3, &p_s1, &p_s1_dup, &p_s2], true, 1);
    let out = analyze_capture("ooo.pcapng", &cap);

    assert!(
        out.metadata
            .iter()
            .any(|m| m.group == "tcp" && m.key == "gaps" && m.value == "0")
    );
    assert!(
        out.metadata
            .iter()
            .any(|m| m.group == "tcp" && m.key == "duplicate_segments" && m.value == "1")
    );
    assert!(
        out.metadata
            .iter()
            .any(|m| m.group == "tcp" && m.key == "overlap_bytes" && m.value == "10")
    );
    assert!(
        out.metadata
            .iter()
            .any(|m| m.group == "tcp" && m.key == "out_of_order_segments" && m.value != "0")
    );
    assert!(
        !out.findings
            .iter()
            .any(|f| f.title.contains("Conflicting overlapping")),
        "identical overlap must not raise conflict finding"
    );

    let extracted = out
        .extracted
        .iter()
        .find(|e| e.name == "secret.txt")
        .expect("secret.txt extracted from reassembled stream");
    assert_eq!(extracted.data, b"0123456789ABCDEFGHIJKLMN");
}

#[test]
fn tcp_reassembly_reports_gaps_and_conflicting_overlaps() {
    let srv = Ipv4Addr::new(10, 1, 1, 1);
    let cli = Ipv4Addr::new(10, 1, 1, 2);

    // Gap between bytes 10..25 (15 missing bytes), plus conflicting overlap at bytes 25..30
    let p_a = build_tcp(srv, 8080, cli, 1234, 100, 0x18, b"0123456789");
    let p_b = build_tcp(srv, 8080, cli, 1234, 125, 0x18, b"AAAAABBBBB");
    let p_c = build_tcp(srv, 8080, cli, 1234, 125, 0x18, b"XXXXXBBBBB"); // conflicts at offset 25

    let cap = build_pcapng(&[&p_a, &p_b, &p_c], true, 1);
    let out = analyze_capture("gap_conflict.pcapng", &cap);

    let gap_finding = out
        .findings
        .iter()
        .find(|f| f.title.contains("TCP stream gap"))
        .expect("gap finding reported");
    assert_eq!(gap_finding.severity, Severity::Low);
    assert!(gap_finding.evidence.contains("missing=15"));
    assert!(gap_finding.evidence.contains("seq=110..125"));

    let conflict_finding = out
        .findings
        .iter()
        .find(|f| f.title.contains("Conflicting overlapping"))
        .expect("conflict finding reported");
    assert_eq!(conflict_finding.severity, Severity::Medium);
}

#[test]
fn detects_plaintext_credentials_and_chunked_and_multipart_extraction() {
    let cli = Ipv4Addr::new(172, 16, 0, 5);
    let srv = Ipv4Addr::new(172, 16, 0, 10);

    // 1. HTTP Basic auth + Bearer + Form password
    let p_basic = build_tcp(
        cli,
        30001,
        srv,
        80,
        1,
        0x18,
        b"GET /admin HTTP/1.1\r\nHost: internal\r\nAuthorization: Basic YWRtaW46czNjcjN0\r\n\r\n",
    );
    let p_bearer = build_tcp(
        cli,
        30002,
        srv,
        80,
        1,
        0x18,
        b"GET /api HTTP/1.1\r\nHost: internal\r\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.tok\r\n\r\n",
    );
    let form_body = b"user=alice&password=MyPlainPassword123";
    let p_form = build_tcp(
        cli,
        30003,
        srv,
        80,
        1,
        0x18,
        format!(
            "POST /login HTTP/1.1\r\nHost: internal\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{}",
            form_body.len(),
            std::str::from_utf8(form_body).unwrap()
        )
        .as_bytes(),
    );

    // 2. Chunked HTTP response carrying a PNG header
    let chunked_resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: image/png\r\n\r\n8\r\n\x89PNG\r\n\x1a\n\r\n4\r\nTEST\r\n0\r\n\r\n";
    let p_chunked = build_tcp(srv, 80, cli, 30004, 1, 0x18, chunked_resp);

    // 3. Multipart upload
    let mp_body = b"--B123\r\nContent-Disposition: form-data; name=\"file\"; filename=\"upload.bin\"\r\n\r\nUPLOADED_DATA_PAYLOAD\r\n--B123--\r\n";
    let mut mp_req = format!(
        "POST /upload HTTP/1.1\r\nHost: internal\r\nContent-Type: multipart/form-data; boundary=B123\r\nContent-Length: {}\r\n\r\n",
        mp_body.len()
    )
    .into_bytes();
    mp_req.extend_from_slice(mp_body);
    let p_mp = build_tcp(cli, 30005, srv, 80, 1, 0x18, &mp_req);

    // 4. FTP USER/PASS & SMTP AUTH PLAIN
    let p_ftp = build_tcp(
        cli,
        30006,
        srv,
        21,
        1,
        0x18,
        b"USER bob\r\nPASS hunter2\r\n",
    );
    let p_smtp = build_tcp(
        cli,
        30007,
        srv,
        25,
        1,
        0x18,
        b"AUTH PLAIN AHVzZXIAcGFzcw==\r\n",
    );

    let cap = build_pcapng(
        &[
            &p_basic, &p_bearer, &p_form, &p_chunked, &p_mp, &p_ftp, &p_smtp,
        ],
        true,
        1,
    );
    let out = analyze_capture("creds_files.pcapng", &cap);

    assert!(
        out.findings
            .iter()
            .any(|f| f.evidence.contains("decoded: admin:s3cr3t"))
    );
    assert!(out.findings.iter().any(|f| f.title.contains("Bearer")));
    assert!(
        out.findings
            .iter()
            .any(|f| f.evidence.contains("password=MyPlainPassword123"))
    );
    assert!(
        out.findings
            .iter()
            .any(|f| f.evidence.contains("PASS hunter2"))
    );
    assert!(
        out.findings
            .iter()
            .any(|f| f.title.contains("SMTP AUTH PLAIN") && f.evidence.contains("user pass"))
    );
    assert!(
        out.extracted
            .iter()
            .any(|e| e.name.ends_with(".png") && e.data == b"\x89PNG\r\n\x1a\nTEST")
    );
    assert!(
        out.extracted
            .iter()
            .any(|e| e.name == "upload.bin" && e.data == b"UPLOADED_DATA_PAYLOAD")
    );
}

#[test]
fn parses_big_endian_pcapng_and_legacy_tls_and_handles_hostile_truncation() {
    let cli = Ipv4Addr::new(10, 0, 0, 1);
    let srv = Ipv4Addr::new(10, 0, 0, 2);
    let sh_tls10 = build_tls_server_hello(0x0301, 0x002F, false);
    let p_tls = build_tcp(srv, 443, cli, 50000, 1, 0x18, &sh_tls10);

    let cap_be = build_pcapng(&[&p_tls], false, 1);
    let out_be = analyze_capture("be.pcapng", &cap_be);
    assert!(
        out_be
            .metadata
            .iter()
            .any(|m| m.group == "pcapng" && m.key == "byte_order" && m.value == "big-endian")
    );
    assert!(
        out_be
            .findings
            .iter()
            .any(|f| f.title.contains("Legacy TLS 1.0") && f.severity == Severity::Low)
    );

    // Hostile trailer mismatch must not panic and must record unresolved.
    let mut bad = cap_be.clone();
    let len = bad.len();
    bad[len - 1] ^= 0xFF;
    let out_bad = analyze_capture("bad.pcapng", &bad);
    assert!(
        out_bad
            .unresolved
            .iter()
            .any(|u| u.reason.contains("trailer length mismatch"))
    );

    // Hostile truncated SHB (24 bytes: identified as pcapng, shorter than 28-byte SHB)
    let trunc = &cap_be[..24];
    let out_trunc = analyze_capture("trunc.pcapng", trunc);
    assert!(!out_trunc.unresolved.is_empty());
}
