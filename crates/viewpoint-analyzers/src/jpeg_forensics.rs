//! Bounded, pure-Rust JPEG deep forensics and baseline DCT steganography analysis.
//!
//! Capabilities:
//! - DQT parsing with IJG Annex K quality factor estimation
//! - DHT parsing (table classes, IDs, symbol counts)
//! - Unusual APP3..APP15 segment inspection & extraction
//! - Pure-Rust baseline SOF0 Huffman decoder yielding quantized DCT coefficients
//! - DCT coefficient statistics (zero ratio, LSB balance, Pair-of-Values chi-square)
//! - JSteg sequential DCT LSB extraction probe (magic signatures & readable ASCII/flags only)

use viewpoint_core::{
    AnalyzerOutput, Confidence, EvidenceStatus, ExtractedArtifact, FindingDraft, MetadataEntry,
    Severity, TransformationStep, strings::find_flags,
};

const MAX_SCAN_BYTES: usize = 16 * 1024 * 1024;
const MAX_DCT_BLOCKS: usize = 65_536;
const MAX_LSB_BYTES: usize = 8192;

// Standard IJG Annex K luminance quantization table (zigzag order).
const STD_LUMA_Q: [u8; 64] = [
    16, 11, 12, 14, 12, 10, 16, 14, 13, 14, 18, 17, 16, 19, 24, 40, 26, 24, 22, 22, 24, 49, 35, 37,
    29, 40, 58, 51, 61, 60, 57, 51, 56, 55, 64, 72, 92, 78, 64, 68, 87, 69, 55, 56, 80, 109, 81,
    87, 95, 98, 103, 104, 103, 62, 77, 113, 121, 112, 100, 120, 92, 101, 103, 99,
];

#[derive(Clone)]
struct HuffTable {
    codes: Vec<(u16, u8, u8)>, // (code, bit_len, symbol)
    max_len: u8,
}

impl HuffTable {
    fn from_dht(bits: &[u8], vals: &[u8]) -> Option<Self> {
        if bits.len() != 16 {
            return None;
        }
        let mut codes = Vec::with_capacity(vals.len());
        let mut code = 0u32;
        let mut vi = 0usize;
        let mut max_len = 0u8;
        for (i, &count) in bits.iter().enumerate() {
            let bit_len = (i + 1) as u8;
            for _ in 0..count {
                let &sym = vals.get(vi)?;
                vi += 1;
                if code > u16::MAX as u32 {
                    return None;
                }
                codes.push((code as u16, bit_len, sym));
                max_len = bit_len;
                code += 1;
            }
            code <<= 1;
        }
        if codes.is_empty() {
            None
        } else {
            Some(Self { codes, max_len })
        }
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Option<u8> {
        let mut acc = 0u16;
        for len in 1..=self.max_len {
            let bit = reader.read_bit()?;
            acc = (acc << 1) | u16::from(bit);
            for &(c, clen, sym) in &self.codes {
                if clen == len && c == acc {
                    return Some(sym);
                }
            }
        }
        None
    }
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u32,
    bits_in_buf: u8,
    eof: bool,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            buf: 0,
            bits_in_buf: 0,
            eof: false,
        }
    }

    fn align_byte(&mut self) {
        self.buf = 0;
        self.bits_in_buf = 0;
    }

    fn next_stuffed_byte(&mut self) -> Option<u8> {
        let &b = self.data.get(self.pos)?;
        self.pos += 1;
        if b == 0xFF {
            let &next = self.data.get(self.pos)?;
            if next == 0x00 {
                self.pos += 1;
                Some(0xFF)
            } else if (0xD0..=0xD7).contains(&next) {
                // Restart marker — handled by caller via align_byte/skip.
                self.pos -= 1;
                None
            } else {
                self.eof = true;
                None
            }
        } else {
            Some(b)
        }
    }

    fn ensure_bits(&mut self, n: u8) -> bool {
        while self.bits_in_buf < n && !self.eof {
            let Some(byte) = self.next_stuffed_byte() else {
                return self.bits_in_buf >= n;
            };
            self.buf = (self.buf << 8) | u32::from(byte);
            self.bits_in_buf += 8;
        }
        self.bits_in_buf >= n
    }

    fn read_bit(&mut self) -> Option<u8> {
        if !self.ensure_bits(1) {
            return None;
        }
        self.bits_in_buf -= 1;
        Some(((self.buf >> self.bits_in_buf) & 1) as u8)
    }

    fn read_bits(&mut self, n: u8) -> Option<u16> {
        if n == 0 {
            return Some(0);
        }
        if n > 16 || !self.ensure_bits(n) {
            return None;
        }
        self.bits_in_buf -= n;
        let mask = (1u32 << n) - 1;
        Some(((self.buf >> self.bits_in_buf) & mask) as u16)
    }

    fn skip_restart_marker(&mut self) -> bool {
        self.align_byte();
        while self.pos + 1 < self.data.len() {
            if self.data[self.pos] == 0xFF {
                let next = self.data[self.pos + 1];
                if next == 0xFF {
                    self.pos += 1;
                    continue;
                }
                if (0xD0..=0xD7).contains(&next) {
                    self.pos += 2;
                    return true;
                }
                return false;
            }
            return false;
        }
        false
    }
}

fn receive_extend(val: u16, ssss: u8) -> i16 {
    if ssss == 0 {
        return 0;
    }
    let threshold = 1u16 << (ssss - 1);
    if val < threshold {
        (val as i32 - ((1i32 << ssss) - 1)) as i16
    } else {
        val as i16
    }
}

#[derive(Clone, Copy)]
struct Component {
    h_samp: usize,
    v_samp: usize,
    dc_tbl: usize,
    ac_tbl: usize,
}

/// Run deep JPEG forensics (DQT/DHT/APP/SOS/DCT) over a complete JPEG byte slice.
pub fn analyze_jpeg_forensics(data: &[u8], root_name: &str, out: &mut AnalyzerOutput) {
    if data.len() < 4 || data[0] != 0xFF || data[1] != 0xD8 {
        return;
    }

    let mut off = 2usize;
    let mut seg_count = 0usize;
    let mut dqt_tables: Vec<(u8, u8, Vec<u8>)> = Vec::new();
    let mut dc_tables: [Option<HuffTable>; 4] = [None, None, None, None];
    let mut ac_tables: [Option<HuffTable>; 4] = [None, None, None, None];
    let mut dht_count = 0usize;
    let mut restart_interval = 0usize;
    let mut is_baseline_sof0 = false;
    let mut sof_width = 0usize;
    let mut sof_height = 0usize;
    let mut components: Vec<Component> = Vec::new();
    let mut scan_start: Option<usize> = None;

    while off + 1 < data.len() && seg_count < 1024 {
        if data[off] != 0xFF {
            break;
        }
        while off < data.len() && data[off] == 0xFF {
            off += 1;
        }
        if off >= data.len() {
            break;
        }
        let marker = data[off];
        let marker_off = off - 1;
        off += 1;
        seg_count += 1;

        if marker == 0xD9 {
            break;
        }
        if (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
            continue;
        }
        if off + 2 > data.len() {
            break;
        }
        let seg_len = u16::from_be_bytes([data[off], data[off + 1]]) as usize;
        if seg_len < 2 || off + seg_len > data.len() {
            break;
        }
        let payload = &data[off + 2..off + seg_len];

        match marker {
            0xDB => {
                // DQT: one or more quantization tables.
                let mut p = 0usize;
                while p < payload.len() {
                    let pq_tq = payload[p];
                    let pq = pq_tq >> 4; // 0=8-bit, 1=16-bit
                    let tq = pq_tq & 0x0F;
                    p += 1;
                    let tbl_len = if pq == 0 { 64 } else { 128 };
                    if p + tbl_len > payload.len() {
                        break;
                    }
                    dqt_tables.push((tq, pq, payload[p..p + tbl_len].to_vec()));
                    p += tbl_len;
                }
            }
            0xC4 => {
                // DHT: one or more Huffman tables.
                let mut p = 0usize;
                while p + 17 <= payload.len() {
                    let tc_th = payload[p];
                    let tc = tc_th >> 4; // 0=DC, 1=AC
                    let th = (tc_th & 0x0F) as usize;
                    let bits = &payload[p + 1..p + 17];
                    let total_syms: usize = bits.iter().map(|&b| usize::from(b)).sum();
                    p += 17;
                    if p + total_syms > payload.len() || total_syms > 256 {
                        break;
                    }
                    let vals = &payload[p..p + total_syms];
                    if th < 4 {
                        if tc == 0 {
                            dc_tables[th] = HuffTable::from_dht(bits, vals);
                        } else if tc == 1 {
                            ac_tables[th] = HuffTable::from_dht(bits, vals);
                        }
                    }
                    dht_count += 1;
                    p += total_syms;
                }
            }
            0xDD if payload.len() >= 2 => {
                restart_interval = u16::from_be_bytes([payload[0], payload[1]]) as usize;
            }
            0xC0 if payload.len() >= 6 => {
                let precision = payload[0];
                sof_height = u16::from_be_bytes([payload[1], payload[2]]) as usize;
                sof_width = u16::from_be_bytes([payload[3], payload[4]]) as usize;
                let nf = payload[5] as usize;
                if precision == 8 && (nf == 1 || nf == 3) && payload.len() >= 6 + nf * 3 {
                    is_baseline_sof0 = true;
                    components.clear();
                    for c in 0..nf {
                        let base = 6 + c * 3;
                        let hv = payload[base + 1];
                        let h_samp = ((hv >> 4) & 0x0F) as usize;
                        let v_samp = (hv & 0x0F) as usize;
                        if !(1..=4).contains(&h_samp) || !(1..=4).contains(&v_samp) {
                            is_baseline_sof0 = false;
                            break;
                        }
                        components.push(Component {
                            h_samp,
                            v_samp,
                            dc_tbl: 0,
                            ac_tbl: 0,
                        });
                    }
                }
            }
            // Extract unusual APP3..APP12 and APP15 segments (and non-Adobe APP14).
            0xE3..=0xEC | 0xEF => {
                if payload.len() >= 16 {
                    let child_name = format!("{root_name}.app{}_at_{marker_off}", marker - 0xE0);
                    out.findings.push(FindingDraft {
                        title: format!("Unusual JPEG APP{} segment present", marker - 0xE0),
                        category: "steganography".to_string(),
                        severity: Severity::Low,
                        confidence: Confidence::Confirmed,
                        status: EvidenceStatus::Extracted,
                        description: format!(
                            "Extracted {} bytes from JPEG APP{} marker at offset {marker_off}.",
                            payload.len(),
                            marker - 0xE0
                        ),
                        evidence: format!(
                            "First bytes: {}",
                            viewpoint_core::hash::to_hex(&payload[..payload.len().min(16)])
                        ),
                        offset: Some(marker_off as u64),
                        extraction_hint: Some(child_name.clone()),
                    });
                    out.extracted.push(ExtractedArtifact {
                        name: child_name,
                        data: payload.to_vec(),
                        step: TransformationStep {
                            method: format!("jpeg_app{}", marker - 0xE0),
                            detail: format!("JPEG APP{} vendor/extension segment", marker - 0xE0),
                            offset: Some(marker_off as u64),
                            length: Some(payload.len() as u64),
                        },
                        is_decode_step: false,
                    });
                }
            }
            0xDA if payload.len() >= 4 => {
                let ns = payload[0] as usize;
                if is_baseline_sof0 && ns == components.len() && payload.len() >= 1 + ns * 2 + 3 {
                    for c in 0..ns {
                        let td_ta = payload[1 + c * 2 + 1];
                        components[c].dc_tbl = ((td_ta >> 4) & 0x0F) as usize;
                        components[c].ac_tbl = (td_ta & 0x0F) as usize;
                    }
                    scan_start = Some(off + seg_len);
                }
                break;
            }
            _ => {}
        }

        off += seg_len;
    }

    // Record DQT & DHT metadata.
    if !dqt_tables.is_empty() {
        out.metadata.push(MetadataEntry {
            group: "jpeg_forensics".to_string(),
            key: "dqt_tables".to_string(),
            value: format!("{}", dqt_tables.len()),
            offset: None,
        });
        if let Some((_, 0, luma)) = dqt_tables.iter().find(|(tq, _, _)| *tq == 0)
            && luma.len() == 64
            && let Some(est_q) = estimate_ijg_quality(luma)
        {
            out.metadata.push(MetadataEntry {
                group: "jpeg_forensics".to_string(),
                key: "estimated_quality".to_string(),
                value: format!("~{est_q} (IJG luma table)"),
                offset: None,
            });
        }
    }
    if dht_count > 0 {
        out.metadata.push(MetadataEntry {
            group: "jpeg_forensics".to_string(),
            key: "dht_tables".to_string(),
            value: format!("{dht_count}"),
            offset: None,
        });
    }

    // Scan-level framing anomalies + baseline DCT forensics.
    if let Some(s_off) = scan_start {
        let scan_end = data.len().min(s_off.saturating_add(MAX_SCAN_BYTES));
        let scan_slice = &data[s_off..scan_end];
        let mut stuff_count = 0usize;
        let mut rst_count = 0usize;
        let mut eoi_count = 0usize;
        let mut i = 0usize;
        while i + 1 < scan_slice.len() {
            if scan_slice[i] == 0xFF {
                let next = scan_slice[i + 1];
                if next == 0x00 {
                    stuff_count += 1;
                    i += 2;
                    continue;
                } else if (0xD0..=0xD7).contains(&next) {
                    rst_count += 1;
                    i += 2;
                    continue;
                } else if next == 0xD9 {
                    eoi_count += 1;
                    i += 2;
                    continue;
                } else if next == 0xFF {
                    i += 1;
                    continue;
                }
            }
            i += 1;
        }
        out.metadata.push(MetadataEntry {
            group: "jpeg_forensics".to_string(),
            key: "scan_stats".to_string(),
            value: format!(
                "{} bytes, {} stuffed FF00, {} RST, {} EOI",
                scan_slice.len(),
                stuff_count,
                rst_count,
                eoi_count
            ),
            offset: Some(s_off as u64),
        });
        if eoi_count > 1 {
            out.findings.push(FindingDraft {
                title: "Multiple EOI markers found inside JPEG stream".to_string(),
                category: "steganography".to_string(),
                severity: Severity::Medium,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: format!(
                    "Detected {eoi_count} FF D9 (EOI) markers from scan offset {s_off}; may indicate appended/embedded JPEG data."
                ),
                evidence: format!("{eoi_count} EOI markers"),
                offset: Some(s_off as u64),
                extraction_hint: None,
            });
        }

        if is_baseline_sof0 && sof_width > 0 && sof_height > 0 {
            analyze_baseline_dct(
                scan_slice,
                s_off,
                root_name,
                sof_width,
                sof_height,
                &components,
                &dc_tables,
                &ac_tables,
                restart_interval,
                out,
            );
        }
    }
}

fn estimate_ijg_quality(luma: &[u8]) -> Option<u32> {
    let mut best_q = 50u32;
    let mut best_err = u64::MAX;
    for q in 1u32..=100u32 {
        let scale = if q < 50 { 5000 / q } else { 200 - q * 2 };
        let mut err = 0u64;
        for i in 0..64 {
            let expected = ((u32::from(STD_LUMA_Q[i]) * scale + 50) / 100).clamp(1, 255);
            let diff = expected.abs_diff(u32::from(luma[i])) as u64;
            err += diff * diff;
        }
        if err < best_err {
            best_err = err;
            best_q = q;
        }
    }
    Some(best_q)
}

#[allow(clippy::too_many_arguments)]
fn analyze_baseline_dct(
    scan: &[u8],
    scan_offset: usize,
    root_name: &str,
    width: usize,
    height: usize,
    components: &[Component],
    dc_tables: &[Option<HuffTable>; 4],
    ac_tables: &[Option<HuffTable>; 4],
    restart_interval: usize,
    out: &mut AnalyzerOutput,
) {
    let max_h = components.iter().map(|c| c.h_samp).max().unwrap_or(1);
    let max_v = components.iter().map(|c| c.v_samp).max().unwrap_or(1);
    let mcu_w = max_h.saturating_mul(8);
    let mcu_h = max_v.saturating_mul(8);
    if mcu_w == 0 || mcu_h == 0 {
        return;
    }
    let mcus_x = width.div_ceil(mcu_w);
    let mcus_y = height.div_ceil(mcu_h);
    let total_mcus = mcus_x.saturating_mul(mcus_y);

    let mut reader = BitReader::new(scan);
    let mut prev_dc = [0i16; 4];
    let mut blocks_decoded = 0usize;
    let mut nonzero_ac = 0usize;
    let mut total_ac = 0usize;
    let mut jsteg_bits: Vec<u8> = Vec::with_capacity(MAX_LSB_BYTES * 8);
    let mut ac_lsb_ones = 0usize;
    let mut ac_lsb_total = 0usize;
    // Histogram of positive AC magnitudes in 0..=31 for Pair-of-Values check.
    let mut pos_hist = [0u64; 32];
    let mut decode_failed = false;

    'mcu_loop: for mcu_idx in 0..total_mcus {
        if restart_interval > 0 && mcu_idx > 0 && mcu_idx % restart_interval == 0 {
            if !reader.skip_restart_marker() {
                break;
            }
            prev_dc = [0i16; 4];
        }
        for (ci, comp) in components.iter().enumerate() {
            let blocks_in_comp = comp.h_samp.saturating_mul(comp.v_samp);
            let Some(dc_tbl) = dc_tables.get(comp.dc_tbl).and_then(Option::as_ref) else {
                decode_failed = true;
                break 'mcu_loop;
            };
            let Some(ac_tbl) = ac_tables.get(comp.ac_tbl).and_then(Option::as_ref) else {
                decode_failed = true;
                break 'mcu_loop;
            };
            for _ in 0..blocks_in_comp {
                if blocks_decoded >= MAX_DCT_BLOCKS {
                    break 'mcu_loop;
                }
                // DC coefficient
                let Some(dc_cat) = dc_tbl.decode(&mut reader) else {
                    decode_failed = true;
                    break 'mcu_loop;
                };
                if dc_cat > 11 {
                    decode_failed = true;
                    break 'mcu_loop;
                }
                let Some(dc_bits) = reader.read_bits(dc_cat) else {
                    decode_failed = true;
                    break 'mcu_loop;
                };
                let diff = receive_extend(dc_bits, dc_cat);
                prev_dc[ci] = prev_dc[ci].wrapping_add(diff);

                // AC coefficients (indices 1..64)
                let mut k = 1usize;
                while k < 64 {
                    let Some(rs) = ac_tbl.decode(&mut reader) else {
                        decode_failed = true;
                        break 'mcu_loop;
                    };
                    let r = (rs >> 4) as usize;
                    let s = rs & 0x0F;
                    if s == 0 {
                        if r == 15 {
                            k += 16;
                            continue;
                        }
                        break; // EOB
                    }
                    k += r;
                    if k >= 64 || s > 11 {
                        decode_failed = true;
                        break 'mcu_loop;
                    }
                    let Some(ac_bits) = reader.read_bits(s) else {
                        decode_failed = true;
                        break 'mcu_loop;
                    };
                    let val = receive_extend(ac_bits, s);
                    if val != 0 {
                        nonzero_ac += 1;
                        if val != 1 && val != -1 {
                            ac_lsb_total += 1;
                            if (val & 1) != 0 {
                                ac_lsb_ones += 1;
                            }
                            if jsteg_bits.len() < MAX_LSB_BYTES * 8 {
                                jsteg_bits.push((val & 1) as u8);
                            }
                        }
                        if val > 0 && (val as usize) < pos_hist.len() {
                            pos_hist[val as usize] += 1;
                        }
                    }
                    k += 1;
                }
                total_ac += 63;
                blocks_decoded += 1;
            }
        }
    }

    if blocks_decoded < 16 {
        return;
    }

    let zero_ratio = if total_ac > 0 {
        1.0 - (nonzero_ac as f64 / total_ac as f64)
    } else {
        0.0
    };
    let lsb_pct = if ac_lsb_total > 0 {
        (ac_lsb_ones as f64 / ac_lsb_total as f64) * 100.0
    } else {
        0.0
    };
    out.metadata.push(MetadataEntry {
        group: "jpeg_dct".to_string(),
        key: "blocks_decoded".to_string(),
        value: format!(
            "{blocks_decoded}{}",
            if decode_failed { " (partial)" } else { "" }
        ),
        offset: Some(scan_offset as u64),
    });
    out.metadata.push(MetadataEntry {
        group: "jpeg_dct".to_string(),
        key: "ac_stats".to_string(),
        value: format!(
            "{nonzero_ac} non-zero ({:.1}% zero), |AC|>1 LSB ones={lsb_pct:.1}%",
            zero_ratio * 100.0
        ),
        offset: None,
    });

    // Pair-of-Values (PoV) chi-square check on positive AC coefficients (2k, 2k+1) for k in 1..=8.
    let mut chi_sq = 0.0f64;
    let mut dof = 0usize;
    for k in 1usize..=8usize {
        let a = pos_hist[k * 2] as f64;
        let b = pos_hist[k * 2 + 1] as f64;
        let expected = (a + b) * 0.5;
        if expected >= 10.0 {
            let diff = a - expected;
            chi_sq += (diff * diff) / expected;
            dof += 1;
        }
    }
    if dof >= 3 {
        let reduced = chi_sq / dof as f64;
        out.metadata.push(MetadataEntry {
            group: "jpeg_dct".to_string(),
            key: "pov_chi_square".to_string(),
            value: format!("{chi_sq:.2} (dof={dof}, reduced={reduced:.2})"),
            offset: None,
        });
        // Extremely flat adjacent pairs in natural JPEG histograms strongly suggest sequential DCT LSB embedding.
        if reduced < 0.35 && ac_lsb_total >= 500 && (47.0..=53.0).contains(&lsb_pct) {
            out.findings.push(FindingDraft {
                title: "DCT Pair-of-Values anomaly suggests possible steganography".to_string(),
                category: "steganography".to_string(),
                severity: Severity::Low,
                confidence: Confidence::Low,
                status: EvidenceStatus::Heuristic,
                description: format!(
                    "Quantized AC coefficient pairs (2k, 2k+1) are unusually balanced (reduced chi-square={reduced:.2} across {dof} pairs, LSB ones={lsb_pct:.1}%). This can indicate DCT-domain embedding (e.g., JSteg/OutGuess/steghide), which may require a passphrase to extract."
                ),
                evidence: format!("chi2={chi_sq:.2}, dof={dof}, nonzero_ac={nonzero_ac}"),
                offset: Some(scan_offset as u64),
                extraction_hint: None,
            });
        }
    }

    // JSteg sequential DCT LSB extraction probe (confirmed magics/ASCII flags only).
    probe_jsteg_lsb(&jsteg_bits, scan_offset, root_name, out);
}

fn bits_to_bytes(bits: &[u8], msb_first: bool) -> Vec<u8> {
    bits.chunks_exact(8)
        .map(|chunk| {
            let mut v = 0u8;
            for (i, &bit) in chunk.iter().enumerate() {
                if bit != 0 {
                    let shift = if msb_first { 7 - i } else { i };
                    v |= 1 << shift;
                }
            }
            v
        })
        .collect()
}

fn probe_jsteg_lsb(bits: &[u8], scan_offset: usize, root_name: &str, out: &mut AnalyzerOutput) {
    if bits.len() < 64 {
        return;
    }
    let magics: &[(&[u8], &str)] = &[
        (b"PK\x03\x04", "ZIP"),
        (b"\x89PNG\r\n\x1a\n", "PNG"),
        (b"%PDF-", "PDF"),
        (b"\x7fELF", "ELF"),
        (b"GIF87a", "GIF"),
        (b"GIF89a", "GIF"),
        (b"\x1f\x8b\x08", "GZIP"),
        (b"BZh", "BZIP2"),
    ];
    for msb_first in [true, false] {
        let bytes = bits_to_bytes(bits, msb_first);
        let order = if msb_first { "msb" } else { "lsb" };
        if let Some((_, kind)) = magics.iter().find(|(sig, _)| bytes.starts_with(sig)) {
            let name = format!("{root_name}.dct_lsb_{order}.bin");
            out.findings.push(FindingDraft {
                title: format!("Embedded {kind} signature in JPEG DCT LSB stream"),
                category: "steganography".to_string(),
                severity: Severity::High,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Extracted,
                description: format!(
                    "Sequential JPEG DCT AC LSB stream ({order}-first) begins with {kind} signature."
                ),
                evidence: format!("{kind} magic at bit 0 ({} bytes extracted)", bytes.len()),
                offset: Some(scan_offset as u64),
                extraction_hint: Some(name.clone()),
            });
            out.extracted.push(ExtractedArtifact {
                name,
                data: bytes,
                step: TransformationStep {
                    method: "jpeg_dct_lsb".to_string(),
                    detail: format!("DCT AC LSB ({order}-first) {kind} signature"),
                    offset: Some(scan_offset as u64),
                    length: None,
                },
                is_decode_step: false,
            });
            return;
        }
        let prefix = &bytes[..bytes.len().min(512)];
        let printable = prefix
            .iter()
            .filter(|&&b| (0x20..=0x7E).contains(&b) || b == b'\n' || b == b'\r' || b == b'\t')
            .count();
        if prefix.len() >= 12 && printable * 100 >= prefix.len() * 92 {
            let text = String::from_utf8_lossy(prefix);
            let flags = find_flags(&text);
            if !flags.is_empty() || printable == prefix.len() {
                let name = format!("{root_name}.dct_lsb_{order}.txt");
                out.findings.push(FindingDraft {
                    title: "Hidden ASCII message in JPEG DCT LSB stream".to_string(),
                    category: "steganography".to_string(),
                    severity: Severity::High,
                    confidence: Confidence::Confirmed,
                    status: EvidenceStatus::Extracted,
                    description: format!(
                        "Sequential JPEG DCT AC LSB stream ({order}-first) decodes to readable ASCII."
                    ),
                    evidence: text.chars().take(120).collect(),
                    offset: Some(scan_offset as u64),
                    extraction_hint: Some(name.clone()),
                });
                out.extracted.push(ExtractedArtifact {
                    name,
                    data: prefix.to_vec(),
                    step: TransformationStep {
                        method: "jpeg_dct_lsb".to_string(),
                        detail: format!("DCT AC LSB ({order}-first) ASCII text"),
                        offset: Some(scan_offset as u64),
                        length: Some(prefix.len() as u64),
                    },
                    is_decode_step: true,
                });
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn estimates_ijg_quality_for_standard_table() {
        assert_eq!(estimate_ijg_quality(&STD_LUMA_Q), Some(50));
    }

    #[test]
    fn extracts_unusual_app7_segment() {
        let mut jpg = vec![0xFF, 0xD8];
        let payload = b"HIDDEN_APP7_PAYLOAD_12345";
        let seg_len = (payload.len() + 2) as u16;
        jpg.extend_from_slice(&[0xFF, 0xE7]);
        jpg.extend_from_slice(&seg_len.to_be_bytes());
        jpg.extend_from_slice(payload);
        jpg.extend_from_slice(&[0xFF, 0xD9]);

        let mut out = AnalyzerOutput::default();
        analyze_jpeg_forensics(&jpg, "app7.jpg", &mut out);
        assert!(
            out.extracted.iter().any(|e| e.data == payload),
            "expected APP7 payload extraction, got: {:?}",
            out.extracted
        );
    }

    #[test]
    fn handles_empty_and_truncated_gracefully() {
        let mut out = AnalyzerOutput::default();
        analyze_jpeg_forensics(&[], "empty.jpg", &mut out);
        assert!(out.findings.is_empty());

        let trunc = vec![0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x10, 0x00];
        let mut out2 = AnalyzerOutput::default();
        analyze_jpeg_forensics(&trunc, "trunc.jpg", &mut out2);
        assert!(out2.findings.is_empty());
    }
}
