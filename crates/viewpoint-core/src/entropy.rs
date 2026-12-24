use crate::model::{EntropyBlock, EntropyProfile};

/// Compute Shannon entropy in bits/byte (`0.0..=8.0`).
#[must_use]
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    // Guard against tiny negative float rounding (-0.0).
    if entropy <= 0.0 { 0.0 } else { entropy }
}

/// Build an entropy profile with a bounded number of blocks for UI/report display.
#[must_use]
pub fn entropy_profile(data: &[u8]) -> EntropyProfile {
    let overall = shannon_entropy(data);
    if data.is_empty() {
        return EntropyProfile {
            overall: 0.0,
            min_block: 0.0,
            max_block: 0.0,
            high_entropy_blocks: 0,
            block_size: 0,
            classification: "empty".to_string(),
            blocks: Vec::new(),
        };
    }

    // Choose block size so we keep at most 128 blocks for reports/charts.
    let min_block_size = 256usize;
    let max_blocks = 128usize;
    let block_size = (data.len().div_ceil(max_blocks)).max(min_block_size);

    let mut blocks = Vec::new();
    let mut min_block = 8.0f64;
    let mut max_block = 0.0f64;
    let mut high_entropy_blocks = 0usize;

    let mut offset = 0usize;
    while offset < data.len() && blocks.len() < max_blocks {
        let end = (offset + block_size).min(data.len());
        let e = shannon_entropy(&data[offset..end]);
        if e < min_block {
            min_block = e;
        }
        if e > max_block {
            max_block = e;
        }
        if e >= 7.2 {
            high_entropy_blocks += 1;
        }
        blocks.push(EntropyBlock {
            offset: offset as u64,
            len: end - offset,
            entropy: (e * 1000.0).round() / 1000.0,
        });
        offset = end;
    }

    if blocks.is_empty() {
        min_block = overall;
        max_block = overall;
    }

    let classification = match overall {
        e if e < 1.0 => "very low (mostly uniform/padding)",
        e if e < 3.5 => "low (structured/repetitive)",
        e if e < 5.5 => "moderate (text/code/uncompressed)",
        e if e < 7.2 => "elevated (binary/packed/mixed)",
        e if e < 7.8 => "high (compressed or dense binary)",
        _ => "very high (strongly compressed/encrypted/random)",
    }
    .to_string();

    EntropyProfile {
        overall: (overall * 1000.0).round() / 1000.0,
        min_block: (min_block * 1000.0).round() / 1000.0,
        max_block: (max_block * 1000.0).round() / 1000.0,
        high_entropy_blocks,
        block_size,
        classification,
        blocks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_uniform_entropy() {
        assert_eq!(shannon_entropy(b""), 0.0);
        assert_eq!(shannon_entropy(&[0xAA; 1024]), 0.0);
        let p = entropy_profile(b"");
        assert_eq!(p.classification, "empty");
        assert!(p.blocks.is_empty());
    }

    #[test]
    fn full_byte_range_has_max_entropy() {
        let data: Vec<u8> = (0..=255).collect();
        let e = shannon_entropy(&data);
        assert!((e - 8.0).abs() < 1e-9);
    }

    #[test]
    fn blocks_are_bounded() {
        let data = vec![0x42u8; 512 * 1024];
        let p = entropy_profile(&data);
        assert!(p.blocks.len() <= 128);
    }
}
