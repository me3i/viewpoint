//! Pure-Rust first-order Markov-chain password model for incremental
//! candidate ordering, inspired by published techniques (Narayanan &
//! Shmatikov 2005; OMEN-style level-ordered enumeration).
//!
//! Zero bundled wordlists: models are trained at runtime from user-supplied
//! password files and contain only aggregate transition statistics.

use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::io::BufRead;

/// Printable ASCII alphabet size (`0x20..=0x7e`).
pub const ALPHABET_SIZE: usize = 95;
const FIRST_CHAR: u8 = 0x20;
const LAST_CHAR: u8 = 0x7e;

/// Binary serialization magic and version header.
const MAGIC: &[u8; 5] = b"VPMK\x01";

/// Hard upper bound on serialized model bytes accepted by [`MarkovModel::from_bytes`].
pub const MAX_MODEL_BYTES: usize = 128 * 1024;

/// Hard upper bound on candidate length when enumerating Markov candidates.
pub const MAX_ENUM_LENGTH: usize = 32;

/// Hard upper bound on line length inspected during training.
const MAX_TRAIN_LINE_BYTES: usize = 256;

/// Smoothing constant added to every count during probability estimation.
const LAPLACE_ALPHA: f64 = 0.5;

/// First-order Markov chain over printable ASCII (`0x20..=0x7e`).
///
/// Stores negative log-probabilities (`-ln(p)`) as `f32` so candidate scoring
/// reduces to simple addition and best-first enumeration uses a min-cost heap.
#[derive(Debug, Clone)]
pub struct MarkovModel {
    /// Total number of password lines observed during training.
    pub trained_lines: u64,
    /// Negative log-probability of starting a password with byte `FIRST_CHAR + i`.
    start_cost: [f32; ALPHABET_SIZE],
    /// Negative log-probability of transitioning from `i` to `j`.
    trans_cost: Box<[[f32; ALPHABET_SIZE]; ALPHABET_SIZE]>,
    /// Negative log-probability of ending a password immediately after `i`.
    end_cost: [f32; ALPHABET_SIZE],
    /// For each starting position, alphabet indices sorted by ascending cost.
    ranked_starts: Vec<u8>,
    /// For each previous char `i`, next alphabet indices sorted by ascending cost.
    ranked_next: Box<[[u8; ALPHABET_SIZE]; ALPHABET_SIZE]>,
}

impl MarkovModel {
    /// Train a model from a streaming reader of password lines.
    ///
    /// Reads at most `max_lines` non-empty lines (`0` means no line cap, still
    /// bounding each line to `256` bytes). Non-printable-ASCII lines are
    /// skipped rather than causing errors.
    pub fn train_from_reader<R: BufRead>(reader: R, max_lines: usize) -> Result<Self, String> {
        let mut start_counts = [0u64; ALPHABET_SIZE];
        let mut trans_counts = vec![[0u64; ALPHABET_SIZE]; ALPHABET_SIZE];
        let mut end_counts = [0u64; ALPHABET_SIZE];
        let mut trained_lines = 0u64;

        let mut buf = Vec::with_capacity(64);
        let mut r = reader;
        loop {
            if max_lines > 0 && trained_lines as usize >= max_lines {
                break;
            }
            buf.clear();
            let n = r
                .read_until(b'\n', &mut buf)
                .map_err(|e| format!("failed to read training data: {e}"))?;
            if n == 0 {
                break;
            }
            while buf.last().is_some_and(|&b| b == b'\n' || b == b'\r') {
                buf.pop();
            }
            if buf.is_empty() || buf.len() > MAX_TRAIN_LINE_BYTES {
                continue;
            }
            if !buf.iter().all(|&b| (FIRST_CHAR..=LAST_CHAR).contains(&b)) {
                continue;
            }

            let first = (buf[0] - FIRST_CHAR) as usize;
            start_counts[first] = start_counts[first].saturating_add(1);
            for win in buf.windows(2) {
                let prev = (win[0] - FIRST_CHAR) as usize;
                let next = (win[1] - FIRST_CHAR) as usize;
                trans_counts[prev][next] = trans_counts[prev][next].saturating_add(1);
            }
            let last = (buf[buf.len() - 1] - FIRST_CHAR) as usize;
            end_counts[last] = end_counts[last].saturating_add(1);
            trained_lines = trained_lines.saturating_add(1);
        }

        if trained_lines == 0 {
            return Err("no printable-ASCII password lines found for Markov training".to_string());
        }

        let start_total: f64 = start_counts.iter().map(|&c| c as f64).sum::<f64>()
            + LAPLACE_ALPHA * ALPHABET_SIZE as f64;
        let mut start_cost = [0.0f32; ALPHABET_SIZE];
        for (i, &c) in start_counts.iter().enumerate() {
            let p = (c as f64 + LAPLACE_ALPHA) / start_total;
            start_cost[i] = (-p.ln()) as f32;
        }

        let mut trans_cost = Box::new([[0.0f32; ALPHABET_SIZE]; ALPHABET_SIZE]);
        let mut end_cost = [0.0f32; ALPHABET_SIZE];
        for prev in 0..ALPHABET_SIZE {
            let row_sum: f64 = trans_counts[prev].iter().map(|&c| c as f64).sum::<f64>()
                + end_counts[prev] as f64
                + LAPLACE_ALPHA * (ALPHABET_SIZE + 1) as f64;
            for next in 0..ALPHABET_SIZE {
                let p = (trans_counts[prev][next] as f64 + LAPLACE_ALPHA) / row_sum;
                trans_cost[prev][next] = (-p.ln()) as f32;
            }
            let p_end = (end_counts[prev] as f64 + LAPLACE_ALPHA) / row_sum;
            end_cost[prev] = (-p_end.ln()) as f32;
        }

        let (ranked_starts, ranked_next) = build_rankings(&start_cost, &trans_cost);

        Ok(Self {
            trained_lines,
            start_cost,
            trans_cost,
            end_cost,
            ranked_starts,
            ranked_next,
        })
    }

    /// Compute the total negative log-likelihood cost of `candidate`.
    /// Lower cost means a more probable password according to the learned model.
    #[must_use]
    pub fn cost(&self, candidate: &str) -> f32 {
        let bytes = candidate.as_bytes();
        if bytes.is_empty() {
            return f32::INFINITY;
        }
        let mut total = 0.0f32;
        let Some(&b0) = bytes.first() else {
            return f32::INFINITY;
        };
        if !(FIRST_CHAR..=LAST_CHAR).contains(&b0) {
            return 100.0 + (bytes.len() as f32 * 10.0);
        }
        let mut prev = (b0 - FIRST_CHAR) as usize;
        total += self.start_cost[prev];
        for &b in &bytes[1..] {
            if !(FIRST_CHAR..=LAST_CHAR).contains(&b) {
                total += 10.0;
                continue;
            }
            let next = (b - FIRST_CHAR) as usize;
            total += self.trans_cost[prev][next];
            prev = next;
        }
        total += self.end_cost[prev];
        total
    }

    /// Sort a mutable slice of candidates so the most probable passwords come first.
    pub fn rank_candidates(&self, candidates: &mut [String]) {
        candidates.sort_by(|a, b| {
            self.cost(a)
                .partial_cmp(&self.cost(b))
                .unwrap_or(Ordering::Equal)
        });
    }

    /// Enumerate up to `limit` highest-probability candidates of exact `length`
    /// using best-first search over the learned transition table.
    #[must_use]
    pub fn top_candidates(&self, length: usize, limit: usize) -> Vec<String> {
        if length == 0 || length > MAX_ENUM_LENGTH || limit == 0 {
            return Vec::new();
        }
        // Keep heap growth bounded even for large limits.
        let max_heap_pushes = limit.saturating_mul(ALPHABET_SIZE).min(2_000_000);
        let mut heap: BinaryHeap<HeapNode> = BinaryHeap::new();
        let mut out = Vec::with_capacity(limit.min(4096));

        if let Some(&first_idx) = self.ranked_starts.first() {
            let mut prefix = Vec::with_capacity(length);
            prefix.push(first_idx);
            let cost = self.start_cost[first_idx as usize]
                + if length == 1 {
                    self.end_cost[first_idx as usize]
                } else {
                    0.0
                };
            heap.push(HeapNode {
                cost,
                bytes: prefix,
                rank_pos: 0,
            });
        }

        let mut pushes = 1usize;
        while let Some(node) = heap.pop() {
            if node.bytes.len() == length {
                let s: String = node
                    .bytes
                    .iter()
                    .map(|&idx| char::from(FIRST_CHAR + idx))
                    .collect();
                out.push(s);
                if out.len() >= limit {
                    break;
                }
                // Sibling at the final position.
                let next_rank = node.rank_pos + 1;
                if next_rank < ALPHABET_SIZE && pushes < max_heap_pushes {
                    let mut sib = node.bytes.clone();
                    let old_idx = sib[length - 1] as usize;
                    let (new_idx, base_cost) = if length == 1 {
                        let idx = self.ranked_starts[next_rank];
                        (
                            idx,
                            self.start_cost[idx as usize] + self.end_cost[idx as usize],
                        )
                    } else {
                        let prev = sib[length - 2] as usize;
                        let idx = self.ranked_next[prev][next_rank];
                        let old_cost = self.trans_cost[prev][old_idx] + self.end_cost[old_idx];
                        let new_cost =
                            self.trans_cost[prev][idx as usize] + self.end_cost[idx as usize];
                        (idx, node.cost - old_cost + new_cost)
                    };
                    sib[length - 1] = new_idx;
                    heap.push(HeapNode {
                        cost: base_cost,
                        bytes: sib,
                        rank_pos: next_rank,
                    });
                    pushes += 1;
                }
                continue;
            }

            // Expand child using highest-probability next character.
            let prev = *node.bytes.last().unwrap_or(&0) as usize;
            let best_next = self.ranked_next[prev][0];
            let mut child = Vec::with_capacity(length);
            child.extend_from_slice(&node.bytes);
            child.push(best_next);
            let mut child_cost = node.cost + self.trans_cost[prev][best_next as usize];
            if child.len() == length {
                child_cost += self.end_cost[best_next as usize];
            }
            heap.push(HeapNode {
                cost: child_cost,
                bytes: child,
                rank_pos: 0,
            });
            pushes += 1;

            // Expand sibling at the current last position.
            let next_rank = node.rank_pos + 1;
            if next_rank < ALPHABET_SIZE && pushes < max_heap_pushes {
                let mut sib = node.bytes.clone();
                let cur_len = sib.len();
                let old_idx = sib[cur_len - 1] as usize;
                let (new_idx, new_cost) = if cur_len == 1 {
                    let idx = self.ranked_starts[next_rank];
                    (idx, self.start_cost[idx as usize])
                } else {
                    let p = sib[cur_len - 2] as usize;
                    let idx = self.ranked_next[p][next_rank];
                    let delta = self.trans_cost[p][idx as usize] - self.trans_cost[p][old_idx];
                    (idx, node.cost + delta)
                };
                sib[cur_len - 1] = new_idx;
                heap.push(HeapNode {
                    cost: new_cost,
                    bytes: sib,
                    rank_pos: next_rank,
                });
                pushes += 1;
            }
        }

        out
    }

    /// Serialize the model into a compact, bounds-checked binary format (`VPMK\x01`).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(5 + 8 + (ALPHABET_SIZE * 2 + ALPHABET_SIZE * ALPHABET_SIZE) * 4);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.trained_lines.to_le_bytes());
        for &v in &self.start_cost {
            out.extend_from_slice(&v.to_le_bytes());
        }
        for &v in &self.end_cost {
            out.extend_from_slice(&v.to_le_bytes());
        }
        for row in self.trans_cost.iter() {
            for &v in row {
                out.extend_from_slice(&v.to_le_bytes());
            }
        }
        out
    }

    /// Deserialize a model produced by [`MarkovModel::to_bytes`].
    ///
    /// Rejects empty, truncated, oversized, mismatched-magic, or non-finite inputs cleanly.
    pub fn from_bytes(data: &[u8]) -> Result<Self, String> {
        if data.len() > MAX_MODEL_BYTES {
            return Err(format!("Markov model exceeds {MAX_MODEL_BYTES} bytes"));
        }
        let expected_len = 5 + 8 + (ALPHABET_SIZE * 2 + ALPHABET_SIZE * ALPHABET_SIZE) * 4;
        if data.len() != expected_len {
            return Err(format!(
                "invalid Markov model size: expected {expected_len}, got {}",
                data.len()
            ));
        }
        if &data[..5] != MAGIC {
            return Err("invalid Markov model header magic".to_string());
        }
        let mut off = 5usize;
        let trained_lines = u64::from_le_bytes(
            data[off..off + 8]
                .try_into()
                .map_err(|_| "truncated trained_lines".to_string())?,
        );
        off += 8;

        let read_f32 = |buf: &[u8], pos: &mut usize| -> Result<f32, String> {
            let v = f32::from_le_bytes(
                buf[*pos..*pos + 4]
                    .try_into()
                    .map_err(|_| "truncated float".to_string())?,
            );
            *pos += 4;
            if !v.is_finite() || v < 0.0 {
                return Err("corrupt Markov cost value".to_string());
            }
            Ok(v)
        };

        let mut start_cost = [0.0f32; ALPHABET_SIZE];
        for slot in &mut start_cost {
            *slot = read_f32(data, &mut off)?;
        }
        let mut end_cost = [0.0f32; ALPHABET_SIZE];
        for slot in &mut end_cost {
            *slot = read_f32(data, &mut off)?;
        }
        let mut trans_cost = Box::new([[0.0f32; ALPHABET_SIZE]; ALPHABET_SIZE]);
        for row in trans_cost.iter_mut() {
            for slot in row.iter_mut() {
                *slot = read_f32(data, &mut off)?;
            }
        }

        let (ranked_starts, ranked_next) = build_rankings(&start_cost, &trans_cost);
        Ok(Self {
            trained_lines,
            start_cost,
            trans_cost,
            end_cost,
            ranked_starts,
            ranked_next,
        })
    }
}

fn build_rankings(
    start_cost: &[f32; ALPHABET_SIZE],
    trans_cost: &[[f32; ALPHABET_SIZE]; ALPHABET_SIZE],
) -> (Vec<u8>, Box<[[u8; ALPHABET_SIZE]; ALPHABET_SIZE]>) {
    let mut starts: Vec<u8> = (0..ALPHABET_SIZE as u8).collect();
    starts.sort_by(|&a, &b| {
        start_cost[a as usize]
            .partial_cmp(&start_cost[b as usize])
            .unwrap_or(Ordering::Equal)
    });

    let mut ranked_next = Box::new([[0u8; ALPHABET_SIZE]; ALPHABET_SIZE]);
    for prev in 0..ALPHABET_SIZE {
        let mut row: [u8; ALPHABET_SIZE] = core::array::from_fn(|i| i as u8);
        row.sort_by(|&a, &b| {
            trans_cost[prev][a as usize]
                .partial_cmp(&trans_cost[prev][b as usize])
                .unwrap_or(Ordering::Equal)
        });
        ranked_next[prev] = row;
    }
    (starts, ranked_next)
}

#[derive(Clone)]
struct HeapNode {
    cost: f32,
    bytes: Vec<u8>,
    rank_pos: usize,
}

impl PartialEq for HeapNode {
    fn eq(&self, other: &Self) -> bool {
        self.cost.to_bits() == other.cost.to_bits() && self.bytes == other.bytes
    }
}

impl Eq for HeapNode {}

impl PartialOrd for HeapNode {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for HeapNode {
    fn cmp(&self, other: &Self) -> Ordering {
        // Reverse ordering so BinaryHeap behaves as a min-cost heap.
        other
            .cost
            .partial_cmp(&self.cost)
            .unwrap_or(Ordering::Equal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn trains_ranks_enumerates_and_roundtrips() {
        let sample = "password\npass1234\npass2024\npassword1\npassw0rd\npass123!\nqwerty12\n";
        let model = MarkovModel::train_from_reader(Cursor::new(sample.as_bytes()), 0).unwrap();
        assert_eq!(model.trained_lines, 7);

        assert!(model.cost("password") < model.cost("zzzzzzzz"));
        assert!(model.cost("pass1234") < model.cost("Q!x#9@v~"));

        let mut list = vec![
            "zzzzzzzz".to_string(),
            "pass1234".to_string(),
            "q!x@z#w$".to_string(),
        ];
        model.rank_candidates(&mut list);
        assert_eq!(list[0], "pass1234");

        let top = model.top_candidates(4, 25);
        assert_eq!(top.len(), 25);
        assert!(top.iter().all(|s| s.len() == 4));
        // Costs should be monotonically non-decreasing (ignoring end_cost ties within siblings).
        assert!(model.cost(&top[0]) <= model.cost(&top[24]));

        let bytes = model.to_bytes();
        let restored = MarkovModel::from_bytes(&bytes).unwrap();
        assert_eq!(restored.trained_lines, model.trained_lines);
        assert!((restored.cost("password") - model.cost("password")).abs() < 1e-6);
    }

    #[test]
    fn rejects_empty_truncated_and_malformed_models() {
        assert!(MarkovModel::train_from_reader(Cursor::new(b""), 0).is_err());
        assert!(MarkovModel::train_from_reader(Cursor::new(b"\x01\x02\x03\n"), 0).is_err());
        assert!(MarkovModel::from_bytes(&[]).is_err());
        assert!(MarkovModel::from_bytes(b"VPMK\x01short").is_err());
        let mut bad = vec![0u8; 5 + 8 + (ALPHABET_SIZE * 2 + ALPHABET_SIZE * ALPHABET_SIZE) * 4];
        bad[..5].copy_from_slice(b"BAD!!\x00"[..5].try_into().unwrap());
        assert!(MarkovModel::from_bytes(&bad).is_err());
        assert!(MarkovModel::from_bytes(&vec![0u8; MAX_MODEL_BYTES + 1]).is_err());
    }
}
