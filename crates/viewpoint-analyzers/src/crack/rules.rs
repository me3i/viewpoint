//! John the Ripper-style word mangling rules and bijective mask generator
//! for the VIEWPOINT offline password-recovery engine.

use std::collections::HashSet;

/// Default brute-force charset when no explicit pattern or charset is provided.
const DEFAULT_CHARSET: &str = "abcdefghijklmnopqrstuvwxyz0123456789";

/// Built-in mask character classes.
const MASK_LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const MASK_UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const MASK_DIGITS: &str = "0123456789";
/// Printable non-alphanumeric ASCII characters (0x20..=0x7e minus `a-zA-Z0-9`).
const MASK_SYMBOLS: &str = " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";

/// Maximum word byte length expanded by mangling rules to bound per-word allocations.
const MAX_WORD_BYTES: usize = 256;

/// Default memory budget for [`WordDeduper`] (64 MiB).
pub const DEFAULT_MAX_DEDUP_BYTES: usize = 64 * 1024 * 1024;

/// Conservative per-entry memory overhead estimate for `HashSet<String>`.
const DEDUP_ENTRY_OVERHEAD: usize = 64;

/// Maximum length allowed when brute-forcing without an explicit pattern.
const MAX_EMPTY_PATTERN_LEN: usize = 16;

/// Hard maximum mask length (applies to explicit patterns as well).
const MAX_MASK_LEN: usize = 32;

/// Hard maximum distinct characters allowed in a single mask position.
const MAX_POSITION_CHARS: usize = 4096;

/// Approximate mangled candidates emitted per lowercase alpha word (for ETA estimates).
const ESTIMATED_RULE_VARIANTS: usize = 332;

/// Multi-digit popular suffixes not already covered by `00..=99`.
const POPULAR_DIGIT_SUFFIXES: &[&str] = &[
    "123", "1234", "12345", "007", "69", "420", "777", "888", "999", "01", "11", "12", "21", "22",
    "23", "24", "25", "26",
];

/// Common separator and symbol suffixes appended to the base word.
const SYMBOL_SUFFIXES: &[&str] = &[
    "!", "@", "#", "$", "*", "?", ".", "-", "_", "!!", "!1", "!@", "1!", "@123", "_1", "_123",
    "-1", "-123", ".1", "2024!", "2025!", "2026!", "123!", "1234!", "!123", "_2025", "_2026",
    ".2025", ".2026", "@1", "#1", "$1",
];

/// Common prefixes prepended to the base word.
const COMMON_PREFIXES: &[&str] = &[
    "!", "@", "#", "$", "_", "0", "1", "123", "2024", "2025", "2026", "my", "the",
];

/// Suffixes combined with the capitalized form.
const CAP_COMBO_SUFFIXES: &[&str] = &[
    "!", "@", "#", "$", "123", "1234", "!1", "!!", "123!", "2025!", "2026!",
];

/// Suffixes combined with the full-leet form.
const LEET_COMBO_SUFFIXES: &[&str] = &["!", "1", "123", "2024", "2025", "2026", "123!"];

/// Suffixes combined with the uppercase form.
const UPPER_COMBO_SUFFIXES: &[&str] = &["!", "1", "123"];

/// Single-character leetspeak substitutions: `(lower, upper, replacement)`.
const SINGLE_LEET_RULES: &[(char, char, char)] = &[
    ('a', 'A', '4'),
    ('a', 'A', '@'),
    ('b', 'B', '8'),
    ('e', 'E', '3'),
    ('g', 'G', '9'),
    ('i', 'I', '1'),
    ('l', 'L', '1'),
    ('o', 'O', '0'),
    ('s', 'S', '5'),
    ('s', 'S', '$'),
    ('t', 'T', '7'),
    ('z', 'Z', '2'),
];

/// Maximum number of operations allowed in a single [`RuleChain`].
pub const MAX_RULE_OPS: usize = 32;

/// A single composable word-mangling transform inspired by published
/// rule-based password-mangling DSLs (clean-room pure-Rust implementation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleOp {
    Noop,
    Lower,
    Upper,
    Capitalize,
    InvertCapitalize,
    ToggleAll,
    ToggleAt(usize),
    TitleCase,
    Reverse,
    Duplicate,
    DuplicateWord(usize),
    Reflect,
    RotateLeft,
    RotateRight,
    DeleteFirst,
    DeleteLast,
    Truncate(usize),
    Append(char),
    Prepend(char),
    Replace(char, char),
    Purge(char),
    SwapFront,
    SwapBack,
    DuplicateFirst(usize),
    DuplicateLast(usize),
}

/// Ordered chain of [`RuleOp`] transforms applied sequentially to a base word.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleChain {
    ops: Vec<RuleOp>,
}

impl RuleChain {
    /// Create a rule chain directly from operations (bounded by [`MAX_RULE_OPS`]).
    pub fn from_ops(ops: Vec<RuleOp>) -> Result<Self, String> {
        if ops.len() > MAX_RULE_OPS {
            return Err(format!("rule chain exceeds {MAX_RULE_OPS} operations"));
        }
        Ok(Self { ops })
    }

    /// Parse a single rule line (e.g. `c $! $1`, `u r`, `sa4 se3 c $!`, `f`, `{`, `}`).
    /// Whitespace separates optional readability tokens and is ignored outside operands.
    pub fn parse_rule_line(line: &str) -> Result<Self, String> {
        let mut ops = Vec::new();
        let mut chars = line.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch.is_ascii_whitespace() {
                continue;
            }
            let op = match ch {
                ':' => RuleOp::Noop,
                'l' => RuleOp::Lower,
                'u' => RuleOp::Upper,
                'c' => RuleOp::Capitalize,
                'C' => RuleOp::InvertCapitalize,
                't' => RuleOp::ToggleAll,
                'E' => RuleOp::TitleCase,
                'r' => RuleOp::Reverse,
                'd' => RuleOp::Duplicate,
                'f' => RuleOp::Reflect,
                '{' => RuleOp::RotateLeft,
                '}' => RuleOp::RotateRight,
                '[' => RuleOp::DeleteFirst,
                ']' => RuleOp::DeleteLast,
                'k' => RuleOp::SwapFront,
                'K' => RuleOp::SwapBack,
                'T' => {
                    let n = parse_rule_index(&mut chars)?;
                    RuleOp::ToggleAt(n)
                }
                'p' => {
                    let n = parse_rule_index(&mut chars)?;
                    RuleOp::DuplicateWord(n.min(8))
                }
                '\'' => {
                    let n = parse_rule_index(&mut chars)?;
                    RuleOp::Truncate(n)
                }
                'z' => {
                    let n = parse_rule_index(&mut chars)?;
                    RuleOp::DuplicateFirst(n.min(8))
                }
                'Z' => {
                    let n = parse_rule_index(&mut chars)?;
                    RuleOp::DuplicateLast(n.min(8))
                }
                '$' => {
                    let c = chars
                        .next()
                        .ok_or_else(|| "missing char after '$'".to_string())?;
                    RuleOp::Append(c)
                }
                '^' => {
                    let c = chars
                        .next()
                        .ok_or_else(|| "missing char after '^'".to_string())?;
                    RuleOp::Prepend(c)
                }
                '@' => {
                    let c = chars
                        .next()
                        .ok_or_else(|| "missing char after '@'".to_string())?;
                    RuleOp::Purge(c)
                }
                's' => {
                    let from = chars
                        .next()
                        .ok_or_else(|| "missing source char after 's'".to_string())?;
                    let to = chars
                        .next()
                        .ok_or_else(|| "missing target char after 's'".to_string())?;
                    RuleOp::Replace(from, to)
                }
                other => return Err(format!("unknown rule op '{other}'")),
            };
            ops.push(op);
            if ops.len() > MAX_RULE_OPS {
                return Err(format!("rule chain exceeds {MAX_RULE_OPS} operations"));
            }
        }
        Ok(Self { ops })
    }

    /// Number of operations in this chain.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ops.len()
    }

    /// Returns `true` if this chain has no operations.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    /// Apply this chain to `word`, writing the result into `out`.
    /// Returns `false` if the result would be empty or exceed [`MAX_WORD_BYTES`].
    pub fn apply(&self, word: &str, out: &mut String) -> bool {
        if word.is_empty() || word.len() > MAX_WORD_BYTES {
            return false;
        }
        let mut cur = word.to_owned();
        for &op in &self.ops {
            if cur.is_empty() {
                return false;
            }
            cur = match op {
                RuleOp::Noop => cur,
                RuleOp::Lower => cur.to_lowercase(),
                RuleOp::Upper => cur.to_uppercase(),
                RuleOp::Capitalize => capitalize(&cur),
                RuleOp::InvertCapitalize => invert_capitalize(&cur),
                RuleOp::ToggleAll => toggle_all(&cur),
                RuleOp::ToggleAt(idx) => toggle_at(&cur, idx),
                RuleOp::TitleCase => title_split(&cur),
                RuleOp::Reverse => cur.chars().rev().collect(),
                RuleOp::Duplicate => {
                    if cur.len().saturating_mul(2) > MAX_WORD_BYTES {
                        return false;
                    }
                    let mut s = String::with_capacity(cur.len() * 2);
                    s.push_str(&cur);
                    s.push_str(&cur);
                    s
                }
                RuleOp::DuplicateWord(n) => {
                    let copies = n.saturating_add(1);
                    if cur.len().saturating_mul(copies) > MAX_WORD_BYTES {
                        return false;
                    }
                    cur.repeat(copies)
                }
                RuleOp::Reflect => {
                    if cur.len().saturating_mul(2) > MAX_WORD_BYTES {
                        return false;
                    }
                    let mut s = String::with_capacity(cur.len() * 2);
                    s.push_str(&cur);
                    for ch in cur.chars().rev() {
                        s.push(ch);
                    }
                    s
                }
                RuleOp::RotateLeft => rotate_left(&cur),
                RuleOp::RotateRight => rotate_right(&cur),
                RuleOp::DeleteFirst => cur.chars().skip(1).collect(),
                RuleOp::DeleteLast => {
                    let mut s = cur;
                    s.pop();
                    s
                }
                RuleOp::Truncate(n) => cur.chars().take(n).collect(),
                RuleOp::Append(c) => {
                    if cur.len().saturating_add(c.len_utf8()) > MAX_WORD_BYTES {
                        return false;
                    }
                    let mut s = cur;
                    s.push(c);
                    s
                }
                RuleOp::Prepend(c) => {
                    if cur.len().saturating_add(c.len_utf8()) > MAX_WORD_BYTES {
                        return false;
                    }
                    let mut s = String::with_capacity(cur.len() + c.len_utf8());
                    s.push(c);
                    s.push_str(&cur);
                    s
                }
                RuleOp::Replace(from, to) => cur
                    .chars()
                    .map(|ch| if ch == from { to } else { ch })
                    .collect(),
                RuleOp::Purge(target) => cur.chars().filter(|&ch| ch != target).collect(),
                RuleOp::SwapFront => swap_front(&cur),
                RuleOp::SwapBack => swap_back(&cur),
                RuleOp::DuplicateFirst(n) => dup_first(&cur, n),
                RuleOp::DuplicateLast(n) => dup_last(&cur, n),
            };
            if cur.len() > MAX_WORD_BYTES {
                return false;
            }
        }
        if cur.is_empty() {
            return false;
        }
        out.clear();
        out.push_str(&cur);
        true
    }
}

/// Apply a slice of [`RuleChain`]s to `word`, appending deduplicated non-empty results.
pub fn apply_rule_chains(word: &str, chains: &[RuleChain], out: &mut Vec<String>) {
    let mut seen: HashSet<String> = HashSet::with_capacity(chains.len());
    let mut buf = String::with_capacity(word.len().saturating_add(16));
    for chain in chains {
        if chain.apply(word, &mut buf) && seen.insert(buf.clone()) {
            out.push(buf.clone());
        }
    }
}

fn parse_rule_index(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Result<usize, String> {
    let ch = chars
        .next()
        .ok_or_else(|| "missing numeric index in rule op".to_string())?;
    if let Some(d) = ch.to_digit(36) {
        Ok(d as usize)
    } else {
        Err(format!("invalid rule index character '{ch}'"))
    }
}

/// Approximate number of variants emitted per word for ETA estimation.
///
/// When `apply_rules` is `false`, each word produces exactly `1` candidate.
/// When `apply_rules` is `true`, the true count varies slightly with the word's
/// characters and casing after deduplication; this returns the exact count for
/// a typical lowercase alphabetic word.
#[must_use]
pub fn estimated_variants_per_word(apply_rules: bool) -> usize {
    if apply_rules {
        ESTIMATED_RULE_VARIANTS
    } else {
        1
    }
}

/// Emit the base word verbatim if `apply_rules` is `false`, or the full
/// deduplicated mangled candidate set if `apply_rules` is `true`.
///
/// An empty `word` emits nothing.
pub fn mangle_word_if(word: &str, apply_rules: bool, out: &mut Vec<String>) {
    if word.is_empty() {
        return;
    }
    if !apply_rules {
        out.push(word.to_owned());
        return;
    }
    mangle_word(word, out);
}

/// Expand `word` using JtR-style mangling rules into `out` with strict
/// per-word deduplication so a single base word never emits duplicates.
///
/// The original `word` (identity) is always emitted first. Empty input emits
/// nothing. Inputs exceeding [`MAX_WORD_BYTES`] emit only the identity to keep
/// memory bounded on hostile wordlists.
pub fn mangle_word(word: &str, out: &mut Vec<String>) {
    if word.is_empty() {
        return;
    }

    if word.len() > MAX_WORD_BYTES {
        out.push(word.to_owned());
        return;
    }

    let mut seen: HashSet<String> = HashSet::with_capacity(ESTIMATED_RULE_VARIANTS + 32);
    let mut emit = |candidate: String| {
        if seen.insert(candidate.clone()) {
            out.push(candidate);
        }
    };

    // 1. Identity (always first).
    emit(word.to_owned());

    // 2. Case variants.
    let lower = word.to_lowercase();
    let upper = word.to_uppercase();
    let cap = capitalize(word);
    let toggle_all_s = toggle_all(word);
    let toggle_first_s = toggle_first(word);
    let title_split_s = title_split(word);

    emit(lower.clone());
    emit(upper.clone());
    emit(cap.clone());
    emit(toggle_all_s);
    emit(toggle_first_s);
    emit(title_split_s);

    // 3. Reversal variants.
    let rev: String = word.chars().rev().collect();
    let lower_rev: String = lower.chars().rev().collect();
    let cap_rev = capitalize(&lower_rev);
    emit(rev);
    emit(lower_rev);
    emit(cap_rev);

    // 4. Duplication, reflection, rotation, edge trims, and swaps.
    let mut dup = String::with_capacity(word.len().saturating_mul(2));
    dup.push_str(word);
    dup.push_str(word);
    emit(dup);

    emit(invert_capitalize(word));
    let mut reflect = String::with_capacity(word.len().saturating_mul(2));
    reflect.push_str(word);
    for ch in word.chars().rev() {
        reflect.push(ch);
    }
    emit(reflect);
    if word.chars().count() >= 2 {
        emit(rotate_left(word));
        emit(rotate_right(word));
        emit(swap_front(word));
        emit(swap_back(word));
    }
    if word.chars().count() >= 4 {
        emit(word.chars().skip(1).collect());
        let mut drop_last = word.to_owned();
        drop_last.pop();
        emit(drop_last);
    }

    // 5. Leetspeak variants.
    let leet_full = apply_leet_full(word);
    let leet_alt = apply_leet_alt(word);
    let leet_full_alt = apply_leet_full_alt(word);
    let leet_cap = apply_leet_lower_only(&cap);

    emit(leet_full.clone());
    emit(leet_alt);
    emit(leet_full_alt);
    emit(leet_cap.clone());
    if leet_cap != cap {
        emit(concat_str(&leet_cap, "!"));
        emit(concat_str(&leet_cap, "1"));
        emit(concat_str(&leet_cap, "123"));
    }

    for &(from_lower, from_upper, replacement) in SINGLE_LEET_RULES {
        if let Some(variant) = replace_single_char(word, from_lower, from_upper, replacement) {
            emit(variant);
        }
    }

    // 6. Common digit suffixes: 0..=9, 00..=99, and popular multi-digit forms.
    for d in 0u8..=9 {
        let mut s = String::with_capacity(word.len() + 1);
        s.push_str(word);
        s.push(char::from(b'0' + d));
        emit(s);
    }
    for n in 0u8..=99 {
        let mut s = String::with_capacity(word.len() + 2);
        s.push_str(word);
        s.push(char::from(b'0' + n / 10));
        s.push(char::from(b'0' + n % 10));
        emit(s);
    }
    for &suffix in POPULAR_DIGIT_SUFFIXES {
        emit(concat_str(word, suffix));
    }

    // 7. Common year suffixes: base+1970..=2030, Capitalized+1980..=2030.
    for year in 1970u16..=2030 {
        let year_str = year.to_string();
        emit(concat_str(word, &year_str));
        if year >= 1980 {
            emit(concat_str(&cap, &year_str));
        }
    }

    // 8. Common separator & symbol suffixes.
    for &suffix in SYMBOL_SUFFIXES {
        emit(concat_str(word, suffix));
    }

    // 9. Common prefixes.
    for &prefix in COMMON_PREFIXES {
        emit(concat_str(prefix, word));
    }

    // 10. Combinations.
    for d in 0u8..=9 {
        let mut s = String::with_capacity(cap.len() + 1);
        s.push_str(&cap);
        s.push(char::from(b'0' + d));
        emit(s);
    }
    for &suffix in CAP_COMBO_SUFFIXES {
        emit(concat_str(&cap, suffix));
    }
    if leet_full != word {
        for &suffix in LEET_COMBO_SUFFIXES {
            emit(concat_str(&leet_full, suffix));
        }
    }
    for &suffix in UPPER_COMBO_SUFFIXES {
        emit(concat_str(&upper, suffix));
    }
}

/// Bounded exact cross-word deduplicator.
///
/// Tracks seen strings up to a configurable memory budget (`64 MiB` by default)
/// so duplicate wordlist lines never cause duplicate verification attempts
/// while preventing unbounded memory growth on giant wordlists. Once the cap is
/// reached, previously recorded entries are still suppressed, while new unseen
/// entries are allowed through rather than being falsely dropped.
pub struct WordDeduper {
    seen: HashSet<String>,
    bytes_used: usize,
    max_bytes: usize,
    capped: bool,
}

impl WordDeduper {
    /// Create a deduplicator with [`DEFAULT_MAX_DEDUP_BYTES`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_bytes(DEFAULT_MAX_DEDUP_BYTES)
    }

    /// Create a deduplicator with an explicit byte budget.
    #[must_use]
    pub fn with_max_bytes(max_bytes: usize) -> Self {
        Self {
            seen: HashSet::new(),
            bytes_used: 0,
            max_bytes,
            capped: false,
        }
    }

    /// Record `word`. Returns `true` if `word` should be processed (not seen),
    /// or `false` if it is a duplicate of a previously recorded entry.
    pub fn insert(&mut self, word: &str) -> bool {
        if self.seen.contains(word) {
            return false;
        }
        let cost = word.len().saturating_add(DEDUP_ENTRY_OVERHEAD);
        if self.bytes_used.saturating_add(cost) > self.max_bytes {
            self.capped = true;
            return true;
        }
        self.seen.insert(word.to_owned());
        self.bytes_used = self.bytes_used.saturating_add(cost);
        true
    }

    /// Number of unique words currently retained.
    #[must_use]
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Returns `true` if no words have been recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Returns `true` once the memory budget prevented storing further words.
    #[must_use]
    pub fn is_capped(&self) -> bool {
        self.capped
    }

    /// Estimated bytes currently retained by the deduplicator.
    #[must_use]
    pub fn bytes_used(&self) -> usize {
        self.bytes_used
    }
}

/// Fixed-memory probabilistic Bloom filter deduplicator for huge streaming wordlists.
/// Uses FNV-1a + Sip-style double hashing with 4 probes (zero external dependencies).
pub struct BloomDeduper {
    bits: Vec<u64>,
    bit_count: usize,
    inserted: usize,
}

impl BloomDeduper {
    /// Allocate a Bloom filter with `size_bytes` (clamped to 1 KiB..=64 MiB).
    #[must_use]
    pub fn with_bytes(size_bytes: usize) -> Self {
        let clamped = size_bytes.clamp(1024, 64 * 1024 * 1024);
        let words = (clamped / 8).max(128);
        Self {
            bits: vec![0u64; words],
            bit_count: words * 64,
            inserted: 0,
        }
    }

    /// Record `word`. Returns `true` if likely unseen, `false` if probably already seen.
    pub fn insert(&mut self, word: &str) -> bool {
        let (h1, h2) = bloom_hashes(word.as_bytes());
        let mut already_set = true;
        for i in 0..4u64 {
            let idx = (h1.wrapping_add(i.wrapping_mul(h2))) as usize % self.bit_count;
            let w = idx / 64;
            let mask = 1u64 << (idx % 64);
            if (self.bits[w] & mask) == 0 {
                already_set = false;
                self.bits[w] |= mask;
            }
        }
        if !already_set {
            self.inserted = self.inserted.saturating_add(1);
        }
        !already_set
    }

    /// Approximate count of distinct items inserted.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inserted
    }

    /// Returns `true` if no items have been inserted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inserted == 0
    }
}

fn bloom_hashes(bytes: &[u8]) -> (u64, u64) {
    let mut h1 = 0xcbf2_9ce4_8422_2325u64;
    let mut h2 = 0x9e37_79b9_7f4a_7c15u64;
    for &b in bytes {
        h1 ^= u64::from(b);
        h1 = h1.wrapping_mul(0x0100_0000_01b3);
        h2 = h2.rotate_left(13) ^ u64::from(b).wrapping_mul(0xff51_afd7_ed55_8ccd);
    }
    (h1, h2 | 1)
}

/// Generate combinator candidates (`a + b` and optional `a + sep + b`) bounded by `max_out`.
#[must_use]
pub fn combinator_candidates(
    left: &[String],
    right: &[String],
    separator: &str,
    max_out: usize,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for a in left {
        if a.is_empty() || a.len() > MAX_WORD_BYTES {
            continue;
        }
        for b in right {
            if out.len() >= max_out {
                return out;
            }
            if b.is_empty() || b.len() > MAX_WORD_BYTES {
                continue;
            }
            let cand = if separator.is_empty() {
                format!("{a}{b}")
            } else {
                format!("{a}{separator}{b}")
            };
            if cand.len() <= MAX_WORD_BYTES && seen.insert(cand.clone()) {
                out.push(cand);
            }
        }
    }
    out
}

/// Generate hybrid `word + suffix` candidates from a base word and a suffix mask list,
/// bounded by `max_out`.
#[must_use]
pub fn hybrid_wordlist_mask(
    words: &[String],
    mask_pattern: &str,
    prepend: bool,
    max_out: usize,
) -> Vec<String> {
    let Ok(mask) = MaskSpec::parse("", mask_pattern, 0) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let total = mask
        .total_keyspace()
        .unwrap_or(0)
        .min(max_out.max(1) as u128);
    let mut part = String::new();
    for w in words {
        if w.is_empty() || w.len() > MAX_WORD_BYTES {
            continue;
        }
        for idx in 0..total {
            if out.len() >= max_out {
                return out;
            }
            if !mask.candidate_at(idx, &mut part) {
                break;
            }
            let cand = if prepend {
                format!("{part}{w}")
            } else {
                format!("{w}{part}")
            };
            if cand.len() <= MAX_WORD_BYTES {
                out.push(cand);
            }
        }
    }
    out
}

/// Harvest a prioritized, deduplicated case-context dictionary from extracted strings,
/// filenames, comments, and metadata tokens (bounded by `max_words`).
#[must_use]
pub fn context_wordlist_from_strings<'a>(
    sources: impl IntoIterator<Item = &'a str>,
    max_words: usize,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for src in sources {
        for raw in src.split(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    '/' | '\\'
                        | ':'
                        | ';'
                        | ','
                        | '"'
                        | '\''
                        | '('
                        | ')'
                        | '['
                        | ']'
                        | '<'
                        | '>'
                        | '='
                )
        }) {
            let tok = raw.trim_matches(|c: char| matches!(c, '.' | '!' | '?' | '-' | '_'));
            if !(3..=64).contains(&tok.len()) {
                continue;
            }
            if seen.insert(tok.to_string()) {
                out.push(tok.to_string());
                if out.len() >= max_words {
                    return out;
                }
            }
            let lc = tok.to_ascii_lowercase();
            if lc != tok && seen.insert(lc.clone()) {
                out.push(lc);
                if out.len() >= max_words {
                    return out;
                }
            }
        }
    }
    out
}

impl Default for WordDeduper {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone)]
struct LengthSpec {
    positions: Vec<Vec<char>>,
    count: Option<u128>,
}

/// Bijective mask and brute-force keyspace specification.
///
/// Every position's character set is deduplicated preserving order so
/// [`MaskSpec::candidate_at`] defines a strict bijection between
/// `0..total_keyspace` and the set of generated candidate strings.
#[derive(Debug, Clone)]
pub struct MaskSpec {
    description: String,
    lengths: Vec<LengthSpec>,
    total: Option<u128>,
}

impl MaskSpec {
    /// Parse a mask or brute-force specification.
    ///
    /// - Built-in tokens when `pattern` is non-empty:
    ///   - `?l`: lowercase ASCII letters (`a-z`)
    ///   - `?u`: uppercase ASCII letters (`A-Z`)
    ///   - `?d`: ASCII digits (`0-9`)
    ///   - `?s`: printable non-alphanumeric ASCII (`0x20..=0x7e` minus alphanumerics)
    ///   - `?a`: printable ASCII (`0x20..=0x7e`)
    ///   - `?c`: deduplicated characters from `charset` (error if empty)
    ///   - `??`: literal `?`
    ///   - any other character: literal UTF-8 character
    ///
    ///   When `max_length > 0`, an explicit pattern longer than `max_length` is rejected;
    ///   when `max_length == 0`, explicit patterns are allowed up to `32` positions.
    /// - When `pattern` is empty:
    ///   - Requires `1 <= max_length <= 16`.
    ///   - Uses `charset` deduplicated preserving order, or lowercase letters + digits
    ///     when `charset` is empty.
    ///   - Covers every length in `1..=max_length`.
    pub fn parse(charset: &str, pattern: &str, max_length: usize) -> Result<Self, String> {
        if pattern.is_empty() {
            if max_length == 0 || max_length > MAX_EMPTY_PATTERN_LEN {
                return Err(format!(
                    "brute-force max_length must be between 1 and {MAX_EMPTY_PATTERN_LEN}, got {max_length}"
                ));
            }
            let raw_charset = if charset.is_empty() {
                DEFAULT_CHARSET
            } else {
                charset
            };
            let chars = dedup_chars(raw_charset)?;
            let mut lengths = Vec::with_capacity(max_length);
            for len in 1..=max_length {
                let positions = vec![chars.clone(); len];
                let count = compute_count(&positions);
                lengths.push(LengthSpec { positions, count });
            }
            let total = compute_total(&lengths);
            let total_text = format_keyspace(total);
            let description = format!(
                "brute-force len 1..={max_length} (charset {} chars, keyspace {total_text})",
                chars.len()
            );
            return Ok(Self {
                description,
                lengths,
                total,
            });
        }

        let mut custom_chars: Option<Vec<char>> = None;
        let mut positions: Vec<Vec<char>> = Vec::new();
        let mut iter = pattern.chars();

        while let Some(ch) = iter.next() {
            if ch == '?' {
                let Some(token) = iter.next() else {
                    return Err("dangling '?' at end of mask pattern".to_owned());
                };
                let opts = match token {
                    'l' => MASK_LOWER.chars().collect(),
                    'u' => MASK_UPPER.chars().collect(),
                    'd' => MASK_DIGITS.chars().collect(),
                    's' => MASK_SYMBOLS.chars().collect(),
                    'a' => (0x20u8..=0x7eu8).map(char::from).collect(),
                    'c' => {
                        if charset.is_empty() {
                            return Err("mask token '?c' requires a non-empty charset".to_owned());
                        }
                        match &custom_chars {
                            Some(cached) => cached.clone(),
                            None => {
                                let deduped = dedup_chars(charset)?;
                                custom_chars = Some(deduped.clone());
                                deduped
                            }
                        }
                    }
                    '?' => vec!['?'],
                    other => return Err(format!("unknown mask token '?{other}'")),
                };
                positions.push(opts);
            } else {
                positions.push(vec![ch]);
            }

            if positions.len() > MAX_MASK_LEN {
                return Err(format!(
                    "mask pattern exceeds maximum length of {MAX_MASK_LEN} positions"
                ));
            }
        }

        if max_length > 0 && positions.len() > max_length {
            return Err(format!(
                "mask pattern has {} positions, which exceeds max_length {max_length}",
                positions.len()
            ));
        }

        let count = compute_count(&positions);
        let lengths = vec![LengthSpec { positions, count }];
        let total = compute_total(&lengths);
        let total_text = format_keyspace(total);
        let len = lengths.first().map_or(0, |s| s.positions.len());
        let description = format!("mask '{pattern}' (len {len}, keyspace {total_text})");

        Ok(Self {
            description,
            lengths,
            total,
        })
    }

    /// Exact total number of candidates across all lengths, or `None` if the
    /// keyspace overflows `u128`.
    #[must_use]
    pub fn total_keyspace(&self) -> Option<u128> {
        self.total
    }

    /// Total keyspace narrowed to `u64` for progress bars and ETA estimates,
    /// or `None` if it exceeds `u64::MAX` or overflows `u128`.
    #[must_use]
    pub fn total_keyspace_u64(&self) -> Option<u64> {
        self.total.and_then(|v| u64::try_from(v).ok())
    }

    /// Write the candidate at `index` into `buf` in O(length) time.
    ///
    /// Returns `false` if `index` is outside the keyspace.
    pub fn candidate_at(&self, index: u128, buf: &mut String) -> bool {
        let mut rem = index;
        for spec in &self.lengths {
            match spec.count {
                Some(count) if rem >= count => {
                    rem -= count;
                    continue;
                }
                _ => {}
            }
            let len = spec.positions.len();
            if len > MAX_MASK_LEN {
                return false;
            }
            let mut chars = ['\0'; MAX_MASK_LEN];
            let mut x = rem;
            for i in (0..len).rev() {
                let opts = &spec.positions[i];
                let radix = opts.len() as u128;
                if radix == 0 {
                    return false;
                }
                let digit = (x % radix) as usize;
                x /= radix;
                let Some(&ch) = opts.get(digit) else {
                    return false;
                };
                chars[i] = ch;
            }
            buf.clear();
            buf.reserve(len);
            for &ch in &chars[..len] {
                buf.push(ch);
            }
            return true;
        }
        false
    }

    /// Human-readable summary of pattern, lengths, and total keyspace.
    #[must_use]
    pub fn describe(&self) -> String {
        self.description.clone()
    }
}

fn dedup_chars(input: &str) -> Result<Vec<char>, String> {
    let mut seen: HashSet<char> = HashSet::new();
    let mut out = Vec::new();
    for ch in input.chars() {
        if seen.insert(ch) {
            out.push(ch);
            if out.len() > MAX_POSITION_CHARS {
                return Err(format!(
                    "charset exceeds maximum of {MAX_POSITION_CHARS} distinct characters"
                ));
            }
        }
    }
    Ok(out)
}

fn compute_count(positions: &[Vec<char>]) -> Option<u128> {
    let mut acc: u128 = 1;
    for pos in positions {
        acc = acc.checked_mul(pos.len() as u128)?;
    }
    Some(acc)
}

fn compute_total(lengths: &[LengthSpec]) -> Option<u128> {
    let mut total: u128 = 0;
    for spec in lengths {
        total = total.checked_add(spec.count?)?;
    }
    Some(total)
}

fn format_keyspace(total: Option<u128>) -> String {
    match total {
        Some(n) => n.to_string(),
        None => "> u128::MAX".to_owned(),
    }
}

fn concat_str(a: &str, b: &str) -> String {
    let mut s = String::with_capacity(a.len() + b.len());
    s.push_str(a);
    s.push_str(b);
    s
}

fn capitalize(word: &str) -> String {
    let mut out = String::with_capacity(word.len());
    let mut chars = word.chars();
    if let Some(first) = chars.next() {
        for c in first.to_uppercase() {
            out.push(c);
        }
        for ch in chars {
            for c in ch.to_lowercase() {
                out.push(c);
            }
        }
    }
    out
}

fn toggle_all(word: &str) -> String {
    let mut out = String::with_capacity(word.len());
    for ch in word.chars() {
        if ch.is_uppercase() {
            for c in ch.to_lowercase() {
                out.push(c);
            }
        } else if ch.is_lowercase() {
            for c in ch.to_uppercase() {
                out.push(c);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn toggle_at(word: &str, idx: usize) -> String {
    let mut out = String::with_capacity(word.len());
    for (i, ch) in word.chars().enumerate() {
        if i == idx {
            if ch.is_uppercase() {
                for c in ch.to_lowercase() {
                    out.push(c);
                }
            } else if ch.is_lowercase() {
                for c in ch.to_uppercase() {
                    out.push(c);
                }
            } else {
                out.push(ch);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn invert_capitalize(word: &str) -> String {
    let mut out = String::with_capacity(word.len());
    let mut chars = word.chars();
    if let Some(first) = chars.next() {
        for c in first.to_lowercase() {
            out.push(c);
        }
        for ch in chars {
            for c in ch.to_uppercase() {
                out.push(c);
            }
        }
    }
    out
}

fn rotate_left(word: &str) -> String {
    let mut chars = word.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let mut out = String::with_capacity(word.len());
    out.push_str(chars.as_str());
    out.push(first);
    out
}

fn rotate_right(word: &str) -> String {
    let mut chars = word.chars();
    let Some(last) = chars.next_back() else {
        return String::new();
    };
    let mut out = String::with_capacity(word.len());
    out.push(last);
    out.push_str(chars.as_str());
    out
}

fn swap_front(word: &str) -> String {
    let mut chars: Vec<char> = word.chars().collect();
    if chars.len() >= 2 {
        chars.swap(0, 1);
    }
    chars.into_iter().collect()
}

fn swap_back(word: &str) -> String {
    let mut chars: Vec<char> = word.chars().collect();
    let len = chars.len();
    if len >= 2 {
        chars.swap(len - 2, len - 1);
    }
    chars.into_iter().collect()
}

fn dup_first(word: &str, n: usize) -> String {
    let mut chars = word.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let mut out = String::with_capacity(word.len() + n * first.len_utf8());
    for _ in 0..=n {
        out.push(first);
    }
    out.push_str(chars.as_str());
    out
}

fn dup_last(word: &str, n: usize) -> String {
    let mut chars = word.chars();
    let Some(last) = chars.next_back() else {
        return String::new();
    };
    let mut out = String::with_capacity(word.len() + n * last.len_utf8());
    out.push_str(chars.as_str());
    for _ in 0..=n {
        out.push(last);
    }
    out
}

fn toggle_first(word: &str) -> String {
    let mut out = String::with_capacity(word.len());
    let mut chars = word.chars();
    if let Some(first) = chars.next() {
        if first.is_uppercase() {
            for c in first.to_lowercase() {
                out.push(c);
            }
        } else if first.is_lowercase() {
            for c in first.to_uppercase() {
                out.push(c);
            }
        } else {
            out.push(first);
        }
        out.push_str(chars.as_str());
    }
    out
}

fn title_split(word: &str) -> String {
    let mut out = String::with_capacity(word.len());
    let mut at_boundary = true;
    for ch in word.chars() {
        if matches!(ch, '_' | '-' | '.' | ' ') {
            out.push(ch);
            at_boundary = true;
        } else if at_boundary {
            for c in ch.to_uppercase() {
                out.push(c);
            }
            at_boundary = false;
        } else {
            for c in ch.to_lowercase() {
                out.push(c);
            }
        }
    }
    out
}

fn apply_leet_full(word: &str) -> String {
    let mut out = String::with_capacity(word.len());
    for ch in word.chars() {
        let mapped = match ch {
            'a' | 'A' => '4',
            'e' | 'E' => '3',
            'i' | 'I' => '1',
            'o' | 'O' => '0',
            's' | 'S' => '5',
            't' | 'T' => '7',
            other => other,
        };
        out.push(mapped);
    }
    out
}

fn apply_leet_alt(word: &str) -> String {
    let mut out = String::with_capacity(word.len());
    for ch in word.chars() {
        let mapped = match ch {
            'a' | 'A' => '@',
            's' | 'S' => '$',
            other => other,
        };
        out.push(mapped);
    }
    out
}

fn apply_leet_full_alt(word: &str) -> String {
    let mut out = String::with_capacity(word.len());
    for ch in word.chars() {
        let mapped = match ch {
            'a' | 'A' => '@',
            'e' | 'E' => '3',
            'i' | 'I' => '1',
            'o' | 'O' => '0',
            's' | 'S' => '$',
            't' | 'T' => '7',
            other => other,
        };
        out.push(mapped);
    }
    out
}

fn apply_leet_lower_only(word: &str) -> String {
    let mut out = String::with_capacity(word.len());
    for ch in word.chars() {
        let mapped = match ch {
            'a' => '4',
            'e' => '3',
            'i' => '1',
            'o' => '0',
            's' => '5',
            't' => '7',
            other => other,
        };
        out.push(mapped);
    }
    out
}

fn replace_single_char(
    word: &str,
    from_lower: char,
    from_upper: char,
    replacement: char,
) -> Option<String> {
    let mut changed = false;
    let mut out = String::with_capacity(word.len());
    for ch in word.chars() {
        if ch == from_lower || ch == from_upper {
            out.push(replacement);
            changed = true;
        } else {
            out.push(ch);
        }
    }
    if changed { Some(out) } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mangle_word_identity_case_rev_dup_leet_suffixes_and_no_duplicates() {
        let mut out = Vec::new();
        mangle_word("passWord", &mut out);

        assert_eq!(out.first().map(String::as_str), Some("passWord"));

        // Case variants.
        assert!(out.iter().any(|s| s == "password"));
        assert!(out.iter().any(|s| s == "PASSWORD"));
        assert!(out.iter().any(|s| s == "Password"));
        assert!(out.iter().any(|s| s == "PASSwORD"));

        // Reversals.
        assert!(out.iter().any(|s| s == "droWssap"));
        assert!(out.iter().any(|s| s == "drowssap"));
        assert!(out.iter().any(|s| s == "Drowssap"));

        // Duplication.
        assert!(out.iter().any(|s| s == "passWordpassWord"));

        // Leetspeak.
        assert!(out.iter().any(|s| s == "p455W0rd"));
        assert!(out.iter().any(|s| s == "p@$$Word"));
        assert!(out.iter().any(|s| s == "p@$$W0rd"));
        assert!(out.iter().any(|s| s == "P455w0rd"));
        assert!(out.iter().any(|s| s == "p4ssWord"));
        assert!(out.iter().any(|s| s == "passW0rd"));

        // Digits, years, symbols, prefixes, combos.
        assert!(out.iter().any(|s| s == "passWord0"));
        assert!(out.iter().any(|s| s == "passWord00"));
        assert!(out.iter().any(|s| s == "passWord99"));
        assert!(out.iter().any(|s| s == "passWord123"));
        assert!(out.iter().any(|s| s == "passWord12345"));
        assert!(out.iter().any(|s| s == "passWord007"));
        assert!(out.iter().any(|s| s == "passWord420"));
        assert!(out.iter().any(|s| s == "passWord1970"));
        assert!(out.iter().any(|s| s == "passWord2030"));
        assert!(out.iter().any(|s| s == "Password1980"));
        assert!(out.iter().any(|s| s == "Password2026"));
        assert!(out.iter().any(|s| s == "passWord!"));
        assert!(out.iter().any(|s| s == "passWord@123"));
        assert!(out.iter().any(|s| s == "passWord2026!"));
        assert!(out.iter().any(|s| s == "!passWord"));
        assert!(out.iter().any(|s| s == "123passWord"));
        assert!(out.iter().any(|s| s == "Password0"));
        assert!(out.iter().any(|s| s == "Password!1"));
        assert!(out.iter().any(|s| s == "p455W0rd2025"));
        assert!(out.iter().any(|s| s == "PASSWORD123"));

        // Strict uniqueness per base word.
        let unique: HashSet<&String> = out.iter().collect();
        assert_eq!(unique.len(), out.len());
    }

    #[test]
    fn mangle_word_title_split_and_estimate() {
        let mut out = Vec::new();
        mangle_word("my_secret-pass.word here", &mut out);
        assert!(out.iter().any(|s| s == "My_Secret-Pass.Word Here"));

        let mut simple = Vec::new();
        mangle_word("password", &mut simple);
        assert_eq!(estimated_variants_per_word(false), 1);
        assert_eq!(estimated_variants_per_word(true), simple.len());
    }

    #[test]
    fn mangle_word_handles_empty_whitespace_unicode_and_oversize() {
        let mut out = Vec::new();
        mangle_word("", &mut out);
        assert!(out.is_empty());

        mangle_word_if("", false, &mut out);
        assert!(out.is_empty());

        mangle_word_if("plain", false, &mut out);
        assert_eq!(out, vec!["plain".to_owned()]);

        out.clear();
        mangle_word("   ", &mut out);
        assert_eq!(out.first().map(String::as_str), Some("   "));
        let unique: HashSet<&String> = out.iter().collect();
        assert_eq!(unique.len(), out.len());

        out.clear();
        mangle_word("café_β", &mut out);
        assert_eq!(out.first().map(String::as_str), Some("café_β"));
        assert!(out.iter().any(|s| s == "CAFÉ_Β"));
        assert!(out.iter().any(|s| s == "β_éfac"));
        let unique: HashSet<&String> = out.iter().collect();
        assert_eq!(unique.len(), out.len());

        out.clear();
        let huge = "a".repeat(MAX_WORD_BYTES + 10);
        mangle_word(&huge, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], huge);
    }

    #[test]
    fn word_deduper_exact_and_memory_capped() {
        let mut deduper = WordDeduper::new();
        assert!(deduper.is_empty());
        assert!(deduper.insert("alpha"));
        assert!(!deduper.insert("alpha"));
        assert!(deduper.insert("beta"));
        assert_eq!(deduper.len(), 2);
        assert!(!deduper.is_capped());
        assert!(deduper.bytes_used() > 0);

        let mut capped = WordDeduper::with_max_bytes(150);
        assert!(capped.insert("first"));
        assert!(capped.insert("second"));
        assert!(!capped.is_capped());
        // Unseen entry that would exceed the cap triggers capping without being dropped.
        assert!(capped.insert("third"));
        assert!(capped.is_capped());
        // Already-seen entries remain suppressed.
        assert!(!capped.insert("first"));
        // Unseen entries beyond the cap are allowed through rather than dropped.
        assert!(capped.insert("fourth"));
    }

    #[test]
    fn bloom_combinator_hybrid_and_context_wordlist() {
        let mut bloom = BloomDeduper::with_bytes(16 * 1024);
        assert!(bloom.insert("alpha"));
        assert!(!bloom.insert("alpha"));
        assert!(bloom.insert("beta"));
        assert_eq!(bloom.len(), 2);

        let left = vec!["red".to_string(), "blue".to_string()];
        let right = vec!["sky".to_string(), "fox".to_string()];
        let combos = combinator_candidates(&left, &right, "_", 10);
        assert_eq!(combos, vec!["red_sky", "red_fox", "blue_sky", "blue_fox"]);

        let hybrid = hybrid_wordlist_mask(&["pass".to_string()], "?d", false, 5);
        assert_eq!(hybrid, vec!["pass0", "pass1", "pass2", "pass3", "pass4"]);

        let ctx = context_wordlist_from_strings(["SecretKey=MyFile.zip https://example.com"], 20);
        assert!(ctx.iter().any(|w| w == "SecretKey"));
        assert!(ctx.iter().any(|w| w == "secretkey"));
    }

    #[test]
    fn mask_parse_tokens_and_errors() {
        assert_eq!(
            MaskSpec::parse("", "?l", 0).map(|m| m.total_keyspace()),
            Ok(Some(26))
        );
        assert_eq!(
            MaskSpec::parse("", "?u", 0).map(|m| m.total_keyspace()),
            Ok(Some(26))
        );
        assert_eq!(
            MaskSpec::parse("", "?d", 0).map(|m| m.total_keyspace()),
            Ok(Some(10))
        );
        assert_eq!(
            MaskSpec::parse("", "?s", 0).map(|m| m.total_keyspace()),
            Ok(Some(33))
        );
        assert_eq!(
            MaskSpec::parse("", "?a", 0).map(|m| m.total_keyspace()),
            Ok(Some(95))
        );
        assert_eq!(
            MaskSpec::parse("abca", "?c?c", 0).map(|m| m.total_keyspace()),
            Ok(Some(9))
        );
        assert_eq!(
            MaskSpec::parse("", "??x", 0).map(|m| {
                let mut buf = String::new();
                let ok = m.candidate_at(0, &mut buf);
                (m.total_keyspace(), ok, buf)
            }),
            Ok((Some(1), true, "?x".to_owned()))
        );

        // Errors.
        assert!(MaskSpec::parse("", "?l?", 0).is_err());
        assert!(MaskSpec::parse("", "?z", 0).is_err());
        assert!(MaskSpec::parse("", "?c", 0).is_err());
        assert!(MaskSpec::parse("", "?l?l?l", 2).is_err());
        assert!(MaskSpec::parse("abc", "", 0).is_err());
        assert!(MaskSpec::parse("abc", "", MAX_EMPTY_PATTERN_LEN + 1).is_err());

        // Empty pattern with default charset (36 chars) and max_length = 2 => 36 + 36^2.
        let default_mask = MaskSpec::parse("", "", 2);
        assert!(default_mask.is_ok());
        if let Ok(m) = default_mask {
            assert_eq!(m.total_keyspace(), Some(36 + 36 * 36));
            assert_eq!(m.total_keyspace_u64(), Some(36 + 36 * 36));
            assert!(m.describe().contains("1332"));
        }

        // Pattern with unicode literals and custom unicode charset.
        let uni = MaskSpec::parse("αβα", "é?c", 0);
        assert!(uni.is_ok());
        if let Ok(m) = uni {
            assert_eq!(m.total_keyspace(), Some(2));
            let mut buf = String::new();
            assert!(m.candidate_at(0, &mut buf));
            assert_eq!(buf, "éα");
            assert!(m.candidate_at(1, &mut buf));
            assert_eq!(buf, "éβ");
            assert!(!m.candidate_at(2, &mut buf));
        }
    }

    #[test]
    fn mask_bijectivity_explicit_and_multi_length() {
        // Explicit pattern with repeated custom charset chars must stay bijective.
        let mask = MaskSpec::parse("aba", "?c?d?c", 0);
        assert!(mask.is_ok());
        if let Ok(m) = mask {
            let total = m.total_keyspace().unwrap_or(0);
            assert_eq!(total, 2 * 10 * 2);
            let mut seen = HashSet::new();
            let mut buf = String::new();
            for idx in 0..total {
                assert!(m.candidate_at(idx, &mut buf));
                assert!(seen.insert(buf.clone()), "duplicate candidate: {buf}");
            }
            assert_eq!(seen.len() as u128, total);
            assert!(!m.candidate_at(total, &mut buf));
        }

        // Multi-length empty pattern: "ab" with max_length = 3 => 2 + 4 + 8 = 14.
        let brute = MaskSpec::parse("ab", "", 3);
        assert!(brute.is_ok());
        if let Ok(m) = brute {
            let total = m.total_keyspace().unwrap_or(0);
            assert_eq!(total, 14);
            let mut seen = HashSet::new();
            let mut buf = String::new();
            for idx in 0..total {
                assert!(m.candidate_at(idx, &mut buf));
                assert!(seen.insert(buf.clone()), "duplicate candidate: {buf}");
            }
            assert_eq!(seen.len() as u128, total);
            assert!(!m.candidate_at(total, &mut buf));
        }
    }

    #[test]
    fn mask_overflow_returns_none_cleanly() {
        // 95^20 > u128::MAX.
        let pattern = "?a".repeat(20);
        let mask = MaskSpec::parse("", &pattern, 0);
        assert!(mask.is_ok());
        if let Ok(m) = mask {
            assert_eq!(m.total_keyspace(), None);
            assert_eq!(m.total_keyspace_u64(), None);
            assert!(m.describe().contains("u128::MAX"));
            let mut buf = String::new();
            assert!(m.candidate_at(0, &mut buf));
            assert_eq!(buf.len(), 20);
        }
    }

    #[test]
    fn rule_chain_parses_and_chains_transforms() {
        let mut buf = String::new();
        let c1 = RuleChain::parse_rule_line("c sa4 so0 $! $1").unwrap();
        assert!(c1.apply("password", &mut buf));
        assert_eq!(buf, "P4ssw0rd!1");

        let c2 = RuleChain::parse_rule_line("r u").unwrap();
        assert!(c2.apply("hello", &mut buf));
        assert_eq!(buf, "OLLEH");

        let c3 = RuleChain::parse_rule_line("f").unwrap();
        assert!(c3.apply("abc", &mut buf));
        assert_eq!(buf, "abccba");

        let c4 = RuleChain::parse_rule_line("{").unwrap();
        assert!(c4.apply("abcd", &mut buf));
        assert_eq!(buf, "bcda");

        let c5 = RuleChain::parse_rule_line("}").unwrap();
        assert!(c5.apply("abcd", &mut buf));
        assert_eq!(buf, "dabc");

        let c6 = RuleChain::parse_rule_line("k").unwrap();
        assert!(c6.apply("abcd", &mut buf));
        assert_eq!(buf, "bacd");

        let c7 = RuleChain::parse_rule_line("K").unwrap();
        assert!(c7.apply("abcd", &mut buf));
        assert_eq!(buf, "abdc");

        let c8 = RuleChain::parse_rule_line("C").unwrap();
        assert!(c8.apply("password", &mut buf));
        assert_eq!(buf, "pASSWORD");

        let c9 = RuleChain::parse_rule_line("@s").unwrap();
        assert!(c9.apply("pass", &mut buf));
        assert_eq!(buf, "pa");

        let c10 = RuleChain::parse_rule_line("z2").unwrap();
        assert!(c10.apply("hi", &mut buf));
        assert_eq!(buf, "hhhi");

        let c11 = RuleChain::parse_rule_line("Z1").unwrap();
        assert!(c11.apply("hi", &mut buf));
        assert_eq!(buf, "hii");

        // Error cases.
        assert!(RuleChain::parse_rule_line("$").is_err());
        assert!(RuleChain::parse_rule_line("s").is_err());
        assert!(RuleChain::parse_rule_line("sa").is_err());
        assert!(RuleChain::parse_rule_line("?").is_err());
        assert!(RuleChain::parse_rule_line(&"l".repeat(MAX_RULE_OPS + 1)).is_err());

        // Deduplicated batch apply.
        let mut out = Vec::new();
        apply_rule_chains(
            "abc",
            &[
                RuleChain::parse_rule_line("l").unwrap(),
                RuleChain::parse_rule_line(":").unwrap(),
                RuleChain::parse_rule_line("u").unwrap(),
            ],
            &mut out,
        );
        assert_eq!(out, vec!["abc".to_string(), "ABC".to_string()]);
    }
}
