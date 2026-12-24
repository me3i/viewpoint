use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;

use crate::model::{Indicator, StringEncoding, StringHit};

static URL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)https?://[a-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,256}"#)
        .unwrap_or_else(|_| unreachable!("static regex"))
});
static EMAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,128}\.[A-Za-z]{2,16}\b")
        .unwrap_or_else(|_| unreachable!("static regex"))
});
static IPV4_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
        .unwrap_or_else(|_| unreachable!("static regex"))
});
static UNIX_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:/(?:etc|var|tmp|home|root|usr|opt|bin|proc|sys|dev)/[A-Za-z0-9._/-]{1,160})")
        .unwrap_or_else(|_| unreachable!("static regex"))
});
static WIN_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[A-Za-z]:\\[A-Za-z0-9._\\ -]{2,160}")
        .unwrap_or_else(|_| unreachable!("static regex"))
});
static SECRET_HINT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:password|passwd|secret|api[_-]?key|token|private[_-]?key|authorization|bearer)\s*[:=]\s*["']?[^\s"']{4,128}"#)
        .unwrap_or_else(|_| unreachable!("static regex"))
});
static FLAG_HINT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:CTF|FLAG|HTB|THM|PICOCTF)\{[^}\r\n]{2,128}\}")
        .unwrap_or_else(|_| unreachable!("static regex"))
});

/// Extracted strings result with total count observed before truncation.
#[derive(Debug, Default)]
pub struct StringExtraction {
    pub total_count: usize,
    pub hits: Vec<StringHit>,
    pub indicators: Vec<Indicator>,
}

/// Extract printable ASCII and UTF-16LE/BE strings (length >= `min_len`) and indicators.
#[must_use]
pub fn extract_strings(data: &[u8], min_len: usize, max_hits: usize) -> StringExtraction {
    extract_strings_with_limit(data, min_len, max_hits, 8 * 1024 * 1024).0
}

/// Extract ASCII and UTF-16 strings with an explicit byte limit for UTF-16 scanning.
/// Returns `(extraction, utf16_skipped)` so callers can report when the UTF-16 cap was hit.
#[must_use]
pub fn extract_strings_with_limit(
    data: &[u8],
    min_len: usize,
    max_hits: usize,
    max_utf16_bytes: usize,
) -> (StringExtraction, bool) {
    let min_len = min_len.max(4);
    let mut hits = Vec::new();
    let mut total_count = 0usize;

    // ASCII scan
    let mut start: Option<usize> = None;
    for (i, &b) in data.iter().enumerate() {
        let printable = (0x20..=0x7e).contains(&b) || b == b'\t';
        if printable {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take()
            && i - s >= min_len
        {
            total_count += 1;
            if hits.len() < max_hits {
                let end = i.min(s + 512);
                let value = String::from_utf8_lossy(&data[s..end]).into_owned();
                hits.push(StringHit {
                    offset: s as u64,
                    encoding: StringEncoding::Ascii,
                    value,
                });
            }
        }
    }
    if let Some(s) = start
        && data.len() - s >= min_len
    {
        total_count += 1;
        if hits.len() < max_hits {
            let end = data.len().min(s + 512);
            hits.push(StringHit {
                offset: s as u64,
                encoding: StringEncoding::Ascii,
                value: String::from_utf8_lossy(&data[s..end]).into_owned(),
            });
        }
    }

    // UTF-16LE/BE scan (bounded by caller's limit to stay fast; report if skipped)
    let utf16_skipped = data.len() > max_utf16_bytes;
    if !utf16_skipped {
        scan_utf16(
            data,
            true,
            min_len.max(5),
            max_hits,
            &mut hits,
            &mut total_count,
        );
        scan_utf16(
            data,
            false,
            min_len.max(5),
            max_hits,
            &mut hits,
            &mut total_count,
        );
    }

    let indicators = extract_indicators(&hits, 200);

    (
        StringExtraction {
            total_count,
            hits,
            indicators,
        },
        utf16_skipped,
    )
}

fn scan_utf16(
    data: &[u8],
    little_endian: bool,
    min_len: usize,
    max_hits: usize,
    hits: &mut Vec<StringHit>,
    total_count: &mut usize,
) {
    let mut i = 0usize;
    let encoding = if little_endian {
        StringEncoding::Utf16Le
    } else {
        StringEncoding::Utf16Be
    };
    while i + 1 < data.len() {
        let mut chars = Vec::new();
        let start = i;
        while i + 1 < data.len() && chars.len() < 256 {
            let (lo, hi) = if little_endian {
                (data[i], data[i + 1])
            } else {
                (data[i + 1], data[i])
            };
            if hi == 0 && (0x20..=0x7e).contains(&lo) {
                chars.push(lo as char);
                i += 2;
            } else {
                break;
            }
        }
        if chars.len() >= min_len {
            *total_count += 1;
            if hits.len() < max_hits {
                hits.push(StringHit {
                    offset: start as u64,
                    encoding,
                    value: chars.into_iter().collect(),
                });
            }
        } else {
            i = start + 1;
        }
    }
}

/// Extract structured indicators from discovered string hits.
#[must_use]
pub fn extract_indicators(hits: &[StringHit], max_indicators: usize) -> Vec<Indicator> {
    let mut out = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();

    let patterns: [(&str, &Regex); 7] = [
        ("url", &URL_RE),
        ("email", &EMAIL_RE),
        ("ipv4", &IPV4_RE),
        ("unix_path", &UNIX_PATH_RE),
        ("windows_path", &WIN_PATH_RE),
        ("secret_hint", &SECRET_HINT_RE),
        ("flag_pattern", &FLAG_HINT_RE),
    ];

    for hit in hits {
        if out.len() >= max_indicators {
            break;
        }
        for (kind, re) in patterns {
            for m in re.find_iter(&hit.value) {
                if out.len() >= max_indicators {
                    return out;
                }
                let val = m.as_str().to_string();
                let key = (kind.to_string(), val.clone());
                if seen.insert(key) {
                    out.push(Indicator {
                        kind: kind.to_string(),
                        value: val,
                        offset: Some(hit.offset + m.start() as u64),
                    });
                }
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_ascii_utf16_and_indicators() {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"\x00\x01hello https://example.com/test\x00");
        buf.extend_from_slice(b"password=supersecret\x00");
        buf.extend_from_slice(b"FLAG{viewpoint_works}\x00");
        for b in b"WIDE_MARKER" {
            buf.push(*b);
            buf.push(0);
        }
        let res = extract_strings(&buf, 4, 100);
        assert!(res.hits.iter().any(|h| h.value.contains("example.com")));
        assert!(res.hits.iter().any(|h| h.value == "WIDE_MARKER"));
        assert!(res.indicators.iter().any(|i| i.kind == "url"));
        assert!(res.indicators.iter().any(|i| i.kind == "secret_hint"));
        assert!(res.indicators.iter().any(|i| i.kind == "flag_pattern"));
    }

    #[test]
    fn empty_input_returns_empty() {
        let res = extract_strings(b"", 4, 100);
        assert_eq!(res.total_count, 0);
        assert!(res.hits.is_empty());
        assert!(res.indicators.is_empty());
    }

    #[test]
    fn extracts_utf16be_and_odd_aligned_utf16le() {
        let mut buf = vec![0xAA]; // odd alignment offset = 1
        for b in b"ODD_LE" {
            buf.push(*b);
            buf.push(0);
        }
        buf.extend_from_slice(&[0xBB, 0xCC]);
        for b in b"BE_TEXT" {
            buf.push(0);
            buf.push(*b);
        }
        let res = extract_strings(&buf, 4, 100);
        assert!(
            res.hits
                .iter()
                .any(|h| h.encoding == StringEncoding::Utf16Le && h.value == "ODD_LE")
        );
        assert!(
            res.hits
                .iter()
                .any(|h| h.encoding == StringEncoding::Utf16Be && h.value == "BE_TEXT")
        );
    }
}
