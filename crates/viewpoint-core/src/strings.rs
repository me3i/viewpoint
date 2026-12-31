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
static IPV6_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)[0-9a-f:]{3,39}(?:%[a-z0-9._-]+)?")
        .unwrap_or_else(|_| unreachable!("static regex"))
});
static WIN_SID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bS-1-\d+(?:-\d+){1,14}\b").unwrap_or_else(|_| unreachable!("static regex"))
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
static FLAG_WORD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b([A-Za-z][A-Za-z0-9_]{1,23})\{([^}\r\n{]{3,128})\}")
        .unwrap_or_else(|_| unreachable!("static regex"))
});

const EXCLUDED_FLAG_PREFIXES: &[&str] = &[
    "if",
    "else",
    "for",
    "while",
    "loop",
    "match",
    "switch",
    "case",
    "catch",
    "finally",
    "try",
    "fn",
    "def",
    "func",
    "function",
    "class",
    "struct",
    "enum",
    "impl",
    "trait",
    "mod",
    "pub",
    "let",
    "var",
    "const",
    "return",
    "nruter",
    "xam",
    "import",
    "from",
    "export",
    "type",
    "interface",
    "namespace",
    "package",
    "with",
    "async",
    "await",
    "yield",
    "do",
    "begin",
    "end",
    "printf",
    "format",
    "println",
    "eprintln",
    "write",
    "writeln",
    "panic",
    "assert",
    "macro",
    "rule",
    "media",
    "keyframes",
    "supports",
    "layer",
    "scope",
    "font",
    "style",
    "script",
    "body",
    "html",
    "div",
    "span",
    "main",
    "init",
    "new",
    "get",
    "set",
    "del",
    "map",
    "dict",
    "json",
    "data",
    "item",
    "obj",
    "req",
    "res",
    "err",
    "ctx",
    "cfg",
    "env",
    "val",
    "str",
    "int",
    "fmt",
    "re",
    "os",
    "io",
    "fs",
    "path",
    "url",
    "http",
    "rgb",
    "rgba",
    "hsl",
    "hsla",
    "calc",
    "textbf",
    "textit",
    "emph",
    "section",
    "subsection",
    "ref",
    "cite",
    "label",
    "frac",
    "sqrt",
    "text",
    "mathrm",
    "mathbf",
    "include",
    "require",
    "define",
    "lambda",
    "select",
    "where",
    "insert",
    "update",
    "delete",
    "create",
    "table",
    "index",
    "union",
    "join",
    "group",
    "order",
    "having",
    "limit",
    "offset",
    "default",
    "static",
    "public",
    "private",
    "protected",
    "abstract",
    "virtual",
    "override",
    "extern",
    "unsafe",
    "move",
    "box",
    "vec",
    "option",
    "result",
    "some",
    "none",
    "ok",
    "true",
    "false",
    "null",
    "undefined",
    "nan",
    "inf",
    "typedef",
    "sizeof",
    "typeof",
    "instanceof",
    "throw",
    "throws",
    "extends",
    "implements",
    "super",
    "this",
    "self",
    "crate",
    "inline",
    "mut",
    "dyn",
    "use",
    "as",
    "in",
    "is",
    "not",
    "and",
    "or",
    "xor",
    "byte",
    "char",
    "bool",
    "void",
    "auto",
    "long",
    "short",
    "float",
    "double",
    "signed",
    "unsigned",
    "register",
    "volatile",
    "constexpr",
    "template",
    "typename",
    "operator",
    "friend",
    "using",
    "mutable",
    "explicit",
    "noexcept",
    "header",
    "footer",
    "config",
    "params",
    "args",
    "props",
    "state",
    "options",
    "payload",
    "response",
    "request",
    "schema",
    "query",
    "value",
    "entry",
    "node",
    "error",
];

const KNOWN_CTF_FLAG_PREFIXES: &[&str] = &[
    "flag",
    "ctf",
    "thm",
    "htb",
    "picoctf",
    "tryhackme",
    "hackthebox",
    "ductf",
    "bctf",
    "sctf",
    "actf",
    "pctf",
    "gctf",
    "nctf",
    "ictf",
    "uactf",
    "lactf",
    "corctf",
    "utflag",
    "tjctf",
    "bcctf",
    "sunctf",
    "shctf",
    "wctf",
    "dvctf",
    "csaw",
    "seccon",
    "defcon",
    "flare",
    "cyber",
    "sec",
];

fn is_plausible_unknown_prefix(prefix: &str) -> bool {
    if prefix.len() < 3 {
        return false;
    }
    let has_upper = prefix.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = prefix.bytes().any(|b| b.is_ascii_lowercase());
    let has_digit = prefix.bytes().any(|b| b.is_ascii_digit());
    // Reject random binary mixed-case+digit short tokens like `JfI`, `w7F`, `F1D`, `Elq`.
    if has_upper && has_lower && prefix.len() <= 5 {
        return false;
    }
    if has_digit && prefix.len() <= 4 {
        return false;
    }
    // Reject pure lowercase consonant-only random prefixes (e.g. `chjmrx`, `nqxzwy`, `kcm`, `lfp`).
    if prefix.bytes().all(|b| b.is_ascii_lowercase())
        && !prefix
            .bytes()
            .any(|b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u' | b'y'))
    {
        return false;
    }
    true
}

/// Returns `true` when `candidate` looks like a genuine `WORD{...}` CTF flag
/// rather than ordinary code, CSS, LaTeX, JSON, or random binary noise.
#[must_use]
pub fn is_valid_flag_token(candidate: &str) -> bool {
    let Some((prefix, rest)) = candidate.split_once('{') else {
        return false;
    };
    let Some(inner) = rest.strip_suffix('}') else {
        return false;
    };
    if prefix.len() < 2 || prefix.len() > 24 {
        return false;
    }
    let mut p_chars = prefix.chars();
    if !p_chars.next().is_some_and(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    if !p_chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return false;
    }
    let prefix_lc = prefix.to_ascii_lowercase();
    if EXCLUDED_FLAG_PREFIXES.contains(&prefix_lc.as_str()) {
        return false;
    }
    let is_known = KNOWN_CTF_FLAG_PREFIXES.contains(&prefix_lc.as_str());
    if !is_known && !is_plausible_unknown_prefix(prefix) {
        return false;
    }
    is_valid_flag_body(inner, is_known)
}

fn is_valid_flag_body(inner: &str, is_known_prefix: bool) -> bool {
    if inner.len() < 3 || inner.len() > 128 {
        return false;
    }
    // Reject leading/trailing whitespace inside braces (typical of code/JSON blocks).
    if inner.starts_with(char::is_whitespace) || inner.ends_with(char::is_whitespace) {
        return false;
    }
    // Must contain at least one ASCII alphanumeric character.
    if !inner.chars().any(|c| c.is_ascii_alphanumeric()) {
        return false;
    }
    // Reject characters & patterns strongly indicative of JSON, code, CSS, markup, or binary noise.
    if inner.chars().any(|c| {
        matches!(
            c,
            '{' | '}' | '\n' | '\r' | '\t' | '"' | ';' | '\'' | '<' | '>' | '`' | '|'
        )
    }) {
        return false;
    }
    // Reject reversed `else{...}` fragments (e.g. `rav{esle}`, `UWD73iiuY{esle}`).
    if inner.eq_ignore_ascii_case("esle") {
        return false;
    }
    for bad in ["=>", "->", "==", "!=", "&&", "||", "//", "/*", ", "] {
        if inner.contains(bad) {
            return false;
        }
    }
    // Reject JSON/object/CSS key:value syntax (e.g., `foo{key:val}` or `foo{a: 1}`).
    if inner.contains(':') {
        return false;
    }
    // Reject assignments/calls/tuples typical of code snippets.
    if inner.contains(" = ") || inner.contains('(') || inner.contains(')') {
        return false;
    }
    // Reject pure placeholder ellipses/dashes like `foo{...}`.
    if inner.chars().all(|c| matches!(c, '.' | '-' | '_')) {
        return false;
    }
    // For unknown prefixes, require a clean flag body to avoid random compressed/binary noise.
    if !is_known_prefix {
        if inner.len() < 4 {
            return false;
        }
        if inner.bytes().any(|b| {
            !matches!(
                b,
                b'A'..=b'Z'
                    | b'a'..=b'z'
                    | b'0'..=b'9'
                    | b'_'
                    | b'-'
                    | b'!'
                    | b'@'
                    | b'.'
                    | b'?'
                    | b'='
                    | b'+'
                    | b' '
            )
        }) {
            return false;
        }
        // Reject long pure-lowercase consonant runs typical of Caesar-shifted/random binary text
        // (e.g. `mis{zvqkhioroiglmkflwzkaj}`).
        if inner.len() >= 10 && inner.bytes().all(|b| b.is_ascii_lowercase()) {
            let mut max_cons = 0usize;
            let mut cur_cons = 0usize;
            for &b in inner.as_bytes() {
                if matches!(b, b'a' | b'e' | b'i' | b'o' | b'u' | b'y') {
                    cur_cons = 0;
                } else {
                    cur_cons += 1;
                    if cur_cons > max_cons {
                        max_cons = cur_cons;
                    }
                }
            }
            if max_cons >= 7 {
                return false;
            }
        }
    }
    true
}

/// Find unique `WORD{...}` flag tokens in `text`, filtering out ordinary code and JSON.
#[must_use]
pub fn find_flags(text: &str) -> Vec<String> {
    find_flags_with_offsets(text)
        .into_iter()
        .map(|(_, v)| v)
        .collect()
}

/// Find unique `(byte_offset, token)` flag matches in `text`.
fn find_flags_with_offsets(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for caps in FLAG_WORD_RE.captures_iter(text) {
        let Some(full) = caps.get(0) else {
            continue;
        };
        let start = full.start();
        // Skip if immediately preceded by member/path/template sigils (e.g., `obj.fn{x}`, `${x}`, `#{x}`).
        if start > 0 {
            let prev = text[..start].chars().next_back();
            if matches!(prev, Some('.' | '/' | '\\' | '$' | '@' | '#' | ':')) {
                continue;
            }
        }
        let token = full.as_str();
        if is_valid_flag_token(token) && seen.insert(token.to_string()) {
            out.push((start, token.to_string()));
        }
    }
    out
}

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
    const MAX_INDICATORS: usize = 200;
    let min_len = min_len.max(4);
    let mut hits = Vec::new();
    let mut total_count = 0usize;
    let mut indicators = Vec::new();
    let mut seen_indicators: HashSet<(String, String)> = HashSet::new();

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
            let end = i.min(s + 512);
            if hits.len() < max_hits || indicators.len() < MAX_INDICATORS {
                let value = String::from_utf8_lossy(&data[s..end]).into_owned();
                if indicators.len() < MAX_INDICATORS {
                    extract_indicators_from_slice(
                        s as u64,
                        StringEncoding::Ascii,
                        &value,
                        MAX_INDICATORS,
                        &mut seen_indicators,
                        &mut indicators,
                    );
                }
                if hits.len() < max_hits {
                    hits.push(StringHit {
                        offset: s as u64,
                        encoding: StringEncoding::Ascii,
                        value,
                    });
                }
            }
        }
    }
    if let Some(s) = start
        && data.len() - s >= min_len
    {
        total_count += 1;
        let end = data.len().min(s + 512);
        if hits.len() < max_hits || indicators.len() < MAX_INDICATORS {
            let value = String::from_utf8_lossy(&data[s..end]).into_owned();
            if indicators.len() < MAX_INDICATORS {
                extract_indicators_from_slice(
                    s as u64,
                    StringEncoding::Ascii,
                    &value,
                    MAX_INDICATORS,
                    &mut seen_indicators,
                    &mut indicators,
                );
            }
            if hits.len() < max_hits {
                hits.push(StringHit {
                    offset: s as u64,
                    encoding: StringEncoding::Ascii,
                    value,
                });
            }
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
            MAX_INDICATORS,
            &mut hits,
            &mut total_count,
            &mut seen_indicators,
            &mut indicators,
        );
        scan_utf16(
            data,
            false,
            min_len.max(5),
            max_hits,
            MAX_INDICATORS,
            &mut hits,
            &mut total_count,
            &mut seen_indicators,
            &mut indicators,
        );
    }

    (
        StringExtraction {
            total_count,
            hits,
            indicators,
        },
        utf16_skipped,
    )
}

#[allow(clippy::too_many_arguments)]
fn scan_utf16(
    data: &[u8],
    little_endian: bool,
    min_len: usize,
    max_hits: usize,
    max_indicators: usize,
    hits: &mut Vec<StringHit>,
    total_count: &mut usize,
    seen_indicators: &mut HashSet<(String, String)>,
    indicators: &mut Vec<Indicator>,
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
            if hits.len() < max_hits || indicators.len() < max_indicators {
                let value: String = chars.into_iter().collect();
                if indicators.len() < max_indicators {
                    extract_indicators_from_slice(
                        start as u64,
                        encoding,
                        &value,
                        max_indicators,
                        seen_indicators,
                        indicators,
                    );
                }
                if hits.len() < max_hits {
                    hits.push(StringHit {
                        offset: start as u64,
                        encoding,
                        value,
                    });
                }
            }
        } else {
            i = start + 1;
        }
    }
}

fn extract_indicators_from_slice(
    base_offset: u64,
    encoding: StringEncoding,
    value: &str,
    max_indicators: usize,
    seen: &mut HashSet<(String, String)>,
    out: &mut Vec<Indicator>,
) {
    let scale = match encoding {
        StringEncoding::Ascii => 1u64,
        StringEncoding::Utf16Le | StringEncoding::Utf16Be => 2u64,
    };
    let patterns: [(&str, &Regex); 8] = [
        ("url", &URL_RE),
        ("email", &EMAIL_RE),
        ("ipv4", &IPV4_RE),
        ("ipv6", &IPV6_RE),
        ("windows_sid", &WIN_SID_RE),
        ("unix_path", &UNIX_PATH_RE),
        ("windows_path", &WIN_PATH_RE),
        ("secret_hint", &SECRET_HINT_RE),
    ];

    for (kind, re) in patterns {
        for m in re.find_iter(value) {
            if out.len() >= max_indicators {
                return;
            }
            let val = m.as_str().to_string();
            if kind == "ipv6" && !is_valid_ipv6_indicator(value, m.start(), m.end(), &val) {
                continue;
            }
            if kind == "secret_hint" && is_placeholder_secret(&val) {
                continue;
            }
            let key = (kind.to_string(), val.clone());
            if seen.insert(key) {
                out.push(Indicator {
                    kind: kind.to_string(),
                    value: val,
                    offset: Some(base_offset + m.start() as u64 * scale),
                });
            }
        }
    }
    for (rel_off, val) in find_flags_with_offsets(value) {
        if out.len() >= max_indicators {
            return;
        }
        let key = ("flag_pattern".to_string(), val.clone());
        if seen.insert(key) {
            out.push(Indicator {
                kind: "flag_pattern".to_string(),
                value: val,
                offset: Some(base_offset + rel_off as u64 * scale),
            });
        }
    }
}

fn is_valid_ipv6_indicator(full: &str, start: usize, end: usize, candidate: &str) -> bool {
    // Reject matches glued to preceding/trailing word characters (e.g. `foo2001:db8::1` or `::1bar`).
    if start > 0
        && full[..start]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == ':')
    {
        return false;
    }
    if end < full.len()
        && full[end..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == ':')
    {
        return false;
    }
    // Strip optional link-local zone suffix (e.g. `%eth0`).
    let bare = candidate.split('%').next().unwrap_or(candidate);
    if bare == "::" || bare.len() < 3 {
        return false;
    }
    let Ok(addr) = bare.parse::<std::net::Ipv6Addr>() else {
        return false;
    };
    // Avoid matching Rust path/namespace-like trailing colons (e.g. `a::`, `ff::`).
    if candidate.ends_with(':') && !addr.is_unspecified() {
        // Require at least 2 hex groups before trailing `::` (e.g. `fe80::` is still 1 group,
        // wait: `fe80::` IS valid link-local! Only reject non-link-local short `ab::`).
        let segs = addr.segments();
        let is_link_local = (segs[0] & 0xFFC0) == 0xFE80;
        let nonzero = segs.iter().filter(|&&s| s != 0).count();
        if !is_link_local && nonzero < 2 {
            return false;
        }
    }
    true
}

/// Return `true` when a `SECRET_HINT_RE` match is clearly a format template,
/// documentation marker, or placeholder rather than a real credential.
fn is_placeholder_secret(raw: &str) -> bool {
    let trimmed = raw.trim();
    let Some(sep_idx) = trimmed.find([':', '=']) else {
        return false;
    };
    let val = trimmed[sep_idx + 1..]
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\''));
    if val.is_empty() {
        return true;
    }
    let val_upper = val.to_ascii_uppercase();
    // GTK-Doc markers like `SECRET:CAPS`, `PASSWORD:CAPS`, `TOKEN:CAPS`.
    if val_upper == "CAPS" || val_upper.starts_with("CAPS:") {
        return true;
    }
    // Printf / template placeholders like `%s`, `%s4-HMAC-SHA256`, `{token}`, `<key>`, `${PWD}`.
    if val.contains("%s")
        || val.contains("%d")
        || val.contains("%u")
        || val.contains("%x")
        || val.contains("%p")
        || val.contains("%v")
        || val.contains("${")
        || (val.starts_with('<') && val.ends_with('>'))
        || (val.starts_with('{') && val.ends_with('}'))
        || val.contains("...")
    {
        return true;
    }
    // Auth scheme word with no credential token after it (e.g. "Authorization: Bearer").
    let val_lower = val.to_ascii_lowercase();
    matches!(
        val_lower.as_str(),
        "bearer"
            | "basic"
            | "digest"
            | "token"
            | "secret"
            | "password"
            | "passwd"
            | "placeholder"
            | "example"
            | "changeme"
            | "your_token"
            | "your-token"
            | "your_password"
            | "your-password"
            | "your_secret"
            | "your-secret"
            | "none"
            | "null"
            | "true"
            | "false"
            | "empty"
            | "todo"
            | "tbd"
            | "string"
            | "value"
            | "xxxx"
            | "****"
    )
}

/// Extract structured indicators from discovered string hits.
#[must_use]
pub fn extract_indicators(hits: &[StringHit], max_indicators: usize) -> Vec<Indicator> {
    let mut out = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();

    for hit in hits {
        if out.len() >= max_indicators {
            break;
        }
        extract_indicators_from_slice(
            hit.offset,
            hit.encoding,
            &hit.value,
            max_indicators,
            &mut seen,
            &mut out,
        );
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

    #[test]
    fn matches_word_brace_flags_without_matching_code_or_json() {
        let positives = [
            "CTFlearn{hello_world_123}",
            "picoCTF{s0m3_th1ng_c00l}",
            "FLAG{viewpoint_works}",
            "HTB{h4ck_th3_b0x}",
            "customCTF{space separated flag}",
            "SECCON{abc-def_456}",
        ];
        for p in positives {
            assert_eq!(find_flags(p), vec![p], "expected flag match for {p}");
        }

        let negatives = [
            r#"{"name": "alice", "id": 1}"#,
            r#"data{"key": "value"}"#,
            "if{return 1;}",
            "body{color:red}",
            "struct{a: i32, b: i32}",
            "main{return 0;}",
            "fn{let x = 1;}",
            "foo{ ... }",
            "foo{a, b, c}",
            "bar{x = 2}",
            "obj.method{arg}",
            "std::vec{123}",
            "${env_var}",
            "#{ruby_interp}",
            "placeholder{---}",
            "format{x: 10}",
            "func{call(x)}",
            "try{do_work()}",
        ];
        for n in negatives {
            assert!(
                find_flags(n).is_empty(),
                "did not expect flag match for {n:?}, got {:?}",
                find_flags(n)
            );
        }
    }

    #[test]
    fn utf16_indicator_offsets_are_multiplied_by_two() {
        let mut buf = vec![0u8; 4]; // start at byte offset 4
        for b in b"xx FLAG{wide_off} yy" {
            buf.push(*b);
            buf.push(0);
        }
        let res = extract_strings(&buf, 4, 100);
        let flag = res
            .indicators
            .iter()
            .find(|i| i.kind == "flag_pattern" && i.value == "FLAG{wide_off}")
            .expect("expected utf16 flag indicator");
        // "xx " is 3 UTF-16 chars = 6 bytes -> offset 4 + 6 = 10
        assert_eq!(flag.offset, Some(10));
    }

    #[test]
    fn extracts_indicators_past_max_hits() {
        let mut buf = Vec::new();
        for i in 0..10 {
            buf.extend_from_slice(format!("noise_string_{i:02}\x00").as_bytes());
        }
        buf.extend_from_slice(b"FLAG{after_max_hits}\x00");
        let res = extract_strings(&buf, 4, 3);
        assert_eq!(res.hits.len(), 3);
        assert!(
            res.indicators
                .iter()
                .any(|i| i.kind == "flag_pattern" && i.value == "FLAG{after_max_hits}")
        );
    }

    #[test]
    fn ignores_placeholder_and_doc_secret_hints_but_keeps_real_ones() {
        let clean = b"Authorization: Bearer\nAuthorization: %s4-HMAC-SHA256\nSECRET:CAPS\nPASSWORD:CAPS\nTOKEN:CAPS\npassword=placeholder\napi_key=<your-key>\n";
        let res_clean = extract_strings(clean, 4, 100);
        let clean_secrets: Vec<_> = res_clean
            .indicators
            .iter()
            .filter(|i| i.kind == "secret_hint")
            .collect();
        assert!(
            clean_secrets.is_empty(),
            "expected no secret hints for placeholders, got: {clean_secrets:?}"
        );

        let harmful = b"password=MyRealSecretPass99\napi_key=sk_live_1234567890abcdef\n";
        let res_harmful = extract_strings(harmful, 4, 100);
        let harmful_secrets: Vec<_> = res_harmful
            .indicators
            .iter()
            .filter(|i| i.kind == "secret_hint")
            .collect();
        assert!(
            harmful_secrets.len() >= 2,
            "expected real secrets to still be detected, got: {harmful_secrets:?}"
        );
    }

    #[test]
    fn extracts_ipv6_including_link_local_and_windows_sids_with_offsets() {
        let payload = b"host fe80::1a2b:3c4d:5e6f:7890%eth0 -> 2001:db8::42 sid=S-1-5-21-3623811015-3361044348-30300820-1013 sys=S-1-5-18\x00";
        let res = extract_strings(payload, 4, 100);
        let ipv6s: Vec<_> = res.indicators.iter().filter(|i| i.kind == "ipv6").collect();
        assert!(
            ipv6s
                .iter()
                .any(|i| i.value == "fe80::1a2b:3c4d:5e6f:7890%eth0"),
            "expected link-local IPv6, got: {ipv6s:?}"
        );
        assert!(
            ipv6s.iter().any(|i| i.value == "2001:db8::42"),
            "expected global IPv6, got: {ipv6s:?}"
        );
        let sids: Vec<_> = res
            .indicators
            .iter()
            .filter(|i| i.kind == "windows_sid")
            .collect();
        assert!(
            sids.iter().any(
                |i| i.value == "S-1-5-21-3623811015-3361044348-30300820-1013"
                    && i.offset == Some(56)
            ),
            "expected user SID with exact offset 56, got: {sids:?}"
        );
        assert!(
            sids.iter().any(|i| i.value == "S-1-5-18"),
            "expected SYSTEM SID, got: {sids:?}"
        );
    }
}
