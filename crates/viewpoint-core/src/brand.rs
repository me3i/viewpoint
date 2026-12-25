//! Shared branding, width-aware ASCII banners, symbols, display helpers, and v1.1 color palette.

use std::env;

use crate::model::Severity;

/// Crimson border & X-mark color (`#C0303A`).
pub const CRIMSON_RGB: (u8, u8, u8) = (0xC0, 0x30, 0x3A);

/// Closest distinct xterm-256 color index to crimson `#C0303A`.
pub const CRIMSON_256: u8 = 124;

/// Danger text bright red color (`#FF4D4D`).
pub const DANGER_RED_RGB: (u8, u8, u8) = (0xFF, 0x4D, 0x4D);

/// Closest xterm-256 color index to `#FF4D4D` (`#ff5f5f`).
pub const DANGER_RED_256: u8 = 203;

/// Blush pink branding & accent color (`#F4A7B9`).
pub const BLUSH_PINK_RGB: (u8, u8, u8) = (0xF4, 0xA7, 0xB9);

/// Closest xterm-256 color index to blush pink `#F4A7B9` (`#ffafaf`).
pub const BLUSH_PINK_256: u8 = 217;

/// Blush-pink-to-white gradient stops for the wordmark (RGB).
pub const WORDMARK_GRADIENT_RGB: [(u8, u8, u8); 6] = [
    (0xF4, 0xA7, 0xB9), // row 0: #F4A7B9 blush pink
    (0xF6, 0xB9, 0xC7), // row 1
    (0xF8, 0xCA, 0xD5), // row 2
    (0xFA, 0xDC, 0xE3), // row 3
    (0xFD, 0xED, 0xF1), // row 4
    (0xFF, 0xFF, 0xFF), // row 5: #FFFFFF white
];

/// Blush-pink-to-white gradient stops for the wordmark (xterm-256).
pub const WORDMARK_GRADIENT_256: [u8; 6] = [217, 218, 224, 225, 230, 231];

/// Tagline displayed alongside the VIEWPOINT banner.
pub const TAGLINE: &str = "THE OMNISCIENT EYE";

/// Concise disclaimer required alongside verdicts.
pub const NOT_AN_ANTIVIRUS: &str = "Static check only, not an antivirus.";

/// Detected terminal color capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorSupport {
    None,
    Ansi16,
    Ansi256,
    TrueColor,
}

impl ColorSupport {
    /// Detect terminal color support from environment variables and TTY status.
    /// Always returns `None` when not on a TTY or when `NO_COLOR` is set.
    #[must_use]
    pub fn detect(is_tty: bool) -> Self {
        Self::detect_from_env(
            is_tty,
            env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()),
            env::var("COLORTERM").ok().as_deref(),
            env::var("TERM").ok().as_deref(),
        )
    }

    /// Pure helper for testing color fallback detection deterministically.
    #[must_use]
    pub fn detect_from_env(
        is_tty: bool,
        no_color: bool,
        colorterm: Option<&str>,
        term: Option<&str>,
    ) -> Self {
        if !is_tty || no_color {
            return Self::None;
        }
        let term_lc = term.unwrap_or("").to_ascii_lowercase();
        if term_lc == "dumb" {
            return Self::None;
        }
        let ct_lc = colorterm.unwrap_or("").to_ascii_lowercase();
        if ct_lc.contains("truecolor") || ct_lc.contains("24bit") {
            return Self::TrueColor;
        }
        if term_lc.contains("256color")
            || term_lc.contains("kitty")
            || term_lc.contains("alacritty")
            || term_lc.contains("wezterm")
            || term_lc.contains("ghostty")
        {
            return Self::Ansi256;
        }
        Self::Ansi16
    }

    #[must_use]
    pub fn enabled(self) -> bool {
        self != Self::None
    }
}

/// ANSI escape sequence bundle derived from `ColorSupport`.
#[derive(Debug, Clone, Copy)]
pub struct ThemeAnsi {
    pub crimson: &'static str,
    pub accent: &'static str,
    pub accent_bold: &'static str,
    pub accent_bg: &'static str,
    pub white: &'static str,
    pub red: &'static str,
    pub yellow: &'static str,
    pub green: &'static str,
    pub dim: &'static str,
    pub reset: &'static str,
    pub wordmark_gradient: [&'static str; 6],
}

impl ThemeAnsi {
    #[must_use]
    pub fn for_support(support: ColorSupport) -> Self {
        match support {
            ColorSupport::None => Self {
                crimson: "",
                accent: "",
                accent_bold: "",
                accent_bg: "",
                white: "",
                red: "",
                yellow: "",
                green: "",
                dim: "",
                reset: "",
                wordmark_gradient: [""; 6],
            },
            ColorSupport::Ansi16 => Self {
                crimson: "\x1b[31m",
                accent: "\x1b[95m",
                accent_bold: "\x1b[1;95m",
                accent_bg: "\x1b[1;30;105m",
                white: "\x1b[97m",
                red: "\x1b[1;91m",
                yellow: "\x1b[1;33m",
                green: "\x1b[1;32m",
                dim: "\x1b[2;37m",
                reset: "\x1b[0m",
                wordmark_gradient: [
                    "\x1b[95m", "\x1b[95m", "\x1b[95m", "\x1b[97m", "\x1b[97m", "\x1b[97m",
                ],
            },
            ColorSupport::Ansi256 => Self {
                crimson: "\x1b[38;5;124m",
                accent: "\x1b[38;5;217m",
                accent_bold: "\x1b[1;38;5;217m",
                accent_bg: "\x1b[1;30;48;5;217m",
                white: "\x1b[97m",
                red: "\x1b[1;38;5;203m",
                yellow: "\x1b[1;33m",
                green: "\x1b[1;32m",
                dim: "\x1b[2;37m",
                reset: "\x1b[0m",
                wordmark_gradient: [
                    "\x1b[38;5;217m",
                    "\x1b[38;5;218m",
                    "\x1b[38;5;224m",
                    "\x1b[38;5;225m",
                    "\x1b[38;5;230m",
                    "\x1b[38;5;231m",
                ],
            },
            ColorSupport::TrueColor => Self {
                crimson: "\x1b[38;2;192;48;58m",
                accent: "\x1b[38;2;244;167;185m",
                accent_bold: "\x1b[1;38;2;244;167;185m",
                accent_bg: "\x1b[1;30;48;2;244;167;185m",
                white: "\x1b[97m",
                red: "\x1b[1;38;2;255;77;77m",
                yellow: "\x1b[1;33m",
                green: "\x1b[1;32m",
                dim: "\x1b[2;37m",
                reset: "\x1b[0m",
                wordmark_gradient: [
                    "\x1b[38;2;244;167;185m",
                    "\x1b[38;2;246;185;199m",
                    "\x1b[38;2;248;202;213m",
                    "\x1b[38;2;250;220;227m",
                    "\x1b[38;2;253;237;241m",
                    "\x1b[38;2;255;255;255m",
                ],
            },
        }
    }
}

/// Banner layout tier selected from available terminal width.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BannerTier {
    /// Razor Diamond-Eye X mark + full block VIEWPOINT + THE OMNISCIENT EYE (width >= 71).
    Full,
    /// Razor Diamond-Eye X mark + compact ASCII VIEWPOINT + THE OMNISCIENT EYE (width 50..=70).
    Compact,
    /// Single-line branding (width < 50).
    Plain,
}

impl BannerTier {
    #[must_use]
    pub fn for_width(width: usize) -> Self {
        if width >= 71 {
            Self::Full
        } else if width >= 50 {
            Self::Compact
        } else {
            Self::Plain
        }
    }
}

/// Razor Diamond-Eye X mark for the Full banner (centered above 69-col wordmark).
pub const BANNER_FULL_X: [&str; 5] = [
    "                           ▀▜█▙       ▟█▛▀",
    "                             ▀▜█▙   ▟█▛▀",
    "                                ▟▀█▀▙",
    "                             ▄▟█▛   ▜█▙▄",
    "                           ▄▟█▛       ▜█▙▄",
];

/// Full block-letter VIEWPOINT wordmark (exact 69-col max width).
pub const BANNER_FULL_WORDMARK: [&str; 6] = [
    "██╗   ██╗██╗███████╗██╗    ██╗██████╗  ██████╗ ██╗███╗   ██╗████████╗",
    "██║   ██║██║██╔════╝██║    ██║██╔══██╗██╔═══██╗██║████╗  ██║╚══██╔══╝",
    "██║   ██║██║█████╗  ██║ █╗ ██║██████╔╝██║   ██║██║██╔██╗ ██║   ██║",
    "╚██╗ ██╔╝██║██╔══╝  ██║███╗██║██╔═══╝ ██║   ██║██║██║╚██╗██║   ██║",
    " ╚████╔╝ ██║███████╗╚███╔███╔╝██║     ╚██████╔╝██║██║ ╚████║   ██║",
    "  ╚═══╝  ╚═╝╚══════╝ ╚══╝╚══╝ ╚═╝      ╚═════╝ ╚═╝╚═╝  ╚═══╝   ╚═╝",
];

/// Full tagline line (centered above/below 69-col wordmark).
pub const BANNER_FULL_TAGLINE: &str = "                 T H E   O M N I S C I E N T   E Y E";

/// Complete Full banner (13 lines, max line width 69 chars).
pub const BANNER_FULL: [&str; 13] = [
    BANNER_FULL_X[0],
    BANNER_FULL_X[1],
    BANNER_FULL_X[2],
    BANNER_FULL_X[3],
    BANNER_FULL_X[4],
    "",
    BANNER_FULL_WORDMARK[0],
    BANNER_FULL_WORDMARK[1],
    BANNER_FULL_WORDMARK[2],
    BANNER_FULL_WORDMARK[3],
    BANNER_FULL_WORDMARK[4],
    BANNER_FULL_WORDMARK[5],
    BANNER_FULL_TAGLINE,
];

/// Razor Diamond-Eye X mark for the Compact banner (centered above 48-col wordmark).
pub const BANNER_COMPACT_X: [&str; 5] = [
    "                ▀▜█▙       ▟█▛▀",
    "                  ▀▜█▙   ▟█▛▀",
    "                     ▟▀█▀▙",
    "                  ▄▟█▛   ▜█▙▄",
    "                ▄▟█▛       ▜█▙▄",
];

/// Compact ASCII VIEWPOINT wordmark (exact 48-col max width).
pub const BANNER_COMPACT_WORDMARK: [&str; 4] = [
    r"__   _____ _____      _____  ___ ___ _  _ _____",
    r"\ \ / /_ _| __\ \    / / _ \/ _ \_ _| \| |_   _|",
    r" \ V / | || _| \ \/\/ /|  _/ (_) | || .` | | |",
    r"  \_/ |___|___| \_/\_/ |_|  \___/___|_|\_| |_|",
];

/// Compact tagline line (centered under 48-col wordmark).
pub const BANNER_COMPACT_TAGLINE: &str = "      T H E   O M N I S C I E N T   E Y E";

/// Complete Compact banner (11 lines, max line width 48 chars).
pub const BANNER_COMPACT: [&str; 11] = [
    BANNER_COMPACT_X[0],
    BANNER_COMPACT_X[1],
    BANNER_COMPACT_X[2],
    BANNER_COMPACT_X[3],
    BANNER_COMPACT_X[4],
    "",
    BANNER_COMPACT_WORDMARK[0],
    BANNER_COMPACT_WORDMARK[1],
    BANNER_COMPACT_WORDMARK[2],
    BANNER_COMPACT_WORDMARK[3],
    BANNER_COMPACT_TAGLINE,
];

/// Single-line header branding used by CLI file scans and narrow terminals (< 50 cols).
pub const BANNER_PLAIN: &str = "[X] VIEWPOINT // THE OMNISCIENT EYE";

/// Return banner lines appropriate for the given terminal column width.
#[must_use]
pub fn banner_lines(width: usize) -> Vec<&'static str> {
    match BannerTier::for_width(width) {
        BannerTier::Full => BANNER_FULL.to_vec(),
        BannerTier::Compact => BANNER_COMPACT.to_vec(),
        BannerTier::Plain => vec![BANNER_PLAIN],
    }
}

/// Role of a line within a banner for semantic coloring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BannerLineRole {
    XMark,
    Blank,
    Wordmark(usize),
    Tagline,
    Plain,
}

/// Return banner lines paired with their semantic color role.
#[must_use]
pub fn styled_banner_lines(width: usize) -> Vec<(&'static str, BannerLineRole)> {
    match BannerTier::for_width(width) {
        BannerTier::Full => {
            let mut out = Vec::with_capacity(BANNER_FULL.len());
            for line in BANNER_FULL_X {
                out.push((line, BannerLineRole::XMark));
            }
            out.push(("", BannerLineRole::Blank));
            for (idx, line) in BANNER_FULL_WORDMARK.iter().enumerate() {
                out.push((line, BannerLineRole::Wordmark(idx)));
            }
            out.push((BANNER_FULL_TAGLINE, BannerLineRole::Tagline));
            out
        }
        BannerTier::Compact => {
            let mut out = Vec::with_capacity(BANNER_COMPACT.len());
            for line in BANNER_COMPACT_X {
                out.push((line, BannerLineRole::XMark));
            }
            out.push(("", BannerLineRole::Blank));
            for (idx, line) in BANNER_COMPACT_WORDMARK.iter().enumerate() {
                out.push((line, BannerLineRole::Wordmark(idx)));
            }
            out.push((BANNER_COMPACT_TAGLINE, BannerLineRole::Tagline));
            out
        }
        BannerTier::Plain => vec![(BANNER_PLAIN, BannerLineRole::Plain)],
    }
}

/// Non-color text symbol for a finding severity (`[!!]`, `[!]`, `[i]`).
#[must_use]
pub fn severity_symbol(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "[!!]",
        Severity::Medium => "[!]",
        Severity::Low | Severity::Info => "[i]",
    }
}

/// Display width of a string in terminal columns, skipping ANSI CSI escape sequences.
#[must_use]
pub fn display_width(s: &str) -> usize {
    let mut width = 0usize;
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for esc in chars.by_ref() {
                if ('@'..='~').contains(&esc) {
                    break;
                }
            }
            continue;
        }
        if !ch.is_control() {
            width += char_display_width(ch);
        }
    }
    width
}

fn char_display_width(ch: char) -> usize {
    let u = ch as u32;
    // Common zero-width combining / variation selectors.
    if matches!(u, 0x0300..=0x036F | 0x200B..=0x200F | 0xFE00..=0xFE0F) {
        return 0;
    }
    // Wide East Asian / Fullwidth / CJK blocks.
    if matches!(
        u,
        0x1100..=0x115F
            | 0x2E80..=0xA4CF
            | 0xAC00..=0xD7A3
            | 0xF900..=0xFAFF
            | 0xFE10..=0xFE19
            | 0xFE30..=0xFE6F
            | 0xFF00..=0xFF60
            | 0xFFE0..=0xFFE6
            | 0x20000..=0x2FFFD
            | 0x30000..=0x3FFFD
    ) {
        return 2;
    }
    1
}

/// Shorten a long filename or string in the middle so start and extension remain readable.
#[must_use]
pub fn shorten_middle(s: &str, max_width: usize) -> String {
    if display_width(s) <= max_width {
        return s.to_string();
    }
    if max_width <= 3 {
        let mut out = String::new();
        let mut w = 0usize;
        for ch in s.chars() {
            let cw = char_display_width(ch);
            if w + cw > max_width {
                break;
            }
            out.push(ch);
            w += cw;
        }
        return out;
    }
    let chars: Vec<char> = s.chars().collect();
    let available = max_width.saturating_sub(3);
    let head_budget = available / 2 + available % 2;
    let tail_budget = available / 2;

    let mut head = String::new();
    let mut head_w = 0usize;
    let mut head_count = 0usize;
    for &ch in &chars {
        let cw = char_display_width(ch);
        if head_w + cw > head_budget {
            break;
        }
        head.push(ch);
        head_w += cw;
        head_count += 1;
    }

    let mut tail_chars = Vec::new();
    let mut tail_w = 0usize;
    for &ch in chars[head_count..].iter().rev() {
        let cw = char_display_width(ch);
        if tail_w + cw > tail_budget {
            break;
        }
        tail_chars.push(ch);
        tail_w += cw;
    }
    tail_chars.reverse();

    let mut out = String::with_capacity(head.len() + 3 + tail_chars.len() * 4);
    out.push_str(&head);
    out.push_str("...");
    for ch in tail_chars {
        out.push(ch);
    }
    out
}

/// Strip a repeated parent artifact prefix from a child artifact's name.
#[must_use]
pub fn short_child_name<'a>(parent_name: &str, child_name: &'a str) -> &'a str {
    let stripped = child_name
        .strip_prefix(parent_name)
        .and_then(|rest| {
            rest.strip_prefix('.')
                .or_else(|| rest.strip_prefix('/'))
                .or_else(|| rest.strip_prefix(':'))
                .or_else(|| rest.strip_prefix(" -> "))
        })
        .unwrap_or(child_name);
    if stripped.is_empty() {
        child_name
    } else {
        stripped
    }
}

/// Format byte sizes cleanly for human readers (`42 B`, `612 KB`, `1.4 MB`).
#[must_use]
pub fn format_human_size(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * 1024;
    const GB: u64 = 1024 * 1024 * 1024;
    if bytes < KB {
        format!("{bytes} B")
    } else if bytes < MB {
        let kb = bytes as f64 / KB as f64;
        if kb >= 10.0 {
            format!("{kb:.0} KB")
        } else {
            format!("{kb:.1} KB")
        }
    } else if bytes < GB {
        let mb = bytes as f64 / MB as f64;
        format!("{mb:.1} MB")
    } else {
        let gb = bytes as f64 / GB as f64;
        format!("{gb:.2} GB")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_tiers_match_v1_1_width_thresholds_and_exact_text() {
        for &w in &[200, 120, 80, 71, 70, 60, 50, 49, 40] {
            let lines = banner_lines(w);
            assert!(!lines.is_empty());
            for line in lines {
                let len = display_width(line);
                assert!(
                    len <= w,
                    "banner line width {len} exceeded terminal width {w}: {line:?}"
                );
            }
        }
        assert_eq!(BannerTier::for_width(200), BannerTier::Full);
        assert_eq!(BannerTier::for_width(120), BannerTier::Full);
        assert_eq!(BannerTier::for_width(80), BannerTier::Full);
        assert_eq!(BannerTier::for_width(71), BannerTier::Full);
        assert_eq!(BannerTier::for_width(70), BannerTier::Compact);
        assert_eq!(BannerTier::for_width(60), BannerTier::Compact);
        assert_eq!(BannerTier::for_width(50), BannerTier::Compact);
        assert_eq!(BannerTier::for_width(49), BannerTier::Plain);
        assert_eq!(BannerTier::for_width(40), BannerTier::Plain);

        // Exact byte-for-byte comparison of printed banner strings.
        let expected_full = [
            "                           ▀▜█▙       ▟█▛▀",
            "                             ▀▜█▙   ▟█▛▀",
            "                                ▟▀█▀▙",
            "                             ▄▟█▛   ▜█▙▄",
            "                           ▄▟█▛       ▜█▙▄",
            "",
            "██╗   ██╗██╗███████╗██╗    ██╗██████╗  ██████╗ ██╗███╗   ██╗████████╗",
            "██║   ██║██║██╔════╝██║    ██║██╔══██╗██╔═══██╗██║████╗  ██║╚══██╔══╝",
            "██║   ██║██║█████╗  ██║ █╗ ██║██████╔╝██║   ██║██║██╔██╗ ██║   ██║",
            "╚██╗ ██╔╝██║██╔══╝  ██║███╗██║██╔═══╝ ██║   ██║██║██║╚██╗██║   ██║",
            " ╚████╔╝ ██║███████╗╚███╔███╔╝██║     ╚██████╔╝██║██║ ╚████║   ██║",
            "  ╚═══╝  ╚═╝╚══════╝ ╚══╝╚══╝ ╚═╝      ╚═════╝ ╚═╝╚═╝  ╚═══╝   ╚═╝",
            "                 T H E   O M N I S C I E N T   E Y E",
        ];
        assert_eq!(banner_lines(80), expected_full);

        let expected_compact = [
            "                ▀▜█▙       ▟█▛▀",
            "                  ▀▜█▙   ▟█▛▀",
            "                     ▟▀█▀▙",
            "                  ▄▟█▛   ▜█▙▄",
            "                ▄▟█▛       ▜█▙▄",
            "",
            r"__   _____ _____      _____  ___ ___ _  _ _____",
            r"\ \ / /_ _| __\ \    / / _ \/ _ \_ _| \| |_   _|",
            r" \ V / | || _| \ \/\/ /|  _/ (_) | || .` | | |",
            r"  \_/ |___|___| \_/\_/ |_|  \___/___|_|\_| |_|",
            "      T H E   O M N I S C I E N T   E Y E",
        ];
        assert_eq!(banner_lines(60), expected_compact);
        assert_eq!(
            banner_lines(40),
            vec!["[X] VIEWPOINT // THE OMNISCIENT EYE"]
        );
    }

    #[test]
    fn color_support_respects_no_color_pipes_and_fallbacks() {
        assert_eq!(
            ColorSupport::detect_from_env(false, false, Some("truecolor"), Some("xterm-256color")),
            ColorSupport::None
        );
        assert_eq!(
            ColorSupport::detect_from_env(true, true, Some("truecolor"), Some("xterm-256color")),
            ColorSupport::None
        );
        assert_eq!(
            ColorSupport::detect_from_env(true, false, None, Some("dumb")),
            ColorSupport::None
        );
        assert_eq!(
            ColorSupport::detect_from_env(true, false, Some("truecolor"), Some("xterm-256color")),
            ColorSupport::TrueColor
        );
        assert_eq!(
            ColorSupport::detect_from_env(true, false, None, Some("xterm-256color")),
            ColorSupport::Ansi256
        );
        assert_eq!(
            ColorSupport::detect_from_env(true, false, None, Some("vt100")),
            ColorSupport::Ansi16
        );
    }

    #[test]
    fn theme_uses_crimson_borders_bright_red_danger_and_blush_pink() {
        let tc = ThemeAnsi::for_support(ColorSupport::TrueColor);
        assert_eq!(tc.crimson, "\x1b[38;2;192;48;58m");
        assert_eq!(tc.red, "\x1b[1;38;2;255;77;77m");
        assert_eq!(tc.accent, "\x1b[38;2;244;167;185m");
        assert_eq!(tc.wordmark_gradient[0], "\x1b[38;2;244;167;185m");
        assert_eq!(tc.wordmark_gradient[5], "\x1b[38;2;255;255;255m");
    }

    #[test]
    fn banner_contains_omniscient_eye_and_no_emoji() {
        for &w in &[200, 80, 60, 40] {
            let joined = banner_lines(w).join("\n");
            let compact_ws: String = joined.chars().filter(|c| !c.is_whitespace()).collect();
            assert!(compact_ws.contains("THEOMNISCIENTEYE"));
            for ch in joined.chars() {
                assert!(
                    !matches!(ch as u32, 0x1F300..=0x1FAFF | 0x2600..=0x27BF),
                    "unexpected emoji char U+{:04X}",
                    ch as u32
                );
            }
        }
    }

    #[test]
    fn display_width_and_middle_shorten_and_child_names() {
        assert_eq!(display_width("╭─ VERDICT ─╮"), 13);
        assert_eq!(display_width("\x1b[1;31m[!!]\x1b[0m"), 4);
        let long = "extremely_long_suspicious_certificate_document_2026_final.pdf";
        let short = shorten_middle(long, 28);
        assert_eq!(display_width(&short), 28);
        assert!(short.contains("..."));
        assert!(short.ends_with(".pdf"));
        assert_eq!(
            short_child_name("certificate.pdf", "certificate.pdf.stream_0"),
            "stream_0"
        );
        assert_eq!(format_human_size(42), "42 B");
        assert_eq!(format_human_size(612 * 1024), "612 KB");
        assert_eq!(format_human_size(2 * 1024 * 1024), "2.0 MB");

        // Wide CJK characters must never overflow max_width.
        let cjk = "機密文書レポート最終版テストデータ.pdf";
        let short_cjk = shorten_middle(cjk, 14);
        assert!(
            display_width(&short_cjk) <= 14,
            "expected width <= 14, got {} for {short_cjk:?}",
            display_width(&short_cjk)
        );
        assert!(short_cjk.contains("..."));
    }

    #[test]
    fn empty_no_color_env_allows_color() {
        let empty = Some(std::ffi::OsStr::new(""));
        let nonempty = Some(std::ffi::OsStr::new("1"));
        assert!(!empty.is_some_and(|v| !v.is_empty()));
        assert!(nonempty.is_some_and(|v| !v.is_empty()));
    }
}
