//! Shared branding, width-aware ASCII banners, symbols, and blush-pink color palette.

use std::env;

use crate::model::Severity;

/// Blush pink branding color (`#F4A7B9`).
pub const BLUSH_PINK_RGB: (u8, u8, u8) = (0xF4, 0xA7, 0xB9);

/// Closest xterm-256 color index to `#F4A7B9` (`#ffafaf` = RGB 255, 175, 175).
pub const BLUSH_PINK_256: u8 = 217;

/// Tagline displayed alongside the VIEWPOINT banner.
pub const TAGLINE: &str = "GOD'S EYE";

/// Standard disclaimer required alongside verdicts.
pub const NOT_AN_ANTIVIRUS: &str = "Automated static check only — this is not an antivirus and cannot guarantee a file is free of threats.";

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
            env::var_os("NO_COLOR").is_some(),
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
    pub pink: &'static str,
    pub pink_bold: &'static str,
    pub pink_bg: &'static str,
    pub white: &'static str,
    pub red: &'static str,
    pub yellow: &'static str,
    pub green: &'static str,
    pub dim: &'static str,
    pub reset: &'static str,
}

impl ThemeAnsi {
    #[must_use]
    pub fn for_support(support: ColorSupport) -> Self {
        match support {
            ColorSupport::None => Self {
                pink: "",
                pink_bold: "",
                pink_bg: "",
                white: "",
                red: "",
                yellow: "",
                green: "",
                dim: "",
                reset: "",
            },
            ColorSupport::Ansi16 => Self {
                pink: "\x1b[95m",
                pink_bold: "\x1b[1;95m",
                pink_bg: "\x1b[1;30;105m",
                white: "\x1b[97m",
                red: "\x1b[1;31m",
                yellow: "\x1b[1;33m",
                green: "\x1b[1;32m",
                dim: "\x1b[2;37m",
                reset: "\x1b[0m",
            },
            ColorSupport::Ansi256 => Self {
                pink: "\x1b[38;5;217m",
                pink_bold: "\x1b[1;38;5;217m",
                pink_bg: "\x1b[1;30;48;5;217m",
                white: "\x1b[97m",
                red: "\x1b[1;31m",
                yellow: "\x1b[1;33m",
                green: "\x1b[1;32m",
                dim: "\x1b[2;37m",
                reset: "\x1b[0m",
            },
            ColorSupport::TrueColor => Self {
                pink: "\x1b[38;2;244;167;185m",
                pink_bold: "\x1b[1;38;2;244;167;185m",
                pink_bg: "\x1b[1;30;48;2;244;167;185m",
                white: "\x1b[97m",
                red: "\x1b[1;31m",
                yellow: "\x1b[1;33m",
                green: "\x1b[1;32m",
                dim: "\x1b[2;37m",
                reset: "\x1b[0m",
            },
        }
    }
}

/// Banner layout tier selected from available terminal width.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BannerTier {
    /// Eye logo + block ASCII art VIEWPOINT + GOD'S EYE (fits >= 76 columns).
    Full,
    /// Compact 3-line eye logo + box-drawing VIEWPOINT + GOD'S EYE (fits >= 48 columns).
    Compact,
    /// Single-line plain-text branding (for very narrow terminals < 48 columns).
    Plain,
}

impl BannerTier {
    #[must_use]
    pub fn for_width(width: usize) -> Self {
        if width >= 76 {
            Self::Full
        } else if width >= 48 {
            Self::Compact
        } else {
            Self::Plain
        }
    }
}

/// Full banner lines (max line width: 71 chars).
pub const BANNER_FULL: [&str; 6] = [
    r"  .---.   __     _____ _______        ______   ___ ___ _   _ _____",
    r" /  _  \  \ \   / /_ _| ____\ \      / /  _ \ / _ \_ _| \ | |_   _|",
    r"<  (o)  >  \ \ / / | ||  _|  \ \ /\ / /| |_) | | | | ||  \| | | |",
    r" \  -  /    \ V /  | || |___  \ V  V / |  __/| |_| | || |\  | | |",
    r"  '---'      \_/  |___|_____|  \_/\_/  |_|    \___/___|_| \_| |_|",
    r"                         G O D ' S   E Y E",
];

/// Compact banner lines (max line width: 43 chars).
pub const BANNER_COMPACT: [&str; 3] = [
    " .---.   ╦  ╦╦╔═╗╦ ╦╔═╗╔═╗╦╔╗╔╔╦╗",
    "<( o )>  ╚╗╔╝║║╣ ║║║╠═╝║ ║║║║║ ║",
    " '---'    ╚╝ ╩╚═╝╚╩╝╩  ╚═╝╩╝╚╝ ╩  GOD'S EYE",
];

/// Plain-text single-line banner (26 chars).
pub const BANNER_PLAIN: &str = "(o) VIEWPOINT // GOD'S EYE";

/// Return banner lines appropriate for the given terminal column width.
#[must_use]
pub fn banner_lines(width: usize) -> Vec<&'static str> {
    match BannerTier::for_width(width) {
        BannerTier::Full => BANNER_FULL.to_vec(),
        BannerTier::Compact => BANNER_COMPACT.to_vec(),
        BannerTier::Plain => vec![BANNER_PLAIN],
    }
}

/// Non-color text symbol for a finding severity (`[!!]`, `[!]`, `[i]`, `[ok]`).
#[must_use]
pub fn severity_symbol(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "[!!]",
        Severity::Medium => "[!]",
        Severity::Low | Severity::Info => "[i]",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_tiers_fit_target_widths_without_wrapping() {
        for &w in &[200, 120, 80, 60, 40] {
            let lines = banner_lines(w);
            assert!(!lines.is_empty());
            for line in lines {
                let char_len = line.chars().count();
                assert!(
                    char_len <= w,
                    "banner line len {char_len} exceeded width {w}: {line:?}"
                );
            }
        }
        assert_eq!(BannerTier::for_width(200), BannerTier::Full);
        assert_eq!(BannerTier::for_width(120), BannerTier::Full);
        assert_eq!(BannerTier::for_width(80), BannerTier::Full);
        assert_eq!(BannerTier::for_width(60), BannerTier::Compact);
        assert_eq!(BannerTier::for_width(40), BannerTier::Plain);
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
    fn banner_contains_gods_eye_and_no_emoji() {
        for &w in &[200, 80, 60, 40] {
            let joined = banner_lines(w).join("\n");
            let compact_ws: String = joined.chars().filter(|c| !c.is_whitespace()).collect();
            assert!(compact_ws.contains("GOD'SEYE"));
            for ch in joined.chars() {
                assert!(
                    !matches!(ch as u32, 0x1F300..=0x1FAFF | 0x2600..=0x27BF),
                    "unexpected emoji char U+{:04X}",
                    ch as u32
                );
            }
        }
    }
}
