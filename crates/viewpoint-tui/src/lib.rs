//! Pure-Rust interactive terminal environment for VIEWPOINT.

mod terminal;

use std::env;
use std::fs;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};

use terminal::{Key, TerminalGuard};
use viewpoint_analyzers::default_engine;
use viewpoint_core::{InvestigationMode, InvestigationReport, Severity};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Screen {
    Home,
    Browser,
    Investigation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Structure,
    Metadata,
    Contents,
    Decode,
    Findings,
    Hex,
    Report,
}

impl Tab {
    const ALL: [Tab; 8] = [
        Tab::Overview,
        Tab::Structure,
        Tab::Metadata,
        Tab::Contents,
        Tab::Decode,
        Tab::Findings,
        Tab::Hex,
        Tab::Report,
    ];

    fn title(self) -> &'static str {
        match self {
            Tab::Overview => "OVERVIEW",
            Tab::Structure => "STRUCTURE",
            Tab::Metadata => "METADATA",
            Tab::Contents => "CONTENTS",
            Tab::Decode => "DECODE",
            Tab::Findings => "FINDINGS",
            Tab::Hex => "HEX",
            Tab::Report => "REPORT",
        }
    }

    fn next(self) -> Self {
        let idx = Self::ALL.iter().position(|&t| t == self).unwrap_or(0);
        Self::ALL[(idx + 1) % Self::ALL.len()]
    }

    fn prev(self) -> Self {
        let idx = Self::ALL.iter().position(|&t| t == self).unwrap_or(0);
        Self::ALL[(idx + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

struct BrowserEntry {
    name: String,
    path: PathBuf,
    is_dir: bool,
    size: u64,
}

/// Application state for the interactive TUI.
pub struct App {
    screen: Screen,
    tab: Tab,
    mode: InvestigationMode,
    color: bool,
    cwd: PathBuf,
    show_hidden: bool,
    entries: Vec<BrowserEntry>,
    browser_sel: usize,
    browser_scroll: usize,
    report: Option<InvestigationReport>,
    hex_offset: usize,
    scroll: usize,
    finding_sel: usize,
    search_active: bool,
    search_query: String,
    status_msg: String,
    recent: Vec<String>,
    should_quit: bool,
}

impl App {
    #[must_use]
    pub fn new(initial_path: Option<PathBuf>, mode: InvestigationMode) -> Self {
        let color = env::var_os("NO_COLOR").is_none();
        let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let mut app = Self {
            screen: Screen::Home,
            tab: Tab::Overview,
            mode,
            color,
            cwd,
            show_hidden: false,
            entries: Vec::new(),
            browser_sel: 0,
            browser_scroll: 0,
            report: None,
            hex_offset: 0,
            scroll: 0,
            finding_sel: 0,
            search_active: false,
            search_query: String::new(),
            status_msg: "Ready. Press [b] Browse, [d] toggle deep, [q] quit.".to_string(),
            recent: Vec::new(),
            should_quit: false,
        };
        app.reload_dir();
        if let Some(p) = initial_path {
            app.investigate(&p);
        }
        app
    }

    fn reload_dir(&mut self) {
        self.entries.clear();
        if let Some(parent) = self.cwd.parent() {
            self.entries.push(BrowserEntry {
                name: "..".to_string(),
                path: parent.to_path_buf(),
                is_dir: true,
                size: 0,
            });
        }
        if let Ok(rd) = fs::read_dir(&self.cwd) {
            let mut dirs = Vec::new();
            let mut files = Vec::new();
            for item in rd.flatten() {
                let name = item.file_name().to_string_lossy().into_owned();
                if !self.show_hidden && name.starts_with('.') {
                    continue;
                }
                let path = item.path();
                let meta = item.metadata().ok();
                let is_dir = meta.as_ref().is_some_and(fs::Metadata::is_dir);
                let size = meta.as_ref().map_or(0, fs::Metadata::len);
                let entry = BrowserEntry {
                    name,
                    path,
                    is_dir,
                    size,
                };
                if is_dir {
                    dirs.push(entry);
                } else {
                    files.push(entry);
                }
            }
            dirs.sort_by_key(|a| a.name.to_lowercase());
            files.sort_by_key(|a| a.name.to_lowercase());
            self.entries.extend(dirs);
            self.entries.extend(files);
        }
        self.browser_sel = 0;
        self.browser_scroll = 0;
    }

    fn investigate(&mut self, path: &Path) {
        let engine = default_engine();
        match engine.investigate_path(path, self.mode, None, None) {
            Ok(report) => {
                self.status_msg = format!(
                    "Loaded {} ({} artifacts, {} findings, {} ms, mode={})",
                    report.root_name,
                    report.artifacts.len(),
                    report.findings.len(),
                    report.duration_ms,
                    report.mode
                );
                let label = format!("{} ({})", report.root_name, report.mode);
                if !self.recent.contains(&label) {
                    self.recent.insert(0, label);
                    self.recent.truncate(8);
                }
                self.report = Some(report);
                self.screen = Screen::Investigation;
                self.tab = Tab::Overview;
                self.scroll = 0;
                self.finding_sel = 0;
                self.hex_offset = 0;
            }
            Err(err) => {
                self.status_msg = format!("Error: {err}");
            }
        }
    }

    fn handle_key(&mut self, key: Key) {
        if self.search_active {
            match key {
                Key::Esc | Key::Enter => self.search_active = false,
                Key::Backspace => {
                    self.search_query.pop();
                }
                Key::Char(c) => self.search_query.push(c),
                Key::CtrlC => self.should_quit = true,
                _ => {}
            }
            return;
        }

        match key {
            Key::CtrlC | Key::Char('q') => {
                self.should_quit = true;
            }
            Key::Char('d') => {
                self.mode = match self.mode {
                    InvestigationMode::Default => InvestigationMode::Deep,
                    InvestigationMode::Deep => InvestigationMode::Default,
                };
                self.status_msg = format!("Analysis mode set to {}", self.mode);
                if self.screen == Screen::Investigation
                    && let Some(path) = self
                        .report
                        .as_ref()
                        .and_then(|r| r.root_path.as_ref())
                        .map(PathBuf::from)
                {
                    self.investigate(&path);
                }
            }
            Key::Char('h') if self.screen != Screen::Home => {
                self.screen = Screen::Home;
            }
            Key::Char('b') | Key::Char('i') => {
                self.screen = Screen::Browser;
            }
            Key::Char('/') if self.screen == Screen::Investigation => {
                self.search_active = true;
                self.search_query.clear();
            }
            _ => match self.screen {
                Screen::Home => self.handle_home_key(key),
                Screen::Browser => self.handle_browser_key(key),
                Screen::Investigation => self.handle_inv_key(key),
            },
        }
    }

    fn handle_home_key(&mut self, key: Key) {
        match key {
            Key::Enter => self.screen = Screen::Browser,
            Key::Char('r') if self.report.is_some() => self.screen = Screen::Investigation,
            _ => {}
        }
    }

    fn handle_browser_key(&mut self, key: Key) {
        match key {
            Key::Up | Key::Char('k') => {
                self.browser_sel = self.browser_sel.saturating_sub(1);
            }
            Key::Down | Key::Char('j') => {
                if self.browser_sel + 1 < self.entries.len() {
                    self.browser_sel += 1;
                }
            }
            Key::PageUp => {
                self.browser_sel = self.browser_sel.saturating_sub(10);
            }
            Key::PageDown => {
                self.browser_sel =
                    (self.browser_sel + 10).min(self.entries.len().saturating_sub(1));
            }
            Key::Char('.') => {
                self.show_hidden = !self.show_hidden;
                self.reload_dir();
            }
            Key::Enter => {
                if let Some(entry) = self.entries.get(self.browser_sel) {
                    let path = entry.path.clone();
                    if entry.is_dir {
                        self.cwd = path;
                        self.reload_dir();
                    } else {
                        self.investigate(&path);
                    }
                }
            }
            Key::Esc => self.screen = Screen::Home,
            _ => {}
        }
    }

    fn handle_inv_key(&mut self, key: Key) {
        match key {
            Key::Tab | Key::Right | Key::Char('l') => {
                self.tab = self.tab.next();
                self.scroll = 0;
            }
            Key::BackTab | Key::Left => {
                self.tab = self.tab.prev();
                self.scroll = 0;
            }
            Key::Up | Key::Char('k') => {
                if self.tab == Tab::Findings {
                    self.finding_sel = self.finding_sel.saturating_sub(1);
                } else if self.tab == Tab::Hex {
                    self.hex_offset = self.hex_offset.saturating_sub(16);
                } else {
                    self.scroll = self.scroll.saturating_sub(1);
                }
            }
            Key::Down | Key::Char('j') => {
                if self.tab == Tab::Findings {
                    let max = self
                        .report
                        .as_ref()
                        .map_or(0, |r| r.findings.len().saturating_sub(1));
                    self.finding_sel = (self.finding_sel + 1).min(max);
                } else if self.tab == Tab::Hex {
                    self.hex_offset = self.hex_offset.saturating_add(16);
                } else {
                    self.scroll = self.scroll.saturating_add(1);
                }
            }
            Key::PageUp => {
                if self.tab == Tab::Hex {
                    self.hex_offset = self.hex_offset.saturating_sub(256);
                } else {
                    self.scroll = self.scroll.saturating_sub(12);
                }
            }
            Key::PageDown => {
                if self.tab == Tab::Hex {
                    self.hex_offset = self.hex_offset.saturating_add(256);
                } else {
                    self.scroll = self.scroll.saturating_add(12);
                }
            }
            Key::Home => {
                self.scroll = 0;
                self.hex_offset = 0;
            }
            Key::Enter if self.tab == Tab::Findings => {
                if let Some(f) = self
                    .report
                    .as_ref()
                    .and_then(|r| r.findings.get(self.finding_sel))
                    && let Some(off) = f.offset
                {
                    self.hex_offset = (off as usize) & !0x0f;
                    self.tab = Tab::Hex;
                    self.status_msg = format!("Jumped to offset 0x{off:x} from {}", f.id);
                }
            }
            Key::Esc => self.screen = Screen::Browser,
            Key::Char('1') => self.tab = Tab::Overview,
            Key::Char('2') => self.tab = Tab::Structure,
            Key::Char('3') => self.tab = Tab::Metadata,
            Key::Char('4') => self.tab = Tab::Contents,
            Key::Char('5') => self.tab = Tab::Decode,
            Key::Char('6') => self.tab = Tab::Findings,
            Key::Char('7') => self.tab = Tab::Hex,
            Key::Char('8') => self.tab = Tab::Report,
            _ => {}
        }
    }

    /// Render a single frame clipped cleanly to `(width, height)`.
    #[must_use]
    pub fn render_frame(&mut self, width: usize, height: usize) -> String {
        let mut lines: Vec<String> = Vec::with_capacity(height);
        let accent = if self.color { "\x1b[1;36m" } else { "" };
        let dim = if self.color { "\x1b[2m" } else { "" };
        let reset = if self.color { "\x1b[0m" } else { "" };
        let rev = if self.color { "\x1b[7m" } else { "" };

        // Header bar
        lines.push(format!(
            "{accent} VIEWPOINT{reset} {dim}// GOD'S EYE{reset}   mode:{accent}{}{reset}   {}",
            self.mode,
            match self.screen {
                Screen::Home => "HOME",
                Screen::Browser => "BROWSER",
                Screen::Investigation => "INVESTIGATION",
            }
        ));
        lines.push(format!("{dim}{}{reset}", "─".repeat(width.min(200))));

        let body_height = height.saturating_sub(4);
        match self.screen {
            Screen::Home => self.render_home(&mut lines, body_height, accent, dim, reset),
            Screen::Browser => self.render_browser(&mut lines, body_height, rev, dim, reset),
            Screen::Investigation => {
                self.render_investigation(&mut lines, width, body_height, accent, rev, dim, reset)
            }
        }

        while lines.len() < height.saturating_sub(2) {
            lines.push(String::new());
        }

        lines.push(format!("{dim}{}{reset}", "─".repeat(width.min(200))));
        let footer = if self.search_active {
            format!("Search: {}_", self.search_query)
        } else {
            format!(
                "{} | [b] Browse [h] Home [d] Deep [/] Search [Tab] NextTab [q] Quit",
                self.status_msg
            )
        };
        lines.push(clip_plain(&footer, width));

        let mut out = String::new();
        for (i, line) in lines.iter().take(height).enumerate() {
            if i > 0 {
                out.push_str("\r\n");
            }
            out.push_str(line);
            out.push_str("\x1b[K");
        }
        out
    }

    fn render_home(
        &self,
        lines: &mut Vec<String>,
        body_h: usize,
        accent: &str,
        dim: &str,
        reset: &str,
    ) {
        lines.push(String::new());
        lines.push(format!(
            "{accent}  ╔══════════════════════════════════════════════════════╗{reset}"
        ));
        lines.push(format!(
            "{accent}  ║   VIEWPOINT  —  GOD'S EYE. Nothing goes unseen.      ║{reset}"
        ));
        lines.push(format!(
            "{accent}  ╚══════════════════════════════════════════════════════╝{reset}"
        ));
        lines.push(String::new());
        lines.push("  Quick Actions:".to_string());
        lines.push("    [b] / [Enter]  INSPECT — Browse files & investigate".to_string());
        lines.push("    [d]            Toggle analysis mode (default / deep)".to_string());
        if self.report.is_some() {
            lines.push("    [r]            Resume last investigation".to_string());
        }
        lines.push("    [q]            Quit".to_string());
        lines.push(String::new());
        let cores = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1);
        lines.push(format!(
            "  {dim}System: offline pure-Rust engine · {cores} CPU threads · mode={}{reset}",
            self.mode
        ));
        if !self.recent.is_empty() {
            lines.push(String::new());
            lines.push("  Recent Investigations:".to_string());
            for r in self.recent.iter().take(body_h.saturating_sub(14).max(1)) {
                lines.push(format!("    • {r}"));
            }
        }
    }

    fn render_browser(
        &mut self,
        lines: &mut Vec<String>,
        body_h: usize,
        rev: &str,
        dim: &str,
        reset: &str,
    ) {
        lines.push(format!(
            "  Dir: {}  {dim}([.] hidden={}){reset}",
            self.cwd.display(),
            if self.show_hidden { "on" } else { "off" }
        ));
        let list_h = body_h.saturating_sub(1).max(1);
        if self.browser_sel < self.browser_scroll {
            self.browser_scroll = self.browser_sel;
        } else if self.browser_sel >= self.browser_scroll + list_h {
            self.browser_scroll = self.browser_sel + 1 - list_h;
        }
        for (idx, e) in self
            .entries
            .iter()
            .enumerate()
            .skip(self.browser_scroll)
            .take(list_h)
        {
            let marker = if e.is_dir { "[DIR]" } else { "     " };
            let size_s = if e.is_dir {
                "-".to_string()
            } else {
                format!("{} B", e.size)
            };
            let row = format!("  {marker} {:<44} {:>12}", e.name, size_s);
            if idx == self.browser_sel {
                lines.push(format!("{rev}{row}{reset}"));
            } else {
                lines.push(row);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render_investigation(
        &self,
        lines: &mut Vec<String>,
        width: usize,
        body_h: usize,
        accent: &str,
        rev: &str,
        dim: &str,
        reset: &str,
    ) {
        // Tab bar
        let mut bar = String::from(" ");
        for t in Tab::ALL {
            if t == self.tab {
                bar.push_str(&format!("{rev} {} {reset} ", t.title()));
            } else {
                bar.push_str(&format!("{dim} {} {reset} ", t.title()));
            }
        }
        lines.push(bar);

        let Some(report) = &self.report else {
            lines.push("  No investigation loaded.".to_string());
            return;
        };

        let content_h = body_h.saturating_sub(1).max(1);
        let content_lines = self.build_tab_lines(report, width, content_h, accent, rev, reset);
        let query = self.search_query.to_ascii_lowercase();
        let filtered: Vec<&String> = if query.is_empty() {
            content_lines.iter().collect()
        } else {
            content_lines
                .iter()
                .filter(|l| l.to_ascii_lowercase().contains(&query))
                .collect()
        };
        let skip = if self.tab == Tab::Hex || self.tab == Tab::Findings {
            0
        } else {
            self.scroll.min(filtered.len().saturating_sub(1))
        };
        for l in filtered.into_iter().skip(skip).take(content_h) {
            lines.push(l.clone());
        }
    }

    fn build_tab_lines(
        &self,
        report: &InvestigationReport,
        width: usize,
        content_h: usize,
        accent: &str,
        rev: &str,
        reset: &str,
    ) -> Vec<String> {
        let mut out = Vec::new();
        match self.tab {
            Tab::Overview => {
                out.push(format!("{accent} What is this?{reset}"));
                out.push(format!("  {}", report.summary.what_is_this));
                out.push(String::new());
                out.push(format!("{accent} What is inside?{reset}"));
                for s in &report.summary.what_is_inside {
                    out.push(format!("  • {}", clip_plain(s, width.saturating_sub(4))));
                }
                out.push(String::new());
                out.push(format!("{accent} What is suspicious?{reset}"));
                for s in &report.summary.what_is_suspicious {
                    out.push(format!("  • {}", clip_plain(s, width.saturating_sub(4))));
                }
                out.push(String::new());
                out.push(format!("{accent} Unresolved / limits:{reset}"));
                for s in &report.summary.what_could_not_be_opened {
                    out.push(format!("  • {}", clip_plain(s, width.saturating_sub(4))));
                }
                if let Some(root) = report.artifacts.first() {
                    out.push(String::new());
                    out.push(format!("{accent} Root Hashes:{reset}"));
                    out.push(format!("  CRC32:  {}", root.hashes.crc32));
                    out.push(format!("  MD5:    {}", root.hashes.md5));
                    out.push(format!("  SHA1:   {}", root.hashes.sha1));
                    out.push(format!("  SHA256: {}", root.hashes.sha256));
                }
            }
            Tab::Structure => {
                for a in &report.artifacts {
                    out.push(format!("{accent} {} ({}){reset}", a.id, a.name));
                    if a.structure.is_empty() {
                        out.push("  (no structured nodes parsed)".to_string());
                    }
                    for n in &a.structure {
                        out.push(format!(
                            "  0x{:06x} (+{:>6})  {:<12} {}",
                            n.offset, n.size, n.name, n.detail
                        ));
                    }
                }
            }
            Tab::Metadata => {
                for a in &report.artifacts {
                    if a.metadata.is_empty() {
                        continue;
                    }
                    out.push(format!("{accent} {} ({}){reset}", a.id, a.name));
                    for m in &a.metadata {
                        out.push(format!("  [{}] {} = {}", m.group, m.key, m.value));
                    }
                }
                if out.is_empty() {
                    out.push("  No structured metadata extracted.".to_string());
                }
            }
            Tab::Contents => {
                out.push(format!(
                    "{accent} Artifact Tree ({} total){reset}",
                    report.artifacts.len()
                ));
                for a in &report.artifacts {
                    let pad = "  ".repeat(a.depth);
                    let via = a
                        .transformation_chain
                        .last()
                        .map(|s| format!(" [{}]", s.method))
                        .unwrap_or_default();
                    out.push(format!(
                        "  {pad}{} {} — {} ({} B){via}",
                        a.id, a.name, a.identification.primary.label, a.size
                    ));
                }
            }
            Tab::Decode => {
                let mut found = false;
                for a in &report.artifacts {
                    if a.transformation_chain.is_empty() {
                        continue;
                    }
                    found = true;
                    let chain: Vec<&str> = a
                        .transformation_chain
                        .iter()
                        .map(|s| s.method.as_str())
                        .collect();
                    out.push(format!(
                        "  {} {}: {} ({} B)",
                        a.id,
                        a.name,
                        chain.join(" -> "),
                        a.size
                    ));
                }
                if !found {
                    out.push("  No decoded/extracted chains.".to_string());
                }
            }
            Tab::Findings => {
                let start = self.finding_sel.saturating_sub(content_h / 2);
                for (idx, f) in report
                    .findings
                    .iter()
                    .enumerate()
                    .skip(start)
                    .take(content_h)
                {
                    let off = f
                        .offset
                        .map(|o| format!("0x{o:x}"))
                        .unwrap_or_else(|| "-".to_string());
                    let sev = match f.severity {
                        Severity::Critical => "CRIT",
                        Severity::High => "HIGH",
                        Severity::Medium => "MED ",
                        Severity::Low => "LOW ",
                        Severity::Info => "INFO",
                    };
                    let row = format!(
                        " {} [{sev}] {:<10} {:>8}  {}",
                        f.id,
                        f.status,
                        off,
                        clip_plain(&f.title, width.saturating_sub(32))
                    );
                    if idx == self.finding_sel {
                        out.push(format!("{rev}{row}{reset}"));
                    } else {
                        out.push(row);
                    }
                }
                if out.is_empty() {
                    out.push("  No findings recorded.".to_string());
                }
            }
            Tab::Hex => {
                if let Some(root) = report.artifacts.first()
                    && let Some(bytes) = &root.retained_bytes
                {
                    let start = self.hex_offset.min(bytes.len().saturating_sub(1));
                    for row in 0..content_h {
                        let off = start + row * 16;
                        if off >= bytes.len() {
                            break;
                        }
                        let end = (off + 16).min(bytes.len());
                        let slice = &bytes[off..end];
                        let mut hex = String::with_capacity(48);
                        let mut asc = String::with_capacity(16);
                        for i in 0..16 {
                            if let Some(&b) = slice.get(i) {
                                hex.push_str(&format!("{b:02x} "));
                                asc.push(if (0x20..=0x7e).contains(&b) {
                                    b as char
                                } else {
                                    '.'
                                });
                            } else {
                                hex.push_str("   ");
                            }
                        }
                        out.push(format!(" {off:08x}  {hex} |{asc}|"));
                    }
                } else {
                    out.push("  Raw bytes not retained in memory for this artifact.".to_string());
                }
            }
            Tab::Report => {
                let md = viewpoint_report::render_markdown(report);
                for line in md.lines() {
                    out.push(format!("  {}", clip_plain(line, width.saturating_sub(4))));
                }
            }
        }
        out
    }
}

fn clip_plain(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut r: String = s.chars().take(max.saturating_sub(1)).collect();
        r.push('…');
        r
    }
}

/// Launch the interactive TUI loop. Returns cleanly if stdout is not a TTY.
pub fn run_tui(initial_path: Option<PathBuf>, mode: InvestigationMode) -> io::Result<()> {
    if !io::stdout().is_terminal() || !io::stdin().is_terminal() {
        return Err(io::Error::other(
            "interactive TUI requires a terminal (TTY); pass a path to run non-interactively",
        ));
    }
    let guard = TerminalGuard::enter()?;
    let mut app = App::new(initial_path, mode);
    while !app.should_quit {
        let (w, h) = guard.size();
        let frame = app.render_frame(w, h);
        guard.render(&frame)?;
        match guard.read_key()? {
            Key::None => {}
            k => app.handle_key(k),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_home_at_80x24_without_panic() {
        let mut app = App::new(None, InvestigationMode::Default);
        let frame = app.render_frame(80, 24);
        assert!(frame.contains("VIEWPOINT"));
        assert!(frame.contains("GOD'S EYE"));
    }

    #[test]
    fn handles_navigation_and_quit_keys() {
        let mut app = App::new(None, InvestigationMode::Default);
        app.handle_key(Key::Char('b'));
        assert_eq!(app.screen, Screen::Browser);
        app.handle_key(Key::Char('d'));
        assert_eq!(app.mode, InvestigationMode::Deep);
        app.handle_key(Key::Char('q'));
        assert!(app.should_quit);
    }
}
