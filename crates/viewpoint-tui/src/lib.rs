//! Interactive terminal environment for VIEWPOINT built on `ratatui` + `crossterm`.

use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, List, ListItem, Paragraph, Tabs, Wrap};
use ratatui::{Frame, Terminal};
use viewpoint_analyzers::default_engine;
use viewpoint_core::brand::{
    BLUSH_PINK_256, BLUSH_PINK_RGB, BannerLineRole, CRIMSON_256, CRIMSON_RGB, ColorSupport,
    DANGER_RED_256, DANGER_RED_RGB, WORDMARK_GRADIENT_256, WORDMARK_GRADIENT_RGB, display_width,
    format_human_size, severity_symbol, short_child_name, shorten_middle, styled_banner_lines,
};
use viewpoint_core::verdict::{VerdictLevel, collect_flags, compute_verdict, explain_finding};
use viewpoint_core::{ArtifactRecord, InvestigationMode, InvestigationReport, Severity};
use viewpoint_report::{sanitize_filename, write_bundle};
use viewpoint_store::{HistoryEntry, WorkspaceStore};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Home,
    Browser,
    Investigation,
    Workspaces,
    History,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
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
    pub const ALL: [Tab; 8] = [
        Tab::Overview,
        Tab::Structure,
        Tab::Metadata,
        Tab::Contents,
        Tab::Decode,
        Tab::Findings,
        Tab::Hex,
        Tab::Report,
    ];

    #[must_use]
    pub fn title(self) -> &'static str {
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

    fn index(self) -> usize {
        Self::ALL.iter().position(|&t| t == self).unwrap_or(0)
    }

    #[must_use]
    pub fn next(self) -> Self {
        Self::ALL[(self.index() + 1) % Self::ALL.len()]
    }

    #[must_use]
    pub fn prev(self) -> Self {
        Self::ALL[(self.index() + Self::ALL.len() - 1) % Self::ALL.len()]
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
    pub screen: Screen,
    pub tab: Tab,
    pub mode: InvestigationMode,
    color_support: ColorSupport,
    cwd: PathBuf,
    show_hidden: bool,
    entries: Vec<BrowserEntry>,
    browser_sel: usize,
    browser_scroll: usize,
    report: Option<InvestigationReport>,
    hex_offset: usize,
    scroll: usize,
    finding_sel: usize,
    artifact_idx: usize,
    search_active: bool,
    search_query: String,
    show_help: bool,
    show_export: bool,
    export_dir_override: Option<PathBuf>,
    status_msg: String,
    recent: Vec<String>,
    history_entries: Vec<HistoryEntry>,
    history_sel: usize,
    store_path: Option<PathBuf>,
    pub should_quit: bool,
}

impl App {
    #[must_use]
    pub fn new(initial_path: Option<PathBuf>, mode: InvestigationMode) -> Self {
        let color_support = ColorSupport::detect(io::stdout().is_terminal());
        let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let mut app = Self {
            screen: Screen::Home,
            tab: Tab::Overview,
            mode,
            color_support,
            cwd,
            show_hidden: false,
            entries: Vec::new(),
            browser_sel: 0,
            browser_scroll: 0,
            report: None,
            hex_offset: 0,
            scroll: 0,
            finding_sel: 0,
            artifact_idx: 0,
            search_active: false,
            search_query: String::new(),
            show_help: false,
            show_export: false,
            export_dir_override: None,
            status_msg: "Ready. [b] Browse [w] Workspaces [y] History [d] Deep [?] Help [q] Quit"
                .to_string(),
            recent: Vec::new(),
            history_entries: Vec::new(),
            history_sel: 0,
            store_path: default_history_path(),
            should_quit: false,
        };
        app.reload_dir();
        app.reload_history();
        if let Some(p) = initial_path {
            app.investigate(&p);
        }
        app
    }

    /// Override base export directory (useful for tests).
    pub fn set_export_dir(&mut self, dir: PathBuf) {
        self.export_dir_override = Some(dir);
    }

    fn reload_history(&mut self) {
        self.history_entries.clear();
        if let Some(path) = &self.store_path
            && path.exists()
            && let Ok(store) = WorkspaceStore::open(path)
            && let Ok(entries) = store.list_recent(100)
        {
            self.history_entries = entries;
        }
        if self.history_sel >= self.history_entries.len() {
            self.history_sel = 0;
        }
    }

    /// Inject a store path (useful for tests or alternate workspace databases).
    pub fn set_store_path(&mut self, path: PathBuf) {
        self.store_path = Some(path);
        self.reload_history();
    }

    /// Load an already-computed report directly into the Investigation screen.
    pub fn load_report(&mut self, report: InvestigationReport) {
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
        self.artifact_idx = 0;
        self.hex_offset = 0;
        self.search_query.clear();
        self.search_active = false;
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
            Ok(report) => self.load_report(report),
            Err(err) => {
                self.status_msg = format!("Error: {err}");
            }
        }
    }

    fn export_report_bundle(&mut self) {
        let Some(report) = &self.report else {
            self.status_msg = "No investigation loaded to export.".to_string();
            return;
        };
        let base = self
            .export_dir_override
            .clone()
            .unwrap_or_else(|| self.cwd.clone());
        let folder = format!("viewpoint-export-{}", sanitize_filename(&report.root_name));
        let out_dir = base.join(folder);
        match write_bundle(report, &out_dir) {
            Ok(files) => {
                self.status_msg = format!(
                    "[ok] Exported {} files to {}",
                    files.len(),
                    out_dir.display()
                );
            }
            Err(err) => {
                self.status_msg = format!("[!!] Export failed: {err}");
            }
        }
        self.show_export = false;
    }

    fn export_selected_artifact(&mut self) {
        let Some(report) = &self.report else {
            self.status_msg = "No investigation loaded to export.".to_string();
            return;
        };
        let target = report
            .artifacts
            .get(self.artifact_idx)
            .or_else(|| report.artifacts.first());
        let Some(art) = target else {
            self.status_msg = "No artifact selected.".to_string();
            self.show_export = false;
            return;
        };
        let Some(bytes) = &art.retained_bytes else {
            self.status_msg = format!(
                "[!] Raw bytes not retained in memory for {} ({})",
                art.id, art.name
            );
            self.show_export = false;
            return;
        };
        let base = self
            .export_dir_override
            .clone()
            .unwrap_or_else(|| self.cwd.clone());
        if let Err(err) = fs::create_dir_all(&base) {
            self.status_msg = format!("[!!] Export failed: {err}");
            self.show_export = false;
            return;
        }
        let fname = format!("{}_{}", art.id.0, sanitize_filename(&art.name));
        let target_path = base.join(fname);
        match fs::write(&target_path, bytes) {
            Ok(()) => {
                self.status_msg = format!(
                    "[ok] Exported {} ({} B) to {}",
                    art.id,
                    bytes.len(),
                    target_path.display()
                );
            }
            Err(err) => {
                self.status_msg = format!("[!!] Export failed: {err}");
            }
        }
        self.show_export = false;
    }

    /// Handle a `crossterm` key event.
    pub fn handle_key_event(&mut self, key: KeyEvent) {
        if key.kind == KeyEventKind::Release {
            return;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return;
        }
        if self.show_help {
            if matches!(
                key.code,
                KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q') | KeyCode::Enter
            ) {
                self.show_help = false;
            }
            return;
        }
        if self.show_export {
            match key.code {
                KeyCode::Esc | KeyCode::Char('q') => self.show_export = false,
                KeyCode::Char('r') => self.export_report_bundle(),
                KeyCode::Char('a') => self.export_selected_artifact(),
                _ => {}
            }
            return;
        }
        if self.search_active {
            match key.code {
                KeyCode::Esc => {
                    self.search_active = false;
                    self.search_query.clear();
                    self.scroll = 0;
                }
                KeyCode::Enter => {
                    self.search_active = false;
                    self.scroll = 0;
                }
                KeyCode::Backspace => {
                    self.search_query.pop();
                }
                KeyCode::Char(c) => self.search_query.push(c),
                _ => {}
            }
            return;
        }

        match key.code {
            KeyCode::Char('q') => self.should_quit = true,
            KeyCode::Char('?') => self.show_help = true,
            KeyCode::Char('e') if self.screen == Screen::Investigation && self.report.is_some() => {
                self.show_export = true;
            }
            KeyCode::Char('d') => {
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
                    let prev_tab = self.tab;
                    self.investigate(&path);
                    self.tab = prev_tab;
                }
            }
            KeyCode::Char('h') if self.screen != Screen::Home => self.screen = Screen::Home,
            KeyCode::Char('b') | KeyCode::Char('i') => self.screen = Screen::Browser,
            KeyCode::Char('w') => {
                self.reload_history();
                self.screen = Screen::Workspaces;
            }
            KeyCode::Char('y') => {
                self.reload_history();
                self.screen = Screen::History;
            }
            KeyCode::Char('/') if self.screen == Screen::Investigation => {
                self.search_active = true;
                self.search_query.clear();
                self.scroll = 0;
            }
            _ => match self.screen {
                Screen::Home => self.handle_home_key(key.code),
                Screen::Browser => self.handle_browser_key(key.code),
                Screen::Investigation => self.handle_inv_key(key.code),
                Screen::Workspaces | Screen::History => self.handle_history_key(key.code),
            },
        }
    }

    fn handle_home_key(&mut self, code: KeyCode) {
        match code {
            KeyCode::Enter => self.screen = Screen::Browser,
            KeyCode::Char('r') if self.report.is_some() => self.screen = Screen::Investigation,
            _ => {}
        }
    }

    fn handle_browser_key(&mut self, code: KeyCode) {
        match code {
            KeyCode::Up | KeyCode::Char('k') => {
                self.browser_sel = self.browser_sel.saturating_sub(1);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if self.browser_sel + 1 < self.entries.len() {
                    self.browser_sel += 1;
                }
            }
            KeyCode::PageUp => {
                self.browser_sel = self.browser_sel.saturating_sub(10);
            }
            KeyCode::PageDown => {
                self.browser_sel =
                    (self.browser_sel + 10).min(self.entries.len().saturating_sub(1));
            }
            KeyCode::Char('.') => {
                self.show_hidden = !self.show_hidden;
                self.reload_dir();
            }
            KeyCode::Enter => {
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
            KeyCode::Esc => self.screen = Screen::Home,
            _ => {}
        }
    }

    fn handle_history_key(&mut self, code: KeyCode) {
        match code {
            KeyCode::Esc => self.screen = Screen::Home,
            KeyCode::Up | KeyCode::Char('k') => {
                self.history_sel = self.history_sel.saturating_sub(1);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if self.history_sel + 1 < self.history_entries.len() {
                    self.history_sel += 1;
                }
            }
            KeyCode::Enter => {
                if let Some(entry) = self.history_entries.get(self.history_sel) {
                    if !entry.root_path.is_empty() {
                        let path = PathBuf::from(&entry.root_path);
                        if path.exists() {
                            self.investigate(&path);
                        } else {
                            self.status_msg = format!("File no longer exists: {}", entry.root_path);
                        }
                    } else {
                        self.status_msg =
                            "History entry has no recorded path (e.g. stdin).".to_string();
                    }
                }
            }
            _ => {}
        }
    }

    fn handle_inv_key(&mut self, code: KeyCode) {
        match code {
            KeyCode::Tab | KeyCode::Right | KeyCode::Char('l') => {
                self.tab = self.tab.next();
                self.scroll = 0;
            }
            KeyCode::BackTab | KeyCode::Left => {
                self.tab = self.tab.prev();
                self.scroll = 0;
            }
            KeyCode::Up | KeyCode::Char('k') => {
                if !self.search_query.is_empty() {
                    self.scroll = self.scroll.saturating_sub(1);
                } else if self.tab == Tab::Findings {
                    self.finding_sel = self.finding_sel.saturating_sub(1);
                } else if self.tab == Tab::Hex {
                    self.hex_offset = self.hex_offset.saturating_sub(16);
                } else {
                    self.scroll = self.scroll.saturating_sub(1);
                }
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if !self.search_query.is_empty() {
                    self.scroll = self.scroll.saturating_add(1);
                } else if self.tab == Tab::Findings {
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
            KeyCode::PageUp => {
                if self.tab == Tab::Hex && self.search_query.is_empty() {
                    self.hex_offset = self.hex_offset.saturating_sub(256);
                } else {
                    self.scroll = self.scroll.saturating_sub(12);
                }
            }
            KeyCode::PageDown => {
                if self.tab == Tab::Hex && self.search_query.is_empty() {
                    self.hex_offset = self.hex_offset.saturating_add(256);
                } else {
                    self.scroll = self.scroll.saturating_add(12);
                }
            }
            KeyCode::Home => {
                self.scroll = 0;
                self.hex_offset = 0;
            }
            KeyCode::Char('[') if self.tab == Tab::Hex => {
                self.artifact_idx = self.artifact_idx.saturating_sub(1);
                self.hex_offset = 0;
            }
            KeyCode::Char(']') if self.tab == Tab::Hex => {
                if let Some(report) = &self.report
                    && self.artifact_idx + 1 < report.artifacts.len()
                {
                    self.artifact_idx += 1;
                    self.hex_offset = 0;
                }
            }
            KeyCode::Enter if self.tab == Tab::Findings && self.search_query.is_empty() => {
                if let Some(report) = &self.report
                    && let Some(f) = report.findings.get(self.finding_sel)
                    && let Some(off) = f.offset
                {
                    if let Some(idx) = report.artifacts.iter().position(|a| a.id == f.artifact_id) {
                        self.artifact_idx = idx;
                    }
                    self.hex_offset = (off as usize) & !0x0f;
                    self.tab = Tab::Hex;
                    self.status_msg =
                        format!("Jumped to {} offset 0x{off:x} from {}", f.artifact_id, f.id);
                }
            }
            KeyCode::Esc => {
                if !self.search_query.is_empty() {
                    self.search_query.clear();
                    self.scroll = 0;
                } else {
                    self.screen = Screen::Browser;
                }
            }
            KeyCode::Char('1') => {
                self.search_query.clear();
                self.tab = Tab::Overview;
            }
            KeyCode::Char('2') => {
                self.search_query.clear();
                self.tab = Tab::Structure;
            }
            KeyCode::Char('3') => {
                self.search_query.clear();
                self.tab = Tab::Metadata;
            }
            KeyCode::Char('4') => {
                self.search_query.clear();
                self.tab = Tab::Contents;
            }
            KeyCode::Char('5') => {
                self.search_query.clear();
                self.tab = Tab::Decode;
            }
            KeyCode::Char('6') => {
                self.search_query.clear();
                self.tab = Tab::Findings;
            }
            KeyCode::Char('7') => {
                self.search_query.clear();
                self.tab = Tab::Hex;
            }
            KeyCode::Char('8') => {
                self.search_query.clear();
                self.tab = Tab::Report;
            }
            _ => {}
        }
    }

    fn pink(&self) -> Color {
        match self.color_support {
            ColorSupport::TrueColor => {
                Color::Rgb(BLUSH_PINK_RGB.0, BLUSH_PINK_RGB.1, BLUSH_PINK_RGB.2)
            }
            ColorSupport::Ansi256 => Color::Indexed(BLUSH_PINK_256),
            ColorSupport::Ansi16 => Color::LightMagenta,
            ColorSupport::None => Color::Reset,
        }
    }

    fn crimson(&self) -> Color {
        match self.color_support {
            ColorSupport::TrueColor => Color::Rgb(CRIMSON_RGB.0, CRIMSON_RGB.1, CRIMSON_RGB.2),
            ColorSupport::Ansi256 => Color::Indexed(CRIMSON_256),
            ColorSupport::Ansi16 => Color::Red,
            ColorSupport::None => Color::Reset,
        }
    }

    fn danger_red(&self) -> Color {
        match self.color_support {
            ColorSupport::TrueColor => {
                Color::Rgb(DANGER_RED_RGB.0, DANGER_RED_RGB.1, DANGER_RED_RGB.2)
            }
            ColorSupport::Ansi256 => Color::Indexed(DANGER_RED_256),
            ColorSupport::Ansi16 => Color::LightRed,
            ColorSupport::None => Color::Reset,
        }
    }

    fn wordmark_color(&self, row: usize) -> Color {
        let idx = row.min(WORDMARK_GRADIENT_RGB.len() - 1);
        match self.color_support {
            ColorSupport::TrueColor => {
                let (r, g, b) = WORDMARK_GRADIENT_RGB[idx];
                Color::Rgb(r, g, b)
            }
            ColorSupport::Ansi256 => Color::Indexed(WORDMARK_GRADIENT_256[idx]),
            ColorSupport::Ansi16 => {
                if idx < 3 {
                    Color::LightMagenta
                } else {
                    Color::White
                }
            }
            ColorSupport::None => Color::Reset,
        }
    }

    fn rounded_block<'a>(&self, title: impl Into<Line<'a>>) -> Block<'a> {
        Block::default()
            .title(title)
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(self.border_style())
    }

    fn border_style(&self) -> Style {
        if self.color_support.enabled() {
            Style::default().fg(self.crimson())
        } else {
            Style::default()
        }
    }

    fn accent_style(&self) -> Style {
        if self.color_support.enabled() {
            Style::default()
                .fg(self.pink())
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().add_modifier(Modifier::BOLD)
        }
    }

    fn text_style(&self) -> Style {
        if self.color_support.enabled() {
            Style::default().fg(Color::White)
        } else {
            Style::default()
        }
    }

    fn dim_style(&self) -> Style {
        if self.color_support.enabled() {
            Style::default().fg(Color::Gray)
        } else {
            Style::default()
        }
    }

    fn red_style(&self) -> Style {
        if self.color_support.enabled() {
            Style::default()
                .fg(self.danger_red())
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().add_modifier(Modifier::BOLD)
        }
    }

    fn yellow_style(&self) -> Style {
        if self.color_support.enabled() {
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().add_modifier(Modifier::BOLD)
        }
    }

    fn green_style(&self) -> Style {
        if self.color_support.enabled() {
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().add_modifier(Modifier::BOLD)
        }
    }

    fn highlight_style(&self) -> Style {
        if self.color_support.enabled() {
            Style::default()
                .bg(self.pink())
                .fg(Color::Black)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().add_modifier(Modifier::REVERSED)
        }
    }

    /// Render the current screen into a `ratatui::Frame`.
    pub fn render(&mut self, frame: &mut Frame<'_>) {
        let area = frame.area();
        let footer_text = if self.search_active {
            format!(
                " Search all artifacts: {}_  (Enter apply, Esc clear)",
                self.search_query
            )
        } else if !self.search_query.is_empty() && self.screen == Screen::Investigation {
            format!(
                " Filter: '{}' (Esc clear)   ? help   / search   e export   d deep   h home   q quit",
                self.search_query
            )
        } else {
            " ? help   / search   e export   d deep   h home   q quit".to_string()
        };

        if self.screen == Screen::Home {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Min(1), Constraint::Length(1)])
                .split(area);
            self.render_home(frame, chunks[0]);
            let footer = Paragraph::new(Span::styled(
                clip_plain(&footer_text, area.width as usize),
                self.dim_style(),
            ));
            frame.render_widget(footer, chunks[1]);
        } else {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(3),
                    Constraint::Min(1),
                    Constraint::Length(1),
                ])
                .split(area);

            let screen_label = match self.screen {
                Screen::Home => "HOME",
                Screen::Browser => "BROWSER",
                Screen::Investigation => "INVESTIGATION",
                Screen::Workspaces => "WORKSPACES",
                Screen::History => "HISTORY",
            };
            let header = Paragraph::new(Line::from(vec![
                Span::styled(" [X] ", self.border_style()),
                Span::styled("VIEWPOINT ", self.accent_style()),
                Span::styled("// GOD'S EYE  ", self.dim_style()),
                Span::styled("mode: ", self.text_style()),
                Span::styled(self.mode.to_string(), self.accent_style()),
                Span::styled(format!("  [{screen_label}]"), self.text_style()),
            ]))
            .block(self.rounded_block(""));
            frame.render_widget(header, chunks[0]);

            match self.screen {
                Screen::Home => self.render_home(frame, chunks[1]),
                Screen::Browser => self.render_browser(frame, chunks[1]),
                Screen::Investigation => self.render_investigation(frame, chunks[1]),
                Screen::Workspaces => self.render_workspaces(frame, chunks[1]),
                Screen::History => self.render_history(frame, chunks[1]),
            }

            let footer = Paragraph::new(Span::styled(
                clip_plain(&footer_text, area.width as usize),
                self.dim_style(),
            ));
            frame.render_widget(footer, chunks[2]);
        }

        if self.show_help {
            self.render_help_overlay(frame, area);
        } else if self.show_export {
            self.render_export_overlay(frame, area);
        }
    }

    fn render_home(&self, frame: &mut Frame<'_>, area: Rect) {
        let inner_w = area.width.saturating_sub(2) as usize;
        let inner_h = area.height.saturating_sub(2) as usize;
        let styled = styled_banner_lines(inner_w);
        let max_banner_w = styled
            .iter()
            .map(|(l, _)| display_width(l))
            .max()
            .unwrap_or(0);
        let left_pad = " ".repeat(inner_w.saturating_sub(max_banner_w) / 2);

        let mut lines = Vec::new();
        if inner_h >= styled.len() + 6 {
            lines.push(Line::from(""));
        }
        for (b, role) in styled {
            let style = match role {
                BannerLineRole::XMark => {
                    if self.color_support.enabled() {
                        Style::default().fg(self.crimson())
                    } else {
                        Style::default()
                    }
                }
                BannerLineRole::Wordmark(row) => {
                    if self.color_support.enabled() {
                        Style::default().fg(self.wordmark_color(row))
                    } else {
                        Style::default()
                    }
                }
                BannerLineRole::Tagline | BannerLineRole::Plain => self.accent_style(),
                BannerLineRole::Blank => Style::default(),
            };
            if role == BannerLineRole::Blank {
                lines.push(Line::from(""));
            } else {
                lines.push(Line::from(Span::styled(format!("{left_pad}{b}"), style)));
            }
        }
        lines.push(Line::from(""));

        let menu = if self.report.is_some() {
            "[Enter] Browse   [r] Resume   [w] Workspaces   [y] History   [d] Deep"
        } else {
            "[Enter] Browse   [w] Workspaces   [y] History   [d] Deep   [?] Help"
        };
        let menu_pad = " ".repeat(inner_w.saturating_sub(display_width(menu)) / 2);
        lines.push(Line::from(Span::styled(
            format!("{menu_pad}{menu}"),
            self.text_style(),
        )));

        if inner_h >= lines.len() + 3 {
            lines.push(Line::from(""));
            let recent_items: Vec<String> = if !self.recent.is_empty() {
                self.recent.iter().take(2).cloned().collect()
            } else {
                self.history_entries
                    .iter()
                    .take(2)
                    .map(|e| format!("{} ({})", e.root_name, e.format_label))
                    .collect()
            };
            if !recent_items.is_empty() {
                let title = "Recent:";
                let tpad = " ".repeat(inner_w.saturating_sub(display_width(title)) / 2);
                lines.push(Line::from(Span::styled(
                    format!("{tpad}{title}"),
                    self.accent_style(),
                )));
                for r in recent_items {
                    let item = clip_plain(&r, inner_w.saturating_sub(6));
                    let ipad = " ".repeat(inner_w.saturating_sub(display_width(&item)) / 2);
                    lines.push(Line::from(Span::styled(
                        format!("{ipad}{item}"),
                        self.dim_style(),
                    )));
                }
            }
        }

        let body = Paragraph::new(lines)
            .block(self.rounded_block(Span::styled(" VIEWPOINT v1.1 ", self.accent_style())));
        frame.render_widget(body, area);
    }

    fn render_workspaces(&self, frame: &mut Frame<'_>, area: Rect) {
        let db_label = self
            .store_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "(none — no writable HOME/XDG_DATA_HOME)".to_string());
        let db_exists = self.store_path.as_ref().is_some_and(|p| p.exists());
        let lines = vec![
            Line::from(""),
            Line::from(Span::styled(
                "  SQLite Workspace Store",
                self.accent_style(),
            )),
            Line::from(Span::styled(
                format!("    Path:          {db_label}"),
                self.text_style(),
            )),
            Line::from(Span::styled(
                format!(
                    "    Status:        {}",
                    if db_exists {
                        "[ok] active"
                    } else {
                        "[i] not yet created (created on first CLI investigation)"
                    }
                ),
                if db_exists {
                    self.green_style()
                } else {
                    self.dim_style()
                },
            )),
            Line::from(Span::styled(
                format!("    Investigations: {}", self.history_entries.len()),
                self.text_style(),
            )),
            Line::from(""),
            Line::from(Span::styled(
                "  Press [y] History, [b] Browse, [h] Home, [?] Help.",
                self.dim_style(),
            )),
        ];
        let body = Paragraph::new(lines)
            .block(self.rounded_block(Span::styled(" Workspaces ", self.accent_style())))
            .wrap(Wrap { trim: false });
        frame.render_widget(body, area);
    }

    fn render_history(&self, frame: &mut Frame<'_>, area: Rect) {
        if self.history_entries.is_empty() {
            let empty = Paragraph::new(vec![
                Line::from(""),
                Line::from(Span::styled(
                    "  [i] No recorded investigations found in workspace history.",
                    self.text_style(),
                )),
                Line::from(Span::styled(
                    "  Run `viewpoint <path>` to populate history automatically.",
                    self.dim_style(),
                )),
            ])
            .block(self.rounded_block(Span::styled(" History ", self.accent_style())));
            frame.render_widget(empty, area);
            return;
        }
        let inner_h = area.height.saturating_sub(2).max(1) as usize;
        let start = self.history_sel.saturating_sub(inner_h / 2);
        let items: Vec<ListItem<'_>> = self
            .history_entries
            .iter()
            .enumerate()
            .skip(start)
            .take(inner_h)
            .map(|(idx, e)| {
                let short_sha: String = e.root_sha256.chars().take(12).collect();
                let row = format!(
                    " #{:<3} {:<24} {:<10} {:<6} find={:<3} sha={short_sha}  {}",
                    e.id,
                    clip_plain(&e.root_name, 24),
                    clip_plain(&e.format_label, 10),
                    e.mode,
                    e.findings_count,
                    clip_plain(&e.finished_at, 19)
                );
                let style = if idx == self.history_sel {
                    self.highlight_style()
                } else {
                    self.text_style()
                };
                ListItem::new(row).style(style)
            })
            .collect();
        let list = List::new(items).block(self.rounded_block(Span::styled(
            format!(
                " History ({} entries — Enter to reopen) ",
                self.history_entries.len()
            ),
            self.accent_style(),
        )));
        frame.render_widget(list, area);
    }

    fn render_browser(&mut self, frame: &mut Frame<'_>, area: Rect) {
        let inner_h = area.height.saturating_sub(2) as usize;
        let list_h = inner_h.max(1);
        if self.browser_sel < self.browser_scroll {
            self.browser_scroll = self.browser_sel;
        } else if self.browser_sel >= self.browser_scroll + list_h {
            self.browser_scroll = self.browser_sel + 1 - list_h;
        }
        let items: Vec<ListItem<'_>> = self
            .entries
            .iter()
            .enumerate()
            .skip(self.browser_scroll)
            .take(list_h)
            .map(|(idx, e)| {
                let marker = if e.is_dir { "[DIR]" } else { "     " };
                let size_s = if e.is_dir {
                    "-".to_string()
                } else {
                    format!("{} B", e.size)
                };
                let row = format!(" {marker} {:<44} {:>12}", e.name, size_s);
                let style = if idx == self.browser_sel {
                    self.highlight_style()
                } else {
                    self.text_style()
                };
                ListItem::new(row).style(style)
            })
            .collect();
        let title = format!(
            " Browser: {} ([.] hidden={}) ",
            self.cwd.display(),
            if self.show_hidden { "on" } else { "off" }
        );
        let list =
            List::new(items).block(self.rounded_block(Span::styled(title, self.accent_style())));
        frame.render_widget(list, area);
    }

    fn render_investigation(&self, frame: &mut Frame<'_>, area: Rect) {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(3), Constraint::Min(1)])
            .split(area);

        let titles: Vec<Line<'_>> = Tab::ALL.iter().map(|t| Line::from(t.title())).collect();
        let tabs = Tabs::new(titles)
            .select(self.tab.index())
            .block(self.rounded_block(Span::styled(" Tabs (1-8 / Tab) ", self.accent_style())))
            .style(self.text_style())
            .highlight_style(self.highlight_style());
        frame.render_widget(tabs, chunks[0]);

        let Some(report) = &self.report else {
            let empty = Paragraph::new("  No investigation loaded.").block(self.rounded_block(""));
            frame.render_widget(empty, chunks[1]);
            return;
        };

        let width = chunks[1].width.saturating_sub(2) as usize;

        // Global search across all artifacts when a search query is active.
        if !self.search_query.is_empty() {
            let content_h = chunks[1].height.saturating_sub(2).max(1) as usize;
            let lines = self.build_global_search_lines(report, width);
            let skip = self.scroll.min(lines.len().saturating_sub(1));
            let visible: Vec<Line<'_>> = lines.into_iter().skip(skip).take(content_h).collect();
            let body = Paragraph::new(visible).block(self.rounded_block(Span::styled(
                format!(" Search across all artifacts: '{}' ", self.search_query),
                self.accent_style(),
            )));
            frame.render_widget(body, chunks[1]);
            return;
        }

        // Findings tab includes a compact plain-English explanation strip at the bottom.
        if self.tab == Tab::Findings && chunks[1].height >= 10 {
            let fchunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Min(4), Constraint::Length(5)])
                .split(chunks[1]);
            let list_h = fchunks[0].height.saturating_sub(2).max(1) as usize;
            let lines = self.build_tab_lines(report, width, list_h);
            let list_widget = Paragraph::new(lines).block(self.rounded_block(Span::styled(
                format!(
                    " FINDINGS ({}) — Enter jumps to Hex ",
                    report.findings.len()
                ),
                self.accent_style(),
            )));
            frame.render_widget(list_widget, fchunks[0]);

            let detail_lines = if let Some(f) = report.findings.get(self.finding_sel) {
                let (plain, next) = explain_finding(f);
                vec![
                    Line::from(Span::styled(
                        format!(
                            " {} {}",
                            severity_symbol(f.severity),
                            clip_plain(&f.title, width.saturating_sub(8))
                        ),
                        match f.severity {
                            Severity::Critical | Severity::High => self.red_style(),
                            Severity::Medium => self.yellow_style(),
                            Severity::Low | Severity::Info => self.dim_style(),
                        },
                    )),
                    Line::from(Span::styled(
                        format!(" {}", clip_plain(&plain, width.saturating_sub(4))),
                        self.text_style(),
                    )),
                    Line::from(Span::styled(
                        if f.severity >= Severity::Medium && !next.is_empty() {
                            format!(" Next: {}", clip_plain(&next, width.saturating_sub(10)))
                        } else {
                            String::new()
                        },
                        self.accent_style(),
                    )),
                ]
            } else {
                vec![Line::from(Span::styled(
                    " No finding selected.",
                    self.dim_style(),
                ))]
            };
            let detail = Paragraph::new(detail_lines)
                .block(self.rounded_block(Span::styled(" Explanation ", self.accent_style())))
                .wrap(Wrap { trim: false });
            frame.render_widget(detail, fchunks[1]);
            return;
        }

        let content_h = chunks[1].height.saturating_sub(2).max(1) as usize;
        let lines = self.build_tab_lines(report, width, content_h);
        let skip = if self.tab == Tab::Hex || self.tab == Tab::Findings {
            0
        } else {
            self.scroll.min(lines.len().saturating_sub(1))
        };
        let visible: Vec<Line<'_>> = lines.into_iter().skip(skip).take(content_h).collect();
        let body = Paragraph::new(visible).block(self.rounded_block(Span::styled(
            format!(" {} ", self.tab.title()),
            self.accent_style(),
        )));
        frame.render_widget(body, chunks[1]);
    }

    fn build_global_search_lines(
        &self,
        report: &InvestigationReport,
        width: usize,
    ) -> Vec<Line<'_>> {
        let q = self.search_query.to_ascii_lowercase();
        let mut out = Vec::new();
        let max_text = width.saturating_sub(18);

        for a in &report.artifacts {
            let mut art_hits = Vec::new();
            if a.name.to_ascii_lowercase().contains(&q)
                || a.id.0.to_ascii_lowercase().contains(&q)
                || a.identification
                    .primary
                    .label
                    .to_ascii_lowercase()
                    .contains(&q)
            {
                art_hits.push(format!(
                    "  [identity] {} ({})",
                    a.name, a.identification.primary.label
                ));
            }
            for m in &a.metadata {
                let s = format!("[{}] {} = {}", m.group, m.key, m.value);
                if s.to_ascii_lowercase().contains(&q) {
                    art_hits.push(format!("  [meta] {}", clip_plain(&s, max_text)));
                }
            }
            for ind in &a.indicators {
                let s = format!("{}: {}", ind.kind, ind.value);
                if s.to_ascii_lowercase().contains(&q) {
                    art_hits.push(format!("  [indicator] {}", clip_plain(&s, max_text)));
                }
            }
            for hit in &a.sample_strings {
                if hit.value.to_ascii_lowercase().contains(&q) {
                    art_hits.push(format!(
                        "  [str @0x{:x}] {}",
                        hit.offset,
                        clip_plain(&hit.value, max_text)
                    ));
                }
            }
            for node in &a.structure {
                let s = format!("{} {}", node.name, node.detail);
                if s.to_ascii_lowercase().contains(&q) {
                    art_hits.push(format!("  [struct] {}", clip_plain(&s, max_text)));
                }
            }
            if let Some(prev) = &a.text_preview
                && prev.to_ascii_lowercase().contains(&q)
            {
                art_hits.push(format!(
                    "  [text] {}",
                    clip_plain(&prev.replace('\n', " "), max_text)
                ));
            }
            if !art_hits.is_empty() {
                out.push(Line::from(Span::styled(
                    format!(" {} {}", a.id, a.name),
                    self.accent_style(),
                )));
                for h in art_hits.into_iter().take(12) {
                    out.push(Line::from(Span::styled(h, self.text_style())));
                }
            }
        }

        for f in &report.findings {
            let hay = format!("{} {} {}", f.title, f.description, f.evidence).to_ascii_lowercase();
            if hay.contains(&q) {
                out.push(Line::from(Span::styled(
                    format!(
                        " {} {} {} ({})",
                        severity_symbol(f.severity),
                        f.id,
                        clip_plain(&f.title, width.saturating_sub(24)),
                        f.artifact_id
                    ),
                    match f.severity {
                        Severity::Critical | Severity::High => self.red_style(),
                        Severity::Medium => self.yellow_style(),
                        Severity::Low | Severity::Info => self.text_style(),
                    },
                )));
            }
        }

        if out.is_empty() {
            out.push(Line::from(Span::styled(
                format!(
                    " [i] No matches found across all artifacts for '{}'.",
                    self.search_query
                ),
                self.dim_style(),
            )));
        }
        out
    }

    fn build_tab_lines(
        &self,
        report: &InvestigationReport,
        width: usize,
        content_h: usize,
    ) -> Vec<Line<'_>> {
        let mut out = Vec::new();
        let accent = self.accent_style();
        let text_w = width.saturating_sub(4);

        match self.tab {
            Tab::Overview => {
                let verdict = compute_verdict(report);
                let flags = collect_flags(report);
                let v_style = match verdict.level {
                    VerdictLevel::Dangerous => self.red_style(),
                    VerdictLevel::Suspicious => self.yellow_style(),
                    VerdictLevel::NoThreatsFound => self.green_style(),
                };
                let b_style = self.border_style();

                // 1. Verdict first (rounded border inline box)
                let box_w = text_w.clamp(24, 68);
                let inner_w = box_w.saturating_sub(4);
                let v_title = "─ VERDICT ";
                let v_dashes = box_w.saturating_sub(2 + display_width(v_title));
                out.push(Line::from(vec![
                    Span::styled(" ╭─ ", b_style),
                    Span::styled("VERDICT", accent),
                    Span::styled(format!(" {}╮", "─".repeat(v_dashes)), b_style),
                ]));
                let v_text = format!("{} {}", verdict.level.symbol(), verdict.level.label());
                let v_pad = " ".repeat(inner_w.saturating_sub(display_width(&v_text)));
                out.push(Line::from(vec![
                    Span::styled(" │ ", b_style),
                    Span::styled(v_text, v_style),
                    Span::styled(format!("{v_pad} │"), b_style),
                ]));
                out.push(Line::from(Span::styled(
                    format!(" ╰{}╯", "─".repeat(box_w.saturating_sub(2))),
                    b_style,
                )));

                // 2. Flags box (rounded, directly under verdict when present)
                if !flags.is_empty() {
                    let f_title = format!("FLAGS FOUND ({})", flags.len());
                    let f_hdr = format!("─ {f_title} ");
                    let f_dashes = box_w.saturating_sub(2 + display_width(&f_hdr));
                    out.push(Line::from(vec![
                        Span::styled(" ╭─ ", b_style),
                        Span::styled(f_title, accent),
                        Span::styled(format!(" {}╮", "─".repeat(f_dashes)), b_style),
                    ]));
                    for fl in flags.iter().take(3) {
                        let txt = format!("[ok] {}", clip_plain(fl, inner_w.saturating_sub(5)));
                        let pad = " ".repeat(inner_w.saturating_sub(display_width(&txt)));
                        out.push(Line::from(vec![
                            Span::styled(" │ ", b_style),
                            Span::styled(txt, self.green_style()),
                            Span::styled(format!("{pad} │"), b_style),
                        ]));
                    }
                    out.push(Line::from(Span::styled(
                        format!(" ╰{}╯", "─".repeat(box_w.saturating_sub(2))),
                        b_style,
                    )));
                }

                // 3. File & Type (hashes moved to METADATA tab)
                if let Some(root) = report.artifacts.first() {
                    let fname = shorten_middle(&report.root_name, text_w.saturating_sub(8));
                    let ftype = format!(
                        "{}, {}",
                        root.identification.primary.label,
                        format_human_size(root.size)
                    );
                    out.push(Line::from(vec![
                        Span::styled("  File  ", self.dim_style()),
                        Span::styled(fname, self.text_style()),
                    ]));
                    out.push(Line::from(vec![
                        Span::styled("  Type  ", self.dim_style()),
                        Span::styled(
                            clip_plain(&ftype, text_w.saturating_sub(8)),
                            self.text_style(),
                        ),
                    ]));
                }

                // 4. Inside (concise summary)
                let children: Vec<&ArtifactRecord> = report.artifacts.iter().skip(1).collect();
                if !children.is_empty() {
                    let finding_arts: HashSet<&str> = report
                        .findings
                        .iter()
                        .map(|f| f.artifact_id.0.as_str())
                        .collect();
                    let pdf_streams = children
                        .iter()
                        .filter(|a| {
                            !finding_arts.contains(a.id.0.as_str())
                                && !a.indicators.iter().any(|i| i.kind == "flag_pattern")
                                && a.transformation_chain
                                    .last()
                                    .is_some_and(|s| s.method == "pdf_flate_stream")
                        })
                        .count();
                    out.push(Line::from(""));
                    out.push(Line::from(Span::styled("  INSIDE", accent)));
                    if pdf_streams > 0 {
                        out.push(Line::from(Span::styled(
                            format!(
                                "    {pdf_streams} compressed PDF {}",
                                if pdf_streams == 1 {
                                    "stream"
                                } else {
                                    "streams"
                                }
                            ),
                            self.text_style(),
                        )));
                    } else {
                        for a in children.iter().take(2) {
                            let short = short_child_name(&report.root_name, &a.name);
                            out.push(Line::from(Span::styled(
                                format!(
                                    "    {} ({})",
                                    clip_plain(short, text_w.saturating_sub(18)),
                                    format_human_size(a.size)
                                ),
                                self.text_style(),
                            )));
                        }
                    }
                }

                // 5. Top findings (fits cleanly in 80x24)
                if !report.findings.is_empty() {
                    out.push(Line::from(""));
                    out.push(Line::from(Span::styled("  FINDINGS", accent)));
                    for f in report.findings.iter().take(3) {
                        let (plain, _) = explain_finding(f);
                        let sev_style = match f.severity {
                            Severity::Critical | Severity::High => self.red_style(),
                            Severity::Medium => self.yellow_style(),
                            Severity::Low | Severity::Info => self.dim_style(),
                        };
                        let sev_tag = format!("    {} ", severity_symbol(f.severity));
                        let line_txt = clip_plain(&plain, text_w.saturating_sub(10));
                        out.push(Line::from(vec![
                            Span::styled(sev_tag, sev_style),
                            Span::styled(line_txt, self.text_style()),
                        ]));
                    }
                }
            }
            Tab::Structure => {
                for a in &report.artifacts {
                    out.push(Line::from(Span::styled(
                        format!(" {} ({})", a.id, a.name),
                        accent,
                    )));
                    if a.structure.is_empty() {
                        out.push(Line::from(Span::styled(
                            "  (no structured nodes parsed)",
                            self.dim_style(),
                        )));
                    }
                    for n in &a.structure {
                        out.push(Line::from(Span::styled(
                            format!(
                                "  0x{:06x} (+{:>6})  {:<12} {}",
                                n.offset, n.size, n.name, n.detail
                            ),
                            self.text_style(),
                        )));
                    }
                }
            }
            Tab::Metadata => {
                if let Some(root) = report.artifacts.first() {
                    out.push(Line::from(Span::styled(" Hashes & Entropy", accent)));
                    out.push(Line::from(Span::styled(
                        format!(
                            "  Entropy: {:.2} bits/byte ({})",
                            root.entropy.overall, root.entropy.classification
                        ),
                        self.dim_style(),
                    )));
                    out.push(Line::from(Span::styled(
                        format!("  CRC32:   {}", root.hashes.crc32),
                        self.dim_style(),
                    )));
                    out.push(Line::from(Span::styled(
                        format!("  MD5:     {}", root.hashes.md5),
                        self.dim_style(),
                    )));
                    out.push(Line::from(Span::styled(
                        format!("  SHA-1:   {}", root.hashes.sha1),
                        self.dim_style(),
                    )));
                    out.push(Line::from(Span::styled(
                        format!("  SHA-256: {}", root.hashes.sha256),
                        self.dim_style(),
                    )));
                    out.push(Line::from(""));
                }
                for a in &report.artifacts {
                    if a.metadata.is_empty() {
                        continue;
                    }
                    out.push(Line::from(Span::styled(
                        format!(" {} ({})", a.id, a.name),
                        accent,
                    )));
                    for m in &a.metadata {
                        out.push(Line::from(Span::styled(
                            format!("  [{}] {} = {}", m.group, m.key, m.value),
                            self.text_style(),
                        )));
                    }
                }
                if out.is_empty() {
                    out.push(Line::from(Span::styled(
                        "  [i] No structured metadata extracted.",
                        self.dim_style(),
                    )));
                }
            }
            Tab::Contents => {
                out.push(Line::from(Span::styled(
                    format!(" Artifact Tree ({} total)", report.artifacts.len()),
                    accent,
                )));
                for a in &report.artifacts {
                    let pad = "  ".repeat(a.depth);
                    let via = a
                        .transformation_chain
                        .last()
                        .map(|s| format!(" [{}]", s.method))
                        .unwrap_or_default();
                    out.push(Line::from(Span::styled(
                        format!(
                            "  {pad}{} {} — {} ({} B){via}",
                            a.id, a.name, a.identification.primary.label, a.size
                        ),
                        self.text_style(),
                    )));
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
                    out.push(Line::from(Span::styled(
                        format!(
                            "  {} {}: {} ({} B)",
                            a.id,
                            a.name,
                            chain.join(" -> "),
                            a.size
                        ),
                        self.text_style(),
                    )));
                }
                if !found {
                    out.push(Line::from(Span::styled(
                        "  [i] No decoded/extracted chains.",
                        self.dim_style(),
                    )));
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
                    let sym = severity_symbol(f.severity);
                    let sev = match f.severity {
                        Severity::Critical => "CRIT",
                        Severity::High => "HIGH",
                        Severity::Medium => "MED ",
                        Severity::Low => "LOW ",
                        Severity::Info => "INFO",
                    };
                    let row = format!(
                        " {sym} {} [{sev}] {:>7}  {}",
                        f.id,
                        off,
                        clip_plain(&f.title, width.saturating_sub(24))
                    );
                    let style = if idx == self.finding_sel {
                        self.highlight_style()
                    } else {
                        match f.severity {
                            Severity::Critical | Severity::High => self.red_style(),
                            Severity::Medium => self.yellow_style(),
                            Severity::Low | Severity::Info => self.text_style(),
                        }
                    };
                    out.push(Line::from(Span::styled(row, style)));
                }
                if out.is_empty() {
                    out.push(Line::from(Span::styled(
                        "  [ok] No findings recorded.",
                        self.green_style(),
                    )));
                }
            }
            Tab::Hex => {
                let target = report
                    .artifacts
                    .get(self.artifact_idx)
                    .or_else(|| report.artifacts.first());
                if let Some(art) = target {
                    out.push(Line::from(Span::styled(
                        format!(
                            " Artifact {} ({}, {} B) — [[]/[]] switch artifact, [e] export",
                            art.id, art.name, art.size
                        ),
                        accent,
                    )));
                    if let Some(bytes) = &art.retained_bytes {
                        let start = self.hex_offset.min(bytes.len().saturating_sub(1));
                        let rows = content_h.saturating_sub(1).max(1);
                        for row in 0..rows {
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
                            out.push(Line::from(Span::styled(
                                format!(" {off:08x}  {hex} |{asc}|"),
                                self.text_style(),
                            )));
                        }
                    } else {
                        out.push(Line::from(Span::styled(
                            "  [i] Raw bytes not retained in memory for this artifact.",
                            self.dim_style(),
                        )));
                    }
                }
            }
            Tab::Report => {
                let md = viewpoint_report::render_markdown(report);
                for line in md.lines() {
                    out.push(Line::from(Span::styled(
                        format!("  {}", clip_plain(line, text_w)),
                        self.text_style(),
                    )));
                }
            }
        }
        out
    }

    fn render_help_overlay(&self, frame: &mut Frame<'_>, area: Rect) {
        let popup = centered_rect(area, 64, 18);
        frame.render_widget(Clear, popup);
        let lines = vec![
            Line::from(Span::styled(" Navigation", self.accent_style())),
            Line::from("  [h] Home   [b] Browse   [w] Workspaces   [y] History"),
            Line::from("  [j]/[k] or Up/Down Move / Scroll   [Enter] Open / Jump"),
            Line::from("  [1]-[8] or Tab/Shift+Tab Switch investigation tabs"),
            Line::from("  [[] / []] Switch artifact in Hex view"),
            Line::from(""),
            Line::from(Span::styled(" Tools", self.accent_style())),
            Line::from("  [/] Search across all artifacts   [Esc] Clear / Back"),
            Line::from("  [e] Export selected artifact or full report bundle"),
            Line::from("  [d] Toggle deep mode              [q] Quit"),
            Line::from(""),
            Line::from(Span::styled(" Symbol Legend", self.accent_style())),
            Line::from(vec![
                Span::styled("  [!!] ", self.red_style()),
                Span::raw("Critical / High    "),
                Span::styled("[!] ", self.yellow_style()),
                Span::raw("Medium / Warning"),
            ]),
            Line::from(vec![
                Span::styled("  [i]  ", self.dim_style()),
                Span::raw("Info / Note        "),
                Span::styled("[ok] ", self.green_style()),
                Span::raw("No threats / Passed"),
            ]),
            Line::from(""),
            Line::from(Span::styled(
                " Press [?] or [Esc] to close",
                self.dim_style(),
            )),
        ];
        let help = Paragraph::new(lines).block(
            self.rounded_block(Span::styled(" Help — VIEWPOINT v1.1 ", self.accent_style())),
        );
        frame.render_widget(help, popup);
    }

    fn render_export_overlay(&self, frame: &mut Frame<'_>, area: Rect) {
        let popup = centered_rect(area, 60, 9);
        frame.render_widget(Clear, popup);
        let art_label = self
            .report
            .as_ref()
            .and_then(|r| {
                r.artifacts
                    .get(self.artifact_idx)
                    .or_else(|| r.artifacts.first())
            })
            .map(|a| format!("{} ({})", a.id, a.name))
            .unwrap_or_else(|| "none".to_string());
        let lines = vec![
            Line::from(""),
            Line::from(Span::styled(
                "  [r]  Export full report bundle (JSON, MD, HTML + extracted)",
                self.text_style(),
            )),
            Line::from(Span::styled(
                format!(
                    "  [a]  Export selected artifact bytes: {}",
                    clip_plain(&art_label, 28)
                ),
                self.text_style(),
            )),
            Line::from(""),
            Line::from(Span::styled("  [Esc] Cancel", self.dim_style())),
        ];
        let exp = Paragraph::new(lines)
            .block(self.rounded_block(Span::styled(" Export ", self.accent_style())));
        frame.render_widget(exp, popup);
    }
}

fn centered_rect(area: Rect, max_w: u16, max_h: u16) -> Rect {
    let w = max_w.min(area.width.saturating_sub(2)).max(20);
    let h = max_h.min(area.height.saturating_sub(2)).max(6);
    let x = area.x + area.width.saturating_sub(w) / 2;
    let y = area.y + area.height.saturating_sub(h) / 2;
    Rect::new(x, y, w, h)
}

fn default_history_path() -> Option<PathBuf> {
    if let Some(xdg) = env::var_os("XDG_DATA_HOME") {
        Some(PathBuf::from(xdg).join("viewpoint").join("history.db"))
    } else {
        env::var_os("HOME").map(|h| {
            PathBuf::from(h)
                .join(".local")
                .join("share")
                .join("viewpoint")
                .join("history.db")
        })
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

struct TerminalCleanup;

impl Drop for TerminalCleanup {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), crossterm::cursor::Show, LeaveAlternateScreen);
    }
}

/// Launch the interactive TUI loop. Returns cleanly with an error if not on a TTY.
pub fn run_tui(initial_path: Option<PathBuf>, mode: InvestigationMode) -> io::Result<()> {
    if !io::stdout().is_terminal() || !io::stdin().is_terminal() {
        return Err(io::Error::other(
            "interactive TUI requires a terminal (TTY); pass a path to run non-interactively",
        ));
    }
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let _cleanup = TerminalCleanup;

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    let mut app = App::new(initial_path, mode);
    while !app.should_quit {
        terminal.draw(|f| app.render(f))?;
        if event::poll(Duration::from_millis(100))?
            && let Event::Key(key) = event::read()?
        {
            app.handle_key_event(key);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

    fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn renders_home_at_40_60_80_120_200_without_panic() {
        for &(w, h) in &[(40u16, 24u16), (60, 24), (80, 24), (120, 30), (200, 40)] {
            let backend = TestBackend::new(w, h);
            let mut terminal = Terminal::new(backend).expect("test terminal");
            let mut app = App::new(None, InvestigationMode::Default);
            terminal.draw(|f| app.render(f)).expect("draw");
            let text = buffer_text(&terminal);
            assert!(text.contains("VIEWPOINT"), "missing VIEWPOINT at {w}x{h}");
            assert!(
                text.contains("G O D ' S   E Y E") || text.contains("GOD'S EYE"),
                "missing GOD'S EYE at {w}x{h}:\n{text}"
            );
            assert!(
                text.contains('╭') && text.contains('╯'),
                "missing rounded borders at {w}x{h}"
            );
            assert!(!text.contains("+--"), "found +-- box at {w}x{h}");
        }
    }

    #[test]
    fn handles_navigation_help_search_export_and_quit() {
        let engine = default_engine();
        let report = engine.investigate_bytes(
            "flag_demo.txt",
            None,
            b"hello world CTFlearn{tui_test_ok} secret_marker\n".to_vec(),
            InvestigationMode::Default,
            None,
            None,
        );
        let export_dir = std::env::temp_dir().join(format!("vp_tui_exp_{}", std::process::id()));
        let _ = fs::remove_dir_all(&export_dir);

        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).expect("test terminal");
        let mut app = App::new(None, InvestigationMode::Default);
        app.set_export_dir(export_dir.clone());
        app.load_report(report);

        // Overview shows verdict + flag box
        terminal.draw(|f| app.render(f)).expect("draw overview");
        let ov = buffer_text(&terminal);
        assert!(ov.contains("NO THREATS FOUND"));
        assert!(ov.contains("CTFlearn{tui_test_ok}"));
        assert!(ov.contains('╭') && ov.contains('╯'));
        assert!(!ov.contains("+--"));
        assert!(!ov.contains("CRC32"));
        assert!(ov.contains("? help   / search   e export   d deep   h home   q quit"));

        // Help overlay (`?`)
        app.handle_key_event(KeyEvent::from(KeyCode::Char('?')));
        assert!(app.show_help);
        terminal.draw(|f| app.render(f)).expect("draw help");
        assert!(buffer_text(&terminal).contains("Symbol Legend"));
        app.handle_key_event(KeyEvent::from(KeyCode::Esc));
        assert!(!app.show_help);

        // Global search across all artifacts (`/`)
        app.handle_key_event(KeyEvent::from(KeyCode::Char('/')));
        for c in "secret_marker".chars() {
            app.handle_key_event(KeyEvent::from(KeyCode::Char(c)));
        }
        app.handle_key_event(KeyEvent::from(KeyCode::Enter));
        terminal.draw(|f| app.render(f)).expect("draw search");
        let search_txt = buffer_text(&terminal);
        assert!(search_txt.contains("Search across all artifacts"));
        assert!(search_txt.contains("secret_marker"));
        app.handle_key_event(KeyEvent::from(KeyCode::Esc));

        // Export artifact (`e` then `a`)
        app.handle_key_event(KeyEvent::from(KeyCode::Char('e')));
        assert!(app.show_export);
        app.handle_key_event(KeyEvent::from(KeyCode::Char('a')));
        assert!(!app.show_export);
        assert!(app.status_msg.contains("[ok] Exported A0001"));

        // Export full report bundle (`e` then `r`)
        app.handle_key_event(KeyEvent::from(KeyCode::Char('e')));
        app.handle_key_event(KeyEvent::from(KeyCode::Char('r')));
        assert!(app.status_msg.contains("[ok] Exported"));
        let _ = fs::remove_dir_all(&export_dir);

        // Quit
        app.handle_key_event(KeyEvent::from(KeyCode::Char('q')));
        assert!(app.should_quit);
    }

    #[test]
    fn renders_workspaces_and_history_screens() {
        let db = std::env::temp_dir().join(format!("vp_tui_hist_{}.db", std::process::id()));
        let _ = fs::remove_file(&db);
        let store = WorkspaceStore::open(&db).expect("open store");
        let engine = default_engine();
        let report = engine.investigate_bytes(
            "sample_hist.bin",
            None,
            b"history test payload".to_vec(),
            InvestigationMode::Default,
            None,
            None,
        );
        store.record(&report).expect("record");

        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).expect("test terminal");
        let mut app = App::new(None, InvestigationMode::Default);
        app.set_store_path(db.clone());

        app.handle_key_event(KeyEvent::from(KeyCode::Char('w')));
        assert_eq!(app.screen, Screen::Workspaces);
        terminal.draw(|f| app.render(f)).expect("draw workspaces");
        let ws_text = buffer_text(&terminal);
        assert!(ws_text.contains("SQLite Workspace Store"));
        assert!(ws_text.contains("active"));

        app.handle_key_event(KeyEvent::from(KeyCode::Char('y')));
        assert_eq!(app.screen, Screen::History);
        terminal.draw(|f| app.render(f)).expect("draw history");
        let hist_text = buffer_text(&terminal);
        assert!(hist_text.contains("sample_hist.bin"));

        let _ = fs::remove_file(&db);
    }
}
