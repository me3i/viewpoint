//! Interactive terminal environment for VIEWPOINT built on `ratatui` + `crossterm`.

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
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Tabs, Wrap};
use ratatui::{Frame, Terminal};
use viewpoint_analyzers::default_engine;
use viewpoint_core::{InvestigationMode, InvestigationReport, Severity};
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
    artifact_idx: usize,
    search_active: bool,
    search_query: String,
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
            artifact_idx: 0,
            search_active: false,
            search_query: String::new(),
            status_msg: "Ready. Press [b] Browse, [w] Workspaces, [y] History, [d] Deep, [q] Quit."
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

    /// Handle a `crossterm` key event.
    pub fn handle_key_event(&mut self, key: KeyEvent) {
        if key.kind == KeyEventKind::Release {
            return;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return;
        }
        if self.search_active {
            match key.code {
                KeyCode::Esc | KeyCode::Enter => self.search_active = false,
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
                if self.tab == Tab::Findings {
                    self.finding_sel = self.finding_sel.saturating_sub(1);
                } else if self.tab == Tab::Hex {
                    self.hex_offset = self.hex_offset.saturating_sub(16);
                } else {
                    self.scroll = self.scroll.saturating_sub(1);
                }
            }
            KeyCode::Down | KeyCode::Char('j') => {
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
            KeyCode::PageUp => {
                if self.tab == Tab::Hex {
                    self.hex_offset = self.hex_offset.saturating_sub(256);
                } else {
                    self.scroll = self.scroll.saturating_sub(12);
                }
            }
            KeyCode::PageDown => {
                if self.tab == Tab::Hex {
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
            KeyCode::Enter if self.tab == Tab::Findings => {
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
            KeyCode::Esc => self.screen = Screen::Browser,
            KeyCode::Char('1') => self.tab = Tab::Overview,
            KeyCode::Char('2') => self.tab = Tab::Structure,
            KeyCode::Char('3') => self.tab = Tab::Metadata,
            KeyCode::Char('4') => self.tab = Tab::Contents,
            KeyCode::Char('5') => self.tab = Tab::Decode,
            KeyCode::Char('6') => self.tab = Tab::Findings,
            KeyCode::Char('7') => self.tab = Tab::Hex,
            KeyCode::Char('8') => self.tab = Tab::Report,
            _ => {}
        }
    }

    fn accent_style(&self) -> Style {
        if self.color {
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().add_modifier(Modifier::BOLD)
        }
    }

    fn dim_style(&self) -> Style {
        if self.color {
            Style::default().fg(Color::DarkGray)
        } else {
            Style::default()
        }
    }

    fn highlight_style(&self) -> Style {
        if self.color {
            Style::default()
                .bg(Color::Cyan)
                .fg(Color::Black)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().add_modifier(Modifier::REVERSED)
        }
    }

    /// Render the current screen into a `ratatui::Frame`.
    pub fn render(&mut self, frame: &mut Frame<'_>) {
        let area = frame.area();
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(1),
                Constraint::Length(3),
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
            Span::styled(" VIEWPOINT ", self.accent_style()),
            Span::styled("// GOD'S EYE   ", self.dim_style()),
            Span::raw("mode: "),
            Span::styled(self.mode.to_string(), self.accent_style()),
            Span::raw(format!("   [{screen_label}]")),
        ]))
        .block(Block::default().borders(Borders::ALL));
        frame.render_widget(header, chunks[0]);

        match self.screen {
            Screen::Home => self.render_home(frame, chunks[1]),
            Screen::Browser => self.render_browser(frame, chunks[1]),
            Screen::Investigation => self.render_investigation(frame, chunks[1]),
            Screen::Workspaces => self.render_workspaces(frame, chunks[1]),
            Screen::History => self.render_history(frame, chunks[1]),
        }

        let footer_text = if self.search_active {
            format!("Search: {}_", self.search_query)
        } else {
            format!(
                "{} | [b] [w] [y] [h] [d] [q]",
                clip_plain(&self.status_msg, area.width.saturating_sub(34) as usize)
            )
        };
        let footer = Paragraph::new(footer_text).block(Block::default().borders(Borders::ALL));
        frame.render_widget(footer, chunks[2]);
    }

    fn render_home(&self, frame: &mut Frame<'_>, area: Rect) {
        let cores = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1);
        let mut lines = vec![
            Line::from(""),
            Line::from(Span::styled(
                "  VIEWPOINT  —  GOD'S EYE. Nothing goes unseen.",
                self.accent_style(),
            )),
            Line::from(""),
            Line::from("  Quick Actions:"),
            Line::from("    [b] / [Enter]  INSPECT — Browse files & investigate"),
            Line::from("    [w]            WORKSPACES — Manage SQLite workspace DB"),
            Line::from("    [y]            HISTORY — Browse past investigations"),
            Line::from("    [d]            Toggle analysis mode (default / deep)"),
        ];
        if self.report.is_some() {
            lines.push(Line::from("    [r]            Resume last investigation"));
        }
        lines.push(Line::from("    [q]            Quit"));
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(
                "  System: offline pure-Rust engine · {cores} CPU threads · mode={}",
                self.mode
            ),
            self.dim_style(),
        )));
        if !self.recent.is_empty() {
            lines.push(Line::from(""));
            lines.push(Line::from("  Recent Investigations:"));
            for r in &self.recent {
                lines.push(Line::from(format!("    • {r}")));
            }
        }
        let body = Paragraph::new(lines)
            .block(Block::default().title(" Home ").borders(Borders::ALL))
            .wrap(Wrap { trim: false });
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
            Line::from(format!("    Path:          {db_label}")),
            Line::from(format!(
                "    Status:        {}",
                if db_exists {
                    "active"
                } else {
                    "not yet created (created on first CLI investigation)"
                }
            )),
            Line::from(format!(
                "    Investigations: {}",
                self.history_entries.len()
            )),
            Line::from(""),
            Line::from("  Press [y] to view History entries, [b] to Browse, [h] Home."),
        ];
        let body = Paragraph::new(lines)
            .block(Block::default().title(" Workspaces ").borders(Borders::ALL))
            .wrap(Wrap { trim: false });
        frame.render_widget(body, area);
    }

    fn render_history(&self, frame: &mut Frame<'_>, area: Rect) {
        if self.history_entries.is_empty() {
            let empty = Paragraph::new(vec![
                Line::from(""),
                Line::from("  No recorded investigations found in workspace history."),
                Line::from("  Run `viewpoint <path>` to populate history automatically."),
            ])
            .block(Block::default().title(" History ").borders(Borders::ALL));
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
                    Style::default()
                };
                ListItem::new(row).style(style)
            })
            .collect();
        let list = List::new(items).block(
            Block::default()
                .title(format!(
                    " History ({} entries — Enter to reopen) ",
                    self.history_entries.len()
                ))
                .borders(Borders::ALL),
        );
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
                    Style::default()
                };
                ListItem::new(row).style(style)
            })
            .collect();
        let title = format!(
            " Browser: {} ([.] hidden={}) ",
            self.cwd.display(),
            if self.show_hidden { "on" } else { "off" }
        );
        let list = List::new(items).block(Block::default().title(title).borders(Borders::ALL));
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
            .block(Block::default().borders(Borders::ALL).title(" Tabs "))
            .highlight_style(self.highlight_style());
        frame.render_widget(tabs, chunks[0]);

        let Some(report) = &self.report else {
            let empty = Paragraph::new("  No investigation loaded.")
                .block(Block::default().borders(Borders::ALL));
            frame.render_widget(empty, chunks[1]);
            return;
        };

        let content_h = chunks[1].height.saturating_sub(2) as usize;
        let width = chunks[1].width.saturating_sub(2) as usize;
        let lines = self.build_tab_lines(report, width, content_h.max(1));
        let query = self.search_query.to_ascii_lowercase();
        let filtered: Vec<Line<'_>> = if query.is_empty() {
            lines
        } else {
            lines
                .into_iter()
                .filter(|l| l.to_string().to_ascii_lowercase().contains(&query))
                .collect()
        };
        let skip = if self.tab == Tab::Hex || self.tab == Tab::Findings {
            0
        } else {
            self.scroll.min(filtered.len().saturating_sub(1))
        };
        let visible: Vec<Line<'_>> = filtered
            .into_iter()
            .skip(skip)
            .take(content_h.max(1))
            .collect();
        let body = Paragraph::new(visible).block(
            Block::default()
                .title(format!(" {} ", self.tab.title()))
                .borders(Borders::ALL),
        );
        frame.render_widget(body, chunks[1]);
    }

    fn build_tab_lines(
        &self,
        report: &InvestigationReport,
        width: usize,
        content_h: usize,
    ) -> Vec<Line<'_>> {
        let mut out = Vec::new();
        let accent = self.accent_style();
        match self.tab {
            Tab::Overview => {
                out.push(Line::from(Span::styled(" What is this?", accent)));
                out.push(Line::from(format!("  {}", report.summary.what_is_this)));
                out.push(Line::from(""));
                out.push(Line::from(Span::styled(" What is inside?", accent)));
                for s in &report.summary.what_is_inside {
                    out.push(Line::from(format!(
                        "  • {}",
                        clip_plain(s, width.saturating_sub(4))
                    )));
                }
                out.push(Line::from(""));
                out.push(Line::from(Span::styled(" What is suspicious?", accent)));
                for s in &report.summary.what_is_suspicious {
                    out.push(Line::from(format!(
                        "  • {}",
                        clip_plain(s, width.saturating_sub(4))
                    )));
                }
                out.push(Line::from(""));
                out.push(Line::from(Span::styled(" Unresolved / limits:", accent)));
                for s in &report.summary.what_could_not_be_opened {
                    out.push(Line::from(format!(
                        "  • {}",
                        clip_plain(s, width.saturating_sub(4))
                    )));
                }
                if let Some(root) = report.artifacts.first() {
                    out.push(Line::from(""));
                    out.push(Line::from(Span::styled(" Root Hashes:", accent)));
                    out.push(Line::from(format!("  CRC32:  {}", root.hashes.crc32)));
                    out.push(Line::from(format!("  MD5:    {}", root.hashes.md5)));
                    out.push(Line::from(format!("  SHA1:   {}", root.hashes.sha1)));
                    out.push(Line::from(format!("  SHA256: {}", root.hashes.sha256)));
                }
            }
            Tab::Structure => {
                for a in &report.artifacts {
                    out.push(Line::from(Span::styled(
                        format!(" {} ({})", a.id, a.name),
                        accent,
                    )));
                    if a.structure.is_empty() {
                        out.push(Line::from("  (no structured nodes parsed)"));
                    }
                    for n in &a.structure {
                        out.push(Line::from(format!(
                            "  0x{:06x} (+{:>6})  {:<12} {}",
                            n.offset, n.size, n.name, n.detail
                        )));
                    }
                }
            }
            Tab::Metadata => {
                for a in &report.artifacts {
                    if a.metadata.is_empty() {
                        continue;
                    }
                    out.push(Line::from(Span::styled(
                        format!(" {} ({})", a.id, a.name),
                        accent,
                    )));
                    for m in &a.metadata {
                        out.push(Line::from(format!(
                            "  [{}] {} = {}",
                            m.group, m.key, m.value
                        )));
                    }
                }
                if out.is_empty() {
                    out.push(Line::from("  No structured metadata extracted."));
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
                    out.push(Line::from(format!(
                        "  {pad}{} {} — {} ({} B){via}",
                        a.id, a.name, a.identification.primary.label, a.size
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
                    out.push(Line::from(format!(
                        "  {} {}: {} ({} B)",
                        a.id,
                        a.name,
                        chain.join(" -> "),
                        a.size
                    )));
                }
                if !found {
                    out.push(Line::from("  No decoded/extracted chains."));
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
                        out.push(Line::from(Span::styled(row, self.highlight_style())));
                    } else {
                        out.push(Line::from(row));
                    }
                }
                if out.is_empty() {
                    out.push(Line::from("  No findings recorded."));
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
                            " Artifact {} ({}, {} B) — [[]/[]] switch artifact",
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
                            out.push(Line::from(format!(" {off:08x}  {hex} |{asc}|")));
                        }
                    } else {
                        out.push(Line::from(
                            "  Raw bytes not retained in memory for this artifact.",
                        ));
                    }
                }
            }
            Tab::Report => {
                let md = viewpoint_report::render_markdown(report);
                for line in md.lines() {
                    out.push(Line::from(format!(
                        "  {}",
                        clip_plain(line, width.saturating_sub(4))
                    )));
                }
            }
        }
        out
    }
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
    fn renders_home_at_80x24_without_panic() {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).expect("test terminal");
        let mut app = App::new(None, InvestigationMode::Default);
        terminal.draw(|f| app.render(f)).expect("draw");
        let text = buffer_text(&terminal);
        assert!(text.contains("VIEWPOINT"));
        assert!(text.contains("GOD'S EYE"));
    }

    #[test]
    fn handles_navigation_and_quit_keys() {
        let mut app = App::new(None, InvestigationMode::Default);
        app.handle_key_event(KeyEvent::from(KeyCode::Char('b')));
        assert_eq!(app.screen, Screen::Browser);
        app.handle_key_event(KeyEvent::from(KeyCode::Char('d')));
        assert_eq!(app.mode, InvestigationMode::Deep);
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
