//! Interactive terminal environment for VIEWPOINT built on `ratatui` + `crossterm`.

#![forbid(unsafe_code)]

pub mod crack_ui;

use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crack_ui::{CrackModeChoice, CrackUiAction, CrackUiState};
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
use viewpoint_analyzers::crack::{CrackFormat, detect_crack_info};
use viewpoint_analyzers::default_engine;
use viewpoint_core::brand::{
    BLUSH_PINK_256, BLUSH_PINK_RGB, BannerLineRole, CRIMSON_256, CRIMSON_RGB, ColorSupport,
    DANGER_RED_256, DANGER_RED_RGB, WORDMARK_GRADIENT_256, WORDMARK_GRADIENT_RGB, display_width,
    format_human_size, severity_symbol, short_child_name, shorten_middle, styled_banner_lines,
};
use viewpoint_core::verdict::{VerdictLevel, collect_flags, compute_verdict, explain_finding};
use viewpoint_core::{
    ArtifactRecord, EvidenceStatus, InvestigationMode, InvestigationReport, Limits, Severity,
};
use viewpoint_report::{
    render_html, render_json, render_markdown, render_pdf, sanitize_filename, write_bundle,
};
use viewpoint_store::{HistoryEntry, WorkspaceStore};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Home,
    Browser,
    Investigation,
    Workspaces,
    History,
    CanScan,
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
    Timeline,
    Spectrogram,
    Crack,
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

    pub const WITH_CRACK: [Tab; 9] = [
        Tab::Overview,
        Tab::Structure,
        Tab::Metadata,
        Tab::Contents,
        Tab::Decode,
        Tab::Findings,
        Tab::Hex,
        Tab::Report,
        Tab::Crack,
    ];

    #[must_use]
    pub fn visible(has_crack: bool) -> &'static [Tab] {
        if has_crack {
            &Self::WITH_CRACK
        } else {
            &Self::ALL
        }
    }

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
            Tab::Timeline => "TIMELINE",
            Tab::Spectrogram => "SPECTROGRAM",
            Tab::Crack => "CRACK",
        }
    }

    /// Return visible tabs for the current report state.
    #[must_use]
    pub fn visible_for(has_spec: bool, has_crack: bool, has_timeline: bool) -> Vec<Tab> {
        let mut tabs = Self::ALL.to_vec();
        if has_timeline {
            tabs.push(Tab::Timeline);
        }
        if has_spec {
            tabs.push(Tab::Spectrogram);
        }
        if has_crack {
            tabs.push(Tab::Crack);
        }
        tabs
    }

    fn index(self, has_crack: bool) -> usize {
        Self::visible(has_crack)
            .iter()
            .position(|&t| t == self)
            .unwrap_or(0)
    }

    #[must_use]
    pub fn next(self, has_crack: bool) -> Self {
        let tabs = Self::visible(has_crack);
        tabs[(self.index(has_crack) + 1) % tabs.len()]
    }

    #[must_use]
    pub fn prev(self, has_crack: bool) -> Self {
        let tabs = Self::visible(has_crack);
        tabs[(self.index(has_crack) + tabs.len() - 1) % tabs.len()]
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
    status_dirty: bool,
    recent: Vec<String>,
    history_entries: Vec<HistoryEntry>,
    history_sel: usize,
    store_path: Option<PathBuf>,
    crack: Option<CrackUiState>,
    picking_wordlist: bool,
    picking_rule_file: bool,
    #[allow(clippy::type_complexity)]
    post_crack_pending: Option<(CrackFormat, Vec<(String, Vec<u8>)>)>,
    post_crack_drawn: bool,
    pub should_quit: bool,
}

fn harvest_report_context_strings(report: &InvestigationReport) -> Vec<String> {
    let mut out = Vec::new();
    out.push(report.root_name.clone());
    for art in &report.artifacts {
        out.push(art.name.clone());
        for m in &art.metadata {
            if !m.value.is_empty() && m.value.len() <= 256 {
                out.push(m.value.clone());
            }
        }
        for ind in &art.indicators {
            if !ind.value.is_empty() && ind.value.len() <= 256 {
                out.push(ind.value.clone());
            }
        }
        for s in art.sample_strings.iter().take(200) {
            if !s.value.is_empty() && s.value.len() <= 256 {
                out.push(s.value.clone());
            }
        }
        if out.len() >= 10_000 {
            out.truncate(10_000);
            break;
        }
    }
    out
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
            status_msg: "Ready. [b] Browse [w] Workspaces [y] History [?] Help [q] Quit"
                .to_string(),
            status_dirty: false,
            recent: Vec::new(),
            history_entries: Vec::new(),
            history_sel: 0,
            store_path: default_history_path(),
            crack: None,
            picking_wordlist: false,
            picking_rule_file: false,
            post_crack_pending: None,
            post_crack_drawn: false,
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
        self.crack = None;
        if let Some(root) = report.artifacts.first()
            && let Some(bytes) = &root.retained_bytes
            && let Some(info) = detect_crack_info(bytes)
        {
            let target_path = report.root_path.as_ref().map(PathBuf::from);
            let mut crack_state =
                CrackUiState::new(report.root_name.clone(), target_path, info, bytes.clone());
            crack_state.context_strings = harvest_report_context_strings(&report);
            self.crack = Some(crack_state);
        }
        self.status_msg = format!(
            "Loaded {} ({} artifacts, {} findings, {} ms)",
            report.root_name,
            report.artifacts.len(),
            report.findings.len(),
            report.duration_ms,
        );
        self.status_dirty = false;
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

    /// Return `true` when an encrypted target has been detected and CRACK is available.
    #[must_use]
    pub fn has_crack_target(&self) -> bool {
        self.crack.is_some()
    }

    /// Return `true` when a background crack job is actively running.
    #[must_use]
    pub fn is_crack_running(&self) -> bool {
        self.crack.as_ref().is_some_and(CrackUiState::is_running)
    }

    /// Return `true` when post-crack full-pipeline analysis is queued or running.
    #[must_use]
    pub fn is_analyzing_decrypted(&self) -> bool {
        self.post_crack_pending.is_some()
    }

    /// Advance background crack telemetry, drain failed attempt logs, and run full
    /// post-crack analysis once the `"Analyzing decrypted contents..."` frame has rendered.
    pub fn tick(&mut self) {
        let found_status = if let Some(crack) = self.crack.as_mut() {
            let had_found = crack.found_password.is_some();
            crack.tick();
            if !had_found && crack.found_password.is_some() {
                if let Some(err) = &crack.decrypt_error {
                    Some(format!("[!] Password found, decrypt note: {err}"))
                } else {
                    let count = crack.decrypted_entries.as_ref().map_or(0, Vec::len);
                    Some(format!(
                        "[ok] Password found! {count} item(s) ready — press Enter to analyze contents"
                    ))
                }
            } else {
                None
            }
        } else {
            None
        };
        if let Some(msg) = found_status {
            self.set_status(msg);
        }

        if self.post_crack_drawn
            && let Some((format, entries)) = self.post_crack_pending.take()
        {
            self.post_crack_drawn = false;
            let count = entries.len();
            self.merge_decrypted_entries(format, entries);
            self.tab = Tab::Overview;
            self.scroll = 0;
            if count > 0 {
                let (arts, finds) = self
                    .report
                    .as_ref()
                    .map_or((0, 0), |r| (r.artifacts.len(), r.findings.len()));
                self.set_status(format!(
                    "[ok] Analyzed {count} decrypted item(s) ({arts} artifacts, {finds} findings)"
                ));
            } else {
                self.set_status(
                    "[ok] Password found (no extractable entries returned).".to_string(),
                );
            }
        }
    }

    fn merge_decrypted_entries(&mut self, format: CrackFormat, entries: Vec<(String, Vec<u8>)>) {
        let Some(report) = self.report.as_mut() else {
            return;
        };
        let root_id = report
            .artifacts
            .first()
            .map(|a| a.id.clone())
            .unwrap_or_else(|| viewpoint_core::ArtifactId("A0001".to_string()));
        let engine = default_engine();
        let origin = report.root_path.clone();
        let mode = self.mode;
        let mut art_offset = report.artifacts.len();
        let mut find_offset = report.findings.len();

        for (entry_name, entry_bytes) in entries {
            let mut child_report = engine.investigate_bytes(
                &entry_name,
                origin.clone(),
                entry_bytes,
                mode,
                None,
                None,
            );
            // Pass 1: assign collision-free artifact IDs and build map.
            let mut id_map = std::collections::HashMap::with_capacity(child_report.artifacts.len());
            for (idx, a) in child_report.artifacts.iter_mut().enumerate() {
                let new_id = viewpoint_core::ArtifactId(format!("A{:04}", art_offset + idx + 1));
                id_map.insert(a.id.clone(), new_id.clone());
                a.id = new_id;
                a.depth = a.depth.saturating_add(1);
            }
            // Pass 2: remap parent references regardless of artifact ordering.
            for a in &mut child_report.artifacts {
                a.parent_id = match a.parent_id.as_ref().and_then(|pid| id_map.get(pid)) {
                    Some(mapped) => Some(mapped.clone()),
                    None => Some(root_id.clone()),
                };
            }
            art_offset += child_report.artifacts.len();
            for (idx, f) in child_report.findings.iter_mut().enumerate() {
                f.id = format!("F{:04}", find_offset + idx + 1);
                if let Some(mapped) = id_map.get(&f.artifact_id) {
                    f.artifact_id = mapped.clone();
                }
                if let Some(eref) = &f.extraction_ref
                    && let Some(mapped) = id_map.get(eref)
                {
                    f.extraction_ref = Some(mapped.clone());
                }
            }
            find_offset += child_report.findings.len();
            report.artifacts.extend(child_report.artifacts);
            report.findings.extend(child_report.findings);
            report.unresolved.extend(child_report.unresolved);
        }

        let needle = match format {
            CrackFormat::Zip => "encrypted zip",
            CrackFormat::SevenZip => "encrypted 7z",
            CrackFormat::Pdf => "pdf is encrypted",
            CrackFormat::Office => "encrypted office",
        };
        report
            .unresolved
            .retain(|u| !u.reason.to_ascii_lowercase().contains(needle));
        for f in &mut report.findings {
            let t = f.title.to_ascii_lowercase();
            if t.contains(needle) {
                f.status = EvidenceStatus::Decoded;
                f.description = format!(
                    "Encrypted {} decrypted via offline password recovery (password not stored).",
                    format.label()
                );
            }
        }
        report
            .stats
            .insert("artifacts".to_string(), report.artifacts.len());
        report
            .stats
            .insert("findings".to_string(), report.findings.len());
        report
            .stats
            .insert("unresolved".to_string(), report.unresolved.len());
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

    fn set_status(&mut self, msg: String) {
        self.status_msg = msg;
        self.status_dirty = true;
    }

    fn investigate(&mut self, path: &Path) {
        let engine = default_engine();
        let last_ms = std::sync::atomic::AtomicU64::new(0);
        let frame = std::sync::atomic::AtomicUsize::new(0);
        let on_progress = |ev: viewpoint_core::ProgressEvent| {
            if ev.elapsed_ms < 250 || !viewpoint_core::is_slow_progress_stage(&ev.current_analyzer)
            {
                return;
            }
            let prev = last_ms.load(std::sync::atomic::Ordering::Relaxed);
            if ev.elapsed_ms.saturating_sub(prev) < 150 {
                return;
            }
            last_ms.store(ev.elapsed_ms, std::sync::atomic::Ordering::Relaxed);
            let idx = frame.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let line = viewpoint_core::format_progress_line(&ev, idx, false);
            use std::io::Write as _;
            let mut out = io::stdout();
            let _ = write!(out, "\x1b[1;1H\x1b[2K  {line}");
            let _ = out.flush();
        };
        match engine.investigate_path(path, self.mode, None, Some(&on_progress)) {
            Ok(report) => {
                self.load_report(report);
                // Fallback detection when the encrypted root file exceeded the hex retention cap.
                if self.crack.is_none()
                    && fs::metadata(path)
                        .map(|m| m.len() <= Limits::for_mode(self.mode).max_artifact_bytes)
                        .unwrap_or(false)
                    && let Ok(raw) = fs::read(path)
                    && let Some(info) = detect_crack_info(&raw)
                {
                    let name = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("artifact")
                        .to_string();
                    let mut crack_state =
                        CrackUiState::new(name, Some(path.to_path_buf()), info, raw);
                    if let Some(rep) = &self.report {
                        crack_state.context_strings = harvest_report_context_strings(rep);
                    }
                    self.crack = Some(crack_state);
                }
            }
            Err(err) => {
                self.set_status(format!("Error: {err}"));
            }
        }
    }

    fn export_single_format(&mut self, fmt: &str) {
        let Some(report) = &self.report else {
            self.set_status("No investigation loaded to export.".to_string());
            self.show_export = false;
            return;
        };
        let base = self
            .export_dir_override
            .clone()
            .unwrap_or_else(|| self.cwd.clone());
        if let Err(err) = fs::create_dir_all(&base) {
            self.set_status(format!("[!!] Export failed: {err}"));
            self.show_export = false;
            return;
        }
        let stem = sanitize_filename(&report.root_name);
        let (fname, res): (String, Result<Vec<u8>, String>) = match fmt {
            "json" => (
                format!("{stem}.report.json"),
                render_json(report)
                    .map(String::into_bytes)
                    .map_err(|e| e.to_string()),
            ),
            "html" => (
                format!("{stem}.report.html"),
                Ok(render_html(report).into_bytes()),
            ),
            "pdf" => (format!("{stem}.report.pdf"), Ok(render_pdf(report))),
            "md" => (
                format!("{stem}.report.md"),
                Ok(render_markdown(report).into_bytes()),
            ),
            _ => {
                self.show_export = false;
                return;
            }
        };
        let target_path = base.join(fname);
        match res.and_then(|bytes| {
            fs::write(&target_path, &bytes)
                .map(|()| bytes.len())
                .map_err(|e| e.to_string())
        }) {
            Ok(len) => {
                self.set_status(format!(
                    "[ok] Saved {} ({}) to {}",
                    fmt.to_uppercase(),
                    format_human_size(len as u64),
                    target_path.display()
                ));
            }
            Err(err) => {
                self.set_status(format!("[!!] Export failed: {err}"));
            }
        }
        self.show_export = false;
    }

    fn export_report_bundle(&mut self) {
        let Some(report) = &self.report else {
            self.set_status("No investigation loaded to export.".to_string());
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
                self.set_status(format!(
                    "[ok] Exported {} files to {}",
                    files.len(),
                    out_dir.display()
                ));
            }
            Err(err) => {
                self.set_status(format!("[!!] Export failed: {err}"));
            }
        }
        self.show_export = false;
    }

    fn export_selected_artifact(&mut self) {
        let Some(report) = &self.report else {
            self.set_status("No investigation loaded to export.".to_string());
            return;
        };
        let target = report
            .artifacts
            .get(self.artifact_idx)
            .or_else(|| report.artifacts.first());
        let Some(art) = target else {
            self.set_status("No artifact selected.".to_string());
            self.show_export = false;
            return;
        };
        let Some(bytes) = &art.retained_bytes else {
            self.set_status(format!(
                "[!] Raw bytes not retained in memory for {} ({})",
                art.id, art.name
            ));
            self.show_export = false;
            return;
        };
        let base = self
            .export_dir_override
            .clone()
            .unwrap_or_else(|| self.cwd.clone());
        if let Err(err) = fs::create_dir_all(&base) {
            self.set_status(format!("[!!] Export failed: {err}"));
            self.show_export = false;
            return;
        }
        let fname = format!("{}_{}", art.id.0, sanitize_filename(&art.name));
        let target_path = base.join(fname);
        match fs::write(&target_path, bytes) {
            Ok(()) => {
                self.set_status(format!(
                    "[ok] Exported {} ({} B) to {}",
                    art.id,
                    bytes.len(),
                    target_path.display()
                ));
            }
            Err(err) => {
                self.set_status(format!("[!!] Export failed: {err}"));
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
                KeyCode::Char('j') => self.export_single_format("json"),
                KeyCode::Char('h') => self.export_single_format("html"),
                KeyCode::Char('p') => self.export_single_format("pdf"),
                KeyCode::Char('m') => self.export_single_format("md"),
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

        // When typing inside a mask text field on the CRACK tab, route all keys there
        // so letters like 'q', 'h', 'b', '?', '1'-'9' type into the input cleanly.
        if self.screen == Screen::Investigation
            && self.tab == Tab::Crack
            && self.crack.as_ref().is_some_and(|c| c.editing)
        {
            if let Some(crack) = self.crack.as_mut() {
                crack.handle_key(key);
            }
            return;
        }

        if self.screen == Screen::Investigation && self.tab == Tab::Crack {
            if let Some(crack) = self.crack.as_mut() {
                self.status_dirty = false;
                match key.code {
                    KeyCode::Char('q') => {
                        self.should_quit = true;
                        return;
                    }
                    KeyCode::Char('?') => {
                        self.show_help = true;
                        return;
                    }
                    KeyCode::Char('h') => {
                        self.picking_wordlist = false;
                        self.screen = Screen::Home;
                        return;
                    }
                    KeyCode::Char(d @ '1'..='8') => {
                        self.search_query.clear();
                        self.scroll = 0;
                        self.tab = match d {
                            '1' => Tab::Overview,
                            '2' => Tab::Structure,
                            '3' => Tab::Metadata,
                            '4' => Tab::Contents,
                            '5' => Tab::Decode,
                            '6' => Tab::Findings,
                            '7' => Tab::Hex,
                            _ => Tab::Report,
                        };
                        return;
                    }
                    KeyCode::Char('9') => return,
                    _ => {}
                }
                let action = crack.handle_key(key);
                match action {
                    CrackUiAction::None => {}
                    CrackUiAction::Back | CrackUiAction::OpenInvestigation => {
                        self.tab = Tab::Overview;
                        self.scroll = 0;
                    }
                    CrackUiAction::StartPostCrackAnalysis => {
                        if let Some(payload) = crack.take_decrypted_for_analysis() {
                            self.post_crack_pending = Some(payload);
                            self.post_crack_drawn = false;
                            self.set_status("Analyzing decrypted contents...".to_string());
                        }
                        self.tab = Tab::Overview;
                        self.scroll = 0;
                    }
                    CrackUiAction::NextTab => {
                        self.tab = self.tab.next(true);
                        self.scroll = 0;
                    }
                    CrackUiAction::PrevTab => {
                        self.tab = self.tab.prev(true);
                        self.scroll = 0;
                    }
                    CrackUiAction::OpenWordlistBrowser => {
                        self.picking_wordlist = true;
                        self.picking_rule_file = false;
                        self.screen = Screen::Browser;
                    }
                    CrackUiAction::OpenRuleFileBrowser => {
                        self.picking_rule_file = true;
                        self.picking_wordlist = false;
                        self.screen = Screen::Browser;
                    }
                    CrackUiAction::StatusMessage(msg) => {
                        self.set_status(msg);
                    }
                }
            } else {
                self.tab = Tab::Overview;
            }
            return;
        }

        self.status_dirty = false;
        match key.code {
            KeyCode::Char('q') => self.should_quit = true,
            KeyCode::Char('?') => self.show_help = true,
            KeyCode::Char('9')
                if (self.crack.is_some() || self.has_spectrogram())
                    && matches!(self.screen, Screen::Home | Screen::Investigation) =>
            {
                self.search_query.clear();
                self.scroll = 0;
                self.screen = Screen::Investigation;
                self.tab = if self.has_spectrogram() {
                    Tab::Spectrogram
                } else {
                    Tab::Crack
                };
            }
            KeyCode::Char('e')
                if self.screen == Screen::Investigation
                    && self.tab != Tab::Crack
                    && self.report.is_some() =>
            {
                self.show_export = true;
            }
            KeyCode::Char('h') if self.screen != Screen::Home => {
                self.picking_wordlist = false;
                self.screen = Screen::Home;
            }
            KeyCode::Char('b') | KeyCode::Char('i') => {
                self.picking_wordlist = false;
                self.screen = Screen::Browser;
            }
            KeyCode::Char('w') => {
                self.picking_wordlist = false;
                self.reload_history();
                self.screen = Screen::Workspaces;
            }
            KeyCode::Char('y') => {
                self.picking_wordlist = false;
                self.reload_history();
                self.screen = Screen::History;
            }
            KeyCode::Char('c') => {
                self.picking_wordlist = false;
                self.scroll = 0;
                self.screen = Screen::CanScan;
            }
            KeyCode::Char('/')
                if self.screen == Screen::Investigation && self.tab != Tab::Crack =>
            {
                self.search_active = true;
                self.search_query.clear();
                self.scroll = 0;
            }
            _ => match self.screen {
                Screen::Home => self.handle_home_key(key.code),
                Screen::Browser => self.handle_browser_key(key.code),
                Screen::Investigation => self.handle_inv_key(key.code),
                Screen::Workspaces | Screen::History => self.handle_history_key(key.code),
                Screen::CanScan => self.handle_can_scan_key(key.code),
            },
        }
    }

    fn handle_home_key(&mut self, code: KeyCode) {
        if code == KeyCode::Char('r') && self.report.is_some() {
            self.screen = Screen::Investigation;
            return;
        }
        // Directly browse and open files from Home with no extra Enter step.
        self.handle_browser_key(code);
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
                    } else if self.picking_wordlist {
                        self.picking_wordlist = false;
                        if let Some(crack) = self.crack.as_mut() {
                            crack.set_wordlist_path(path.clone());
                        }
                        self.set_status(format!(
                            "Wordlist selected: {} — press Enter to start cracking",
                            path.display()
                        ));
                        self.screen = Screen::Investigation;
                        self.tab = Tab::Crack;
                    } else if self.picking_rule_file {
                        self.picking_rule_file = false;
                        let msg = if let Some(crack) = self.crack.as_mut() {
                            match crack.set_rule_file_path(path.clone()) {
                                Ok(n) => format!("Loaded {n} rule(s) from {}", path.display()),
                                Err(e) => format!("[!] Invalid rule file: {e}"),
                            }
                        } else {
                            "No active CRACK target.".to_string()
                        };
                        self.set_status(msg);
                        self.screen = Screen::Investigation;
                        self.tab = Tab::Crack;
                    } else {
                        self.investigate(&path);
                    }
                }
            }
            KeyCode::Esc => {
                if self.picking_wordlist || self.picking_rule_file {
                    self.picking_wordlist = false;
                    self.picking_rule_file = false;
                    self.screen = Screen::Investigation;
                    self.tab = Tab::Crack;
                } else {
                    self.screen = Screen::Home;
                }
            }
            _ => {}
        }
    }

    fn handle_can_scan_key(&mut self, code: KeyCode) {
        match code {
            KeyCode::Esc => self.screen = Screen::Home,
            KeyCode::Up | KeyCode::Char('k') => self.scroll = self.scroll.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => self.scroll = self.scroll.saturating_add(1),
            KeyCode::PageUp => self.scroll = self.scroll.saturating_sub(10),
            KeyCode::PageDown => self.scroll = self.scroll.saturating_add(10),
            KeyCode::Home => self.scroll = 0,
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
                            self.set_status(format!("File no longer exists: {}", entry.root_path));
                        }
                    } else {
                        self.set_status(
                            "History entry has no recorded path (e.g. stdin).".to_string(),
                        );
                    }
                }
            }
            _ => {}
        }
    }

    fn has_spectrogram(&self) -> bool {
        self.report.as_ref().is_some_and(|r| {
            r.artifacts.iter().any(|a| {
                a.name.ends_with(".spectrogram.txt")
                    || a.transformation_chain
                        .iter()
                        .any(|s| s.method == "wav_spectrogram")
            })
        })
    }

    fn handle_inv_key(&mut self, code: KeyCode) {
        let has_tl = self.report.as_ref().is_some_and(|r| !r.timeline.is_empty());
        let tabs = Tab::visible_for(self.has_spectrogram(), self.crack.is_some(), has_tl);
        let idx = tabs.iter().position(|&t| t == self.tab).unwrap_or(0);
        match code {
            KeyCode::Tab | KeyCode::Right | KeyCode::Char('l') => {
                self.tab = tabs[(idx + 1) % tabs.len()];
                self.scroll = 0;
            }
            KeyCode::BackTab | KeyCode::Left => {
                self.tab = tabs[(idx + tabs.len() - 1) % tabs.len()];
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
                    let max_off = self.current_hex_max_offset();
                    self.hex_offset = self.hex_offset.saturating_add(16).min(max_off);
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
                    let max_off = self.current_hex_max_offset();
                    self.hex_offset = self.hex_offset.saturating_add(256).min(max_off);
                } else {
                    self.scroll = self.scroll.saturating_add(12);
                }
            }
            KeyCode::Home => {
                self.scroll = 0;
                self.hex_offset = 0;
                self.finding_sel = 0;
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
                    self.set_status(format!(
                        "Jumped to {} offset 0x{off:x} from {}",
                        f.artifact_id, f.id
                    ));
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
                self.scroll = 0;
                self.tab = Tab::Overview;
            }
            KeyCode::Char('2') => {
                self.search_query.clear();
                self.scroll = 0;
                self.tab = Tab::Structure;
            }
            KeyCode::Char('3') => {
                self.search_query.clear();
                self.scroll = 0;
                self.tab = Tab::Metadata;
            }
            KeyCode::Char('4') => {
                self.search_query.clear();
                self.scroll = 0;
                self.tab = Tab::Contents;
            }
            KeyCode::Char('5') => {
                self.search_query.clear();
                self.scroll = 0;
                self.tab = Tab::Decode;
            }
            KeyCode::Char('6') => {
                self.search_query.clear();
                self.scroll = 0;
                self.tab = Tab::Findings;
            }
            KeyCode::Char('7') => {
                self.search_query.clear();
                self.scroll = 0;
                self.tab = Tab::Hex;
            }
            KeyCode::Char('8') => {
                self.search_query.clear();
                self.scroll = 0;
                self.tab = Tab::Report;
            }
            _ => {}
        }
    }

    fn current_hex_max_offset(&self) -> usize {
        self.report
            .as_ref()
            .and_then(|r| {
                r.artifacts
                    .get(self.artifact_idx)
                    .or_else(|| r.artifacts.first())
            })
            .and_then(|a| a.retained_bytes.as_ref())
            .map(|b| b.len().saturating_sub(1) & !0x0f)
            .unwrap_or(0)
    }

    fn accent(&self) -> Color {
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
                    Color::LightGreen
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
                .fg(self.accent())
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
                .bg(self.accent())
                .fg(Color::Black)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().add_modifier(Modifier::REVERSED)
        }
    }

    /// Render the current screen into a `ratatui::Frame`.
    pub fn render(&mut self, frame: &mut Frame<'_>) {
        let area = frame.area();
        let w = area.width as usize;
        let footer_text = if self.search_active {
            format!(" Search: {}_ (Enter apply, Esc clear)", self.search_query)
        } else if self.status_dirty && !self.status_msg.is_empty() {
            format!(" {}", self.status_msg)
        } else if !self.search_query.is_empty() && self.screen == Screen::Investigation {
            if w < 60 {
                format!(" '{}' Esc clear  ? help  q quit", self.search_query)
            } else {
                format!(
                    " Filter: '{}' (Esc clear)   ? help   / search   e export   h home   q quit",
                    self.search_query
                )
            }
        } else {
            self.screen_footer_hint(w).to_string()
        };
        let footer_style = if self.status_dirty && !self.search_active {
            self.accent_style()
        } else {
            self.dim_style()
        };

        let screen_label = match self.screen {
            Screen::Home => "HOME",
            Screen::Browser if self.picking_wordlist => "PICK WORDLIST",
            Screen::Browser if self.picking_rule_file => "PICK RULE FILE",
            Screen::Browser => "BROWSER",
            Screen::Investigation if self.tab == Tab::Crack => "INVESTIGATION // CRACK",
            Screen::Investigation => "INVESTIGATION",
            Screen::Workspaces => "WORKSPACES",
            Screen::History => "HISTORY",
            Screen::CanScan => "CAN SCAN",
        };
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(1),
                Constraint::Length(1),
            ])
            .split(area);
        self.render_top_bar(frame, chunks[0], screen_label);

        match self.screen {
            Screen::Home => self.render_home(frame, chunks[1]),
            Screen::Browser => self.render_browser(frame, chunks[1]),
            Screen::Investigation => self.render_investigation(frame, chunks[1]),
            Screen::Workspaces => self.render_workspaces(frame, chunks[1]),
            Screen::History => self.render_history(frame, chunks[1]),
            Screen::CanScan => self.render_can_scan(frame, chunks[1]),
        }

        let footer = Paragraph::new(Span::styled(clip_plain(&footer_text, w), footer_style));
        frame.render_widget(footer, chunks[2]);

        if self.post_crack_pending.is_some() {
            self.render_analyzing_overlay(frame, area);
            self.post_crack_drawn = true;
        } else if self.show_help {
            self.render_help_overlay(frame, area);
        } else if self.show_export {
            self.render_export_overlay(frame, area);
        }
    }

    /// Persistent top chrome rendered on every screen: medium-small VIEWPOINT
    /// wordmark, small version number, lowercase `by me3i`, and right-aligned
    /// screen pill.
    fn render_top_bar(&self, frame: &mut Frame<'_>, area: Rect, screen_label: &str) {
        let inner_w = area.width.saturating_sub(2) as usize;
        let ver = format!("v{}", env!("CARGO_PKG_VERSION"));
        let mark_style = if self.color_support.enabled() {
            Style::default()
                .fg(self.crimson())
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().add_modifier(Modifier::BOLD)
        };
        let title_style = self.accent_style().add_modifier(Modifier::BOLD);
        let ver_style = self.dim_style();
        let author_style = self.dim_style().add_modifier(Modifier::ITALIC);

        let line = if inner_w >= 64 {
            let brand = "◈ V I E W P O I N T";
            let left_text = format!(" {brand}  {ver} · by me3i");
            let right_text = format!("[{screen_label}] ");
            let left_w = display_width(&left_text);
            let right_w = display_width(&right_text);
            let gap = inner_w.saturating_sub(left_w + right_w);
            Line::from(vec![
                Span::styled(" ◈ ", mark_style),
                Span::styled("V I E W P O I N T", title_style),
                Span::styled("  ", self.dim_style()),
                Span::styled(ver, ver_style),
                Span::styled(" · ", self.dim_style()),
                Span::styled("by me3i", author_style),
                Span::raw(" ".repeat(gap)),
                Span::styled(right_text, self.text_style()),
            ])
        } else if inner_w >= 44 {
            let left_text = format!(" ◈ VIEWPOINT {ver} by me3i");
            let right_text = format!("[{screen_label}] ");
            let left_w = display_width(&left_text);
            let right_w = display_width(&right_text);
            if left_w + right_w < inner_w {
                let gap = inner_w.saturating_sub(left_w + right_w);
                Line::from(vec![
                    Span::styled(" ◈ ", mark_style),
                    Span::styled("VIEWPOINT ", title_style),
                    Span::styled(ver, ver_style),
                    Span::styled(" by me3i", author_style),
                    Span::raw(" ".repeat(gap)),
                    Span::styled(right_text, self.text_style()),
                ])
            } else {
                Line::from(vec![
                    Span::styled(" ◈ ", mark_style),
                    Span::styled("VIEWPOINT ", title_style),
                    Span::styled(ver, ver_style),
                    Span::styled(" by me3i", author_style),
                ])
            }
        } else {
            Line::from(vec![
                Span::styled(" ◈ ", mark_style),
                Span::styled("VIEWPOINT ", title_style),
                Span::styled(ver, ver_style),
                Span::styled(" by me3i", author_style),
            ])
        };

        let header = Paragraph::new(line).block(self.rounded_block(""));
        frame.render_widget(header, area);
    }

    fn render_analyzing_overlay(&self, frame: &mut Frame<'_>, area: Rect) {
        let w = area.width.clamp(30, 58);
        let h = 7u16.min(area.height);
        let x = area.x + area.width.saturating_sub(w) / 2;
        let y = area.y + area.height.saturating_sub(h) / 2;
        let popup = Rect::new(x, y, w, h);
        frame.render_widget(Clear, popup);
        let item_count = self
            .post_crack_pending
            .as_ref()
            .map_or(0, |(_, entries)| entries.len());
        let lines = vec![
            Line::from(""),
            Line::from(Span::styled(
                "  Analyzing decrypted contents...",
                self.accent_style().add_modifier(Modifier::BOLD),
            )),
            Line::from(Span::styled(
                format!("  Running full pipeline on {item_count} decrypted item(s):"),
                self.text_style(),
            )),
            Line::from(Span::styled(
                "  identification, analyzers, discovery, flags",
                self.dim_style(),
            )),
        ];
        let widget = Paragraph::new(lines).block(self.rounded_block(" Post-Crack Analysis "));
        frame.render_widget(widget, popup);
    }

    fn screen_footer_hint(&self, width: usize) -> &'static str {
        let has_crack = self.crack.is_some();
        match self.screen {
            Screen::Home | Screen::Browser => {
                if self.picking_wordlist {
                    if width < 68 {
                        " Enter select wordlist  Esc back to CRACK"
                    } else {
                        " Up/Down move   Enter selects wordlist file   . hidden   Esc cancels back to CRACK"
                    }
                } else if has_crack && width < 55 {
                    " Enter open  9 CRACK tab  ? help  q quit"
                } else if has_crack {
                    " Enter open file   r reopen report   9 open CRACK tab   ? help   q quit"
                } else if width < 55 {
                    " Enter open  c can scan  ? help  q quit"
                } else if width < 78 {
                    " Enter open  c can scan  y hist  ? help  q quit"
                } else {
                    " Enter open file   c can scan   . hidden   w workspaces   y history   ? help   q quit"
                }
            }
            Screen::Investigation => {
                if self.tab == Tab::Crack {
                    let Some(crack) = &self.crack else {
                        return " 1-8 switch tab   h home   ? help   q quit";
                    };
                    if crack.is_running() {
                        if width < 68 {
                            " c/Esc cancel   Up/Down scroll log"
                        } else {
                            " Cracking... c or Esc to cancel   Up/Down scroll attempt log   1-8 switch tab"
                        }
                    } else if crack.editing {
                        " Typing mask value — press Enter or Esc when done"
                    } else if crack.found_password.is_some() {
                        if width < 68 {
                            " Enter view decrypted   b new wordlist   1-8 tabs"
                        } else {
                            " Password found! Press Enter to view decrypted contents   b new wordlist   1-8 tabs"
                        }
                    } else if crack.mode == CrackModeChoice::Mask {
                        if width < 76 {
                            " Tab field  Enter edit  s start  m Wordlist"
                        } else {
                            " Tab next field   Enter edit/start   s start cracking   m Wordlist mode   1-8 tabs"
                        }
                    } else if !crack.has_wordlist() {
                        if width < 76 {
                            " b/Enter pick wordlist   m Mask   1-8 tabs"
                        } else {
                            " Press b (or Enter) to select a wordlist file   m Mask mode   Tab/1-8 switch tabs"
                        }
                    } else if width < 82 {
                        " Enter start cracking   b wordlist   m Mask"
                    } else {
                        " Press Enter to start cracking   b change wordlist   Space rules   m Mask mode"
                    }
                } else if has_crack && width < 56 {
                    " 9 CRACK tab  ? help  q quit"
                } else if has_crack && width < 88 {
                    " 9 CRACK tab   Tab/Arrows switch tabs   ? help   q quit"
                } else if has_crack {
                    " Press 9 (or Tab/Arrows) for CRACK tab   / search   e export   h home   ? help   q quit"
                } else if width < 50 {
                    " ? help  / find  e exp  h home  q quit"
                } else {
                    " ? help   / search   e export   h home   q quit"
                }
            }
            Screen::Workspaces => {
                if width < 50 {
                    " b browse  c can scan  h home  ? help"
                } else {
                    " b browse   c can scan   y history   h home   ? help   q quit"
                }
            }
            Screen::History => {
                if width < 50 {
                    " Enter open  c can scan  h home  q quit"
                } else {
                    " Up/Down move   Enter open   c can scan   h home   ? help   q quit"
                }
            }
            Screen::CanScan => {
                if width < 50 {
                    " Up/Down scroll  h home  q quit"
                } else {
                    " Up/Down/PgUp/PgDn scroll   h home   b browse   ? help   q quit"
                }
            }
        }
    }

    fn render_home(&mut self, frame: &mut Frame<'_>, area: Rect) {
        let inner_w = area.width.saturating_sub(2) as usize;
        let styled = styled_banner_lines(inner_w);
        let max_banner_w = styled
            .iter()
            .map(|(l, _)| display_width(l))
            .max()
            .unwrap_or(0);
        let left_pad = " ".repeat(inner_w.saturating_sub(max_banner_w) / 2);

        let mut banner_lines = Vec::new();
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
                banner_lines.push(Line::from(""));
            } else {
                banner_lines.push(Line::from(Span::styled(format!("{left_pad}{b}"), style)));
            }
        }
        let banner_h = banner_lines.len() as u16;
        if let Some(crack) = &self.crack {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(banner_h + 1),
                    Constraint::Length(3),
                    Constraint::Min(5),
                ])
                .split(area);
            let banner = Paragraph::new(banner_lines);
            frame.render_widget(banner, chunks[0]);
            let label = if crack.target_info.supported {
                format!(
                    " Encrypted file loaded: {} ({} — {}) — press 9 for CRACK tab or r to view ",
                    crack.target_name,
                    crack.target_info.format.label(),
                    crack.target_info.cipher
                )
            } else {
                format!(
                    " Encrypted file loaded: {} ({} — unsupported cipher) — press r to view ",
                    crack.target_name,
                    crack.target_info.format.label()
                )
            };
            let crack_bar = Paragraph::new(Line::from(Span::styled(
                clip_plain(&label, inner_w),
                if crack.target_info.supported {
                    self.accent_style()
                } else {
                    self.yellow_style()
                },
            )))
            .block(self.rounded_block(Span::styled(
                " Encrypted File Detected ",
                self.yellow_style(),
            )));
            frame.render_widget(crack_bar, chunks[1]);
            self.render_browser(frame, chunks[2]);
        } else {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Length(banner_h + 1), Constraint::Min(5)])
                .split(area);

            let banner = Paragraph::new(banner_lines);
            frame.render_widget(banner, chunks[0]);
            self.render_browser(frame, chunks[1]);
        }
    }

    fn render_can_scan(&self, frame: &mut Frame<'_>, area: Rect) {
        use viewpoint_core::capabilities::{CapabilityGroup, SupportLevel, entries_in_group};

        let mut lines = Vec::new();
        lines.push(Line::from(Span::styled(
            "  Offline static analysis — runs on Linux, scans files made on any system.",
            self.dim_style(),
        )));
        lines.push(Line::from(""));
        for group in CapabilityGroup::ALL {
            lines.push(Line::from(Span::styled(
                format!("  {}", group.heading()),
                self.accent_style(),
            )));
            for entry in entries_in_group(group) {
                let badge_style = match entry.level {
                    SupportLevel::Full => self.green_style(),
                    SupportLevel::Partial => self.yellow_style(),
                    SupportLevel::IdentifyOnly => self.dim_style(),
                };
                lines.push(Line::from(vec![
                    Span::styled(format!("    [{:<13}] ", entry.level.badge()), badge_style),
                    Span::styled(entry.format, self.text_style()),
                    Span::styled(" — ", self.dim_style()),
                    Span::styled(entry.notes, self.dim_style()),
                ]));
            }
            lines.push(Line::from(""));
        }

        let inner_h = area.height.saturating_sub(2) as usize;
        let max_scroll = lines.len().saturating_sub(inner_h);
        let scroll = self.scroll.min(max_scroll) as u16;
        let widget = Paragraph::new(lines)
            .block(self.rounded_block(" CAN SCAN "))
            .wrap(Wrap { trim: false })
            .scroll((scroll, 0));
        frame.render_widget(widget, area);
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
        let inner_w = area.width.saturating_sub(2) as usize;
        let inner_h = area.height.saturating_sub(2).max(1) as usize;
        let start = self.history_sel.saturating_sub(inner_h / 2);
        let items: Vec<ListItem<'_>> = self
            .history_entries
            .iter()
            .enumerate()
            .skip(start)
            .take(inner_h)
            .map(|(idx, e)| {
                let row = if inner_w < 60 {
                    let name_w = inner_w.saturating_sub(14).max(8);
                    format!(
                        " #{:<3} {} f={}",
                        e.id,
                        clip_plain(&e.root_name, name_w),
                        e.findings_count
                    )
                } else {
                    let short_sha: String = e.root_sha256.chars().take(12).collect();
                    let name_w = inner_w.saturating_sub(54).clamp(12, 24);
                    format!(
                        " #{:<3} {:<name_w$} {:<10} find={:<3} sha={short_sha}  {}",
                        e.id,
                        clip_plain(&e.root_name, name_w),
                        clip_plain(&e.format_label, 10),
                        e.findings_count,
                        clip_plain(&e.finished_at, 19)
                    )
                };
                let style = if idx == self.history_sel {
                    self.highlight_style()
                } else {
                    self.text_style()
                };
                ListItem::new(row).style(style)
            })
            .collect();
        let title = if inner_w < 46 {
            format!(" History ({}) ", self.history_entries.len())
        } else {
            format!(
                " History ({} entries — Enter to reopen) ",
                self.history_entries.len()
            )
        };
        let list =
            List::new(items).block(self.rounded_block(Span::styled(title, self.accent_style())));
        frame.render_widget(list, area);
    }

    fn render_browser(&mut self, frame: &mut Frame<'_>, area: Rect) {
        let inner_w = area.width.saturating_sub(2) as usize;
        let inner_h = area.height.saturating_sub(2) as usize;
        let list_h = inner_h.max(1);
        if self.browser_sel < self.browser_scroll {
            self.browser_scroll = self.browser_sel;
        } else if self.browser_sel >= self.browser_scroll + list_h {
            self.browser_scroll = self.browser_sel + 1 - list_h;
        }
        let size_col = if inner_w < 50 { 9usize } else { 12usize };
        let name_col = inner_w.saturating_sub(7 + size_col + 2).max(8);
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
                } else if inner_w < 50 {
                    format_human_size(e.size)
                } else {
                    format!("{} B", e.size)
                };
                let display_name = clip_plain(&e.name, name_col);
                let row = format!(" {marker} {display_name:<name_col$} {size_s:>size_col$}");
                let style = if idx == self.browser_sel {
                    self.highlight_style()
                } else {
                    self.text_style()
                };
                ListItem::new(row).style(style)
            })
            .collect();
        let cwd_s = self.cwd.display().to_string();
        let title_budget = inner_w.saturating_sub(26).max(6);
        let title = if self.picking_wordlist {
            format!(
                " Pick Wordlist: {} ",
                shorten_middle(&cwd_s, inner_w.saturating_sub(20).max(6))
            )
        } else if inner_w < 46 {
            format!(
                " Browser: {} ",
                shorten_middle(&cwd_s, inner_w.saturating_sub(12).max(6))
            )
        } else {
            format!(
                " Browser: {} ([.] hidden={}) ",
                shorten_middle(&cwd_s, title_budget),
                if self.show_hidden { "on" } else { "off" }
            )
        };
        let list =
            List::new(items).block(self.rounded_block(Span::styled(title, self.accent_style())));
        frame.render_widget(list, area);
    }

    fn render_investigation(&mut self, frame: &mut Frame<'_>, area: Rect) {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(3), Constraint::Min(1)])
            .split(area);

        let has_crack = self.crack.is_some();
        let has_spec = self.has_spectrogram();
        let has_tl = self.report.as_ref().is_some_and(|r| !r.timeline.is_empty());
        let visible_tabs = Tab::visible_for(has_spec, has_crack, has_tl);
        let tab_idx = visible_tabs
            .iter()
            .position(|&t| t == self.tab)
            .unwrap_or(0);
        let compact_tabs = if visible_tabs.len() > 8 {
            area.width < 104
        } else {
            area.width < 88
        };
        let numeric_tabs = if visible_tabs.len() > 8 {
            area.width < 70
        } else {
            area.width < 52
        };
        let titles: Vec<Line<'_>> = visible_tabs
            .iter()
            .enumerate()
            .map(|(i, t)| {
                let label = if numeric_tabs {
                    format!("{}", i + 1)
                } else if compact_tabs {
                    match t {
                        Tab::Overview => "OVW",
                        Tab::Structure => "STR",
                        Tab::Metadata => "META",
                        Tab::Contents => "CNT",
                        Tab::Decode => "DEC",
                        Tab::Findings => "FIND",
                        Tab::Hex => "HEX",
                        Tab::Report => "RPT",
                        Tab::Timeline => "TIME",
                        Tab::Spectrogram => "SPEC",
                        Tab::Crack => "CRACK",
                    }
                    .to_string()
                } else {
                    t.title().to_string()
                };
                Line::from(label)
            })
            .collect();
        let max_num = visible_tabs.len();
        let tabs_title = if has_crack {
            if area.width < 52 {
                format!(" {} (1-{max_num}) ", self.tab.title())
            } else {
                format!(
                    " Tabs: 1-{} Inspect | {max_num} CRACK (Tab / Left-Right) ",
                    max_num - 1
                )
            }
        } else if area.width < 52 {
            format!(" {} (1-{max_num}) ", self.tab.title())
        } else {
            format!(" Tabs (1-{max_num} / Tab) ")
        };
        let tabs = Tabs::new(titles)
            .select(tab_idx)
            .block(self.rounded_block(Span::styled(tabs_title, self.accent_style())))
            .style(self.text_style())
            .highlight_style(self.highlight_style());
        frame.render_widget(tabs, chunks[0]);

        if self.tab == Tab::Crack {
            let cs = self.color_support;
            let crimson = self.crimson();
            let accent = self.accent();
            let danger = self.danger_red();
            if let Some(crack) = self.crack.as_mut() {
                crack.render(frame, chunks[1], cs, crimson, accent, danger);
            } else {
                let empty = Paragraph::new("  No encrypted file loaded.")
                    .block(self.rounded_block(" CRACK "));
                frame.render_widget(empty, chunks[1]);
            }
            return;
        }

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
                let mut dl = vec![
                    Line::from(Span::styled(
                        format!(" {} {}", severity_symbol(f.severity), f.title),
                        match f.severity {
                            Severity::Critical | Severity::High => self.red_style(),
                            Severity::Medium => self.yellow_style(),
                            Severity::Low | Severity::Info => self.dim_style(),
                        },
                    )),
                    Line::from(Span::styled(format!(" {plain}"), self.text_style())),
                ];
                if f.severity >= Severity::Medium && !next.is_empty() {
                    dl.push(Line::from(Span::styled(
                        format!(" Next: {next}"),
                        self.accent_style(),
                    )));
                }
                dl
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
                    VerdictLevel::Suspicious | VerdictLevel::Incomplete => self.yellow_style(),
                    VerdictLevel::NoThreatsFound => self.green_style(),
                };

                // 1. Verdict first (with crisp severity & telemetry strip)
                let v_text = format!(" {} {}", verdict.level.symbol(), verdict.level.label());
                out.push(Line::from(Span::styled(v_text, v_style)));
                let (mut c_crit, mut c_high, mut c_med, mut c_low, mut c_info) =
                    (0usize, 0, 0, 0, 0);
                for f in &report.findings {
                    match f.severity {
                        Severity::Critical => c_crit += 1,
                        Severity::High => c_high += 1,
                        Severity::Medium => c_med += 1,
                        Severity::Low => c_low += 1,
                        Severity::Info => c_info += 1,
                    }
                }
                let mut strip = vec![Span::styled("  ", self.dim_style())];
                strip.push(Span::styled(
                    format!("{c_crit} Critical"),
                    if c_crit > 0 {
                        self.red_style()
                    } else {
                        self.dim_style()
                    },
                ));
                strip.push(Span::styled(" · ", self.dim_style()));
                strip.push(Span::styled(
                    format!("{c_high} High"),
                    if c_high > 0 {
                        self.red_style()
                    } else {
                        self.dim_style()
                    },
                ));
                strip.push(Span::styled(" · ", self.dim_style()));
                strip.push(Span::styled(
                    format!("{c_med} Medium"),
                    if c_med > 0 {
                        self.yellow_style()
                    } else {
                        self.dim_style()
                    },
                ));
                strip.push(Span::styled(" · ", self.dim_style()));
                strip.push(Span::styled(
                    format!("{c_low} Low · {c_info} Info"),
                    self.dim_style(),
                ));
                let art_label = if report.artifacts.len() == 1 {
                    "1 artifact".to_string()
                } else {
                    format!("{} artifacts", report.artifacts.len())
                };
                let tl_part = match report.timeline.len() {
                    0 => String::new(),
                    1 => " · 1 timeline event".to_string(),
                    n => format!(" · {n} timeline events"),
                };
                strip.push(Span::styled(
                    format!(
                        "  │  {art_label}{tl_part} · {:.2} seconds",
                        (report.duration_ms as f64) / 1000.0
                    ),
                    self.dim_style(),
                ));
                out.push(Line::from(strip));
                if verdict.level != VerdictLevel::NoThreatsFound {
                    for r in verdict.reasons.iter().take(3) {
                        out.push(Line::from(Span::styled(
                            format!("   - {}", clip_plain(r, text_w.saturating_sub(4))),
                            self.text_style(),
                        )));
                    }
                }
                if let Some(crack) = &self.crack
                    && !crack.decrypt_applied
                {
                    let hint = if crack.target_info.supported {
                        "   -> Encrypted file: press 9 (or Tab) to open the CRACK tab."
                    } else {
                        "   -> Encrypted file (unsupported cipher): press 9 for CRACK tab details."
                    };
                    out.push(Line::from(Span::styled(clip_plain(hint, text_w), accent)));
                }

                // 2. Flags found (no extra box, directly under verdict when present)
                if !flags.is_empty() {
                    out.push(Line::from(""));
                    out.push(Line::from(Span::styled(
                        format!("  FLAGS FOUND ({})", flags.len()),
                        accent,
                    )));
                    for fl in &flags {
                        out.push(Line::from(Span::styled(
                            format!("    [ok] {fl}"),
                            self.green_style(),
                        )));
                    }
                }

                // 3. File & Type (hashes moved to METADATA tab)
                out.push(Line::from(""));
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

                // 3b. WHO & WHEN (authorship, device, tool chain, GPS, timestamps)
                let who_when = viewpoint_core::verdict::build_who_and_when(report);
                if !who_when.is_empty() {
                    out.push(Line::from(""));
                    out.push(Line::from(Span::styled("  WHO & WHEN", accent)));
                    for (label, val) in who_when {
                        out.push(Line::from(Span::styled(
                            format!(
                                "    {label:<7} {}",
                                clip_plain(&val, text_w.saturating_sub(14))
                            ),
                            self.text_style(),
                        )));
                    }
                }

                // 4. Inside (grouped routine PDF streams; always show flagged/finding children)
                let children: Vec<&ArtifactRecord> = report.artifacts.iter().skip(1).collect();
                if !children.is_empty() {
                    let finding_arts: HashSet<&str> = report
                        .findings
                        .iter()
                        .map(|f| f.artifact_id.0.as_str())
                        .collect();
                    let mut pdf_streams = 0usize;
                    let mut flagged_children: Vec<&ArtifactRecord> = Vec::new();
                    let mut other_children: Vec<&ArtifactRecord> = Vec::new();
                    for a in children {
                        let has_hit = finding_arts.contains(a.id.0.as_str())
                            || a.indicators.iter().any(|i| i.kind == "flag_pattern");
                        let is_pdf_stream = a
                            .transformation_chain
                            .last()
                            .is_some_and(|s| s.method == "pdf_flate_stream");
                        if has_hit {
                            flagged_children.push(a);
                        } else if is_pdf_stream {
                            pdf_streams += 1;
                        } else {
                            other_children.push(a);
                        }
                    }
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
                    }
                    for a in flagged_children {
                        let short = short_child_name(&report.root_name, &a.name);
                        out.push(Line::from(Span::styled(
                            format!(
                                "    {} ({})",
                                clip_plain(short, text_w.saturating_sub(18)),
                                format_human_size(a.size)
                            ),
                            self.yellow_style(),
                        )));
                    }
                    if pdf_streams == 0 {
                        for a in other_children.iter().take(2) {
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
                    format!(" ▸ Artifact Tree ({} total)", report.artifacts.len()),
                    accent,
                )));
                out.push(Line::from(""));
                for (idx, a) in report.artifacts.iter().enumerate() {
                    let is_last = idx + 1 == report.artifacts.len();
                    let pad = "  ".repeat(a.depth.saturating_sub(1));
                    let branch = if a.depth == 0 {
                        ""
                    } else if is_last {
                        "└─ "
                    } else {
                        "├─ "
                    };
                    let via = a
                        .transformation_chain
                        .last()
                        .map(|s| format!(" [{}]", s.method))
                        .unwrap_or_default();
                    let has_high = report
                        .findings
                        .iter()
                        .any(|f| f.artifact_id == a.id && f.severity >= Severity::High);
                    out.push(Line::from(vec![
                        Span::styled(format!("  {pad}{branch}"), self.dim_style()),
                        Span::styled(
                            format!("{} ", a.id),
                            if has_high {
                                self.red_style()
                            } else {
                                self.accent_style()
                            },
                        ),
                        Span::styled(
                            format!("{} ", a.name),
                            if has_high {
                                self.red_style()
                            } else {
                                self.text_style()
                            },
                        ),
                        Span::styled(
                            format!(
                                "— {} ({}){via}",
                                a.identification.primary.label,
                                format_human_size(a.size)
                            ),
                            self.dim_style(),
                        ),
                    ]));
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
                    let hex_header = if width < 58 {
                        format!(" {} ({} B) [ / ] switch", art.id, art.size)
                    } else {
                        format!(
                            " Artifact {} ({}, {} B) — [ / ] switch artifact, [e] export",
                            art.id, art.name, art.size
                        )
                    };
                    out.push(Line::from(Span::styled(
                        clip_plain(&hex_header, width),
                        accent,
                    )));
                    if let Some(bytes) = &art.retained_bytes {
                        let start = self.hex_offset.min(bytes.len().saturating_sub(1));
                        let rows = content_h.saturating_sub(1).max(1);
                        let bytes_per_row = if width < 56 { 8usize } else { 16usize };
                        for row in 0..rows {
                            let off = start + row * bytes_per_row;
                            if off >= bytes.len() {
                                break;
                            }
                            let end = (off + bytes_per_row).min(bytes.len());
                            let slice = &bytes[off..end];
                            let mut hex = String::with_capacity(bytes_per_row * 3);
                            let mut asc = String::with_capacity(bytes_per_row);
                            for i in 0..bytes_per_row {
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
                            let row_line = if width < 40 {
                                format!(" {off:06x} {hex}")
                            } else {
                                format!(" {off:08x}  {hex} |{asc}|")
                            };
                            out.push(Line::from(Span::styled(
                                clip_plain(&row_line, width),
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
            Tab::Timeline => {
                if report.timeline.is_empty() {
                    out.push(Line::from(Span::styled(
                        "  [i] No timestamps extracted in this investigation.",
                        self.dim_style(),
                    )));
                } else {
                    out.push(Line::from(Span::styled(
                        format!(
                            " ▸ TIMELINE ({} chronological event(s))",
                            report.timeline.len()
                        ),
                        self.accent_style(),
                    )));
                    out.push(Line::from(""));
                    for ev in &report.timeline {
                        let badge = format!("[{}]", ev.source);
                        out.push(Line::from(vec![
                            Span::styled("  ● ", self.red_style()),
                            Span::styled(format!("{} ", ev.timestamp), self.dim_style()),
                            Span::styled(format!("{badge:<13} "), self.accent_style()),
                            Span::styled(
                                clip_plain(
                                    &format!("{} ({})", ev.label, ev.artifact_name),
                                    text_w.saturating_sub(38),
                                ),
                                self.text_style(),
                            ),
                        ]));
                    }
                }
            }
            Tab::Spectrogram => {
                let spec_arts: Vec<&ArtifactRecord> = report
                    .artifacts
                    .iter()
                    .filter(|a| {
                        a.name.ends_with(".spectrogram.txt")
                            || a.transformation_chain
                                .iter()
                                .any(|s| s.method == "wav_spectrogram")
                    })
                    .collect();
                if spec_arts.is_empty() {
                    out.push(Line::from(Span::styled(
                        "  [i] No decoded spectrogram artifact in this investigation.",
                        self.dim_style(),
                    )));
                } else {
                    out.push(Line::from(Span::styled(
                        "  [WAV SPECTROGRAM] Decoded time-frequency pattern",
                        self.accent_style(),
                    )));
                    out.push(Line::from(""));
                    for art in spec_arts {
                        out.push(Line::from(Span::styled(
                            format!(
                                "  Artifact: {} ({}, {} bytes)",
                                art.name, art.id.0, art.size
                            ),
                            self.dim_style(),
                        )));
                        let content = art
                            .retained_bytes
                            .as_deref()
                            .map(|b| String::from_utf8_lossy(b).into_owned())
                            .or_else(|| art.text_preview.clone())
                            .unwrap_or_default();
                        for raw_line in content.lines() {
                            if raw_line.starts_with("---") {
                                out.push(Line::from(Span::styled(
                                    format!("  {raw_line}"),
                                    self.accent_style(),
                                )));
                            } else if let Some((axis, grid)) = raw_line.split_once('|') {
                                let spans = vec![
                                    Span::styled(format!("  {axis}|"), self.dim_style()),
                                    Span::styled(grid.to_string(), self.highlight_style()),
                                ];
                                out.push(Line::from(spans));
                            } else {
                                out.push(Line::from(Span::styled(
                                    format!("  {raw_line}"),
                                    self.text_style(),
                                )));
                            }
                        }
                        out.push(Line::from(""));
                    }
                }
            }
            Tab::Crack => {}
        }
        out
    }

    fn render_help_overlay(&self, frame: &mut Frame<'_>, area: Rect) {
        let popup = centered_rect(area, 76, 25);
        frame.render_widget(Clear, popup);
        let lines = vec![
            Line::from(Span::styled(" Navigation", self.accent_style())),
            Line::from("  [h] Home   [b]/[i] Browse   [c] Can Scan   [w] Workspaces   [y] History"),
            Line::from("  [r] Re-open report (Home)   [Enter] Open file / Jump   [.] Hidden files"),
            Line::from("  [j]/[k] or Up/Down Move / Scroll   [PgUp]/[PgDn]/[Home] Jump"),
            Line::from("  [Tab]/[Shift+Tab], [Left]/[Right] arrows, or [1]-[9] Switch tabs"),
            Line::from("  [ / ] Switch artifact in Hex view   [/] Search   [e] Export"),
            Line::from(""),
            Line::from(Span::styled(
                " Cracking Encrypted Files (ZIP, 7z, PDF, Office)",
                self.accent_style(),
            )),
            Line::from("  1. Open an encrypted file — the CRACK tab appears as tab [9]."),
            Line::from("  2. Press 9 (or Tab / Left / Right arrows) to switch to the CRACK tab."),
            Line::from("  3. Press b (or Enter) to open the file browser and select a wordlist."),
            Line::from("  4. Once a wordlist is shown, press Enter (or s) to start cracking."),
            Line::from("  5. Optional: press m to switch to Mask / brute-force mode."),
            Line::from("  6. While running: press c or Esc to cancel; Up/Down scroll attempt log."),
            Line::from("  7. When password is found: press Enter (or 1) to view decrypted files."),
            Line::from(""),
            Line::from(Span::styled(" Symbol Legend & Exit", self.accent_style())),
            Line::from(vec![
                Span::styled("  [!!] ", self.red_style()),
                Span::raw("Critical / High   "),
                Span::styled("[!] ", self.yellow_style()),
                Span::raw("Medium   "),
                Span::styled("[i] ", self.dim_style()),
                Span::raw("Info   "),
                Span::styled("[ok] ", self.green_style()),
                Span::raw("Passed"),
            ]),
            Line::from("  [?] or [Esc] Close help   [q] or [Ctrl+C] Quit"),
        ];
        let help = Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(self.rounded_block(Span::styled(
                format!(" Help — VIEWPOINT v{} ", env!("CARGO_PKG_VERSION")),
                self.accent_style(),
            )));
        frame.render_widget(help, popup);
    }

    fn render_export_overlay(&self, frame: &mut Frame<'_>, area: Rect) {
        let popup = centered_rect(area, 68, 13);
        frame.render_widget(Clear, popup);
        let save_dir = self
            .export_dir_override
            .clone()
            .unwrap_or_else(|| self.cwd.clone());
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
            Line::from(Span::styled(
                format!(
                    "  Save directory: {}",
                    shorten_middle(
                        &save_dir.display().to_string(),
                        popup.width.saturating_sub(20) as usize
                    )
                ),
                self.dim_style(),
            )),
            Line::from(""),
            Line::from(Span::styled(
                "  [j]  Export report as JSON (.report.json)",
                self.text_style(),
            )),
            Line::from(Span::styled(
                "  [h]  Export report as HTML (.report.html, print-to-PDF ready)",
                self.text_style(),
            )),
            Line::from(Span::styled(
                "  [p]  Export report as PDF  (.report.pdf)",
                self.text_style(),
            )),
            Line::from(Span::styled(
                "  [m]  Export report as Markdown (.report.md)",
                self.text_style(),
            )),
            Line::from(Span::styled(
                "  [r]  Export full bundle folder (all formats + extracted/)",
                self.text_style(),
            )),
            Line::from(Span::styled(
                if popup.width < 58 {
                    format!(" [a] Artifact: {art_label}")
                } else {
                    format!("  [a]  Export selected artifact: {art_label}")
                },
                self.text_style(),
            )),
            Line::from(""),
            Line::from(Span::styled("  [Esc] Cancel", self.dim_style())),
        ];
        let exp = Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(self.rounded_block(Span::styled(" Export ", self.accent_style())));
        frame.render_widget(exp, popup);
    }
}

fn centered_rect(area: Rect, max_w: u16, max_h: u16) -> Rect {
    let h_margin = if area.width >= 20 { 4 } else { 2 };
    let v_margin = if area.height >= 10 { 2 } else { 0 };
    let w = max_w
        .min(area.width.saturating_sub(h_margin))
        .min(area.width);
    let h = max_h
        .min(area.height.saturating_sub(v_margin))
        .min(area.height);
    let x = area.x + area.width.saturating_sub(w) / 2;
    let y = area.y + area.height.saturating_sub(h) / 2;
    Rect::new(x, y, w, h)
}

fn history_path_from_env(
    xdg: Option<&std::ffi::OsStr>,
    home: Option<&std::ffi::OsStr>,
) -> Option<PathBuf> {
    if let Some(xdg) = xdg.filter(|v| !v.is_empty()) {
        Some(PathBuf::from(xdg).join("viewpoint").join("history.db"))
    } else {
        home.filter(|v| !v.is_empty()).map(|h| {
            PathBuf::from(h)
                .join(".local")
                .join("share")
                .join("viewpoint")
                .join("history.db")
        })
    }
}

fn default_history_path() -> Option<PathBuf> {
    history_path_from_env(
        env::var_os("XDG_DATA_HOME").as_deref(),
        env::var_os("HOME").as_deref(),
    )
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
    let _cleanup = TerminalCleanup;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    let mut app = App::new(initial_path, mode);
    while !app.should_quit {
        app.tick();
        terminal.draw(|f| app.render(f))?;
        let poll_ms = if app.is_crack_running() || app.is_analyzing_decrypted() {
            50
        } else {
            100
        };
        if event::poll(Duration::from_millis(poll_ms))?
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
            assert!(
                text.contains("Browser:"),
                "missing inline browser on Home at {w}x{h}:\n{text}"
            );
            assert!(
                text.contains("T H E   O M N I S C I E N T   E Y E")
                    || text.contains("THE OMNISCIENT EYE"),
                "missing THE OMNISCIENT EYE at {w}x{h}:\n{text}"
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
        assert!(ov.contains("? help   / search   e export   h home   q quit"));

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

    #[test]
    fn can_scan_screen_opens_from_home_and_renders_groups() {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).expect("test terminal");
        let mut app = App::new(None, InvestigationMode::Default);

        terminal.draw(|f| app.render(f)).expect("draw home");
        let home_text = buffer_text(&terminal);
        assert!(
            home_text.to_lowercase().contains("can scan"),
            "home screen should advertise CAN SCAN entry: {home_text}"
        );

        app.handle_key_event(KeyEvent::from(KeyCode::Char('c')));
        assert_eq!(app.screen, Screen::CanScan);
        terminal.draw(|f| app.render(f)).expect("draw can scan");
        let text = buffer_text(&terminal);
        assert!(text.contains("CAN SCAN"));
        assert!(text.contains("Images"));
        assert!(text.contains("FULL"));
    }

    #[test]
    fn centered_rect_clamps_on_tiny_terminal() {
        let tiny = Rect::new(0, 0, 10, 5);
        let r = centered_rect(tiny, 64, 18);
        assert!(r.x + r.width <= tiny.x + tiny.width);
        assert!(r.y + r.height <= tiny.y + tiny.height);
        assert!(r.width <= tiny.width);
        assert!(r.height <= tiny.height);
    }

    #[test]
    fn history_path_ignores_empty_xdg_data_home() {
        use std::ffi::OsStr;
        assert_eq!(
            history_path_from_env(Some(OsStr::new("")), Some(OsStr::new("/home/alice"))),
            Some(PathBuf::from(
                "/home/alice/.local/share/viewpoint/history.db"
            ))
        );
        assert_eq!(
            history_path_from_env(Some(OsStr::new("/xdg")), Some(OsStr::new("/home/alice"))),
            Some(PathBuf::from("/xdg/viewpoint/history.db"))
        );
    }

    #[test]
    fn overview_shows_flagged_children_alongside_pdf_streams() {
        let mut report = default_engine().investigate_bytes(
            "bundle.pdf",
            None,
            b"%PDF-1.4\n%%EOF".to_vec(),
            InvestigationMode::Deep,
            None,
            None,
        );
        let mut routine = report.artifacts[0].clone();
        routine.id = viewpoint_core::ArtifactId("A0002".to_string());
        routine.name = "bundle.pdf#stream1".to_string();
        routine.depth = 1;
        routine.transformation_chain = vec![viewpoint_core::TransformationStep {
            method: "pdf_flate_stream".to_string(),
            detail: String::new(),
            offset: Some(0),
            length: Some(0),
        }];
        let mut flagged = routine.clone();
        flagged.id = viewpoint_core::ArtifactId("A0003".to_string());
        flagged.name = "bundle.pdf#secret_stream".to_string();
        flagged.indicators.push(viewpoint_core::Indicator {
            kind: "flag_pattern".to_string(),
            value: "FLAG{hidden_in_pdf}".to_string(),
            offset: Some(0),
        });
        report.artifacts.push(routine);
        report.artifacts.push(flagged);

        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).expect("test terminal");
        let mut app = App::new(None, InvestigationMode::Default);
        app.load_report(report);
        terminal.draw(|f| app.render(f)).expect("draw overview");
        let ov = buffer_text(&terminal);
        assert!(
            ov.contains("1 compressed PDF stream"),
            "missing stream count:\n{ov}"
        );
        assert!(ov.contains("secret_stream"), "missing flagged child:\n{ov}");
    }

    #[test]
    fn renders_narrow_40_60_80_screens_and_status_message() {
        let engine = default_engine();
        let report = engine.investigate_bytes(
            "narrow_demo.txt",
            None,
            b"hello world CTFlearn{narrow_ok}\n".to_vec(),
            InvestigationMode::Deep,
            None,
            None,
        );
        for &(w, h) in &[(40u16, 24u16), (60, 24), (80, 24)] {
            let backend = TestBackend::new(w, h);
            let mut terminal = Terminal::new(backend).expect("test terminal");
            let mut app = App::new(None, InvestigationMode::Deep);
            app.load_report(report.clone());
            terminal.draw(|f| app.render(f)).expect("draw overview");
            let ov = buffer_text(&terminal);
            assert!(
                !ov.contains("mode:"),
                "mode should be removed from header at {w}x{h}"
            );

            app.handle_key_event(KeyEvent::from(KeyCode::Char('7')));
            terminal.draw(|f| app.render(f)).expect("draw hex");
            let hex = buffer_text(&terminal);
            assert!(
                !hex.contains("[[]"),
                "double bracket typo in hex at {w}x{h}"
            );

            app.handle_key_event(KeyEvent::from(KeyCode::Char('?')));
            terminal.draw(|f| app.render(f)).expect("draw help");
            let help = buffer_text(&terminal);
            assert!(
                help.contains(&format!("v{}", env!("CARGO_PKG_VERSION"))),
                "help should show crate version at {w}x{h}"
            );
            assert!(
                !help.contains("Toggle deep mode"),
                "stale deep mode hint in help"
            );
            assert!(
                !help.contains("[[]"),
                "double bracket typo in help at {w}x{h}"
            );
            app.handle_key_event(KeyEvent::from(KeyCode::Esc));

            app.set_status("[ok] Status visible".to_string());
            terminal.draw(|f| app.render(f)).expect("draw status");
            let with_status = buffer_text(&terminal);
            assert!(
                with_status.contains("[ok] Status visible"),
                "status_msg should render in footer at {w}x{h}"
            );
            app.handle_key_event(KeyEvent::from(KeyCode::Char('1')));
            assert!(
                !app.status_dirty,
                "navigation key should clear status_dirty"
            );
        }
    }

    #[test]
    fn spectrogram_tab_appears_and_renders_pattern() {
        let engine = viewpoint_analyzers::default_engine();
        let mut report = engine.investigate_bytes(
            "secret.wav",
            None,
            b"RIFF\x24\x00\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00\x44\xAC\x00\x00\x88\x58\x01\x00\x02\x00\x10\x00data\x00\x00\x00\x00".to_vec(),
            InvestigationMode::Deep,
            None,
            None,
        );
        let mut spec_art = report.artifacts[0].clone();
        spec_art.id = viewpoint_core::ArtifactId("A0002".to_string());
        spec_art.name = "secret.wav.spectrogram.txt".to_string();
        spec_art.text_preview = Some("--- Row 1 ---\n3500 Hz |  ####\n3100 Hz | #\n".to_string());
        spec_art.retained_bytes = Some(b"--- Row 1 ---\n3500 Hz |  ####\n3100 Hz | #\n".to_vec());
        spec_art
            .transformation_chain
            .push(viewpoint_core::TransformationStep {
                method: "wav_spectrogram".to_string(),
                detail: "ASCII spectrogram".to_string(),
                offset: Some(44),
                length: Some(40),
            });
        report.artifacts.push(spec_art);

        for &(w, h) in &[(80u16, 24u16), (120, 30), (200, 40)] {
            let backend = TestBackend::new(w, h);
            let mut terminal = Terminal::new(backend).expect("test terminal");
            let mut app = App::new(None, InvestigationMode::Deep);
            app.load_report(report.clone());
            assert!(app.has_spectrogram());
            app.handle_key_event(KeyEvent::from(KeyCode::Char('9')));
            assert_eq!(app.tab, Tab::Spectrogram);
            terminal.draw(|f| app.render(f)).expect("draw spectrogram");
            let txt = buffer_text(&terminal);
            assert!(txt.contains("3500 Hz"), "axis missing at {w}x{h}: {txt}");
            assert!(txt.contains("####"), "pattern missing at {w}x{h}: {txt}");
        }
    }
}
