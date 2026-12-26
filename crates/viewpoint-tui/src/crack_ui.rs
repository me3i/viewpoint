//! Interactive CRACK screen state, event handling, and rendering for `viewpoint-tui`.

use std::collections::VecDeque;
use std::path::PathBuf;

use crossterm::event::{KeyCode, KeyEvent};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph, Wrap};
use viewpoint_analyzers::crack::{
    CrackConfig, CrackFormat, CrackHandle, CrackMode, CrackSnapshot, CrackState, CrackTargetInfo,
    MaskSpec, decrypt_with_password, extract_target, spawn_crack_job,
};
use viewpoint_core::brand::ColorSupport;

/// Hard cap on scrolling attempt log lines retained in memory and displayed.
pub const MAX_LOG_LINES: usize = 200;

/// Neon green for the winning password line (`#39FF14`).
const NEON_GREEN_RGB: (u8, u8, u8) = (0x39, 0xFF, 0x14);
const NEON_GREEN_256: u8 = 46;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttemptLogLine {
    Failed(String),
    Found(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrackModeChoice {
    Wordlist,
    Mask,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrackField {
    Mode,
    WordlistPath,
    MangleRules,
    Charset,
    Pattern,
    MaxLength,
    Action,
}

impl CrackField {
    fn next(self, mode: CrackModeChoice) -> Self {
        match mode {
            CrackModeChoice::Wordlist => match self {
                Self::Mode => Self::WordlistPath,
                Self::WordlistPath => Self::MangleRules,
                Self::MangleRules => Self::Action,
                _ => Self::Mode,
            },
            CrackModeChoice::Mask => match self {
                Self::Mode => Self::Charset,
                Self::Charset => Self::Pattern,
                Self::Pattern => Self::MaxLength,
                Self::MaxLength => Self::Action,
                _ => Self::Mode,
            },
        }
    }

    fn prev(self, mode: CrackModeChoice) -> Self {
        match mode {
            CrackModeChoice::Wordlist => match self {
                Self::Mode => Self::Action,
                Self::WordlistPath => Self::Mode,
                Self::MangleRules => Self::WordlistPath,
                _ => Self::MangleRules,
            },
            CrackModeChoice::Mask => match self {
                Self::Mode => Self::Action,
                Self::Charset => Self::Mode,
                Self::Pattern => Self::Charset,
                Self::MaxLength => Self::Pattern,
                _ => Self::MaxLength,
            },
        }
    }
}

/// Actions emitted by `CrackUiState::handle_key` for `App` to execute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrackUiAction {
    None,
    Back,
    NextTab,
    PrevTab,
    OpenWordlistBrowser,
    OpenInvestigation,
    StartPostCrackAnalysis,
    StatusMessage(String),
}

/// Full state for the interactive CRACK screen.
pub struct CrackUiState {
    pub target_name: String,
    pub target_path: Option<PathBuf>,
    pub target_info: CrackTargetInfo,
    pub target_bytes: Vec<u8>,

    pub mode: CrackModeChoice,
    pub focused: CrackField,
    pub editing: bool,

    pub wordlist_path: String,
    pub apply_rules: bool,

    pub charset: String,
    pub pattern: String,
    pub max_length: String,

    pub handle: Option<CrackHandle>,
    pub snapshot: Option<CrackSnapshot>,
    pub logs: VecDeque<AttemptLogLine>,
    pub log_frozen: bool,
    pub log_scroll: usize,
    pub auto_follow: bool,

    pub found_password: Option<String>,
    pub decrypted_entries: Option<Vec<(String, Vec<u8>)>>,
    pub decrypt_error: Option<String>,
    pub last_error: Option<String>,
    pub decrypt_applied: bool,
}

impl CrackUiState {
    #[must_use]
    pub fn new(
        target_name: String,
        target_path: Option<PathBuf>,
        target_info: CrackTargetInfo,
        target_bytes: Vec<u8>,
    ) -> Self {
        Self {
            target_name,
            target_path,
            target_info,
            target_bytes,
            mode: CrackModeChoice::Wordlist,
            focused: CrackField::WordlistPath,
            editing: false,
            wordlist_path: String::new(),
            apply_rules: true,
            charset: "abcdefghijklmnopqrstuvwxyz0123456789".to_string(),
            pattern: String::new(),
            max_length: "4".to_string(),
            handle: None,
            snapshot: None,
            logs: VecDeque::with_capacity(MAX_LOG_LINES),
            log_frozen: false,
            log_scroll: 0,
            auto_follow: true,
            found_password: None,
            decrypted_entries: None,
            decrypt_error: None,
            last_error: None,
            decrypt_applied: false,
        }
    }

    #[must_use]
    pub fn is_running(&self) -> bool {
        self.handle.is_some()
            && matches!(
                self.snapshot.as_ref().map(|s| &s.state),
                None | Some(CrackState::Running)
            )
    }

    /// Return `true` when a wordlist path has been selected.
    #[must_use]
    pub fn has_wordlist(&self) -> bool {
        !self.wordlist_path.trim().is_empty()
    }

    /// Set the wordlist file path (called when returning from the file browser).
    pub fn set_wordlist_path(&mut self, path: PathBuf) {
        self.wordlist_path = path.display().to_string();
        self.mode = CrackModeChoice::Wordlist;
        self.focused = CrackField::Action;
        self.last_error = None;
        if self.found_password.is_some() {
            self.found_password = None;
        }
    }

    /// Append a failed attempt to the capped 200-line log (ignored once frozen on success).
    pub fn push_failed_log(&mut self, candidate: String) {
        if self.log_frozen {
            return;
        }
        if self.logs.len() >= MAX_LOG_LINES {
            self.logs.pop_front();
        }
        self.logs.push_back(AttemptLogLine::Failed(candidate));
    }

    /// Append the single winning password line and freeze logging permanently for this run.
    fn record_found(&mut self, password: String) {
        if self.log_frozen {
            return;
        }
        if self.logs.len() >= MAX_LOG_LINES {
            self.logs.pop_front();
        }
        self.logs.push_back(AttemptLogLine::Found(password.clone()));
        self.log_frozen = true;
        self.auto_follow = true;
        self.found_password = Some(password.clone());

        match decrypt_with_password(&self.target_bytes, self.target_info.format, &password) {
            Ok(entries) => {
                self.decrypted_entries = Some(entries);
                self.decrypt_error = None;
            }
            Err(err) => {
                self.decrypted_entries = None;
                self.decrypt_error = Some(err);
            }
        }
    }

    /// Poll running crack worker, drain failed attempt logs, and detect completion.
    /// Does not silently merge decrypted contents until the user presses Enter on
    /// `PASSWORD FOUND`, so the TUI can show the visible `"Analyzing decrypted contents..."`
    /// step before landing on Overview.
    pub fn tick(&mut self) {
        if let Some(handle) = self.handle.as_mut() {
            // Drain logs BEFORE polling so if outcome arrived we check state carefully.
            let snap = handle.poll();
            if matches!(snap.state, CrackState::Running) {
                let batch = handle.drain_logs(64);
                for pw in batch {
                    self.push_failed_log(pw);
                }
            }
            self.snapshot = Some(snap.clone());
            match snap.state {
                CrackState::Running => {}
                CrackState::Found(pw) => {
                    self.handle = None;
                    self.record_found(pw);
                }
                CrackState::Exhausted | CrackState::Cancelled => {
                    self.handle = None;
                }
                CrackState::Failed(msg) => {
                    self.last_error = Some(msg);
                    self.handle = None;
                }
            }
        }
    }

    /// Take the decrypted payload entries once the user presses Enter to begin
    /// full post-crack analysis.
    #[allow(clippy::type_complexity)]
    pub fn take_decrypted_for_analysis(&mut self) -> Option<(CrackFormat, Vec<(String, Vec<u8>)>)> {
        if self.decrypt_applied {
            return None;
        }
        let entries = self.decrypted_entries.take()?;
        self.decrypt_applied = true;
        Some((self.target_info.format, entries))
    }

    /// Cancel any active crack job immediately.
    pub fn cancel(&mut self) {
        if let Some(handle) = self.handle.as_ref() {
            handle.cancel();
        }
    }

    /// Build `CrackConfig` and start the multi-threaded crack engine.
    pub fn start(&mut self) -> Result<(), String> {
        if self.is_running() {
            return Err("Crack job is already running.".to_string());
        }
        if !self.target_info.supported {
            return Err(self
                .target_info
                .unsupported_reason
                .clone()
                .unwrap_or_else(|| "This cipher is not supported.".to_string()));
        }

        let mode = match self.mode {
            CrackModeChoice::Wordlist => {
                let trimmed = self.wordlist_path.trim();
                if trimmed.is_empty() {
                    return Err("Select a wordlist file first ([b] Browse).".to_string());
                }
                CrackMode::Wordlist {
                    path: PathBuf::from(trimmed),
                    apply_rules: self.apply_rules,
                }
            }
            CrackModeChoice::Mask => {
                let max_length = if !self.pattern.trim().is_empty() {
                    0
                } else if self.max_length.trim().is_empty() {
                    4
                } else {
                    self.max_length
                        .trim()
                        .parse::<usize>()
                        .map_err(|_| "Max length must be a non-negative integer.".to_string())?
                };
                // Validate mask immediately so syntax errors show inline before spawning.
                MaskSpec::parse(&self.charset, &self.pattern, max_length)?;
                CrackMode::Mask {
                    charset: self.charset.clone(),
                    pattern: self.pattern.clone(),
                    max_length,
                }
            }
        };

        let verifier = extract_target(&self.target_bytes).map_err(|e| e.to_string())?;
        let handle = spawn_crack_job(
            verifier,
            CrackConfig {
                mode,
                threads: None,
            },
        )
        .map_err(|e| e.to_string())?;

        self.logs.clear();
        self.log_frozen = false;
        self.log_scroll = 0;
        self.auto_follow = true;
        self.found_password = None;
        self.decrypted_entries = None;
        self.decrypt_error = None;
        self.decrypt_applied = false;
        self.last_error = None;
        self.snapshot = Some(CrackSnapshot {
            attempts: 0,
            total_estimate: None,
            attempts_per_sec: 0.0,
            elapsed_secs: 0.0,
            eta_secs: None,
            state: CrackState::Running,
        });
        self.handle = Some(handle);
        Ok(())
    }

    /// Handle a key event on the CRACK tab.
    pub fn handle_key(&mut self, key: KeyEvent) -> CrackUiAction {
        if self.editing {
            match key.code {
                KeyCode::Esc | KeyCode::Enter => {
                    self.editing = false;
                }
                KeyCode::Backspace => {
                    self.active_text_field_mut().map(String::pop);
                }
                KeyCode::Char(c) => {
                    if self.focused == CrackField::MaxLength {
                        if c.is_ascii_digit()
                            && let Some(s) = self.active_text_field_mut()
                            && s.len() < 3
                        {
                            s.push(c);
                        }
                    } else if let Some(s) = self.active_text_field_mut()
                        && s.len() < 512
                    {
                        s.push(c);
                    }
                }
                _ => {}
            }
            return CrackUiAction::None;
        }

        if self.is_running() {
            match key.code {
                KeyCode::Esc | KeyCode::Char('c') => {
                    self.cancel();
                    return CrackUiAction::StatusMessage("Cancelling crack job…".to_string());
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.auto_follow = false;
                    self.log_scroll = self.log_scroll.saturating_sub(1);
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.log_scroll = self.log_scroll.saturating_add(1);
                    if self.log_scroll >= self.logs.len().saturating_sub(1) {
                        self.auto_follow = true;
                    }
                }
                KeyCode::PageUp => {
                    self.auto_follow = false;
                    self.log_scroll = self.log_scroll.saturating_sub(10);
                }
                KeyCode::PageDown => {
                    self.log_scroll = self.log_scroll.saturating_add(10);
                }
                KeyCode::End => {
                    self.auto_follow = true;
                }
                _ => {}
            }
            return CrackUiAction::None;
        }

        // Shared non-running navigation/scroll keys.
        match key.code {
            KeyCode::Esc => return CrackUiAction::Back,
            KeyCode::Char('v') if self.found_password.is_some() => {
                if !self.decrypt_applied && self.decrypted_entries.is_some() {
                    return CrackUiAction::StartPostCrackAnalysis;
                }
                return CrackUiAction::OpenInvestigation;
            }
            KeyCode::Char('s') => {
                return self.start_with_status();
            }
            KeyCode::Char('m') => {
                self.toggle_mode();
                return CrackUiAction::None;
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.auto_follow = false;
                self.log_scroll = self.log_scroll.saturating_sub(1);
                return CrackUiAction::None;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.log_scroll = self.log_scroll.saturating_add(1);
                if self.log_scroll >= self.logs.len().saturating_sub(1) {
                    self.auto_follow = true;
                }
                return CrackUiAction::None;
            }
            KeyCode::PageUp => {
                self.auto_follow = false;
                self.log_scroll = self.log_scroll.saturating_sub(10);
                return CrackUiAction::None;
            }
            KeyCode::PageDown => {
                self.log_scroll = self.log_scroll.saturating_add(10);
                return CrackUiAction::None;
            }
            KeyCode::End => {
                self.auto_follow = true;
                return CrackUiAction::None;
            }
            _ => {}
        }

        match self.mode {
            CrackModeChoice::Wordlist => match key.code {
                KeyCode::Char('b') => CrackUiAction::OpenWordlistBrowser,
                KeyCode::Char(' ') => {
                    self.apply_rules = !self.apply_rules;
                    CrackUiAction::None
                }
                KeyCode::Tab | KeyCode::Right | KeyCode::Char('l') => CrackUiAction::NextTab,
                KeyCode::BackTab | KeyCode::Left => CrackUiAction::PrevTab,
                KeyCode::Enter => {
                    if self.found_password.is_some() {
                        if !self.decrypt_applied && self.decrypted_entries.is_some() {
                            CrackUiAction::StartPostCrackAnalysis
                        } else {
                            CrackUiAction::OpenInvestigation
                        }
                    } else if !self.has_wordlist() {
                        CrackUiAction::OpenWordlistBrowser
                    } else {
                        self.start_with_status()
                    }
                }
                _ => CrackUiAction::None,
            },
            CrackModeChoice::Mask => match key.code {
                KeyCode::Tab => {
                    self.focused = self.focused.next(self.mode);
                    CrackUiAction::None
                }
                KeyCode::BackTab => {
                    self.focused = self.focused.prev(self.mode);
                    CrackUiAction::None
                }
                KeyCode::Left | KeyCode::Right if self.focused == CrackField::Mode => {
                    self.toggle_mode();
                    CrackUiAction::None
                }
                KeyCode::Char(' ') if self.focused == CrackField::Mode => {
                    self.toggle_mode();
                    CrackUiAction::None
                }
                KeyCode::Enter => {
                    if self.found_password.is_some() {
                        if !self.decrypt_applied && self.decrypted_entries.is_some() {
                            return CrackUiAction::StartPostCrackAnalysis;
                        }
                        return CrackUiAction::OpenInvestigation;
                    }
                    match self.focused {
                        CrackField::Mode => {
                            self.toggle_mode();
                            CrackUiAction::None
                        }
                        CrackField::Charset | CrackField::Pattern | CrackField::MaxLength => {
                            self.editing = true;
                            CrackUiAction::None
                        }
                        CrackField::Action => self.start_with_status(),
                        CrackField::WordlistPath | CrackField::MangleRules => {
                            self.focused = CrackField::Charset;
                            CrackUiAction::None
                        }
                    }
                }
                _ => CrackUiAction::None,
            },
        }
    }

    fn start_with_status(&mut self) -> CrackUiAction {
        match self.start() {
            Ok(()) => CrackUiAction::StatusMessage(
                "Cracking... testing passwords (press c or Esc to cancel)".to_string(),
            ),
            Err(e) => {
                self.last_error = Some(e.clone());
                CrackUiAction::StatusMessage(format!("[!] {e}"))
            }
        }
    }

    fn toggle_mode(&mut self) {
        self.mode = match self.mode {
            CrackModeChoice::Wordlist => CrackModeChoice::Mask,
            CrackModeChoice::Mask => CrackModeChoice::Wordlist,
        };
        self.focused = match self.mode {
            CrackModeChoice::Wordlist => {
                if self.has_wordlist() {
                    CrackField::Action
                } else {
                    CrackField::WordlistPath
                }
            }
            CrackModeChoice::Mask => CrackField::Mode,
        };
        self.editing = false;
        self.last_error = None;
    }

    fn active_text_field_mut(&mut self) -> Option<&mut String> {
        match self.focused {
            CrackField::Charset => Some(&mut self.charset),
            CrackField::Pattern => Some(&mut self.pattern),
            CrackField::MaxLength => Some(&mut self.max_length),
            _ => None,
        }
    }

    /// Render the CRACK screen cleanly at any terminal size (`>= 40x24`).
    pub fn render(
        &mut self,
        frame: &mut Frame<'_>,
        area: Rect,
        color_support: ColorSupport,
        crimson: Color,
        accent: Color,
        danger_red: Color,
    ) {
        let enabled = color_support.enabled();
        let border_style = if enabled {
            Style::default().fg(crimson)
        } else {
            Style::default()
        };
        let accent_style = if enabled {
            Style::default().fg(accent).add_modifier(Modifier::BOLD)
        } else {
            Style::default().add_modifier(Modifier::BOLD)
        };
        let text_style = if enabled {
            Style::default().fg(Color::White)
        } else {
            Style::default()
        };
        let dim_style = if enabled {
            Style::default().fg(Color::Gray)
        } else {
            Style::default()
        };
        let red_style = if enabled {
            Style::default().fg(danger_red).add_modifier(Modifier::BOLD)
        } else {
            Style::default().add_modifier(Modifier::BOLD)
        };
        let red_line_style = if enabled {
            Style::default().fg(danger_red)
        } else {
            Style::default()
        };
        let yellow_style = if enabled {
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().add_modifier(Modifier::BOLD)
        };
        let neon_green_style = match color_support {
            ColorSupport::TrueColor => Style::default()
                .fg(Color::Rgb(
                    NEON_GREEN_RGB.0,
                    NEON_GREEN_RGB.1,
                    NEON_GREEN_RGB.2,
                ))
                .add_modifier(Modifier::BOLD),
            ColorSupport::Ansi256 => Style::default()
                .fg(Color::Indexed(NEON_GREEN_256))
                .add_modifier(Modifier::BOLD),
            ColorSupport::Ansi16 => Style::default()
                .fg(Color::LightGreen)
                .add_modifier(Modifier::BOLD),
            ColorSupport::None => Style::default().add_modifier(Modifier::BOLD),
        };
        let highlight_style = if enabled {
            Style::default()
                .bg(accent)
                .fg(Color::Black)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().add_modifier(Modifier::REVERSED)
        };

        let block = |title: String| {
            Block::default()
                .title(Span::styled(title, accent_style))
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(border_style)
        };

        let config_h = if self.mode == CrackModeChoice::Mask {
            7
        } else {
            5
        };
        let layout = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Length(config_h),
                Constraint::Length(4),
                Constraint::Min(5),
            ])
            .split(area);

        // 1. Target banner
        let target_title = if self.is_running() {
            " Cracking... testing passwords ".to_string()
        } else {
            " CRACK — Offline Password Recovery ".to_string()
        };
        let target_line = if self.target_info.supported {
            Line::from(vec![
                Span::styled(" Target: ", dim_style),
                Span::styled(self.target_name.clone(), text_style),
                Span::styled("  |  ", dim_style),
                Span::styled(
                    format!(
                        "{} — {}",
                        self.target_info.format.label(),
                        self.target_info.cipher
                    ),
                    accent_style,
                ),
            ])
        } else {
            let reason = self
                .target_info
                .unsupported_reason
                .as_deref()
                .unwrap_or("unsupported encryption scheme");
            Line::from(vec![
                Span::styled(" [!] UNSUPPORTED: ", yellow_style),
                Span::styled(
                    format!(
                        "{} ({}) — {reason}",
                        self.target_name, self.target_info.cipher
                    ),
                    yellow_style,
                ),
            ])
        };
        let target_widget = Paragraph::new(target_line)
            .block(block(target_title))
            .wrap(Wrap { trim: false });
        frame.render_widget(target_widget, layout[0]);

        // 2. Configuration panel (wordlist-first, dead simple)
        let mut cfg_lines = Vec::new();
        let cfg_title = match self.mode {
            CrackModeChoice::Wordlist => " Wordlist Attack ",
            CrackModeChoice::Mask => " Mask / Brute-force Attack ",
        };

        match self.mode {
            CrackModeChoice::Wordlist => {
                if !self.has_wordlist() {
                    cfg_lines.push(Line::from(vec![
                        Span::styled(" Wordlist:  ", dim_style),
                        Span::styled("(none selected)", dim_style),
                    ]));
                    let browse_style = if !self.target_info.supported {
                        dim_style
                    } else if !self.is_running() {
                        highlight_style
                    } else {
                        text_style
                    };
                    cfg_lines.push(Line::from(vec![
                        Span::styled(" Action:    ", dim_style),
                        Span::styled(" Select wordlist file [b] ", browse_style),
                        Span::styled("  (or press Enter)", dim_style),
                    ]));
                } else {
                    cfg_lines.push(Line::from(vec![
                        Span::styled(" Wordlist:  ", dim_style),
                        Span::styled(self.wordlist_path.clone(), text_style),
                    ]));
                    if self.is_running() {
                        cfg_lines.push(Line::from(vec![
                            Span::styled(" Action:    ", dim_style),
                            Span::styled(" Cancel cracking [c / Esc] ", red_style),
                        ]));
                    } else if !self.target_info.supported {
                        cfg_lines.push(Line::from(vec![
                            Span::styled(" Action:    ", dim_style),
                            Span::styled(" Unavailable — Unsupported Cipher ", dim_style),
                        ]));
                    } else if self.found_password.is_some() {
                        cfg_lines.push(Line::from(vec![
                            Span::styled(" Action:    ", dim_style),
                            Span::styled(" View decrypted contents [Enter] ", neon_green_style),
                            Span::styled("   [b] Change wordlist", dim_style),
                        ]));
                    } else {
                        cfg_lines.push(Line::from(vec![
                            Span::styled(" Action:    ", dim_style),
                            Span::styled(" Start cracking [Enter] ", highlight_style),
                            Span::styled("   [b] Change wordlist", dim_style),
                        ]));
                    }
                }

                let rules_state = if self.apply_rules { "ON" } else { "OFF" };
                cfg_lines.push(Line::from(vec![
                    Span::styled(" Other:     ", dim_style),
                    Span::styled("[m] Mask / brute-force", text_style),
                    Span::styled(
                        format!("   |   [Space] Mangle rules: {rules_state}"),
                        dim_style,
                    ),
                ]));
            }
            CrackModeChoice::Mask => {
                let mode_style = if self.focused == CrackField::Mode {
                    highlight_style
                } else {
                    text_style
                };
                cfg_lines.push(Line::from(vec![
                    Span::styled(" Mode [m]: ", dim_style),
                    Span::styled(" [*] Mask / brute-force   [ ] Wordlist ", mode_style),
                ]));
                let cs_cursor = if self.editing && self.focused == CrackField::Charset {
                    "_"
                } else {
                    ""
                };
                let pat_cursor = if self.editing && self.focused == CrackField::Pattern {
                    "_"
                } else {
                    ""
                };
                let len_cursor = if self.editing && self.focused == CrackField::MaxLength {
                    "_"
                } else {
                    ""
                };
                cfg_lines.push(Line::from(vec![
                    Span::styled(" Charset:  ", dim_style),
                    Span::styled(
                        format!("{}{cs_cursor}", self.charset),
                        if self.focused == CrackField::Charset {
                            highlight_style
                        } else {
                            text_style
                        },
                    ),
                ]));
                cfg_lines.push(Line::from(vec![
                    Span::styled(" Pattern:  ", dim_style),
                    Span::styled(
                        format!(
                            "{}{pat_cursor}",
                            if self.pattern.is_empty() && !self.editing {
                                "(empty = brute-force 1..=max len; tokens: ?l ?u ?d ?s ?a ?c)"
                            } else {
                                &self.pattern
                            }
                        ),
                        if self.focused == CrackField::Pattern {
                            highlight_style
                        } else {
                            text_style
                        },
                    ),
                ]));
                let max_len_parsed = if !self.pattern.trim().is_empty() {
                    0
                } else {
                    self.max_length.trim().parse::<usize>().unwrap_or(0)
                };
                let ks_summary = match MaskSpec::parse(&self.charset, &self.pattern, max_len_parsed)
                {
                    Ok(spec) => match spec.total_keyspace() {
                        Some(n) => format!("  (keyspace: {})", format_u128(n)),
                        None => "  (keyspace: > 2^128)".to_string(),
                    },
                    Err(e) => format!("  (invalid: {e})"),
                };
                cfg_lines.push(Line::from(vec![
                    Span::styled(" Max len:  ", dim_style),
                    Span::styled(
                        format!("{}{len_cursor}", self.max_length),
                        if self.focused == CrackField::MaxLength {
                            highlight_style
                        } else {
                            text_style
                        },
                    ),
                    Span::styled(ks_summary, dim_style),
                ]));

                let action_label = if self.is_running() {
                    " [ Cancel (c / Esc) ] "
                } else if !self.target_info.supported {
                    " [ Unavailable — Unsupported Cipher ] "
                } else {
                    " [ Start cracking [Enter / s] ] "
                };
                let action_style = if self.focused == CrackField::Action {
                    highlight_style
                } else if self.is_running() {
                    red_style
                } else if self.target_info.supported {
                    accent_style
                } else {
                    dim_style
                };
                cfg_lines.push(Line::from(vec![
                    Span::styled(" Action:   ", dim_style),
                    Span::styled(action_label, action_style),
                    Span::styled("   Tab: next field   Enter: edit/start", dim_style),
                ]));
            }
        }

        let cfg_widget = Paragraph::new(cfg_lines).block(block(cfg_title.to_string()));
        frame.render_widget(cfg_widget, layout[1]);

        // 3. Telemetry panel
        let tel_title = if self.is_running() {
            " Cracking... testing passwords ".to_string()
        } else if self.found_password.is_some() {
            " Live Progress — PASSWORD FOUND ".to_string()
        } else {
            " Live Progress ".to_string()
        };
        let (state_label, state_style) = match self.snapshot.as_ref().map(|s| &s.state) {
            None => ("IDLE", dim_style),
            Some(CrackState::Running) => ("RUNNING", accent_style),
            Some(CrackState::Found(_)) => ("FOUND", neon_green_style),
            Some(CrackState::Exhausted) => ("EXHAUSTED", yellow_style),
            Some(CrackState::Cancelled) => ("CANCELLED", yellow_style),
            Some(CrackState::Failed(_)) => ("FAILED", red_style),
        };
        let (attempts, total, speed, elapsed, eta) = match &self.snapshot {
            Some(s) => (
                s.attempts,
                s.total_estimate,
                s.attempts_per_sec,
                s.elapsed_secs,
                s.eta_secs,
            ),
            None => (0, None, 0.0, 0.0, None),
        };
        let count_str = match total {
            Some(t) => format!("{} / {}", format_u64(attempts), format_u64(t)),
            None => format_u64(attempts),
        };
        let speed_str = format_rate(speed);
        let eta_str = eta.map(format_duration).unwrap_or_else(|| "--".to_string());
        let elapsed_str = format!("{elapsed:.1}s");

        let mut tel_lines = if self.is_running() {
            vec![
                Line::from(vec![
                    Span::styled(" Status: ", dim_style),
                    Span::styled(state_label, state_style),
                    Span::styled("  |  Attempts: ", dim_style),
                    Span::styled(count_str, text_style),
                    Span::styled("  |  ", dim_style),
                    Span::styled(speed_str, text_style),
                ]),
                Line::from(vec![
                    Span::styled(" Elapsed: ", dim_style),
                    Span::styled(elapsed_str, text_style),
                    Span::styled("  |  ETA: ", dim_style),
                    Span::styled(eta_str, text_style),
                    Span::styled("  |  Press [c] or [Esc] to stop", dim_style),
                ]),
            ]
        } else if matches!(
            self.snapshot.as_ref().map(|s| &s.state),
            Some(CrackState::Found(_))
        ) {
            vec![Line::from(vec![
                Span::styled(" Status: ", dim_style),
                Span::styled(state_label, state_style),
                Span::styled("  |  Attempts: ", dim_style),
                Span::styled(count_str, text_style),
                Span::styled("  |  ", dim_style),
                Span::styled(speed_str, text_style),
                Span::styled("  |  ", dim_style),
                Span::styled(elapsed_str, text_style),
            ])]
        } else {
            vec![Line::from(vec![
                Span::styled(" Status: ", dim_style),
                Span::styled(state_label, state_style),
                Span::styled("  |  Attempts: ", dim_style),
                Span::styled(count_str, text_style),
                Span::styled("  |  ", dim_style),
                Span::styled(speed_str, text_style),
                Span::styled("  |  ETA: ", dim_style),
                Span::styled(eta_str, text_style),
                Span::styled("  |  ", dim_style),
                Span::styled(elapsed_str, text_style),
            ])]
        };

        if !self.is_running() {
            if let Some(pw) = &self.found_password {
                if let Some(err) = &self.decrypt_error {
                    tel_lines.push(Line::from(vec![
                        Span::styled(format!(" PASSWORD FOUND: {pw} "), neon_green_style),
                        Span::styled(format!(" |  Decrypt note: {err}"), yellow_style),
                    ]));
                } else {
                    tel_lines.push(Line::from(vec![
                        Span::styled(format!(" PASSWORD FOUND: {pw} "), neon_green_style),
                        Span::styled(
                            "  — Decrypted! Press [Enter] to analyze contents",
                            text_style,
                        ),
                    ]));
                }
            } else if let Some(err) = &self.last_error {
                tel_lines.push(Line::from(Span::styled(
                    format!(" [!] {err}"),
                    red_line_style,
                )));
            } else if self.mode == CrackModeChoice::Wordlist {
                let hint = if !self.has_wordlist() {
                    " Step 1: press [b] (or Enter) to select a wordlist file."
                } else {
                    " Step 2: press [Enter] to start cracking. Offline, no network."
                };
                tel_lines.push(Line::from(Span::styled(hint, dim_style)));
            } else {
                tel_lines.push(Line::from(Span::styled(
                    " Configure mask fields above, then press [s] (or Enter on Start).",
                    dim_style,
                )));
            }
        }

        let tel_widget = Paragraph::new(tel_lines)
            .block(block(tel_title))
            .wrap(Wrap { trim: false });
        frame.render_widget(tel_widget, layout[2]);

        // 4. Scrolling Attempt Log (strictly capped to last 200 lines)
        let log_inner_h = layout[3].height.saturating_sub(2).max(1) as usize;
        let max_scroll = self.logs.len().saturating_sub(log_inner_h);
        if self.auto_follow || self.log_scroll > max_scroll {
            self.log_scroll = max_scroll;
        }

        let mut log_lines = Vec::with_capacity(log_inner_h);
        if self.logs.is_empty() {
            let empty_msg = if self.is_running() {
                "  Testing passwords..."
            } else if self.mode == CrackModeChoice::Wordlist && !self.has_wordlist() {
                "  Waiting for wordlist. Press [b] (or Enter) to select a wordlist file."
            } else if self.mode == CrackModeChoice::Wordlist {
                "  Ready. Press [Enter] to start cracking."
            } else {
                "  Ready. Press [s] to start cracking."
            };
            log_lines.push(Line::from(Span::styled(empty_msg, dim_style)));
        } else {
            for entry in self.logs.iter().skip(self.log_scroll).take(log_inner_h) {
                match entry {
                    AttemptLogLine::Failed(pw) => {
                        log_lines.push(Line::from(vec![
                            Span::styled(" X ", red_style),
                            Span::styled(pw.clone(), red_line_style),
                        ]));
                    }
                    AttemptLogLine::Found(pw) => {
                        log_lines.push(Line::from(Span::styled(
                            format!(" PASSWORD FOUND: {pw}"),
                            neon_green_style,
                        )));
                    }
                }
            }
        }

        let log_title = format!(
            " Attempt Log ({}/{MAX_LOG_LINES}{}) ",
            self.logs.len(),
            if self.log_frozen { " — STOPPED" } else { "" }
        );
        let log_widget = Paragraph::new(log_lines).block(block(log_title));
        frame.render_widget(log_widget, layout[3]);
    }
}

fn format_u64(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

fn format_u128(n: u128) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

fn format_rate(rate: f64) -> String {
    if rate >= 1_000_000.0 {
        format!("{:.2}M/s", rate / 1_000_000.0)
    } else if rate >= 1_000.0 {
        format!("{:.1}K/s", rate / 1_000.0)
    } else {
        format!("{rate:.1}/s")
    }
}

fn format_duration(secs: f64) -> String {
    if !secs.is_finite() || secs < 0.0 {
        return "--".to_string();
    }
    let total = secs as u64;
    if total >= 86_400 {
        let d = total / 86_400;
        let h = (total % 86_400) / 3600;
        format!("{d}d {h}h")
    } else if total >= 3600 {
        let h = total / 3600;
        let m = (total % 3600) / 60;
        let s = total % 60;
        format!("{h:02}:{m:02}:{s:02}")
    } else {
        let m = total / 60;
        let s = total % 60;
        format!("{m:02}:{s:02}")
    }
}
