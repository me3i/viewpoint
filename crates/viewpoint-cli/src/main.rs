#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use clap::{ArgAction, Parser};
use viewpoint_analyzers::default_engine;
use viewpoint_core::brand::{
    BANNER_PLAIN, ColorSupport, ThemeAnsi, display_width, format_human_size, severity_symbol,
    short_child_name, shorten_middle,
};
use viewpoint_core::verdict::{VerdictLevel, collect_flags, compute_verdict, explain_finding};
use viewpoint_core::{ArtifactRecord, InvestigationMode, InvestigationReport, Limits, Severity};
use viewpoint_report::{render_json, write_bundle};
use viewpoint_store::WorkspaceStore;

const MAX_STDIN_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Parser)]
#[command(
    name = "viewpoint",
    version,
    about = "VIEWPOINT — THE OMNISCIENT EYE. Nothing goes unseen.",
    long_about = "Local, offline, pure-Rust forensic investigation engine.\n\n\
USAGE:\n\
  viewpoint                     Open the interactive terminal environment\n\
  viewpoint <path>              Full automatic discovery of a file or directory\n\
  viewpoint <a> <b>             Investigate and compare two files\n\
  viewpoint <path> --out <dir>  Save HTML, Markdown, JSON reports and extracted files\n\
  viewpoint <path> --out -      Print JSON report to stdout\n\
  viewpoint -                   Read artifact from stdin\n\
  viewpoint doctor              Version, capabilities, and health check\n\n\
EXIT CODES:\n\
  0   Completed cleanly\n\
  1   I/O or runtime error\n\
  2   Invalid command-line usage\n\
  130 Interrupted",
    allow_hyphen_values = false
)]
struct Cli {
    /// Accepted as an alias; maximum analysis capacity is always active.
    #[arg(long, action = ArgAction::SetTrue)]
    deep: bool,

    /// Write report bundle to directory or `-` for JSON on stdout.
    #[arg(long, value_name = "dir|-")]
    out: Option<String>,

    /// Path to investigate (or `-` for stdin, `doctor` for health check), and optional second path to compare.
    #[arg(value_name = "path")]
    paths: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Tui,
    Doctor,
    Investigate {
        target: String,
        mode: InvestigationMode,
        out: Option<String>,
    },
    Compare {
        a: String,
        b: String,
        mode: InvestigationMode,
        out: Option<String>,
    },
}

fn cli_to_command(cli: Cli) -> Result<Command, String> {
    // Always run at maximum capacity by default; `--deep` remains accepted as a no-op alias.
    let mode = InvestigationMode::Deep;
    let _ = cli.deep;
    let mut paths = cli.paths;
    match paths.len() {
        0 => Ok(Command::Tui),
        1 if paths[0] == "doctor" => Ok(Command::Doctor),
        1 => Ok(Command::Investigate {
            target: paths.remove(0),
            mode,
            out: cli.out,
        }),
        2 => {
            if paths[0] == "-" || paths[1] == "-" {
                return Err("stdin (`-`) cannot be used in compare mode".to_string());
            }
            Ok(Command::Compare {
                b: paths.remove(1),
                a: paths.remove(0),
                mode,
                out: cli.out,
            })
        }
        _ => Err("expected at most 2 positional paths".to_string()),
    }
}

fn terminal_width() -> usize {
    if let Ok(val) = env::var("COLUMNS")
        && let Ok(cols) = val.trim().parse::<usize>()
        && cols >= 20
    {
        return cols;
    }
    if io::stdout().is_terminal()
        && let Ok((w, _)) = crossterm::terminal::size()
        && w >= 20
    {
        return w as usize;
    }
    80
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(err) => {
            let _ = err.print();
            return if err.use_stderr() {
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            };
        }
    };

    let cmd = match cli_to_command(cli) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("viewpoint: {msg}");
            eprintln!("Run `viewpoint --help` for usage.");
            return ExitCode::from(2);
        }
    };

    let color_support = ColorSupport::detect(io::stdout().is_terminal());
    let width = terminal_width();
    let cancel = Arc::new(AtomicBool::new(false));
    let _ = signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&cancel));

    let result = match cmd {
        Command::Doctor => {
            print_doctor(width, color_support);
            Ok(())
        }
        Command::Tui => viewpoint_tui::run_tui(None, InvestigationMode::Deep)
            .map_err(|e| anyhow::anyhow!("{e}")),
        Command::Investigate { target, mode, out } => {
            run_investigate(&target, mode, out.as_deref(), width, color_support, &cancel)
        }
        Command::Compare { a, b, mode, out } => {
            run_compare(&a, &b, mode, out.as_deref(), width, color_support, &cancel)
        }
    };

    if cancel.load(Ordering::Relaxed) {
        return ExitCode::from(130);
    }

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("viewpoint error: {err}");
            ExitCode::from(1)
        }
    }
}

fn print_header(out: &mut String, width: usize, theme: ThemeAnsi) {
    let ver = env!("CARGO_PKG_VERSION");
    let use_utf8 = !theme.reset.is_empty();
    let rule_ch = if use_utf8 { "─" } else { "-" };
    let rule_w = width.clamp(16, 72);
    if !use_utf8 {
        let header = if display_width(BANNER_PLAIN) + ver.len() + 3 <= width {
            format!("{BANNER_PLAIN}  v{ver}")
        } else if display_width("[X] VIEWPOINT") + ver.len() + 2 <= width {
            format!("[X] VIEWPOINT v{ver}")
        } else {
            "[X] VIEWPOINT".to_string()
        };
        let _ = writeln!(out, "{header}");
        let _ = writeln!(out, "{}", rule_ch.repeat(rule_w));
    } else if display_width(BANNER_PLAIN) + ver.len() + 3 <= width {
        let _ = writeln!(
            out,
            "{}[X]{} {}VIEWPOINT{} {}// THE OMNISCIENT EYE{}  {}v{ver}{}",
            theme.crimson,
            theme.reset,
            theme.accent_bold,
            theme.reset,
            theme.accent,
            theme.reset,
            theme.dim,
            theme.reset
        );
        let _ = writeln!(
            out,
            "{}{}{}",
            theme.crimson,
            rule_ch.repeat(rule_w),
            theme.reset
        );
    } else {
        let _ = writeln!(
            out,
            "{}[X]{} {}VIEWPOINT{} {}v{ver}{}",
            theme.crimson, theme.reset, theme.accent_bold, theme.reset, theme.dim, theme.reset
        );
        let _ = writeln!(
            out,
            "{}{}{}",
            theme.crimson,
            rule_ch.repeat(rule_w),
            theme.reset
        );
    }
}

fn print_doctor(width: usize, color_support: ColorSupport) {
    let theme = ThemeAnsi::for_support(color_support);
    let mut out = String::new();
    print_header(&mut out, width, theme);
    let _ = writeln!(out);

    let engine = default_engine();
    let cores = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    let max_lim = Limits::for_mode(InvestigationMode::Deep);
    let _ = writeln!(
        out,
        "{}[ok] VIEWPOINT {} — healthy{} (offline, pure Rust, zero external tools)",
        theme.green,
        env!("CARGO_PKG_VERSION"),
        theme.reset
    );
    let _ = writeln!(
        out,
        "{}OS/Arch:{} {}/{}",
        theme.accent_bold,
        theme.reset,
        env::consts::OS,
        env::consts::ARCH
    );
    let _ = writeln!(
        out,
        "{}CPU Threads:{} {cores}",
        theme.accent_bold, theme.reset
    );
    let _ = writeln!(
        out,
        "{}Registered Analyzers:{} {}",
        theme.accent_bold,
        theme.reset,
        engine.registry().names().join(", ")
    );
    let db_status = default_history_path()
        .map(|p| format!("available ({})", p.display()))
        .unwrap_or_else(|| "disabled (no writable home/XDG dir)".to_string());
    let _ = writeln!(
        out,
        "{}SQLite Workspace Store:{} {db_status}",
        theme.accent_bold, theme.reset
    );
    let _ = writeln!(
        out,
        "{}Color Mode:{} {:?}",
        theme.accent_bold, theme.reset, color_support
    );
    let _ = writeln!(
        out,
        "{}Limits:{} depth={}, artifacts={}, max_file={} MiB, decode_chain={}, time={}s",
        theme.accent_bold,
        theme.reset,
        max_lim.max_depth,
        max_lim.max_artifacts,
        max_lim.max_artifact_bytes / (1024 * 1024),
        max_lim.max_decode_chain,
        max_lim.max_time_ms / 1000
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{}What VIEWPOINT Can Scan:{}",
        theme.accent_bold, theme.reset
    );
    for group in viewpoint_core::capabilities::CapabilityGroup::ALL {
        let _ = writeln!(
            out,
            "  {}{}{}",
            theme.accent_bold,
            group.heading(),
            theme.reset
        );
        for entry in viewpoint_core::capabilities::entries_in_group(group) {
            let badge_color = match entry.level {
                viewpoint_core::capabilities::SupportLevel::Full => theme.green,
                viewpoint_core::capabilities::SupportLevel::Partial => theme.yellow,
                viewpoint_core::capabilities::SupportLevel::IdentifyOnly => theme.dim,
            };
            let _ = writeln!(
                out,
                "    {badge_color}[{}]{} {} — {}",
                entry.level.badge(),
                theme.reset,
                entry.format,
                entry.notes
            );
        }
    }
    print!("{out}");
}

fn run_investigate(
    target: &str,
    mode: InvestigationMode,
    out: Option<&str>,
    width: usize,
    color_support: ColorSupport,
    cancel: &AtomicBool,
) -> anyhow::Result<()> {
    let engine = default_engine();

    if target == "-" {
        let mut buf = Vec::new();
        io::stdin()
            .take((MAX_STDIN_BYTES + 1) as u64)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_STDIN_BYTES {
            anyhow::bail!("stdin exceeds safety limit of {MAX_STDIN_BYTES} bytes");
        }
        let report = engine.investigate_bytes("stdin", None, buf, mode, Some(cancel), None);
        return emit_report(&report, out, width, color_support);
    }

    let path = PathBuf::from(target);
    if !path.exists() {
        anyhow::bail!("path does not exist: {}", path.display());
    }

    if path.is_dir() {
        return run_directory(&path, mode, out, width, color_support, cancel);
    }

    let show_tty_progress =
        out != Some("-") && io::stdout().is_terminal() && io::stderr().is_terminal();
    let ascii_spin = color_support == ColorSupport::None;
    let shown_any = std::sync::atomic::AtomicBool::new(false);
    let last_ms = std::sync::atomic::AtomicU64::new(0);
    let frame = std::sync::atomic::AtomicUsize::new(0);
    let on_progress = |ev: viewpoint_core::ProgressEvent| {
        if !show_tty_progress
            || ev.elapsed_ms < 250
            || !viewpoint_core::is_slow_progress_stage(&ev.current_analyzer)
        {
            return;
        }
        let prev = last_ms.load(std::sync::atomic::Ordering::Relaxed);
        if ev.elapsed_ms.saturating_sub(prev) < 100 {
            return;
        }
        last_ms.store(ev.elapsed_ms, std::sync::atomic::Ordering::Relaxed);
        let idx = frame.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        shown_any.store(true, std::sync::atomic::Ordering::Relaxed);
        let line = viewpoint_core::format_progress_line(&ev, idx, ascii_spin);
        eprint!("\r  {line}   ");
        let _ = io::Write::flush(&mut io::stderr());
    };
    let mut report = engine.investigate_path(
        &path,
        mode,
        Some(cancel),
        if show_tty_progress {
            Some(&on_progress)
        } else {
            None
        },
    )?;
    if shown_any.load(std::sync::atomic::Ordering::Relaxed) {
        eprint!("\r\x1b[2K");
        let _ = io::Write::flush(&mut io::stderr());
    }
    // If the file is an encrypted ZIP and we're on a real terminal (not `--out -`),
    // prompt once for the password using hidden input (never stored or logged).
    if out != Some("-")
        && io::stdin().is_terminal()
        && io::stderr().is_terminal()
        && report
            .unresolved
            .iter()
            .any(|u| u.reason.to_ascii_lowercase().contains("encrypted zip"))
        && let Some(mut password) =
            prompt_password_hidden("Encrypted ZIP detected. Password (Enter to skip): ")
    {
        if !password.is_empty()
            && fs::metadata(&path)
                .map(|m| m.len() <= Limits::for_mode(mode).max_artifact_bytes)
                .unwrap_or(false)
            && let Ok(raw) = fs::read(&path)
        {
            match viewpoint_analyzers::archive::extract_encrypted_zip_entries(&raw, &password) {
                Ok(entries) => {
                    for (entry_name, entry_bytes) in entries {
                        let child_report = engine.investigate_bytes(
                            &entry_name,
                            Some(path.display().to_string()),
                            entry_bytes,
                            mode,
                            Some(cancel),
                            None,
                        );
                        report.findings.extend(child_report.findings);
                        report.artifacts.extend(child_report.artifacts);
                    }
                    report
                        .unresolved
                        .retain(|u| !u.reason.to_ascii_lowercase().contains("encrypted zip"));
                }
                Err(msg) => {
                    eprintln!("viewpoint: could not decrypt archive: {msg}");
                }
            }
        }
        // Zero password buffer bytes in memory before dropping (safe Rust, no unsafe).
        let mut pw_bytes = std::mem::take(&mut password).into_bytes();
        pw_bytes.fill(0);
    }
    // Same hidden-input, never-stored, never-logged password prompt for encrypted 7z archives.
    if out != Some("-")
        && io::stdin().is_terminal()
        && io::stderr().is_terminal()
        && report
            .unresolved
            .iter()
            .any(|u| u.reason.to_ascii_lowercase().contains("encrypted 7z"))
        && let Some(mut password) =
            prompt_password_hidden("Encrypted 7z detected. Password (Enter to skip): ")
    {
        if !password.is_empty()
            && fs::metadata(&path)
                .map(|m| m.len() <= Limits::for_mode(mode).max_artifact_bytes)
                .unwrap_or(false)
            && let Ok(raw) = fs::read(&path)
        {
            match viewpoint_analyzers::archive_ext::extract_encrypted_7z_entries(&raw, &password) {
                Ok(entries) => {
                    for (entry_name, entry_bytes) in entries {
                        let child_report = engine.investigate_bytes(
                            &entry_name,
                            Some(path.display().to_string()),
                            entry_bytes,
                            mode,
                            Some(cancel),
                            None,
                        );
                        report.findings.extend(child_report.findings);
                        report.artifacts.extend(child_report.artifacts);
                    }
                    report
                        .unresolved
                        .retain(|u| !u.reason.to_ascii_lowercase().contains("encrypted 7z"));
                    for f in &mut report.findings {
                        if f.title.to_ascii_lowercase().contains("encrypted 7z") {
                            f.status = viewpoint_core::EvidenceStatus::Decoded;
                            f.description =
                                "Encrypted 7z archive decrypted using supplied password (never stored or logged)."
                                    .to_string();
                        }
                    }
                }
                Err(msg) => {
                    eprintln!("viewpoint: could not decrypt 7z archive: {msg}");
                }
            }
        }
        // Zero password buffer bytes in memory before dropping (safe Rust, no unsafe).
        let mut pw_bytes = std::mem::take(&mut password).into_bytes();
        pw_bytes.fill(0);
    }
    record_history(&report);
    emit_report(&report, out, width, color_support)
}

fn prompt_password_hidden(prompt: &str) -> Option<String> {
    use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
    use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
    use std::io::Write as _;

    let _ = write!(io::stderr(), "{prompt}");
    let _ = io::stderr().flush();
    if enable_raw_mode().is_err() {
        return None;
    }
    let mut pw = String::new();
    let result = loop {
        match event::read() {
            Ok(Event::Key(key)) if key.kind == KeyEventKind::Press => match key.code {
                KeyCode::Enter => break Some(pw),
                KeyCode::Esc => {
                    let mut b = std::mem::take(&mut pw).into_bytes();
                    b.fill(0);
                    break None;
                }
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    let mut b = std::mem::take(&mut pw).into_bytes();
                    b.fill(0);
                    break None;
                }
                KeyCode::Backspace => {
                    pw.pop();
                }
                KeyCode::Char(c) if pw.len() < 1024 => {
                    pw.push(c);
                }
                _ => {}
            },
            Ok(_) => {}
            Err(_) => break None,
        }
    };
    let _ = disable_raw_mode();
    let _ = writeln!(io::stderr());
    result
}

fn run_directory(
    dir: &Path,
    mode: InvestigationMode,
    out: Option<&str>,
    width: usize,
    color_support: ColorSupport,
    cancel: &AtomicBool,
) -> anyhow::Result<()> {
    let engine = default_engine();
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    entries.sort();

    if out == Some("-") {
        let mut reports = Vec::new();
        for p in entries.iter().take(64) {
            if cancel.load(Ordering::Relaxed) {
                return Ok(());
            }
            if let Ok(r) = engine.investigate_path(p, mode, Some(cancel), None) {
                reports.push(r);
            }
        }
        if cancel.load(Ordering::Relaxed) {
            return Ok(());
        }
        println!("{}", serde_json::to_string_pretty(&reports)?);
        return Ok(());
    }

    let theme = ThemeAnsi::for_support(color_support);
    let mut header = String::new();
    print_header(&mut header, width, theme);
    let safe_dir = escape_terminal_text(&dir.display().to_string(), 256);
    let _ = writeln!(
        header,
        "{}Directory scan:{} {} ({} files)",
        theme.accent_bold,
        theme.reset,
        safe_dir,
        entries.len(),
    );
    print!("{header}");

    for (idx, p) in entries.iter().take(64).enumerate() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        match engine.investigate_path(p, mode, Some(cancel), None) {
            Ok(report) => {
                if let Some(out_dir) = out {
                    let sub_name = match p.file_name().and_then(|n| n.to_str()) {
                        Some(name) if !name.is_empty() => name.to_string(),
                        _ => {
                            let sha_prefix: String = report
                                .artifacts
                                .first()
                                .map(|r| r.hashes.sha256.chars().take(8).collect())
                                .unwrap_or_default();
                            format!("artifact-{idx:02}-{sha_prefix}")
                        }
                    };
                    let sub = PathBuf::from(out_dir).join(sub_name);
                    if let Err(err) = write_bundle(&report, &sub) {
                        let safe_name = escape_terminal_text(&p.display().to_string(), 256);
                        eprintln!("  [!!] Failed to write bundle for {safe_name}: {err}");
                    }
                }
                let root = report.artifacts.first();
                let fmt = root
                    .map(|r| r.identification.primary.label.as_str())
                    .unwrap_or("unknown");
                let verdict = compute_verdict(&report);
                print_compact_row(
                    p,
                    fmt,
                    verdict.level,
                    report.artifacts.len(),
                    report.findings.len(),
                    width,
                    theme,
                );
            }
            Err(e) => {
                let safe_name = escape_terminal_text(&p.display().to_string(), 256);
                eprintln!("  [!!] {safe_name}: {e}");
            }
        }
    }
    if entries.len() > 64 {
        eprintln!(
            "viewpoint note: directory scan capped at 64 of {} files",
            entries.len()
        );
    }
    Ok(())
}

fn run_compare(
    a: &str,
    b: &str,
    mode: InvestigationMode,
    out: Option<&str>,
    width: usize,
    color_support: ColorSupport,
    cancel: &AtomicBool,
) -> anyhow::Result<()> {
    let engine = default_engine();
    let ra = engine.investigate_path(Path::new(a), mode, Some(cancel), None)?;
    if cancel.load(Ordering::Relaxed) {
        return Ok(());
    }
    let rb = engine.investigate_path(Path::new(b), mode, Some(cancel), None)?;

    let root_a = ra.artifacts.first();
    let root_b = rb.artifacts.first();

    let same_sha256 = root_a
        .zip(root_b)
        .is_some_and(|(x, y)| x.hashes.sha256 == y.hashes.sha256);

    let payload = serde_json::json!({
        "mode": mode,
        "identical": same_sha256,
        "a": ra,
        "b": rb,
    });

    if out == Some("-") {
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }

    if let Some(dir) = out {
        let out_dir = PathBuf::from(dir);
        fs::create_dir_all(&out_dir)?;
        fs::write(
            out_dir.join("compare.json"),
            serde_json::to_string_pretty(&payload)?,
        )?;
        let md = format!(
            "# VIEWPOINT Compare\n\n- **A:** {}\n- **B:** {}\n- **Identical SHA-256:** `{same_sha256}`\n- **Artifacts:** {} vs {}\n- **Findings:** {} vs {}\n",
            md_inline_code(&ra.root_name),
            md_inline_code(&rb.root_name),
            ra.artifacts.len(),
            rb.artifacts.len(),
            ra.findings.len(),
            rb.findings.len()
        );
        fs::write(out_dir.join("compare.md"), md)?;
        eprintln!("Saved compare.json and compare.md to {dir}");
    }

    let theme = ThemeAnsi::for_support(color_support);
    let mut buf = String::new();
    print_header(&mut buf, width, theme);
    let _ = writeln!(buf, "{}Compare{}", theme.accent_bold, theme.reset);
    let safe_a = escape_terminal_text(&ra.root_name, 256);
    let safe_b = escape_terminal_text(&rb.root_name, 256);
    let label_a = escape_terminal_text(
        root_a.map_or("?", |r| r.identification.primary.label.as_str()),
        128,
    );
    let label_b = escape_terminal_text(
        root_b.map_or("?", |r| r.identification.primary.label.as_str()),
        128,
    );
    let _ = writeln!(buf, "  A: {safe_a} ({label_a})");
    let _ = writeln!(buf, "  B: {safe_b} ({label_b})");
    let (sym, col) = if same_sha256 {
        ("[ok]", theme.green)
    } else {
        ("[i]", theme.yellow)
    };
    let _ = writeln!(
        buf,
        "  {col}{sym} Identical SHA-256: {same_sha256}{}",
        theme.reset
    );
    if let (Some(x), Some(y)) = (root_a, root_b) {
        let _ = writeln!(buf, "  Size:    {} B  vs  {} B", x.size, y.size);
        let _ = writeln!(
            buf,
            "  Entropy: {:.3}  vs  {:.3}",
            x.entropy.overall, y.entropy.overall
        );
        let sha_a_line = format!("SHA-256 A: {}", x.hashes.sha256);
        let sha_b_line = format!("SHA-256 B: {}", y.hashes.sha256);
        let wrap_w = width.saturating_sub(2).max(12);
        for line in wrap_text(&sha_a_line, wrap_w) {
            let _ = writeln!(buf, "  {line}");
        }
        for line in wrap_text(&sha_b_line, wrap_w) {
            let _ = writeln!(buf, "  {line}");
        }
    }
    let _ = writeln!(
        buf,
        "  Artifacts: {} vs {} | Findings: {} vs {}",
        ra.artifacts.len(),
        rb.artifacts.len(),
        ra.findings.len(),
        rb.findings.len()
    );
    print!("{buf}");
    Ok(())
}

fn emit_report(
    report: &InvestigationReport,
    out: Option<&str>,
    width: usize,
    color_support: ColorSupport,
) -> anyhow::Result<()> {
    use std::io::Write as _;
    if out == Some("-") {
        let json = render_json(report)?;
        let mut stdout = std::io::stdout().lock();
        if let Err(err) = writeln!(stdout, "{json}") {
            if err.kind() == std::io::ErrorKind::BrokenPipe {
                return Ok(());
            }
            return Err(err.into());
        }
        return Ok(());
    }

    if let Some(dir) = out {
        let written = write_bundle(report, Path::new(dir))?;
        eprintln!("Saved {} report/artifact files to {}", written.len(), dir);
    }

    let rendered = format_report(report, width, color_support);
    let mut stdout = std::io::stdout().lock();
    if let Err(err) = write!(stdout, "{rendered}")
        && err.kind() != std::io::ErrorKind::BrokenPipe
    {
        return Err(err.into());
    }
    Ok(())
}

/// Format the concise VIEWPOINT CLI report bounded cleanly to `width` columns.
fn format_report(
    report: &InvestigationReport,
    width: usize,
    color_support: ColorSupport,
) -> String {
    let theme = ThemeAnsi::for_support(color_support);
    let effective_w = width.max(20);
    let text_w = effective_w.saturating_sub(2).max(1);

    let verdict = compute_verdict(report);
    let flags = collect_flags(report);

    let mut out = String::new();
    print_header(&mut out, effective_w, theme);
    let _ = writeln!(out);

    // 1. VERDICT (no extra box)
    let v_col = match verdict.level {
        VerdictLevel::Dangerous => theme.red,
        VerdictLevel::Suspicious | VerdictLevel::Incomplete => theme.yellow,
        VerdictLevel::NoThreatsFound => theme.green,
    };
    let v_headline = format!("{} {}", verdict.level.symbol(), verdict.level.label());
    for wrapped in wrap_text(&v_headline, text_w) {
        let _ = writeln!(out, "{v_col}{wrapped}{}", theme.reset);
    }
    let use_utf8 = !theme.reset.is_empty();
    let sec_mark = if use_utf8 { "▸" } else { ">" };
    let (mut c_crit, mut c_high, mut c_med, mut c_low, mut c_info) = (0usize, 0, 0, 0, 0);
    for f in &report.findings {
        match f.severity {
            Severity::Critical => c_crit += 1,
            Severity::High => c_high += 1,
            Severity::Medium => c_med += 1,
            Severity::Low => c_low += 1,
            Severity::Info => c_info += 1,
        }
    }
    if verdict.level != VerdictLevel::NoThreatsFound {
        for reason in verdict.reasons.iter().take(4) {
            let safe_reason = escape_terminal_text(reason, 256);
            for wrapped in wrap_text(&format!("- {safe_reason}"), effective_w.saturating_sub(2)) {
                let _ = writeln!(out, "  {}{wrapped}{}", theme.white, theme.reset);
            }
        }
    }
    // Compact severity & telemetry bar for instant researcher triage
    {
        let sep = if use_utf8 { " · " } else { " | " };
        let mut parts = Vec::new();
        if c_crit > 0 {
            parts.push(format!("{}{c_crit} Critical{}", theme.red, theme.reset));
        }
        if c_high > 0 {
            parts.push(format!("{}{c_high} High{}", theme.red, theme.reset));
        }
        if c_med > 0 {
            parts.push(format!("{}{c_med} Medium{}", theme.yellow, theme.reset));
        }
        if c_low > 0 {
            parts.push(format!("{}{c_low} Low{}", theme.dim, theme.reset));
        }
        if c_info > 0 {
            parts.push(format!("{}{c_info} Info{}", theme.dim, theme.reset));
        }
        let sev_summary = if parts.is_empty() {
            format!("{}0 findings{}", theme.green, theme.reset)
        } else {
            parts.join(&format!("{}{sep}{}", theme.dim, theme.reset))
        };
        let art_label = if report.artifacts.len() == 1 {
            "1 artifact".to_string()
        } else {
            format!("{} artifacts", report.artifacts.len())
        };
        let tl_part = match report.timeline.len() {
            0 => String::new(),
            1 => format!("{sep}1 timeline event"),
            n => format!("{sep}{n} timeline events"),
        };
        let dur_s = (report.duration_ms as f64) / 1000.0;
        let plain_bar = format!(
            "{}  {}  {art_label}{tl_part}{sep}{dur_s:.2} seconds",
            if parts.is_empty() {
                "0 findings".to_string()
            } else {
                parts
                    .iter()
                    .map(|p| {
                        p.replace(theme.red, "")
                            .replace(theme.yellow, "")
                            .replace(theme.dim, "")
                            .replace(theme.green, "")
                            .replace(theme.reset, "")
                    })
                    .collect::<Vec<_>>()
                    .join(sep)
            },
            if use_utf8 { "│" } else { "|" }
        );
        if display_width(&plain_bar) + 2 <= effective_w {
            let _ = writeln!(
                out,
                "  {sev_summary}{}{}  {art_label}{tl_part}{sep}{dur_s:.2} seconds{}",
                theme.dim,
                if use_utf8 { "  │" } else { "  |" },
                theme.reset
            );
        } else {
            for wrapped in wrap_text(&plain_bar, effective_w.saturating_sub(2)) {
                let _ = writeln!(out, "  {}{wrapped}{}", theme.dim, theme.reset);
            }
        }
    }

    // 2. FLAGS FOUND (no extra box, directly under verdict)
    if !flags.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "  {}FLAGS FOUND ({}){}",
            theme.accent_bold,
            flags.len(),
            theme.reset
        );
        for fl in &flags {
            let safe = escape_terminal_text(fl, 256);
            for wrapped in wrap_text(&format!("[ok] {safe}"), effective_w.saturating_sub(4)) {
                let _ = writeln!(out, "    {}{wrapped}{}", theme.green, theme.reset);
            }
        }
    }

    // 3. FILE / TYPE / SHORT SHA-256
    let _ = writeln!(out);
    let safe_root_name = escape_terminal_text(&report.root_name, 512);
    if let Some(root) = report.artifacts.first() {
        let val_w = effective_w.saturating_sub(10).max(8);
        let short_name = shorten_middle(&safe_root_name, val_w);
        let safe_label = escape_terminal_text(&root.identification.primary.label, 128);
        let type_str = format!("{safe_label}, {}", format_human_size(root.size));
        let sha_prefix_len = val_w.saturating_sub(3).min(16);
        let prefix: String = root.hashes.sha256.chars().take(sha_prefix_len).collect();
        let short_sha = if sha_prefix_len >= 4 {
            format!("{prefix}...")
        } else {
            root.hashes.sha256.chars().take(val_w).collect()
        };
        let _ = writeln!(
            out,
            "  {}File{}    {}{short_name}{}",
            theme.dim, theme.reset, theme.white, theme.reset
        );
        let _ = writeln!(
            out,
            "  {}Type{}    {}{}{}",
            theme.dim,
            theme.reset,
            theme.white,
            shorten_middle(&type_str, val_w),
            theme.reset
        );
        let _ = writeln!(
            out,
            "  {}SHA-256{} {}{short_sha}{}",
            theme.dim, theme.reset, theme.dim, theme.reset
        );
    } else {
        let _ = writeln!(
            out,
            "  {}File{}    {}",
            theme.dim,
            theme.reset,
            shorten_middle(&safe_root_name, text_w.saturating_sub(8).max(8))
        );
    }

    // 3b. WHO & WHEN (authorship, device, tool chain, GPS, timestamps — only real extracted fields)
    let who_when = viewpoint_core::verdict::build_who_and_when(report);
    if !who_when.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "  {}{sec_mark} WHO & WHEN{}",
            theme.accent_bold, theme.reset
        );
        for (label, val) in who_when {
            let line = format!("{label:<7} {val}");
            for wrapped in wrap_text(&line, effective_w.saturating_sub(4)) {
                let _ = writeln!(out, "    {}{wrapped}{}", theme.white, theme.reset);
            }
        }
    }

    // 4. INSIDE (tree view of child artifacts; flagged children highlighted)
    let inside_lines = summarize_inside(report);
    if !inside_lines.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "  {}{sec_mark} INSIDE ({}){}",
            theme.accent_bold,
            report.artifacts.len().saturating_sub(1),
            theme.reset
        );
        let total = inside_lines.len();
        for (idx, (line, is_flagged)) in inside_lines.into_iter().enumerate() {
            let branch = match (use_utf8, idx + 1 == total) {
                (true, true) => "└─ ",
                (true, false) => "├─ ",
                (false, true) => "`- ",
                (false, false) => "|- ",
            };
            let col = if is_flagged {
                theme.yellow
            } else {
                theme.white
            };
            for (li, wrapped) in wrap_text(&line, effective_w.saturating_sub(7))
                .into_iter()
                .enumerate()
            {
                if li == 0 {
                    let _ = writeln!(
                        out,
                        "    {}{branch}{}{col}{wrapped}{}",
                        theme.dim, theme.reset, theme.reset
                    );
                } else {
                    let _ = writeln!(out, "       {col}{wrapped}{}", theme.reset);
                }
            }
        }
    }

    // 5. TIMELINE (chronological rail with source badges)
    if !report.timeline.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "  {}{sec_mark} TIMELINE ({}){}",
            theme.accent_bold,
            report.timeline.len(),
            theme.reset
        );
        let dot = if use_utf8 { "●" } else { "*" };
        for ev in report.timeline.iter().take(30) {
            let safe_label = escape_terminal_text(&ev.label, 120);
            let src_badge = format!("[{}]", ev.source);
            let _ = writeln!(
                out,
                "    {}{dot}{} {}{}{} {}{:<13}{} {safe_label} {}({}){}",
                theme.crimson,
                theme.reset,
                theme.dim,
                ev.timestamp,
                theme.reset,
                theme.accent,
                src_badge,
                theme.reset,
                theme.dim,
                ev.artifact_name,
                theme.reset
            );
        }
        if report.timeline.len() > 30 {
            let _ = writeln!(
                out,
                "    {}... ({} more timeline entries; see --out JSON){}",
                theme.dim,
                report.timeline.len() - 30,
                theme.reset
            );
        }
    }

    // 6. FINDINGS (severity badges, evidence, offset; drop repetitive generic Next: line)
    if !report.findings.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "  {}{sec_mark} FINDINGS ({}){}",
            theme.accent_bold,
            report.findings.len(),
            theme.reset
        );
        let limit = 25;
        for f in report.findings.iter().take(limit) {
            let sym = severity_symbol(f.severity);
            let (sev_label, sev_col) = match f.severity {
                Severity::Critical => ("CRIT", theme.red),
                Severity::High => ("HIGH", theme.red),
                Severity::Medium => ("MED ", theme.yellow),
                Severity::Low => ("LOW ", theme.dim),
                Severity::Info => ("INFO", theme.dim),
            };
            let (plain, next) = explain_finding(f);
            let safe_plain = escape_terminal_text(&plain, 512);
            let off = f.offset.map(|o| format!(" @0x{o:x}")).unwrap_or_default();
            let prefix = format!("{sym} {sev_label}  ");
            let prefix_w = display_width(&prefix);
            let sentence = format!("{safe_plain}{off}");
            let wrap_w = effective_w.saturating_sub(4 + prefix_w).max(6);
            for (i, wrapped) in wrap_text(&sentence, wrap_w).into_iter().enumerate() {
                if i == 0 {
                    let _ = writeln!(
                        out,
                        "    {sev_col}{prefix}{}{}{wrapped}{}",
                        theme.reset, theme.white, theme.reset
                    );
                } else {
                    let pad = " ".repeat(prefix_w);
                    let _ = writeln!(out, "    {pad}{}{wrapped}{}", theme.white, theme.reset);
                }
            }
            if f.severity >= Severity::Medium && !next.is_empty() {
                let safe_next = escape_terminal_text(&next, 512);
                let pad = " ".repeat(prefix_w);
                let next_w = effective_w.saturating_sub(4 + prefix_w).max(6);
                for wrapped in wrap_text(&format!("Next: {safe_next}"), next_w) {
                    let _ = writeln!(out, "    {pad}{}{wrapped}{}", theme.accent, theme.reset);
                }
            }
        }
        if report.findings.len() > limit {
            let _ = writeln!(
                out,
                "    {}... {} more (run `viewpoint` or add --out <dir>){}",
                theme.dim,
                report.findings.len() - limit,
                theme.reset
            );
        }
    }

    // 6. COULD NOT OPEN / LIMITS (always shown when anything failed or hit a limit)
    if !report.unresolved.is_empty() || !report.limits_hit.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "  {}COULD NOT OPEN / LIMITS{}",
            theme.accent_bold, theme.reset
        );
        for line in &report.summary.what_could_not_be_opened {
            let safe_line = escape_terminal_text(line, 512);
            for wrapped in wrap_text(&format!("- {safe_line}"), effective_w.saturating_sub(4)) {
                let _ = writeln!(out, "    {}{wrapped}{}", theme.yellow, theme.reset);
            }
        }
    }

    // 7. Footer disclaimer & hint
    let _ = writeln!(out);
    for wrapped in wrap_text(&verdict.disclaimer, text_w) {
        let _ = writeln!(out, "  {}{wrapped}{}", theme.dim, theme.reset);
    }
    for wrapped in wrap_text("Full details: run `viewpoint` or add --out <dir>", text_w) {
        let _ = writeln!(out, "  {}{wrapped}{}", theme.dim, theme.reset);
    }

    out
}

fn artifact_has_flag_or_finding(art: &ArtifactRecord, finding_artifacts: &HashSet<&str>) -> bool {
    finding_artifacts.contains(art.id.0.as_str())
        || art.indicators.iter().any(|i| i.kind == "flag_pattern")
}

fn is_office_package(report: &InvestigationReport) -> bool {
    report.artifacts.first().is_some_and(|root| {
        let ext = root
            .name
            .rsplit('.')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        matches!(
            ext.as_str(),
            "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp"
        )
    })
}

/// Group routine children into counted lines while always listing flagged/finding children individually.
fn summarize_inside(report: &InvestigationReport) -> Vec<(String, bool)> {
    let children: Vec<&ArtifactRecord> = report.artifacts.iter().skip(1).collect();
    if children.is_empty() {
        return Vec::new();
    }

    let finding_artifacts: HashSet<&str> = report
        .findings
        .iter()
        .map(|f| f.artifact_id.0.as_str())
        .collect();
    let office_pkg = is_office_package(report);

    let mut pdf_streams = 0usize;
    let mut doc_parts = 0usize;
    let mut routine_other = 0usize;
    let mut notable: Vec<(String, bool)> = Vec::new();

    for art in children {
        let has_hit = artifact_has_flag_or_finding(art, &finding_artifacts);
        let method = art
            .transformation_chain
            .last()
            .map(|s| s.method.as_str())
            .unwrap_or("");
        if has_hit {
            let short = escape_terminal_text(short_child_name(&report.root_name, &art.name), 256);
            let safe_label = escape_terminal_text(&art.identification.primary.label, 128);
            let label = format!("{short} ({safe_label}, {})", format_human_size(art.size));
            notable.push((label, true));
        } else if method == "pdf_flate_stream" {
            pdf_streams += 1;
        } else if office_pkg && method == "zip_entry" {
            doc_parts += 1;
        } else {
            let short = escape_terminal_text(short_child_name(&report.root_name, &art.name), 256);
            if notable.len() < 4 && routine_other == 0 {
                let safe_label = escape_terminal_text(&art.identification.primary.label, 128);
                notable.push((
                    format!("{short} ({safe_label}, {})", format_human_size(art.size)),
                    false,
                ));
            } else {
                routine_other += 1;
            }
        }
    }

    let mut out = Vec::new();
    if pdf_streams > 0 {
        let noun = if pdf_streams == 1 {
            "compressed PDF stream"
        } else {
            "compressed PDF streams"
        };
        out.push((format!("{pdf_streams} {noun}"), false));
    }
    if doc_parts > 0 {
        let noun = if doc_parts == 1 {
            "document part"
        } else {
            "document parts"
        };
        out.push((format!("{doc_parts} {noun}"), false));
    }
    out.extend(notable);
    if routine_other > 0 {
        let noun = if routine_other == 1 {
            "other extracted item"
        } else {
            "other extracted items"
        };
        out.push((format!("{routine_other} {noun}"), false));
    }
    out
}

fn chunk_by_display_width(s: &str, max_width: usize) -> Vec<String> {
    let w = max_width.max(1);
    let mut chunks = Vec::new();
    let mut cur = String::new();
    let mut cur_w = 0usize;
    let mut buf = [0u8; 4];
    for ch in s.chars() {
        let ch_w = display_width(ch.encode_utf8(&mut buf));
        if cur_w > 0 && cur_w + ch_w > w {
            chunks.push(cur);
            cur = String::new();
            cur_w = 0;
        }
        cur.push(ch);
        cur_w += ch_w;
    }
    if !cur.is_empty() {
        chunks.push(cur);
    }
    if chunks.is_empty() {
        chunks.push(String::new());
    }
    chunks
}

fn wrap_text(s: &str, max_width: usize) -> Vec<String> {
    let w = max_width.max(1);
    let mut lines = Vec::new();
    for para in s.split('\n') {
        if display_width(para) <= w {
            lines.push(para.to_string());
            continue;
        }
        let mut current = String::new();
        for word in para.split_whitespace() {
            let cur_w = display_width(&current);
            let word_w = display_width(word);
            if cur_w == 0 {
                if word_w <= w {
                    current.push_str(word);
                } else {
                    let mut iter = chunk_by_display_width(word, w).into_iter().peekable();
                    while let Some(chunk) = iter.next() {
                        if iter.peek().is_some() {
                            lines.push(chunk);
                        } else {
                            current = chunk;
                        }
                    }
                }
            } else if cur_w + 1 + word_w <= w {
                current.push(' ');
                current.push_str(word);
            } else {
                lines.push(current);
                if word_w <= w {
                    current = word.to_string();
                } else {
                    let mut iter = chunk_by_display_width(word, w).into_iter().peekable();
                    current = String::new();
                    while let Some(chunk) = iter.next() {
                        if iter.peek().is_some() {
                            lines.push(chunk);
                        } else {
                            current = chunk;
                        }
                    }
                }
            }
        }
        if !current.is_empty() {
            lines.push(current);
        }
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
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

fn md_inline_code(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect();
    let mut max_run = 0usize;
    let mut run = 0usize;
    for ch in cleaned.chars() {
        if ch == '`' {
            run += 1;
            max_run = max_run.max(run);
        } else {
            run = 0;
        }
    }
    let fence = "`".repeat(max_run + 1);
    if cleaned.starts_with('`') || cleaned.ends_with('`') {
        format!("{fence} {cleaned} {fence}")
    } else {
        format!("{fence}{cleaned}{fence}")
    }
}

fn record_history(report: &InvestigationReport) {
    let Some(db_path) = default_history_path() else {
        return;
    };
    if let Some(parent) = db_path.parent()
        && let Err(e) = fs::create_dir_all(parent)
    {
        eprintln!(
            "viewpoint warning: failed to create history directory '{}': {e}",
            escape_terminal_text(&parent.display().to_string(), 256)
        );
        return;
    }
    match WorkspaceStore::open(&db_path) {
        Ok(store) => {
            if let Some(root) = report.artifacts.first() {
                match store.check_changed_by_path(
                    report.root_path.as_deref().unwrap_or(""),
                    &report.root_name,
                    &root.hashes.sha256,
                ) {
                    Ok(true) => eprintln!(
                        "viewpoint note: evidence '{}' hash changed since previous investigation",
                        escape_terminal_text(&report.root_name, 256)
                    ),
                    Ok(false) => {}
                    Err(e) => {
                        eprintln!("viewpoint warning: failed to check history: {e}");
                    }
                }
            }
            if let Err(e) = store.record(report) {
                eprintln!(
                    "viewpoint warning: failed to record history in '{}': {e}",
                    escape_terminal_text(&db_path.display().to_string(), 256)
                );
            }
        }
        Err(e) => {
            eprintln!(
                "viewpoint warning: failed to open history database '{}': {e}",
                escape_terminal_text(&db_path.display().to_string(), 256)
            );
        }
    }
}

/// Escape control characters (including ANSI ESC) so untrusted decoded text
/// can never inject terminal escape sequences.
fn escape_terminal_text(s: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_chars));
    for (count, ch) in s.chars().enumerate() {
        if count >= max_chars {
            out.push('…');
            break;
        }
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x1b' => out.push_str("\\x1b"),
            c if c.is_control() => out.push_str(&format!("\\u{{{:04x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn format_compact_row(
    name: &str,
    fmt: &str,
    verdict: VerdictLevel,
    artifacts: usize,
    findings: usize,
    width: usize,
    theme: ThemeAnsi,
) -> String {
    let v_col = match verdict {
        VerdictLevel::Dangerous => theme.red,
        VerdictLevel::Suspicious | VerdictLevel::Incomplete => theme.yellow,
        VerdictLevel::NoThreatsFound => theme.green,
    };
    let safe_name = escape_terminal_text(name, 256);
    let safe_fmt = escape_terminal_text(fmt, 128);
    let sym = verdict.symbol();
    if width < 52 {
        let name_w = width.saturating_sub(14).max(8);
        let short_name = shorten_middle(&safe_name, name_w);
        format!(
            "  {v_col}{sym:<4}{reset} {short_name} (f={findings})",
            reset = theme.reset
        )
    } else if width < 72 {
        let v_label = verdict.label();
        let overhead = 2 + 4 + 1 + 1 + 5 + 1 + v_label.len();
        let name_w = width.saturating_sub(overhead).max(8);
        let short_name = shorten_middle(&safe_name, name_w);
        format!(
            "  {v_col}{sym:<4}{reset} {short_name:<name_w$} f={findings:<3} {v_col}{v_label}{reset}",
            reset = theme.reset
        )
    } else if width < 96 {
        let v_label = verdict.label();
        let overhead = 2 + 4 + 1 + 1 + 14 + 1 + 5 + 1 + v_label.len();
        let name_w = width.saturating_sub(overhead).max(8);
        let short_name = shorten_middle(&safe_name, name_w);
        let short_fmt = shorten_middle(&safe_fmt, 14);
        format!(
            "  {v_col}{sym:<4}{reset} {short_name:<name_w$} {short_fmt:<14} f={findings:<3} {v_col}{v_label}{reset}",
            reset = theme.reset
        )
    } else {
        let name_w = 30usize;
        let fmt_w = 20usize;
        let short_name = shorten_middle(&safe_name, name_w);
        let short_fmt = shorten_middle(&safe_fmt, fmt_w);
        format!(
            "  {v_col}{sym:<4}{reset} {short_name:<name_w$} {short_fmt:<fmt_w$} artifacts={artifacts:<3} findings={findings:<3} {v_col}{}{reset}",
            verdict.label(),
            reset = theme.reset
        )
    }
}

fn print_compact_row(
    path: &Path,
    fmt: &str,
    verdict: VerdictLevel,
    artifacts: usize,
    findings: usize,
    width: usize,
    theme: ThemeAnsi,
) {
    let raw_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("?");
    println!(
        "{}",
        format_compact_row(raw_name, fmt, verdict, artifacts, findings, width, theme)
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tui_doctor_investigate_and_compare() {
        let tui = cli_to_command(Cli::try_parse_from(["viewpoint"]).expect("parse")).expect("cmd");
        assert_eq!(tui, Command::Tui);

        let doc = cli_to_command(Cli::try_parse_from(["viewpoint", "doctor"]).expect("parse"))
            .expect("cmd");
        assert_eq!(doc, Command::Doctor);

        let inv = cli_to_command(
            Cli::try_parse_from(["viewpoint", "file.bin", "--deep", "--out", "-"]).expect("parse"),
        )
        .expect("cmd");
        assert_eq!(
            inv,
            Command::Investigate {
                target: "file.bin".to_string(),
                mode: InvestigationMode::Deep,
                out: Some("-".to_string()),
            }
        );

        let stdin =
            cli_to_command(Cli::try_parse_from(["viewpoint", "-"]).expect("parse")).expect("cmd");
        assert_eq!(
            stdin,
            Command::Investigate {
                target: "-".to_string(),
                mode: InvestigationMode::Deep,
                out: None,
            }
        );

        let cmp = cli_to_command(Cli::try_parse_from(["viewpoint", "a", "b"]).expect("parse"))
            .expect("cmd");
        assert_eq!(
            cmp,
            Command::Compare {
                a: "a".to_string(),
                b: "b".to_string(),
                mode: InvestigationMode::Deep,
                out: None,
            }
        );
    }

    #[test]
    fn rejects_unknown_flag_and_extra_paths() {
        assert!(Cli::try_parse_from(["viewpoint", "--bogus"]).is_err());
        let c = Cli::try_parse_from(["viewpoint", "a", "b", "c"]).expect("clap parses 3");
        assert!(cli_to_command(c).is_err());
    }

    #[test]
    fn escapes_terminal_control_chars() {
        let hostile = "ok\x1b[31mred\nFLAG{safe_preview_ok}";
        let escaped = escape_terminal_text(hostile, 100);
        assert!(!escaped.contains('\x1b'));
        assert!(escaped.contains("\\x1b[31m"));
        assert!(escaped.contains("\\n"));
    }

    #[test]
    fn report_fits_widths_40_60_80_120_200_with_no_verdict_or_flag_boxes() {
        let engine = default_engine();
        let report = engine.investigate_bytes(
            "notes.txt",
            None,
            b"Hello world! CTFlearn{demo_flag_123}\n".to_vec(),
            InvestigationMode::Deep,
            None,
            None,
        );
        for &w in &[40usize, 60, 80, 120, 200] {
            let rendered = format_report(&report, w, ColorSupport::None);
            assert!(rendered.starts_with("[X] VIEWPOINT"));
            assert!(rendered.contains("NO THREATS FOUND"));
            assert!(rendered.contains("not an antivirus"));
            assert!(rendered.contains("CTFlearn{demo_flag_123}"));
            assert!(rendered.contains("FLAGS FOUND (1)"));
            assert!(!rendered.contains('\x1b'));
            assert!(!rendered.contains('╭') && !rendered.contains('╯'));
            // Removed from default CLI output:
            assert!(!rendered.contains("CRC32"));
            assert!(!rendered.contains("MD5"));
            assert!(!rendered.contains("SHA-1"));
            assert!(!rendered.contains("SHA-512"));
            assert!(!rendered.contains("Entropy"));
            assert!(!rendered.contains("Mode:"));

            let verdict_pos = rendered.find("NO THREATS FOUND").expect("verdict");
            let flags_pos = rendered.find("FLAGS FOUND").expect("flags");
            assert!(verdict_pos < flags_pos, "flags must be under verdict");

            for line in rendered.lines() {
                assert!(
                    display_width(line) <= w,
                    "line exceeded width {w}: ({}) {line:?}",
                    display_width(line)
                );
            }
            assert!(
                rendered.lines().count() <= 25,
                "ordinary file report too long ({} lines):\n{rendered}",
                rendered.lines().count()
            );
        }
    }

    #[test]
    fn cli_report_verdicts_pdf_clean_vs_js_and_disguised_exec() {
        let engine = default_engine();
        let clean_pdf = b"%PDF-1.4\n1 0 obj\n<< /OpenAction [3 0 R /Fit] >>\nendobj\n2 0 obj\n<< /Type /Page >>\nendobj\n%%EOF";
        let r_clean = engine.investigate_bytes(
            "certificate.pdf",
            None,
            clean_pdf.to_vec(),
            InvestigationMode::Deep,
            None,
            None,
        );
        let out_clean = format_report(&r_clean, 80, ColorSupport::None);
        assert!(out_clean.contains("NO THREATS FOUND"), "{out_clean}");
        assert!(
            !out_clean.to_ascii_lowercase().contains("automatic action"),
            "{out_clean}"
        );

        let js_pdf = b"%PDF-1.7\n1 0 obj\n<< /OpenAction 2 0 R >>\nendobj\n2 0 obj\n<< /S /JavaScript /JS (app.alert(1)) >>\nendobj\n%%EOF";
        let r_js = engine.investigate_bytes(
            "evil.pdf",
            None,
            js_pdf.to_vec(),
            InvestigationMode::Deep,
            None,
            None,
        );
        let out_js = format_report(&r_js, 80, ColorSupport::None);
        assert!(out_js.contains("DANGEROUS"), "{out_js}");
        assert!(out_js.contains("HIGH"), "{out_js}");

        let elf = b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00";
        let r_exec = engine.investigate_bytes(
            "vacation.jpg",
            None,
            elf.to_vec(),
            InvestigationMode::Deep,
            None,
            None,
        );
        let out_exec = format_report(&r_exec, 80, ColorSupport::None);
        assert!(out_exec.contains("DANGEROUS"), "{out_exec}");
        assert!(out_exec.contains("HIGH"), "{out_exec}");
    }

    #[test]
    fn rejects_stdin_in_compare_mode() {
        let c1 = Cli::try_parse_from(["viewpoint", "-", "b.bin"]).expect("parse");
        assert!(cli_to_command(c1).is_err());
        let c2 = Cli::try_parse_from(["viewpoint", "a.bin", "-"]).expect("parse");
        assert!(cli_to_command(c2).is_err());
    }

    #[test]
    fn escapes_hostile_filenames_in_report_and_compact_row() {
        let engine = default_engine();
        let hostile_name = "bad\x1b[31mfile\nname.txt";
        let report = engine.investigate_bytes(
            hostile_name,
            None,
            b"plain text\n".to_vec(),
            InvestigationMode::Deep,
            None,
            None,
        );
        let rendered = format_report(&report, 80, ColorSupport::None);
        assert!(!rendered.contains('\x1b'));
        assert!(rendered.contains("\\x1b[31m"));

        let row = format_compact_row(
            hostile_name,
            "Plain\x1b[32mText",
            VerdictLevel::NoThreatsFound,
            1,
            0,
            100,
            ThemeAnsi::for_support(ColorSupport::None),
        );
        assert!(!row.contains('\x1b'));
        assert!(row.contains("\\x1b[31m"));
        assert!(row.contains("\\x1b[32m"));
    }

    #[test]
    fn compact_row_fits_40_60_80_120() {
        let theme = ThemeAnsi::for_support(ColorSupport::None);
        for &w in &[40usize, 60, 80, 120] {
            let row = format_compact_row(
                "very_long_sample_artifact_name.bin",
                "Portable Executable",
                VerdictLevel::NoThreatsFound,
                12,
                3,
                w,
                theme,
            );
            assert!(
                display_width(&row) <= w,
                "compact row exceeded width {w}: ({}) {row:?}",
                display_width(&row)
            );
        }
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
        assert_eq!(
            history_path_from_env(Some(OsStr::new("")), Some(OsStr::new(""))),
            None
        );
    }

    #[test]
    fn narrow_report_20_to_27_does_not_overflow_and_flags_wrap_fully() {
        let engine = default_engine();
        let report = engine.investigate_bytes(
            "notes.txt",
            None,
            b"CTFlearn{this_is_a_very_long_flag_value_1234567890}\n".to_vec(),
            InvestigationMode::Deep,
            None,
            None,
        );
        for w in 20..=27 {
            let rendered = format_report(&report, w, ColorSupport::None);
            for line in rendered.lines() {
                assert!(
                    display_width(line) <= w,
                    "narrow line exceeded width {w}: ({}) {line:?}",
                    display_width(line)
                );
            }
        }
        let w40 = format_report(&report, 40, ColorSupport::None);
        assert!(
            w40.contains("1234567890}"),
            "flag should wrap completely at width 40:\n{w40}"
        );
    }
}
