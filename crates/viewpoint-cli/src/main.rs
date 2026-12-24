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
    about = "VIEWPOINT — GOD'S EYE. Nothing goes unseen.",
    long_about = "Local, offline, pure-Rust forensic investigation engine.\n\n\
USAGE:\n\
  viewpoint                     Open the interactive terminal environment\n\
  viewpoint <path>              Full automatic discovery of a file or directory\n\
  viewpoint <a> <b>             Investigate and compare two files\n\
  viewpoint <path> --deep       Advanced research mode\n\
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
    /// Enable deeper carving, bit planes, and brute-force candidates.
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
    let mode = if cli.deep {
        InvestigationMode::Deep
    } else {
        InvestigationMode::Default
    };
    let mut paths = cli.paths;
    match paths.len() {
        0 => Ok(Command::Tui),
        1 if paths[0] == "doctor" => Ok(Command::Doctor),
        1 => Ok(Command::Investigate {
            target: paths.remove(0),
            mode,
            out: cli.out,
        }),
        2 => Ok(Command::Compare {
            b: paths.remove(1),
            a: paths.remove(0),
            mode,
            out: cli.out,
        }),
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
        Command::Tui => viewpoint_tui::run_tui(None, InvestigationMode::Default)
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
    let header = if display_width(BANNER_PLAIN) <= width {
        BANNER_PLAIN
    } else {
        "[X] VIEWPOINT"
    };
    if theme.reset.is_empty() {
        let _ = writeln!(out, "{header}");
    } else if header == BANNER_PLAIN {
        let _ = writeln!(
            out,
            "{}[X]{} {}VIEWPOINT{} {}// GOD'S EYE{}",
            theme.crimson, theme.reset, theme.pink_bold, theme.reset, theme.pink, theme.reset
        );
    } else {
        let _ = writeln!(
            out,
            "{}[X]{} {}VIEWPOINT{}",
            theme.crimson, theme.reset, theme.pink_bold, theme.reset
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
    let def_lim = Limits::for_mode(InvestigationMode::Default);
    let deep_lim = Limits::for_mode(InvestigationMode::Deep);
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
        theme.pink_bold,
        theme.reset,
        env::consts::OS,
        env::consts::ARCH
    );
    let _ = writeln!(
        out,
        "{}CPU Threads:{} {cores}",
        theme.pink_bold, theme.reset
    );
    let _ = writeln!(
        out,
        "{}Registered Analyzers:{} {}",
        theme.pink_bold,
        theme.reset,
        engine.registry().names().join(", ")
    );
    let db_status = default_history_path()
        .map(|p| format!("available ({})", p.display()))
        .unwrap_or_else(|| "disabled (no writable home/XDG dir)".to_string());
    let _ = writeln!(
        out,
        "{}SQLite Workspace Store:{} {db_status}",
        theme.pink_bold, theme.reset
    );
    let _ = writeln!(
        out,
        "{}Color Mode:{} {:?}",
        theme.pink_bold, theme.reset, color_support
    );
    let _ = writeln!(
        out,
        "{}Default Limits:{} depth={}, artifacts={}, max_file={} MiB, decode_chain={}, time={}s",
        theme.pink_bold,
        theme.reset,
        def_lim.max_depth,
        def_lim.max_artifacts,
        def_lim.max_artifact_bytes / (1024 * 1024),
        def_lim.max_decode_chain,
        def_lim.max_time_ms / 1000
    );
    let _ = writeln!(
        out,
        "{}Deep Limits:{}    depth={}, artifacts={}, max_file={} MiB, decode_chain={}, time={}s",
        theme.pink_bold,
        theme.reset,
        deep_lim.max_depth,
        deep_lim.max_artifacts,
        deep_lim.max_artifact_bytes / (1024 * 1024),
        deep_lim.max_decode_chain,
        deep_lim.max_time_ms / 1000
    );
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

    let report = engine.investigate_path(&path, mode, Some(cancel), None)?;
    record_history(&report);
    emit_report(&report, out, width, color_support)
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
                break;
            }
            if let Ok(r) = engine.investigate_path(p, mode, Some(cancel), None) {
                reports.push(r);
            }
        }
        println!("{}", serde_json::to_string_pretty(&reports)?);
        return Ok(());
    }

    let theme = ThemeAnsi::for_support(color_support);
    let mut header = String::new();
    print_header(&mut header, width, theme);
    let _ = writeln!(
        header,
        "{}Directory scan:{} {} ({} files, mode={})",
        theme.pink_bold,
        theme.reset,
        dir.display(),
        entries.len(),
        mode
    );
    print!("{header}");

    for p in entries.iter().take(64) {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        match engine.investigate_path(p, mode, Some(cancel), None) {
            Ok(report) => {
                if let Some(out_dir) = out {
                    let sub = PathBuf::from(out_dir)
                        .join(p.file_name().and_then(|n| n.to_str()).unwrap_or("artifact"));
                    let _ = write_bundle(&report, &sub)?;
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
                    theme,
                );
            }
            Err(e) => eprintln!("  [!!] {}: {e}", p.display()),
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
            "# VIEWPOINT Compare\n\n- **A:** `{}`\n- **B:** `{}`\n- **Identical SHA-256:** `{same_sha256}`\n- **Artifacts:** {} vs {}\n- **Findings:** {} vs {}\n",
            ra.root_name,
            rb.root_name,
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
    let _ = writeln!(buf, "{}Compare{}", theme.pink_bold, theme.reset);
    let _ = writeln!(
        buf,
        "  A: {} ({})",
        ra.root_name,
        root_a.map_or("?", |r| r.identification.primary.label.as_str())
    );
    let _ = writeln!(
        buf,
        "  B: {} ({})",
        rb.root_name,
        root_b.map_or("?", |r| r.identification.primary.label.as_str())
    );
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
        let _ = writeln!(buf, "  SHA-256 A: {}", x.hashes.sha256);
        let _ = writeln!(buf, "  SHA-256 B: {}", y.hashes.sha256);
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
    if out == Some("-") {
        println!("{}", render_json(report)?);
        return Ok(());
    }

    if let Some(dir) = out {
        let written = write_bundle(report, Path::new(dir))?;
        eprintln!("Saved {} report/artifact files to {}", written.len(), dir);
    }

    print!("{}", format_report(report, width, color_support));
    Ok(())
}

/// Format the concise VIEWPOINT v1.1 CLI report bounded cleanly to `width` columns.
fn format_report(
    report: &InvestigationReport,
    width: usize,
    color_support: ColorSupport,
) -> String {
    let theme = ThemeAnsi::for_support(color_support);
    let effective_w = width.max(28);
    let box_width = effective_w.clamp(28, 72);
    let inner_width = box_width.saturating_sub(4);
    let text_w = effective_w.saturating_sub(2);

    let verdict = compute_verdict(report);
    let flags = collect_flags(report);
    let is_deep = report.mode == InvestigationMode::Deep;

    let mut out = String::new();
    print_header(&mut out, effective_w, theme);
    let _ = writeln!(out);

    // 1. VERDICT BOX (always first, rounded, crimson border)
    let v_col = match verdict.level {
        VerdictLevel::Dangerous => theme.red,
        VerdictLevel::Suspicious => theme.yellow,
        VerdictLevel::NoThreatsFound => theme.green,
    };
    let mut verdict_lines = Vec::new();
    let v_headline = format!("{} {}", verdict.level.symbol(), verdict.level.label());
    for wrapped in wrap_text(&v_headline, inner_width) {
        verdict_lines.push((wrapped, v_col));
    }
    if verdict.level != VerdictLevel::NoThreatsFound {
        for reason in verdict.reasons.iter().take(4) {
            for wrapped in wrap_text(&format!("- {reason}"), inner_width) {
                verdict_lines.push((wrapped, theme.white));
            }
        }
    }
    write_box(
        &mut out,
        "VERDICT",
        &verdict_lines,
        box_width,
        theme.crimson,
        theme.pink_bold,
        theme.reset,
    );

    // 2. FLAGS BOX (directly under verdict when flags exist)
    if !flags.is_empty() {
        let mut flag_lines = Vec::new();
        for fl in &flags {
            let safe = escape_terminal_text(fl, inner_width.saturating_sub(5));
            for wrapped in wrap_text(&format!("[ok] {safe}"), inner_width) {
                flag_lines.push((wrapped, theme.green));
            }
        }
        let f_title = format!("FLAGS FOUND ({})", flags.len());
        write_box(
            &mut out,
            &f_title,
            &flag_lines,
            box_width,
            theme.crimson,
            theme.pink_bold,
            theme.reset,
        );
    }

    // 3. FILE / TYPE / SHORT SHA-256
    if let Some(root) = report.artifacts.first() {
        let val_w = effective_w.saturating_sub(10).max(12);
        let short_name = shorten_middle(&report.root_name, val_w);
        let type_str = format!(
            "{}, {}",
            root.identification.primary.label,
            format_human_size(root.size)
        );
        let short_sha = if is_deep && effective_w >= 76 {
            root.hashes.sha256.clone()
        } else {
            let prefix: String = root.hashes.sha256.chars().take(16).collect();
            format!("{prefix}...")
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
            shorten_middle(&report.root_name, text_w.saturating_sub(8))
        );
    }

    // 4. INSIDE (grouped routine children; individual lines for any child with flag/finding)
    let inside_lines = summarize_inside(report);
    if !inside_lines.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "  {}INSIDE{}", theme.pink_bold, theme.reset);
        for (line, is_flagged) in inside_lines {
            let col = if is_flagged {
                theme.yellow
            } else {
                theme.white
            };
            for wrapped in wrap_text(&line, effective_w.saturating_sub(4)) {
                let _ = writeln!(out, "    {col}{wrapped}{}", theme.reset);
            }
        }
    }

    // 5. FINDINGS (severity, one plain sentence, offset; `Next:` only for medium and above)
    if !report.findings.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "  {}FINDINGS{}", theme.pink_bold, theme.reset);
        let limit = if is_deep { 25 } else { 15 };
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
            let off = f.offset.map(|o| format!(" @0x{o:x}")).unwrap_or_default();
            let prefix = format!("{sym} {sev_label}  ");
            let prefix_w = display_width(&prefix);
            let sentence = format!("{plain}{off}");
            let wrap_w = effective_w.saturating_sub(4 + prefix_w).max(16);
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
                let pad = " ".repeat(prefix_w);
                let next_w = effective_w.saturating_sub(4 + prefix_w).max(16);
                for wrapped in wrap_text(&format!("Next: {next}"), next_w) {
                    let _ = writeln!(out, "    {pad}{}{wrapped}{}", theme.pink, theme.reset);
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
            theme.pink_bold, theme.reset
        );
        for line in &report.summary.what_could_not_be_opened {
            for wrapped in wrap_text(&format!("- {line}"), effective_w.saturating_sub(4)) {
                let _ = writeln!(out, "    {}{wrapped}{}", theme.yellow, theme.reset);
            }
        }
    }

    // 7. DEEP-ONLY TECHNICAL DETAILS
    if is_deep && let Some(root) = report.artifacts.first() {
        let _ = writeln!(out);
        let _ = writeln!(out, "  {}DETAILS (--deep){}", theme.pink_bold, theme.reset);
        let meta = format!(
            "Mode: {} | Time: {} ms | Artifacts: {} | Findings: {}",
            report.mode,
            report.duration_ms,
            report.artifacts.len(),
            report.findings.len()
        );
        for wrapped in wrap_text(&meta, effective_w.saturating_sub(4)) {
            let _ = writeln!(out, "    {}{wrapped}{}", theme.dim, theme.reset);
        }
        let ent = format!(
            "Entropy: {:.2} bits/byte ({})",
            root.entropy.overall, root.entropy.classification
        );
        for wrapped in wrap_text(&ent, effective_w.saturating_sub(4)) {
            let _ = writeln!(out, "    {}{wrapped}{}", theme.dim, theme.reset);
        }
        let _ = writeln!(
            out,
            "    {}CRC32   {}{}",
            theme.dim, root.hashes.crc32, theme.reset
        );
        let _ = writeln!(
            out,
            "    {}MD5     {}{}",
            theme.dim, root.hashes.md5, theme.reset
        );
        let _ = writeln!(
            out,
            "    {}SHA-1   {}{}",
            theme.dim, root.hashes.sha1, theme.reset
        );
        let decoded_previews: Vec<(&ArtifactRecord, String)> = report
            .artifacts
            .iter()
            .skip(1)
            .filter(|a| {
                a.transformation_chain
                    .last()
                    .is_some_and(|s| s.method != "pdf_flate_stream")
            })
            .filter_map(|a| a.text_preview.as_ref().map(|t| (a, t.clone())))
            .take(3)
            .collect();
        if !decoded_previews.is_empty() {
            for (art, raw_preview) in decoded_previews {
                let short = short_child_name(&report.root_name, &art.name);
                let safe =
                    escape_terminal_text(&raw_preview, effective_w.saturating_sub(20).min(100));
                let rendered = highlight_flags(&safe, theme);
                let _ = writeln!(out, "    {short}: \"{rendered}\"");
            }
        }
    }

    // 8. Footer disclaimer & hint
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
            let short = short_child_name(&report.root_name, &art.name);
            let label = format!(
                "{short} ({}, {})",
                art.identification.primary.label,
                format_human_size(art.size)
            );
            notable.push((label, true));
        } else if method == "pdf_flate_stream" {
            pdf_streams += 1;
        } else if office_pkg && method == "zip_entry" {
            doc_parts += 1;
        } else {
            let short = short_child_name(&report.root_name, &art.name);
            if notable.len() < 4 && routine_other == 0 {
                notable.push((
                    format!(
                        "{short} ({}, {})",
                        art.identification.primary.label,
                        format_human_size(art.size)
                    ),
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

fn write_box(
    out: &mut String,
    title: &str,
    lines: &[(String, &str)],
    box_width: usize,
    border_col: &str,
    title_col: &str,
    reset: &str,
) {
    let inner = box_width.saturating_sub(2);
    let title_part = format!("─ {title} ");
    let title_w = display_width(&title_part);
    let dashes = inner.saturating_sub(title_w);
    let _ = writeln!(
        out,
        "{border_col}╭─ {reset}{title_col}{title}{reset}{border_col} {}╮{reset}",
        "─".repeat(dashes)
    );
    let content_w = box_width.saturating_sub(4);
    for (text, text_col) in lines {
        let vis_w = display_width(text);
        let pad = content_w.saturating_sub(vis_w);
        let _ = writeln!(
            out,
            "{border_col}│{reset} {text_col}{text}{reset}{} {border_col}│{reset}",
            " ".repeat(pad)
        );
    }
    let _ = writeln!(out, "{border_col}╰{}╯{reset}", "─".repeat(inner));
}

fn wrap_text(s: &str, max_width: usize) -> Vec<String> {
    let w = max_width.max(12);
    let mut lines = Vec::new();
    for para in s.split('\n') {
        if para.chars().count() <= w {
            lines.push(para.to_string());
            continue;
        }
        let mut current = String::new();
        for word in para.split_whitespace() {
            let cur_len = current.chars().count();
            let word_len = word.chars().count();
            if cur_len == 0 {
                if word_len <= w {
                    current.push_str(word);
                } else {
                    let chars: Vec<char> = word.chars().collect();
                    for chunk in chars.chunks(w) {
                        lines.push(chunk.iter().collect());
                    }
                }
            } else if cur_len + 1 + word_len <= w {
                current.push(' ');
                current.push_str(word);
            } else {
                lines.push(current);
                if word_len <= w {
                    current = word.to_string();
                } else {
                    let chars: Vec<char> = word.chars().collect();
                    let mut iter = chars.chunks(w).peekable();
                    current = String::new();
                    while let Some(chunk) = iter.next() {
                        if iter.peek().is_some() {
                            lines.push(chunk.iter().collect());
                        } else {
                            current = chunk.iter().collect();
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

fn record_history(report: &InvestigationReport) {
    let Some(db_path) = default_history_path() else {
        return;
    };
    if let Some(parent) = db_path.parent()
        && fs::create_dir_all(parent).is_err()
    {
        return;
    }
    if let Ok(store) = WorkspaceStore::open(&db_path) {
        if let Some(root) = report.artifacts.first()
            && let Ok(true) = store.check_changed_by_path(
                report.root_path.as_deref().unwrap_or(""),
                &report.root_name,
                &root.hashes.sha256,
            )
        {
            eprintln!(
                "viewpoint note: evidence '{}' hash changed since previous investigation",
                report.root_name
            );
        }
        let _ = store.record(report);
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

/// Highlight validated `WORD{...}` flag tokens in terminal output.
fn highlight_flags(s: &str, theme: ThemeAnsi) -> String {
    if theme.green.is_empty() {
        return s.to_string();
    }
    // Replace escaped whitespace markers with spaces of equal length so `\b`
    // word boundaries still fire when a flag starts right after `\n`, `\r`, or `\t`.
    let searchable = s
        .replace("\\n", "  ")
        .replace("\\r", "  ")
        .replace("\\t", "  ");
    let flags = viewpoint_core::strings::find_flags(&searchable);
    if flags.is_empty() {
        return s.to_string();
    }
    let mut out = s.to_string();
    for fl in flags {
        let replacement = format!("{}{fl}{}", theme.green, theme.reset);
        out = out.replace(&fl, &replacement);
    }
    out
}

fn print_compact_row(
    path: &Path,
    fmt: &str,
    verdict: VerdictLevel,
    artifacts: usize,
    findings: usize,
    theme: ThemeAnsi,
) {
    let v_col = match verdict {
        VerdictLevel::Dangerous => theme.red,
        VerdictLevel::Suspicious => theme.yellow,
        VerdictLevel::NoThreatsFound => theme.green,
    };
    println!(
        "  {v_col}{:<4}{reset} {:<30} {:<20} artifacts={:<3} findings={:<3} {v_col}{}{reset}",
        verdict.symbol(),
        path.file_name().and_then(|n| n.to_str()).unwrap_or("?"),
        fmt,
        artifacts,
        findings,
        verdict.label(),
        reset = theme.reset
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
                mode: InvestigationMode::Default,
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
                mode: InvestigationMode::Default,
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
    fn escapes_terminal_control_chars_and_highlights_flags() {
        let hostile = "ok\x1b[31mred\nFLAG{safe_preview_ok}";
        let escaped = escape_terminal_text(hostile, 100);
        assert!(!escaped.contains('\x1b'));
        assert!(escaped.contains("\\x1b[31m"));
        assert!(escaped.contains("\\n"));

        let plain = highlight_flags(&escaped, ThemeAnsi::for_support(ColorSupport::None));
        assert_eq!(plain, escaped);

        let colored = highlight_flags(&escaped, ThemeAnsi::for_support(ColorSupport::TrueColor));
        assert!(colored.contains("\x1b[1;32mFLAG{safe_preview_ok}\x1b[0m"));
    }

    #[test]
    fn report_fits_widths_40_60_80_120_200_with_aligned_boxes_and_no_default_noise() {
        let engine = default_engine();
        let report = engine.investigate_bytes(
            "notes.txt",
            None,
            b"Hello world! CTFlearn{demo_flag_123}\n".to_vec(),
            InvestigationMode::Default,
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
            assert!(rendered.contains('╭') && rendered.contains('╯'));
            // Removed from default CLI output:
            assert!(!rendered.contains("CRC32"));
            assert!(!rendered.contains("MD5"));
            assert!(!rendered.contains("SHA-1"));
            assert!(!rendered.contains("SHA-512"));
            assert!(!rendered.contains("Entropy"));
            assert!(!rendered.contains("Mode:"));

            let verdict_pos = rendered.find("VERDICT").expect("verdict");
            let flags_pos = rendered.find("FLAGS FOUND").expect("flags");
            assert!(verdict_pos < flags_pos, "flags box must be under verdict");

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

            // Check that every box line has identical display width.
            let box_widths: Vec<usize> = rendered
                .lines()
                .filter(|l| l.starts_with('╭') || l.starts_with('│') || l.starts_with('╰'))
                .map(display_width)
                .collect();
            assert!(!box_widths.is_empty());
            let first = box_widths[0];
            assert!(
                box_widths.iter().all(|&bw| bw == first),
                "misaligned box widths at width {w}: {box_widths:?}\n{rendered}"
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
            InvestigationMode::Default,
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
            InvestigationMode::Default,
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
            InvestigationMode::Default,
            None,
            None,
        );
        let out_exec = format_report(&r_exec, 80, ColorSupport::None);
        assert!(out_exec.contains("DANGEROUS"), "{out_exec}");
        assert!(out_exec.contains("HIGH"), "{out_exec}");
    }
}
