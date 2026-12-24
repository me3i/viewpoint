use std::env;
use std::fs;
use std::io::{self, IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{ArgAction, Parser};
use viewpoint_analyzers::default_engine;
use viewpoint_core::{InvestigationMode, InvestigationReport, Limits, Severity};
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

    let use_color = io::stdout().is_terminal() && env::var_os("NO_COLOR").is_none();

    let result = match cmd {
        Command::Doctor => {
            print_doctor();
            Ok(())
        }
        Command::Tui => viewpoint_tui::run_tui(None, InvestigationMode::Default)
            .map_err(|e| anyhow::anyhow!("{e}")),
        Command::Investigate { target, mode, out } => {
            run_investigate(&target, mode, out.as_deref(), use_color)
        }
        Command::Compare { a, b, mode, out } => {
            run_compare(&a, &b, mode, out.as_deref(), use_color)
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("viewpoint error: {err}");
            ExitCode::from(1)
        }
    }
}

fn print_doctor() {
    let engine = default_engine();
    let cores = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    let def_lim = Limits::for_mode(InvestigationMode::Default);
    let deep_lim = Limits::for_mode(InvestigationMode::Deep);
    println!("VIEWPOINT {}", env!("CARGO_PKG_VERSION"));
    println!("Status: healthy (offline, pure Rust, zero external tool dependencies)");
    println!("OS/Arch: {}/{}", env::consts::OS, env::consts::ARCH);
    println!("CPU Threads: {cores}");
    println!(
        "Registered Analyzers: {}",
        engine.registry().names().join(", ")
    );
    let db_status = default_history_path()
        .map(|p| format!("available ({})", p.display()))
        .unwrap_or_else(|| "disabled (no writable home/XDG dir)".to_string());
    println!("SQLite Workspace Store: {db_status}");
    println!(
        "Default Limits: depth={}, artifacts={}, max_file={} MiB, decode_chain={}, time={}s",
        def_lim.max_depth,
        def_lim.max_artifacts,
        def_lim.max_artifact_bytes / (1024 * 1024),
        def_lim.max_decode_chain,
        def_lim.max_time_ms / 1000
    );
    println!(
        "Deep Limits:    depth={}, artifacts={}, max_file={} MiB, decode_chain={}, time={}s",
        deep_lim.max_depth,
        deep_lim.max_artifacts,
        deep_lim.max_artifact_bytes / (1024 * 1024),
        deep_lim.max_decode_chain,
        deep_lim.max_time_ms / 1000
    );
}

fn run_investigate(
    target: &str,
    mode: InvestigationMode,
    out: Option<&str>,
    use_color: bool,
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
        let report = engine.investigate_bytes("stdin", None, buf, mode, None, None);
        return emit_report(&report, out, use_color);
    }

    let path = PathBuf::from(target);
    if !path.exists() {
        anyhow::bail!("path does not exist: {}", path.display());
    }

    if path.is_dir() {
        return run_directory(&path, mode, out, use_color);
    }

    let report = engine.investigate_path(&path, mode, None, None)?;
    record_history(&report);
    emit_report(&report, out, use_color)
}

fn run_directory(
    dir: &Path,
    mode: InvestigationMode,
    out: Option<&str>,
    use_color: bool,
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
            if let Ok(r) = engine.investigate_path(p, mode, None, None) {
                reports.push(r);
            }
        }
        println!("{}", serde_json::to_string_pretty(&reports)?);
        return Ok(());
    }

    println!(
        "VIEWPOINT — Directory scan: {} ({} files, mode={})",
        dir.display(),
        entries.len(),
        mode
    );
    for p in entries.iter().take(64) {
        match engine.investigate_path(p, mode, None, None) {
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
                let hi = report
                    .findings
                    .iter()
                    .filter(|f| f.severity >= Severity::High)
                    .count();
                print_compact_row(
                    p,
                    fmt,
                    report.artifacts.len(),
                    report.findings.len(),
                    hi,
                    use_color,
                );
            }
            Err(e) => eprintln!("  [ERROR] {}: {e}", p.display()),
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
    _use_color: bool,
) -> anyhow::Result<()> {
    let engine = default_engine();
    let ra = engine.investigate_path(Path::new(a), mode, None, None)?;
    let rb = engine.investigate_path(Path::new(b), mode, None, None)?;

    let root_a = ra.artifacts.first();
    let root_b = rb.artifacts.first();

    let same_sha256 = root_a
        .zip(root_b)
        .is_some_and(|(x, y)| x.hashes.sha256 == y.hashes.sha256);

    if out == Some("-") {
        let payload = serde_json::json!({
            "mode": mode,
            "identical": same_sha256,
            "a": ra,
            "b": rb,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }

    println!("VIEWPOINT — Compare");
    println!(
        "  A: {} ({})",
        ra.root_name,
        root_a.map_or("?", |r| r.identification.primary.label.as_str())
    );
    println!(
        "  B: {} ({})",
        rb.root_name,
        root_b.map_or("?", |r| r.identification.primary.label.as_str())
    );
    println!("  Identical SHA-256: {same_sha256}");
    if let (Some(x), Some(y)) = (root_a, root_b) {
        println!("  Size:    {} B  vs  {} B", x.size, y.size);
        println!(
            "  Entropy: {:.3}  vs  {:.3}",
            x.entropy.overall, y.entropy.overall
        );
        println!("  SHA-256 A: {}", x.hashes.sha256);
        println!("  SHA-256 B: {}", y.hashes.sha256);
    }
    println!(
        "  Artifacts: {} vs {} | Findings: {} vs {}",
        ra.artifacts.len(),
        rb.artifacts.len(),
        ra.findings.len(),
        rb.findings.len()
    );
    Ok(())
}

fn emit_report(
    report: &InvestigationReport,
    out: Option<&str>,
    use_color: bool,
) -> anyhow::Result<()> {
    if out == Some("-") {
        println!("{}", render_json(report)?);
        return Ok(());
    }

    if let Some(dir) = out {
        let written = write_bundle(report, Path::new(dir))?;
        eprintln!("Saved {} report/artifact files to {}", written.len(), dir);
    }

    let (accent, hi, med, dim, reset) = if use_color {
        (
            "\x1b[1;36m",
            "\x1b[1;31m",
            "\x1b[1;33m",
            "\x1b[2m",
            "\x1b[0m",
        )
    } else {
        ("", "", "", "", "")
    };

    println!(
        "{accent}VIEWPOINT // GOD'S EYE{reset}  {dim}(mode={}, {} ms){reset}",
        report.mode, report.duration_ms
    );
    println!("Target: {}", report.root_name);
    println!();
    println!("{accent}What is this?{reset}");
    println!("  {}", report.summary.what_is_this);
    if let Some(root) = report.artifacts.first() {
        println!(
            "  {dim}CRC32={} MD5={} SHA1={} SHA256={}{reset}",
            root.hashes.crc32, root.hashes.md5, root.hashes.sha1, root.hashes.sha256
        );
    }
    println!();
    println!(
        "{accent}What is inside?{reset} ({} derived artifacts)",
        report.artifacts.len().saturating_sub(1)
    );
    for line in &report.summary.what_is_inside {
        println!("  • {line}");
    }
    println!();
    println!("{accent}What is suspicious?{reset}");
    for line in &report.summary.what_is_suspicious {
        println!("  • {line}");
    }
    println!();
    println!("{accent}What could not be opened, and why?{reset}");
    for line in &report.summary.what_could_not_be_opened {
        println!("  • {line}");
    }

    if !report.findings.is_empty() {
        println!();
        println!("{accent}Findings ({}):{reset}", report.findings.len());
        for f in report.findings.iter().take(25) {
            let sev_col = match f.severity {
                Severity::Critical | Severity::High => hi,
                Severity::Medium => med,
                _ => dim,
            };
            let off = f.offset.map(|o| format!(" @0x{o:x}")).unwrap_or_default();
            println!(
                "  {} [{sev_col}{}{reset}] ({}) {}{off}",
                f.id, f.severity, f.status, f.title
            );
        }
        if report.findings.len() > 25 {
            println!(
                "  {dim}... {} more findings (use --out <dir> or --out - for full report){reset}",
                report.findings.len() - 25
            );
        }
    }

    Ok(())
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

fn print_compact_row(
    path: &Path,
    fmt: &str,
    artifacts: usize,
    findings: usize,
    high: usize,
    use_color: bool,
) {
    let hi_col = if use_color && high > 0 {
        "\x1b[1;31m"
    } else {
        ""
    };
    let reset = if use_color && high > 0 { "\x1b[0m" } else { "" };
    println!(
        "  {:<32} {:<24} artifacts={:<3} findings={:<3} {hi_col}high={high}{reset}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("?"),
        fmt,
        artifacts,
        findings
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
}
