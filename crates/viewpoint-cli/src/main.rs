use std::env;
use std::fs;
use std::io::{self, IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use viewpoint_analyzers::default_engine;
use viewpoint_core::{InvestigationMode, InvestigationReport, Limits, Severity};
use viewpoint_report::{render_json, write_bundle};
use viewpoint_store::WorkspaceStore;

const MAX_STDIN_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug)]
enum Command {
    Tui,
    Doctor,
    Help,
    Version,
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

fn parse_args(args: &[String]) -> Result<Command, String> {
    let mut mode = InvestigationMode::Default;
    let mut out: Option<String> = None;
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0usize;

    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--help" | "-h" => return Ok(Command::Help),
            "--version" | "-V" => return Ok(Command::Version),
            "--deep" => mode = InvestigationMode::Deep,
            "--out" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "missing value after --out".to_string())?;
                out = Some(val.clone());
            }
            "-" => positional.push("-".to_string()),
            flag if flag.starts_with('-') => {
                return Err(format!(
                    "unknown flag '{flag}' (allowed: --deep, --out, --help, --version)"
                ));
            }
            _ => positional.push(args[i].clone()),
        }
        i += 1;
    }

    match positional.len() {
        0 => Ok(Command::Tui),
        1 if positional[0] == "doctor" => Ok(Command::Doctor),
        1 => Ok(Command::Investigate {
            target: positional.remove(0),
            mode,
            out,
        }),
        2 => Ok(Command::Compare {
            b: positional.remove(1),
            a: positional.remove(0),
            mode,
            out,
        }),
        _ => Err("expected at most 2 positional paths".to_string()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let cmd = match parse_args(&args) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("viewpoint: {msg}");
            eprintln!("Run `viewpoint --help` for usage.");
            return ExitCode::from(2);
        }
    };

    let use_color = io::stdout().is_terminal() && env::var_os("NO_COLOR").is_none();

    let result = match cmd {
        Command::Help => {
            print_help();
            Ok(())
        }
        Command::Version => {
            println!("viewpoint {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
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

fn print_help() {
    println!(
        "VIEWPOINT {} — GOD'S EYE. Nothing goes unseen.

USAGE:
  viewpoint                     Open the interactive terminal environment
  viewpoint <path>              Full automatic discovery of a file or directory
  viewpoint <a> <b>             Investigate and compare two files
  viewpoint <path> --deep       Advanced research mode
  viewpoint <path> --out <dir>  Save HTML, Markdown, JSON reports and extracted files
  viewpoint <path> --out -      Print JSON report to stdout
  viewpoint -                   Read artifact from stdin
  viewpoint doctor              Version, capabilities, and health check

OPTIONS:
  --deep          Enable deeper carving, bit planes, and brute-force candidates
  --out <dir|->   Write report bundle to directory or JSON to stdout
  -h, --help      Show help
  -V, --version   Show version

EXIT CODES:
  0   Completed cleanly
  1   I/O or runtime error
  2   Invalid command-line usage
  130 Interrupted",
        env!("CARGO_PKG_VERSION")
    );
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
            && let Ok(true) = store.check_changed(&report.root_name, &root.hashes.sha256)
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
