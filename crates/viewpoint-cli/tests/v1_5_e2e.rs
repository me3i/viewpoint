//! End-to-end tests exercising the real `viewpoint` CLI binary on all v1.5 features
//! and verifying clean counterparts receive `NO THREATS FOUND`.

use std::path::PathBuf;
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
}

fn viewpoint_bin() -> &'static str {
    env!("CARGO_BIN_EXE_viewpoint")
}

fn run_json(sample: &str) -> serde_json::Value {
    let path = repo_root().join("samples").join(sample);
    let output = Command::new(viewpoint_bin())
        .args([path.to_str().expect("utf8 path"), "--out", "-"])
        .output()
        .expect("run viewpoint");
    assert!(
        output.status.success(),
        "viewpoint failed on {sample}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("valid json output")
}

fn run_text(sample: &str) -> String {
    let path = repo_root().join("samples").join(sample);
    let output = Command::new(viewpoint_bin())
        .env("NO_COLOR", "1")
        .arg(path.to_str().expect("utf8 path"))
        .output()
        .expect("run viewpoint");
    assert!(
        output.status.success(),
        "viewpoint failed on {sample}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn doctor_shows_capability_groups_and_badges() {
    let output = Command::new(viewpoint_bin())
        .env("NO_COLOR", "1")
        .arg("doctor")
        .output()
        .expect("run doctor");
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    for group in [
        "Images",
        "Documents",
        "Email",
        "Archives",
        "Programs",
        "Network captures",
        "Media",
        "Scripts",
    ] {
        assert!(text.contains(group), "doctor missing group {group}");
    }
    assert!(text.contains("[FULL]"));
    assert!(text.contains("[PARTIAL]"));
    assert!(text.contains("[IDENTIFY ONLY]"));
}

#[test]
fn script_unmasking_and_clean_counterpart() {
    let ps = run_json("script_ps_encoded.ps1");
    let ps_str = ps.to_string();
    assert!(ps_str.contains("PowerShell encoded command unwrapped"));
    assert!(ps_str.contains("Hello from demo PS"));

    let js = run_json("script_js_obfuscated.js");
    let js_str = js.to_string();
    assert!(js_str.contains("JavaScript atob() payload unwrapped"));
    assert!(js_str.contains("JavaScript String.fromCharCode() unwrapped"));
    assert!(js_str.contains("https://example.invalid/stage2"));
    assert!(js_str.contains("https://example.invalid/joined"));

    let sh = run_json("script_shell_b64.sh");
    let sh_str = sh.to_string();
    assert!(sh_str.contains("Shell Base64 pipeline unwrapped"));
    assert!(sh_str.contains("Download-and-run"));

    let clean_text = run_text("script_clean.sh");
    assert!(
        clean_text.contains("NO THREATS FOUND"),
        "expected clean script to get NO THREATS FOUND, got:\n{clean_text}"
    );
}

#[test]
fn phishing_eml_macro_doc_lnk_and_clean_counterparts() {
    let eml = run_json("phish_demo.eml");
    let eml_str = eml.to_string();
    assert!(eml_str.contains("mismatched link text"));
    assert!(eml_str.contains("Reply-To domain differs"));
    assert!(eml_str.contains("note.txt"));

    let eml_clean = run_text("email_clean.eml");
    assert!(
        eml_clean.contains("NO THREATS FOUND"),
        "expected clean email to get NO THREATS FOUND, got:\n{eml_clean}"
    );

    let doc = run_json("macro_autorun_demo.doc");
    let doc_str = doc.to_string();
    assert!(doc_str.contains("auto-run with program launch/download"));
    let doc_txt = run_text("macro_autorun_demo.doc");
    assert!(
        doc_txt.contains("DANGEROUS"),
        "expected auto-run+launch macro to be DANGEROUS, got:\n{doc_txt}"
    );

    let doc_clean = run_text("doc_clean.doc");
    assert!(
        doc_clean.contains("NO THREATS FOUND"),
        "expected clean doc to get NO THREATS FOUND, got:\n{doc_clean}"
    );

    let lnk = run_json("shortcut_suspicious.lnk");
    let lnk_str = lnk.to_string();
    assert!(lnk_str.contains("powershell.exe"));
    assert!(lnk_str.contains("PowerShell encoded command unwrapped"));
    assert!(lnk_str.contains("Hello from LNK"));

    let lnk_clean = run_text("shortcut_clean.lnk");
    assert!(
        lnk_clean.contains("NO THREATS FOUND"),
        "expected clean lnk to get NO THREATS FOUND, got:\n{lnk_clean}"
    );
}

#[test]
fn puzzle_decoders_and_clean_counterpart() {
    let puzzle = run_json("puzzle_encodings.txt");
    let s = puzzle.to_string();
    assert!(s.contains("hello puzzle world"));
    assert!(s.contains("https://example.invalid/puzzle"));
    assert!(s.contains("flag{reversed_puzzle_demo}"));
    assert!(s.contains("Zero-width character hidden message decoded"));
    assert!(s.contains("Space/tab hidden message decoded"));

    let clean = run_text("text_clean.txt");
    assert!(
        clean.contains("NO THREATS FOUND"),
        "expected clean text to get NO THREATS FOUND, got:\n{clean}"
    );
}

#[test]
fn yara_x_matches_rule_with_offset() {
    let yara_json = run_json("yara_demo.sh");
    let s = yara_json.to_string();
    assert!(s.contains("YARA rule match: viewpoint_shell_download_pipe_exec"));
    assert!(s.contains("offset=0x"));

    let yara_txt = run_text("yara_demo.sh");
    assert!(
        yara_txt.contains("SUSPICIOUS") || yara_txt.contains("DANGEROUS"),
        "expected yara_demo.sh to be flagged, got:\n{yara_txt}"
    );
}
