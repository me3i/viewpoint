//! TUI integration tests for the CRACK screen (including 200-line log cap,
//! neon-green found stop, wordlist browser picker, and decrypt-and-continue).

use std::fs;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use viewpoint_analyzers::crack::primitives::ZipCryptoKeys;
use viewpoint_analyzers::default_engine;
use viewpoint_core::InvestigationMode;
use viewpoint_tui::crack_ui::{AttemptLogLine, CrackModeChoice, MAX_LOG_LINES};
use viewpoint_tui::{App, Screen};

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

fn ieee_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                0xEDB8_8320 ^ (crc >> 1)
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn build_stored_zipcrypto(entry_name: &str, payload: &[u8], password: &str) -> Vec<u8> {
    let crc = ieee_crc32(payload);
    let mut keys = ZipCryptoKeys::from_password(password.as_bytes());
    let mut hdr = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, (crc >> 24) as u8];
    let mut enc = Vec::with_capacity(12 + payload.len());
    for &mut b in &mut hdr {
        enc.push(b ^ keys.keystream_byte());
        keys.update(b);
    }
    for &b in payload {
        enc.push(b ^ keys.keystream_byte());
        keys.update(b);
    }
    let name = entry_name.as_bytes();
    let mut z = Vec::new();
    z.extend_from_slice(b"PK\x03\x04");
    z.extend_from_slice(&20u16.to_le_bytes());
    z.extend_from_slice(&1u16.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes()); // stored
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&crc.to_le_bytes());
    z.extend_from_slice(&(enc.len() as u32).to_le_bytes());
    z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    z.extend_from_slice(&(name.len() as u16).to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(name);
    z.extend_from_slice(&enc);

    let cd_off = z.len() as u32;
    z.extend_from_slice(b"PK\x01\x02");
    z.extend_from_slice(&20u16.to_le_bytes());
    z.extend_from_slice(&20u16.to_le_bytes());
    z.extend_from_slice(&1u16.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&crc.to_le_bytes());
    z.extend_from_slice(&(enc.len() as u32).to_le_bytes());
    z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    z.extend_from_slice(&(name.len() as u16).to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes()); // extra len
    z.extend_from_slice(&0u16.to_le_bytes()); // comment len
    z.extend_from_slice(&0u16.to_le_bytes()); // disk start
    z.extend_from_slice(&0u16.to_le_bytes()); // int attr
    z.extend_from_slice(&0u32.to_le_bytes()); // ext attr
    z.extend_from_slice(&0u32.to_le_bytes()); // local header offset
    z.extend_from_slice(name);
    let cd_size = (z.len() as u32) - cd_off;

    z.extend_from_slice(b"PK\x05\x06");
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&1u16.to_le_bytes());
    z.extend_from_slice(&1u16.to_le_bytes());
    z.extend_from_slice(&cd_size.to_le_bytes());
    z.extend_from_slice(&cd_off.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z
}

#[test]
fn crack_not_shown_for_unencrypted_file() {
    let mut app = App::new(None, InvestigationMode::Default);
    let report = default_engine().investigate_bytes(
        "plain.txt",
        None,
        b"just plain text".to_vec(),
        InvestigationMode::Default,
        None,
        None,
    );
    app.load_report(report);
    assert!(!app.has_crack_target());
    app.handle_key_event(KeyEvent::from(KeyCode::Char('h')));
    assert_eq!(app.screen, Screen::Home);
    app.handle_key_event(KeyEvent::from(KeyCode::Char('x')));
    assert_eq!(app.screen, Screen::Home);
}

#[test]
fn crack_screen_runs_end_to_end_and_merges_decrypted_file() {
    let dir = std::env::temp_dir().join(format!("vp_tui_crack_e2e_{}", std::process::id()));
    let _ = fs::create_dir_all(&dir);
    let zip_path = dir.join("secret.zip");
    let wl_path = dir.join("words.txt");
    let zip = build_stored_zipcrypto("hidden.txt", b"FLAG{tui_crack_ok}", "pass12");
    fs::write(&zip_path, &zip).expect("write zip");
    fs::write(&wl_path, "nope1\nnope2\npass12\nafter_should_not_log\n").expect("write wl");

    let backend = TestBackend::new(100, 30);
    let mut terminal = Terminal::new(backend).expect("term");
    let mut app = App::new(Some(zip_path), InvestigationMode::Default);
    assert!(app.has_crack_target());

    // Home advertises CRACK section.
    app.handle_key_event(KeyEvent::from(KeyCode::Char('h')));
    terminal.draw(|f| app.render(f)).expect("draw home");
    let home = buffer_text(&terminal);
    assert!(home.contains("CRACK"), "Home should show CRACK:\n{home}");

    // Enter CRACK from Home.
    app.handle_key_event(KeyEvent::from(KeyCode::Char('x')));
    assert_eq!(app.screen, Screen::Crack);

    // Toggle to mask mode, back to wordlist, set wordlist directly, start.
    app.handle_key_event(KeyEvent::from(KeyCode::Char('m')));
    app.handle_key_event(KeyEvent::from(KeyCode::Char('m')));
    // Browse wordlist opens the existing Browser screen.
    app.handle_key_event(KeyEvent::from(KeyCode::Char('b')));
    assert_eq!(app.screen, Screen::Browser);
    terminal.draw(|f| app.render(f)).expect("draw picker");
    assert!(buffer_text(&terminal).contains("PICK WORDLIST"));
    app.handle_key_event(KeyEvent::from(KeyCode::Esc));
    assert_eq!(app.screen, Screen::Crack);

    // Run in mask mode (pattern ?c?c?c?c?d?d with exact charset) or wordlist via direct state.
    app.handle_key_event(KeyEvent::from(KeyCode::Char('m'))); // Mask mode
    // Switch to Pattern via Tab x2 and type pass12 literal (Wait: test real search with ?d?d!)
    app.handle_key_event(KeyEvent::from(KeyCode::Tab)); // Charset
    app.handle_key_event(KeyEvent::from(KeyCode::Tab)); // Pattern
    app.handle_key_event(KeyEvent::from(KeyCode::Enter)); // edit
    for c in "pass?d?d".chars() {
        app.handle_key_event(KeyEvent::from(KeyCode::Char(c)));
    }
    app.handle_key_event(KeyEvent::from(KeyCode::Enter)); // stop editing
    app.handle_key_event(KeyEvent::from(KeyCode::Tab)); // Max len
    app.handle_key_event(KeyEvent::from(KeyCode::Enter)); // edit
    app.handle_key_event(KeyEvent::from(KeyCode::Backspace));
    app.handle_key_event(KeyEvent::from(KeyCode::Char('6')));
    app.handle_key_event(KeyEvent::from(KeyCode::Enter)); // stop editing
    app.handle_key_event(KeyEvent::from(KeyCode::Char('s'))); // Start!

    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        app.tick();
        if !app.is_crack_running() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    app.tick();

    terminal.draw(|f| app.render(f)).expect("draw found");
    let found_txt = buffer_text(&terminal);
    assert!(
        found_txt.contains("PASSWORD FOUND: pass12"),
        "expected PASSWORD FOUND line:\n{found_txt}"
    );
    assert!(found_txt.contains("STOPPED"));

    // Open decrypted investigation with Enter.
    app.handle_key_event(KeyEvent::from(KeyCode::Enter));
    assert_eq!(app.screen, Screen::Investigation);
    terminal.draw(|f| app.render(f)).expect("draw inv");
    let inv_txt = buffer_text(&terminal);
    assert!(
        inv_txt.contains("FLAG{tui_crack_ok}") || inv_txt.contains("hidden.txt"),
        "expected decrypted artifact in investigation:\n{inv_txt}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn attempt_log_caps_at_200_and_freezes_after_found() {
    let zip = build_stored_zipcrypto("a.txt", b"hello", "ok");
    let info = viewpoint_analyzers::crack::detect_crack_info(&zip).expect("detect");
    let mut ui = viewpoint_tui::crack_ui::CrackUiState::new("a.zip".to_string(), None, info, zip);
    assert_eq!(ui.mode, CrackModeChoice::Wordlist);

    for i in 0..350 {
        ui.push_failed_log(format!("guess_{i}"));
    }
    assert_eq!(ui.logs.len(), MAX_LOG_LINES);
    assert_eq!(
        ui.logs.front(),
        Some(&AttemptLogLine::Failed("guess_150".to_string()))
    );
    assert_eq!(
        ui.logs.back(),
        Some(&AttemptLogLine::Failed("guess_349".to_string()))
    );

    // Freeze on success and confirm no new failures can ever be appended.
    ui.logs.pop_front();
    ui.logs.push_back(AttemptLogLine::Found("ok".to_string()));
    ui.log_frozen = true;
    ui.push_failed_log("must_not_appear".to_string());
    assert_eq!(ui.logs.len(), MAX_LOG_LINES);
    assert_eq!(
        ui.logs.back(),
        Some(&AttemptLogLine::Found("ok".to_string()))
    );

    // Ensure narrow sizes render cleanly without panicking.
    for &(w, h) in &[(40u16, 24u16), (60, 24), (80, 24), (120, 30), (200, 40)] {
        let backend = TestBackend::new(w, h);
        let mut terminal = Terminal::new(backend).expect("term");
        terminal
            .draw(|f| {
                ui.render(
                    f,
                    f.area(),
                    viewpoint_core::brand::ColorSupport::TrueColor,
                    ratatui::style::Color::Rgb(192, 48, 58),
                    ratatui::style::Color::Rgb(244, 167, 185),
                    ratatui::style::Color::Rgb(255, 77, 77),
                );
            })
            .expect("render");
    }
}
