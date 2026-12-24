//! Minimal raw-mode terminal guard and key-event reader.
//! This is the only module in `viewpoint-tui` that touches `libc` termios.

#![allow(unsafe_code)]

use std::io::{self, Read, Write};

use libc::{ECHO, ICANON, IEXTEN, ISIG, IXON, OPOST, STDIN_FILENO, TCSANOW, VMIN, VTIME, termios};

/// Decoded terminal input event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Key {
    Char(char),
    Enter,
    Esc,
    Backspace,
    Tab,
    BackTab,
    Up,
    Down,
    Left,
    Right,
    PageUp,
    PageDown,
    Home,
    End,
    CtrlC,
    None,
}

/// RAII guard that enables raw mode + alternate screen and restores on Drop.
pub struct TerminalGuard {
    orig: termios,
    active: bool,
}

impl TerminalGuard {
    pub fn enter() -> io::Result<Self> {
        let mut orig = std::mem::MaybeUninit::<termios>::uninit();
        // SAFETY: `orig` is a valid aligned pointer to `termios`, and STDIN_FILENO is 0.
        if unsafe { libc::tcgetattr(STDIN_FILENO, orig.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `tcgetattr` succeeded and initialized `orig`.
        let orig = unsafe { orig.assume_init() };
        let mut raw = orig;
        raw.c_iflag &= !(IXON | libc::ICRNL | libc::BRKINT | libc::INPCK | libc::ISTRIP);
        raw.c_oflag &= !OPOST;
        raw.c_lflag &= !(ECHO | ICANON | ISIG | IEXTEN);
        raw.c_cc[VMIN] = 0;
        raw.c_cc[VTIME] = 1; // 100ms timeout for responsive UI

        // SAFETY: `raw` is a properly initialized `termios` struct.
        if unsafe { libc::tcsetattr(STDIN_FILENO, TCSANOW, &raw) } != 0 {
            return Err(io::Error::last_os_error());
        }

        let mut stdout = io::stdout();
        let _ = stdout.write_all(b"\x1b[?1049h\x1b[?25l\x1b[2J");
        let _ = stdout.flush();

        Ok(Self { orig, active: true })
    }

    pub fn size(&self) -> (usize, usize) {
        if let Some((terminal_size::Width(w), terminal_size::Height(h))) =
            terminal_size::terminal_size()
        {
            ((w as usize).max(40), (h as usize).max(16))
        } else {
            (80, 24)
        }
    }

    pub fn read_key(&self) -> io::Result<Key> {
        let mut buf = [0u8; 8];
        let mut stdin = io::stdin();
        let n = stdin.read(&mut buf)?;
        if n == 0 {
            return Ok(Key::None);
        }
        let key = match buf[0] {
            3 => Key::CtrlC,
            b'\r' | b'\n' => Key::Enter,
            b'\t' => Key::Tab,
            127 | 8 => Key::Backspace,
            27 => {
                if n == 1 {
                    Key::Esc
                } else if n >= 3 && buf[1] == b'[' {
                    match buf[2] {
                        b'A' => Key::Up,
                        b'B' => Key::Down,
                        b'C' => Key::Right,
                        b'D' => Key::Left,
                        b'H' => Key::Home,
                        b'F' => Key::End,
                        b'Z' => Key::BackTab,
                        b'5' => Key::PageUp,
                        b'6' => Key::PageDown,
                        _ => Key::Esc,
                    }
                } else {
                    Key::Esc
                }
            }
            c if (0x20..=0x7e).contains(&c) => Key::Char(c as char),
            _ => Key::None,
        };
        Ok(key)
    }

    pub fn render(&self, frame: &str) -> io::Result<()> {
        let mut stdout = io::stdout();
        stdout.write_all(b"\x1b[H")?;
        stdout.write_all(frame.as_bytes())?;
        stdout.flush()
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        if self.active {
            // SAFETY: `self.orig` was returned by `tcgetattr` when entering raw mode.
            unsafe {
                let _ = libc::tcsetattr(STDIN_FILENO, TCSANOW, &self.orig);
            }
            let mut stdout = io::stdout();
            let _ = stdout.write_all(b"\x1b[?25h\x1b[?1049l");
            let _ = stdout.flush();
            self.active = false;
        }
    }
}
