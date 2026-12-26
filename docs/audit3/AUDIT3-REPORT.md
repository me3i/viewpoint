# VIEWPOINT v1.8.0 Independent Audit (`docs/audit3/`)

- **Date:** 2026-12-26
- **Binary:** `./target/release/viewpoint` (`viewpoint 1.8.0`, commit `35f797c`)
- **Application code changed:** **None**
- **Fixtures:** 67 brand-new files generated independently in `/tmp/vp-audit3/fixtures/` using `ffmpeg`, `gs` (Ghostscript), `zip`, `bsdtar`, `sqlite3`, `gcc`, `tar`, `gzip`, `bzip2`, `xz`, `zstd`, and Python stdlib (`zipfile`, `email.message`). None were reused from `samples/` or `tests/verify.sh`.

## Overall Honest Count

| Group | PASS | FAIL | UNTESTED | Notes |
|---|---:|---:|---:|---|
| CLI commands & flags | 14 | 0 | 0 | `--version`, `--help`, `doctor`, single file, dir scan, `--deep`, `--out <dir>`, `--out -`, compare identical/diff, stdin `-`, `NO_COLOR=1`, exit codes 1 & 2 |
| Format analyzers (fresh samples) | 53 | 0 | 0 | 9 images, 3 PDFs (clean + GS R2 + GS R3), DOCX/XLSX/PPTX/ODT/EPUB/JAR, 7 text/data, SQLite, clean+phish EML, 9 archives (incl. encrypted ZIPs & unenc 7z), ELF64, 5 scripts, 10 media |
| Hostile / boundary inputs | 7 | 0 | 0 | Empty, truncated PNG/ZIP/PDF, invalid UTF-8 (see Finding #1 below!), disguised ELF `.png`, path-traversal ZIP |
| Real PTY TUI & CRACK tab | 15 | 0 | 1 | Home & CRACK at `40x24`, `60x24`, `80x24`, `100x30`, `120x30`; TTY ZIP password prompt; mask on nested encrypted ZIP (`jade88`); mask on GS PDF R3 (`amber42`); wordlist on encrypted ZIP (`cobalt24`); session pause/resume UI is UNTESTED (not yet wired into TUI/CLI) |
| Missing system generators | 0 | 0 | 2 | Encrypted 7z (`7z` CLI not installed) & encrypted Office (`libreoffice` CLI not installed) |
| **TOTAL** | **89** | **0** | **3** | See raw logs in `docs/audit3/` |

> Note: Raw logs from the earlier automated PTY run are preserved in `cli_and_analyzers.txt`, `pty_and_crack.txt`, and `pty_recheck.txt`. All 15 PTY tests passed once the Python PTY harness emulated terminal DSR `\x1b[6n -> \x1b[1;1R` and accounted for ratatui cursor-jump byte diffs and preserved browser scroll position.

## Real Findings & Gaps Found (Not Fixed — Audit Only)

### 1. Minor False-Positive Identification on Invalid UTF-8 Blob (Low)
- **Input:** `audit3_bad_utf8.bin` (14 bytes: `ff fe 00 80 c0 af 62 61 64 00 75 74 66 38`)
- **Result:** `rc=0 label='MP3 audio' unresolved=0`
- **Why it matters:** Did not crash or hang, but a 14-byte invalid-UTF-8 blob starting with `\xff\xfe` (UTF-16LE BOM) was misclassified as `MP3 audio` because of a loose frame-sync match.

### 2. Session Pause/Save/Resume Is Library-Only (Medium)
- `CrackSession` (`crates/viewpoint-analyzers/src/crack/session.rs`) exists and passes its unit tests, **but** there is no TUI keybinding or CLI path yet to pause, save a checkpoint, and resume a running crack job. Recorded honestly as **UNTESTED** for interactive UX.

### 3. Real-World Encrypted 7z / Office Generation Unavailable Locally
- Neither `7z` (`7zip`/`p7zip`) nor `libreoffice` is installed on this host, so audit3 could not generate brand-new system-tool-produced encrypted 7zAES or Office Agile fixtures. (Unit/E2E tests in `crates/viewpoint-analyzers/tests/crack_e2e.rs` cover both via internal builders.)

## Verified Real-PTY CRACK Highlights

- **Wordlist mode (`audit3_enc_flag.zip`, password `cobalt24`):**
  ```text
  PICKER_OK: True
  SELECTED_WL: True
  FOUND_COBALT24: True
  ANALYZING_SHOWN: True
  FLAG_ON_OVERVIEW: True
  ```
- **Mask mode on nested encrypted ZIP (`audit3_enc_nested.zip`, password `jade88`, mask `jade?d?d`):**
  ```text
  [PASS] crack_pty_mask_nested_zip   found=True analyzing=True flag_or_inner=True
  ```
- **Mask mode on Ghostscript-generated encrypted PDF R3 RC4-128 (`audit3_pdf_r3_enc.pdf`, password `amber42`, mask `amber?d?d`):**
  ```text
  [PASS] crack_pty_mask_pdf_r3_gs    found=True sample='... PASSWORD FOUND: amber42 [ok] Password found! 4 item(s) ready — press Enter to analyze contents'
  ```
- **Interactive TTY password prompt (`viewpoint audit3_enc_flag.zip`):**
  ```text
  [PASS] cli_tty_zip_password_prompt prompt=True extracted=True
  ```
