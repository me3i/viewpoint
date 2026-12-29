<p align="center">
  <img src="assets/viewpoint-logo.jpg" alt="VIEWPOINT — THE OMNISCIENT EYE" width="730">
</p>

<p align="center">
  <strong>THE OMNISCIENT EYE. Nothing goes unseen.</strong><br>
  Local, offline, pure-Rust forensic investigation engine.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-1.12.1-F4A7B9?style=flat-square&labelColor=0d0d12" alt="Version 1.12.1">
  <img src="https://img.shields.io/badge/Rust-1.85%2B-C0303A?style=flat-square&labelColor=0d0d12" alt="Rust 1.85+">
  <img src="https://img.shields.io/badge/offline-zero%20external%20tools-F4A7B9?style=flat-square&labelColor=0d0d12" alt="Offline, zero external tools">
  <img src="https://img.shields.io/badge/license-MIT-C0303A?style=flat-square&labelColor=0d0d12" alt="MIT License">
</p>

---

**VIEWPOINT** takes any digital artifact and automatically identifies, analyzes, extracts, decodes recursively, correlates evidence, and explains what is inside — without requiring you to guess which tool or flag to run. For encrypted **ZIP, 7z, PDF, and Office** files, it also includes a built-in, offline **CRACK** tab (external wordlists, mask/brute-force, rule chains, Markov ranking, and pause/resume) that decrypts and continues inspecting what was inside. Originals are never modified, nothing analyzed is ever executed, and all processing runs locally with zero network use or telemetry.

## Quick Install (Linux x86_64)

One command — no `sudo`, no Rust required:

```bash
curl -fsSL https://raw.githubusercontent.com/me3i/viewpoint/main/get.sh | bash
```

`get.sh` downloads the latest GitHub Release over HTTPS, verifies its SHA-256 checksum, installs `viewpoint` to `~/.local/bin`, configures `PATH` for **bash**, **zsh**, and **fish**, adds the desktop launcher entry and icon, and records what it added in `~/.local/share/viewpoint/install-manifest`. Re-run the same command at any time to update.

### Manual Install (Build from Source)

```bash
git clone https://github.com/me3i/viewpoint.git
cd viewpoint
./install.sh
viewpoint
```

`install.sh` never uses `sudo`. It:
- Checks for **Rust ≥ 1.85** (`rustc`/`cargo`) and a **C compiler** (`cc`/`gcc`/`clang`), explaining how to install anything missing.
- Builds and installs with `cargo install --path crates/viewpoint-cli --locked --force`.
- Adds `~/.cargo/bin` to your `PATH` cleanly for **bash**, **zsh**, and **fish**.
- Installs the Linux desktop launcher (`viewpoint.desktop`) and SVG icon (`viewpoint.svg`) so VIEWPOINT appears in your app menu and opens in a terminal.
- Records what it added in `~/.local/share/viewpoint/install-manifest` so `./uninstall.sh` removes only what it created.

### Update

Re-run the one-line installer (or, if installed from source, run `git pull && ./install.sh`).

### Uninstall

```bash
./uninstall.sh
```

`uninstall.sh` removes only the binary, desktop entry, icon, and shell PATH entries added by `get.sh` or `install.sh`. Your history database (`~/.local/share/viewpoint/history.db`) and custom YARA rules (`~/.config/viewpoint/rules/`) are left untouched.

---

## Usage

| Command | Behavior |
|---|---|
| `viewpoint` | Open the interactive terminal environment (TUI) |
| `viewpoint <path>` | Full automatic discovery of a file or directory |
| `viewpoint <a> <b>` | Investigate and compare two files |
| `viewpoint <path> --deep` | Compatibility alias (maximum analysis capacity is always active) |
| `viewpoint <path> --out <dir>` | Save HTML, Markdown, JSON reports and extracted files |
| `viewpoint <path> --out -` | Print JSON report to stdout |
| `viewpoint -` | Read artifact from stdin |
| `viewpoint doctor` | Version, capabilities, limits, and health check |

> Encrypted **ZIP** and encrypted **7z** archives prompt once for a password on an interactive terminal. Input is hidden, never stored, never logged, and zeroed in memory after use.

### Exit Codes

| Code | Meaning |
|---|---|
| `0` | Completed cleanly |
| `1` | I/O or runtime error |
| `2` | Invalid command-line usage |
| `130` | Interrupted (`Ctrl+C`) |

Honors `NO_COLOR` and automatically disables color when stdout is not a TTY.

---

## Interactive TUI

- **Theme:** Blush pink (`#F4A7B9`) accents fading to white with crimson (`#C0303A`) borders.
- **Screens:** `[h]` Home · `[b]`/`[i]` Browse · `[c]` Can Scan · `[w]` Workspaces · `[y]` History · Investigation view with tabs `[1]`–`[8]` (plus `[9]` **CRACK** when an encrypted ZIP, 7z, PDF, or Office file is loaded).
- **Offline CRACK tab (TUI only, no new CLI command):** Appears as tab `[9]` for encrypted **ZIP** (ZipCrypto, WinZip AES-128/192/256), **7z** (7zAES), **PDF** (R2–R6), and **Office** (Agile, Standard, legacy 97–2003 RC4 verification) files. Runs offline across all CPU cores with real attempts/sec, ETA, a 200-line attempt log, and no bundled wordlists (bring your own external wordlist file). Unsupported ciphers are reported honestly instead of hanging.

#### Cracking an encrypted file

1. Open an encrypted ZIP, 7z, PDF, or Office file inside the TUI and press `9` to switch to **CRACK**.
2. Press `b` (or `Enter`) to pick your **external wordlist file** (or press `m` for **Mask / brute-force** mode).
3. Press `Enter` (or `s` in Mask mode) to start; press `p` to pause & save a session checkpoint, `R` to resume later, or `c`/`Esc` to cancel.
4. When **PASSWORD FOUND** appears, press `Enter` to run **"Analyzing decrypted contents..."** and view the decrypted files, findings, flags, and updated verdict in **OVERVIEW**.

#### Keybindings

| Keys | Action |
|---|---|
| `j`/`k`, `Up`/`Down` · `PgUp`/`PgDn`/`Home` | Move, scroll, or jump |
| `1`–`9`, `Tab`/`Shift+Tab`, `Left`/`Right`/`l` | Switch tabs (`9` is **CRACK** when encrypted) |
| `[` / `]` | Switch artifact in Hex view |
| `/` · `e` · `.` · `r` | Search · Export · Hidden files (Browse) · Re-open (Home) |
| `?` · `Esc` · `q` / `Ctrl+C` | Help · Clear / back · Quit |

| CRACK tab key | Action |
|---|---|
| `b` | Pick external wordlist file |
| `m` | Toggle Wordlist / Mask mode |
| `Space` · `r` · `M` | Toggle built-in rules (332/word) · Load `.rule` file · Toggle Markov ranking |
| `p` · `R` · `c`/`Esc` | Pause & save session · Resume saved session · Cancel |

---

## What VIEWPOINT Can Scan

Run `viewpoint doctor` (or press `c` in the TUI) for the full live capability list. Highlights:

- **Images:** PNG, JPEG, GIF, BMP, TIFF, WebP, AVIF, ICO, PSD, SVG (metadata, chunks, LSB, trailing data, decompression bomb guards)
- **Documents & Email:** PDF (actions, JavaScript, `/ObjStm`, `/FlateDecode`), DOCX/XLSX/PPTX/ODT/EPUB (OOXML/OLE/VBA macro extraction), EML (headers, MIME parts, attachments), JSON, XML, HTML, Windows `.lnk` shortcuts
- **Scripts & Rules:** Shell, Python, JavaScript, PowerShell deobfuscation; built-in and custom **YARA-X** rules (`~/.config/viewpoint/rules/`)
- **Archives & Compression:** ZIP (Central Directory, WinZip AES-128/192/256 & ZipCrypto), TAR, GZIP, BZIP2, XZ, Zstd, 7z (pure-Rust 7zAES inside CRACK tab; encrypted CLI prompt uses `sevenz-rust2` without `aes256`), CAB, RAR (signature only; extraction unsupported)
- **Executables & Bytecode:** ELF (32/64; ELF32 not yet verified on an external sample), PE/COFF, Mach-O, Java `.class`/JAR (no manifest parser), WebAssembly
- **Media, Databases & Captures:** WAV, FLAC, OGG, MP3, MP4/MOV/M4A, AVI, MKV/WebM (container metadata/trailing data only), SQLite (header metadata only, no row dump), PCAP/PCAPNG
- **Recursive Decoding:** Base64, Base64URL, Base32, Base58, Ascii85, hex, binary, octal, URL `%XX`, HTML entities, `\u`/`\x` escapes, Morse, ROT13/ROT47, Caesar, single/repeating-key XOR, embedded signature carving

---

## Safety, Verdicts & Limits

- **Verdicts:** Evidence-based `DANGEROUS`, `SUSPICIOUS`, `INCOMPLETE CHECK`, or `NO THREATS FOUND` — never claims a file is "safe". Static check only, not an antivirus.
- **Maximum (Deep) limits are always active** (`--deep` is kept as a compatibility alias):
  - **Per-artifact cap:** `32 MiB` for decompression, archive extraction, carving, JSON parsing, UTF-16 scanning, and hex-view retention.
  - **Text decoding cap:** `16 MiB` (reports partial prefix inspection when exceeded).
  - **Engine caps:** max file `128 MiB`, total extracted `512 MiB`, recursion depth `12`, artifacts `512`, decode chain `10`, time budget `240s`.
  - **Archive & bomb protection:** max `256` entries per archive; compression bomb guard stops `>= 100×` expansion for outputs `>= 1 MiB` across GZIP, Zlib, Deflate, ZIP, BZIP2, XZ, Zstd, 7z, PDF `/FlateDecode`, PNG `zTXt`/`iTXt`/`IDAT`, and PPT OLE streams, emitting a `HIGH` finding and `DANGEROUS` verdict.
  - **Depth limit reporting:** hitting the decode chain or recursion depth limit records a `limit_hit` unresolved entry and yields `INCOMPLETE CHECK`.
  - **Directory scan cap:** `64` files per invocation (prints a note to `stderr` when exceeded).
  - **CRACK limits:** no GPU kernels, no bundled wordlists, `64 MiB` `WordDeduper` cap, PDF R5/R6 uses raw UTF-8 without SASLprep normalization, and legacy Office 97–2003 RC4 supports password verification only (full legacy stream decryption not implemented).
- **Concurrency-safe history:** SQLite store uses `WAL` mode and a 30s `busy_timeout`, and reports history errors to `stderr`.

---

## Build From Source & Verify

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
bash tests/verify.sh
```

## License

Licensed under the [MIT License](LICENSE).
