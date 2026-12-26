# VIEWPOINT

**VIEWPOINT is an offline, pure-Rust file inspection tool for analysts, CTF players, and anyone checking suspicious or unfamiliar files on Linux.**

It runs locally with no network use, never modifies originals, and never executes what it inspects.

---

## What it can do

- **Automatic file identification.** Recognizes files by content and structure, flags extension mismatches, and detects polyglot files.
- **Recursive discovery.** Carves embedded files and trailing data, unpacks nested archives, and inspects every child artifact with the same pipeline.
- **Decoding chains.** Detects and reverses nested encodings including Base64, Base64URL, Base32, hex, URL percent-encoding, HTML entities, escapes, ROT47, Caesar, Morse, binary, and zlib/gzip/deflate streams.
- **Steganography and puzzle cues.** Extracts PNG, BMP, and TIFF LSB data, inspects image metadata and comments, and flags common puzzle encodings and single-byte XOR ciphertexts.
- **Document, email, script, archive, binary, and network analysis.** Parses PDFs, Office/OOXML/OLE documents (including VBA macro extraction), EML messages (headers, Reply-To mismatch, links, attachments), shell/Python/JavaScript/PowerShell scripts, ZIP/TAR/GZIP/BZIP2/XZ/Zstd/7z/CAB archives, ELF/PE/Mach-O/WASM/Java class/LNK binaries, and PCAP/PCAPNG captures.
- **YARA-style detection rules.** Scans artifacts with built-in and user-supplied custom rules via `yara-x` (loaded from `$XDG_CONFIG_HOME/viewpoint/rules/`).
- **Offline CRACK section (TUI).** Recovers weak passwords for encrypted ZIP (ZipCrypto, WinZip AES-128/192/256), 7z (7zAES), PDF (R2–R6), and Office (Agile, Standard, legacy RC4) files. Supports dictionary attacks using your own **external wordlist file** (no wordlists are bundled), bijective mask/brute-force patterns, composable `.rule` chains (`RuleChain`), runtime-trained Markov-chain candidate ordering (`MarkovModel`), and SHA-256-bound session pause/save/resume (`[p]` to pause and save, `[R]` to resume). When a password is found, pressing Enter shows an **"Analyzing decrypted contents..."** step and runs the decrypted contents back through the full inspection pipeline.
- **Evidence-based verdicts.** Summarizes every investigation as `DANGEROUS`, `SUSPICIOUS`, `INCOMPLETE CHECK`, or `NO THREATS FOUND` with plain-English reasons and offsets.
- **Reports and interactive TUI.** Prints concise CLI summaries, compares two files, writes `HTML`, `Markdown`, and `JSON` report bundles (or JSON to stdout), and provides a keyboard-driven terminal UI with Overview, Structure, Metadata, Contents, Decode, Findings, Hex, Report, and CRACK tabs.

---

## Quick install

### Curl installer (recommended)

```bash
curl -fsSL https://raw.githubusercontent.com/me3i/viewpoint/main/get.sh | bash
```

Downloads the latest Linux x86_64 release binary from GitHub Releases and installs it to `~/.local/bin/viewpoint` (or `/usr/local/bin` if run with the appropriate path).

### Manual build with Cargo

Requires stable Rust (`1.85+`) and SQLite development headers.

```bash
git clone https://github.com/me3i/viewpoint.git
cd viewpoint
cargo install --path crates/viewpoint-cli
```

---

## How to use it

### 1. Scan a file (or compare two files)

1. Run `viewpoint suspicious.pdf` to print the verdict, findings, and artifact tree in the terminal.
2. Run `viewpoint a.bin b.bin` to investigate and compare two files side by side.
3. Run `viewpoint doctor` to inspect version, build capabilities, and health.
4. Pipe data from stdin with `cat file.bin | viewpoint -`.

### 2. Open the TUI and load a file

1. Run `viewpoint` with no arguments to open the interactive terminal UI.
2. Press `b` to open the file browser, move with `j`/`k` or arrow keys, and press `Enter` to investigate a file.
3. Switch tabs with `1`–`8` (or `Tab`), search with `/`, open help with `?`, and quit with `q`.

### 3. Crack a password on an encrypted file

1. Open an encrypted ZIP, 7z, PDF, or Office file inside the TUI and press `9` to open the **CRACK** tab.
2. Press `b` to pick your own **external wordlist file** from disk (optionally press `Space` to toggle built-in mangling rules, `r` to load a `.rule` file, or `M` to toggle Markov ranking), or press `m` to switch to mask/brute-force mode.
3. Press `Enter` (or `s` in mask mode) to start; press `p` to pause and save a session checkpoint, `R` to resume a saved session later, or `c`/`Esc` to cancel.
4. When `PASSWORD FOUND` appears, press `Enter` to run full post-crack analysis and view the decrypted artifact tree, findings, flags, and updated verdict on **Overview**.

### 4. Export a report

1. Run `viewpoint sample.zip --out ./report-dir` to save `report.html`, `report.md`, `report.json`, and extracted child files.
2. Run `viewpoint sample.zip --out -` to print the full JSON report to stdout.
3. Inside the TUI, press `e` on any loaded investigation to export a report bundle.

---

## Known limits

VIEWPOINT runs on **Linux only** and inspects files from any OS offline. Support levels below reflect `docs/CAPABILITIES.md` and `docs/ISSUES.md` for this build:

| Category | `FULL` | `PARTIAL` | `IDENTIFY ONLY` |
|---|---|---|---|
| **Images** | PNG, JPEG, GIF, BMP, TIFF, WebP | AVIF/HEIC (boxes & trailing data), ICO/PSD (header/entries only), SVG (XML/script text) | Camera RAW |
| **Documents** | PDF, JSON, XML, HTML | Office (DOC/XLS/PPT, DOCX, XLSX, PPTX, ODT, EPUB — no XLM macro sheets or DRM), SQLite 3 (header metadata only, no row dump) | RTF, Markdown, YAML, CSV |
| **Email** | EML | — | — |
| **Archives** | ZIP, TAR, GZIP, BZIP2, XZ, Zstd, CAB | 7z (encrypted/PPMd/BCJ2 streams not extracted by the legacy CLI extractor) | RAR (RAR4/RAR5 — proprietary format, signature only) |
| **Programs** | PE/COFF, Windows `.lnk` | ELF 32/64 (ELF32 not yet verified on an external sample), Mach-O, WASM, Java `.class`, JAR (no manifest parser) | — |
| **Network** | PCAP, PCAPNG | — | — |
| **Media** | — | WAV/AVI, FLAC/OGG/MP3, MP4/MOV/M4A, MKV/WebM (container/header metadata and trailing data; no media decoding) | — |
| **Scripts** | Shell, Python, JavaScript, PowerShell | — | — |

Additional limits in this build:
- **Legacy Office 97–2003 RC4** (`.doc`/`.xls`) supports password verification only; full stream decryption is not implemented.
- **PDF R5/R6** checks raw UTF-8 password bytes without full SASLprep normalization, so some non-ASCII passwords may not match.
- **Wordlist deduplication** (`WordDeduper`) caps retained entries at `64 MiB`; late duplicates past that cap may be re-attempted.
- **Small non-UTF-8 blobs** starting with `FF FE` may be falsely labeled `MP3 audio` without crashing (recorded in `docs/audit3/AUDIT3-REPORT.md`).
- **TUI startup** sends DSR `\x1b[6n` via `crossterm`/`ratatui` and expects a terminal emulator that replies `\x1b[row;colR`.
- **Decryption pauses the UI briefly** on large encrypted archives because decryption runs synchronously in `App::tick()`.
- **Directory scans** print a note when a directory exceeds 64 files.
- **Large artifacts** hit bounded default caps (`8 MiB` binary / `4 MiB` text, raised to `32 MiB` / `16 MiB` with `--deep`) and report explicit `limit_hit` unresolved items instead of silently truncating.
- **No GPU cracking** and **no bundled wordlists**.

---

## Not an antivirus

VIEWPOINT is **not an antivirus**. A verdict of `NO THREATS FOUND` only means its static checks found no concrete threat indicators — it does **not** guarantee a file is safe.

Everything runs **100% offline and locally**. No telemetry, no cloud calls, and no external helper binaries are used.

## License

MIT — see [LICENSE](LICENSE).
