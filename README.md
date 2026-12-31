<p align="center">
  <img src="assets/viewpoint-logo.jpg" alt="VIEWPOINT — THE OMNISCIENT EYE" width="730">
</p>

<p align="center">
  <strong>THE OMNISCIENT EYE. Nothing goes unseen.</strong><br>
  Local, offline, pure-Rust static forensic investigation engine.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-1.17.2-333333?style=flat-square&labelColor=111111" alt="Version 1.17.2">
  <img src="https://img.shields.io/badge/Rust-1.85%2B-333333?style=flat-square&labelColor=111111" alt="Rust 1.85+">
  <img src="https://img.shields.io/badge/offline-zero%20external%20tools-333333?style=flat-square&labelColor=111111" alt="Offline, zero external tools">
  <img src="https://img.shields.io/badge/license-MIT-333333?style=flat-square&labelColor=111111" alt="MIT License">
</p>

---

**VIEWPOINT** takes a file or directory and automatically identifies formats, runs applicable analyzers in parallel across CPU cores, extracts embedded data, decodes obfuscated layers recursively, correlates findings across artifacts, summarizes authorship and timestamps (**WHO & WHEN**), and explains what was found with offsets and evidence.

For encrypted **ZIP, 7z, PDF, and Office** files, the interactive TUI includes an offline **CRACK** tab (external wordlists, mask/brute-force, rule chains, Markov ranking, and pause/resume) that decrypts verified matches and re-runs the full pipeline on the recovered contents. Originals are never modified, nothing analyzed is ever executed, and there is zero network use or telemetry.

## Quick Install (Linux x86_64)

```bash
curl -fsSL https://raw.githubusercontent.com/me3i/viewpoint/main/get.sh | bash
```

`get.sh` downloads the latest GitHub Release over HTTPS, verifies its SHA-256 checksum, installs `viewpoint` to `~/.local/bin`, updates `PATH` for **bash**, **zsh**, and **fish**, installs the desktop launcher entry and icon, and records what it added in `~/.local/share/viewpoint/install-manifest`. Re-run the same command to update.

### Build From Source

```bash
git clone https://github.com/me3i/viewpoint.git
cd viewpoint
./install.sh
viewpoint
```

`install.sh` never uses `sudo`. It:
- Checks for **Rust >= 1.85** (`rustc`/`cargo`) and a **C compiler** (`cc`/`gcc`/`clang`).
- Installs with `cargo install --path crates/viewpoint-cli --locked --force`.
- Adds `~/.cargo/bin` to `PATH` for **bash**, **zsh**, and **fish**.
- Installs the Linux desktop launcher (`viewpoint.desktop`) and SVG icon (`viewpoint.svg`).
- Records added paths in `~/.local/share/viewpoint/install-manifest` so `./uninstall.sh` removes only what it created.

### Uninstall

```bash
curl -fsSL https://raw.githubusercontent.com/me3i/viewpoint/main/uninstall.sh | bash
```

Or from a local clone:

```bash
./uninstall.sh
```

Removes only the binary, desktop entry, icon, and shell `PATH` entries created by `get.sh` or `install.sh`. History (`~/.local/share/viewpoint/history.db`) and custom YARA rules (`~/.config/viewpoint/rules/`) are left untouched.

---

## Usage

| Command | Behavior |
|---|---|
| `viewpoint` | Open the interactive TUI |
| `viewpoint <path>` | Full automatic discovery of a file or directory |
| `viewpoint <a> <b>` | Investigate and compare two files |
| `viewpoint <path> --out <dir>` | Save `report.pdf`, `report.html`, `report.md`, `report.json`, and `extracted/` |
| `viewpoint <path> --out -` | Print JSON report to stdout |
| `viewpoint -` | Read artifact from stdin |
| `viewpoint doctor` | Version, capabilities, limits, and health check |

Encrypted **ZIP** and **7z** archives prompt once for a password on an interactive terminal. Input is hidden, never stored, never logged, and zeroed in memory after use.

### Report Outputs (`--out <dir>`)

- **`report.pdf`** — multi-page, searchable pure-Rust PDF 1.4 report (no external fonts or tools) containing the verdict, summary, **WHO & WHEN**, all 8 root hashes, full artifact tree, untruncated findings and evidence, indicators, full metadata tables, decoded text previews, and unresolved items.
- **`report.html`** — self-contained, strictly escaped HTML report with zero remote assets containing the same complete sections.
- **`report.md`** — Markdown report with the same complete sections.
- **`report.json`** — structured machine-readable report including the computed verdict.
- **`extracted/`** — safely sanitized extracted and decoded child artifacts.

### Exit Codes

| Code | Meaning |
|---|---|
| `0` | Completed cleanly |
| `1` | I/O or runtime error |
| `2` | Invalid command-line usage |
| `130` | Interrupted (`Ctrl+C`) |

Honors `NO_COLOR` and automatically disables ANSI output when stdout is not a TTY.

---

## Interactive TUI

- **Persistent header:** Displays `VIEWPOINT`, current version, `by me3i`, and the active screen across every view.
- **Screens:** `[h]` Home · `[b]`/`[i]` Browse · `[c]` Can Scan · `[w]` Workspaces · `[y]` History · Investigation view with tabs `[1]`–`[8]`, plus:
  - **WHO & WHEN** authorship, device, tool chain, GPS, revision, and timeline summary on **OVERVIEW** (also shown in CLI output).
  - **SPECTROGRAM** tab when a WAV spectrogram artifact (`*.spectrogram.txt`) is extracted.
  - **CRACK** tab (`[9]`) when an encrypted ZIP, 7z, PDF, or Office file is loaded.

### Offline CRACK Tab

Runs across all CPU cores with live attempts/sec, ETA, and a 200-line attempt log. No wordlists are bundled; supply your own external wordlist file or use Mask / brute-force mode. Supported formats:
- **ZIP:** ZipCrypto, WinZip AES-128/192/256
- **7z:** 7zAES
- **PDF:** R2–R6 (R5/R6 uses raw UTF-8 without SASLprep normalization)
- **Office:** Agile, Standard, and legacy 97–2003 RC4 password verification

Unsupported ciphers are reported explicitly instead of hanging.

1. Open an encrypted ZIP, 7z, PDF, or Office file in the TUI and press `9` to open **CRACK**.
2. Press `b` (or `Enter`) to select an external wordlist file, or press `m` for Mask mode.
3. Press `Enter` (or `s` in Mask mode) to start; `p` pauses and saves a session checkpoint, `R` resumes later, and `c`/`Esc` cancels.
4. When a password is verified, press `Enter` to re-run the full pipeline on the decrypted contents.

### Keybindings

| Keys | Action |
|---|---|
| `j`/`k`, `Up`/`Down`, `PgUp`/`PgDn`, `Home` | Move, scroll, or jump |
| `1`–`9`, `Tab`/`Shift+Tab`, `Left`/`Right`/`l` | Switch tabs |
| `[` / `]` | Switch artifact in Hex view |
| `/` · `e` · `.` · `r` | Search · Export · Hidden files (Browse) · Re-open (Home) |
| `?` · `Esc` · `q` / `Ctrl+C` | Help · Clear / back · Quit |

| CRACK tab key | Action |
|---|---|
| `b` | Pick external wordlist file |
| `m` | Cycle mode: Wordlist / Mask / Combinator / Hybrid / Context |
| `Space` · `r` · `M` | Toggle built-in rules (332/word) · Load `.rule` file · Toggle Markov ranking |
| `p` · `R` · `c`/`Esc` | Pause & save session · Resume saved session · Cancel |

---

## Capabilities

Run `viewpoint doctor` (or press `c` in the TUI) for the live capability registry (`docs/CAPABILITIES.md`).

- **Images:** PNG (chunks, CRC checks, `tEXt`/`zTXt`/`iTXt`, ImageMagick `Raw profile type exif` hex profiles, `eXIf`, `sRGB`/`gAMA`/ICC, `zsteg`-style LSB extraction across `RGB`/`RGBA`/`R`/`G`/`B`, MSB/LSB-first, NUL-terminated and repeating Base64 payloads), JPEG (segments, full EXIF/ExifIFD/GPS decimal degrees/MakerNote/IFD1 thumbnail, XMP, IPTC-NAA, COM, APP3–APP15 extraction, DQT quality estimate, baseline DCT stats/PoV chi-square, JSteg probe, trailing data), GIF, BMP, TIFF, WebP, AVIF/HEIC, ICO, PSD, SVG.
- **Unified Timeline:** Aggregates already-extracted timestamps across EXIF/XMP, PDF, Office, Registry, EVTX, Prefetch, Recycle Bin, browser History/downloads, X.509 certificates, and filesystems into one sorted chronological `TIMELINE` (CLI section, JSON `timeline` array, and TUI tab).
- **Documents & Email:** PDF (`/Info` with UTF-8-safe date parsing for encrypted/binary headers, XMP, incremental revisions, `/FlateDecode`, JS/`OpenAction`/`AA`, embedded files; prose/Markdown quoting `%PDF-` is not misidentified as a PDF), Office/ODF/EPUB (OOXML core/app/custom properties, comments/tracked-changes/hidden-sheet flags, OLE2 properties, VBA macro extraction, external links), RTF (bounded group parser, `\'xx` hex & `\uN?` Unicode escape decoding, `\object`/`\objdata` OLE payload extraction, `\objupdate`/`\objautlink` flags, `DDE`/`DDEAUTO` field detection), JSON/XML/HTML, SQLite 3 (header metadata + schema-aware read-only Chrome/Firefox `History`/`places.sqlite`/downloads/`Cookies` with raw cookie values redacted/present-only), Windows `.lnk` shortcuts, EML (also recognized in `.txt` files with RFC 5322 headers: `From`/`Reply-To` mismatch, URLs, mismatched anchor text, MIME attachments, `X-*` custom header extraction, hex/Base64 decoding, cross-header repeating-key XOR detection).
- **Archives & Compression:** ZIP (Central Directory, data descriptors, ZipCrypto & WinZip AES; up to 1 GiB/entry, 2 GiB total, 1,024 entries), TAR, GZIP (exact RFC 1952 carve boundary detection), BZIP2, XZ, Zstd, 7z (bounded extraction up to 256 MiB/entry, 1 GiB total, encryption detection, 7zAES in CRACK tab), CAB, RAR (signature only — out of scope for decompression).
- **Disk & Filesystem Images:** ISO9660 (ECMA-119 PVD & directory walk; Rock Ridge/Joliet not parsed), FAT12/16/32 (read-only via `fatfs`), NTFS (read-only directory/MFT walk via `ntfs`, including named Alternate Data Stream extraction), VHD (Fixed/Dynamic legacy Virtual PC via `vhd`; VHDX/differencing out of scope), raw MBR disk images (partition table + embedded FAT/NTFS walk; GPT/ext4/APFS not parsed).
- **Windows Artifacts & Memory:** Registry hives (`regf`: `NTUSER.DAT`/`SYSTEM`/`SOFTWARE` via `notatin` for `Run`/`RunOnce`, `Services`, `AppInit_DLLs`, `USBSTOR`, and `RecentDocs` with key path & offset; transaction logs & deleted-key recovery not yet applied), EVTX event logs (via `evtx`, surfacing 4624/4625/4688/7045/4103/4104 with 4104 script-block child extraction; damaged-chunk carving not enabled), Prefetch (`.pf`: MAM/Xpress-Huffman + SCCA v30/31 via `prefetch-core` + legacy SCCA v17/23/26 header fallback), Recycle Bin `$I` metadata (v1 544-byte & v2 original path, size, and deletion timestamp), Memory dumps (**Windows Minidump `MDMP`** structured parser for `SystemInfoStream`, `MiscInfoStream`, `ModuleListStream` with unusual-path alerts, `ExceptionStream`, and `Memory64ListStream` total virtual bytes & largest region, plus chunked ASCII & UTF-16LE scanning for PowerShell commands, credential keywords, and URLs up to 1 GiB with automatic **`mdmp_recovered_ps_strings.ps1`** extraction for recursive script/YARA analysis; Windows crash dump `PAGEDUMP`/`PAGEDU64`, hibernation `HIBR`/`WAKE`, ELF core, raw `.vmem`/`.dmp`/`.mem` — carving up to 24 PEs, 24 ELFs, and 12 REGF hives; **not full OS/kernel process reconstruction**).
- **Executables & Bytecode:** ELF (32/64, GNU build-id, ABI tag, interpreter, `.comment`, `.gnu_debuglink`), PE/COFF (build timestamp, linker/subsystem, CodeView RSDS PDB path, `VS_VERSION_INFO`, embedded `RT_MANIFEST`, Authenticode presence, overlay), Mach-O (thin & fat 32/64, UUID, `LC_SOURCE_VERSION`, `LC_BUILD_VERSION`, `LC_VERSION_MIN_*`), WebAssembly, Java `.class`/JAR (no manifest parser), Android APK (binary `AndroidManifest.xml` package/permissions/exported/`debuggable`/`usesCleartextTraffic` + `classes*.dex` header counts & notable API strings; full Dalvik disassembly & signature verification not implemented).
- **Network Captures (PCAP/PCAPNG):** L2–L4 parsing (up to 2M packets, 4M blocks, 65,536 TCP flows, 128 MiB/stream, 512 MiB total buffered), TCP stream reassembly with deduplicated findings, **MJPEG / `multipart/x-mixed-replace` video stream detection** (frame counting + representative JPEG frame extraction for EXIF/timeline analysis), bounded non-DNS UDP stream reassembly, UDP source-port ASCII covert channel decoding, DNS, HTTP/1.x (extracting up to 256 files, 128 MiB each), TLS metadata, IPv4 & IPv6 (including link-local) indicators, Windows SID (`S-1-5-...`) detection, credential hints, account-creation command detection (`net user /add`, `useradd`, `New-LocalUser`), and plaintext WinRM/PSRP/remoting transcript extraction.
- **Media:** WAV PCM forensics (LSB probe, Hann-windowed Goertzel spectral-band energy check across low/voice/high/near-ultrasonic 17.0–19.0 kHz bands, DTMF, Morse, ASCII spectrogram extraction, SSTV calibration VIS detection & FM demodulation for Scottie 1/2 and Martin 1/2 to `*.sstv.png`), MP3 (ID3v2/v1, `USLT` lyrics, `APIC` cover art), FLAC (Vorbis comments, `PICTURE`), OGG (Vorbis/OpusTags), MP4/MOV/M4A (`mvhd` duration, `©xyz` GPS, `meta`/`ilst`, `covr`, `©lyr`), AVI, MKV/WebM (container structure only).
- **Scripts, Detection & Correlation:** Shell, Python, JavaScript, PowerShell static deobfuscation; download-and-run and LOLBin detection (`certutil`, `bitsadmin`, `mshta`, `regsvr32`, `rundll32`, `wmic`, `msiexec`, `schtasks`, `sc`); static process-injection and credential-dumping API/command combinations; built-in and custom **YARA-X** rules (`~/.config/viewpoint/rules/`); cross-artifact drop-and-flag correlation.
- **Recursive Decoding, Certificates & Crypto:** Base64, Base64URL, Base32, Base58, Ascii85, hex, binary, octal, URL `%XX`, HTML entities, `\u`/`\x` escapes, Morse, ROT13/ROT47, Caesar, zero-width & Unicode whitespace binary stego (`U+2003/SPACE`, `U+2002/SPACE`, `NBSP/SPACE`, `THINSP/SPACE`, `TAB/SPACE`), reversed text, single/repeating-key XOR, X.509 certificates (PEM, DER, PE Authenticode, PDF `/Contents` via `x509-parser` — flags expired, not-yet-valid, self-signed, weak MD2/MD5/SHA-1 signature, and RSA<2048), JWT header/claims decoding (`alg:none` flagged High), OpenSSH public & `openssh-key-v1` private keys with SHA256 fingerprint matching `ssh-keygen -lf`, hash recognition, OpenSSL `Salted__` / `U2FsdGVkX1...` detection and pure-Rust AES-256-CBC auto-decrypt (`pbkdf2-sha256`, `evp-sha256`, `evp-md5`) when a candidate passphrase exists in the same investigation, embedded signature carving.

---

## Verdicts, Limits & Known Non-Goals

- **Verdicts:** Evidence-based `DANGEROUS`, `SUSPICIOUS`, `INCOMPLETE CHECK`, or `NO THREATS FOUND` — never claims a file is "safe". Static analysis only, not an antivirus.
- **Parallel engine:** independent analyzers per artifact run in parallel (work-stealing `std::thread::scope`, up to 8 workers on artifacts `>= 32 KiB`) with deterministic registry-order merging.
- **Safety bounds (always active — single unified full-power engine):**
  - Engine caps: max file `1 GiB`, total extracted `2 GiB`, recursion depth `16`, artifacts `2,048`, decode chain `16`, strings `5,000`/artifact, time budget up to `600s` (core-scaled), directory scan `64` files
  - UTF-16 string scan: scales dynamically with `max_artifact_bytes` (up to `1 GiB`); hex-view byte retention is `64 MiB` (browse-only limit; does not mark analysis incomplete)
  - Network caps: `2M` packets, `4M` blocks, `65,536` TCP flows, `128 MiB` per stream, `512 MiB` total buffered, `256` extracted files (`128 MiB` each)
  - Analyzer caps: ZIP `1 GiB`/entry & `2 GiB` total; 7z/XZ/BZip2/Zstd/CAB/carving/decompress/trailing/DB `256 MiB` (total `1 GiB` for extended archives); text decode `64 MiB`; disk/JSON/YARA/VBA `128 MiB` (`512 MiB` total disk); memory scan `1 GiB` (`24` PEs, `24` ELFs, `12` REGF hives)
  - Archive & bomb protection: max `1,024` entries per archive; compression bomb guard stops `>= 100x` expansion (outputs `>= 1 MiB`) across GZIP, Zlib, Deflate, ZIP, BZIP2, XZ, Zstd, 7z, PDF `/FlateDecode`, PNG `zTXt`/`iTXt`, and PPT OLE streams, and `>= 1000x` for PNG `IDAT` (to avoid false positives on flat-color images)
  - Analysis limit hits record an `unresolved` entry with `limit_hit` and yield `INCOMPLETE CHECK`
- **SQLite history:** `WAL` mode with 30s `busy_timeout`; errors reported to `stderr`.
- **Known limitations / out-of-scope:**
  - No live execution, dynamic sandboxing, or network/blockchain lookups.
  - No OCR for text drawn inside image pixels (evaluated `ocr 0.1.6` / `franken_ocr 0.10.0`; both are neural model runners requiring large external weights, incompatible with the zero-download offline binary).
  - No RAR4/RAR5 decompression (signature-only; `rar-reader 0.1.0` exists as a BSD-2-Clause safe-Rust candidate but is too new and unverified on real fixtures locally).
  - No `steghide`, `outguess`, or `DeepSound` passphrase cracking.
  - SSTV demodulation currently uses a lightweight quadrature discriminator without full Hilbert filtering/PLL clock recovery, so decoded `*.sstv.png` images may retain diagonal slant or ripple.
  - CRACK has no GPU kernels, no bundled wordlists, a `64 MiB` exact `WordDeduper` cap with automatic `16 MiB` `BloomDeduper` fallback, wired **Wordlist**, **Mask**, **Combinator**, **Hybrid** (prefix/suffix), and **Context** (auto-harvested from investigation strings) modes in the TUI CRACK tab, and password-verification-only support for legacy Office 97–2003 RC4.

---

## Build & Verify

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
bash tests/verify.sh
```

## License

Licensed under the [MIT License](LICENSE).
