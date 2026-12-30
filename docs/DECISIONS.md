# VIEWPOINT Architectural Decisions

## DEC-001: Pure-Rust Offline Runtime, Mature Crates Allowed
- **Context:** Originally built strictly offline with cached crates only (`anyhow`, `thiserror`, `serde`, `serde_json`, `chrono`, `flate2`, `crc32fast`, `base64`, `regex`, `memchr`, `libc`, `terminal_size`).
- **Update (2026-12-24):** Network access was authorized solely for fetching Cargo crates; the application itself remains 100% offline with zero network/cloud/telemetry use and zero external CLI tool dependencies. Replacing hand-written hashes, TUI, CLI parser, and SQLite FFI with `sha2` (plus `md-5`, `sha1`, `sha3`, `blake2`, `blake3`, `hmac`), `ratatui` + `crossterm`, `clap`, and `rusqlite`.
- **Consequences:** Eliminates custom cryptographic implementations, raw `unsafe` FFI, and fragile terminal escape parsing while keeping full offline runtime operation.

## DEC-002: CLI Contract & Exit Codes
- **Flags:** Strictly `--deep`, `--out <dir|->`, `--help`/`-h`, `--version`/`-V`, positional `<path>` (or `-` for stdin), optional second positional `<b>` for compare, and `doctor` subcommand.
- **Exit Codes:**
  - `0`: Investigation completed cleanly (even when suspicious findings or unresolved items are reported).
  - `1`: General runtime / I/O error (e.g., unreadable path, invalid output dir).
  - `2`: Invalid CLI usage (unknown flag, missing required value).
  - `130`: Interrupted (SIGINT) — *note: documented here and in help text; signal handler not yet wired up.*

## DEC-003: Safe Rust Discipline & Input Hostility
- Workspace lint sets `unsafe_code = "deny"` in `Cargo.toml` (not `"forbid"`). With `rusqlite` and `ratatui`/`crossterm`, application crates have zero `unsafe` blocks.
- Every allocation driven by input lengths checks explicit limits first.
- **No `unwrap()`/`expect()` on untrusted or input-derived data.**

## DEC-004: VIEWPOINT v1.1 Interface, Colors, and Unique X Mark
- **Versioning:** Release numbered `1.1.0` (`tag v1.1`), replacing prior internal `v2` references with 1.x numbering.
- **Colors:** Crimson borders & X mark (`#C0303A` / 256-color `124`), bright red bold danger text (`#FF4D4D` / `203`) with `[!!]`, blush pink branding/headings/selection (`#F4A7B9` / `217`), pink-to-white wordmark gradient, white body, yellow warnings, green passed, dim gray hashes/hints. Full 256/16 fallback, `NO_COLOR`, and plain piped output.
- **Banner X Mark:** Per user direction overriding section 3's default 4-row block mark, the banner uses a symmetric 5-row Razor Diamond-Eye X mark (`▀▜█▙       ▟█▛▀` ... `▟▀█▀▙` ... `▄▟█▛       ▜█▙▄`) centered above the exact `VIEWPOINT` block wordmark (width >= 71) and compact wordmark (width 50..=70). CLI file scans print the one-line `[X] VIEWPOINT // THE OMNISCIENT EYE` header only.
- **CLI Default Output:** Rounded display-width-aligned boxes, concise under-25-line ordinary file layout, grouped routine children, `Next:` only on Medium+, and technical noise (CRC32/MD5/SHA-1/SHA-512/entropy/counts/PDF stream previews) hidden from default CLI output (available in TUI, reports, and `--deep`).

## DEC-005: TUI-Only Offline CRACK Section (v1.7.0)
- **Context:** Forensic investigators routinely encounter password-protected ZIP, 7z, PDF, and Office files whose inner contents cannot be inspected until unlocked.
- **Decision:** Reimplement standard offline password-recovery techniques (hash extraction, rule-based mangling, mask iteration, multi-threaded work-stealing) cleanly in pure safe Rust (`#![forbid(unsafe_code)]`) with zero copied/vendored external code (in particular, no GPL code from John the Ripper), zero network use, zero bundled wordlists, and **no new CLI command or flag**. It lives exclusively inside the interactive TUI (`[x]` from Home/Investigation once an encrypted file is detected).
- **Honesty:** Unsupported ciphers (e.g., PKWARE Strong Encryption bit 6, PDF `/Adobe.PubSec`, 7z `numCyclesPower > 24` / PPMd / BCJ2, Office XOR obfuscation / 3DES) are reported directly instead of hanging or failing silently. Docs and UI never claim to replace or outperform John the Ripper.

## Round 6 (v1.13.0) — DFIR/CTF Gaps & Crate Choices

- **Registry hives (`notatin 1.0.2`, Apache-2.0)** chosen over `nt-hive 0.3.0` (GPL-2.0-or-later) to preserve VIEWPOINT's MIT license compatibility.
- **EVTX (`evtx 0.18.0`, MIT/Apache-2.0)** added with `default-features = false` (no `evtx_dump`, `rayon`, `libc`, or `rustix`).
- **Prefetch (`.pf`)** uses `prefetch-core 0.1.1` (Apache-2.0, `#![forbid(unsafe_code)]`) for MAM/Xpress-Huffman + SCCA v30/31, guarded with an explicit 16 MiB pre-allocation cap on the declared MAM decompressed size, plus a bounded pure-Rust fallback for legacy SCCA v17/23/26 headers.
- **Disk & filesystem images:** `fatfs 0.3.6` (MIT), `ntfs 0.4.0` (MIT/Apache-2.0, extracts unnamed `$DATA` and named Alternate Data Streams), `vhd 0.1.1` (Apache-2.0, Fixed/Dynamic only with 128 MiB cap), plus bounded pure-Rust walkers for ISO9660 (ECMA-119) and MBR partition tables.
- **X.509 certificates (`x509-parser 0.18.1`, MIT/Apache-2.0, zero default features)** parses PEM, DER, PE Authenticode `WIN_CERTIFICATE`, and PDF `/Contents` PKCS#7 blobs.
- **RTF** uses a bounded pure-Rust tokenizer/parser (no external crate) covering `\'xx` hex escapes, `\uN?` Unicode escapes, `\objdata` OLE2 extraction, `\objupdate`/`\objautlink`, and `DDE`/`DDEAUTO`.
- **RAR4/RAR5 full decompression — OUT-OF-SCOPE for 1.13.0:** `rar-reader 0.1.0` (BSD-2-Clause, safe-Rust port of libarchive's RAR readers) exists and may be evaluated later, but it is brand-new (`0.1.0`) and no `rar` binary is installed locally to verify compressed fixtures against.
- **OCR for pixel-drawn flags — OUT-OF-SCOPE:** Checked `ocr 0.1.6` and `franken_ocr 0.10.0`; both are neural model runners requiring large external model weights, incompatible with VIEWPOINT's self-contained offline binary.
