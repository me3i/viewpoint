# VIEWPOINT Progress

## Current Stage
VIEWPOINT v1.7.0 — TUI-only offline `CRACK` section for encrypted ZIP, 7z, PDF, and Office files (no new CLI command, no network, no bundled wordlists).

## Done (v1.7.0)
- **Offline password-recovery engine (`crates/viewpoint-analyzers/src/crack/`):**
  - Pure safe Rust (`#![forbid(unsafe_code)]`), zero external tools, zero network, zero bundled wordlists.
  - `primitives.rs`: T-table AES-128/192/256 (encrypt/decrypt, ECB/CBC), RC4, cloned-state PBKDF2-HMAC-SHA1, ZipCrypto CRC-32 key schedule.
  - `rules.rs`: JtR-style mangling rules (case variants, reversals, duplication, leetspeak, digit/year suffixes, prefixes, separators, combos) with per-word dedup, memory-capped `WordDeduper` (`64 MiB`), and bijective `MaskSpec` keyspace generator (`?l ?u ?d ?s ?a ?c`, `??`, literals, empty-pattern brute-force `1..=max_length`).
  - `zip_crack.rs`: ZipCrypto (multi-entry 12-byte header early reject + exact CRC-32 confirmation for Stored/Deflate) and WinZip AES-128/192/256 (PBKDF2-HMAC-SHA1 + 2-byte verify + 10-byte HMAC-SHA1 tag); Zip64 supported; Strong Encryption bit 6 honestly reported unsupported.
  - `sevenz_crack.rs`: Pure-Rust 7zAES (SHA-256 + AES-256-CBC) supporting both encrypted headers (`-mhe=on`) and unencrypted/compressed headers with encrypted streams (`-mhe=off`) across Copy/LZMA/LZMA2/Deflate/BZIP2; `numCyclesPower > 24` (except direct-key `63`) and unsupported codecs honestly reported unsupported.
  - `pdf_crack.rs`: Standard Security Handler R2/R3/R4 (RC4 & AES-128, `/EncryptMetadata`, `/CF`/`/StmF` length resolution), R5 (AES-256), and R6 (ISO 32000-2 Algorithm 2.B), user & owner checks, plus full stream decryption. Fixed ISO 32000-1 `pad_password` padding and `/V 4 /R 4` missing top-level `/Length` fallback.
  - `office_crack.rs`: ECMA-376 Agile Encryption (AES-128/192/256-CBC + SHA-1/256/384/512, full segment decryption), Standard Encryption (AES-128/192/256-ECB + SHA-1, full package decryption, plus RC4 CryptoAPI verify), and legacy Office 97–2003 RC4 v1.1 (verify only, honest decrypt note).
  - Multi-threaded work-stealing runner using all available CPU cores, cancellable, immediate stop on success, real measured `attempts/sec` and ETA.
- **Interactive TUI `CRACK` screen (`crates/viewpoint-tui/src/crack_ui.rs`, `lib.rs`):**
  - Available from Home (and Investigation) via `[x]` once an encrypted file is detected.
  - Reuses the existing file browser to pick a wordlist file, or switches to Mask / Brute-force mode.
  - Start/Cancel, live attempts counter, attempts/sec, ETA, elapsed.
  - Scrolling attempt log capped to 200 lines: red `X <candidate>` failures, single bold neon-green `PASSWORD FOUND: <password>` line on success with logging permanently stopped.
  - Automatically decrypts and merges unlocked artifacts/findings into the active `InvestigationReport`.
- **Measured Release Throughput (12 cores, pure safe Rust, `cargo test --release -p viewpoint-analyzers --test crack_e2e -- --ignored measure_release_throughput --nocapture`):**
  - ZIP ZipCrypto (Deflate): `54,295,073.8 attempts/sec`
  - ZIP WinZip AES-256 (1,000 PBKDF2-SHA1): `23,723.6 attempts/sec`
  - 7z 7zAES (`2^19` SHA-256 rounds, Copy): `932.8 attempts/sec`
  - PDF R3 RC4-128: `159,221.2 attempts/sec`
  - PDF R6 AES-256 (Alg 2.B): `2,375.5 attempts/sec`
  - Office Agile AES-256 / SHA-512 (`100k` spinCount): `162.3 attempts/sec`
- **Live PTY Verification:** Exercised `target/release/viewpoint` in a real 100×30 PTY (`TERM=xterm-256color`, `COLORTERM=truecolor`): Home `CRACK` entry, Mask mode `pass?d?d`, truecolor red failure ANSI (`38;2;255;77;77`), bold neon-green `PASSWORD FOUND: pass42` (`38;2;57;255;20`), `STOPPED` marker, decrypted `hidden.txt`, clean exit `0`.

## Done (Prior Releases)
- **VIEWPOINT v1.1.0 (`viewpoint-core`, `viewpoint-cli`, `viewpoint-tui`):**
  - Fixed verdict bug: PDF `/OpenAction` view destination is `INFO`, never `DANGEROUS`, and explained as setting initial page view/zoom rather than triggering an automatic action.
  - Fixed disguised executable bug: executables with mismatched extensions emit a `HIGH` finding so verdict and finding severity agree.
  - Version set to `1.1.0` in `Cargo.toml`; removed internal `v2` references.
  - Color system: crimson `#C0303A` borders & X mark, bright red `#FF4D4D` bold danger text with `[!!]`, blush pink `#F4A7B9` branding/headings/selection, pink-to-white wordmark gradient, 256/16 fallback, `NO_COLOR`, plain piped output, zero emoji.
  - Banner: unique 5-row Razor Diamond-Eye X mark centered above exact `VIEWPOINT` block wordmark (>= 71) and compact wordmark (50..=70); `< 50` and CLI scans use `[X] VIEWPOINT // THE OMNISCIENT EYE`.
  - Concise CLI report: rounded display-width-aligned boxes, flags box directly under verdict, middle-shortened long filenames, short child names, grouped routine children (PDF streams / document parts), `Next:` only on Medium+, default noise removed (kept in TUI, reports, and `--deep`). Always shows unresolved/limit items.
  - TUI: centered Home banner fitting 80×24, rounded borders everywhere (no `+--+`), Overview fits 80×24 with hashes moved to METADATA, word-based footer `? help   / search   e export   d deep   h home   q quit`.
- **Pure-Rust Decompression Crates (`bzip2-rs`, `lzma-rs`, `ruzstd`, `sevenz-rust2`, `cab`):** Replaced header-only unresolved notes with real bounded decompression (8 MiB/stream, 32 MiB/archive, 100x bomb ratio guard, 16 MiB Zstd window, 64 MiB 7z memory limit, 256 entry cap, path traversal checks). Verified recursive `tar.bz2`, `tar.xz`, `tar.zst`, `bz2`, `xz`, `zst`, `7z`, and `cab` flag recovery plus real bomb detection (ratio 21845x/4681x/12192x) and clean archives raising 0 High findings. RAR intentionally remains header-only/unsupported.
- **Uncommitted changes check (`b167d11`):** Verified and committed `Cargo.lock` (`serde_json` sync) and `archive.rs` (`checked_div` clippy fix).
- **Group (4) Mach-O & WASM (`7edd5ba`):** Thin 32/64 LE/BE & fat/universal 32/64 Mach-O parser (load commands, segments, RWX, entropy, dylibs, UUID, `LC_CODE_SIGNATURE`, `LC_ENCRYPTION_INFO`, `LC_SYMTAB`, `LC_MAIN`) and WASM binary parser (LEB128 sections, imports, exports, custom sections, entropy). Zero High findings on clean fixtures.
- **Group (5) BZIP2, XZ, Zstandard, 7z (`7edd5ba`):** BZIP2 header/block/EOS CRC32, XZ header/footer/index with CRC32 verification, Zstandard frame/block parser with native Raw/RLE decompression, and 7z start/next header CRC32 verification, `7zAES` encryption detection, and UTF-16LE filename listing with path traversal checks. Unimplemented full decompressors honestly recorded as `unresolved`.
- **Group (6) Media containers (`7edd5ba`):** WAV, AVI, FLAC, OGG, MP3 (ID3v2/v1 + MPEG header), ISOBMFF (MP4/MOV/M4A/AVIF/HEIC), and EBML (MKV/WebM) with trailing-data extraction on RIFF/ISOBMFF.
- **Remaining SPEC.md format headers:** ICO, PSD (`image_ext.rs`), Java `.class` (`binary_ext.rs`), RAR4/5 & CAB (`archive_ext.rs`).
- **Benchmarks (`examples/bench.rs`):** Release throughput measured (8-algo hashes 132 MiB/s, entropy profile 1689 MiB/s, strings 133 MiB/s, 1 MiB engine investigation 15.8 ms).
- **Live PTY TUI smoke test:** Verified `target/release/viewpoint` at 80×24 in a PTY (exit 0, clean quit).

## Verification
- `cargo fmt --all -- --check`: PASS
- `cargo clippy --all-targets --offline -- -D warnings`: PASS (0 warnings)
- `cargo test --offline`: PASS (95 passed, 0 failed)
- `cargo build --release --offline`: PASS
- E2E CLI checks on 12 clean fixtures (`target/release/viewpoint <file> --out -`): PASS (0 High findings)
- `target/release/viewpoint doctor`: PASS
