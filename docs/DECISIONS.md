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
