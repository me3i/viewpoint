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
- No `unwrap()`/`expect()` on untrusted or input-derived data.
