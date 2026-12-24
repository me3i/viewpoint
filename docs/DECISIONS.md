# VIEWPOINT Architectural Decisions

## DEC-001: Offline-first build using cached crates and pure-Rust modules
- **Context:** The build environment has no outbound network access, and the local Cargo cache contains `anyhow`, `thiserror`, `serde`, `serde_json`, `chrono`, `flate2`, `crc32fast`, `base64`, `regex`, `memchr`, `tempfile`, `crossbeam`, `parking_lot`, `libc`, `nix`, `rustix`, `terminal_size`, `console`, `toml`, `indexmap`, `nom`, `winnow`, etc. Crates such as `ratatui`, `crossterm`, `clap`, `rusqlite`, `goblin`, `image`, and `sha2` are not in the local cache.
- **Decision:** Build 100% offline with `--offline`, using the cached crates above plus clean, well-tested pure-Rust implementations for hashes, file parsers, CLI argument parsing, and the terminal UI (raw `termios` via `libc` + ANSI renderer). For SQLite workspace storage in Stage 2, use a thin, safe, parameterized FFI wrapper over the installed system `libsqlite3` (`sqlite3.h`).
- **Consequences:** Zero external CLI tool dependencies, zero network dependencies, very fast compile times, complete control over bounds/safety/error handling, and full offline reproducibility. Every hash function and parser is verified against known test vectors and adversarial inputs.

## DEC-002: CLI Contract & Exit Codes
- **Flags:** Strictly `--deep`, `--out <dir|->`, `--help`/`-h`, `--version`/`-V`, positional `<path>` (or `-` for stdin), optional second positional `<b>` for compare, and `doctor` subcommand.
- **Exit Codes:**
  - `0`: Investigation completed cleanly.
  - `1`: General runtime / I/O error (e.g., unreadable path, invalid output dir).
  - `2`: Invalid CLI usage (unknown flag, missing required value).
  - `3`: Investigation completed with unresolved/limit-truncated warnings (when no fatal error occurred — wait: keep standard 0 for completed investigations with findings/warnings, reserve non-zero for errors; documented in README and CLI help). Actually: `0` = success (even when suspicious findings or unresolved items are reported), `1` = I/O or internal error, `2` = CLI usage error, `130` = interrupted (SIGINT).

## DEC-003: Safe Rust Discipline & Input Hostility
- All library crates forbid `unsafe_code` except the isolated Stage 2 `sqlite` FFI module (with `// SAFETY:` comments on every block) and the minimal `termios`/`ioctl` raw-mode guard in `viewpoint-tui` (isolated in a single `terminal.rs` module).
- Every allocation driven by input lengths checks explicit limits first.
- No `unwrap()`/`expect()` on untrusted or input-derived data.
