# VIEWPOINT Plan

## Architecture
Six-crate Rust workspace (edition 2024, MSRV 1.85+, tested on 1.100.1):

1. `crates/viewpoint-core` — Core domain types, `Analyzer` trait & registry, resource limits, hashes (CRC32, MD5, SHA-1, SHA-256, SHA-512; upgrading to `sha2`/`md-5`/`sha1` + adding SHA-3/BLAKE2/BLAKE3/HMAC), Shannon entropy & map, string/indicator extraction, universal file identification, recursive investigation engine loop.
2. `crates/viewpoint-analyzers` — Modular analyzers:
   - Stage 1: `decode`, `png`, `jpeg`, `discovery`
   - Stage 2: `archive` (ZIP/TAR/GZIP), `binary` (ELF/PE), `pdf`, `crypto` (XOR, hash id, frequency)
   - Stage 3 (initial subset): `script`, `network` (classic PCAP), `sqlite` (header metadata)
   - Not yet created: `compare` (currently inline in `viewpoint-cli`), `document`, `media`.
3. `crates/viewpoint-report` — HTML (self-contained, escaped, no remote assets), Markdown, JSON reports, and safe artifact extraction writer.
4. `crates/viewpoint-store` — SQLite workspace/history database (replacing raw `libsqlite3` FFI with `rusqlite`).
5. `crates/viewpoint-tui` — Interactive terminal UI (replacing hand-written termios/ANSI renderer with `ratatui` + `crossterm`).
6. `crates/viewpoint-cli` — `viewpoint` binary (replacing hand-written arg parser with `clap`).

## Stages
- **Audit & Hardening (current):** Honest capability docs, mature crates (`sha2`, `ratatui`+`crossterm`, `clap`, `rusqlite`), live PTY TUI verification, missing tests, Stage 1–2 gaps (repeating-key XOR, SHA-3, BLAKE2/3, HMAC, workspace & history TUI screens).
- **Stage 3:** Remaining format analyzers (media containers, Office/EPUB, PCAPNG, Mach-O/WASM, full TCP reassembly), benchmarks, polish.

## Safety & Limits
- Default mode: max depth 6, max artifacts 128, max single artifact 64 MiB, max total extracted 128 MiB, max decode chain 5, bounded time budget derived from cores/memory.
- Deep mode: max depth 12, max artifacts 512, max single artifact 128 MiB, max total extracted 512 MiB, max decode chain 10, larger time budget.
- Every parser checks bounds before allocating, handles empty/truncated/malformed inputs cleanly without panicking, and returns typed errors.
- No extracted/analyzed file is ever executed. Originals are opened read-only.
