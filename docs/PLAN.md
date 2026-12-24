# VIEWPOINT Plan

## Architecture
Six-crate Rust workspace (edition 2024, MSRV 1.85+, tested on 1.100.1), built offline with zero external CLI tool dependencies:

1. `crates/viewpoint-core` — Core domain types, `Analyzer` trait & registry, resource limits, pure-Rust hashes (CRC32, MD5, SHA-1, SHA-256, SHA-512), Shannon entropy & map, string/indicator extraction, universal file identification, recursive investigation engine loop.
2. `crates/viewpoint-analyzers` — Modular analyzers:
   - Stage 1: `decode`, `png`, `jpeg`, `discovery`
   - Stage 2: `archive` (ZIP/TAR/GZIP), `binary` (ELF/PE), `pdf`, `crypto` (XOR, hash id, frequency), `compare`
   - Stage 3: `document` (HTML/XML/JSON/YAML/CSV/EPUB/Office/RTF), `script`, `network` (PCAP/PCAPNG), `media` (WAV/FLAC/MP3/OGG/MP4), `sqlite`
3. `crates/viewpoint-report` — HTML (self-contained, escaped, no remote assets), Markdown, JSON reports, and safe artifact extraction writer.
4. `crates/viewpoint-store` — SQLite workspace/history database via thin safe `libsqlite3` FFI wrapper (Stage 2).
5. `crates/viewpoint-tui` — Pure-Rust interactive terminal UI (raw mode via `libc` termios + ANSI double-buffered renderer, RAII cleanup, 80x24+ layouts, `NO_COLOR`).
6. `crates/viewpoint-cli` — `viewpoint` binary implementing the exact CLI contract in `SPEC.md`.

## Stages
- **Stage 1 (Core & Must-Finish):** Engine loop, identification, hashes, strings, entropy, decoding, discovery, recursive extraction, PNG & JPEG, findings, reports (`--out`), `--deep`, CLI `<path>`, and TUI (home, browser, overview, findings, hex).
- **Stage 2:** SQLite workspaces & history, ELF & PE, ZIP/TAR/GZIP, PDF, XOR & hash identification, all TUI tabs, compare (`<a> <b>`), `doctor`.
- **Stage 3:** Remaining format analyzers (scripts, network, media, docs, SQLite), benchmarks, adversarial fuzz-style tests, polish.

## Safety & Limits
- Default mode: max depth 6, max artifacts 128, max single artifact 64 MiB, max total extracted 128 MiB, max decode chain 5, bounded time budget derived from cores/memory.
- Deep mode: max depth 12, max artifacts 512, max single artifact 128 MiB, max total extracted 512 MiB, max decode chain 10, larger time budget.
- Every parser checks bounds before allocating, handles empty/truncated/malformed inputs cleanly without panicking, and returns typed errors.
- No extracted/analyzed file is ever executed. Originals are opened read-only.
