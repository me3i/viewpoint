# VIEWPOINT Progress

## Current Stage
Auditing and fixing Stages 1–2 foundation before adding Stage 3 formats.

## Done
- **Foundation:** Copied `VIEWPOINT-START.md` to `SPEC.md`, wrote `AGENTS.md`, initialized git repository with `.gitignore`, created all tracking docs.
- **Stage 1–2 baseline (30 tests passing):**
  - Core models, `Analyzer` trait & registry, resource limits (`default` and `--deep`), hashes (CRC32, MD5, SHA-1, SHA-256, SHA-512), entropy & bounded 128-block map, ASCII & UTF-16LE/BE strings/indicators, universal identification, recursive investigation engine with SHA-256 cycle detection.
  - Analyzers implemented: `decode`, `png`, `jpeg`, `discovery`, `archive`, `binary`, `pdf`, `crypto`, `script`, `network`, `sqlite`.
  - Reports: JSON, Markdown, escaped self-contained HTML (CSP `default-src 'none'`), and traversal-proof extracted artifact writer.
  - TUI: Home, Browser, and 8 investigation tabs (`OVERVIEW`, `STRUCTURE`, `METADATA`, `CONTENTS`, `DECODE`, `FINDINGS`, `HEX`, `REPORT`).
  - CLI: `viewpoint`, `<path>`, `<a> <b>`, `--deep`, `--out <dir|->`, `-` stdin, `doctor`, `--help`, `--version`.
  - Store: `viewpoint-store` SQLite history database.
- **Fresh Reviewer Audit (2026-12-24):**
  - Confirmed zero `todo!()`, zero `unimplemented!()`, zero `unwrap()`/`expect()` outside `#[cfg(test)]`.
  - Corrected overstated `yes`/`partial`/`complete` claims in `CAPABILITIES.md`, `PLAN.md`, `DECISIONS.md`, `ISSUES.md`, and this file.
  - Cataloged exact bugs and untested areas (see `docs/ISSUES.md`).

## In Progress
- Replacing hand-written hashes, TUI, CLI parser, and SQLite FFI with `sha2`, `ratatui` + `crossterm`, `clap`, and `rusqlite`.
- Real PTY testing of the TUI.
- Adding missing tests for script, network, SQLite, TAR, GZIP, PE, LSB, zip bomb, large and hostile inputs.
- Finishing Stage 1–2 gaps: repeating-key XOR, SHA-3, BLAKE2/3, HMAC, workspace & history TUI screens.

## Known Baseline Verification
- `cargo test --offline`: PASS (30 passed, 0 failed)

## How to Resume
Read `AGENTS.md`, `docs/PLAN.md`, `docs/ISSUES.md`, and this file. Run `cargo test --offline` to confirm the clean baseline.
