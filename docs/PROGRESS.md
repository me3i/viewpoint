# VIEWPOINT Progress

## Current Stage
Stage 1 — Starting workspace and core engine implementation.

## Done
- Read `VIEWPOINT-START.md` in full and copied to `SPEC.md`.
- Created `AGENTS.md` from sections 2, 3, 10, 11, 12.
- Initialized git repository on `main`.
- Verified Rust toolchain (`rustc 1.100.1`, `cargo 1.100.1`), local Cargo crate cache, and `libsqlite3` headers.
- Created initial planning & tracking docs.

## In Progress
- Building Stage 1 crates (`viewpoint-core`, `viewpoint-analyzers`, `viewpoint-report`, `viewpoint-tui`, `viewpoint-cli`).

## Next
1. Implement `viewpoint-core` and unit tests (hashes vs official vectors, entropy, identification, strings, engine loop, limits).
2. Implement `viewpoint-analyzers` Stage 1 (`decode`, `png`, `jpeg`, `discovery`) and tests.
3. Implement `viewpoint-report` (JSON, Markdown, HTML, safe extraction) and tests.
4. Implement `viewpoint-tui` Stage 1 (Home, Browser, Overview, Findings, Hex).
5. Implement `viewpoint-cli` and integration tests.
6. Run Stage 1 verification, real CLI smoke tests, and fresh reviewer audit.
7. Proceed to Stage 2 (`viewpoint-store`, ELF/PE, ZIP/TAR/GZIP, PDF, XOR/hashes, all TUI tabs, compare, doctor).
8. Proceed to Stage 3 (scripts, PCAP/PCAPNG, media, docs, benchmarks, polish).

## How to Resume
Read `AGENTS.md`, `docs/PLAN.md`, and this file. Run `cargo test --offline` to confirm current green state before continuing.
