# VIEWPOINT Progress

## Current Stage
Audit and hardening of Stages 1–2 complete (zero `unsafe` in application crates, mature crates adopted, live PTY verified, 44 tests passing).

## Done
- **Fresh Reviewer Audit (`9e3c74f`):** Checked every `yes`, `partial`, and `complete` claim against code and tests; corrected overstated claims in `docs/`.
- **Mature Crate Migration (`9cb7bfc`):**
  - Replaced hand-written MD5/SHA-1/SHA-256/SHA-512 with `md-5`, `sha1`, `sha2` (streaming digests).
  - Replaced raw `libsqlite3` FFI with `rusqlite` (zero `unsafe`, fixed `record()` to return `last_insert_rowid()`, added `add_note`/`list_notes`, added `check_changed_by_path()`).
  - Replaced hand-written CLI parser with `clap` derive parser (plus unit tests for CLI contract).
  - Replaced hand-written `termios`/ANSI renderer with `ratatui` + `crossterm` (zero `unsafe`, added `TestBackend` rendering tests).
- **Live PTY Verification & Fixes (`1263beb`):** Exercised the real `viewpoint` binary in an 80x24 Python PTY (Home, Browser, navigation, escape sequences, Investigation tabs, search, resize, exit code `0`, alternate screen exit). Fixed tab reset on deep toggle, footer truncation of `[q]` at 80x24, and cursor restoration on exit.
- **Missing Coverage Tests (`33cd082`):** Added `crates/viewpoint-analyzers/tests/coverage.rs` covering `script`, `network` (PCAP + creds + truncated), `sqlite` (4096 & 65536 page size + truncated), `tar` (extract + traversal + bad octal), `gzip` header metadata, `pe` (header + RWX + overlay + hostile `e_lfanew`), `png` LSB plane 0 extraction, `zip bomb` + encrypted flag, 10 MiB large input, and hostile/truncated magic-only inputs.
- **Stage 1–2 Gaps (`1b55834`):** Added `SHA3-256`, `BLAKE2b-256`, `BLAKE3`, `HMAC-SHA256` (all verified against official/RFC vectors), deep repeating-key XOR recovery, and TUI `Workspaces` (`[w]`) and `History` (`[y]`) screens backed by `viewpoint-store`.

## Known Open Bugs & Deferred Work
See `docs/ISSUES.md` for remaining audit findings not yet fixed (e.g. `decode_escapes` UTF-8 handling, `decode_url_percent` single `%XX`, ZIP Central Directory/data-descriptors, ELF32 section parsing, naive JPEG SOS `FF D9` scan, blind PDF stream zlib, PCAPNG parsing, `run_compare --out <dir>`, SIGINT exit code `130`, and Stage 3 parsers).

## Verification
- `cargo fmt --all -- --check`: PASS
- `cargo clippy --all-targets --offline -- -D warnings`: PASS (0 warnings)
- `cargo test --offline`: PASS (44 passed, 0 failed)
- `cargo build --release --offline`: running/verified below
