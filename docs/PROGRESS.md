# VIEWPOINT Progress

## Current Stage
VIEWPOINT v2 complete — redesigned beginner-friendly CLI and TUI preserving the existing calm Ratatui/Crossterm layout, with width-aware ASCII banner + eye logo + `GOD'S EYE`, blush pink `#F4A7B9` theme with 256/16 color fallbacks, `NO_COLOR`/pipe support, non-color symbols `[!!] [!] [i] [ok]`, evidence-based verdicts (`DANGEROUS`, `SUSPICIOUS`, `NO THREATS FOUND`), plain-English finding explanations + next steps, `WORD{...}` flag detection (avoiding ordinary code/JSON), TUI `?` help overlay, cross-artifact `/` search, and `e` export.

## Done
- **VIEWPOINT v2 (`viewpoint-core::brand`, `viewpoint-core::verdict`, `strings.rs`, `viewpoint-cli`, `viewpoint-tui`):**
  - Width-aware ASCII banner with eye logo and `GOD'S EYE` (`Full` >= 76, `Compact` 48..76, `Plain` < 48).
  - Blush pink `#F4A7B9` palette (TrueColor -> xterm-256 index `217` -> 16-color `LightMagenta` -> `None` for `NO_COLOR`/pipes/dumb term).
  - Evidence-based verdicts (`DANGEROUS`, `SUSPICIOUS`, `NO THREATS FOUND`) with explicit "not an antivirus" disclaimer; never says "safe". Flags or hidden data alone never trigger `DANGEROUS`.
  - Beginner-friendly report order: Verdict -> What is this? -> Flags Found box -> What is inside? -> Next steps -> Findings (one plain sentence + `Next:`) -> Could not open/limits -> Technical details (hashes moved lower).
  - Smart `WORD{...}` flag matching (`CTFlearn{...}`, `picoCTF{...}`, `FLAG{...}`, etc.) rejecting ordinary code, CSS, LaTeX, and JSON.
  - TUI v2: `?` help screen with symbol legend, `/` search across all artifacts, `e` export of selected artifact bytes or full report bundle. No new CLI flags added.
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
