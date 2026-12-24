# VIEWPOINT Progress

## Current Stage
Stage 3 complete (all requested groups (4), (5), (6), remaining format headers, release benchmarks, and TUI PTY verification done). Offline codec limitations are honestly documented.

## Done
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
