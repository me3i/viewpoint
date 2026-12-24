# VIEWPOINT Known Issues & Limitations

## Resolved
- **Odd-aligned UTF-16 string detection:** Fixed in `crates/viewpoint-core/src/strings.rs`.
- **False-positive signature carving inside ELF `.rodata`:** Fixed in `crates/viewpoint-analyzers/src/discovery.rs`.
- **Hand-written hashes, SQLite FFI, CLI parser, and TUI:** Replaced with `sha2`/`md-5`/`sha1`/`sha3`/`blake2`/`blake3`/`hmac`, `rusqlite`, `clap`, and `ratatui` + `crossterm`. Zero `unsafe` blocks remain in application crates.
- **SQLite `record()` returning `0` / unused `notes` table / basename-only hash check:** Fixed in `viewpoint-store` (`last_insert_rowid()`, `add_note`/`list_notes`, `check_changed_by_path`).
- **TUI `PageUp`/`PageDown` stray `~`, root-only Hex view, footer truncation at 80x24, cursor restore, tab reset on deep toggle:** Fixed via `ratatui` + `crossterm` migration and live PTY verification.
- **Silent 64-file directory scan cap:** `viewpoint-cli` now prints a note when a directory exceeds 64 files.
- **Missing tests for script, network, SQLite, TAR, GZIP, PE, LSB, zip bomb, large/hostile inputs:** Added in `crates/viewpoint-analyzers/tests/coverage.rs`.
- **Stage 1–2 gaps (repeating-key XOR, SHA-3, BLAKE2/3, HMAC, TUI Workspaces/History screens):** Implemented and tested.

## Still Open / Broken (Not Yet Fixed)
### Functional Bugs From 2026-12-24 Audit
- `decode.rs`: `decode_escapes` casts raw UTF-8 bytes `as char` (Latin-1 mojibake on multibyte text); `decode_url_percent` ignores single `%XX` escapes; bounded decompressors drop partial output on overflow.
- `archive.rs`: ZIP parser only walks local headers, ignoring Central Directory and data descriptors (`flags & 0x08`).
- `binary.rs`: ELF32 section headers are not parsed (guarded by `is_64`).
- `jpeg.rs`: SOS scan uses naive `FF D9` byte scan.
- `pdf.rs`: Blindly tries zlib on every `stream..endstream` without checking `/FlateDecode`.
- `crypto.rs`: Doc comment mentions JWT detection, which is not implemented; hash ID only matches whole-buffer tokens; XOR search skips buffers whose first 256 bytes are mostly printable UTF-8 (so ASCII-keyed XOR ciphertexts that stay printable are skipped).
- `discovery.rs`: Only `png` and `pdf` detect end markers; other formats carve up to 8 MiB.
- `engine.rs`: Duplicate children emitted in the same pass are not deduplicated against the queue before pushing.
- `cli/src/main.rs`: `run_compare` ignores `--out <dir>` (only handles `--out -`); no SIGINT handler for documented exit code `130`.
- `tui`: `ratatui`/`crossterm` sends DSR `\x1b[6n` on startup, which requires a real terminal emulator responding with `\x1b[row;colR`.

### Missing Test Coverage (Remaining)
- Zero unit tests in `engine.rs` (only exercised indirectly via `coverage.rs`).
- Base64URL/Base32/binary/URL/HTML/Unicode/Morse/ROT47/Caesar/zlib/gzip decoding, PNG metadata chunks (`zTXt`, `iTXt`, `pHYs`, `tIME`, `iCCP`, `eXIf`, CRC mismatch), JPEG EXIF/GPS/XMP/ICC/IPTC/SOF, PEM keys, `render_json`/`render_markdown`/`render_html`/`write_bundle`, and UTF-16BE/odd-aligned strings.

### Deferred to Stage 3
- Full parsers for media containers, Office/EPUB archives, PCAPNG, Mach-O/WASM, and full TCP stream reassembly.
