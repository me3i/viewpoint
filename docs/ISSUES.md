# VIEWPOINT Known Issues & Limitations

## Resolved
- **Odd-aligned UTF-16 string detection:** Fixed & directly tested in `strings.rs`.
- **False-positive signature carving inside ELF `.rodata`:** Fixed in `discovery.rs`.
- **Hand-written hashes, SQLite FFI, CLI parser, and TUI:** Replaced with `sha2`/`md-5`/`sha1`/`sha3`/`blake2`/`blake3`/`hmac`, `rusqlite`, `clap`, and `ratatui` + `crossterm`. Zero `unsafe` blocks remain in application crates.
- **SQLite `record()` returning `0` / unused `notes` table / basename-only hash check:** Fixed in `viewpoint-store`.
- **TUI `PageUp`/`PageDown` stray `~`, root-only Hex view, footer truncation at 80x24, cursor restore, tab reset on deep toggle:** Fixed via `ratatui` + `crossterm` migration and live PTY verification.
- **Silent 64-file directory scan cap:** `viewpoint-cli` prints a note when a directory exceeds 64 files.
- **ZIP Central Directory & data descriptors (`flags & 0x08`):** Replaced local-header-only parser with `zip` crate (`zip::ZipArchive`) with bounded extraction and local-header fallback for carved/truncated archives. Tested with deflated Central Directory archive.
- **ELF32 section headers:** Added full ELF32 section header, RWX, and entropy parsing alongside ELF64. Tested.
- **JPEG SOS scan:** Properly skips byte-stuffed `FF 00`, fill bytes `FF FF`, and restart markers `FF D0..=D7`. Tested.
- **PDF FlateDecode streams:** Checks preceding stream dictionary for `/FlateDecode`/`/Fl` before inflating.
- **Discovery carve end markers:** Added end-marker bounds for `zip` (EOCD), `gif` (`0x3B`), and `xz` (`YZ`).
- **Decoding bugs:** Fixed `decode_escapes` UTF-8 mojibake (now iterates UTF-8 chars and emits raw bytes for `\xXX`) and `decode_url_percent` single `%XX` decoding. Added tests for Base64URL, Base32, binary, URL, HTML, UTF-8 escapes, Morse, ROT47, Caesar, and zlib/gzip/deflate.
- **Crypto/XOR gaps:** Implemented JWT detection and embedded hash token scanning; relaxed XOR guard from printable UTF-8 to English-text scoring so ASCII-keyed XOR ciphertexts are recovered. Tested.
- **Engine correlation & noise fixes:** Deduplicates queued children before pushing; suppresses extension mismatch on derived artifacts; suppresses high-entropy findings on normally compressed formats; merges findings sharing `(artifact_id, offset, evidence)`; renders parent/child tree summary (`├──` / `└──`). Tested.
- **CLI summary & safety:** Added escaped decoded text preview (neutralizing ANSI ESC / control chars), flag pattern highlighting (color-aware), `compare --out <dir>`, and `SIGINT` handler (exit code `130`). Tested.
- **Remaining unit tests:** Added tests for `engine.rs`, `viewpoint-report` (`render_json`/`render_markdown`/`render_html`/`write_bundle`), `strings.rs` (UTF-16BE + odd-aligned UTF-16LE), `png.rs` (`zTXt`, `pHYs`, `tIME`, bad CRC), and `jpeg.rs` (SOS byte-stuffing/RST).
- **8 MiB limit silent skips & hardcoded `--deep` caps:** Hostile review found that `strings.rs` (UTF-16), `engine.rs` (hex retention), `decode.rs` (zlib/gzip/text), `discovery.rs` (carving), `archive.rs` (ZIP CD, ZIP local fallback, TAR), `archive_ext.rs` (BZIP2/XZ/Zstd/7z/CAB), `image_ext.rs` (GIF/BMP/WebP trailing), and `document.rs` (JSON) had hardcoded 8 MiB (4 MiB text) caps that `--deep` did not raise and several skipped/truncated silently. All now raise to 32 MiB (16 MiB text) with `--deep` and emit explicit `limit_hit: true` unresolved items with a `--deep` hint when hit in default mode. Verified by `limit_8mib` and `fuzz_hostile` regression tests.

## Remaining Limitations
- `ratatui`/`crossterm` sends DSR `\x1b[6n` on startup, which expects a terminal emulator responding with `\x1b[row;colR`.
- Bounded decompressors in `decode.rs` reject outputs exceeding `max_out` rather than emitting truncated partial streams.
- **RAR** archive extraction remains unsupported because RAR is proprietary and no safe pure-Rust unrar crate is used; RAR4/5 signatures are identified and reported as `unresolved`.
- **Format gaps vs `SPEC.md`:** Dedicated analyzers for **RAW** images, **RTF**, **Markdown**, **YAML**, **CSV**, and **JAR** manifests are not yet implemented.
- **CRACK section notes (v1.7.0):**
  - `sevenz-rust2` in `Cargo.toml` is compiled without the `aes256` feature; `crack::sevenz_crack::decrypt_7z_entries` implements pure-Rust 7zAES decryption directly, while the legacy CLI `archive_ext::extract_encrypted_7z_entries` path still uses `sevenz-rust2`.
  - Legacy Office 97–2003 RC4 (`.doc`/`.xls`) supports password verification only (full legacy stream decryption is not implemented and is reported honestly).
  - PDF R5/R6 passes raw UTF-8 password bytes without full SASLprep normalization (ASCII works; some non-ASCII passwords may not match).
  - Wordlist cross-word deduplication (`WordDeduper`) is capped at `64 MiB` so giant wordlists stay bounded in memory; late duplicates beyond the cap may be re-attempted.
  - Synchronous decryption runs in `App::tick()` on crack success (fast for small/medium files; very large encrypted archives may pause the UI briefly while decrypting).
