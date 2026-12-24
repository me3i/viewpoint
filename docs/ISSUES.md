# VIEWPOINT Known Issues & Limitations

## Resolved
- **Odd-aligned UTF-16 string detection:** Fixed in `crates/viewpoint-core/src/strings.rs` by advancing by 1 byte instead of 2 when no UTF-16 run matched. (Needs direct unit test.)
- **False-positive signature carving inside ELF `.rodata`:** Fixed in `crates/viewpoint-analyzers/src/discovery.rs` by adding structural header validation for `sqlite`, `gif`, `7z`, and `xz`, and skipping recursive carving inside `.carved_*` slices.

## Open Bugs & Gaps (from 2026-12-24 Audit)
### To Replace With Mature Crates
- Hand-written hash functions in `viewpoint-core/src/hash.rs` (also non-streaming: copies full file into `Vec<u8>` per hash).
- Hand-written raw-mode `termios`/ANSI renderer in `viewpoint-tui` (also `PageUp`/`PageDown` fails to consume trailing `~`, and `Hex` tab only shows root artifact).
- Hand-written CLI argument parser in `viewpoint-cli/src/main.rs`.
- Hand-written `libsqlite3` FFI wrapper in `viewpoint-store/src/lib.rs` (also `record()` returns hardcoded `Ok(0)`, `notes` table is unused, `check_changed()` keys on basename instead of full path).

### Functional Bugs Found by Audit
- `decode.rs`: `decode_escapes` casts raw UTF-8 bytes `as char` (Latin-1 mojibake on multibyte text); `decode_url_percent` ignores single `%XX` escapes; bounded decompressors drop partial output on overflow.
- `archive.rs`: ZIP parser only walks local headers, ignoring Central Directory and data descriptors (`flags & 0x08`).
- `binary.rs`: ELF32 section headers are not parsed (guarded by `is_64`).
- `jpeg.rs`: SOS scan uses naive `FF D9` byte scan.
- `pdf.rs`: Blindly tries zlib on every `stream..endstream` without checking `/FlateDecode`.
- `crypto.rs`: Doc comment mentions JWT detection, which is not implemented; hash ID only matches whole-buffer tokens.
- `discovery.rs`: Only `png` and `pdf` detect end markers; other formats carve up to 8 MiB.
- `engine.rs`: Duplicate children emitted in the same pass are not deduplicated against the queue before pushing.
- `cli/src/main.rs`: `run_compare` ignores `--out <dir>` (only handles `--out -`); no SIGINT handler for documented exit code `130`; `run_directory` caps at 64 files silently.

### Missing Test Coverage
- Zero tests in `engine.rs`, `network.rs`, `sqlite.rs`, `script.rs`, `viewpoint-cli`.
- Missing tests for TAR, GZIP, PE, ELF32/sections/RWX, LSB, zip bomb, large/hostile inputs, Base64URL/Base32/binary/URL/HTML/Unicode/Morse/ROT47/Caesar/zlib/gzip decoding, PNG metadata chunks, JPEG EXIF/XMP/COM, PEM keys, report rendering/bundle writing, and TUI browser/tabs/search/jump.
- Live PTY testing of the TUI has not been run yet.

### Deferred to Stage 3
- Full parsers for media containers, Office/EPUB archives, PCAPNG, Mach-O/WASM, and full TCP stream reassembly.
