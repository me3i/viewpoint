# VIEWPOINT Progress

## Current Stage
Stages 1 & 2 complete; core Stage 3 analyzers implemented and verified.

## Done
- **Foundation:** Copied `VIEWPOINT-START.md` to `SPEC.md`, wrote `AGENTS.md`, initialized git repository with `.gitignore`, created all tracking docs.
- **Stage 1 (`viewpoint-core`, `viewpoint-analyzers`, `viewpoint-report`, `viewpoint-tui`, `viewpoint-cli`):**
  - Core models, `Analyzer` trait & registry, resource limits (`default` and `--deep`), pure-Rust CRC32/MD5/SHA-1/SHA-256/SHA-512 verified against official vectors.
  - Shannon entropy & bounded 128-block entropy map.
  - ASCII & UTF-16LE/BE (even & odd aligned) string extraction and indicator detection (URL, email, IPv4, Unix/Windows paths, secret hints, flag patterns).
  - Universal identification with magic bytes, shebangs, extension mismatch, and polyglot detection.
  - Recursive investigation engine with SHA-256 cycle detection, depth/artifact/byte/time budgets, deduplication, and ranked findings.
  - Analyzers: `decode` (Base64, Base64URL, Base32, hex, binary, URL, HTML entities, Unicode/JSON escapes, Morse, ROT13, ROT47/Caesar in `--deep`, bounded zlib/gzip), `png` (chunks, CRCs, metadata, tEXt/zTXt/iTXt/pHYs/tIME/iCCP/eXIf, trailing data, LSB/bit planes), `jpeg` (segments, SOF, JFIF, EXIF/GPS/thumbnail, XMP, ICC, IPTC, COM, trailing data), `discovery` (header-validated embedded signature carving).
  - Reports: JSON, Markdown, strictly escaped self-contained HTML (CSP `default-src 'none'`, zero remote assets), and traversal-proof extracted artifact writer.
  - TUI: pure-Rust raw-mode terminal UI with RAII restore, Home, File Browser, and all 8 investigation tabs (`OVERVIEW`, `STRUCTURE`, `METADATA`, `CONTENTS`, `DECODE`, `FINDINGS`, `HEX`, `REPORT`), search, scrolling, offset jump from findings into hex, deep toggle, `NO_COLOR`.
  - CLI: `viewpoint`, `<path>`, `<a> <b>`, `--deep`, `--out <dir|->`, `-` stdin, `doctor`, `--help`, `--version`.
- **Stage 2:**
  - `viewpoint-store`: SQLite workspace & history store via thin safe `libsqlite3` FFI wrapper with parameterized binds, RAII handles, and SHA-256 change detection.
  - `archive`: ZIP (bounded extraction, encryption flag, zip-bomb ratio check, path traversal check), TAR (POSIX ustar, traversal check), GZIP header metadata.
  - `binary`: ELF32/ELF64 & PE/COFF parser (headers, sections, RWX flags, high-entropy packing heuristics, PE overlay extraction).
  - `pdf`: header, object count, `/JavaScript`/`/JS`/`/OpenAction`/`/AA`/`/Launch`/`/EmbeddedFile`/`/URI`/`/Encrypt`, bounded FlateDecode stream inflation.
  - `crypto`: hash string ID, PEM private key detection, `--deep` single-byte XOR candidate search.
  - `doctor` enhanced with SQLite store status.
- **Stage 3 (subset implemented):**
  - `script`: static-only script/HTML security pattern analysis.
  - `network`: PCAP header & packet inventory + plaintext credential marker scan.
  - `sqlite`: read-only SQLite 3 header metadata inspection.
- **Real-world fix caught by dogfooding:** Tightened `discovery` validation for `sqlite`, `gif`, `7z`, `xz` and prevented recursive re-carving inside `.carved_*` slices, eliminating false-positive cascades on the 3.9 MB `viewpoint` release ELF binary (979 ms -> 72 ms).

## Verification
- `cargo fmt --all -- --check`: PASS (0 diffs)
- `cargo clippy --all-targets --offline -- -D warnings`: PASS (0 warnings)
- `cargo test --offline`: PASS (30 passed, 0 failed)
- `cargo build --release --offline`: PASS
- Real CLI exercised on `doctor`, stdin Base64 (`--deep`, `--out -`), `README.md SPEC.md` compare, `--out <dir>` bundle export, and `./target/release/viewpoint` self-inspection.

## Next / Remaining Stage 3 Depth
- Expand additional image/media/archive/document parsers (BMP/TIFF/WebP/GIF/SVG, BZIP2/XZ/Zstd/7z, Office OOXML/EPUB/JSON/YAML/CSV, WAV/MP3/FLAC/OGG/MP4, Mach-O/WASM).
- Expand TCP stream reconstruction in `network.rs` and repeating-key XOR in `crypto.rs`.
- Add dedicated Criterion/integration benchmark suite and interactive TUI history/workspace browser screen.

## How to Resume
Read `AGENTS.md`, `docs/PLAN.md`, and this file. Run `cargo test --offline` to confirm the clean 30-test baseline.
