# VIEWPOINT Capabilities Matrix

Legend: `yes` = implemented & directly tested, `partial` = subset implemented or only partially tested, `untested` = implemented in code but no direct tests yet, `no` = not implemented, `planned` = scheduled.

*Audited against source code and unit tests (2026-12-24).*

| Category | Format | Identify | Parse | Extract | Decode | Stage |
|---|---|---|---|---|---|---|
| Core | Hashes (CRC32, MD5, SHA-1, SHA-256, SHA-512) | yes (non-streaming allocs) | n/a | n/a | n/a | 1 |
| Core | Entropy & entropy map | n/a | yes | n/a | n/a | 1 |
| Core | Strings (ASCII, UTF-16LE/BE) & indicators | n/a | partial (UTF-16BE & odd-align untested) | partial | n/a | 1 |
| Core | Recursive engine loop & SHA-256 cycle detection | n/a | n/a | untested (0 unit tests in `engine.rs`) | untested | 1 |
| Image | PNG | yes | partial (zTXt/iTXt/pHYs/tIME/CRC untested) | partial (iCCP/eXIf raw only; LSB NUL-ASCII only) | partial (zlib untested) | 1 |
| Image | JPEG | yes | partial (EXIF/GPS/XMP/ICC/IPTC/SOF untested; naive SOS `FF D9` scan) | partial (trailing tested; thumb/XMP/COM partial) | n/a | 1 |
| Image | GIF, BMP, TIFF, WebP | yes | yes (headers, dimensions, comments, IFD0, RIFF chunks) | yes (GIF comment/trailing, BMP trailing/LSB plane 0 + B/G/R in `--deep`, TIFF desc/XMP/strip-0 LSB, WebP XMP/EXIF/trailing) | n/a | 3 |
| Image | AVIF, HEIC, ICO, SVG, PSD | untested (magic checks present) | planned | planned | n/a | 3 |
| Decode | Base64, Base64URL, Base32, Hex, Binary, URL, HTML, Unicode escapes, ROT13, ROT47, Caesar, Morse, Zlib/Deflate/Gzip | n/a | partial (only b64, hex, ROT13 tested; URL/escape bugs) | partial | partial | 1 |
| Discovery | Embedded signature carving (PNG, PDF, ZIP, GZIP, ELF, SQLite, GIF, 7z, XZ) | partial | n/a | partial (only PDF tested; only PNG/PDF bounded) | n/a | 1 |
| Archive | ZIP, TAR, GZIP | yes | partial (ZIP ignores CD/data-descriptors; TAR/GZIP untested) | partial (store ZIP tested; deflate/bomb/enc untested) | partial (deflate untested) | 2 |
| Archive | BZIP2, XZ, Zstd, 7z, RAR, CAB | untested (magic checks present) | planned | planned | planned | 3 |
| Binary | ELF, PE/COFF | yes (ELF64) | partial (ELF32 sections skipped; PE untested) | partial (PE overlay untested) | n/a | 2 |
| Binary | Mach-O, WASM, Java class | untested (magic checks present) | planned | planned | n/a | 3 |
| Document | PDF | yes | partial (blind zlib on all streams) | partial (FlateDecode untested) | partial (zlib untested) | 2 |
| Document | Office (DOCX, XLSX, PPTX, ODT), EPUB | yes | yes (metadata, macros, external rels, DDE, manifest/chapters) | yes (text preview & ZIP entries) | n/a | 3 |
| Document | JSON, XML, HTML | yes | yes (`serde_json`, root/elements/XXE, title/forms/scripts/iframes/javascript:) | n/a | n/a | 3 |
| Document | YAML, CSV, RTF, Markdown, TXT | untested (magic checks present) | planned | planned | n/a | 3 |
| Crypto | Hash ID, PEM key detection, single-byte XOR (`--deep`) | n/a | partial (single-token hash ID only; no JWT despite comment; PEM untested) | partial | partial | 2 |
| Network | PCAP / PCAPNG | untested | untested (classic PCAP only; PCAPNG = no) | planned | n/a | 3 |
| Media | WAV, MP3, FLAC, OGG, M4A, MP4, MKV, AVI, MOV, WebM | untested (magic checks present) | planned | planned | n/a | 3 |
| Data | SQLite 3 | yes | untested (header metadata, 0 tests) | n/a | n/a | 3 |
| Code | Static script analysis (shebangs, exec/eval/shell/PS hints) | yes | untested (11 literal checks, 0 tests) | n/a | n/a | 3 |
| Storage | SQLite workspaces & history (`viewpoint-store`) | n/a | partial (`record()` returns 0; `notes` unused; basename collision) | partial | n/a | 2 |
| Reports | JSON, Markdown, self-contained HTML | n/a | n/a | partial (only XSS escape & filename sanitize tested) | n/a | 1 |
| TUI | Home, Browser, Overview, Structure, Metadata, Contents, Decode, Findings, Hex, Report | n/a | partial (only Home & 3 keys tested; Hex root-only; PageUp/Down bug) | n/a | n/a | 1–2 |
