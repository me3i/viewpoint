# VIEWPOINT Capabilities Matrix

Legend: `yes` = implemented & directly tested, `partial` = subset implemented or only partially tested, `header` = header/structure/CRC parsed (decompression requires an offline codec crate not in cache), `no` = not implemented.

*Audited against source code, `SPEC.md`, and live binary/tests (2026-12-24).*

| Category | Format | Identify | Parse | Extract | Decode | Stage |
|---|---|---|---|---|---|---|
| Core | Hashes (CRC32, MD5, SHA-1, SHA-256, SHA-512, SHA3-256, BLAKE2b-256, BLAKE3, HMAC-SHA256) | yes | n/a | n/a | n/a | 1–2 |
| Core | Entropy & entropy profile | n/a | yes | n/a | n/a | 1 |
| Core | Strings (ASCII, UTF-16LE/BE, odd-aligned; 8 MiB / 32 MiB `--deep`) & indicators | n/a | yes | yes | n/a | 1 |
| Core | Recursive engine loop, dedup, SHA-256 cycle detection | n/a | n/a | yes | yes | 1 |
| Image | PNG | yes | yes (zTXt/iTXt/pHYs/tIME/CRC) | yes (iCCP/eXIf/LSB plane 0) | yes (zlib) | 1 |
| Image | JPEG | yes | yes (SOF/SOS byte-stuffing/RST/EXIF/XMP/COM) | yes (trailing/COM/XMP) | n/a | 1 |
| Image | GIF, BMP, TIFF, WebP | yes | yes | yes (comments, trailing 8 MiB/32 MiB `--deep`, BMP/TIFF LSB) | n/a | 3 |
| Image | ICO, PSD | yes | yes (icon entries/dimensions, PSD header) | n/a | n/a | 3 |
| Image | AVIF, HEIC | yes | yes (ISOBMFF box structure via `media`) | yes (trailing) | n/a | 3 |
| Image | SVG | yes | yes (via XML/script analyzers) | n/a | n/a | 3 |
| Image | RAW | no | no | no | no | 3 |
| Decode | Base64, Base64URL, Base32, Hex, Binary, URL, HTML, Unicode/UTF-8 escapes, ROT13, ROT47, Caesar, Morse, Zlib/Deflate/Gzip (8 MiB/32 MiB `--deep`; text 4 MiB/16 MiB `--deep`) | n/a | yes | yes | yes | 1 |
| Discovery | Embedded signature carving (PNG, PDF, ZIP, GZIP, ELF, SQLite, GIF, 7z, XZ; 8 MiB/32 MiB `--deep`) | yes | n/a | yes (bounded end markers) | n/a | 1 |
| Archive | ZIP | yes | yes (Central Directory, data descriptors, fallback) | yes (bounded 8 MiB/32 MiB `--deep`) | yes | 2 |
| Archive | TAR, GZIP | yes | yes | yes (bounded 8 MiB/32 MiB `--deep`) | yes | 2 |
| Archive | Zstandard (Zstd) | yes | yes (frames/blocks/dict/checksum) | yes (bounded, 8 MiB/32 MiB `--deep`, 16 MiB window, 100x ratio) | yes (`ruzstd` + Raw/RLE) | 3 |
| Archive | BZIP2 | yes | yes (block size, block/EOS magic, CRC32) | yes (bounded, 8 MiB/32 MiB `--deep`, 100x ratio) | yes (`bzip2-rs`) | 3 |
| Archive | XZ | yes | yes (header/footer CRC32, flags, index) | yes (bounded, 8 MiB/32 MiB `--deep`, 100x ratio) | yes (`lzma-rs`) | 3 |
| Archive | 7z | yes | yes (start/next CRC32, 7zAES flag, UTF-16LE names) | yes (bounded, 8 MiB/32 MiB `--deep`, 64 MiB mem, 256 entries, traversal check) | yes (`sevenz-rust2`) | 3 |
| Archive | CAB | yes | yes (version/folders/files/flags) | yes (bounded, 8 MiB/32 MiB `--deep`, 256 entries, traversal check) | yes (`cab`, MSZIP/LZX/None) | 3 |
| Archive | RAR | yes | header (RAR4/5 sig) | no | no (proprietary; no safe pure-Rust unrar crate) | 3 |
| Binary | ELF32 / ELF64, PE/COFF | yes | yes (sections, RWX, entropy) | yes (PE overlay) | n/a | 2 |
| Binary | Mach-O (thin 32/64 LE/BE & fat/universal 32/64) | yes | yes (load commands, segments, RWX, dylibs, UUID, code sig, FairPlay) | n/a | n/a | 3 |
| Binary | WebAssembly (WASM) | yes | yes (sections, imports, exports, custom, LEB128) | n/a | n/a | 3 |
| Binary | Java `.class` | yes | yes (version, JDK mapping, constant pool count) | n/a | n/a | 3 |
| Binary | JAR | partial (as ZIP) | partial (via ZIP analyzer; no manifest parser) | yes (ZIP entries) | n/a | 3 |
| Document | PDF | yes | yes (`/FlateDecode`, `/OpenAction`, `/AA`, `/JS`) | yes | yes (zlib) | 2 |
| Document | Office (DOCX, XLSX, PPTX, ODT), EPUB | yes | yes (metadata, macros, external rels, manifest) | yes (ZIP entries, text preview) | n/a | 3 |
| Document | JSON (8 MiB/32 MiB `--deep`), XML, HTML | yes | yes | n/a | n/a | 3 |
| Document | RTF, Markdown, YAML, CSV | no | no (generic text fallback only) | n/a | n/a | 3 |
| Crypto | Hash ID, JWT, PEM key, single & repeating-key XOR (`--deep`) | n/a | yes | yes | yes | 2 |
| Network | PCAP, PCAPNG | yes | yes (L2-L4, TCP reassembly, DNS, HTTP/1.x, TLS, creds) | yes (HTTP/multipart) | n/a | 3 |
| Media | WAV, AVI, FLAC, OGG, MP3, MP4, MOV, M4A, MKV, WebM | yes | yes (chunks/boxes/headers/ID3/Vorbis/EBML) | yes (RIFF/ISOBMFF trailing) | n/a | 3 |
| Data | SQLite 3 | yes | yes (header metadata, 64k page size) | n/a | n/a | 3 |
| Code | Static script analysis (shebangs, exec/eval/shell/PS hints) | yes | yes (static only) | n/a | n/a | 3 |
| Storage | SQLite workspaces & history (`viewpoint-store`) | n/a | yes | yes | n/a | 2 |
| Reports | JSON, Markdown, self-contained HTML | n/a | n/a | yes | n/a | 1 |
| TUI | Home, Browser, Overview, Structure, Metadata, Contents, Decode, Findings, Hex, Report, Workspaces, History | n/a | yes (ratatui+crossterm, 80×24 PTY verified) | n/a | n/a | 1–2 |
