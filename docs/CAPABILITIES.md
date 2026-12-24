# VIEWPOINT Capabilities Matrix

Legend: `yes` = implemented & directly tested, `partial` = subset implemented or only partially tested, `header` = header/structure/CRC parsed (decompression requires an offline codec crate not in cache), `no` = not implemented.

*Audited against source code and unit/E2E tests (2026-12-24).*

| Category | Format | Identify | Parse | Extract | Decode | Stage |
|---|---|---|---|---|---|---|
| Core | Hashes (CRC32, MD5, SHA-1, SHA-256, SHA-512, SHA3-256, BLAKE2b-256, BLAKE3, HMAC-SHA256) | yes | n/a | n/a | n/a | 1–2 |
| Core | Entropy & entropy profile | n/a | yes | n/a | n/a | 1 |
| Core | Strings (ASCII, UTF-16LE/BE, odd-aligned) & indicators | n/a | yes | yes | n/a | 1 |
| Core | Recursive engine loop, dedup, SHA-256 cycle detection | n/a | n/a | yes | yes | 1 |
| Image | PNG | yes | yes (zTXt/iTXt/pHYs/tIME/CRC) | yes (iCCP/eXIf/LSB plane 0) | yes (zlib) | 1 |
| Image | JPEG | yes | yes (SOF/SOS byte-stuffing/RST/EXIF/XMP/COM) | yes (trailing/COM/XMP) | n/a | 1 |
| Image | GIF, BMP, TIFF, WebP | yes | yes | yes (comments, trailing, BMP/TIFF LSB) | n/a | 3 |
| Image | ICO, PSD | yes | yes (icon entries/dimensions, PSD header) | n/a | n/a | 3 |
| Image | AVIF, HEIC | yes | yes (ISOBMFF box structure via `media`) | yes (trailing) | n/a | 3 |
| Image | SVG | yes | yes (via XML/script analyzers) | n/a | n/a | 3 |
| Decode | Base64, Base64URL, Base32, Hex, Binary, URL, HTML, Unicode/UTF-8 escapes, ROT13, ROT47, Caesar, Morse, Zlib/Deflate/Gzip | n/a | yes | yes | yes | 1 |
| Discovery | Embedded signature carving (PNG, PDF, ZIP, GZIP, ELF, SQLite, GIF, 7z, XZ) | yes | n/a | yes (bounded end markers) | n/a | 1 |
| Archive | ZIP | yes | yes (Central Directory, data descriptors, fallback) | yes (bounded deflate/store) | yes | 2 |
| Archive | TAR, GZIP | yes | yes | yes (bounded) | yes | 2 |
| Archive | Zstandard (Zstd) | yes | yes (frames/blocks/dict/checksum) | yes (Raw & RLE blocks) | partial (FSE/Huffman needs codec crate) | 3 |
| Archive | BZIP2 | yes | header (block size, block/EOS magic, CRC32) | n/a | no (needs bzip2 crate) | 3 |
| Archive | XZ | yes | header (header/footer CRC32, flags, index) | n/a | no (needs xz/lzma crate) | 3 |
| Archive | 7z | yes | header (start/next CRC32, 7zAES flag, UTF-16LE names) | n/a | no (needs 7z/lzma crate) | 3 |
| Archive | RAR, CAB | yes | header (RAR4/5 sig, CAB version/folders/files) | n/a | no (needs codec) | 3 |
| Binary | ELF32 / ELF64, PE/COFF | yes | yes (sections, RWX, entropy) | yes (PE overlay) | n/a | 2 |
| Binary | Mach-O (thin 32/64 LE/BE & fat/universal 32/64) | yes | yes (load commands, segments, RWX, dylibs, UUID, code sig, FairPlay) | n/a | n/a | 3 |
| Binary | WebAssembly (WASM) | yes | yes (sections, imports, exports, custom, LEB128) | n/a | n/a | 3 |
| Binary | Java `.class` | yes | yes (version, JDK mapping, constant pool count) | n/a | n/a | 3 |
| Document | PDF | yes | yes (`/FlateDecode`, `/OpenAction`, `/AA`, `/JS`) | yes | yes (zlib) | 2 |
| Document | Office (DOCX, XLSX, PPTX, ODT), EPUB | yes | yes (metadata, macros, external rels, manifest) | yes (ZIP entries, text preview) | n/a | 3 |
| Document | JSON, XML, HTML | yes | yes | n/a | n/a | 3 |
| Crypto | Hash ID, JWT, PEM key, single & repeating-key XOR (`--deep`) | n/a | yes | yes | yes | 2 |
| Network | PCAP, PCAPNG | yes | yes (L2-L4, TCP reassembly, DNS, HTTP/1.x, TLS, creds) | yes (HTTP/multipart) | n/a | 3 |
| Media | WAV, AVI, FLAC, OGG, MP3, MP4, MOV, M4A, MKV, WebM | yes | yes (chunks/boxes/headers/ID3/Vorbis/EBML) | yes (RIFF/ISOBMFF trailing) | n/a | 3 |
| Data | SQLite 3 | yes | yes (header metadata, 64k page size) | n/a | n/a | 3 |
| Code | Static script analysis (shebangs, exec/eval/shell/PS hints) | yes | yes (static only) | n/a | n/a | 3 |
| Storage | SQLite workspaces & history (`viewpoint-store`) | n/a | yes | yes | n/a | 2 |
| Reports | JSON, Markdown, self-contained HTML | n/a | n/a | yes | n/a | 1 |
| TUI | Home, Browser, Overview, Structure, Metadata, Contents, Decode, Findings, Hex, Report, Workspaces, History | n/a | yes (ratatui+crossterm, 80×24 PTY verified) | n/a | n/a | 1–2 |
