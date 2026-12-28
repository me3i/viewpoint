# What VIEWPOINT Can Scan

Generated from the single capability registry in `crates/viewpoint-core/src/capabilities.rs`.
VIEWPOINT runs on Linux only and scans files made on any system, completely offline.

Support levels:
- `FULL` — full static analysis and safe extraction for this format.
- `PARTIAL` — useful static inspection with noted limitations.
- `IDENTIFY ONLY` — recognized by signature or extension; deep parsing is not implemented.

## Images

| Format | Support | Notes |
|---|---|---|
| PNG | `FULL` | Chunks, metadata, zlib text, ICC/EXIF, CRC checks, and LSB extraction. |
| JPEG | `FULL` | Segments, EXIF, XMP, comments, unusual APP3-APP15 extraction, DQT quality estimate, baseline DCT stats/PoV chi-square, JSteg LSB probe, scan framing, and trailing data. |
| GIF | `FULL` | Header, comments, and trailing data carving. |
| BMP | `FULL` | Header, LSB extraction, and trailing data. |
| TIFF | `FULL` | Header, byte order, and LSB extraction. |
| WebP | `FULL` | RIFF/WebP chunks and trailing data. |
| AVIF / HEIC | `PARTIAL` | Container boxes and trailing data; no pixel decoding. |
| ICO / PSD | `PARTIAL` | Header and icon entries only; no image or layer decoding. |
| SVG | `PARTIAL` | Scanned as XML/script text; no rendering. |
| RAW | `IDENTIFY ONLY` | Camera RAW decoding is not implemented. |

## Documents

| Format | Support | Notes |
|---|---|---|
| PDF | `FULL` | Structure, FlateDecode streams, JS/OpenAction/AA, and embedded files. |
| Office (DOC/XLS/PPT, DOCX, XLSX, PPTX, ODT, EPUB) | `PARTIAL` | Metadata, text preview, external links, OOXML/OLE parsing, and VBA macro extraction (including compressed PowerPoint ExOleObjStg) verified on external DOC/XLS/PPT samples; XLM macro sheets and encrypted/DRM documents are not decoded. |
| JSON / XML / HTML | `FULL` | Structural parsing and embedded content inspection. |
| SQLite 3 | `PARTIAL` | Header metadata only; table rows are not dumped. |
| RTF / Markdown / YAML / CSV | `IDENTIFY ONLY` | Generic text fallback only. |

## Email

| Format | Support | Notes |
|---|---|---|
| EML | `FULL` | Headers, Reply-To mismatch, URLs, mismatched link text, and recursive attachment scanning. |

## Archives

| Format | Support | Notes |
|---|---|---|
| ZIP | `FULL` | Central directory, data descriptors, bounded extraction, and recursive scanning. |
| TAR | `FULL` | Bounded entry extraction and recursive scanning. |
| GZIP | `FULL` | Bounded decompression and recursive scanning. |
| BZIP2 | `FULL` | Bounded decompression with CRC32 and bomb guard. |
| XZ | `FULL` | Bounded decompression with CRC32 and bomb guard. |
| Zstandard (Zstd) | `FULL` | Bounded decompression with checksum and bomb guard. |
| 7z | `PARTIAL` | Bounded extraction (Copy/LZMA/LZMA2/Deflate/BZIP2) and encryption detection; encrypted/PPMd/BCJ2 streams not extracted. |
| CAB | `FULL` | Bounded extraction (MSZIP/LZX/None) and traversal checks. |
| RAR (RAR4/RAR5) | `IDENTIFY ONLY` | Signature only; proprietary format has no pure-Rust decoder. |

## Programs

| Format | Support | Notes |
|---|---|---|
| ELF (32/64) | `PARTIAL` | Headers, sections, RWX segments, and entropy; ELF64 proven on real system binary, ELF32 not yet verified on an external sample. |
| PE / COFF | `FULL` | Headers, sections, RWX, entropy, and overlay extraction. |
| Mach-O (thin & fat 32/64) | `PARTIAL` | Load commands, segments, dylibs, UUID, and signature presence; no disassembly. |
| WebAssembly (WASM) | `PARTIAL` | Sections, imports, exports, and custom sections; no disassembly. |
| Java .class | `PARTIAL` | Version, JDK mapping, and constant pool count; no bytecode disassembly. |
| JAR | `PARTIAL` | Scanned as ZIP archive; no manifest parser. |
| Windows .lnk | `FULL` | Parses shortcut target, working dir, window state, and arguments; recursively analyzes arguments. |

## Network captures

| Format | Support | Notes |
|---|---|---|
| PCAP | `FULL` | L2-L4 parsing, TCP reassembly, DNS, HTTP/1.x, TLS metadata, and credential hints. |
| PCAPNG | `FULL` | Block parsing, TCP reassembly, DNS, HTTP/1.x, TLS metadata, and credential hints. |

## Media

| Format | Support | Notes |
|---|---|---|
| WAV / AVI | `PARTIAL` | RIFF chunks, trailing data, and WAV PCM forensics (LSB probe, DTMF, Morse, ASCII spectrogram extraction); AVI not yet verified on an external sample. |
| FLAC / OGG / MP3 | `PARTIAL` | Headers, ID3/Vorbis metadata, and framing; no audio decoding. |
| MP4 / MOV / M4A | `PARTIAL` | ISOBMFF boxes and trailing data; no video or audio decoding. |
| MKV / WebM | `PARTIAL` | EBML container structure; no video or audio decoding. |

## Scripts

| Format | Support | Notes |
|---|---|---|
| Shell / Python / JavaScript / PowerShell | `FULL` | Static pattern hints, PowerShell/JS/shell unmasking into child artifacts, and download-and-run warnings. |
