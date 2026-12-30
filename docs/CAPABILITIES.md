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
| PNG | `FULL` | Chunks, CRC checks, tEXt/zTXt/iTXt, sRGB/gAMA, eXIf (full EXIF/GPS/MakerNote), XML:com.adobe.xmp, ICC, and LSB extraction. |
| JPEG | `FULL` | Segments, full EXIF/ExifIFD/GPS (decimal degrees)/MakerNote/IFD1 thumbnail, XMP, IPTC-NAA, comments, unusual APP3-APP15 extraction, DQT quality estimate, baseline DCT stats/PoV chi-square, JSteg LSB probe, and trailing data. |
| GIF | `FULL` | Header, comments, and trailing data carving. |
| BMP | `FULL` | Header, LSB extraction, and trailing data. |
| TIFF | `FULL` | Header, byte order, full EXIF/ExifIFD/GPS/MakerNote/IFD1 thumbnail, XMP, and LSB extraction. |
| WebP | `FULL` | RIFF/WebP chunks, full EXIF/GPS/MakerNote, XMP, and trailing data. |
| AVIF / HEIC | `PARTIAL` | Container boxes and trailing data; no pixel decoding. |
| ICO / PSD | `PARTIAL` | Header and icon entries only; no image or layer decoding. |
| SVG | `PARTIAL` | Scanned as XML/script text; no rendering. |
| RAW | `IDENTIFY ONLY` | Camera RAW decoding is not implemented. |

## Documents

| Format | Support | Notes |
|---|---|---|
| PDF | `FULL` | Structure, full /Info dictionary (standard/custom keys, UTF-16BE, dates), uncompressed XMP, incremental revisions, FlateDecode streams, JS/OpenAction/AA, and embedded files. |
| Office (DOC/XLS/PPT, DOCX, XLSX, PPTX, ODT, EPUB) | `PARTIAL` | Full OOXML core/app/custom properties, comments/tracked-changes/hidden-sheet flags, ODT meta.xml/user-defined props, EPUB OPF metadata, OLE2 SummaryInformation/DocumentSummaryInformation, text preview, external links, and VBA macro extraction; XLM macro sheets and encrypted/DRM documents are not decoded. |
| JSON / XML / HTML | `FULL` | Structural parsing and embedded content inspection. |
| SQLite 3 | `PARTIAL` | Header metadata plus schema-aware read-only Chrome/Firefox History, places.sqlite, downloads, and Cookies (values redacted/present-only); arbitrary table rows are not dumped. |
| RTF | `FULL` | Bounded RTF parser decoding hex (\'xx) and Unicode (\uN?) escapes, extracting \object/\objdata payloads as child artifacts, flagging \objupdate/\objautlink, and detecting DDE/DDEAUTO fields. |
| Markdown / YAML / CSV | `IDENTIFY ONLY` | Generic text fallback only. |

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

## Disk & filesystem images

| Format | Support | Notes |
|---|---|---|
| ISO9660 (ECMA-119) | `PARTIAL` | Walks primary volume descriptor and directory records with bounded extraction; Rock Ridge/Joliet extensions and El Torito boot images not parsed. |
| FAT12 / FAT16 / FAT32 | `FULL` | Read-only traversal via fatfs with bounded file extraction and recursive scanning. |
| NTFS | `PARTIAL` | Read-only directory/MFT walk via ntfs including named Alternate Data Streams (ADS); deleted record carving and USN journal not parsed. |
| VHD (legacy Virtual PC) | `PARTIAL` | Reads Fixed and Dynamic VHD images via vhd crate and walks embedded MBR/FAT/NTFS/ISO; VHDX and differencing disks not supported. |
| Raw MBR disk image | `PARTIAL` | Parses MBR partition table and walks embedded FAT/NTFS partitions; GPT and ext4/APFS partitions not parsed. |

## Programs

| Format | Support | Notes |
|---|---|---|
| ELF (32/64) | `PARTIAL` | Headers, sections, RWX segments, entropy, GNU build-id, ABI tag, interpreter, compiler .comment, and .gnu_debuglink; no disassembly. |
| PE / COFF | `FULL` | Headers, sections, RWX, entropy, COFF build timestamp, PE32/PE32+/linker/subsystem, CodeView RSDS PDB path, VS_VERSION_INFO strings, embedded RT_MANIFEST XML, Authenticode presence, and overlay extraction. |
| Mach-O (thin & fat 32/64) | `PARTIAL` | Load commands, segments, dylibs, UUID, LC_SOURCE_VERSION, LC_BUILD_VERSION, LC_VERSION_MIN_*, and signature presence; no disassembly. |
| WebAssembly (WASM) | `PARTIAL` | Sections, imports, exports, and custom sections; no disassembly. |
| Java .class | `PARTIAL` | Version, JDK mapping, and constant pool count; no bytecode disassembly. |
| JAR | `PARTIAL` | Scanned as ZIP archive; no manifest parser. |
| Android APK | `PARTIAL` | Parses binary AndroidManifest.xml (package, permissions, exported components, debuggable, usesCleartextTraffic) and classes.dex header counts/suspicious API strings; full Dalvik disassembly and signature verification not implemented. |
| Windows .lnk | `FULL` | Parses shortcut target, working dir, window state, and arguments; recursively analyzes arguments. |

## Windows artifacts

| Format | Support | Notes |
|---|---|---|
| Registry hives (REGF) | `PARTIAL` | Parses NTUSER.DAT/SYSTEM/SOFTWARE via notatin for Run/RunOnce, Services, AppInit_DLLs, USBSTOR, and RecentDocs with key path and offset; transaction logs and deleted-key recovery not yet applied. |
| EVTX event logs | `PARTIAL` | Parses .evtx records via evtx crate and surfaces 4624/4625/4688/7045/4103/4104 (with 4104 script block child extraction); damaged-chunk carving not enabled. |
| Prefetch (.pf) | `FULL` | MAM/Xpress-Huffman decompression and SCCA v30/31 via prefetch-core (executable, run count, last run times, volumes, referenced files) plus legacy SCCA v17/23/26 header fallback. |
| Recycle Bin ($I) | `FULL` | Parses $I v1 (544-byte) and v2 metadata files for original path, original size, and deletion timestamp. |
| Memory dumps (crashdump / hibernation / ELF core / raw) | `PARTIAL` | Indicator extraction and carving only; not full process/memory reconstruction (carves PE/ELF/REGF fragments, process-name strings, and IP:port strings). |

## Network captures

| Format | Support | Notes |
|---|---|---|
| PCAP | `FULL` | L2-L4 parsing, TCP reassembly, DNS, HTTP/1.x, TLS metadata, and credential hints. |
| PCAPNG | `FULL` | Block parsing, TCP reassembly, DNS, HTTP/1.x, TLS metadata, and credential hints. |

## Media

| Format | Support | Notes |
|---|---|---|
| WAV / AVI | `PARTIAL` | RIFF chunks, LIST/INFO, embedded id3 chunk, trailing data, and WAV PCM forensics (LSB probe, DTMF, Morse, ASCII spectrogram extraction); AVI not yet verified on an external sample. |
| FLAC / OGG / MP3 | `PARTIAL` | Headers, ID3v2 (T*/W*/COMM/USLT lyrics/APIC cover art), full ID3v1, FLAC Vorbis comments + PICTURE cover art, OGG Vorbis/OpusTags comments, and framing; no audio decoding. |
| MP4 / MOV / M4A | `PARTIAL` | ISOBMFF boxes, mvhd duration, udta GPS (©xyz ISO 6709), meta/ilst atoms, covr cover art, ©lyr lyrics, and trailing data; no video or audio decoding. |
| MKV / WebM | `PARTIAL` | EBML container structure; no video or audio decoding. |

## Crypto & certificates

| Format | Support | Notes |
|---|---|---|
| X.509 certificates (PEM / DER / PE / PDF) | `FULL` | Parses subject, issuer, serial, validity, key algorithm/size, and signature algorithm via x509-parser (standalone PEM/DER, PE Authenticode, PDF /Contents); flags expired, not-yet-valid, self-signed, weak signature (MD2/MD5/SHA-1), and RSA<2048. |
| JWT | `FULL` | Decodes header and claims JSON; flags alg:none as a High finding. |
| OpenSSH public / private keys | `FULL` | Parses key type, cipher/kdf header (openssh-key-v1), RSA bit length, and SHA256 fingerprint matching ssh-keygen -lf. |

## Scripts

| Format | Support | Notes |
|---|---|---|
| Shell / Python / JavaScript / PowerShell | `FULL` | Static pattern hints, PowerShell/JS/shell unmasking into child artifacts, and download-and-run warnings. |
