# VIEWPOINT Capabilities Matrix

Legend: `yes` = implemented & tested, `partial` = subset implemented, `planned` = scheduled.

| Category | Format | Identify | Parse | Extract | Decode | Stage |
|---|---|---|---|---|---|---|
| Core | Hashes (CRC32, MD5, SHA-1, SHA-256, SHA-512) | yes | n/a | n/a | n/a | 1 |
| Core | Entropy & entropy map | n/a | yes | n/a | n/a | 1 |
| Core | Strings (ASCII, UTF-16LE/BE) & indicators | n/a | yes | yes | n/a | 1 |
| Core | Recursive engine loop & SHA-256 cycle detection | n/a | n/a | yes | yes | 1 |
| Image | PNG | yes | yes | yes (trailing, text, eXIf, LSB) | yes (zlib) | 1 |
| Image | JPEG | yes | yes | yes (trailing, EXIF thumb, XMP, COM) | n/a | 1 |
| Image | GIF, BMP, TIFF, WebP, AVIF, HEIC, ICO, SVG, PSD | yes | planned | planned | n/a | 3 |
| Decode | Base64, Base64URL, Base32, Hex, Binary, URL, HTML, Unicode escapes, ROT13, ROT47, Caesar, Morse, Zlib/Deflate/Gzip | n/a | yes | yes | yes | 1 |
| Discovery | Embedded signature carving (validated PNG, PDF, ZIP, GZIP, ELF, SQLite, GIF, 7z, XZ) | yes | n/a | yes | n/a | 1 |
| Archive | ZIP, TAR, GZIP | yes | yes | yes (bounded, bomb/traversal checks) | yes (deflate/gzip) | 2 |
| Archive | BZIP2, XZ, Zstd, 7z, RAR, CAB | yes | planned | planned | planned | 3 |
| Binary | ELF, PE/COFF | yes | yes | yes (PE overlay) | n/a | 2 |
| Binary | Mach-O, WASM, Java class | yes | planned | planned | n/a | 3 |
| Document | PDF | yes | yes | yes (FlateDecode streams) | yes (zlib) | 2 |
| Document | HTML, XML, JSON, YAML, CSV, RTF, Markdown, TXT, Office, EPUB | yes | partial | planned | planned | 3 |
| Crypto | Hash ID, PEM key detection, single-byte XOR (`--deep`) | n/a | yes | yes | yes | 2 |
| Network | PCAP / PCAPNG | yes | partial | planned | n/a | 3 |
| Media | WAV, MP3, FLAC, OGG, M4A, MP4, MKV, AVI, MOV, WebM | yes | planned | planned | n/a | 3 |
| Data | SQLite 3 | yes | yes (header metadata) | n/a | n/a | 3 |
| Code | Static script analysis (shebangs, exec/eval/shell/PS hints) | yes | partial | n/a | n/a | 3 |
| Storage | SQLite workspaces & history (`viewpoint-store`) | n/a | yes | yes | n/a | 2 |
| Reports | JSON, Markdown, self-contained HTML | n/a | n/a | yes | n/a | 1 |
| TUI | Home, Browser, Overview, Structure, Metadata, Contents, Decode, Findings, Hex, Report | n/a | yes | n/a | n/a | 1–2 |
