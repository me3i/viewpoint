# VIEWPOINT Capabilities Matrix

Legend: `yes` = implemented & tested, `partial` = subset implemented, `planned` = scheduled, `no` = not implemented.

| Category | Format | Identify | Parse | Extract | Decode | Stage |
|---|---|---|---|---|---|---|
| Core | Hashes (CRC32, MD5, SHA-1, SHA-256, SHA-512) | yes | n/a | n/a | n/a | 1 |
| Core | Entropy & entropy map | n/a | yes | n/a | n/a | 1 |
| Core | Strings & indicators (URL, IP, email, path, secret hints) | n/a | yes | yes | n/a | 1 |
| Core | Recursive engine loop & cycle detection | n/a | n/a | yes | yes | 1 |
| Image | PNG | yes | yes | yes (trailing, text, LSB) | yes (zlib) | 1 |
| Image | JPEG | yes | yes | yes (trailing, EXIF thumb) | n/a | 1 |
| Image | GIF, BMP, TIFF, WebP, ICO, SVG, PSD, AVIF, HEIC | planned | planned | planned | n/a | 3 |
| Decode | Base64, Base64URL, Base32, Base16/Hex, Binary, URL, HTML, Unicode/JSON escapes, ROT13, ROT47, Caesar, Morse, Zlib/Deflate/Gzip | n/a | yes | yes | yes | 1 |
| Discovery | Embedded signature carving (PNG, JPEG, GIF, PDF, ZIP, GZIP, TAR, ELF, PE, SQLite, etc.) | yes | n/a | yes | n/a | 1 |
| Archive | ZIP, TAR, GZIP | planned | planned | planned | planned | 2 |
| Archive | BZIP2, XZ, Zstd, 7z, RAR, CAB | planned | planned | planned | planned | 3 |
| Binary | ELF, PE | planned | planned | planned | n/a | 2 |
| Binary | Mach-O, WASM, Java class | planned | planned | planned | n/a | 3 |
| Document | PDF | planned | planned | planned | planned | 2 |
| Document | HTML, XML, JSON, YAML, CSV, RTF, Markdown, TXT, Office, EPUB | planned | planned | planned | planned | 3 |
| Crypto | Hash ID, frequency analysis, single/repeating XOR | planned | planned | planned | planned | 2 |
| Network | PCAP, PCAPNG | planned | planned | planned | n/a | 3 |
| Media | WAV, MP3, FLAC, OGG, MP4, MKV, AVI, MOV, WebM | planned | planned | planned | n/a | 3 |
| Data | SQLite | planned | planned | n/a | n/a | 3 |
| Code | Static script analysis | planned | planned | planned | n/a | 3 |
| Storage | SQLite workspaces & history | n/a | planned | n/a | n/a | 2 |
| Reports | JSON, Markdown, HTML | n/a | n/a | yes | n/a | 1 |
| TUI | Home, Browser, Overview, Findings, Hex | n/a | n/a | n/a | n/a | 1 |
| TUI | Structure, Metadata, Contents, Decode, Report, Tree, Workspaces, History | n/a | n/a | n/a | n/a | 2 |
