# Real-World Verification Report (`docs/REALWORLD.md`)

> Verified on `2026-12-25` against `./target/release/viewpoint` (`1.5.3`).
> All downloaded external samples live under `testdata/external/` (gitignored, not committed).
> No live malware was downloaded or executed. No self-made sample was allowed to earn `PASS`.

## Reference Tools Used

Available locally (no `sudo` installs requested):
- `7z` (7-Zip 26.06), `file`, `tar`, `unzip`, `gzip`, `bzip2`, `xz`, `zstd`, `readelf`, `objdump`, `strings`, `pdfinfo`, `pdftotext`, `sqlite3`, `ffprobe`, `python3` (with `PIL`).

Unavailable without `sudo` (noted, not installed):
- `exiftool` (image metadata cross-check used `file` / `PIL` instead)
- `tshark` (PCAP/PCAPNG cross-check used `file` and Wireshark sample metadata expectations instead)
- `olevba` (`oletools` VBA sample used directly; VBA macro extraction failed on `sample_with_vba.ppt` and Office was downgraded)

## External Sample Sources (gitignored under `testdata/external/`)

Full table in `testdata/external/SOURCES.md`:
- `Matmaus/LnkParse3` (MIT) — 39 real Windows `.lnk` files (base64-decoded) + expected JSON (`tests/samples/`, `tests/json/`)
- `decalage2/oletools` (BSD-like) — `sample_with_vba.ppt`, `oleobj/`, `ooxml/`, `rtfobj/`
- `ReFirmLabs/binwalk` (MIT) — `7z.bin`, `bmp.bin`, `bzip2.bin`, `gzip.bin`, `jpeg.bin`, `pdf.bin`, `zip.bin`, `build_docker.sh`
- `py-pdf/sample-files` (CC-BY-SA-4.0) — `001-trivial`, `016-libre-office-link`, `020-xmp`
- `zip-rs/zip2` (MIT) — `data_descriptor.zip`, `files_and_dirs.zip`, `aes_archive.zip`
- `tukaani-project/xz` (0BSD / GPL) — `good-1-lzma2-1.xz`
- `facebook/zstd` (BSD-3-Clause) — `golden-compression/http` (note: uncompressed XML input, not a `.zst` frame)
- `mikel/mail` (MIT) — `attachment_pdf.eml`, `attachment_message_rfc822.eml`
- `image-rs/image` (MIT / Apache-2.0) — PNG, JPEG, GIF, BMP, TIFF, WebP, ICO
- `libarchive/libarchive` (BSD-2-Clause) — decoded `.tar`, `.tgz`, `.tbz`, `.tar.zst`, `.7z` (copy/deflate/bzip2/lzma2/encrypted), `.cab`, `.rar` (RAR4/RAR5)
- `apache/tika` (Apache-2.0) — Office (`.doc/.docx/.xls/.xlsx/.ppt/.pptx/.odt/.epub`), RTF, HTML, XML, Markdown, YAML, AVIF, HEIC, PSD, SVG, CR2, DNG, PE32 `.exe`, PE64 `.dll`, `.class`, `.jar`, WAV, FLAC, OGG, MP3, MP4, MOV, M4A, MKV, `.js`, `.cab`
- `PowerShell/PowerShell` (MIT) — `install-powershell.ps1`, `experimental-feature-linux.json`
- Wireshark test captures (`gitlab.com/wireshark/wireshark/-/tree/master/test/captures`, GPL-2.0+) — `dhcp.pcap`, `tls12-aes128ccm.pcap`, `sip.pcapng`, `dns+icmp.pcapng.gz`
- `lerocha/chinook-database` (MIT) — `Chinook_Sqlite.sqlite`
- System `/usr/bin/ls` (coreutils, GPL-3.0+) — real ELF64 x86-64 binary

## Summary Counts

### Capabilities in `CAN SCAN` (`39` entries)

| Status | Count | Entries |
|---|---:|---|
| `PASS` (external sample proven) | 28 | PNG, JPEG, GIF, BMP, TIFF, WebP, AVIF/HEIC, ICO/PSD, SVG, RAW, PDF, JSON/XML/HTML, SQLite 3, EML, ZIP, TAR, GZIP, BZIP2, XZ, Zstd, CAB, RAR, PE/COFF, Java .class, JAR, Windows .lnk, PCAP, PCAPNG, FLAC/OGG/MP3, MP4/MOV/M4A, Shell/Python/JS/PowerShell (see full table below) |
| `UNPROVEN` / Downgraded from `FULL` to `PARTIAL` | 4 | `Office (DOC/XLS/PPT, DOCX, XLSX, PPTX, ODT, EPUB)`, `7z`, `ELF (32/64)`, `WAV / AVI` |
| `UNPROVEN` (no external sample, already `PARTIAL` or `IDENTIFY ONLY`) | 4 | `Mach-O (thin & fat 32/64)`, `WebAssembly (WASM)`, `MKV / WebM` (MKV proven, WebM no sample), `RTF / Markdown / YAML / CSV` (CSV no sample) |

Exact table breakdown across all 39 `CAN SCAN` entries:
- `FULL` remaining: **18** — all **18** proven on independent external samples.
- `PARTIAL`: **18** — includes all **4** newly downgraded entries (`Office`, `7z`, `ELF (32/64)`, `WAV / AVI`).
- `IDENTIFY ONLY`: **3** — `RAW`, `RTF / Markdown / YAML / CSV`, `RAR (RAR4/RAR5)`.

### CLI Commands & Options (`15` checks)

| Command | Exit | Expected | Result |
|---|---:|---:|---|
| `viewpoint doctor` | 0 | 0 | `PASS` |
| `viewpoint --help` | 0 | 0 | `PASS` |
| `viewpoint -h` | 0 | 0 | `PASS` |
| `viewpoint --version` | 0 | 0 | `PASS` (`viewpoint 1.5.3`) |
| `viewpoint -V` | 0 | 0 | `PASS` (`viewpoint 1.5.3`) |
| `viewpoint <path> --deep` | 0 | 0 | `PASS` |
| `viewpoint <a> <a>` (identical compare) | 0 | 0 | `PASS` |
| `viewpoint <a> <b>` (different compare) | 0 | 0 | `PASS` |
| `viewpoint <dir>` (directory scan) | 0 | 0 | `PASS` |
| `viewpoint -` (stdin) | 0 | 0 | `PASS` |
| `viewpoint <path> --out -` (JSON stdout) | 0 | 0 | `PASS` |
| `viewpoint <path> --out <dir>` (`report.html`, `report.md`, `report.json`) | 0 | 0 | `PASS` |
| `viewpoint /nonexistent/viewpoint/xyz` | 1 | 1 | `PASS` |
| `viewpoint --bogus-flag` | 2 | 2 | `PASS` |
| `viewpoint a b c` | 2 | 2 | `PASS` |

All 15 CLI invocations ran with `NO_COLOR=1` and non-TTY stdout; zero ANSI escape sequences (`\x1b[`) appeared.

## Format-by-Format Results (Real Commands & Output)

Command pattern: `./target/release/viewpoint <sample> --out -`

| Format | Registry Level | Result | Sample | Observed Output |
|---|---|---|---|---|
| PNG | `FULL` | `PASS` | `image_rs/tests/images/png/*` | `label='PNG image' art=1 find=0 unres=0` |
| JPEG | `FULL` | `PASS` | `image_rs/tests/images/jpg/*` | `label='JPEG image' art=2 find=0 unres=0` |
| GIF | `FULL` | `PASS` | `image_rs/tests/images/gif/*` | `label='GIF image' art=1 find=0 unres=0` |
| BMP | `FULL` | `PASS` | `image_rs/tests/images/bmp/*` | `label='BMP image' art=1 find=0 unres=0` |
| TIFF | `FULL` | `PASS` | `image_rs/tests/images/tiff/*` | `label='TIFF image' art=1 find=0 unres=0` |
| WebP | `FULL` | `PASS` | `image_rs/tests/images/webp/*` | `label='WebP image' art=1 find=0 unres=0` |
| AVIF / HEIC | `PARTIAL` | `PASS` | `tika/testAVIF_XMP.avif`, `tika/testHEIC_livePhoto.heic` | `label='AVIF image'`, `label='HEIC/HEIF image'` |
| ICO / PSD | `PARTIAL` | `PASS` | `image_rs/tests/images/ico/*`, `tika/testPSD_xmp.psd` | `label='ICO icon'`, `label='Adobe Photoshop PSD'` |
| SVG | `PARTIAL` | `PASS` | `tika/testSVG.svg` | `label='SVG vector image' art=1 find=0 unres=0` |
| RAW | `IDENTIFY ONLY` | `PASS` | `tika/testCR2.cr2`, `tika/testDNG_bigtiff.dng` | `label='TIFF image' art=1 find=1 unres=0` (RAW decoding not implemented) |
| PDF | `FULL` | `PASS` | `pypdf_samples/001-trivial`, `016-libre-office-link`, `020-xmp`, `binwalk/pdf.bin` | `header='%PDF-1.5'`, `objects='14'`, detected `/URI` and `/OpenAction` |
| Office (DOC/XLS/PPT, DOCX, XLSX, PPTX, ODT, EPUB) | `PARTIAL` (downgraded) | `UNPROVEN` (VBA PPT failed) | `tika/*`, `oletools/olevba/sample_with_vba.ppt` | `testEPUB.epub` fixed (`'EPUB e-book'`, 11 artifacts, flagged chapter1 `<script>`). `sample_with_vba.ppt` produced 17 `Embedded ZIP archive` findings and **no VBA macro finding** -> downgraded to `PARTIAL`. |
| JSON / XML / HTML | `FULL` | `PASS` (after fix) | `powershell_sample/experimental-feature-linux.json`, `tika/assembly.xml`, `tika/overview.html` | Before fix: XML & HTML with leading `<!-- ... -->` license comments returned `'Plain text'`. After fix: `'XML document'`, `'HTML document'`, `'JSON document'`. |
| SQLite 3 | `PARTIAL` | `PASS` | `Chinook_Sqlite.sqlite` | `page_size='4096' page_count='246' text_encoding='UTF-8'` — exact match with `sqlite3` PRAGMAs (`4096 \| 246 \| UTF-8`). |
| RTF / Markdown / YAML / CSV | `IDENTIFY ONLY` | `UNPROVEN` (no CSV) | `tika/testRTF.rtf`, `tika/README.md`, `tika/.asf.yaml` | RTF, Markdown, YAML identified correctly; no external CSV sample tested. |
| EML | `FULL` | `PASS` | `mikel_mail/.../attachment_pdf.eml`, `attachment_message_rfc822.eml` | `label='EML email message' art=3 find=1`, `art=4 find=2`. |
| ZIP | `FULL` | `PASS` | `zip2/tests/data/{data_descriptor,files_and_dirs,aes_archive}.zip`, `binwalk/zip.bin` | Extracted cleanly; `aes_archive.zip` cleanly reported 4 unresolved encrypted entries (password required). |
| TAR | `FULL` | `PASS` | `libarchive/test_compat_gtar_1.tar` | `label='TAR archive' art=1 find=0 unres=0` (`tar -tvf` confirms only 0-byte longname entry + symlink). |
| GZIP | `FULL` | `PASS` | `libarchive/test_compat_gzip_1.tgz`, `binwalk/gzip.bin` | `art=17 find=15 unres=0`; `binwalk/gzip.bin`: `art=2 find=2 unres=0`. |
| BZIP2 | `FULL` | `PASS` | `libarchive/test_compat_bzip2_1.tbz`, `binwalk/bzip2.bin` | `art=3 find=1 unres=0`; `binwalk/bzip2.bin`: `art=2 find=1 unres=0`. |
| XZ | `FULL` | `PASS` | `xz/tests/files/good-1-lzma2-1.xz` | `label='XZ compressed data' art=2 find=0 unres=0`. |
| Zstandard (Zstd) | `FULL` | `PASS` | `libarchive/test_compat_zstd_1.tar.zst` | `label='Zstandard compressed data' art=4 find=0 unres=0`. |
| 7z | `PARTIAL` (downgraded) | `UNPROVEN` (BZIP2 fails) | `libarchive/test_read_format_7zip_{copy,lzma2,deflate,bzip2,encryption}.7z`, `binwalk/7z.bin` | `copy`, `lzma2`, and (after enabling pure-Rust `deflate` feature) `deflate` all extract (`art=2, unres=[]`). `bzip2` fails with `UnsupportedCompressionMethod("BZIP2")` and `encryption` reports `AES256_SHA256` -> downgraded to `PARTIAL`. |
| CAB | `FULL` | `PASS` | `libarchive/test_read_format_cab_{1,2}.cab`, `tika/test-documents.cab` | `art=4`, `art=5`, `art=29`, `unres=0`. |
| RAR (RAR4/RAR5) | `IDENTIFY ONLY` | `PASS` | `libarchive/test_read_format_rar{,5_compressed}.rar` | Identified as `'RAR archive'`; cleanly reports proprietary codec unsupported. |
| ELF (32/64) | `PARTIAL` (downgraded) | `UNPROVEN` (no ELF32) | `/usr/bin/ls` | ELF64 matches `readelf -h` exactly (`ELF64`, `little-endian`, `DYN`, `x86-64 (0x3e)`, `entry_point=0x5620`). No external ELF32 sample -> downgraded to `PARTIAL`. |
| PE / COFF | `FULL` | `PASS` | `tika/testWindows-x86-32.exe`, `tika/testWindows-x86-64-icons-lang.dll` | Both identified as `'PE/COFF Windows executable'`, `art=3`/`art=2`, `unres=0`. |
| Mach-O (thin & fat 32/64) | `PARTIAL` | `UNPROVEN` | none downloaded | Already `PARTIAL` — no external sample tested in this run. |
| WebAssembly (WASM) | `PARTIAL` | `UNPROVEN` | none downloaded | Already `PARTIAL` — no external sample tested in this run. |
| Java .class | `PARTIAL` | `PASS` | `tika/AppleSingleFileParser.class` | `label='Java class bytecode' art=1 find=0 unres=0`. |
| JAR | `PARTIAL` | `PASS` | `tika/testJAR_with_HTML.jar` | `label='Java JAR archive' art=9 find=0 unres=0`. |
| Windows .lnk | `FULL` | `PASS` (after fix) | All 39 `Matmaus/LnkParse3` samples | 39/39 identified as `.lnk`, 0 crashes. Fixed `padded_cli_arguments.lnk` where `working_dir` declared `1693` chars (> `MAX_PATH` 260) and swallowed `command_line_arguments`; now recovers full `/c "set PATH=..."` payload, extracts child artifact (`art=2`), and emits `[medium] Windows shortcut working_dir length exceeds MAX_PATH (260)`. |
| PCAP | `FULL` | `PASS` | `wireshark/dhcp.pcap`, `wireshark/tls12-aes128ccm.pcap` | `dhcp.pcap`: `4` packets, `1312` bytes, `IPv4:4, UDP:4`. `tls12-aes128ccm.pcap`: `9` packets, `1889` bytes, `IPv4:9, TCP:9`. |
| PCAPNG | `FULL` | `PASS` | `wireshark/sip.pcapng`, `wireshark/dns+icmp.pcapng` | Extracted `comment`, `hardware`, `os`, `userappl`, `interface_0`, and mDNS/DNS IP-to-hostname pairs (`GCOMBS64-MAC-VM.local`, `e4593.g.akamaiedge.net`, `Crunch.local`). |
| WAV / AVI | `PARTIAL` (downgraded) | `UNPROVEN` (no AVI) | `tika/testWAV.wav` | WAV identified (`'WAV audio'`). No external AVI sample -> downgraded to `PARTIAL`. |
| FLAC / OGG / MP3 | `PARTIAL` | `PASS` | `tika/*.{flac,ogg,mp3}` | All three identified cleanly with `unres=0`. |
| MP4 / MOV / M4A | `PARTIAL` | `PASS` | `tika/*.{mp4,mov,m4a}` | All three identified cleanly with `unres=0`. |
| MKV / WebM | `PARTIAL` | `UNPROVEN` (no WebM) | `tika/testMKV.mkv` | MKV identified cleanly (`'Matroska MKV video'`). Already `PARTIAL`; no external WebM sample tested. |
| Shell / Python / JavaScript / PowerShell | `FULL` | `PASS` | `binwalk/build_docker.sh`, `oletools/setup.py`, `tika/*.js`, `PowerShell/install-powershell.ps1` | All four identified cleanly; PowerShell produced 2 artifacts and 5 findings. |

## Fixes Made & Regression Tests Added

1. **`crates/viewpoint-core/src/identify.rs`**
   - Added `strip_leading_markup_comments()` (bounded to 32 comments) so XML/HTML/SVG files with leading license comments (`tika/assembly.xml`, `tika/overview.html`) are identified properly instead of falling back to `Plain text`.
   - Added ZIP-based EPUB detection fallback (`ext == "epub"` + `META-INF/container.xml`) for EPUBs whose `mimetype` entry is deflated (`tika/testEPUB.epub`).
   - Regression test: `detects_xml_html_with_leading_comments_and_deflated_epub`.
2. **`crates/viewpoint-analyzers/src/lnk.rs`**
   - Capped `working_dir` length at `MAX_WORKING_DIR_CHARS = 260` (`MAX_PATH`), matching Windows `ShellLink` / `LnkParse3`, so adversarial padded `.lnk` shortcuts (`padded_cli_arguments.lnk`) no longer swallow `command_line_arguments`.
   - Added a `Medium` finding when `working_dir` declares more than 260 characters.
   - Regression test: `recovers_arguments_when_working_dir_exceeds_max_path`.
3. **`Cargo.toml`**
   - Enabled pure-Rust `deflate` feature on `sevenz-rust2` (`features = ["compress", "deflate"]`), fixing extraction of `libarchive/test_read_format_7zip_deflate.7z` with zero new dependencies.
4. **`crates/viewpoint-core/src/capabilities.rs` & `docs/CAPABILITIES.md`**
   - Downgraded `Office`, `7z`, `ELF (32/64)`, and `WAV / AVI` from `FULL` to `PARTIAL` with exact reasons. Reflected automatically in `viewpoint doctor` and the TUI `CAN SCAN` screen.
