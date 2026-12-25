# VIEWPOINT v1.5.5 Audit Problems

**Sorted worst first (CRITICAL → HIGH → MEDIUM → LOW).**
All problems were discovered during read-only testing of commit `198b9a4` (`target/release/viewpoint`). Zero application code was modified. Items marked *(Reviewer confirmed)* were independently re-run by the reviewer subagent.

---

## CRITICAL

### P-01: `NO THREATS FOUND` returned despite `unresolved` items and `limit_hit` *(Reviewer confirmed)*
- **Severity:** CRITICAL
- **Files used:** `testdata/external/decoded/test_read_format_rar.rar`, `testdata/external/decoded/test_read_format_rar5_compressed.rar`, `testdata/external/synthetic/nested/nested_15.zip`, `testdata/external/synthetic/huge/zeros_70mib.bin`, `testdata/external/synthetic/corrupted/bad.jpg`, `testdata/external/synthetic/corrupted/bad.pcap`, `bad.gz`, `bad.bz2`, 10 `xz/tests/files/bad-*.xz`, `bad.cab`, `pcap_half.pcap`, `pcapng_half.pcapng`, `bad.pcapng`, plus 11 truncated & 8 corrupted synthetic files.
- **Command:** `NO_COLOR=1 target/release/viewpoint testdata/external/decoded/test_read_format_rar.rar < /dev/null`
- **Expected:** `[?] INCOMPLETE CHECK` whenever any artifact could not be fully parsed/extracted or any limit was hit.
- **Actual:** Prints `COULD NOT OPEN / LIMITS` (e.g., `archive: RAR signature parsed; proprietary RAR archive extraction is not supported offline without an unrar codec`, `Limit hit: Max recursion depth (12) reached`, `Limit hit: UTF-16 string scan limit (32 MiB) exceeded`, `jpeg: Invalid/truncated JPEG segment length 65534 at 2`, `network: Truncated PCAP packet data`), **AND** prints `[ok] NO THREATS FOUND`.
- **Likely cause:** Confirmed in `crates/viewpoint-core/src/verdict.rs:209-291`: `compute_verdict()` never checks `report.limits_hit` at all, and `is_uninspected_active_content_reason()`'s `NEEDLES` allowlist omits `"not supported"`, `"unrar"`, `"invalid"`, `"truncated"`, `"decompression failed"`, `"parse failed"`, `"failed validation"`, `"max recursion depth"`, and `"limit ... exceeded"`.

### P-02: GZIP decompression bomb returns `[ok] NO THREATS FOUND` *(Reviewer confirmed)*
- **Severity:** CRITICAL
- **File used:** `testdata/external/synthetic/bombs/bomb_20m.gz` (20 KB → 20.0 MB, ~1000:1 expansion)
- **Command:** `NO_COLOR=1 target/release/viewpoint testdata/external/synthetic/bombs/bomb_20m.gz < /dev/null`
- **Expected:** `[!!] DANGEROUS` (matching `bomb_20m.zip`, which correctly reports `Archive bomb risk detected: Potential ZIP bomb compression ratio`).
- **Actual:** Unpacks `bomb_20m.gunzip (Generic binary data, 20.0 MB)` with only `[i] INFO` and prints `[ok] NO THREATS FOUND`.
- **Likely cause:** Missing compression-ratio bomb check/finding on the GZIP decompression path in `crates/viewpoint-analyzers/src/archive.rs` or `archive_ext.rs`.

---

## HIGH

### P-03: Encrypted Office `.docx` falsely returns `[ok] NO THREATS FOUND` *(Reviewer confirmed)*
- **Severity:** HIGH
- **File used:** `testdata/external/repos/oletools/tests/test-data/basic/encrypted.docx`
- **Command:** `NO_COLOR=1 target/release/viewpoint testdata/external/repos/oletools/tests/test-data/basic/encrypted.docx < /dev/null`
- **Expected:** `[?] INCOMPLETE CHECK` with an explicit encrypted Office document finding/unresolved item.
- **Actual:** Identified as `Legacy Office OLE/CFBF document, 18 KB`, returns `[ok] NO THREATS FOUND` with 0 findings and 0 unresolved/limit items.
- **Likely cause:** OLE analyzer in `crates/viewpoint-analyzers/src/document.rs` / `office_vba.rs` does not check for `EncryptionInfo` / `EncryptedPackage` streams.

### P-04: AES-256 encrypted ZIP fails decryption even with the correct password *(Reviewer confirmed)*
- **Severity:** HIGH
- **File used:** `testdata/external/synthetic/encrypted/aes256_pw.zip` (verified valid with `7z t -ppassword123`: `Everything is Ok`)
- **Command:** PTY `target/release/viewpoint testdata/external/synthetic/encrypted/aes256_pw.zip` entering `password123\r`
- **Expected:** Extracts `secret.txt` containing `FLAG{pw_prompt_works}` (same as `zipcrypto_pw.zip`).
- **Actual:** Prints `viewpoint: could not decrypt archive: incorrect password or unsupported encryption method`.
- **Likely cause:** `viewpoint_analyzers::archive::extract_encrypted_zip_entries()` does not support WinZip AES-256 decryption.

### P-05: Silent 0-child skips on valid ZIP archives (`unres=0`, `NO THREATS FOUND`) *(Reviewer confirmed)*
- **Severity:** HIGH
- **Files used:** `testdata/external/repos/zip2/tests/data/{lzma.zip,ppmd.zip,linux-7z.zip,windows-7zip.zip,xz.zip}` (plus partial skips on `deflate64.zip` and `zip64_magic_in_filename_5.zip`)
- **Command:** `target/release/viewpoint testdata/external/repos/zip2/tests/data/lzma.zip --out -` (compare with `7z l`, which shows `binary.wmv` 2,703,788 B; `ppmd.zip` shows `ipsum.txt` 57 B)
- **Expected:** Either extract the entries or record an explicit `unresolved` item and return `INCOMPLETE CHECK`.
- **Actual:** 1 artifact, 0 children, `findings: []`, `unresolved: []`, `limits_hit: []`, `NO THREATS FOUND`, while `structure` quietly records `method=Unsupported(14)` / `method=Unsupported(98)`.
- **Likely cause:** ZIP analyzer records unsupported compression methods only in `structure` metadata without pushing to `unresolved`.

### P-06: Empty (0-byte), truncated, corrupted, and DRM-protected files silently report `[ok] NO THREATS FOUND` *(Reviewer confirmed)*
- **Severity:** HIGH
- **Files used:** All 64 `testdata/external/synthetic/empty/empty.*` files (e.g., `empty.pdf`), `bad.sqlite` (reports `page_size=65535, page_count=4294967295`!), `tar_half.tar` (`tar -tf` lists 2 entries, VP reports `tar_entries: 5` and 0 children), `7z_half.7z`, `7z_t64.7z`, `zst_half.zst`, `zst_t4.zst`, `bad.{elf,exe,wasm,class,lnk,pdf,bmp,gif,tif,webp,json,xml,wav,avi,flac,ogg,mp3,mp4,mkv}`, `lnk_half.lnk`, 12/14 corrupted PNGSuite `x*.png`, `testMP3truncated.mp3`, `testMP4_truncated.m4a`, `testMP4_drm.m4a`, `testMP4_encv.mp4`.
- **Command:** `NO_COLOR=1 target/release/viewpoint testdata/external/synthetic/empty/empty.pdf < /dev/null`
- **Expected:** `[?] INCOMPLETE CHECK` or an explicit empty/truncated/corrupted/DRM warning.
- **Actual:** `[ok] NO THREATS FOUND` with `unresolved: []`.
- **Likely cause:** Empty files aren't flagged as uninspected; several format analyzers lack header/EOF/bounds validation (`sqlite.rs`, `binary.rs`, `media.rs`, `image_ext.rs`, `document.rs`).

### P-07: Camera RAW images (CR2, DNG, NEF, ARW) falsely flagged `[!] SUSPICIOUS` *(Reviewer confirmed)*
- **Severity:** HIGH
- **Files used:** `tika` `testCR2.cr2`, `testDNG.dng`, `testNEF.nef`, `testARW.arw`, `testDNG_bigtiff.dng`
- **Command:** `NO_COLOR=1 target/release/viewpoint testdata/external/repos/tika/tika-parsers/tika-parsers-standard/tika-parsers-standard-modules/tika-parser-image-module/src/test/resources/test-documents/testCR2.cr2`
- **Expected:** Recognized as RAW / TIFF-compatible without extension-mismatch warning.
- **Actual:** All 4 return `[!] SUSPICIOUS` (`MEDIUM File extension mismatch`, labeled `TIFF image`); `testDNG_bigtiff.dng` is misidentified as `binary`.
- **Likely cause:** TIFF magic detection doesn't allow `.cr2`/`.dng`/`.nef`/`.arw` extensions, and BigTIFF header (`II+\x00`) isn't recognized.

### P-08: False-positive `[!] SUSPICIOUS` on benign Office PPTX/PPTM zero-padding *(Reviewer confirmed)*
- **Severity:** HIGH
- **Files used:** `testdata/external/repos/oletools/tests/test-data/oleobj/embedded-simple-2007.{pptx,pptm}`
- **Command:** `NO_COLOR=1 target/release/viewpoint testdata/external/repos/oletools/tests/test-data/oleobj/embedded-simple-2007.pptx`
- **Expected:** Clean (`NO THREATS FOUND`).
- **Actual:** `[!] SUSPICIOUS` — `HIGH Trailing data appended after JPEG EOI | First bytes: 00000000000000000000000000000000 | Found 2966 bytes appended after JPEG EOI marker at offset 18538.`
- **Likely cause:** JPEG trailing-data check in `crates/viewpoint-analyzers/src/jpeg.rs` doesn't ignore all-zero padding.

### P-09: False-positive `[!] SUSPICIOUS` on PSD embedded PNG preview
- **Severity:** HIGH
- **File used:** `testdata/external/repos/tika/.../testPSD_xmp.psd`
- **Command:** `target/release/viewpoint testdata/external/repos/tika/.../testPSD_xmp.psd --out -`
- **Expected:** Clean (`NO THREATS FOUND`).
- **Actual:** `[!] SUSPICIOUS` (`HIGH Embedded PNG image at offset 0x1078e`).
- **Likely cause:** Signature carving treats standard PSD XMP/thumbnail embedded PNG as suspicious hidden content.

---

## MEDIUM

### P-10: `verdict` missing from `report.json`, `report.md`, and `report.html` *(Reviewer confirmed)*
- **Severity:** MEDIUM
- **Files used:** All tested reports (e.g., `samples/macro_autorun_demo.doc`)
- **Command:** `target/release/viewpoint samples/macro_autorun_demo.doc --out -`
- **Expected:** `verdict` (`DANGEROUS`/`SUSPICIOUS`/`INCOMPLETE CHECK`/`NO THREATS FOUND` + reasons) present in JSON, Markdown, and HTML exports.
- **Actual:** Top-level JSON keys omit `verdict`; MD and HTML contain no verdict section.
- **Likely cause:** `compute_verdict()` is only called in CLI/TUI display code, not stored on `InvestigationReport` or rendered in `crates/viewpoint-report/src/lib.rs`.

### P-11: Encrypted ZIPs return `[!] SUSPICIOUS` instead of `[?] INCOMPLETE CHECK` (even after successful decryption) *(Reviewer confirmed)*
- **Severity:** MEDIUM
- **Files used:** `zip2/tests/data/aes_archive.zip`, `synthetic/encrypted/{zipcrypto_pw.zip,aes256_pw.zip}`
- **Command:** `NO_COLOR=1 target/release/viewpoint testdata/external/synthetic/encrypted/zipcrypto_pw.zip < /dev/null`
- **Expected:** `[?] INCOMPLETE CHECK` when encrypted (matching `test_read_format_7zip_encryption.7z`), and cleared if successfully decrypted.
- **Actual:** Always `[!] SUSPICIOUS` (`Encrypted ZIP entry detected`, `[!] MED`).
- **Likely cause:** ZIP analyzer emits a `MEDIUM` finding instead of `INFO` + `unresolved`, and doesn't clear it post-decryption.

### P-12: False-positive `[!] SUSPICIOUS` extension mismatch on `.tbz` *(Reviewer confirmed)*
- **Severity:** MEDIUM
- **Files used:** `testdata/external/decoded/test_compat_bzip2_1.tbz`, `synthetic/truncated/tbz_*.tbz`
- **Command:** `NO_COLOR=1 target/release/viewpoint testdata/external/decoded/test_compat_bzip2_1.tbz`
- **Expected:** `.tbz` recognized as a valid extension for BZIP2 tar archives.
- **Actual:** `[!] SUSPICIOUS` (`MEDIUM File extension mismatch`, `BZIP2 compressed data`).
- **Likely cause:** Extension allowlist for BZIP2 omits `.tbz`.

### P-13: False-positive `[!] SUSPICIOUS` (`HIGH Embedded ...`) on FLAC cover art and concatenated GZIP/XZ *(Reviewer confirmed)*
- **Severity:** MEDIUM
- **Files used:** `tika/.../testFLAC_coverArt.flac`, `decoded/test_compat_gzip_1.tgz`, `xz/tests/files/good-0cat-empty.xz`, `good-0catpad-empty.xz`
- **Command:** `NO_COLOR=1 target/release/viewpoint testdata/external/repos/tika/.../testFLAC_coverArt.flac`
- **Expected:** Valid cover art / multi-member archives not flagged as `HIGH` suspicious embedded payloads.
- **Actual:** `[!] SUSPICIOUS` (`HIGH Embedded PNG image at offset 0x2155` carving `carved_png_8533.png (67 B)`).
- **Likely cause:** `discovery.rs` signature carving does not exclude FLAC `PICTURE` blocks or valid concatenated GZIP/XZ streams.

### P-14: `padded_cli_arguments.lnk` misses `cmd.exe /c ... jsc.exe ... ^st^art` dropper *(Reviewer confirmed)*
- **Severity:** MEDIUM
- **File used:** `testdata/external/decoded/lnk/padded_cli_arguments.lnk`
- **Command:** `NO_COLOR=1 target/release/viewpoint testdata/external/decoded/lnk/padded_cli_arguments.lnk`
- **Expected:** Detect obfuscated LOLBin dropper command (`cmd.exe /c`, `jsc.exe`, `^st^art`) in extracted `lnk_args.txt`.
- **Actual:** Only flags `Windows shortcut working_dir length exceeds MAX_PATH (260)`.
- **Likely cause:** Extracted `lnk_args.txt` isn't triggering script/LOLBin deobfuscation rules on caret-obfuscated tokens.

### P-15: Missing decoders and false-positive flag on `all_encodings.txt`
- **Severity:** MEDIUM
- **File used:** `testdata/external/synthetic/decoders/all_encodings.txt`
- **Command:** `NO_COLOR=1 target/release/viewpoint testdata/external/synthetic/decoders/all_encodings.txt`
- **Expected:** Decode `b64`, `hex`, `url`, `bin`, `oct`, `rot13`, `morse` without flagging raw ciphertext.
- **Actual:** Decoded `b64`, `url`, `rot13`; missed `hex`, `bin`, `oct`, `morse`. Also reported raw ROT13 ciphertext `SYNT{ebg13_qrpbqrq_bx}` as a flag.
- **Likely cause:** `decode.rs` thresholds/prefixes miss inline labeled `hex:`/`bin:`/`oct:`/`morse:` lines; flag regex matches `SYNT{...}`.

### P-16: Valid PDF 2.0 with offset start misidentified as `text` → `[!] SUSPICIOUS`
- **Severity:** MEDIUM
- **File used:** `testdata/external/extra/pdfcpu/pkg/testdata/pdf20/withOffsetStart.pdf`
- **Command:** `target/release/viewpoint testdata/external/extra/pdfcpu/pkg/testdata/pdf20/withOffsetStart.pdf --out -`
- **Expected:** Identified as PDF 2.0 (matching `pdfinfo` / ISO 32000-2 allowing `%PDF-` within first 1024 bytes).
- **Actual:** Misidentified as `text` → `[!] SUSPICIOUS` (`HIGH Embedded PDF at offset 0x291`).
- **Likely cause:** Identification only checks `%PDF-` at offset 0.

### P-17: Legacy OLE Office embeddings extract 0 children
- **Severity:** MEDIUM
- **Files used:** `oletools/tests/test-data/oleobj/sample_with_lnk_file.doc`, `embedded-simple-2007.{doc,xls,ppt}`
- **Command:** `target/release/viewpoint testdata/external/repos/oletools/tests/test-data/oleobj/sample_with_lnk_file.doc --out -`
- **Expected:** Extract embedded OLE objects (`.lnk`, etc.) for recursive scanning.
- **Actual:** 0 children extracted.
- **Likely cause:** `office_vba.rs` / `document.rs` only extracts VBA streams, not OLE10Native / ObjectPool embedded objects.

### P-18: EPUB misidentified as `zip`
- **Severity:** MEDIUM
- **File used:** `tika/.../testEPUB_multi-metadata-vals.epub`
- **Command:** `target/release/viewpoint testdata/external/repos/tika/.../testEPUB_multi-metadata-vals.epub --out -`
- **Expected:** Identified as `EPUB e-book`.
- **Actual:** Identified as `ZIP archive`.
- **Likely cause:** EPUB `mimetype` check in identification is too strict or occurs after generic ZIP fallback.

### P-19: Duplicate Reply-To mismatch finding on subdomain email
- **Severity:** MEDIUM
- **File used:** `mikel_mail/spec/fixtures/emails/error_emails/bad_subject.eml`
- **Command:** `target/release/viewpoint testdata/external/repos/mikel_mail/spec/fixtures/emails/error_emails/bad_subject.eml --out -`
- **Expected:** Either no alert for same-org subdomain (`mysurvey.com` vs `reply.mysurvey.com`) or a single finding.
- **Actual:** Emits duplicate `MEDIUM` Reply-To mismatch findings.
- **Likely cause:** `eml.rs` compares exact domains instead of eTLD+1 and doesn't deduplicate.

---

## LOW

### P-20: False `LOW` finding on clean `#!/bin/sh` shebang *(Reviewer confirmed)*
- **Severity:** LOW
- **Files used:** `samples/script_clean.sh`, `xz/tests/test_files.sh`
- **Command:** `NO_COLOR=1 target/release/viewpoint samples/script_clean.sh`
- **Expected:** Zero findings on a minimal clean shell script.
- **Actual:** `[i] LOW Static scan observed '/bin/sh' in text. @0x2`.
- **Likely cause:** `script.rs` matches `/bin/sh` at offset 2 without skipping the `#!` shebang line.

### P-21: ELF JSON `sections` array is empty
- **Severity:** LOW
- **Files used:** `/usr/bin/ls`, `hello_elf64`, `invoice.pdf`, `hello32.so`, `prog32`
- **Command:** `target/release/viewpoint /usr/bin/ls --out -`
- **Expected:** Populated section entries matching `readelf -S` / CLI summary.
- **Actual:** `sections` array is empty (`0`).
- **Likely cause:** `binary.rs` doesn't serialize ELF sections into the JSON structure field.

### P-22: Password prompt only supports ZIP (not 7z or encrypted PDF)
- **Severity:** LOW
- **Files used:** `synthetic/encrypted/sevenz_pw.7z`, `pypdf_samples/005-libreoffice-writer-password/libreoffice-writer-password.pdf`
- **Command:** PTY run of `target/release/viewpoint testdata/external/synthetic/encrypted/sevenz_pw.7z`
- **Expected:** Optional interactive password prompt or clear message that interactive decryption is ZIP-only.
- **Actual:** No prompt shown.
- **Likely cause:** `crates/viewpoint-cli/src/main.rs:329-370` only wires password prompting for ZIP.

### P-23: TUI Export modal border overlap/tight wrapping at `40x12`
- **Severity:** LOW
- **File used:** `samples/macro_autorun_demo.doc` in TUI (`40x12`), press `e`
- **Actual:** Modal collides tightly with outer box borders (`││MD, HTML + extracted)               ││`). No crash.
- **Likely cause:** Export overlay layout sizing in `crates/viewpoint-tui/src/lib.rs`.

### P-24: Duplicate YARA rule match on container + extracted child
- **Severity:** LOW
- **File used:** `samples/macro_autorun_demo.doc`
- **Likely cause:** Container bytes and extracted VBA stream both match the same YARA rule without deduplication.

### P-25: `nested_15.gz` emits 15 identical `[i] INFO` unpacked lines and repeated carved gzip findings
- **Severity:** LOW
- **File used:** `testdata/external/synthetic/nested/nested_15.gz`
- **Likely cause:** Verbose per-layer logging and re-carving during recursive GZIP unpacking.

### P-26: Noise / minor false positives in GIF, TIFF, PNGSuite, XLSX/XLSM, EML
- **Severity:** LOW
- **Files used:**
  - `image_rs/.../gif/{interlaced,large-gif-anim-*}.gif`: `"Created with GIMP"` tagged `LOW steganography`.
  - `image_rs/.../tiff/mandrill.tiff`: uncompressed TIFF triggers `LOW` entropy + 4 bogus `Flag-like token` hits.
  - PNGSuite `cten0g04.png` / `ctzn0g04.png`: bogus `base32` decode (`{M*"d`).
  - `oletools/.../embedded-simple-2007.{xlsx,xlsm}`: bogus `LOW` XOR key `0x45`.
  - `mikel_mail/.../attachment_message_rfc822.eml`: extracts bogus 57 B `.b64_at_2888` child alongside real `broken.pdf`.

### P-27: PDF metadata omits page count, author, and encryption fields
- **Severity:** LOW
- **Files used:** `pypdf_samples/*`, `pdfcpu/*`
- **Actual:** Only emits `header` and `objects`.

### P-28: Compare mode omits `compare.html`; directory mode omits top-level index report
- **Severity:** LOW
- **Command:** `target/release/viewpoint samples/doc_clean.doc samples/macro_autorun_demo.doc --out /tmp/vp_audit_reports/compare`
- **Likely cause:** Design choice in `crates/viewpoint-cli/src/main.rs`.

### P-29: TUI Browser, CLI compare, and CLI directory runs are not recorded to `history.db`; `notes` table lacks FK
- **Severity:** LOW
- **Likely cause:** `crates/viewpoint-tui/src/lib.rs` only calls `list_recent(100)`, never `record(...)`; `init_schema()` in `crates/viewpoint-store/src/lib.rs` omits `FOREIGN KEY (investigation_id)`.

### P-30: `--out -` JSON emits `"mode": "deep"` even when `--deep` flag is omitted
- **Severity:** LOW
- **Command:** `target/release/viewpoint samples/text_clean.txt --out -`
- **Likely cause:** `cli_to_command()` in `crates/viewpoint-cli/src/main.rs:82` always sets `InvestigationMode::Deep` because `--deep` is now a no-op alias.

### P-31: `.exe.bin` / `.macho_fat` test extensions trigger `DANGEROUS` (expected rule, noisy on raw test fixtures)
- **Severity:** LOW
- **Files used:** `goblin/tests/bins/pe/*.exe.bin`, `synthetic/corrupted/bad.macho_fat`
- **Likely cause:** Disguised-executable rule flags non-executable extensions; noted for completeness.

---

## Repository Hygiene Finding (Not a runtime bug)

### Git bundle is ~136 MiB (`.git` = 191.58 MiB loose objects)
- **Cause:** Commit `23d94055c1a75e613136b136b061803b36c4231b` ("Stage 1: core engine, identification, decode/png/jpeg/discovery, reports, TUI, CLI") accidentally committed `target/` (**1,514 blobs, 447.34 MiB uncompressed** vs. **299 blobs / 6.03 MiB uncompressed** for everything else). Commit `c42c36c` untracked `target/`, but the blobs remain in git history (2,801 total loose objects, 0 packs). History was **not** rewritten.

---

## v1.5.6 Verification Summary (Real Output)

Version bumped to `1.5.6` (all fixes committed individually; git history preserved).
Checks run: `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo build --release`, and `bash tests/verify.sh` (`PASS=65 FAIL=0 NOT_TESTED=0`).

### Fixed & Verified
- **CRITICAL P-01** (`1c41ffc`): `compute_verdict()` fails closed on any `unresolved` item or `limits_hit` entry without keyword matching. Verified `[?] INCOMPLETE CHECK` on `test_read_format_rar.rar`, `test_read_format_rar5_compressed.rar`, `nested_15.zip`, `zeros_70mib.bin`, `bad.jpg`, `bad.pcap`, `bad.pcapng`, `bad.cab`.
- **CRITICAL P-02** (`eece60f`): Streaming GZIP decompression bomb detection stops early at `101x` ratio and emits `HIGH` bomb finding. Verified `[!!] DANGEROUS` on `bomb_20m.gz`.
- **HIGH P-03** (`c1fc2c0`): Detects `EncryptionInfo`/`EncryptedPackage` streams in OLE/CFBF containers and emits `INFO` finding + `unresolved`. Verified `[?] INCOMPLETE CHECK` on `encrypted.docx`.
- **HIGH P-04** (`628ca6a`): Pure-Rust WinZip AES-128/192/256 decryption (`zip_aes.rs`, FIPS 197 + RFC 6070 verified). Verified PTY decryption of `aes256_pw.zip` (`secret.txt=True`, `FLAG=True`).
- **HIGH P-05** (`96bc37c`): Failed/unsupported ZIP entry extractions emit `unresolved` instead of silent skip. Verified `[?] INCOMPLETE CHECK` on `lzma.zip` and `ppmd.zip`.
- **HIGH P-06 (partial)** (`57efbee`): Empty (0-byte) files, invalid/truncated SQLite headers, truncated PNG/PDF/ELF/LNK/7z/Zstd headers, and MP4 DRM boxes emit `unresolved`. Verified `[?] INCOMPLETE CHECK` on `empty.pdf`, `bad.sqlite`, `pdf_half.pdf`.
- **HIGH P-07** (`c4a7ec6`): Camera RAW extensions (`.cr2`, `.dng`, `.nef`, `.arw`) allowed for TIFF; BigTIFF (`II+\x00`/`MM\x00+`) recognized. Verified `[ok] NO THREATS FOUND` on `testCR2.cr2` and `testDNG_bigtiff.dng`.
- **HIGH P-08** (`f8cf505`): All-zero trailing padding after JPEG EOI reported as `INFO` instead of `HIGH`. Verified `[ok] NO THREATS FOUND` on `embedded-simple-2007.{pptx,pptm}`.
- **HIGH P-09** (`9a2d059`): Embedded PNG previews inside PSD skipped from signature carving. Verified `[ok] NO THREATS FOUND` on `testPSD_xmp.psd`.
- **MEDIUM P-10** (`9ec8433`): `verdict` included in JSON, Markdown, and HTML reports (`--out -` JSON returns `"verdict": {"level": "dangerous", ...}`).
- **MEDIUM P-11** (`bd12c49`): Encrypted ZIP entry finding lowered to `INFO` so verdict is `[?] INCOMPLETE CHECK`. Verified on `aes_archive.zip`.
- **MEDIUM P-12** (`8d0c6fc`): `.tbz`/`.tbz2` allowed for BZIP2. Verified `[ok] NO THREATS FOUND` on `test_compat_bzip2_1.tbz`.
- **MEDIUM P-13** (`55ba2c2`): FLAC cover-art PNG skipped from signature carving. Verified `[ok] NO THREATS FOUND` on `testFLAC_coverArt.flac`.
- **MEDIUM P-14** (`fd2bdb2`): Caret-obfuscated Windows LOLBin dropper detection (`jsc.exe`, `forfiles /C`, `Process.Start`, `^st^art`). Verified `[!] SUSPICIOUS` on `padded_cli_arguments.lnk`.
- **MEDIUM P-15** (`21cb5dd`): Inline labeled `hex`/`binary`/`octal`/`morse` decoding added. Verified all 7 methods on `all_encodings.txt`: `['base64_token', 'binary', 'hex', 'morse', 'octal', 'rot13', 'url_decode']`.
- **MEDIUM P-16** (`8d0c6fc`): ISO 32000-2 `%PDF-` within first 1024 bytes recognized. Verified `withOffsetStart.pdf` primary ID is `pdf`.
- **MEDIUM P-17** (`a905fa4`): `Ole10Native` embedded object extraction added to `office_vba.rs` with unit test.
- **MEDIUM P-18** (`8d0c6fc`): EPUB detection relaxed to catch `application/epub+zip` or `META-INF/container.xml`. Verified `testEPUB_multi-metadata-vals.epub` primary ID is `epub`.
- **MEDIUM P-19** (`2a2b8bf`): Reply-To mismatch compares registrable org domain (`same_org_domain`). Verified `bad_subject.eml` emits `[]` Reply-To mismatch findings.
- **LOW P-20** (`457cee3`): Shebang line skipped for `/bin/sh` check. Verified `samples/script_clean.sh` -> `[ok] NO THREATS FOUND` (0 findings).
- **LOW P-23** (`f5fea03`): Export modal adds margin and compact copy for small terminals (`40x12`).
- **LOW P-27** (`4ccc338`): PDF metadata includes `pages_approx`, `author` (when present), and `encrypted`.
- **LOW P-29** (`f738378`): SQLite `notes` table enforces `FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE` with `PRAGMA foreign_keys = ON`.

### Still Open
- **P-06 (resolved in v1.5.7):**
  - `7z_half.7z` → `[?] INCOMPLETE CHECK` (`7z archive truncated: next header at offset 1422 (70 bytes) exceeds file size (746 bytes)`).
  - `zst_half.zst` → `[?] INCOMPLETE CHECK` (`Trailing Zstd frame or truncated data at offset 113 (71 bytes not inspected)` and inner `TAR archive truncated or missing end-of-archive zero block`).
  - `lnk_half.lnk` → `[?] INCOMPLETE CHECK` (`Truncated Windows LNK LinkInfo header at offset 76 (2 bytes remaining)`).
  - `xcrn0g04.png` → `[?] INCOMPLETE CHECK` (`Corrupted PNG signature (expected 89 50 4E 47 0D 0A 1A 0A; possible newline/transfer corruption)`).
  - `testMP4_drm.m4a` → `[?] INCOMPLETE CHECK` (`ISOBMFF/MP4 contains encrypted or DRM-protected media streams (sinf/encv/enca/drms/drmi/pssh)`).
  - `tar_half.tar` verified with system `tar -tvf` (`exit=0`): it is a **complete 10-block GNU tar archive** containing two all-zero EOF blocks at offsets `4096` and `4608` (no truncation). Genuinely truncated TAR archives without an end-of-archive zero block now emit `TAR archive truncated or missing end-of-archive zero block` and return `[?] INCOMPLETE CHECK` (regression-tested in `archive::tests::truncated_tar_without_eof_block_emits_unresolved`).
- **P-15 (minor):** Raw ROT13 ciphertext `SYNT{...}` still triggers generic flag-pattern `INFO` indicator.
- **P-21:** ELF JSON `sections` array remains empty (summary/structure holds section data).
- **P-22:** Interactive password prompt supports ZIP (ZipCrypto + WinZip AES) only; 7z and encrypted PDF prompts are not implemented.
- **P-24:** Duplicate YARA rule match on container + extracted child not deduplicated.
- **P-25:** `nested_15.gz` verbose per-layer `[i] INFO` lines not collapsed.
- **P-26:** Minor heuristic noise in GIF GIMP comment, uncompressed TIFF entropy/flag hits, PNGSuite base32, XLSX/XLSM XOR `0x45`, and EML `.b64_at_2888`.
- **P-28:** Compare mode emits `compare.json` + `compare.md` (no `compare.html`); directory mode emits no top-level index report.
- **P-29 (remaining):** TUI Browser, CLI compare, and CLI directory runs are not recorded to `history.db`.
- **P-30:** By design (`cli_to_command` runs `InvestigationMode::Deep` by default; `--deep` is a no-op alias).
- **P-31:** By design (disguised-executable rule flags `.exe.bin` / `.macho_fat`).
- **Repo hygiene:** Historical `target/` blobs in commit `23d94055` remain untouched (git history was not rewritten).
