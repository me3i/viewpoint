# VIEWPOINT v1.5.5 Audit Matrix

**Target:** commit `198b9a4` (tag `v1.5.5`), binary `/home/mei/viewpoint/target/release/viewpoint`
**Date:** 2026-12-25
**Rule:** Read-only audit. Zero application code modified. Every `PASS` is backed by real command output executed during this audit.

**Detailed tester & reviewer logs:**
- Tester A (CLI, verdicts, YARA, password prompt, decoders): `/home/mei/.gemini/antigravity-cli/brain/b2eadfb8-748a-4e54-9ad4-466b9b636bff/scratch/tester_a.md`
- Tester B (Images, Documents, Email, Scripts): `/home/mei/.gemini/antigravity-cli/brain/dcc04d00-0a0c-492a-baa0-f63943d81d81/scratch/tester_b.md`
- Tester C (Archives, Programs, Network, Media, Huge): `/home/mei/.gemini/antigravity-cli/brain/f7a2593c-c097-4086-87f0-32bf9d6d3bb8/scratch/tester_c.md`
- Tester D (Reports, SQLite store, TUI): `/home/mei/.gemini/antigravity-cli/brain/b2eadfb8-748a-4e54-9ad4-466b9b636bff/scratch/tester_d.md`
- Independent Reviewer: `/home/mei/.gemini/antigravity-cli/brain/ef0c31cc-374e-4392-96e6-70d10a333e45/scratch/reviewer.md`

---

## 1. CLI Commands, Options & Combinations

| Feature | Status | Command |
|---|---|---|
| `--help` / `-h` (exit 0) | PASS | `target/release/viewpoint --help` / `-h` |
| `--version` / `-V` (exit 0) | PASS | `target/release/viewpoint --version` / `-V` |
| `doctor` (plain, `NO_COLOR=1`, PTY) | PASS | `NO_COLOR=1 target/release/viewpoint doctor` |
| Single file (default) | PASS | `NO_COLOR=1 target/release/viewpoint samples/text_clean.txt` |
| Single file `--deep` | PASS | `target/release/viewpoint samples/macro_autorun_demo.doc --deep` |
| Single file `--out <dir>` | PASS | `target/release/viewpoint samples/macro_autorun_demo.doc --out /tmp/vp_audit_reports/macro_autorun_demo` |
| Single file `--out -` (JSON stdout) | PASS | `target/release/viewpoint samples/macro_autorun_demo.doc --out -` |
| Single file `--deep --out <dir>` | PASS | `target/release/viewpoint samples/phish_demo.eml --deep --out /tmp/vp_a_deep_out` |
| Single file `--deep --out -` | PASS | `target/release/viewpoint samples/phish_demo.eml --deep --out -` |
| Folder scan | PASS | `NO_COLOR=1 target/release/viewpoint samples/` |
| Folder scan 64-file cap | PASS | `NO_COLOR=1 target/release/viewpoint testdata/external/synthetic/dir_70/` |
| Folder `--deep` / `--out <dir>` / `--out -` | PASS | `target/release/viewpoint samples/ --out /tmp/vp_audit_reports/dir_samples` |
| Compare two files | PASS | `NO_COLOR=1 target/release/viewpoint samples/doc_clean.doc samples/macro_autorun_demo.doc` |
| Compare same file twice | PASS | `NO_COLOR=1 target/release/viewpoint samples/doc_clean.doc samples/doc_clean.doc` |
| Compare `--deep` / `--out <dir>` / `--out -` | PASS | `target/release/viewpoint samples/doc_clean.doc samples/macro_autorun_demo.doc --out /tmp/vp_audit_reports/compare` |
| Compare with nonexistent / folder / `-` | PASS | `target/release/viewpoint samples/doc_clean.doc -` (exit 2) |
| Stdin `-` (with content, empty, `--deep`, `--out -`, `--out <dir>`) | PASS | `cat samples/phish_demo.eml \| target/release/viewpoint - --out -` |
| Stdin >64 MiB limit rejection | PASS | `dd if=/dev/zero bs=1M count=65 \| target/release/viewpoint -` (exit 1) |
| Wrong input: nonexistent path | PASS | `target/release/viewpoint /no/such/file` (exit 1) |
| Wrong input: unknown flag / missing `--out` value / 3 paths | PASS | `target/release/viewpoint --foo` (exit 2) |
| Wrong input: `--out /dev/null/bad` | PASS | `target/release/viewpoint samples/text_clean.txt --out /dev/null/bad` (exit 1) |
| `NO_COLOR=1` & non-TTY ANSI stripping | PASS | `NO_COLOR=1 target/release/viewpoint doctor` |
| PTY TrueColor (`TERM=xterm-256color`) | PASS | PTY run of `target/release/viewpoint doctor` |
| `SIGINT` exit code `130` | UNTESTED | Not exercised with live signal delivery during scan |

---

## 2. Verdicts, Custom YARA Rules, Password Prompt & Decoders

| Feature | Status | Command |
|---|---|---|
| Verdict `DANGEROUS` (macro autorun, PDF JS/OpenAction, disguised ELF, ZIP bomb, zip-slip) | PASS | `NO_COLOR=1 target/release/viewpoint samples/macro_autorun_demo.doc` |
| Verdict `SUSPICIOUS` (PPT VBA, phishing EML, encoded PS1) | PASS | `NO_COLOR=1 target/release/viewpoint samples/phish_demo.eml` |
| Verdict `INCOMPLETE CHECK` (encrypted 7z, CAB half) | PASS | `NO_COLOR=1 target/release/viewpoint testdata/external/decoded/test_read_format_7zip_encryption.7z` |
| Verdict `INCOMPLETE CHECK` on unresolved / `limit_hit` (RAR4/5, `nested_15.zip`, `zeros_70mib.bin`, `bad.jpg`, `bad.pcap`, `bad.gz`, `bad-*.xz`, etc.) | FAIL | `NO_COLOR=1 target/release/viewpoint testdata/external/decoded/test_read_format_rar.rar < /dev/null` (prints `NO THREATS FOUND`!) |
| Verdict `INCOMPLETE CHECK` on empty / truncated / corrupted / encrypted DOCX | FAIL | `NO_COLOR=1 target/release/viewpoint testdata/external/repos/oletools/tests/test-data/basic/encrypted.docx < /dev/null` |
| Verdict `NO THREATS FOUND` on clean text/doc/eml | PASS | `NO_COLOR=1 target/release/viewpoint samples/text_clean.txt` |
| Verdict on `bomb_20m.gz` (GZIP bomb guard) | FAIL | `NO_COLOR=1 target/release/viewpoint testdata/external/synthetic/bombs/bomb_20m.gz < /dev/null` |
| Verdict on encrypted ZIP (inconsistent `SUSPICIOUS` vs `INCOMPLETE CHECK`) | FAIL | `NO_COLOR=1 target/release/viewpoint testdata/external/repos/zip2/tests/data/aes_archive.zip < /dev/null` |
| Built-in YARA rules (`yara_demo.sh`) | PASS | `NO_COLOR=1 target/release/viewpoint samples/yara_demo.sh` |
| Custom YARA matching rule (`XDG_CONFIG_HOME` & `HOME`) | PASS | `XDG_CONFIG_HOME=/tmp/vp_yara target/release/viewpoint testdata/external/synthetic/yara/target_marker.txt` |
| Custom YARA non-matching rule | PASS | `XDG_CONFIG_HOME=/tmp/vp_yara target/release/viewpoint samples/text_clean.txt` |
| Custom YARA broken syntax skipped cleanly | PASS | `XDG_CONFIG_HOME=/tmp/vp_yara_bad target/release/viewpoint samples/text_clean.txt` |
| Password prompt — ZipCrypto (non-TTY, Enter, wrong pw, right pw) | PASS | PTY `target/release/viewpoint testdata/external/synthetic/encrypted/zipcrypto_pw.zip` (`password123`) |
| Password prompt — AES-256 ZIP | FAIL | PTY `target/release/viewpoint testdata/external/synthetic/encrypted/aes256_pw.zip` (`password123` rejected) |
| Password prompt — Encrypted 7z & PDF | FAIL | No prompt implemented for 7z or PDF |
| Decoders: `puzzle_encodings.txt` | PASS | `NO_COLOR=1 target/release/viewpoint samples/puzzle_encodings.txt` |
| Decoders: `xor_0x42.bin` | PASS | `NO_COLOR=1 target/release/viewpoint testdata/external/synthetic/decoders/xor_0x42.bin` |
| Decoders: `sample.jwt.txt` | PASS | `NO_COLOR=1 target/release/viewpoint testdata/external/synthetic/decoders/sample.jwt.txt` |
| Decoders: `all_encodings.txt` (`b64`, `url`, `rot13` ok; misses `hex`, `bin`, `oct`, `morse`; false flag on ROT13 ciphertext) | FAIL | `NO_COLOR=1 target/release/viewpoint testdata/external/synthetic/decoders/all_encodings.txt` |

---

## 3. Format Analyzers (`docs/CAPABILITIES.md` Coverage)

### Images
| Format | Support | Status | Representative Command |
|---|---|---|---|
| PNG (valid PNGSuite + `image_rs` + polyglot) | `FULL` | FAIL | `target/release/viewpoint testdata/external/extra/pngsuite/xcrn0g04.png --out -` (12/14 corrupted `x*.png` falsely `NO THREATS FOUND`) |
| JPEG | `FULL` | FAIL | `target/release/viewpoint testdata/external/synthetic/corrupted/bad.jpg --out -` (`unresolved` emitted, yet `NO THREATS FOUND`) |
| GIF | `FULL` | FAIL | `target/release/viewpoint testdata/external/repos/image_rs/tests/images/gif/interlaced.gif --out -` (GIMP comment tagged `steganography`; empty/bad clean) |
| BMP | `FULL` | FAIL | `target/release/viewpoint testdata/external/synthetic/corrupted/bad.bmp --out -` (corrupted/empty falsely `NO THREATS FOUND`) |
| TIFF | `FULL` | FAIL | `target/release/viewpoint testdata/external/repos/image_rs/tests/images/tiff/mandrill.tiff --out -` (4 bogus flag-like hits; bad/empty clean) |
| WebP | `FULL` | FAIL | `target/release/viewpoint testdata/external/synthetic/corrupted/bad.webp --out -` (corrupted/empty falsely `NO THREATS FOUND`) |
| AVIF / HEIC | `PARTIAL` | PASS | `target/release/viewpoint testdata/external/repos/tika/tika-parsers/tika-parsers-standard/tika-parsers-standard-modules/tika-parser-image-module/src/test/resources/test-documents/testAVIF.avif --out -` |
| ICO | `PARTIAL` | PASS | `target/release/viewpoint testdata/external/repos/image_rs/tests/images/ico/valid_ico.ico --out -` |
| PSD | `PARTIAL` | FAIL | `target/release/viewpoint testdata/external/repos/tika/tika-parsers/tika-parsers-standard/tika-parsers-standard-modules/tika-parser-image-module/src/test/resources/test-documents/testPSD_xmp.psd --out -` (false `SUSPICIOUS` on PNG preview) |
| SVG | `PARTIAL` | PASS | `target/release/viewpoint testdata/external/repos/tika/tika-parsers/tika-parsers-standard/tika-parsers-standard-modules/tika-parser-pkg-module/src/test/resources/test-documents/testSVG.svg --out -` |
| RAW (CR2, DNG, NEF, ARW) | `IDENTIFY ONLY` | FAIL | `target/release/viewpoint testdata/external/repos/tika/tika-parsers/tika-parsers-standard/tika-parsers-standard-modules/tika-parser-image-module/src/test/resources/test-documents/testCR2.cr2` (false `SUSPICIOUS` extension mismatch; `testDNG_bigtiff.dng` = `binary`) |

### Documents & Email
| Format | Support | Status | Representative Command |
|---|---|---|---|
| PDF | `FULL` | FAIL | `target/release/viewpoint testdata/external/extra/pdfcpu/pkg/testdata/pdf20/withOffsetStart.pdf --out -` (misidentified as `text` → `SUSPICIOUS`; corrupted/truncated/empty clean) |
| Office (DOC/XLS/PPT/DOCX/XLSX/PPTX/ODT) | `PARTIAL` | FAIL | `target/release/viewpoint testdata/external/repos/oletools/tests/test-data/basic/encrypted.docx` (`NO THREATS FOUND`!); `embedded-simple-2007.{pptx,pptm}` false `SUSPICIOUS` |
| EPUB | `PARTIAL` | FAIL | `target/release/viewpoint testdata/external/repos/tika/.../testEPUB_multi-metadata-vals.epub --out -` (misidentified as `zip`) |
| JSON / XML / HTML | `FULL` | FAIL | `target/release/viewpoint testdata/external/synthetic/corrupted/bad.json --out -` (corrupted/empty clean; `testXXE.xml` not flagged) |
| SQLite 3 | `PARTIAL` | FAIL | `target/release/viewpoint testdata/external/synthetic/corrupted/bad.sqlite --out -` (bogus header values, `NO THREATS FOUND`) |
| RTF / Markdown / YAML / CSV | `IDENTIFY ONLY` | PASS | `target/release/viewpoint testdata/external/synthetic/csv/sample.csv --out -` (expected fallback) |
| EML | `FULL` | FAIL | `target/release/viewpoint testdata/external/repos/mikel_mail/spec/fixtures/emails/error_emails/bad_subject.eml --out -` (duplicate Reply-To mismatch; bogus `.b64_at_2888` in rfc822) |

### Archives
| Format | Support | Status | Representative Command |
|---|---|---|---|
| ZIP | `FULL` | FAIL | `target/release/viewpoint testdata/external/repos/zip2/tests/data/lzma.zip --out -` (silent 0-child skip, `unres=0`, `NO THREATS FOUND`) |
| TAR | `FULL` | FAIL | `target/release/viewpoint testdata/external/synthetic/truncated/tar_half.tar --out -` (`tar_entries: 5` vs `tar -tf` 2, 0 children, `NO THREATS FOUND`) |
| GZIP | `FULL` | FAIL | `target/release/viewpoint testdata/external/synthetic/bombs/bomb_20m.gz` (returns `NO THREATS FOUND`) |
| BZIP2 | `FULL` | FAIL | `target/release/viewpoint testdata/external/decoded/test_compat_bzip2_1.tbz` (false `SUSPICIOUS` extension mismatch) |
| XZ | `FULL` | FAIL | `target/release/viewpoint testdata/external/repos/xz/tests/files/bad-0-empty.xz` (10 `bad-*.xz` return `NO THREATS FOUND` despite `unresolved`) |
| Zstandard (Zstd) | `FULL` | FAIL | `target/release/viewpoint testdata/external/synthetic/truncated/zst_half.zst --out -` (`NO THREATS FOUND`, `unres=0`) |
| 7z | `PARTIAL` | FAIL | `target/release/viewpoint testdata/external/synthetic/truncated/7z_half.7z --out -` (silent `NO THREATS FOUND`) |
| CAB | `FULL` | FAIL | `target/release/viewpoint testdata/external/synthetic/corrupted/bad.cab --out -` (`NO THREATS FOUND` despite `unresolved`) |
| RAR (RAR4/RAR5) | `IDENTIFY ONLY` | FAIL | `target/release/viewpoint testdata/external/decoded/test_read_format_rar.rar` (`NO THREATS FOUND` despite `unresolved`) |

### Programs
| Format | Support | Status | Representative Command |
|---|---|---|---|
| ELF (32/64) | `PARTIAL` | FAIL | `target/release/viewpoint testdata/external/synthetic/corrupted/bad.elf --out -` (`NO THREATS FOUND`; ELF JSON `sections` empty) |
| PE / COFF | `FULL` | FAIL | `target/release/viewpoint testdata/external/synthetic/corrupted/bad.exe --out -` (`NO THREATS FOUND`) |
| Mach-O (thin & fat 32/64) | `PARTIAL` | PASS | `target/release/viewpoint testdata/external/extra/goblin/assets/hello_world_fat_binaries --out -` |
| WebAssembly (WASM) | `PARTIAL` | FAIL | `target/release/viewpoint testdata/external/synthetic/corrupted/bad.wasm --out -` (`NO THREATS FOUND`, `unres=0`) |
| Java `.class` | `PARTIAL` | FAIL | `target/release/viewpoint testdata/external/synthetic/corrupted/bad.class --out -` (`NO THREATS FOUND`, `unres=0`) |
| JAR | `PARTIAL` | PASS | `target/release/viewpoint testdata/external/repos/tika/.../testJAR_with_PEHDR.jar --out -` |
| Windows `.lnk` | `FULL` | FAIL | `target/release/viewpoint testdata/external/decoded/lnk/padded_cli_arguments.lnk` (misses `cmd.exe /c ... jsc.exe ... ^st^art` dropper) |

### Network Captures, Media & Scripts
| Format | Support | Status | Representative Command |
|---|---|---|---|
| PCAP | `FULL` | FAIL | `target/release/viewpoint testdata/external/synthetic/corrupted/bad.pcap --out -` (`NO THREATS FOUND` despite `unresolved`) |
| PCAPNG | `FULL` | FAIL | `target/release/viewpoint testdata/external/synthetic/corrupted/bad.pcapng --out -` (`NO THREATS FOUND` despite `unresolved`) |
| WAV / AVI | `PARTIAL` | FAIL | `target/release/viewpoint testdata/external/synthetic/corrupted/bad.wav --out -` (`NO THREATS FOUND`, `unres=0`) |
| FLAC / OGG / MP3 | `PARTIAL` | FAIL | `target/release/viewpoint testdata/external/repos/tika/.../testFLAC_coverArt.flac` (false `SUSPICIOUS` `high:Embedded PNG`) |
| MP4 / MOV / M4A | `PARTIAL` | FAIL | `target/release/viewpoint testdata/external/repos/tika/.../testMP4_drm.m4a --out -` (`NO THREATS FOUND`, `unres=0`) |
| MKV / WebM | `PARTIAL` | FAIL | `target/release/viewpoint testdata/external/synthetic/corrupted/bad.mkv --out -` (`NO THREATS FOUND`, `unres=0`) |
| Shell / Python / JS / PowerShell | `FULL` | FAIL | `target/release/viewpoint samples/script_clean.sh` (false `LOW` finding on `#!/bin/sh` shebang) |

---

## 4. Reports, SQLite Store & TUI

| Feature | Status | Command / Notes |
|---|---|---|
| JSON report schema & validity (`--out -` vs `report.json`) | FAIL | `target/release/viewpoint samples/macro_autorun_demo.doc --out -` (`verdict` field missing) |
| Markdown report (`report.md`) | FAIL | Missing verdict; findings/IDs/ANSI cleanliness PASS |
| HTML report (`report.html`) + XSS escaping + CSP | FAIL | XSS escaping & CSP `default-src 'none'` PASS; missing verdict |
| Extracted files + path traversal sanitization | PASS | `target/release/viewpoint testdata/external/synthetic/traversal/zip_slip.zip --out /tmp/vp_audit_reports/zip_slip` |
| Compare `--out <dir>` (`compare.json`, `compare.md`) | PASS | `target/release/viewpoint samples/doc_clean.doc samples/macro_autorun_demo.doc --out /tmp/vp_audit_reports/compare` (note: no `compare.html`) |
| Directory `--out <dir>` | PASS | `target/release/viewpoint samples --out /tmp/vp_audit_reports/dir_samples` (note: no top-level index report) |
| SQLite store (`history.db` schema, integrity, CLI recording) | PASS | `XDG_DATA_HOME=/tmp/vp_audit_xdg sqlite3 /tmp/vp_audit_xdg/viewpoint/history.db "PRAGMA integrity_check;"` (TUI/compare/dir not recorded; `notes` lacks FK) |
| TUI top-level screens (`Home`, `Browser`, `CanScan`, `Workspaces`, `History`, `Help`) at `80x24`, `120x40`, `60x18`, `40x12` | PASS | Real PTY (`TIOCSWINSZ` + `pyte`, DSR `\x1b[6n` -> `\x1b[1;1R`) |
| TUI investigation screen & all 8 tabs (`1`-`8`, `Tab`/`Shift-Tab`, arrows, scroll, jump, Hex `[`/`]`, Search `/`, Help `?`, `Esc`, `h`, `r`, `q`) at `80x24`, `120x40`, `60x18` | PASS | Real PTY opening `samples/macro_autorun_demo.doc` & `samples/phish_demo.eml` |
| TUI Export modal (`e`) at `40x12` | FAIL | Tight border overlap (`││MD, HTML + extracted)               ││`), no crash |
| TUI terminal cleanup (alt-screen exit + cursor restore) | PASS | Verified on all PTY runs |

---

## v1.5.6 Re-verification Addendum

Re-ran `FAIL` rows against `target/release/viewpoint` after fixes `1c41ffc..d3bf07f` (`cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo build --release`, and `bash tests/verify.sh` all exit `0`, `PASS=65 FAIL=0 NOT_TESTED=0`):

| Audit Row | v1.5.6 Status | Observed Output |
|---|---|---|
| RAR4 / RAR5 / `nested_15.zip` / `zeros_70mib.bin` / `bad.{jpg,pcap,pcapng,cab}` (P-01) | PASS | `[?] INCOMPLETE CHECK` |
| `bomb_20m.gz` (P-02) | PASS | `[!!] DANGEROUS` (stopped at `101x` ratio) |
| `encrypted.docx` (P-03) | PASS | `[?] INCOMPLETE CHECK` |
| `aes256_pw.zip` PTY password prompt (P-04) | PASS | `secret.txt=True`, `FLAG=True` (`FLAG{pw_prompt_works}`) |
| `lzma.zip` / `ppmd.zip` (P-05) | PASS | `[?] INCOMPLETE CHECK` |
| `empty.pdf` / `bad.sqlite` / `pdf_half.pdf` (P-06) | PASS | `[?] INCOMPLETE CHECK` |
| `tar_half.tar` / `7z_half.7z` / `zst_half.zst` / `lnk_half.lnk` / `xcrn0g04.png` / `testMP4_drm.m4a` (P-06) | FAIL (OPEN) | Still `[ok] NO THREATS FOUND` |
| `testCR2.cr2` / `testDNG_bigtiff.dng` (P-07) | PASS | `[ok] NO THREATS FOUND` |
| `embedded-simple-2007.{pptx,pptm}` (P-08) | PASS | `[ok] NO THREATS FOUND` |
| `testPSD_xmp.psd` (P-09) | PASS | `[ok] NO THREATS FOUND` |
| `verdict` in JSON / MD / HTML (P-10) | PASS | `verdict.level == "dangerous"` on `macro_autorun_demo.doc` |
| `aes_archive.zip` (P-11) | PASS | `[?] INCOMPLETE CHECK` |
| `test_compat_bzip2_1.tbz` (P-12) | PASS | `[ok] NO THREATS FOUND` |
| `testFLAC_coverArt.flac` (P-13) | PASS | `[ok] NO THREATS FOUND` |
| `padded_cli_arguments.lnk` (P-14) | PASS | `[!] SUSPICIOUS` |
| `all_encodings.txt` decoders (P-15) | PASS | `['base64_token', 'binary', 'hex', 'morse', 'octal', 'rot13', 'url_decode']` |
| `withOffsetStart.pdf` (P-16) | PASS (ID) | `primary: pdf` (`verdict: suspicious`) |
| `testEPUB_multi-metadata-vals.epub` (P-18) | PASS | `primary: epub` |
| `bad_subject.eml` Reply-To mismatch (P-19) | PASS | `Reply-To findings: []` |
| `samples/script_clean.sh` (P-20) | PASS | `[ok] NO THREATS FOUND` (`findings: 0`) |
| PDF metadata keys (P-27) | PASS | `['header', 'pages_approx', 'encrypted', 'objects']` |
| `notes` FK constraint (P-29) | PASS | Enforced with `PRAGMA foreign_keys = ON` |
