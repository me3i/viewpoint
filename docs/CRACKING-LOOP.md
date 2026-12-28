# VIEWPOINT Cracking & Forensics Improvement Loop

Honest evaluation log against real CTF/forensics challenge files (no fabricated decodings, no live malware).
Rules:
- Every challenge's result is recorded from actual `viewpoint --deep --out -` runs.
- Each miss is honestly classified as **FIXABLE** (a real static analysis/parsing/metadata/decoding gap VIEWPOINT can implement offline in pure Rust) or **OUT-OF-SCOPE** (requires a passphrase, external hint/OSINT, or proprietary/encrypted tool output).

## Round 1 — Baseline & Fixes (v1.9.0 → `ac89b68`)

### Real Challenge Inventory (`~/Downloads/` & `samples/`)

| # | File | Format | Known / Intended Solution | Baseline Result | Post-Round 1 Result | Verdict |
|---|---|---|---|---|---|---|
| 1 | `secretaudio_1559007588454.wav` | WAV PCM | Spectrogram text: `Super Secret Message` | Missed (no PCM forensics) | **SOLVED** — extracted `spectrogram.txt` (`Super Secret Message`, 18 bursts, 900–3500 Hz) | FIXABLE → FIXED (`55e1775`) |
| 2 | `letter-image.jpg` | JPEG | EXIF `UserComment`: `THM{238956}` + GPS/XMP/IPTC | Partial EXIF | **SOLVED** — `THM{238956}`, GPS `51.514418, -0.094093`, lens/body serials, 60+ XMP tags, IPTC dates, thumbnail extracted | FIXABLE → FIXED (`7c9e58b`) |
| 3 | `ransom-letter.doc` | OLE2 DOC | Metadata + `THM{238956}` | Flag only | **SOLVED** — `THM{238956}` + full OLE2 SummaryInformation (`Pay NOW`, `Ann Gree Shepherd`, `Normal`, rev 4, 1m edit time, 51 words) | FIXABLE → FIXED (`f14d815`) |
| 4 | `ransom-letter.pdf` | PDF 1.7 | Metadata + XMP + streams | Partial | **SOLVED** — full `/Info` dict, formatted dates, incremental revisions (2), XMP `CreatorTool` & `DocumentID`, 5 FlateDecode streams | FIXABLE → FIXED (`f14d815`) |
| 5 | `ransom-lettter-2-1645608985174.zip` | ZIP | Nested bundle of #2/#3/#4 | Extracted + `THM{238956}` | **SOLVED** — recursively extracted all 3 files + 7 child artifacts, recovered `THM{238956}` (1 noisy regex hit `uE{H6O?k}` in binary PDF stream noted) | SOLVED |
| 6 | `evidence-1700022726858.zip` / `traffic.pcapng` | PCAPNG | C2 PowerShell dropper (`install.ps1` → `notepad.exe`) | Extracted `http_s1_m1.bin` & `http_s2_m1.exe`, **0 High findings**, HTTP meta flooded by 120× duplicates | **SOLVED** — `suspicious` verdict, High finding `Download-and-run behavior (PowerShell download and Start-Process)`, clean deduplicated HTTP URLs (`install.ps1`, `notepad.exe`, `POST /`), full PE32+ metadata | FIXABLE → FIXED (`ac89b68`) |
| 7 | `stegosteg_1559008553457.jpg` | JPEG | Keyed DCT-domain stego (clean container, 0 trailing bytes, natural PoV chi² = `104.85`) | No container hiding | Decodes all 2,112 baseline DCT blocks, reports `~94` quality, `ac_stats`, `pov_chi_square`; cannot decrypt without passphrase | OUT-OF-SCOPE (passphrase-keyed DCT stego) |
| 8 | `Cicada_3301_1586991734089.zip` / `3301.wav` + `welcome.jpg` | ZIP/WAV/JPEG | DeepSound passphrase audio stego + OutGuess on JPEG | Extracted both files, clean containers (0 trailing bytes) | Extracted both files + full WAV signal stats (`29 bursts`, `lsb_ones=50.0%`); no unencrypted container/LSB/trailing payload | OUT-OF-SCOPE (passphrase/proprietary DeepSound + OutGuess) |
| 9 | `68747470733a2f2f692e696d6775722e636f6d2f73364d744b66782e6a7067.jpeg` | JPEG | Clean JFIF image (0 metadata, 0 trailing bytes) | No findings | Clean container; no metadata or trailing bytes | OUT-OF-SCOPE (no container payload) |
| 10 | `samples/macro_autorun_demo.doc` | OLE2 DOC | Auto-run VBA macro detection | **SOLVED** | **SOLVED** (regression suite) | SOLVED |
| 11 | `samples/script_ps_encoded.ps1` | PS1 | UTF-16LE Base64 encoded PowerShell | **SOLVED** | **SOLVED** (regression suite) | SOLVED |
| 12 | `samples/script_js_obfuscated.js` | JS | `atob` / `fromCharCode` / string join unmasking | **SOLVED** | **SOLVED** (regression suite) | SOLVED |
| 13 | `samples/script_shell_b64.sh` | SH | Shell Base64 pipeline decode | **SOLVED** | **SOLVED** (regression suite) | SOLVED |
| 14 | `samples/puzzle_encodings.txt` | TXT | Base58 / Ascii85 / ZWSP / whitespace stego | **SOLVED** | **SOLVED** (regression suite) | SOLVED |
| 15 | `samples/shortcut_suspicious.lnk` | LNK | Suspicious shortcut target & arguments | **SOLVED** | **SOLVED** (regression suite) | SOLVED |
| 16 | `samples/phish_demo.eml` | EML | Reply-To mismatch & link text mismatch | **SOLVED** | **SOLVED** (regression suite) | SOLVED |

### Round 1 Solve Rate Summary
- **Fixable / Solvable challenges:** **13 / 13 (100%)**
- **Out-of-Scope (passphrase-protected / proprietary stego / no container payload):** **3** (`stegosteg_1559008553457.jpg`, `Cicada_3301` (`3301.wav` + `welcome.jpg`), `imgur .jpeg`)
- **Automated unit & E2E tests:** 200+ tests across `viewpoint-core`, `viewpoint-analyzers`, `viewpoint-report`, `viewpoint-store`, `viewpoint-tui`, `viewpoint-cli`.

### Remaining Out-of-Scope Items & Honest Limitations
1. Passphrase-protected DCT steganography (`steghide`, `outguess`, `F5`) without the passphrase.
2. Proprietary encrypted audio steganography (`DeepSound`) without the passphrase.
3. Clean images where the clue lives strictly in human visual perception (not metadata, trailing data, LSBs, or unencrypted DCT LSBs).
4. Encrypted `multipart/encrypted` WinRM/PSRP traffic without session keys (reported honestly as `unresolved`).
