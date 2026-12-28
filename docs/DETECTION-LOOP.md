# VIEWPOINT Detection & False-Positive Loop (`v1.10.0`)

Honest static-detection evaluation using benign, non-executable test fixtures exhibiting real techniques (no live malware, no CRACK or stego module changes).

## New Detection Coverage Added

1. **Extended LOLBin patterns** (`crates/viewpoint-analyzers/src/script.rs`)
   - `certutil` (`-urlcache`, `-decode`, `-encode`)
   - `bitsadmin` (`/transfer`, `/create`, `/addfile`)
   - `mshta` (remote URL / `vbscript:` / `javascript:`)
   - `regsvr32` (`/i:https?://`, `scrobj.dll`, `/s /u`)
   - `rundll32` (`javascript:`, `url.dll,FileProtocolHandler`, remote UNC/HTTP)
   - `wmic` (`process call create`, `/node:`)
   - `msiexec` (`/i https?://`)
   - `schtasks` (`/create ... /tr`)
   - `sc` (`create`/`config ... binPath=`)
2. **Process injection & credential-dumping indicator combos** (`crates/viewpoint-analyzers/src/script.rs`)
   - `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread`
   - `NtUnmapViewOfSection` + `SetThreadContext`
   - `comsvcs.dll` + `MiniDump`
   - `MiniDumpWriteDump` + `lsass`
   - `sekurlsa::logonpasswords`
   - `reg save HKLM\SAM|SYSTEM|SECURITY`
   - `ntdsutil` + `create full`
3. **14 new original built-in YARA-X rules** (`crates/viewpoint-analyzers/src/yara_rules.rs`)
   - `viewpoint_lolbin_certutil_urlcache`, `viewpoint_lolbin_bitsadmin_transfer`, `viewpoint_lolbin_mshta_remote`, `viewpoint_lolbin_regsvr32_scrobj`
   - `viewpoint_process_injection_api_combo`, `viewpoint_lsass_minidump_pattern`, `viewpoint_sam_hive_reg_save`
   - `viewpoint_webshell_php_request_exec`, `viewpoint_webshell_aspx_process_exec`, `viewpoint_webshell_jsp_runtime_exec`
   - `viewpoint_c2_beacon_config_shape`
   - `viewpoint_ps_hidden_encoded_loader`, `viewpoint_js_charcode_eval_loader`
   - `viewpoint_html_cred_harvest_form`
4. **Cross-artifact drop-and-flag correlation** (`crates/viewpoint-core/src/engine.rs`)
   - Combines flagged parent/dropper + flagged extracted executable/script child into a single `category: "correlation"` finding referencing both artifact IDs (`Severity::High` / `Critical`).
5. **TUI `SPECTROGRAM` tab** (`crates/viewpoint-tui/src/lib.rs`)
   - Automatically shown when any extracted spectrogram artifact (`*.spectrogram.txt` / `wav_spectrogram`) is present; accessible via `Tab`, arrows, or key `9`.

## Evaluation Results

### Positive Fixtures (23 / 23 HIT — 100%)
All 23 benign static technique fixtures triggered `Medium`/`High`/`Critical` findings with real offsets and evidence:
`certutil.bat`, `bitsadmin.bat`, `mshta.bat`, `regsvr32.bat`, `rundll32.bat`, `wmic.bat`, `msiexec.bat`, `schtasks.bat`, `sc_svc.bat`, `inject_apis.txt`, `hollow_apis.txt`, `lsass_comsvcs.bat`, `lsass_mimikatz.txt`, `reg_sam.bat`, `ntdsutil.bat`, `webshell.php`, `webshell.aspx`, `webshell.jsp`, `beacon_cfg.json`, `ps_hidden.ps1`, `js_charcode.js`, `phish_form.html`, `eicar.txt`.

### Clean Files False-Positive Check (0 / 10 FP — 0%)
All 10 clean fixtures produced zero `Medium`/`High`/`Critical` findings:
`clean_login.html` (relative `/login` password form), `clean_app.js`, `clean_api.php` (`htmlspecialchars`), `clean_notes.txt` (single API mention `VirtualAllocEx` in prose), `clean_cfg.json`, `samples/doc_clean.doc`, `samples/email_clean.eml`, `samples/script_clean.sh`, `samples/shortcut_clean.lnk`, `samples/text_clean.txt`.

## Out-of-Scope
- Dynamic execution / sandbox detonation (VIEWPOINT is strictly static, never executes analyzed files).
- Encrypted/packed C2 configs or shellcode payloads requiring runtime decryption keys.
- Signature-based detection parity claims against commercial AV engines.

---

## v1.11.0 — WHO & WHEN Block + Steganography CRACK Feasibility Assessment

### Part 1: `WHO & WHEN` Authorship & Provenance Block
Implemented `viewpoint_core::verdict::build_who_and_when(&InvestigationReport)` and surfaced it on both the **CLI summary** and the **TUI `OVERVIEW` tab** (single- and multi-artifact files). Every entry comes strictly from already-extracted metadata; absent fields are omitted.

Verified on real files:
- **`letter-image.jpg`**:
  - `Device`: `Make: Canon | Model: Canon EOS R6 | BodySerialNumber: 083021002010 | LensModel: EF50mm f/1.8 STM | LensSerialNumber: 000029720b`
  - `Tools`: `GIMP 2.10.28 -> 2.10.28 -> Adobe Photoshop Lightroom Classic 10.2 (Macintosh) -> Adobe Photoshop Camera Raw 14.0 -> Adobe Photoshop Camera Raw 14.0.1 (Windows) -> Adobe Photoshop 22.4 (Windows) (+1 more)`
  - `GPS`: `GPSLatitude: 51.514418° (N), GPSLongitude: -0.094093° (W), GPSTimeStamp: 13:37:33 UTC`
  - `When`: `CreateDate: 2022:02:25 13:37:33 | DateCreated: 20220215 | DateTime: 2022:02:15 17:23:40 | ...`
- **`ransom-letter.doc`**:
  - `Who`: `author: Ann Gree Shepherd | last_modified_by: user`
  - `Tools`: `Normal -> Microsoft Office Word`
  - `When`: `created: 2022-02-16 10:13:00 UTC | modified: 2022-02-23 09:09:00 UTC`
  - `Revs`: `office revision: 4`
- **`ransom-letter.pdf`**:
  - `Who`: `author: Ann Gree Shepherd`
  - `Tools`: `Microsoft® Word 2016`
  - `When`: `creation_date: 2022-02-23 11:10:36+02:00 | mod_date: 2022-02-23 11:10:36+02:00 | ...`
  - `Revs`: `pdf revisions: 2`

### Part 2: Steganography Passphrase Attacks (Honest Feasibility Assessment)
Neither `steghide`, `outguess`, nor `DeepSound` reference binaries are installed in this offline environment to generate ground-truth compatibility fixtures. Following the project's honesty rules (never ship unverified/fake crackers):
- **steghide** (JPEG/BMP/WAV/AU): *Deferred / infeasible to verify blind* — requires bit-exact `MHashKeyGen` + `Selector` PRNG + `EmbData` + libmcrypt Rijndael-128 verification against real `steghide 0.5.1` output.
- **outguess** (JPEG): *Deferred / infeasible to verify blind* — requires bit-exact version-specific RC4 PRNG + DCT coefficient header verification against real `outguess` output.
- **DeepSound** (WAV): *Checked bytes on `3301.wav`* — no `DSCF` magic header found in raw bytes or 1/2/4-bit LSB streams (MSB-first). Full AES-256-CBC `DSCF` verifier deferred until a real DeepSound v2 reference fixture is available.
- Consequently, `stegosteg_1559008553457.jpg` and `Cicada_3301_1586991734089.zip` (`3301.wav` + `welcome.jpg`) remain **honestly OUT-OF-SCOPE** (unsolved) without guessing or fabricating results.

---

## v1.11.1 — Local `steghide 0.5.1` Verification & `tests/verify.sh` Gate

- **Ground-truth check with local `steghide version 0.5.1`:**
  - Verified full embed/info/extract roundtrip on a freshly generated JPEG (`cover.jpg` + `in.txt` `"VIEWPOINT_STEGHIDE_GT_123"` with passphrase `"secret"`): `rijndael-128, cbc`, compressed=yes.
  - Checked `/home/mei/Downloads/stegosteg_1559008553457.jpg` with `steghide info/extract -p ""`: **it uses an empty passphrase (`""`)** and embeds `steganopayload2248.txt` (`13.0 Byte`, `rijndael-128, cbc`, compressed=yes) containing **`SpaghettiSteg`**.
- **Pure-Rust CRACK engine decision (honesty rule):**
  - Our initial pure-Rust `steghide` `Selector`/`RandomSource`/`JpegFile` probe did **not** match `steghide 0.5.1`'s exact embedded 24-bit magic header bit-for-bit on the real sample. Per instructions, **we did NOT ship an unverified/broken `steghide` cracker in `CRACK`**.
  - Next step to finish pure-Rust `steghide` support cleanly: port `steghide 0.5.1`'s exact `MHashPP` + `RandomSource` + `Selector` + `JpegFile` coefficient ordering and assert bit-exact extraction against `stego.jpg` (`"VIEWPOINT_STEGHIDE_GT_123"`) and `stegosteg_1559008553457.jpg` (`"SpaghettiSteg"`).
- **End-to-end verification:**
  - `bash tests/verify.sh` → **`PASS=65 FAIL=0 NOT_TESTED=0`** (exit `0`).
  - Note: gathering 15–20 new external CTF archive downloads remains pending for a future online session.
