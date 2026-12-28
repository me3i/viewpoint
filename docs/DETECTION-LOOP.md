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
