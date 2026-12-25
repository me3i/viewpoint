<p align="center">
  <img src="assets/viewpoint-banner.svg" alt="VIEWPOINT — THE OMNISCIENT EYE" width="730">
</p>

<p align="center">
  <strong>THE OMNISCIENT EYE. Nothing goes unseen.</strong><br>
  Local, offline, pure-Rust forensic investigation engine.
</p>

---

Takes any digital artifact and automatically identifies, analyzes, extracts, decodes recursively, correlates evidence, and explains what is inside — without requiring the analyst to guess which tool or flag to run.

## Usage

```text
viewpoint                   Open the interactive terminal environment
viewpoint <path>            Full automatic discovery of a file or directory
viewpoint <a> <b>           Investigate and compare two files
viewpoint <path> --deep     Alias for default maximum analysis capacity (always active)
viewpoint <path> --out <dir>  Save HTML, Markdown, JSON reports and extracted files
viewpoint <path> --out -    Print JSON report to stdout
viewpoint -                 Read artifact from stdin
viewpoint doctor            Version, capabilities, and health check
```

Encrypted ZIP and encrypted 7z archives prompt once for a password on an interactive terminal (hidden input, never stored or logged, zeroed in memory after use).

## TUI Screens & Theme
- Theme: blush pink (`#F4A7B9`) accents fading to white with crimson (`#C0303A`) borders.
- Screens: `[h]` Home, `[b]`/`[i]` Browse, `[c]` Can Scan capabilities, `[w]` Workspaces, `[y]` History, and the 8-tab Investigation view (`[1]`-`[8]`, `[?]` for full keybinding help).

## Additional Capabilities
- **EML** email parsing (headers, MIME parts, attachments)
- **Windows `.lnk`** shortcut inspection
- **YARA-X** local rule scanning (`~/.config/viewpoint/rules/`)

## Exit Codes
- `0`: Completed successfully
- `1`: I/O or runtime error
- `2`: Invalid command-line usage
- `130`: Interrupted

## Build & Install

```bash
cargo build --release --offline
cargo install --path crates/viewpoint-cli --offline
```

## Known Limits
- **Maximum (Deep) limits are always active** (`--deep` is kept as a compatibility alias):
  - **Per-artifact cap:** `32 MiB` for GZIP/Zlib/BZIP2/XZ/Zstd/7z/CAB decompression, ZIP/TAR entry extraction, embedded signature carving, GIF/BMP/WebP trailing extraction, JSON parsing, UTF-16 string scanning, and hex-view byte retention.
  - **Text decoding cap:** `16 MiB` (reports partial prefix inspection when exceeded).
  - **Total extraction & engine caps:** Archive total extraction `128 MiB`; engine max file `128 MiB`, total extracted `512 MiB`, recursion depth `12`, artifacts `512`, decode chain `10`, time budget `240s`.
  - **Archive & decompression bomb safety:** Max `256` entries per archive; compression bomb ratio guard stops `>= 100x` expansion for outputs `>= 1 MiB` across GZIP, Zlib, Deflate, ZIP, BZIP2, XZ, Zstd, 7z, PDF FlateDecode, PNG zTXt/iTXt/IDAT, and PPT OLE streams, producing a `HIGH` finding and `DANGEROUS` verdict.
  - **Directory scan cap:** Capped at `64` files per invocation (prints a note when exceeded).
  - **Bounded decompression:** Streams exceeding size or ratio caps are stopped cleanly and recorded in `unresolved` / `limits_hit`.
  - **Depth limits:** Reaching the decode chain or recursion depth limit records a `limit_hit` unresolved entry and yields `INCOMPLETE CHECK`.
- **Format gaps vs `SPEC.md`:** **RAR** is header-only (proprietary; no safe pure-Rust unrar crate). Dedicated analyzers for **RAW** images, **RTF**, **Markdown**, **YAML**, **CSV**, and **JAR** manifests are not yet implemented (falls back to generic text/ZIP/binary inspection).
- **TUI:** `ratatui`/`crossterm` sends DSR `\x1b[6n` on startup and expects a terminal emulator that responds with `\x1b[row;colR`.

## Status
Under active development (see [docs/PROGRESS.md](docs/PROGRESS.md), [docs/CAPABILITIES.md](docs/CAPABILITIES.md), and [docs/ISSUES.md](docs/ISSUES.md)).
