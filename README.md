# VIEWPOINT

**GOD'S EYE. Nothing goes unseen.**

Local, offline, pure-Rust forensic investigation engine. Takes any digital artifact and automatically identifies, analyzes, extracts, decodes recursively, correlates evidence, and explains what is inside — without requiring the analyst to guess which tool or flag to run.

## Usage

```text
viewpoint                   Open the interactive terminal environment
viewpoint <path>            Full automatic discovery of a file or directory
viewpoint <a> <b>           Investigate and compare two files
viewpoint <path> --deep     Advanced research mode (deeper carving, LSB, XOR, ciphers)
viewpoint <path> --out <dir>  Save HTML, Markdown, JSON reports and extracted files
viewpoint <path> --out -    Print JSON report to stdout
viewpoint -                 Read artifact from stdin
viewpoint doctor            Version, capabilities, and health check
```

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
- **8 MiB default / 32 MiB `--deep` per-artifact caps:** Applies to GZIP/Zlib/BZIP2/XZ/Zstd/7z/CAB decompression, ZIP/TAR entry extraction, embedded signature carving, GIF/BMP/WebP trailing extraction, JSON parsing, UTF-16 string scanning, and hex-view byte retention. Hitting a limit records an explicit unresolved item (and suggests `--deep` in default mode).
- **Text decoding cap:** `4 MiB` in default mode, `16 MiB` with `--deep` (reports partial prefix inspection when exceeded).
- **Total extraction & engine caps:** Archive total extraction `32 MiB` default / `128 MiB` `--deep`. Engine caps: max file `64 MiB` / `128 MiB`, total extracted `128 MiB` / `512 MiB`, recursion depth `6` / `12`, artifacts `128` / `512`, decode chain `5` / `10`.
- **Archive safety:** Max `256` entries per archive; compression bomb ratio guard rejects `>= 100x` expansion for outputs `>= 1 MiB`.
- **Directory scan cap:** Capped at `64` files per invocation (prints a note when exceeded).
- **Bounded decompression:** Streams exceeding the cap are rejected cleanly rather than emitting partial output.
- **Format gaps vs `SPEC.md`:** **RAR** is header-only (proprietary; no safe pure-Rust unrar crate). Dedicated analyzers for **RAW** images, **RTF**, **Markdown**, **YAML**, **CSV**, and **JAR** manifests are not yet implemented (falls back to generic text/ZIP/binary inspection).
- **TUI:** `ratatui`/`crossterm` sends DSR `\x1b[6n` on startup and expects a terminal emulator that responds with `\x1b[row;colR`.

## Status
Under active development (see [docs/PROGRESS.md](docs/PROGRESS.md), [docs/CAPABILITIES.md](docs/CAPABILITIES.md), and [docs/ISSUES.md](docs/ISSUES.md)).
