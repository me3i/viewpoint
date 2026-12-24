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

## Status
Under active development (see [docs/PROGRESS.md](docs/PROGRESS.md) and [docs/CAPABILITIES.md](docs/CAPABILITIES.md)).
