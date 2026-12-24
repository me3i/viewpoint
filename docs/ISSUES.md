# VIEWPOINT Known Issues & Limitations

## Resolved
- **Odd-aligned UTF-16 string detection:** Fixed in `crates/viewpoint-core/src/strings.rs` by advancing by 1 byte instead of 2 when no UTF-16 run matched.
- **False-positive signature carving inside ELF `.rodata`:** Fixed in `crates/viewpoint-analyzers/src/discovery.rs` by adding structural header validation for `sqlite`, `gif`, `7z`, and `xz`, and skipping recursive carving inside `.carved_*` slices.

## Open Limitations
- `ratatui`/`crossterm`/`clap`/`rusqlite` were not present in the offline cache initially; implemented pure-Rust TUI (`viewpoint-tui`), CLI parser, hashes, and thin safe `libsqlite3` FFI wrapper (`viewpoint-store`), recorded in `docs/DECISIONS.md`.
- Interactive TUI could not be driven interactively with a live PTY inside the non-interactive shell; rendering and key handling are unit-tested at 80x24.
- Stage 3 full parsers for media containers, Office/EPUB archives, Mach-O/WASM, and full TCP stream reassembly remain open for further depth.
