# VIEWPOINT Progress

## Current Stage
Stage 3 groups (1), (2), and (3) complete (Office/EPUB/JSON/XML/HTML + GIF/BMP/TIFF/WebP/steganography/LSB + PCAPNG/TCP stream reassembly/DNS/HTTP/TLS/credentials/file extraction). All checks and 81 tests passing.

## Done
- **Stage 3 Group (3) Network & PCAPNG:** Full PCAPNG container parsing (LE/BE SHB, IDB, EPB, SPB, NRB, ISB), L2/L3/L4 decoding (Ethernet+VLAN, Raw IP, Loopback, SLL/SLL2, IPv4, IPv6, TCP, UDP), TCP stream reassembly with out-of-order, duplicate, overlapping (consistent & conflicting), and gap reporting, DNS (UDP & TCP with compression pointers), HTTP/1.x (keep-alive, chunked, multipart upload, file extraction), TLS ClientHello/ServerHello metadata (SNI, ALPN, versions), and plaintext credential detection (Basic, Bearer, form password, FTP USER/PASS, SMTP AUTH PLAIN). Verified with 5 synthetic E2E tests including ordinary traffic producing no high findings.
- **Fresh Reviewer Audit (`9e3c74f`):** Checked every doc claim against code and tests; corrected all tracking docs.
- **Mature Crate Migration (`9cb7bfc`):** `sha2`/`md-5`/`sha1`/`sha3`/`blake2`/`blake3`/`hmac`, `rusqlite`, `clap`, `ratatui` + `crossterm`. Zero `unsafe` in application crates.
- **Live PTY TUI Verification (`1263beb`):** Verified in an 80×24 Python PTY; fixed tab preservation on deep toggle, footer truncation at 80×24, and cursor restore.
- **Coverage Tests (`33cd082`):** `script`, `network`, `sqlite`, `tar`, `gzip`, `pe`, `png` LSB, `zip bomb`, 10 MiB large input, and hostile/truncated inputs.
- **Stage 1–2 Gaps (`1b55834`):** `SHA3-256`, `BLAKE2b-256`, `BLAKE3`, `HMAC-SHA256`, repeating-key XOR, TUI `Workspaces` & `History` screens.
- **ZIP Central Directory & Data Descriptors (`45be54a`):** Adopted `zip` crate with bounded extraction and local-header fallback.
- **ELF32 Section Headers (`e658a56`):** Added ELF32 section parsing, RWX, and entropy flags.
- **JPEG / PDF / Discovery (`211c2b4`):** Proper SOS byte-stuffing/RST skip, `/FlateDecode` gating, and ZIP/GIF/XZ carve end markers.
- **Decoding & Crypto/XOR (`04efb35`, `4fa892f`):** UTF-8-safe escapes, single `%XX` URL decode, JWT & embedded hash detection, ASCII-keyed repeating XOR recovery.
- **Engine Correlation (`37b4b4b`):** Queue dedup, no extension mismatch on derived artifacts, no high-entropy finding on compressed formats, same-offset finding merging, parent/child tree summary.
- **CLI Safety & UX (`3b7ce96`):** Safe escaped decoded text preview, flag highlighting, tree output, `compare --out <dir>`, `SIGINT` handler (exit code `130`).
- **Remaining Unit Tests:** Added tests for `report`, `strings` (UTF-16BE/odd LE), `png` (`zTXt`/`pHYs`/`tIME`/CRC), and `jpeg` (SOS byte-stuffing).

## Verification
- `cargo fmt --all -- --check`: PASS (0 diffs)
- `cargo clippy --all-targets --offline -- -D warnings`: PASS (0 warnings)
- `cargo test --offline`: PASS (58 passed, 0 failed)
- `cargo build --release --offline`: PASS
