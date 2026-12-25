# VIEWPOINT: MASTER BUILD BRIEF
**THE OMNISCIENT EYE. Nothing goes unseen.**

You are the lead engineer and orchestrator. This file is your complete context and it supersedes any older SPEC.md or AGENTS.md.

## 0. First actions
1. Save a full copy of this file as `SPEC.md`.
2. Write `AGENTS.md` (under 120 lines) from sections 2, 3, 10, 11 and 12, so every session and subagent inherits them.
3. If `docs/PROGRESS.md` exists, resume from it. Otherwise `git init` and start.

## 1. The mission
We are building something large: an investigation engine that takes ANY digital artifact and tells the investigator everything that can be discovered about it, without being told what to look for.

Today an analyst or CTF player runs a dozen tools (file, strings, xxd, binwalk, exiftool, zsteg, tshark, a decoder website), guesses which to try, and joins the results in their head. VIEWPOINT replaces that with one local Rust application that decides what to run, runs it, follows every lead recursively, connects the evidence and explains it.

The loop at its heart:
identify -> analyze -> find leads -> extract or decode -> feed each result back into the loop -> correlate -> explain.
The loop ends only when nothing new appears or a resource limit is reached.

The ambition is machine-speed, expert-level investigation. The intelligence comes from a strong engine of analyzers, scoring and correlation that runs offline, not from a cloud model and not from claims. It should be a serious forensic platform that professionals could trust: never a demo, never a wrapper around other tools.

## 2. Design principles
1. **Maximum by default.** The user should never have to know which analyzer to enable. Everything relevant and safe runs automatically.
2. **Minimum commands and flags.** Intelligence replaces options.
3. **Truth over drama.** Never fabricate a decoding, a hidden payload or a capability. Show evidence.
4. **Depth and speed.** Parallel, streaming, memory-aware. Cheap results appear first while deeper work continues.
5. **Evidence is sacred.** Originals are never modified. Nothing analyzed is ever executed.

## 3. The whole command line
| Command | Behaviour |
|---|---|
| `viewpoint` | Opens the interactive terminal environment |
| `viewpoint <path>` | Full automatic discovery of a file or directory |
| `viewpoint <a> <b>` | Investigates and compares two files |
| `viewpoint <path> --deep` | Advanced research |
| `viewpoint <path> --out <dir>` | Also saves HTML, Markdown and JSON reports and extracted files |
| `viewpoint doctor` | Version, capabilities, health |

`--deep` and `--out` are the only analysis flags. `-` reads stdin. `--out -` prints JSON to stdout. `--help` and `--version` are fine. If a password or key is needed, ask on a terminal; otherwise report it as unresolved. Color turns off automatically when not on a terminal, and NO_COLOR is honored. Do not add more flags or subcommands without recording why in docs/DECISIONS.md. Document exit codes.

**Default (no flag):** identify, hashes, metadata, structure, strings and indicators, entropy, every relevant analyzer, embedded-content discovery, recursive extraction, automatic decoding, correlation and a clear summary of what is inside.

**--deep:** everything above plus carving at every offset, all bit planes and LSB orders, XOR key search (single and repeating), classical cipher brute force, longer decoding chains, slack and unreferenced objects, packed and obfuscated code heuristics, deeper recursion and much larger time and memory budgets. Label brute-force results as candidates with scores.

"Maximum" never means unbounded: choose limits from the machine's memory and cores, and say clearly when a limit stopped something.

## 4. The interactive experience
A polished Ratatui and Crossterm forensic environment.
- Home: VIEWPOINT branding, THE OMNISCIENT EYE, INSPECT, DISCOVER, DECODE, WORKSPACES, HISTORY, SETTINGS, recent investigations, quick inspect, system status.
- File browser: directories, hidden files, sizes, detected types, path entry.
- Investigation: tabs OVERVIEW, STRUCTURE, METADATA, CONTENTS, DECODE, FINDINGS, HEX, REPORT; live progress; cancel; scrolling and search; open any finding to see its evidence and jump to the offset.
- Artifact tree showing what came out of what.
- Works from 80x24 upward. Calm and readable, no clutter. A toggle in the UI runs deep analysis.

## 5. Universal identification
Use magic bytes, internal structure, headers, footers, containers, MIME and extension mismatch. Report polyglots and multiple plausible readings.
- Images: PNG, JPEG, GIF, BMP, TIFF, WebP, AVIF, HEIC, ICO, SVG, PSD, RAW
- Documents: PDF, DOCX, XLSX, PPTX, ODT, EPUB, RTF, TXT, Markdown, HTML, XML, JSON, YAML, CSV
- Archives: ZIP, TAR, GZIP, BZIP2, XZ, Zstandard, 7z, RAR, CAB
- Executables: ELF, PE, Mach-O, WebAssembly, Java class, JAR
- Network: PCAP, PCAPNG
- Media: WAV, MP3, FLAC, OGG, M4A, MP4, MKV, AVI, MOV, WebM
- Data: SQLite and common database formats
- Code: Python, Rust, C, C++, JavaScript, TypeScript, Java, Shell, PowerShell, PHP, Ruby, Go, Lua, SQL

## 6. Analyzers
One trait and registry; select by artifact characteristics.
- **Images:** dimensions, color, depth, frames, ICC, EXIF, GPS, IPTC, XMP, thumbnails, text chunks, chunk and segment structure, CRCs, trailing data, size inconsistencies, LSB, bit planes, alpha and palette anomalies, common steganography extraction. Detection is not extraction: give channels and offsets.
- **Decoding:** Base64, Base64URL, Base32, Base16, hex, binary, ASCII, UTF-8/16/32, URL, HTML entities, Unicode and JSON escapes, ROT13, ROT47, Caesar, Morse, integer forms, compression. Validate, decode, score, re-identify, recurse; record the chain; detect cycles.
- **Crypto:** MD5, SHA1, SHA2, SHA3, BLAKE2, BLAKE3, CRC, HMAC, hash identification, frequency and entropy, XOR, cipher and container recognition; report algorithm, salts, IVs and KDF. Decrypt only with a supplied key. Never pretend modern encryption can be broken.
- **Binary:** hex and ASCII, Unicode strings, ELF headers, sections and segments, PE, Mach-O, WASM, symbols, imports, exports, resources, entropy map, suspicious regions, binary diff.
- **Documents:** PDF objects, JavaScript, embedded files, links, annotations, text, images; Office metadata, relationships, external links, macros, text; HTML/XML scripts and resources; EPUB manifest and chapters.
- **Archives:** listing, metadata, ratios, nesting, comments, encryption, integrity, suspicious names, path traversal, bombs, safe extraction.
- **Scripts:** static only; syntax-aware where possible; imports, URLs, IPs, domains, paths, encoded payloads, obfuscation, shell commands, suspicious APIs.
- **Network:** packet inventory, protocols, IPs, DNS, HTTP, TLS metadata, TCP reconstruction, UDP, timeline, ports, plaintext credentials, file extraction.

## 7. Extraction and correlation
Every child records parent, offset or location, method, format, hash and transformation history, forming a tree:
image.png -> appended ZIP -> payload.bin -> Base64 -> gzip -> text
Findings carry ID, title, category, severity, confidence, description, evidence, offset, extraction reference and analyzer. Mark each confirmed, extracted, decoded, probable, heuristic or unresolved. Combine related observations, remove duplicates, rank facts first. The summary answers: What is this? What is inside? What is suspicious? What could not be opened, and why?

## 8. Workspaces and reports
SQLite stores investigations, findings, artifacts, notes and history, supports reopening, comparing and export, and detects changed evidence by hash. It happens automatically; the UI manages it. Reports: self-contained professional HTML (no remote assets, artifact text escaped), Markdown and JSON with identity, hashes, metadata, structure, analyses run, tree, chains, findings, unresolved items and timestamps.

## 9. Engineering
Stable Rust for all application logic. Mature crates are welcome (ratatui, crossterm, clap, serde, rusqlite, rayon, memmap2, image, goblin, object, nom or winnow, or better). No Python, Node, shell-script or external-tool dependencies. No cloud, telemetry or app network use. Clean workspace with few crates, split further only when justified. Treat all input as hostile: bounds on size, depth, time and memory; safe temporary files; no unwrap/expect on input-derived data. Install with `cargo install --path crates/viewpoint-cli`; binary name `viewpoint`; works from any directory. Benchmark important paths.

## 10. Agents
Use subagents; you coordinate and merge.
- Architect: data models, interfaces and plan before parallel work.
- Builders: independent areas (engine, images, decode and crypto, binary and archives, documents and network, TUI, reports). Never two editing the same files.
- Tester: valid, empty, large, truncated, malformed, nested, encrypted, polyglot and hostile fixtures.
- Reviewer: fresh agent after each stage that distrusts reports, runs everything and hunts stubs, panics, unbounded memory and false claims. Fix findings before moving on.
Use superpowers, effective-rust and viewpoint-verify where they fit. Instructions here override any skill that asks for approval.

## 11. Stages and autonomy
The design is approved: do not wait for approval. After three different failed attempts, record a limitation and continue. Stay inside this folder; no sudo, force push or destructive commands.

- **Stage 1, must finish:** engine loop, identification, hashes, strings, entropy, decoding, discovery, recursive extraction, PNG and JPEG, findings, `viewpoint <path>`, `--deep` (for what exists), `--out`, and a TUI with home, browser, overview, findings and hex.
- **Stage 2:** workspaces and history, ELF and PE, ZIP, TAR, GZIP, PDF, XOR and hashes, all TUI tabs, compare, doctor.
- **Stage 3:** everything else in this brief, benchmarks and polish.

Finish each stage properly, then start the next. Keep going as far as you can. Working depth beats shallow breadth.

## 12. Records and proof
Keep current while working: `docs/PLAN.md`, `docs/PROGRESS.md` (done, in progress, next, how to resume), `docs/DECISIONS.md`, `docs/CAPABILITIES.md` (identify / parse / extract / decode per format), `docs/ISSUES.md`, `README.md`. Commit after every working step.

A feature is done only when a test proves it. Never use todo!(), stubs or fake output, and never weaken a test. After each stage run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo build --release`, then exercise the real commands on sample files and open the TUI.

Final report: stage reached, what works, what does not, real test output, usage examples.
