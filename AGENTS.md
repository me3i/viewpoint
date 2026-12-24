# AGENTS.md — VIEWPOINT Engineering Rules

> Inherited by every session and subagent. Full brief: `SPEC.md`.

## Mission & Principles
1. **Maximum by default.** Everything relevant and safe runs automatically; the user never picks analyzers.
2. **Minimum commands and flags.** Intelligence replaces options.
3. **Truth over drama.** Never fabricate a decoding, hidden payload, or capability. Show evidence and offsets.
4. **Depth and speed.** Parallel, streaming, memory-aware. Cheap results appear first while deeper work continues.
5. **Evidence is sacred.** Originals are never modified. Nothing analyzed is ever executed.

## CLI Contract
| Command | Behaviour |
|---|---|
| `viewpoint` | Opens interactive TUI |
| `viewpoint <path>` | Full automatic discovery of a file or directory |
| `viewpoint <a> <b>` | Investigates and compares two files |
| `viewpoint <path> --deep` | Advanced research mode |
| `viewpoint <path> --out <dir>` | Also saves HTML, Markdown, JSON reports and extracted files |
| `viewpoint doctor` | Version, capabilities, health |

`--deep` and `--out` are the only analysis flags. `-` reads stdin. `--out -` prints JSON to stdout. `--help` and `--version` are allowed. Honor `NO_COLOR` and turn off color when not on a TTY. Do not add extra flags/subcommands without documenting why in `docs/DECISIONS.md`.

## Engineering & Safety Rules
- Stable Rust for all application logic. No Python, Node, shell-script, or external-tool dependencies.
- No cloud, telemetry, or app network use.
- Treat all input as hostile: explicit bounds on size, depth, time, allocations, and recursion *before* allocating.
- Zero `unwrap()`/`expect()` on input-derived data in library crates. Return typed `Result` errors cleanly.
- Never use `todo!()`, `unimplemented!()`, stubs, or fake output. Never weaken a test.
- Keep Clippy warnings at zero (`-D warnings`). Format with `cargo fmt --all`.
- Commit after every working step. Stay inside `/home/mei/viewpoint`. No `sudo`, force push, or destructive commands.
- Binary name: `viewpoint`, installed via `cargo install --path crates/viewpoint-cli`.

## Subagent Roles
- **Architect**: data models, interfaces, and plan before parallel work.
- **Builders**: independent crates/modules; never two editing the same files concurrently.
- **Tester**: valid, empty, large, truncated, malformed, nested, encrypted, polyglot, and hostile fixtures.
- **Reviewer**: fresh agent after each stage that distrusts reports, runs all checks, hunts stubs/panics/unbounded memory/false claims. Fix findings before moving on.

## Stages
- **Stage 1 (must finish):** engine loop, identification, hashes, strings, entropy, decoding, discovery, recursive extraction, PNG & JPEG, findings, `viewpoint <path>`, `--deep`, `--out`, TUI (home, browser, overview, findings, hex).
- **Stage 2:** workspaces & history (SQLite), ELF & PE, ZIP, TAR, GZIP, PDF, XOR & hashes, all TUI tabs, compare, doctor.
- **Stage 3:** remaining formats, benchmarks, polish.

## Verification & Records
After every stage run:
- `cargo fmt --all -- --check`
- `cargo clippy --all-targets -- -D warnings`
- `cargo test`
- `cargo build --release`
- Exercise real CLI commands on sample files and open the TUI.

Keep current: `docs/PLAN.md`, `docs/PROGRESS.md`, `docs/DECISIONS.md`, `docs/CAPABILITIES.md`, `docs/ISSUES.md`, `README.md`.
