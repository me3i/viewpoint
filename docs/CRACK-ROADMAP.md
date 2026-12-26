# CRACK Engine Roadmap (post v1.8.0)

> Honest engineering proposals for advancing VIEWPOINT's built-in offline
> password-recovery engine. VIEWPOINT does **not** replace or outperform
> dedicated password-recovery tools such as John the Ripper or hashcat; it
> exists so an analyst investigating an encrypted artifact can recover weak
> passwords locally and immediately feed the decrypted contents back through
> VIEWPOINT's full inspection pipeline.

## Current State (v1.8.0)

- **Formats supported (pure safe Rust, zero `unsafe`):**
  - ZIP: PKWARE ZipCrypto, WinZip AES-128/192/256 (AE-1/AE-2)
  - 7z: 7zAES (SHA-256 + AES-256-CBC, encrypted headers & streams)
  - PDF: R2/R3/R4 (RC4 & AES-128), R5 & R6 (AES-256)
  - Office: ECMA-376 Agile (AES-CBC + SHA-1/256/384/512), Standard (AES-ECB +
    SHA-1 / RC4 CryptoAPI), legacy 97–2003 RC4
- **Candidate generation:**
  - Streaming wordlist with bounded deduplication (`WordDeduper`, 64 MiB cap)
  - Expanded built-in mangling rules (~332 deduplicated variants/word) plus a
    composable `RuleOp` / `RuleChain` DSL (`parse_rule_line`, `apply_rule_chains`)
  - Bijective mask/brute-force generator (`MaskSpec`)
  - First-order Markov model (`MarkovModel`) learned at runtime from
    user-supplied wordlists (no bundled wordlists)
- **Persistence:** `CrackSession` JSON save/resume bound to target SHA-256
- **Post-crack integration:** Visible `"Analyzing decrypted contents..."` step
  followed by full `investigate_bytes` pipeline (identification, analyzers,
  nested archive extraction, flags, updated verdict).
- **Measured reality on PBKDF2-HMAC-SHA1 (1000 iters, single thread):**
  - 1-lane `pbkdf2_hmac_sha1_fast` (cloned midstate over `sha1` crate):
    **11,707 deriv/s**
  - 4-lane pure-safe-Rust SoA `pbkdf2_hmac_sha1_4x`: **3,858 deriv/s** (0.33×)
  - Because `unsafe_code = "forbid"` prohibits raw intrinsics and modern x86_64
    CPUs have hardware SHA-NI exploited by the `sha1` crate, the portable
    4-lane SoA primitives are retained as reference code rather than enabled on
    the hot path.

## Not Realistic Here (Plainly Out of Scope)

- **GPU kernels (CUDA / OpenCL / Metal / WGPU):** Adding GPU compute would
  require heavy driver/shader toolchains, break the zero-external-dependency
  static musl build, and turn VIEWPOINT into a dedicated GPU cracker. Users who
  need GPU throughput should export the hash and use hashcat or John the Ripper.
- **Bundled wordlists or copied GPL rulesets:** VIEWPOINT ships zero wordlists
  and vendors zero GPL code.

## Candidate Next Steps

| Option | Description | Effort | Payoff |
|---|---|---|---|
| **A. Wire `CrackSession` + `RuleChain` files + `MarkovModel` directly into the TUI CRACK tab** | Add UI actions to load a user `.rule` file, pause/save a session to disk and resume later, and optionally train/enable Markov ordering on the selected wordlist before starting a mask/incremental run. | **Low–Medium** (2–4 days) | **High** — turns the v1.8.0 library modules into features analysts can actually use interactively without changing the CLI contract. |
| **B. PCFG (Probabilistic Context-Free Grammar) structure learning** | Learn password structure templates (e.g. `L6D4S1` = 6 letters + 4 digits + 1 symbol) from a user wordlist and enumerate templates in descending probability order. | **Medium** (1–2 weeks) | **High** for targeted real-world passwords (stronger than first-order Markov for 8+ char structured passwords). |
| **C. Hybrid wordlist + mask attacks** | Combine a wordlist (with optional rules) and a short mask suffix/prefix (e.g. `word` + `?d?d?d?d` or `?d?d` + `word`) without writing expanded files to disk. | **Low–Medium** (3–5 days) | **Medium–High** — closes common gaps where passwords append 4-digit years/PINs or symbols not covered by fixed rule tables. |
| **D. Higher-order Markov (bigram/trigram) model** | Extend `MarkovModel` from order-1 (`c_{i-1} -> c_i`) to order-2 or order-3 using a compact sparse hash/trie table with a strict memory cap. | **Medium** (1 week) | **Medium** — produces noticeably more realistic human-like candidates than order-1, at the cost of larger trained model size. |
| **E. Exact SHA-256 / SHA-512 midstate caching for 7zAES & Office Agile** | Optimize the inner iteration loops in `sevenz_crack.rs` and `office_crack.rs` to eliminate per-round heap allocations and reuse pre-hashed state blocks where the specification permits. | **Low** (2–3 days) | **Medium** — steady CPU speedup on the slowest supported formats without breaking `unsafe_code = "forbid"`. |
| **F. Distributed / multi-machine session splitting** | Shard a mask keyspace or wordlist across multiple hosts with a coordinator protocol. | **High** (3+ weeks) | **Low** — violates VIEWPOINT's zero-network local-only mission; out of scope. |

## Recommended Next Step

**Option A (Wire `CrackSession`, `RuleChain`, and `MarkovModel` into the TUI CRACK tab)**, followed immediately by **Option C (Hybrid wordlist + mask)**.

Why Option A first: the core safe-Rust implementations for composable rules,
first-order Markov training/ranking/enumeration, and SHA-256-bound session
save/resume are already built, tested, and verified in v1.8.0. Surfacing them
cleanly in the TUI gives analysts immediate practical value (especially pausing
and resuming slow 7z/PDF R6/Office Agile runs) with zero new dependencies, zero
network use, and zero extra CLI flags.
