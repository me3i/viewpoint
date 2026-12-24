---
name: viewpoint-verify
description: Verifies Rust changes in viewpoint by running cargo fmt, clippy, and tests, checking empty, truncated, and malformed inputs, verifying size and recursion limits, and reporting exact real command output. Use before claiming any change is complete or ready for review.
---

# viewpoint-verify

Verification checklist for this Rust project. Never skip a check or fabricate results—always run the commands and report their real output.

## 1. Formatting, Linting, and Tests

Run the standard Cargo checks and capture their exit status and output:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
```

- If `cargo fmt` reports diffs, report them (or run `cargo fmt --all` only when asked to modify code, then re-verify).
- Keep Clippy warnings at zero. Do not silence warnings without a documented reason.
- Include doc tests when applicable (`cargo test --doc`).

## 2. Adversarial & Boundary Input Checks

For any parser, decoder, deserializer, reader, or input-handling code touched by the change, verify there are tests covering:

- **Empty inputs**: zero-length slices, strings, files, or streams (`&[]`, `""`).
- **Truncated inputs**: valid inputs cut off mid-header, mid-field, mid-payload, and at every meaningful boundary.
- **Malformed inputs**: invalid magic bytes, bad checksums/lengths, invalid UTF-8, out-of-range enum/tag values, unexpected trailing data, and arithmetic overflow edge cases.

Expected behavior: return a typed `Err` cleanly with no panics, unwraps, out-of-bounds indexing, or infinite loops.

## 3. Size and Recursion Limits

Verify that untrusted or external input cannot trigger unbounded resource use:

- **Size / allocation limits**: declared lengths, counts, buffer growths, and total payload sizes are checked against explicit upper bounds *before* allocating.
- **Recursion / nesting limits**: recursive parsing, traversal, or deserialization tracks depth and fails cleanly when exceeding a documented maximum depth (or uses an iterative approach).
- Confirm tests exist that hit just below, at, and just above each limit.

## 4. Reporting Real Output

In your final response:

- Report the exact command lines run, their exit codes, and real stdout/stderr summaries (do not paraphrase away failures or warnings).
- State explicitly whether any check was skipped, unavailable, or failed, and why.
- Summarize which empty, truncated, malformed, size-limit, and recursion-limit cases were actually exercised.
