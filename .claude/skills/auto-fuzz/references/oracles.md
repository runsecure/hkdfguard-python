# Oracles and Input Categories

An oracle decides whether an execution was wrong. "No crash" catches memory corruption and unhandled errors, but misses logic bugs, which are usually the security bugs in memory-safe languages. Choose every oracle below that applies to the target, and at least one besides "no crash".

## Oracles

### No crash (baseline)
No unhandled exception, panic, abort, or sanitizer report. Invalid input must produce the documented error result, not a crash.

### Round-trip
`decode(encode(x)) == x` for any value `x` the encoder accepts. Fuzz the value, not just the bytes: build structured values from the fuzz input and round-trip them.

### Canonical form (no malleability)
When `parse(b)` succeeds, `serialize(parse(b)) == b`, or matches a documented normalization of `b`. If two different byte strings parse to the same value and later code relies on the bytes (hashing, signing, caching, deduplication), that is a vulnerability.

### Differential
Run the same input through two implementations and compare the results: a hand-written parser against the standard library, the new version against the old one, a fast path against a slow reference, two independent libraries. Results must agree on accept or reject, and on the value when both accept.

### Metamorphic
Related inputs must give related outputs: reordering fields where the spec says order doesn't matter, adding whitespace that should be ignored, case-folding where the spec says matching ignores case. Use this when no reference implementation exists.

### Idempotence
`normalize(normalize(x)) == normalize(x)`, and the same for sanitize, escape-then-unescape and path cleaning.

### Fail closed (authenticity and authorization)
For anything that verifies something (MACs, signatures, AEAD tags, tokens, permission checks, allow-lists):
- Changing any byte of an authenticated input, truncating it or extending it **must be rejected**.
- Changing which key, version, purpose, audience, or context is used **must be rejected**.
- Rejection must never be followed by partial use of the data. Check that no output buffer, side effect, or cache entry is left behind after a failed check.

### No leakage
Plant a recognizable **canary** in secret material (keys, passwords, tokens, plaintext). After every execution, especially failing ones, check that the canary (and its common encodings: hex, base64, URL encoding) does not appear in:
- error messages and wrapped or chained errors
- logs captured during the run
- outputs returned to the caller on a failure

Where the language allows, also check that secret buffers are zeroed on every exit path.

### Resource bounds
- Time for each input must stay within the per-input timeout and grow no faster than the input size (no quadratic behavior or backtracking blow-ups).
- Memory allocated must be bounded by a small multiple of the input size. A length field read from the input must never drive an allocation directly without a cap.
- Recursion depth must be capped for nested formats. Test at the limit, one below it and one above it.

### Contract
Documented guarantees hold: output length is within the documented maximum, no write past the provided buffer, sizes and counts returned are consistent with the data, and errors are of the documented types.

### Determinism
The same input gives the same result and error class on every run. Nondeterminism points to uninitialized memory, data races, or hidden global state.

## Input categories

Make sure seeds and dictionaries cover these, using only the categories the target actually consumes.

| Category | Examples |
|---|---|
| Size | empty, 1 byte, exactly the limit, limit + 1, very large |
| Truncation | valid input cut at every offset; missing terminators |
| Trailing data | valid input followed by extra bytes |
| Length or offset fields | 0, −1, max value, values that overflow when added or multiplied, values pointing past the end or backwards |
| Numbers | 0, −0, min and max of each width, NaN, ±Inf, subnormals, leading zeros, exponents |
| Text encoding | invalid UTF-8, overlong encodings, surrogates, BOM, embedded NUL, mixed line endings, very long lines |
| Unicode meaning | confusables, combining characters, case-folding differences, normalization forms (NFC/NFD) |
| Structure | deep nesting, duplicate keys, unexpected or missing fields, wrong types where the format is dynamically typed, cycles and back-references |
| Paths and identifiers | `..`, absolute paths, separators from other operating systems, reserved device names, symlink-like names, empty segments |
| Injection characters | quotes, delimiters, control characters, format specifiers, where the value is later interpolated somewhere |
| Versions and tags | unknown versions, deprecated versions, every algorithm or type tag the code accepts |
| Sequences (stateful APIs) | calls out of order, repeated calls, calls after close or failure, interleaved calls on shared objects |
