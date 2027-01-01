# Harness Patterns

Examples use Go-like pseudocode. Apply the same ideas in the target language.

## Hygiene rules

- **Deterministic:** no wall clock, unseeded randomness, or map iteration order in decisions the oracle depends on. If the code needs randomness, derive it from the fuzz input or a fixed seed.
- **Isolated:** no network, no real external services, files only under a per-run temp directory, and no global state carried from one execution to the next. Reset singletons and caches, or create them fresh inside the harness.
- **Production code:** call the real function. Never call a copy, and never use a mock of the code under test.
- **Don't swallow failures:** catch only the error types that are documented as expected for bad input. Everything else must surface.
- **Fast:** aim for thousands of executions per second. Move expensive setup (key generation, loading fixtures) out of the per-input path.
- **Explain the oracle:** a one-line comment for each assertion saying why it must hold.

## Bad vs. good

**Bad.** Asserts nothing, hides failures, and has no useful seeds:
```go
func FuzzParse(f *testing.F) {
    f.Add([]byte("x"))
    f.Fuzz(func(t *testing.T, b []byte) {
        defer func() { recover() }()   // hides panics
        _, _ = Parse(b)                // result ignored
    })
}
```

**Good.** Real seeds, a canonical-form oracle and a contract check:
```go
func FuzzParse(f *testing.F) {
    for _, s := range validFixtures() { f.Add(s) }   // real encodings
    f.Add([]byte{})                                   // edge seeds
    f.Fuzz(func(t *testing.T, b []byte) {
        v, err := Parse(b)
        if err != nil {
            if !errors.Is(err, ErrMalformed) { t.Fatalf("unexpected error class: %v", err) }
            return
        }
        // Canonical form: accepted bytes re-serialize identically, so there is no malleability.
        if out := v.Serialize(); !bytes.Equal(out, b) { t.Fatalf("non-canonical accept") }
        // Contract: declared length matches the data.
        if v.Len() != len(v.Payload) { t.Fatalf("length mismatch") }
    })
}
```

## Valid-then-corrupt (getting past integrity checks)

Random bytes almost never get past a checksum, MAC, or signature, so the fuzzer never reaches the code behind it. Instead, fuzz the *content* and a *mutation*, produce a valid object, then corrupt it in a controlled way:

```go
f.Fuzz(func(t *testing.T, plaintext, aad []byte, pos uint32, mask byte) {
    ct := Seal(key, plaintext, aad)                          // valid
    pt, err := Open(key, ct, aad)
    must(err == nil && bytes.Equal(pt, plaintext))           // round-trip

    if mask == 0 { return }
    bad := clone(ct); bad[int(pos)%len(bad)] ^= mask         // corrupt one byte
    if _, err := Open(key, bad, aad); err == nil {
        t.Fatalf("tampered ciphertext accepted")             // fail closed
    }
    if _, err := Open(key, ct, append(aad, 0)); err == nil {
        t.Fatalf("wrong AAD accepted")                       // context binding
    }
})
```

Variants: truncate at `pos`, append bytes, swap the version or algorithm tag, use a different key or purpose.

## Structured input from flat bytes

When the API takes several typed arguments, consume them from the fuzz input with a helper (Go: multiple `f.Fuzz` parameters; libFuzzer: `FuzzedDataProvider`; Rust: `arbitrary`; Python: `atheris.FuzzedDataProvider`; Jazzer: `FuzzedDataProvider`). Prefer this to hand-splitting a byte slice at fixed offsets.

For grammar-heavy formats (JSON, XML, SQL, protocol messages), add a **dictionary** of tokens and keywords, or use a structure-aware mutator, so the fuzzer gets past the tokenizer.

## Stateful / sequence fuzzing

Decode the input as a list of operations and apply them to the real object and to a simple model. Compare the two after each step:

```go
f.Fuzz(func(t *testing.T, ops []byte) {
    sut, model := NewStore(), map[string]string{}
    for _, op := range decodeOps(ops) {
        switch op.Kind {
        case Put: sut.Put(op.K, op.V); model[op.K] = op.V
        case Del: sut.Delete(op.K);    delete(model, op.K)
        case Get: got, ok := sut.Get(op.K); want, wok := model[op.K]
                  if ok != wok || got != want { t.Fatalf("diverged at %v", op) }
        case Close: sut.Close(); /* later ops must fail cleanly, never panic */
        }
    }
})
```

For concurrent code, also run the sequence harness under the race detector, with operations spread across goroutines or threads.

## Differential harness

```go
f.Fuzz(func(t *testing.T, b []byte) {
    a, errA := CustomDecode(b)
    r, errR := stdlib.Decode(b)
    if (errA == nil) != (errR == nil) { t.Fatalf("accept/reject disagreement") }
    if errA == nil && !equal(a, r)     { t.Fatalf("value disagreement") }
})
```

Write down any intended differences (for example, the custom parser is deliberately stricter), and assert only in the direction that is allowed.

## No-leakage harness

```go
canary := []byte("CANARY-7f3a9c")                 // embedded in the secret
f.Fuzz(func(t *testing.T, input []byte) {
    logs := captureLogs()
    _, err := Decrypt(secretWith(canary), input)
    for _, s := range []string{errString(err), logs.String()} {
        for _, enc := range encodings(canary) {   // raw, hex, base64, url
            if strings.Contains(s, enc) { t.Fatalf("secret leaked") }
        }
    }
})
```

## Seeds

Good sources, from most to least useful:
1. Valid inputs produced by the project's own encoder or serializer
2. Test fixtures and golden files
3. Examples and test vectors from the spec or RFC
4. Inputs from previously fixed bugs
5. Edge cases from the input categories in [oracles.md](oracles.md)

Keep the committed seed corpus small and meaningful. Let the engine's cache hold the large generated corpus.
