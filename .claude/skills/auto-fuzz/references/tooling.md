# Fuzzing Tooling by Ecosystem

First, detect what the project already uses:
- Existing harnesses: search for `Fuzz*` functions, `LLVMFuzzerTestOneInput`, `fuzz_target!`, `@FuzzTest`, `atheris`, `jazzer`, `fuzz/` or `fuzzing/` directories.
- Build files and CI config that mention fuzzing, sanitizers, or OSS-Fuzz / ClusterFuzzLite.
- Seed corpus and dictionary locations.

Use what the project already has. If nothing exists, choose from the table and tell the user what you added.

## Coverage-guided engines

| Ecosystem | Engine | Harness entry point | Typical run (60 s) | Failing inputs saved to |
|---|---|---|---|---|
| Go | native `go test -fuzz` | `func FuzzX(f *testing.F)` | `go test -run='^$' -fuzz='^FuzzX$' -fuzztime=60s ./pkg` | `testdata/fuzz/FuzzX/` |
| C / C++ | libFuzzer | `LLVMFuzzerTestOneInput` | build `clang -g -O1 -fsanitize=fuzzer,address,undefined`; `./fuzzer corpus/ -max_total_time=60 -timeout=10 -rss_limit_mb=2048` | `crash-*`, `timeout-*`, `oom-*` in cwd |
| C / C++ | AFL++ | `main` reading a file or stdin | `afl-fuzz -i seeds -o out -V 60 -- ./target @@` | `out/default/crashes/` |
| Rust | cargo-fuzz (libFuzzer) | `fuzz_target!(\|data: &[u8]\| …)` | `cargo +nightly fuzz run X -- -max_total_time=60` | `fuzz/artifacts/X/` |
| Python | Atheris | `TestOneInput(data)` + `atheris.Setup/Fuzz` | `python fuzz_x.py -max_total_time=60 corpus/` | `crash-*` in cwd |
| JVM | Jazzer | `@FuzzTest` (JUnit) or `fuzzerTestOneInput` | JUnit: `JAZZER_FUZZ=1` + the usual test command; standalone: `jazzer --cp=… --target_class=… -max_total_time=60` | `src/test/resources/…Inputs/` (JUnit) or cwd |
| JavaScript / TS | Jazzer.js | `module.exports.fuzz = (data) => …` | `npx jazzer fuzz_x -- -max_total_time=60` | `crash-*` in cwd |
| .NET | SharpFuzz (+ libFuzzer or AFL) | `Fuzzer.LibFuzzer.Run(span => …)` | instrument the assembly, then run under the engine | engine-specific |
| Swift | libFuzzer | `@_cdecl("LLVMFuzzerTestOneInput")` | `swiftc -sanitize=fuzzer,address …` then run as libFuzzer | cwd |

Check the exact flags against the installed tool version. These evolve.

### Ecosystem gotchas
- **Go:** `-fuzz` accepts one target in one package per invocation, so the regex must match exactly one target. In multi-module repositories, run from inside each module's directory. A plain `go test ./...` only replays the seed corpus and doesn't fuzz. The generated corpus is cached under `$GOCACHE/fuzz`.
- **libFuzzer family** (C/C++, Rust, Python, JS, Swift): `-max_len` controls input size. Pass `-dict=` for structured formats. Use `-runs=0 corpus/` to replay the corpus without fuzzing.
- **Python / JS / JVM:** only instrumented modules give coverage feedback. Make sure the code under test is instrumented (for example, `atheris.instrument_imports()`).
- **Interpreted languages:** catch only the exception types that are documented as expected for invalid input. Let everything else propagate so it is reported as a failure.

## Sanitizers and detectors

| Ecosystem | Enable |
|---|---|
| C / C++ / Rust / Swift | AddressSanitizer (memory), UndefinedBehaviorSanitizer, MemorySanitizer (uninitialized reads; needs an instrumented libc++), ThreadSanitizer for concurrent code |
| Go | `-race` for concurrent code; consider `-asan` / `-msan` when cgo is involved |
| JVM / JS / Python | the engine's built-in detectors (Jazzer detects injection and deserialization bugs, for example); run with assertions enabled (`-ea` on the JVM) |
| Any | debug builds or assertions on; disable features that hide errors (catch-all handlers, retry loops) in the harness only |

Run each sanitizer as a separate build when they conflict (ASan and MSan can't be combined).

## Property-based fallback

When no coverage-guided engine fits (unsupported runtime, can't instrument, restricted environment), use property-based testing. Say in the report that it is a fallback: property-based tests explore randomly, not by coverage, so they find less.

| Ecosystem | Library |
|---|---|
| Python | Hypothesis |
| JS / TS | fast-check |
| Rust | proptest, quickcheck |
| Go | `pgregory.net/rapid`, `testing/quick` |
| JVM | jqwik |
| .NET | FsCheck, CsCheck |
| Haskell / Erlang / Elixir | QuickCheck, PropEr, StreamData |

Use the same oracles as a fuzz harness. Raise the example count above the default (for example, 10,000) for the run, and record the seed so failures can be reproduced.

## Continuous fuzzing (suggest, don't add without asking)
- OSS-Fuzz (open source) or ClusterFuzzLite (any CI) for long-running fuzzing in the background.
- A short fuzz run on each PR (30–60 s per target) and a long nightly run, with the corpus kept between runs.
- A CI check that every fuzz target is actually invoked, so a renamed target can't drop out of the run without anyone noticing.
