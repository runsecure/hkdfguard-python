# Triage, Regressions, and Reporting

## Triage steps

1. **Reproduce.** Rerun the saved input alone with the same build and sanitizers (Go: `go test -run='^FuzzX/<id>$'`; libFuzzer family: `./fuzzer crash-<hash>`). If it doesn't reproduce, suspect a data race, uninitialized memory, or state carried between runs, and report it as nondeterministic.
2. **Minimize.** Use the engine's minimizer (Go minimizes automatically; libFuzzer: `-minimize_crash=1 -runs=10000`; AFL++: `afl-tmin`). Report the minimized input in hex or escaped text.
3. **Deduplicate.** Group failures by root cause: the faulting operation and the line where invalid state first appears, not just the top stack frame. Ten crashes from one missing bounds check are one finding.
4. **Classify.**
   - *Harness bug:* the oracle is wrong, setup is wrong, or an expected error was treated as a failure. Fix the harness, explain why, and never fix it by deleting the assertion.
   - *Product bug:* the code violates its contract or a security property.
   - *Spec ambiguity:* behavior is debatable. Report it and ask, don't decide.
5. **Rate severity** based on what an attacker can actually do, and don't overstate it:

| Severity | Typical evidence |
|---|---|
| Critical | Authentication or integrity check bypassed; tampered data accepted; secret disclosed; memory corruption with attacker-controlled write |
| High | Memory-safety violation (out-of-bounds read, use-after-free); unbounded allocation or CPU from small remote input |
| Medium | Crash or panic reachable from untrusted input (denial of service for one request or process); non-canonical accept where the bytes are later relied on |
| Low | Wrong error type, misleading message, crash only reachable from trusted input |
| Info | Harness or coverage limitation, robustness improvement |

State the attacker preconditions (what they must control) and whether the input is reachable from a real trust boundary or only through an internal helper.

6. **Propose a fix** that corrects the root cause (bounds check, length cap, canonical encoding check, constant-time comparison, error wrapping that strips secrets), not one that special-cases the input. Apply the fix only if the user asked for fixes. Then rerun the target for its full budget, along with the regression input.

## Preserving regressions

- Save each minimized input where the engine replays it automatically (Go: `testdata/fuzz/FuzzX/`; libFuzzer family: the committed seed corpus directory; JUnit Jazzer: the `…Inputs` resources directory).
- Add a **named unit test** for each finding that feeds the input and asserts the corrected behavior, with a comment naming the bug class. A unit test survives corpus pruning and engine changes.
- Don't commit generated corpora in bulk, or crash files that contain real secrets.

## Report template

```markdown
## Fuzz report: <scope, e.g. branch or commit range>

**Environment:** <language/runtime version, engine + version, OS/arch>
**Budget:** <per-target duration, per-input timeout, memory limit>

### Targets
| Target | Entry point / trust boundary | Oracles | Sanitizers | Command | Duration | Execs | Coverage | Result |
|---|---|---|---|---|---|---|---|---|
| FuzzParse | config file reader | no-crash, canonical, contract | race | `go test -run='^$' -fuzz='^FuzzParse$' -fuzztime=60s ./config` | 60 s | 4.1M | 312 edges | pass |

Result values: `pass` (fuzzed, no failures), `FAIL` (findings below), `replay-only` (only the corpus was replayed, no fuzzing), `fallback` (property-based), `not-run` (with a reason).

### Findings
#### F1 — <short title> (<severity>)
- **Target:** FuzzX
- **Minimized input:** `<hex or escaped>`
- **Reproduce:** `<command>`
- **Root cause:** <file:line and explanation>
- **Attacker preconditions:** <what must be controlled>
- **Proposed fix:** <description or diff>
- **Status:** reported / fixed in <commit> and re-fuzzed for <duration>
- **Regression:** <corpus path>, <unit test name>

### Gaps
- <function or entry point> — not fuzzed because <reason>; suggested next step.

### Notes
- Coverage plateaus, harness limitations, assumptions, and spec questions for the user.
```

Never mark a target `pass` unless the engine actually fuzzed it for the stated duration and execution count.
