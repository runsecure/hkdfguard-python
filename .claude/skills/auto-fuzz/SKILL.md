---
name: auto-fuzz
description: Find untrusted-input code paths in new or changed code, write or update fuzz harnesses with real correctness oracles, run them, triage failures, and preserve regressions. Use when code that parses, decodes, deserializes, validates, or authenticates external data is added or changed (file formats, network protocols, config, CLI args, envelopes, tokens, crypto, auth checks), or when asked to fuzz, harden, or test against malformed input. Not for code with no untrusted input (pure UI layout, glue, generated code).
license: MIT
---

# Auto Fuzz

Goal: give evidence, not just assurance, that changed code handles hostile input safely. A harness that only checks "did not crash" is the minimum. Every target also asserts at least one property beyond crashing.

## Rules

- **Never report a fuzz target as passing unless the fuzzer actually ran it** with coverage guidance (or a property-based fallback) for a measured number of executions. Compiling it, or replaying its seed corpus, is reported as such and nothing more.
- **Never weaken a harness, oracle, or assertion to make it pass.** If an oracle looks wrong, say so and ask.
- **Never fuzz production systems**: no real cloud services, shared databases, live endpoints, or paid APIs. Use fakes, in-process servers, or recorded responses.
- **Don't add new dependencies or CI jobs without asking.** Use the fuzzing tooling the project already has first.
- **Ask before long or expensive runs**: anything beyond the default budget below, or anything that needs elevated privileges.
- **Report what was not covered.** A skipped target is reported as a gap, never left out.

## Workflow

### 1. Scope the change
- Get the changed files from the VCS diff against the base branch (or the files the user named).
- From each changed function, trace outward to the nearest **trust boundary**: the place untrusted bytes enter (file read, network response, environment, IPC, CLI argument, a value from another tenant or user, a stored record an attacker could have written). Fuzz at that entry point, as well as at internal helpers that are complex enough to deserve their own target.
- Read the existing tests, fuzz targets, and fixtures for this code. Extend what exists instead of duplicating it.

### 2. Rank targets
Score each candidate. Fuzz the highest first, within the budget:

| Factor | Higher priority when… |
|---|---|
| Exposure | Reachable by unauthenticated or remote input |
| Complexity | Hand-written parser, length or offset arithmetic, recursion, state machine |
| Memory safety | Native or unsafe code, FFI, manual buffers |
| Impact | Auth, crypto, integrity checks, privilege, money, secrets |
| Novelty | New code, or code with no existing fuzz coverage |

### 3. Pick the tooling
Detect what the project uses (existing fuzz targets, build files, CI config). See [references/tooling.md](references/tooling.md) for the engine for each ecosystem, run commands, sanitizers, and the property-based fallback when no coverage-guided fuzzer fits.

### 4. Choose oracles
For each target, choose at least one oracle in addition to "no crash" from [references/oracles.md](references/oracles.md): round-trip, canonical form, differential, metamorphic, fail-closed, no-leakage, resource bounds, contract. Write down in the harness why each oracle holds.

### 5. Write the harness
Follow [references/harness-patterns.md](references/harness-patterns.md):
- Seed the corpus with real valid inputs (fixtures, spec examples, outputs of the production encoder) as well as the edge-case categories in the oracles reference.
- For inputs behind checksums, MACs, or signatures, use **valid-then-corrupt** so the fuzzer gets past the integrity check.
- For stateful APIs, fuzz **operation sequences**, not single calls.
- Keep harnesses deterministic and isolated, and have them call the production code directly.

### 6. Run
- Enable every sanitizer and detector available (memory, undefined behavior, race, debug assertions).
- Default budget: **60 s per target** for change-scoped runs, with limits on time per input and memory (for example, 10 s and 2 GB). The user may change these.
- Record execution count, execs/sec, and coverage. If coverage stops growing early, improve the seeds, dictionaries, or harness structure before running longer.
- Run the existing fuzz targets for touched code as well, at least as a corpus replay.

### 7. Triage
For each failure: reproduce, minimize, deduplicate by root cause, then classify it as a harness bug or a product bug and rate its severity without overstating it. See [references/triage-and-report.md](references/triage-and-report.md).

Do **not** fix product bugs silently. Report each one with a proposed fix. Apply the fix only if the user asked for fixes. After a fix, rerun the target and the regression input.

### 8. Preserve regressions
- Commit each minimized failing input to the project's seed or regression corpus location.
- Add a named unit test for each one that states the bug it guards against.
- Don't commit large generated corpora unless the project already does.

### 9. Report
Use the report template in [references/triage-and-report.md](references/triage-and-report.md). It covers each target, findings, regressions added, and gaps.

## Done when
- Every ranked target is either fuzzed with a measured run or listed as a gap with a reason.
- Every target asserts at least one property beyond "no crash".
- Every finding has a minimized reproducer saved as a regression.
- The report includes the exact commands, so anyone can rerun them.
