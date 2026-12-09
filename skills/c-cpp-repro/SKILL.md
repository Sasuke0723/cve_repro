---
name: c-cpp-repro
description: Reproduce a real C/C++ open-source CVE from two pinned commits (vulnerable vs fixed) and deliver a clean CandidateBundle for Stage 2 offline verification.
---

# C/C++ CVE Reproduction Workflow

## 1. Understand the Target
1. Read `intake/intake.json`, `intake/advisory.json`, and `intake/fix.patch`.
2. Inspect the vulnerable and fixed working trees checked out under `work/vulnerable`
   and `work/fixed`.
3. Trace how an attacker-controlled input reaches the patched function:
   - Check public headers and `tests/` / `fuzz/` directories first to learn exact
     API initialization and teardown patterns.
   - Confirm what root cause the patch fixes (heap/stack buffer overflow, UAF,
     null deref, integer overflow, assertion failure, DoS loop, etc.).

## 2. Build Both Versions Identically
- Prefer `cmake` (with `-DCMAKE_EXPORT_COMPILE_COMMANDS=ON`) or `make` over a
  custom shell script whenever possible.
- Compile both `vulnerable` and `fixed` with identical sanitizer and debug flags,
  e.g. `["-fsanitize=address", "-g", "-O1", "-fno-omit-frame-pointer"]`.
- If you install missing Debian packages with `sudo apt-get install`, append
  each package name to `environment.apt_packages` in `candidate.json`.

## 3. Construct the Minimal Trigger
1. Pick the simplest entry level (`L1` CLI/fuzz target > `L2` minimal `harness.c`
   > `L3` loopback C/S).
2. Prepare a benign `inputs/normal.txt` that exits cleanly on BOTH versions with
   identical behavior.
3. Construct `inputs/candidate.bin` (you may write a Python generator script to
   produce structurally valid inputs) and verify:
   - `vulnerable` crashes with a real fault inside target library source frames;
   - `fixed` exits cleanly on the exact same input without sanitizer errors.
4. **Guided Fallback (`mode: "guided"`)**: If the build and harness reach the
   patched function cleanly (verified via coverage or logging) but you cannot
   hand-craft a crashing input within budget, provide a clean `libFuzzer`
   harness and a non-empty `inputs/seed_corpus/` directory so Stage 2 can run
   offline fuzzing.

## 4. Deliver `candidate/`
Write `candidate/candidate.json` (schema version `1`) alongside all referenced
relative files (`repo.bundle`, `fix.patch`, `advisory.json`, optional
`harness.c`, `inputs/normal.*`, `inputs/candidate.*` or `inputs/seed_corpus/*`).

Before finishing:
1. Ensure all paths in `candidate.json` are relative, contain no symlinks, and
   all declared SHA-256 digests match the files on disk.
2. Run `repro validate-candidate candidate` (and `repro-tool check candidate`
   when available) and fix any reported issues.
