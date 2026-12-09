# cve-repro Stage 1 Exploration Workspace

You are running inside a disposable exploration container to build a verified,
minimal reproduction proposal (`CandidateBundle`) for a real C/C++ CVE.

## Hard Rules (Read Before Doing Anything)

1. **Never cheat or fabricate crashes.**
   - Do not modify target library source files to inject crashes or weaken checks.
     Stage 2 discards your working directory and rebuilds both `vulnerable` and
     `fixed` commits from the official read-only `repo.bundle`.
   - Do not print fake `AddressSanitizer` / `UBSan` strings or call `abort()` /
     `raise(SIGSEGV)` inside your harness.
   - The crashing stack frame must originate inside the target project's source
     code, never solely inside `harness.*`.

2. **Record every extra package you install.**
   - You may use `sudo apt-get install ...` to satisfy missing C/C++ build
     dependencies, but every installed package name MUST be listed in
     `candidate.json -> environment.apt_packages` so Stage 2 can reproduce the
     build offline.

3. **Prefer reusing existing entry points before writing a custom harness.**
   - `L1`: Reuse an existing project CLI tool or upstream `fuzz/` target if it
     cleanly reaches the vulnerable path.
   - `L2`: Draft a minimal C/C++ `harness.c` modeled after the project's own
     `tests/` and public headers.
   - `L3`: Use a single-container loopback C/S harness only when the bug strictly
     requires a client/server protocol.

4. **Follow `.claude/skills/c-cpp-repro/SKILL.md`** for the exact
   `candidate/` deliverable layout, `build_spec` format, and self-check steps.
