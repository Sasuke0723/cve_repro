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
- Prefer `cmake` (with `-DCMAKE_EXPORT_COMPILE_COMMANDS=ON`) or `make` / `autotools`
  over a custom shell script whenever possible.
- Compile BOTH the target library AND any harness with identical sanitizer and debug flags,
  e.g. `["-fsanitize=address", "-g", "-O1", "-fno-omit-frame-pointer"]` (or
  `-fsanitize=undefined`, `-fsanitize=thread`, `-fsanitize=fuzzer,address` for `guided`).
- For older C/C++ codebases hitting Clang 19 stricter diagnostics (e.g. implicit int,
  `-Werror`), pass compatibility flags identically to both versions (e.g. `-Wno-error`,
  `-Wno-implicit-function-declaration`, `-std=gnu99`) and check OSS-Fuzz/ARVO build patterns.
- If you install missing Debian packages with `sudo apt-get install`, append
  each package name to `environment.apt_packages` in `candidate.json`. Stage 2
  caches those packages into a local layer image and executes offline (`--network none`).

## 3. Construct the Minimal Trigger
1. Pick the simplest entry level (`L1` CLI/fuzz target > `L2` minimal `harness.c`
   > `L3` loopback C/S):
   - `L1`: Set `entry.command_template` (e.g. `["{binary}", "{input}"]`) without writing a custom harness.
   - `L2`: Write a minimal `harness.c` calling the library API and compile it into `target_binary`.
   - `L3`: For network-service CVEs, run both server and client inside the same container over
     `127.0.0.1` loopback (Stage 2 keeps `--network none` externally while `lo` is active); you may
     use `entry.command_template: ["python3", "{harness}", "{binary}", "{input}"]` or a C loopback driver.
2. Pick the right Oracle (`oracle.kind`): `asan`, `ubsan`, `tsan`, `crash` (SIGSEGV/SIGABRT/Assertion),
   or `timeout_diff` (DoS / infinite loop where `vulnerable` hits hard timeout and `fixed` exits cleanly
   within `max_fixed_seconds`).
3. Prepare a benign `inputs/normal.*` that exits cleanly on BOTH versions.
4. Use `repro-tool coverage /candidate` whenever an input fails to crash to check whether execution
   reached `fix.patch` functions/lines and which branch stopped it.
5. **Guided Fallback (`mode: "guided"`)**: If the build and `LLVMFuzzerTestOneInput` harness reach the
   patched function cleanly (verified via `repro-tool coverage`) but hand-crafting a crash input stalls,
   build with `-fsanitize=fuzzer,address` (or `-fsanitize=fuzzer,undefined`), provide a non-empty
   `inputs/seed_corpus/`, and let Stage 2 run offline libFuzzer + unified 6-replay certification.

## 4. Deliver `candidate/`

Write `candidate/candidate.json` (schema version `1`) alongside all referenced
relative files (`repo.bundle`, `fix.patch`, `advisory.json`, optional
`harness.c`, `inputs/normal.*`, `inputs/candidate.*` or `inputs/seed_corpus/*`).

Minimal valid `candidate/candidate.json` example (`mode: "fixed"`, `entry_level: "L2"` — replace placeholder values with the real target's commits, digests, build commands, and observed ASan signature):

```json
{
  "schema_version": 1,
  "cve_id": "CVE-2024-00001",
  "case_id": "example-lib-cve-2024-00001",
  "mode": "fixed",
  "runtime": "c",
  "entry_level": "L2",
  "repository": {
    "origin": "https://github.com/example/example-lib",
    "bundle": "repo.bundle",
    "bundle_digest": "sha256:<64-hex>",
    "vulnerable_commit": "<40-hex>",
    "fixed_commit": "<40-hex>",
    "patch": "fix.patch",
    "patch_digest": "sha256:<64-hex>",
    "source_path": "src/parser.c"
  },
  "advisory": {
    "path": "advisory.json",
    "digest": "sha256:<64-hex>",
    "source_url": "https://osv.dev/vulnerability/CVE-2024-00001",
    "license": "CC-BY-4.0",
    "permitted_uses": ["reproduction"]
  },
  "environment": {
    "apt_packages": [],
    "env": {"CC": "clang"}
  },
  "build_spec": {
    "kind": "cmake",
    "source_tree": true,
    "configure": [
      "cmake",
      "-S",
      ".",
      "-B",
      "build",
      "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
      "-DBUILD_SHARED_LIBS=OFF",
      "-DCMAKE_C_FLAGS=-fsanitize=address -g -O1 -fno-omit-frame-pointer"
    ],
    "build": ["cmake", "--build", "build", "-j"],
    "install": [
      "clang",
      "-fsanitize=address",
      "-g",
      "-O1",
      "-fno-omit-frame-pointer",
      "harness.c",
      "-Isrc",
      "build/libexample.a",
      "-o",
      "repro_bin"
    ],
    "env": {"CC": "clang"},
    "outputs": ["repro_bin"],
    "declared_compile_flags": ["-fsanitize=address", "-g", "-O1", "-fno-omit-frame-pointer"]
  },
  "entry": {
    "harness": "harness.c",
    "target_binary": "repro_bin"
  },
  "inputs": {
    "normal": "inputs/normal.txt",
    "candidate": "inputs/candidate.bin"
  },
  "oracle": {
    "kind": "asan",
    "expected_signature": {
      "error": "heap-use-after-free",
      "function": "parse_input",
      "source": "src/parser.c"
    }
  }
}
```

Execution notes for Stage 2:
- Stage 2 copies `entry.harness` (if specified) into the pristine source root `/work/src/<entry.harness>` (it must not overwrite any file in the repository) and executes `configure` (if `cmake`), `build`, and `install` (if provided) with CWD `/work/src`.
- During replay, unless `entry.command_template` is specified, Stage 2 runs `["/work/src/<target_binary>", "/work/input"]` while also providing the input file bytes on `stdin`, with `ASAN_OPTIONS=exitcode=86:abort_on_error=0:detect_leaks=0:symbolize=1:print_stacktrace=1`.

For `mode: "guided"`, replace `inputs.candidate` with a non-empty
`"seed_corpus": ["inputs/seed_0.bin", ...]` and optional
`"exploration": {"max_fuzz_seconds": 300, "max_total_seconds": 900}`.

Before finishing:
1. Ensure all paths in `candidate.json` are relative, contain no symlinks, and
   all declared SHA-256 digests match the files on disk.
2. Run `repro validate-candidate /candidate` and `repro-tool check /candidate`
   and fix any reported issues until `repro-tool check` reports `REPRODUCED`.
