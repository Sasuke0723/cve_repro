# Fixed seccomp profile

`seccomp-default.json` is Docker's default seccomp profile, copied verbatim from:

- Project: https://github.com/moby/moby
- Tag/commit: `v27.3.1` (`profiles/seccomp/default.json`)
- License: Apache-2.0 (see the moby project for the full license text)

Stage 2 deterministic verification containers pass this file explicitly via
`--security-opt seccomp=<absolute path>` instead of relying on the host
Docker daemon's implicit default, and record its canonical SHA-256 digest in
`report.json` so offline bundle review can verify the exact syscall filter used.
