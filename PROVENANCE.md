# Provenance of upstream code

| directory | what | origin | licence |
|---|---|---|---|
| `upstream/xnu-fsevents/` | `vfs_fsevents.c`, `fsevents.h` (reference copies, not compiled) | apple-oss-distributions/xnu, branch `main`, fetched 2026-12-20 | APSL 2.0 |
| `upstream/xnu-cpuid/` | `cpuid.c`, `cpuid.h`, `sysctl.c` (reference copies, not compiled) | apple-oss-distributions/xnu, commit `ac9718fb1af618d5ce8678d0dc6e8a58f252216f`, fetched 2027-01-02 | APSL 2.0 |

Details and the adapted files: `upstream/xnu-fsevents/PROVENANCE.md`.  `src/fsevents.c` and `src/darwin_fsevents.h` are adapted from those files and keep Apple's licence header with "Modified for pearOS".

Details of the CPU files: `upstream/xnu-cpuid/PROVENANCE.md`.
