# xnu-cpuid

Pristine copies of three files of Apple's open source kernel (APSL 2.0), kept for reference. Nothing here is compiled.

| file | origin |
|---|---|
| `cpuid.c`, `cpuid.h` | https://github.com/apple-oss-distributions/xnu `osfmk/i386/` (commit `ac9718fb1af618d5ce8678d0dc6e8a58f252216f`, fetched 2027-01-02) |
| `sysctl.c` | the same repository, `bsd/dev/i386/sysctl.c` |

Licence: Apple Public Source License 2.0 (header kept inside each file).

The adapted code is `src/darwin_cpuid.c` (its header says "Modified for pearOS"): the CPUID feature bits, the feature name tables,
`cpuid_get_names()` and the CPU family table are XNU's; the reading of CPUID is written for the FreeBSD kernel.
