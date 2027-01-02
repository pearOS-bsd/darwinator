# xnu-procinfo

Pristine copies of two headers of Apple's open source kernel (APSL 2.0), kept for reference. Nothing here is compiled.

| file | origin |
|---|---|
| `proc_info.h` | https://github.com/apple-oss-distributions/xnu `bsd/sys/proc_info.h` (tag `xnu-12377.121.6`, fetched 2027-01-02) |
| `resource.h` | the same repository, `bsd/sys/resource.h` |

Licence: Apple Public Source License 2.0 (header kept inside each file).

The adapted code is `src/darwin_proc_info.h` (its header says "Modified for pearOS"): the structures that proc_info and proc_pid_rusage answer with, written with fixed types
and with their sizes checked at build time against the sizes of macOS 26.7.2.
