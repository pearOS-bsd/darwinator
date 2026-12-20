# xnu-fsevents

Pristine copies of two files of Apple's open source kernel (APSL 2.0), kept for reference. Nothing here is compiled.

| file | origin |
|---|---|
| `vfs_fsevents.c` | https://github.com/apple-oss-distributions/xnu `bsd/vfs/vfs_fsevents.c` (branch `main`, fetched 2026-12-20) |
| `fsevents.h` | https://github.com/apple-oss-distributions/xnu `bsd/sys/fsevents.h` (same) |

Licence: Apple Public Source License 2.0 (header kept inside each file).

The adapted code is `src/fsevents.c` and `src/darwin_fsevents.h` (header of each says "Modified for pearOS").  The
`add_fsevent()` call sites of xnu (`bsd/vfs/vfs_syscalls.c`, `vfs_vnops.c`, `kpi_vfs.c`, `vfs_xattr.c`) were read, not copied; their behaviour is
described in `docs/development/FSEVENTS-KERNEL.md` of the docs repository.
