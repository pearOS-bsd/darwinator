# Tests built on a Mac, run on pearOS
These need a Mac SDK framework (IOSurface ...), so they are built on the Mac and the binary is copied to the FreeBSD VM. The test must print the same output on both.

| test | build on the Mac | checks |
|---|---|---|
| `usecount.c` | `clang usecount.c -framework IOSurface -framework CoreFoundation -o usecount` | IOSurface use counts seen from another process (fast traps 0/1 and the shared state page: `IOSurfaceIsInUse`), the seed moving on a write unlock but not on a read-only one. The Mac and pearOS both print `in use 0 -> inc 1 (other process 1) -> dec 0 (other process 0); seed 0 -> write lock 1 -> read lock 1`, then `PASS` |

## /dev/fsevents (`fsevents-dump.c`)
`clang -o fsevents-dump fsevents-dump.c`, run as root: `./fsevents-dump /private/tmp/fskd` (flags in the file's header).  It opens `/dev/fsevents`, clones it, makes a fixed list of file operations in the directory and prints the records the kernel sends.  The Mac's output is `tests/data/fsevents-mac*.txt` (macOS 26.7.2); pearOS prints the same bytes (`tests/run.sh` runs the freestanding build `tests/c/fsevents.c` and diffs).  The same Mac binary runs under darwinator with Apple's libSystem and gives the same output.
