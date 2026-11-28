# Tests built on a Mac, run on pearOS
These need a Mac SDK framework (IOSurface ...), so they are built on the Mac and the binary is copied to the FreeBSD VM. The test must print the same output on both.

| test | build on the Mac | checks |
|---|---|---|
| `usecount.c` | `clang usecount.c -framework IOSurface -framework CoreFoundation -o usecount` | IOSurface use counts seen from another process (fast traps 0/1 and the shared state page: `IOSurfaceIsInUse`), the seed moving on a write unlock but not on a read-only one. The Mac and pearOS both print `in use 0 -> inc 1 (other process 1) -> dec 0 (other process 0); seed 0 -> write lock 1 -> read lock 1`, then `PASS` |
