# Tests built on a Mac, run on pearOS
These need a Mac SDK framework (IOSurface ...), so they are built on the Mac and the binary is copied to the FreeBSD VM. The test must print the same output on both.

| test | build on the Mac | checks |
|---|---|---|
| `usecount.c` | `clang usecount.c -framework IOSurface -framework CoreFoundation -o usecount` | IOSurface use counts seen from another process (fast traps 0/1 and the shared state page: `IOSurfaceIsInUse`), the seed moving on a write unlock but not on a read-only one. The Mac and pearOS both print `in use 0 -> inc 1 (other process 1) -> dec 0 (other process 0); seed 0 -> write lock 1 -> read lock 1`, then `PASS` |
| `amfiprobe.c` | `clang -o amfiprobe amfiprobe.c` | what the kernel answers to dyld's question (`__mac_syscall("AMFI", 90, ...)`) for input 0, 2, 4, 6: the Mac VM (SIP off, `amfi_get_out_of_my_way=1`) prints `0x3df, 0x340, 0x3df, 0x340` for every kind of program (unsigned, ad-hoc, hardened runtime, `get-task-allow`, `__RESTRICT`); pearOS answers `0x3df` for input 0 (`kern.darwinator.amfi_dyld_flags`) |
| `csopsprobe.c`, `csops-ent.plist`, `csops-lab.sh` | `clang -o csopsprobe csopsprobe.c`, sign copies with `codesign -f -s - [--entitlements csops-ent.plist] [-o runtime]` | `csops` ops 0 (status), 7, 16 (entitlements), 10 (signature), 11 (identity), 14 (team), 17 (validation category) of ad-hoc signed programs; `csops-lab.sh` compares the output on pearOS (`kern.darwinator.entitlements=1`) with the Mac's, line by line |

## /dev/fsevents (`fsevents-dump.c`)
`clang -o fsevents-dump fsevents-dump.c`, run as root: `./fsevents-dump /private/tmp/fskd` (flags in the file's header).  It opens `/dev/fsevents`, clones it, makes a fixed list of file operations in the directory and prints the records the kernel sends.  The Mac's output is `tests/data/fsevents-mac*.txt` (macOS 26.7.2); pearOS prints the same bytes (`tests/run.sh` runs the freestanding build `tests/c/fsevents.c` and diffs).  The same Mac binary runs under darwinator with Apple's libSystem and gives the same output.

## Sleep and wake (`sleepwake.c`)
`sh build-sleepwake.sh sleepwake` (clang + ld64.lld, no Mac).  `sleepwake -s 30` asks for sleep with `IOPMSleepSystem` and prints the messages of `IORegisterForSystemPower`; wake the VM with QEMU's `system_wakeup`.  Expected: `SystemWillSleep`, `allow: 0`, `SystemWillPowerOn`, `SystemHasPoweredOn`.  `-d` never answers: the sleep starts 30 s late.  A Mac sends the same messages for a forced sleep.  QEMU needs `-global ICH9-LPC.disable_s3=0`.
