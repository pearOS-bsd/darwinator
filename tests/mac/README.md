# Tests built on a Mac, run on pearOS
These need a Mac SDK framework (IOSurface ...), so they are built on the Mac and the binary is copied to the FreeBSD VM. The test must print the same output on both.

| test | build on the Mac | checks |
|---|---|---|
| `usecount.c` | `clang usecount.c -framework IOSurface -framework CoreFoundation -o usecount` | IOSurface use counts seen from another process (fast traps 0/1 and the shared state page: `IOSurfaceIsInUse`), the seed moving on a write unlock but not on a read-only one. The Mac and pearOS both print `in use 0 -> inc 1 (other process 1) -> dec 0 (other process 0); seed 0 -> write lock 1 -> read lock 1`, then `PASS` |
| `amfiprobe.c` | `clang -o amfiprobe amfiprobe.c` | what the kernel answers to dyld's question (`__mac_syscall("AMFI", 90, ...)`) for input 0, 2, 4, 6: the Mac VM (SIP off, `amfi_get_out_of_my_way=1`) prints `0x3df, 0x340, 0x3df, 0x340` for every kind of program (unsigned, ad-hoc, hardened runtime, `get-task-allow`, `__RESTRICT`); pearOS answers `0x3df` for input 0 (`kern.darwinator.amfi_dyld_flags`) |
| `csopsprobe.c`, `csops-ent.plist`, `csops-lab.sh` | `clang -o csopsprobe csopsprobe.c`, sign copies with `codesign -f -s - [--entitlements csops-ent.plist] [-o runtime]` | `csops` ops 0 (status), 7, 16 (entitlements), 10 (signature), 11 (identity), 14 (team), 17 (validation category) of ad-hoc signed programs; `csops-lab.sh` compares the output on pearOS (`kern.darwinator.entitlements=1`) with the Mac's, line by line |

## /dev/fsevents (`fsevents-dump.c`)
`clang -o fsevents-dump fsevents-dump.c`, run as root: `./fsevents-dump /private/tmp/fskd` (flags in the file's header).  It opens `/dev/fsevents`, clones it, makes a fixed list of file operations in the directory and prints the records the kernel sends.  The Mac's output is `tests/data/fsevents-mac*.txt` (macOS 26.7.2); pearOS prints the same bytes (`tests/run.sh` runs the freestanding build `tests/c/fsevents.c` and diffs).  The same Mac binary runs under darwinator with Apple's libSystem and gives the same output.

`thrsusp.c` (thread_suspend, task_suspend, thread_get_state / thread_set_state) and `iokit_uc.c` (what IOKit answers without
a user client or method) run the same binary on a Mac and on darwinator: build on the Mac, copy to a FreeBSD VM that has the
Mac's dyld cache, set `kern.darwinator.dyld=1 kern.darwinator.two_volumes=2` and run (`thrsusp` as root).  macOS 26.7.2 and
darwinator: 0 failures, the same "info" lines.

`thrstate.c` (every thread state flavor of `thread_get_state` with its counts, debug, AVX and exception state,
`thread_set_state` during a system call, `thread_suspend2`, the exception port calls, the workqueue of a suspended
task): built and run the same way, as root; the "info" lines are compared with the Mac's.  Differences on darwinator:
AVX-512 state is served when the machine has it, an extra idle workqueue thread, `rdx` after a system call, and no
exception handler inherited from launchd.

`iokit_pm.c` prints what `IOPMrootDomain`'s user client and `IOHIDSystem`'s parameter client answer (build with
`-framework IOKit -framework CoreFoundation`, compare with a Mac by diff; it never asks for sleep).

`thrstate_arm64.c` is the arm64 counterpart of `thrstate.c` and needs an Apple silicon Mac for the reference.  There is
no arm64 runtime to run it on darwinator yet: the arm64 thread states are only compiled there.

`excport.c` (the exception messages of every behavior, thread before task handler, handler before signal handler,
`EXC_CRASH`) and `ptrace.c` (as root) run the same way.  macOS 26.7.2 and darwinator: 0 failures.

`utun.c` (as root) makes a tunnel as WireGuard does and carries a UDP datagram both ways; macOS 26.7.2 and darwinator: 0
failures.

`sleepnotify.c` registers for system power messages; `sleepnotify sleep` (root) suspends the machine with IOPMSleepSystem and expects WillSleep,
WillPowerOn and HasPoweredOn (tried on a FreeBSD 14.5 VM with ACPI S3, woken from the QEMU monitor; not run with `sleep` on a Mac).

`mempressure.c` (as root) forces pressure levels with `kern.memorypressure_manual_trigger` and hears them through
`EVFILT_MEMORYSTATUS` and libdispatch; `memorystatus_control.c` prints every answer of `memorystatus_control` (run as a user and
as root). macOS 26.7.2 and darwinator agree except the priority list (command 1), which darwinator does not serve.

`machself.c` prints the answer of every Mach port, VM, task and thread routine that a program calls on itself; compare the output
of a Mac with that of darwinator. With macOS 26.7.2 one line differs: purgeable memory is not kept (it stays non-volatile).

`thrstate.c` skips `thread_suspend2` / `thread_resume2` where libSystem does not export them (macOS 15).

`msgx.c` (`recvmsg_x` / `sendmsg_x`), `procinfo.c` (libproc: process lists, BSD and task information, open files, current
directory, threads, memory regions, `proc_pid_rusage`), `taskinfo.c` (`task_info`, `thread_info`, `host_processor_info`,
processor sets) and `machtraps.c` (`swtch_pri`, `swtch`, `semaphore_signal_thread`, `clock_sleep`, the voucher recipe):
built and run the same way.  Run `taskinfo` as a normal user and as root.  macOS 26.7.2 and darwinator: 0 failures.
