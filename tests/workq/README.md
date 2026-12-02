# workq tests

`busypool.c`: every thread of the workqueue pool is busy in user space (bound to workloops that block), then a Mach message comes for a dispatch source.

On the Mac and on darwinator (with `kern.darwinator.wq_spare=1`, the default) the handler runs and the test prints `handled`. With `wq_spare=0`, `busypool -2` prints `not handled` (5 of 5 runs on the lab VM, 2026-11-29). This is the hang that coreservicesd showed: its two pool threads were blocked (a notify pipe reader, a condition waiter), and its clients' messages were never taken.

Build on a Mac: `clang -arch x86_64 -o busypool busypool.c`.

Run: `./busypool -2` (also `1`, `3`, `6`). Exit status 0 means handled, 1 means not handled.

`parksig.c`: the pool's threads are parked while the main thread blocks a signal that the process then sends to itself, with a fork each round. On the Mac a parked thread never comes back to user space; darwinator returned `EINTR` from `workq_kernreturn`, libpthread ran into the `ud2` after `_pthread_wqthread` and the process died of signal 4 (3 of 3 runs on 2026-12-01; the Dock at some boots, same address). Fixed by blocking signals while parked. Prints `parksig: ok` and exits 0. The first version of that fix panicked the kernel (`thread_suspend_check` called without the process lock) when a process with parked threads was stopped; the test now also stops and continues itself and ends children by signal.

`sigkill.c`: a process with parked pool threads and no main thread (as after `dispatch_main()`) is ended by `SIGKILL`. FreeBSD hands a signal sent from outside to the oldest thread that is left, which is then a parked thread. Since the fix of parked threads (d848c70) such a thread went round `wq_park_loop` for ever: `tsleep` returned `ERESTART` at once because the signal stays pending, and the thread never came back to user space, where `SIGKILL` ends the process (`kill(2)` does not set `P_WKILLED`, only `killproc()` does). Every killed Mach daemon (lsd-stub, cfprefsd, analyticsd, distnoted ...) stayed at 50 to 100 % CPU inside `darwin_workq_kernreturn` / `darwin_wq_kq_ids`, could not be killed again, and a few restarts of the stack gave a load of 45 and a desktop at 6 FPS (lab VM, 2026-12-02: 18 such processes, all with SIGKILL pending). Fixed in `wq_park_loop` (`curproc_sigkilled()`: leave the park and return `EINTR`; the signal then ends the process).

Prints `sigkill: ok` and exits 0 (six processes, every second one stopped before the kill). Built on FreeBSD against the real libSystem names with no Apple header: `sh build.sh OUTDIR sigkill` (clang `-fblocks`, `ld64.lld`), run with the real dyld and the cache (`kern.darwinator.dyld=1`, `two_volumes=2`). Without the fix it prints `FAIL round N: the child is still there 5 s after SIGKILL` (6 of 6 rounds, 2026-12-02) and the children stay at 100 % CPU until the next boot.

`../c/wqkill.c`: the same with raw Darwin system calls only (`bsdthread_register`, `workq_kernreturn`, `bsdthread_terminate`): no Apple file is needed, so `tests/run.sh` (CI) runs it; x86-64 only. 6 of 6 rounds fail without the fix and pass with it.

