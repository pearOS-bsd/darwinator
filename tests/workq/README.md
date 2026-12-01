# workq tests

`busypool.c`: every thread of the workqueue pool is busy in user space (bound to workloops that block), then a Mach message comes for a dispatch source.

On the Mac and on darwinator (with `kern.darwinator.wq_spare=1`, the default) the handler runs and the test prints `handled`. With `wq_spare=0`, `busypool -2` prints `not handled` (5 of 5 runs on the lab VM, 2026-11-29). This is the hang that coreservicesd showed: its two pool threads were blocked (a notify pipe reader, a condition waiter), and its clients' messages were never taken.

Build on a Mac: `clang -arch x86_64 -o busypool busypool.c`.

Run: `./busypool -2` (also `1`, `3`, `6`). Exit status 0 means handled, 1 means not handled.

`parksig.c`: the pool's threads are parked while the main thread blocks a signal that the process then sends to itself, with a fork each round. On the Mac a parked thread never comes back to user space; darwinator returned `EINTR` from `workq_kernreturn`, libpthread ran into the `ud2` after `_pthread_wqthread` and the process died of signal 4 (3 of 3 runs on 2026-12-01; the Dock at some boots, same address). Fixed by blocking signals while parked. Prints `parksig: ok` and exits 0. The first version of that fix panicked the kernel (`thread_suspend_check` called without the process lock) when a process with parked threads was stopped; the test now also stops and continues itself and ends children by signal.
