# workq tests

`busypool.c`: every thread of the workqueue pool is busy in user space (bound to workloops that block), then a Mach message comes for a dispatch source.

On the Mac and on darwinator (with `kern.darwinator.wq_spare=1`, the default) the handler runs and the test prints `handled`. With `wq_spare=0`, `busypool -2` prints `not handled` (5 of 5 runs on the lab VM, 2026-11-29). This is the hang that coreservicesd showed: its two pool threads were blocked (a notify pipe reader, a condition waiter), and its clients' messages were never taken.

Build on a Mac: `clang -arch x86_64 -o busypool busypool.c`.

Run: `./busypool -2` (also `1`, `3`, `6`). Exit status 0 means handled, 1 means not handled.
