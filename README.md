# darwinator

A FreeBSD kernel module that runs **Mach-O executables** (the program format of macOS) directly, on **arm64 and amd64**.

It is to Mach-O what `linux.ko` is to ELF programs of Linux: an image activator for the file format, plus a second system call table (the Darwin numbers and conventions) that a process gets when it is started from such a file. Native FreeBSD processes are not touched. The module is written for pearOS ([github.com/pearOS-bsd](https://github.com/pearOS-bsd)); `iso/build.sh` of wsbsd can fetch and build it like `virtio_gpu` and `clevo_dchu`.

Written from the public description of the Mach-O format and the system call conventions; no Apple source code is copied.

![machsh, a Mach-O program, in the Terminal of pearOS](docs/screenshot-machsh-crop.png)

*`file` on a Mach-O program, then the program (`tests/c/machsh.c`) running interactively in the Terminal of the pearOS image (QEMU/KVM): it reads and writes files, maps memory, asks the time and the kernel's entropy with Darwin system calls only.*

![Keka 1.6.8 (the unmodified Mac application) running in pearOS](docs/screenshot-keka-preferences.png)

*The Preferences window of Keka, the original Mach-O application from its release, started through `machrun` in the pearOS image: GNUstep's AppKit on the window server, Apple's compiled nibs, Objective-C classes of the program in libobjc2.*

![AppCleaner 3.7 (the unmodified Mac application) running in pearOS](docs/screenshot-appcleaner.png)

*AppCleaner 3.7, an original Mach-O application of macOS 15 (Objective-C, chained fixups, Xcode 16 nibs, Sparkle), in its main window in the pearOS image. It starts, finds the files that an application leaves in `~/Library` and removes them (`tests/appcleaner.sh`, 13 checks); the window lists what it found, with the name of the application and the size (rows without icons or checkboxes yet: `docs/APPCLEANER.md`).*

## State

| | |
|---|---|
| Mach-O loader (`src/macho.c`) | thin and fat (universal) 64 bit files for the architecture of the kernel; `LC_SEGMENT_64` segments are mapped (`__PAGEZERO` skipped), entry point from `LC_MAIN` or `LC_UNIXTHREAD`, executable stack setup by the kernel (`argc`, `argv`, `envp`) |
| System calls (`src/syscalls.c`, `src/syscalls_more.c`, `src/syscalls_event.c`, `src/syscalls_posix.c`, `src/syscalls_sync.c`, `src/syscalls_compat.c`, `src/syscalls_proc.c`, `src/syscalls_spawn.c`, `src/syscalls_sem.c`, `src/syscalls_misc.c`, `src/syscalls_dyld.c`, `src/syscalls_sysctl.c`, `src/syscalls_fcntl.c`, `src/syscalls_prealloc.c`, `src/mach_ipc.c`) | BSD class, about 270 numbers (of the 455 of xnu's `syscalls.master`) and 22 Mach traps (Mach IPC between processes: `src/mach_ipc.c`; ports are kernel objects named per process, port sets (`mach_port_allocate` with the set right, `move_member`, receive on a set), semaphores (`semaphore_create` through the task port, the `semaphore_*_trap`s), rights (receive, send, send-once) move in messages (port descriptors, out-of-line memory, out-of-line arrays of ports), the task port answers `task_get_special_port`, `task_set_special_port`, `mach_ports_register`, `mach_ports_lookup`, `semaphore_create`, `mach_port_type`, `mach_port_get_attributes`, `task_info` (MACH_TASK_BASIC_INFO, TASK_BASIC_INFO_64, DYLD_INFO) and a set of calls that are accepted (policies, exception ports, dyld image registration), the host port answers `host_info` (BASIC_INFO), `_host_page_size`, `mach_vm_read`, `mach_vm_write`, `mach_vm_read_overwrite` (4804, 4806, 4808; of this task and, with `proc_readmem`/`proc_writemem`, of another one), `mach_vm_region` (4816, VM_REGION_BASIC_INFO_64; the reply layout comes from the .defs and is not checked on a Mac), `task_threads` (3402; a port per thread), `thread_info` (BASIC, IDENTIFIER), suspension and registers as XNU (`src/mach_suspend.c`, amd64: `thread_suspend/resume/abort`, `thread_get_state/set_state` of any thread (x86_THREAD_STATE64, x86_THREAD_STATE, x86_FLOAT_STATE64), `task_suspend/resume/suspend2/resume2`; a held thread parks before it runs user code; `tests/mac/thrsusp.c`) and the other thread calls (3600-3617), `thread_policy_set` (3617: THREAD_TIME_CONSTRAINT_POLICY makes the thread real-time, `kern.darwinator.realtime=0` turns it off), `thread_policy_get` (3618: a timeshare thread; CoreAudio asks it of its IO thread), a message to the thread name that libpthread keeps (`(thread id << 8) | 3`) goes to that thread, `mach_port_names` (id 3200: two out-of-line arrays), `mach_port_allocate destroy destruct deallocate get_refs mod_refs get_srights set_mscount set_seqno` (ids 3204-3222 as messages; ids computed with tools/migids.py), `mach_port_request_notification` (id 3213: dead-name (72, when the port dies) and no-more-senders (70, when no task has a send right any more; rights in messages that are still queued are not counted); the other variants are accepted and do nothing), `host_statistics` and `host_statistics64` (VM_INFO, VM_INFO64, CPU_LOAD_INFO; ids 216 and 219, computed from mach_host.defs with the C preprocessor (tools/migids.py), not yet checked on a Mac); the message ids come from the `.defs` of xnu (mach_port 3200, task 3400, thread 3600, host 200), a forked child inherits the special ports (the bootstrap port) and the registered ports, a port dies with the process that holds its receive right; what `launchd` does is a program of user space on top of this) of xnu's `syscalls.master`. Straight to FreeBSD's code: `exit read write close unlink chdir fchdir getpid getuid geteuid access kill getppid dup getegid getgid umask munmap mprotect dup2 fsync gettimeofday readv writev mkdir rmdir pread pwrite lseek ftruncate issetugid` and `fork wait4 execve setuid setgid seteuid setegid setreuid setregid getgroups getpgrp setpgid getpgid getsid setsid getpriority setpriority getrusage getdtablesize link symlink readlink rename chmod fchmod chown fchown chflags fchflags truncate flock mkfifo sync madvise mlock munlock select poll connect bind listen accept recvfrom getsockname getpeername shutdown`. With a translation of flags or structures: `open` (flags), `mmap` (flags), `stat64 fstat64 lstat64` (struct), `fcntl` (commands, `struct flock`, `F_GETPATH`, `F_FULLFSYNC`, `F_DUPFD_CLOEXEC`), `ioctl` (the 64 bit `struct termios`; every other request goes through), `pipe` (both descriptors in rax/rdx), `getdirentries64` (Darwin's `struct dirent`), `statfs64 fstatfs64` (and the old `statfs fstatfs` 157, 158 with their own layout, read on a Mac), `sigprocmask` (32 bit sets), `getrlimit setrlimit`, `msync`, `socket socketpair` (`AF_INET6` is 30), `sendto` (`MSG_NOSIGNAL`), `setsockopt getsockopt` (`SO_NOSIGPIPE`), `sysctl sysctlbyname` (`src/syscalls_sysctl.c`: a read-only set of the names of a Mac, `kern.*`, `hw.*`, `machdep.cpu.*`, `vm.*`, with XNU's numbers, types, sizes and short-buffer errors; the processor is read with CPUID as `osfmk/i386/cpuid.c` does, `src/darwin_cpuid.c`, made from `upstream/xnu-cpuid/`; on amd64 the `hw.optional.*` names of an Intel Mac, answered from CPUID and XCR0: Apple's code chooses its vector kernels by them, and without them the sample rate converter of AudioToolbox aborts the player), `fcntl` file commands (`src/syscalls_fcntl.c`: `F_PREALLOCATE F_PUNCHHOLE F_BARRIERFSYNC F_FLUSH_DATA F_SETSIZE F_RDADVISE F_LOG2PHYS F_GETPROTECTIONCLASS F_SETNOSIGPIPE` and the others, with XNU's errors; `F_PREALLOCATE` checks the free space but reserves nothing, UFS cannot keep blocks beyond the end of a file; `tests/c/sysctlfcntl.c` runs on both systems), `getentropy`, and from `syscalls_event.c`: `kqueue kevent kevent64` (Darwin's event structures, `EVFILT_USER` is -10 there, timer units; the Mach port and VM filters come back as error events), `sigaction` (with the trampoline argument, which is not used: the handler is called by the kernel's own trampoline with `(sig, siginfo*, ucontext*)`; on amd64 the ucontext is Darwin's, built beside FreeBSD's frame, on arm64 it is FreeBSD's; on amd64 a general protection fault is SIGSEGV with si_code 0 as on macOS, not FreeBSD's SIGBUS, for which SIGBUS of a Darwin program is always caught by the kernel) `sigaltstack sigsuspend sigpending pthread_sigmask setitimer getitimer`, `mknod getfsstat64 getattrlist` (name, type, ids, times, owner, mode, flags, file id, sizes) and the Darwin `dev_t` (major << 24 | minor) in `stat`, and `AF_INET6` addresses (`bind connect accept getsockname getpeername recvfrom`); and from `syscalls_posix.c`: the `*at` family (`openat fstatat64 faccessat fchmodat fchownat linkat unlinkat readlinkat symlinkat mkdirat renameat`, `AT_FDCWD` is -2 and the `AT_*` flags have other values), extended attributes (`getxattr setxattr removexattr listxattr` and the `f` forms, on FreeBSD's extattr in the user namespace), `ulock_wait ulock_wake ulock_wait2` (what `os_unfair_lock` and libdispatch wait on), `bsdthread_register bsdthread_create bsdthread_terminate` (a thread that starts at libpthread's routine with `(pthread, kport, func, arg, stack, flags)` in the argument registers; no workqueue), `psynch_mutexwait/mutexdrop/cvwait/cvsignal/cvbroad/rw_*` (a simplified kernel side: waiters take tickets per address in order of arrival and a release serves the waiters already there, wakes for waiters on their way are kept, a signal that names a thread (`pthread_cond_signal_thread_np`) wakes every waiter; no interpretation of the generation words; `tests/macho-toolchain/condvar`), `workq_open` and `workq_kernreturn` (`src/syscalls_workq.c`: the pthread workqueue with plain, overcommit and cooperative requests per QoS (REQTHREADS2 is the cooperative pool's, the thread starts with WQ_FLAG_THREAD_COOPERATIVE), the event manager, and the workloops' thread requests; a thread request's state check applies to adds and deletes in one step with the change, and a stale one gets ESTALE unless NOTE_WL_IGNORE_ESTALE, as XNU; debugging: `kern.darwinator.trlog_pid` + `wl_dump`, `kern.darwinator.ps_dump`), `thread_selfid`, `__pthread_kill` (by thread id), `csops`, `shared_region_check_np` (ENOMEM: no shared region); and from `syscalls_proc.c`: `sysctl KERN_PROC` (ALL, PID, PGRP, UID, RUID: `kinfo_proc` of 648 bytes with the offsets read on a Mac), `KERN_PROCARGS2` (argc, path, argv; no environment), `proc_info` (LISTPIDS; PIDINFO with `TBSDINFO`, `SHORTBSDINFO`, `TASKINFO`, `TASKALLINFO`, `PIDPATHINFO`), `kevent_qos` and `kevent_id` (events of 72 bytes; fd -1 and the workloop ids are kqueues of the process made on first use); and from `syscalls_misc.c`: POSIX AIO (`aio_read aio_write aio_fsync lio_listio aio_return aio_error aio_cancel aio_suspend`: the I/O is done inside the call, the result is kept until `aio_return`; no signal at completion), `__semwait_signal` (334, 423, on the Mach semaphores), `terminate_with_payload`, `abort_with_payload`, `pid_suspend`, `pid_resume`, `open_dprotected_np`, `initgroups`, `memorystatus_available_memory`, `reboot` (restart, or power off for RB_HALT, with FreeBSD's privilege check), and EPERM for the other system management calls (`mount unmount acct swapon quotactl ...`); `fileport_makeport` and `fileport_makefd` (an open file as a Mach port that can travel in a message), and from `syscalls_sem.c`: named semaphores `sem_open sem_close sem_unlink sem_wait sem_trywait sem_post` (on FreeBSD's `sem.ko`, which the module depends on; the handle is the ksem id) and `access_extended` (no ACLs); and from `syscalls_spawn.c`: `posix_spawn` (244: `fork1` stopped + a start function in the child that applies the file actions open/close/dup2/inherit/chdir/fchdir and the attributes SETPGROUP/SETSIGDEF/SETSIGMASK/SETSID/RESETIDS/SETEXEC, then `kern_execve`; the parent waits for the exec, so an exec error is the return value as on Darwin; port actions are ignored; checked by `tests/c/spawn.c`, 13 checks); and from `syscalls_compat.c`: the old 32 bit inode `stat lstat fstat fstatat getdirentries`, the `*_extended` calls (no ACLs), `recvmsg sendmsg preadv pwritev utimes pathconf mlockall ...`, System V `sem*/shm*/msg*`, POSIX `shm_open`, `waitid` and `pselect`, the guarded descriptors (the guard is ignored), `sendfile`, `__sigwait`, `gethostuuid`, `ptrace` for PT_DENY_ATTACH, success for hints that change nothing (`kdebug_*`, `iopolicysys`, `process_policy`), ENOTSUP for what APFS has and this system has not (`setattrlist`, `getattrlistbulk` ...: programs check for it and go on); the file calls of APFS in `src/syscalls_apfs.c` (`renameatx_np` with `RENAME_SWAP`/`RENAME_EXCL` on a PEAROS kernel, `clonefileat`/`fclonefileat` on ZFS, `freadlink`, `openbyid_np`, `copyfile`, `exchangedata`, `searchfs`, `fs_snapshot`: `tests/c/apfscalls.c` runs on both systems), ENOSYS for the rest (audit, MAC, nexus and channels, coalitions); XNU's network interface, its interface-scoped routes (`RTF_IFSCOPE`, `IP_BOUND_IF`: one FreeBSD routing table per scoped interface, `src/net_xnu_scope.c`) and NECP: `necp_open` / `necp_client_action` (path results from the routing tables in the order and layout a Mac gives, readable descriptor on changes, `src/syscalls_necp.c`), `necp_match_policy` and `necp_session_open` / `necp_session_action` (policies of a session: conditions, pass, drop, scope to an interface, skip, filter unit, network agents, route rules; enforced on the client results and at `connect` and `sendto` of Darwin programs, `src/syscalls_necp_policy.c`; domain filters (Bloom filters, XNU's hashes) and domain tries, `src/syscalls_necp_domain.c`), the socket options that keep a socket's NECP attributes and tracker marks (`SO_NECP_ATTRIBUTES`; `src/net_xnu_necpattr.c`) and the network agents of `com.apple.net.netagent` (register, update, triggers and assertions of clients, `KEV_NETAGENT_SUBCLASS`, the interface agent ioctls, `src/net_xnu_agent.c`; agent tokens, and nexus providers in user space: interface options, `REQUEST_NEXUS`/`CLOSE_NEXUS`, assigned results and group members read by the client). No skywalk: on a Mac `Network.framework` opens a channel only for an interface that advertises Skywalk agents, and none here does; and the `*_nocancel` numbers that libSystem uses (`read write open close wait4 recvfrom accept msync fcntl select fsync connect readv writev sendto pread pwrite poll`). errno numbers are translated on the way out. Machdep class: `thread_fast_set_cthread_self` (amd64). Everything else fails with `ENOSYS` |
| x86-64 convention (`src/darwin_amd64.c`) | `syscall`, class in the top byte of `rax` (BSD = `0x2000000 + n`), arguments `rdi rsi rdx r10 r8 r9`, carry flag = error |
| arm64 convention (`src/darwin_aarch64.c`) | `svc #0` (Darwin programs use `svc #0x80`, but the svc handler of FreeBSD 14 raises SIGILL for an immediate other than 0, and a module cannot change that: the tests use `svc #0`; real Mach-O programs on arm64 go through `machrun`), number in `x16`, arguments `x0-x7`, carry flag = error |
| Test programs | `tests/c/machsh.c`: an interactive shell written as a Mach-O program (calculator, files, `stat64`, `mmap`, time, entropy, thread pointer), built on FreeBSD with clang + lld and `tools/elf2macho.py` (`tests/build-c.sh`); `tools/mkmacho.py` writes the minimal ones by hand |
| Real dyld (`kern.darwinator.dyld=1`, amd64) | a dynamic Mach-O program is started in the real `dyld` of a Mac, with the real libSystem, libdispatch and libobjc of the dyld cache: the original macOS `echo` and `date` run; the kernel provides the shared region (`shared_region_map_and_slide_2_np`), the comm page, `mach_msg2_trap`, the stack with `apple[]` and a bootstrap port that answers as a launchd without services.  The files come from a Mac (`/usr/lib/dyld` and the cache); nothing of Apple's is in this repository.  See `docs/REALDYLD.md` |
| Not yet | the real dyld on arm64 (needs the arm64e cache and the Apple silicon comm page), a `launchd` with services behind the bootstrap port (XPC services, `notifyd`), `map_with_linking_np`, the slide info of other versions than 2, a debugger interface for Mach-O processes (exception ports that stop for a debugger, `ptrace`, debug registers), the arm64 thread pointer (TPIDRRO_EL0), the `sigreturn` of Darwin, the real work queue behind `workq_*` |

Tested on FreeBSD 14.5 amd64 under KVM and on FreeBSD 14.5 arm64 under QEMU (the same 259 checks of `tests/c/syscalls.c`; the CI runs both on every push) (`tools/vm-test.sh`): the module builds with `-Werror`, loads, runs the Mach-O test files (`LC_MAIN`, `LC_UNIXTHREAD`, a universal file), refuses a file of the other architecture, and ELF programs and scripts still run; `kldunload` works. **arm64 compiles (syntax check against the 14.5 headers) but has not been run yet** (needs an arm64 FreeBSD: the Mac's HVF VM, or CI). The GitHub-hosted FreeBSD VMs of the CI job (`.github/workflows/ci.yml`) were unreachable at the time of writing (HTTP 504 when the action downloads its VM image).

## machrun: a dyld for FreeBSD (now in [pearOS-bsd/dyld](https://github.com/pearOS-bsd/dyld), `machrun/`)

Mach-O programs that need dyld and libSystem (nearly every Mac program) run through `machrun`, a userland loader that maps the file, applies rebase/bind and binds the imports to FreeBSD's libc and libraries, with shims for what differs (`dyld/shims.c`, `dyld/cf.c`). No kernel module is needed for this path. The unmodified command line tools of Keka (xz, zstd, lz4, 7-Zip and bsdtar, with 37 checks) run and produce archives that the system tools read: see `docs/KEKA.md` and `tests/keka.sh`.

```
make -C machrun                  # in the dyld repository: builds machrun (FreeBSD)
machrun/machrun [-v] PROGRAM [args]  # -v: what is bound and what is missing
KEKA_DIR=.../Keka.app/Contents/MacOS sh tests/keka.sh
```

The list of what runs and how well is in `docs/COMPATIBILITY.md` in [pearOS-bsd/dyld](https://github.com/pearOS-bsd/dyld); `sh darwinator-apps/all.sh` in [pearOS-bsd/tests](https://github.com/pearOS-bsd/tests) checks it in the image (one command).

A double click on `AppCleaner.app` on the desktop of the image starts it through the Finder (`macapp`):

![AppCleaner started by a double click in the Finder of pearOS](docs/screenshot-finder-doubleclick.png)

(Driven with `qmp-click.py` (repository `tests`): QEMU's monitor command `mouse_move` does not move the absolute tablet, QMP `input-send-event` does.)

The Unarchiver 3.11 (the original Mac application, Objective-C) shows its Preferences window and extracts zip, tar.gz, tar.bz2, tar.xz and 7z archives, reliably (it is started with `MACHRUN_IMMORTAL_STRINGS=1`, which makes `autorelease` of strings a no-op: without it a path of 27 to 33 characters makes it crash, the cause is an over-release not found yet) (`docs/UNARCHIVER.md`, `tests/unar.sh`).

![The Unarchiver 3.11 (the unmodified Mac application) running in pearOS](docs/screenshot-unarchiver.png)

XLD, a converter of audio files with plug-ins that are Mach-O bundles (`docs/XLD.md`, `darwinator-apps/xld.sh` in the `tests` repository), converts WAV to FLAC and back, byte for byte. Dylibs that are Mach-O files (the frameworks of an application: FFmpeg, libmpv ...) are loaded too, with their dependencies, thread-local variables and initializers; `machrun -L LIB.dylib -x SCRIPT` calls their functions (`docs/IINA.md`, `tests/dylib-ffmpeg.sh`).

What recent applications need beyond that (AppCleaner is the test): `LC_DYLD_CHAINED_FIXUPS`, nibs in the `NIBArchive` format of Xcode 16 (converted to the keyed archive that GNUstep loads, `compat.m`), the constant literals of the compiler (`@[...]`, `@{...}`, `@1` as structures in the file), direct references to the program's own classes, `objc_alloc`, `objc_opt_new` and the other fast paths of newer compilers, libdispatch objects that the compiler retains with `objc_retain`, CoreGraphics and CoreFoundation from libopal and GNUstep corebase, and stand-ins for Sparkle, SF Symbols and asset catalogs.

**The real dyld and libSystem of a Mac run on the module (`kern.darwinator.dyld=1`, amd64): the original macOS `echo` and `date` run, and 932 of 1262 command line tools of macOS 26.7 end normally (604 through machrun), see `docs/REALDYLD.md` and `docs/MACCLI.md`.**  iOS 16 command line tools (`vm_stat`, `df`, `ps` run; `taskinfo`, `ltop`, `aslmanager` start) also run on FreeBSD arm64: see `docs/IOS.md`.

## In the pearOS image

`iso/build.sh` (repository `iso`) fetches this repository and `dyld`, builds `machrun/` (machrun, `libmachcompat.so`, `libexctrace.so`) and the kernel module, and installs them: `/usr/local/bin/machrun`, `/usr/local/bin/macapp`, `/usr/local/libexec/wrapapp.sh`, `/usr/local/lib/libmachcompat.so`, `/boot/modules/darwinator.ko` (not loaded by default). `loader.conf` loads `imgact_binmisc`; the rc script `wsbsd_machrun` registers the Mach-O magic numbers (thin and universal) with it, so a Mach-O executable runs like any program (`./kekaxz --version`); `macapp /path/App.app` starts a whole application (the bundle is wrapped in `~/Library/Caches/machrun`, as GNUstep wants it). `machrun` sets what Objective-C programs need by itself (`MACHRUN_LENIENT`, `MALLOC_CONF=junk:true`; `MACHRUN_STRICT=1` turns the first off).

## Build and use

On FreeBSD 14 with the kernel sources (`/usr/src/sys`):

```
make SYSDIR=/usr/src/sys
kldload ./darwinator.ko
python3 tools/mkmacho.py --arch x86_64 -o hello      # or --arch arm64, --entry unixthread, --fat
./hello                                              # prints "hello from a Mach-O file", exit status 7
sysctl kern.darwinator.debug=1                       # log why a Mach-O file is refused
sh tests/run.sh                                      # the whole test (root)
sh tools/vm-test.sh                                  # the same, in the local KVM VM (~/fbsd-vm), from the development machine
kldunload darwinator                                 # EBUSY while a Darwin process lives
```

The module also works preloaded by the boot loader (`darwinator_load="YES"` in `/boot/loader.conf`).  Its load event then runs in the middle of the boot, so nothing there may depend on a
running system: the Darwin system call vector (a copy of init's), the comm page and the per-CPU IDT limit are set up at the first exec of a Mach-O file (`darwin_runtime_init`).  Test, on a
Linux host with QEMU and a stock FreeBSD image (CI does this): `python3 tests/preload.py FreeBSD-14.5-RELEASE-amd64-BASIC-CLOUDINIT-ufs.qcow2 darwinator.ko`.

`tools/mkmacho.py` writes a tiny Mach-O file by hand (no toolchain, no Mac needed). A file built on a Mac works the same if it has no dynamic libraries:

```
clang -nostdlib -Wl,-e,_start -o hello hello.s       # code that calls write/exit with svc #0x80 / syscall
```

## Design

* The system call vector (`darwin_sysvec`) is a copy of the native one (taken from `init` at load time, because it is not exported on arm64): same registers, same stack, same signal page. Replaced: the table, the names, the argument fetching, the ABI flag; no ELF core dump.
* The activator follows `imgact_elf.c`: it returns -1 for files that are not Mach-O (so ELF and `#!` still work), an errno for files that are Mach-O but cannot run. Segments are mapped as anonymous memory and filled from the file, then given their final protection (no mapping is ever writable and executable).
* Only the call numbers and the register convention are Darwin's; the FreeBSD implementation behind a call is used where the arguments and results are the same.

## Next steps

1. The real dyld on the command line tools of a Mac: `tools/maccli/sweep-dyld.sh` runs every tool of a list and logs what is missing (the results of the last run are in `docs/MACCLI.md`).
2. A `launchd` of user space behind the bootstrap port (look-ups of services, `notifyd`, `opendirectoryd`: what `getpwnam` and the time zone ask for), on top of `mach_ipc.c`.
3. The real dyld on arm64, and the dyld cache of Apple silicon.
4. The rest of the Mach calls and MIG routines (`host_`, `thread_` and `task_` routines that are not answered yet); the ids are computed with `tools/migids.py` from the `.defs` of xnu and checked against the stubs of a real libSystem (`tools/macprobe/probe5.c`).
5. A real work queue behind `workq_*`, `kevent_qos` with its workloops, the debugger interface (`task_for_pid`, `thread_get_state` of other threads).

## Documents

`docs/REALDYLD.md` (the real dyld and libSystem on the module), `docs/TOOLCHAIN.md` (Mach-O programs and libraries built on FreeBSD), `docs/COMPATIBILITY.md` in [pearOS-bsd/dyld](https://github.com/pearOS-bsd/dyld) (Mac applications through `machrun`), `docs/MACCLI.md` (1265 command line tools of macOS 26.7: 604 start through `machrun`), `docs/IOS.md` (iOS 16 tools on arm64),
`docs/MACPROBE.md` (what a real Mac says: structure layouts, the MIG ids, an Intel Mac), the pages of the applications (`KEKA.md`, `APPCLEANER.md`, `UNARCHIVER.md`, `XLD.md`, `IINA.md`).  Tools: `tools/macprobe/` (programs that are run on a Mac: probe 1 to 5), `tools/maccli/` (the sweeps),
`tools/migids.py` (MIG message ids from a `.defs`), `tools/vm-test.sh` (the module and its tests in a local FreeBSD VM), `tools/macapp*` (wrap and install Mac applications).

## The daemons moved
The user-space daemons that run on top of this module (`launchd`, `notifyd`, `wsbridge`, `lsd-stub`/`xpc-stub`, `lsd-objc`, `svc-stub`, `carender-stub`, `hid-stub`, `wm-stub`) and the scripts that start them together (`stack-dock*.sh`, `pearos-desktop.sh`) are in
[github.com/pearOS-bsd/d](https://github.com/pearOS-bsd/d) (`darwin/` and `session/`).  On a VM they are deployed under `/root/dnew/<name>/` (the scripts expect that).

## Where the rest went
`dyld` (machrun, the cache and framework tools, notes on the real dyld) · `macdeps` (takes Apple's files from your own Mac; scripts and lists only) · `IOKit` (user-space IOKit: hid-stub) · `tests` (real Mac applications on pearOS) · `d` (the daemons and the stack scripts) · `QuartzCore/tools/ca` (the CA stream tools) · `AppKit/tools` (nib tools).  This repository keeps the kernel module (`src/`; `src/iosurface.c` is the IOSurfaceRoot user client: create, lookup, the memory as POSIX shared memory, the fast traps lock/unlock (with the seed), release, and the use counts 0/1 in a state page shared by every client of a surface), its tests (`tests/c`, `tests/macho-toolchain`, `tests/run.sh`, `tests/mac`: built on a Mac, e.g. `usecount.c`) and `tools/mkmacho.py`, `tools/elf2macho.py`, `tools/vm-test.sh`.

## File coordination: dataless files and the nspace resolver

`src/nspace.c` is the kernel side of XNU's namespace upcall (`bsd/vfs/vfs_syscalls.c`, `osfmk/mach/vfs_nspace.defs`), the part `filecoordinationd` serves on host special port 30 (`com.apple.FileCoordination.kernel.ipc`): the sysctls `vfs.nspace.{resolver,complete,prevent_materialization,thread_prevent_materialization}`, `SF_DATALESS` in `st_flags` and `getattrlist`, `getiopolicy_np` type `IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES`, `host_get_special_port` / `host_set_special_port` (412, 413; ports 8-37, root only). A system call that needs a dataless file sends the resolver the same message XNU sends and waits for `vfs.nspace.complete`. Test: `tests/c/nspace.c`.

Differences from XNU: the message is sent without a reply port (XNU makes a synchronous MIG call); a look-up asks only for the immediate parent directory; the list of system calls that ask is ours (APFS is closed). No file system here makes a file dataless (that needs a File Provider), so the only way to mark one is the root-only `kern.darwinator.dataless` (`+/path`, `-/path`, empty clears), kept in memory, for tests.

## dyld policy (AMFI) and csops

**Quarantine and Sandbox policies** (`src/macpolicy.c`, answers measured on macOS 26.7.2).  `__mac_syscall("Quarantine", ...)`: the attribute `com.apple.quarantine` of a path, descriptor or mount point; the
quarantine of a process, inherited by fork and exec; what such a process creates is marked (`open` with `O_CREAT`, `mkdir`, `symlink`, `mkfifo`), and the sandbox kind (flag 2) cannot weaken a mark or
`setxattr` it.  Unlike macOS a file that the caller neither owns nor can read is refused.  `__mac_syscall("Sandbox", ...)`: a process that applied a profile is remembered (the same one again is
accepted, another is `EPERM`, `sandbox_check()` without an operation says 1).  **No profile is evaluated: every operation is allowed** (docs/development/SEATBELT-PLAN.md).

**dyld's question to AMFI.**  dyld 1387 asks the kernel what a process may do: `__mac_syscall("AMFI", 90, {u64 input, u64 *output})` (`amfi_check_dyld_policy_self`; input bit 1 = dyld thinks the
process is restricted, bit 2 = FairPlay).  The answer is a bit set (disassembly of dyld 1387.2, `ProcessConfig::Security::getAMFI` and the constructor):
`0x1` @-paths, `0x2` `DYLD_*_PATH`, `0x4` custom shared cache, `0x8` fallback paths, `0x10` `DYLD_PRINT_*`, `0x20` a failed `DYLD_INSERT_LIBRARIES` library is no error, `0x40` interposing,
`0x80` `LC_DYLD_ENVIRONMENT`, `0x100` pseudo dylibs (`_dyld_pseudodylib_*`), `0x200` `AMFI_DYLD_OUTPUT_ALLOW_LIBSYSTEM_OVERRIDE`.  `0x200` is read in one place (`Loader::getLoader`): when a file
that would replace a dylib of the shared cache exists (`DYLD_LIBRARY_PATH` or the install path) and the path is one of the four of `ProcessConfig::DyldCache::isProtectedLibSystemPath`
(`/usr/lib/libSystem.B.dylib`, `/usr/lib/system/libsystem_secinit.dylib`, `libsystem_sandbox.dylib`, `libxpc.dylib`) dyld refuses it ("cannot override a protected system dylib") unless `0x200` is set.
Every other dylib of a cache like ours (including libdispatch) can be replaced whatever the answer is.

**What the Mac says** (macOS 26.7.2 VM, SIP off, `amfi_get_out_of_my_way=1`; `tests/mac/amfiprobe.c`): `0x3df` for input 0 and 4 (every bit but `0x20`), `0x340` for input 2 and 6 (restricted:
only interposing, pseudo dylibs and the libSystem override).  The same for an unsigned program, an ad-hoc signed one, hardened runtime, `get-task-allow` and a `__RESTRICT` segment: with AMFI out
of the way the program does not matter, the input does.  (SIP on, developer mode off: not measured, the VM has SIP off.)

**What darwinator does.**  `kern.darwinator.amfi_dyld_flags` (default `0x3df`, a loader tunable) is the answer for a process that System Integrity Protection (`rootless/`) does not restrict;
a restricted one gets `0x1` (@-paths only, as a platform binary with SIP on; not measured).  With `0x200` in the default `DYLD_LIBRARY_PATH` can put another libxpc in place of the cache's, which
is how the libxpc of `pearOS-bsd/libxpc` runs on pearOS (the programs of `pearOS-bsd/d` take it from the environment of their launchd).  The earlier answer was `0xff`.  An earlier try with `0x200` made every program die in `libSystem_initializer` with dyld's bad-root marker `0xbad4007` (dyld writes it into the uses of a symbol that is missing from a root that replaces a
cache dylib: `applyCachePatchesToOverride`).  **Not reproduced**: the module of that try (default `0x2ff`, built 10:56) loaded again, a clean build with the bit as the default (loader tunable) and the
sysctl set later all ran plain programs, `lookuptest`, `xpc_test`, `names_test`, `foundation_test` and the launchd chains with and without `DYLD_LIBRARY_PATH`; the shared cache is copy on write per process (`procstat -v`:
`C` flags), so a patch of one process cannot reach the next.  The marker needs a root that replaces libdispatch (allowed whatever AMFI says: `isOverridablePath`) or one of the four protected dylibs
(allowed with `0x200`) and lacks `libdispatch_init`: a `DYLD_LIBRARY_PATH` (or a file at an install path) of an agent's own libdispatch/libSystem build that was in the environment of that run is the only
way found.  So `0x200` is not what kills programs; it only lets such a root take effect.

**Code signatures** (`src/codesign.c`, as XNU and AppleMobileFileIntegrity; docs development/CODE-SIGNING.md).  At every exec of a Mach-O program the SuperBlob and the code
directory are validated, every page and the special slots are hashed and compared, and the cdhash is kept with the process (with `pidversion`).  Flags: `CS_VALID CS_SIGNED
CS_ADHOC CS_RUNTIME ...` from the directory; `CS_PLATFORM_BINARY` for a cdhash of a trust cache (without any trust cache: every signed program, until enforcement);
`CS_ENTITLEMENTS_VALIDATED`, `CS_KILL`, `CS_RESTRICT` from the entitlement keys with AMFI's lists (all but `com.apple.security.*` and a few are restricted).
`kern.darwinator.amfi`: 0 not verified, **1 (default) report** (verified, refusals only logged and counted in `amfi_violations`), 2 enforce (cannot be lowered): a program with a bad
signature, or with restricted entitlements and no trust cache entry, is killed; library validation refuses libraries (`F_CHECK_LV`); dyld is told that a hardened or restricted
process is restricted (not a platform binary: pearOS substitutes its own libraries with DYLD variables, and library validation keeps others out).  Trust caches (Apple's format, version 1): preloaded with `loader.conf` (`darwinator_tc_load="YES"`, `darwinator_tc_name="/boot/darwinator.tc"`,
`darwinator_tc_type="darwinator_trustcache"`) or added by root with `kern.darwinator.trustcache_load=/path` until `trustcache_lock=1`.  `iso/tools/trustcache.py` makes them.
Certificate (CMS) signatures (`src/coretrust.c`, CoreTrust's part of XNU): the signed attributes, the code directory hash (and hash agility), RSA PKCS#1 v1.5 and the chain up to the
Apple Root CA (known by its SHA-256) are checked; Apple's own software (leaf mark 1.2.840.113635.100.6.22, code directory with a platform) is a platform binary without a trust cache
entry, Mac App Store programs keep their restricted entitlements, a wrong signature makes the program invalid, other signers are nobody in particular.  `sh tests/coretrust/run.sh` tests it
against chains of its own.
Not done: pages are verified at exec and at `F_ADDFILESIGS`, not at page-in (the dyld shared cache is not verified); no certificate dates or revocation, no elliptic curve keys, no amfid,
no launch constraints, no provisioning profiles.
Test: `sh tests/mac/codesign.sh build DIR` on a Mac, `run DIR` on both (the outputs are identical), `enforce DIR` on darwinator.

**csops.**  With `kern.darwinator.entitlements=0` (a debugging switch; the default is 1 on main since d2e278c) `csops` answers as XNU does for an unsigned program: status 0, `EINVAL` for ops 7 (entitlements XML), 16 (DER), 10 (signature blob),
14 (team id), 17 (validation category) and 11 (identity: but a program in an `.app` gets its `CFBundleIdentifier`, see `darwin_cs_identity`).  With `=1` the answers come from the code signature
of the executable (`LC_CODE_SIGNATURE`; the x86_64 slice of a universal file), measured against ad-hoc signed programs on the Mac VM and printed the same by `tests/mac/csops-lab.sh`:
status and the other answers come from the verified signature (next section); op 7 the XML as the kernel re-serializes it (no newline after the declaration and the
DOCTYPE, https DTD address, no trailing newline), op 16 the DER blob, a signature without entitlements: success and nothing copied, op 10 the whole SuperBlob, op 11 and 14 an 8 byte header
(**magic 0**, length big endian) and the string (identifier from the CodeDirectory; team id only when the CodeDirectory has one: `ENOENT` for ad-hoc), op 17 the uint32 1.  A too small buffer gets the
header and `ERANGE`.  Why it was 0 once: a program that finds `com.apple.security.app-sandbox` in its entitlements asks `com.apple.secinitd` for its sandbox and aborts when nobody
serves it.  What needs `=1`: libxpc's peer requirements (`xpc_peer_requirement_create_entitlement_*`, `xpc_connection_set_peer_*requirement`) read the peer's entitlements with
`csops(CS_OPS_ENTITLEMENTS_BLOB)` (`xpc_copy_entitlements_data_for_token`); with `=0` every entitlement requirement is unmet.

## /dev/fsevents
`src/fsevents.c`: the file system change feed.  `open("/dev/fsevents")` + `FSEVENTS_CLONE` gives a watcher descriptor (read, poll, kqueue, the ioctls of xnu: device filter, compact and extended records, current id); the module posts the events that xnu posts for the Darwin calls that change files (create, delete, rename, chmod/chown, stat changes, xattrs, content modified at the last close of a written file), in xnu's record format, with its queues, coalescing and drops.  The records are byte for byte what a Mac sends for the same calls (`tests/data/fsevents-mac*.txt`, made with `tests/mac/fsevents-dump.c` on macOS 26.7.2; `tests/run.sh` diffs).  Changes by native FreeBSD processes, hard link sibling events and a few calls are not covered: see `docs/development/FSEVENTS-KERNEL.md` in the docs repository.  Apple's `vfs_fsevents.c` and `fsevents.h` are kept in `upstream/xnu-fsevents/` (APSL 2.0).

**Lab stack with libxpc of `pearOS-bsd/libxpc`** (`tests/lab/`, own launchd tree, `DYLD_LIBRARY_PATH` of our libxpc for launchd and its jobs; Apple's libxpc as the control, same scripts):
daemons of d (notifyd, wsbridge, cfprefsd daemon and agent, opendirectoryd, coreservicesd, launchservicesd, usernoted, distnoted, tccd, ...), SystemUIServer, ControlCenter, Dock and Finder ran 90 s
on both (22 processes with Apple's libxpc, 14 with ours: the difference is the on-demand jobs named below); **no stub of our libxpc was called** (`PEAR_XPC_STUBLOG` stayed empty); the screenshot of the headless WindowServer is identical, pixel for pixel
(an empty desktop with the menu bar: nothing is drawn by this WindowServer).  Difference: with Apple's libxpc the Dock goes on to check in its services (`com.apple.dock.*`) and asks for
`iconservices`, `analyticsd`, `dmd.policy`, `uninstall.service` and the user `cfprefsd.agent`, which starts the on-demand jobs behind them; with ours the Dock stays in a `mach_msg` wait after its
first lookups and does not (open: why, the first thing to look at).  Not in the lab: QuickLook and ViewBridge (their programs are not installed on the VM).

## System Integrity Protection

`rootless/` holds `mac_rootless`, a `mac(9)` policy that does what System Integrity Protection does on macOS
(even root cannot change protected files), with `csrutil`, `mkrootless` and `rootless.conf`.  It is off by
default.  Build: `cd rootless && make && make -C tools`.  Test (only on a machine you can throw away):
`sh tests/run.sh`.  Design and limits: `docs/development/SIP.md`.

## I/O Kit registry

`src/ioreg.c` holds the registry (nodes, the IOService / IOPower / IODeviceTree / IOUSB planes, matching as xnu's `passiveMatch`, OSSerialize's binary
and XML forms); `src/mach_ipc.c` serves the `iokit` MIG subsystem over it, with matching, arrival, removal and interest notifications in xnu's message
format.  The kernel makes the platform, the power root domain, the network interfaces and the system volumes; `ioregd` (FreeBSD program, `ioregd/`)
publishes the hardware through the root-only sysctl `kern.darwinator.ioreg`: disks and partitions (GEOM), USB devices and interfaces (libusb),
`AppleSmartBattery` (ACPI), displays with their EDID (DRM), and keeps them current on devd events.  Checked with Apple's `ioreg`, a client built on a
Mac (`tests/mac/iokit_notify.c`) and DiskArbitration.

    cc -Isrc tests/ioreg_test.c src/ioreg.c && ./a.out        # the registry core, any system
    make -C ioregd && ./ioregd -1nv                           # what would be published (FreeBSD)

Not done yet: user clients of the devices (IOUSBLib, IOHID), system sleep messages, `IOPowerConnection` children per driver, the PCI and ACPI tree.

**User clients** (`io_uc` in `src/mach_ipc.c`): only `IOPMrootDomain`, `IOSurfaceRoot` (type 0), `AppleKeyStore` and
`IOHIDSystem` (types 0, 1) open.  `IOServiceOpen` of anything else fails with the code macOS 26.7.2 gives and no
connection; a method a client does not have, memory mapping and notification ports answer errors as on the Mac
(`tests/mac/iokit_uc.c`).  A new driver adds a row.
