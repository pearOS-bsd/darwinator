#!/bin/sh
# Loads the module, runs Mach-O test files and checks the output and the exit status.  Run as root on FreeBSD
# after "make":   sh tests/run.sh
set -u
cd "$(dirname "$0")/.."
T="$(mktemp -d)"; fail=0
case "$(uname -p)" in amd64) ARCH=x86_64 ;; aarch64) ARCH=arm64 ;; *) echo "unsupported $(uname -p)"; exit 2 ;; esac

kldstat -qm darwinator || kldload ./darwinator.ko || { echo "FAIL: kldload"; exit 1; }
sysctl kern.darwinator.debug=1 >/dev/null

check() {   # name file
	out="$("$2" 2>&1)"; st=$?
	if [ "$out" = "hello from a Mach-O file" ] && [ $st -eq 7 ]; then echo "ok   $1"
	else echo "FAIL $1: status $st, output '$out'"; fail=1; fi
}
python3 tools/mkmacho.py --arch $ARCH --entry main       -o $T/main       && check "LC_MAIN ($ARCH)"       $T/main
python3 tools/mkmacho.py --arch $ARCH --entry unixthread -o $T/unixthread && check "LC_UNIXTHREAD ($ARCH)" $T/unixthread
python3 tools/mkmacho.py --fat                           -o $T/fat        && check "universal file"        $T/fat

# a C program (machsh) that uses the Darwin system calls: files, memory, time, entropy, the thread pointer
if sh tests/build-c.sh $T/machsh; then
	out="$(printf 'calc 6*7\ncalc (1+2)*(3+4)-5\ncalc 1/0\npid\nwrite /tmp/darwinator-t hello darwin\ncat /tmp/darwinator-t\nstat /tmp/darwinator-t\nstat /nonexistent\nmem 64\nrand\ntime\ntls\nrm /tmp/darwinator-t\nexit 3\n' | $T/machsh 2>&1)"; st=$?
	echo "$out" | sed 's/^/     | /'
	ok=1
	for want in '= 42' '= 16' 'division by zero' 'wrote 13 bytes' 'hello darwin' 'size 13  mode 0644 (file)' 'error 2' 'contents ok' 'removed'; do
		echo "$out" | grep -qF -- "$want" || { echo "FAIL machsh: missing '$want'"; ok=0; }
	done
	[ "$(uname -p)" = amd64 ] && { echo "$out" | grep -qF 'tls ok' || { echo "FAIL machsh: tls"; ok=0; }; }
	[ $st -eq 3 ] || { echo "FAIL machsh: exit status $st"; ok=0; }
	[ $ok -eq 1 ] && echo "ok   machsh (interactive Mach-O program)" || fail=1
else echo "FAIL building machsh"; fail=1; fi

# the other BSD calls (fork, execve, pipe, fcntl, ioctl, getdirentries64, statfs64, sigprocmask, getrlimit, sysctl, sockets ...)
if sh tests/build-c.sh $T/syscalls "" tests/c/syscalls.c; then
	out="$($T/syscalls 2>&1)"; st=$?
	echo "$out" | grep -v '^ok ' | sed 's/^/     | /'
	echo "$out" | grep -c '^ok ' | sed 's/^/     | checks passed: /'
	[ $st -eq 0 ] && echo "ok   syscalls (the other BSD calls)" || { echo "FAIL syscalls: $st failure(s)"; fail=1; }
else echo "FAIL building syscalls"; fail=1; fi

# the sysctls of the machine and the fcntl commands on files (the same source runs on a Mac: tests/c/sysctlfcntl.c)
if sh tests/build-c.sh $T/sysctlfcntl "" tests/c/sysctlfcntl.c; then
	out="$($T/sysctlfcntl 2>&1)"; st=$?
	echo "$out" | grep -v '^ok ' | sed 's/^/     | /'
	echo "$out" | grep -c '^ok ' | sed 's/^/     | checks passed: /'
	[ $st -eq 0 ] && echo "ok   sysctlfcntl (hw.*, machdep.*, vm.*, kern.*, F_PREALLOCATE, F_PUNCHHOLE ...)" || { echo "FAIL sysctlfcntl: $st failure(s)"; fail=1; }
else echo "FAIL building sysctlfcntl"; fail=1; fi

# the file calls of APFS, on the file system of /var/tmp and on a tmpfs (the same source runs on a Mac: tests/c/apfscalls.c).  Without the
# rename flags of the PEAROS kernel the volume does not offer them and the calls answer ENOTSUP: the test expects that.
if sh tests/build-c.sh $T/apfscalls "" tests/c/apfscalls.c; then
	mkdir -p $T/tm && mount -t tmpfs tmpfs $T/tm
	for d in /var/tmp $T/tm; do
		out="$(cd $d && $T/apfscalls 2>&1)"; st=$?
		echo "$out" | grep -v '^ok ' | sed 's/^/     | /'
		echo "$out" | grep -c '^ok ' | sed 's/^/     | checks passed: /'
		[ $st -eq 0 ] && echo "ok   apfscalls in $d (renameatx_np, clonefileat, copyfile, freadlink ...)" || { echo "FAIL apfscalls in $d: $st failure(s)"; fail=1; }
	done
	umount $T/tm
else echo "FAIL building apfscalls"; fail=1; fi

# posix_spawn (Darwin syscall 244) asked for by an application
if sh tests/build-c.sh $T/spawn "" tests/c/spawn.c; then
	out="$($T/spawn 2>&1)"; st=$?
	echo "$out" | grep -v '^ok ' | sed 's/^/     | /'
	echo "$out" | grep -c '^ok ' | sed 's/^/     | checks passed: /'
	[ $st -eq 0 ] && echo "ok   spawn (posix_spawn)" || { echo "FAIL spawn: $st failure(s)"; fail=1; }
else echo "FAIL building spawn"; fail=1; fi

# bootstrap domains: the bootstrap port is inherited by fork, a second launchd serves a private domain, the tasks below it never reach the system's launchd (needs no launchd running)
if [ "$(sysctl -n kern.darwinator.bootstrap_system_pid 2>/dev/null)" = 0 ]; then
	if sh tests/build-c.sh $T/bootdomains "" tests/c/bootdomains.c; then
		out="$($T/bootdomains 2>&1)"; st=$?
		echo "$out" | sed 's/^/     | /'
		[ $st -eq 0 ] && echo "ok   bootdomains (a private launchd domain does not disturb the system's)" || { echo "FAIL bootdomains: $st failure(s)"; fail=1; }
	else echo "FAIL building bootdomains"; fail=1; fi
else echo "skip bootdomains (a launchd serves the system's bootstrap port)"; fi

# a Mach-O file as process 1 (tests/c/machinit.c, booted by hand from init_path): only that it builds
if sh tests/build-c.sh $T/machinit "" tests/c/machinit.c; then echo "ok   machinit builds"; else echo "FAIL building machinit"; fail=1; fi

# a refused non-blocking connect is reported later, as XNU
if sh tests/build-c.sh $T/connrefused "" tests/c/connrefused.c; then
	$T/connrefused || fail=1
else echo "FAIL building connrefused"; fail=1; fi

# descriptors over a Unix socket (SCM_RIGHTS) with the control message layout of Darwin
if sh tests/build-c.sh $T/scmrights "" tests/c/scmrights.c; then
	out="$($T/scmrights 2>&1)"; st=$?
	echo "$out" | sed 's/^/     | /'
	[ $st -eq 0 ] && echo "ok   scmrights (sendmsg/recvmsg control data)" || { echo "FAIL scmrights: status $st"; fail=1; }
else echo "FAIL building scmrights"; fail=1; fi

# who is at the other end of a Unix socket (LOCAL_PEERPID, LOCAL_PEERCRED: the window server's peer check)
if sh tests/build-c.sh $T/peerpid "" tests/c/peerpid.c; then
	out="$($T/peerpid 2>&1)"; st=$?
	echo "$out" | sed 's/^/     | /'
	[ $st -eq 0 ] && echo "ok   peerpid (LOCAL_PEERPID, LOCAL_PEERCRED)" || { echo "FAIL peerpid: status $st"; fail=1; }
else echo "FAIL building peerpid"; fail=1; fi

# the network interface of XNU (sysctl PF_ROUTE, interface ioctls, routing socket, kernel events, socket options): src/net_xnu_*.c
if sh tests/build-c.sh $T/netxnu "" tests/c/netxnu.c; then
	out="$($T/netxnu 2>&1)"; st=$?
	echo "$out" | grep -v '^ok ' | sed 's/^/     | /'
	echo "$out" | grep -c '^ok ' | sed 's/^/     | checks passed: /'
	[ $st -eq 0 ] && echo "ok   netxnu (XNU's network interface)" || { echo "FAIL netxnu: $st failure(s)"; fail=1; }
else echo "FAIL building netxnu"; fail=1; fi

# the sysctls of ipcs(1): src/syscalls_sysvipc.c
if sh tests/build-c.sh $T/sysvipc "" tests/c/sysvipc.c; then
	out="$($T/sysvipc 2>&1)"; st=$?
	echo "$out" | sed 's/^/     | /'
	[ $st -eq 0 ] && echo "ok   sysvipc (kern.sysv.ipcs.*)" || { echo "FAIL sysvipc: $st failure(s)"; fail=1; }
else echo "FAIL building sysvipc"; fail=1; fi

# /dev/bpf as XNU has it, protocol attach, sendmsg to an AF_INET6 address, kern.hostname: src/net_xnu_bpf.c
if sh tests/build-c.sh $T/bpf "" tests/c/bpf.c; then
	out="$($T/bpf 2>&1)"; st=$?
	echo "$out" | grep -v '^ok ' | sed 's/^/     | /'
	echo "$out" | grep -c '^ok ' | sed 's/^/     | checks passed: /'
	[ $st -eq 0 ] && echo "ok   bpf (XNU's /dev/bpf, protocol attach, sethostname)" || { echo "FAIL bpf: $st failure(s)"; fail=1; }
else echo "FAIL building bpf"; fail=1; fi

# interface-scoped routes (RTF_IFSCOPE, IP_BOUND_IF) and the path state of NECP: src/net_xnu_scope.c, src/syscalls_necp.c
if sh tests/build-c.sh $T/netscope "" tests/c/netscope.c; then
	ifconfig epair9 create && ifconfig epair9a inet 10.99.0.1/24 up && ifconfig epair9b up
	out="$($T/netscope 2>&1)"; st=$?
	ifconfig epair9a destroy
	echo "$out" | grep -v '^ok ' | sed 's/^/     | /'
	echo "$out" | grep -c '^ok ' | sed 's/^/     | checks passed: /'
	[ $st -eq 0 ] && echo "ok   netscope (scoped routes, NECP path state)" || { echo "FAIL netscope: $st failure(s)"; fail=1; }
else echo "FAIL building netscope"; fail=1; fi

# NECP policy sessions, network agents, COPY_INTERFACE: src/syscalls_necp_policy.c, src/net_xnu_agent.c
if sh tests/build-c.sh $T/necp "" tests/c/necp.c; then
	ifconfig epair9 create && ifconfig epair9a inet 10.99.0.1/24 up && ifconfig epair9b up
	ifconfig epair9a inet6 -ifdisabled auto_linklocal up
	sleep 3
	out="$($T/necp 2>&1)"; st=$?
	ifconfig epair9a destroy
	echo "$out" | grep -v '^ok ' | sed 's/^/     | /'
	echo "$out" | grep -c '^ok ' | sed 's/^/     | checks passed: /'
	[ $st -eq 0 ] && echo "ok   necp (policy sessions, network agents)" || { echo "FAIL necp: $st failure(s)"; fail=1; }
else echo "FAIL building necp"; fail=1; fi

# sandbox extension tokens: an existing path, a file that is about to be written, a missing directory (tests/c/sbxext.c)
if sh tests/build-c.sh $T/sbxext "" tests/c/sbxext.c; then
	out="$($T/sbxext 2>&1)"; st=$?
	echo "$out" | sed 's/^/     | /'
	[ $st -eq 0 ] && echo "ok   sbxext (sandbox extension tokens)" || { echo "FAIL sbxext: $st failure(s)"; fail=1; }
else echo "FAIL building sbxext"; fail=1; fi

# a process with a sandbox profile: in report only mode everything is done, enforced the denied calls fail with EPERM (tests/c/sbxgate.c)
if sh tests/build-c.sh $T/sbxgate "" tests/c/sbxgate.c; then
	was=$(sysctl -n kern.darwinator.sandbox)
	for mode in 1 2; do
		rm -rf /tmp/sbxt; mkdir -p /tmp/sbxt/ok /tmp/sbxt/no /tmp/sbxt/ext
		echo a > /tmp/sbxt/ok/a; echo a > /tmp/sbxt/no/a; echo a > /tmp/sbxt/no/b; echo a > /tmp/sbxt/ext/a
		ln -s ../no/a /tmp/sbxt/ok/link
		printf '#!/bin/sh\nexit 0\n' > /tmp/sbxt/ok/native; chmod 755 /tmp/sbxt/ok/native
		sysctl kern.darwinator.sandbox=$mode >/dev/null
		got="$($T/sbxgate 2>&1 | tr '\n' ' ')"
		d=0; [ $mode = 2 ] && d=1
		want="issue 0 apply 0 read-allowed 0 read-denied $d read-denied-dots $d read-denied-link $d create-denied $d"
		want="$want write-before-extension $d consume 0 write-after-extension 0 unlink-denied $d check 0 check-denies $d fork-denied $d "
		if [ $mode = 2 ]; then want="${want}exec-native 1 "; else want="${want}exec-native 14 "; fi
		[ "$got" = "$want" ] && echo "ok   sbxgate (sandbox mode $mode)" || { echo "FAIL sbxgate mode $mode:"; echo "     | got  $got"; echo "     | want $want"; fail=1; }
	done
	sysctl kern.darwinator.sandbox=$was >/dev/null
	rm -rf /tmp/sbxt
else echo "FAIL building sbxgate"; fail=1; fi

# the mounts a Darwin program sees: a user's tmpfs is a volume, the live image's overlays are not (tests/c/mounts.c)
if sh tests/build-c.sh $T/mounts "" tests/c/mounts.c; then
	mkdir -p /mnt/dwm/vis /mnt/dwm/hid /mnt/dwm/src && mount -t tmpfs tmpfs /mnt/dwm/vis && mount -t nullfs /mnt/dwm/src /mnt/dwm/hid
	out="$($T/mounts 2>&1)"; st=$?
	umount /mnt/dwm/hid /mnt/dwm/vis; rmdir /mnt/dwm/vis /mnt/dwm/hid /mnt/dwm/src /mnt/dwm
	echo "$out" | sed 's/^/     | /'
	[ $st -eq 0 ] && echo "ok   mounts (volumes and overlays)" || { echo "FAIL mounts: $st failure(s)"; fail=1; }
else echo "FAIL building mounts"; fail=1; fi

# a process with parked threads of the workqueue pool is ended by SIGKILL (a parked thread that took the signal spun in the kernel for ever; x86-64 only)
if sh tests/build-c.sh $T/wqkill "" tests/c/wqkill.c; then
	out="$($T/wqkill 2>&1)"; st=$?
	echo "$out" | grep -v '^ok ' | sed 's/^/     | /'
	[ $st -eq 0 ] && echo "ok   wqkill (SIGKILL of a process with parked workqueue threads)" || { echo "FAIL wqkill: $st failure(s)"; fail=1; }
else echo "FAIL building wqkill"; fail=1; fi

# a thread of the workqueue pool enters user space only for a request (a spare one that did made libdispatch lose the later requests of the default queue: timers never fired; x86-64 only)
if [ "$(uname -p)" = amd64 ]; then
	if sh tests/build-c.sh $T/gpfault x86_64 tests/c/gpfault.c; then
		out="$(timeout 60 $T/gpfault 2>&1)"; st=$?
		echo "$out"
		[ $st -eq 0 ] && echo "ok   gpfault (a general protection fault is SIGSEGV, as on macOS)" || { echo "FAIL gpfault: $st"; fail=1; }
	else echo "FAIL building gpfault"; fail=1; fi
fi
if sh tests/build-c.sh $T/wqphantom "" tests/c/wqphantom.c; then
	out="$(timeout 300 $T/wqphantom 2>&1)"; st=$?
	echo "$out" | sed 's/^/     | /'
	[ $st -eq 0 ] && echo "ok   wqphantom (as many entries of the pool threads as requests)" || { echo "FAIL wqphantom: $st"; fail=1; }
else echo "FAIL building wqphantom"; fail=1; fi

# a thread request of a workloop that libdispatch updates while a thread of the pool judges the old one is not dropped (the first message of an XPC connection was lost; x86-64 only).
# kern.darwinator.wq_judge_delay_us widens the window of the race to 300 us for this run
if sh tests/build-c.sh $T/wqreq "" tests/c/wqreq.c; then
	sysctl kern.darwinator.wq_judge_delay_us=300 >/dev/null
	out="$($T/wqreq 2>&1)"; st=$?
	sysctl kern.darwinator.wq_judge_delay_us=0 >/dev/null
	echo "$out" | sed 's/^/     | /'
	[ $st -eq 0 ] && echo "ok   wqreq (updated thread requests of workloops are served)" || { echo "FAIL wqreq: $st failure(s)"; fail=1; }
else echo "FAIL building wqreq"; fail=1; fi

# a stale take-back of a workloop's thread request: ESTALE as XNU gives it, also to the thread that returns with it
if sh tests/build-c.sh $T/wqestale "" tests/c/wqestale.c; then
	out="$($T/wqestale 2>&1)"; st=$?
	echo "$out" | sed 's/^/     | /'
	[ $st -eq 0 ] && echo "ok   wqestale (ESTALE of a thread request comes back)" || { echo "FAIL wqestale: $st failure(s)"; fail=1; }
else echo "FAIL building wqestale"; fail=1; fi

# a wake of the workloop synchronisation ends the wait of its own process and workloop only (the thread port names are the same in every process)
if sh tests/build-c.sh $T/wqsyncwake "" tests/c/wqsyncwake.c; then
	out="$($T/wqsyncwake 2>&1)"; st=$?
	echo "$out" | sed 's/^/     | /'
	[ $st -eq 0 ] && echo "ok   wqsyncwake (a wake stays in its process and workloop)" || { echo "FAIL wqsyncwake: $st failure(s)"; fail=1; }
else echo "FAIL building wqsyncwake"; fail=1; fi

# the kqueues of workloops (kevent_id): one process with more than 1024 of them, the same new workloop used by four threads at once, and the events of the 200th workloop reaching a thread of the pool (x86-64 only)
if sh tests/build-c.sh $T/kqid "" tests/c/kqid.c; then
	out="$($T/kqid 2>&1)"; st=$?
	echo "$out" | sed 's/^/     | /'
	[ $st -eq 0 ] && echo "ok   kqid (kqueues of workloops)" || { echo "FAIL kqid: $st failure(s)"; fail=1; }
else echo "FAIL building kqid"; fail=1; fi

# getrlimit / sysconf / fopen through the Mac's libc (needs the dyld of a Mac and its cache; skipped without them)
if [ -x /usr/lib/dyld ] && command -v /usr/local/llvm21/bin/ld64.lld >/dev/null; then
	sysctl kern.darwinator.dyld=1 >/dev/null
	if sh tests/macho-toolchain/rlimit/build.sh $T/rl >/dev/null 2>&1 && out="$($T/rl/rlimit 2>&1)"; then echo "ok   rlimit (fopen of a Mac program)"
	else echo "FAIL rlimit: $out"; fail=1; fi
	if sh tests/macho-toolchain/condvar/build.sh $T/cv >/dev/null 2>&1 && out="$($T/cv/condvar 2>&1)"; then echo "ok   condvar (a broadcast wakes the sleeper, not the broadcaster)"
	else echo "FAIL condvar: $out"; fail=1; fi
	if sh tests/macho-toolchain/vmremap/build.sh $T/vr >/dev/null 2>&1 && out="$($T/vr/vmremap 2>&1)"; then echo "ok   vmremap (mach_vm_remap with copy FALSE shares the pages)"
	else echo "FAIL vmremap: $out"; fail=1; fi
else echo "skip rlimit (no Mac dyld)"; fi

# a message with more than 64 port descriptors arrives complete (CoreAnimation commits: Font Book's grid of tiles; MACH_SEND_INVALID_DATA before; needs ld64.lld and the stub libSystem.tbd, x86_64)
if [ $ARCH = x86_64 ] && [ -x /usr/lib/dyld ] && command -v /usr/local/llvm21/bin/ld64.lld >/dev/null; then
	if cc --target=x86_64-apple-macosx12.0 -O1 -ffreestanding -fno-builtin -fno-stack-protector -c tests/c/portmany.c -o $T/portmany.o 2>/dev/null &&
	   /usr/local/llvm21/bin/ld64.lld -arch x86_64 -platform_version macos 12.0 12.0 -e _main -o $T/portmany $T/portmany.o -Ltests/c/mqfull-tbd -lSystem 2>/dev/null &&
	   out="$($T/portmany 2>&1)"; then echo "ok   portmany (messages with many port descriptors)"
	else echo "FAIL portmany: $out"; fail=1; fi
else echo "skip portmany (no ld64.lld or no Mac dyld: it links libSystem)"; fi

# the answers of getattrlist (entry count, protection class), task_info(TASK_DYLD_INFO) and socket delegation that a Mac gives: the same source passes on macOS 26.7.2
if sh tests/build-c.sh $T/xnuanswers "" tests/c/xnuanswers.c; then
	out="$($T/xnuanswers 2>&1)"; st=$?
	echo "$out" | grep -v '^ok ' | sed 's/^/     | /'
	echo "$out" | grep -c '^ok ' | sed 's/^/     | checks passed: /'
	[ $st -eq 0 ] && echo "ok   xnuanswers" || { echo "FAIL xnuanswers: $st failure(s)"; fail=1; }
else echo "FAIL building xnuanswers"; fail=1; fi
# again as a program with dyld (dyld_all_image_infos, LC_UUID)
if [ $ARCH = x86_64 ] && [ -x /usr/lib/dyld ] && command -v /usr/local/llvm21/bin/ld64.lld >/dev/null; then
	sysctl kern.darwinator.dyld=1 >/dev/null
	if cc --target=x86_64-apple-macosx12.0 -O1 -ffreestanding -fno-builtin -fno-stack-protector -c tests/c/xnuanswers.c -o $T/xnuanswers.o &&
	   /usr/local/llvm21/bin/ld64.lld -arch x86_64 -platform_version macos 12.0 12.0 -e __start -o $T/xnuanswers-dyld $T/xnuanswers.o -Ltests/c/mqfull-tbd -lSystem &&
	   out="$($T/xnuanswers-dyld 2>&1)"; then echo "ok   xnuanswers with dyld"
	else echo "FAIL xnuanswers with dyld: $out"; fail=1; fi
else echo "skip xnuanswers with dyld (no ld64.lld or no Mac dyld)"; fi

# MACH_NOTIFY_PORT_DESTROYED: the receive right comes back with its queued messages, send rights stay (launchd keeps a job's port); the Mac's lines
if sh tests/build-c.sh $T/portreturn "" tests/c/portreturn.c; then
	out="$($T/portreturn 2>&1)"
	if [ "$out" = "$(cat tests/c/portreturn.expected)" ]; then echo "ok   portreturn (the receive right comes back)"
	else echo "FAIL portreturn:"; echo "$out" | sed 's/^/     | /'; fail=1; fi
else echo "FAIL building portreturn"; fail=1; fi

# dropping a send right of MACH_PORT_NULL or MACH_PORT_DEAD succeeds (securityd does); the Mac's answers
if [ $ARCH = x86_64 ] && [ -x /usr/lib/dyld ] && command -v /usr/local/llvm21/bin/ld64.lld >/dev/null; then
	if cc --target=x86_64-apple-macosx12.0 -O1 -ffreestanding -fno-builtin -fno-stack-protector -c tests/c/nullport.c -o $T/nullport.o 2>/dev/null &&
	   /usr/local/llvm21/bin/ld64.lld -arch x86_64 -platform_version macos 12.0 12.0 -e _main -o $T/nullport $T/nullport.o -Ltests/c/mqfull-tbd -lSystem 2>/dev/null &&
	   out="$($T/nullport 2>&1)"; then echo "ok   nullport (null and dead port names)"
	else echo "FAIL nullport: $out"; fail=1; fi
else echo "skip nullport (no ld64.lld or no Mac dyld: it links libSystem)"; fi

# a Mach-O file of the other architecture is refused, ELF programs and scripts still run
OTHER=arm64; [ $ARCH = arm64 ] && OTHER=x86_64
python3 tools/mkmacho.py --arch $OTHER -o $T/other
if "$T/other" >/dev/null 2>&1; then echo "FAIL other architecture ran"; fail=1; else echo "ok   other architecture refused"; fi
[ "$(/bin/echo elf)" = elf ] && echo "ok   ELF program" || { echo "FAIL ELF program"; fail=1; }
printf '#!/bin/sh\necho script\n' > $T/s.sh; chmod +x $T/s.sh
[ "$($T/s.sh)" = script ] && echo "ok   script" || { echo "FAIL script"; fail=1; }

# reboot(2): refused without privilege (restart and halt are tried by hand on a test machine: echo r | ./reboot, echo h | ./reboot)
if sh tests/build-c.sh $T/reboot "" tests/c/reboot.c; then
	out="$(echo n | $T/reboot 2>&1)"; st=$?
	echo "$out" | sed 's/^/     | /'
	[ $st -eq 0 ] && echo "ok   reboot (EPERM without privilege)" || { echo "FAIL reboot: $st"; fail=1; }
else echo "FAIL building reboot"; fail=1; fi
# csrctl (System Integrity Protection state as a Mac program sees it)
if sh tests/build-c.sh $T/csrctl "" tests/c/csrctl.c; then
	out="$($T/csrctl 2>&1)"; st=$?
	echo "$out" | sed 's/^/     | /'
	[ $st -eq 0 ] && echo "ok   csrctl" || { echo "FAIL csrctl: $st failure(s)"; fail=1; }
else echo "FAIL building csrctl"; fail=1; fi

# the audit session: owner of a session (getaudit_addr, getauid, auditon A_GETSINFO_ADDR), what Apple's authd asks
if sh tests/build-c.sh $T/auditsession "" tests/c/auditsession.c; then
	out="$($T/auditsession 2>&1)"; st=$?
	echo "$out" | sed 's/^/     | /'
	[ $st -eq 0 ] && echo "ok   auditsession" || { echo "FAIL auditsession: $st failure(s)"; fail=1; }
else echo "FAIL building auditsession"; fail=1; fi

# fsctl: when a volume was mounted and last written before that (fseventsd checks its history with them)
mkdir -p /private/tmp/vtvol
vtmd="$(mdconfig -s 16m)" && newfs -U /dev/$vtmd >/dev/null && mount /dev/$vtmd /private/tmp/vtvol && touch /private/tmp/vtvol/written && sleep 1 && umount /private/tmp/vtvol && mount /dev/$vtmd /private/tmp/vtvol
mkdir -p /private/tmp/vtnull && mount -t nullfs / /private/tmp/vtnull
if sh tests/build-c.sh $T/voltime "" tests/c/voltime.c; then
	out="$($T/voltime 2>&1)"; st=$?
	echo "$out" | sed 's/^/     | /'
	[ $st -eq 0 ] && echo "ok   voltime" || { echo "FAIL voltime: $st failure(s)"; fail=1; }
else echo "FAIL building voltime"; fail=1; fi
umount /private/tmp/vtnull 2>/dev/null; umount /private/tmp/vtvol 2>/dev/null; [ -n "$vtmd" ] && mdconfig -d -u $vtmd

# getattrlist packs the volume attributes in XNU's order; fsgetpath follows renamed and removed files and returns (a kernel path walk must not spin: time limit)
for t in volattr fsgetpath; do
	if sh tests/build-c.sh $T/$t "" tests/c/$t.c; then
		out="$(timeout -s KILL 60 $T/$t 2>&1)"; st=$?
		echo "$out" | sed 's/^/     | /'
		[ $st -eq 0 ] && echo "ok   $t" || { echo "FAIL $t: status $st"; fail=1; }
	else echo "FAIL building $t"; fail=1; fi
done

# /dev/fsevents: the records of the file calls are what a Mac's xnu sends for the same calls (tests/data/fsevents-mac*.txt were made on macOS 26.7.2 with tests/mac/fsevents-dump.c: the
# freestanding build of the same source must print the same bytes), then the parts of the interface that a list of calls does not show
mkdir -p /private/tmp
for v in "" -x -c; do
	name="fsevents$v"; src=tests/c/fsevents$v.c; golden=tests/data/fsevents-mac$v.txt
	[ -z "$v" ] && golden=tests/data/fsevents-mac.txt
	if sh tests/build-c.sh $T/fsevents$v "" $src; then
		rm -rf /private/tmp/fskd
		$T/fsevents$v > $T/fsevents.out 2>&1
		if diff $T/fsevents.out $golden > $T/fsevents.diff; then echo "ok   $name (records equal to the Mac's)"
		else echo "FAIL $name: records differ from the Mac's"; head -20 $T/fsevents.diff | sed 's/^/     | /'; fail=1; fi
	else echo "FAIL building $name"; fail=1; fi
done
rm -rf /private/tmp/fskd
# a second volume for the path check of fsevents-api
mkdir -p /private/tmp/fsvol
fsmd="$(mdconfig -s 16m)" && newfs -U /dev/$fsmd >/dev/null && mount /dev/$fsmd /private/tmp/fsvol && touch /private/tmp/fsvol/.mounted
if sh tests/build-c.sh $T/fsevents-api "" tests/c/fsevents-api.c; then
	out="$($T/fsevents-api 2>&1)"; st=$?
	echo "$out" | grep -v '^ok ' | sed 's/^/     | /'
	echo "$out" | grep -c '^ok ' | sed 's/^/     | checks passed: /'
	[ $st -eq 0 ] && echo "ok   fsevents-api (event list, device filter, watchers, poll, drops)" || { echo "FAIL fsevents-api: $st failure(s)"; fail=1; }
else echo "FAIL building fsevents-api"; fail=1; fi
umount /private/tmp/fsvol 2>/dev/null; [ -n "$fsmd" ] && mdconfig -d -u $fsmd

# O_SYMLINK opens the link itself (NSFileCoordinator's arbiter walks paths this way)
if sh tests/build-c.sh $T/opensymlink "" tests/c/opensymlink.c; then
	mkdir -p /private/tmp/osl && echo "012345678" > /private/tmp/osl/file && ln -sfn file /private/tmp/osl/lnk
	$T/opensymlink > $T/opensymlink.out 2>&1; st=$?
	grep -v '^ok ' $T/opensymlink.out | sed 's/^/     | /'
	[ $st -eq 0 ] && echo "ok   opensymlink" || { echo "FAIL opensymlink: $st failure(s)"; fail=1; }
	rm -rf /private/tmp/osl
else echo "FAIL building opensymlink"; fail=1; fi

# the dataless-file resolver upcall (src/nspace.c): needs nobody else to be the resolver (no filecoordinationd running)
if sh tests/build-c.sh $T/nspace "" tests/c/nspace.c; then
	mkdir -p /private/tmp/nsp/dir /private/tmp/nsp/other && echo "0123456789abcdef" > /private/tmp/nsp/f && : > /private/tmp/nsp/dir/child
	sysctl kern.darwinator.dataless=+/private/tmp/nsp/f >/dev/null && sysctl kern.darwinator.dataless=+/private/tmp/nsp/dir >/dev/null
	out="$($T/nspace 2>&1)"; st=$?
	echo "$out" | grep -v '^ok ' | sed 's/^/     | /'
	echo "$out" | grep -c '^ok ' | sed 's/^/     | checks passed: /'
	[ $st -eq 0 ] && echo "ok   nspace (resolver upcall: port 30, vfs.nspace.*, dataless objects)" || { echo "FAIL nspace: $st failure(s)"; fail=1; }
	sysctl kern.darwinator.dataless= >/dev/null
	rm -rf /private/tmp/nsp
else echo "FAIL building nspace"; fail=1; fi

kldunload darwinator && echo "ok   kldunload" || { echo "FAIL kldunload"; fail=1; }
rm -rf "$T"
exit $fail
