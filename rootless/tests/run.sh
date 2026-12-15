#!/bin/sh
# System Integrity Protection, milestone 1: root is refused.  Run as root on a throwaway FreeBSD (CI VM), after
#   make SYSDIR=/usr/src/sys && make -C tools        then: sh tests/run.sh
# Only files of a memory disk are marked, and the policy is loaded as unloadable and unloaded at the end.  While it
# is loaded no kernel module of the host can be loaded and /dev/mem cannot be written: that is what it does.
set -u
cd "$(dirname "$0")/.." || exit 2
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
[ "$(sysctl -n kern.securelevel)" -le 0 ] || { echo "securelevel is raised"; exit 2; }
kldstat -qm mac_rootless && { echo "mac_rootless is already loaded"; exit 2; }
HERE=$PWD; W=$(mktemp -d /tmp/rootless.XXXXXX); M=$W/mnt; fail=0; MD= DEV= SLEEPERS=
CSRUTIL=$HERE/tools/csrutil MK=$HERE/tools/mkrootless

unload() { kldstat -qm mac_rootless && kldunload mac_rootless; for v in csr-active-config security.mac.rootless.unloadable security.mac.rootless.devices pearos.recovery; do kenv -q -u $v >/dev/null 2>&1; done; }
cleanup() {
	[ -n "$SLEEPERS" ] && kill $SLEEPERS 2>/dev/null
	unload
	umount -f $M/usr/libexec 2>/dev/null; umount -f $M 2>/dev/null
	[ -n "$MD" ] && mdconfig -d -u $MD; [ -n "$DEV" ] && mdconfig -d -u $DEV
	rm -rf $W
}
trap cleanup EXIT
trap 'exit 1' INT TERM
load() { # csr-active-config
	unload
	kenv -q security.mac.rootless.unloadable=1 >/dev/null
	kenv -q csr-active-config="$1" >/dev/null
	kenv -q security.mac.rootless.devices="md${DEV#md}:com.apple.private.camera" >/dev/null
	kldload $HERE/mac_rootless.ko || { echo "FAIL: kldload"; exit 1; }
}
ok()   { echo "ok   $1"; }
bad()  { echo "FAIL $1"; fail=1; }
# refused NAME COMMAND...: the command must fail because of the policy
refused() {
	n=$1; shift; before=$(sysctl -n security.mac.rootless.denials)
	if out=$("$@" 2>&1); then bad "$n: succeeded"
	elif [ "$(sysctl -n security.mac.rootless.denials)" -gt "$before" ]; then ok "refused: $n ($(echo "$out" | head -1))"
	else bad "$n: failed for another reason: $out"; fi
}
allowed() { n=$1; shift; if out=$("$@" 2>&1); then ok "allowed: $n"; else bad "$n: $out"; fi; }
says()    { n=$1; want=$2; shift 2; out=$("$@" 2>&1); if echo "$out" | grep -qF -- "$want"; then ok "$n: $want"; else bad "$n: got '$out'"; fi; }

kldload -n nullfs || exit 1
# Mac programs (darwinator.ko, built in the repository root) must be there before the policy: it refuses to load unprotected modules
MACOS=
if [ -f ../darwinator.ko ]; then
	kldstat -qm darwinator || { kldload ../darwinator.ko && DARWIN_LOADED=1; } || { echo "FAIL: kldload darwinator"; exit 1; }
	sh ../tests/build-c.sh $W/rootlessflags "" ../tests/c/rootlessflags.c && MACOS=1 || { echo "FAIL building rootlessflags"; fail=1; }
	sh ../tests/build-c.sh $W/rootlessdyld "" ../tests/c/rootlessdyld.c || { echo "FAIL building rootlessdyld"; fail=1; MACOS=; }
	chmod 755 $W
fi
MD=$(mdconfig -a -t swap -s 96m) || exit 1
DEV=$(mdconfig -a -t swap -s 1m) || exit 1
newfs -U /dev/$MD >/dev/null && mkdir $M && mount /dev/$MD $M || exit 1
mkdir -p $M/System/Library/LaunchDaemons $M/System/Library/Caches $M/usr/bin $M/usr/libexec $M/usr/local $M/private/dyld $M/tmp $M/boot/modules
echo original >$M/System/Library/LaunchDaemons/daemon.plist
echo original >$M/usr/bin/daemon
echo original >$M/private/dyld/cache
ln -s daemon $M/usr/bin/alias
cp /rescue/sleep $M/usr/bin/sleep			# /rescue: static, chooses the tool by its name
cp /rescue/cp $M/usr/libexec/cp				# the "installer"
mkdir $M/usr/libexec/camd && cp /rescue/cat $M/usr/libexec/camd/cat	# the camera daemon
mkdir $M/usr/libexec/storage && cp /rescue/cp $M/usr/libexec/storage/cp
cp /rescue/sleep $M/tmp/sleep
cp $MK $M/usr/libexec/mkwatch				# the inheritance daemon
# the real camera daemon (CAMD_DIR = bsd/cameracaptured of the d repository): static, with the device, the window server and tccd fixed at build time
CAMD=
if [ -n "${CAMD_DIR:-}" ] && [ -f "$CAMD_DIR/main.c" ]; then
	printf '#!/bin/sh\necho "preflight: auth_value 2 auth_reason 4"\n' >$M/usr/libexec/camd/tccd; chmod 755 $M/usr/libexec/camd/tccd
	if cc -static -O1 -std=gnu99 -DCAM_WS_SOCKET="\"$W/ws.sock\"" -DCAM_TCCD="\"$M/usr/libexec/camd/tccd\"" -DCAM_DEVICE="\"/dev/$DEV\"" -DCAM_SOCKET="\"$W/cam.sock\"" \
	    -o $M/usr/libexec/camd/cameracaptured $CAMD_DIR/main.c $CAMD_DIR/backends.c $CAMD_DIR/camcore.c &&
	   cc -O1 -std=gnu99 -o $W/fakews $CAMD_DIR/test/fakews.c && cc -O1 -std=gnu99 -o $W/camclient $CAMD_DIR/test/camclient.c &&
	   cp $M/usr/libexec/camd/cameracaptured $M/usr/libexec/storage/cameracaptured; then CAMD=1
	else echo "FAIL building cameracaptured"; fail=1; fi
fi
[ -n "$MACOS" ] && cp $W/rootlessdyld $M/usr/bin/rootlessdyld && cp $W/rootlessdyld $M/tmp/rootlessdyld
cc -o $W/attach tests/attach.c || exit 1
printf '#include <stdio.h>\n#include <unistd.h>\nint main(void) { printf("issetugid %%d\\n", issetugid()); return 0; }\n' >$W/iss.c
cc -o $M/usr/bin/plain $W/iss.c && cp $M/usr/bin/plain $M/usr/bin/entitled || exit 1
cp mac_rootless.ko $M/tmp/unsigned.ko
printf '\t\t\t\t/System\n*\t\t\t\t/System/Library/Caches\n\t\t\t\t/usr\n*\t\t\t\t/usr/local\ndyld\t\t\t\t/private/dyld\n\t\t\t\t/usr/local/sbin/WindowServer\n' >$W/rootless.conf
mkdir -p $M/usr/local/sbin; echo original >$M/usr/local/sbin/WindowServer; echo original >$M/usr/local/sbin/other		# a protected program inside an exception
allowed "mkrootless marks the tree" $MK -r $M $W/rootless.conf
setextattr -h system com.apple.rootless.entitlements com.apple.rootless.install $M/usr/libexec/cp
setextattr system com.apple.rootless.entitlements com.apple.rootless.storage.dyld $M/usr/libexec/storage/cp
setextattr system com.apple.rootless.entitlements com.apple.rootless.install $M/usr/libexec/mkwatch
setextattr system com.apple.rootless.entitlements com.apple.private.test $M/usr/bin/entitled
setextattr system com.apple.rootless.entitlements com.apple.private.camera $M/usr/libexec/camd/cat
[ -n "$CAMD" ] && setextattr system com.apple.rootless.entitlements com.apple.private.camera $M/usr/libexec/camd/cameracaptured

says "status without the policy" "System Integrity Protection status: disabled." $CSRUTIL status
load 0x0
says "status with the policy" "System Integrity Protection status: enabled." $CSRUTIL status

P=$M/System/Library/LaunchDaemons/daemon.plist
# what a Mac program sees: flags and attributes, as root and as a user
if [ -n "$MACOS" ]; then
	ln -s $M /tmp/rootless-test
	for who in root nobody; do
		if out=$(su -m $who -c "$W/rootlessflags" 2>&1); then ok "Mac program ($who): $(echo "$out" | grep -c '^ok ') checks"
		else echo "$out" | sed 's/^/     | /'; bad "Mac program ($who)"; fi
	done
	rm -f /tmp/rootless-test
	# dyld asks AMFI: a restricted program (protected executable) ignores DYLD_*, any other keeps everything
	says "dyld: a protected program is restricted (only @-paths)" "amfi 0x1" $M/usr/bin/rootlessdyld
	says "dyld: an unprotected program keeps its variables" "amfi 0xff" $M/tmp/rootlessdyld
fi
refused "a protected program inside the /usr/local exception (WindowServer)"	sh -c "echo evil >$M/usr/local/sbin/WindowServer"
allowed "its neighbour in the exception is free"	sh -c "echo new >$M/usr/local/sbin/other"
refused "root overwrites a protected file"	sh -c "echo evil >$P"
refused "root appends to it"			sh -c "echo evil >>$P"
refused "truncate"				truncate -s 0 $P
refused "rm"					rm -f $P
refused "mv away"				mv $P $M/tmp/stolen
refused "rename a file over it"			sh -c "echo evil >$M/tmp/evil && mv -f $M/tmp/evil $P"
refused "hard link"				ln $P $M/tmp/hardlink
refused "create a file in a protected directory" touch $M/usr/bin/evil
refused "mkdir there"				mkdir $M/System/Library/LaunchDaemons/evil
refused "symlink there"				ln -s /tmp/x $M/usr/bin/evil
refused "replace a protected symlink"		ln -sfh /tmp/x $M/usr/bin/alias
refused "chmod"					chmod 4777 $M/usr/bin/daemon
refused "chown"					chown nobody $M/usr/bin/daemon
refused "chflags"				chflags nodump $M/usr/bin/daemon
refused "touch -m"				touch -m -t 202001010000 $M/usr/bin/daemon
refused "setfacl or mode through extattr"	setextattr user x y $M/usr/bin/daemon
refused "remove the mark"			rmextattr system com.apple.rootless $M/usr/bin/daemon
refused "give a file an entitlement"		setextattr system com.apple.rootless.entitlements com.apple.rootless.install $M/tmp/sleep
refused "rm -rf of the tree"			rm -rf $M/usr
refused "rename a parent of a protected path"	mv $M/private $M/private.old
refused "exception directory itself"		rmdir $M/usr/local
allowed "write in the exception /usr/local"	sh -c "echo x >$M/usr/local/x && rm $M/usr/local/x"
allowed "write in the exception Caches"		touch $M/System/Library/Caches/c
allowed "write outside"				sh -c "echo x >$M/tmp/x"
allowed "read a protected file"			cat $P
says "the file is unchanged" original cat $P

refused "mkrootless -u by root"			$MK -u -r $M $W/rootless.conf

refused "kldload of an unprotected module"	kldload $M/tmp/unsigned.ko
refused "kenv csr-active-config"		kenv csr-active-config=0x6f
refused "kern.geom.debugflags"			sysctl kern.geom.debugflags=16
refused "write to /dev/mem"			sh -c ': >>/dev/mem'
refused "reserved device, read"			dd if=/dev/$DEV of=/dev/null count=1
refused "reserved device, write"		dd if=/dev/zero of=/dev/$DEV count=1

# the camera rule lets an entitled program in
allowed "reserved device, entitled program (the camera daemon)" sh -c "$M/usr/libexec/camd/cat /dev/$DEV >/dev/null"
refused "the same program without the entitlement" sh -c "$M/usr/libexec/storage/cp /dev/$DEV /dev/null"

# the real camera daemon (d/bsd/cameracaptured): with the entitlement it opens the device, without it the kernel refuses and it says so
if [ -n "$CAMD" ]; then
	devheld() { # does process $1 have the device node open (by device name in the DV column)
		fstat -p $1 2>/dev/null | awk -v n="$DEV" '{ if ($NF == "rw" || $NF == "r" || $NF == "w") if ($0 ~ n) f=1 } END { exit !f }'; }
	$W/fakews $W/ws.sock 0 $W/ws.log & WS=$!; i=0; while [ ! -S $W/ws.sock ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done
	$M/usr/libexec/camd/cameracaptured & CD=$!; i=0; while [ ! -S $W/cam.sock ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done
	$W/camclient $W/cam.sock >$W/c1.out 2>&1 & C1=$!; sleep 1.5
	if grep -qx ok $W/c1.out; then ok "camera daemon (entitled): the client got the camera"; else bad "camera daemon (entitled): $(cat $W/c1.out)"; fi
	if grep -q "request id=59001 kind=1 on=1" $W/ws.log; then ok "camera daemon: the indicator was asked for first"; else bad "camera daemon: no indicator request"; fi
	if devheld $CD; then ok "camera daemon: it holds the device"; else bad "camera daemon: device not open (fstat: $(fstat -p $CD | tail -3 | tr '\n' '|'))"; fi
	# the window server dies: the client is told, the device is closed
	kill $WS; wait $WS 2>/dev/null; sleep 1.5
	if grep -qx lost $W/c1.out; then ok "camera daemon: window server gone, the client is told"; else bad "camera daemon: client not told ($(cat $W/c1.out))"; fi
	if devheld $CD; then bad "camera daemon: the device stays open without a window server"; else ok "camera daemon: the device is closed without a window server"; fi
	kill $C1 2>/dev/null; kill $CD; wait $CD 2>/dev/null; rm -f $W/cam.sock $W/ws.sock
	# the same program without the entitlement: the kernel refuses the device, the daemon answers "device" and withdraws the dot
	$W/fakews $W/ws.sock 0 $W/ws2.log & WS=$!; i=0; while [ ! -S $W/ws.sock ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done
	before=$(sysctl -n security.mac.rootless.denials)
	$M/usr/libexec/storage/cameracaptured & CD=$!; i=0; while [ ! -S $W/cam.sock ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done
	$W/camclient $W/cam.sock >$W/c2.out 2>&1; 
	if grep -qx device $W/c2.out && [ "$(sysctl -n security.mac.rootless.denials)" -gt "$before" ]; then ok "camera daemon (no entitlement): the kernel refused the device, the client got 'device'"; else bad "camera daemon (no entitlement): $(cat $W/c2.out)"; fi
	if grep -q "on=0" $W/ws2.log; then ok "camera daemon: the indicator was withdrawn again"; else bad "camera daemon: indicator not withdrawn"; fi
	kill $CD $WS 2>/dev/null; wait $CD $WS 2>/dev/null; rm -f $W/cam.sock $W/ws.sock
fi

# mount over a protected directory: taken away again (nullfs was loaded before the policy, which refuses kldload)
before=$(sysctl -n security.mac.rootless.denials)
if out=$(mount -t nullfs $M/tmp $M/usr/libexec 2>&1); then
	sleep 1
	if mount -p | grep -q "$M/usr/libexec"; then bad "a mount over a protected directory stays"
	elif [ "$(sysctl -n security.mac.rootless.denials)" -gt "$before" ]; then ok "mount over a protected directory is undone"
	else bad "mount gone but not counted"; fi
else bad "mount test: $out"; fi

# processes
$M/usr/bin/sleep 60 & A=$!; $M/tmp/sleep 60 & B=$!; SLEEPERS="$A $B"; sleep 1
refused "attach a debugger to a protected program" $W/attach $A
allowed "attach a debugger to another program"	$W/attach $B
refused "truss of a protected program"		truss -o $W/truss $M/usr/bin/sleep 0
says "a plain protected program is not set-uid" "issetugid 0" $M/usr/bin/plain
says "an entitled program is, so LD_PRELOAD is ignored" "issetugid 1" $M/usr/bin/entitled

# updates: an entitled program may write
echo updated >$M/tmp/new
allowed "installer (com.apple.rootless.install) replaces a protected file" $M/usr/libexec/cp $M/tmp/new $M/usr/bin/daemon
says "new content" updated cat $M/usr/bin/daemon
# inheritance: the installer made a file in a protected directory (counted, no mark yet); the daemon (mkrootless -w) marks it
allowed "installer creates a file in a protected directory" $M/usr/libexec/cp $M/tmp/new $M/usr/bin/newtool
[ "$(sysctl -n security.mac.rootless.unmarked)" -gt 0 ] && ok "the new file is counted" || bad "unmarked counter is 0"
if lsextattr -q system $M/usr/bin/newtool | grep -q com.apple.rootless; then bad "the new file already has a mark"; else ok "a new file has no mark yet"; fi
$M/usr/libexec/mkwatch -w 1 -r $M $W/rootless.conf /usr & WATCH=$!; sleep 4; kill $WATCH 2>/dev/null; wait $WATCH 2>/dev/null
says "the daemon gave the new file its mark" "com.apple.rootless" lsextattr -q system $M/usr/bin/newtool
allowed "com.apple.rootless.storage.dyld writes its data" $M/usr/libexec/storage/cp $M/tmp/new $M/private/dyld/cache
refused "but not another protected file"	$M/usr/libexec/storage/cp $M/tmp/new $M/usr/bin/daemon
refused "root without it cannot write the data"	cp $M/tmp/new $M/private/dyld/cache

# csrutil changes nothing outside recovery
says "csrutil disable outside recovery" "This tool needs to be executed from Recovery OS." $CSRUTIL disable $W

load 0x6f
says "status after disable" "System Integrity Protection status: disabled." $CSRUTIL status
allowed "disabled: root writes a protected file" sh -c "echo root >$M/usr/bin/daemon"
load 0x2
says "custom status" "unknown (Custom Configuration)." $CSRUTIL status
says "custom status detail" "Filesystem Protections: disabled" $CSRUTIL status
unload

# recovery writes the setting into the target volume
kenv -q pearos.recovery=1 >/dev/null; V=$M/tmp/vol; mkdir -p $V/boot $V/usr/bin $V/usr/libexec $V/System/Library/Sandbox
cp $MK $V/usr/libexec/mkrootless; echo x >$V/usr/bin/tool; printf '\t\t\t\t/usr\n' >$V/System/Library/Sandbox/rootless.conf
allowed "csrutil enable in recovery" $CSRUTIL enable $V
says "enable put the marks on the volume" "com.apple.rootless" lsextattr -q system $V/usr/bin/tool
says "written" 'csr-active-config="0"' cat $V/boot/loader.conf.d/rootless.conf
allowed "csrutil clear" $CSRUTIL clear $V
kenv -q -u pearos.recovery >/dev/null

[ -n "${DARWIN_LOADED:-}" ] && kldunload darwinator
kldstat -qm mac_rootless && bad "still loaded" || ok "unloaded"
[ $fail -eq 0 ] && echo "rootless: all passed" || echo "rootless: FAILURES"
exit $fail
