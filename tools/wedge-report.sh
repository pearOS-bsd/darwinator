#!/bin/sh
# wedge-report.sh PROCESS-NAME: what a Darwin process that stopped answering is doing, for darwinator bugs that do not reproduce at will
# (the kernel stack of every thread, its file descriptors, the workqueue and workloop state, the libpthread registrations).  Run it as root while the
# process is wedged; it writes /tmp/wedge-<name>-<pid>.txt.
N="${1:?process name}"
P=$(pgrep -f "$N" | head -1)
[ -n "$P" ] || { echo "no process $N"; exit 1; }
O=/tmp/wedge-$(basename "$N")-$P.txt
{
	echo "== $(date) $N pid $P"; ps -o pid,stat,wchan,time,command -p "$P"
	echo "== threads"; procstat -kk "$P"
	echo "== user stacks (ustack; unslid address = address - 0x1940c000 on the lab VM, then ipsw dyld a2s)"; U=$(dirname "$0")/ustack; [ -x "$U" ] || cc -o "$U" "$(dirname "$0")/ustack.c" 2>/dev/null; [ -x "$U" ] && "$U" "$P" 24
	echo "== files"; procstat -f "$P"
	echo "== libpthread registrations kept: $(sysctl -n kern.darwinator.pth_used)"
	dmesg -c >/dev/null
	sysctl kern.darwinator.trlog_pid="$P" >/dev/null; sysctl kern.darwinator.wl_dump=1 >/dev/null 2>&1; sysctl kern.darwinator.trlog_pid=0 >/dev/null
	echo "== workqueue (wl_dump)"; dmesg
	echo "== recent darwinator messages of the process"; dmesg -a 2>/dev/null | grep "\[$P\]" | tail -50
} > "$O" 2>&1
echo "$O"
