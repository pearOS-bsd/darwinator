#!/bin/sh
# rl.sh: reload the module when the Darwin programs are already stopped (runs ON the private VM)
sysctl kern.consmute=0 debug.debugger_on_panic=0 kern.panic_reboot_wait_time=-1 >/dev/null 2>&1
kldunload -n darwinator || exit 1
kldload /root/w/darwinator.ko || exit 1
sysctl kern.darwinator.dyld=1 kern.darwinator.two_volumes=2 kern.darwinator.use_cache=1 kern.darwinator.entitlements=0 kern.darwinator.net_trace=1 > /dev/null
kldstat | grep darwin
