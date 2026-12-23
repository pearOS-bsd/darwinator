#!/bin/sh
# smoke.sh DIR: run the Apple tools in DIR on this system, one block per command (the same list as the Mac golden run)
cd ${1:-/root/mb}
run() { echo "### $*"; timeout 25 ./"$@" 2>&1 | head -${LINES:-40}; }
run netstat -rn
run netstat -i
run netstat -I vtnet0 -b
run route -n get default
run route -n get 127.0.0.1
run netstat -ia
run netstat -s -p ip
run netstat -m
run scutil --dns
run scutil --proxy
run scutil --nwi
run scutil --get HostName
run networksetup -listallhardwareports
run networksetup -listallnetworkservices
run ping -c 1 127.0.0.1
dmesg | grep "net ioctl NOT" | sort | uniq -c
