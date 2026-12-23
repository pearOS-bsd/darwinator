# g-fail.sh: wait for a free moment, load the old 0x2ff build (/root/xpc-replace/dz), run plain programs, then load the safe module back
cd /root/xpc-g
i=0
while [ $i -lt 200 ]; do
  if kldunload darwinator 2>/dev/null; then
    kldload /root/xpc-replace/dz/darwinator.ko || { kldload /root/xpc-g/dzm/darwinator.ko; echo FALLBACK; exit 1; }
    while read l; do k=${l%%:*}; v=${l#*: }; cur=$(sysctl -n $k 2>/dev/null); [ -n "$cur" ] && [ "$cur" != "$v" ] && sysctl $k=$v >/dev/null 2>&1; done < /root/xpc-g/sysctl.before
    echo "== old 0x2ff build loaded"; sysctl kern.darwinator.dyld
    /root/xpc-replace/lookuptest 2>&1 | tail -3; echo rc=$?
    DYLD_PRINT_LIBRARIES=1 /root/xpc-replace/lookuptest 2>&1 | grep -i "bad4007\|overrid\|dispatch" | head -5
    kldunload darwinator || echo UNLOAD-FAILED
    kenv kern.darwinator.amfi_dyld_extra=0 ; kldload /root/xpc-g/dzm/darwinator.ko; kenv -u kern.darwinator.amfi_dyld_extra
    while read l; do k=${l%%:*}; v=${l#*: }; cur=$(sysctl -n $k 2>/dev/null); [ -n "$cur" ] && [ "$cur" != "$v" ] && sysctl $k=$v >/dev/null 2>&1; done < /root/xpc-g/sysctl.before
    kldstat | grep darw; /root/xpc-replace/lookuptest 2>&1 | tail -1; echo RESTORED; exit 0
  fi
  i=$((i+1)); sleep 3
done
echo BUSY
