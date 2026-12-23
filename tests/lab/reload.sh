# g-load.sh KO [EXTRA]: reload darwinator only when kldunload succeeds (no Darwin process holds it); EXTRA = kenv value for kern.darwinator.amfi_dyld_extra before kldload
KO=$1; EXTRA=$2
i=0
while [ $i -lt 4000 ]; do
  if ! kldstat -q -m darwinator || kldunload darwinator 2>/dev/null; then
    [ -n "$EXTRA" ] && kenv kern.darwinator.amfi_dyld_extra=$EXTRA >/dev/null
    kldload $KO || { kenv -u kern.darwinator.amfi_dyld_extra 2>/dev/null; kldload /root/mds/dar/darwinator.ko; echo FALLBACK; exit 1; }
    kenv -u kern.darwinator.amfi_dyld_extra 2>/dev/null
    while read l; do k=${l%%:*}; v=${l#*: }; cur=$(sysctl -n $k 2>/dev/null); [ -n "$cur" ] && [ "$cur" != "$v" ] && sysctl $k=$v >/dev/null 2>&1; done < /root/xpc-g/sysctl.before
    sysctl kern.darwinator > /root/xpc-g/sysctl.after; diff /root/xpc-g/sysctl.before /root/xpc-g/sysctl.after
    kldstat | grep darw; echo LOADED; exit 0
  fi
  i=$((i+1)); sleep 2
done
echo "BUSY, not reloaded"; exit 2
