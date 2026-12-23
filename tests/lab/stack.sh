# g-stack.sh MODE(apple|ours) [WAIT]: the d stack on the lab VM in an own launchd tree (own WindowServer socket, own job copies, no pkill by pattern).
# MODE=ours: DYLD_LIBRARY_PATH=/root/xpc-g/lp (libxpc of branch feat/xpc-replace of libxpc) for launchd and so for everything it starts; PEAR_XPC_STUBLOG counts the stubs that are called.
# ControlCenter, Dock and Finder are started by this launchd (the bootstrap port of a program that a shell starts is not the one of this tree).
# Needs kern.darwinator.amfi_dyld_flags with 0x200 (the default of the branch of the module); touches no sysctl.
M=$1; WAIT=${2:-60}; R=/root/xpc-g; C=/root/cur; D=$C/dout; J=/usr/libexec/pearos/jobs; S=${WSSOCK:-/tmp/g-ws.sock}
RUN=$R/run/stack-$M; rm -rf $RUN; mkdir -p $RUN $RUN/jobs
for f in $J/*.plist; do b=$(basename $f); case $b in com.apple.secd.plist|com.apple.securityd.plist|com.apple.trustd*.plist|com.apple.lsd.plist) continue;; esac; sed "s|/var/run/WindowServer.sock|$S|g; s|/tmp/WindowServer.sock|$S|g" $f > $RUN/jobs/$b; done
rm -f $S ${S%.sock}-ca.sock
(exec env WSD_OPSET=26 WSD_APPEARANCE=dark ${WSBIN:-/usr/local/sbin/WindowServer} -t -s $S > $RUN/ws.log 2>&1) &
WSPID=$!; sleep 2
export WS_SOCKET=$S
if [ $M = ours ]; then ENVV="DYLD_LIBRARY_PATH=$R/lp PEAR_XPC_STUBLOG=$RUN/stubs.log ${TRACEENV}"; else ENVV="X=1"; fi
(cd /tmp && exec env $ENVV $D/launchd/launchd $D/notifyd/notifyd ${WSBR:-/root/xpc-g/wsb/wsbridge} $(ls $RUN/jobs/*.plist) $D/carender-stub/out/carender-stub $D/hid-stub/hid-stub "$D/lsd-stub/out/lsd-stub com.apple.fonts com.apple.backlightd com.apple.pasteboard.1" "$D/lsd-stub/out/lsd-stub com.apple.windowmanager.external com.apple.widget-observation com.apple.pluginkit.pkd com.apple.extensionkit.pkd" "$D/lsd-stub/out/lsd-stub com.apple.DiskArbitration.diskarbitrationd com.apple.containermanagerd" "$D/lsd-stub/out/lsd-stub com.apple.ViewBridgeAuxiliary com.apple.wallpaper com.apple.bird com.apple.bird.token com.apple.metadata.mds" "$D/svc-stub/out/svc-stub com.apple.SystemConfiguration.configd" "$D/svc-stub/out/svc-stub com.apple.PowerManagement.control" "/usr/bin/env CC_NO_SYSTEM_SERVICES=1 CC_LISTEN_ONLY=1 CC_OPEN=1 $C/cc/ControlCenter.app/Contents/MacOS/ControlCenter" /root/dock-new/Dock.app/Contents/MacOS/Dock /root/hx/fout/Finder.app/Contents/MacOS/Finder > $RUN/ld.log 2>&1) &
LP=$!
sleep ${WAIT}
echo "== $M: processes (parent launchd $LP, WindowServer $WSPID)"; ps -axo pid,ppid,etime,state,command | awk -v lp="$LP" -v ws="$WSPID" '$2==lp || $1==ws' | cut -c1-150
WS_SOCKET=$S wswins 2>&1 | head -8
WS_SOCKET=$S wsshot $RUN/shot.ppm 2>&1 | tail -1
KIDS=$(ps -axo pid,ppid | awk -v p="$LP" '$2==p{print $1}')
echo "$LP $WSPID $KIDS" > $RUN/pids
kill $LP 2>/dev/null; sleep 1; for c in $KIDS $WSPID; do kill -9 $c 2>/dev/null; done
grep -c "hid-stub: receive error" $RUN/ld.log | sed "s/^/hid-stub error lines: /"; tail -c 3000000 $RUN/ld.log > $RUN/ld.tail; rm -f $RUN/ld.log
grep -a -i "assert\|abort\|Dock\[\|Finder\[\|ControlCenter\[" $RUN/ld.tail | cut -c1-160 | sort | uniq -c | sort -rn | head -8
echo "== stubs hit"; cat $RUN/stubs.log 2>/dev/null | head -40
