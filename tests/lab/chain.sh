# g-chain.sh MODE(apple|ours) [SECS]: own launchd tree (d/launchd) with notifyd + cfprefsd + opendirectoryd and a client job that runs foundation_test; touches no sysctl, kills only its own tree
M=$1; S=${2:-25}; R=/root/xpc-g; C=/root/cur/dout; T=/root/xpc-replace/t; cd $R; mkdir -p run
rm -f run/chain-$M.out run/chain-$M.err run/chain-$M.log run/stub-$M.log
cat > run/chain-client-$M.plist <<P
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>org.pearos.xpcg.client.$M</string><key>RunAtLoad</key><true/>
<key>ProgramArguments</key><array><string>$T/foundation_test</string></array>
<key>EnvironmentVariables</key><dict><key>XPC_WHICH</key><string>1</string></dict>
<key>StandardOutPath</key><string>$R/run/chain-$M.out</string><key>StandardErrorPath</key><string>$R/run/chain-$M.err</string>
</dict></plist>
P
if [ $M = ours ]; then ENVV="DYLD_LIBRARY_PATH=$R/lp PEAR_XPC_STUBLOG=$R/run/stub-$M.log"; else ENVV="X=1"; fi
env $ENVV $C/launchd/launchd $C/notifyd/notifyd /usr/libexec/pearos/jobs/com.apple.cfprefsd.xpc.daemon.plist /usr/libexec/pearos/jobs/com.apple.cfprefsd.xpc.agent.plist /usr/libexec/pearos/jobs/com.apple.opendirectoryd.plist $R/run/chain-client-$M.plist > run/chain-$M.log 2>&1 &
LP=$!
sleep $S
KIDS=$(ps -axo pid,ppid | awk -v p=$LP '$2==p{print $1}'); echo "== $M: children of my launchd (pid $LP): $KIDS"; ps -axo pid,ppid,etime,command | awk -v p=$LP '$2==p' | cut -c1-120
kill $LP 2>/dev/null; sleep 1; for c in $KIDS; do kill -9 $c 2>/dev/null; done
echo "== out"; head -20 run/chain-$M.out; echo "== err"; head -5 run/chain-$M.err; echo "== launchd log"; tail -5 run/chain-$M.log | cut -c1-200; echo "== stubs"; cat run/stub-$M.log 2>/dev/null | head
