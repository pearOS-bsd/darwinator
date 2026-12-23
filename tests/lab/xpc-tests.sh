# g-tests.sh: xpc_test names_test foundation_test with Apple's libxpc and with ours (DYLD_LIBRARY_PATH), same output expected
cd /root/xpc-replace/t; mkdir -p /root/xpc-g/run
for t in xpc_test names_test foundation_test; do
  XPC_WHICH=1 ./$t > /root/xpc-g/run/$t.apple 2> /root/xpc-g/run/$t.apple.err; a=$?
  XPC_WHICH=1 DYLD_LIBRARY_PATH=/root/xpc-g/lp PEAR_XPC_TRACE=1 PEAR_XPC_STUBLOG=/root/xpc-g/run/$t.stubs ./$t > /root/xpc-g/run/$t.ours 2> /root/xpc-g/run/$t.ours.err; o=$?
  echo "== $t apple rc=$a ours rc=$o lines $(wc -l < /root/xpc-g/run/$t.apple) $(wc -l < /root/xpc-g/run/$t.ours)"; diff /root/xpc-g/run/$t.apple /root/xpc-g/run/$t.ours | head -8
  grep -m1 " is in " /root/xpc-g/run/$t.ours.err
done
