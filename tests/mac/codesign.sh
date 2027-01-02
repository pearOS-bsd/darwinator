#!/bin/sh
# Code signature test.  On a Mac: "sh codesign.sh build DIR" builds and signs the variants into DIR.
# On a Mac or on darwinator: "sh codesign.sh run DIR" runs them; compare the two outputs (cdhashes included, the
# binaries are the same).  "tampered" has one byte of a signed page changed.
cmd=$1
dir=$2
here=$(cd "$(dirname "$0")" && pwd)
case "$cmd" in
build)
	mkdir -p "$dir" || exit 1
	clang -arch x86_64 -O1 -o "$dir/unsigned" "$here/codesign.c" || exit 1
	codesign --remove-signature "$dir/unsigned" 2>/dev/null
	cp "$dir/unsigned" "$dir/plain"
	codesign -f -s - -i com.pearos.cstest "$dir/plain"
	for p in gta:com.apple.security.get-task-allow custom:com.example.foo kag:keychain-access-groups appid:com.apple.application-identifier priv:com.apple.private.foo; do
		n=${p%%:*}
		printf '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>%s</key><true/></dict></plist>\n' "${p#*:}" > "$dir/$n.plist"
		cp "$dir/unsigned" "$dir/$n"
		codesign -f -s - -i com.pearos.cstest --entitlements "$dir/$n.plist" "$dir/$n"
	done
	cp "$dir/unsigned" "$dir/runtime"
	codesign -f -s - -i com.pearos.cstest -o runtime "$dir/runtime"
	# a page of __TEXT that nothing reads: the Mach-O header padding before the first section
	cp "$dir/plain" "$dir/tampered"
	off=$(otool -l "$dir/plain" | awk '/sectname __text/{f=1} f && / offset /{print $2; exit}')
	printf 'X' | dd of="$dir/tampered" bs=1 seek=$((off - 8)) conv=notrunc 2>/dev/null
	echo 'int cstest_lib(void) { return 1; }' > "$dir/lib.c"
	clang -arch x86_64 -dynamiclib -o "$dir/lib.dylib" "$dir/lib.c" && codesign -f -s - "$dir/lib.dylib"
	clang -arch x86_64 -o "$dir/lv" "$here/lv.c" && codesign -f -s - "$dir/lv"
	cp "$dir/lv" "$dir/lvrt" && codesign -f -s - -o runtime "$dir/lvrt"
	;;
run)
	for n in unsigned plain gta custom kag appid priv runtime tampered; do
		echo "== $n"
		if [ "$n" = plain ]; then "$dir/$n" child; else "$dir/$n"; fi
		echo "exit $?"
	done
	;;
enforce)	# darwinator only, with a trust cache of plain, custom and priv and kern.darwinator.amfi=2
	for n in unsigned plain gta custom kag priv tampered; do
		echo "== $n"
		"$dir/$n" | grep -E "status|cdhash"
		echo "exit $?"
		"$dir/$n" >/dev/null 2>&1
		echo "rc $?"
	done
	for n in lv lvrt; do
		echo "== $n"
		"$dir/$n" "$dir/lib.dylib"
		echo "rc $?"
	done
	;;
*)
	echo "usage: codesign.sh build|run|enforce DIR" >&2
	exit 64
	;;
esac
