#!/bin/sh
# csops-lab.sh [PROBEDIR]: run on pearOS (as root, module loaded).  PROBEDIR holds csopsprobe binaries signed on a Mac with `codesign -f -s -`
# (c-uns: signature removed; c-ad: ad-hoc; c-ent / c-ent2: ad-hoc with entitlements csops-ent.plist / one without get-task-allow; c-rt: -o runtime) and the
# files out-<name>.txt that the same programs printed on the Mac.  Runs them with kern.darwinator.entitlements=0 and =1 and diffs the =1 output with the Mac's.
# Build on the Mac: clang -o csopsprobe csopsprobe.c; for each name: cp csopsprobe NAME; codesign -f -s - [--entitlements FILE] [-o runtime] NAME; ./NAME > out-NAME.txt
cd "${1:-.}" || exit 1
OLD=$(sysctl -n kern.darwinator.entitlements); fail=0
for E in 0 1; do
	sysctl kern.darwinator.entitlements=$E >/dev/null
	echo "== kern.darwinator.entitlements=$E"
	for p in c-uns c-ad c-ent c-ent2 c-rt; do
		[ -x ./$p ] || continue
		./$p 2>&1 | grep -E "^op (0|7|10|11|14|16|17) |^<\?xml" | sed 's/head=[0-9a-f]*//' > cs-$p.$E.txt
		if [ $E = 1 ] && [ -f out-$p.txt ]; then
			grep -E "^op (0|7|10|11|14|16|17) |^<\?xml" out-$p.txt | sed 's/head=[0-9a-f]*//' > cs-$p.mac.txt
			if diff cs-$p.mac.txt cs-$p.1.txt > cs-$p.diff; then echo "ok   $p: same as the Mac"; else echo "FAIL $p:"; cat cs-$p.diff; fail=1; fi
		else
			echo "     $p: $(grep -c . cs-$p.$E.txt) lines (unsigned answers: EINVAL for the signature ops)"
		fi
	done
done
sysctl kern.darwinator.entitlements=$OLD >/dev/null
exit $fail
