#!/bin/sh
# sh build.sh OUTDIR [NAME ...]  ->  OUTDIR/NAME for the freestanding tests of this directory (sigkill by default), built on FreeBSD:
# clang -fblocks and ld64.lld of the llvm21 package, a libSystem.tbd with the symbols that the tests use; run them with the real dyld (/usr/lib/dyld and the cache, kern.darwinator.dyld=1)
set -e
H="$(cd "$(dirname "$0")" && pwd)"; O="${1:-$H/out}"; mkdir -p "$O"; shift || true
for n in ${@:-sigkill}; do
	cc --target=x86_64-apple-macosx12.0 -fblocks -O1 -ffreestanding -fno-builtin -fno-stack-protector -c "$H/$n.c" -o "$O/$n.o"
	/usr/local/llvm21/bin/ld64.lld -arch x86_64 -platform_version macos 12.0 12.0 -e _main -o "$O/$n" "$O/$n.o" -L"$H" -lSystem
done
