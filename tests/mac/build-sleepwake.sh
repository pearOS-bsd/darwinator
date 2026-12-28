#!/bin/sh
# builds sleepwake without a Mac: clang + ld64.lld and two stubs that only name the symbols.  sh build-sleepwake.sh OUTFILE
set -e
H="$(cd "$(dirname "$0")" && pwd)"; O="${1:-sleepwake}"; T=$(mktemp -d)
LD="${LD64:-$(command -v ld64.lld || echo /usr/local/llvm21/bin/ld64.lld)}"
tbd() { printf -- "--- !tapi-tbd\ntbd-version: 4\ntargets: [ x86_64-macos ]\ninstall-name: '%s'\nexports:\n  - targets: [ x86_64-macos ]\n    symbols: [ %s ]\n...\n" "$1" "$2" > "$3"; }
tbd /usr/lib/libSystem.B.dylib "_printf, _fflush, _atoi, _strcmp, dyld_stub_binder" "$T/libSystem.tbd"
tbd /System/Library/Frameworks/IOKit.framework/Versions/A/IOKit "_IORegisterForSystemPower, _IOAllowPowerChange, _IOPMSleepSystem, _IONotificationPortGetRunLoopSource" "$T/IOKit.tbd"
tbd /System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation "_CFRunLoopGetCurrent, _CFRunLoopAddSource, _CFRunLoopRunInMode, _kCFRunLoopDefaultMode" "$T/CF.tbd"
clang --target=x86_64-apple-macosx12.0 -O1 -ffreestanding -fno-builtin -c "$H/sleepwake.c" -o "$T/sleepwake.o"
"$LD" -arch x86_64 -platform_version macos 12.0 12.0 -e _main -o "$O" "$T/sleepwake.o" "$T/libSystem.tbd" "$T/IOKit.tbd" "$T/CF.tbd"
rm -rf "$T"
