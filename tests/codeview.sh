#!/bin/sh
# CodeView line tables in Windows objects (needs llvm-readobj; skipped otherwise)
B=${B:-build}/raicho
R=$(command -v llvm-readobj || command -v llvm-readobj-18 || true)
[ -n "$R" ] || { echo "codeview: skipped (no llvm-readobj)"; exit 0; }
T=$(mktemp -d); bad=0
$B cc tests/ir/debug.rcht -t x86_64-windows -P O0 -o $T/d.obj || bad=1
$R --codeview $T/d.obj > $T/out 2>&1
grep -q "Filename: lib.c" $T/out || { echo "FAIL: no lib.c in file checksums"; bad=1; }
grep -q "FunctionLineTable" $T/out || { echo "FAIL: no line table"; bad=1; }
rm -rf $T
echo "codeview: $bad failures"
[ $bad -eq 0 ]
