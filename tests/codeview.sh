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
# --kernel drops unwind tables and debug info on every target
for t in x86_64-linux aarch64-linux riscv64-linux x86_64-windows; do
  $B cc tests/ir/debug.rcht -t $t --kernel -o $T/k.o || bad=1
  llvm-objdump -h $T/k.o | grep -q "eh_frame\|debug\|pdata" && { echo "FAIL: --kernel kept unwind/debug sections for $t"; bad=1; }
done
rm -rf $T
echo "codeview: $bad failures"
[ $bad -eq 0 ]
