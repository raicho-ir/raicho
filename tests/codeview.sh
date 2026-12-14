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
# rawcode (inline machine code): the bytes land in the instruction stream and the function still runs
[ "$($B jit tests/rawcode_x86.rcht -f t 1 2>&1)" = "ok 42" ] || { echo "FAIL: rawcode jit"; bad=1; }
for a in x86:x86_64 a64:aarch64 rv:riscv64; do
  $B cc tests/rawcode_${a%%:*}.rcht -t ${a#*:}-linux -P MAX -o $T/r.o || bad=1
  [ "$(llvm-objdump -d $T/r.o | grep -c nop)" -ge 2 ] || { echo "FAIL: rawcode bytes missing for ${a#*:}"; bad=1; }
done
rm -rf $T
echo "codeview: $bad failures"
[ $bad -eq 0 ]
