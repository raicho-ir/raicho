#!/bin/sh
# Link Raicho-generated objects with GNU ld and lld (PIE and non-PIE) and run
# the C <-> Raicho calling-convention tests.
B=${B:-build/raicho}
T=$(mktemp -d)
fail=0; n=0
[ "$(uname -m)" = x86_64 ] || { echo "interop skipped (not x86-64)"; exit 0; }
$B cc tests/interop/interop.rcht -P FULL -o $T/io.o || exit 1
try() {
  n=$((n+1))
  if "$@" -o $T/io tests/interop/main.c $T/io.o -lm 2>$T/err && $T/io >$T/out 2>&1 && tail -1 $T/out | grep -q "interop ok"; then :
  else echo "FAIL: $*"; head -3 $T/err; fail=$((fail+1)); fi
}
try cc
try cc -no-pie
command -v clang >/dev/null && command -v ld.lld >/dev/null && { try clang -fuse-ld=lld; try clang -fuse-ld=lld -no-pie; }
# unwinding through generated frames
n=$((n+1))
$B cc tests/interop/unwind.rcht -P O0 -o $T/uw.o && cc -o $T/uw tests/interop/unwind.c $T/uw.o && $T/uw | grep -q "unwind ok" || { echo "FAIL: unwind"; fail=$((fail+1)); }
# Win64 calling convention, checked on Linux through GCC's ms_abi
for p in O0 FULL; do
  n=$((n+1))
  $B cc tests/interop/win64.rcht -P $p -o $T/w.o && cc -no-pie -o $T/w tests/interop/win64.c $T/w.o && $T/w | grep -q "win64 ok" || { echo "FAIL: win64 $p"; fail=$((fail+1)); }
done
# DWARF 5 line table: addr2line must resolve generated code back to the IR locations
if command -v addr2line >/dev/null && command -v nm >/dev/null; then
  n=$((n+1))
  printf 'int g(int);\nint main(void){ return g(6) == 43 ? 0 : 1; }\n' > $T/dm.c
  $B cc tests/ir/debug.rcht -P O0 -o $T/d.o && cc -no-pie -o $T/dm $T/dm.c $T/d.o && $T/dm || { echo "FAIL: debug build"; fail=$((fail+1)); }
  a=$(nm $T/dm | awk '$3=="g"{print $1}')
  addr2line -e $T/dm 0x$a | grep -q "lib.c:10" || { echo "FAIL: addr2line did not resolve lib.c:10"; fail=$((fail+1)); }
fi
rm -rf $T
echo "interop: $n link configurations, $fail failures"
[ $fail -eq 0 ]
