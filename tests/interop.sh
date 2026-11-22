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
rm -rf $T
echo "interop: $n link configurations, $fail failures"
[ $fail -eq 0 ]
