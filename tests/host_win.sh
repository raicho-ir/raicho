#!/bin/sh
# Cross-builds the raicho tool for Windows (mingw, host/windows.c) and exercises it under Wine:
# PE generation from the Windows-built tool, in-memory JIT with the Win64 ABI.
# Skipped without x86_64-w64-mingw32-gcc or wine64.
MG=${MINGW_CC:-x86_64-w64-mingw32-gcc}
WINE=$(command -v wine64 || command -v wine)
command -v $MG >/dev/null && [ -n "$WINE" ] || { echo "host_win: skipped (need $MG and wine)"; exit 0; }
make -s HOST=windows CC=$MG -j4 >/dev/null || { echo "FAIL: windows build"; exit 1; }
T=${TMPDIR:-/tmp}/rch-hostwin.$$; mkdir -p $T
export WINEPREFIX=${WINEPREFIX:-$T/prefix} WINEDEBUG=-all
W="env -i PATH=$PATH HOME=$HOME WINEPREFIX=$WINEPREFIX WINEDEBUG=-all $WINE"
R="$W build-win/raicho.exe"; bad=0; n=0
for s in fib primes sort collatz factorial fizzbuzz sqrt dispatch; do
  n=$((n+1))
  $R exe samples/$s.rcht samples/print.rcht -t x86_64-windows -o $T/$s.exe >/dev/null 2>&1
  $W $T/$s.exe 2>&1 | tr -d '\r' | cmp -s - samples/$s.expected || { echo "FAIL pe $s"; bad=$((bad+1)); }
done
for f in tests/native/int8.rcht tests/native/int64.rcht tests/native/float.rcht tests/native/memcall.rcht; do
  grep '^; vec: ' $f | sed 's/^; vec: //' | awk 'NF<=7 && NR%97==1' | head -3 | while read fn a; do
    echo "$fn $a" >> $T/vecs.$$; done
  [ -f $T/vecs.$$ ] || continue
  while read fn a; do
    n=$((n+1))
    l=$(build/raicho jit $f -f $fn $a 2>&1); w=$($R jit $f -f $fn $a 2>&1 | tr -d '\r')
    [ "$l" = "$w" ] || { echo "FAIL jit $fn $a: '$l' vs '$w'"; bad=$((bad+1)); }
  done < $T/vecs.$$; rm -f $T/vecs.$$
done
n=$((n+1)); [ "$($R jit tests/vararg.rcht -f t 7 2>&1 | tr -d '\r')" = "ok 53" ] || { echo "FAIL win64 variadic double"; bad=$((bad+1)); }
rm -rf $T
echo "host_win: $n checks, $bad failures"
[ $bad -eq 0 ]
