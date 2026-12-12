#!/bin/sh
# text -> binary -> text -> binary must be stable for every sample and test module.
B=${RAICHO:-build/raicho}; T=${TMPDIR:-/tmp}/rch-rt.$$; mkdir -p $T; n=0; bad=0
for f in samples/*.rcht tests/*.rcht tests/native/*.rcht; do
  n=$((n+1))
  $B asm $f -o $T/a.rchb 2>/dev/null && $B dis $T/a.rchb > $T/a.rcht && $B asm $T/a.rcht -o $T/b.rchb 2>/dev/null && cmp -s $T/a.rchb $T/b.rchb \
    || { echo "FAIL roundtrip $f"; bad=$((bad+1)); }
done
rm -rf $T
echo "roundtrip: $n modules, $bad failures"
[ $bad -eq 0 ]
