#!/bin/sh
# usage: multi.sh NAME - build tests/NAME.rcht for each Linux backend and run (exit status 0 expected)
R=${R:-build/raicho}; T=$(mktemp -d); bad=0; n=0
for t in x86_64-linux aarch64-linux riscv64-linux; do
  case $t in x86*) q="";; aarch64*) q=qemu-aarch64;; *) q=qemu-riscv64;; esac
  [ -n "$q" ] && ! command -v $q >/dev/null && continue
  for P in O0 FAST FULL MAX; do
    n=$((n+1))
    $R exe tests/$1.rcht -t $t -e main -P $P -o $T/x 2>$T/err || { echo "FAIL $t $P: build"; head -3 $T/err; bad=$((bad+1)); continue; }
    $q $T/x; rc=$?
    [ $rc -eq 0 ] || { echo "FAIL $t $P: exit $rc"; bad=$((bad+1)); }
  done
done
rm -rf $T; echo "$1: $n runs, $bad failures"; [ $bad -eq 0 ]
