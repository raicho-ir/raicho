#!/bin/sh
# Native differential test: compile each tests/native/*.rcht with the x86-64
# backend, link it with a generated C driver, and compare every `; vec:` line
# against the reference interpreter. A native crash (SIGILL from ud2) must match
# an interpreter trap.
B=${B:-build/raicho}
PRESETS=${PRESETS:-"O0 FULL"}
CC=${CC:-cc}
T=$(mktemp -d)
fail=0; n=0
[ "$(uname -m)" = x86_64 ] || { echo "native tests skipped (not x86-64)"; exit 0; }

for f in tests/native/*.rcht; do
  awk '
    BEGIN { print "#include <stdio.h>\n#include <stdlib.h>" }
    /^; c: / { sub(/^; c: /, ""); print "extern " $0 ";" }
    /^; vec: / { vecs[nv++] = substr($0, 8) }
    END {
      print "int main(int argc, char **argv) {\n  switch (atoi(argv[1])) {"
      for (i = 0; i < nv; i++) {
        k = split(vecs[i], w, " ")
        args = ""
        for (j = 2; j <= k; j++) args = args (j > 2 ? "," : "") w[j] "ULL"
        printf "  case %d: printf(\"ok %%lld\\n\", (long long)%s(%s)); break;\n", i, w[1], args
      }
      print "  }\n  return 0;\n}"
    }' "$f" > $T/drv.c
  vi=0
  grep '^; vec: ' "$f" | sed 's/^; vec: //' > $T/vecs
  for p in $PRESETS; do
    $B cc "$f" -P $p -o $T/m.o && $CC -o $T/prog $T/drv.c $T/m.o 2>$T/cc.err || { echo "FAIL: $f $p build"; head -3 $T/cc.err; fail=$((fail+1)); continue; }
    i=0
    while read -r line; do
      fn=${line%% *}; args=${line#* }; [ "$args" = "$line" ] && args=""
      want=$($B run "$f" -f $fn $args | sed 's/^trap.*/trap/')
      got=$( { $T/prog $i; } 2>/dev/null ); rc=$?
      [ $rc -ge 128 ] && got=trap
      n=$((n+1))
      if [ "$want" != "$got" ]; then echo "FAIL: $f [$p] $line: interp '$want' native '$got'"; fail=$((fail+1)); fi
      i=$((i+1))
    done < $T/vecs
  done
done
rm -rf $T
echo "native: $n vectors, $fail failures"
[ $fail -eq 0 ]
