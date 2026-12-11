#!/bin/sh
# Cross differential test: compile each tests/native/*.rcht for $TARGET, link it with a
# generated C driver using the cross compiler and run it under qemu-user. Every `; vec:` line is compared against the reference
# interpreter. A SIGILL (the backend's trap instruction) must match an interpreter trap.
B=${B:-build/raicho}
PRESETS=${PRESETS:-"O0 FULL"}
TARGET=${TARGET:-aarch64-linux}
CC=${CC:-aarch64-linux-gnu-gcc}
Q=${QEMU:-qemu-aarch64}
QL=${QEMU_LD:-/usr/aarch64-linux-gnu}
TAG=${TAG:-aarch64}
FILES=${FILES:-tests/native/*.rcht}
T=$(mktemp -d)
fail=0; n=0
command -v $CC >/dev/null && command -v $Q >/dev/null || { echo "$TAG: skipped (no cross compiler / qemu-aarch64)"; exit 0; }

for f in $FILES; do
  awk '
    BEGIN { print "#include <stdio.h>\n#include <stdlib.h>\n#include <unistd.h>\n#include <sys/wait.h>\nstatic int run(long long (*fn)(void), int dummy) { (void)fn; return dummy; }" }
    /^; c: / { sub(/^; c: /, ""); print "extern " $0 ";" }
    /^; vec: / { vecs[nv++] = substr($0, 8) }
    END {
      print "int main(void) {\n  int st;"
      for (i = 0; i < nv; i++) {
        k = split(vecs[i], w, " ")
        args = ""
        for (j = 2; j <= k; j++) args = args (j > 2 ? "," : "") w[j] "ULL"
        printf "  fflush(stdout); if (fork() == 0) { printf(\"ok %%lld\\n\", (long long)%s(%s)); fflush(stdout); _exit(0); } wait(&st); if (!WIFEXITED(st)) puts(\"trap\");\n", w[1], args
      }
      print "  return 0;\n}"
    }' "$f" > $T/drv.c
  grep '^; vec: ' "$f" | sed 's/^; vec: //' > $T/vecs
  : > $T/want
  while read -r line; do
    fn=${line%% *}; args=${line#* }; [ "$args" = "$line" ] && args=""
    $B run "$f" -f $fn $args | sed 's/^trap.*/trap/' >> $T/want
  done < $T/vecs
  for p in $PRESETS; do
    $B cc "$f" -t $TARGET -P $p -o $T/m.o && $CC -static -o $T/prog $T/drv.c $T/m.o 2>$T/cc.err || { echo "FAIL: $f $p build"; head -3 $T/cc.err; fail=$((fail+1)); continue; }
    $Q $T/prog > $T/got 2>/dev/null
    k=$(wc -l < $T/vecs); n=$((n+k))
    if ! cmp -s $T/want $T/got; then
      paste -d'|' $T/vecs $T/want $T/got | awk -F'|' '$2 != $3 { print "FAIL: '"$f [$p]"' " $1 ": interp \x27" $2 "\x27 native \x27" $3 "\x27" }' | head -5
      fail=$((fail+1))
    fi
  done
done
rm -rf $T
echo "$TAG: $n vectors, $fail failing runs"
[ $fail -eq 0 ]
