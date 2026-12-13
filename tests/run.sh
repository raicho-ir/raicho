#!/bin/sh
# Raicho test driver: round trips, verifier rejections, optimizer differential.
B=${B:-build/raicho}
T=$(mktemp -d)
fail=0; n=0
bad() { echo "FAIL: $*"; fail=$((fail+1)); }

for f in tests/ir/*.rcht; do
  n=$((n+1))
  exp=$(sed -n 's/^; expect: //p' "$f" | head -1)
  fn=${exp%% *}; rest=${exp#* }
  args=${rest%% =>*}; [ "$args" = "$rest" ] && args=""
  want=${exp##*=> }
  $B verify "$f" >/dev/null 2>&1 || { bad "$f verify"; continue; }
  # text -> binary -> text -> binary must be byte identical
  $B asm "$f" -o $T/a.rchb && $B dis $T/a.rchb -o $T/a.rcht && $B asm $T/a.rcht -o $T/b.rchb \
    && cmp -s $T/a.rchb $T/b.rchb || bad "$f roundtrip"
  got=$($B run "$f" -f $fn $args)
  [ "$got" = "ok $want" ] || bad "$f run: got '$got' want 'ok $want'"
  for p in O0 FAST FULL FULL+ MAX; do
    $B opt "$f" -P $p -o $T/o.rchb || { bad "$f opt $p"; continue; }
    $B verify $T/o.rchb >/dev/null 2>&1 || bad "$f verify after $p"
    got=$($B run $T/o.rchb -f $fn $args)
    [ "$got" = "ok $want" ] || bad "$f after $p: got '$got'"
  done
done

for f in tests/bad/*.rcht; do
  n=$((n+1))
  code=$(sed -n 's/^; expect-error: //p' "$f" | head -1)
  out=$($B verify "$f" 2>&1)
  [ $? -ne 0 ] && echo "$out" | grep -q " $code" || bad "$f: expected $code, got: $out"
done

# module linker: strong/weak resolution, internal renaming, duplicate detection
n=$((n+1))
T2=$T/link
$B link tests/link/a.rcht tests/link/b.rcht -o $T2.rchb 2>/dev/null && $B verify $T2.rchb >/dev/null 2>&1 \
  && [ "$($B run $T2.rchb -f get)" = "ok 1050" ] && [ "$($B run $T2.rchb -f pa 1)" = "ok 2" ] || bad "link a+b"
n=$((n+1))
$B link tests/link/b.rcht tests/link/b.rcht -o $T2.x 2>&1 | grep -q L0001 || bad "link duplicate definition not reported"

rm -rf $T
echo "$n test files, $fail failures"
[ $fail -eq 0 ]
