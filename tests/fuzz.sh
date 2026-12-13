#!/bin/sh
# Differential fuzzing: random modules must give identical results in the
# reference interpreter (O0), after every optimisation preset, and when
# compiled natively (JIT). Needs python3. Usage: tests/fuzz.sh [COUNT] [FIRST_SEED]
B=${B:-build/raicho}
N=${1:-200}; S=${2:-1}
T=$(mktemp -d)
fail=0
seed=$S
while [ $seed -lt $((S+N)) ]; do
  if [ $((seed % 2)) -eq 0 ]; then python3 tests/fuzz/genloop.py $seed > $T/m.rcht; else python3 tests/fuzz/gen.py $seed > $T/m.rcht; fi || exit 1
  $B verify $T/m.rcht >/dev/null 2>&1 || { echo "seed $seed: generator produced invalid IR"; fail=$((fail+1)); seed=$((seed+1)); continue; }
  for p in FAST FULL FULL+ MAX; do $B opt $T/m.rcht -P $p -o $T/$p.rchb 2>$T/err || { echo "seed $seed: opt $p failed: $(head -1 $T/err)"; fail=$((fail+1)); }; done
  for in in "0 0" "1 2" "4294967295 7" "123456 2147483648" "99 100"; do
    want=$($B run $T/m.rcht -f f --fuel 200000 $in)
    case "$want" in ok*|trap*) ;; *) continue ;; esac
    for p in FAST FULL FULL+ MAX; do
      [ -f $T/$p.rchb ] || continue
      got=$($B run $T/$p.rchb -f f --fuel 200000 $in)
      [ "$got" = "$want" ] || { echo "seed $seed: $p differs for '$in': want '$want' got '$got'"; fail=$((fail+1)); }
    done
    case "$want" in ok*)
      g=$( { timeout 10 $B jit $T/m.rcht -f f $in; } 2>/dev/null )
      w=${want#ok }; gg=${g#ok }
      [ -n "$gg" ] && [ $(( gg & 4294967295 )) -eq $(( w & 4294967295 )) ] || { echo "seed $seed: native differs for '$in': want '$want' got '$g'"; fail=$((fail+1)); } ;;
    esac
  done
  seed=$((seed+1))
done
rm -rf $T
echo "fuzz: $N seeds, $fail failures"
[ $fail -eq 0 ]
