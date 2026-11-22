#!/bin/sh
# JIT differential test: run vectors through `raicho jit` and the interpreter.
B=${B:-build/raicho}
fail=0; n=0
[ "$(uname -m)" = x86_64 ] || { echo "jit tests skipped (not x86-64)"; exit 0; }
for f in tests/native/memcall.rcht tests/native/int32.rcht; do
  grep '^; vec: ' "$f" | sed 's/^; vec: //' | awk -v lim=${LIMIT:-400} 'NF <= 7 && NR % 5 == 1 && c++ < lim' > /tmp/jitvecs.$$
  while read -r line; do
    fn=${line%% *}; args=${line#* }; [ "$args" = "$line" ] && args=""
    want=$($B run "$f" -f $fn $args | sed 's/^trap.*/trap/')
    got=$( { $B jit "$f" -f $fn $args; } 2>/dev/null ); rc=$?
    [ $rc -ge 128 ] && got=trap
    # the JIT entry point returns the full register; narrow results are only defined in their low bits
    n=$((n+1))
    if [ "$want" != "$got" ]; then
      case "$fn" in *_i32|*_i16|*_i8|sw|*_ovf*|eq_*|ne_*|ult_*|ule_*|slt_*|sle_*) 
        # compare only the width of the result
        w=${want#ok }; g=${got#ok }
        if [ "$w" != "$want" ] && [ "$g" != "$got" ]; then
          case "$fn" in *_i8|*_ovf*|eq_*|ne_*|ult_*|ule_*|slt_*|sle_*) m=255 ;; *_i16) m=65535 ;; *) m=4294967295 ;; esac
          [ $(( g & m )) -eq $(( w & m )) ] && continue
        fi ;;
      esac
      echo "FAIL: $f $line: interp '$want' jit '$got'"; fail=$((fail+1))
    fi
  done < /tmp/jitvecs.$$
done
rm -f /tmp/jitvecs.$$
echo "jit: $n vectors, $fail failures"
[ $fail -eq 0 ]
