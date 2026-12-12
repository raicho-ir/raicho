#!/bin/sh
# Builds every sample as a native executable for the host (Linux x86-64),
# runs it and compares the output with NAME.expected. The samples are also
# linked as Windows PE files (not run). Usage: sh samples/run.sh
R=${RAICHO:-build/raicho}
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) X=.exe ;; *) X= ;; esac # native Windows: executables need the suffix
T=${TMPDIR:-/tmp}/rch-samples.$$; mkdir -p $T; n=0; bad=0
for src in samples/*.rcht; do
  name=$(basename $src .rcht)
  [ $name = print ] && continue
  [ -n "$X" ] && [ $name = tls ] && continue # thread-local globals are Linux-only
  n=$((n+1))
  if [ $name = hello ]; then inputs="$src"; else inputs="$src samples/print.rcht"; fi
  if ! $R exe $inputs -o $T/$name$X; then echo "FAIL $name: link"; bad=$((bad+1)); continue; fi
  $T/$name$X | tr -d '\r' > $T/$name.out
  if ! cmp -s $T/$name.out samples/$name.expected; then echo "FAIL $name: output differs"; bad=$((bad+1)); fi
  [ $name = tls ] && continue # thread-local globals are Linux-only
  $R exe $inputs -t x86_64-windows -o $T/$name.exe || { echo "FAIL $name: pe link"; bad=$((bad+1)); }
done
rm -rf $T
echo "samples: $n programs, $bad failures"
[ $bad -eq 0 ]
