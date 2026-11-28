#!/bin/sh
# COFF/Windows target: every sample must compile, parse with llvm-objdump and
# (for self-contained ones) link with lld-link. Skipped when LLVM tools are absent.
R=${RAICHO:-build/raicho}
command -v llvm-objdump >/dev/null 2>&1 || { echo "coff: llvm-objdump missing, skipped"; exit 0; }
T=${TMPDIR:-/tmp}/rch-coff.$$; mkdir -p $T; n=0; bad=0
for f in tests/native/*.rcht tests/ir/*.rcht tests/link/*.rcht; do
  case $f in *tls.rcht) continue;; esac  # thread-local globals are Linux-only
  n=$((n+1))
  if ! $R cc -t x86_64-windows "$f" -o $T/a.obj 2>/dev/null; then echo "cc failed: $f"; bad=$((bad+1)); continue; fi
  llvm-objdump -d -r $T/a.obj >/dev/null 2>&1 || { echo "objdump failed: $f"; bad=$((bad+1)); continue; }
  if command -v lld-link >/dev/null 2>&1; then
    lld-link /dll /noentry /nodefaultlib /force:unresolved /out:$T/a.dll $T/a.obj >/dev/null 2>&1 || { echo "lld-link failed: $f"; bad=$((bad+1)); }
  fi
done
rm -rf $T
echo "coff: $n objects, $bad failures"
[ $bad -eq 0 ]
