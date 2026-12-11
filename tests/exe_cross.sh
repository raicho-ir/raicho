#!/bin/sh
# Builds every sample and the exe tests as static ELF executables for AArch64 and
# RISC-V 64 with the built-in linker and runs them under qemu-user.
R=${RAICHO:-build/raicho}
T=${TMPDIR:-/tmp}/rch-xexe.$$; mkdir -p $T; n=0; bad=0
for pair in aarch64-linux:qemu-aarch64 riscv64-linux:qemu-riscv64; do
  tgt=${pair%%:*}; q=${pair##*:}
  command -v $q >/dev/null || { echo "exe_cross: $tgt skipped (no $q)"; continue; }
  for src in samples/*.rcht; do
    name=$(basename $src .rcht)
    [ $name = print ] && continue
    n=$((n+1))
    if [ $name = hello ]; then inputs="$src"; else inputs="$src samples/print.rcht"; fi
    if ! $R exe $inputs -t $tgt -o $T/$name; then echo "FAIL $tgt $name: link"; bad=$((bad+1)); continue; fi
    $q $T/$name > $T/$name.out
    cmp -s $T/$name.out samples/$name.expected || { echo "FAIL $tgt $name: output differs"; bad=$((bad+1)); }
  done
  n=$((n+2))
  $R exe tests/exe/prog.rcht -t $tgt -o $T/p && $q $T/p; [ $? -eq 55 ] || { echo "FAIL $tgt prog exit code"; bad=$((bad+1)); }
  $R exe tests/exe/main.rcht tests/link/a.rcht tests/link/b.rcht -t $tgt -o $T/m && $q $T/m; [ $? -eq 26 ] || { echo "FAIL $tgt multi-module exit code"; bad=$((bad+1)); }
  n=$((n+1))
  $R exe tests/exe/prog.rcht -t $tgt -F pe -o $T/x.exe 2>/dev/null; [ $? -ne 0 ] || { echo "FAIL $tgt: PE must be rejected"; bad=$((bad+1)); }
done
rm -rf $T
echo "exe_cross: $n checks, $bad failures"
[ $bad -eq 0 ]
