#!/bin/sh
# Variadic calls (va=N signatures) against the real libc on AArch64 and RISC-V 64 under qemu-user.
# sprintf("%d %f", x, 1.5) must see the double: LP64D passes variadic floating-point arguments in integer registers.
B=${RAICHO:-build/raicho}; T=${TMPDIR:-/tmp}/rch-va.$$; mkdir -p $T; bad=0; n=0
cat > $T/main.c <<'EOC'
#include <stdio.h>
extern long t(long);
int main(void){ printf("%ld\n", t(7)); return 0; }
EOC
for spec in aarch64:aarch64-linux-gnu-gcc:qemu-aarch64 riscv64:riscv64-linux-gnu-gcc:qemu-riscv64; do
  a=${spec%%:*}; r=${spec#*:}; cc=${r%%:*}; q=${r#*:}
  command -v $cc >/dev/null && command -v $q >/dev/null || { echo "vararg_cross: skip $a"; continue; }
  n=$((n+1))
  $B cc tests/vararg.rcht -t $a-linux -o $T/v.o && $cc $T/main.c $T/v.o -o $T/v -static || { echo "FAIL $a: build"; bad=$((bad+1)); continue; }
  [ "$($q $T/v)" = 53 ] || { echo "FAIL $a: wrong output"; bad=$((bad+1)); }
done
rm -rf $T
echo "vararg_cross: $n targets, $bad failures"
[ $bad -eq 0 ]
