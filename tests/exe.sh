#!/bin/sh
# Executable writers: ELF is run, PE and MZ are structurally checked.
R=${RAICHO:-build/raicho}
T=${TMPDIR:-/tmp}/rch-exe.$$; mkdir -p $T; bad=0; n=0
chk() { n=$((n+1)); if [ "$1" != "$2" ]; then echo "FAIL $3: got '$1' want '$2'"; bad=$((bad+1)); fi; }
$R exe tests/exe/prog.rcht -F elf -o $T/p.elf && chmod +x $T/p.elf && $T/p.elf; chk $? 55 "elf exit code"
head -c 4 $T/p.elf | od -An -c | tr -d ' ' > $T/m; chk "$(cat $T/m)" '177ELF' "elf magic"
$R exe tests/exe/main.rcht tests/link/a.rcht tests/link/b.rcht -F elf -o $T/m.elf && chmod +x $T/m.elf && $T/m.elf; chk $? 26 "multi-module elf (1050 mod 256)"
$R exe samples/tls.rcht samples/print.rcht -t x86_64-windows -o $T/t.exe 2>/dev/null; chk $? 1 "tls is rejected for PE"
$R exe tests/exe/winimp.rcht -F elf -o $T/x.elf 2>/dev/null; chk $? 1 "elf undefined symbol is an error"
$R exe tests/exe/prog.rcht -t x86_64-windows -o $T/p.exe; chk $? 0 "pe link"
if command -v llvm-readobj >/dev/null 2>&1; then
  llvm-readobj --file-headers --coff-imports $T/p.exe | grep -q "ExitProcess"; chk $? 0 "pe import of ExitProcess"
  $R exe tests/exe/winimp.rcht -t x86_64-windows -o $T/i.exe; chk $? 0 "pe import link"
  llvm-readobj --coff-imports $T/i.exe | grep -q GetCurrentProcessId; chk $? 0 "pe import table lists GetCurrentProcessId"
  llvm-readobj --unwind $T/p.exe | grep -q RuntimeFunction; chk $? 0 "pe exception directory"
fi
$R exe tests/exe/prog.rcht -F mz -o $T/d.exe; chk $? 0 "mz write"
chk "$(head -c 2 $T/d.exe)" MZ "mz magic"
rm -rf $T
echo "exe: $n checks, $bad failures"
[ $bad -eq 0 ]
