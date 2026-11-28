#!/bin/sh
# Runs the generated executables where an emulator is available:
#   ELF  natively (Linux x86-64 hosts only)
#   PE   under Wine   (skipped without wine64)
#   MZ   under DOSBox (skipped without dosbox)
# Each sample's output is compared with samples/NAME.expected.
R=${RAICHO:-build/raicho}
T=${TMPDIR:-/tmp}/rch-os.$$; mkdir -p $T; n=0; bad=0; skipped=""
chk() { n=$((n+1)); if [ "$1" != "$2" ]; then echo "FAIL $3: got '$1' want '$2'"; bad=$((bad+1)); fi; }

if [ "$(uname -m)" = x86_64 ] && [ "$(uname -s)" = Linux ]; then
  $R exe tests/exe/prog.rcht -F elf -o $T/prog && $T/prog; chk $? 55 "elf prog exit code"
  $R exe tests/exe/main.rcht tests/link/a.rcht tests/link/b.rcht -F elf -o $T/multi && $T/multi; chk $? 26 "elf multi-module exit code"
fi

WINE=$(command -v wine64 || command -v wine)
if [ -n "$WINE" ]; then
  W="env -i PATH=$PATH HOME=${HOME:-/root} WINEPREFIX=$T/prefix WINEDEBUG=-all"
  for src in samples/*.rcht; do
    name=$(basename $src .rcht)
    [ $name = print ] && continue
    [ $name = tls ] && continue
    if [ $name = hello ]; then inputs="$src"; else inputs="$src samples/print.rcht"; fi
    $R exe $inputs -t x86_64-windows -o $T/$name.exe || { echo "FAIL $name: pe link"; bad=$((bad+1)); continue; }
    n=$((n+1))
    $W timeout 120 $WINE $T/$name.exe > $T/$name.out 2>/dev/null
    cmp -s $T/$name.out samples/$name.expected || { echo "FAIL wine $name: output differs"; bad=$((bad+1)); }
  done
  $R exe tests/exe/prog.rcht -t x86_64-windows -o $T/prog.exe && $W timeout 120 $WINE $T/prog.exe >/dev/null 2>&1; chk $? 55 "pe prog exit code"
  $R exe tests/exe/main.rcht tests/link/a.rcht tests/link/b.rcht -t x86_64-windows -o $T/multi.exe && $W timeout 120 $WINE $T/multi.exe >/dev/null 2>&1; chk $? 26 "pe multi-module exit code"
  $R exe tests/exe/winimp.rcht -t x86_64-windows -o $T/imp.exe && $W timeout 120 $WINE $T/imp.exe >/dev/null 2>&1; chk $? 0 "pe kernel32 imports"
else skipped="$skipped wine"; fi

if command -v dosbox >/dev/null 2>&1; then
  mkdir -p $T/dos && $R exe tests/exe/prog.rcht -F mz -o $T/dos/DOS.EXE
  printf '[sdl]\nfullscreen=false\n[autoexec]\n@echo off\nmount c %s\nc:\nDOS.EXE > OUT.TXT\nif errorlevel 1 echo nonzero > ERR.TXT\nexit\n' $T/dos > $T/dosbox.conf
  SDL_VIDEODRIVER=dummy SDL_AUDIODRIVER=dummy timeout 60 dosbox -conf $T/dosbox.conf -noconsole >/dev/null 2>&1
  grep -q "cannot run under DOS" $T/dos/OUT.TXT 2>/dev/null; chk $? 0 "mz prints its message under DOSBox"
  [ -f $T/dos/ERR.TXT ]; chk $? 0 "mz exits with status 1"
else skipped="$skipped dosbox"; fi

rm -rf $T
echo "os: $n checks, $bad failures${skipped:+ (skipped:$skipped)}"
[ $bad -eq 0 ]
