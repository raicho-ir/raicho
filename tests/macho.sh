#!/bin/sh
# Mach-O objects (x86_64-macos, aarch64-macos). On macOS: link the samples with clang and run them, comparing
# with samples/*.expected. Elsewhere: link with ld64.lld when available (no execution) to prove the
# relocations resolve.  Usage: sh tests/macho.sh
B=${RAICHO:-build/raicho}; T=${TMPDIR:-/tmp}/rch-macho.$$; mkdir -p $T; n=0; bad=0
os=$(uname -s)
for spec in aarch64:arm64 x86_64:x86_64; do
  t=${spec%%:*}; arch=${spec#*:}
  if [ "$os" = Darwin ]; then
    # Rosetta may be missing for the x86_64 variant: probe with a trivial program first
    [ "$arch" = x86_64 ] && { printf 'int main(void){return 0;}' > $T/probe.c; clang -arch x86_64 $T/probe.c -o $T/probe 2>/dev/null && $T/probe 2>/dev/null || { echo "macho: skip x86_64 (cannot run)"; continue; }; }
  else
    command -v ld64.lld >/dev/null || LD=$(command -v ld64.lld-18 || true)
    [ -n "$LD" ] || LD=$(command -v ld64.lld || true)
    [ -n "$LD" ] || { echo "macho: skip (no Mach-O linker)"; exit 0; }
  fi
  # ABI interop with C: stack argument packing (Apple arm64) and variadic calls
  n=$((n+1))
  if $B cc tests/macho_abi.rcht -t $t-macos -o $T/abi.o; then
    if [ "$os" = Darwin ]; then
      clang -arch $arch $T/abi.o tests/macho_abi.c -o $T/abi 2>$T/err && [ "$($T/abi)" = 108 ] || { echo "FAIL $t: C ABI interop"; head -3 $T/err; bad=$((bad+1)); }
    fi
  else echo "FAIL $t: cc macho_abi"; bad=$((bad+1)); fi
  # the built-in linker: samples become macOS executables directly (run on macOS only)
  for src in samples/*.rcht; do
    name=$(basename $src .rcht)
    [ $name = print ] || [ $name = tls ] && continue
    n=$((n+1))
    inputs="$src"; [ $name = hello ] || inputs="$src samples/print.rcht"
    if ! $B exe $inputs -t $t-macos -o $T/n-$name 2>$T/err; then echo "FAIL $t $name: built-in link"; head -3 $T/err; bad=$((bad+1)); continue; fi
    if [ "$os" = Darwin ]; then
      if [ "$t" = aarch64 ]; then codesign -v $T/n-$name 2>$T/err || { echo "FAIL $t $name: codesign -v"; head -3 $T/err; bad=$((bad+1)); continue; }; fi
      $T/n-$name > $T/n-$name.out 2>$T/err; cmp -s $T/n-$name.out samples/$name.expected || { echo "FAIL $t $name: built-in executable output differs"; head -3 $T/err; bad=$((bad+1)); }
    fi
  done
  # libSystem imports through the built-in linker's bound GOT and stubs
  n=$((n+1))
  if ! $B exe tests/macho_libc.rcht -t $t-macos -o $T/libc 2>$T/err; then echo "FAIL $t libc: built-in link"; head -3 $T/err; bad=$((bad+1))
  elif [ "$os" = Darwin ]; then
    [ "$t" = aarch64 ] && { codesign -v $T/libc 2>$T/err || { echo "FAIL $t libc: codesign -v"; bad=$((bad+1)); }; }
    [ "$($T/libc)" = "libsystem ok" ] || { echo "FAIL $t libc: output"; bad=$((bad+1)); }
  else
    llvm-objdump --macho --bind $T/libc 2>/dev/null | grep -q _puts || { echo "FAIL $t libc: no bind for _puts"; bad=$((bad+1)); }
  fi
  for src in samples/*.rcht; do
    name=$(basename $src .rcht)
    [ $name = print ] || [ $name = tls ] && continue
    n=$((n+1))
    inputs="$src"; [ $name = hello ] || inputs="$src samples/print.rcht"
    objs=""
    for f in $inputs; do
      o=$T/$(basename $f .rcht).o
      $B cc $f -t $t-macos -o $o || { echo "FAIL $t $name: cc"; bad=$((bad+1)); continue 2; }
      objs="$objs $o"
    done
    if [ "$os" = Darwin ]; then
      clang -arch $arch $objs tests/macho_rt.c -o $T/$name 2>$T/err || { echo "FAIL $t $name: link"; head -3 $T/err; bad=$((bad+1)); continue; }
      $T/$name | cmp -s - samples/$name.expected || { echo "FAIL $t $name: output differs"; bad=$((bad+1)); }
    else
      $LD -arch $arch -platform_version macos 11.0 11.0 -e _main -undefined dynamic_lookup -no_implicit_dylibs $objs -o $T/$name 2>$T/err \
        || { echo "FAIL $t $name: lld link"; head -3 $T/err; bad=$((bad+1)); }
    fi
  done
done
rm -rf $T
echo "macho: $n links, $bad failures"
[ $bad -eq 0 ]
