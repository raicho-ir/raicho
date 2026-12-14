# Raicho

Raicho is a small compiler-backend foundation written in C11: an SSA intermediate
representation with block arguments, a verifier, a reference interpreter, an
optimiser, an x86-64 code generator with ELF object output, and an in-memory JIT.
The IR is specified in `仕様書.md` (1.0-draft).

```
make            # build/raicho (CLI) and build/libraicho.a
make check      # all tests (several minutes; see below)
```

## Command line

```
raicho asm    in.rcht -o out.rchb     text -> binary
raicho dis    in.rchb [-o out.rcht]   binary -> text
raicho verify in [--strict]
raicho opt    in -P FULL -o out       presets: O0 FAST FULL FULL+ FULL@1.0
raicho run    in -f func [args...]    reference interpreter
raicho jit    in -f func [args...]    compile in memory and call (x86-64 Linux)
raicho cc     in -P FULL -o out.o     ELF64 relocatable object (x86-64 Linux)
raicho exe    in [more...] -t TARGET [-F elf|pe|mz|macho] [-e ENTRY] -o out   executable image (ELF / PE / DOS MZ / Mach-O)
raicho link   a b ... -o out          merge modules into one
```

Input format (text or binary) is detected from the file contents.

## Status

| Area | State |
|------|-------|
| IR core, text (`.rcht`) and binary (`.rchb`) formats, byte-exact round trip | done |
| Verifier (L0-L3 error codes, resource limits, warnings) | done |
| Reference interpreter (traps, UB detection, fuel) | done, single-threaded |
| Optimiser: simplifycfg, dce, instsimplify, mem2reg, gvn, licm, inline, critedge, blockplace | done |
| Loop unrolling (FULL+): complete unrolling of constant-trip loops of two shapes (self loop, header+body) | done |
| x86-64 backend, System V ABI, PIC (GOT/PLT relocations) | done; interval-based register sharing over nine registers (see below) |
| ELF64 writer, `.eh_frame`, DWARF 5 | done; unwinding through generated frames is tested |
| JIT | done (x86-64 Linux); no unwind registration |
| COFF/AMD64 object writer, `x86_64-windows` target (Win64 ABI, `.pdata`/`.xdata` unwind data, DWARF line table with SECREL32) | done; objects are checked with llvm-objdump/llvm-readobj and linked with lld-link, but never executed on Windows |
| Executable images: `raicho exe -F elf\|pe\|mz` (modules are merged with the module linker, then one object is linked: ELF64 static ET_EXEC, PE32+ console with kernel32 / `lib.dll!name` imports and `.pdata`, DOS MZ) | ELF runs natively (static ELF for aarch64-linux and riscv64-linux too, run under qemu-user; PE and MZ stay x86-64 only); PE runs under Wine 9 (all samples, exit codes, kernel32 imports; `tests/os.sh`); MZ runs under DOSBox but is only a 16-bit stub that prints a message and exits with status 1 (real mode cannot run 64-bit code). Not tested on real Windows or DOS |
| Built-in runtime helpers `rt_write` / `rt_exit` for executables (Linux syscalls, kernel32 on Windows) | done; see `samples/` |
| AArch64 backend (`aarch64-linux`, ELF objects) | implemented: slot-based selector; hot integer values share x19-x28 and hot floating-point values d8-d15 (interval assignment, CFI for saved registers); verified under qemu-aarch64 |
| RISC-V 64 backend (`riscv64-linux`, ELF objects) | implemented: same selector; hot integer values share s1-s11 and floating-point values fs0-fs11; verified under qemu-riscv64 |
| Windows host (`host/windows.c`, mingw + Wine tested) | done |
| macOS host, Mach-O objects (`x86_64-macos`, `aarch64-macos`; `raicho exe -t aarch64-macos` links a signed, position-independent executable directly (only `rt_write`/`rt_exit` resolve, via raw syscalls; `.o` files can still go to clang/ld); no TLS/unwind/DWARF; Apple arm64 stack packing and stack-only variadics implemented) | done; samples linked and run on macOS CI |
| RSL / BURS instruction selection generator, linear-scan register allocation | not implemented (only the simple assignment below) |
| Module linker (`raicho link`) | done |
| DWARF 5 line table, compile unit and function DIEs (ELF) | done; variables and types are not described |
| CodeView debug output | not implemented |
| Thread-local globals (Linux, initial-exec model for every `tls=` setting; no Windows TLS; JIT rejects them) | done |
| Stack slot alignment above 16 | rejected with a diagnostic |

### Instruction set additions

Beyond the base set: `memmove` (overlap-safe, unlike `memcpy`), `ctpop` / `clz` / `ctz` / `bswap` on any integer width
(`clz` and `ctz` of 0 give the bit width), and the floating-point `fsqrt` / `fabs` / `ffloor` / `fceil` / `ftrunc` /
`fnearest` (round half to even). Every result NaN is the canonical NaN except `fabs`, which only clears the sign bit.
The x86-64 backend uses `popcnt` and `roundss/sd` (so it needs an x86-64-v2 CPU: SSE4.2 and POPCNT, 2009 or newer).
The library now links `-lm` (the interpreter uses libm for sqrt and rounding).

### Backend design

Each IR value owns an 8-byte stack slot. An instruction loads its operands into
fixed scratch registers, computes, and stores the result truncated to the value's
width; loads always extend to 64 bits. On top of that, the most-used integer
values of a function (weighted by loop depth) live in registers (floating-point values use xmm8-xmm11 where their live range contains no call; Win64 keeps them in memory): callee-saved
rbx and r12-r15 anywhere, and caller-saved r8-r11 for values whose live range
contains no call, memcpy/memset or atomic read-modify-write. Values whose live
intervals (block order, stretched over loops) do not overlap share a register;
there is no live-range splitting and no float registers. Block-argument copies
are done as a parallel move between registers and slots (cycles go through a
scratch slot), and add/sub/mul/and/or/xor write their result register directly.
Integer constants are rematerialised at each use (never given a register), fold into
immediate operands of ALU ops and compares, and an integer compare directly followed by
its `brif` branches on the compare's flags.
Saves and restores are described in `.eh_frame`. The result is correct
for the whole IR (integer, float, memory, atomics, overflow, saturating
conversions, NaN canonicalisation, traps as `ud2`) but far from optimal; a real
linear-scan allocator is the main missing piece.

## Tests

`make check` runs, in order:

* `tests/run.sh` - verify, text/binary round trip, interpreter results, results after every
  preset, and rejection of invalid IR (`tests/ir`, `tests/bad`).
* `tests/native.sh` - about 30k generated vectors (all integer widths, floats, conversions,
  memory, globals, calls, switch, atomics) compiled natively and compared against the
  interpreter. Set `PRESETS` to choose optimisation presets.
* `tests/native_a64.sh` - the same vectors compiled for `aarch64-linux`, linked with
  `aarch64-linux-gnu-gcc` and run under `qemu-aarch64` (skipped when those are missing).
* `tests/exe_cross.sh` - samples and exe tests linked with the built-in linker as static AArch64 / RISC-V 64
  ELF executables and run under qemu-user.
* `tests/native_rv64.sh` - the same for `riscv64-linux` (`riscv64-linux-gnu-gcc`, `qemu-riscv64`).
* `tests/interop.sh` - links generated objects with GNU ld and lld (PIE and non-PIE) against C,
  checks floating-point and many-argument calling conventions, and unwinds through generated frames.
* `tests/jit.sh` - JIT results against the interpreter.

`tests/fuzz.sh [COUNT] [FIRST_SEED]` (needs python3) differentially fuzzes random modules and counted loops across
the interpreter, all presets and native code. It is not part of `make check`.

## Layout

```
include/raicho.h   public API (versioned rch_v1_* symbols)
src/core           arena, buffers, diagnostics, types
src/ir             module, builder, text and binary formats, CFG
src/verify         verifier
src/interp         reference interpreter
src/opt            optimisation passes and pipeline presets
src/obj            object model and ELF writer
src/target         target registry, x86-64 backend
src/jit            in-memory loader
host/linux.c       default host function table
tools/             CLI
tests/             test suites
```

## License

Apache-2.0 OR MIT.

## Windows host

`host/windows.c` provides the Win32 host table (VirtualAlloc/VirtualProtect for the JIT, CreateThread, GetProcAddress
resolution). Cross-build the tool with `make HOST=windows CC=x86_64-w64-mingw32-gcc` (output in `build-win/raicho.exe`);
`raicho jit` defaults to the `x86_64-windows` target there. `tests/host_win.sh` runs it under Wine.

## Variadic calls

A signature may carry `va=N` (`func @sprintf(ptr, ptr, i64, f64) -> i32 cc=c va=2`, also on indirect-call signatures):
the first N parameters are fixed, the rest are variadic. The signature lists every argument of the call site,
so each distinct call shape uses its own declaration or `call_indirect` signature. It matters on RISC-V (LP64D passes
variadic floating-point arguments in integer registers); Win64 always mirrors the first four floating-point arguments in
integer registers, SysV sets `al`, AArch64 Linux needs nothing. `tests/vararg_cross.sh` checks it against libc under qemu.

The built-in Mach-O linker also resolves undefined symbols against libSystem (`puts`, `printf`, `getpid`, …) through a bound `__got` and per-import stubs, so macOS executables can call the C library without an external linker.

## Optimisation, debug info, kernel code, inline machine code

- `-P MAX` runs two rounds of inlining, folding, GVN and LICM (on top of `FULL+`'s unrolling).
- Windows objects carry CodeView line tables (`.debug$S`/`.debug$T`); ELF objects carry DWARF 5.
- `--kernel` (no unwind tables, no debug info), `--no-unwind` and `-g0` select freestanding output; the same bits exist as `RCH_OPT_KERNEL`, `RCH_OPT_NO_UNWIND`, `RCH_OPT_NO_DEBUG` for `rch_compile_ex`.
- `rawcode @bytes` emits the bytes of a constant, initialised global in place (inline assembly for any backend, assembled by the caller). It is a memory/side-effect barrier for the optimiser; the bytes must preserve callee-saved registers and the stack pointer. The interpreter does not support it.
