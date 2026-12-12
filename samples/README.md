# Samples

Small Raicho IR programs that build into stand-alone executables.

| File | What it shows |
|------|---------------|
| `hello.rcht` | read-only data and `rt_write` |
| `fib.rcht` | recursion, block-argument loops |
| `factorial.rcht` | 64-bit arithmetic, Euclid's gcd |
| `primes.rcht` | sieve in a zero-initialised global (`.bss`) |
| `collatz.rcht` | `select`, bit operations, nested calls |
| `sort.rcht` | bubble sort over initialised global data, loads and stores |
| `sqrt.rcht` | f64 arithmetic, float to int conversion |
| `dispatch.rcht` | function-pointer table with relocations, `call_indirect` |
| `tls.rcht` | thread-local globals (`.tdata`/`.tbss`), thread pointer set up by the start stub |
| `floatloop.rcht` | floating-point values live across calls (callee-saved FP registers), stack-passed float arguments |
| `fizzbuzz.rcht` | string constants, branching |
| `print.rcht` | output library (`print_u64`, `print_nl`, `print_sp`, `print_str`) |

Build and run (Linux x86-64):

    build/raicho exe samples/fib.rcht samples/print.rcht -o fib && ./fib

Windows PE (the same sources, Win64 calling convention is chosen by the target):

    build/raicho exe samples/fib.rcht samples/print.rcht -t x86_64-windows -o fib.exe

`rt_write(fd, ptr, len)` and `rt_exit(code)` are provided by the executable
writer (Linux `write`/`exit` system calls; `WriteFile`/`ExitProcess` on Windows).
`sh samples/run.sh` builds all of them, compares the output with `*.expected`,
and checks that the PE variants link. The PE files have not been run on Windows.
