/* runtime for the Mach-O sample test: rt_write/rt_exit as the built-in linker provides on ELF/PE */
#include <unistd.h>
#include <stdlib.h>
long long rt_write(long long fd, const void *p, long long n) { return write((int)fd, p, (size_t)n); }
void rt_exit(long long code) { exit((int)code); }
