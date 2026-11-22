#include <stdio.h>
#include <unwind.h>
#include <stdint.h>
int outer(int);
static int saw_outer, saw_inner, frames;
extern char outer_end[] __attribute__((weak));
static _Unwind_Reason_Code step(struct _Unwind_Context *c, void *arg) {
  uintptr_t ip = _Unwind_GetIP(c);
  uintptr_t lo = (uintptr_t)outer;
  frames++;
  if (ip >= lo && ip < lo + 0x80) saw_outer = 1;
  (void)arg;
  return _URC_NO_REASON;
}
int cb(int x) { _Unwind_Backtrace(step, 0); return x; }
int main(void) {
  int r = outer(5);
  /* outer must appear, and the walk must continue past it to main/libc */
  if (r == 7 && saw_outer && frames >= 4) { puts("unwind ok"); return 0; }
  printf("unwind FAIL r=%d outer=%d frames=%d\n", r, saw_outer, frames);
  return 1;
}
