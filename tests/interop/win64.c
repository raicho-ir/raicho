#include <stdio.h>
#include <string.h>
#define MS __attribute__((ms_abi))
MS double wsum(long, double, int, float, long, double, long, int);
MS double callback(long);
MS long copy(char *, char *, long);
MS long mixcc(long);
MS double cbk(long a, double b, int c, float d, long e, double f) { return a + b + c + d + e + f; }
int main(void) {
  int bad = 0;
  if (wsum(1, 2.5, 3, 4.5f, 5, 6.25, 7, 8) != 1 + 2.5 + 3 + 4.5 + 5 + 6.25 + 7 + 8) { puts("wsum FAIL"); bad = 1; }
  if (callback(10) != 10 + 10.0 + 3 + 2.5 + 5 + 0.25) { puts("callback FAIL"); bad = 1; }
  char a[32] = "xxxxxxxxxxxxxxxx", b[32] = "hello win64!";
  if (copy(a, b, 12) != 12 || memcmp(a, "hello win64!", 12) || b[0] != 0) { puts("copy FAIL"); bad = 1; }
  if (mixcc(41) != 142) { puts("mixcc FAIL"); bad = 1; }
  puts(bad ? "win64 FAIL" : "win64 ok");
  return bad;
}
