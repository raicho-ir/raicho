#include <stdio.h>
#include <math.h>
double dadd(double, double, int);
double mix(int, float, long, double, signed char, short, double, double, double, double, double, long, long, long, long, float);
int report(double);
/* C implementation of mix for comparison */
static double cmix(int a, float b, long c, double d, signed char e, short f, double g, double h, double i, double j, double k,
                   long l, long m, long n, long o, float p) {
  return a + (double)b + c + d + (unsigned char)e + f + g + h + i + j + k + l + m + n + o + (double)p;
}
int main(void) {
  int bad = 0;
  if (dadd(1.5, 2.25, 4) != 15.0) { puts("dadd FAIL"); bad = 1; }
  double r = mix(1, 2.5f, 3, 4.5, -2, -300, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0.25f);
  double w = cmix(1, 2.5f, 3, 4.5, -2, -300, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0.25f);
  if (r != w) { printf("mix FAIL %f vs %f\n", r, w); bad = 1; }
  if (report(3.0) != 5) { puts("report FAIL"); bad = 1; }
  putchar('\n');
  puts(bad ? "interop FAIL" : "interop ok");
  return bad;
}
