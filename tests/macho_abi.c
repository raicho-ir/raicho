#include <stdio.h>
long long csum(int a, int b, int c, int d, int e, int f, int g, int h, int i, int j) { return (long long)a + b + c + d + e + f + g + h + i + j; }
extern long long t(void);
int main(void) { printf("%lld\n", t()); return 0; }
