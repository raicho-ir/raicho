/* buf.c - byte buffer with printf-free formatting helpers */
#include "internal.h"

void rch_buf_init(rch_buf *b, const rch_host_t *host) {
  b->host = host;
  b->data = NULL;
  b->len = b->cap = 0;
  b->failed = false;
}

void rch_buf_free(rch_buf *b) {
  rch_host_free(b->host, b->data, b->cap, 16);
  b->data = NULL;
  b->len = b->cap = 0;
}

void rch_buf_reserve(rch_buf *b, size_t extra) {
  size_t need = b->len + extra;
  if (b->failed || need <= b->cap) return;
  {
    size_t nc = b->cap ? b->cap : 256;
    uint8_t *p;
    while (nc < need) nc *= 2;
    p = rch_host_realloc(b->host, b->data, b->cap, nc, 16);
    if (!p) {
      b->failed = true;
      return;
    }
    b->data = p;
    b->cap = nc;
  }
}

void rch_buf_put(rch_buf *b, const void *p, size_t n) {
  rch_buf_reserve(b, n);
  if (b->failed) return;
  if (n) memcpy(b->data + b->len, p, n);
  b->len += n;
}

void rch_buf_u8(rch_buf *b, uint32_t v) {
  uint8_t x = (uint8_t)v;
  rch_buf_put(b, &x, 1);
}
void rch_buf_u16(rch_buf *b, uint32_t v) {
  uint8_t x[2] = {(uint8_t)v, (uint8_t)(v >> 8)};
  rch_buf_put(b, x, 2);
}
void rch_buf_u32(rch_buf *b, uint32_t v) {
  uint8_t x[4] = {(uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24)};
  rch_buf_put(b, x, 4);
}
void rch_buf_u64(rch_buf *b, uint64_t v) {
  rch_buf_u32(b, (uint32_t)v);
  rch_buf_u32(b, (uint32_t)(v >> 32));
}
void rch_buf_zero(rch_buf *b, size_t n) {
  rch_buf_reserve(b, n);
  if (b->failed) return;
  memset(b->data + b->len, 0, n);
  b->len += n;
}
void rch_buf_align(rch_buf *b, size_t a) {
  size_t pad = (a - (b->len % a)) % a;
  rch_buf_zero(b, pad);
}
void rch_buf_str(rch_buf *b, const char *s) { rch_buf_put(b, s, strlen(s)); }
void rch_buf_patch32(rch_buf *b, size_t at, uint32_t v) {
  if (b->failed || at + 4 > b->len) return;
  b->data[at] = (uint8_t)v;
  b->data[at + 1] = (uint8_t)(v >> 8);
  b->data[at + 2] = (uint8_t)(v >> 16);
  b->data[at + 3] = (uint8_t)(v >> 24);
}
void rch_buf_uleb(rch_buf *b, uint64_t v) {
  do {
    uint8_t byte = v & 0x7f;
    v >>= 7;
    if (v) byte |= 0x80;
    rch_buf_u8(b, byte);
  } while (v);
}
void rch_buf_sleb(rch_buf *b, int64_t v) {
  int more = 1;
  while (more) {
    uint8_t byte = v & 0x7f;
    v >>= 7;
    if ((v == 0 && !(byte & 0x40)) || (v == -1 && (byte & 0x40)))
      more = 0;
    else
      byte |= 0x80;
    rch_buf_u8(b, byte);
  }
}

/* Minimal formatter: %s %d %u %x %lu %llu %lld %c %% with optional 0/width.
 * The core must not depend on libc stdio, so we do not use vsnprintf. */
static void fmt_unsigned(rch_buf *b, unsigned long long v, unsigned base, int width, char pad,
                         int upper) {
  char tmp[40];
  int n = 0;
  const char *digs = upper ? "0123456789ABCDEF" : "0123456789abcdef";
  if (v == 0) tmp[n++] = '0';
  while (v) {
    tmp[n++] = digs[v % base];
    v /= base;
  }
  while (width > n) {
    rch_buf_u8(b, (uint8_t)pad);
    width--;
  }
  while (n) rch_buf_u8(b, (uint8_t)tmp[--n]);
}

static void vformat(rch_buf *b, const char *fmt, va_list ap) {
  for (; *fmt; fmt++) {
    int width = 0, lng = 0;
    char pad = ' ';
    if (*fmt != '%') {
      rch_buf_u8(b, (uint8_t)*fmt);
      continue;
    }
    fmt++;
    if (*fmt == '0') {
      pad = '0';
      fmt++;
    }
    while (*fmt >= '0' && *fmt <= '9') width = width * 10 + (*fmt++ - '0');
    while (*fmt == 'l') {
      lng++;
      fmt++;
    }
    if (*fmt == 'z') {
      lng = 2;
      fmt++;
    }
    switch (*fmt) {
      case 's': {
        const char *s = va_arg(ap, const char *);
        rch_buf_str(b, s ? s : "(null)");
        break;
      }
      case 'c': rch_buf_u8(b, (uint8_t)va_arg(ap, int)); break;
      case '%': rch_buf_u8(b, '%'); break;
      case 'd': {
        long long v = lng >= 2 ? va_arg(ap, long long) : lng == 1 ? va_arg(ap, long) : va_arg(ap, int);
        if (v < 0) {
          rch_buf_u8(b, '-');
          fmt_unsigned(b, 0ULL - (unsigned long long)v, 10, width ? width - 1 : 0, pad, 0);
        } else
          fmt_unsigned(b, (unsigned long long)v, 10, width, pad, 0);
        break;
      }
      case 'u':
      case 'x':
      case 'X': {
        unsigned long long v = lng >= 2 ? va_arg(ap, unsigned long long)
                               : lng == 1 ? va_arg(ap, unsigned long)
                                          : va_arg(ap, unsigned);
        fmt_unsigned(b, v, *fmt == 'u' ? 10 : 16, width, pad, *fmt == 'X');
        break;
      }
      default: rch_buf_u8(b, '?'); break;
    }
  }
}

void rch_buf_printf(rch_buf *b, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vformat(b, fmt, ap);
  va_end(ap);
}

char *rch_arena_printf(rch_arena *a, const char *fmt, ...) {
  rch_buf b;
  va_list ap;
  char *r;
  rch_buf_init(&b, a->host);
  va_start(ap, fmt);
  vformat(&b, fmt, ap);
  va_end(ap);
  rch_buf_u8(&b, 0);
  r = rch_arena_strndup(a, (const char *)b.data, b.len ? b.len - 1 : 0);
  rch_buf_free(&b);
  return r;
}

/* used by diag.c */
void rch_vformat_to(rch_buf *b, const char *fmt, va_list ap) { vformat(b, fmt, ap); }
