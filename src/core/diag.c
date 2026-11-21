/* diag.c - diagnostic collection and the public accessors */
#include "internal.h"

void rch_vformat_to(rch_buf *b, const char *fmt, va_list ap);

rch_diag_list *rch_diag_new(const rch_host_t *host) {
  rch_diag_list *dl = rch_host_alloc(host, sizeof *dl, 16);
  if (dl) dl->host = host;
  return dl;
}

static rch_diag *diag_slot(rch_diag_list *dl) {
  if (dl->n == dl->cap) {
    size_t nc = dl->cap ? dl->cap * 2 : 16;
    rch_diag *p = rch_host_realloc(dl->host, dl->items, dl->cap * sizeof(rch_diag),
                                   nc * sizeof(rch_diag), 16);
    if (!p) return NULL;
    dl->items = p;
    dl->cap = nc;
  }
  return &dl->items[dl->n++];
}

static void diag_fill(rch_diag_list *dl, const char *code, int sev, int32_t f, int32_t b, int32_t i,
                      uint32_t line, uint32_t col, const char *fmt, va_list ap) {
  rch_diag *d;
  rch_buf buf;
  size_t n;
  if (!dl) return;
  d = diag_slot(dl);
  if (!d) return;
  memset(d, 0, sizeof *d);
  strncpy(d->code, code, sizeof d->code - 1);
  d->sev = sev;
  d->func = f;
  d->block = b;
  d->inst = i;
  d->line = line;
  d->col = col;
  rch_buf_init(&buf, dl->host);
  rch_vformat_to(&buf, fmt, ap);
  n = buf.len < sizeof d->msg - 1 ? buf.len : sizeof d->msg - 1;
  if (n) memcpy(d->msg, buf.data, n);
  d->msg[n] = 0;
  rch_buf_free(&buf);
  if (sev == RCH_SEV_ERROR) dl->errors++;
}

void rch_diag_add(rch_diag_list *dl, const char *code, int sev, int32_t func, int32_t block,
                  int32_t inst, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  diag_fill(dl, code, sev, func, block, inst, 0, 0, fmt, ap);
  va_end(ap);
}

void rch_diag_add_pos(rch_diag_list *dl, const char *code, uint32_t line, uint32_t col,
                      const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  diag_fill(dl, code, RCH_SEV_ERROR, -1, -1, -1, line, col, fmt, ap);
  va_end(ap);
}

size_t rch_v1_diag_count(const rch_diag_list *dl) { return dl ? dl->n : 0; }
size_t rch_v1_diag_errors(const rch_diag_list *dl) { return dl ? dl->errors : 0; }
const char *rch_v1_diag_code(const rch_diag_list *dl, size_t i) {
  return dl && i < dl->n ? dl->items[i].code : "";
}
int rch_v1_diag_severity(const rch_diag_list *dl, size_t i) {
  return dl && i < dl->n ? dl->items[i].sev : 0;
}
const char *rch_v1_diag_message(const rch_diag_list *dl, size_t i) {
  return dl && i < dl->n ? dl->items[i].msg : "";
}
int32_t rch_v1_diag_func(const rch_diag_list *dl, size_t i) {
  return dl && i < dl->n ? dl->items[i].func : -1;
}
int32_t rch_v1_diag_block(const rch_diag_list *dl, size_t i) {
  return dl && i < dl->n ? dl->items[i].block : -1;
}
int32_t rch_v1_diag_inst(const rch_diag_list *dl, size_t i) {
  return dl && i < dl->n ? dl->items[i].inst : -1;
}
uint32_t rch_v1_diag_line(const rch_diag_list *dl, size_t i) {
  return dl && i < dl->n ? dl->items[i].line : 0;
}
uint32_t rch_v1_diag_col(const rch_diag_list *dl, size_t i) {
  return dl && i < dl->n ? dl->items[i].col : 0;
}
void rch_v1_diag_free(rch_diag_list *dl) {
  if (!dl) return;
  rch_host_free(dl->host, dl->items, dl->cap * sizeof(rch_diag), 16);
  rch_host_free(dl->host, dl, sizeof *dl, 16);
}
