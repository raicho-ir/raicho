/* arena.c - bump allocator on top of the host table, and host helpers */
#include "internal.h"

#define CHUNK_MIN 65536u

void *rch_host_alloc(const rch_host_t *h, size_t size, size_t align) {
  void *p;
  if (size == 0) size = 1;
  p = h->alloc(h->ctx, size, align ? align : 16);
  if (p) memset(p, 0, size);
  return p;
}

void *rch_host_realloc(const rch_host_t *h, void *p, size_t old, size_t now, size_t align) {
  if (!p) return rch_host_alloc(h, now, align);
  if (h->realloc) return h->realloc(h->ctx, p, old, now, align ? align : 16);
  {
    void *q = h->alloc(h->ctx, now, align ? align : 16);
    if (!q) return NULL;
    memcpy(q, p, old < now ? old : now);
    h->free(h->ctx, p, old, align ? align : 16);
    return q;
  }
}

void rch_host_free(const rch_host_t *h, void *p, size_t size, size_t align) {
  if (p) h->free(h->ctx, p, size ? size : 1, align ? align : 16);
}

void rch_arena_init(rch_arena *a, const rch_host_t *host) {
  a->host = host;
  a->head = NULL;
  a->failed = false;
}

static rch_chunk *chunk_new(rch_arena *a, size_t need) {
  size_t cap = CHUNK_MIN;
  rch_chunk *c;
  while (cap < need + 32) cap *= 2;
  c = rch_host_alloc(a->host, sizeof(rch_chunk) + cap, 16);
  if (!c) {
    a->failed = true;
    return NULL;
  }
  c->cap = cap;
  c->used = 0;
  c->next = a->head;
  a->head = c;
  return c;
}

void *rch_arena_alloc(rch_arena *a, size_t size, size_t align) {
  rch_chunk *c = a->head;
  size_t off;
  if (align < 8) align = 8;
  if (size == 0) size = 1;
  for (;;) {
    if (c) {
      uintptr_t base = (uintptr_t)(c + 1);
      off = (size_t)(((base + c->used + align - 1) & ~(uintptr_t)(align - 1)) - base);
      if (off + size <= c->cap) {
        c->used = off + size;
        c->last_off = off;
        c->last_size = size;
        return (void *)(base + off);
      }
    }
    c = chunk_new(a, size + align);
    if (!c) {
      a->host->abort(a->host->ctx, "raicho: out of memory");
      return NULL;
    }
  }
}

void rch_arena_release(rch_arena *a) {
  rch_chunk *c = a->head;
  while (c) {
    rch_chunk *n = c->next;
    rch_host_free(a->host, c, sizeof(rch_chunk) + c->cap, 16);
    c = n;
  }
  a->head = NULL;
}

char *rch_arena_strndup(rch_arena *a, const char *s, size_t n) {
  char *p = rch_arena_alloc(a, n + 1, 1);
  memcpy(p, s, n);
  p[n] = 0;
  return p;
}

char *rch_arena_strdup(rch_arena *a, const char *s) { return rch_arena_strndup(a, s, strlen(s)); }

void *rch_arena_grow(rch_arena *a, void *old, size_t n, size_t *cap, size_t elem) {
  size_t nc = *cap ? *cap * 2 : 8;
  void *p;
  rch_chunk *c = a->head;
  /* newest block of the current chunk: extend it in place instead of abandoning it */
  if (old && c && c->last_size && (char *)old == (char *)(c + 1) + c->last_off &&
      c->last_size == *cap * elem && c->last_off + nc * elem <= c->cap) {
    c->last_size = nc * elem;
    c->used = c->last_off + c->last_size;
    *cap = nc;
    return old;
  }
  p = rch_arena_alloc(a, nc * elem, 16);
  if (old && n) memcpy(p, old, n * elem);
  *cap = nc;
  return p;
}
