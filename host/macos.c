/* host/macos.c - standard host table for macOS (POSIX, same shape as host/linux.c) */
#define _DARWIN_C_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include <unistd.h>
#include <sys/mman.h>
#include <pthread.h>
#include "internal.h"

static void *h_alloc(void *ctx, size_t size, size_t align) {
  void *p = NULL;
  (void)ctx;
  if (align <= sizeof(void *) * 2) return malloc(size);
  if (posix_memalign(&p, align, size)) return NULL;
  return p;
}
static void *h_realloc(void *ctx, void *p, size_t old, size_t now, size_t align) {
  (void)ctx; (void)old;
  if (align <= sizeof(void *) * 2) return realloc(p, now);
  {
    void *q = h_alloc(ctx, now, align);
    if (!q) return NULL;
    memcpy(q, p, old < now ? old : now);
    free(p);
    return q;
  }
}
static void h_free(void *ctx, void *p, size_t size, size_t align) {
  (void)ctx; (void)size; (void)align;
  free(p);
}
static void h_log(void *ctx, int level, const char *msg, size_t len) {
  (void)ctx; (void)level;
  fwrite(msg, 1, len, stderr);
  fputc('\n', stderr);
}
static void h_abort(void *ctx, const char *msg) {
  (void)ctx;
  fprintf(stderr, "raicho: fatal: %s\n", msg);
  abort();
}

static size_t page(void) {
  long p = sysconf(_SC_PAGESIZE);
  return p > 0 ? (size_t)p : 4096;
}
static void *h_exec_alloc(void *ctx, size_t size) {
  void *p;
  size_t pg = page();
  int fl = MAP_PRIVATE | MAP_ANON;
  (void)ctx;
  size = (size + pg - 1) & ~(pg - 1);
#if defined(__APPLE__) && defined(__aarch64__) && defined(MAP_JIT)
  fl |= MAP_JIT; /* Apple Silicon only maps executable pages with MAP_JIT */
#endif
  p = mmap(NULL, size, PROT_READ | PROT_WRITE, fl, -1, 0);
  return p == MAP_FAILED ? NULL : p;
}
static int h_exec_protect(void *ctx, void *p, size_t size, int mode) {
  size_t pg = page();
  (void)ctx;
  size = (size + pg - 1) & ~(pg - 1);
  return mprotect(p, size, mode == RCH_PROT_RX ? PROT_READ | PROT_EXEC : PROT_READ | PROT_WRITE);
}
static void h_exec_free(void *ctx, void *p, size_t size) {
  size_t pg = page();
  (void)ctx;
  munmap(p, (size + pg - 1) & ~(pg - 1));
}
static int h_register_unwind(void *ctx, void *code, size_t size, const void *info) {
  (void)ctx; (void)code; (void)size; (void)info;
  return 0;
}

typedef struct { void (*fn)(void *); void *arg; } spawn_t;
static void *spawn_main(void *p) {
  spawn_t s = *(spawn_t *)p;
  free(p);
  s.fn(s.arg);
  return NULL;
}
static int h_thread_spawn(void *ctx, void (*fn)(void *), void *arg) {
  pthread_t t;
  spawn_t *s = malloc(sizeof *s);
  (void)ctx;
  if (!s) return -1;
  s->fn = fn;
  s->arg = arg;
  if (pthread_create(&t, NULL, spawn_main, s)) { free(s); return -1; }
  pthread_detach(t);
  return 0;
}

static void *h_resolve(void *ctx, const char *name) {
  (void)ctx;
  if (!strcmp(name, "memcpy")) return (void *)(uintptr_t)&memmove; /* spec: overlap-safe */
  if (!strcmp(name, "memset")) return (void *)(uintptr_t)&memset;
  return dlsym(RTLD_DEFAULT, name); /* JIT: anything the process already links */
}

static const rch_host_t default_host = {
    NULL, h_alloc, h_realloc, h_free, h_log, h_abort, h_exec_alloc, h_exec_protect,
    h_exec_free, h_register_unwind, h_thread_spawn, h_resolve};

const rch_host_t *rch_v1_host_default(void) { return &default_host; }
