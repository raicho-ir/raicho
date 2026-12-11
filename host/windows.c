/* host/windows.c - standard host table for Windows (Win32 / UCRT or msvcrt) */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "internal.h"

static void *h_alloc(void *ctx, size_t size, size_t align) {
  (void)ctx;
  if (align <= sizeof(void *) * 2) return malloc(size);
  return _aligned_malloc(size, align);
}
static void *h_realloc(void *ctx, void *p, size_t old, size_t now, size_t align) {
  (void)ctx;
  if (align <= sizeof(void *) * 2) return realloc(p, now);
  {
    void *q = _aligned_malloc(now, align);
    if (!q) return NULL;
    memcpy(q, p, old < now ? old : now);
    _aligned_free(p);
    return q;
  }
}
static void h_free(void *ctx, void *p, size_t size, size_t align) {
  (void)ctx; (void)size;
  if (align <= sizeof(void *) * 2) free(p); else _aligned_free(p);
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
  SYSTEM_INFO si;
  GetSystemInfo(&si);
  return si.dwPageSize ? si.dwPageSize : 4096;
}
static void *h_exec_alloc(void *ctx, size_t size) {
  size_t pg = page();
  (void)ctx;
  size = (size + pg - 1) & ~(pg - 1);
  return VirtualAlloc(NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
}
static int h_exec_protect(void *ctx, void *p, size_t size, int mode) {
  DWORD old;
  size_t pg = page();
  (void)ctx;
  size = (size + pg - 1) & ~(pg - 1);
  if (!VirtualProtect(p, size, mode == RCH_PROT_RX ? PAGE_EXECUTE_READ : PAGE_READWRITE, &old)) return -1;
  if (mode == RCH_PROT_RX) FlushInstructionCache(GetCurrentProcess(), p, size);
  return 0;
}
static void h_exec_free(void *ctx, void *p, size_t size) {
  (void)ctx; (void)size;
  VirtualFree(p, 0, MEM_RELEASE);
}
static int h_register_unwind(void *ctx, void *code, size_t size, const void *info) {
  (void)ctx; (void)code; (void)size; (void)info;
  return 0;
}

typedef struct { void (*fn)(void *); void *arg; } spawn_t;
static DWORD WINAPI spawn_main(LPVOID p) {
  spawn_t s = *(spawn_t *)p;
  free(p);
  s.fn(s.arg);
  return 0;
}
static int h_thread_spawn(void *ctx, void (*fn)(void *), void *arg) {
  HANDLE h;
  spawn_t *s = malloc(sizeof *s);
  (void)ctx;
  if (!s) return -1;
  s->fn = fn;
  s->arg = arg;
  h = CreateThread(NULL, 0, spawn_main, s, 0, NULL);
  if (!h) { free(s); return -1; }
  CloseHandle(h);
  return 0;
}

static void *h_resolve(void *ctx, const char *name) {
  static const char *const mods[] = {NULL, "kernel32.dll", "ucrtbase.dll", "msvcrt.dll"};
  size_t i;
  (void)ctx;
  if (!strcmp(name, "memcpy")) return (void *)(uintptr_t)&memmove; /* spec: overlap-safe */
  if (!strcmp(name, "memset")) return (void *)(uintptr_t)&memset;
  for (i = 0; i < sizeof mods / sizeof mods[0]; i++) {
    HMODULE m = mods[i] ? GetModuleHandleA(mods[i]) : GetModuleHandleA(NULL);
    FARPROC f = m ? GetProcAddress(m, name) : NULL;
    if (f) return (void *)(uintptr_t)f;
  }
  return NULL;
}

static const rch_host_t default_host = {
    NULL, h_alloc, h_realloc, h_free, h_log, h_abort, h_exec_alloc, h_exec_protect,
    h_exec_free, h_register_unwind, h_thread_spawn, h_resolve};

const rch_host_t *rch_v1_host_default(void) { return &default_host; }
