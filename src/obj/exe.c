/* exe.c - executable image writers: ELF64 (ET_EXEC), PE32+ and DOS MZ.
 *
 * rch_exe_link() lays the allocatable sections of an object out at fixed
 * addresses, resolves symbols (undefined ones are imports on PE, errors on
 * ELF), applies the relocations and writes the image. A start stub is added
 * when the entry symbol is `main`. There is no dynamic linking on ELF and no
 * base relocation on PE (the image base is fixed).
 */
#include "obj.h"
#include <stdio.h>

#define PG 0x1000u
#define STUBSZ 128 /* entry stub area ahead of the import thunks */

/* allocation through the host table; the size lives in a 16-byte header */
static const rch_host_t *g_host;
static void *xcalloc(size_t n, size_t sz) {
  size_t tot = n * sz + 16;
  uint8_t *p = rch_host_alloc(g_host, tot, 16);
  if (!p) return NULL;
  memset(p, 0, tot);
  memcpy(p, &tot, sizeof tot);
  return p + 16;
}
static void xfree(void *q) {
  size_t tot;
  uint8_t *p = q;
  if (!p) return;
  p -= 16;
  memcpy(&tot, p, sizeof tot);
  rch_host_free(g_host, p, tot, 16);
}
static void sort_imps(void *base, size_t n, size_t sz, int (*cmp)(const void *, const void *)) {
  uint8_t *a = base, tmp[sizeof(void *) * 8 + 64];
  size_t i, j;
  for (i = 1; i < n; i++) {
    memcpy(tmp, a + i * sz, sz);
    for (j = i; j > 0 && cmp(a + (j - 1) * sz, tmp) > 0; j--) memcpy(a + j * sz, a + (j - 1) * sz, sz);
    memcpy(a + j * sz, tmp, sz);
  }
}

typedef struct {
  const rch_obj *o;
  int fmt;
  char *err; size_t errn;
  uint64_t base;
  uint64_t *addr;     /* per section address */
  uint8_t **img;      /* per section writable data (copy) */
  int *cls;           /* per section class, -1 = skipped */
  uint64_t *symaddr;
  uint8_t *symok;
  uint64_t *got;      /* per symbol GOT slot address, 0 = none */
} lk;

static int fail(lk *l, const char *fmt, const char *a) {
  if (l->err && l->errn) snprintf(l->err, l->errn, fmt, a ? a : "");
  return 0;
}

static uint64_t al_up(uint64_t v, uint64_t a) { return a > 1 ? (v + a - 1) / a * a : v; }

/* classes: 0 text, 1 read-only, 2 pdata, 3 writable data, 4 bss */
static int sec_class(const obj_sec *s) {
  switch (s->kind) {
    case SEC_NOTE_STACK: case SEC_DEBUG_LINE: case SEC_DEBUG_INFO: case SEC_DEBUG_ABBREV: case SEC_DEBUG_STR:
    case SEC_DEBUG_S: case SEC_DEBUG_T: case SEC_DRECTVE: return -1;
    case SEC_TLS_DATA: case SEC_TLS_BSS: return -2;
    case SEC_BSS: return 4;
    case SEC_PDATA: return 2;
    default: break;
  }
  if (!(s->flags & SECF_ALLOC) && s->kind == SEC_CUSTOM) return -1;
  if (s->flags & SECF_EXEC) return 0;
  if (s->flags & SECF_WRITE) return 3;
  return 1;
}

static void put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void put64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }
static void put16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }

/* tiny encoders for the AArch64 / RISC-V start-up stubs and relocations */
static uint8_t *a64_mov32(uint8_t *p, int rd, uint32_t v) {
  put32(p, 0xd2800000u | (v & 0xffffu) << 5 | (unsigned)rd);
  put32(p + 4, 0xf2a00000u | (v >> 16) << 5 | (unsigned)rd);
  return p + 8;
}
static uint8_t *w32p(uint8_t *p, uint32_t v) { put32(p, v); return p + 4; }
static uint32_t rv_i(uint32_t op, uint32_t f3, int rd, int rs1, int32_t imm) {
  return op | (uint32_t)rd << 7 | f3 << 12 | (uint32_t)rs1 << 15 | ((uint32_t)imm & 0xfffu) << 20;
}
static uint32_t rv_j(int rd, int64_t d) {
  uint32_t u = (uint32_t)d;
  return 0x6fu | (uint32_t)rd << 7 | ((u >> 20) & 1u) << 31 | ((u >> 1) & 0x3ffu) << 21 | ((u >> 11) & 1u) << 20 | ((u >> 12) & 0xffu) << 12;
}
static uint8_t *rv_li32(uint8_t *p, int rd, uint32_t v) {
  uint32_t hi = (v + 0x800u) >> 12;
  int32_t lo = (int32_t)(v - (hi << 12));
  put32(p, 0x37u | (uint32_t)rd << 7 | (hi & 0xfffffu) << 12);
  put32(p + 4, rv_i(0x13, 0, rd, rd, lo));
  return p + 8;
}

static int find_def(const rch_obj *o, const char *name, uint64_t *addr, lk *l) {
  size_t i;
  for (i = 0; i < o->nsyms; i++) {
    const obj_sym *s = &o->syms[i];
    if (s->sec >= 0 && s->bind != BIND_LOCAL && s->type != SYM_SECTION && !strcmp(s->name, name)) {
      *addr = l->addr[s->sec] + s->value;
      return 1;
    }
  }
  return 0;
}

/* ------------------------------------------------------------ imports (PE) */
static int is_rt(const char *n) { return !strcmp(n, "rt_write") || !strcmp(n, "rt_exit"); }

typedef struct { const char *dll; char dllbuf[64]; const char *name; size_t sym; } imp;

static const char *split_imp(const char *full, char *dll, size_t dn) {
  const char *bang = strchr(full, '!');
  if (!bang) { snprintf(dll, dn, "kernel32.dll"); return full; }
  snprintf(dll, dn, "%.*s", (int)(bang - full), full);
  return bang + 1;
}

static int cmp_imp(const void *a, const void *b) {
  const imp *x = a, *y = b;
  int c = strcmp(x->dll, y->dll);
  return c ? c : strcmp(x->name, y->name);
}

int rch_exe_link_elf_pe(const rch_obj *o, int fmt, const char *entry, rch_buf *out, char *err, size_t errn) {
  lk L, *l = &L;
  size_t i, k, nsec = o->nsecs;
  uint64_t cur, clsbase[5], clsend[5];
  uint64_t hdr_size;
  uint64_t text_stub_off = 0, text_end;
  uint8_t *stub = NULL; size_t stub_len = 0;
  imp *imps = NULL; size_t nimp = 0; char *dpool = NULL;
  uint64_t entry_addr = 0, got_base = 0, got_n = 0, idata_rva = 0, idata_size = 0, iat_rva = 0, iat_size = 0;
  uint8_t *idata = NULL;
  uint64_t idata_dirsz = 0;
  uint64_t thunk_base = 0;
  /* thread-local storage (ELF, variant II): the image is copied into a block in .bss at start-up */
  uint64_t *tlsoff = NULL, tls_filesz = 0, tls_memsz = 0, tls_align = 1, tls_tpoff = 0, tls_img_addr = 0, tls_blk = 0;
  uint8_t *tls_img = NULL;
  bool has_tls = false;
  int ok = 0;
  const int arch = o->arch;
  const bool np = arch != ARCH_X86_64;
  const char *entry_name = entry;
  bool want_main = false;
  uint64_t tmp;

  memset(l, 0, sizeof *l);
  g_host = o->host;
  l->o = o; l->fmt = fmt; l->err = err; l->errn = errn;
  l->base = fmt == 1 ? 0x140000000ull : 0x400000ull;
  l->addr = xcalloc(nsec + 1, 8);
  l->img = xcalloc(nsec + 1, sizeof(uint8_t *));
  l->cls = xcalloc(nsec + 1, sizeof(int));
  l->symaddr = xcalloc(o->nsyms + 1, 8);
  l->symok = xcalloc(o->nsyms + 1, 1);
  l->got = xcalloc(o->nsyms + 1, 8);
  if (!l->addr || !l->img || !l->cls || !l->symaddr || !l->symok || !l->got) { fail(l, "out of memory", NULL); goto done; }
  for (i = 0; i < nsec; i++) {
    l->cls[i] = sec_class(&o->secs[i]);
    if (l->cls[i] == -2) {
      if (fmt == 1) { fail(l, "thread-local sections cannot be linked into a PE executable", NULL); goto done; }
      l->cls[i] = -3; has_tls = true;
    }
    if (l->cls[i] >= 0 && o->secs[i].kind != SEC_BSS) {
      size_t n = o->secs[i].data.len;
      l->img[i] = xcalloc(n ? n : 1, 1);
      if (!l->img[i]) { fail(l, "out of memory", NULL); goto done; }
      if (n) memcpy(l->img[i], o->secs[i].data.data, n);
    }
  }

  if (has_tls) {
    uint64_t run = 0;
    int pass;
    tlsoff = xcalloc(nsec + 1, 8);
    if (!tlsoff) { fail(l, "out of memory", NULL); goto done; }
    for (pass = 0; pass < 2; pass++) {  /* initialised data first, then zero-initialised */
      for (i = 0; i < nsec; i++) {
        const obj_sec *sc = &o->secs[i];
        uint64_t a = sc->align ? sc->align : 1;
        if (l->cls[i] != -3 || (pass == 0) != (sc->kind == SEC_TLS_DATA)) continue;
        run = al_up(run, a);
        tlsoff[i] = run;
        run += sc->kind == SEC_TLS_DATA ? sc->data.len : sc->bss_size;
        if (a > tls_align) tls_align = a;
        if (pass == 0) tls_filesz = run;
      }
    }
    tls_memsz = run;
    tls_tpoff = al_up(tls_memsz, tls_align);
    tls_img = xcalloc(tls_filesz + 1, 1);
    if (!tls_img) { fail(l, "out of memory", NULL); goto done; }
    for (i = 0; i < nsec; i++) if (l->cls[i] == -3 && o->secs[i].kind == SEC_TLS_DATA && o->secs[i].data.len)
      memcpy(tls_img + tlsoff[i], o->secs[i].data.data, o->secs[i].data.len);
    for (i = 0; i < o->nrelocs; i++) if (l->cls[o->relocs[i].sec] == -3) { fail(l, "relocations inside thread-local data are not supported", NULL); goto done; }
  }

  /* imports / GOT demand */
  if (fmt == 1) {
    size_t cap = o->nsyms + 2;
    imps = xcalloc(cap, sizeof(imp));
    dpool = xcalloc(cap, 64); /* dll names live here: the imp records are sorted, so they must not point into themselves */
    if (!imps) { fail(l, "out of memory", NULL); goto done; }
    imps[nimp].dll = "kernel32.dll"; imps[nimp].name = "ExitProcess"; imps[nimp++].sym = (size_t)-1;
    for (i = 0; i < o->nsyms; i++) if (o->syms[i].sec < 0 && !strcmp(o->syms[i].name, "rt_write")) {
      imps[nimp].dll = "kernel32.dll"; imps[nimp].name = "GetStdHandle"; imps[nimp++].sym = (size_t)-2;
      imps[nimp].dll = "kernel32.dll"; imps[nimp].name = "WriteFile"; imps[nimp++].sym = (size_t)-2;
      break;
    }
    for (i = 0; i < o->nsyms; i++) {
      const obj_sym *s = &o->syms[i];
      uint64_t a;
      if (s->sec >= 0 || !s->name[0] || is_rt(s->name)) continue;
      /* defined elsewhere in the same object? (find_def needs addresses: decide by name only) */
      {
        size_t z; int def = 0;
        for (z = 0; z < o->nsyms; z++) if (o->syms[z].sec >= 0 && o->syms[z].bind != BIND_LOCAL && !strcmp(o->syms[z].name, s->name)) def = 1;
        if (def) continue;
      }
      (void)a;
      imps[nimp].name = split_imp(s->name, dpool + 64 * nimp, 64);
      imps[nimp].dll = dpool + 64 * nimp;
      imps[nimp++].sym = i;
    }
  }
  for (i = 0; i < o->nrelocs; i++) {
    const obj_reloc *r = &o->relocs[i];
    if (l->cls[r->sec] < 0) continue;
    if ((r->kind == RELOC_GOTPC32 || r->kind == RELOC_TLS_IE || r->kind == RELOC_GOT_PAGE21 || r->kind == RELOC_TLSIE_PAGE21) && !l->got[r->sym]) { l->got[r->sym] = 1; got_n++; }
  }

  /* entry */
  {
    uint64_t dummy = 0;
    (void)dummy;
    if (!entry_name) {
      size_t z; int has_start = 0;
      for (z = 0; z < o->nsyms; z++) if (o->syms[z].sec >= 0 && !strcmp(o->syms[z].name, "_start")) has_start = 1;
      entry_name = has_start ? "_start" : "main";
    }
    want_main = strcmp(entry_name, "_start") != 0 && strcmp(entry_name, "mainCRTStartup") != 0;
    if (!want_main) {
      size_t z; int has = 0;
      for (z = 0; z < o->nsyms; z++) if (o->syms[z].sec >= 0 && !strcmp(o->syms[z].name, entry_name)) has = 1;
      if (!has) { fail(l, "entry symbol '%s' is not defined", entry_name); goto done; }
    } else {
      size_t z; int has = 0;
      for (z = 0; z < o->nsyms; z++) if (o->syms[z].sec >= 0 && !strcmp(o->syms[z].name, entry_name)) has = 1;
      if (!has) { fail(l, "entry symbol '%s' is not defined", entry_name); goto done; }
    }
  }

  /* layout */
  hdr_size = fmt == 1 ? 0x400 : 64 + 56 * 5;
  /* stub and thunks are appended to the text class */
  stub_len = STUBSZ + nimp * 8 + 16 + 128; /* entry stub, import thunks, runtime helpers */
  stub = xcalloc(stub_len, 1);
  if (!stub) { fail(l, "out of memory", NULL); goto done; }

  cur = fmt == 1 ? PG : 0; /* PE: first section at RVA 0x1000; ELF: headers share the first page */
  if (fmt == 0) cur = hdr_size;
  for (k = 0; k < 5; k++) { clsbase[k] = 0; clsend[k] = 0; }
  for (k = 0; k < 5; k++) {
    uint64_t start;
    if (k == 4) { /* bss follows the writable data in the same segment */
      start = al_up(clsend[3] ? clsend[3] : cur, 16);
      clsbase[4] = start;
      for (i = 0; i < nsec; i++) if (l->cls[i] == 4) { start = al_up(start, o->secs[i].align ? o->secs[i].align : 1); l->addr[i] = l->base + start; start += o->secs[i].bss_size; }
      if (has_tls) {
        start = al_up(start, 64);
        tls_blk = l->base + start;
        start += tls_tpoff + 16; /* the block, then the thread control block (self pointer at tp) */
      }
      clsend[4] = start;
      break;
    }
    if (k == 0) start = cur;
    else start = al_up(clsend[k - 1] ? clsend[k - 1] : cur, PG);
    if (k == 3 && clsend[3] == 0) {}
    if (k > 0 && !clsend[k - 1]) start = al_up(cur, PG);
    clsbase[k] = start;
    for (i = 0; i < nsec; i++) if (l->cls[i] == (int)k) {
      start = al_up(start, o->secs[i].align ? o->secs[i].align : 1);
      l->addr[i] = l->base + start;
      start += o->secs[i].data.len;
    }
    if (k == 0) {
      start = al_up(start, 16);
      text_stub_off = start;
      start += stub_len;
    }
    if (k == 1) {
      start = al_up(start, 8);
      got_base = l->base + start;
      start += got_n * 8;
      if (has_tls) {
        start = al_up(start, tls_align);
        tls_img_addr = l->base + start;
        start += tls_filesz;
      }
    }
    clsend[k] = start;
    cur = start;
    if (k == 1 && fmt == 1) { /* keep pdata as its own section: next class starts on a page */ }
    if (k == 2 && fmt == 1) {
      /* import tables: .idata */
      size_t z, ndll = 0;
      uint64_t off;
      start = al_up(start, PG);
      sort_imps(imps, nimp, sizeof(imp), cmp_imp);
      for (z = 0; z < nimp; z++) if (!z || strcmp(imps[z].dll, imps[z - 1].dll)) ndll++;
      idata_dirsz = 20 * (ndll + 1);
      idata_size = idata_dirsz;
      off = idata_size;
      /* per DLL: ILT, IAT, then names; computed in the fill pass; reserve generously */
      {
        uint64_t total = off;
        for (z = 0; z < nimp; z++) total += 8 + 2 + strlen(imps[z].name) + 2 + 8;
        for (z = 0; z < nimp; z++) if (!z || strcmp(imps[z].dll, imps[z - 1].dll)) total += strlen(imps[z].dll) + 1 + 16;
        total += 16;
        idata_rva = start;
        idata = xcalloc((size_t)total + 16, 1);
        if (!idata) { fail(l, "out of memory", NULL); goto done; }
        idata_size = total;
        start += total;
      }
      clsend[2] = start;
      cur = start;
    }
  }
  /* class ordering note: for PE, class 2 holds pdata then idata is appended to it; split below */
  (void)thunk_base; (void)tmp; (void)text_end; (void)iat_size;

  /* IAT / ILT fill (PE) */
  if (fmt == 1) {
    size_t z, a, ndll = 0, d = 0;
    uint64_t off, strs;
    uint64_t *ilt_at = xcalloc(nimp + 1, 8), *iat_at = xcalloc(nimp + 1, 8);
    for (z = 0; z < nimp; z++) if (!z || strcmp(imps[z].dll, imps[z - 1].dll)) ndll++;
    off = 20 * (ndll + 1);
    iat_rva = idata_rva + off;
    for (z = 0; z < nimp;) {
      size_t end = z;
      while (end < nimp && !strcmp(imps[end].dll, imps[z].dll)) end++;
      for (a = z; a < end; a++) ilt_at[a] = off + (a - z) * 8;
      off += (end - z + 1) * 8;
      z = end;
    }
    for (z = 0; z < nimp;) {
      size_t end = z;
      while (end < nimp && !strcmp(imps[end].dll, imps[z].dll)) end++;
      for (a = z; a < end; a++) iat_at[a] = off + (a - z) * 8;
      off += (end - z + 1) * 8;
      z = end;
    }
    strs = off;
    for (z = 0; z < nimp;) {
      size_t end = z;
      uint64_t dn;
      while (end < nimp && !strcmp(imps[end].dll, imps[z].dll)) end++;
      dn = strs; strcpy((char *)idata + strs, imps[z].dll); strs += strlen(imps[z].dll) + 1;
      for (a = z; a < end; a++) {
        uint64_t hn = al_up(strs, 2);
        put16(idata + hn, 0);
        strcpy((char *)idata + hn + 2, imps[a].name);
        strs = hn + 2 + strlen(imps[a].name) + 1;
        put64(idata + ilt_at[a], idata_rva + hn);
        put64(idata + iat_at[a], idata_rva + hn);
      }
      put32(idata + 20 * d, (uint32_t)(idata_rva + ilt_at[z]));
      put32(idata + 20 * d + 12, (uint32_t)(idata_rva + dn));
      put32(idata + 20 * d + 16, (uint32_t)(idata_rva + iat_at[z]));
      d++;
      z = end;
    }
    iat_rva = idata_rva + iat_at[0];
    iat_size = 0;
    /* thunks: jmp [rip+iat] */
    {
      uint64_t sp = l->base + text_stub_off + STUBSZ;
      for (z = 0; z < nimp; z++) {
        uint8_t *t = stub + STUBSZ + z * 8;
        uint64_t slot = l->base + idata_rva + iat_at[z];
        int64_t rel = (int64_t)slot - (int64_t)(sp + z * 8 + 6);
        t[0] = 0xff; t[1] = 0x25; put32(t + 2, (uint32_t)rel);
        t[6] = 0xcc; t[7] = 0xcc;
        if (imps[z].sym < o->nsyms) { l->symaddr[imps[z].sym] = sp + z * 8; l->symok[imps[z].sym] = 1; }
      }
    }
    xfree(ilt_at); xfree(iat_at);
  }

  /* symbol addresses */
  for (i = 0; i < o->nsyms; i++) {
    const obj_sym *s = &o->syms[i];
    if (l->symok[i]) continue;
    if (s->sec >= 0 && l->cls[s->sec] == -3) { /* thread-local: offset from the thread pointer */
      if (arch == ARCH_AARCH64) l->symaddr[i] = al_up(16, tls_align) + tlsoff[s->sec] + s->value;   /* variant I: block follows the 16-byte TCB */
      else if (arch == ARCH_RISCV64) l->symaddr[i] = tlsoff[s->sec] + s->value;                        /* tp points at the block */
      else l->symaddr[i] = (uint64_t)((int64_t)(tlsoff[s->sec] + s->value) - (int64_t)tls_tpoff);
      l->symok[i] = 1;
    } else if (s->sec >= 0) {
      if (l->cls[s->sec] < 0) { l->symaddr[i] = s->value; l->symok[i] = 1; continue; }
      l->symaddr[i] = l->addr[s->sec] + s->value; l->symok[i] = 1;
    } else if (s->name[0]) {
      uint64_t a;
      if (is_rt(s->name)) { l->symaddr[i] = l->base + text_stub_off + STUBSZ + nimp * 8 + 16 + (!strcmp(s->name, "rt_exit") ? 96 : 0); l->symok[i] = 1; }
      else if (find_def(o, s->name, &a, l)) { l->symaddr[i] = a; l->symok[i] = 1; }
      else if (s->bind == BIND_WEAK) { l->symaddr[i] = 0; l->symok[i] = 1; }
    }
  }
  /* GOT slots */
  {
    uint64_t slot = got_base;
    for (i = 0; i < o->nsyms; i++) if (l->got[i]) {
      if (!l->symok[i]) { fail(l, "undefined symbol '%s'", o->syms[i].name); goto done; }
      l->got[i] = slot; slot += 8;
    }
  }

  /* entry stub */
  {
    uint64_t sa = l->base + text_stub_off, main_a = 0;
    uint8_t *p = stub;
    if (!find_def(o, entry_name, &main_a, l)) { fail(l, "entry symbol '%s' is not defined", entry_name); goto done; }
    if (!want_main) entry_addr = main_a;
    else if (fmt == 0 && arch == ARCH_AARCH64) {
      uint8_t *q = stub;
      if (has_tls) {
        q = a64_mov32(q, 0, (uint32_t)tls_img_addr); q = a64_mov32(q, 1, (uint32_t)tls_blk); q = a64_mov32(q, 2, (uint32_t)tls_filesz);
        q = w32p(q, 0xb4000000u | 5u << 5 | 2u);   /* cbz x2, done */
        q = w32p(q, 0x38401403u);                   /* ldrb w3, [x0], #1 */
        q = w32p(q, 0x38001423u);                   /* strb w3, [x1], #1 */
        q = w32p(q, 0xd1000442u);                   /* sub x2, x2, #1 */
        q = w32p(q, 0x14000000u | ((uint32_t)-4 & 0x3ffffffu));
        q = a64_mov32(q, 0, (uint32_t)(tls_blk - al_up(16, tls_align)));
        q = w32p(q, 0xd51bd040u);                   /* msr tpidr_el0, x0 */
      }
      q = w32p(q, 0xf94003e0u);                     /* ldr x0, [sp] */
      q = w32p(q, 0x910023e1u);                     /* add x1, sp, #8 */
      q = w32p(q, 0x94000000u | ((uint32_t)(((int64_t)main_a - (int64_t)(sa + (uint64_t)(q - stub))) >> 2) & 0x3ffffffu)); /* bl main */
      q = w32p(q, 0xd2800ba8u);                     /* mov x8, #93 */
      q = w32p(q, 0xd4000001u);                     /* svc #0 */
      entry_addr = sa;
    } else if (fmt == 0 && arch == ARCH_RISCV64) {
      uint8_t *q = stub;
      if (has_tls) {
        q = rv_li32(q, 10, (uint32_t)tls_img_addr); q = rv_li32(q, 11, (uint32_t)tls_blk); q = rv_li32(q, 12, (uint32_t)tls_filesz);
        { uint32_t off = 28; /* beqz a2, +28 */
          q = w32p(q, 0x63u | 12u << 15 | ((off >> 12) & 1u) << 31 | ((off >> 5) & 0x3fu) << 25 | ((off >> 1) & 0xfu) << 8 | ((off >> 11) & 1u) << 7); }
        q = w32p(q, rv_i(0x03, 4, 13, 10, 0));      /* lbu a3, 0(a0) */
        q = w32p(q, 0x23u | 11u << 15 | 13u << 20); /* sb a3, 0(a1) */
        q = w32p(q, rv_i(0x13, 0, 10, 10, 1));
        q = w32p(q, rv_i(0x13, 0, 11, 11, 1));
        q = w32p(q, rv_i(0x13, 0, 12, 12, -1));
        q = w32p(q, rv_j(0, -24));
        q = rv_li32(q, 4, (uint32_t)tls_blk);       /* tp */
      }
      q = w32p(q, rv_i(0x03, 3, 10, 2, 0));         /* ld a0, 0(sp) */
      q = w32p(q, rv_i(0x13, 0, 11, 2, 8));         /* addi a1, sp, 8 */
      q = w32p(q, rv_j(1, (int64_t)main_a - (int64_t)(sa + (uint64_t)(q - stub)))); /* jal ra, main */
      q = w32p(q, 0x05d00893u);                     /* li a7, 93 */
      q = w32p(q, 0x00000073u);                     /* ecall */
      entry_addr = sa;
    } else if (fmt == 0) {
      /* xor ebp,ebp; mov rdi,[rsp]; lea rsi,[rsp+8]; call main; mov edi,eax; mov eax,60; syscall */
      static const uint8_t pre[] = {0x31, 0xed, 0x48, 0x8b, 0x3c, 0x24, 0x48, 0x8d, 0x74, 0x24, 0x08};
      if (has_tls) {
        /* copy .tdata into the block, store the self pointer at tp, arch_prctl(ARCH_SET_FS, tp) */
        *p++ = 0xbe; put32(p, (uint32_t)tls_img_addr); p += 4;                 /* mov esi, image */
        *p++ = 0xbf; put32(p, (uint32_t)tls_blk); p += 4;                      /* mov edi, block */
        *p++ = 0xb9; put32(p, (uint32_t)tls_filesz); p += 4;                   /* mov ecx, filesz */
        *p++ = 0xf3; *p++ = 0xa4;                                              /* rep movsb */
        *p++ = 0xb8; put32(p, (uint32_t)(tls_blk + tls_tpoff)); p += 4;        /* mov eax, tp */
        *p++ = 0x48; *p++ = 0x89; *p++ = 0x00;                                 /* mov [rax], rax */
        *p++ = 0x48; *p++ = 0x89; *p++ = 0xc6;                                 /* mov rsi, rax */
        *p++ = 0xbf; put32(p, 0x1002); p += 4;                                 /* mov edi, ARCH_SET_FS */
        *p++ = 0xb8; put32(p, 158); p += 4;                                    /* mov eax, arch_prctl */
        *p++ = 0x0f; *p++ = 0x05;                                              /* syscall */
      }
      memcpy(p, pre, sizeof pre); p += sizeof pre;
      *p++ = 0xe8; put32(p, (uint32_t)(int64_t)(main_a - (sa + (uint64_t)(p - stub) + 4))); p += 4;
      *p++ = 0x89; *p++ = 0xc7; *p++ = 0xb8; put32(p, 60); p += 4; *p++ = 0x0f; *p++ = 0x05;
      entry_addr = sa;
    } else {
      /* sub rsp,40; call main; mov ecx,eax; call ExitProcess thunk; int3 */
      size_t z; uint64_t exit_a = 0;
      for (z = 0; z < nimp; z++) if (imps[z].sym == (size_t)-1) exit_a = l->base + text_stub_off + STUBSZ + z * 8;
      *p++ = 0x48; *p++ = 0x83; *p++ = 0xec; *p++ = 0x28;
      *p++ = 0xe8; put32(p, (uint32_t)(int64_t)(main_a - (sa + (uint64_t)(p - stub) + 4))); p += 4;
      *p++ = 0x89; *p++ = 0xc1;
      *p++ = 0xe8; put32(p, (uint32_t)(int64_t)(exit_a - (sa + (uint64_t)(p - stub) + 4))); p += 4;
      *p++ = 0xcc;
      entry_addr = sa;
    }
  }

  /* runtime helpers rt_write(fd, buf, len) -> bytes written and rt_exit(code) */
  {
    uint8_t *rw = stub + STUBSZ + nimp * 8 + 16, *re = rw + 96;
    uint64_t rwa = l->base + text_stub_off + STUBSZ + nimp * 8 + 16;
    if (fmt == 0 && arch == ARCH_AARCH64) {
      put32(rw, 0xd2800808u); put32(rw + 4, 0xd4000001u); put32(rw + 8, 0xd65f03c0u);   /* mov x8,#64; svc; ret */
      put32(re, 0xd2800ba8u); put32(re + 4, 0xd4000001u);                                /* mov x8,#93; svc */
    } else if (fmt == 0 && arch == ARCH_RISCV64) {
      put32(rw, 0x04000893u); put32(rw + 4, 0x00000073u); put32(rw + 8, 0x00008067u);   /* li a7,64; ecall; ret */
      put32(re, 0x05d00893u); put32(re + 4, 0x00000073u);                                /* li a7,93; ecall */
    } else if (fmt == 0) {
      static const uint8_t w[] = {0xb8, 1, 0, 0, 0, 0x0f, 0x05, 0xc3};   /* mov eax,1; syscall; ret */
      static const uint8_t x[] = {0xb8, 60, 0, 0, 0, 0x0f, 0x05};        /* mov eax,60; syscall */
      memcpy(rw, w, sizeof w); memcpy(re, x, sizeof x);
    } else {
      static const uint8_t pre[] = {0x48, 0x83, 0xec, 0x48,              /* sub rsp,72 */
                                    0x48, 0x89, 0x54, 0x24, 0x30,        /* mov [rsp+48],rdx */
                                    0x4c, 0x89, 0x44, 0x24, 0x38,        /* mov [rsp+56],r8 */
                                    0xb8, 0xf5, 0xff, 0xff, 0xff,        /* mov eax,-11 */
                                    0x83, 0xf9, 0x01, 0x74, 0x05,        /* cmp ecx,1; je +5 */
                                    0xb8, 0xf4, 0xff, 0xff, 0xff,        /* mov eax,-12 */
                                    0x89, 0xc1};                         /* mov ecx,eax */
      static const uint8_t mid[] = {0x48, 0x89, 0xc1,                    /* mov rcx,rax */
                                    0x48, 0x8b, 0x54, 0x24, 0x30,        /* mov rdx,[rsp+48] */
                                    0x4c, 0x8b, 0x44, 0x24, 0x38,        /* mov r8,[rsp+56] */
                                    0x4c, 0x8d, 0x4c, 0x24, 0x28,        /* lea r9,[rsp+40] */
                                    0x48, 0xc7, 0x44, 0x24, 0x20, 0, 0, 0, 0}; /* mov qword [rsp+32],0 */
      static const uint8_t post[] = {0x8b, 0x44, 0x24, 0x28,             /* mov eax,[rsp+40] */
                                     0x48, 0x83, 0xc4, 0x48, 0xc3};      /* add rsp,72; ret */
      uint64_t gsh = 0, wf = 0, ex = 0;
      size_t z, n = 0;
      for (z = 0; z < nimp; z++) {
        uint64_t ta = l->base + text_stub_off + STUBSZ + z * 8;
        if (!strcmp(imps[z].name, "GetStdHandle")) gsh = ta;
        else if (!strcmp(imps[z].name, "WriteFile")) wf = ta;
        else if (imps[z].sym == (size_t)-1) ex = ta;
      }
      if (gsh) {
        memcpy(rw + n, pre, sizeof pre); n += sizeof pre;
        rw[n++] = 0xe8; put32(rw + n, (uint32_t)(int64_t)(gsh - (rwa + n + 4))); n += 4;
        memcpy(rw + n, mid, sizeof mid); n += sizeof mid;
        rw[n++] = 0xe8; put32(rw + n, (uint32_t)(int64_t)(wf - (rwa + n + 4))); n += 4;
        memcpy(rw + n, post, sizeof post);
      }
      re[0] = 0xe9; put32(re + 1, (uint32_t)(int64_t)(ex - (rwa + 96 + 5))); /* jmp ExitProcess */
    }
  }

  /* relocations */
  for (i = 0; i < o->nrelocs; i++) {
    const obj_reloc *r = &o->relocs[i];
    int64_t v;
    uint8_t *p;
    uint64_t P, S;
    size_t n = r->kind == RELOC_ABS64 ? 8 : 4;
    if (l->cls[r->sec] < 0) continue;
    if (!l->img[r->sec] || r->off + n > o->secs[r->sec].data.len) { fail(l, "relocation outside its section", NULL); goto done; }
    if (!l->symok[r->sym]) { fail(l, "undefined symbol '%s'", o->syms[r->sym].name); goto done; }
    p = l->img[r->sec] + r->off;
    P = l->addr[r->sec] + r->off;
    S = l->symaddr[r->sym];
    if (np) {
      uint32_t w;
      uint64_t T = S + (uint64_t)r->addend, G = l->got[r->sym];
      bool hi_got = r->kind == RELOC_GOT_PAGE21 || r->kind == RELOC_TLSIE_PAGE21;
      switch (r->kind) {
        case RELOC_ABS64: put64(p, T); continue;
        case RELOC_ABS32: if ((int64_t)T < 0 || (int64_t)T > 0xffffffffll) { fail(l, "32-bit absolute relocation out of range", NULL); goto done; } put32(p, (uint32_t)T); continue;
        case RELOC_PC32: put32(p, (uint32_t)(int32_t)(int64_t)(T - P)); continue;
        default: break;
      }
      memcpy(&w, p, 4);
      if (arch == ARCH_AARCH64) {
        int64_t d;
        switch (r->kind) {
          case RELOC_CALL:
            d = (int64_t)(T - P);
            if (d < -(1ll << 27) || d >= (1ll << 27)) { fail(l, "call target out of range", NULL); goto done; }
            w |= ((uint32_t)(d >> 2)) & 0x3ffffffu; break;
          case RELOC_PAGE21: case RELOC_GOT_PAGE21: case RELOC_TLSIE_PAGE21: {
            uint64_t A = hi_got ? G : T;
            d = (int64_t)(A >> 12) - (int64_t)(P >> 12);
            w |= ((uint32_t)d & 3u) << 29 | (((uint32_t)(d >> 2)) & 0x7ffffu) << 5; break;
          }
          case RELOC_PAGEOFF12: w |= (uint32_t)(T & 0xfffu) << 10; break;
          case RELOC_GOT_LO12: case RELOC_TLSIE_LO12: w |= (uint32_t)((G & 0xfffu) >> 3) << 10; break;
          default: fail(l, "unsupported relocation kind in an executable", NULL); goto done;
        }
        put32(p, w);
        continue;
      }
      /* RISC-V */
      switch (r->kind) {
        case RELOC_CALL: {
          uint32_t w2;
          int64_t d = (int64_t)(T - P);
          uint32_t hi = (uint32_t)((d + 0x800) >> 12) & 0xfffffu, lo = (uint32_t)d & 0xfffu;
          if (r->off + 8 > o->secs[r->sec].data.len) { fail(l, "relocation outside its section", NULL); goto done; }
          memcpy(&w2, p + 4, 4);
          put32(p, (w & 0xfffu) | hi << 12);
          put32(p + 4, (w2 & 0xfffffu) | lo << 20);
          continue;
        }
        case RELOC_PAGE21: case RELOC_GOT_PAGE21: case RELOC_TLSIE_PAGE21: {
          int64_t d = (int64_t)((hi_got ? G : T) - P);
          put32(p, (w & 0xfffu) | (((uint32_t)((d + 0x800) >> 12)) & 0xfffffu) << 12);
          continue;
        }
        case RELOC_PAGEOFF12: case RELOC_GOT_LO12: case RELOC_TLSIE_LO12: {
          /* the symbol is a label at the matching auipc: find that auipc's relocation */
          size_t z;
          const obj_reloc *h = NULL;
          uint64_t Ph = P, Th;
          for (z = 0; z < o->nrelocs; z++) {
            const obj_reloc *q = &o->relocs[z];
            if (q->sec == r->sec && q->off == o->syms[r->sym].value && (q->kind == RELOC_PAGE21 || q->kind == RELOC_GOT_PAGE21 || q->kind == RELOC_TLSIE_PAGE21)) { h = q; break; }
          }
          if (!h || !l->symok[h->sym]) { fail(l, "low-part relocation without its high part", NULL); goto done; }
          Ph = l->addr[h->sec] + h->off;
          Th = h->kind == RELOC_PAGE21 ? l->symaddr[h->sym] + (uint64_t)h->addend : l->got[h->sym];
          put32(p, (w & 0xfffffu) | (uint32_t)((Th - Ph) & 0xfffu) << 20);
          continue;
        }
        default: fail(l, "unsupported relocation kind in an executable", NULL); goto done;
      }
    }
    switch (r->kind) {
      case RELOC_PC32: case RELOC_CALL: v = (int64_t)(S + (uint64_t)r->addend - P); break;
      case RELOC_GOTPC32: case RELOC_TLS_IE: v = (int64_t)(l->got[r->sym] + (uint64_t)r->addend - P); break;
      case RELOC_ABS64: put64(p, S + (uint64_t)r->addend); continue;
      case RELOC_ABS32: v = (int64_t)(S + (uint64_t)r->addend); if (v < 0 || v > 0xffffffffll) { fail(l, "32-bit absolute relocation out of range", NULL); goto done; } put32(p, (uint32_t)v); continue;
      case RELOC_ADDR32NB: v = (int64_t)(S + (uint64_t)r->addend - l->base); break;
      default: fail(l, "unsupported relocation kind in an executable", NULL); goto done;
    }
    if (v < -0x80000000ll || v > 0x7fffffffll) { fail(l, "relocation overflow", NULL); goto done; }
    put32(p, (uint32_t)(int32_t)v);
  }

  /* ----------------------------------------------------------- write */
  {
    uint64_t total;
    uint8_t *im;
    size_t z;
    uint64_t seg_foff[6], seg_fsz[6], seg_va[6], seg_msz[6];
    int nseg = 0, segfl[6];
    uint64_t pdata_rva = 0, pdata_size = 0;
    /* image bytes by class start */
    total = al_up(clsend[3] ? clsend[3] : (clsend[2] ? clsend[2] : clsend[1]), PG);
    (void)total;
    /* build a flat memory image from RVA 0 .. end of data (bss excluded) */
    {
      uint64_t memend = clsend[3] ? clsend[3] : (clsend[2] ? clsend[2] : clsend[1] ? clsend[1] : clsend[0]);
      uint64_t fileend;
      im = xcalloc((size_t)memend + 16, 1);
      if (!im) { fail(l, "out of memory", NULL); goto done; }
      for (i = 0; i < nsec; i++) if (l->cls[i] >= 0 && l->cls[i] != 4 && o->secs[i].data.len)
        memcpy(im + (l->addr[i] - l->base), l->img[i], o->secs[i].data.len);
      memcpy(im + text_stub_off, stub, stub_len);
      for (i = 0; i < o->nsyms; i++) if (l->got[i]) put64(im + (l->got[i] - l->base), l->symaddr[i]);
      if (has_tls && tls_filesz) memcpy(im + (tls_img_addr - l->base), tls_img, (size_t)tls_filesz);
      if (idata) memcpy(im + idata_rva, idata, (size_t)idata_size);

      if (fmt == 0) {
        /* ELF: file offset == RVA; segments: text (with headers), rodata, data */
        uint64_t seg_end[3];
        uint64_t e0 = clsend[0], e1 = clsend[1] > clsend[0] ? clsend[1] : 0;
        uint64_t s1 = clsbase[1], s3 = clsbase[3];
        (void)seg_end;
        nseg = 0;
        seg_va[nseg] = l->base; seg_foff[nseg] = 0; seg_fsz[nseg] = seg_msz[nseg] = e0; segfl[nseg++] = 5;
        if (e1 && clsend[1] > s1) { seg_va[nseg] = l->base + s1; seg_foff[nseg] = s1; seg_fsz[nseg] = seg_msz[nseg] = clsend[1] - s1; segfl[nseg++] = 4; }
        {
          uint64_t fsz = clsend[3] > s3 ? clsend[3] - s3 : 0;
          uint64_t msz = (clsend[4] > clsend[3] ? clsend[4] : clsend[3]);
          msz = msz > s3 ? msz - s3 : 0;
          if (msz) { seg_va[nseg] = l->base + s3; seg_foff[nseg] = s3; seg_fsz[nseg] = fsz; seg_msz[nseg] = msz; segfl[nseg++] = 6; }
        }
        fileend = seg_foff[nseg - 1] + seg_fsz[nseg - 1];
        if (fileend > memend) fileend = memend;
        rch_buf_zero(out, (size_t)fileend);
        memcpy(out->data, im, (size_t)fileend);
        {
          uint8_t *h = out->data;
          memset(h, 0, 64 + 56 * (size_t)(nseg + 2));
          h[0] = 0x7f; h[1] = 'E'; h[2] = 'L'; h[3] = 'F'; h[4] = 2; h[5] = 1; h[6] = 1;
          put16(h + 16, 2); put16(h + 18, arch == ARCH_AARCH64 ? 183 : arch == ARCH_RISCV64 ? 243 : 62); put32(h + 20, 1);
          if (arch == ARCH_RISCV64) put32(h + 48, 4);
          put64(h + 24, entry_addr); put64(h + 32, 64); put64(h + 40, 0);
          put16(h + 52, 64); put16(h + 54, 56); put16(h + 56, (uint32_t)(nseg + 1 + (has_tls ? 1 : 0))); put16(h + 58, 64);
          for (z = 0; (int)z < nseg; z++) {
            uint8_t *ph = h + 64 + 56 * z;
            put32(ph, 1); put32(ph + 4, (uint32_t)segfl[z]);
            put64(ph + 8, seg_foff[z]); put64(ph + 16, seg_va[z]); put64(ph + 24, seg_va[z]);
            put64(ph + 32, seg_fsz[z]); put64(ph + 40, seg_msz[z]); put64(ph + 48, PG);
          }
          {
            uint8_t *ph = h + 64 + 56 * (size_t)nseg; /* PT_GNU_STACK: non-executable stack */
            put32(ph, 0x6474e551u); put32(ph + 4, 6); put64(ph + 48, 16);
          }
          if (has_tls) { /* PT_TLS */
            uint8_t *ph = h + 64 + 56 * (size_t)(nseg + 1);
            put32(ph, 7); put32(ph + 4, 4);
            put64(ph + 8, tls_img_addr - l->base); put64(ph + 16, tls_img_addr); put64(ph + 24, tls_img_addr);
            put64(ph + 32, tls_filesz); put64(ph + 40, tls_memsz); put64(ph + 48, tls_align);
          }
        }
        /* The headers live in the first page, ahead of the text. */
      } else {
        /* PE32+ */
        struct { const char *nm; int cls; uint32_t ch; } pes[5] = {
          {".text", 0, 0x60000020}, {".rdata", 1, 0x40000040}, {".pdata", 2, 0x40000040}, {".data", 3, 0xC0000040}, {".bss", 4, 0xC0000080}};
        uint32_t nsc = 0, rawoff = 0x400, hsz;
        uint64_t va[8], vsz[8], raw[8], rsz[8];
        const char *snm[8]; uint32_t sch[8];
        uint64_t image_end;
        int has_pd = 0;
        for (i = 0; i < nsec; i++) if (l->cls[i] == 2) has_pd = 1;
        /* sections: text, rdata, [pdata+idata], data(+bss). idata is merged into the pdata-class section;
           when there is no pdata it forms an .idata section of its own. */
        for (z = 0; z < 4; z++) {
          uint64_t b, e;
          if (z == 2) {
            b = clsbase[2]; e = clsend[2];
          } else { b = clsbase[z]; e = clsend[z]; }
          if (z == 3) e = clsend[4] > clsend[3] ? clsend[4] : clsend[3];
          if (e <= b) continue;
          if (z == 2 && has_pd && idata) {
            /* .pdata proper, then the import tables as their own section */
            uint64_t pend = b;
            for (i = 0; i < nsec; i++) if (l->cls[i] == 2 && l->addr[i] - l->base + o->secs[i].data.len > pend) pend = l->addr[i] - l->base + o->secs[i].data.len;
            va[nsc] = b; vsz[nsc] = pend - b; rsz[nsc] = al_up(pend - b, 0x200);
            snm[nsc] = ".pdata"; sch[nsc] = pes[2].ch; nsc++;
            b = idata_rva;
            va[nsc] = b; vsz[nsc] = e - b; rsz[nsc] = al_up(e - b, 0x200);
            snm[nsc] = ".idata"; sch[nsc] = pes[2].ch; nsc++;
            continue;
          }
          va[nsc] = b; vsz[nsc] = e - b;
          if (z == 3) { rsz[nsc] = clsend[3] > b ? al_up(clsend[3] - b, 0x200) : 0; }
          else rsz[nsc] = al_up(e - b, 0x200);
          snm[nsc] = pes[z].nm; sch[nsc] = pes[z].ch;
          if (z == 2 && !has_pd) snm[nsc] = ".idata";
          nsc++;
        }
        (void)has_pd; (void)pdata_rva; (void)pdata_size;
        for (z = 0; z < nsc; z++) { raw[z] = rsz[z] ? rawoff : 0; rawoff += (uint32_t)rsz[z]; }
        image_end = va[nsc - 1] + al_up(vsz[nsc - 1], PG);
        hsz = 0x400;
        rch_buf_zero(out, rawoff);
        {
          uint8_t *h = out->data;
          static const uint8_t dosstub[] = {0x0e, 0x1f, 0xba, 0x0e, 0x00, 0xb4, 0x09, 0xcd, 0x21, 0xb8, 0x01, 0x4c, 0xcd, 0x21};
          static const char msg[] = "This program cannot be run in DOS mode.\r\r\n$";
          uint8_t *pe, *opt;
          h[0] = 'M'; h[1] = 'Z'; put16(h + 2, 0x90); put16(h + 4, 3); put16(h + 8, 4); put16(h + 12, 0xffff); put16(h + 16, 0xb8);
          put16(h + 24, 0x40); put32(h + 0x3c, 0x80);
          memcpy(h + 0x40, dosstub, sizeof dosstub); memcpy(h + 0x4e, msg, sizeof msg);
          pe = h + 0x80;
          memcpy(pe, "PE\0\0", 4);
          put16(pe + 4, 0x8664); put16(pe + 6, nsc); put16(pe + 20, 240);
          put16(pe + 22, 0x0022 | 0x0001); /* executable, large address aware, relocs stripped */
          opt = pe + 24;
          put16(opt, 0x20b); opt[2] = 14;
          { uint64_t tsz = 0, isz = 0, usz = 0; for (z = 0; z < nsc; z++) { if (sch[z] & 0x20) tsz += rsz[z]; else if (sch[z] & 0x40) isz += rsz[z]; else usz += vsz[z]; } put32(opt + 4, (uint32_t)tsz); put32(opt + 8, (uint32_t)isz); put32(opt + 12, (uint32_t)usz); }
          put32(opt + 16, (uint32_t)(entry_addr - l->base)); put32(opt + 20, (uint32_t)va[0]);
          put64(opt + 24, l->base); put32(opt + 32, PG); put32(opt + 36, 0x200);
          put16(opt + 40, 6); put16(opt + 48, 6); /* OS and subsystem version 6.0 */
          put32(opt + 56, (uint32_t)image_end); put32(opt + 60, hsz);
          put16(opt + 68, 3); /* console */
          put16(opt + 70, 0); /* fixed base: no dynamic-base flag */
          put64(opt + 72, 0x100000); put64(opt + 80, 0x1000); put64(opt + 88, 0x100000); put64(opt + 96, 0x1000);
          put32(opt + 108, 16);
          if (idata) { put32(opt + 112 + 8, (uint32_t)idata_rva); put32(opt + 112 + 12, (uint32_t)idata_dirsz); }
          if (has_pd) {
            uint64_t pb = 0, pe_ = 0; int firstp = 1;
            for (i = 0; i < nsec; i++) if (l->cls[i] == 2) {
              uint64_t a = l->addr[i] - l->base, b2 = a + o->secs[i].data.len;
              if (firstp || a < pb) pb = a;
              if (firstp || b2 > pe_) pe_ = b2;
              firstp = 0;
            }
            put32(opt + 112 + 24, (uint32_t)pb); put32(opt + 112 + 28, (uint32_t)(pe_ - pb));
          }
          if (idata) { put32(opt + 112 + 96, (uint32_t)iat_rva); put32(opt + 112 + 100, 8 * (uint32_t)(nimp + 1)); }
          {
            uint8_t *sh = pe + 24 + 240;
            for (z = 0; z < nsc; z++, sh += 40) {
              memset(sh, 0, 40); strncpy((char *)sh, snm[z], 8);
              put32(sh + 8, (uint32_t)vsz[z]); put32(sh + 12, (uint32_t)va[z]);
              put32(sh + 16, (uint32_t)rsz[z]); put32(sh + 20, (uint32_t)raw[z]);
              put32(sh + 36, sch[z]);
            }
          }
          for (z = 0; z < nsc; z++) if (rsz[z]) {
            uint64_t cp = rsz[z];
            if (va[z] + cp > memend) cp = memend > va[z] ? memend - va[z] : 0;
            memcpy(out->data + raw[z], im + va[z], (size_t)cp);
          }
          h = out->data; (void)h;
        }
      }
      xfree(im);
    }
  }
  ok = 1;
done:
  if (l->img) for (i = 0; i < nsec; i++) xfree(l->img[i]);
  xfree(l->addr); xfree(l->img); xfree(l->cls); xfree(l->symaddr); xfree(l->symok); xfree(l->got);
  xfree(stub); xfree(imps); xfree(dpool); xfree(idata); xfree(tlsoff); xfree(tls_img);
  return ok;
}

/* A DOS MZ executable. The IR targets 64-bit x86, which real mode cannot run,
 * so the program is a small 16-bit stub that reports this and exits with
 * status 1. It is a valid MZ image (the same container PE files start with). */
bool rch_exe_write_mz(rch_buf *out) {
  static const char msg[] = "This is a 64-bit Raicho image and cannot run under DOS.\r\n$";
  uint8_t code[128];
  size_t n = 0, hdr = 32, total, para;
  uint8_t *h;
  code[n++] = 0x0e; code[n++] = 0x1f;                       /* push cs; pop ds */
  code[n++] = 0xba; code[n++] = 0; code[n++] = 0;           /* mov dx, msg (patched) */
  code[n++] = 0xb4; code[n++] = 0x09; code[n++] = 0xcd; code[n++] = 0x21; /* mov ah,9; int 21h */
  code[n++] = 0xb8; code[n++] = 0x01; code[n++] = 0x4c; code[n++] = 0xcd; code[n++] = 0x21; /* mov ax,4c01h; int 21h */
  put16(code + 3, (uint32_t)n);
  memcpy(code + n, msg, sizeof msg); n += sizeof msg - 1;
  total = hdr + n;
  para = (total - hdr + 15) / 16;
  rch_buf_zero(out, total);
  h = out->data;
  h[0] = 'M'; h[1] = 'Z';
  put16(h + 2, (uint32_t)(total % 512)); put16(h + 4, (uint32_t)((total + 511) / 512));
  put16(h + 8, (uint32_t)(hdr / 16)); put16(h + 10, 0x20); put16(h + 12, 0xffff);
  put16(h + 14, (uint32_t)para); put16(h + 16, 0x100); put16(h + 24, (uint32_t)hdr);
  memcpy(h + hdr, code, n);
  return !out->failed;
}
