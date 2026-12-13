/* macho_exe.c - links one object into a macOS executable (MH_EXECUTE) for x86-64 or arm64.
 *
 * The image is position independent (MH_PIE): absolute pointers in data are listed in the rebase
 * information. It loads libSystem through dyld but binds nothing: the only external symbols that
 * resolve are the runtime helpers rt_write / rt_exit (raw BSD system calls). GOT references to
 * symbols defined in the image are relaxed (mov -> lea, ldr -> add). The file carries an ad-hoc
 * code signature (SHA-256 page hashes), which arm64 macOS requires.
 */
#include <stdio.h>
#include <stdlib.h>
#include "obj.h"

#define PAGE 0x4000u
#define BASE 0x100000000ull

/* ------------------------------------------------------------ SHA-256 */
typedef struct { uint32_t h[8]; } sha_t;
static const uint32_t K256[64] = {
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
  0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,
  0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
  0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
static void sha_block(sha_t *s, const uint8_t *p) {
  uint32_t w[64], a, b, c, d, e, f, g, h, i;
  for (i = 0; i < 16; i++) w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
  for (i = 16; i < 64; i++) {
    uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
    uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  a = s->h[0]; b = s->h[1]; c = s->h[2]; d = s->h[3]; e = s->h[4]; f = s->h[5]; g = s->h[6]; h = s->h[7];
  for (i = 0; i < 64; i++) {
    uint32_t t1 = h + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
    uint32_t t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
    h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
  }
  s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d; s->h[4] += e; s->h[5] += f; s->h[6] += g; s->h[7] += h;
}
static void sha256(const uint8_t *m, size_t n, uint8_t out[32]) {
  sha_t s = {{0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19}};
  uint8_t tail[128];
  size_t full = n / 64, rem = n % 64, i, tl;
  uint64_t bits = (uint64_t)n * 8;
  for (i = 0; i < full; i++) sha_block(&s, m + 64 * i);
  memset(tail, 0, sizeof tail);
  memcpy(tail, m + 64 * full, rem);
  tail[rem] = 0x80;
  tl = rem < 56 ? 64 : 128;
  for (i = 0; i < 8; i++) tail[tl - 1 - i] = (uint8_t)(bits >> (8 * i));
  for (i = 0; i < tl; i += 64) sha_block(&s, tail + i);
  for (i = 0; i < 8; i++) { out[4 * i] = (uint8_t)(s.h[i] >> 24); out[4 * i + 1] = (uint8_t)(s.h[i] >> 16); out[4 * i + 2] = (uint8_t)(s.h[i] >> 8); out[4 * i + 3] = (uint8_t)s.h[i]; }
}

/* ------------------------------------------------------------ helpers */
static uint64_t al_up(uint64_t v, uint64_t a) { return a > 1 ? (v + a - 1) / a * a : v; }
static void p32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void p64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }
static void be32(rch_buf *b, uint32_t v) { rch_buf_u8(b, v >> 24); rch_buf_u8(b, v >> 16); rch_buf_u8(b, v >> 8); rch_buf_u8(b, v); }
static void be64(rch_buf *b, uint64_t v) { be32(b, (uint32_t)(v >> 32)); be32(b, (uint32_t)v); }
static void name16(rch_buf *b, const char *s) { char t[16] = {0}; strncpy(t, s, 16); rch_buf_put(b, t, 16); }
static void uleb(rch_buf *b, uint64_t v) { rch_buf_uleb(b, v); }
static uint32_t lg2(uint32_t a) { uint32_t l = 0; while ((1u << l) < a && l < 14) l++; return l; }

static int fail(char *err, size_t n, const char *fmt, const char *a) {
  if (err && n) snprintf(err, n, fmt, a ? a : "");
  return 0;
}

/* section classes: 0 text, 1 read-only, 2 writable data, 3 zero-initialised, -1 skipped */
static int sec_class(const obj_sec *s) {
  switch (s->kind) {
    case SEC_BSS: return 3;
    case SEC_TEXT: return 0;
    case SEC_RODATA: return 1;
    case SEC_DATA: return 2;
    case SEC_CUSTOM:
      if (!(s->flags & SECF_ALLOC)) return -1;
      return (s->flags & SECF_EXEC) ? 0 : (s->flags & SECF_WRITE) ? 2 : 1;
    default: return -1;
  }
}

typedef struct { size_t sec; uint64_t off; } rebase_t;

int rch_exe_link_macho(const rch_obj *o, const char *entry, rch_buf *out, char *err, size_t errn) {
  const bool a64 = o->arch == ARCH_AARCH64;
  size_t i, k, nsec = o->nsecs, nrb = 0;
  int *cls = NULL, ok = 0;
  uint64_t *addr = NULL, *symaddr = NULL;
  uint8_t **img = NULL, *symok = NULL, *helpers = NULL;
  rebase_t *rb = NULL;
  uint64_t text_end, data_start, data_end, bss_end, hlp_base = 0, wr_addr = 0, ex_addr = 0, le_vm;
  uint64_t entry_addr = 0, text_seg_size, data_seg_off, data_seg_size, data_seg_vm, link_off;
  size_t hlp_len = 0, nsect_text = 0, nsect_data = 0;
  rch_buf hdr, lk;
  uint8_t *file = NULL;
  size_t filelen = 0;
  const char *entry_name = entry ? entry : "main";
  size_t *ext = NULL, nex = 0;   /* undefined symbols bound to libSystem through the GOT */
  uint64_t *slot = NULL, got_addr = 0, stub_rel = 0;
  bool want_wr = false, want_ex = false;
  rch_buf_init(&hdr, o->host);
  rch_buf_init(&lk, o->host);

  cls = calloc(nsec + 1, sizeof(int));
  addr = calloc(nsec + 1, 8);
  img = calloc(nsec + 1, sizeof(uint8_t *));
  symaddr = calloc(o->nsyms + 1, 8);
  symok = calloc(o->nsyms + 1, 1);
  rb = calloc(o->nrelocs + 1, sizeof(rebase_t));
  ext = calloc(o->nsyms + 1, sizeof(size_t));
  slot = calloc(o->nsyms + 1, 8);
  if (!cls || !addr || !img || !symaddr || !symok || !rb || !ext || !slot) { fail(err, errn, "out of memory", NULL); goto done; }
  for (i = 0; i < nsec; i++) {
    cls[i] = sec_class(&o->secs[i]);
    if (o->secs[i].kind == SEC_TLS_DATA || o->secs[i].kind == SEC_TLS_BSS) { fail(err, errn, "thread-local data cannot be linked into a macOS executable", NULL); goto done; }
    if (cls[i] >= 0 && o->secs[i].kind != SEC_BSS) {
      size_t n = o->secs[i].data.len;
      img[i] = calloc(n ? n : 1, 1);
      if (!img[i]) { fail(err, errn, "out of memory", NULL); goto done; }
      if (n) memcpy(img[i], o->secs[i].data.data, n);
    }
  }
  for (i = 0; i < o->nsyms; i++) {
    const obj_sym *s = &o->syms[i];
    if (s->sec < 0 && !strcmp(s->name, "rt_write")) want_wr = true;
    if (s->sec < 0 && !strcmp(s->name, "rt_exit")) want_ex = true;
  }
  /* runtime helpers: raw BSD system calls (write = 4, exit = 1) */
  {
    static const uint8_t x_wr[] = {0xb8, 0x04, 0x00, 0x00, 0x02, 0x0f, 0x05, 0xc3};
    static const uint8_t x_ex[] = {0xb8, 0x01, 0x00, 0x00, 0x02, 0x0f, 0x05, 0x0f, 0x0b};
    static const uint32_t a_wr[] = {0xd2800090u, 0xd4001001u, 0xd65f03c0u}; /* movz x16,#4; svc #0x80; ret */
    static const uint32_t a_ex[] = {0xd2800030u, 0xd4001001u, 0xd4200000u}; /* movz x16,#1; svc #0x80; brk #0 */
    for (i = 0; i < o->nrelocs; i++) {
      const obj_sym *sy = &o->syms[o->relocs[i].sym];
      size_t z;
      if (sy->sec >= 0 || cls[o->relocs[i].sec] < 0) continue;
      if ((!strcmp(sy->name, "rt_write") && want_wr) || (!strcmp(sy->name, "rt_exit") && want_ex)) continue;
      for (z = 0; z < nex; z++) if (ext[z] == (size_t)o->relocs[i].sym) break;
      if (z == nex) ext[nex++] = (size_t)o->relocs[i].sym;
    }
    helpers = calloc(64 + nex * 16, 1);
    if (!helpers) { fail(err, errn, "out of memory", NULL); goto done; }
    if (a64) {
      if (want_wr) { memcpy(helpers + hlp_len, a_wr, sizeof a_wr); wr_addr = hlp_len; hlp_len += 16; }
      if (want_ex) { memcpy(helpers + hlp_len, a_ex, sizeof a_ex); ex_addr = hlp_len; hlp_len += 16; }
    } else {
      if (want_wr) { memcpy(helpers + hlp_len, x_wr, sizeof x_wr); wr_addr = hlp_len; hlp_len += 16; }
      if (want_ex) { memcpy(helpers + hlp_len, x_ex, sizeof x_ex); ex_addr = hlp_len; hlp_len += 16; }
    }
  }

  /* layout. The first page holds the header; sections follow inside __TEXT, then __DATA on its own page(s). */
  {
    uint64_t cur = 0x800; /* leave room for the load commands (checked below) */
    cur = al_up(cur, 16);
    for (i = 0; i < nsec; i++) if (cls[i] == 0) {
      cur = al_up(cur, o->secs[i].align ? o->secs[i].align : 1);
      addr[i] = BASE + cur;
      cur += o->secs[i].data.len;
    }
    cur = al_up(cur, 16);
    if (nex) { hlp_len = al_up(hlp_len, 16); stub_rel = hlp_len; hlp_len += nex * 16; }
    if (hlp_len) { hlp_base = BASE + cur; wr_addr += hlp_base; ex_addr += hlp_base; cur += hlp_len; }
    text_end = cur;
    for (i = 0; i < nsec; i++) if (cls[i] == 1) {
      cur = al_up(cur, o->secs[i].align ? o->secs[i].align : 1);
      addr[i] = BASE + cur;
      cur += o->secs[i].data.len;
    }
    text_seg_size = al_up(cur, PAGE);
    data_seg_off = text_seg_size;
    data_seg_vm = BASE + text_seg_size;
    cur = text_seg_size;
    data_start = cur;
    if (nex) { got_addr = BASE + al_up(cur, 8); cur = al_up(cur, 8) + nex * 8; }
    for (i = 0; i < nsec; i++) if (cls[i] == 2) {
      cur = al_up(cur, o->secs[i].align ? o->secs[i].align : 1);
      addr[i] = BASE + cur;
      cur += o->secs[i].data.len;
    }
    data_end = cur;
    data_seg_size = al_up(data_end - data_seg_off, PAGE);
    if (data_end == data_start) data_seg_size = 0;
    cur = al_up(data_end, 16);
    for (i = 0; i < nsec; i++) if (cls[i] == 3) {
      cur = al_up(cur, o->secs[i].align ? o->secs[i].align : 1);
      addr[i] = BASE + cur;
      cur += o->secs[i].bss_size;
    }
    bss_end = cur;
    if (data_seg_size == 0 && bss_end > data_end) data_seg_size = 0;
    (void)bss_end;
  }

  /* symbols */
  for (i = 0; i < o->nsyms; i++) {
    const obj_sym *s = &o->syms[i];
    if (s->sec >= 0) {
      if (cls[s->sec] < 0) continue;
      symaddr[i] = addr[s->sec] + s->value; symok[i] = 1;
    } else if (!strcmp(s->name, "rt_write") && want_wr) { symaddr[i] = wr_addr; symok[i] = 1; }
    else if (!strcmp(s->name, "rt_exit") && want_ex) { symaddr[i] = ex_addr; symok[i] = 1; }
  }
  for (i = 0; i < nex; i++) { symaddr[ext[i]] = hlp_base + stub_rel + i * 16; slot[ext[i]] = got_addr + i * 8; symok[ext[i]] = 1; }
  for (i = 0; i < o->nsyms; i++) {
    const obj_sym *s = &o->syms[i];
    if (s->sec >= 0 && s->bind != BIND_LOCAL && !strcmp(s->name, entry_name)) { entry_addr = symaddr[i]; break; }
  }
  if (!entry_addr) { fail(err, errn, "entry symbol '%s' is not defined", entry_name); goto done; }

  /* relocations */
  for (i = 0; i < o->nrelocs; i++) {
    const obj_reloc *r = &o->relocs[i];
    uint8_t *p;
    uint64_t P, S, T;
    size_t n = r->kind == RELOC_ABS64 ? 8 : 4;
    if (cls[r->sec] < 0) continue;
    if (!img[r->sec] || r->off + n > o->secs[r->sec].data.len) { fail(err, errn, "relocation outside its section", NULL); goto done; }
    if (!symok[r->sym]) { fail(err, errn, "undefined symbol '%s' (only rt_write and rt_exit are provided)", o->syms[r->sym].name); goto done; }
    p = img[r->sec] + r->off;
    P = addr[r->sec] + r->off;
    S = symaddr[r->sym];
    T = S + (uint64_t)r->addend;
    switch (r->kind) {
      case RELOC_ABS64:
        if (cls[r->sec] != 2 && cls[r->sec] != 1) { fail(err, errn, "absolute pointer outside data", NULL); goto done; }
        p64(p, T);
        rb[nrb].sec = r->sec; rb[nrb].off = r->off; nrb++;
        continue;
      case RELOC_ABS32:
        if ((int64_t)T < 0 || T > 0xffffffffull) { fail(err, errn, "32-bit absolute relocation out of range", NULL); goto done; }
        p32(p, (uint32_t)T);
        continue;
      default: break;
    }
    if (slot[r->sym] && r->kind != RELOC_CALL && r->kind != RELOC_GOTPC32 && r->kind != RELOC_GOT_PAGE21 && r->kind != RELOC_GOT_LO12) {
      fail(err, errn, "direct reference to the imported symbol '%s' (only calls and GOT loads can bind to libSystem)", o->syms[r->sym].name); goto done;
    }
    if (!a64) {
      int64_t d;
      switch (r->kind) {
        case RELOC_GOTPC32:
          if (slot[r->sym]) { T = slot[r->sym] + (uint64_t)r->addend; d = (int64_t)(T - P); if (d < INT32_MIN || d > INT32_MAX) { fail(err, errn, "32-bit displacement out of range", NULL); goto done; } p32(p, (uint32_t)(int32_t)d); break; }
          if (r->off < 2 || p[-2] != 0x8b) { fail(err, errn, "unsupported GOT access form", NULL); goto done; }
          p[-2] = 0x8d; /* mov reg, [rip+got] -> lea reg, [rip+sym] */
          /* fall through */
        case RELOC_PC32: case RELOC_CALL:
          d = (int64_t)(T - P);
          if (d < INT32_MIN || d > INT32_MAX) { fail(err, errn, "32-bit displacement out of range", NULL); goto done; }
          p32(p, (uint32_t)(int32_t)d);
          break;
        default: fail(err, errn, "unsupported relocation kind in a macOS executable", NULL); goto done;
      }
    } else {
      uint32_t w;
      int64_t d;
      memcpy(&w, p, 4);
      switch (r->kind) {
        case RELOC_CALL:
          d = (int64_t)(T - P);
          if (d < -(1ll << 27) || d >= (1ll << 27)) { fail(err, errn, "call target out of range", NULL); goto done; }
          w |= ((uint32_t)(d >> 2)) & 0x3ffffffu; break;
        case RELOC_PAGE21: case RELOC_GOT_PAGE21:
          if (slot[r->sym]) T = slot[r->sym];
          d = (int64_t)(T >> 12) - (int64_t)(P >> 12);
          w |= ((uint32_t)d & 3u) << 29 | (((uint32_t)(d >> 2)) & 0x7ffffu) << 5; break;
        case RELOC_PAGEOFF12: w |= (uint32_t)(T & 0xfffu) << 10; break;
        case RELOC_GOT_LO12:
          if (slot[r->sym]) { w |= (uint32_t)((slot[r->sym] & 0xfffu) >> 3) << 10; break; } /* keep the ldr */
          w = 0x91000000u | (w & 0x3ffu) | (uint32_t)(T & 0xfffu) << 10; break; /* ldr -> add */
        default: fail(err, errn, "unsupported relocation kind in a macOS executable", NULL); goto done;
      }
      p32(p, w);
    }
  }

  /* __LINKEDIT: rebase opcodes, (empty) symbol table, string table, code signature */
  {
    size_t base_off = data_seg_off + data_seg_size;
    uint64_t rebase_off, rebase_size, strtab_off, bind_off = 0, bind_size = 0;
    for (i = 0; i < nrb; i++) {
      uint64_t segoff, seg;
      uint64_t va = addr[rb[i].sec] + rb[i].off;
      if (cls[rb[i].sec] == 2) { seg = 2; segoff = va - data_seg_vm; } else { seg = 1; segoff = va - BASE; }
      rch_buf_u8(&lk, 0x11);          /* SET_TYPE_IMM pointer */
      rch_buf_u8(&lk, (uint32_t)(0x20 | seg));
      uleb(&lk, segoff);
      rch_buf_u8(&lk, 0x51);          /* DO_REBASE_IMM_TIMES 1 */
    }
    rch_buf_u8(&lk, 0x00);
    while (lk.len % 8) rch_buf_u8(&lk, 0);
    rebase_off = base_off; rebase_size = lk.len;
    if (nex) { /* bind each GOT slot to its libSystem symbol */
      size_t z;
      for (z = 0; z < nex; z++) {
        const char *nm = o->syms[ext[z]].name;
        rch_buf_u8(&lk, 0x11);                 /* SET_DYLIB_ORDINAL_IMM 1 */
        rch_buf_u8(&lk, 0x40);                 /* SET_SYMBOL_TRAILING_FLAGS_IMM 0 */
        rch_buf_u8(&lk, '_'); rch_buf_put(&lk, nm, strlen(nm) + 1);
        rch_buf_u8(&lk, 0x51);                 /* SET_TYPE_IMM pointer */
        rch_buf_u8(&lk, 0x72);                 /* SET_SEGMENT_AND_OFFSET_ULEB segment 2 */
        uleb(&lk, slot[ext[z]] - data_seg_vm);
        rch_buf_u8(&lk, 0x90);                 /* DO_BIND */
      }
      rch_buf_u8(&lk, 0x00);
      while (lk.len % 8) rch_buf_u8(&lk, 0);
      bind_off = base_off + rebase_size; bind_size = lk.len - rebase_size;
    }
    strtab_off = base_off + lk.len;
    rch_buf_put(&lk, "\0\0\0\0\0\0\0\0", 8);
    link_off = base_off + lk.len;
    link_off = al_up(link_off, 16);
    while (base_off + lk.len < link_off) rch_buf_u8(&lk, 0);

    /* headers */
    {
      uint32_t ncmds = 0;
      rch_buf cmds;
      uint32_t sectcnt_t = 0, sectcnt_d = 0, k2;
      size_t sig_len;
      rch_buf_init(&cmds, o->host);
      (void)k;
      for (i = 0; i < nsec; i++) { if (cls[i] == 0 || cls[i] == 1) sectcnt_t++; if (cls[i] == 2 || cls[i] == 3) sectcnt_d++; }
      if (nex) sectcnt_d++;
      (void)nsect_text; (void)nsect_data;
      /* signature size: header (20) + code directory (88 + ident + hashes) */
      {
        const char *ident = "a.out";
        uint64_t code_limit = link_off;
        size_t npages = (size_t)((code_limit + 4095) / 4096);
        size_t cd = 88 + strlen(ident) + 1 + npages * 32;
        sig_len = 20 + cd;
        /* __PAGEZERO */
        rch_buf_u32(&cmds, 0x19); rch_buf_u32(&cmds, 72); name16(&cmds, "__PAGEZERO");
        rch_buf_u64(&cmds, 0); rch_buf_u64(&cmds, BASE); rch_buf_u64(&cmds, 0); rch_buf_u64(&cmds, 0);
        rch_buf_u32(&cmds, 0); rch_buf_u32(&cmds, 0); rch_buf_u32(&cmds, 0); rch_buf_u32(&cmds, 0); ncmds++;
        /* __TEXT */
        rch_buf_u32(&cmds, 0x19); rch_buf_u32(&cmds, (uint32_t)(72 + 80 * (sectcnt_t + (hlp_len ? 1 : 0) - 0))); name16(&cmds, "__TEXT");
        rch_buf_u64(&cmds, BASE); rch_buf_u64(&cmds, text_seg_size); rch_buf_u64(&cmds, 0); rch_buf_u64(&cmds, text_seg_size);
        rch_buf_u32(&cmds, 5); rch_buf_u32(&cmds, 5); rch_buf_u32(&cmds, sectcnt_t + (hlp_len ? 1 : 0)); rch_buf_u32(&cmds, 0); ncmds++;
        /* the helper code gets its own section so the text section keeps only module code */
        {
          uint32_t seqt = 0, seqc = 0;
          for (i = 0; i < nsec; i++) if (cls[i] == 0) {
            char nm[16];
            uint32_t sq = cls[i] == 0 ? seqt++ : seqc++;
            if (sq == 0) snprintf(nm, sizeof nm, cls[i] == 0 ? "__text" : "__const"); else snprintf(nm, sizeof nm, cls[i] == 0 ? "__text%u" : "__const%u", sq);
            name16(&cmds, nm); name16(&cmds, "__TEXT");
            rch_buf_u64(&cmds, addr[i]); rch_buf_u64(&cmds, o->secs[i].data.len);
            rch_buf_u32(&cmds, (uint32_t)(addr[i] - BASE)); rch_buf_u32(&cmds, lg2(o->secs[i].align)); rch_buf_u32(&cmds, 0); rch_buf_u32(&cmds, 0);
            rch_buf_u32(&cmds, cls[i] == 0 ? 0x80000400u : 0); rch_buf_u32(&cmds, 0); rch_buf_u32(&cmds, 0); rch_buf_u32(&cmds, 0);
          }
          if (hlp_len) {
            name16(&cmds, "__rt"); name16(&cmds, "__TEXT");
            rch_buf_u64(&cmds, hlp_base);
            rch_buf_u64(&cmds, hlp_len);
            rch_buf_u32(&cmds, (uint32_t)(hlp_base - BASE)); rch_buf_u32(&cmds, 4); rch_buf_u32(&cmds, 0); rch_buf_u32(&cmds, 0);
            rch_buf_u32(&cmds, 0x80000400u); rch_buf_u32(&cmds, 0); rch_buf_u32(&cmds, 0); rch_buf_u32(&cmds, 0);
          }
          
          for (i = 0; i < nsec; i++) if (cls[i] == 1) {
            char nm[16];
            uint32_t sq = cls[i] == 0 ? seqt++ : seqc++;
            if (sq == 0) snprintf(nm, sizeof nm, cls[i] == 0 ? "__text" : "__const"); else snprintf(nm, sizeof nm, cls[i] == 0 ? "__text%u" : "__const%u", sq);
            name16(&cmds, nm); name16(&cmds, "__TEXT");
            rch_buf_u64(&cmds, addr[i]); rch_buf_u64(&cmds, o->secs[i].data.len);
            rch_buf_u32(&cmds, (uint32_t)(addr[i] - BASE)); rch_buf_u32(&cmds, lg2(o->secs[i].align)); rch_buf_u32(&cmds, 0); rch_buf_u32(&cmds, 0);
            rch_buf_u32(&cmds, cls[i] == 0 ? 0x80000400u : 0); rch_buf_u32(&cmds, 0); rch_buf_u32(&cmds, 0); rch_buf_u32(&cmds, 0);
          }
        }
        /* __DATA (omitted when empty) */
        if (sectcnt_d) {
          rch_buf_u32(&cmds, 0x19); rch_buf_u32(&cmds, (uint32_t)(72 + 80 * sectcnt_d)); name16(&cmds, "__DATA");
          {
            uint64_t vmsize = al_up(bss_end - data_seg_off, PAGE);
            rch_buf_u64(&cmds, data_seg_vm); rch_buf_u64(&cmds, vmsize ? vmsize : 0);
            rch_buf_u64(&cmds, data_seg_off); rch_buf_u64(&cmds, data_seg_size);
          }
          rch_buf_u32(&cmds, 3); rch_buf_u32(&cmds, 3); rch_buf_u32(&cmds, sectcnt_d); rch_buf_u32(&cmds, 0); ncmds++;
          {
            uint32_t seq = 0, seqb = 0;
            if (nex) {
              name16(&cmds, "__got"); name16(&cmds, "__DATA");
              rch_buf_u64(&cmds, got_addr); rch_buf_u64(&cmds, nex * 8);
              rch_buf_u32(&cmds, (uint32_t)(got_addr - BASE)); rch_buf_u32(&cmds, 3); rch_buf_u32(&cmds, 0); rch_buf_u32(&cmds, 0);
              rch_buf_u32(&cmds, 6); rch_buf_u32(&cmds, 0); rch_buf_u32(&cmds, 0); rch_buf_u32(&cmds, 0); /* S_NON_LAZY_SYMBOL_POINTERS */
            }
            for (i = 0; i < nsec; i++) if (cls[i] == 2 || cls[i] == 3) {
              char nm[16];
              bool bss = cls[i] == 3;
              uint32_t sq = bss ? seqb++ : seq++;
              if (sq == 0) snprintf(nm, sizeof nm, bss ? "__bss" : "__data"); else snprintf(nm, sizeof nm, bss ? "__bss%u" : "__data%u", sq);
              name16(&cmds, nm); name16(&cmds, "__DATA");
              rch_buf_u64(&cmds, addr[i]); rch_buf_u64(&cmds, bss ? o->secs[i].bss_size : o->secs[i].data.len);
              rch_buf_u32(&cmds, bss ? 0 : (uint32_t)(addr[i] - BASE)); rch_buf_u32(&cmds, lg2(o->secs[i].align)); rch_buf_u32(&cmds, 0); rch_buf_u32(&cmds, 0);
              rch_buf_u32(&cmds, bss ? 1u : 0u); rch_buf_u32(&cmds, 0); rch_buf_u32(&cmds, 0); rch_buf_u32(&cmds, 0);
            }
          }
        }
        /* __LINKEDIT */
        rch_buf_u32(&cmds, 0x19); rch_buf_u32(&cmds, 72); name16(&cmds, "__LINKEDIT");
        le_vm = data_seg_vm + al_up(bss_end - data_seg_off, PAGE);
        rch_buf_u64(&cmds, le_vm);
        rch_buf_u64(&cmds, al_up((link_off - base_off) + sig_len, PAGE)); rch_buf_u64(&cmds, base_off); rch_buf_u64(&cmds, (link_off - base_off) + sig_len);
        rch_buf_u32(&cmds, 1); rch_buf_u32(&cmds, 1); rch_buf_u32(&cmds, 0); rch_buf_u32(&cmds, 0); ncmds++;
        /* dyld info (rebase only) */
        rch_buf_u32(&cmds, 0x80000022u); rch_buf_u32(&cmds, 48);
        rch_buf_u32(&cmds, (uint32_t)rebase_off); rch_buf_u32(&cmds, (uint32_t)rebase_size);
        rch_buf_u32(&cmds, (uint32_t)bind_off); rch_buf_u32(&cmds, (uint32_t)bind_size);
        for (k2 = 0; k2 < 6; k2++) rch_buf_u32(&cmds, 0);
        ncmds++;
        /* symtab, dysymtab */
        rch_buf_u32(&cmds, 2); rch_buf_u32(&cmds, 24); rch_buf_u32(&cmds, (uint32_t)strtab_off); rch_buf_u32(&cmds, 0); rch_buf_u32(&cmds, (uint32_t)strtab_off); rch_buf_u32(&cmds, 8); ncmds++;
        rch_buf_u32(&cmds, 0xb); rch_buf_u32(&cmds, 80); for (k2 = 0; k2 < 18; k2++) rch_buf_u32(&cmds, 0); ncmds++;
        /* dyld */
        rch_buf_u32(&cmds, 0xe); rch_buf_u32(&cmds, 32); rch_buf_u32(&cmds, 12); rch_buf_put(&cmds, "/usr/lib/dyld\0\0\0\0\0\0\0", 20); ncmds++;
        /* uuid: hash of the entry and sizes, stable across runs */
        { uint8_t u[32], seed[24]; memcpy(seed, &entry_addr, 8); memcpy(seed + 8, &text_end, 8); memcpy(seed + 16, &data_end, 8); sha256(seed, 24, u); u[6] = (u[6] & 0x0f) | 0x40; u[8] = (u[8] & 0x3f) | 0x80;
          rch_buf_u32(&cmds, 0x1b); rch_buf_u32(&cmds, 24); rch_buf_put(&cmds, u, 16); ncmds++; }
        /* build version: macOS 11.0 */
        rch_buf_u32(&cmds, 0x32); rch_buf_u32(&cmds, 24); rch_buf_u32(&cmds, 1); rch_buf_u32(&cmds, 0x000b0000); rch_buf_u32(&cmds, 0x000b0000); rch_buf_u32(&cmds, 0); ncmds++;
        /* main */
        rch_buf_u32(&cmds, 0x80000028u); rch_buf_u32(&cmds, 24); rch_buf_u64(&cmds, entry_addr - BASE); rch_buf_u64(&cmds, 0); ncmds++;
        /* libSystem */
        rch_buf_u32(&cmds, 0xc); rch_buf_u32(&cmds, 56); rch_buf_u32(&cmds, 24); rch_buf_u32(&cmds, 2); rch_buf_u32(&cmds, 0x051f0000); rch_buf_u32(&cmds, 0x00010000);
        rch_buf_put(&cmds, "/usr/lib/libSystem.B.dylib\0\0\0\0\0\0", 32); ncmds++;
        /* code signature */
        rch_buf_u32(&cmds, 0x1d); rch_buf_u32(&cmds, 16); rch_buf_u32(&cmds, (uint32_t)link_off); rch_buf_u32(&cmds, (uint32_t)sig_len); ncmds++;

        if (32 + cmds.len > 0x800) { fail(err, errn, "too many sections for the Mach-O header", NULL); rch_buf_free(&cmds); goto done; }
        rch_buf_u32(&hdr, 0xfeedfacfu); rch_buf_u32(&hdr, a64 ? 0x0100000cu : 0x01000007u); rch_buf_u32(&hdr, a64 ? 0 : 3);
        rch_buf_u32(&hdr, 2); rch_buf_u32(&hdr, ncmds); rch_buf_u32(&hdr, (uint32_t)cmds.len); rch_buf_u32(&hdr, 0x00200085u); rch_buf_u32(&hdr, 0);
        rch_buf_put(&hdr, cmds.data, cmds.len);
        rch_buf_free(&cmds);
        /* assemble the file */
        filelen = (size_t)(link_off + sig_len);
        file = calloc(filelen + 4096, 1);
        if (!file) { fail(err, errn, "out of memory", NULL); goto done; }
        memcpy(file, hdr.data, hdr.len);
        for (i = 0; i < nsec; i++) if (cls[i] >= 0 && cls[i] != 3 && img[i] && o->secs[i].data.len) memcpy(file + (addr[i] - BASE), img[i], o->secs[i].data.len);
        for (i = 0; i < nex; i++) { /* stubs: jump through the bound GOT slot */
          uint8_t *sp = helpers + stub_rel + i * 16;
          uint64_t sa = hlp_base + stub_rel + i * 16, ga = got_addr + i * 8;
          if (a64) {
            int64_t dp = (int64_t)(ga >> 12) - (int64_t)(sa >> 12);
            p32(sp, 0x90000010u | ((uint32_t)dp & 3u) << 29 | (((uint32_t)(dp >> 2)) & 0x7ffffu) << 5);
            p32(sp + 4, 0xf9400210u | (uint32_t)((ga & 0xfffu) >> 3) << 10);
            p32(sp + 8, 0xd61f0200u);
          } else {
            sp[0] = 0xff; sp[1] = 0x25; p32(sp + 2, (uint32_t)(int32_t)(int64_t)(ga - (sa + 6)));
          }
        }
        if (hlp_len) {
          memcpy(file + (hlp_base - BASE), helpers, hlp_len);
        }
        memcpy(file + base_off, lk.data, lk.len);
        /* ad-hoc signature over [0, link_off) */
        {
          rch_buf sb;
          size_t pg;
          rch_buf_init(&sb, o->host);
          be32(&sb, 0xfade0cc0u); be32(&sb, (uint32_t)sig_len); be32(&sb, 1); be32(&sb, 0); be32(&sb, 20);
          be32(&sb, 0xfade0c02u); be32(&sb, (uint32_t)cd); be32(&sb, 0x20400); be32(&sb, 0x20002);
          be32(&sb, (uint32_t)(88 + strlen(ident) + 1)); be32(&sb, 88); be32(&sb, 0); be32(&sb, (uint32_t)npages); be32(&sb, (uint32_t)code_limit);
          rch_buf_u8(&sb, 32); rch_buf_u8(&sb, 2); rch_buf_u8(&sb, 0); rch_buf_u8(&sb, 12);
          be32(&sb, 0); be32(&sb, 0); be32(&sb, 0); be32(&sb, 0);
          be64(&sb, 0);
          be64(&sb, 0); be64(&sb, text_seg_size); be64(&sb, 1);
          rch_buf_put(&sb, ident, strlen(ident) + 1);
          for (pg = 0; pg < npages; pg++) {
            uint8_t h[32];
            size_t from = pg * 4096, len = (size_t)code_limit - from;
            if (len > 4096) len = 4096;
            sha256(file + from, len, h);
            rch_buf_put(&sb, h, 32);
          }
          if (sb.failed || sb.len != sig_len) { fail(err, errn, "internal error: signature size mismatch", NULL); rch_buf_free(&sb); goto done; }
          memcpy(file + link_off, sb.data, sb.len);
          rch_buf_free(&sb);
        }
        rch_buf_put(out, file, filelen);
        ok = !out->failed;
      }
    }
  }
done:
  free(ext); free(slot); free(cls); free(addr); free(symaddr); free(symok); free(rb); free(helpers); free(file);
  if (img) { for (i = 0; i < nsec; i++) free(img[i]); free(img); }
  rch_buf_free(&hdr);
  rch_buf_free(&lk);
  return ok;
}
