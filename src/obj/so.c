/* so.c - ELF64 shared object writer (x86-64, AArch64, RISC-V 64): position independent images with a dynamic
 * section, SysV hash table, RELATIVE / symbol relocations, GOT slots and call stubs for imported functions. */
#include "obj.h"
#include <stdio.h>
#include <stdlib.h>

#define SO_PG 0x10000ull

static void p16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void p32(uint8_t *p, uint32_t v) { int i; for (i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i)); }
static void p64(uint8_t *p, uint64_t v) { int i; for (i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i)); }
static uint32_t g32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t up(uint64_t v, uint64_t a) { return a > 1 ? (v + a - 1) / a * a : v; }
static uint32_t elf_hash(const char *s) {
  uint32_t h = 0, g;
  while (*s) { h = (h << 4) + (uint8_t)*s++; g = h & 0xf0000000u; if (g) h ^= g >> 24; h &= ~g; }
  return h;
}
static uint64_t hs(const char *s) { uint64_t h = 1469598103934665603ull; while (*s) { h ^= (uint8_t)*s++; h *= 1099511628211ull; } return h; }

typedef struct { uint64_t off, sym, addend; uint32_t type; } dynrel;

int rch_exe_link_so(const rch_obj *o, const char *soname, rch_buf *out, char *err, size_t errn) {
  const int arch = o->arch;
  size_t nsec = o->nsecs, nsym = o->nsyms, i, k;
  int *cls = calloc(nsec + 1, sizeof(int));
  uint64_t *addr = calloc(nsec + 1, 8);
  int32_t *def = malloc((nsym + 1) * sizeof(int32_t));   /* index of the defining symbol, -1 = import */
  uint8_t *needgot = calloc(nsym + 1, 1), *needstub = calloc(nsym + 1, 1), *isimp = calloc(nsym + 1, 1);
  uint32_t *dynidx = calloc(nsym + 1, 4);
  uint64_t *gotoff = calloc(nsym + 1, 8), *stuboff = calloc(nsym + 1, 8);
  size_t *tab = NULL, tcap = 1;
  dynrel *dr = NULL; size_t ndr = 0, cdr = 0;
  uint8_t *img = NULL;
  int ok = 0;
  size_t nexp = 0, nimp = 0, ngot = 0, nstub = 0, nabs = 0;
  uint64_t cur, seg1_end, seg2_start, filesz, memsz, dyn_off, got_off, stub_total = 0, hash_off, dynsym_off, dynstr_off, rela_off, text_start;
  size_t dynstr_len = 1, nsyms_dyn;
  uint32_t nbucket;
  char *dynstr = NULL;
  const uint32_t stubsz = arch == ARCH_X86_64 ? 8 : 16;
#define FAILR(msg, a) do { if (err && errn) snprintf(err, errn, msg, a); goto done; } while (0)

  if (!cls || !addr || !def || !needgot || !needstub || !isimp || !dynidx || !gotoff || !stuboff) FAILR("out of memory%s", "");
  for (i = 0; i < nsec; i++) {
    const obj_sec *s = &o->secs[i];
    switch (s->kind) {
      case SEC_NOTE_STACK: case SEC_DEBUG_LINE: case SEC_DEBUG_INFO: case SEC_DEBUG_ABBREV: case SEC_DEBUG_STR: case SEC_DEBUG_S:
      case SEC_DEBUG_T: case SEC_DRECTVE: case SEC_EHFRAME: cls[i] = -1; continue;
      case SEC_TLS_DATA: case SEC_TLS_BSS: FAILR("thread-local storage is not supported in built-in shared libraries%s", "");
      default: break;
    }
    if (!(s->flags & SECF_ALLOC) && s->kind == SEC_CUSTOM) { cls[i] = -1; continue; }
    if (s->kind == SEC_BSS) cls[i] = 3;
    else if (s->flags & SECF_EXEC) cls[i] = 0;
    else if (s->flags & SECF_WRITE) cls[i] = 2;
    else cls[i] = 1;
  }
  /* name -> defining symbol */
  while (tcap < nsym * 2 + 2) tcap <<= 1;
  tab = malloc(tcap * sizeof(size_t));
  if (!tab) FAILR("out of memory%s", "");
  for (i = 0; i < tcap; i++) tab[i] = (size_t)-1;
  for (i = 0; i < nsym; i++) {
    const obj_sym *s = &o->syms[i];
    size_t h;
    if (s->sec < 0 || s->bind == BIND_LOCAL || s->type == SYM_SECTION || !s->name[0]) continue;
    for (h = hs(s->name) & (tcap - 1); tab[h] != (size_t)-1; h = (h + 1) & (tcap - 1)) if (!strcmp(o->syms[tab[h]].name, s->name)) break;
    if (tab[h] == (size_t)-1) tab[h] = i;
  }
  for (i = 0; i < nsym; i++) {
    const obj_sym *s = &o->syms[i];
    def[i] = -1;
    if (s->sec >= 0) { def[i] = (int32_t)i; continue; }
    if (!s->name[0]) continue;
    { size_t h;
      for (h = hs(s->name) & (tcap - 1); tab[h] != (size_t)-1; h = (h + 1) & (tcap - 1)) if (!strcmp(o->syms[tab[h]].name, s->name)) { def[i] = (int32_t)tab[h]; break; } }
  }
  /* what do the relocations need? */
  for (k = 0; k < o->nrelocs; k++) {
    const obj_reloc *r = &o->relocs[k];
    int32_t d;
    if (cls[r->sec] < 0) continue;
    d = def[r->sym];
    switch (r->kind) {
      case RELOC_GOTPC32: case RELOC_GOT_PAGE21: needgot[r->sym] = 1; if (d < 0) isimp[r->sym] = 1; break;
      case RELOC_GOT_LO12: break;
      case RELOC_CALL: if (d < 0) { needstub[r->sym] = 1; needgot[r->sym] = 1; isimp[r->sym] = 1; } break;
      case RELOC_ABS64: nabs++; if (d < 0) isimp[r->sym] = 1; break;
      case RELOC_PC32: if (d < 0) FAILR("undefined symbol '%s' referenced position-dependently (recompile with -fPIC)", o->syms[r->sym].name); break;
      case RELOC_PAGE21: case RELOC_PAGEOFF12: if (d < 0 && arch == ARCH_AARCH64) FAILR("undefined symbol '%s' referenced position-dependently (recompile with -fPIC)", o->syms[r->sym].name); break;
      case RELOC_ABS32: case RELOC_ABS32S: FAILR("32-bit absolute relocation in a shared library (recompile with -fPIC)%s", "");
      case RELOC_TLS_GD: case RELOC_TLS_LD: case RELOC_TLS_IE: case RELOC_TLS_LE: case RELOC_DTPOFF32: case RELOC_TLSIE_PAGE21: case RELOC_TLSIE_LO12:
        FAILR("thread-local storage is not supported in built-in shared libraries%s", "");
      default: break;
    }
  }
  /* dynamic symbol table: exports first, then imports (deduplicated by name) */
  nexp = 0;
  for (i = 0; i < nsym; i++) {
    const obj_sym *s = &o->syms[i];
    if (s->sec >= 0 && s->bind != BIND_LOCAL && s->type != SYM_SECTION && s->name[0] && cls[s->sec] >= 0 && (s->vis & 3) != 1 && (s->vis & 3) != 2 && def[i] == (int32_t)i) {
      size_t h;
      for (h = hs(s->name) & (tcap - 1); tab[h] != (size_t)-1; h = (h + 1) & (tcap - 1)) if (!strcmp(o->syms[tab[h]].name, s->name)) break;
      if (tab[h] == i) { dynidx[i] = (uint32_t)(1 + nexp); nexp++; }
    }
  }
  for (i = 0; i < nsym; i++) {
    size_t z;
    if (!isimp[i] || def[i] >= 0) continue;
    for (z = 0; z < i; z++) if (isimp[z] && def[z] < 0 && dynidx[z] && !strcmp(o->syms[z].name, o->syms[i].name)) break;
    if (z < i) { dynidx[i] = dynidx[z]; continue; }
    dynidx[i] = (uint32_t)(1 + nexp + nimp); nimp++;
  }
  nsyms_dyn = 1 + nexp + nimp;
  /* GOT slots: one per symbol (merged by name for imports) */
  for (i = 0; i < nsym; i++) if (needgot[i]) {
    size_t z;
    if (def[i] < 0) { for (z = 0; z < i; z++) if (needgot[z] && def[z] < 0 && !strcmp(o->syms[z].name, o->syms[i].name)) break; if (z < i) continue; }
    ngot++;
  }
  for (i = 0; i < nsym; i++) if (needstub[i] && def[i] < 0) {
    size_t z;
    for (z = 0; z < i; z++) if (needstub[z] && def[z] < 0 && !strcmp(o->syms[z].name, o->syms[i].name)) break;
    if (z == i) nstub++;
  }
  /* dynstr size */
  {
    size_t total = 1 + (soname ? strlen(soname) + 1 : 0);
    for (i = 0; i < nsym; i++) if (dynidx[i]) { size_t z; int first = 1; for (z = 0; z < i; z++) if (dynidx[z] == dynidx[i]) first = 0; if (first) total += strlen(o->syms[i].name) + 1; }
    dynstr_len = total;
    dynstr = calloc(total + 8, 1);
    if (!dynstr) FAILR("out of memory%s", "");
  }
  /* layout */
  nbucket = (uint32_t)(nsyms_dyn / 2 + 1);
  cur = 64 + 56 * 4;
  hash_off = up(cur, 8); cur = hash_off + 4 * (2 + nbucket + nsyms_dyn);
  dynsym_off = up(cur, 8); cur = dynsym_off + 24 * nsyms_dyn;
  dynstr_off = cur;
  cur = dynstr_off + dynstr_len;
  rela_off = up(cur, 8);
  cur = rela_off + 24 * (nabs + ngot);
  text_start = cur;
  for (k = 0; k < 2; k++) {
    for (i = 0; i < nsec; i++) if (cls[i] == (int)k) { cur = up(cur, o->secs[i].align ? o->secs[i].align : 1); addr[i] = cur; cur += o->secs[i].data.len; }
    if (k == 0) { cur = up(cur, 16); stub_total = cur; cur += (uint64_t)nstub * stubsz; }
  }
  seg1_end = cur;
  seg2_start = up(seg1_end, SO_PG);
  cur = seg2_start;
  dyn_off = cur; cur += 16 * 20;
  got_off = up(cur, 8); cur = got_off + 8 * ngot;
  for (i = 0; i < nsec; i++) if (cls[i] == 2) { cur = up(cur, o->secs[i].align ? o->secs[i].align : 1); addr[i] = cur; cur += o->secs[i].data.len; }
  filesz = cur;
  for (i = 0; i < nsec; i++) if (cls[i] == 3) { cur = up(cur, o->secs[i].align ? o->secs[i].align : 1); addr[i] = cur; cur += o->secs[i].bss_size; }
  memsz = cur;
  img = calloc((size_t)filesz + 16, 1);
  if (!img) FAILR("out of memory%s", "");
  for (i = 0; i < nsec; i++) if (cls[i] >= 0 && cls[i] != 3 && o->secs[i].data.len) memcpy(img + addr[i], o->secs[i].data.data, o->secs[i].data.len);

#define SYMADDR(ix) (o->syms[(ix)].sec >= 0 ? addr[o->syms[(ix)].sec] + o->syms[(ix)].value : 0)
  /* dynstr + dynsym + hash */
  {
    uint32_t *bucket = calloc(nbucket, 4), *chain = calloc(nsyms_dyn, 4);
    size_t soff = 1;
    uint8_t *ds = img + dynsym_off;
    if (soname) { memcpy(img + dynstr_off + 1, soname, strlen(soname)); soff = 1 + strlen(soname) + 1; }
    for (i = 0; i < nsym; i++) {
      uint32_t ix = dynidx[i];
      const obj_sym *s = &o->syms[i];
      uint8_t *e;
      size_t z; int first = 1;
      if (!ix) continue;
      for (z = 0; z < i; z++) if (dynidx[z] == ix) first = 0;
      if (!first) continue;
      e = ds + (size_t)ix * 24;
      p32(e, (uint32_t)soff);
      memcpy(img + dynstr_off + soff, s->name, strlen(s->name));
      soff += strlen(s->name) + 1;
      if (s->sec >= 0) {
        e[4] = (uint8_t)((s->bind == BIND_WEAK ? 2 : 1) << 4 | (s->type == SYM_FUNC ? 2 : s->type == SYM_DATA ? 1 : 0));
        e[5] = (uint8_t)(s->vis & 3);
        p16(e + 6, cls[s->sec] == 0 ? 5 : cls[s->sec] == 1 ? 6 : cls[s->sec] == 2 ? 9 : 10);
        p64(e + 8, SYMADDR(i)); p64(e + 16, s->size);
      } else {
        e[4] = (uint8_t)((s->bind == BIND_WEAK ? 2 : 1) << 4);
        p16(e + 6, 0);
      }
    }
    p32(img + hash_off, nbucket); p32(img + hash_off + 4, (uint32_t)nsyms_dyn);
    for (i = 1; i < nsyms_dyn; i++) {
      const char *nm = (const char *)img + dynstr_off + g32(ds + i * 24);
      uint32_t h = elf_hash(nm) % nbucket;
      chain[i] = bucket[h]; bucket[h] = (uint32_t)i;
    }
    for (i = 0; i < nbucket; i++) p32(img + hash_off + 8 + 4 * i, bucket[i]);
    for (i = 0; i < nsyms_dyn; i++) p32(img + hash_off + 8 + 4 * nbucket + 4 * i, chain[i]);
    free(bucket); free(chain);
  }
  /* GOT slots, stubs */
  {
    uint64_t gslot = got_off, sslot = stub_total;
    uint32_t rt_rel = arch == ARCH_X86_64 ? 8 : arch == ARCH_AARCH64 ? 1027 : 3, rt_glob = arch == ARCH_X86_64 ? 6 : arch == ARCH_AARCH64 ? 1025 : 2;
    for (i = 0; i < nsym; i++) if (needgot[i]) {
      size_t z;
      if (def[i] < 0) { for (z = 0; z < i; z++) if (needgot[z] && def[z] < 0 && !strcmp(o->syms[z].name, o->syms[i].name)) break; if (z < i) { gotoff[i] = gotoff[z]; continue; } }
      gotoff[i] = gslot; gslot += 8;
      { dynrel d; d.off = gotoff[i]; d.addend = 0;
        if (def[i] >= 0) { d.type = rt_rel; d.sym = 0; d.addend = SYMADDR(def[i]); } else { d.type = rt_glob; d.sym = dynidx[i]; }
        if (ndr >= cdr) { cdr = cdr ? cdr * 2 : 64; dr = realloc(dr, cdr * sizeof *dr); }
        dr[ndr++] = d; }
    }
    for (i = 0; i < nsym; i++) if (needstub[i] && def[i] < 0) {
      size_t z; uint8_t *p;
      for (z = 0; z < i; z++) if (needstub[z] && def[z] < 0 && !strcmp(o->syms[z].name, o->syms[i].name)) break;
      if (z < i) { stuboff[i] = stuboff[z]; continue; }
      stuboff[i] = sslot; p = img + sslot; sslot += stubsz;
      if (arch == ARCH_X86_64) { p[0] = 0xff; p[1] = 0x25; p32(p + 2, (uint32_t)(int32_t)(int64_t)(gotoff[i] - (stuboff[i] + 6))); p[6] = p[7] = 0xcc; }
      else if (arch == ARCH_AARCH64) {
        int64_t d = (int64_t)(gotoff[i] >> 12) - (int64_t)(stuboff[i] >> 12);
        p32(p, 0x90000010u | ((uint32_t)d & 3u) << 29 | (((uint32_t)(d >> 2)) & 0x7ffffu) << 5);
        p32(p + 4, 0xF9400210u | (uint32_t)((gotoff[i] & 0xfffu) >> 3) << 10);
        p32(p + 8, 0xD61F0200u); p32(p + 12, 0xD503201Fu);
      } else {
        int64_t d = (int64_t)(gotoff[i] - stuboff[i]);
        p32(p, 0x00000E17u | (((uint32_t)((d + 0x800) >> 12)) & 0xfffffu) << 12);
        p32(p + 4, 0x000E3E03u | ((uint32_t)d & 0xfffu) << 20);
        p32(p + 8, 0x000E0067u); p32(p + 12, 0x00000013u);
      }
    }
  }
  /* apply relocations */
  for (k = 0; k < o->nrelocs; k++) {
    const obj_reloc *r = &o->relocs[k];
    int32_t d;
    uint8_t *p;
    uint64_t P, S, T, G;
    int64_t v;
    uint32_t w;
    if (cls[r->sec] < 0 || cls[r->sec] == 3) continue;
    if (r->off + (r->kind == RELOC_ABS64 ? 8 : 4) > o->secs[r->sec].data.len) FAILR("relocation outside its section%s", "");
    d = def[r->sym];
    p = img + addr[r->sec] + r->off;
    P = addr[r->sec] + r->off;
    S = d >= 0 ? SYMADDR(d) : 0;
    G = gotoff[r->sym];
    if (r->kind == RELOC_ABS64) {
      dynrel dd;
      uint32_t t_abs = arch == ARCH_X86_64 ? 1 : arch == ARCH_AARCH64 ? 257 : 2, t_rel = arch == ARCH_X86_64 ? 8 : arch == ARCH_AARCH64 ? 1027 : 3;
      dd.off = P;
      if (d >= 0) { dd.type = t_rel; dd.sym = 0; dd.addend = S + (uint64_t)r->addend; } else { dd.type = t_abs; dd.sym = dynidx[r->sym]; dd.addend = (uint64_t)r->addend; }
      if (ndr >= cdr) { cdr = cdr ? cdr * 2 : 64; dr = realloc(dr, cdr * sizeof *dr); }
      dr[ndr++] = dd;
      continue;
    }
    T = (d >= 0 ? S : stuboff[r->sym]) + (uint64_t)r->addend;
    if (arch == ARCH_X86_64) {
      switch (r->kind) {
        case RELOC_PC32: case RELOC_CALL: v = (int64_t)(T - P); break;
        case RELOC_GOTPC32: v = (int64_t)(G + (uint64_t)r->addend - P); break;
        default: continue;
      }
      if (v < -0x80000000ll || v > 0x7fffffffll) FAILR("relocation overflow%s", "");
      p32(p, (uint32_t)(int32_t)v);
      continue;
    }
    switch (r->kind) {
      case RELOC_PC32: p32(p, (uint32_t)(int32_t)(int64_t)(T - P)); continue;
      case RELOC_ABS32: continue;
      default: break;
    }
    w = g32(p);
    if (arch == ARCH_AARCH64) {
      int64_t dd;
      switch (r->kind) {
        case RELOC_CALL:
          dd = (int64_t)(T - P);
          if (dd < -(1ll << 27) || dd >= (1ll << 27)) FAILR("call target out of range%s", "");
          w |= ((uint32_t)(dd >> 2)) & 0x3ffffffu; break;
        case RELOC_PAGE21: case RELOC_GOT_PAGE21: {
          uint64_t A = r->kind == RELOC_GOT_PAGE21 ? G : S + (uint64_t)r->addend;
          dd = (int64_t)(A >> 12) - (int64_t)(P >> 12);
          w |= ((uint32_t)dd & 3u) << 29 | (((uint32_t)(dd >> 2)) & 0x7ffffu) << 5; break;
        }
        case RELOC_PAGEOFF12: w |= (uint32_t)((S + (uint64_t)r->addend) & 0xfffu) << 10; break;
        case RELOC_GOT_LO12: w |= (uint32_t)((G & 0xfffu) >> 3) << 10; break;
        default: continue;
      }
      p32(p, w);
      continue;
    }
    switch (r->kind) { /* RISC-V */
      case RELOC_CALL: {
        uint32_t w2 = g32(p + 4);
        int64_t dd = (int64_t)(T - P);
        uint32_t hi = (uint32_t)((dd + 0x800) >> 12) & 0xfffffu, lo = (uint32_t)dd & 0xfffu;
        p32(p, (w & 0xfffu) | hi << 12);
        p32(p + 4, (w2 & 0xfffffu) | lo << 20);
        continue;
      }
      case RELOC_PAGE21: case RELOC_GOT_PAGE21: {
        int64_t dd = (int64_t)((r->kind == RELOC_GOT_PAGE21 ? G : S + (uint64_t)r->addend) - P);
        p32(p, (w & 0xfffu) | (((uint32_t)((dd + 0x800) >> 12)) & 0xfffffu) << 12);
        continue;
      }
      case RELOC_PAGEOFF12: case RELOC_GOT_LO12: {
        size_t z; const obj_reloc *h = NULL; uint64_t Ph, Th;
        for (z = 0; z < o->nrelocs; z++) {
          const obj_reloc *q = &o->relocs[z];
          if (q->sec == r->sec && q->off == o->syms[r->sym].value && (q->kind == RELOC_PAGE21 || q->kind == RELOC_GOT_PAGE21)) { h = q; break; }
        }
        if (!h) FAILR("low-part relocation without its high part%s", "");
        Ph = addr[h->sec] + h->off;
        Th = h->kind == RELOC_PAGE21 ? (def[h->sym] >= 0 ? SYMADDR(def[h->sym]) : 0) + (uint64_t)h->addend : gotoff[h->sym];
        p32(p, (w & 0xfffffu) | (uint32_t)((Th - Ph) & 0xfffu) << 20);
        continue;
      }
      default: continue;
    }
  }
  /* .rela.dyn */
  for (i = 0; i < ndr; i++) {
    uint8_t *e = img + rela_off + 24 * i;
    p64(e, dr[i].off); p64(e + 8, (dr[i].sym << 32) | dr[i].type); p64(e + 16, dr[i].addend);
  }
  if (ndr > nabs + ngot) FAILR("internal error: dynamic relocation count%s", "");
  /* .dynamic */
  {
    uint8_t *e = img + dyn_off;
    uint64_t ia_s = 0, ia_e = 0, fa_s = 0, fa_e = 0;
    for (i = 0; i < nsym; i++) {
      const obj_sym *s = &o->syms[i];
      if (s->sec < 0) continue;
      if (!strcmp(s->name, "__init_array_start")) ia_s = SYMADDR(i);
      else if (!strcmp(s->name, "__init_array_end")) ia_e = SYMADDR(i);
      else if (!strcmp(s->name, "__fini_array_start")) fa_s = SYMADDR(i);
      else if (!strcmp(s->name, "__fini_array_end")) fa_e = SYMADDR(i);
    }
#define DYN(t, v) do { p64(e, (uint64_t)(t)); p64(e + 8, (uint64_t)(v)); e += 16; } while (0)
    if (soname) DYN(14, 1);
    DYN(4, hash_off); DYN(5, dynstr_off); DYN(6, dynsym_off); DYN(10, dynstr_len); DYN(11, 24);
    DYN(7, rela_off); DYN(8, 24 * ndr); DYN(9, 24);
    if (ia_e > ia_s) { DYN(25, ia_s); DYN(27, ia_e - ia_s); }
    if (fa_e > fa_s) { DYN(26, fa_s); DYN(28, fa_e - fa_s); }
    DYN(30, 8); /* DF_BIND_NOW */
    DYN(0, 0);
  }
  /* headers */
  {
    uint8_t *h = img;
    memcpy(h, "\x7f" "ELF", 4); h[4] = 2; h[5] = 1; h[6] = 1;
    p16(h + 16, 3); p16(h + 18, arch == ARCH_X86_64 ? 62 : arch == ARCH_RISCV64 ? 243 : 183);
    p32(h + 20, 1); p64(h + 32, 64);
    p32(h + 48, arch == ARCH_RISCV64 ? 4u : 0u);
    p16(h + 52, 64); p16(h + 54, 56); p16(h + 56, 4); p16(h + 58, 64);
    { uint8_t *ph = h + 64;
      p32(ph, 1); p32(ph + 4, 5); p64(ph + 8, 0); p64(ph + 16, 0); p64(ph + 24, 0); p64(ph + 32, seg1_end); p64(ph + 40, seg1_end); p64(ph + 48, SO_PG);
      ph += 56;
      p32(ph, 1); p32(ph + 4, 6); p64(ph + 8, seg2_start); p64(ph + 16, seg2_start); p64(ph + 24, seg2_start); p64(ph + 32, filesz - seg2_start); p64(ph + 40, memsz - seg2_start); p64(ph + 48, SO_PG);
      ph += 56;
      p32(ph, 2); p32(ph + 4, 6); p64(ph + 8, dyn_off); p64(ph + 16, dyn_off); p64(ph + 24, dyn_off); p64(ph + 32, 16 * 20); p64(ph + 40, 16 * 20); p64(ph + 48, 8);
      ph += 56;
      p32(ph, 0x6474e551u); p32(ph + 4, 6); p64(ph + 48, 16); }
  }
  rch_buf_put(out, img, (size_t)filesz);
  { /* section headers, so that tools such as GNU ld can link against the library */
    static const char names[] = "\0.hash\0.dynsym\0.dynstr\0.rela.dyn\0.text\0.rodata\0.dynamic\0.got\0.data\0.bss\0.shstrtab";
    uint8_t sh[12 * 64];
    uint64_t lo[4], hi[4];
    int c, n = 0;
    uint64_t shoff = up(filesz, 8) + sizeof names;
    enum { nsh = 12 };
    for (c = 0; c < 4; c++) { lo[c] = ~0ull; hi[c] = 0; }
    for (i = 0; i < nsec; i++) if (cls[i] >= 0) {
      uint64_t sz = cls[i] == 3 ? o->secs[i].bss_size : o->secs[i].data.len;
      if (addr[i] < lo[cls[i]]) lo[cls[i]] = addr[i];
      if (addr[i] + sz > hi[cls[i]]) hi[cls[i]] = addr[i] + sz;
    }
    if (nstub) { if (stub_total < lo[0]) lo[0] = stub_total; if (stub_total + (uint64_t)nstub * stubsz > hi[0]) hi[0] = stub_total + (uint64_t)nstub * stubsz; }
    memset(sh, 0, sizeof sh);
#define SH(nameoff, type, flags, a, off, size, link, info, align, ent) do { uint8_t *q = sh + 64 * (size_t)(n++); p32(q, nameoff); p32(q + 4, type); p64(q + 8, flags); p64(q + 16, a); p64(q + 24, off); p64(q + 32, size); p32(q + 40, link); p32(q + 44, info); p64(q + 48, align); p64(q + 56, ent); } while (0)
    n = 1;
    SH(1, 5, 2, hash_off, hash_off, 4 * (2 + nbucket + nsyms_dyn), 2, 0, 8, 4);
    SH(7, 11, 2, dynsym_off, dynsym_off, 24 * nsyms_dyn, 3, 1, 8, 24);
    SH(15, 3, 2, dynstr_off, dynstr_off, dynstr_len, 0, 0, 1, 0);
    SH(23, 4, 2, rela_off, rela_off, 24 * ndr, 2, 0, 8, 24);
    if (hi[0] > lo[0]) SH(33, 1, 6, lo[0], lo[0], hi[0] - lo[0], 0, 0, 16, 0); else SH(33, 1, 6, text_start, text_start, 0, 0, 0, 16, 0);
    if (hi[1] > lo[1]) SH(39, 1, 2, lo[1], lo[1], hi[1] - lo[1], 0, 0, 8, 0); else SH(39, 1, 2, text_start, text_start, 0, 0, 0, 8, 0);
    SH(47, 6, 3, dyn_off, dyn_off, 16 * 20, 3, 0, 8, 16);
    SH(56, 1, 3, got_off, got_off, 8 * ngot, 0, 0, 8, 8);
    if (hi[2] > lo[2]) SH(61, 1, 3, lo[2], lo[2], hi[2] - lo[2], 0, 0, 8, 0); else SH(61, 1, 3, filesz, filesz, 0, 0, 0, 8, 0);
    if (hi[3] > lo[3]) SH(67, 8, 3, lo[3], lo[3], hi[3] - lo[3], 0, 0, 8, 0); else SH(67, 8, 3, memsz, filesz, 0, 0, 0, 8, 0);
    SH(72, 3, 0, 0, up(filesz, 8), sizeof names, 0, 0, 1, 0);
    { uint8_t z[8] = {0}; size_t pad = (size_t)(up(filesz, 8) - filesz);
      rch_buf_put(out, z, pad);
      rch_buf_put(out, names, sizeof names);
      rch_buf_put(out, sh, sizeof sh);
      { uint8_t *hd = out->data; p64(hd + 40, shoff); p16(hd + 58, 64); p16(hd + 60, nsh); p16(hd + 62, nsh - 1); } }
  }
  ok = 1;
done:
  free(cls); free(addr); free(def); free(needgot); free(needstub); free(isimp); free(dynidx); free(gotoff); free(stuboff); free(tab); free(dr); free(img); free(dynstr);
  return ok;
}
