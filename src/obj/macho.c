/* macho.c - Mach-O (MH_OBJECT) writer for x86-64 and arm64 macOS.
 *
 * One unnamed segment holds every section. Relocations always go through a
 * symbol (r_extern = 1). x86-64 has no addend field in the relocation record:
 * the addend is written into the section contents (pc-relative kinds are
 * relative to the end of the 4-byte field, hence addend + 4). arm64 carries
 * non-zero addends in a preceding ARM64_RELOC_ADDEND record. Symbol names get
 * the leading underscore. Unwind, DWARF and thread-local data are not emitted.
 */
#include "obj.h"

#define N_EXT 0x01
#define N_PEXT 0x10
#define N_SECT 0x0e
#define N_WEAK_DEF 0x0080

static void w32(rch_buf *b, uint32_t v) { rch_buf_u32(b, v); }
static void name16(rch_buf *b, const char *s) {
  char t[16] = {0};
  size_t n = strlen(s);
  memcpy(t, s, n > 16 ? 16 : n);
  rch_buf_put(b, t, 16);
}

/* __TEXT/__DATA section names (16 byte limit) */
static void sec_names(const obj_sec *s, char *seg, char *nm) {
  const char *base = s->name[0] == '.' ? s->name + 1 : s->name;
  switch (s->kind) {
    case SEC_TEXT: strcpy(seg, "__TEXT"); strcpy(nm, "__text"); return;
    case SEC_RODATA: strcpy(seg, "__TEXT"); strcpy(nm, "__const"); return;
    case SEC_DATA: strcpy(seg, "__DATA"); strcpy(nm, "__data"); return;
    case SEC_BSS: strcpy(seg, "__DATA"); strcpy(nm, "__bss"); return;
    default: break;
  }
  strcpy(seg, (s->flags & SECF_WRITE) ? "__DATA" : "__TEXT");
  nm[0] = '_'; nm[1] = '_';
  strncpy(nm + 2, base, 13);
  nm[15] = 0;
}

static int included(const obj_sec *s) {
  switch (s->kind) {
    case SEC_TEXT: case SEC_RODATA: case SEC_DATA: case SEC_BSS: case SEC_CUSTOM: return (s->flags & SECF_ALLOC) != 0;
    default: return 0;
  }
}

static uint32_t log2u(uint32_t a) { uint32_t l = 0; while ((1u << l) < a && l < 15) l++; return l; }

typedef struct { uint32_t addr_in_sec, symnum, type, len, pcrel, ext; int64_t addend; } mrel;

bool rch_macho_write(const rch_obj *o, rch_buf *out) {
  const rch_host_t *h = o->host;
  bool a64 = o->arch == ARCH_AARCH64, ok = true;
  size_t i, k, nsec = 0, nsym = 0, nl = 0, nx = 0, nu = 0;
  int *secmap = NULL, *symmap = NULL, *order = NULL;
  uint64_t *secaddr = NULL;
  uint32_t *secoff = NULL, *reloff = NULL, *nrel = NULL;
  rch_buf *copy = NULL, rels;
  uint64_t addr = 0;
  uint32_t off, symoff, stroff, ncmds, cmdsize;
  if (o->arch != ARCH_X86_64 && o->arch != ARCH_AARCH64) return false;
  secmap = rch_host_alloc(h, (o->nsecs + 1) * sizeof(int), 8);
  symmap = rch_host_alloc(h, (o->nsyms + 1) * sizeof(int), 8);
  order = rch_host_alloc(h, (o->nsyms + 1) * sizeof(int), 8);
  secaddr = rch_host_alloc(h, (o->nsecs + 1) * 8, 8);
  secoff = rch_host_alloc(h, (o->nsecs + 1) * 4, 4);
  reloff = rch_host_alloc(h, (o->nsecs + 1) * 4, 4);
  nrel = rch_host_alloc(h, (o->nsecs + 1) * 4, 4);
  copy = rch_host_alloc(h, (o->nsecs + 1) * sizeof(rch_buf), 8);
  if (!secmap || !symmap || !order || !secaddr || !secoff || !reloff || !nrel || !copy) return false;
  memset(nrel, 0, (o->nsecs + 1) * 4);
  rch_buf_init(&rels, h);

  for (i = 0; i < o->nsecs; i++) {
    const obj_sec *s = &o->secs[i];
    secmap[i] = -1;
    rch_buf_init(&copy[i], h);
    if (!included(s)) continue;
    secmap[i] = (int)++nsec;
    {
      uint64_t al = s->align ? s->align : 1;
      addr = (addr + al - 1) / al * al;
      secaddr[i] = addr;
      addr += s->kind == SEC_BSS ? s->bss_size : s->data.len;
    }
    if (s->kind != SEC_BSS && s->data.len) rch_buf_put(&copy[i], s->data.data, s->data.len);
  }

  /* symbol order: locals, defined externals, undefined */
  for (i = 0; i < o->nsyms; i++) {
    const obj_sym *s = &o->syms[i];
    symmap[i] = -1;
    if (s->type == SYM_SECTION) continue;
    if (s->sec >= 0 && secmap[s->sec] < 0) continue;
    if (s->sec >= 0 && s->bind == BIND_LOCAL) nl++;
    else if (s->sec >= 0) nx++;
    else nu++;
  }
  {
    size_t il = 0, ix = nl, iu = nl + nx;
    for (i = 0; i < o->nsyms; i++) {
      const obj_sym *s = &o->syms[i];
      size_t at;
      if (s->type == SYM_SECTION || (s->sec >= 0 && secmap[s->sec] < 0)) continue;
      at = s->sec >= 0 ? (s->bind == BIND_LOCAL ? il++ : ix++) : iu++;
      order[at] = (int)i;
      symmap[i] = (int)at;
    }
    nsym = nl + nx + nu;
  }

  /* relocations: encode, patching addends into the data copies */
  {
    uint32_t sidx;
    for (sidx = 0; sidx < o->nsecs && ok; sidx++) {
      if (secmap[sidx] < 0) continue;
      reloff[sidx] = (uint32_t)rels.len / 8; /* provisional: counted in records */
      for (k = 0; k < o->nrelocs && ok; k++) {
        const obj_reloc *r = &o->relocs[k];
        uint32_t type, len = 2, pcrel = 1;
        int64_t add = r->addend;
        int sm;
        uint8_t *fld;
        if ((uint32_t)r->sec != sidx) continue;
        sm = symmap[r->sym];
        if (sm < 0) { ok = false; break; }
        if (a64) {
          switch (r->kind) {
            case RELOC_CALL: type = 2; break;
            case RELOC_PAGE21: type = 3; break;
            case RELOC_PAGEOFF12: type = 4; pcrel = 0; break;
            case RELOC_GOT_PAGE21: type = 5; break;
            case RELOC_GOT_LO12: type = 6; pcrel = 0; break;
            case RELOC_ABS64: type = 0; len = 3; pcrel = 0; break;
            case RELOC_ABS32: type = 0; pcrel = 0; break;
            default: ok = false; continue;
          }
          if (add && type >= 2 && type <= 4) { /* explicit addend record */
            w32(&rels, (uint32_t)r->off);
            w32(&rels, ((uint32_t)add & 0xffffffu) | 2u << 25 | 10u << 28);
            nrel[sidx]++;
            add = 0;
          }
          if (r->kind == RELOC_ABS64 || r->kind == RELOC_ABS32) {
            fld = copy[sidx].data + r->off;
            for (i = 0; i < (len == 3 ? 8u : 4u); i++) fld[i] = (uint8_t)((uint64_t)add >> (8 * i));
            add = 0;
          }
        } else {
          switch (r->kind) {
            case RELOC_PC32: type = 1; break;
            case RELOC_CALL: type = 2; break;
            case RELOC_GOTPC32: type = 3; break;
            case RELOC_ABS64: type = 0; len = 3; pcrel = 0; break;
            case RELOC_ABS32: type = 0; pcrel = 0; break;
            default: ok = false; continue;
          }
          fld = copy[sidx].data + r->off;
          if (pcrel) add += 4;
          for (i = 0; i < (len == 3 ? 8u : 4u); i++) fld[i] = (uint8_t)((uint64_t)add >> (8 * i));
          add = 0;
        }
        w32(&rels, (uint32_t)r->off);
        w32(&rels, (uint32_t)sm | pcrel << 24 | len << 25 | 1u << 27 | type << 28);
        nrel[sidx]++;
      }
    }
  }
  if (!ok) goto done;

  cmdsize = (uint32_t)(72 + 80 * nsec) + 24 /* symtab */ + 80 /* dysymtab */ + 24 /* build version */;
  ncmds = 4;
  off = 32 + cmdsize;
  for (i = 0; i < o->nsecs; i++) {
    const obj_sec *s = &o->secs[i];
    if (secmap[i] < 0) continue;
    if (s->kind == SEC_BSS) { secoff[i] = 0; continue; }
    off = (off + (s->align ? s->align : 1) - 1) / (s->align ? s->align : 1) * (s->align ? s->align : 1);
    secoff[i] = off;
    off += (uint32_t)copy[i].len;
  }
  off = (off + 7) & ~7u;
  {
    uint32_t roff = off, cum = 0;
    for (i = 0; i < o->nsecs; i++) {
      if (secmap[i] < 0) continue;
      reloff[i] = nrel[i] ? roff + cum * 8 : 0;
      cum += nrel[i];
    }
    off = roff + cum * 8;
  }
  off = (off + 7) & ~7u;
  symoff = off;
  off += (uint32_t)(nsym * 16);
  stroff = off;

  /* string table */
  {
    uint32_t *stridx = rch_host_alloc(h, (nsym + 1) * 4, 4);
    rch_buf sb;
    if (!stridx) { ok = false; goto done; }
    rch_buf_init(&sb, h);
    rch_buf_put(&sb, " \0", 2);
    for (k = 0; k < nsym; k++) {
      const obj_sym *s = &o->syms[order[k]];
      stridx[k] = (uint32_t)sb.len;
      rch_buf_u8(&sb, '_');
      rch_buf_put(&sb, s->name, strlen(s->name) + 1);
    }
    while (sb.len % 8) rch_buf_u8(&sb, 0);

    /* header */
    w32(out, 0xfeedfacfu);
    w32(out, a64 ? 0x0100000cu : 0x01000007u);
    w32(out, a64 ? 0 : 3);
    w32(out, 1); /* MH_OBJECT */
    w32(out, ncmds);
    w32(out, cmdsize);
    w32(out, 0x2000); /* MH_SUBSECTIONS_VIA_SYMBOLS */
    w32(out, 0);
    /* segment */
    w32(out, 0x19);
    w32(out, (uint32_t)(72 + 80 * nsec));
    rch_buf_zero(out, 16);
    rch_buf_u64(out, 0);
    rch_buf_u64(out, addr);
    {
      uint32_t first = 0, end = 0;
      for (i = 0; i < o->nsecs; i++) if (secmap[i] >= 0 && o->secs[i].kind != SEC_BSS) {
        if (!first) first = secoff[i];
        end = secoff[i] + (uint32_t)copy[i].len;
      }
      if (!first) first = end = 32 + cmdsize;
      rch_buf_u64(out, first);
      rch_buf_u64(out, end - first);
    }
    w32(out, 7); w32(out, 7);
    w32(out, (uint32_t)nsec);
    w32(out, 0);
    for (i = 0; i < o->nsecs; i++) {
      const obj_sec *s = &o->secs[i];
      char seg[16], nm[16];
      uint32_t fl = 0;
      if (secmap[i] < 0) continue;
      sec_names(s, seg, nm);
      name16(out, nm);
      name16(out, seg);
      rch_buf_u64(out, secaddr[i]);
      rch_buf_u64(out, s->kind == SEC_BSS ? s->bss_size : (uint64_t)copy[i].len);
      w32(out, secoff[i]);
      w32(out, log2u(s->align ? s->align : 1));
      w32(out, reloff[i]);
      w32(out, nrel[i]);
      if (s->kind == SEC_TEXT) fl = 0x80000400u;
      else if (s->kind == SEC_BSS) fl = 1;
      w32(out, fl);
      w32(out, 0); w32(out, 0); w32(out, 0);
    }
    /* symtab */
    w32(out, 2); w32(out, 24); w32(out, symoff); w32(out, (uint32_t)nsym); w32(out, stroff); w32(out, (uint32_t)sb.len);
    /* dysymtab */
    w32(out, 0xb); w32(out, 80);
    w32(out, 0); w32(out, (uint32_t)nl);
    w32(out, (uint32_t)nl); w32(out, (uint32_t)nx);
    w32(out, (uint32_t)(nl + nx)); w32(out, (uint32_t)nu);
    for (i = 0; i < 12; i++) w32(out, 0);
    /* build version: macOS 11.0 */
    w32(out, 0x32); w32(out, 24); w32(out, 1); w32(out, 0x000b0000); w32(out, 0x000b0000); w32(out, 0);

    for (i = 0; i < o->nsecs; i++) {
      if (secmap[i] < 0 || o->secs[i].kind == SEC_BSS) continue;
      while (out->len < secoff[i]) rch_buf_u8(out, 0);
      rch_buf_put(out, copy[i].data, copy[i].len);
    }
    while (out->len % 8) rch_buf_u8(out, 0);
    /* relocations were generated per section in order: emit them in the same order */
    rch_buf_put(out, rels.data, rels.len);
    while (out->len % 8) rch_buf_u8(out, 0);
    for (k = 0; k < nsym; k++) {
      const obj_sym *s = &o->syms[order[k]];
      uint32_t type;
      uint32_t desc = 0;
      uint64_t val;
      w32(out, stridx[k]);
      if (s->sec < 0) { type = N_EXT; val = 0; }
      else {
        type = N_SECT | (s->bind == BIND_LOCAL ? 0 : N_EXT);
        if (s->bind != BIND_LOCAL && s->vis == RCH_VIS_HIDDEN) type |= N_PEXT;
        if (s->bind == BIND_WEAK) desc |= N_WEAK_DEF;
        val = secaddr[s->sec] + s->value;
      }
      rch_buf_u8(out, type);
      rch_buf_u8(out, s->sec >= 0 ? (uint32_t)secmap[s->sec] : 0);
      rch_buf_u16(out, desc);
      rch_buf_u64(out, val);
    }
    rch_buf_put(out, sb.data, sb.len);
    rch_buf_free(&sb);
    rch_host_free(h, stridx, (nsym + 1) * 4, 4);
  }
done:
  for (i = 0; i < o->nsecs; i++) rch_buf_free(&copy[i]);
  rch_buf_free(&rels);
  rch_host_free(h, secmap, (o->nsecs + 1) * sizeof(int), 8);
  rch_host_free(h, symmap, (o->nsyms + 1) * sizeof(int), 8);
  rch_host_free(h, order, (o->nsyms + 1) * sizeof(int), 8);
  rch_host_free(h, secaddr, (o->nsecs + 1) * 8, 8);
  rch_host_free(h, secoff, (o->nsecs + 1) * 4, 4);
  rch_host_free(h, reloff, (o->nsecs + 1) * 4, 4);
  rch_host_free(h, nrel, (o->nsecs + 1) * 4, 4);
  rch_host_free(h, copy, (o->nsecs + 1) * sizeof(rch_buf), 8);
  return ok && !out->failed;
}
