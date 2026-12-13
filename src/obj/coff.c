/* coff.c - COFF (PE/COFF object) writer for AMD64.
 *
 * Relocations carry no addend field in COFF: the addend lives in the section
 * contents, so it is patched into a copy of the data while writing. PC-relative
 * kinds are relative to the end of the 4-byte field, hence addend + 4.
 * Weak and COMDAT symbols are written as ordinary external definitions.
 */
#include "obj.h"

static void w16(rch_buf *b, uint32_t v) { rch_buf_u16(b, v); }
static void w32(rch_buf *b, uint32_t v) { rch_buf_u32(b, v); }

static uint32_t sec_chars(const obj_sec *s) {
  uint32_t c = 0, a = 1, lg = 0;
  switch (s->kind) {
    case SEC_BSS: c = 0x80; break;
    case SEC_TEXT: case SEC_COMDAT_TEXT: c = 0x20; break;
    case SEC_DEBUG_LINE: case SEC_DEBUG_INFO: case SEC_DEBUG_ABBREV: case SEC_DEBUG_STR: case SEC_DEBUG_S: case SEC_DEBUG_T:
      c = 0x40 | 0x02000000; break; /* discardable */
    case SEC_DRECTVE: c = 0x00000200 | 0x00000800; break;
    default: c = 0x40; break;
  }
  if (s->flags & SECF_READ) c |= 0x40000000;
  if (s->flags & SECF_WRITE) c |= 0x80000000u;
  if (s->flags & SECF_EXEC) c |= 0x20000000;
  if (s->kind == SEC_PDATA || s->kind == SEC_XDATA) c |= 0x40000000;
  while (a < s->align && lg < 13) { a <<= 1; lg++; }
  if (s->kind != SEC_DRECTVE && !(c & 0x02000000)) c |= (lg + 1) << 20;
  return c;
}

static int reloc_type(obj_reloc_kind k) {
  switch (k) {
    case RELOC_ABS64: return 1;
    case RELOC_ABS32: return 2;
    case RELOC_ADDR32NB: return 3;
    case RELOC_PC32: case RELOC_CALL: case RELOC_GOTPC32: return 4;
    case RELOC_SECTION: return 10;
    case RELOC_SECREL32: return 11;
    default: return -1;
  }
}

bool rch_coff_write(const rch_obj *o, rch_buf *out) {
  size_t i, k, nsec = 0, strsz = 4;
  size_t *secmap, *nrel, *relcount;
  rch_buf strtab;
  rch_buf *datacopy;
  uint32_t off, symoff;
  const rch_host_t *h = o->host;
  bool ok = true;
  if (o->arch != ARCH_X86_64) return false;

  secmap = rch_host_alloc(h, (o->nsecs + 1) * sizeof(size_t), 8);
  nrel = rch_host_alloc(h, (o->nsecs + 1) * sizeof(size_t), 8);
  relcount = nrel;
  datacopy = rch_host_alloc(h, (o->nsecs + 1) * sizeof(rch_buf), 8);
  if (!secmap || !nrel || !datacopy) return false;
  memset(nrel, 0, (o->nsecs + 1) * sizeof(size_t));
  for (i = 0; i < o->nsecs; i++) {
    if (o->secs[i].kind == SEC_NOTE_STACK || o->secs[i].kind == SEC_EHFRAME) secmap[i] = 0;
    else secmap[i] = ++nsec;
    rch_buf_init(&datacopy[i], h);
    rch_buf_put(&datacopy[i], o->secs[i].data.data, o->secs[i].data.len);
  }
  rch_buf_init(&strtab, h);
  w32(&strtab, 0);
  /* section names longer than 8 bytes go to the string table */
  for (i = 0; i < o->nsecs; i++) if (secmap[i] && strlen(o->secs[i].name) > 8) { strsz += strlen(o->secs[i].name) + 1; }
  (void)strsz;

  for (k = 0; k < o->nrelocs; k++) {
    const obj_reloc *r = &o->relocs[k];
    int t = reloc_type(r->kind);
    uint8_t *p;
    if (t < 0 || !secmap[r->sec] || r->off + (t == 1 ? 8 : 4) > datacopy[r->sec].len) { ok = false; break; }
    relcount[r->sec]++;
    p = datacopy[r->sec].data + r->off;
    if (t == 1) { uint64_t a = (uint64_t)r->addend; memcpy(p, &a, 8); }
    else {
      int32_t a = (int32_t)(r->addend + (t == 4 ? 4 : 0));
      memcpy(p, &a, 4);
    }
  }
  if (!ok) goto done;

  /* layout */
  off = 20 + 40 * (uint32_t)nsec;
  {
    uint32_t *rawoff = rch_host_alloc(h, (o->nsecs + 1) * 4, 4), *reloff = rch_host_alloc(h, (o->nsecs + 1) * 4, 4);
    uint32_t *nameoff = rch_host_alloc(h, (o->nsecs + 1) * 4, 4);
    uint32_t *symname = rch_host_alloc(h, (o->nsyms + 1) * 4, 4);
    for (i = 0; i < o->nsecs; i++) {
      nameoff[i] = 0;
      if (!secmap[i]) continue;
      if (strlen(o->secs[i].name) > 8) { nameoff[i] = (uint32_t)strtab.len; rch_buf_str(&strtab, o->secs[i].name); rch_buf_u8(&strtab, 0); }
      rawoff[i] = 0;
      if (o->secs[i].kind != SEC_BSS && o->secs[i].data.len) { rawoff[i] = off; off += (uint32_t)o->secs[i].data.len; }
    }
    for (i = 0; i < o->nsecs; i++) {
      reloff[i] = 0;
      if (!secmap[i] || !relcount[i]) continue;
      reloff[i] = off; off += (uint32_t)relcount[i] * 10;
    }
    symoff = off;
    for (i = 0; i < o->nsyms; i++) {
      symname[i] = 0;
      if (strlen(o->syms[i].name) > 8) { symname[i] = (uint32_t)strtab.len; rch_buf_str(&strtab, o->syms[i].name); rch_buf_u8(&strtab, 0); }
    }

    /* header */
    w16(out, 0x8664); w16(out, (uint32_t)nsec); w32(out, 0); w32(out, symoff); w32(out, (uint32_t)o->nsyms);
    w16(out, 0); w16(out, 0);
    for (i = 0; i < o->nsecs; i++) {
      const obj_sec *s = &o->secs[i];
      char nm[8];
      size_t z;
      if (!secmap[i]) continue;
      memset(nm, 0, 8);
      if (nameoff[i]) {
        /* "/<decimal offset>" */
        char tmp[16];
        unsigned v = nameoff[i];
        int n = 0, q;
        do { tmp[n++] = (char)('0' + v % 10); v /= 10; } while (v);
        nm[0] = '/';
        for (q = 0; q < n && q < 7; q++) nm[1 + q] = tmp[n - 1 - q];
      } else {
        for (z = 0; z < 8 && s->name[z]; z++) nm[z] = s->name[z];
      }
      rch_buf_put(out, nm, 8);
      w32(out, 0); w32(out, 0);
      w32(out, s->kind == SEC_BSS ? (uint32_t)s->bss_size : (uint32_t)s->data.len);
      w32(out, rawoff[i]);
      w32(out, reloff[i]);
      w32(out, 0);
      w16(out, (uint32_t)relcount[i]); w16(out, 0);
      w32(out, sec_chars(s));
    }
    for (i = 0; i < o->nsecs; i++)
      if (secmap[i] && o->secs[i].kind != SEC_BSS && o->secs[i].data.len) rch_buf_put(out, datacopy[i].data, datacopy[i].len);
    for (i = 0; i < o->nsecs; i++) {
      if (!secmap[i] || !relcount[i]) continue;
      for (k = 0; k < o->nrelocs; k++) {
        const obj_reloc *r = &o->relocs[k];
        if ((size_t)r->sec != i) continue;
        w32(out, (uint32_t)r->off); w32(out, (uint32_t)r->sym); w16(out, (uint32_t)reloc_type(r->kind));
      }
    }
    for (i = 0; i < o->nsyms; i++) {
      const obj_sym *s = &o->syms[i];
      char nm[8];
      memset(nm, 0, 8);
      if (symname[i]) { /* zeros then the string table offset */ nm[4] = (char)(symname[i] & 0xff); nm[5] = (char)(symname[i] >> 8 & 0xff); nm[6] = (char)(symname[i] >> 16 & 0xff); nm[7] = (char)(symname[i] >> 24 & 0xff); }
      else memcpy(nm, s->name, strlen(s->name));
      rch_buf_put(out, nm, 8);
      w32(out, s->sec >= 0 ? (uint32_t)s->value : 0);
      w16(out, s->sec >= 0 && secmap[s->sec] ? (uint32_t)secmap[s->sec] : 0);
      w16(out, s->type == SYM_FUNC ? 0x20 : 0);
      rch_buf_u8(out, s->type == SYM_SECTION || s->bind == BIND_LOCAL ? 3 : 2);
      rch_buf_u8(out, 0);
    }
    /* string table: size includes its own 4 bytes */
    { uint32_t total = (uint32_t)strtab.len; strtab.data[0] = (uint8_t)total; strtab.data[1] = (uint8_t)(total >> 8); strtab.data[2] = (uint8_t)(total >> 16); strtab.data[3] = (uint8_t)(total >> 24); }
    rch_buf_put(out, strtab.data, strtab.len);
    rch_host_free(h, rawoff, (o->nsecs + 1) * 4, 4);
    rch_host_free(h, reloff, (o->nsecs + 1) * 4, 4);
    rch_host_free(h, nameoff, (o->nsecs + 1) * 4, 4);
    rch_host_free(h, symname, (o->nsyms + 1) * 4, 4);
  }
done:
  for (i = 0; i < o->nsecs; i++) rch_buf_free(&datacopy[i]);
  rch_buf_free(&strtab);
  rch_host_free(h, secmap, (o->nsecs + 1) * sizeof(size_t), 8);
  rch_host_free(h, nrel, (o->nsecs + 1) * sizeof(size_t), 8);
  rch_host_free(h, datacopy, (o->nsecs + 1) * sizeof(rch_buf), 8);
  return ok;
}
