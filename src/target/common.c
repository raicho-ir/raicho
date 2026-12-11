/* common.c - pieces shared by all machine backends: global data layout with
 * its symbols and relocations, and the DWARF line/info sections. */
#include <stdio.h>
#include "target.h"

bool rch_is_local_sym(const rch_module *m, uint32_t s) {
  if (s & RCH_SYM_FUNC_BIT) {
    const rch_func *f = m->funcs[s & ~RCH_SYM_FUNC_BIT];
    return f->nblocks && (f->link == RCH_LINK_INTERNAL || f->vis == RCH_VIS_HIDDEN);
  } else {
    const rch_global *g = &m->globals[s];
    return g->link != RCH_LINK_EXTERN_DECL && (g->link == RCH_LINK_INTERNAL || g->vis == RCH_VIS_HIDDEN);
  }
}

static obj_bind bind_of(unsigned link) {
  if (link == RCH_LINK_INTERNAL) return BIND_LOCAL;
  if (link == RCH_LINK_WEAK || link == RCH_LINK_COMDAT) return BIND_WEAK;
  return BIND_GLOBAL;
}


/* Lay out all globals (.rodata/.data/.bss/.tdata/.tbss/custom sections), create the
 * symbols for globals and functions, and apply the globals' own relocations. */
rch_status rch_emit_globals(rch_module *m, rch_obj *o, int os, int32_t *fsym, int32_t *gsym, rch_diag_list *dl) {
  size_t i, q;
  int32_t sec_data = -1, sec_ro = -1, sec_bss = -1;
  /* data */
  for (i = 0; i < m->nglobals; i++) {
    rch_global *g = &m->globals[i];
    int32_t *sp;
    uint64_t off, al = g->align ? g->align : 1;
    int32_t sec;
    if (g->link == RCH_LINK_EXTERN_DECL) {
      gsym[i] = rch_obj_add_symbol(o, g->name, -1, 0, 0, BIND_GLOBAL, (g->flags & RCH_GF_TLS) ? SYM_TLS : SYM_DATA, g->vis);
      continue;
    }
    if (g->flags & RCH_GF_TLS) {
      if (os != OS_LINUX) {
        rch_diag_add(dl, "E0001", RCH_SEV_ERROR, -1, -1, -1, "thread-local global '%s' is only supported on Linux", g->name);
        rch_v1_obj_free(o);
        return RCH_ERR_SELECT;
      }
      sec = g->has_init ? rch_obj_find_section(o, ".tdata") : rch_obj_find_section(o, ".tbss");
      if (sec < 0) sec = g->has_init ? rch_obj_add_section(o, ".tdata", SEC_TLS_DATA, SECF_READ | SECF_WRITE | SECF_ALLOC, 1)
                                     : rch_obj_add_section(o, ".tbss", SEC_TLS_BSS, SECF_READ | SECF_WRITE | SECF_ALLOC, 1);
      if (al > o->secs[sec].align) o->secs[sec].align = (uint32_t)al;
      if (o->secs[sec].kind == SEC_TLS_BSS) {
        off = (o->secs[sec].bss_size + al - 1) / al * al;
        o->secs[sec].bss_size = off + g->size;
      } else {
        rch_buf_align(&o->secs[sec].data, (size_t)al);
        off = o->secs[sec].data.len;
        if (g->init_len) rch_buf_put(&o->secs[sec].data, g->init, (size_t)(g->init_len < g->size ? g->init_len : g->size));
        if (g->init_len < g->size) rch_buf_zero(&o->secs[sec].data, (size_t)(g->size - g->init_len));
      }
      gsym[i] = rch_obj_add_symbol(o, g->name, sec, off, g->size, bind_of(g->link), SYM_TLS, g->vis);
      continue;
    }
    if (g->section) {
      sec = rch_obj_find_section(o, g->section);
      if (sec < 0) sec = rch_obj_add_section(o, g->section, SEC_CUSTOM, SECF_READ | ((g->flags & RCH_GF_CONST) ? 0 : SECF_WRITE) | SECF_ALLOC, (uint32_t)al);
    } else if (g->flags & RCH_GF_CONST) {
      if (sec_ro < 0) sec_ro = rch_obj_add_section(o, ".rodata", SEC_RODATA, SECF_READ | SECF_ALLOC, 1);
      sec = sec_ro;
    } else if (g->has_init) {
      if (sec_data < 0) sec_data = rch_obj_add_section(o, ".data", SEC_DATA, SECF_READ | SECF_WRITE | SECF_ALLOC, 1);
      sec = sec_data;
    } else {
      if (sec_bss < 0) sec_bss = rch_obj_add_section(o, ".bss", SEC_BSS, SECF_READ | SECF_WRITE | SECF_ALLOC, 1);
      sec = sec_bss;
    }
    if (al > o->secs[sec].align) o->secs[sec].align = (uint32_t)al;
    if (o->secs[sec].kind == SEC_BSS) {
      off = (o->secs[sec].bss_size + al - 1) / al * al;
      o->secs[sec].bss_size = off + g->size;
    } else {
      rch_buf_align(&o->secs[sec].data, (size_t)al);
      off = o->secs[sec].data.len;
      if (g->has_init && g->init_len) rch_buf_put(&o->secs[sec].data, g->init, (size_t)(g->init_len < g->size ? g->init_len : g->size));
      if (g->has_init && g->init_len < g->size) rch_buf_zero(&o->secs[sec].data, (size_t)(g->size - g->init_len));
      else if (!g->has_init) rch_buf_zero(&o->secs[sec].data, (size_t)g->size);
    }
    sp = &gsym[i];
    *sp = rch_obj_add_symbol(o, g->name, sec, off, g->size, bind_of(g->link), SYM_DATA, g->vis);
  }
  for (i = 0; i < m->nfuncs; i++) {
    rch_func *f = m->funcs[i];
    bool def = f->nblocks && f->link != RCH_LINK_EXTERN_DECL;
    fsym[i] = rch_obj_add_symbol(o, f->name, -1, 0, 0, def ? bind_of(f->link) : BIND_GLOBAL, SYM_FUNC, f->vis);
  }
  /* global relocations (need all symbols) */
  for (i = 0; i < m->nglobals; i++) {
    rch_global *g = &m->globals[i];
    const obj_sym *gs;
    if (g->link == RCH_LINK_EXTERN_DECL) continue;
    gs = &o->syms[gsym[i]];
    for (q = 0; q < g->nrelocs; q++) {
      uint32_t tg = g->relocs[q].target;
      int32_t ts = (tg & RCH_SYM_FUNC_BIT) ? fsym[tg & ~RCH_SYM_FUNC_BIT] : gsym[tg];
      rch_obj_add_reloc(o, gs->sec, gs->value + g->relocs[q].off, RELOC_ABS64, ts, g->relocs[q].addend);
    }
  }
  return RCH_OK;
}

/* DWARF 5: .debug_line, .debug_abbrev and .debug_info (one compile unit with a
 * subprogram per function), so that addr2line and debuggers can map machine
 * code back to the IR's source locations. */
static void put_uleb(rch_buf *b, uint64_t v) { rch_buf_uleb(b, v); }

void rch_emit_dwarf(rch_module *m, rch_obj *o, int os, int32_t text_sec, const int32_t *fsym, const lrow *lines, size_t nlines, size_t code_len) {
  int32_t tsym, sl, si, sa, lsym;
  rch_buf *b;
  size_t i, hdr_len_at, prog_start, cur_line = 1, cur_col = 0, prev_off, first, ulen;
  uint32_t cur_file = 1;
  /* abbrev 1: compile_unit (children), 2: subprogram */
  static const uint8_t abbrev[] = {
    1, 0x11, 1, 0x25, 0x08, 0x13, 0x05, 0x03, 0x08, 0x10, 0x17, 0x11, 0x01, 0x12, 0x07, 0, 0,
    2, 0x2e, 0, 0x03, 0x08, 0x11, 0x01, 0x12, 0x07, 0, 0,
    0};
  if (!nlines) return;
  tsym = rch_obj_add_symbol(o, ".text", text_sec, 0, 0, BIND_LOCAL, SYM_SECTION, 0);
  sa = rch_obj_add_section(o, ".debug_abbrev", SEC_DEBUG_ABBREV, 0, 1);
  si = rch_obj_add_section(o, ".debug_info", SEC_DEBUG_INFO, 0, 1);
  sl = rch_obj_add_section(o, ".debug_line", SEC_DEBUG_LINE, 0, 1);
  lsym = rch_obj_add_symbol(o, ".debug_line", sl, 0, 0, BIND_LOCAL, SYM_SECTION, 0);
  rch_buf_put(&o->secs[sa].data, abbrev, sizeof abbrev);

  b = &o->secs[si].data;
  ulen = b->len;
  rch_buf_u32(b, 0);
  rch_buf_u16(b, 5);
  rch_buf_u8(b, 1);  /* DW_UT_compile */
  rch_buf_u8(b, 8);  /* address size */
  rch_buf_u32(b, 0); /* abbrev offset */
  put_uleb(b, 1);
  rch_buf_str(b, "raicho"); rch_buf_u8(b, 0);
  rch_buf_u16(b, 0x8001);
  rch_buf_str(b, m->nfiles ? m->files[0] : "module"); rch_buf_u8(b, 0);
  rch_buf_u32(b, 0);
  rch_obj_add_reloc(o, si, b->len - 4, os == OS_WINDOWS ? RELOC_SECREL32 : RELOC_ABS32, lsym, 0);
  rch_buf_u64(b, 0);
  rch_obj_add_reloc(o, si, b->len - 8, RELOC_ABS64, tsym, 0);
  rch_buf_u64(b, code_len);
  for (i = 0; i < m->nfuncs; i++) {
    const obj_sym *fs = &o->syms[fsym[i]];
    if (fs->sec != text_sec || !fs->size) continue;
    put_uleb(b, 2);
    rch_buf_str(b, m->funcs[i]->name); rch_buf_u8(b, 0);
    rch_buf_u64(b, 0);
    rch_obj_add_reloc(o, si, b->len - 8, RELOC_ABS64, fsym[i], 0);
    rch_buf_u64(b, fs->size);
  }
  rch_buf_u8(b, 0); /* end of children */
  rch_buf_patch32(b, ulen, (uint32_t)(b->len - ulen - 4));

  b = &o->secs[sl].data;
  rch_buf_u32(b, 0);
  rch_buf_u16(b, 5);
  rch_buf_u8(b, 8); rch_buf_u8(b, 0);
  hdr_len_at = b->len;
  rch_buf_u32(b, 0);
  rch_buf_u8(b, 1); rch_buf_u8(b, 1); rch_buf_u8(b, 1);
  rch_buf_u8(b, (uint32_t)-5); rch_buf_u8(b, 14); rch_buf_u8(b, 13);
  { static const uint8_t lens[12] = {0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1}; rch_buf_put(b, lens, 12); }
  /* directory table: one entry "." (path, DW_FORM_string) */
  rch_buf_u8(b, 1); put_uleb(b, 1); put_uleb(b, 0x08);
  put_uleb(b, 1); rch_buf_str(b, "."); rch_buf_u8(b, 0);
  /* file table: path (string) and directory index (udata) */
  rch_buf_u8(b, 2); put_uleb(b, 1); put_uleb(b, 0x08); put_uleb(b, 2); put_uleb(b, 0x0f);
  put_uleb(b, m->nfiles);
  for (i = 0; i < m->nfiles; i++) { rch_buf_str(b, m->files[i]); rch_buf_u8(b, 0); put_uleb(b, 0); }
  prog_start = b->len;
  rch_buf_patch32(b, hdr_len_at, (uint32_t)(prog_start - hdr_len_at - 4));
  first = lines[0].off;
  rch_buf_u8(b, 0); put_uleb(b, 9); rch_buf_u8(b, 2);
  rch_buf_u64(b, 0);
  rch_obj_add_reloc(o, sl, b->len - 8, RELOC_ABS64, tsym, (int64_t)first);
  prev_off = first;
  for (i = 0; i < nlines; i++) {
    const rch_loc *lc = &m->locs[lines[i].loc];
    uint32_t file = lc->file; /* DWARF 5 file numbers start at 0 */
    if (file != cur_file) { rch_buf_u8(b, 4); put_uleb(b, file); cur_file = file; }
    if (lc->col != cur_col) { rch_buf_u8(b, 5); put_uleb(b, lc->col); cur_col = lc->col; }
    if (lc->line != cur_line) { rch_buf_u8(b, 3); rch_buf_sleb(b, (int64_t)lc->line - (int64_t)cur_line); cur_line = lc->line; }
    if (lines[i].off != prev_off) { rch_buf_u8(b, 2); put_uleb(b, lines[i].off - prev_off); prev_off = lines[i].off; }
    rch_buf_u8(b, 1);
  }
  rch_buf_u8(b, 2); put_uleb(b, code_len - prev_off);
  rch_buf_u8(b, 0); put_uleb(b, 1); rch_buf_u8(b, 1);
  rch_buf_patch32(b, 0, (uint32_t)(b->len - 4));
}

