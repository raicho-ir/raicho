/* common.c - pieces shared by all machine backends: global data layout with
 * its symbols and relocations, and the DWARF line/info sections. */
#include <stdio.h>
#include "target.h"
#include "../cfg.h"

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

/* CodeView (Windows): .debug$S with a string table, file checksum table and one line-number
 * subsection covering the whole text section, plus an empty .debug$T. */
static void cv_sub(rch_buf *b, uint32_t type, const rch_buf *body) {
  rch_buf_u32(b, type); rch_buf_u32(b, (uint32_t)body->len);
}

static void rch_emit_codeview(rch_module *m, rch_obj *o, int32_t text_sec, const lrow *lines, size_t nlines, size_t code_len) {
  int32_t tsym, ss, st;
  rch_buf *b, tmp;
  size_t i, j, nb, *fofs;
  if (!nlines) return;
  tsym = rch_obj_add_symbol(o, ".text", text_sec, 0, 0, BIND_LOCAL, SYM_SECTION, 0);
  ss = rch_obj_add_section(o, ".debug$S", SEC_DEBUG_S, 0, 4);
  st = rch_obj_add_section(o, ".debug$T", SEC_DEBUG_T, 0, 4);
  rch_buf_u32(&o->secs[st].data, 4);
  b = &o->secs[ss].data;
  rch_buf_u32(b, 4); /* CV_SIGNATURE_C13 */
  fofs = rch_arena_alloc(&m->arena, (m->nfiles + 1) * sizeof *fofs, 8);
  /* string table */
  memset(&tmp, 0, sizeof tmp);
  tmp.host = b->host;
  {
    rch_buf sb; size_t pad;
    memset(&sb, 0, sizeof sb); sb.host = b->host;
    rch_buf_u8(&sb, 0);
    for (i = 0; i < m->nfiles; i++) { fofs[i] = sb.len; rch_buf_str(&sb, m->files[i]); rch_buf_u8(&sb, 0); }
    pad = (4 - sb.len % 4) % 4;
    while (pad--) rch_buf_u8(&sb, 0);
    cv_sub(b, 0xF3, &sb); rch_buf_put(b, sb.data, sb.len);
    /* file checksums: 8 bytes per file (no checksum) */
    memset(&sb, 0, sizeof sb); sb.host = b->host;
    for (i = 0; i < m->nfiles; i++) { rch_buf_u32(&sb, (uint32_t)fofs[i]); rch_buf_u8(&sb, 0); rch_buf_u8(&sb, 0); rch_buf_u16(&sb, 0); }
    cv_sub(b, 0xF4, &sb); rch_buf_put(b, sb.data, sb.len);
  }
  /* lines: group consecutive rows of the same file into blocks */
  {
    size_t total = 12, k;
    rch_buf lb; memset(&lb, 0, sizeof lb); lb.host = b->host;
    for (i = 0; i < nlines; i = j) {
      uint32_t file = m->locs[lines[i].loc].file;
      for (j = i; j < nlines && m->locs[lines[j].loc].file == file; j++) {}
      nb = j - i; total += 12 + 8 * nb;
      (void)k;
    }
    rch_buf_u32(b, 0xF2); rch_buf_u32(b, (uint32_t)total);
    rch_buf_u32(b, 0);
    rch_obj_add_reloc(o, ss, b->len - 4, RELOC_SECREL32, tsym, 0);
    rch_buf_u16(b, 0);
    rch_obj_add_reloc(o, ss, b->len - 2, RELOC_SECTION, tsym, 0);
    rch_buf_u16(b, 0);
    rch_buf_u32(b, (uint32_t)code_len);
    for (i = 0; i < nlines; i = j) {
      uint32_t file = m->locs[lines[i].loc].file;
      for (j = i; j < nlines && m->locs[lines[j].loc].file == file; j++) {}
      nb = j - i;
      rch_buf_u32(b, file < m->nfiles ? (uint32_t)(file * 8) : 0);
      rch_buf_u32(b, (uint32_t)nb);
      rch_buf_u32(b, (uint32_t)(12 + 8 * nb));
      for (k = i; k < j; k++) {
        rch_buf_u32(b, (uint32_t)lines[k].off);
        rch_buf_u32(b, (m->locs[lines[k].loc].line & 0xffffffu) | 0x80000000u);
      }
    }
  }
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
  if (os == OS_WINDOWS) { rch_emit_codeview(m, o, text_sec, lines, nlines, code_len); return; }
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


/* ------------------------------------------------- register assignment */

typedef struct ucol { uint32_t *cnt, *upos2, *ub, blk; int pass; size_t *tot; } ucol;
static void use_collect(void *p, uint32_t *v) {
  ucol *u = p;
  if (!u->pass) { u->cnt[*v + 1]++; (*u->tot)++; }
  else u->ub[u->upos2[*v]++] = u->blk;
}
typedef struct wctx { uint64_t *w; uint64_t wt; uint32_t *lo, *hi; uint32_t pos; } wctx;
static void w_use(void *c, uint32_t *v) {
  wctx *x = c;
  x->w[*v] += x->wt;
  if (x->pos < x->lo[*v]) x->lo[*v] = x->pos;
  if (x->pos > x->hi[*v]) x->hi[*v] = x->pos;
}

/* Give the most used integer values one of nregs callee-saved registers (vreg[v] = index, or -1).
 * Values share a register when their live intervals (in block order, stretched over loops and
 * back to the branches that feed block arguments) do not overlap. Callee-saved registers survive
 * calls, so no clobber analysis is needed. floats selects the floating-point values instead of the
 * integer ones (a separate register file). Returns a mask of the register indices used. */

/* frame slots that no slotaddr refers to (promoted to registers by mem2reg) take no space */
uint8_t *rch_slots_in_use(rch_module *m, const rch_func *f) {
  uint8_t *u = rch_arena_alloc(&m->arena, f->nslots + 1, 1);
  size_t bi, q;
  memset(u, 0, f->nslots + 1);
  for (bi = 0; bi < f->nblocks; bi++)
    for (q = 0; q < f->blocks[bi]->nins; q++) {
      const rch_ins *in = &f->blocks[bi]->ins[q];
      if (in->op == RCH_OP_SLOTADDR && in->a < f->nslots) u[in->a] = 1;
    }
  return u;
}

/* live intervals in block order (stretched over loops); weights count touches by loop depth */
static void build_intervals(rch_func *f, uint64_t *w, uint32_t *lo, uint32_t *hi, uint8_t *depth, uint32_t *bs, uint32_t *be) {
  size_t bi, q, nv = f->nvals;
  uint32_t pos = 0, nstamp = 0, *stackb, *mark;
  unsigned k;
  rch_cfg *g;
  wctx c;
  memset(w, 0, (nv + 1) * 8);
  memset(depth, 0, f->nblocks + 1);
  for (q = 0; q < nv; q++) { lo[q] = 0xffffffffu; hi[q] = 0; }
  c.w = w; c.lo = lo; c.hi = hi;
  /* positions follow reverse post-order (control-flow order), not the layout order, so that the
   * interval hull of a value stays short even when blocks are laid out far from their neighbours */
  g = rch_cfg_build(f);
  {
    uint32_t oi;
    for (oi = 0; oi < g->nrpo; oi++) {
      bi = g->rpo[oi];
      bs[bi] = pos++;
      pos += (uint32_t)f->blocks[bi]->nins;
      be[bi] = pos++;
    }
    for (bi = 0; bi < f->nblocks; bi++) {
      if (rch_cfg_reachable(g, (uint32_t)bi)) continue;
      bs[bi] = pos++;
      pos += (uint32_t)f->blocks[bi]->nins;
      be[bi] = pos++;
    }
  }
  rch_cfg_free(g);
  /* natural loops: a back edge goes to a block that dominates its source. The loop body is found by walking
   * the predecessors back to the header; the loop's extent is the hull of its blocks in layout order. */
  g = rch_cfg_build(f);
  stackb = rch_arena_alloc(&f->m->arena, (f->nblocks + 1) * 4, 4);
  mark = rch_arena_alloc(&f->m->arena, (f->nblocks + 1) * 4, 4);
  memset(mark, 0, (f->nblocks + 1) * 4);
  for (bi = 0; bi < f->nblocks; bi++) {
    const rch_block *b = f->blocks[bi];
    if (!rch_cfg_reachable(g, (uint32_t)bi)) continue;
    for (q = 0; q < b->nins; q++)
      for (k = 0; k < b->ins[q].nedges; k++) {
        uint32_t t = b->ins[q].edges[k].to->scratch, sp = 0, m, pk, L, H;
        if (!rch_cfg_dominates(g, t, (uint32_t)bi)) continue;
        nstamp++;
        L = bs[t]; H = be[t];
        mark[t] = nstamp;
        if ((uint32_t)bi != t) { mark[bi] = nstamp; stackb[sp++] = (uint32_t)bi; }
        while (sp) {
          m = stackb[--sp];
          if (bs[m] < L) L = bs[m];
          if (be[m] > H) H = be[m];
          if (depth[m] < 4) depth[m]++;
          for (pk = g->pred_off[m]; pk < g->pred_off[m + 1]; pk++) {
            uint32_t pb = g->pred[pk];
            if (mark[pb] == nstamp || !rch_cfg_reachable(g, pb)) continue;
            mark[pb] = nstamp;
            stackb[sp++] = pb;
          }
        }
        if (depth[t] < 4) depth[t]++;
        (void)L; (void)H;
      }
  }
  rch_cfg_free(g);
  for (bi = 0; bi < f->nblocks; bi++) {
    rch_block *b = f->blocks[bi];
    c.wt = (uint64_t)1 << (3 * depth[bi]);
    for (q = 0; q < b->nargs; q++) {
      uint32_t a = b->argv[q];
      w[a] += c.wt;
      if (bs[bi] < lo[a]) lo[a] = bs[bi];
      if (bs[bi] > hi[a]) hi[a] = bs[bi];
    }
    for (q = 0; q < b->nins; q++) {
      uint32_t r = b->ins[q].res;
      c.pos = bs[bi] + 1 + (uint32_t)q;
      if (r != RCH_NOVAL) {
        w[r] += c.wt;
        if (c.pos < lo[r]) lo[r] = c.pos;
        if (c.pos > hi[r]) hi[r] = c.pos;
      }
      rch_ins_foreach_use(&b->ins[q], w_use, &c);
      for (k = 0; k < b->ins[q].nedges; k++) {
        const rch_edge *ed = &b->ins[q].edges[k];
        size_t z;
        for (z = 0; z < ed->to->nargs; z++) {
          uint32_t a = ed->to->argv[z];
          if (c.pos < lo[a]) lo[a] = c.pos;
          if (c.pos > hi[a]) hi[a] = c.pos;
        }
      }
    }
  }
  /* liveness: a value lives in every block on a path from its definition to a use, whatever the layout order,
   * so walk the predecessors back from each use block to the defining block and cover those blocks */
  {
    uint32_t *defb = rch_arena_alloc(&f->m->arena, (nv + 1) * 4, 4), *cnt = rch_arena_alloc(&f->m->arena, (nv + 2) * 4, 4), *ub = NULL, *upos2 = NULL;
    uint32_t *wst = mark, vi;
    memset(mark, 0, (f->nblocks + 1) * 4);
    size_t tot = 0, nb2 = f->nblocks;
    g = rch_cfg_build(f);
    memset(cnt, 0, (nv + 2) * 4);
    for (q = 0; q < nv; q++) defb[q] = 0xffffffffu;
    for (bi = 0; bi < nb2; bi++) {
      rch_block *b = f->blocks[bi];
      size_t z;
      for (z = 0; z < b->nargs; z++) defb[b->argv[z]] = (uint32_t)bi;
      for (z = 0; z < b->nins; z++) if (b->ins[z].res != RCH_NOVAL) defb[b->ins[z].res] = (uint32_t)bi;
    }
    for (int pass2 = 0; pass2 < 2; pass2++) {
      if (pass2) {
        for (vi = 0; vi < nv; vi++) cnt[vi + 1] += cnt[vi];
        ub = rch_arena_alloc(&f->m->arena, (tot + 1) * 4, 4);
        upos2 = rch_arena_alloc(&f->m->arena, (nv + 2) * 4, 4);
        memcpy(upos2, cnt, (nv + 1) * 4);
      }
      for (bi = 0; bi < nb2; bi++) {
        rch_block *b = f->blocks[bi];
        size_t z;
        for (z = 0; z < b->nins; z++) {
          ucol uc;
          uc.cnt = cnt; uc.upos2 = pass2 ? upos2 : NULL; uc.ub = pass2 ? ub : NULL; uc.blk = (uint32_t)bi; uc.pass = pass2; uc.tot = &tot;
          rch_ins_foreach_use(&b->ins[z], use_collect, &uc);
        }
      }
      if (!pass2) { (void)0; }
    }
    for (vi = 0; vi < nv; vi++) {
      uint32_t d = defb[vi], u, sp;
      if (lo[vi] > hi[vi] || d == 0xffffffffu) continue;
      for (u = cnt[vi]; u < cnt[vi + 1]; u++) {
        uint32_t ubk = ub[u];
        if (ubk == d || wst[ubk] == vi + 1) continue;
        wst[ubk] = vi + 1;
        sp = 0;
        stackb[sp++] = ubk;
        while (sp) {
          uint32_t m = stackb[--sp], pk;
          if (bs[m] < lo[vi]) lo[vi] = bs[m];
          if (be[m] > hi[vi]) hi[vi] = be[m];
          for (pk = g->pred_off[m]; pk < g->pred_off[m + 1]; pk++) {
            uint32_t pb = g->pred[pk];
            if (!rch_cfg_reachable(g, pb)) continue;
            if (pb == d) { if (be[d] > hi[vi]) hi[vi] = be[d]; continue; }
            if (wst[pb] == vi + 1) continue;
            wst[pb] = vi + 1;
            stackb[sp++] = pb;
          }
        }
      }
    }
    rch_cfg_free(g);
  }
}

/* Give every value that is not in a register a frame slot; values whose intervals do not overlap share one.
 * slot[v] is the slot index. Returns the number of slots used. */
uint32_t rch_assign_frame_slots(rch_module *mod, rch_func *f, const uint8_t *isconst, const int8_t *vreg, const int8_t *fvreg, uint32_t *slot) {
  size_t nv = f->nvals, i, n = 0, nh = 0;
  uint64_t *w = rch_arena_alloc(&mod->arena, (nv + 1) * 8, 8);
  uint32_t *lo = rch_arena_alloc(&mod->arena, (nv + 1) * 4, 4);
  uint32_t *hi = rch_arena_alloc(&mod->arena, (nv + 1) * 4, 4);
  uint32_t *bs = rch_arena_alloc(&mod->arena, (f->nblocks + 1) * 4, 4);
  uint32_t *be = rch_arena_alloc(&mod->arena, (f->nblocks + 1) * 4, 4);
  uint8_t *depth = rch_arena_alloc(&mod->arena, f->nblocks + 1, 1);
  uint32_t *ord = rch_arena_alloc(&mod->arena, (nv + 1) * 4, 4);
  uint32_t *hend = rch_arena_alloc(&mod->arena, (nv + 1) * 4, 4), *hslot = rch_arena_alloc(&mod->arena, (nv + 1) * 4, 4);
  uint32_t *freel = rch_arena_alloc(&mod->arena, (nv + 1) * 4, 4), nfree = 0, nslots = 0;
  memset(depth, 0, f->nblocks + 1);
  build_intervals(f, w, lo, hi, depth, bs, be);
  if (getenv("RCH_DBG2") && nv > 50000) { static size_t hist[0x1000]; size_t bb, z, big = 0; memset(hist, 0, sizeof hist); for (bb = 0; bb < f->nblocks; bb++) for (z = 0; z < f->blocks[bb]->nins; z++) { const rch_ins *in = &f->blocks[bb]->ins[z]; if (in->res != RCH_NOVAL && lo[in->res] <= hi[in->res] && hi[in->res] - lo[in->res] > 2000 && !isconst[in->res]) { hist[in->op & 0xfff]++; big++; } } fprintf(stderr, "long-lived %zu\n", big); for (z = 0; z < 0x1000; z++) if (hist[z] > 500) fprintf(stderr, "op %zx: %zu\n", z, hist[z]); }
  if (getenv("RCH_DBG2") && nv > 50000) { unsigned long long sum = 0; size_t mx = 0, cn = 0, z; for (z = 0; z < nv; z++) if (lo[z] <= hi[z] && !isconst[z] && vreg[z] < 0 && fvreg[z] < 0) { sum += hi[z] - lo[z] + 1; cn++; if (hi[z] - lo[z] > mx) mx = hi[z] - lo[z]; } fprintf(stderr, "cand %zu sumlen %llu maxlen %zu maxpos %u\n", cn, sum, mx, be[f->nblocks - 1]); }
  if (getenv("RCH_DBG2") && nv > 50000) { size_t bb, z, big_arg = 0, nargs_tot = 0, big_res = 0, nres = 0; for (bb = 0; bb < f->nblocks; bb++) { const rch_block *bk = f->blocks[bb]; for (z = 0; z < bk->nargs; z++) { uint32_t a = bk->argv[z]; nargs_tot++; if (lo[a] <= hi[a] && hi[a] - lo[a] > 1000) big_arg++; } for (z = 0; z < bk->nins; z++) { uint32_t r = bk->ins[z].res; if (r == RCH_NOVAL) continue; nres++; if (lo[r] <= hi[r] && hi[r] - lo[r] > 1000 && !isconst[r]) big_res++; } } fprintf(stderr, "args %zu (long %zu) results %zu (long %zu)\n", nargs_tot, big_arg, nres, big_res); }
  if (getenv("RCH_DBG2") && nv > 50000) { size_t bb, z, shown = 0; for (bb = 0; bb < f->nblocks && shown < 12; bb++) { const rch_block *bk = f->blocks[bb]; size_t lg = 0; for (z = 0; z < bk->nargs; z++) { uint32_t a = bk->argv[z]; if (hi[a] - lo[a] > 1000) lg++; } if (lg > 200) { fprintf(stderr, "block %zu nargs %u long %zu span %u..%u\n", bb, (unsigned)bk->nargs, lg, lo[bk->argv[0]], hi[bk->argv[0]]); shown++; } } }
  for (i = 0; i < nv; i++) { slot[i] = 0; if (lo[i] <= hi[i] && !isconst[i] && vreg[i] < 0 && fvreg[i] < 0) ord[n++] = (uint32_t)i; }
  /* sort by interval start (heap-free shell sort) */
  { size_t gap, x, y; for (gap = n / 2; gap; gap /= 2) for (x = gap; x < n; x++) { uint32_t v = ord[x]; for (y = x; y >= gap && lo[ord[y - gap]] > lo[v]; y -= gap) ord[y] = ord[y - gap]; ord[y] = v; } }
  for (i = 0; i < n; i++) {
    uint32_t v = ord[i], sl;
    /* retire active intervals that ended before this one starts (min-heap on end) */
    while (nh && hend[0] < lo[v]) {
      uint32_t es = hslot[0];
      freel[nfree++] = es;
      nh--;
      if (nh) {
        size_t k2 = 0;
        hend[0] = hend[nh]; hslot[0] = hslot[nh];
        for (;;) {
          size_t l = 2 * k2 + 1, r = l + 1, m2 = k2;
          if (l < nh && hend[l] < hend[m2]) m2 = l;
          if (r < nh && hend[r] < hend[m2]) m2 = r;
          if (m2 == k2) break;
          { uint32_t t1 = hend[k2], t2 = hslot[k2]; hend[k2] = hend[m2]; hslot[k2] = hslot[m2]; hend[m2] = t1; hslot[m2] = t2; }
          k2 = m2;
        }
      }
    }
    sl = nfree ? freel[--nfree] : nslots++;
    slot[v] = sl;
    { /* push (hi[v], sl) */
      size_t k2 = nh++;
      hend[k2] = hi[v]; hslot[k2] = sl;
      while (k2 && hend[(k2 - 1) / 2] > hend[k2]) {
        size_t pr = (k2 - 1) / 2;
        uint32_t t1 = hend[k2], t2 = hslot[k2];
        hend[k2] = hend[pr]; hslot[k2] = hslot[pr]; hend[pr] = t1; hslot[pr] = t2;
        k2 = pr;
      }
    }
  }
  return nslots;
}

uint32_t rch_assign_callee_saved(rch_module *mod, rch_func *f, const uint8_t *isconst, unsigned nregs, int8_t *vreg, bool floats) {
  size_t nv = f->nvals;
  uint64_t *w = rch_arena_alloc(&mod->arena, (nv + 1) * 8, 8);
  uint32_t *lo = rch_arena_alloc(&mod->arena, (nv + 1) * 4, 4);
  uint32_t *hi = rch_arena_alloc(&mod->arena, (nv + 1) * 4, 4);
  uint32_t *bs = rch_arena_alloc(&mod->arena, (f->nblocks + 1) * 4, 4);
  uint32_t *be = rch_arena_alloc(&mod->arena, (f->nblocks + 1) * 4, 4);
  uint8_t *depth = rch_arena_alloc(&mod->arena, f->nblocks + 1, 1);
  uint8_t *done = rch_arena_alloc(&mod->arena, nv + 1, 1);
  uint32_t *ilo[32], *ihi[32];
  size_t nass[32] = {0};
  uint32_t used = 0;
  unsigned k;
  memset(vreg, 0xff, nv + 1);
  if (nregs > 32) nregs = 32;
  memset(done, 0, nv + 1);
  memset(depth, 0, f->nblocks + 1);
  build_intervals(f, w, lo, hi, depth, bs, be);
  for (k = 0; k < nregs; k++) {
    ilo[k] = rch_arena_alloc(&mod->arena, (nv + 1) * 4, 4);
    ihi[k] = rch_arena_alloc(&mod->arena, (nv + 1) * 4, 4);
  }
  for (;;) {
    uint32_t best = 0, v;
    uint64_t bw = 3; /* a callee-saved register costs a save and a restore: it needs more than three weighted touches */
    int placed = 0;
    for (v = 0; v < nv; v++) {
      unsigned t = f->vtype[v];
      if (done[v] || isconst[v] || ((t == RCH_F32 || t == RCH_F64) != floats) || w[v] <= bw || lo[v] > hi[v]) continue;
      bw = w[v]; best = v + 1;
    }
    if (!best) break;
    v = best - 1;
    done[v] = 1;
    for (k = 0; k < nregs && !placed; k++) {
      size_t z;
      int clash = 0;
      for (z = 0; z < nass[k]; z++) if (lo[v] <= ihi[k][z] && hi[v] >= ilo[k][z]) { clash = 1; break; }
      if (clash) continue;
      ilo[k][nass[k]] = lo[v]; ihi[k][nass[k]++] = hi[v];
      vreg[v] = (int8_t)k;
      used |= 1u << k;
      placed = 1;
    }
  }
  return used;
}
