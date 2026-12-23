/* binary.c - .rchb reader and writer (spec section 8) */
#include "internal.h"

#define SEC_SIG 0x01
#define SEC_FUNC 0x02
#define SEC_GLOBAL 0x03
#define SEC_INST 0x04
#define SEC_POOL 0x05
#define SEC_CONST 0x06
#define SEC_SYMS 0x07
#define SEC_EXT 0x08
#define SEC_DEBUG 0x80
#define SEC_WEIGHTS 0x81
#define SEC_NAMES 0x82
#define SEC_SUMMARY 0x83

#define FILE_LIMIT ((uint64_t)1 << 30)

/* ================================================================ writer */

typedef struct wctx {
  const rch_module *m;
  rch_buf pool, consts, syms, insts, funcs, globals, sigs, dbg, names, ext;
  uint32_t nsyms;
  size_t nsym_patch;
  uint32_t ndbg;
  uint32_t nnames;
  bool any_dbg;
} wctx;

static uint32_t sym_add(wctx *w, const char *s) {
  size_t n = strlen(s);
  rch_buf_u32(&w->syms, (uint32_t)n);
  rch_buf_put(&w->syms, s, n);
  return w->nsyms++;
}

static void pool_u32(wctx *w, uint32_t v) { rch_buf_u32(&w->pool, v); }

static uint32_t map_sym(const wctx *w, uint32_t s) {
  if (s & RCH_SYM_FUNC_BIT) return (uint32_t)w->m->nglobals + (s & ~RCH_SYM_FUNC_BIT);
  return s;
}

typedef struct fmap {
  uint32_t *v; /* memory value id -> binary id */
  uint32_t nv;
} fmap;

static uint32_t mapv(const fmap *fm, uint32_t id) {
  if (id == RCH_NOVAL) return id;
  return id < fm->nv && fm->v[id] != RCH_NOVAL ? fm->v[id] : id;
}

static uint32_t write_edge(wctx *w, const fmap *fm, const rch_edge *e) {
  uint32_t pos = (uint32_t)(w->pool.len / 4), k;
  pool_u32(w, e->to->scratch);
  pool_u32(w, e->nargs);
  for (k = 0; k < e->nargs; k++) pool_u32(w, mapv(fm, e->args[k]));
  return pos;
}

static void write_ins(wctx *w, const fmap *fm, const rch_ins *i) {
  const rch_opinfo *oi = rch_opinfo_get(i->op);
  uint32_t a = i->a, b = i->b, c = i->c, k;
  uint8_t flags = i->flags;
  if (oi) {
    if (oi->vmask & VA) a = mapv(fm, a);
    if (oi->vmask & VB) b = mapv(fm, b);
    if (oi->vmask & VC) c = mapv(fm, c);
    switch (oi->cls) {
      case CL_GLOBALADDR: case CL_RAWCODE: a = map_sym(w, i->a); break;
      case CL_BR: a = write_edge(w, fm, &i->edges[0]); break;
      case CL_BRIF:
        b = write_edge(w, fm, &i->edges[0]);
        c = write_edge(w, fm, &i->edges[1]);
        break;
      case CL_SWITCH: {
        uint32_t *pos;
        c = (uint32_t)(w->pool.len / 4);
        b = i->nedges - 1;
        /* records are variable length; write default then (lo,hi,record) */
        write_edge(w, fm, &i->edges[0]);
        pos = NULL;
        (void)pos;
        for (k = 1; k < i->nedges; k++) {
          pool_u32(w, (uint32_t)i->cases[k - 1]);
          pool_u32(w, (uint32_t)(i->cases[k - 1] >> 32));
          write_edge(w, fm, &i->edges[k]);
        }
        break;
      }
      case CL_CALL:
        b = i->nargs;
        c = (uint32_t)(w->pool.len / 4);
        for (k = 0; k < i->nargs; k++) pool_u32(w, mapv(fm, i->args[k]));
        break;
      case CL_CALLI:
        b = i->nargs;
        c = (uint32_t)(w->pool.len / 4);
        pool_u32(w, i->aux);
        for (k = 0; k < i->nargs; k++) pool_u32(w, mapv(fm, i->args[k]));
        break;
      default: break;
    }
  }
  rch_buf_u16(&w->insts, i->op);
  rch_buf_u8(&w->insts, i->type);
  rch_buf_u8(&w->insts, flags);
  rch_buf_u32(&w->insts, a);
  rch_buf_u32(&w->insts, b);
  rch_buf_u32(&w->insts, c);
}

static void write_name(wctx *w, uint32_t func, uint32_t kind, uint32_t id, const char *s) {
  size_t n = strlen(s);
  rch_buf_u32(&w->names, func);
  rch_buf_u32(&w->names, kind);
  rch_buf_u32(&w->names, id);
  rch_buf_u32(&w->names, (uint32_t)n);
  rch_buf_put(&w->names, s, n);
  w->nnames++;
}

static void sec_put(rch_buf *out, unsigned id, const rch_buf *payload, uint32_t count, bool has_count) {
  rch_buf_u8(out, id);
  rch_buf_u32(out, (uint32_t)(payload->len + (has_count ? 4 : 0)));
  if (has_count) rch_buf_u32(out, count);
  rch_buf_put(out, payload->data, payload->len);
}

bool rch_binary_write(const rch_module *m, rch_buf *out) {
  wctx w;
  size_t fi, bi, k, j;
  uint32_t ninst_total = 0;
  rch_buf *bufs[10];
  uint32_t secnames_first;
  memset(&w, 0, sizeof w);
  w.m = m;
  rch_buf_init(&w.pool, m->host); rch_buf_init(&w.consts, m->host); rch_buf_init(&w.syms, m->host);
  rch_buf_init(&w.insts, m->host); rch_buf_init(&w.funcs, m->host); rch_buf_init(&w.globals, m->host);
  rch_buf_init(&w.sigs, m->host); rch_buf_init(&w.dbg, m->host); rch_buf_init(&w.names, m->host);
  rch_buf_init(&w.ext, m->host);

  /* symbols: functions, globals, then section names */
  for (fi = 0; fi < m->nfuncs; fi++) sym_add(&w, m->funcs[fi]->name);
  for (fi = 0; fi < m->nglobals; fi++) sym_add(&w, m->globals[fi].name);

  for (fi = 0; fi < m->nsigs; fi++) {
    const rch_sigdef *s = &m->sigs[fi];
    rch_buf_u8(&w.sigs, (s->cc & 3) | (s->cc == 4 ? 0x10 : 0) | (s->fixed ? 0x80 : 0) | (s->nr2 > 1 ? (s->nr2 - 1) << 2 : 0));
    rch_buf_u8(&w.sigs, s->ret | s->ret2 << 4);
    rch_buf_u32(&w.sigs, s->nparams);
    rch_buf_put(&w.sigs, s->params, s->nparams);
    if (s->fixed) rch_buf_u32(&w.sigs, s->fixed - 1);
  }

  /* globals */
  for (fi = 0; fi < m->nglobals; fi++) {
    const rch_global *g = &m->globals[fi];
    uint32_t secsym = 0xffffffffu, initoff = 0xffffffffu;
    if (g->section) secsym = sym_add(&w, g->section);
    if (g->has_init) {
      initoff = (uint32_t)w.consts.len;
      rch_buf_put(&w.consts, g->init, (size_t)g->init_len);
    }
    rch_buf_u32(&w.globals, (uint32_t)(m->nfuncs + fi));
    rch_buf_u64(&w.globals, g->size);
    rch_buf_u32(&w.globals, g->align);
    rch_buf_u8(&w.globals, g->vis); rch_buf_u8(&w.globals, g->link); rch_buf_u8(&w.globals, g->dll);
    rch_buf_u8(&w.globals, g->flags); rch_buf_u8(&w.globals, g->tlsmodel);
    rch_buf_zero(&w.globals, 3);
    rch_buf_u32(&w.globals, secsym);
    rch_buf_u32(&w.globals, initoff);
    rch_buf_u64(&w.globals, g->init_len);
    rch_buf_u32(&w.globals, (uint32_t)g->nrelocs);
    for (k = 0; k < g->nrelocs; k++) {
      rch_buf_u64(&w.globals, g->relocs[k].off);
      rch_buf_u32(&w.globals, map_sym(&w, g->relocs[k].target));
      rch_buf_u64(&w.globals, (uint64_t)g->relocs[k].addend);
    }
  }

  /* functions */
  for (fi = 0; fi < m->nfuncs; fi++) {
    const rch_func *f = m->funcs[fi];
    fmap fm;
    uint32_t nargs_total = 0, running;
    size_t idx = 0;
    rch_buf_u32(&w.funcs, (uint32_t)fi);
    rch_buf_u32(&w.funcs, f->sig);
    rch_buf_u8(&w.funcs, f->vis); rch_buf_u8(&w.funcs, f->link); rch_buf_u8(&w.funcs, f->dll);
    rch_buf_u8(&w.funcs, 0);
    rch_buf_u32(&w.funcs, f->fflags);
    rch_buf_u32(&w.funcs, (uint32_t)f->nslots);
    for (k = 0; k < f->nslots; k++) {
      rch_buf_u64(&w.funcs, f->slots[k].size);
      rch_buf_u32(&w.funcs, f->slots[k].align);
    }
    rch_buf_u32(&w.funcs, (uint32_t)f->nblocks);
    fm.nv = f->nvals;
    fm.v = rch_host_alloc(m->host, (f->nvals + 1) * sizeof(uint32_t), 4);
    for (k = 0; k < f->nvals; k++) fm.v[k] = RCH_NOVAL;
    for (bi = 0; bi < f->nblocks; bi++) {
      rch_block *b = f->blocks[bi];
      b->scratch = (uint32_t)bi;
      for (k = 0; k < b->nargs; k++) fm.v[b->argv[k]] = nargs_total++;
    }
    running = nargs_total;
    for (bi = 0; bi < f->nblocks; bi++)
      for (j = 0; j < f->blocks[bi]->nins; j++, running++)
        if (f->blocks[bi]->ins[j].res != RCH_NOVAL && f->blocks[bi]->ins[j].res < f->nvals)
          fm.v[f->blocks[bi]->ins[j].res] = running;
    for (bi = 0; bi < f->nblocks; bi++) {
      const rch_block *b = f->blocks[bi];
      rch_buf_u32(&w.funcs, ninst_total);
      rch_buf_u32(&w.funcs, b->nins);
      rch_buf_u32(&w.funcs, (uint32_t)(w.pool.len / 4));
      rch_buf_u32(&w.funcs, b->nargs);
      for (k = 0; k < b->nargs; k++) pool_u32(&w, b->argty[k]);
      for (j = 0; j < b->nins; j++) {
        const rch_ins *in = &b->ins[j];
        if (in->loc && in->loc < m->nlocs) {
          rch_buf_u32(&w.dbg, (uint32_t)fi);
          rch_buf_u32(&w.dbg, (uint32_t)idx);
          rch_buf_u32(&w.dbg, m->locs[in->loc].file);
          rch_buf_u32(&w.dbg, m->locs[in->loc].line);
          rch_buf_u32(&w.dbg, m->locs[in->loc].col);
          w.ndbg++;
        }
        write_ins(&w, &fm, in);
        ninst_total++;
        idx++;
      }
    }
    /* names */
    for (k = 0; k < f->nvals && k < f->capnames; k++)
      if (f->vname && f->vname[k] && fm.v[k] != RCH_NOVAL) write_name(&w, (uint32_t)fi, 0, fm.v[k], f->vname[k]);
    for (bi = 0; bi < f->nblocks; bi++)
      if (f->blocks[bi]->label) write_name(&w, (uint32_t)fi, 1, (uint32_t)bi, f->blocks[bi]->label);
    rch_host_free(m->host, fm.v, (f->nvals + 1) * sizeof(uint32_t), 4);
  }
  secnames_first = 0;
  (void)secnames_first;
  (void)bufs;

  /* extension declarations */
  {
    unsigned n, cnt = 0;
    for (n = 1; n < 16; n++)
      if (m->req_exts & (1u << n)) { rch_buf_u32(&w.ext, n); cnt++; }
    (void)cnt;
  }

  /* header and sections */
  rch_buf_put(out, "RCHO", 4);
  rch_buf_u16(out, RCH_IR_MAJOR);
  rch_buf_u16(out, RCH_IR_MINOR);
  rch_buf_u32(out, m->req_exts);
  rch_buf_u32(out, m->opt_exts);
  sec_put(out, SEC_SIG, &w.sigs, (uint32_t)m->nsigs, true);
  sec_put(out, SEC_FUNC, &w.funcs, (uint32_t)m->nfuncs, true);
  sec_put(out, SEC_GLOBAL, &w.globals, (uint32_t)m->nglobals, true);
  sec_put(out, SEC_INST, &w.insts, 0, false);
  sec_put(out, SEC_POOL, &w.pool, 0, false);
  sec_put(out, SEC_CONST, &w.consts, 0, false);
  sec_put(out, SEC_SYMS, &w.syms, w.nsyms, true);
  sec_put(out, SEC_EXT, &w.ext, 0, false);
  if (w.ndbg || m->nfiles) {
    rch_buf d;
    rch_buf_init(&d, m->host);
    rch_buf_u32(&d, (uint32_t)m->nfiles);
    for (k = 0; k < m->nfiles; k++) {
      rch_buf_u32(&d, (uint32_t)strlen(m->files[k]));
      rch_buf_str(&d, m->files[k]);
    }
    rch_buf_u32(&d, w.ndbg);
    rch_buf_put(&d, w.dbg.data, w.dbg.len);
    sec_put(out, SEC_DEBUG, &d, 0, false);
    rch_buf_free(&d);
  }
  for (k = 0; k < m->nmeta; k++) {
    rch_buf_u8(out, m->meta[k].id);
    rch_buf_u32(out, (uint32_t)m->meta[k].len);
    rch_buf_put(out, m->meta[k].data, m->meta[k].len);
  }
  if (w.nnames) sec_put(out, SEC_NAMES, &w.names, w.nnames, true);

  {
    bool bad = w.pool.failed || w.consts.failed || w.syms.failed || w.insts.failed || w.funcs.failed ||
               w.globals.failed || w.sigs.failed || w.dbg.failed || w.names.failed || out->failed;
    rch_buf_free(&w.pool); rch_buf_free(&w.consts); rch_buf_free(&w.syms); rch_buf_free(&w.insts);
    rch_buf_free(&w.funcs); rch_buf_free(&w.globals); rch_buf_free(&w.sigs); rch_buf_free(&w.dbg);
    rch_buf_free(&w.names); rch_buf_free(&w.ext);
    return !bad;
  }
}

rch_status rch_v1_module_write(const rch_module *m, rch_write_cb cb, void *ctx) {
  rch_buf b;
  int rc;
  rch_buf_init(&b, m->host);
  if (!rch_binary_write(m, &b)) {
    rch_buf_free(&b);
    return RCH_ERR_NOMEM;
  }
  rc = cb(ctx, b.data, b.len);
  rch_buf_free(&b);
  return rc ? RCH_ERR_IO : RCH_OK;
}

/* ================================================================ reader */

typedef struct rd {
  const uint8_t *p;
  size_t n, pos;
  bool bad;
} rd;

static uint32_t r8(rd *r) { if (r->pos + 1 > r->n) { r->bad = true; return 0; } return r->p[r->pos++]; }
static uint32_t r16(rd *r) { uint32_t a = r8(r); return a | (r8(r) << 8); }
static uint32_t r32(rd *r) { uint32_t a = r16(r); return a | (r16(r) << 16); }
static uint64_t r64(rd *r) { uint64_t a = r32(r); return a | ((uint64_t)r32(r) << 32); }

typedef struct section {
  uint8_t id;
  const uint8_t *p;
  size_t n;
  bool present;
} section;

#define VERR(code, ...) do { rch_diag_add(dl, code, RCH_SEV_ERROR, -1, -1, -1, __VA_ARGS__); bad = true; } while (0)

static uint32_t pool_at(const uint8_t *pool, size_t npool, size_t pos, bool *oob) {
  if (pos >= npool) { *oob = true; return 0; }
  return (uint32_t)pool[pos * 4] | ((uint32_t)pool[pos * 4 + 1] << 8) | ((uint32_t)pool[pos * 4 + 2] << 16) |
         ((uint32_t)pool[pos * 4 + 3] << 24);
}

rch_module *rch_binary_load(const rch_host_t *host, const void *bytes, size_t len, rch_diag_list *dl) {
  const uint8_t *buf = bytes;
  rd r;
  section secs[256];
  size_t pos, i, fi, bi, j;
  uint32_t major, minor, req, opt;
  bool bad = false;
  rch_module *m = NULL;
  const uint8_t *pool = NULL;
  size_t npool = 0;
  const uint8_t *insts = NULL;
  size_t ninsts = 0;
  const uint8_t *consts = NULL;
  size_t nconsts = 0;
  rd sr;
  uint32_t nsig = 0, nfunc = 0, nglob = 0, nsym = 0;
  const char **symname = NULL;
  size_t *symlen = NULL;

  memset(secs, 0, sizeof secs);
  if ((uint64_t)len > FILE_LIMIT) { rch_diag_add(dl, "V0501", RCH_SEV_ERROR, -1, -1, -1, "file larger than the resource limit"); return NULL; }
  if (len < 16 || memcmp(buf, "RCHO", 4)) { rch_diag_add(dl, "V0001", RCH_SEV_ERROR, -1, -1, -1, "bad magic"); return NULL; }
  r.p = buf; r.n = len; r.pos = 4; r.bad = false;
  major = r16(&r); minor = r16(&r); req = r32(&r); opt = r32(&r);
  (void)minor;
  if (major != RCH_IR_MAJOR) { rch_diag_add(dl, "V0002", RCH_SEV_ERROR, -1, -1, -1, "unsupported IR major version %u", major); return NULL; }
  if (req & ~RCH_SUPPORTED_REQUIRED_EXTS) { rch_diag_add(dl, "V0003", RCH_SEV_ERROR, -1, -1, -1, "unknown or unsupported required extension (mask 0x%x)", req & ~RCH_SUPPORTED_REQUIRED_EXTS); return NULL; }

  pos = 16;
  while (pos < len) {
    uint32_t sl;
    uint8_t id;
    if (pos + 5 > len) { rch_diag_add(dl, "V0005", RCH_SEV_ERROR, -1, -1, -1, "truncated section header"); return NULL; }
    id = buf[pos];
    sl = (uint32_t)buf[pos + 1] | ((uint32_t)buf[pos + 2] << 8) | ((uint32_t)buf[pos + 3] << 16) | ((uint32_t)buf[pos + 4] << 24);
    pos += 5;
    if ((uint64_t)sl > len - pos) { rch_diag_add(dl, "V0005", RCH_SEV_ERROR, -1, -1, -1, "section 0x%02x runs past end of file", id); return NULL; }
    if (!secs[id].present) {
      secs[id].present = true; secs[id].id = id; secs[id].p = buf + pos; secs[id].n = sl;
    }
    pos += sl;
  }
  for (i = SEC_SIG; i <= SEC_SYMS; i++)
    if (!secs[i].present) { VERR("V0006", "required section 0x%02x is missing", (unsigned)i); }
  if (!secs[SEC_EXT].present) { VERR("V0006", "required section 0x08 is missing"); }
  if (bad) return NULL;

  m = rch_v1_module_new(host);
  if (!m) return NULL;
  m->req_exts = req;
  m->opt_exts = opt;
  pool = secs[SEC_POOL].p; npool = secs[SEC_POOL].n / 4;
  insts = secs[SEC_INST].p; ninsts = secs[SEC_INST].n / 16;
  consts = secs[SEC_CONST].p; nconsts = secs[SEC_CONST].n;
  if (secs[SEC_POOL].n % 4 || secs[SEC_INST].n % 16) { VERR("V0007", "pool or instruction section has a bad length"); goto fail; }

  /* symbols */
  sr.p = secs[SEC_SYMS].p; sr.n = secs[SEC_SYMS].n; sr.pos = 0; sr.bad = false;
  nsym = r32(&sr);
  if (nsym > sr.n) { VERR("V0007", "symbol count out of range"); goto fail; }
  symname = rch_arena_alloc(&m->arena, (nsym + 1) * sizeof(char *), 8);
  symlen = rch_arena_alloc(&m->arena, (nsym + 1) * sizeof(size_t), 8);
  for (i = 0; i < nsym; i++) {
    uint32_t l = r32(&sr);
    if (sr.bad || l > sr.n - sr.pos) { VERR("V0007", "symbol string out of range"); goto fail; }
    symname[i] = rch_arena_strndup(&m->arena, (const char *)sr.p + sr.pos, l);
    symlen[i] = l;
    sr.pos += l;
  }

  /* signatures */
  sr.p = secs[SEC_SIG].p; sr.n = secs[SEC_SIG].n; sr.pos = 0; sr.bad = false;
  nsig = r32(&sr);
  for (i = 0; i < nsig; i++) {
    uint32_t cc = r8(&sr), ret = r8(&sr), np = r32(&sr), fixed = 0;
    bool va = (cc & 0x80) != 0;
    unsigned nr2x = (cc >> 2) & 3;
    cc = (cc & 0x03) | ((cc & 0x10) ? 4u : 0u);
    if (sr.bad || np > sr.n - sr.pos) { VERR("V0007", "signature %u out of range", (unsigned)i); goto fail; }
    for (j = 0; j < np; j++) if ((sr.p[sr.pos + j] & 0x0f) > RCH_V128) { VERR("V0007", "bad type id in signature"); goto fail; }
    if (ret > 0xff || (ret & 15) > RCH_V128 || (ret >> 4) > RCH_V128 || cc > 4) { VERR("V0007", "bad signature header"); goto fail; }
    /* signatures keep the exact table order (no dedupe) */
    {
      rch_sigdef d;
      d.cc = (uint8_t)cc; d.ret = (uint8_t)(ret & 15); d.ret2 = (uint8_t)(ret >> 4); d.nr2 = (uint8_t)(d.ret2 ? nr2x + 1 : 0); d.nparams = np; d.fixed = 0;
      d.params = rch_arena_alloc(&m->arena, np ? np : 1, 1);
      memcpy(d.params, sr.p + sr.pos, np);
      RCH_PUSH(&m->arena, m->sigs, m->nsigs, m->capsigs, d);
    }
    sr.pos += np;
    if (va) {
      fixed = r32(&sr) + 1;
      if (sr.bad || fixed - 1 > np) { VERR("V0007", "bad variadic signature"); goto fail; }
      m->sigs[m->nsigs - 1].fixed = fixed;
    }
  }

  /* globals (before functions: symbols numbering is functions first, then globals) */
  sr.p = secs[SEC_FUNC].p; sr.n = secs[SEC_FUNC].n; sr.pos = 0; sr.bad = false;
  nfunc = r32(&sr);
  {
    rd gr;
    gr.p = secs[SEC_GLOBAL].p; gr.n = secs[SEC_GLOBAL].n; gr.pos = 0; gr.bad = false;
    nglob = r32(&gr);
    for (i = 0; i < nglob; i++) {
      uint32_t namesym = r32(&gr);
      uint64_t size = r64(&gr);
      uint32_t align = r32(&gr);
      uint32_t vis = r8(&gr), link = r8(&gr), dll = r8(&gr), gfl = r8(&gr), tlsm = r8(&gr);
      uint32_t pad = r8(&gr) | r8(&gr) | r8(&gr);
      uint32_t secsym = r32(&gr), initoff = r32(&gr);
      uint64_t initlen = r64(&gr);
      uint32_t nrel = r32(&gr);
      rch_global g;
      if (gr.bad) { VERR("V0007", "global record truncated"); goto fail; }
      if (pad) { VERR("V0004", "reserved bytes of global %u are not zero", (unsigned)i); goto fail; }
      if (namesym >= nsym) { VERR("V0007", "global name symbol out of range"); goto fail; }
      memset(&g, 0, sizeof g);
      g.name = rch_arena_strdup(&m->arena, symname[namesym]);
      g.size = size; g.align = align ? align : 1;
      g.vis = (uint8_t)vis; g.link = (uint8_t)link; g.dll = (uint8_t)dll; g.flags = (uint8_t)gfl; g.tlsmodel = (uint8_t)tlsm;
      if (secsym != 0xffffffffu) {
        if (secsym >= nsym) { VERR("V0007", "global section symbol out of range"); goto fail; }
        g.section = rch_arena_strdup(&m->arena, symname[secsym]);
      }
      if (initoff != 0xffffffffu) {
        if (initoff > nconsts || initlen > nconsts - initoff) { VERR("V0007", "global initializer out of range"); goto fail; }
        g.init = rch_arena_alloc(&m->arena, initlen ? (size_t)initlen : 1, 1);
        memcpy(g.init, consts + initoff, (size_t)initlen);
        g.init_len = initlen;
        g.has_init = true;
      }
      for (j = 0; j < nrel; j++) {
        rch_greloc rl;
        uint32_t t;
        rl.off = r64(&gr);
        t = r32(&gr);
        rl.addend = (int64_t)r64(&gr);
        if (gr.bad) { VERR("V0007", "global relocation truncated"); goto fail; }
        if (t >= nglob + nfunc) { VERR("V0007", "relocation target out of range"); goto fail; }
        /* binary numbering: data globals first, then functions */
        rl.target = t < nglob ? t : ((t - nglob) | RCH_SYM_FUNC_BIT);
        RCH_PUSH(&m->arena, g.relocs, g.nrelocs, g.caprelocs, rl);
      }
      RCH_PUSH(&m->arena, m->globals, m->nglobals, m->capglobals, g);
    }
  }
  /* In the writer, symbol indices 0..nfunc-1 are function names and the next nglob are global names;
   * globals record their own name symbol as nfunc+i, which is what we validated above. */

  /* pre-pass: create every function first, so that a call to a function defined later in the
   * file can already see its signature (whether a call has a result depends on it) */
  {
    rd pr = sr;
    for (fi = 0; fi < nfunc; fi++) {
      uint32_t namesym = r32(&pr), sig = r32(&pr);
      uint32_t vis = r8(&pr), link = r8(&pr), dll = r8(&pr), pad = r8(&pr);
      uint32_t fflags = r32(&pr), nslots = r32(&pr), nblk;
      rch_func *pf;
      if (pr.bad || pad) { VERR("V0007", "function record truncated"); goto fail; }
      if (namesym >= nsym || sig >= nsig) { VERR("V0007", "function %u: symbol or signature out of range", (unsigned)fi); goto fail; }
      pf = rch_func_create(m, symname[namesym], sig);
      pf->vis = (uint8_t)vis; pf->link = (uint8_t)link; pf->dll = (uint8_t)dll; pf->fflags = fflags;
      if ((uint64_t)nslots * 12 > pr.n - pr.pos) { VERR("V0007", "slot table out of range"); goto fail; }
      pr.pos += (size_t)nslots * 12;
      nblk = r32(&pr);
      if ((uint64_t)nblk * 16 > pr.n - pr.pos) { VERR("V0007", "block table out of range"); goto fail; }
      pr.pos += (size_t)nblk * 16;
    }
  }

  /* functions */
  for (fi = 0; fi < nfunc; fi++) {
    uint32_t namesym = r32(&sr), sig = r32(&sr);
    uint32_t vis = r8(&sr), link = r8(&sr), dll = r8(&sr), pad = r8(&sr);
    uint32_t fflags = r32(&sr), nslots = r32(&sr);
    uint32_t nblocks;
    rch_func *f;
    uint32_t A = 0, base_inst = 0, total = 0;
    size_t first_block = 0;
    bool oob = false;
    if (sr.bad) { VERR("V0007", "function record truncated"); goto fail; }
    if (pad) { VERR("V0004", "reserved byte of function %u is not zero", (unsigned)fi); goto fail; }
    if (namesym >= nsym || sig >= nsig) { VERR("V0007", "function %u: symbol or signature out of range", (unsigned)fi); goto fail; }
    f = m->funcs[fi];
    (void)vis; (void)link; (void)dll; (void)fflags;
    if ((uint64_t)nslots * 12 > sr.n - sr.pos) { VERR("V0007", "slot table out of range"); goto fail; }
    for (j = 0; j < nslots; j++) {
      uint64_t sz = r64(&sr);
      uint32_t al = r32(&sr);
      rch_v1_func_slot_new(f, sz, al);
    }
    nblocks = r32(&sr);
    if ((uint64_t)nblocks * 16 > sr.n - sr.pos) { VERR("V0007", "block table out of range"); goto fail; }
    first_block = f->nblocks;
    (void)first_block;
    {
      uint32_t *bf = rch_arena_alloc(&m->arena, (nblocks ? nblocks : 1) * 4, 4);
      uint32_t *bn = rch_arena_alloc(&m->arena, (nblocks ? nblocks : 1) * 4, 4);
      for (bi = 0; bi < nblocks; bi++) {
        uint32_t fi_ = r32(&sr), ni = r32(&sr), ao = r32(&sr), na = r32(&sr);
        uint8_t tys[1];
        uint8_t *ty;
        if (bi == 0) base_inst = fi_;
        if (fi_ != base_inst + total) { VERR("V0007", "function %u: block instruction ranges are not contiguous", (unsigned)fi); goto fail; }
        if ((uint64_t)fi_ + ni > ninsts) { VERR("V0007", "function %u: block instruction range out of bounds", (unsigned)fi); goto fail; }
        if ((uint64_t)ao + na > npool) { VERR("V0007", "function %u: block argument list out of bounds", (unsigned)fi); goto fail; }
        ty = na ? rch_arena_alloc(&m->arena, na, 1) : tys;
        for (j = 0; j < na; j++) {
          uint32_t t = pool_at(pool, npool, ao + j, &oob);
          if (t > RCH_V128) { VERR("V0007", "bad block argument type"); goto fail; }
          ty[j] = (uint8_t)t;
        }
        rch_block_create(f, na, ty);
        bf[bi] = fi_; bn[bi] = ni;
        total += ni;
        A += na;
      }
      /* extend value ids to cover instruction results */
      for (j = 0; j < total; j++) rch_func_newval(f, 0);
      for (bi = 0; bi < nblocks; bi++) {
        rch_block *b = f->blocks[bi];
        for (j = 0; j < bn[bi]; j++) {
          const uint8_t *q = insts + (size_t)(bf[bi] + j) * 16;
          rch_ins in;
          const rch_opinfo *oi;
          uint32_t opc = (uint32_t)q[0] | ((uint32_t)q[1] << 8);
          uint32_t a, bb, c;
          memset(&in, 0, sizeof in);
          in.op = (uint16_t)opc;
          in.type = q[2];
          in.flags = q[3];
          a = (uint32_t)q[4] | ((uint32_t)q[5] << 8) | ((uint32_t)q[6] << 16) | ((uint32_t)q[7] << 24);
          bb = (uint32_t)q[8] | ((uint32_t)q[9] << 8) | ((uint32_t)q[10] << 16) | ((uint32_t)q[11] << 24);
          c = (uint32_t)q[12] | ((uint32_t)q[13] << 8) | ((uint32_t)q[14] << 16) | ((uint32_t)q[15] << 24);
          in.a = a; in.b = bb; in.c = c;
          in.res = RCH_NOVAL;
          if (in.type > RCH_V128) { VERR("V0007", "bad type id in instruction"); goto fail; }
          oi = rch_opinfo_get(opc);
          if (!oi) {
            if (opc >= 0xF000) {
              unsigned n = (opc - 0xF000) >> 8;
              if (!(req & (1u << n)) && (opt & (1u << n))) VERR("V0008", "optional extension %u contains an instruction", n);
              else VERR("V0003", "instruction 0x%04x needs an undeclared extension", opc);
            } else
              VERR("V0007", "unknown opcode 0x%04x", opc);
            goto fail;
          }
          /* value operands must be in range */
          if (((oi->vmask & VA) && a != RCH_NOVAL && a >= A + total) || ((oi->vmask & VB) && bb >= A + total) ||
              ((oi->vmask & VC) && c >= A + total)) {
            VERR("V0007", "function %u: value index out of range", (unsigned)fi); goto fail;
          }
          switch (oi->cls) {
            case CL_BR: case CL_BRIF: case CL_SWITCH: {
              uint32_t recs[2], nrec = 0, q2;
              size_t at;
              bool bad_edge = false;
              rch_edge *es;
              if (oi->cls == CL_BR) { recs[0] = a; nrec = 1; }
              else if (oi->cls == CL_BRIF) { recs[0] = bb; recs[1] = c; nrec = 2; }
              else {
                if (bb > 1000000) { VERR("V0501", "switch has too many cases"); goto fail; }
                nrec = 1 + bb;
                in.cases = rch_arena_alloc(&m->arena, (bb ? bb : 1) * 8, 8);
              }
              in.nedges = oi->cls == CL_SWITCH ? 1 + bb : nrec;
              es = rch_arena_alloc(&m->arena, in.nedges * sizeof(rch_edge), 8);
              in.edges = es;
              at = oi->cls == CL_SWITCH ? c : 0;
              for (q2 = 0; q2 < nrec; q2++) {
                size_t rp;
                uint32_t dest, na2, z;
                if (oi->cls == CL_SWITCH) {
                  if (q2 > 0) {
                    uint32_t lo = pool_at(pool, npool, at++, &bad_edge), hi = pool_at(pool, npool, at++, &bad_edge);
                    in.cases[q2 - 1] = (uint64_t)lo | ((uint64_t)hi << 32);
                  }
                  rp = at;
                } else
                  rp = recs[q2];
                dest = pool_at(pool, npool, rp, &bad_edge);
                na2 = pool_at(pool, npool, rp + 1, &bad_edge);
                if (bad_edge || dest >= nblocks || (uint64_t)rp + 2 + na2 > npool) { VERR("V0007", "function %u: branch record out of range", (unsigned)fi); goto fail; }
                es[q2].to = f->blocks[dest];
                es[q2].nargs = na2;
                es[q2].args = rch_arena_alloc(&m->arena, na2 ? na2 * 4 : 4, 4);
                for (z = 0; z < na2; z++) {
                  uint32_t v = pool_at(pool, npool, rp + 2 + z, &bad_edge);
                  if (v >= A + total) { VERR("V0007", "function %u: branch argument out of range", (unsigned)fi); goto fail; }
                  es[q2].args[z] = v;
                }
                if (oi->cls == CL_SWITCH) at = rp + 2 + na2;
              }
              in.a = oi->cls == CL_BR ? 0 : a;
              in.b = in.c = 0;
              break;
            }
            case CL_CALL: {
              uint32_t z;
              bool bad_pool = false;
              if (a >= nfunc) { VERR("V0007", "function %u: call target out of range", (unsigned)fi); goto fail; }
              if ((uint64_t)c + bb > npool) { VERR("V0007", "function %u: call arguments out of range", (unsigned)fi); goto fail; }
              in.nargs = bb;
              in.args = rch_arena_alloc(&m->arena, bb ? bb * 4 : 4, 4);
              for (z = 0; z < bb; z++) {
                in.args[z] = pool_at(pool, npool, c + z, &bad_pool);
                if (in.args[z] >= A + total) { VERR("V0007", "function %u: call argument out of range", (unsigned)fi); goto fail; }
              }
              in.b = in.c = 0;
              break;
            }
            case CL_CALLI: {
              uint32_t z;
              bool bad_pool = false;
              if ((uint64_t)c + 1 + bb > npool) { VERR("V0007", "function %u: call arguments out of range", (unsigned)fi); goto fail; }
              in.aux = pool_at(pool, npool, c, &bad_pool);
              if (in.aux >= nsig) { VERR("V0007", "function %u: call_indirect signature out of range", (unsigned)fi); goto fail; }
              in.nargs = bb;
              in.args = rch_arena_alloc(&m->arena, bb ? bb * 4 : 4, 4);
              for (z = 0; z < bb; z++) {
                in.args[z] = pool_at(pool, npool, c + 1 + z, &bad_pool);
                if (in.args[z] >= A + total) { VERR("V0007", "function %u: call argument out of range", (unsigned)fi); goto fail; }
              }
              in.b = in.c = 0;
              break;
            }
            case CL_GLOBALADDR: case CL_RAWCODE:
              if (a >= nglob + nfunc) { VERR("V0007", "function %u: symbol out of range", (unsigned)fi); goto fail; }
              in.a = a < nglob ? a : ((a - nglob) | RCH_SYM_FUNC_BIT);
              break;
            case CL_SLOTADDR:
              if (a >= nslots) { VERR("V0007", "function %u: stack slot out of range", (unsigned)fi); goto fail; }
              break;
            default: break;
          }
          if (rch_ins_has_result(m, &in)) {
            in.res = A + (uint32_t)(bf[bi] - base_inst + j);
            f->vtype[in.res] = (uint8_t)rch_ins_result_type(m, &in);
          }
          rch_block_append(b, &in);
        }
      }
    }
    (void)oob;
  }
  /* second symbol fix-up: call/globaladdr use binary numbering (nglob first, functions after) */

  /* optional sections */
  if (secs[SEC_DEBUG].present) {
    rd d;
    uint32_t nf, nl;
    d.p = secs[SEC_DEBUG].p; d.n = secs[SEC_DEBUG].n; d.pos = 0; d.bad = false;
    nf = r32(&d);
    for (i = 0; i < nf && !d.bad; i++) {
      uint32_t l = r32(&d);
      if (d.bad || l > d.n - d.pos) { d.bad = true; break; }
      { char *nm = rch_arena_strndup(&m->arena, (const char *)d.p + d.pos, l); RCH_PUSH(&m->arena, m->files, m->nfiles, m->capfiles, (const char *)nm); }
      d.pos += l;
    }
    nl = r32(&d);
    for (i = 0; i < nl && !d.bad; i++) {
      uint32_t f2 = r32(&d), idx = r32(&d), file = r32(&d), line = r32(&d), col = r32(&d);
      if (d.bad || f2 >= m->nfuncs || file >= m->nfiles) { d.bad = true; break; }
      {
        rch_func *f = m->funcs[f2];
        size_t cnt = 0;
        for (bi = 0; bi < f->nblocks; bi++) {
          if (idx < cnt + f->blocks[bi]->nins) { f->blocks[bi]->ins[idx - cnt].loc = rch_loc_intern(m, file, line, col); break; }
          cnt += f->blocks[bi]->nins;
        }
      }
    }
    /* a malformed optional section is ignored (metadata never changes semantics) */
  }
  for (i = SEC_WEIGHTS; i <= SEC_SUMMARY; i++)
    if (secs[i].present && i != SEC_NAMES) {
      rch_meta_blob mb;
      mb.id = (uint8_t)i;
      mb.len = secs[i].n;
      mb.data = rch_arena_alloc(&m->arena, mb.len ? mb.len : 1, 1);
      memcpy(mb.data, secs[i].p, mb.len);
      RCH_PUSH(&m->arena, m->meta, m->nmeta, m->capmeta, mb);
    }
  if (secs[SEC_NAMES].present) {
    rd d;
    uint32_t cnt;
    d.p = secs[SEC_NAMES].p; d.n = secs[SEC_NAMES].n; d.pos = 0; d.bad = false;
    cnt = r32(&d);
    for (i = 0; i < cnt && !d.bad; i++) {
      uint32_t fn = r32(&d), kind = r32(&d), id = r32(&d), l = r32(&d);
      if (d.bad || l > d.n - d.pos || fn >= m->nfuncs) break;
      {
        char *nm = rch_arena_strndup(&m->arena, (const char *)d.p + d.pos, l);
        rch_func *f = m->funcs[fn];
        if (kind == 0 && id < f->nvals) rch_v1_value_set_name(f, id, nm);
        else if (kind == 1 && id < f->nblocks) f->blocks[id]->label = nm;
      }
      d.pos += l;
    }
  }
  (void)symlen;
  return m;

fail:
  rch_v1_module_free(m);
  return NULL;
}

rch_module *rch_v1_module_load_ex(const rch_host_t *host, const void *bytes, size_t len, rch_diag_list **diags) {
  rch_diag_list *dl;
  rch_module *m;
  if (!host) host = rch_v1_host_default();
  dl = rch_diag_new(host);
  if (!dl) return NULL;
  m = rch_binary_load(host, bytes, len, dl);
  if (diags) *diags = dl; else rch_v1_diag_free(dl);
  return m;
}

rch_module *rch_v1_module_load(const rch_host_t *host, const void *bytes, size_t len) {
  return rch_v1_module_load_ex(host, bytes, len, NULL);
}
