/* module.c - IR containers: modules, functions, blocks, instructions */
#include "internal.h"

/* ------------------------------------------------------------ module */

rch_module *rch_v1_module_new(const rch_host_t *host) {
  rch_module *m;
  if (!host) host = rch_v1_host_default();
  m = rch_host_alloc(host, sizeof *m, 16);
  if (!m) return NULL;
  m->host = host;
  rch_arena_init(&m->arena, host);
  m->locs = rch_arena_alloc(&m->arena, sizeof(rch_loc) * 8, 8);
  m->caplocs = 8;
  m->nlocs = 1; /* entry 0 = no location */
  return m;
}

void rch_v1_module_free(rch_module *m) {
  const rch_host_t *h;
  if (!m) return;
  h = m->host;
  rch_arena_release(&m->arena);
  rch_host_free(h, m, sizeof *m, 16);
}

void rch_v1_module_set_exts(rch_module *m, uint32_t required, uint32_t optional) {
  m->req_exts = required;
  m->opt_exts = optional;
}
uint32_t rch_v1_module_required_exts(const rch_module *m) { return m->req_exts; }
uint32_t rch_v1_module_optional_exts(const rch_module *m) { return m->opt_exts; }

uint32_t rch_sig_intern(rch_module *m, unsigned cc, unsigned ret, const uint8_t *params, size_t n) {
  size_t i;
  rch_sigdef d;
  uint32_t fixed = cc >> 8;
  unsigned ret2 = (ret >> 4) & 15, nr2 = ret2 ? ((ret >> 8) & 3) + 1 : 0;
  cc &= 0xff;
  ret &= 15;
  for (i = 0; i < m->nsigs; i++) {
    rch_sigdef *s = &m->sigs[i];
    if (s->cc == cc && s->fixed == fixed && s->ret == ret && s->ret2 == ret2 && s->nr2 == nr2 && s->nparams == n && (n == 0 || !memcmp(s->params, params, n)))
      return (uint32_t)i;
  }
  d.cc = (uint8_t)cc;
  d.fixed = fixed;
  d.ret = (uint8_t)ret;
  d.ret2 = (uint8_t)ret2;
  d.nr2 = (uint8_t)nr2;
  d.nparams = (uint32_t)n;
  d.params = rch_arena_alloc(&m->arena, n ? n : 1, 1);
  if (n) memcpy(d.params, params, n);
  RCH_PUSH(&m->arena, m->sigs, m->nsigs, m->capsigs, d);
  return (uint32_t)(m->nsigs - 1);
}

rch_sig rch_v1_sig_new(rch_module *m, rch_type ret, const rch_type *params, size_t nparams) {
  uint8_t tmp[256] = {0};
  uint8_t *p = tmp;
  size_t i;
  uint32_t r;
  if (nparams > sizeof tmp) p = rch_host_alloc(m->host, nparams, 1);
  for (i = 0; i < nparams; i++) p[i] = (uint8_t)params[i];
  /* signatures built through the public API carry cc c; the function's own cc
   * is stored separately, so keep the signature cc-neutral (0). */
  r = rch_sig_intern(m, 0, ret, p, nparams);
  if (p != tmp) rch_host_free(m->host, p, nparams, 1);
  return r;
}

/* Signature with a second return register: aggregates of 9..16 bytes returned in two registers (use setret2/getret2). */
rch_sig rch_v1_sig_new2(rch_module *m, rch_type ret, rch_type ret2, unsigned nret2, const rch_type *params, size_t nparams, size_t nfixed) {
  uint8_t tmp[256] = {0};
  uint8_t *p = tmp;
  size_t i;
  uint32_t r;
  if (nparams > sizeof tmp) p = rch_host_alloc(m->host, nparams, 1);
  for (i = 0; i < nparams; i++) p[i] = (uint8_t)params[i];
  r = rch_sig_intern(m, nfixed == (size_t)-1 ? 0u : (unsigned)((nfixed + 1) << 8), (unsigned)ret | (unsigned)ret2 << 4 | (nret2 > 1 ? (nret2 - 1u) << 8 : 0u), p, nparams);
  if (p != tmp) rch_host_free(m->host, p, nparams, 1);
  return r;
}

/* Signature of a function returning long double in st0 (System V x86-64); nfixed == (size_t)-1 means not variadic */
rch_sig rch_v1_sig_new_x87(rch_module *m, const rch_type *params, size_t nparams, size_t nfixed) {
  uint8_t tmp[256] = {0};
  uint8_t *p = tmp;
  size_t i;
  uint32_t r;
  if (nparams > sizeof tmp) p = rch_host_alloc(m->host, nparams, 1);
  for (i = 0; i < nparams; i++) p[i] = (uint8_t)params[i];
  r = rch_sig_intern(m, (unsigned)RCH_CC_SYSV_X87 | (nfixed == (size_t)-1 ? 0u : (unsigned)((nfixed + 1) << 8)), RCH_F64, p, nparams);
  if (p != tmp) rch_host_free(m->host, p, nparams, 1);
  return r;
}

/* Variadic signature: nfixed leading parameters are fixed, the rest are the variadic arguments of one call site. */
rch_sig rch_v1_sig_new_va(rch_module *m, rch_type ret, const rch_type *params, size_t nparams, size_t nfixed) {
  uint8_t tmp[256] = {0};
  uint8_t *p = tmp;
  size_t i;
  uint32_t r;
  if (nparams > sizeof tmp) p = rch_host_alloc(m->host, nparams, 1);
  for (i = 0; i < nparams; i++) p[i] = (uint8_t)params[i];
  r = rch_sig_intern(m, (unsigned)((nfixed + 1) << 8), ret, p, nparams);
  if (p != tmp) rch_host_free(m->host, p, nparams, 1);
  return r;
}

const rch_sigdef *rch_func_sigdef(const rch_func *f) { return &f->m->sigs[f->sig]; }

uint32_t rch_loc_intern(rch_module *m, uint32_t file, uint32_t line, uint32_t col) {
  size_t i;
  rch_loc l;
  for (i = 1; i < m->nlocs; i++)
    if (m->locs[i].file == file && m->locs[i].line == line && m->locs[i].col == col) return (uint32_t)i;
  l.file = file;
  l.line = line;
  l.col = col;
  RCH_PUSH(&m->arena, m->locs, m->nlocs, m->caplocs, l);
  return (uint32_t)(m->nlocs - 1);
}

uint32_t rch_file_intern(rch_module *m, const char *name) {
  size_t i;
  for (i = 0; i < m->nfiles; i++)
    if (!strcmp(m->files[i], name)) return (uint32_t)i;
  {
    const char *c = rch_arena_strdup(&m->arena, name);
    RCH_PUSH(&m->arena, m->files, m->nfiles, m->capfiles, c);
  }
  return (uint32_t)(m->nfiles - 1);
}

/* ----------------------------------------------------------- globals */

uint32_t rch_v1_global_new(rch_module *m, const char *name, uint64_t size, uint32_t align) {
  rch_global g;
  memset(&g, 0, sizeof g);
  g.name = rch_arena_strdup(&m->arena, name);
  g.size = size;
  g.align = align ? align : 1;
  RCH_PUSH(&m->arena, m->globals, m->nglobals, m->capglobals, g);
  return (uint32_t)(m->nglobals - 1);
}

void rch_v1_global_set_attrs(rch_module *m, uint32_t g, rch_vis vis, rch_link link, rch_dll dll,
                             unsigned flags) {
  rch_global *x = &m->globals[g];
  x->vis = (uint8_t)vis;
  x->link = (uint8_t)link;
  x->dll = (uint8_t)dll;
  x->flags = (uint8_t)flags;
}
void rch_v1_global_set_tls(rch_module *m, uint32_t g, rch_tls_model model) {
  m->globals[g].flags |= RCH_GF_TLS;
  m->globals[g].tlsmodel = (uint8_t)model;
}
void rch_v1_global_set_section(rch_module *m, uint32_t g, const char *section) {
  m->globals[g].section = section ? rch_arena_strdup(&m->arena, section) : NULL;
}
void rch_v1_global_set_init(rch_module *m, uint32_t g, const void *bytes, uint64_t len) {
  rch_global *x = &m->globals[g];
  x->init = rch_arena_alloc(&m->arena, len ? (size_t)len : 1, 1);
  if (len) memcpy(x->init, bytes, (size_t)len);
  x->init_len = len;
  x->has_init = true;
}
void rch_v1_global_add_reloc(rch_module *m, uint32_t g, uint64_t offset, rch_sym target,
                             int64_t addend) {
  rch_global *x = &m->globals[g];
  rch_greloc r;
  r.off = offset;
  r.target = target;
  r.addend = addend;
  r.kind = 0;
  RCH_PUSH(&m->arena, x->relocs, x->nrelocs, x->caprelocs, r);
}
void rch_v1_global_add_reloc_kind(rch_module *m, uint32_t g, uint64_t offset, rch_sym target, int64_t addend, int kind) {
  rch_global *x = &m->globals[g];
  rch_v1_global_add_reloc(m, g, offset, target, addend);
  x->relocs[x->nrelocs - 1].kind = kind;
}
rch_sym rch_v1_sym_global(uint32_t g) { return g; }
rch_sym rch_v1_sym_func(uint32_t funcidx) { return funcidx | RCH_SYM_FUNC_BIT; }

int32_t rch_global_find(const rch_module *m, const char *name) {
  size_t i;
  for (i = 0; i < m->nglobals; i++)
    if (!strcmp(m->globals[i].name, name)) return (int32_t)i;
  return -1;
}

/* --------------------------------------------------------- functions */

rch_func *rch_func_create(rch_module *m, const char *name, uint32_t sig) {
  rch_func *f = rch_arena_alloc(&m->arena, sizeof *f, 16);
  f->m = m;
  f->name = rch_arena_strdup(&m->arena, name);
  f->sig = sig;
  f->index = (uint32_t)m->nfuncs;
  f->link = RCH_LINK_EXTERNAL;
  RCH_PUSH(&m->arena, m->funcs, m->nfuncs, m->capfuncs, f);
  return f;
}

rch_func *rch_v1_func_new(rch_module *m, const char *name, rch_sig sig, rch_cc cc) {
  rch_sigdef *s;
  uint32_t real;
  if (sig >= m->nsigs) return NULL;
  s = &m->sigs[sig];
  real = rch_sig_intern(m, (unsigned)cc, s->ret | s->ret2 << 4 | (s->nr2 ? (s->nr2 - 1u) << 8 : 0u), s->params, s->nparams);
  return rch_func_create(m, name, real);
}

void rch_v1_func_set_attrs(rch_func *f, rch_vis vis, rch_link link, rch_dll dll, unsigned flags) {
  f->vis = (uint8_t)vis;
  f->link = (uint8_t)link;
  f->dll = (uint8_t)dll;
  f->fflags = flags;
}

uint32_t rch_v1_func_slot_new(rch_func *f, uint64_t size, uint32_t align) {
  rch_slot s;
  s.size = size;
  s.align = align ? align : 1;
  RCH_PUSH(&f->m->arena, f->slots, f->nslots, f->capslots, s);
  return (uint32_t)(f->nslots - 1);
}

size_t rch_v1_func_count(const rch_module *m) { return m->nfuncs; }
rch_func *rch_v1_func_at(const rch_module *m, size_t i) { return i < m->nfuncs ? m->funcs[i] : NULL; }
rch_func *rch_v1_func_find(const rch_module *m, const char *name) {
  size_t i;
  for (i = 0; i < m->nfuncs; i++)
    if (!strcmp(m->funcs[i]->name, name)) return m->funcs[i];
  return NULL;
}
uint32_t rch_v1_func_index(const rch_func *f) { return f->index; }
const char *rch_v1_func_name(const rch_func *f) { return f->name; }

rch_val rch_func_newval(rch_func *f, unsigned type) {
  if (f->nvals >= f->capvals) {
    size_t nc = f->capvals ? f->capvals * 2 : 64;
    uint8_t *p = rch_arena_alloc(&f->m->arena, nc, 1);
    if (f->nvals) memcpy(p, f->vtype, f->nvals);
    f->vtype = p;
    f->capvals = nc;
  }
  f->vtype[f->nvals] = (uint8_t)type;
  return f->nvals++;
}

/* "v<digits>" is the printer's name for unnamed values; never store it. */
static bool is_auto_name(const char *s) {
  if (s[0] != 'v' || !s[1]) return false;
  for (s++; *s; s++) if (*s < '0' || *s > '9') return false;
  return true;
}

void rch_v1_value_set_name(rch_func *f, rch_val v, const char *name) {
  if (v >= f->nvals) return;
  if (name && is_auto_name(name)) name = NULL;
  if (v >= f->capnames) {
    size_t nc = f->capnames ? f->capnames : 64;
    const char **p;
    while (nc <= v) nc *= 2;
    p = rch_arena_alloc(&f->m->arena, nc * sizeof(char *), 8);
    if (f->capnames) memcpy(p, f->vname, f->capnames * sizeof(char *));
    f->vname = p;
    f->capnames = nc;
  }
  f->vname[v] = name ? rch_arena_strdup(&f->m->arena, name) : NULL;
}

/* ------------------------------------------------------------ blocks */

rch_block *rch_block_create(rch_func *f, size_t nargs, const uint8_t *argtypes) {
  rch_module *m = f->m;
  rch_block *b = rch_arena_alloc(&m->arena, sizeof *b, 16);
  size_t i;
  b->func = f;
  b->id = f->next_block_id++;
  b->nargs = (uint32_t)nargs;
  b->argty = rch_arena_alloc(&m->arena, nargs ? nargs : 1, 1);
  b->argv = rch_arena_alloc(&m->arena, (nargs ? nargs : 1) * 4, 4);
  for (i = 0; i < nargs; i++) {
    b->argty[i] = argtypes[i];
    b->argv[i] = rch_func_newval(f, argtypes[i]);
  }
  RCH_PUSH(&m->arena, f->blocks, f->nblocks, f->capblocks, b);
  return b;
}

rch_block *rch_v1_block_new(rch_func *f, size_t nargs, const rch_type *argtypes) {
  uint8_t tmp[64] = {0};
  uint8_t *p = tmp;
  rch_block *b;
  size_t i;
  if (nargs > sizeof tmp) p = rch_host_alloc(f->m->host, nargs, 1);
  for (i = 0; i < nargs; i++) p[i] = (uint8_t)argtypes[i];
  b = rch_block_create(f, nargs, p);
  if (p != tmp) rch_host_free(f->m->host, p, nargs, 1);
  return b;
}

rch_val rch_v1_block_arg(rch_block *b, size_t i) { return i < b->nargs ? b->argv[i] : RCH_NOVAL; }
void rch_v1_block_set_label(rch_block *b, const char *label) {
  b->label = label ? rch_arena_strdup(&b->func->m->arena, label) : NULL;
}

rch_ins *rch_block_insert(rch_block *b, uint32_t at, const rch_ins *ins) {
  rch_module *m = b->func->m;
  if (b->nins >= b->capins) {
    size_t nc = b->capins ? b->capins * 2 : 8;
    rch_ins *p = rch_arena_alloc(&m->arena, nc * sizeof(rch_ins), 8);
    if (b->nins) memcpy(p, b->ins, b->nins * sizeof(rch_ins));
    b->ins = p;
    b->capins = (uint32_t)nc;
  }
  if (at > b->nins) at = b->nins;
  memmove(&b->ins[at + 1], &b->ins[at], (b->nins - at) * sizeof(rch_ins));
  b->ins[at] = *ins;
  b->nins++;
  return &b->ins[at];
}

rch_ins *rch_block_append(rch_block *b, const rch_ins *ins) { return rch_block_insert(b, b->nins, ins); }

void rch_block_remove(rch_block *b, uint32_t at) {
  if (at >= b->nins) return;
  memmove(&b->ins[at], &b->ins[at + 1], (b->nins - at - 1) * sizeof(rch_ins));
  b->nins--;
}

/* ------------------------------------------------------ instruction info */

bool rch_ins_is_term(const rch_ins *i) {
  const rch_opinfo *oi = rch_opinfo_get(i->op);
  return oi && (oi->flags & OPF_TERM);
}

bool rch_ins_has_result(const rch_module *m, const rch_ins *i) {
  const rch_opinfo *oi = rch_opinfo_get(i->op);
  if (!oi) return false;
  switch (oi->cls) {
    case CL_STORE: case CL_MEMCPY: case CL_MEMSET: case CL_BR: case CL_BRIF: case CL_SWITCH:
    case CL_RET: case CL_UNREACHABLE: case CL_TRAP: case CL_ASTORE: case CL_FENCE: case CL_RAWCODE: case CL_SETRET2: case CL_SRESTORE:
      return false;
    case CL_CALL:
      return i->a < m->nfuncs && m->sigs[m->funcs[i->a]->sig].ret != RCH_VOID;
    case CL_CALLI:
      return i->aux < m->nsigs && m->sigs[i->aux].ret != RCH_VOID;
    default: return true;
  }
}

unsigned rch_ins_result_type(const rch_module *m, const rch_ins *i) {
  const rch_opinfo *oi = rch_opinfo_get(i->op);
  if (!oi || !rch_ins_has_result(m, i)) return RCH_VOID;
  switch (oi->cls) {
    case CL_CMP: case CL_FCMP: case CL_OVF: return RCH_I8;
    case CL_SLOTADDR: case CL_GLOBALADDR: case CL_PTRADD: case CL_ARGAREA: case CL_SALLOC: case CL_SSAVE: return RCH_PTR;
    case CL_CALL: return m->sigs[m->funcs[i->a]->sig].ret;
    case CL_CALLI: return m->sigs[i->aux].ret;
    default: return i->type;
  }
}

uint64_t rch_ins_imm64(const rch_ins *i) { return (uint64_t)i->a | ((uint64_t)i->b << 32); }
void rch_ins_set_imm64(rch_ins *i, uint64_t v) {
  i->a = (uint32_t)v;
  i->b = (uint32_t)(v >> 32);
}

void rch_ins_foreach_use(rch_ins *i, rch_use_fn fn, void *ctx) {
  const rch_opinfo *oi = rch_opinfo_get(i->op);
  uint32_t k, e;
  if (!oi) return;
  if ((oi->vmask & VA) && i->a != RCH_NOVAL) fn(ctx, &i->a);
  if (oi->vmask & VB) fn(ctx, &i->b);
  if (oi->vmask & VC) fn(ctx, &i->c);
  for (k = 0; k < i->nargs; k++) fn(ctx, &i->args[k]);
  for (e = 0; e < i->nedges; e++)
    for (k = 0; k < i->edges[e].nargs; k++) fn(ctx, &i->edges[e].args[k]);
}

/* --------------------------------------------------------------- clone */

static rch_block *map_block(rch_func *nf, const rch_block *ob) { return nf->blocks[ob->scratch]; }

rch_module *rch_module_clone(const rch_module *src) {
  rch_module *m = rch_v1_module_new(src->host);
  size_t i, j, k;
  if (!m) return NULL;
  m->req_exts = src->req_exts;
  m->opt_exts = src->opt_exts;
  for (i = 0; i < src->nsigs; i++)
    rch_sig_intern(m, src->sigs[i].cc | src->sigs[i].fixed << 8, src->sigs[i].ret | src->sigs[i].ret2 << 4 | (src->sigs[i].nr2 ? (src->sigs[i].nr2 - 1u) << 8 : 0u), src->sigs[i].params, src->sigs[i].nparams);
  for (i = 0; i < src->nglobals; i++) {
    const rch_global *g = &src->globals[i];
    uint32_t n = rch_v1_global_new(m, g->name, g->size, g->align);
    rch_global *d = &m->globals[n];
    d->vis = g->vis; d->link = g->link; d->dll = g->dll; d->flags = g->flags; d->tlsmodel = g->tlsmodel;
    if (g->section) d->section = rch_arena_strdup(&m->arena, g->section);
    if (g->has_init) rch_v1_global_set_init(m, n, g->init, g->init_len);
    for (j = 0; j < g->nrelocs; j++) rch_v1_global_add_reloc_kind(m, n, g->relocs[j].off, g->relocs[j].target, g->relocs[j].addend, g->relocs[j].kind);
  }
  for (i = 0; i < src->nfiles; i++) rch_file_intern(m, src->files[i]);
  for (i = 1; i < src->nlocs; i++) rch_loc_intern(m, src->locs[i].file, src->locs[i].line, src->locs[i].col);
  for (i = 0; i < src->nmeta; i++) {
    rch_meta_blob mb = src->meta[i];
    mb.data = rch_arena_alloc(&m->arena, mb.len ? mb.len : 1, 1);
    memcpy(mb.data, src->meta[i].data, mb.len);
    RCH_PUSH(&m->arena, m->meta, m->nmeta, m->capmeta, mb);
  }
  for (i = 0; i < src->nfuncs; i++) {
    const rch_func *of = src->funcs[i];
    rch_func *nf = rch_func_create(m, of->name, of->sig);
    nf->vis = of->vis; nf->link = of->link; nf->dll = of->dll; nf->fflags = of->fflags;
    for (j = 0; j < of->nslots; j++) rch_v1_func_slot_new(nf, of->slots[j].size, of->slots[j].align);
    /* values: recreate in the same order so ids stay identical */
    nf->nvals = 0;
    for (j = 0; j < of->nvals; j++) rch_func_newval(nf, of->vtype[j]);
    for (j = 0; j < of->capnames && j < of->nvals; j++)
      if (of->vname && of->vname[j]) rch_v1_value_set_name(nf, (rch_val)j, of->vname[j]);
    for (j = 0; j < of->nblocks; j++) of->blocks[j]->scratch = (uint32_t)j;
    for (j = 0; j < of->nblocks; j++) {
      const rch_block *ob = of->blocks[j];
      rch_block *nb = rch_arena_alloc(&m->arena, sizeof *nb, 16);
      nb->func = nf; nb->id = ob->id; nb->nargs = ob->nargs;
      if (ob->id >= nf->next_block_id) nf->next_block_id = ob->id + 1;
      nb->argty = rch_arena_alloc(&m->arena, ob->nargs ? ob->nargs : 1, 1);
      nb->argv = rch_arena_alloc(&m->arena, (ob->nargs ? ob->nargs : 1) * 4, 4);
      memcpy(nb->argty, ob->argty, ob->nargs);
      memcpy(nb->argv, ob->argv, ob->nargs * 4);
      if (ob->label) nb->label = rch_arena_strdup(&m->arena, ob->label);
      RCH_PUSH(&m->arena, nf->blocks, nf->nblocks, nf->capblocks, nb);
    }
    for (j = 0; j < of->nblocks; j++) {
      const rch_block *ob = of->blocks[j];
      rch_block *nb = nf->blocks[j];
      for (k = 0; k < ob->nins; k++) {
        rch_ins ni = ob->ins[k];
        uint32_t e;
        if (ni.nargs) {
          ni.args = rch_arena_alloc(&m->arena, ni.nargs * 4, 4);
          memcpy(ni.args, ob->ins[k].args, ni.nargs * 4);
        }
        if (ni.nedges) {
          ni.edges = rch_arena_alloc(&m->arena, ni.nedges * sizeof(rch_edge), 8);
          for (e = 0; e < ni.nedges; e++) {
            const rch_edge *oe = &ob->ins[k].edges[e];
            ni.edges[e].to = map_block(nf, oe->to);
            ni.edges[e].nargs = oe->nargs;
            ni.edges[e].args = rch_arena_alloc(&m->arena, (oe->nargs ? oe->nargs : 1) * 4, 4);
            memcpy(ni.edges[e].args, oe->args, oe->nargs * 4);
          }
          if (ni.cases) {
            ni.cases = rch_arena_alloc(&m->arena, (ni.nedges - 1 ? ni.nedges - 1 : 1) * 8, 8);
            memcpy(ni.cases, ob->ins[k].cases, (ni.nedges - 1) * 8);
          }
        }
        rch_block_append(nb, &ni);
      }
    }
  }
  return m;
}

void rch_v1_module_add_alias(rch_module *m, const char *name, rch_sym target, rch_link link, rch_vis vis) {
  rch_alias a;
  a.name = rch_arena_strdup(&m->arena, name);
  a.target = target;
  a.link = (uint8_t)link; a.vis = (uint8_t)vis;
  RCH_PUSH(&m->arena, m->aliases, m->naliases, m->capaliases, a);
}
