/* gvn.c - hash-based global value numbering over the dominator tree, plus
 * block-local redundant load elimination / store-to-load forwarding. */
#include "opt.h"

typedef struct gent {
  uint64_t hash;
  uint16_t op;
  uint8_t type, flags;
  uint32_t a, b, c;
  uint64_t imm; /* iconst/fconst/slotaddr/globaladdr payload */
  uint32_t res;
  struct gent *next;
  struct gent *scope_next; /* undo chain */
} gent;

typedef struct gctx {
  rch_func *f;
  const rch_host_t *h;
  rch_cfg *g;
  uint32_t *repl;
  gent **tab;
  size_t tabsize;
  gent *pool; /* arena-like singly linked chunks */
  size_t poolused, poolcap;
  gent **chunks;
  size_t nchunks;
  uint32_t *child_head, *child_next;
  uint32_t nv0;
  bool changed;
  uint32_t fuel;
} gctx;

static uint32_t resolve(const gctx *c, uint32_t v) {
  while (v < c->nv0 && c->repl[v] != CFG_NONE) v = c->repl[v];
  return v;
}

typedef struct rs_ctx { const gctx *c; } rs_ctx;
static void rs_fn(void *p, uint32_t *v) { *v = resolve(((rs_ctx *)p)->c, *v); }

static gent *new_ent(gctx *c) {
  if (c->poolused == c->poolcap) {
    size_t nc = 1024;
    gent *chunk = rch_host_alloc(c->h, nc * sizeof(gent), 8);
    gent **nch = rch_host_alloc(c->h, (c->nchunks + 1) * sizeof(gent *), 8);
    if (c->nchunks) memcpy(nch, c->chunks, c->nchunks * sizeof(gent *));
    rch_host_free(c->h, c->chunks, c->nchunks * sizeof(gent *), 8);
    c->chunks = nch;
    c->chunks[c->nchunks++] = chunk;
    c->pool = chunk;
    c->poolused = 0;
    c->poolcap = nc;
  }
  return &c->pool[c->poolused++];
}

static bool numberable(const rch_ins *in) {
  const rch_opinfo *oi = rch_opinfo_get(in->op);
  if (!oi || in->res == RCH_NOVAL) return false;
  if (oi->flags & (OPF_SIDEFX | OPF_MEMR | OPF_MEMW | OPF_ATOMIC)) return false;
  if (oi->cls == CL_CALL || oi->cls == CL_CALLI) return false;
  return true;
}

static uint64_t mix(uint64_t h, uint64_t v) {
  h ^= v + 0x9e3779b97f4a7c15ull + (h << 6) + (h >> 2);
  return h;
}

static void key_of(gctx *c, rch_ins *in, gent *e) {
  const rch_opinfo *oi = rch_opinfo_get(in->op);
  uint32_t a = in->a, b = in->b, cc = in->c;
  memset(e, 0, sizeof *e);
  e->op = in->op; e->type = in->type; e->flags = in->flags;
  if (oi->vmask & VA) a = resolve(c, a); else if (oi->cls != CL_SLOTADDR && oi->cls != CL_GLOBALADDR) a = in->a;
  if (oi->vmask & VB) b = resolve(c, b);
  if (oi->vmask & VC) cc = resolve(c, cc);
  if ((oi->flags & OPF_COMM) && a > b) { uint32_t t = a; a = b; b = t; }
  if (oi->cls == CL_ICONST || oi->cls == CL_FCONST) { e->imm = rch_ins_imm64(in); a = b = cc = 0; }
  else if (oi->cls == CL_SLOTADDR || oi->cls == CL_GLOBALADDR) { e->imm = in->a; a = b = cc = 0; }
  e->a = a; e->b = b; e->c = cc;
  e->hash = mix(mix(mix(mix(mix(in->op, in->type), a), b), cc), e->imm);
}

static bool same_key(const gent *x, const gent *y) {
  return x->hash == y->hash && x->op == y->op && x->type == y->type && x->a == y->a && x->b == y->b &&
         x->c == y->c && x->imm == y->imm;
}

/* ------------------------------------------------ block-local memory model */

typedef struct mem_av { uint32_t addr; uint8_t type; uint32_t val; } mem_av;

/* what a pointer value is known to point at */
typedef struct pbase { int kind; uint32_t id; } pbase; /* 1 = slot, 2 = global, 0 unknown */

static pbase base_of(const rch_func *f, const gctx *c, uint32_t v, const rch_ins *const *defs) {
  pbase p = {0, 0};
  const rch_ins *d;
  (void)f;
  if (v >= c->nv0 || !(d = defs[v])) return p;
  if (d->op == RCH_OP_SLOTADDR) { p.kind = 1; p.id = d->a; }
  else if (d->op == RCH_OP_GLOBALADDR) { p.kind = 2; p.id = d->a; }
  return p;
}

static void local_loads(gctx *c, rch_block *b, const rch_ins *const *defs) {
  mem_av av[64];
  unsigned nav = 0, k;
  uint32_t j, w = 0;
  for (j = 0; j < b->nins; j++) {
    rch_ins *in = &b->ins[j];
    const rch_opinfo *oi = rch_opinfo_get(in->op);
    bool drop = false;
    if (!oi) { if (w != j) b->ins[w] = b->ins[j]; w++; continue; }
    if (oi->cls == CL_LOAD && !(in->flags & RCH_FLAG_VOLATILE)) {
      uint32_t a = resolve(c, in->a);
      for (k = 0; k < nav; k++)
        if (av[k].addr == a && av[k].type == in->type) {
          c->repl[in->res] = av[k].val;
          drop = true;
          c->changed = true;
          break;
        }
      if (!drop && nav < 64) { av[nav].addr = a; av[nav].type = in->type; av[nav].val = in->res; nav++; }
    } else if (oi->cls == CL_STORE) {
      uint32_t a = resolve(c, in->a);
      pbase pa = base_of(c->f, c, a, defs);
      unsigned q = 0;
      for (k = 0; k < nav; k++) {
        pbase pb = base_of(c->f, c, av[k].addr, defs);
        bool noalias = pa.kind && pb.kind && (pa.kind != pb.kind || pa.id != pb.id);
        if (av[k].addr == a && av[k].type == in->type) noalias = false;
        if (!noalias) continue;
        av[q++] = av[k];
      }
      /* keep only entries proven not to alias; the rest are killed */
      for (k = 0; k < nav; k++) (void)k;
      nav = q;
      if (!(in->flags & RCH_FLAG_VOLATILE) && nav < 64) { av[nav].addr = a; av[nav].type = in->type; av[nav].val = resolve(c, in->b); nav++; }
    } else if (oi->flags & (OPF_MEMW | OPF_ATOMIC | OPF_SIDEFX)) {
      if (oi->flags & (OPF_MEMW | OPF_ATOMIC)) nav = 0;
      else if (oi->cls == CL_CALL || oi->cls == CL_CALLI) nav = 0;
    }
    if (!drop) { if (w != j) b->ins[w] = b->ins[j]; w++; }
  }
  b->nins = w;
}

/* -------------------------------------------------------- dominator walk */

static void walk(gctx *c, uint32_t bi, gent *scope[], size_t *nscope) {
  rch_block *b = c->f->blocks[bi];
  size_t mark = *nscope;
  uint32_t j, w = 0, k;
  for (j = 0; j < b->nins; j++) {
    rch_ins *in = &b->ins[j];
    bool drop = false;
    if (numberable(in) && c->fuel) {
      gent key;
      size_t slot;
      gent *e;
      key_of(c, in, &key);
      slot = key.hash & (c->tabsize - 1);
      for (e = c->tab[slot]; e; e = e->next)
        if (same_key(e, &key)) {
          c->repl[in->res] = e->res;
          c->changed = true;
          c->fuel--;
          drop = true;
          break;
        }
      if (!drop) {
        e = new_ent(c);
        *e = key;
        e->res = in->res;
        e->next = c->tab[slot];
        c->tab[slot] = e;
        if (*nscope < 1u << 20) scope[(*nscope)++] = e;
      }
    }
    if (!drop) { if (w != j) b->ins[w] = b->ins[j]; w++; }
  }
  b->nins = w;
  for (k = c->child_head[bi]; k != CFG_NONE; k = c->child_next[k]) walk(c, k, scope, nscope);
  while (*nscope > mark) {
    gent *e = scope[--(*nscope)];
    size_t slot = e->hash & (c->tabsize - 1);
    c->tab[slot] = e->next; /* entries are pushed and popped in LIFO order */
  }
}

void rch_pass_gvn(rch_opt_ctx *ctx, rch_func *f) {
  gctx c;
  const rch_host_t *h = f->m->host;
  size_t nb, bi, j, i, nscope = 0;
  gent **scope;
  const rch_ins **defs;
  if (!f->nblocks) return;
  memset(&c, 0, sizeof c);
  c.f = f; c.h = h; c.nv0 = f->nvals; c.fuel = ctx->fuel;
  c.g = rch_cfg_build(f);
  nb = f->nblocks;
  c.repl = rch_host_alloc(h, (f->nvals + 1) * 4, 8);
  for (i = 0; i <= f->nvals; i++) c.repl[i] = CFG_NONE;
  c.tabsize = 1024;
  while (c.tabsize < 2 * (size_t)f->nvals) c.tabsize *= 2;
  c.tab = rch_host_alloc(h, c.tabsize * sizeof(gent *), 8);
  c.child_head = rch_host_alloc(h, nb * 4, 8);
  c.child_next = rch_host_alloc(h, nb * 4, 8);
  scope = rch_host_alloc(h, ((size_t)1 << 20) * sizeof(gent *), 8);
  for (i = 0; i < nb; i++) { c.child_head[i] = CFG_NONE; c.child_next[i] = CFG_NONE; }
  for (i = c.g->nrpo; i-- > 1;) {
    uint32_t bb = c.g->rpo[i], p = c.g->idom[bb];
    c.child_next[bb] = c.child_head[p];
    c.child_head[p] = bb;
  }
  defs = rch_host_alloc(h, (f->nvals + 1) * sizeof(void *), 8);
  for (bi = 0; bi < nb; bi++)
    for (j = 0; j < f->blocks[bi]->nins; j++) {
      rch_ins *in = &f->blocks[bi]->ins[j];
      if (in->res != RCH_NOVAL) defs[in->res] = in;
    }
  walk(&c, 0, scope, &nscope);
  /* instruction pointers in `defs` may be stale after compaction; local load pass re-derives */
  rch_host_free(h, defs, (f->nvals + 1) * sizeof(void *), 8);
  defs = rch_host_alloc(h, (f->nvals + 1) * sizeof(void *), 8);
  for (bi = 0; bi < nb; bi++)
    for (j = 0; j < f->blocks[bi]->nins; j++) {
      rch_ins *in = &f->blocks[bi]->ins[j];
      if (in->res != RCH_NOVAL) defs[in->res] = in;
    }
  for (bi = 0; bi < nb; bi++) {
    if (!rch_cfg_reachable(c.g, (uint32_t)bi)) continue;
    local_loads(&c, f->blocks[bi], defs);
  }
  if (c.changed) {
    rs_ctx rc;
    rc.c = &c;
    for (bi = 0; bi < nb; bi++)
      for (j = 0; j < f->blocks[bi]->nins; j++) rch_ins_foreach_use(&f->blocks[bi]->ins[j], rs_fn, &rc);
  }
  for (i = 0; i < c.nchunks; i++) rch_host_free(h, c.chunks[i], 1024 * sizeof(gent), 8);
  rch_host_free(h, c.chunks, c.nchunks * sizeof(gent *), 8);
  rch_host_free(h, defs, (f->nvals + 1) * sizeof(void *), 8);
  rch_host_free(h, scope, ((size_t)1 << 20) * sizeof(gent *), 8);
  rch_host_free(h, c.tab, c.tabsize * sizeof(gent *), 8);
  rch_host_free(h, c.repl, (f->nvals + 1) * 4, 8);
  rch_host_free(h, c.child_head, nb * 4, 8);
  rch_host_free(h, c.child_next, nb * 4, 8);
  rch_cfg_free(c.g);
  if (c.changed) rch_opt_localize_args(f);
}
