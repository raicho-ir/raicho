/* cfgpasses.c - simplifycfg, dce, critedge, blockplace */
#include "opt.h"

/* ---------------------------------------------------------- simplifycfg */

typedef struct cmap {
  bool *isc;
  uint64_t *val;
} cmap;

static void build_consts(const rch_func *f, cmap *c, const rch_host_t *h) {
  size_t bi, j;
  c->isc = rch_host_alloc(h, f->nvals + 1, 1);
  c->val = rch_host_alloc(h, (f->nvals + 1) * 8, 8);
  for (bi = 0; bi < f->nblocks; bi++)
    for (j = 0; j < f->blocks[bi]->nins; j++) {
      const rch_ins *in = &f->blocks[bi]->ins[j];
      if (in->op == RCH_OP_ICONST && in->res < f->nvals) {
        c->isc[in->res] = true;
        c->val[in->res] = rch_ins_imm64(in) & rch_type_mask(in->type);
      }
    }
}
static void free_consts(const rch_func *f, cmap *c, const rch_host_t *h) {
  rch_host_free(h, c->isc, f->nvals + 1, 1);
  rch_host_free(h, c->val, (f->nvals + 1) * 8, 8);
}

static void make_br(rch_ins *t, const rch_edge *e) {
  rch_edge keep = *e;
  t->op = RCH_OP_BR;
  t->type = 0;
  t->a = t->b = t->c = 0;
  t->nedges = 1;
  t->edges[0] = keep;
  t->cases = NULL;
}

static bool same_edge(const rch_edge *x, const rch_edge *y) {
  uint32_t k;
  if (x->to != y->to || x->nargs != y->nargs) return false;
  for (k = 0; k < x->nargs; k++) if (x->args[k] != y->args[k]) return false;
  return true;
}

static bool fold_branches(rch_func *f) {
  cmap c;
  bool ch = false;
  size_t bi;
  build_consts(f, &c, f->m->host);
  for (bi = 0; bi < f->nblocks; bi++) {
    rch_block *b = f->blocks[bi];
    rch_ins *t;
    if (!b->nins) continue;
    t = &b->ins[b->nins - 1];
    if (t->op == RCH_OP_BRIF) {
      if (t->a < f->nvals && c.isc[t->a]) { make_br(t, &t->edges[c.val[t->a] ? 0 : 1]); ch = true; }
      else if (same_edge(&t->edges[0], &t->edges[1])) { make_br(t, &t->edges[0]); ch = true; }
    } else if (t->op == RCH_OP_SWITCH) {
      if (t->a < f->nvals && c.isc[t->a]) {
        uint32_t k, pick = 0;
        for (k = 0; k + 1 < t->nedges; k++) if (t->cases[k] == c.val[t->a]) { pick = k + 1; break; }
        make_br(t, &t->edges[pick]);
        ch = true;
      } else if (t->nedges == 1) { make_br(t, &t->edges[0]); ch = true; }
    }
  }
  free_consts(f, &c, f->m->host);
  return ch;
}

static bool remove_unreachable(rch_func *f) {
  rch_cfg *g = rch_cfg_build(f);
  bool ch = false;
  uint32_t i;
  for (i = (uint32_t)f->nblocks; i-- > 1;)
    if (!rch_cfg_reachable(g, i)) { rch_opt_remove_block(f, i); ch = true; }
  rch_cfg_free(g);
  return ch;
}

typedef struct subst_ctx { const uint32_t *from; const uint32_t *to; uint32_t n; } subst_ctx;
static void subst_fn(void *cx, uint32_t *v) {
  subst_ctx *s = cx;
  uint32_t k;
  for (k = 0; k < s->n; k++) if (*v == s->from[k]) { *v = s->to[k]; return; }
}

static bool merge_blocks(rch_func *f) {
  rch_cfg *g = rch_cfg_build(f);
  bool *removed = rch_host_alloc(f->m->host, f->nblocks + 1, 1);
  bool ch = false;
  uint32_t i;
  for (i = 0; i < f->nblocks; i++) {
    rch_block *p = f->blocks[i];
    if (removed[i] || !rch_cfg_reachable(g, i)) continue;
    for (;;) {
      rch_ins *t;
      rch_edge e;
      rch_block *b;
      uint32_t bidx, k;
      subst_ctx sc;
      size_t j;
      if (!p->nins) break;
      t = &p->ins[p->nins - 1];
      if (t->op != RCH_OP_BR) break;
      e = t->edges[0];
      b = e.to;
      if (!b || b->func != f) break;
      bidx = b->scratch;
      if (bidx == 0 || b == p || removed[bidx] || g->npred[bidx] != 1) break;
      sc.from = b->argv; sc.to = e.args; sc.n = b->nargs;
      for (j = 0; j < b->nins; j++) rch_ins_foreach_use(&b->ins[j], subst_fn, &sc);
      p->nins--; /* drop the br */
      for (k = 0; k < b->nins; k++) rch_block_append(p, &b->ins[k]);
      removed[bidx] = true;
      ch = true;
    }
  }
  /* pred counts refer to indices; removal done afterwards in descending order */
  for (i = (uint32_t)f->nblocks; i-- > 0;)
    if (removed[i]) rch_opt_remove_block(f, i);
  rch_host_free(f->m->host, removed, f->nblocks + 1 + 0, 1);
  rch_cfg_free(g);
  return ch;
}

void rch_pass_simplifycfg(rch_opt_ctx *ctx, rch_func *f) {
  int rounds = 0;
  bool ch;
  if (!f->nblocks) return;
  do {
    ch = false;
    ch |= fold_branches(f);
    ch |= remove_unreachable(f);
    ch |= merge_blocks(f);
  } while (ch && ++rounds < 64);
  rch_opt_localize_args(f);
}

/* ------------------------------------------------------------------ dce */

static void count_fn(void *c, uint32_t *v) { ((uint32_t *)c)[*v]++; }
static void uncount_fn(void *c, uint32_t *v) { ((uint32_t *)c)[*v]--; }

static bool removable(const rch_ins *in) {
  const rch_opinfo *oi = rch_opinfo_get(in->op);
  if (!oi) return false;
  if (oi->flags & (OPF_SIDEFX | OPF_TRAP | OPF_TERM | OPF_ATOMIC)) return false;
  if ((oi->cls == CL_LOAD) && (in->flags & RCH_FLAG_VOLATILE)) return false;
  return in->res != RCH_NOVAL;
}

static bool remove_dead_instrs(rch_func *f) {
  const rch_host_t *h = f->m->host;
  uint32_t *uses = rch_host_alloc(h, (f->nvals + 1) * 4, 8);
  bool ch = false;
  size_t bi, j;
  for (bi = 0; bi < f->nblocks; bi++)
    for (j = 0; j < f->blocks[bi]->nins; j++) rch_ins_foreach_use(&f->blocks[bi]->ins[j], count_fn, uses);
  for (bi = f->nblocks; bi-- > 0;) {
    rch_block *b = f->blocks[bi];
    for (j = b->nins; j-- > 0;) {
      rch_ins *in = &b->ins[j];
      if (removable(in) && uses[in->res] == 0) {
        rch_ins_foreach_use(in, uncount_fn, uses);
        rch_block_remove(b, (uint32_t)j);
        ch = true;
      }
    }
  }
  rch_host_free(h, uses, (f->nvals + 1) * 4, 8);
  return ch;
}

typedef struct live_ctx { const uint32_t *argslot; uint8_t *live; } live_ctx;
static void live_fn(void *c, uint32_t *v) {
  live_ctx *l = c;
  if (l->argslot[*v] != CFG_NONE) l->live[l->argslot[*v]] = 1;
}

static bool remove_dead_args(rch_func *f) {
  const rch_host_t *h = f->m->host;
  size_t nb = f->nblocks, bi, j, total = 0;
  uint32_t *base = rch_host_alloc(h, (nb + 1) * 4, 8), *argslot = rch_host_alloc(h, (f->nvals + 1) * 4, 8);
  uint8_t *live;
  uint32_t k;
  bool again, any = false;
  live_ctx lc;
  for (k = 0; k <= f->nvals; k++) argslot[k] = CFG_NONE;
  for (bi = 0; bi < nb; bi++) {
    f->blocks[bi]->scratch = (uint32_t)bi;
    base[bi] = (uint32_t)total;
    for (k = 0; k < f->blocks[bi]->nargs; k++) argslot[f->blocks[bi]->argv[k]] = (uint32_t)(total + k);
    total += f->blocks[bi]->nargs;
  }
  live = rch_host_alloc(h, total + 1, 1);
  lc.argslot = argslot; lc.live = live;
  for (k = 0; k < f->blocks[0]->nargs; k++) live[base[0] + k] = 1;
  for (bi = 0; bi < nb; bi++)
    for (j = 0; j < f->blocks[bi]->nins; j++) {
      rch_ins tmp = f->blocks[bi]->ins[j];
      tmp.nedges = 0; /* edge arguments only forward values; they are handled below */
      rch_ins_foreach_use(&tmp, live_fn, &lc);
    }
  do {
    again = false;
    for (bi = 0; bi < nb; bi++)
      for (j = 0; j < f->blocks[bi]->nins; j++) {
        rch_ins *in = &f->blocks[bi]->ins[j];
        uint32_t e;
        for (e = 0; e < in->nedges; e++)
          for (k = 0; k < in->edges[e].nargs; k++) {
            uint32_t s = argslot[in->edges[e].args[k]];
            if (s != CFG_NONE && !live[s] && live[base[in->edges[e].to->scratch] + k]) { live[s] = 1; again = true; }
          }
      }
  } while (again);
  for (k = 0; k < total; k++) if (!live[k]) any = true;
  if (any) {
    for (bi = 0; bi < nb; bi++)
      for (j = 0; j < f->blocks[bi]->nins; j++) {
        rch_ins *in = &f->blocks[bi]->ins[j];
        uint32_t e;
        for (e = 0; e < in->nedges; e++) {
          rch_edge *ed = &in->edges[e];
          uint32_t w = 0;
          for (k = 0; k < ed->nargs; k++)
            if (live[base[ed->to->scratch] + k]) ed->args[w++] = ed->args[k];
          ed->nargs = w;
        }
      }
    for (bi = 0; bi < nb; bi++) {
      rch_block *b = f->blocks[bi];
      uint32_t w = 0;
      for (k = 0; k < b->nargs; k++)
        if (live[base[bi] + k]) { b->argv[w] = b->argv[k]; b->argty[w] = b->argty[k]; w++; }
      b->nargs = w;
    }
  }
  rch_host_free(h, live, total + 1, 1);
  rch_host_free(h, base, (nb + 1) * 4, 8);
  rch_host_free(h, argslot, (f->nvals + 1) * 4, 8);
  return any;
}

void rch_pass_dce(rch_opt_ctx *ctx, rch_func *f) {
  int rounds = 0;
  bool ch;
  if (!f->nblocks) return;
  do {
    ch = remove_dead_instrs(f);
    ch |= remove_dead_args(f);
  } while (ch && ++rounds < 32);
}

/* ------------------------------------------------------------- critedge */

void rch_pass_critedge(rch_opt_ctx *ctx, rch_func *f) {
  rch_cfg *g;
  size_t nb, bi;
  uint32_t e, k;
  if (!f->nblocks) return;
  if (f->nblocks > 256) return; /* the backends place edge moves themselves; splitting every edge of a huge function only multiplies blocks and arguments */
  g = rch_cfg_build(f);
  nb = f->nblocks;
  for (bi = 0; bi < nb; bi++) {
    rch_block *s = f->blocks[bi];
    rch_ins *t;
    if (!s->nins || g->nsucc[bi] < 2) continue;
    t = &s->ins[s->nins - 1];
    for (e = 0; e < t->nedges; e++) {
      rch_edge *ed = &t->edges[e];
      rch_block *d = ed->to, *x;
      rch_ins br;
      if (!d || d->func != f || g->npred[d->scratch] < 2 || !d->nargs) continue;
      x = rch_block_create(f, d->nargs, d->argty);
      x->label = rch_arena_printf(&f->m->arena, "crit%u", x->id);
      memset(&br, 0, sizeof br);
      br.op = RCH_OP_BR;
      br.res = RCH_NOVAL;
      br.nedges = 1;
      br.edges = rch_arena_alloc(&f->m->arena, sizeof(rch_edge), 8);
      br.edges[0].to = d;
      br.edges[0].nargs = d->nargs;
      br.edges[0].args = rch_arena_alloc(&f->m->arena, (d->nargs ? d->nargs : 1) * 4, 4);
      for (k = 0; k < d->nargs; k++) br.edges[0].args[k] = x->argv[k];
      rch_block_append(x, &br);
      ed->to = x;
    }
  }
  rch_cfg_free(g);
}

/* ----------------------------------------------------------- blockplace */

static bool is_cold_block(const rch_block *b) {
  const rch_ins *t;
  if (!b->nins) return false;
  t = &b->ins[b->nins - 1];
  return t->op == RCH_OP_TRAP || t->op == RCH_OP_UNREACHABLE;
}

void rch_pass_blockplace(rch_opt_ctx *ctx, rch_func *f) {
  const rch_host_t *h = f->m->host;
  rch_cfg *g;
  size_t nb, n = 0, i, k;
  uint32_t *order;
  uint8_t *placed;
  rch_block **nbk;
  uint32_t cur;
  if (f->nblocks < 3) return;
  g = rch_cfg_build(f);
  nb = f->nblocks;
  order = rch_host_alloc(h, nb * 4, 8);
  placed = rch_host_alloc(h, nb, 1);
  nbk = rch_host_alloc(h, nb * sizeof(rch_block *), 8);
  /* hot blocks first, following fall-through chains */
  cur = 0;
  for (;;) {
    uint32_t next = CFG_NONE;
    order[n++] = cur;
    placed[cur] = 1;
    {
      const rch_ins *t = f->blocks[cur]->nins ? &f->blocks[cur]->ins[f->blocks[cur]->nins - 1] : NULL;
      if (t) {
        uint32_t e, ne = t->nedges;
        for (e = 0; e < ne && next == CFG_NONE; e++) {
          /* brif: prefer the false edge as the fall-through */
          uint32_t ei = (t->op == RCH_OP_BRIF) ? (ne - 1 - e) : e;
          uint32_t sidx = g->succ[g->succ_off[cur] + ei];
          if (sidx != CFG_NONE && !placed[sidx] && !is_cold_block(f->blocks[sidx])) next = sidx;
        }
      }
    }
    if (next == CFG_NONE)
      for (k = 0; k < g->nrpo; k++) {
        uint32_t b = g->rpo[k];
        if (!placed[b] && !is_cold_block(f->blocks[b])) { next = b; break; }
      }
    if (next == CFG_NONE) break;
    cur = next;
  }
  for (k = 0; k < g->nrpo; k++) if (!placed[g->rpo[k]]) { order[n++] = g->rpo[k]; placed[g->rpo[k]] = 1; }
  for (i = 0; i < nb; i++) if (!placed[i]) order[n++] = (uint32_t)i;
  for (i = 0; i < nb; i++) nbk[i] = f->blocks[order[i]];
  memcpy(f->blocks, nbk, nb * sizeof(rch_block *));
  for (i = 0; i < nb; i++) f->blocks[i]->scratch = (uint32_t)i;
  rch_host_free(h, order, nb * 4, 8);
  rch_host_free(h, placed, nb, 1);
  rch_host_free(h, nbk, nb * sizeof(rch_block *), 8);
  rch_cfg_free(g);
}
