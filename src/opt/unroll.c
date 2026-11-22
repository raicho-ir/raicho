/* unroll.c - complete unrolling of small constant-trip loops (FULL+).
 *
 * Handles the two canonical shapes
 *     H: ...; brif c, B(..), X(..)      B: ...; br H(..)
 *     H: ...; brif c, H(..), X(..)      (self loop)
 * where H has exactly one entry edge from outside. The trip count is found by
 * abstractly executing the header on constants; if the exit condition is not
 * decided for every iteration up to MAX_TRIP the loop is left alone.
 */
#include "opt.h"
#include "../cfg.h"

#define MAX_TRIP 16
#define MAX_INS 256

typedef struct ctx {
  rch_func *f;
  uint32_t nv0;
  uint32_t *map;
} ctx;

static void remap_fn(void *c, uint32_t *v) {
  ctx *x = c;
  if (*v < x->nv0 && x->map[*v] != CFG_NONE) *v = x->map[*v];
}

static rch_ins copy_ins(ctx *x, const rch_ins *src) {
  rch_module *m = x->f->m;
  rch_ins ni = *src;
  uint32_t e;
  if (ni.nargs) {
    ni.args = rch_arena_alloc(&m->arena, ni.nargs * 4, 4);
    memcpy(ni.args, src->args, ni.nargs * 4);
  }
  if (ni.nedges) {
    ni.edges = rch_arena_alloc(&m->arena, ni.nedges * sizeof(rch_edge), 8);
    for (e = 0; e < ni.nedges; e++) {
      ni.edges[e] = src->edges[e];
      ni.edges[e].args = rch_arena_alloc(&m->arena, (src->edges[e].nargs ? src->edges[e].nargs : 1) * 4, 4);
      memcpy(ni.edges[e].args, src->edges[e].args, src->edges[e].nargs * 4);
    }
  }
  rch_ins_foreach_use(&ni, remap_fn, x);
  if (ni.res != RCH_NOVAL) {
    uint32_t nv = rch_func_newval(x->f, x->f->vtype[src->res]);
    x->map[src->res] = nv;
    ni.res = nv;
  }
  return ni;
}

static rch_edge edge_copy(ctx *x, const rch_edge *src, rch_block *to) {
  rch_edge ed;
  uint32_t k;
  ed.to = to;
  ed.nargs = src->nargs;
  ed.args = rch_arena_alloc(&x->f->m->arena, (src->nargs ? src->nargs : 1) * 4, 4);
  for (k = 0; k < src->nargs; k++) {
    uint32_t v = src->args[k];
    ed.args[k] = (v < x->nv0 && x->map[v] != CFG_NONE) ? x->map[v] : v;
  }
  return ed;
}

static void set_br(ctx *x, rch_block *b, const rch_edge *src, rch_block *to) {
  rch_ins t;
  memset(&t, 0, sizeof t);
  t.op = RCH_OP_BR;
  t.res = RCH_NOVAL;
  t.a = RCH_NOVAL;
  t.nedges = 1;
  t.edges = rch_arena_alloc(&x->f->m->arena, sizeof(rch_edge), 8);
  t.edges[0] = edge_copy(x, src, to);
  rch_block_append(b, &t);
}

/* abstract execution ------------------------------------------------- */

typedef struct ev {
  bool *kn;
  uint64_t *cv;
} ev;

static void eval_block(const rch_func *f, const rch_block *b, ev *e) {
  size_t i;
  for (i = 0; i + 1 < b->nins; i++) {
    const rch_ins *in = &b->ins[i];
    const rch_opinfo *oi = rch_opinfo_get(in->op);
    if (in->res == RCH_NOVAL) continue;
    e->kn[in->res] = false;
    if (in->op == RCH_OP_ICONST) {
      e->kn[in->res] = true;
      e->cv[in->res] = rch_ins_imm64(in) & rch_type_mask(in->type);
    } else if (oi && (oi->cls == CL_BIN || oi->cls == CL_CMP) && rch_type_is_int(in->type) && e->kn[in->a] && e->kn[in->b]) {
      uint64_t out;
      if (rch_fold_bin(in->op, in->type, e->cv[in->a], e->cv[in->b], &out)) { e->kn[in->res] = true; e->cv[in->res] = out; }
    }
  }
  (void)f;
}

static bool is_term_edge_to(const rch_block *b, const rch_block *t) {
  uint32_t k;
  const rch_ins *term;
  if (!b->nins) return false;
  term = &b->ins[b->nins - 1];
  for (k = 0; k < term->nedges; k++) if (term->edges[k].to == t) return true;
  return false;
}

static size_t count_edges_to(const rch_func *f, const rch_block *t) {
  size_t i, n = 0;
  for (i = 0; i < f->nblocks; i++) {
    const rch_block *b = f->blocks[i];
    const rch_ins *term;
    uint32_t k;
    if (!b->nins) continue;
    term = &b->ins[b->nins - 1];
    for (k = 0; k < term->nedges; k++) if (term->edges[k].to == t) n++;
  }
  return n;
}

static bool try_unroll(rch_func *f, rch_block *H) {
  rch_module *m = f->m;
  rch_ins *term;
  rch_block *B = NULL, *X;
  int li, ei;
  size_t i, outside = 0, nH, nB = 0;
  rch_edge *entry = NULL;
  const rch_edge *back, *loopedge, *exitedge;
  uint32_t nv0 = f->nvals, k, n = 0;
  bool *kn = NULL;
  uint64_t *cv = NULL;
  bool found = false;
  ev e;
  uint32_t *map;
  ctx x;
  rch_block **Hc, **Bc = NULL;
  bool self;

  if (H == f->blocks[0] || !H->nins) return false;
  term = &H->ins[H->nins - 1];
  if (term->op != RCH_OP_BRIF || term->nedges != 2) return false;
  for (li = 0; li < 2; li++) {
    rch_block *t = term->edges[li].to;
    rch_block *o = term->edges[1 - li].to;
    if (t == H && o != H) { self = true; B = NULL; X = o; goto shape; }
    if (t != H && o != H && t != o && t->nins && t->ins[t->nins - 1].op == RCH_OP_BR && t->ins[t->nins - 1].edges[0].to == H && count_edges_to(f, t) == 1 && is_term_edge_to(H, t)) {
      self = false; B = t; X = o; goto shape;
    }
  }
  return false;
shape:
  ei = 1 - li;
  loopedge = &term->edges[li];
  exitedge = &term->edges[ei];
  if (X == B || X == H) return false;
  back = self ? loopedge : &B->ins[B->nins - 1].edges[0];
  /* H must have exactly one outside entry edge */
  for (i = 0; i < f->nblocks; i++) {
    rch_block *b = f->blocks[i];
    rch_ins *t2;
    uint32_t q;
    if (b == H || b == B || !b->nins) continue;
    t2 = &b->ins[b->nins - 1];
    for (q = 0; q < t2->nedges; q++) if (t2->edges[q].to == H) { outside++; entry = &t2->edges[q]; }
  }
  if (outside != 1) return false;
  if (count_edges_to(f, H) != 2) return false;
  nH = H->nins;
  if (B) nB = B->nins;

  kn = rch_host_alloc(m->host, (f->nvals + 1), 1);
  cv = rch_host_alloc(m->host, (f->nvals + 1) * 8, 8);
  if (!kn || !cv) goto done_fail;
  memset(kn, 0, f->nvals + 1);
  /* function-wide constants */
  for (i = 0; i < f->nblocks; i++) {
    size_t q;
    for (q = 0; q < f->blocks[i]->nins; q++) {
      const rch_ins *in = &f->blocks[i]->ins[q];
      if (in->op == RCH_OP_ICONST) { kn[in->res] = true; cv[in->res] = rch_ins_imm64(in) & rch_type_mask(in->type); }
    }
  }
  e.kn = kn; e.cv = cv;
  {
    /* iteration 0 arguments come from the entry edge */
    bool *akn = rch_host_alloc(m->host, H->nargs + 1, 1);
    uint64_t *acv = rch_host_alloc(m->host, (H->nargs + 1) * 8, 8);
    const rch_edge *cur = entry;
    if (!akn || !acv) { if (akn) rch_host_free(m->host, akn, H->nargs + 1, 1); if (acv) rch_host_free(m->host, acv, (H->nargs + 1) * 8, 8); goto done_fail; }
    for (n = 0; n <= MAX_TRIP && !found; n++) {
      for (k = 0; k < H->nargs; k++) { akn[k] = kn[cur->args[k]]; acv[k] = cv[cur->args[k]]; }
      for (k = 0; k < H->nargs; k++) { kn[H->argv[k]] = akn[k]; cv[H->argv[k]] = acv[k]; }
      eval_block(f, H, &e);
      if (!kn[term->a]) break;
      if ((cv[term->a] != 0) == (li == 0)) {
        /* continue into the loop */
        if (B) {
          const rch_edge *he = loopedge;
          for (k = 0; k < B->nargs; k++) { kn[B->argv[k]] = kn[he->args[k]]; cv[B->argv[k]] = cv[he->args[k]]; }
          eval_block(f, B, &e);
        }
        cur = back;
      } else {
        found = true;
        break;
      }
    }
    rch_host_free(m->host, akn, H->nargs + 1, 1);
    rch_host_free(m->host, acv, (H->nargs + 1) * 8, 8);
  }
  if (!found || n > MAX_TRIP || (size_t)(n + 1) * (nH + nB) > MAX_INS) goto done_fail;

  /* ---- transform: n body executions -> n+1 header copies ---- */
  map = rch_host_alloc(m->host, (nv0 + 1) * 4, 4);
  Hc = rch_host_alloc(m->host, (n + 2) * sizeof(rch_block *), 8);
  if (!B) { Bc = NULL; } else Bc = rch_host_alloc(m->host, (n + 2) * sizeof(rch_block *), 8);
  if (!map || !Hc || (B && !Bc)) goto done_fail;
  x.f = f; x.nv0 = nv0; x.map = map;
  for (k = 0; k <= n; k++) {
    Hc[k] = rch_block_create(f, H->nargs, H->argty);
    if (B && k < n) Bc[k] = rch_block_create(f, B->nargs, B->argty);
  }
  {
    uint32_t *lastmap = rch_host_alloc(m->host, (nv0 + 1) * 4, 4);
    for (k = 0; k <= n; k++) {
      size_t q;
      for (q = 0; q < nv0; q++) map[q] = CFG_NONE;
      for (q = 0; q < H->nargs; q++) map[H->argv[q]] = Hc[k]->argv[q];
      for (q = 0; q + 1 < H->nins; q++) { rch_ins ni = copy_ins(&x, &H->ins[q]); rch_block_append(Hc[k], &ni); }
      if (k < n) {
        if (self) set_br(&x, Hc[k], loopedge, Hc[k + 1]);
        else {
          set_br(&x, Hc[k], loopedge, Bc[k]);
          for (q = 0; q < B->nargs; q++) map[B->argv[q]] = Bc[k]->argv[q];
          for (q = 0; q + 1 < B->nins; q++) { rch_ins ni = copy_ins(&x, &B->ins[q]); rch_block_append(Bc[k], &ni); }
          set_br(&x, Bc[k], back, Hc[k + 1]);
        }
      } else {
        set_br(&x, Hc[k], exitedge, X);
        if (lastmap) {
          for (q = 0; q < nv0; q++) lastmap[q] = CFG_NONE;
          for (q = 0; q < H->nargs; q++) lastmap[H->argv[q]] = map[H->argv[q]];
          for (q = 0; q + 1 < H->nins; q++) if (H->ins[q].res != RCH_NOVAL) lastmap[H->ins[q].res] = map[H->ins[q].res];
        }
      }
    }
    entry->to = Hc[0];
    /* values defined in H and used after the loop now come from the last header copy */
    if (lastmap) {
      ctx y;
      size_t bi;
      y.f = f; y.nv0 = nv0; y.map = lastmap;
      for (bi = 0; bi < f->nblocks; bi++) {
        rch_block *b = f->blocks[bi];
        size_t q;
        bool clone = false;
        for (q = 0; q <= n; q++) if (b == Hc[q] || (Bc && q < n && b == Bc[q])) clone = true;
        if (clone || b == H || b == B) continue;
        for (q = 0; q < b->nins; q++) rch_ins_foreach_use(&b->ins[q], remap_fn, &y);
      }
      rch_host_free(m->host, lastmap, (nv0 + 1) * 4, 4);
    }
  }
  /* the original loop is now unreachable */
  for (i = 0; i < f->nblocks; i++) if (f->blocks[i] == H) { rch_opt_remove_block(f, (uint32_t)i); break; }
  if (B) for (i = 0; i < f->nblocks; i++) if (f->blocks[i] == B) { rch_opt_remove_block(f, (uint32_t)i); break; }
  rch_host_free(m->host, map, (nv0 + 1) * 4, 4);
  rch_host_free(m->host, Hc, (n + 2) * sizeof(rch_block *), 8);
  if (Bc) rch_host_free(m->host, Bc, (n + 2) * sizeof(rch_block *), 8);
  rch_host_free(m->host, kn, nv0 + 1, 1);
  rch_host_free(m->host, cv, (nv0 + 1) * 8, 8);
  return true;
done_fail:
  if (kn) rch_host_free(m->host, kn, nv0 + 1, 1);
  if (cv) rch_host_free(m->host, cv, (nv0 + 1) * 8, 8);
  return false;
}

void rch_pass_unroll(rch_opt_ctx *c, rch_func *f) {
  int guard;
  bool any = false;
  for (guard = 0; guard < 8; guard++) {
    size_t i;
    bool did = false;
    for (i = 0; i < f->nblocks && !did; i++) did = try_unroll(f, f->blocks[i]);
    if (!did) break;
    any = true;
  }
  if (any) {
    rch_pass_simplifycfg(c, f);
    rch_pass_instsimplify(c, f);
    rch_pass_dce(c, f);
  }
}
