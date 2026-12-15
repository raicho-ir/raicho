/* inline.c - bottom-up inliner over the call graph (recursion excluded) */
#include "opt.h"

#define INLINE_THRESHOLD 40u
#define CALLER_LIMIT 200000u
static bool has_argarea(const rch_func *f) {
  size_t b, j;
  for (b = 0; b < f->nblocks; b++) for (j = 0; j < f->blocks[b]->nins; j++) if (f->blocks[b]->ins[j].op == RCH_OP_ARGAREA || f->blocks[b]->ins[j].op == RCH_OP_SALLOC || f->blocks[b]->ins[j].op == RCH_OP_SSAVE) return true;
  return false;
}

static uint32_t func_size(const rch_func *f) {
  size_t bi;
  uint32_t n = 0;
  for (bi = 0; bi < f->nblocks; bi++) n += f->blocks[bi]->nins;
  return n;
}

typedef struct igraph {
  rch_module *m;
  uint8_t *rec;
  uint8_t *visited;
  uint32_t *order;
  uint32_t norder;
} igraph;

static void callees(const rch_func *f, uint32_t **out, uint32_t *n, const rch_host_t *h) {
  size_t bi, j;
  uint32_t cnt = 0;
  for (bi = 0; bi < f->nblocks; bi++)
    for (j = 0; j < f->blocks[bi]->nins; j++) if (f->blocks[bi]->ins[j].op == RCH_OP_CALL) cnt++;
  *out = rch_host_alloc(h, (cnt + 1) * 4, 8);
  cnt = 0;
  for (bi = 0; bi < f->nblocks; bi++)
    for (j = 0; j < f->blocks[bi]->nins; j++) if (f->blocks[bi]->ins[j].op == RCH_OP_CALL) (*out)[cnt++] = f->blocks[bi]->ins[j].a;
  *n = cnt;
}

static void dfs_order(igraph *g, uint32_t fi) {
  uint32_t *cs, n, k;
  const rch_host_t *h = g->m->host;
  if (g->visited[fi]) return;
  g->visited[fi] = 1;
  callees(g->m->funcs[fi], &cs, &n, h);
  for (k = 0; k < n; k++) dfs_order(g, cs[k]);
  rch_host_free(h, cs, (n + 1) * 4, 8);
  g->order[g->norder++] = fi;
}

/* does `target` reach itself through direct calls? */
static bool reaches_self(rch_module *m, uint32_t target, uint8_t *seen, uint32_t *stack) {
  const rch_host_t *h = m->host;
  uint32_t sp = 0, k, n;
  uint32_t *cs;
  memset(seen, 0, m->nfuncs);
  stack[sp++] = target;
  while (sp) {
    uint32_t x = stack[--sp];
    callees(m->funcs[x], &cs, &n, h);
    for (k = 0; k < n; k++) {
      if (cs[k] == target) { rch_host_free(h, cs, (n + 1) * 4, 8); return true; }
      if (!seen[cs[k]]) { seen[cs[k]] = 1; stack[sp++] = cs[k]; }
    }
    rch_host_free(h, cs, (n + 1) * 4, 8);
  }
  return false;
}

static void do_inline(rch_func *f, uint32_t bi, uint32_t j, const rch_func *g) {
  rch_module *m = f->m;
  rch_arena *ar = &m->arena;
  const rch_host_t *h = m->host;
  rch_block *b = f->blocks[bi], *after;
  rch_ins call = b->ins[j];
  uint32_t k, q;
  uint32_t *valmap = rch_host_alloc(h, (g->nvals + 1) * 4, 8);
  rch_block **bmap = rch_host_alloc(h, g->nblocks * sizeof(rch_block *), 8);
  uint32_t slotbase = (uint32_t)f->nslots;
  const rch_sigdef *sd = &m->sigs[g->sig];
  uint8_t aty = (uint8_t)sd->ret;
  size_t gi;
  /* continuation block */
  after = rch_block_create(f, sd->ret != RCH_VOID ? 1 : 0, &aty);
  after->label = rch_arena_printf(ar, "inl.cont%u", after->id);
  for (k = j + 1; k < b->nins; k++) rch_block_append(after, &b->ins[k]);
  if (call.res != RCH_NOVAL) rch_opt_replace_uses(f, call.res, after->argv[0]);
  b->nins = j;
  /* callee slots */
  for (k = 0; k < g->nslots; k++) rch_v1_func_slot_new(f, g->slots[k].size, g->slots[k].align);
  /* values */
  for (k = 0; k < g->nvals; k++) valmap[k] = CFG_NONE;
  for (k = 0; k < g->blocks[0]->nargs; k++) valmap[g->blocks[0]->argv[k]] = call.args[k];
  /* blocks (entry gets no arguments: they are the call operands) */
  for (gi = 0; gi < g->nblocks; gi++) {
    const rch_block *ob = g->blocks[gi];
    rch_block *nb = rch_block_create(f, gi == 0 ? 0 : ob->nargs, ob->argty);
    nb->label = rch_arena_printf(ar, "inl%u.%u", after->id, nb->id);
    bmap[gi] = nb;
    if (gi) for (k = 0; k < ob->nargs; k++) valmap[ob->argv[k]] = nb->argv[k];
    ((rch_block *)ob)->scratch = (uint32_t)gi;
  }
  for (gi = 0; gi < g->nblocks; gi++)
    for (k = 0; k < g->blocks[gi]->nins; k++) {
      uint32_t r = g->blocks[gi]->ins[k].res;
      if (r != RCH_NOVAL) valmap[r] = rch_func_newval(f, g->vtype[r]);
    }
  for (gi = 0; gi < g->nblocks; gi++) {
    const rch_block *ob = g->blocks[gi];
    rch_block *nb = bmap[gi];
    for (k = 0; k < ob->nins; k++) {
      rch_ins in = ob->ins[k];
      const rch_opinfo *oi = rch_opinfo_get(in.op);
      if (in.res != RCH_NOVAL) in.res = valmap[in.res];
      if (oi && (oi->vmask & VA) && in.a != RCH_NOVAL) in.a = valmap[in.a];
      if (oi && (oi->vmask & VB)) in.b = valmap[in.b];
      if (oi && (oi->vmask & VC)) in.c = valmap[in.c];
      if (in.op == RCH_OP_SLOTADDR) in.a += slotbase;
      if (in.nargs) {
        in.args = rch_arena_alloc(ar, in.nargs * 4, 4);
        for (q = 0; q < in.nargs; q++) in.args[q] = valmap[ob->ins[k].args[q]];
      }
      if (in.nedges) {
        in.edges = rch_arena_alloc(ar, in.nedges * sizeof(rch_edge), 8);
        for (q = 0; q < in.nedges; q++) {
          const rch_edge *oe = &ob->ins[k].edges[q];
          uint32_t z;
          in.edges[q].to = bmap[oe->to->scratch];
          in.edges[q].nargs = oe->nargs;
          in.edges[q].args = rch_arena_alloc(ar, (oe->nargs ? oe->nargs : 1) * 4, 4);
          for (z = 0; z < oe->nargs; z++) in.edges[q].args[z] = valmap[oe->args[z]];
        }
        if (in.cases) {
          in.cases = rch_arena_alloc(ar, (in.nedges ? in.nedges : 1) * 8, 8);
          memcpy(in.cases, ob->ins[k].cases, (in.nedges - 1) * 8);
        }
      }
      if (in.op == RCH_OP_RET) {
        rch_ins br;
        memset(&br, 0, sizeof br);
        br.op = RCH_OP_BR; br.res = RCH_NOVAL; br.nedges = 1;
        br.edges = rch_arena_alloc(ar, sizeof(rch_edge), 8);
        br.edges[0].to = after;
        br.edges[0].nargs = after->nargs;
        br.edges[0].args = rch_arena_alloc(ar, 4, 4);
        if (after->nargs) br.edges[0].args[0] = valmap[ob->ins[k].a];
        in = br;
      }
      rch_block_append(nb, &in);
    }
  }
  /* branch from the split block into the cloned entry */
  {
    rch_ins br;
    memset(&br, 0, sizeof br);
    br.op = RCH_OP_BR; br.res = RCH_NOVAL; br.nedges = 1;
    br.edges = rch_arena_alloc(ar, sizeof(rch_edge), 8);
    br.edges[0].to = bmap[0];
    br.edges[0].args = rch_arena_alloc(ar, 4, 4);
    rch_block_append(b, &br);
  }
  rch_host_free(h, valmap, (g->nvals + 1) * 4, 8);
  rch_host_free(h, bmap, g->nblocks * sizeof(rch_block *), 8);
}

void rch_pass_inline(rch_opt_ctx *ctx, rch_func *unused) {
  rch_module *m = ctx->m;
  const rch_host_t *h = m->host;
  igraph g;
  uint8_t *seen;
  uint32_t *stack;
  size_t i;
  uint32_t oi;
  if (!m->nfuncs) return;
  g.m = m;
  g.rec = rch_host_alloc(h, m->nfuncs + 1, 1);
  g.visited = rch_host_alloc(h, m->nfuncs + 1, 1);
  g.order = rch_host_alloc(h, (m->nfuncs + 1) * 4, 8);
  g.norder = 0;
  seen = rch_host_alloc(h, m->nfuncs + 1, 1);
  stack = rch_host_alloc(h, (m->nfuncs * 2 + 4) * 4, 8);
  for (i = 0; i < m->nfuncs; i++) g.rec[i] = reaches_self(m, (uint32_t)i, seen, stack);
  for (i = 0; i < m->nfuncs; i++) dfs_order(&g, (uint32_t)i);
  for (oi = 0; oi < g.norder; oi++) {
    rch_func *f = m->funcs[g.order[oi]];
    size_t bi;
    uint32_t j;
    bool changed = false;
    if (!f->nblocks) continue;
    for (bi = 0; bi < f->nblocks; bi++) {
      for (j = 0; j < f->blocks[bi]->nins; j++) {
        const rch_ins *in = &f->blocks[bi]->ins[j];
        const rch_func *callee;
        if (in->op != RCH_OP_CALL) continue;
        callee = m->funcs[in->a];
        if (callee == f || !callee->nblocks || g.rec[callee->index]) continue;
        if (callee->fflags & RCH_FN_NOINLINE) continue;
        if (m->sigs[callee->sig].ret2) continue;
        if (has_argarea(callee)) continue;
        if (!(callee->fflags & RCH_FN_ALWAYS_INLINE) && func_size(callee) > INLINE_THRESHOLD) continue;
        if (func_size(f) > CALLER_LIMIT) continue;
        do_inline(f, (uint32_t)bi, j, callee);
        changed = true;
        break; /* the rest of this block now lives in the continuation block */
      }
    }
    if (changed) rch_opt_localize_args(f);
  }
  rch_host_free(h, g.rec, m->nfuncs + 1, 1);
  rch_host_free(h, g.visited, m->nfuncs + 1, 1);
  rch_host_free(h, g.order, (m->nfuncs + 1) * 4, 8);
  rch_host_free(h, seen, m->nfuncs + 1, 1);
  rch_host_free(h, stack, (m->nfuncs * 2 + 4) * 4, 8);
}
