/* licm.c - loop-invariant code motion (conditions: spec 12.4) */
#include "opt.h"

typedef struct lctx {
  rch_func *f;
  const rch_host_t *h;
  rch_cfg *g;
  uint8_t *inloop;
  uint32_t *defblk;       /* value -> defining block index */
  const rch_ins **defins; /* value -> defining instruction (NULL for block args) */
  uint8_t *hoisted;
  bool mem_clobber;
} lctx;

static bool pure_hoistable(const rch_ins *in) {
  const rch_opinfo *oi = rch_opinfo_get(in->op);
  if (!oi || in->res == RCH_NOVAL) return false;
  if (oi->flags & (OPF_SIDEFX | OPF_TRAP | OPF_MEMR | OPF_MEMW | OPF_ATOMIC | OPF_TERM)) return false;
  return oi->cls != CL_CALL && oi->cls != CL_CALLI;
}

/* the backend keeps values in memory, so a hoisted value costs a reload at every use and stays live across the whole
 * loop: only operations that are clearly dearer than that are worth moving */
static bool worth_hoisting(const rch_ins *in) {
  return in->op == RCH_OP_MUL || in->op == RCH_OP_LOAD || (in->op >= 0x0200 && in->op < 0x0300);
}

typedef struct inv_ctx { lctx *c; bool ok; } inv_ctx;
static void inv_fn(void *p, uint32_t *v) {
  inv_ctx *ic = p;
  lctx *c = ic->c;
  uint32_t b;
  if (*v >= c->f->nvals) { ic->ok = false; return; }
  b = c->defblk[*v];
  if (b == CFG_NONE) { ic->ok = false; return; }
  if (c->inloop[b] && !c->hoisted[*v]) ic->ok = false;
}

static bool load_hoistable(lctx *c, const rch_ins *in) {
  const rch_ins *d;
  uint64_t size;
  if (in->op != RCH_OP_LOAD || (in->flags & RCH_FLAG_VOLATILE) || c->mem_clobber) return false;
  if (in->a >= c->f->nvals || !(d = c->defins[in->a])) return false;
  /* stack slots are excluded: hoisting could expose a read of uninitialized memory (UB) */
  if (d->op == RCH_OP_GLOBALADDR && !(d->a & RCH_SYM_FUNC_BIT)) size = c->f->m->globals[d->a].size;
  else return false;
  return rch_type_bytes(in->type) <= size;
}

static void process_loop(rch_func *f, rch_block *header) {
  const rch_host_t *h = f->m->host;
  rch_cfg *g = rch_cfg_build(f);
  uint32_t hi = header->scratch, nb = g->nb, k, i;
  uint8_t *inloop = rch_host_alloc(h, nb + 1, 1);
  uint32_t *stack = rch_host_alloc(h, (nb + 1) * 4, 8), sp = 0;
  size_t bi, j;
  lctx c;
  rch_block *pre = NULL;
  uint32_t outside_edges = 0, outside_preds = 0;
  if (!rch_cfg_reachable(g, hi)) goto done;
  /* natural loop of all back edges into the header */
  inloop[hi] = 1;
  for (i = g->pred_off[hi]; i < g->pred_off[hi + 1]; i++) {
    uint32_t p = g->pred[i];
    if (rch_cfg_dominates(g, hi, p) && !inloop[p]) { inloop[p] = 1; stack[sp++] = p; }
  }
  if (sp == 0) goto done;
  while (sp) {
    uint32_t x = stack[--sp];
    for (k = g->pred_off[x]; k < g->pred_off[x + 1]; k++) {
      uint32_t p = g->pred[k];
      if (!inloop[p] && rch_cfg_reachable(g, p)) { inloop[p] = 1; stack[sp++] = p; }
    }
  }
  for (i = g->pred_off[hi]; i < g->pred_off[hi + 1]; i++)
    if (!inloop[g->pred[i]]) { outside_edges++; outside_preds++; }
  if (!outside_edges) goto done;
  /* find or create the preheader */
  if (outside_edges == 1) {
    for (i = g->pred_off[hi]; i < g->pred_off[hi + 1]; i++)
      if (!inloop[g->pred[i]]) {
        rch_block *p = f->blocks[g->pred[i]];
        const rch_ins *t = &p->ins[p->nins - 1];
        if (t->op == RCH_OP_BR && g->nsucc[g->pred[i]] == 1) pre = p;
      }
  }
  if (!pre) {
    rch_ins br;
    rch_block *x = rch_block_create(f, header->nargs, header->argty);
    x->label = rch_arena_printf(&f->m->arena, "pre%u", x->id);
    memset(&br, 0, sizeof br);
    br.op = RCH_OP_BR; br.res = RCH_NOVAL; br.nedges = 1;
    br.edges = rch_arena_alloc(&f->m->arena, sizeof(rch_edge), 8);
    br.edges[0].to = header;
    br.edges[0].nargs = header->nargs;
    br.edges[0].args = rch_arena_alloc(&f->m->arena, (header->nargs ? header->nargs : 1) * 4, 4);
    for (k = 0; k < header->nargs; k++) br.edges[0].args[k] = x->argv[k];
    rch_block_append(x, &br);
    for (bi = 0; bi < nb; bi++) {
      rch_block *p = f->blocks[bi];
      rch_ins *t;
      uint32_t e;
      if (inloop[bi] || !p->nins) continue;
      t = &p->ins[p->nins - 1];
      for (e = 0; e < t->nedges; e++) if (t->edges[e].to == header) t->edges[e].to = x;
    }
    pre = x;
  }
  /* analysis for hoisting (block indices of f are unchanged for the old blocks) */
  c.f = f; c.h = h; c.g = g; c.inloop = inloop; c.mem_clobber = false;
  c.defblk = rch_host_alloc(h, (f->nvals + 1) * 4, 8);
  c.defins = rch_host_alloc(h, (f->nvals + 1) * sizeof(void *), 8);
  c.hoisted = rch_host_alloc(h, f->nvals + 1, 1);
  for (k = 0; k <= f->nvals; k++) c.defblk[k] = CFG_NONE;
  for (bi = 0; bi < f->nblocks; bi++) {
    const rch_block *b = f->blocks[bi];
    for (k = 0; k < b->nargs; k++) c.defblk[b->argv[k]] = (uint32_t)bi;
    for (j = 0; j < b->nins; j++)
      if (b->ins[j].res != RCH_NOVAL) { c.defblk[b->ins[j].res] = (uint32_t)bi; c.defins[b->ins[j].res] = &b->ins[j]; }
  }
  for (i = 0; i < g->nrpo; i++) {
    uint32_t bb = g->rpo[i];
    if (!inloop[bb]) continue;
    for (j = 0; j < f->blocks[bb]->nins; j++) {
      const rch_opinfo *oi = rch_opinfo_get(f->blocks[bb]->ins[j].op);
      if (oi && (oi->flags & (OPF_MEMW | OPF_ATOMIC)) ) c.mem_clobber = true;
      if (oi && (oi->cls == CL_CALL || oi->cls == CL_CALLI)) c.mem_clobber = true;
    }
  }
  {
    bool moved_any = true;
    uint32_t guard = 0, nhoist = 0;
    uint32_t pre_idx = (uint32_t)f->nblocks; /* unknown: locate below */
    for (bi = 0; bi < f->nblocks; bi++) if (f->blocks[bi] == pre) pre_idx = (uint32_t)bi;
    while (moved_any && guard++ < 8) {
      moved_any = false;
      for (i = 0; i < g->nrpo; i++) {
        uint32_t bb = g->rpo[i];
        rch_block *b;
        uint32_t w = 0;
        if (!inloop[bb]) continue;
        b = f->blocks[bb];
        for (j = 0; j < b->nins; j++) {
          rch_ins *in = &b->ins[j];
          bool hoist = false;
          if (nhoist < 24 && worth_hoisting(in) && (pure_hoistable(in) || load_hoistable(&c, in))) {
            inv_ctx ic;
            ic.c = &c; ic.ok = true;
            rch_ins_foreach_use(in, inv_fn, &ic);
            hoist = ic.ok;
          }
          if (hoist) {
            rch_ins copy = *in;
            rch_block_insert(pre, pre->nins - 1, &copy);
            c.hoisted[copy.res] = 1;
            nhoist++;
            c.defblk[copy.res] = pre_idx;
            moved_any = true;
            continue; /* dropped from the loop block */
          }
          if (w != j) b->ins[w] = b->ins[j];
          w++;
        }
        b->nins = w;
      }
      /* pointers into blocks moved; refresh def instruction table */
      for (k = 0; k <= f->nvals; k++) c.defins[k] = NULL;
      for (bi = 0; bi < f->nblocks; bi++)
        for (j = 0; j < f->blocks[bi]->nins; j++)
          if (f->blocks[bi]->ins[j].res != RCH_NOVAL) c.defins[f->blocks[bi]->ins[j].res] = &f->blocks[bi]->ins[j];
    }
  }
  rch_host_free(h, c.defblk, (f->nvals + 1) * 4, 8);
  rch_host_free(h, c.defins, (f->nvals + 1) * sizeof(void *), 8);
  rch_host_free(h, c.hoisted, f->nvals + 1, 1);
done:
  rch_host_free(h, inloop, nb + 1, 1);
  rch_host_free(h, stack, (nb + 1) * 4, 8);
  rch_cfg_free(g);
}

void rch_pass_licm(rch_opt_ctx *ctx, rch_func *f) {
  rch_cfg *g;
  rch_block **headers;
  uint32_t nh = 0, i, k;
  const rch_host_t *h = f->m->host;
  if (f->nblocks < 2) return;
  g = rch_cfg_build(f);
  headers = rch_host_alloc(h, f->nblocks * sizeof(rch_block *), 8);
  /* headers ordered inner-first: by decreasing rpo position */
  for (i = g->nrpo; i-- > 0;) {
    uint32_t b = g->rpo[i];
    for (k = g->pred_off[b]; k < g->pred_off[b + 1]; k++)
      if (rch_cfg_dominates(g, b, g->pred[k])) { headers[nh++] = f->blocks[b]; break; }
  }
  rch_cfg_free(g);
  for (i = 0; i < nh; i++) process_loop(f, headers[i]);
  rch_host_free(h, headers, f->nblocks * sizeof(rch_block *), 8);
}

