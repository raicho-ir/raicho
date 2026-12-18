/* mem2reg.c - promote non-escaping stack slots to SSA values (block arguments).
 * Phi placement uses iterated dominance frontiers; renaming walks the dominator tree. */
#include "opt.h"

typedef struct phi { uint32_t slot, arg; } phi;
typedef struct phis { phi *v; uint32_t n, cap; } phis;
typedef struct undo { uint32_t slot, old; } undo;

typedef struct m2r {
  rch_func *f;
  const rch_host_t *h;
  rch_cfg *g;
  uint32_t *slotof;   /* value -> slot (for slotaddr results) */
  uint8_t *ok;        /* per slot: promotable */
  uint8_t *ty;        /* per slot: access type */
  uint32_t *cur;      /* per slot: current value */
  uint32_t *undef;    /* per slot: lazily created zero constant */
  uint32_t *repl;     /* removed load result -> replacement */
  phis *ph;           /* per block */
  uint32_t *child_head, *child_next;
  undo *ulog;
  size_t nundo, capundo;
  uint32_t nv0;
} m2r;

typedef struct esc_ctx { m2r *c; const rch_ins *in; rch_ins *mut; bool reachable; } esc_ctx;

static void esc_fn(void *p, uint32_t *v) {
  esc_ctx *e = p;
  uint32_t s;
  const rch_opinfo *oi = rch_opinfo_get(e->in->op);
  if (*v >= e->c->nv0 || (s = e->c->slotof[*v]) == CFG_NONE) return;
  if ((oi->cls == CL_LOAD || oi->cls == CL_STORE) && v == &e->mut->a && !(e->in->flags & RCH_FLAG_VOLATILE) && e->reachable) {
    if (e->c->ty[s] == 0) e->c->ty[s] = e->in->type;
    else if (e->c->ty[s] != e->in->type) e->c->ok[s] = 0;
    return;
  }
  e->c->ok[s] = 0;
}

static uint32_t undef_for(m2r *c, uint32_t slot) {
  if (c->undef[slot] == CFG_NONE) {
    rch_func *f = c->f;
    rch_ins z;
    unsigned t = c->ty[slot];
    memset(&z, 0, sizeof z);
    if (t == RCH_PTR) { /* there is no pointer constant: inttoptr of an i64 zero */
      rch_ins k;
      memset(&k, 0, sizeof k);
      k.res = rch_func_newval(f, RCH_I64);
      k.op = RCH_OP_ICONST;
      k.type = RCH_I64;
      rch_block_insert(f->blocks[0], 0, &k);
      z.res = rch_func_newval(f, RCH_PTR);
      z.op = RCH_OP_INTTOPTR;
      z.type = RCH_PTR;
      z.a = k.res;
      rch_block_insert(f->blocks[0], 1, &z);
      c->undef[slot] = z.res;
      return z.res;
    }
    z.res = rch_func_newval(f, t);
    if (rch_type_is_float(t)) z.op = RCH_OP_FCONST; else z.op = RCH_OP_ICONST;
    z.type = (uint8_t)t;
    rch_block_insert(f->blocks[0], 0, &z); /* the entry block dominates everything */
    c->undef[slot] = z.res;
  }
  return c->undef[slot];
}

static uint32_t value_of(m2r *c, uint32_t slot) {
  uint32_t v = c->cur[slot];
  return v == CFG_NONE ? undef_for(c, slot) : v;
}

static uint32_t resolve(const m2r *c, uint32_t v) {
  while (v < c->nv0 && c->repl[v] != CFG_NONE) v = c->repl[v];
  return v;
}

static void push_undo(m2r *c, uint32_t slot) {
  if (c->nundo >= c->capundo) {
    size_t nc = c->capundo ? c->capundo * 2 : 256;
    undo *n = rch_host_alloc(c->h, nc * sizeof(undo), 8);
    if (c->nundo) memcpy(n, c->ulog, c->nundo * sizeof(undo));
    rch_host_free(c->h, c->ulog, c->capundo * sizeof(undo), 8);
    c->ulog = n;
    c->capundo = nc;
  }
  c->ulog[c->nundo].slot = slot;
  c->ulog[c->nundo].old = c->cur[slot];
  c->nundo++;
}

static void visit(m2r *c, uint32_t bi) {
  rch_func *f = c->f;
  rch_block *b = f->blocks[bi];
  size_t mark = c->nundo;
  uint32_t j, w = 0, k;
  for (k = 0; k < c->ph[bi].n; k++) {
    push_undo(c, c->ph[bi].v[k].slot);
    c->cur[c->ph[bi].v[k].slot] = c->ph[bi].v[k].arg;
  }
  for (j = 0; j < b->nins; j++) {
    rch_ins *in = &b->ins[j];
    bool drop = false;
    if (in->op == RCH_OP_LOAD && in->a < c->nv0 && c->slotof[in->a] != CFG_NONE && c->ok[c->slotof[in->a]]) {
      uint32_t s = c->slotof[in->a];
      c->repl[in->res] = value_of(c, s);
      drop = true;
    } else if (in->op == RCH_OP_STORE && in->a < c->nv0 && c->slotof[in->a] != CFG_NONE && c->ok[c->slotof[in->a]]) {
      uint32_t s = c->slotof[in->a];
      push_undo(c, s);
      c->cur[s] = resolve(c, in->b);
      drop = true;
    }
    if (!drop) { if (w != j) b->ins[w] = b->ins[j]; w++; }
  }
  b->nins = w;
  if (w) {
    rch_ins *t = &b->ins[w - 1];
    uint32_t e;
    for (e = 0; e < t->nedges; e++) {
      rch_edge *ed = &t->edges[e];
      uint32_t ti = ed->to->scratch, np = c->ph[ti].n, q;
      if (!np) continue;
      {
        uint32_t *na = rch_arena_alloc(&f->m->arena, (ed->nargs + np) * 4, 4);
        memcpy(na, ed->args, ed->nargs * 4);
        for (q = 0; q < np; q++) na[ed->nargs + q] = value_of(c, c->ph[ti].v[q].slot);
        ed->args = na;
        ed->nargs += np;
      }
    }
  }
  for (k = c->child_head[bi]; k != CFG_NONE; k = c->child_next[k]) visit(c, k);
  while (c->nundo > mark) {
    c->nundo--;
    c->cur[c->ulog[c->nundo].slot] = c->ulog[c->nundo].old;
  }
}

typedef struct apply_ctx { const m2r *c; } apply_ctx;
static void apply_fn(void *p, uint32_t *v) { *v = resolve(((apply_ctx *)p)->c, *v); }

void rch_pass_mem2reg(rch_opt_ctx *ctx, rch_func *f) {
  m2r c;
  const rch_host_t *h = f->m->host;
  size_t bi, j, ns = f->nslots, nb;
  uint32_t k, s;
  bool any = false;
  esc_ctx ec;
  if (!f->nblocks || !ns) return;
  memset(&c, 0, sizeof c);
  c.f = f; c.h = h; c.nv0 = f->nvals;
  c.g = rch_cfg_build(f);
  nb = f->nblocks;
  c.slotof = rch_host_alloc(h, (f->nvals + 1) * 4, 8);
  for (k = 0; k <= f->nvals; k++) c.slotof[k] = CFG_NONE;
  c.ok = rch_host_alloc(h, ns + 1, 1);
  c.ty = rch_host_alloc(h, ns + 1, 1);
  memset(c.ok, 1, ns);
  /* find slotaddr values */
  for (bi = 0; bi < nb; bi++)
    for (j = 0; j < f->blocks[bi]->nins; j++) {
      rch_ins *in = &f->blocks[bi]->ins[j];
      if (in->op == RCH_OP_SLOTADDR && in->a < ns) c.slotof[in->res] = in->a;
    }
  ec.c = &c;
  for (bi = 0; bi < nb; bi++) {
    ec.reachable = rch_cfg_reachable(c.g, (uint32_t)bi);
    for (j = 0; j < f->blocks[bi]->nins; j++) {
      rch_ins *in = &f->blocks[bi]->ins[j];
      if (in->op == RCH_OP_SLOTADDR) continue;
      ec.in = in; ec.mut = in;
      rch_ins_foreach_use(in, esc_fn, &ec);
    }
  }
  for (s = 0; s < ns; s++)
    if (c.ok[s] && (c.ty[s] == 0 || rch_type_bytes(c.ty[s]) > f->slots[s].size)) c.ok[s] = 0; /* unused or oversized access */
  /* Values that cross blocks are threaded through block arguments, so the cost of a promoted slot grows with the
   * number of blocks. In very large functions only the most accessed slots are promoted. */
  {
    size_t nok = 0, limit;
    for (s = 0; s < ns; s++) if (c.ok[s]) nok++;
    limit = 150000 / (nb ? nb : 1);
    if (limit < 6) limit = 6;
    if (nok > limit) {
      uint32_t *acc = rch_host_alloc(h, (ns + 1) * 4, 8);
      memset(acc, 0, (ns + 1) * 4);
      for (bi = 0; bi < nb; bi++)
        for (j = 0; j < f->blocks[bi]->nins; j++) {
          const rch_ins *in = &f->blocks[bi]->ins[j];
          if ((in->op == RCH_OP_LOAD || in->op == RCH_OP_STORE) && in->a < c.nv0 && c.slotof[in->a] != CFG_NONE) acc[c.slotof[in->a]]++;
        }
      {
        uint32_t *ordv = rch_host_alloc(h, (ns + 1) * 4, 8), nn = 0, gap, x, y;
        for (s = 0; s < ns; s++) if (c.ok[s]) ordv[nn++] = s;
        for (gap = nn / 2; gap; gap /= 2) /* most accessed first */
          for (x = gap; x < nn; x++) { uint32_t v = ordv[x]; for (y = x; y >= gap && acc[ordv[y - gap]] < acc[v]; y -= gap) ordv[y] = ordv[y - gap]; ordv[y] = v; }
        for (x = (uint32_t)limit; x < nn; x++) c.ok[ordv[x]] = 0;
        rch_host_free(h, ordv, (ns + 1) * 4, 8);
      }
      rch_host_free(h, acc, (ns + 1) * 4, 8);
    }
  }
  for (s = 0; s < ns; s++) if (c.ok[s]) any = true;
  if (!any) goto out;

  {
    /* dominance frontiers */
    uint32_t **df = rch_host_alloc(h, nb * sizeof(uint32_t *), 8);
    uint32_t *dfn = rch_host_alloc(h, nb * 4, 8), *dfc = rch_host_alloc(h, nb * 4, 8);
    uint32_t *stamp = rch_host_alloc(h, nb * 4, 8), *hasphi = rch_host_alloc(h, nb * 4, 8), *work = rch_host_alloc(h, (nb + 1) * 4, 8);
    uint32_t cs = 0, i2;
    c.ph = rch_host_alloc(h, nb * sizeof(phis), 8);
    c.cur = rch_host_alloc(h, (ns + 1) * 4, 8);
    c.undef = rch_host_alloc(h, (ns + 1) * 4, 8);
    c.repl = rch_host_alloc(h, (f->nvals + 1) * 4, 8);
    c.child_head = rch_host_alloc(h, nb * 4, 8);
    c.child_next = rch_host_alloc(h, nb * 4, 8);
    for (k = 0; k <= f->nvals; k++) c.repl[k] = CFG_NONE;
    for (s = 0; s < ns; s++) { c.cur[s] = CFG_NONE; c.undef[s] = CFG_NONE; }
    for (i2 = 0; i2 < nb; i2++) { c.child_head[i2] = CFG_NONE; c.child_next[i2] = CFG_NONE; }
    for (i2 = c.g->nrpo; i2-- > 1;) {
      uint32_t bb = c.g->rpo[i2], p = c.g->idom[bb];
      c.child_next[bb] = c.child_head[p];
      c.child_head[p] = bb;
    }
    for (i2 = 0; i2 < nb; i2++) {
      uint32_t np = c.g->npred[i2];
      if (np < 2 || !rch_cfg_reachable(c.g, i2)) continue;
      for (k = c.g->pred_off[i2]; k < c.g->pred_off[i2 + 1]; k++) {
        uint32_t runner = c.g->pred[k];
        if (!rch_cfg_reachable(c.g, runner)) continue;
        while (runner != c.g->idom[i2]) {
          if (dfn[runner] == 0 || df[runner][dfn[runner] - 1] != i2) {
            if (dfn[runner] == dfc[runner]) {
              uint32_t nc2 = dfc[runner] ? dfc[runner] * 2 : 4;
              uint32_t *n2 = rch_host_alloc(h, nc2 * 4, 8);
              if (dfn[runner]) memcpy(n2, df[runner], dfn[runner] * 4);
              rch_host_free(h, df[runner], dfc[runner] * 4, 8);
              df[runner] = n2;
              dfc[runner] = nc2;
            }
            df[runner][dfn[runner]++] = i2;
          }
          runner = c.g->idom[runner];
        }
      }
    }
    /* pruned phi placement: collect, per slot, the blocks that define it and the
     * blocks with an upward-exposed use, then restrict phis to blocks where the slot is live-in */
    uint32_t *seen = rch_host_alloc(h, (ns + 1) * 4, 8), *defd = rch_host_alloc(h, (ns + 1) * 4, 8);
    uint32_t *dcnt = rch_host_alloc(h, (ns + 2) * 4, 8), *ucnt = rch_host_alloc(h, (ns + 2) * 4, 8);
    uint32_t *lstamp = rch_host_alloc(h, nb * 4, 8), *dstamp = rch_host_alloc(h, nb * 4, 8), *lwork = rch_host_alloc(h, (nb + 1) * 4, 8);
    uint32_t *dlist = NULL, *ulist = NULL, *dpos = NULL, *upos = NULL, pass;
    size_t ndef = 0, nuse = 0;
    memset(lstamp, 0, nb * 4); memset(dstamp, 0, nb * 4);
    for (pass = 0; pass < 2; pass++) {
      /* pass 0 counts, pass 1 fills */
      memset(seen, 0, (ns + 1) * 4); memset(defd, 0, (ns + 1) * 4);
      if (pass == 1) {
        dlist = rch_host_alloc(h, (ndef + 1) * 4, 8); ulist = rch_host_alloc(h, (nuse + 1) * 4, 8);
        dpos = rch_host_alloc(h, (ns + 2) * 4, 8); upos = rch_host_alloc(h, (ns + 2) * 4, 8);
        memcpy(dpos, dcnt, (ns + 2) * 4); memcpy(upos, ucnt, (ns + 2) * 4);
      }
      for (bi = 0; bi < nb; bi++) {
        if (!rch_cfg_reachable(c.g, (uint32_t)bi)) continue;
        for (j = 0; j < f->blocks[bi]->nins; j++) {
          const rch_ins *in = &f->blocks[bi]->ins[j];
          uint32_t sl;
          bool isst = in->op == RCH_OP_STORE;
          if ((in->op != RCH_OP_LOAD && !isst) || in->a >= c.nv0 || (sl = c.slotof[in->a]) == CFG_NONE || !c.ok[sl]) continue;
          if (!isst && defd[sl] != (uint32_t)bi + 1) { /* load before any store in this block */
            if (seen[sl] != (uint32_t)bi + 1) { seen[sl] = (uint32_t)bi + 1; if (pass == 0) nuse++, ucnt[sl + 1]++; else ulist[upos[sl]++] = (uint32_t)bi; }
          }
          if (isst && defd[sl] != (uint32_t)bi + 1) { defd[sl] = (uint32_t)bi + 1; if (pass == 0) ndef++, dcnt[sl + 1]++; else dlist[dpos[sl]++] = (uint32_t)bi; }
        }
      }
      if (pass == 0) {
        for (s = 0; s < ns; s++) { dcnt[s + 1] += dcnt[s]; ucnt[s + 1] += ucnt[s]; }
      }
    }
    /* dpos/upos now point at the end of each slot's run; run starts are dcnt[s] / ucnt[s] */
    for (s = 0; s < ns; s++) {
      uint32_t nw = 0, w2, q, ls = 0, nl = 0;
      if (!c.ok[s]) continue;
      cs++;
      for (q = dcnt[s]; q < dcnt[s + 1]; q++) { work[nw++] = dlist[q]; stamp[dlist[q]] = cs * 2; dstamp[dlist[q]] = cs; }
      /* live-in blocks: walk backwards from the exposed uses, stopping at defining blocks */
      for (q = ucnt[s]; q < ucnt[s + 1]; q++) { uint32_t ub = ulist[q]; if (lstamp[ub] != cs) { lstamp[ub] = cs; lwork[nl++] = ub; } }
      while (ls < nl) {
        uint32_t lb = lwork[ls++], pk;
        for (pk = c.g->pred_off[lb]; pk < c.g->pred_off[lb + 1]; pk++) {
          uint32_t pb = c.g->pred[pk];
          if (lstamp[pb] == cs || !rch_cfg_reachable(c.g, pb)) continue;
          if (dstamp[pb] == cs) continue; /* a defining block kills the slot (a block with an exposed use is already stamped) */
          lstamp[pb] = cs; lwork[nl++] = pb;
        }
      }
      for (w2 = 0; w2 < nw; w2++) {
        uint32_t x = work[w2];
        for (k = 0; k < dfn[x]; k++) {
          uint32_t y = df[x][k];
          if (hasphi[y] == cs) continue;
          hasphi[y] = cs;
          if (lstamp[y] == cs) {
            rch_block *yb = f->blocks[y];
            phi p;
            (void)yb;
            p.slot = s;
            p.arg = rch_func_newval(f, c.ty[s]);
            if (c.ph[y].n == c.ph[y].cap) {
              uint32_t nc2 = c.ph[y].cap ? c.ph[y].cap * 2 : 4;
              phi *n2 = rch_host_alloc(h, nc2 * sizeof(phi), 8);
              if (c.ph[y].n) memcpy(n2, c.ph[y].v, c.ph[y].n * sizeof(phi));
              rch_host_free(h, c.ph[y].v, c.ph[y].cap * sizeof(phi), 8);
              c.ph[y].v = n2;
              c.ph[y].cap = nc2;
            }
            c.ph[y].v[c.ph[y].n++] = p;
          }
          if (stamp[y] != cs * 2) { stamp[y] = cs * 2; work[nw++] = y; }
        }
      }
    }
    /* A function with very many joins would give every promoted variable a block argument at each of them, and
     * the backend then copies all of them on every edge. Past a budget, the variables that need the most phis
     * stay in memory instead. */
    {
      size_t total = 0, budget = nb + 200;
      uint32_t *cntp = rch_host_alloc(h, (ns + 1) * 4, 8);
      memset(cntp, 0, (ns + 1) * 4);
      for (i2 = 0; i2 < nb; i2++) for (k = 0; k < c.ph[i2].n; k++) { cntp[c.ph[i2].v[k].slot]++; total++; }
      while (total > budget) {
        uint32_t best = 0, bc = 0;
        for (s = 0; s < ns; s++) if (c.ok[s] && cntp[s] > bc) { bc = cntp[s]; best = s; }
        if (!bc) break;
        c.ok[best] = 0;
        total -= cntp[best];
        cntp[best] = 0;
      }
      for (i2 = 0; i2 < nb; i2++) {
        uint32_t w3 = 0;
        for (k = 0; k < c.ph[i2].n; k++) if (c.ok[c.ph[i2].v[k].slot]) c.ph[i2].v[w3++] = c.ph[i2].v[k];
        c.ph[i2].n = w3;
      }
      rch_host_free(h, cntp, (ns + 1) * 4, 8);
    }
    /* install the new block arguments */
    for (i2 = 0; i2 < nb; i2++)
      if (c.ph[i2].n) {
        rch_block *b = f->blocks[i2];
        uint32_t nn = b->nargs + c.ph[i2].n;
        uint8_t *nt = rch_arena_alloc(&f->m->arena, nn, 1);
        uint32_t *nv = rch_arena_alloc(&f->m->arena, nn * 4, 4);
        memcpy(nt, b->argty, b->nargs);
        memcpy(nv, b->argv, b->nargs * 4);
        for (k = 0; k < c.ph[i2].n; k++) { nt[b->nargs + k] = c.ty[c.ph[i2].v[k].slot]; nv[b->nargs + k] = c.ph[i2].v[k].arg; }
        b->argty = nt; b->argv = nv; b->nargs = nn;
      }
    visit(&c, 0);
    /* rewrite uses of removed loads, drop slotaddr of promoted slots */
    {
      apply_ctx ac;
      ac.c = &c;
      for (bi = 0; bi < nb; bi++) {
        rch_block *b = f->blocks[bi];
        uint32_t w = 0;
        for (j = 0; j < b->nins; j++) {
          rch_ins *in = &b->ins[j];
          if (in->op == RCH_OP_SLOTADDR && in->a < ns && c.ok[in->a]) continue;
          if (w != j) b->ins[w] = b->ins[j];
          rch_ins_foreach_use(&b->ins[w], apply_fn, &ac);
          w++;
        }
        b->nins = w;
      }
    }
    /* compact the slot table */
    {
      uint32_t *map = rch_host_alloc(h, (ns + 1) * 4, 8), nn = 0;
      for (s = 0; s < ns; s++) { map[s] = c.ok[s] ? CFG_NONE : nn; if (!c.ok[s]) f->slots[nn++] = f->slots[s]; }
      for (bi = 0; bi < nb; bi++)
        for (j = 0; j < f->blocks[bi]->nins; j++)
          if (f->blocks[bi]->ins[j].op == RCH_OP_SLOTADDR) f->blocks[bi]->ins[j].a = map[f->blocks[bi]->ins[j].a];
      f->nslots = nn;
      rch_host_free(h, map, (ns + 1) * 4, 8);
    }
    for (i2 = 0; i2 < nb; i2++) {
      rch_host_free(h, df[i2], dfc[i2] * 4, 8);
      rch_host_free(h, c.ph[i2].v, c.ph[i2].cap * sizeof(phi), 8);
    }
    rch_host_free(h, df, nb * sizeof(uint32_t *), 8);
    rch_host_free(h, dfn, nb * 4, 8); rch_host_free(h, dfc, nb * 4, 8);
    rch_host_free(h, seen, (ns + 1) * 4, 8); rch_host_free(h, defd, (ns + 1) * 4, 8);
    rch_host_free(h, dcnt, (ns + 2) * 4, 8); rch_host_free(h, ucnt, (ns + 2) * 4, 8);
    rch_host_free(h, dlist, (ndef + 1) * 4, 8); rch_host_free(h, ulist, (nuse + 1) * 4, 8);
    rch_host_free(h, dpos, (ns + 2) * 4, 8); rch_host_free(h, upos, (ns + 2) * 4, 8);
    rch_host_free(h, lstamp, nb * 4, 8); rch_host_free(h, dstamp, nb * 4, 8); rch_host_free(h, lwork, (nb + 1) * 4, 8);
    rch_host_free(h, stamp, nb * 4, 8); rch_host_free(h, hasphi, nb * 4, 8); rch_host_free(h, work, (nb + 1) * 4, 8);
    rch_host_free(h, c.ph, nb * sizeof(phis), 8);
    rch_host_free(h, c.cur, (ns + 1) * 4, 8); rch_host_free(h, c.undef, (ns + 1) * 4, 8);
    rch_host_free(h, c.repl, (c.nv0 + 1) * 4, 8);
    rch_host_free(h, c.child_head, nb * 4, 8); rch_host_free(h, c.child_next, nb * 4, 8);
    rch_host_free(h, c.ulog, c.capundo * sizeof(undo), 8);
  }
out:
  rch_host_free(h, c.slotof, (c.nv0 + 1) * 4, 8);
  rch_host_free(h, c.ok, ns + 1, 1);
  rch_host_free(h, c.ty, ns + 1, 1);
  rch_cfg_free(c.g);
  if (any) rch_opt_localize_args(f);
}
