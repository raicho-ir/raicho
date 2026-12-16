/* cfg.c - CFG construction and Cooper-Harvey-Kennedy dominators */
#include "cfg.h"

static void *xalloc(const rch_host_t *h, size_t n, size_t sz) { return rch_host_alloc(h, (n ? n : 1) * sz, 8); }

static const rch_ins *term_of(const rch_block *b) {
  if (b->nins == 0) return NULL;
  return rch_ins_is_term(&b->ins[b->nins - 1]) ? &b->ins[b->nins - 1] : NULL;
}

rch_cfg *rch_cfg_build(rch_func *f) {
  const rch_host_t *h = f->m->host;
  rch_cfg *g = rch_host_alloc(h, sizeof *g, 8);
  uint32_t i, k, e;
  size_t tot = 0;
  uint32_t *stack, *it, *order;
  uint32_t nb = (uint32_t)f->nblocks;
  g->host = h;
  g->f = f;
  g->nb = nb;
  g->nsucc = xalloc(h, nb, 4);
  g->succ_off = xalloc(h, nb + 1, 4);
  g->npred = xalloc(h, nb, 4);
  g->pred_off = xalloc(h, nb + 1, 4);
  g->rpo = xalloc(h, nb, 4);
  g->rpo_pos = xalloc(h, nb, 4);
  g->idom = xalloc(h, nb, 4);
  g->dtin = xalloc(h, nb, 4);
  g->dtout = xalloc(h, nb, 4);
  for (i = 0; i < nb; i++) f->blocks[i]->scratch = i;
  for (i = 0; i < nb; i++) {
    const rch_ins *t = term_of(f->blocks[i]);
    g->nsucc[i] = t ? t->nedges : 0;
    tot += g->nsucc[i];
  }
  g->total_succ = tot;
  g->succ = xalloc(h, tot, 4);
  {
    size_t o = 0;
    for (i = 0; i < nb; i++) {
      const rch_ins *t = term_of(f->blocks[i]);
      g->succ_off[i] = (uint32_t)o;
      for (e = 0; e < g->nsucc[i]; e++) {
        rch_block *to = t->edges[e].to;
        g->succ[o++] = (to && to->func == f) ? to->scratch : CFG_NONE;
      }
    }
    g->succ_off[nb] = (uint32_t)o;
  }
  for (i = 0; i < nb; i++)
    for (k = g->succ_off[i]; k < g->succ_off[i + 1]; k++)
      if (g->succ[k] != CFG_NONE) g->npred[g->succ[k]]++;
  {
    size_t o = 0;
    uint32_t *fill = xalloc(h, nb, 4);
    for (i = 0; i < nb; i++) { g->pred_off[i] = (uint32_t)o; o += g->npred[i]; }
    g->pred_off[nb] = (uint32_t)o;
    g->pred = xalloc(h, o, 4);
    for (i = 0; i < nb; i++)
      for (k = g->succ_off[i]; k < g->succ_off[i + 1]; k++)
        if (g->succ[k] != CFG_NONE) {
          uint32_t to = g->succ[k];
          g->pred[g->pred_off[to] + fill[to]++] = i;
        }
    rch_host_free(h, fill, (nb ? nb : 1) * 4, 8);
  }
  for (i = 0; i < nb; i++) { g->rpo_pos[i] = CFG_NONE; g->idom[i] = CFG_NONE; }
  /* iterative DFS for postorder */
  if (nb) {
    uint8_t *seen = xalloc(h, nb, 1);
    uint32_t sp = 0, np = 0;
    stack = xalloc(h, nb, 4);
    it = xalloc(h, nb, 4);
    order = xalloc(h, nb, 4);
    stack[sp++] = 0;
    seen[0] = 1;
    while (sp) {
      uint32_t b = stack[sp - 1];
      if (it[b] < g->nsucc[b]) {
        uint32_t s = g->succ[g->succ_off[b] + it[b]++];
        if (s != CFG_NONE && !seen[s]) { seen[s] = 1; stack[sp++] = s; }
      } else {
        order[np++] = b;
        sp--;
      }
    }
    g->nrpo = np;
    for (i = 0; i < np; i++) { g->rpo[i] = order[np - 1 - i]; g->rpo_pos[g->rpo[i]] = i; }
    rch_host_free(h, seen, nb, 8); rch_host_free(h, stack, nb * 4, 8); rch_host_free(h, it, nb * 4, 8);
    rch_host_free(h, order, nb * 4, 8);
    /* CHK */
    g->idom[0] = 0;
    {
      bool changed = true;
      while (changed) {
        changed = false;
        for (i = 1; i < g->nrpo; i++) {
          uint32_t b = g->rpo[i], nid = CFG_NONE;
          for (k = g->pred_off[b]; k < g->pred_off[b + 1]; k++) {
            uint32_t p = g->pred[k];
            if (g->idom[p] == CFG_NONE) continue;
            if (nid == CFG_NONE) nid = p;
            else {
              uint32_t x = p, y = nid;
              while (x != y) {
                while (g->rpo_pos[x] > g->rpo_pos[y]) x = g->idom[x];
                while (g->rpo_pos[y] > g->rpo_pos[x]) y = g->idom[y];
              }
              nid = x;
            }
          }
          if (nid != g->idom[b]) { g->idom[b] = nid; changed = true; }
        }
      }
    }
    /* dominator tree intervals */
    {
      uint32_t *child_head = xalloc(h, nb, 4), *child_next = xalloc(h, nb, 4), *st2 = xalloc(h, nb, 4), *it2 = xalloc(h, nb, 4);
      uint32_t clock = 0, sp2 = 0;
      for (i = 0; i < nb; i++) child_head[i] = CFG_NONE;
      for (i = g->nrpo; i-- > 1;) {
        uint32_t b = g->rpo[i], p = g->idom[b];
        child_next[b] = child_head[p];
        child_head[p] = b;
      }
      st2[sp2++] = 0;
      g->dtin[0] = clock++;
      for (i = 0; i < nb; i++) it2[i] = child_head[i];
      while (sp2) {
        uint32_t b = st2[sp2 - 1];
        if (it2[b] != CFG_NONE) {
          uint32_t c = it2[b];
          it2[b] = child_next[c];
          g->dtin[c] = clock++;
          st2[sp2++] = c;
        } else {
          g->dtout[b] = clock++;
          sp2--;
        }
      }
      rch_host_free(h, child_head, nb * 4, 8); rch_host_free(h, child_next, nb * 4, 8);
      rch_host_free(h, st2, nb * 4, 8); rch_host_free(h, it2, nb * 4, 8);
    }
  }
  return g;
}

void rch_cfg_free(rch_cfg *g) {
  const rch_host_t *h;
  uint32_t nb, npr;
  if (!g) return;
  h = g->host;
  nb = g->nb;
  npr = g->pred_off[nb];
#define F(p, n) rch_host_free(h, g->p, ((n) ? (n) : 1) * (size_t)sizeof(uint32_t), 8)
  F(nsucc, nb); F(succ_off, nb + 1); F(succ, g->total_succ); F(npred, nb); F(pred_off, nb + 1);
  F(pred, npr); F(rpo, nb); F(rpo_pos, nb); F(idom, nb); F(dtin, nb); F(dtout, nb);
#undef F
  rch_host_free(h, g, sizeof *g, 8);
}

bool rch_cfg_reachable(const rch_cfg *g, uint32_t b) { return b < g->nb && g->rpo_pos[b] != CFG_NONE; }

bool rch_cfg_dominates(const rch_cfg *g, uint32_t a, uint32_t b) {
  if (!rch_cfg_reachable(g, a) || !rch_cfg_reachable(g, b)) return false;
  return g->dtin[a] <= g->dtin[b] && g->dtout[b] <= g->dtout[a];
}
