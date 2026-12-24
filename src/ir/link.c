/* link.c - module linker: merges several modules into one. */
#include "internal.h"

typedef struct sym {
  const char *name;
  bool is_func;
  int strength; /* 0 decl, 1 weak, 2 strong */
  size_t mod;
  uint32_t idx;      /* index in the source module */
  uint32_t out;      /* index in the output module (global or function) */
  bool made;
} sym;

typedef struct lk {
  rch_module *out;
  sym *syms;
  size_t n, cap;
} lk;

static sym *find(lk *l, const char *name) {
  size_t i;
  for (i = 0; i < l->n; i++) if (!strcmp(l->syms[i].name, name)) return &l->syms[i];
  return NULL;
}

static int strength_of(unsigned link, bool defined) {
  if (!defined || link == RCH_LINK_EXTERN_DECL) return 0;
  return (link == RCH_LINK_WEAK || link == RCH_LINK_COMDAT) ? 1 : 2;
}

static bool name_taken(const rch_module *m, const char *name) {
  size_t i;
  for (i = 0; i < m->nglobals; i++) if (!strcmp(m->globals[i].name, name)) return true;
  for (i = 0; i < m->nfuncs; i++) if (!strcmp(m->funcs[i]->name, name)) return true;
  return false;
}

static char *unique_name(rch_module *out, const char *base, size_t mod) {
  char buf[512];
  size_t k = 0;
  if (!name_taken(out, base)) return rch_arena_strdup(&out->arena, base);
  do {
    rch_buf b;
    rch_buf_init(&b, out->host);
    rch_buf_str(&b, base);
    rch_buf_u8(&b, '.');
    rch_buf_printf(&b, "%u", (unsigned)(mod * 1000 + ++k));
    rch_buf_u8(&b, 0);
    strncpy(buf, (const char *)b.data, sizeof buf - 1);
    buf[sizeof buf - 1] = 0;
    rch_buf_free(&b);
  } while (name_taken(out, buf));
  return rch_arena_strdup(&out->arena, buf);
}

static uint32_t remap_sym(uint32_t s, const uint32_t *gmap, const uint32_t *fmap) {
  return (s & RCH_SYM_FUNC_BIT) ? (RCH_SYM_FUNC_BIT | fmap[s & ~RCH_SYM_FUNC_BIT]) : gmap[s];
}

rch_status rch_v1_link_modules(rch_module *const *mods, size_t nm, rch_module **outp, rch_diag_list **diags) {
  lk l;
  rch_module *out;
  rch_diag_list *dl;
  uint32_t **gmaps, **fmaps, **smaps;
  size_t mi, i, j, k;
  rch_status st = RCH_OK;
  if (diags) *diags = NULL;
  if (!mods || !nm || !outp) return RCH_ERR_ARG;
  *outp = NULL;
  out = rch_v1_module_new(mods[0]->host);
  if (!out) return RCH_ERR_NOMEM;
  dl = rch_diag_new(out->host);
  memset(&l, 0, sizeof l);
  l.out = out;
  gmaps = rch_arena_alloc(&out->arena, nm * sizeof *gmaps, 8);
  fmaps = rch_arena_alloc(&out->arena, nm * sizeof *fmaps, 8);
  smaps = rch_arena_alloc(&out->arena, nm * sizeof *smaps, 8);

  /* 1: pick a winner per external name */
  for (mi = 0; mi < nm; mi++) {
    const rch_module *m = mods[mi];
    out->req_exts |= m->req_exts;
    out->opt_exts |= m->opt_exts;
    for (i = 0; i < m->nglobals + m->nfuncs; i++) {
      bool isf = i >= m->nglobals;
      uint32_t idx = (uint32_t)(isf ? i - m->nglobals : i);
      const char *name = isf ? m->funcs[idx]->name : m->globals[idx].name;
      unsigned link = isf ? m->funcs[idx]->link : m->globals[idx].link;
      bool defined = isf ? m->funcs[idx]->nblocks > 0 : true;
      int str = strength_of(link, defined);
      sym *s;
      if (link == RCH_LINK_INTERNAL) continue;
      s = find(&l, name);
      if (!s) {
        sym ns;
        memset(&ns, 0, sizeof ns);
        ns.name = name; ns.is_func = isf; ns.strength = str; ns.mod = mi; ns.idx = idx;
        RCH_PUSH(&out->arena, l.syms, l.n, l.cap, ns);
      } else if (s->is_func != isf) {
        rch_diag_add(dl, "L0002", RCH_SEV_ERROR, -1, -1, -1, "symbol '%s' is used both as a function and as data", name);
        st = RCH_ERR_LINK;
      } else if (str == 2 && s->strength == 2) {
        rch_diag_add(dl, "L0001", RCH_SEV_ERROR, -1, -1, -1, "duplicate definition of '%s'", name);
        st = RCH_ERR_LINK;
      } else if (str > s->strength) {
        s->strength = str; s->mod = mi; s->idx = idx;
      }
    }
  }
  if (st != RCH_OK) goto fail;

  /* 2: create output symbols */
  for (mi = 0; mi < nm; mi++) {
    const rch_module *m = mods[mi];
    gmaps[mi] = rch_arena_alloc(&out->arena, (m->nglobals + 1) * 4, 4);
    fmaps[mi] = rch_arena_alloc(&out->arena, (m->nfuncs + 1) * 4, 4);
    smaps[mi] = rch_arena_alloc(&out->arena, (m->nsigs + 1) * 4, 4);
    for (i = 0; i < m->nsigs; i++)
      smaps[mi][i] = rch_sig_intern(out, m->sigs[i].cc | m->sigs[i].fixed << 8, m->sigs[i].ret | m->sigs[i].ret2 << 4 | (m->sigs[i].nr2 ? (m->sigs[i].nr2 - 1u) << 8 : 0u), m->sigs[i].params, m->sigs[i].nparams);
  }
  for (mi = 0; mi < nm; mi++) {
    const rch_module *m = mods[mi];
    for (i = 0; i < m->nglobals; i++) {
      const rch_global *g = &m->globals[i];
      sym *s = g->link == RCH_LINK_INTERNAL ? NULL : find(&l, g->name);
      if (s && s->made) { gmaps[mi][i] = s->out; continue; }
      if (s && !(s->mod == mi && s->idx == i) && s->strength > 0) {
        /* loses to a definition in another module (or an earlier definition): bound later */
        gmaps[mi][i] = UINT32_MAX;
        continue;
      }
      {
        uint32_t n = rch_v1_global_new(out, g->link == RCH_LINK_INTERNAL ? unique_name(out, g->name, mi) : g->name, g->size, g->align);
        rch_global *d = &out->globals[n];
        d->vis = g->vis; d->link = g->link; d->dll = g->dll; d->flags = g->flags; d->tlsmodel = g->tlsmodel;
        if (g->section) d->section = rch_arena_strdup(&out->arena, g->section);
        if (g->has_init) rch_v1_global_set_init(out, n, g->init, g->init_len);
        gmaps[mi][i] = n;
        if (s) { s->out = n; s->made = true; }
      }
    }
  }
  for (mi = 0; mi < nm; mi++) {
    const rch_module *m = mods[mi];
    for (i = 0; i < m->nfuncs; i++) {
      const rch_func *f = m->funcs[i];
      sym *s = f->link == RCH_LINK_INTERNAL ? NULL : find(&l, f->name);
      rch_func *nf;
      if (s && s->made) { fmaps[mi][i] = s->out; continue; }
      if (s && !(s->mod == mi && s->idx == i) && s->strength > 0) { fmaps[mi][i] = UINT32_MAX; continue; }
      nf = rch_func_create(out, f->link == RCH_LINK_INTERNAL ? unique_name(out, f->name, mi) : f->name, smaps[mi][f->sig]);
      nf->vis = f->vis; nf->link = f->link; nf->dll = f->dll; nf->fflags = f->fflags;
      fmaps[mi][i] = (uint32_t)(out->nfuncs - 1);
      if (s) { s->out = fmaps[mi][i]; s->made = true; }
    }
  }
  /* bind losers and unresolved declarations to the winning symbol */
  for (mi = 0; mi < nm; mi++) {
    const rch_module *m = mods[mi];
    for (i = 0; i < m->nglobals; i++)
      if (gmaps[mi][i] == UINT32_MAX) gmaps[mi][i] = find(&l, m->globals[i].name)->out;
    for (i = 0; i < m->nfuncs; i++)
      if (fmaps[mi][i] == UINT32_MAX) fmaps[mi][i] = find(&l, m->funcs[i]->name)->out;
  }

  /* 3: contents */
  for (mi = 0; mi < nm; mi++) {
    const rch_module *m = mods[mi];
    for (i = 0; i < m->nglobals; i++) {
      const rch_global *g = &m->globals[i];
      sym *s = g->link == RCH_LINK_INTERNAL ? NULL : find(&l, g->name);
      if (s && !(s->mod == mi && s->idx == i)) continue; /* only the winner contributes relocations */
      for (j = 0; j < g->nrelocs; j++)
        rch_v1_global_add_reloc_kind(out, gmaps[mi][i], g->relocs[j].off, remap_sym(g->relocs[j].target, gmaps[mi], fmaps[mi]), g->relocs[j].addend, g->relocs[j].kind);
    }
    for (i = 0; i < m->nfuncs; i++) {
      const rch_func *of = m->funcs[i];
      sym *s = of->link == RCH_LINK_INTERNAL ? NULL : find(&l, of->name);
      rch_func *nf;
      if (!of->nblocks || (s && !(s->mod == mi && s->idx == i))) continue;
      nf = out->funcs[fmaps[mi][i]];
      for (j = 0; j < of->nslots; j++) rch_v1_func_slot_new(nf, of->slots[j].size, of->slots[j].align);
      nf->nvals = 0;
      for (j = 0; j < of->nvals; j++) rch_func_newval(nf, of->vtype[j]);
      for (j = 0; j < of->capnames && j < of->nvals; j++)
        if (of->vname && of->vname[j]) rch_v1_value_set_name(nf, (rch_val)j, of->vname[j]);
      for (j = 0; j < of->nblocks; j++) of->blocks[j]->scratch = (uint32_t)j;
      for (j = 0; j < of->nblocks; j++) {
        const rch_block *ob = of->blocks[j];
        rch_block *nb = rch_arena_alloc(&out->arena, sizeof *nb, 16);
        nb->func = nf; nb->id = ob->id; nb->nargs = ob->nargs;
        if (ob->id >= nf->next_block_id) nf->next_block_id = ob->id + 1;
        nb->argty = rch_arena_alloc(&out->arena, ob->nargs ? ob->nargs : 1, 1);
        nb->argv = rch_arena_alloc(&out->arena, (ob->nargs ? ob->nargs : 1) * 4, 4);
        memcpy(nb->argty, ob->argty, ob->nargs);
        memcpy(nb->argv, ob->argv, ob->nargs * 4);
        if (ob->label) nb->label = rch_arena_strdup(&out->arena, ob->label);
        RCH_PUSH(&out->arena, nf->blocks, nf->nblocks, nf->capblocks, nb);
      }
      for (j = 0; j < of->nblocks; j++) {
        const rch_block *ob = of->blocks[j];
        rch_block *nb = nf->blocks[j];
        for (k = 0; k < ob->nins; k++) {
          rch_ins ni = ob->ins[k];
          uint32_t e;
          ni.loc = 0;
          if (ni.op == RCH_OP_GLOBALADDR) ni.a = remap_sym(ni.a, gmaps[mi], fmaps[mi]);
          else if (ni.op == RCH_OP_CALL) ni.a = fmaps[mi][ni.a];
          else if (ni.op == RCH_OP_CALL_INDIRECT) ni.aux = smaps[mi][ni.aux];
          if (ni.nargs) {
            ni.args = rch_arena_alloc(&out->arena, ni.nargs * 4, 4);
            memcpy(ni.args, ob->ins[k].args, ni.nargs * 4);
          }
          if (ni.nedges) {
            ni.edges = rch_arena_alloc(&out->arena, ni.nedges * sizeof(rch_edge), 8);
            for (e = 0; e < ni.nedges; e++) {
              const rch_edge *oe = &ob->ins[k].edges[e];
              ni.edges[e].to = nf->blocks[oe->to->scratch];
              ni.edges[e].nargs = oe->nargs;
              ni.edges[e].args = rch_arena_alloc(&out->arena, (oe->nargs ? oe->nargs : 1) * 4, 4);
              memcpy(ni.edges[e].args, oe->args, oe->nargs * 4);
            }
            if (ni.cases) {
              ni.cases = rch_arena_alloc(&out->arena, (ni.nedges - 1 ? ni.nedges - 1 : 1) * 8, 8);
              memcpy(ni.cases, ob->ins[k].cases, (ni.nedges - 1) * 8);
            }
          }
          rch_block_append(nb, &ni);
        }
      }
    }
  }
  rch_v1_diag_free(dl);
  *outp = out;
  return RCH_OK;
fail:
  if (diags) *diags = dl; else rch_v1_diag_free(dl);
  rch_v1_module_free(out);
  return st;
}
