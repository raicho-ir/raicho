/* optutil.c - helpers shared by optimization passes */
#include "opt.h"

typedef struct repl_ctx {
  uint32_t from, to;
} repl_ctx;

static void repl_fn(void *c, uint32_t *v) {
  repl_ctx *r = c;
  if (*v == r->from) *v = r->to;
}

void rch_opt_replace_uses(rch_func *f, uint32_t from, uint32_t to) {
  size_t bi, j;
  repl_ctx r;
  r.from = from;
  r.to = to;
  for (bi = 0; bi < f->nblocks; bi++)
    for (j = 0; j < f->blocks[bi]->nins; j++) rch_ins_foreach_use(&f->blocks[bi]->ins[j], repl_fn, &r);
}

/* Remove block `idx` from the function (the caller guarantees no edge targets it). */
void rch_opt_remove_block(rch_func *f, uint32_t idx) {
  memmove(&f->blocks[idx], &f->blocks[idx + 1], (f->nblocks - idx - 1) * sizeof(rch_block *));
  f->nblocks--;
}

typedef struct loc_ctx {
  const uint32_t *owner; /* value -> owning block index for block arguments, CFG_NONE otherwise */
  uint32_t *copy;        /* value -> replacement copy (CFG_NONE if none yet) */
  uint32_t blk;
  rch_func *f;
  uint32_t nv0;
  bool any;
} loc_ctx;

static void loc_fn(void *c, uint32_t *v) {
  loc_ctx *l = c;
  if (*v < l->nv0 && l->owner[*v] != CFG_NONE && l->owner[*v] != l->blk) {
    if (l->copy[*v] == CFG_NONE) l->copy[*v] = rch_func_newval(l->f, l->f->vtype[*v]);
    l->any = true;
    *v = l->copy[*v];
  }
}

/* A block argument may only be used inside its own block (V0303).  Any use from another
 * block is redirected to a copy made at the top of the owning block. */
void rch_opt_localize_args(rch_func *f) {
  const rch_host_t *h = f->m->host;
  size_t nv = f->nvals, bi, j;
  uint32_t *owner = rch_host_alloc(h, (nv + 1) * 4, 8), *copy = rch_host_alloc(h, (f->nvals + 1) * 4 + 4, 8);
  loc_ctx l;
  uint32_t k;
  size_t old_nv = nv;
  for (k = 0; k < nv; k++) { owner[k] = CFG_NONE; copy[k] = CFG_NONE; }
  for (bi = 0; bi < f->nblocks; bi++)
    for (k = 0; k < f->blocks[bi]->nargs; k++) owner[f->blocks[bi]->argv[k]] = (uint32_t)bi;
  l.owner = owner; l.copy = copy; l.f = f; l.any = false; l.nv0 = (uint32_t)nv;
  for (bi = 0; bi < f->nblocks; bi++) {
    l.blk = (uint32_t)bi;
    for (j = 0; j < f->blocks[bi]->nins; j++) rch_ins_foreach_use(&f->blocks[bi]->ins[j], loc_fn, &l);
  }
  if (l.any) {
    /* the newly allocated copy values may have outgrown the arrays: iterate by original ids */
    for (bi = 0; bi < f->nblocks; bi++) {
      rch_block *b = f->blocks[bi];
      uint32_t at = 0;
      for (k = 0; k < b->nargs; k++) {
        uint32_t v = b->argv[k];
        unsigned t;
        rch_ins in;
        if (v >= old_nv || copy[v] == CFG_NONE) continue;
        t = f->vtype[v];
        memset(&in, 0, sizeof in);
        if (rch_type_is_int(t)) {
          rch_ins z;
          memset(&z, 0, sizeof z);
          z.op = RCH_OP_ICONST; z.type = (uint8_t)t; z.res = rch_func_newval(f, t);
          rch_block_insert(b, at++, &z);
          in.op = RCH_OP_OR; in.type = (uint8_t)t; in.a = v; in.b = z.res;
        } else if (t == RCH_PTR) {
          rch_ins z;
          memset(&z, 0, sizeof z);
          z.op = RCH_OP_ICONST; z.type = RCH_I64; z.res = rch_func_newval(f, RCH_I64);
          rch_block_insert(b, at++, &z);
          in.op = RCH_OP_PTRADD; in.type = RCH_PTR; in.a = v; in.b = z.res;
        } else {
          rch_ins z;
          memset(&z, 0, sizeof z);
          z.op = RCH_OP_ICONST; z.type = RCH_I8; z.res = rch_func_newval(f, RCH_I8);
          rch_ins_set_imm64(&z, 1);
          rch_block_insert(b, at++, &z);
          in.op = RCH_OP_SELECT; in.type = (uint8_t)t; in.a = z.res; in.b = v; in.c = v;
        }
        in.res = copy[v];
        rch_block_insert(b, at++, &in);
      }
    }
  }
  rch_host_free(h, owner, (nv + 1) * 4, 8);
  rch_host_free(h, copy, (nv + 1) * 4 + 4 + (size_t)0, 8);
}
