/* pipeline.c - pass pipeline presets and driver (spec section 12) */
#include "opt.h"
#include <stdio.h>
#include <stdlib.h>

typedef struct passdef {
  const char *id;
  rch_pass_fn fn;
  bool is_module_pass;
} passdef;

static const passdef passes[] = {
    {"simplifycfg", rch_pass_simplifycfg, false}, {"mem2reg", rch_pass_mem2reg, false},
    {"instsimplify", rch_pass_instsimplify, false}, {"inline", rch_pass_inline, true},
    {"gvn", rch_pass_gvn, false}, {"licm", rch_pass_licm, false}, {"unroll", rch_pass_unroll, false},
    {"dce", rch_pass_dce, false}, {"critedge", rch_pass_critedge, false}, {"blockplace", rch_pass_blockplace, false},
};

struct rch_pipeline {
  char name[32];
  const char *ids[32];
  int n;
  int verify_each;
  uint32_t fuel;
};

static const char *const P_FAST[] = {"simplifycfg", "mem2reg", "instsimplify", "dce"};
static const char *const P_FULL[] = {"simplifycfg", "mem2reg", "instsimplify", "inline", "simplifycfg", "instsimplify",
                                     "gvn", "licm", "dce", "critedge", "blockplace"};
static const char *const P_FULLP[] = {"simplifycfg", "mem2reg", "instsimplify", "inline", "simplifycfg", "instsimplify",
                                      "gvn", "licm", "unroll", "dce", "critedge", "blockplace"};

/* MAX: two rounds, so inlining and unrolling feed another round of folding, GVN and LICM */
static const char *const P_MAX[] = {"simplifycfg", "mem2reg", "instsimplify", "inline", "simplifycfg", "instsimplify",
                                    "gvn", "licm", "unroll", "simplifycfg", "instsimplify", "gvn", "licm", "inline",
                                    "instsimplify", "gvn", "dce", "simplifycfg", "dce", "critedge", "blockplace"};

rch_pipeline *rch_v1_pipeline_parse(const char *spec) {
  static rch_pipeline store[1]; /* replaced by heap allocation below */
  const char *at = strchr(spec, '@');
  size_t n = at ? (size_t)(at - spec) : strlen(spec);
  const char *const *list = NULL;
  int cnt = 0, k;
  rch_pipeline *p;
  (void)store;
  if (at && strcmp(at + 1, "1.0")) return NULL; /* only the 1.0 pass lists exist */
  if (n == 2 && !strncmp(spec, "O0", 2)) { list = NULL; cnt = 0; }
  else if (n == 4 && !strncmp(spec, "FAST", 4)) { list = P_FAST; cnt = 4; }
  else if (n == 4 && !strncmp(spec, "FULL", 4)) { list = P_FULL; cnt = 11; }
  else if (n == 5 && !strncmp(spec, "FULL+", 5)) { list = P_FULLP; cnt = 12; }
  else if (n == 3 && !strncmp(spec, "MAX", 3)) { list = P_MAX; cnt = (int)(sizeof P_MAX / sizeof P_MAX[0]); }
  else return NULL;
  p = (rch_pipeline *)rch_host_alloc(rch_v1_host_default(), sizeof *p, 16);
  if (!p) return NULL;
  for (k = 0; k < cnt; k++) p->ids[k] = list[k];
  p->n = cnt;
  for (k = 0; k < 31 && k < (int)strlen(spec); k++) p->name[k] = spec[k];
  p->fuel = 1u << 24;
  return p;
}

void rch_v1_pipeline_free(rch_pipeline *p) { rch_host_free(rch_v1_host_default(), p, sizeof *p, 16); }
void rch_v1_pipeline_set_verify_each(rch_pipeline *p, int on) { p->verify_each = on; }
int rch_pipeline_count(const rch_pipeline *p) { return p->n; }
const char *rch_pipeline_pass(const rch_pipeline *p, int i) { return p->ids[i]; }
bool rch_pipeline_is_o0(const rch_pipeline *p) { return p->n == 0; }

rch_status rch_v1_optimize(rch_module *m, const rch_pipeline *p, rch_diag_list **diags) {
  int k;
  size_t fi, q;
  rch_diag_list *dl = diags ? rch_diag_new(m->host) : NULL;
  rch_status st = RCH_OK;
  for (k = 0; k < p->n && st == RCH_OK; k++) {
    const passdef *pd = NULL;
    rch_opt_ctx ctx;
    for (q = 0; q < sizeof passes / sizeof passes[0]; q++)
      if (!strcmp(passes[q].id, p->ids[k])) pd = &passes[q];
    if (!pd) { st = RCH_ERR_ARG; break; }
    memset(&ctx, 0, sizeof ctx);
    ctx.m = m;
    ctx.fuel = p->fuel;
    if (pd->is_module_pass) pd->fn(&ctx, NULL);
    else
      for (fi = 0; fi < m->nfuncs; fi++)
        if (m->funcs[fi]->nblocks) { ctx.fuel = p->fuel; pd->fn(&ctx, m->funcs[fi]); }
    if (getenv("RCH_DBG3")) {
      size_t zf, zb, na = 0, nvv = 0, nbk = 0;
      for (zf = 0; zf < m->nfuncs; zf++) if (m->funcs[zf]->nblocks && m->funcs[zf]->nvals > 20000) { rch_func *ff = m->funcs[zf]; nvv = ff->nvals; nbk = ff->nblocks; na = 0; for (zb = 0; zb < ff->nblocks; zb++) na += ff->blocks[zb]->nargs; fprintf(stderr, "after %s: func %zu nvals %zu blocks %zu args %zu\n", p->ids[k], zf, nvv, nbk, na); }
    }
    if (p->verify_each) {
      rch_diag_list *vd = NULL;
      if (rch_v1_verify(m, 0, &vd) != RCH_OK) {
        if (dl && vd) {
          size_t z;
          for (z = 0; z < vd->n; z++)
            rch_diag_add(dl, vd->items[z].code, vd->items[z].sev, vd->items[z].func, vd->items[z].block, vd->items[z].inst,
                         "after pass '%s': %s", p->ids[k], vd->items[z].msg);
        }
        st = RCH_ERR_VERIFY;
      }
      rch_v1_diag_free(vd);
    }
  }
  if (diags) *diags = dl;
  return st;
}
