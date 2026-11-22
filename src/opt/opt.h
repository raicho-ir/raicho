/* opt.h - optimizer internals */
#ifndef RCH_OPT_H
#define RCH_OPT_H
#include "../cfg.h"

typedef struct rch_opt_ctx {
  rch_module *m;
  uint32_t fuel;     /* per-pass budget (spec 12.2); a pass stops transforming when it hits 0 */
  bool changed;
} rch_opt_ctx;

typedef void (*rch_pass_fn)(rch_opt_ctx *, rch_func *);

void rch_pass_simplifycfg(rch_opt_ctx *, rch_func *);
void rch_pass_mem2reg(rch_opt_ctx *, rch_func *);
void rch_pass_instsimplify(rch_opt_ctx *, rch_func *);
void rch_pass_inline(rch_opt_ctx *, rch_func *);
void rch_pass_gvn(rch_opt_ctx *, rch_func *);
void rch_pass_licm(rch_opt_ctx *, rch_func *);
void rch_pass_unroll(rch_opt_ctx *, rch_func *);
void rch_pass_dce(rch_opt_ctx *, rch_func *);
void rch_pass_critedge(rch_opt_ctx *, rch_func *);
void rch_pass_blockplace(rch_opt_ctx *, rch_func *);

/* helpers (optutil.c) */
void rch_opt_replace_uses(rch_func *f, uint32_t from, uint32_t to);
void rch_opt_localize_args(rch_func *f);  /* restore the block-argument scoping rule (V0303) */
void rch_opt_remove_block(rch_func *f, uint32_t idx);
bool rch_fold_bin(unsigned op, unsigned t, uint64_t a, uint64_t b, uint64_t *out); /* constant folding of BIN/CMP/OVF */
int rch_pipeline_count(const rch_pipeline *p);
const char *rch_pipeline_pass(const rch_pipeline *p, int i);
bool rch_pipeline_is_o0(const rch_pipeline *p);

#endif
