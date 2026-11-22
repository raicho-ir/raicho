/* cfg.h - control-flow graph, dominators and loops (shared by verifier and optimizer) */
#ifndef RCH_CFG_H
#define RCH_CFG_H
#include "internal.h"

#define CFG_NONE 0xffffffffu

typedef struct rch_cfg {
  const rch_host_t *host;
  rch_func *f;
  uint32_t nb;
  uint32_t *nsucc;     /* per block */
  uint32_t *succ_off;  /* offsets into succ[] */
  uint32_t *succ;
  uint32_t *npred;
  uint32_t *pred_off;
  uint32_t *pred;
  uint32_t *rpo;       /* reachable blocks, reverse postorder */
  uint32_t nrpo;
  uint32_t *rpo_pos;   /* block -> position in rpo or CFG_NONE */
  uint32_t *idom;      /* block -> idom block (entry: itself), CFG_NONE if unreachable */
  uint32_t *dtin, *dtout; /* dominator tree DFS interval */
  size_t total_succ;
} rch_cfg;

/* Builds the CFG.  Sets block->scratch to the block's index in f->blocks. */
rch_cfg *rch_cfg_build(rch_func *f);
void rch_cfg_free(rch_cfg *g);
bool rch_cfg_reachable(const rch_cfg *g, uint32_t b);
bool rch_cfg_dominates(const rch_cfg *g, uint32_t a, uint32_t b); /* a dom b (reflexive) */
rch_block *rch_block_terminator_target(const rch_block *b, uint32_t k);

#endif
