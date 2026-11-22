/* Target registry and compile entry points. The x86-64 backend is not wired
 * in yet; these entry points report RCH_ERR_TARGET until it is. */
#include "internal.h"

struct rch_target { const char *name; };

rch_target *rch_v1_target_get(const char *name) {
  (void)name;
  return NULL;
}

const char *rch_v1_target_name(const rch_target *t) { return t ? t->name : NULL; }

rch_status rch_v1_compile_ex(rch_module *m, const rch_target *t, const rch_pipeline *p, int ra_mode,
                             unsigned options, rch_obj **out, rch_diag_list **diags) {
  (void)m; (void)t; (void)p; (void)ra_mode; (void)options; (void)diags;
  if (out) *out = NULL;
  return RCH_ERR_TARGET;
}

rch_status rch_v1_compile(rch_module *m, const rch_target *t, const rch_pipeline *p, int ra_mode,
                          rch_obj **out) {
  return rch_v1_compile_ex(m, t, p, ra_mode, 0, out, NULL);
}

rch_jit *rch_v1_jit_new(const rch_host_t *host, const rch_target *t) { (void)host; (void)t; return NULL; }
rch_status rch_v1_jit_add(rch_jit *j, rch_module *m) { (void)j; (void)m; return RCH_ERR_TARGET; }
void *rch_v1_jit_lookup(rch_jit *j, const char *name) { (void)j; (void)name; return NULL; }
void rch_v1_jit_free(rch_jit *j) { (void)j; }
