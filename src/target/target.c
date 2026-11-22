/* Target registry and the compile entry points (clone -> verify -> optimise ->
 * backend). */
#include "target.h"

struct rch_target { const char *name; int arch, os; };

static rch_target t_x86_64_linux = {"x86_64-linux", ARCH_X86_64, OS_LINUX};

rch_target *rch_v1_target_get(const char *name) {
  if (!name) return NULL;
  if (!strcmp(name, "x86_64-linux") || !strcmp(name, "x86_64-unknown-linux-gnu") || !strcmp(name, "x86_64"))
    return &t_x86_64_linux;
  return NULL;
}

const char *rch_v1_target_name(const rch_target *t) { return t ? t->name : NULL; }

static void merge_diags(rch_diag_list **dst, rch_diag_list *src) {
  if (dst) *dst = src; else rch_v1_diag_free(src);
}

rch_status rch_v1_compile_ex(rch_module *m, const rch_target *t, const rch_pipeline *p, int ra_mode,
                             unsigned options, rch_obj **out, rch_diag_list **diags) {
  rch_module *w;
  rch_status st;
  rch_diag_list *dl = NULL;
  (void)ra_mode;
  if (diags) *diags = NULL;
  if (!m || !t || !out) return RCH_ERR_ARG;
  *out = NULL;
  st = rch_v1_verify(m, RCH_VERIFY_FULL, &dl);
  if (st != RCH_OK) { merge_diags(diags, dl); return RCH_ERR_VERIFY; }
  rch_v1_diag_free(dl);
  w = rch_module_clone(m);
  if (!w) return RCH_ERR_NOMEM;
  if (p) {
    dl = NULL;
    st = rch_v1_optimize(w, p, &dl);
    if (st != RCH_OK) { merge_diags(diags, dl); rch_v1_module_free(w); return st; }
    rch_v1_diag_free(dl);
  }
  dl = NULL;
  if (rch_v1_verify(w, RCH_VERIFY_FULL, &dl) != RCH_OK) {
    merge_diags(diags, dl);
    rch_v1_module_free(w);
    return RCH_ERR_VERIFY;
  }
  rch_v1_diag_free(dl);
  dl = rch_diag_new(m->host);
  switch (t->arch) {
    case ARCH_X86_64: st = rch_x86_64_emit(w, t->os, options, out, dl); break;
    default: st = RCH_ERR_TARGET; break;
  }
  if (rch_v1_diag_errors(dl) == 0 || st == RCH_OK) rch_v1_diag_free(dl); else merge_diags(diags, dl);
  rch_v1_module_free(w);
  return st;
}

rch_status rch_v1_compile(rch_module *m, const rch_target *t, const rch_pipeline *p, int ra_mode,
                          rch_obj **out) {
  return rch_v1_compile_ex(m, t, p, ra_mode, RCH_OPT_PIC, out, NULL);
}

rch_jit *rch_v1_jit_new(const rch_host_t *host, const rch_target *t) { (void)host; (void)t; return NULL; }
rch_status rch_v1_jit_add(rch_jit *j, rch_module *m) { (void)j; (void)m; return RCH_ERR_TARGET; }
void *rch_v1_jit_lookup(rch_jit *j, const char *name) { (void)j; (void)name; return NULL; }
void rch_v1_jit_free(rch_jit *j) { (void)j; }
