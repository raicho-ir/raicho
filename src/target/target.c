/* Target registry and the compile entry points (clone -> verify -> optimise ->
 * backend). */
#include "target.h"

struct rch_target { const char *name; int arch, os; };

static rch_target t_x86_64_linux = {"x86_64-linux", ARCH_X86_64, OS_LINUX};
static rch_target t_aarch64_linux = {"aarch64-linux", ARCH_AARCH64, OS_LINUX};
static rch_target t_riscv64_linux = {"riscv64-linux", ARCH_RISCV64, OS_LINUX};
static rch_target t_x86_64_windows = {"x86_64-windows", ARCH_X86_64, OS_WINDOWS};
static rch_target t_x86_64_macos = {"x86_64-macos", ARCH_X86_64, OS_MACOS};
static rch_target t_aarch64_macos = {"aarch64-macos", ARCH_AARCH64, OS_MACOS};

rch_target *rch_v1_target_get(const char *name) {
  if (!name) return NULL;
  if (!strcmp(name, "x86_64-linux") || !strcmp(name, "x86_64-unknown-linux-gnu") || !strcmp(name, "x86_64"))
    return &t_x86_64_linux;
  if (!strcmp(name, "x86_64-windows") || !strcmp(name, "x86_64-pc-windows-msvc") || !strcmp(name, "x86_64-w64-mingw32"))
    return &t_x86_64_windows;
  if (!strcmp(name, "x86_64-macos") || !strcmp(name, "x86_64-apple-darwin") || !strcmp(name, "x86_64-darwin"))
    return &t_x86_64_macos;
  if (!strcmp(name, "aarch64-macos") || !strcmp(name, "arm64-macos") || !strcmp(name, "aarch64-apple-darwin") || !strcmp(name, "arm64-apple-darwin"))
    return &t_aarch64_macos;
  if (!strcmp(name, "aarch64-linux") || !strcmp(name, "aarch64-unknown-linux-gnu") || !strcmp(name, "aarch64") || !strcmp(name, "arm64-linux"))
    return &t_aarch64_linux;
  if (!strcmp(name, "riscv64-linux") || !strcmp(name, "riscv64-unknown-linux-gnu") || !strcmp(name, "riscv64"))
    return &t_riscv64_linux;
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
  w = (options & RCH_OPT_CONSUME) ? m : rch_module_clone(m);
  if (!w) return RCH_ERR_NOMEM;
  if (p) {
    dl = NULL;
    st = rch_v1_optimize(w, p, &dl);
    if (st != RCH_OK) { merge_diags(diags, dl); if (w != m) rch_v1_module_free(w); return st; }
    rch_v1_diag_free(dl);
  }
  dl = NULL;
  if (rch_v1_verify(w, RCH_VERIFY_FULL, &dl) != RCH_OK) {
    merge_diags(diags, dl);
    if (w != m) rch_v1_module_free(w);
    return RCH_ERR_VERIFY;
  }
  rch_v1_diag_free(dl);
  dl = rch_diag_new(m->host);
  switch (t->arch) {
    case ARCH_X86_64: st = rch_x86_64_emit(w, t->os, options, out, dl); break;
    case ARCH_AARCH64: st = rch_aarch64_emit(w, t->os, options, out, dl); break;
    case ARCH_RISCV64: st = rch_riscv64_emit(w, t->os, options, out, dl); break;
    default: st = RCH_ERR_TARGET; break;
  }
  if (rch_v1_diag_errors(dl) == 0 || st == RCH_OK) rch_v1_diag_free(dl); else merge_diags(diags, dl);
  if (w != m) rch_v1_module_free(w);
  return st;
}

rch_status rch_v1_compile(rch_module *m, const rch_target *t, const rch_pipeline *p, int ra_mode,
                          rch_obj **out) {
  return rch_v1_compile_ex(m, t, p, ra_mode, RCH_OPT_PIC, out, NULL);
}
