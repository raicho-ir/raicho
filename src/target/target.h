#ifndef RCH_TARGET_H
#define RCH_TARGET_H
#include "../obj/obj.h"

/* Backend entry: lower an already verified and optimised module to an object.
 * Errors are reported as V-less diagnostics with code "E0xxx". */
typedef struct lrow { size_t off; uint32_t loc; } lrow;

bool rch_is_local_sym(const rch_module *m, uint32_t s);
rch_status rch_emit_globals(rch_module *m, rch_obj *o, int os, int32_t *fsym, int32_t *gsym, rch_diag_list *dl);
uint8_t *rch_slots_in_use(rch_module *m, const rch_func *f);
uint32_t rch_assign_frame_slots(rch_module *mod, rch_func *f, const uint8_t *isconst, const int8_t *vreg, const int8_t *fvreg, uint32_t *slot);
void rch_build_intervals(rch_func *f, uint64_t *w, uint32_t *lo, uint32_t *hi, uint8_t *depth, uint32_t *bs, uint32_t *be);
uint32_t rch_assign_callee_saved(rch_module *mod, rch_func *f, const uint8_t *isconst, unsigned nregs, int8_t *vreg, bool floats);
void rch_emit_dwarf(rch_module *m, rch_obj *o, int os, int32_t text_sec, const int32_t *fsym, const lrow *lines, size_t nlines, size_t code_len);
rch_status rch_aarch64_emit(rch_module *m, int os, unsigned options, rch_obj **out, rch_diag_list *dl);
rch_status rch_riscv64_emit(rch_module *m, int os, unsigned options, rch_obj **out, rch_diag_list *dl);
rch_status rch_x86_64_emit(rch_module *m, int os, unsigned options, rch_obj **out, rch_diag_list *dl);
#endif
