#ifndef RCH_TARGET_H
#define RCH_TARGET_H
#include "../obj/obj.h"

/* Backend entry: lower an already verified and optimised module to an object.
 * Errors are reported as V-less diagnostics with code "E0xxx". */
typedef struct lrow { size_t off; uint32_t loc; } lrow;

bool rch_is_local_sym(const rch_module *m, uint32_t s);
rch_status rch_emit_globals(rch_module *m, rch_obj *o, int os, int32_t *fsym, int32_t *gsym, rch_diag_list *dl);
void rch_emit_dwarf(rch_module *m, rch_obj *o, int os, int32_t text_sec, const int32_t *fsym, const lrow *lines, size_t nlines, size_t code_len);
rch_status rch_aarch64_emit(rch_module *m, int os, unsigned options, rch_obj **out, rch_diag_list *dl);
rch_status rch_riscv64_emit(rch_module *m, int os, unsigned options, rch_obj **out, rch_diag_list *dl);
rch_status rch_x86_64_emit(rch_module *m, int os, unsigned options, rch_obj **out, rch_diag_list *dl);
#endif
