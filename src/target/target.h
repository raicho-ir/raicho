#ifndef RCH_TARGET_H
#define RCH_TARGET_H
#include "../obj/obj.h"

/* Backend entry: lower an already verified and optimised module to an object.
 * Errors are reported as V-less diagnostics with code "E0xxx". */
rch_status rch_x86_64_emit(rch_module *m, int os, unsigned options, rch_obj **out, rch_diag_list *dl);
#endif
