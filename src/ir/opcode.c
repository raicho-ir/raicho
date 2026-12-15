/* opcode.c - the permanent opcode table (spec section 5) */
#include "internal.h"

#define T OPF_TYPED
#define OP(num, nm, cl, vm, fl) {num, nm, cl, vm, fl}

static const rch_opinfo table[] = {
    /* 5.1 integer */
    OP(0x0000, "add", CL_BIN, VA | VB, T | OPF_COMM),
    OP(0x0001, "sub", CL_BIN, VA | VB, T),
    OP(0x0002, "mul", CL_BIN, VA | VB, T | OPF_COMM),
    OP(0x0003, "udiv", CL_BIN, VA | VB, T | OPF_TRAP),
    OP(0x0004, "sdiv", CL_BIN, VA | VB, T | OPF_TRAP),
    OP(0x0005, "urem", CL_BIN, VA | VB, T | OPF_TRAP),
    OP(0x0006, "srem", CL_BIN, VA | VB, T | OPF_TRAP),
    OP(0x0007, "and", CL_BIN, VA | VB, T | OPF_COMM),
    OP(0x0008, "or", CL_BIN, VA | VB, T | OPF_COMM),
    OP(0x0009, "xor", CL_BIN, VA | VB, T | OPF_COMM),
    OP(0x000a, "shl", CL_BIN, VA | VB, T),
    OP(0x000b, "lshr", CL_BIN, VA | VB, T),
    OP(0x000c, "ashr", CL_BIN, VA | VB, T),
    OP(0x000d, "neg", CL_UN, VA, T),
    OP(0x000e, "not", CL_UN, VA, T),
    OP(0x000f, "ctpop", CL_UN, VA, T),
    OP(0x0010, "clz", CL_UN, VA, T),
    OP(0x0011, "ctz", CL_UN, VA, T),
    OP(0x0012, "bswap", CL_UN, VA, T),
    /* 5.2 comparison */
    OP(0x0100, "eq", CL_CMP, VA | VB, T | OPF_COMM),
    OP(0x0101, "ne", CL_CMP, VA | VB, T | OPF_COMM),
    OP(0x0102, "ult", CL_CMP, VA | VB, T),
    OP(0x0103, "ule", CL_CMP, VA | VB, T),
    OP(0x0104, "slt", CL_CMP, VA | VB, T),
    OP(0x0105, "sle", CL_CMP, VA | VB, T),
    /* 5.3 floating point */
    OP(0x0200, "fadd", CL_FBIN, VA | VB, T | OPF_COMM),
    OP(0x0201, "fsub", CL_FBIN, VA | VB, T),
    OP(0x0202, "fmul", CL_FBIN, VA | VB, T | OPF_COMM),
    OP(0x0203, "fdiv", CL_FBIN, VA | VB, T),
    OP(0x0204, "fneg", CL_FUN, VA, T),
    OP(0x0205, "fcmp.eq", CL_FCMP, VA | VB, T | OPF_COMM),
    OP(0x0206, "fcmp.lt", CL_FCMP, VA | VB, T),
    OP(0x0207, "fcmp.le", CL_FCMP, VA | VB, T),
    OP(0x0208, "fcmp.uno", CL_FCMP, VA | VB, T | OPF_COMM),
    OP(0x0209, "fsqrt", CL_FUN, VA, T),
    OP(0x020a, "fabs", CL_FUN, VA, T),
    OP(0x020b, "ffloor", CL_FUN, VA, T),
    OP(0x020c, "fceil", CL_FUN, VA, T),
    OP(0x020d, "ftrunc", CL_FUN, VA, T),
    OP(0x020e, "fnearest", CL_FUN, VA, T),
    /* 5.4 conversion */
    OP(0x0300, "zext", CL_CONV, VA, T),
    OP(0x0301, "sext", CL_CONV, VA, T),
    OP(0x0302, "trunc", CL_CONV, VA, T),
    OP(0x0303, "fptosi", CL_CONV, VA, T),
    OP(0x0304, "fptoui", CL_CONV, VA, T),
    OP(0x0305, "sitofp", CL_CONV, VA, T),
    OP(0x0306, "uitofp", CL_CONV, VA, T),
    OP(0x0307, "fpext", CL_CONV, VA, T),
    OP(0x0308, "fptrunc", CL_CONV, VA, T),
    OP(0x0309, "bitcast", CL_CONV, VA, T),
    OP(0x030a, "ptrtoint", CL_CONV, VA, T),
    OP(0x030b, "inttoptr", CL_CONV, VA, T),
    /* 5.5 memory */
    OP(0x0400, "load", CL_LOAD, VA, T | OPF_MEMR),
    OP(0x0401, "store", CL_STORE, VA | VB, T | OPF_MEMW | OPF_SIDEFX),
    OP(0x0402, "slotaddr", CL_SLOTADDR, 0, 0),
    OP(0x0403, "globaladdr", CL_GLOBALADDR, 0, 0),
    OP(0x0404, "memcpy", CL_MEMCPY, VA | VB | VC, OPF_MEMR | OPF_MEMW | OPF_SIDEFX),
    OP(0x0405, "memset", CL_MEMSET, VA | VB | VC, OPF_MEMW | OPF_SIDEFX),
    OP(0x0406, "ptradd", CL_PTRADD, VA | VB, 0),
    OP(0x0407, "memmove", CL_MEMCPY, VA | VB | VC, OPF_MEMR | OPF_MEMW | OPF_SIDEFX),
    /* 5.6 control */
    OP(0x0500, "br", CL_BR, 0, OPF_TERM | OPF_SIDEFX),
    OP(0x0501, "brif", CL_BRIF, VA, OPF_TERM | OPF_SIDEFX),
    OP(0x0502, "switch", CL_SWITCH, VA, T | OPF_TERM | OPF_SIDEFX),
    OP(0x0503, "ret", CL_RET, VA, OPF_TERM | OPF_SIDEFX),
    OP(0x0504, "unreachable", CL_UNREACHABLE, 0, OPF_TERM | OPF_SIDEFX),
    OP(0x0505, "call", CL_CALL, 0, OPF_SIDEFX | OPF_MEMR | OPF_MEMW | OPF_TRAP),
    OP(0x0506, "call_indirect", CL_CALLI, VA, OPF_SIDEFX | OPF_MEMR | OPF_MEMW | OPF_TRAP),
    OP(0x0507, "trap", CL_TRAP, 0, OPF_TERM | OPF_SIDEFX | OPF_TRAP),
    /* 5.7 misc */
    OP(0x0600, "select", CL_SELECT, VA | VB | VC, T),
    OP(0x0601, "iconst", CL_ICONST, 0, T),
    OP(0x0602, "fconst", CL_FCONST, 0, T),
    /* 5.8 overflow */
    OP(0x0700, "uadd_ovf", CL_OVF, VA | VB, T | OPF_COMM),
    OP(0x0701, "sadd_ovf", CL_OVF, VA | VB, T | OPF_COMM),
    OP(0x0702, "usub_ovf", CL_OVF, VA | VB, T),
    OP(0x0703, "ssub_ovf", CL_OVF, VA | VB, T),
    OP(0x0704, "umul_ovf", CL_OVF, VA | VB, T | OPF_COMM),
    OP(0x0705, "smul_ovf", CL_OVF, VA | VB, T | OPF_COMM),
    /* 5.9 atomic */
    OP(0x0800, "aload", CL_ALOAD, VA, T | OPF_ATOMIC | OPF_SIDEFX | OPF_MEMR | OPF_TRAP),
    OP(0x0801, "astore", CL_ASTORE, VA | VB, T | OPF_ATOMIC | OPF_SIDEFX | OPF_MEMW | OPF_TRAP),
    OP(0x0802, "armw.xchg", CL_ARMW, VA | VB, T | OPF_ATOMIC | OPF_SIDEFX | OPF_MEMR | OPF_MEMW | OPF_TRAP),
    OP(0x0803, "armw.add", CL_ARMW, VA | VB, T | OPF_ATOMIC | OPF_SIDEFX | OPF_MEMR | OPF_MEMW | OPF_TRAP),
    OP(0x0804, "armw.sub", CL_ARMW, VA | VB, T | OPF_ATOMIC | OPF_SIDEFX | OPF_MEMR | OPF_MEMW | OPF_TRAP),
    OP(0x0805, "armw.and", CL_ARMW, VA | VB, T | OPF_ATOMIC | OPF_SIDEFX | OPF_MEMR | OPF_MEMW | OPF_TRAP),
    OP(0x0806, "armw.or", CL_ARMW, VA | VB, T | OPF_ATOMIC | OPF_SIDEFX | OPF_MEMR | OPF_MEMW | OPF_TRAP),
    OP(0x0807, "armw.xor", CL_ARMW, VA | VB, T | OPF_ATOMIC | OPF_SIDEFX | OPF_MEMR | OPF_MEMW | OPF_TRAP),
    OP(0x0808, "acas", CL_ACAS, VA | VB | VC, T | OPF_ATOMIC | OPF_SIDEFX | OPF_MEMR | OPF_MEMW | OPF_TRAP),
    OP(0x0809, "fence", CL_FENCE, 0, OPF_ATOMIC | OPF_SIDEFX | OPF_MEMR | OPF_MEMW),
    OP(0x080A, "rawcode", CL_RAWCODE, 0, OPF_SIDEFX | OPF_MEMR | OPF_MEMW),
    OP(0x080B, "argarea", CL_ARGAREA, 0, 0),
    OP(0x080C, "setret2", CL_SETRET2, VA, OPF_TYPED | OPF_SIDEFX),
    OP(0x080D, "getret2", CL_GETRET2, 0, OPF_TYPED | OPF_SIDEFX),
    OP(0x080E, "salloc", CL_SALLOC, VA, OPF_SIDEFX),
    OP(0x080F, "ssave", CL_SSAVE, 0, OPF_SIDEFX),
    OP(0x0810, "srestore", CL_SRESTORE, VA, OPF_SIDEFX),
};

size_t rch_opinfo_count(void) { return RCH_ARRAY_LEN(table); }
const rch_opinfo *rch_opinfo_index(size_t i) { return i < RCH_ARRAY_LEN(table) ? &table[i] : NULL; }

const rch_opinfo *rch_opinfo_get(unsigned op) {
  size_t lo = 0, hi = RCH_ARRAY_LEN(table);
  while (lo < hi) {
    size_t mid = (lo + hi) / 2;
    if (table[mid].op == op) return &table[mid];
    if (table[mid].op < op)
      lo = mid + 1;
    else
      hi = mid;
  }
  return NULL;
}

const rch_opinfo *rch_opinfo_byname(const char *s, size_t n) {
  size_t i;
  for (i = 0; i < RCH_ARRAY_LEN(table); i++)
    if (strlen(table[i].name) == n && memcmp(table[i].name, s, n) == 0) return &table[i];
  return NULL;
}
