/*
 * raicho.h - public C API of Raicho (spec section 17)
 *
 * Only opaque handles are exposed. Every function is defined with a
 * versioned symbol (rch_v1_*); the macros at the bottom of this file map the
 * plain rch_* names onto them.
 */
#ifndef RAICHO_H
#define RAICHO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RCH_IR_MAJOR 1
#define RCH_IR_MINOR 0

/* ---------------------------------------------------------------- types */

typedef enum rch_type {
  RCH_VOID = 0,
  RCH_I8 = 1,
  RCH_I16 = 2,
  RCH_I32 = 3,
  RCH_I64 = 4,
  RCH_F32 = 5,
  RCH_F64 = 6,
  RCH_PTR = 7,
  RCH_V128 = 8 /* reserved (extension 0x01) */
} rch_type;

/* OR into a signature parameter type: the argument always travels in the stack argument area (SysV memory-class aggregates, one i64 word each) */
#define RCH_PARAM_STACK 0x80
/* OR into a signature parameter type: hidden aggregate-return pointer; AArch64 passes it in x8, other targets treat it as an ordinary pointer */
#define RCH_PARAM_SRET 0x40

typedef enum rch_cc {
  RCH_CC_C = 0,
  RCH_CC_FAST = 1,
  RCH_CC_SYSV = 2,
  RCH_CC_WIN64 = 3,
  RCH_CC_SYSV_X87 = 4 /* System V x86-64 where an f64 result travels in st0 (long double); callers and callees convert */
} rch_cc;

typedef enum rch_vis { RCH_VIS_DEFAULT = 0, RCH_VIS_HIDDEN = 1, RCH_VIS_PROTECTED = 2 } rch_vis;

typedef enum rch_link {
  RCH_LINK_EXTERNAL = 0,
  RCH_LINK_INTERNAL = 1,
  RCH_LINK_WEAK = 2,
  RCH_LINK_COMDAT = 3,
  RCH_LINK_EXTERN_DECL = 4
} rch_link;

typedef enum rch_dll { RCH_DLL_NONE = 0, RCH_DLL_IMPORT = 1, RCH_DLL_EXPORT = 2 } rch_dll;

#define RCH_FN_NOINLINE 0x1u
#define RCH_FN_ALWAYS_INLINE 0x2u
#define RCH_FN_NORETURN 0x4u
#define RCH_FN_COLD 0x8u
#define RCH_FN_NAKED 0x200u   /* x86_64: no prologue/epilogue; the body is its RAWCODE instructions */
#define RCH_FN_WEAKREF 0x100u /* undefined declaration that may stay unresolved (weak reference) */

#define RCH_GF_CONST 0x1u
#define RCH_GF_TLS 0x2u
#define RCH_GF_WEAKREF 0x40u

typedef enum rch_tls_model {
  RCH_TLS_GENERAL_DYNAMIC = 0,
  RCH_TLS_LOCAL_DYNAMIC = 1,
  RCH_TLS_INITIAL_EXEC = 2,
  RCH_TLS_LOCAL_EXEC = 3
} rch_tls_model;

typedef enum rch_status {
  RCH_OK = 0,
  RCH_ERR_ARG = 1,
  RCH_ERR_NOMEM = 2,
  RCH_ERR_LOAD = 3,
  RCH_ERR_PARSE = 4,
  RCH_ERR_VERIFY = 5,
  RCH_ERR_TARGET = 6,
  RCH_ERR_SELECT = 7,
  RCH_ERR_RA = 8,
  RCH_ERR_OBJ = 9,
  RCH_ERR_HOST = 10,
  RCH_ERR_IO = 11,
  RCH_ERR_LINK = 12
} rch_status;

/* Trap codes used by implicit traps (explicit `trap N` uses N). */
#define RCH_TRAP_DIV 0x7fff0001u       /* division by zero / INT_MIN / -1 */
#define RCH_TRAP_UNALIGNED 0x7fff0002u /* unaligned atomic access          */

/* ---------------------------------------------------------- host table */

typedef struct rch_host {
  void *ctx;
  /* required */
  void *(*alloc)(void *ctx, size_t size, size_t align);
  void *(*realloc)(void *ctx, void *p, size_t old, size_t now, size_t align);
  void (*free)(void *ctx, void *p, size_t size, size_t align);
  void (*log)(void *ctx, int level, const char *msg, size_t len);
  void (*abort)(void *ctx, const char *msg); /* does not return */
  /* JIT (NULL disables the JIT) */
  void *(*exec_alloc)(void *ctx, size_t size);
  int (*exec_protect)(void *ctx, void *p, size_t size, int mode); /* RW / RX */
  void (*exec_free)(void *ctx, void *p, size_t size);
  int (*register_unwind)(void *ctx, void *code, size_t size, const void *info);
  /* reference interpreter (optional) */
  int (*thread_spawn)(void *ctx, void (*fn)(void *), void *arg);
  /* library fallbacks: memcpy, __chkstk, ... */
  void *(*resolve)(void *ctx, const char *name);
} rch_host_t;

#define RCH_PROT_RW 0
#define RCH_PROT_RX 1

#define RCH_LOG_ERROR 0
#define RCH_LOG_WARN 1
#define RCH_LOG_INFO 2

/* The standard host for the platform this library was built on (host/). */
const rch_host_t *rch_v1_host_default(void);

/* -------------------------------------------------------- opaque types */

typedef struct rch_module rch_module;
typedef struct rch_func rch_func;
typedef struct rch_block rch_block;
typedef struct rch_builder rch_builder;
typedef struct rch_target rch_target;
typedef struct rch_pipeline rch_pipeline;
typedef struct rch_obj rch_obj;
typedef struct rch_jit rch_jit;
typedef struct rch_diag_list rch_diag_list;
typedef struct rch_interp rch_interp;

typedef uint32_t rch_val; /* function-local value id */
typedef uint32_t rch_sig; /* signature index        */
typedef uint32_t rch_sym; /* symbol reference for globaladdr / relocations */

#define RCH_NOVAL 0xffffffffu

typedef int (*rch_write_cb)(void *ctx, const void *data, size_t len);

/* ------------------------------------------------------- diagnostics */

#define RCH_SEV_ERROR 0
#define RCH_SEV_WARNING 1

size_t rch_v1_diag_count(const rch_diag_list *dl);
const char *rch_v1_diag_code(const rch_diag_list *dl, size_t i);    /* "V0201" */
int rch_v1_diag_severity(const rch_diag_list *dl, size_t i);
const char *rch_v1_diag_message(const rch_diag_list *dl, size_t i);
int32_t rch_v1_diag_func(const rch_diag_list *dl, size_t i);  /* -1 if none */
int32_t rch_v1_diag_block(const rch_diag_list *dl, size_t i); /* -1 if none */
int32_t rch_v1_diag_inst(const rch_diag_list *dl, size_t i);  /* -1 if none */
uint32_t rch_v1_diag_line(const rch_diag_list *dl, size_t i);
uint32_t rch_v1_diag_col(const rch_diag_list *dl, size_t i);
size_t rch_v1_diag_errors(const rch_diag_list *dl); /* number of errors */
void rch_v1_diag_free(rch_diag_list *dl);

/* ------------------------------------------------------------ module */

rch_module *rch_v1_module_new(const rch_host_t *host);
void rch_v1_module_free(rch_module *m);

/* Binary (.rchb) I/O. On failure returns NULL and, if diags != NULL, stores
 * the diagnostics (V00xx). Older minor versions load unchanged; older major
 * versions go through the bundled migrator. */
rch_module *rch_v1_module_load(const rch_host_t *host, const void *bytes, size_t len);
rch_module *rch_v1_module_load_ex(const rch_host_t *host, const void *bytes, size_t len,
                                  rch_diag_list **diags);
rch_status rch_v1_module_write(const rch_module *m, rch_write_cb cb, void *ctx);

/* Text (.rcht) I/O. */
rch_module *rch_v1_text_parse(const rch_host_t *host, const char *src, size_t len,
                              rch_diag_list **diags);
rch_status rch_v1_text_print(const rch_module *m, rch_write_cb cb, void *ctx);

/* extensions: bit n = extension id n */
void rch_v1_module_set_exts(rch_module *m, uint32_t required, uint32_t optional);
uint32_t rch_v1_module_required_exts(const rch_module *m);
uint32_t rch_v1_module_optional_exts(const rch_module *m);

/* signatures */
rch_sig rch_v1_sig_new(rch_module *m, rch_type ret, const rch_type *params, size_t nparams);
/* nfixed == (size_t)-1: not variadic */
/* nret2: number of extra return registers (1..3) holding values of type ret2 */
rch_sig rch_v1_sig_new2(rch_module *m, rch_type ret, rch_type ret2, unsigned nret2, const rch_type *params, size_t nparams, size_t nfixed);
rch_sig rch_v1_sig_new_x87(rch_module *m, const rch_type *params, size_t nparams, size_t nfixed);
rch_sig rch_v1_sig_new_va(rch_module *m, rch_type ret, const rch_type *params, size_t nparams, size_t nfixed);

/* functions */
rch_func *rch_v1_func_new(rch_module *m, const char *name, rch_sig sig, rch_cc cc);
void rch_v1_func_set_attrs(rch_func *f, rch_vis vis, rch_link link, rch_dll dll, unsigned flags);
uint32_t rch_v1_func_slot_new(rch_func *f, uint64_t size, uint32_t align);
size_t rch_v1_func_count(const rch_module *m);
rch_func *rch_v1_func_at(const rch_module *m, size_t i);
rch_func *rch_v1_func_find(const rch_module *m, const char *name);
uint32_t rch_v1_func_index(const rch_func *f);
const char *rch_v1_func_name(const rch_func *f);
void rch_v1_value_set_name(rch_func *f, rch_val v, const char *name);

/* globals */
uint32_t rch_v1_global_new(rch_module *m, const char *name, uint64_t size, uint32_t align);
void rch_v1_global_set_attrs(rch_module *m, uint32_t g, rch_vis vis, rch_link link, rch_dll dll,
                             unsigned flags);
void rch_v1_global_set_tls(rch_module *m, uint32_t g, rch_tls_model model);
void rch_v1_global_set_section(rch_module *m, uint32_t g, const char *section);
void rch_v1_global_set_init(rch_module *m, uint32_t g, const void *bytes, uint64_t len);
void rch_v1_global_add_reloc(rch_module *m, uint32_t g, uint64_t offset, rch_sym target,
                             int64_t addend);
/* relocation kinds for constant globals emitted as machine code with rch_rawcode */
enum { RCH_GREL_PC32 = 1, RCH_GREL_CALL = 2, RCH_GREL_ABS64 = 3, RCH_GREL_ABS32 = 4, RCH_GREL_ABS32S = 5, RCH_GREL_GOTPC32 = 6 };
void rch_v1_global_add_reloc_kind(rch_module *m, uint32_t g, uint64_t offset, rch_sym target, int64_t addend, int kind);
rch_sym rch_v1_sym_global(uint32_t g);
rch_sym rch_v1_sym_func(uint32_t funcidx);

/* ----------------------------------------------------------- builder */

rch_block *rch_v1_block_new(rch_func *f, size_t nargs, const rch_type *argtypes);
rch_val rch_v1_block_arg(rch_block *b, size_t i);
void rch_v1_block_set_label(rch_block *b, const char *label);
rch_builder *rch_v1_builder_at(rch_block *b);
/* Debug location for the instructions built next (file NULL clears it). */
void rch_v1_builder_set_loc(rch_builder *b, const char *file, uint32_t line, uint32_t col);

/* opcode numbers are permanent (spec section 5) */
typedef enum rch_op {
  RCH_OP_ADD = 0x0000, RCH_OP_SUB = 0x0001, RCH_OP_MUL = 0x0002, RCH_OP_UDIV = 0x0003,
  RCH_OP_SDIV = 0x0004, RCH_OP_UREM = 0x0005, RCH_OP_SREM = 0x0006, RCH_OP_AND = 0x0007,
  RCH_OP_OR = 0x0008, RCH_OP_XOR = 0x0009, RCH_OP_SHL = 0x000a, RCH_OP_LSHR = 0x000b,
  RCH_OP_ASHR = 0x000c, RCH_OP_NEG = 0x000d, RCH_OP_NOT = 0x000e,
  RCH_OP_CTPOP = 0x000f, RCH_OP_CLZ = 0x0010, RCH_OP_CTZ = 0x0011, RCH_OP_BSWAP = 0x0012,
  RCH_OP_EQ = 0x0100, RCH_OP_NE = 0x0101, RCH_OP_ULT = 0x0102, RCH_OP_ULE = 0x0103,
  RCH_OP_SLT = 0x0104, RCH_OP_SLE = 0x0105,
  RCH_OP_FADD = 0x0200, RCH_OP_FSUB = 0x0201, RCH_OP_FMUL = 0x0202, RCH_OP_FDIV = 0x0203,
  RCH_OP_FNEG = 0x0204, RCH_OP_FCMP_EQ = 0x0205, RCH_OP_FCMP_LT = 0x0206,
  RCH_OP_FCMP_LE = 0x0207, RCH_OP_FCMP_UNO = 0x0208,
  RCH_OP_FSQRT = 0x0209, RCH_OP_FABS = 0x020a, RCH_OP_FFLOOR = 0x020b, RCH_OP_FCEIL = 0x020c,
  RCH_OP_FTRUNC = 0x020d, RCH_OP_FNEAREST = 0x020e,
  RCH_OP_ZEXT = 0x0300, RCH_OP_SEXT = 0x0301, RCH_OP_TRUNC = 0x0302, RCH_OP_FPTOSI = 0x0303,
  RCH_OP_FPTOUI = 0x0304, RCH_OP_SITOFP = 0x0305, RCH_OP_UITOFP = 0x0306,
  RCH_OP_FPEXT = 0x0307, RCH_OP_FPTRUNC = 0x0308, RCH_OP_BITCAST = 0x0309,
  RCH_OP_PTRTOINT = 0x030a, RCH_OP_INTTOPTR = 0x030b,
  RCH_OP_LOAD = 0x0400, RCH_OP_STORE = 0x0401, RCH_OP_SLOTADDR = 0x0402,
  RCH_OP_GLOBALADDR = 0x0403, RCH_OP_MEMCPY = 0x0404, RCH_OP_MEMSET = 0x0405,
  RCH_OP_PTRADD = 0x0406, RCH_OP_MEMMOVE = 0x0407,
  RCH_OP_BR = 0x0500, RCH_OP_BRIF = 0x0501, RCH_OP_SWITCH = 0x0502, RCH_OP_RET = 0x0503,
  RCH_OP_UNREACHABLE = 0x0504, RCH_OP_CALL = 0x0505, RCH_OP_CALL_INDIRECT = 0x0506,
  RCH_OP_TRAP = 0x0507,
  RCH_OP_SELECT = 0x0600, RCH_OP_ICONST = 0x0601, RCH_OP_FCONST = 0x0602,
  RCH_OP_UADD_OVF = 0x0700, RCH_OP_SADD_OVF = 0x0701, RCH_OP_USUB_OVF = 0x0702,
  RCH_OP_SSUB_OVF = 0x0703, RCH_OP_UMUL_OVF = 0x0704, RCH_OP_SMUL_OVF = 0x0705,
  RCH_OP_ALOAD = 0x0800, RCH_OP_ASTORE = 0x0801, RCH_OP_ARMW_XCHG = 0x0802,
  RCH_OP_ARMW_ADD = 0x0803, RCH_OP_ARMW_SUB = 0x0804, RCH_OP_ARMW_AND = 0x0805,
  RCH_OP_ARMW_OR = 0x0806, RCH_OP_ARMW_XOR = 0x0807, RCH_OP_ACAS = 0x0808,
  RCH_OP_FENCE = 0x0809,
  RCH_OP_SALLOC = 0x080E,   /* salloc n: dynamic stack allocation of n bytes (i64), 16-byte aligned, released at function exit or by srestore */
  RCH_OP_SSAVE = 0x080F,    /* ssave: current dynamic stack pointer */
  RCH_OP_SRESTORE = 0x0810, /* srestore p: release everything allocated since the matching ssave */
  RCH_OP_SETRET2 = 0x080C, /* setret2.T v: second return register; must directly precede ret */
  RCH_OP_GETRET2 = 0x080D, /* getret2.T: second return register after a call with a two-register signature; must directly follow the call */
  RCH_OP_ARGAREA = 0x080B, /* argarea: address of the incoming argument area (first stack argument; Win64: home slot of parameter 0) */
  RCH_OP_RAWCODE = 0x080A /* rawcode @bytes: emit a constant global's bytes as machine code (inline assembly) */
} rch_op;

/* generic constructors; the rch_add(...) style macros below wrap them */
rch_val rch_v1_binop(rch_builder *b, rch_op op, rch_type t, rch_val x, rch_val y);
rch_val rch_v1_unop(rch_builder *b, rch_op op, rch_type t, rch_val x);
rch_val rch_v1_conv(rch_builder *b, rch_op op, rch_type dst, rch_val x);
rch_val rch_v1_iconst(rch_builder *b, rch_type t, int64_t v);
rch_val rch_v1_fconst_bits(rch_builder *b, rch_type t, uint64_t bits);
rch_val rch_v1_fconst(rch_builder *b, rch_type t, double v);
rch_val rch_v1_select(rch_builder *b, rch_type t, rch_val cond, rch_val x, rch_val y);
rch_val rch_v1_load(rch_builder *b, rch_type t, rch_val addr, unsigned align);
void rch_v1_store(rch_builder *b, rch_type t, rch_val addr, rch_val v, unsigned align);
rch_val rch_v1_slotaddr(rch_builder *b, uint32_t slot);
rch_val rch_v1_argarea(rch_builder *b);
rch_val rch_v1_salloc(rch_builder *b, rch_val size);
rch_val rch_v1_ssave(rch_builder *b);
void rch_v1_srestore(rch_builder *b, rch_val p);
void rch_v1_setret2(rch_builder *b, rch_type t, rch_val v);
rch_val rch_v1_getret2(rch_builder *b, rch_type t);
rch_val rch_v1_globaladdr(rch_builder *b, rch_sym s);
void rch_v1_memcpy(rch_builder *b, rch_val dst, rch_val src, rch_val len);
void rch_v1_memset(rch_builder *b, rch_val dst, rch_val byte, rch_val len);
void rch_v1_memmove(rch_builder *b, rch_val dst, rch_val src, rch_val len);
rch_val rch_v1_ptradd(rch_builder *b, rch_val p, rch_val off);
rch_val rch_v1_call(rch_builder *b, uint32_t funcidx, const rch_val *args, size_t nargs);
rch_val rch_v1_call_indirect(rch_builder *b, rch_val fnptr, rch_sig sig, const rch_val *args,
                             size_t nargs);
void rch_v1_br(rch_builder *b, rch_block *to, const rch_val *args, size_t nargs);
void rch_v1_brif(rch_builder *b, rch_val cond, rch_block *t, const rch_val *targs, size_t ntargs,
                 rch_block *f, const rch_val *fargs, size_t nfargs);
void rch_v1_switch(rch_builder *b, rch_type t, rch_val cond, rch_block *dflt, const rch_val *dargs,
                   size_t ndargs, size_t ncases, const uint64_t *values, rch_block *const *targets,
                   const rch_val *const *cargs, const size_t *ncargs);
void rch_v1_ret(rch_builder *b, rch_val v); /* RCH_NOVAL for `ret` without a value */
void rch_v1_unreachable(rch_builder *b);
void rch_v1_trap(rch_builder *b, uint32_t code);
rch_val rch_v1_ovf(rch_builder *b, rch_op op, rch_type t, rch_val x, rch_val y);
rch_val rch_v1_aload(rch_builder *b, rch_type t, rch_val addr);
void rch_v1_astore(rch_builder *b, rch_type t, rch_val addr, rch_val v);
rch_val rch_v1_armw(rch_builder *b, rch_op op, rch_type t, rch_val addr, rch_val v);
rch_val rch_v1_acas(rch_builder *b, rch_type t, rch_val addr, rch_val expected, rch_val desired);
void rch_v1_fence(rch_builder *b);
/* define NAME as another global name for an existing function or global (ELF/COFF/Mach-O objects) */
void rch_v1_module_add_alias(rch_module *m, const char *name, rch_sym target, rch_link link, rch_vis vis);
void rch_v1_rawcode(rch_builder *b, uint32_t global); /* emit a constant global's bytes as machine code */

#define rch_add(b, t, x, y) rch_binop((b), RCH_OP_ADD, (t), (x), (y))
#define rch_sub(b, t, x, y) rch_binop((b), RCH_OP_SUB, (t), (x), (y))
#define rch_mul(b, t, x, y) rch_binop((b), RCH_OP_MUL, (t), (x), (y))
#define rch_udiv(b, t, x, y) rch_binop((b), RCH_OP_UDIV, (t), (x), (y))
#define rch_sdiv(b, t, x, y) rch_binop((b), RCH_OP_SDIV, (t), (x), (y))
#define rch_urem(b, t, x, y) rch_binop((b), RCH_OP_UREM, (t), (x), (y))
#define rch_srem(b, t, x, y) rch_binop((b), RCH_OP_SREM, (t), (x), (y))
#define rch_and(b, t, x, y) rch_binop((b), RCH_OP_AND, (t), (x), (y))
#define rch_or(b, t, x, y) rch_binop((b), RCH_OP_OR, (t), (x), (y))
#define rch_xor(b, t, x, y) rch_binop((b), RCH_OP_XOR, (t), (x), (y))
#define rch_shl(b, t, x, y) rch_binop((b), RCH_OP_SHL, (t), (x), (y))
#define rch_lshr(b, t, x, y) rch_binop((b), RCH_OP_LSHR, (t), (x), (y))
#define rch_ashr(b, t, x, y) rch_binop((b), RCH_OP_ASHR, (t), (x), (y))
#define rch_neg(b, t, x) rch_unop((b), RCH_OP_NEG, (t), (x))
#define rch_not(b, t, x) rch_unop((b), RCH_OP_NOT, (t), (x))
#define rch_eq(b, t, x, y) rch_binop((b), RCH_OP_EQ, (t), (x), (y))
#define rch_ne(b, t, x, y) rch_binop((b), RCH_OP_NE, (t), (x), (y))
#define rch_ult(b, t, x, y) rch_binop((b), RCH_OP_ULT, (t), (x), (y))
#define rch_ule(b, t, x, y) rch_binop((b), RCH_OP_ULE, (t), (x), (y))
#define rch_slt(b, t, x, y) rch_binop((b), RCH_OP_SLT, (t), (x), (y))
#define rch_sle(b, t, x, y) rch_binop((b), RCH_OP_SLE, (t), (x), (y))
#define rch_fadd(b, t, x, y) rch_binop((b), RCH_OP_FADD, (t), (x), (y))
#define rch_fsub(b, t, x, y) rch_binop((b), RCH_OP_FSUB, (t), (x), (y))
#define rch_fmul(b, t, x, y) rch_binop((b), RCH_OP_FMUL, (t), (x), (y))
#define rch_fdiv(b, t, x, y) rch_binop((b), RCH_OP_FDIV, (t), (x), (y))
#define rch_fneg(b, t, x) rch_unop((b), RCH_OP_FNEG, (t), (x))
#define rch_ctpop(b, t, x) rch_unop((b), RCH_OP_CTPOP, (t), (x))
#define rch_clz(b, t, x) rch_unop((b), RCH_OP_CLZ, (t), (x))
#define rch_ctz(b, t, x) rch_unop((b), RCH_OP_CTZ, (t), (x))
#define rch_bswap(b, t, x) rch_unop((b), RCH_OP_BSWAP, (t), (x))
#define rch_fsqrt(b, t, x) rch_unop((b), RCH_OP_FSQRT, (t), (x))
#define rch_fabs(b, t, x) rch_unop((b), RCH_OP_FABS, (t), (x))
#define rch_ffloor(b, t, x) rch_unop((b), RCH_OP_FFLOOR, (t), (x))
#define rch_fceil(b, t, x) rch_unop((b), RCH_OP_FCEIL, (t), (x))
#define rch_ftrunc(b, t, x) rch_unop((b), RCH_OP_FTRUNC, (t), (x))
#define rch_fnearest(b, t, x) rch_unop((b), RCH_OP_FNEAREST, (t), (x))
#define rch_zext(b, dst, x) rch_conv((b), RCH_OP_ZEXT, (dst), (x))
#define rch_sext(b, dst, x) rch_conv((b), RCH_OP_SEXT, (dst), (x))
#define rch_trunc(b, dst, x) rch_conv((b), RCH_OP_TRUNC, (dst), (x))

/* --------------------------------------------------------- verifier */

#define RCH_VERIFY_FULL 0u
#define RCH_VERIFY_STRICT 1u /* warnings become errors */

/* Returns RCH_OK when no error was found. Warnings alone do not fail unless
 * RCH_VERIFY_STRICT is set. *out receives all diagnostics (may be NULL). */
rch_status rch_v1_verify(rch_module *m, unsigned flags, rch_diag_list **out);

/* Merge modules into one (symbol resolution by name: strong beats weak, two
 * strong definitions are an error, internal symbols are renamed on clash,
 * extern declarations bind to definitions from any input). The inputs are
 * not modified. */
rch_status rch_v1_link_modules(rch_module *const *mods, size_t n, rch_module **out, rch_diag_list **diags);

/* ------------------------------------------- target, pipeline, compile */

rch_target *rch_v1_target_get(const char *name);
const char *rch_v1_target_name(const rch_target *t);

rch_pipeline *rch_v1_pipeline_parse(const char *spec); /* "FULL@1.0", "FAST", "O0", "FULL+" */
void rch_v1_pipeline_free(rch_pipeline *p);
void rch_v1_pipeline_set_verify_each(rch_pipeline *p, int on);

#define RCH_RA_FAST 0
#define RCH_RA_QUALITY 1

#define RCH_OPT_PIC 0x1u
#define RCH_OPT_NO_FRAME_POINTER 0x2u
#define RCH_OPT_RED_ZONE 0x4u
#define RCH_OPT_DEBUG_DWARF 0x8u
#define RCH_OPT_DEBUG_CODEVIEW 0x10u
#define RCH_OPT_VERIFY_RA 0x20u
#define RCH_OPT_NO_UNWIND 0x40u  /* no .eh_frame / .pdata: freestanding code that is never unwound */
#define RCH_OPT_NO_DEBUG 0x80u   /* no DWARF / CodeView line tables */
#define RCH_OPT_CONSUME 0x200u   /* the module may be optimised in place (no private copy; saves memory); it is unusable afterwards */
#define RCH_OPT_KERNEL (RCH_OPT_NO_UNWIND | RCH_OPT_NO_DEBUG | 0x100u) /* kernel / bare-metal objects */

rch_status rch_v1_compile(rch_module *m, const rch_target *t, const rch_pipeline *p, int ra_mode,
                          rch_obj **out);
rch_status rch_v1_compile_ex(rch_module *m, const rch_target *t, const rch_pipeline *p, int ra_mode,
                             unsigned options, rch_obj **out, rch_diag_list **diags);
rch_status rch_v1_obj_write(const rch_obj *o, rch_write_cb cb, void *ctx);

/* Link one object into an executable image. format: RCH_EXE_ELF (static ET_EXEC),
 * RCH_EXE_PE (PE32+, console, imports from kernel32.dll or "lib.dll!name") or
 * RCH_EXE_MZ (a DOS MZ stub; it ignores the object, which may be NULL).
 * entry: symbol name or NULL (_start if defined, else main with a start stub).
 * On RCH_ERR_LINK a message is left in err. */
#define RCH_EXE_ELF 0
#define RCH_EXE_PE 1
#define RCH_EXE_MZ 2
#define RCH_EXE_MACHO 3 /* macOS Mach-O executable (x86-64 / arm64), ad-hoc signed */
rch_status rch_v1_obj_write_exe(const rch_obj *o, int format, const char *entry, rch_write_cb cb, void *ctx,
                                char *err, size_t errn);
void rch_v1_obj_free(rch_obj *o);

/* Write a position-independent ELF shared object (x86-64, AArch64, RISC-V 64 Linux) from a merged object.  Undefined
 * symbols become dynamic imports resolved by the dynamic linker; 32-bit absolute relocations are rejected. */
rch_status rch_v1_obj_write_so(const rch_obj *o, const char *soname, rch_write_cb cb, void *ctx, char *err, size_t errn);

/* Built-in static linking of several inputs.  Each input is an ELF64 relocatable object or an ar archive
 * (members are pulled in on demand, like a Unix linker).  The result is one merged object that can be passed to
 * rch_obj_write_exe.  On RCH_ERR_LINK a message is left in err. */
typedef struct rch_link_input { const char *name; const uint8_t *data; size_t len; } rch_link_input;
rch_status rch_v1_link_inputs(const rch_link_input *in, size_t n, rch_obj **out, char *err, size_t errn);

/* Building objects directly (for assemblers).  arch: 0 x86_64, 1 aarch64, 2 riscv64; os: 0 linux, 1 windows, 2 macos.
 * Section kinds: 0 text, 1 rodata, 2 data, 3 bss, 4 tls data, 5 tls bss, 7 note.GNU-stack, 8 custom;
 * flags: 1 read, 2 write, 4 exec, 8 alloc.  Symbol binds: 0 local, 1 global, 2 weak; types: 0 none, 1 func, 2 data, 3 tls.
 * Relocation kinds: 0 pc32, 1 call (plt32), 2 abs64, 3 abs32, 4 gotpcrel, 7 tls gd, 8 tls ld, 9 gottpoff, 10 tpoff, 11 dtpoff32, 19 abs32s. */
rch_obj *rch_v1_obj_create(int arch, int os);
int32_t rch_v1_obj_section(rch_obj *o, const char *name, int kind, unsigned flags, unsigned align);
void rch_v1_obj_section_data(rch_obj *o, int32_t sec, const uint8_t *data, size_t len, uint64_t bss_size);
void rch_v1_obj_section_align(rch_obj *o, int32_t sec, unsigned align);
int32_t rch_v1_obj_symbol(rch_obj *o, const char *name, int32_t sec, uint64_t value, uint64_t size, int bind, int type, int vis);
void rch_v1_obj_reloc(rch_obj *o, int32_t sec, uint64_t off, int kind, int32_t sym, int64_t addend);

/* Optimization only (module is rewritten in place). */
rch_status rch_v1_optimize(rch_module *m, const rch_pipeline *p, rch_diag_list **diags);

/* ------------------------------------------------- reference interpreter */

typedef enum rch_run_kind { RCH_RUN_OK = 0, RCH_RUN_TRAP = 1, RCH_RUN_UB = 2, RCH_RUN_TIMEOUT = 3 } rch_run_kind;

typedef struct rch_run_result {
  rch_run_kind kind;
  uint64_t value;      /* OK: return value bits (0 for void) */
  uint32_t trap_code;  /* TRAP */
  char reason[96];     /* UB / TIMEOUT description */
  uint64_t steps;
} rch_run_result;

typedef uint64_t (*rch_extern_fn)(void *ctx, const uint64_t *args, size_t nargs);

rch_interp *rch_v1_interp_new(const rch_module *m);
void rch_v1_interp_free(rch_interp *it);
void rch_v1_interp_set_fuel(rch_interp *it, uint64_t fuel);
void rch_v1_interp_set_extern(rch_interp *it, const char *name, rch_extern_fn fn, void *ctx);
uint64_t rch_v1_interp_memhash(const rch_interp *it); /* FNV-1a over all globals */
rch_status rch_v1_interp_run(rch_interp *it, const char *func, const uint64_t *args, size_t nargs,
                             rch_run_result *res);

/* ----------------------------------------------------------------- JIT */

rch_jit *rch_v1_jit_new(const rch_host_t *host, const rch_target *t);
rch_status rch_v1_jit_add(rch_jit *j, rch_module *m);
void *rch_v1_jit_lookup(rch_jit *j, const char *name);
void rch_v1_jit_free(rch_jit *j);

/* ------------------------------------------------ plain-name aliases
 * (generated by tools/genaliases.sh -- do not edit by hand)             */
/* BEGIN-ALIASES */
#define rch_ rch_v1_
#define rch_acas rch_v1_acas
#define rch_aload rch_v1_aload
#define rch_armw rch_v1_armw
#define rch_astore rch_v1_astore
#define rch_binop rch_v1_binop
#define rch_block_arg rch_v1_block_arg
#define rch_block_new rch_v1_block_new
#define rch_block_set_label rch_v1_block_set_label
#define rch_br rch_v1_br
#define rch_brif rch_v1_brif
#define rch_sig_new_va rch_v1_sig_new_va
#define rch_builder_at rch_v1_builder_at
#define rch_builder_set_loc rch_v1_builder_set_loc
#define rch_call rch_v1_call
#define rch_call_indirect rch_v1_call_indirect
#define rch_compile rch_v1_compile
#define rch_compile_ex rch_v1_compile_ex
#define rch_conv rch_v1_conv
#define rch_diag_block rch_v1_diag_block
#define rch_diag_code rch_v1_diag_code
#define rch_diag_col rch_v1_diag_col
#define rch_diag_count rch_v1_diag_count
#define rch_diag_errors rch_v1_diag_errors
#define rch_diag_free rch_v1_diag_free
#define rch_diag_func rch_v1_diag_func
#define rch_diag_inst rch_v1_diag_inst
#define rch_diag_line rch_v1_diag_line
#define rch_diag_message rch_v1_diag_message
#define rch_diag_severity rch_v1_diag_severity
#define rch_fconst rch_v1_fconst
#define rch_fconst_bits rch_v1_fconst_bits
#define rch_fence rch_v1_fence
#define rch_rawcode rch_v1_rawcode
#define rch_module_add_alias rch_v1_module_add_alias
#define rch_func_at rch_v1_func_at
#define rch_func_count rch_v1_func_count
#define rch_func_find rch_v1_func_find
#define rch_func_index rch_v1_func_index
#define rch_func_name rch_v1_func_name
#define rch_func_new rch_v1_func_new
#define rch_func_set_attrs rch_v1_func_set_attrs
#define rch_func_slot_new rch_v1_func_slot_new
#define rch_global_add_reloc rch_v1_global_add_reloc
#define rch_global_add_reloc_kind rch_v1_global_add_reloc_kind
#define rch_global_new rch_v1_global_new
#define rch_global_set_attrs rch_v1_global_set_attrs
#define rch_global_set_init rch_v1_global_set_init
#define rch_global_set_section rch_v1_global_set_section
#define rch_global_set_tls rch_v1_global_set_tls
#define rch_globaladdr rch_v1_globaladdr
#define rch_host_default rch_v1_host_default
#define rch_iconst rch_v1_iconst
#define rch_interp_free rch_v1_interp_free
#define rch_interp_memhash rch_v1_interp_memhash
#define rch_interp_new rch_v1_interp_new
#define rch_interp_run rch_v1_interp_run
#define rch_interp_set_extern rch_v1_interp_set_extern
#define rch_interp_set_fuel rch_v1_interp_set_fuel
#define rch_jit_add rch_v1_jit_add
#define rch_jit_free rch_v1_jit_free
#define rch_jit_lookup rch_v1_jit_lookup
#define rch_jit_new rch_v1_jit_new
#define rch_link_modules rch_v1_link_modules
#define rch_load rch_v1_load
#define rch_memcpy rch_v1_memcpy
#define rch_memset rch_v1_memset
#define rch_memmove rch_v1_memmove
#define rch_module_free rch_v1_module_free
#define rch_module_load rch_v1_module_load
#define rch_module_load_ex rch_v1_module_load_ex
#define rch_module_new rch_v1_module_new
#define rch_module_optional_exts rch_v1_module_optional_exts
#define rch_module_required_exts rch_v1_module_required_exts
#define rch_module_set_exts rch_v1_module_set_exts
#define rch_module_write rch_v1_module_write
#define rch_obj_free rch_v1_obj_free
#define rch_obj_create rch_v1_obj_create
#define rch_obj_section rch_v1_obj_section
#define rch_obj_section_data rch_v1_obj_section_data
#define rch_obj_section_align rch_v1_obj_section_align
#define rch_obj_symbol rch_v1_obj_symbol
#define rch_obj_reloc rch_v1_obj_reloc
#define rch_obj_write rch_v1_obj_write
#define rch_obj_write_exe rch_v1_obj_write_exe
#define rch_obj_write_so rch_v1_obj_write_so
#define rch_link_inputs rch_v1_link_inputs
#define rch_optimize rch_v1_optimize
#define rch_ovf rch_v1_ovf
#define rch_pipeline_free rch_v1_pipeline_free
#define rch_pipeline_parse rch_v1_pipeline_parse
#define rch_pipeline_set_verify_each rch_v1_pipeline_set_verify_each
#define rch_ptradd rch_v1_ptradd
#define rch_ret rch_v1_ret
#define rch_select rch_v1_select
#define rch_sig_new rch_v1_sig_new
#define rch_sig_new_x87 rch_v1_sig_new_x87
#define rch_sig_new2 rch_v1_sig_new2
#define rch_slotaddr rch_v1_slotaddr
#define rch_argarea rch_v1_argarea
#define rch_salloc rch_v1_salloc
#define rch_ssave rch_v1_ssave
#define rch_srestore rch_v1_srestore
#define rch_setret2 rch_v1_setret2
#define rch_getret2 rch_v1_getret2
#define rch_store rch_v1_store
#define rch_switch rch_v1_switch
#define rch_sym_func rch_v1_sym_func
#define rch_sym_global rch_v1_sym_global
#define rch_target_get rch_v1_target_get
#define rch_target_name rch_v1_target_name
#define rch_text_parse rch_v1_text_parse
#define rch_text_print rch_v1_text_print
#define rch_trap rch_v1_trap
#define rch_unop rch_v1_unop
#define rch_unreachable rch_v1_unreachable
#define rch_value_set_name rch_v1_value_set_name
#define rch_verify rch_v1_verify
/* END-ALIASES */

#ifdef __cplusplus
}
#endif

#endif /* RAICHO_H */
