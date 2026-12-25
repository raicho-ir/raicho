/*
 * internal.h - data structures shared by the Raicho implementation.
 * Nothing in here is part of the public API.
 */
#ifndef RCH_INTERNAL_H
#define RCH_INTERNAL_H

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "raicho.h"

#define RCH_PTR_BITS 64
#define RCH_ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))

/* ---------------------------------------------------------------- arena */

typedef struct rch_chunk {
  struct rch_chunk *next;
  size_t cap, used;
  size_t last_off, last_size; /* newest block (for in-place growth); size 0 = none */
} rch_chunk;

typedef struct rch_arena {
  const rch_host_t *host;
  rch_chunk *head;
  bool failed;
} rch_arena;

void rch_arena_init(rch_arena *a, const rch_host_t *host);
void *rch_arena_alloc(rch_arena *a, size_t size, size_t align); /* zeroed */
void rch_arena_release(rch_arena *a);
char *rch_arena_strndup(rch_arena *a, const char *s, size_t n);
char *rch_arena_strdup(rch_arena *a, const char *s);
char *rch_arena_printf(rch_arena *a, const char *fmt, ...);

/* Growing arrays backed by an arena (old storage is abandoned in place). */
void *rch_arena_grow(rch_arena *a, void *old, size_t n, size_t *cap, size_t elem);
#define RCH_PUSH(arena, arr, n, cap, val)                                  \
  do {                                                                     \
    if ((size_t)(n) >= (size_t)(cap))                                      \
      (arr) = rch_arena_grow((arena), (arr), (size_t)(n), &(cap), sizeof(*(arr))); \
    (arr)[(n)++] = (val);                                                  \
  } while (0)

/* ---------------------------------------------------------- diagnostics */

typedef struct rch_diag {
  char code[8];
  int sev;
  int32_t func, block, inst;
  uint32_t line, col;
  char msg[160];
} rch_diag;

struct rch_diag_list {
  const rch_host_t *host;
  rch_diag *items;
  size_t n, cap, errors;
};

rch_diag_list *rch_diag_new(const rch_host_t *host);
void rch_diag_add(rch_diag_list *dl, const char *code, int sev, int32_t func, int32_t block,
                  int32_t inst, const char *fmt, ...);
void rch_diag_add_pos(rch_diag_list *dl, const char *code, uint32_t line, uint32_t col,
                      const char *fmt, ...);

/* ------------------------------------------------------------ host utils */

void *rch_host_alloc(const rch_host_t *h, size_t size, size_t align); /* zeroed */
void *rch_host_realloc(const rch_host_t *h, void *p, size_t old, size_t now, size_t align);
void rch_host_free(const rch_host_t *h, void *p, size_t size, size_t align);

/* growable byte buffer on the host heap */
typedef struct rch_buf {
  const rch_host_t *host;
  uint8_t *data;
  size_t len, cap;
  bool failed;
} rch_buf;

void rch_buf_init(rch_buf *b, const rch_host_t *host);
void rch_buf_free(rch_buf *b);
void rch_buf_reserve(rch_buf *b, size_t extra);
void rch_buf_put(rch_buf *b, const void *p, size_t n);
void rch_buf_u8(rch_buf *b, uint32_t v);
void rch_buf_u16(rch_buf *b, uint32_t v);
void rch_buf_u32(rch_buf *b, uint32_t v);
void rch_buf_u64(rch_buf *b, uint64_t v);
void rch_buf_zero(rch_buf *b, size_t n);
void rch_buf_align(rch_buf *b, size_t a);
void rch_buf_str(rch_buf *b, const char *s);
void rch_buf_printf(rch_buf *b, const char *fmt, ...);
void rch_buf_patch32(rch_buf *b, size_t at, uint32_t v);
void rch_buf_uleb(rch_buf *b, uint64_t v);
void rch_buf_sleb(rch_buf *b, int64_t v);

/* --------------------------------------------------------------- types */

static inline bool rch_type_is_int(unsigned t) { return t >= RCH_I8 && t <= RCH_I64; }
static inline bool rch_type_is_float(unsigned t) { return t == RCH_F32 || t == RCH_F64; }
static inline bool rch_type_is_intlike(unsigned t) { return rch_type_is_int(t) || t == RCH_PTR; }
unsigned rch_type_bits(unsigned t);  /* 0 for void/unknown */
unsigned rch_type_bytes(unsigned t);
const char *rch_type_name(unsigned t);
int rch_type_from_name(const char *s, size_t n); /* -1 if unknown */
uint64_t rch_type_mask(unsigned t);
int64_t rch_sext_bits(uint64_t v, unsigned bits);

/* -------------------------------------------------------------- opcodes */

enum {
  CL_BIN, CL_UN, CL_CMP, CL_FBIN, CL_FUN, CL_FCMP, CL_CONV, CL_LOAD, CL_STORE, CL_SLOTADDR,
  CL_GLOBALADDR, CL_MEMCPY, CL_MEMSET, CL_PTRADD, CL_BR, CL_BRIF, CL_SWITCH, CL_RET,
  CL_UNREACHABLE, CL_CALL, CL_CALLI, CL_TRAP, CL_SELECT, CL_ICONST, CL_FCONST, CL_OVF,
  CL_ALOAD, CL_ASTORE, CL_ARMW, CL_ACAS, CL_FENCE, CL_RAWCODE, CL_ARGAREA, CL_SETRET2, CL_GETRET2, CL_SALLOC, CL_SSAVE, CL_SRESTORE
};

#define OPF_TERM 0x01   /* terminator                                   */
#define OPF_SIDEFX 0x02 /* never removable / movable                     */
#define OPF_TRAP 0x04   /* may trap                                      */
#define OPF_MEMR 0x08   /* reads memory                                  */
#define OPF_MEMW 0x10   /* writes memory                                 */
#define OPF_ATOMIC 0x20 /* atomic / fence: barrier                       */
#define OPF_TYPED 0x40  /* text form carries a ".type" suffix            */
#define OPF_COMM 0x80   /* commutative                                   */

#define VA 1u
#define VB 2u
#define VC 4u

typedef struct rch_opinfo {
  uint16_t op;
  const char *name;
  uint8_t cls;
  uint8_t vmask; /* which of a/b/c hold value ids */
  uint8_t flags;
} rch_opinfo;

const rch_opinfo *rch_opinfo_get(unsigned op); /* NULL for unknown opcode */
const rch_opinfo *rch_opinfo_byname(const char *s, size_t n);
size_t rch_opinfo_count(void);
const rch_opinfo *rch_opinfo_index(size_t i);

/* ------------------------------------------------------------------ IR */

#define RCH_ORDER_MASK 0x03u
#define RCH_FLAG_VOLATILE 0x04u
#define RCH_FLAG_RESERVED 0x08u
#define RCH_ALIGN_SHIFT 4

#define RCH_EXT_VOLATILE 6u
#define RCH_SUPPORTED_REQUIRED_EXTS (1u << RCH_EXT_VOLATILE)

/* global symbol numbers used by globaladdr / relocations in memory:
 * bit31 set = function index, otherwise = data global index. */
#define RCH_SYM_FUNC_BIT 0x80000000u

struct rch_block;

typedef struct rch_edge {
  struct rch_block *to;
  uint32_t nargs;
  uint32_t *args;
} rch_edge;

typedef struct rch_ins {
  uint16_t op;
  uint8_t type;
  uint8_t flags;
  uint32_t res;  /* result value id or RCH_NOVAL */
  uint32_t a, b, c;
  uint32_t aux;  /* call_indirect: signature index */
  uint32_t loc;  /* debug location index (0 = none) */
  uint32_t nargs; /* call / call_indirect arguments */
  uint32_t *args;
  uint32_t nedges; /* br: 1, brif: 2 (true,false), switch: 1+ncases (default first) */
  rch_edge *edges;
  uint64_t *cases; /* switch case values, nedges-1 entries */
} rch_ins;

struct rch_block {
  struct rch_func *func;
  uint32_t id;
  char *label;
  uint32_t nargs;
  uint8_t *argty;
  uint32_t *argv;
  rch_ins *ins;
  uint32_t nins, capins;
  /* analysis scratch (owned by the pass that sets it) */
  uint32_t scratch;
  void *aux;
};

typedef struct rch_sigdef {
  uint8_t cc, ret, ret2, nr2; /* ret2: second return register (two-register aggregates), RCH_VOID if none */
  uint32_t fixed; /* 0 = not variadic, else (number of fixed parameters) + 1 */
  uint32_t nparams;
  uint8_t *params;
} rch_sigdef;

typedef struct rch_slot {
  uint64_t size;
  uint32_t align;
} rch_slot;

struct rch_func {
  struct rch_module *m;
  char *name;
  uint32_t sig;
  uint32_t index;
  uint8_t vis, link, dll;
  uint32_t fflags;
  rch_slot *slots;
  size_t nslots, capslots;
  rch_block **blocks;
  size_t nblocks, capblocks;
  uint32_t nvals;
  uint8_t *vtype;
  size_t capvals;
  const char **vname;
  size_t capnames;
  uint32_t next_block_id;
};

typedef struct rch_greloc {
  uint64_t off;
  uint32_t target; /* in-memory symbol number */
  int64_t addend;
  int kind; /* 0: plain data pointer; else an RCH_GREL_* code used when the bytes are machine code (inline assembly) */
} rch_greloc;

typedef struct rch_global {
  char *name;
  uint8_t vis, link, dll, flags, tlsmodel;
  char *section;
  uint32_t align;
  uint64_t size;
  uint8_t *init;
  uint64_t init_len;
  bool has_init;
  rch_greloc *relocs;
  size_t nrelocs, caprelocs;
} rch_global;

typedef struct rch_loc {
  uint32_t file; /* index into files */
  uint32_t line, col;
} rch_loc;

typedef struct rch_meta_blob {
  uint8_t id;
  uint8_t *data;
  size_t len;
} rch_meta_blob;

typedef struct rch_alias { char *name; uint32_t target; uint8_t link, vis; } rch_alias;

struct rch_module {
  const rch_host_t *host;
  rch_arena arena;
  rch_sigdef *sigs;
  size_t nsigs, capsigs;
  rch_global *globals;
  size_t nglobals, capglobals;
  rch_func **funcs;
  size_t nfuncs, capfuncs;
  rch_alias *aliases;      /* extra global names for an existing function or global (not serialized) */
  size_t naliases, capaliases;
  uint32_t req_exts, opt_exts;
  /* debug information (optional extension 0) */
  const char **files;
  size_t nfiles, capfiles;
  rch_loc *locs; /* locs[0] is the "none" entry */
  size_t nlocs, caplocs;
  /* optional metadata sections kept verbatim (branch weights, summaries) */
  rch_meta_blob *meta;
  size_t nmeta, capmeta;
  char *srcname;
};

/* module.c */
uint32_t rch_sig_intern(rch_module *m, unsigned cc, unsigned ret, const uint8_t *params, size_t n);
rch_func *rch_func_create(rch_module *m, const char *name, uint32_t sig);
rch_block *rch_block_create(rch_func *f, size_t nargs, const uint8_t *argtypes);
rch_val rch_func_newval(rch_func *f, unsigned type);
uint32_t rch_loc_intern(rch_module *m, uint32_t file, uint32_t line, uint32_t col);
uint32_t rch_file_intern(rch_module *m, const char *name);
int32_t rch_global_find(const rch_module *m, const char *name); /* data global index or -1 */
rch_ins *rch_block_append(rch_block *b, const rch_ins *ins);
rch_ins *rch_block_insert(rch_block *b, uint32_t at, const rch_ins *ins);
void rch_block_remove(rch_block *b, uint32_t at);
static inline unsigned rch_val_type(const rch_func *f, uint32_t v) {
  return v < f->nvals ? f->vtype[v] : 0;
}
rch_module *rch_module_clone(const rch_module *m);
bool rch_ins_has_result(const rch_module *m, const rch_ins *i);
unsigned rch_ins_result_type(const rch_module *m, const rch_ins *i); /* RCH_VOID if none */
bool rch_ins_is_term(const rch_ins *i);
uint64_t rch_ins_imm64(const rch_ins *i);
void rch_ins_set_imm64(rch_ins *i, uint64_t v);
const rch_sigdef *rch_func_sigdef(const rch_func *f);

/* iterate over value operands of an instruction (including call args and edge args) */
typedef void (*rch_use_fn)(void *ctx, uint32_t *v);
void rch_ins_foreach_use(rch_ins *i, rch_use_fn fn, void *ctx);

/* text.c */
void rch_text_write_module(const rch_module *m, rch_buf *out);

/* binary.c */
rch_module *rch_binary_load(const rch_host_t *host, const void *bytes, size_t len,
                            rch_diag_list *dl);
bool rch_binary_write(const rch_module *m, rch_buf *out);

/* interp */
void rch_float_canon(unsigned type, uint64_t *bits);

#endif /* RCH_INTERNAL_H */
