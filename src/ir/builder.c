/* builder.c - public builder API (spec 17.3) */
#include "internal.h"

struct rch_builder {
  rch_block *b;
  uint32_t loc; /* current debug location (0 = none) */
};

void rch_v1_builder_set_loc(rch_builder *b, const char *file, uint32_t line, uint32_t col) {
  b->loc = file ? rch_loc_intern(b->b->func->m, rch_file_intern(b->b->func->m, file), line, col) : 0;
}

rch_builder *rch_v1_builder_at(rch_block *b) {
  rch_builder *x = rch_arena_alloc(&b->func->m->arena, sizeof *x, 8);
  x->b = b;
  return x;
}

static rch_ins blank(unsigned op, unsigned type) {
  rch_ins i;
  memset(&i, 0, sizeof i);
  i.op = (uint16_t)op;
  i.type = (uint8_t)type;
  i.res = RCH_NOVAL;
  return i;
}

static rch_val emit(rch_builder *b, rch_ins *i) {
  rch_func *f = b->b->func;
  if (rch_ins_has_result(f->m, i)) i->res = rch_func_newval(f, rch_ins_result_type(f->m, i));
  i->loc = b->loc;
  rch_block_append(b->b, i);
  return i->res;
}

static uint32_t *dup_u32(rch_builder *b, const uint32_t *v, size_t n) {
  uint32_t *p = rch_arena_alloc(&b->b->func->m->arena, n ? n * 4 : 4, 4);
  if (n) memcpy(p, v, n * 4);
  return p;
}

static void set_edge(rch_builder *b, rch_edge *e, rch_block *to, const rch_val *args, size_t n) {
  e->to = to;
  e->nargs = (uint32_t)n;
  e->args = dup_u32(b, args, n);
}

rch_val rch_v1_binop(rch_builder *b, rch_op op, rch_type t, rch_val x, rch_val y) {
  rch_ins i = blank(op, t);
  i.a = x; i.b = y;
  return emit(b, &i);
}
rch_val rch_v1_unop(rch_builder *b, rch_op op, rch_type t, rch_val x) {
  rch_ins i = blank(op, t);
  i.a = x;
  return emit(b, &i);
}
rch_val rch_v1_conv(rch_builder *b, rch_op op, rch_type dst, rch_val x) {
  rch_ins i = blank(op, dst);
  i.a = x;
  return emit(b, &i);
}
rch_val rch_v1_iconst(rch_builder *b, rch_type t, int64_t v) {
  rch_ins i = blank(RCH_OP_ICONST, t);
  /* canonical form: sign-extended from the type width */
  rch_ins_set_imm64(&i, (uint64_t)rch_sext_bits((uint64_t)v, rch_type_bits(t)));
  return emit(b, &i);
}
rch_val rch_v1_fconst_bits(rch_builder *b, rch_type t, uint64_t bits) {
  rch_ins i = blank(RCH_OP_FCONST, t);
  rch_ins_set_imm64(&i, t == RCH_F32 ? (bits & 0xffffffffu) : bits);
  return emit(b, &i);
}
rch_val rch_v1_fconst(rch_builder *b, rch_type t, double v) {
  uint64_t bits;
  if (t == RCH_F32) {
    float f = (float)v;
    uint32_t u;
    memcpy(&u, &f, 4);
    bits = u;
  } else
    memcpy(&bits, &v, 8);
  return rch_v1_fconst_bits(b, t, bits);
}
rch_val rch_v1_select(rch_builder *b, rch_type t, rch_val cond, rch_val x, rch_val y) {
  rch_ins i = blank(RCH_OP_SELECT, t);
  i.a = cond; i.b = x; i.c = y;
  return emit(b, &i);
}
rch_val rch_v1_load(rch_builder *b, rch_type t, rch_val addr, unsigned align) {
  rch_ins i = blank(RCH_OP_LOAD, t);
  i.a = addr;
  i.flags = (uint8_t)(align << RCH_ALIGN_SHIFT);
  return emit(b, &i);
}
void rch_v1_store(rch_builder *b, rch_type t, rch_val addr, rch_val v, unsigned align) {
  rch_ins i = blank(RCH_OP_STORE, t);
  i.a = addr; i.b = v;
  i.flags = (uint8_t)(align << RCH_ALIGN_SHIFT);
  emit(b, &i);
}
rch_val rch_v1_slotaddr(rch_builder *b, uint32_t slot) {
  rch_ins i = blank(RCH_OP_SLOTADDR, RCH_PTR);
  i.a = slot;
  return emit(b, &i);
}
void rch_v1_setret2(rch_builder *b, rch_type t, rch_val v) {
  rch_ins i = blank(RCH_OP_SETRET2, t);
  i.a = v;
  emit(b, &i);
}
rch_val rch_v1_getret2(rch_builder *b, rch_type t) {
  rch_ins i = blank(RCH_OP_GETRET2, t);
  return emit(b, &i);
}
rch_val rch_v1_salloc(rch_builder *b, rch_val size) {
  rch_ins i = blank(RCH_OP_SALLOC, RCH_PTR);
  i.a = size;
  return emit(b, &i);
}
rch_val rch_v1_ssave(rch_builder *b) {
  rch_ins i = blank(RCH_OP_SSAVE, RCH_PTR);
  return emit(b, &i);
}
void rch_v1_srestore(rch_builder *b, rch_val p) {
  rch_ins i = blank(RCH_OP_SRESTORE, RCH_VOID);
  i.a = p;
  emit(b, &i);
}
rch_val rch_v1_argarea(rch_builder *b) {
  rch_ins i = blank(RCH_OP_ARGAREA, RCH_PTR);
  return emit(b, &i);
}
rch_val rch_v1_globaladdr(rch_builder *b, rch_sym s) {
  rch_ins i = blank(RCH_OP_GLOBALADDR, RCH_PTR);
  i.a = s;
  return emit(b, &i);
}
void rch_v1_memcpy(rch_builder *b, rch_val dst, rch_val src, rch_val len) {
  rch_ins i = blank(RCH_OP_MEMCPY, 0);
  i.a = dst; i.b = src; i.c = len;
  emit(b, &i);
}
void rch_v1_memmove(rch_builder *b, rch_val dst, rch_val src, rch_val len) {
  rch_ins i = blank(RCH_OP_MEMMOVE, 0);
  i.a = dst; i.b = src; i.c = len;
  emit(b, &i);
}
void rch_v1_memset(rch_builder *b, rch_val dst, rch_val byte, rch_val len) {
  rch_ins i = blank(RCH_OP_MEMSET, 0);
  i.a = dst; i.b = byte; i.c = len;
  emit(b, &i);
}
rch_val rch_v1_ptradd(rch_builder *b, rch_val p, rch_val off) {
  rch_ins i = blank(RCH_OP_PTRADD, RCH_PTR);
  i.a = p; i.b = off;
  return emit(b, &i);
}
rch_val rch_v1_call(rch_builder *b, uint32_t funcidx, const rch_val *args, size_t nargs) {
  rch_ins i = blank(RCH_OP_CALL, 0);
  i.a = funcidx;
  i.nargs = (uint32_t)nargs;
  i.args = dup_u32(b, args, nargs);
  return emit(b, &i);
}
rch_val rch_v1_call_indirect(rch_builder *b, rch_val fnptr, rch_sig sig, const rch_val *args,
                             size_t nargs) {
  rch_ins i = blank(RCH_OP_CALL_INDIRECT, 0);
  i.a = fnptr;
  i.aux = sig;
  i.nargs = (uint32_t)nargs;
  i.args = dup_u32(b, args, nargs);
  return emit(b, &i);
}
void rch_v1_br(rch_builder *b, rch_block *to, const rch_val *args, size_t nargs) {
  rch_ins i = blank(RCH_OP_BR, 0);
  i.nedges = 1;
  i.edges = rch_arena_alloc(&b->b->func->m->arena, sizeof(rch_edge), 8);
  set_edge(b, &i.edges[0], to, args, nargs);
  emit(b, &i);
}
void rch_v1_brif(rch_builder *b, rch_val cond, rch_block *t, const rch_val *targs, size_t ntargs,
                 rch_block *f, const rch_val *fargs, size_t nfargs) {
  rch_ins i = blank(RCH_OP_BRIF, 0);
  i.a = cond;
  i.nedges = 2;
  i.edges = rch_arena_alloc(&b->b->func->m->arena, 2 * sizeof(rch_edge), 8);
  set_edge(b, &i.edges[0], t, targs, ntargs);
  set_edge(b, &i.edges[1], f, fargs, nfargs);
  emit(b, &i);
}
void rch_v1_switch(rch_builder *b, rch_type t, rch_val cond, rch_block *dflt, const rch_val *dargs,
                   size_t ndargs, size_t ncases, const uint64_t *values, rch_block *const *targets,
                   const rch_val *const *cargs, const size_t *ncargs) {
  rch_ins i = blank(RCH_OP_SWITCH, t);
  size_t k;
  rch_arena *ar = &b->b->func->m->arena;
  i.a = cond;
  i.nedges = (uint32_t)(1 + ncases);
  i.edges = rch_arena_alloc(ar, i.nedges * sizeof(rch_edge), 8);
  i.cases = rch_arena_alloc(ar, (ncases ? ncases : 1) * 8, 8);
  set_edge(b, &i.edges[0], dflt, dargs, ndargs);
  for (k = 0; k < ncases; k++) {
    i.cases[k] = values[k];
    set_edge(b, &i.edges[1 + k], targets[k], cargs ? cargs[k] : NULL, ncargs ? ncargs[k] : 0);
  }
  emit(b, &i);
}
void rch_v1_ret(rch_builder *b, rch_val v) {
  rch_ins i = blank(RCH_OP_RET, 0);
  i.a = v;
  emit(b, &i);
}
void rch_v1_unreachable(rch_builder *b) {
  rch_ins i = blank(RCH_OP_UNREACHABLE, 0);
  emit(b, &i);
}
void rch_v1_trap(rch_builder *b, uint32_t code) {
  rch_ins i = blank(RCH_OP_TRAP, 0);
  i.a = code;
  emit(b, &i);
}
rch_val rch_v1_ovf(rch_builder *b, rch_op op, rch_type t, rch_val x, rch_val y) {
  rch_ins i = blank(op, t);
  i.a = x; i.b = y;
  return emit(b, &i);
}
rch_val rch_v1_aload(rch_builder *b, rch_type t, rch_val addr) {
  rch_ins i = blank(RCH_OP_ALOAD, t);
  i.a = addr;
  return emit(b, &i);
}
void rch_v1_astore(rch_builder *b, rch_type t, rch_val addr, rch_val v) {
  rch_ins i = blank(RCH_OP_ASTORE, t);
  i.a = addr; i.b = v;
  emit(b, &i);
}
rch_val rch_v1_armw(rch_builder *b, rch_op op, rch_type t, rch_val addr, rch_val v) {
  rch_ins i = blank(op, t);
  i.a = addr; i.b = v;
  return emit(b, &i);
}
rch_val rch_v1_acas(rch_builder *b, rch_type t, rch_val addr, rch_val expected, rch_val desired) {
  rch_ins i = blank(RCH_OP_ACAS, t);
  i.a = addr; i.b = expected; i.c = desired;
  return emit(b, &i);
}
void rch_v1_rawcode(rch_builder *b, uint32_t global) {
  rch_ins i = blank(RCH_OP_RAWCODE, 0);
  i.a = global;
  emit(b, &i);
}
void rch_v1_fence(rch_builder *b) {
  rch_ins i = blank(RCH_OP_FENCE, 0);
  emit(b, &i);
}
