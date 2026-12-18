/* x86_64.c - x86-64 backend (System V, ELF).
 *
 * Strategy: every IR value owns an 8-byte frame slot addressed off rbp. Each
 * instruction loads its operands into fixed scratch registers, computes, and
 * stores the result truncated to the value's width. Loads always extend to 64
 * bits, so no value needs normalising after a store. This is the "simple
 * selector" baseline: correct for the whole IR, but it performs no register
 * allocation.
 */
#include <stdio.h>
#include "target.h"

enum { RAX = 0, RCX = 1, RDX = 2, RBX = 3, RSP = 4, RBP = 5, RSI = 6, RDI = 7, R8 = 8, R9 = 9, R10 = 10, R11 = 11, R12 = 12, R13 = 13, R14 = 14, R15 = 15 };
enum { CC_B = 2, CC_AE = 3, CC_E = 4, CC_NE = 5, CC_BE = 6, CC_A = 7, CC_P = 10, CC_NP = 11, CC_L = 12, CC_LE = 14, CC_O = 0 };
enum { EXT_Z = 0, EXT_S = 1 };

typedef struct fix {
  size_t pos;
  uint32_t target;
} fix;

typedef struct finfo { /* prologue facts for Windows unwind info */
  uint32_t nops;
  uint32_t off[12];
  uint8_t reg[12];
  uint32_t alloc;
  uint32_t prolog;
  uint32_t start, size;
} finfo;


typedef struct em {
  rch_module *m;
  rch_obj *o;
  rch_diag_list *dl;
  rch_buf *code; /* .text data */
  int32_t text_sec;
  const rch_func *f;
  int32_t *fsym, *gsym; /* object symbol per function / global */
  bool fail;
  /* per function */
  size_t *block_off;
  fix *fixes;
  size_t nfix, capfix;
  size_t *div_fix, ndiv, capdiv;
  size_t *al_fix, nal, capal;
  int32_t scratch_off;
  bool fuse_ok;       /* the previous instruction was an integer compare whose flags are still live */
  int fuse_cc;
  uint32_t fuse_res;
  int32_t vbase;
  uint32_t *vslot;
  finfo *fi;
  int32_t slot_base;
  int32_t *slot_off;
  lrow *lines;
  size_t nlines, caplines;
  uint32_t last_loc;
  int8_t *vreg;           /* value -> callee-saved register, or -1 */
  int8_t *fvreg;          /* floating-point value -> xmm8..xmm11 (call-free live ranges only), or -1 */
  uint8_t *isconst;       /* value defined by an integer constant: rematerialised instead of loaded */
  uint64_t *ival;
  int nsaved;
  int os;
  int saved_reg[8];
  int32_t saved_off[8];
  size_t *pro_end;        /* per function: code offset after the prologue saves */
  uint8_t *fn_nsaved;     /* per function: number of saved registers */
  int8_t (*fn_saved)[8];
  int32_t (*fn_saved_off)[8];
} em;

/* ---------------------------------------------------------------- encoder */

static void u8(em *e, uint32_t v) { rch_buf_u8(e->code, v); }
static void u32(em *e, uint32_t v) { rch_buf_u32(e->code, v); }

static void rex(em *e, int w, int reg, int base) {
  unsigned r = 0x40u | (w == 1 ? 8u : 0u) | (((unsigned)reg >> 3) & 1u) << 2 | (((unsigned)base >> 3) & 1u);
  if (r != 0x40u || w == 2) u8(e, r);
}

static void opbytes(em *e, uint32_t op, int n) {
  while (n-- > 0) u8(e, (op >> (8 * n)) & 0xffu);
}

static void modrm_mem(em *e, int reg, int base, int32_t disp) {
  int mod = (disp == 0 && (base & 7) != 5) ? 0 : (disp >= -128 && disp <= 127) ? 1 : 2;
  u8(e, (unsigned)(mod << 6) | ((unsigned)(reg & 7) << 3) | ((base & 7) == 4 ? 4u : (unsigned)(base & 7)));
  if ((base & 7) == 4) u8(e, 0x24);
  if (mod == 1) u8(e, (uint32_t)disp & 0xffu);
  else if (mod == 2) u32(e, (uint32_t)disp);
}

/* w: 0 none, 1 REX.W, 2 plain REX (byte regs) */
static void op_m(em *e, int pfx, int w, uint32_t op, int n, int reg, int base, int32_t disp) {
  if (pfx) u8(e, (uint32_t)pfx);
  rex(e, w, reg, base);
  opbytes(e, op, n);
  modrm_mem(e, reg, base, disp);
}

static void op_r(em *e, int pfx, int w, uint32_t op, int n, int reg, int rm) {
  if (pfx) u8(e, (uint32_t)pfx);
  rex(e, w, reg, rm);
  opbytes(e, op, n);
  u8(e, 0xc0u | (unsigned)((reg & 7) << 3) | (unsigned)(rm & 7));
}

static void alu(em *e, uint32_t opc, int dst, int src) { op_r(e, 0, 1, opc, 1, src, dst); }
#define ADD 0x01
#define OR_ 0x09
#define AND 0x21
#define SUB 0x29
#define XOR 0x31
#define CMP 0x39

static void mov_rr(em *e, int dst, int src) { alu(e, 0x89, dst, src); }

static void mov_ri(em *e, int r, uint64_t v) {
  if (v <= 0xffffffffu) {
    rex(e, 0, 0, r);
    u8(e, 0xb8u + (unsigned)(r & 7));
    u32(e, (uint32_t)v);
  } else if ((int64_t)v >= INT32_MIN && (int64_t)v < 0) {
    rex(e, 1, 0, r);
    u8(e, 0xc7);
    u8(e, 0xc0u | (unsigned)(r & 7));
    u32(e, (uint32_t)v);
  } else {
    rex(e, 1, 0, r);
    u8(e, 0xb8u + (unsigned)(r & 7));
    rch_buf_u64(e->code, v);
  }
}

static int32_t voff(em *e, uint32_t v) { return -(e->vbase + (int32_t)(8 * (e->vslot[v] + 1))); }

static unsigned tbytes(unsigned t) { return rch_type_bytes(t); }

/* load value v into gpr reg, extended to 64 bits */
static void ld_mem(em *e, int reg, int base, int32_t off, unsigned bytes, int ext) {
  switch (bytes) {
    case 1: op_m(e, 0, ext ? 1 : 0, ext ? 0x0fbe : 0x0fb6, 2, reg, base, off); break;
    case 2: op_m(e, 0, ext ? 1 : 0, ext ? 0x0fbf : 0x0fb7, 2, reg, base, off); break;
    case 4: if (ext) op_m(e, 0, 1, 0x63, 1, reg, base, off); else op_m(e, 0, 0, 0x8b, 1, reg, base, off); break;
    default: op_m(e, 0, 1, 0x8b, 1, reg, base, off); break;
  }
}

/* the constant's value as `ld` would produce it: truncated to its width, then zero or sign extended */
static uint64_t cval(em *e, uint32_t v, int ext) {
  uint64_t x = e->ival[v];
  switch (tbytes(e->f->vtype[v])) {
    case 1: return ext ? (uint64_t)(int64_t)(int8_t)x : (uint64_t)(uint8_t)x;
    case 2: return ext ? (uint64_t)(int64_t)(int16_t)x : (uint64_t)(uint16_t)x;
    case 4: return ext ? (uint64_t)(int64_t)(int32_t)x : (uint64_t)(uint32_t)x;
    default: return x;
  }
}
static bool fits32(uint64_t v) { return (int64_t)v >= INT32_MIN && (int64_t)v <= INT32_MAX; }

static void ld(em *e, int reg, uint32_t v, int ext) {
  unsigned nb = tbytes(e->f->vtype[v]);
  int r = e->vreg[v];
  if (e->isconst[v]) { mov_ri(e, reg, cval(e, v, ext)); return; }
  if (e->fvreg[v] >= 0) { /* raw bits of a value held in xmm8+: movq / movd */
    op_r(e, 0x66, nb == 8, 0x0f7e, 2, e->fvreg[v], reg);
    if (nb == 4 && ext) op_r(e, 0, 1, 0x63, 1, reg, reg);
    return;
  }
  if (r < 0) { ld_mem(e, reg, RBP, voff(e, v), nb, ext); return; }
  switch (nb) {
    case 1: op_r(e, 0, ext ? 1 : 0, ext ? 0x0fbe : 0x0fb6, 2, reg, r); break;
    case 2: op_r(e, 0, ext ? 1 : 0, ext ? 0x0fbf : 0x0fb7, 2, reg, r); break;
    case 4: if (ext) op_r(e, 0, 1, 0x63, 1, reg, r); else op_r(e, 0, 0, 0x89, 1, r, reg); break;
    default: alu(e, 0x89, reg, r); break;
  }
}

/* full 8-byte copies, used for block-argument moves */
static void ldq(em *e, int reg, uint32_t v) {
  if (e->isconst[v]) mov_ri(e, reg, cval(e, v, 0));
  else if (e->fvreg[v] >= 0) op_r(e, 0x66, 1, 0x0f7e, 2, e->fvreg[v], reg);
  else if (e->vreg[v] >= 0) alu(e, 0x89, reg, e->vreg[v]);
  else op_m(e, 0, 1, 0x8b, 1, reg, RBP, voff(e, v));
}
static void stq(em *e, uint32_t v, int reg) {
  if (e->fvreg[v] >= 0) op_r(e, 0x66, 1, 0x0f6e, 2, e->fvreg[v], reg);
  else if (e->vreg[v] >= 0) alu(e, 0x89, e->vreg[v], reg);
  else op_m(e, 0, 1, 0x89, 1, reg, RBP, voff(e, v));
}

static void st_mem(em *e, int base, int32_t off, int reg, unsigned bytes) {
  switch (bytes) {
    case 1: op_m(e, 0, 2, 0x88, 1, reg, base, off); break;
    case 2: op_m(e, 0x66, 0, 0x89, 1, reg, base, off); break;
    case 4: op_m(e, 0, 0, 0x89, 1, reg, base, off); break;
    default: op_m(e, 0, 1, 0x89, 1, reg, base, off); break;
  }
}

static void st(em *e, uint32_t v, int reg) {
  if (e->fvreg[v] >= 0) { op_r(e, 0x66, 1, 0x0f6e, 2, e->fvreg[v], reg); return; }
  if (e->vreg[v] >= 0) alu(e, 0x89, e->vreg[v], reg);
  else st_mem(e, RBP, voff(e, v), reg, tbytes(e->f->vtype[v]));
}

static void ldx(em *e, int x, uint32_t v) { /* xmm load of f32/f64 value */
  if (e->fvreg[v] >= 0) { if (x != e->fvreg[v]) op_r(e, 0, 0, 0x0f28, 2, x, e->fvreg[v]); return; } /* movaps */
  op_m(e, e->f->vtype[v] == RCH_F32 ? 0xf3 : 0xf2, 0, 0x0f10, 2, x, RBP, voff(e, v));
}
static void stx(em *e, uint32_t v, int x) {
  if (e->fvreg[v] >= 0) { if (x != e->fvreg[v]) op_r(e, 0, 0, 0x0f28, 2, e->fvreg[v], x); return; }
  op_m(e, e->f->vtype[v] == RCH_F32 ? 0xf3 : 0xf2, 0, 0x0f11, 2, x, RBP, voff(e, v));
}

static void movq_xr(em *e, int x, int r) { op_r(e, 0x66, 1, 0x0f6e, 2, x, r); }

static size_t jcc8(em *e, int cc) { u8(e, 0x70u + (unsigned)cc); u8(e, 0); return e->code->len - 1; }
static size_t jmp8(em *e) { u8(e, 0xeb); u8(e, 0); return e->code->len - 1; }
static void here8(em *e, size_t p) {
  size_t d = e->code->len - (p + 1);
  if (d > 127) { e->fail = true; return; }
  e->code->data[p] = (uint8_t)d;
}
static void back8(em *e, int cc, size_t target) {
  ptrdiff_t d = (ptrdiff_t)target - (ptrdiff_t)(e->code->len + 2);
  if (d < -128) { e->fail = true; return; }
  u8(e, 0x70u + (unsigned)cc);
  u8(e, (uint32_t)d & 0xffu);
}

static void push_fix(em *e, fix **arr, size_t *n, size_t *cap, size_t pos, uint32_t target) {
  fix f;
  (void)arr; (void)n; (void)cap;
  f.pos = pos; f.target = target;
  RCH_PUSH(&e->m->arena, e->fixes, e->nfix, e->capfix, f);
}

static void jcc32_stub(em *e, int cc, size_t **arr, size_t *n, size_t *cap) {
  size_t p;
  u8(e, 0x0f); u8(e, 0x80u + (unsigned)cc); u32(e, 0);
  p = e->code->len - 4;
  RCH_PUSH(&e->m->arena, *arr, *n, *cap, p);
}
#define TRAP_DIV_IF(e, cc) jcc32_stub(e, cc, &(e)->div_fix, &(e)->ndiv, &(e)->capdiv)
#define TRAP_AL_IF(e, cc) jcc32_stub(e, cc, &(e)->al_fix, &(e)->nal, &(e)->capal)

static void jmp_block(em *e, uint32_t target) {
  u8(e, 0xe9); u32(e, 0);
  push_fix(e, NULL, NULL, NULL, e->code->len - 4, target);
}

/* ------------------------------------------------------------- symbols */

static int32_t objsym(em *e, uint32_t s) {
  return (s & RCH_SYM_FUNC_BIT) ? e->fsym[s & ~RCH_SYM_FUNC_BIT] : e->gsym[s];
}

static void sym_addr(em *e, int reg, uint32_t s) {
  bool loc = rch_is_local_sym(e->m, s) || e->os == OS_WINDOWS; /* PE has no GOT: always lea + REL32 */
  op_m(e, 0, 1, loc ? 0x8d : 0x8b, 1, reg, RBP, 0); /* placeholder, rewritten below */
  /* replace the rbp-relative modrm with rip-relative: mod=00 rm=101 */
  e->code->len -= 2; /* drop modrm + disp8 (mod=1 for disp 0 with base rbp) */
  u8(e, 0x05u | (unsigned)((reg & 7) << 3));
  u32(e, 0);
  rch_obj_add_reloc(e->o, e->text_sec, e->code->len - 4, loc ? RELOC_PC32 : RELOC_GOTPC32, objsym(e, s), -4);
}

/* ---------------------------------------------------------- lowering */

/* A value location: a register (reg >= 0) or an rbp-relative slot. */
typedef struct { int reg; int xr; int32_t off; uint64_t imm; } vloc; /* reg == -2: the constant imm; xr >= 0: xmm register */

static bool vloc_eq(vloc a, vloc b) { if (a.reg == -2 || b.reg == -2) return false; if (a.xr >= 0 || b.xr >= 0) return a.xr == b.xr; return a.reg >= 0 ? a.reg == b.reg : (b.reg < 0 && a.off == b.off); }

static void vloc_move(em *e, vloc d, vloc s) {
  if (vloc_eq(d, s)) return;
  if (d.xr >= 0 || s.xr >= 0) { /* raw 64-bit moves involving an xmm register */
    if (d.xr >= 0 && s.xr >= 0) op_r(e, 0, 0, 0x0f28, 2, d.xr, s.xr);
    else if (d.xr >= 0) { if (s.reg >= 0) movq_xr(e, d.xr, s.reg); else op_m(e, 0xf3, 0, 0x0f7e, 2, d.xr, RBP, s.off); } /* movq xmm, m64 */
    else { if (d.reg >= 0) op_r(e, 0x66, 1, 0x0f7e, 2, s.xr, d.reg); else op_m(e, 0x66, 0, 0x0fd6, 2, s.xr, RBP, d.off); } /* movq m64, xmm */
    return;
  }
  if (s.reg == -2) {
    if (d.reg >= 0) mov_ri(e, d.reg, s.imm);
    else if (fits32(s.imm)) { op_m(e, 0, 1, 0xc7, 1, 0, RBP, d.off); u32(e, (uint32_t)s.imm); }
    else { mov_ri(e, RAX, s.imm); op_m(e, 0, 1, 0x89, 1, RAX, RBP, d.off); }
  } else if (d.reg >= 0 && s.reg >= 0) mov_rr(e, d.reg, s.reg);
  else if (d.reg >= 0) op_m(e, 0, 1, 0x8b, 1, d.reg, RBP, s.off);
  else if (s.reg >= 0) op_m(e, 0, 1, 0x89, 1, s.reg, RBP, d.off);
  else {
    op_m(e, 0, 1, 0x8b, 1, RAX, RBP, s.off);
    op_m(e, 0, 1, 0x89, 1, RAX, RBP, d.off);
  }
}

/* Parallel copy of the edge's arguments into the target's block arguments:
 * a move is emitted once its destination is no longer needed as a source;
 * cycles are broken through the scratch slot. */
static void edge_moves(em *e, const rch_edge *ed) {
  uint32_t k, n = ed->nargs, left = 0;
  vloc src[64], dst[64];
  uint8_t pend[64];
  if (!n) return;
  if (n > 64) { /* very wide edges keep the simple route through memory */
    for (k = 0; k < n; k++) { ldq(e, RAX, ed->args[k]); op_m(e, 0, 1, 0x89, 1, RAX, RBP, e->scratch_off - (int32_t)(8 * k)); }
    for (k = 0; k < n; k++) { op_m(e, 0, 1, 0x8b, 1, RAX, RBP, e->scratch_off - (int32_t)(8 * k)); stq(e, ed->to->argv[k], RAX); }
    return;
  }
  for (k = 0; k < n; k++) {
    uint32_t a = ed->args[k], d = ed->to->argv[k];
    src[k].reg = e->vreg[a]; src[k].off = e->vreg[a] >= 0 ? 0 : voff(e, a); src[k].imm = 0; src[k].xr = e->fvreg[a];
    if (e->isconst[a]) { src[k].reg = -2; src[k].imm = cval(e, a, 0); }
    dst[k].reg = e->vreg[d]; dst[k].off = e->vreg[d] >= 0 ? 0 : voff(e, d); dst[k].imm = 0; dst[k].xr = e->fvreg[d];
    pend[k] = !vloc_eq(src[k], dst[k]);
    left += pend[k];
  }
  while (left) {
    int progress = 0;
    for (k = 0; k < n; k++) {
      uint32_t z;
      bool blocked = false;
      if (!pend[k]) continue;
      for (z = 0; z < n; z++) if (z != k && pend[z] && vloc_eq(src[z], dst[k])) { blocked = true; break; }
      if (blocked) continue;
      vloc_move(e, dst[k], src[k]);
      pend[k] = 0; left--; progress = 1;
    }
    if (!progress) {
      /* only cycles remain: park one destination's current value in the scratch slot */
      vloc tmp;
      uint32_t z;
      for (k = 0; k < n && !pend[k]; k++) {}
      tmp.reg = -1; tmp.xr = -1; tmp.off = e->scratch_off; tmp.imm = 0;
      vloc_move(e, tmp, dst[k]);
      for (z = 0; z < n; z++) if (pend[z] && vloc_eq(src[z], dst[k])) src[z] = tmp;
    }
  }
}

static void canon_f(em *e, unsigned t) { /* canonicalise a NaN in xmm0 */
  size_t p;
  if (t == RCH_F32) { op_r(e, 0, 0, 0x0f2e, 2, 0, 0); p = jcc8(e, CC_NP); mov_ri(e, RAX, 0x7fc00000u); movq_xr(e, 0, RAX); }
  else { op_r(e, 0x66, 0, 0x0f2e, 2, 0, 0); p = jcc8(e, CC_NP); mov_ri(e, RAX, 0x7ff8000000000000ull); movq_xr(e, 0, RAX); }
  here8(e, p);
}

static bool is_win64(const em *e, unsigned cc) {
  return cc == RCH_CC_WIN64 || ((cc == RCH_CC_C || cc == RCH_CC_FAST) && e->os == OS_WINDOWS);
}

static void lower_call(em *e, const rch_ins *in) {
  static const int gps[6] = {RDI, RSI, RDX, RCX, R8, R9};
  static const int gpw[4] = {RCX, RDX, R8, R9};
  const int *gp;
  const rch_module *m = e->m;
  const rch_sigdef *sg;
  uint32_t k, ng = 0, nx = 0, ns = 0, pad;
  uint8_t kind[256];
  bool win;
  if (in->op == RCH_OP_CALL) sg = &m->sigs[m->funcs[in->a]->sig]; else sg = &m->sigs[in->aux];
  if (in->nargs > 256) { e->fail = true; return; }
  win = is_win64(e, sg->cc);
  gp = win ? gpw : gps;
  for (k = 0; k < in->nargs; k++) {
    unsigned t = sg->params[k] & 0x0f;
    bool fl = t == RCH_F32 || t == RCH_F64;
    if ((sg->params[k] & RCH_PARAM_STACK) && !win) kind[k] = 0xff;
    else if (win) kind[k] = k < 4 ? (uint8_t)(fl ? 1 + k : 0x20 + k) : 0xff;
    else if (fl) kind[k] = nx < 8 ? (uint8_t)(1 + nx++) : 0xff;
    else kind[k] = ng < 6 ? (uint8_t)(0x20 + ng++) : 0xff;
    if (kind[k] == 0xff) ns++;
  }
  pad = win ? (32 + ns * 8 + 15) & ~15u : (ns * 8 + 15) & ~15u;
  if (pad) { rex(e, 1, 0, RSP); u8(e, 0x81); u8(e, 0xec); u32(e, pad); }
  { uint32_t si = 0;
    for (k = 0; k < in->nargs; k++) if (kind[k] == 0xff) {
      ld(e, RAX, in->args[k], EXT_Z);
      op_m(e, 0, 1, 0x89, 1, RAX, RSP, (int32_t)((win ? 32 : 0) + 8 * si++));
    }
  }
  if (in->op == RCH_OP_CALL_INDIRECT) ld(e, R11, in->a, EXT_Z);
  for (k = 0; k < in->nargs; k++) {
    if (kind[k] >= 0x20 && kind[k] != 0xff) ld(e, gp[kind[k] - 0x20], in->args[k], EXT_Z);
    else if (kind[k] != 0xff) {
      ldx(e, kind[k] - 1, in->args[k]);
      /* Win64 variadic callees read floating-point arguments from the integer registers too */
      if (win) ld(e, gp[k], in->args[k], EXT_Z);
    }
  }
  if (!win) mov_ri(e, RAX, nx);
  if (in->op == RCH_OP_CALL) {
    u8(e, 0xe8); u32(e, 0);
    rch_obj_add_reloc(e->o, e->text_sec, e->code->len - 4, RELOC_CALL, e->fsym[in->a], -4);
  } else {
    u8(e, 0x41); u8(e, 0xff); u8(e, 0xd3);
  }
  if (pad) { rex(e, 1, 0, RSP); u8(e, 0x81); u8(e, 0xc4); u32(e, pad); }
  if (in->res != RCH_NOVAL) {
    unsigned rt = e->f->vtype[in->res];
    if (rt == RCH_F32 || rt == RCH_F64) stx(e, in->res, 0); else st(e, in->res, RAX);
  }
}

static void f2i(em *e, const rch_ins *in, bool sgn) {
  unsigned n = rch_type_bits(in->type), st_ = e->f->vtype[in->a];
  size_t pnan, pnh, pnl, pdone[4], pge, pjs;
  size_t nd = 0;
  uint64_t one = 0x3ff0000000000000ull;
  ldx(e, 0, in->a);
  if (st_ == RCH_F32) op_r(e, 0xf3, 0, 0x0f5a, 2, 0, 0); /* cvtss2sd */
  op_r(e, 0x66, 0, 0x0f2e, 2, 0, 0);
  pnan = jcc8(e, CC_NP);
  mov_ri(e, RAX, 0);
  pdone[nd++] = jmp8(e);
  here8(e, pnan);
  if (sgn) {
    double hi = n == 64 ? 9223372036854775808.0 : (double)((uint64_t)1 << (n - 1)), lo = -hi;
    uint64_t hb, lb;
    uint64_t imax = n == 64 ? 0x7fffffffffffffffull : (((uint64_t)1 << (n - 1)) - 1);
    uint64_t imin = (uint64_t)0 - ((uint64_t)1 << (n - 1));
    memcpy(&hb, &hi, 8); memcpy(&lb, &lo, 8);
    mov_ri(e, RAX, hb); movq_xr(e, 1, RAX);
    op_r(e, 0x66, 0, 0x0f2e, 2, 0, 1);
    pnh = jcc8(e, CC_B);
    mov_ri(e, RAX, imax);
    pdone[nd++] = jmp8(e);
    here8(e, pnh);
    mov_ri(e, RAX, lb); movq_xr(e, 1, RAX);
    op_r(e, 0x66, 0, 0x0f2e, 2, 0, 1);
    pnl = jcc8(e, CC_A);
    mov_ri(e, RAX, imin);
    pdone[nd++] = jmp8(e);
    here8(e, pnl);
    op_r(e, 0xf2, 1, 0x0f2c, 2, RAX, 0);
  } else {
    double hi = n == 64 ? 18446744073709551616.0 : (double)((uint64_t)1 << n);
    uint64_t hb, umax = n == 64 ? ~(uint64_t)0 : (((uint64_t)1 << n) - 1);
    memcpy(&hb, &hi, 8);
    mov_ri(e, RAX, one); movq_xr(e, 1, RAX);
    op_r(e, 0x66, 0, 0x0f2e, 2, 0, 1);
    pge = jcc8(e, CC_AE);
    mov_ri(e, RAX, 0);
    pdone[nd++] = jmp8(e);
    here8(e, pge);
    mov_ri(e, RAX, hb); movq_xr(e, 1, RAX);
    op_r(e, 0x66, 0, 0x0f2e, 2, 0, 1);
    pnh = jcc8(e, CC_B);
    mov_ri(e, RAX, umax);
    pdone[nd++] = jmp8(e);
    here8(e, pnh);
    if (n < 64) {
      op_r(e, 0xf2, 1, 0x0f2c, 2, RAX, 0);
    } else {
      mov_ri(e, RAX, 0x43e0000000000000ull); movq_xr(e, 1, RAX); /* 2^63 */
      op_r(e, 0x66, 0, 0x0f2e, 2, 0, 1);
      pjs = jcc8(e, CC_B);
      op_r(e, 0xf2, 0, 0x0f5c, 2, 0, 1); /* subsd xmm0, xmm1 */
      op_r(e, 0xf2, 1, 0x0f2c, 2, RAX, 0);
      mov_ri(e, RCX, (uint64_t)1 << 63);
      alu(e, XOR, RAX, RCX);
      pdone[nd++] = jmp8(e);
      here8(e, pjs);
      op_r(e, 0xf2, 1, 0x0f2c, 2, RAX, 0);
    }
  }
  while (nd) here8(e, pdone[--nd]);
  st(e, in->res, RAX);
}

static void i2f(em *e, const rch_ins *in, bool sgn) {
  unsigned dst = in->type, sb = rch_type_bits(e->f->vtype[in->a]);
  int pfx = dst == RCH_F32 ? 0xf3 : 0xf2;
  if (sgn || sb < 64) {
    ld(e, RAX, in->a, sgn ? EXT_S : EXT_Z);
    op_r(e, pfx, 1, 0x0f2a, 2, 0, RAX);
  } else {
    size_t pbig, pdone;
    ld(e, RAX, in->a, EXT_Z);
    alu(e, 0x85, RAX, RAX); /* test rax, rax */
    pbig = jcc8(e, 8);      /* js */
    op_r(e, pfx, 1, 0x0f2a, 2, 0, RAX);
    pdone = jmp8(e);
    here8(e, pbig);
    mov_rr(e, RCX, RAX);
    op_r(e, 0, 1, 0xd1, 1, 5, RCX);  /* shr rcx, 1 */
    mov_ri(e, RDX, 1);
    alu(e, AND, RAX, RDX);
    alu(e, OR_, RCX, RAX);
    op_r(e, pfx, 1, 0x0f2a, 2, 0, RCX);
    op_r(e, pfx, 0, 0x0f58, 2, 0, 0); /* add s?, self */
    here8(e, pdone);
  }
  stx(e, in->res, 0);
}

static void lower_ovf(em *e, const rch_ins *in) {
  unsigned bits = rch_type_bits(in->type), op = in->op;
  bool sgn = op == RCH_OP_SADD_OVF || op == RCH_OP_SSUB_OVF || op == RCH_OP_SMUL_OVF;
  ld(e, RAX, in->a, sgn ? EXT_S : EXT_Z);
  ld(e, RCX, in->b, sgn ? EXT_S : EXT_Z);
  if (bits == 64) {
    int cc;
    switch (op) {
      case RCH_OP_UADD_OVF: alu(e, ADD, RAX, RCX); cc = CC_B; break;
      case RCH_OP_USUB_OVF: alu(e, SUB, RAX, RCX); cc = CC_B; break;
      case RCH_OP_UMUL_OVF: op_r(e, 0, 1, 0xf7, 1, 4, RCX); cc = CC_O; break;
      case RCH_OP_SADD_OVF: alu(e, ADD, RAX, RCX); cc = CC_O; break;
      case RCH_OP_SSUB_OVF: alu(e, SUB, RAX, RCX); cc = CC_O; break;
      default: op_r(e, 0, 1, 0x0faf, 2, RAX, RCX); cc = CC_O; break;
    }
    op_r(e, 0, 0, 0x0f90u + (unsigned)cc, 2, 0, RAX);
  } else {
    uint64_t mask = ((uint64_t)1 << bits) - 1;
    switch (op) {
      case RCH_OP_UADD_OVF: case RCH_OP_SADD_OVF: alu(e, ADD, RAX, RCX); break;
      case RCH_OP_USUB_OVF: case RCH_OP_SSUB_OVF: alu(e, SUB, RAX, RCX); break;
      default: op_r(e, 0, 1, 0x0faf, 2, RAX, RCX); break;
    }
    if (sgn) {
      op_r(e, 0, 1, bits == 8 ? 0x0fbeu : bits == 16 ? 0x0fbfu : 0x63u, bits == 32 ? 1 : 2, RCX, RAX);
      alu(e, CMP, RAX, RCX);
      op_r(e, 0, 0, 0x0f90u + CC_NE, 2, 0, RAX);
    } else {
      mov_ri(e, RCX, mask);
      alu(e, CMP, RAX, RCX);
      op_r(e, 0, 0, 0x0f90u + CC_A, 2, 0, RAX);
    }
  }
  op_r(e, 0, 0, 0x0fb6, 2, RAX, RAX);
  st(e, in->res, RAX);
}


static int cmp_cc(unsigned op) {
  switch (op) {
    case RCH_OP_EQ: return CC_E;
    case RCH_OP_NE: return CC_NE;
    case RCH_OP_ULT: return CC_B;
    case RCH_OP_ULE: return CC_BE;
    case RCH_OP_SLT: return CC_L;
    default: return CC_LE;
  }
}

static void amem(em *e, bool lock, unsigned nb, uint32_t op8, uint32_t opw, int n, int reg) {
  if (lock) u8(e, 0xf0);
  op_m(e, nb == 2 ? 0x66 : 0, nb == 8 ? 1 : 0, nb == 1 ? op8 : opw, n, reg, RCX, 0);
}

static void align_check(em *e, unsigned nb) {
  if (nb <= 1) return;
  op_r(e, 0, 0, 0xf6, 1, 0, RCX);
  u8(e, nb - 1);
  TRAP_AL_IF(e, CC_NE);
}

static size_t jcc32(em *e, int cc) {
  u8(e, 0x0f); u8(e, 0x80u + (unsigned)cc); u32(e, 0);
  return e->code->len - 4;
}
static void here32(em *e, size_t p) { rch_buf_patch32(e->code, p, (uint32_t)(e->code->len - (p + 4))); }

static void test_rax(em *e) { alu(e, 0x85, RAX, RAX); }

/* switch lowering: sort the cases and emit a balanced binary search; small ranges are linear */
typedef struct swctx { const rch_ins *in; unsigned t; uint32_t bi; uint32_t *ord; } swctx;
static void sw_sort(swctx *s, uint32_t n) {
  uint32_t gap, x, y;
  for (gap = n / 2; gap; gap /= 2)
    for (x = gap; x < n; x++) {
      uint32_t v = s->ord[x];
      uint64_t kv = s->in->cases[v] & rch_type_mask(s->t);
      for (y = x; y >= gap && (s->in->cases[s->ord[y - gap]] & rch_type_mask(s->t)) > kv; y -= gap) s->ord[y] = s->ord[y - gap];
      s->ord[y] = v;
    }
}

static void sw_range(em *e, swctx *s, uint32_t lo, uint32_t hi) {
  const rch_ins *in = s->in;
  uint32_t i;
  if (hi - lo > 4) {
    uint32_t mid = lo + (hi - lo) / 2;
    size_t p;
    mov_ri(e, RCX, in->cases[s->ord[mid]] & rch_type_mask(s->t));
    alu(e, CMP, RAX, RCX);
    p = jcc32(e, CC_AE);
    sw_range(e, s, lo, mid);
    here32(e, p);
    sw_range(e, s, mid, hi);
    return;
  }
  for (i = lo; i < hi; i++) {
    size_t p;
    uint32_t k = s->ord[i];
    mov_ri(e, RCX, in->cases[k] & rch_type_mask(s->t));
    alu(e, CMP, RAX, RCX);
    p = jcc32(e, CC_NE);
    edge_moves(e, &in->edges[k + 1]);
    jmp_block(e, in->edges[k + 1].to->scratch);
    here32(e, p);
  }
  edge_moves(e, &in->edges[0]);
  jmp_block(e, in->edges[0].to->scratch);
}

static bool lower_ins(em *e, const rch_ins *in, uint32_t bi, uint32_t nblocks) {
  unsigned t = in->type, bits = rch_type_bits(t);
  uint32_t k;
  bool fuse = e->fuse_ok;
  int fuse_cc = e->fuse_cc;
  uint32_t fuse_res = e->fuse_res;
  e->fuse_ok = false;
  switch (in->op) {
    case RCH_OP_ADD: case RCH_OP_SUB: case RCH_OP_MUL: case RCH_OP_AND: case RCH_OP_OR: case RCH_OP_XOR:
      /* result in a register: operate on it directly. Only the low bits of the operands matter for these
       * operations, and every reader of a register value extends it again, so the full-width forms are fine. */
      {
        int d = e->vreg[in->res];
        if (d >= 0) {
          uint32_t x = in->a, y = in->b;
          int ry = e->vreg[y];
          bool ok = true;
          if (d == ry) { if (in->op == RCH_OP_SUB) ok = false; else { x = in->b; y = in->a; ry = e->vreg[y]; } }
          if (ok && e->isconst[y] && !e->isconst[x] && fits32(cval(e, y, 1))) {
            /* register op immediate (sign-extended; only the low bits matter) */
            uint32_t imm = (uint32_t)cval(e, y, 1);
            if (e->vreg[x] != d) ldq(e, d, x);
            if (in->op == RCH_OP_MUL) { op_r(e, 0, 1, 0x69, 1, d, d); u32(e, imm); }
            else {
              unsigned n = in->op == RCH_OP_ADD ? 0 : in->op == RCH_OP_OR ? 1 : in->op == RCH_OP_AND ? 4 : in->op == RCH_OP_SUB ? 5 : 6;
              op_r(e, 0, 1, 0x81, 1, (int)n, d); u32(e, imm);
            }
            return true;
          }
          if (ok) {
            int rs = ry;
            if (e->vreg[x] != d) ldq(e, d, x);
            if (rs < 0) { ldq(e, RCX, y); rs = RCX; }
            switch (in->op) {
              case RCH_OP_ADD: alu(e, ADD, d, rs); break;
              case RCH_OP_SUB: alu(e, SUB, d, rs); break;
              case RCH_OP_MUL: op_r(e, 0, 1, 0x0faf, 2, d, rs); break;
              case RCH_OP_AND: alu(e, AND, d, rs); break;
              case RCH_OP_OR: alu(e, OR_, d, rs); break;
              default: alu(e, XOR, d, rs); break;
            }
            return true;
          }
        }
      }
      ld(e, RAX, in->a, EXT_Z); ld(e, RCX, in->b, EXT_Z);
      switch (in->op) {
        case RCH_OP_ADD: alu(e, ADD, RAX, RCX); break;
        case RCH_OP_SUB: alu(e, SUB, RAX, RCX); break;
        case RCH_OP_MUL: op_r(e, 0, 1, 0x0faf, 2, RAX, RCX); break;
        case RCH_OP_AND: alu(e, AND, RAX, RCX); break;
        case RCH_OP_OR: alu(e, OR_, RAX, RCX); break;
        default: alu(e, XOR, RAX, RCX); break;
      }
      st(e, in->res, RAX);
      return true;
    case RCH_OP_SHL: case RCH_OP_LSHR: case RCH_OP_ASHR:
      ld(e, RAX, in->a, in->op == RCH_OP_ASHR ? EXT_S : EXT_Z);
      if (e->isconst[in->b]) { /* the amount is taken modulo the width */
        op_r(e, 0, 1, 0xc1, 1, in->op == RCH_OP_SHL ? 4 : in->op == RCH_OP_LSHR ? 5 : 7, RAX);
        u8(e, (uint32_t)(cval(e, in->b, 0) & (bits - 1)));
        st(e, in->res, RAX);
        return true;
      }
      ld(e, RCX, in->b, EXT_Z);
      op_r(e, 0, 0, 0x81, 1, 4, RCX); u32(e, bits - 1);
      op_r(e, 0, 1, 0xd3, 1, in->op == RCH_OP_SHL ? 4 : in->op == RCH_OP_LSHR ? 5 : 7, RAX);
      st(e, in->res, RAX);
      return true;
    case RCH_OP_UDIV: case RCH_OP_UREM:
      ld(e, RAX, in->a, EXT_Z); ld(e, RCX, in->b, EXT_Z);
      alu(e, 0x85, RCX, RCX);
      TRAP_DIV_IF(e, CC_E);
      op_r(e, 0, 0, 0x31, 1, RDX, RDX);
      op_r(e, 0, 1, 0xf7, 1, 6, RCX);
      st(e, in->res, in->op == RCH_OP_UDIV ? RAX : RDX);
      return true;
    case RCH_OP_SDIV: case RCH_OP_SREM: {
      size_t p;
      ld(e, RAX, in->a, EXT_S); ld(e, RCX, in->b, EXT_S);
      alu(e, 0x85, RCX, RCX);
      TRAP_DIV_IF(e, CC_E);
      mov_ri(e, RDX, (uint64_t)0 - ((uint64_t)1 << (bits - 1)));
      alu(e, CMP, RAX, RDX);
      p = jcc8(e, CC_NE);
      op_r(e, 0, 1, 0x83, 1, 7, RCX); u8(e, 0xff);
      TRAP_DIV_IF(e, CC_E);
      here8(e, p);
      u8(e, 0x48); u8(e, 0x99);
      op_r(e, 0, 1, 0xf7, 1, 7, RCX);
      st(e, in->res, in->op == RCH_OP_SDIV ? RAX : RDX);
      return true;
    }
    case RCH_OP_NEG: case RCH_OP_NOT:
      ld(e, RAX, in->a, EXT_Z);
      op_r(e, 0, 1, 0xf7, 1, in->op == RCH_OP_NEG ? 3 : 2, RAX);
      st(e, in->res, RAX);
      return true;
    case RCH_OP_CTPOP:
      ld(e, RAX, in->a, EXT_Z);
      op_r(e, 0xf3, 1, 0x0fb8, 2, RAX, RAX);                                   /* popcnt rax, rax */
      st(e, in->res, RAX);
      return true;
    case RCH_OP_CLZ: {
      unsigned nbits = rch_type_bits(t);
      ld(e, RAX, in->a, EXT_Z);
      mov_ri(e, RCX, ~(uint64_t)0);
      op_r(e, 0, 1, 0x0fbd, 2, RAX, RAX);                                      /* bsr rax, rax (ZF when the source is 0) */
      op_r(e, 0, 1, 0x0f44, 2, RAX, RCX);                                      /* cmovz rax, rcx: index -1 */
      op_r(e, 0, 1, 0xf7, 1, 3, RAX);                                          /* neg rax */
      op_r(e, 0, 1, 0x81, 1, 0, RAX); u32(e, nbits - 1);                       /* add rax, bits-1 */
      st(e, in->res, RAX);
      return true;
    }
    case RCH_OP_CTZ:
      ld(e, RAX, in->a, EXT_Z);
      mov_ri(e, RCX, rch_type_bits(t));
      op_r(e, 0, 1, 0x0fbc, 2, RAX, RAX);                                      /* bsf rax, rax */
      op_r(e, 0, 1, 0x0f44, 2, RAX, RCX);                                      /* cmovz rax, rcx: bits */
      st(e, in->res, RAX);
      return true;
    case RCH_OP_BSWAP: {
      unsigned nbits = rch_type_bits(t);
      ld(e, RAX, in->a, EXT_Z);
      if (nbits > 8) {
        u8(e, 0x48); u8(e, 0x0f); u8(e, 0xc8);                                 /* bswap rax */
        if (nbits < 64) { op_r(e, 0, 1, 0xc1, 1, 5, RAX); u8(e, 64 - nbits); } /* shr rax, 64-bits */
      }
      st(e, in->res, RAX);
      return true;
    }
    case RCH_OP_FSQRT:
      ldx(e, 0, in->a);
      op_r(e, t == RCH_F32 ? 0xf3 : 0xf2, 0, 0x0f51, 2, 0, 0);                 /* sqrtss / sqrtsd */
      canon_f(e, t);
      stx(e, in->res, 0);
      return true;
    case RCH_OP_FFLOOR: case RCH_OP_FCEIL: case RCH_OP_FTRUNC: case RCH_OP_FNEAREST:
      ldx(e, 0, in->a);
      op_r(e, 0x66, 0, t == RCH_F32 ? 0x0f3a0au : 0x0f3a0bu, 3, 0, 0);         /* roundss / roundsd (SSE4.1) */
      u8(e, in->op == RCH_OP_FFLOOR ? 9 : in->op == RCH_OP_FCEIL ? 10 : in->op == RCH_OP_FTRUNC ? 11 : 8);
      canon_f(e, t);
      stx(e, in->res, 0);
      return true;
    case RCH_OP_FABS:
      ld(e, RAX, in->a, EXT_Z);
      mov_ri(e, RCX, t == RCH_F32 ? 0x7fffffffu : 0x7fffffffffffffffull);
      alu(e, AND, RAX, RCX);
      st(e, in->res, RAX);
      return true;
    case RCH_OP_EQ: case RCH_OP_NE: case RCH_OP_ULT: case RCH_OP_ULE: case RCH_OP_SLT: case RCH_OP_SLE: {
      int ext = (in->op == RCH_OP_SLT || in->op == RCH_OP_SLE) ? EXT_S : EXT_Z;
      if (tbytes(e->f->vtype[in->a]) == 8 && e->vreg[in->a] >= 0 && !e->isconst[in->a]) {
        /* 64-bit compare straight on the register: no extension is needed */
        int ra = e->vreg[in->a];
        if (e->isconst[in->b] && fits32(cval(e, in->b, ext))) { op_r(e, 0, 1, 0x81, 1, 7, ra); u32(e, (uint32_t)cval(e, in->b, ext)); }
        else { ld(e, RCX, in->b, ext); alu(e, CMP, ra, RCX); }
        op_r(e, 0, 0, 0x0f90u + (unsigned)cmp_cc(in->op), 2, 0, RAX);
        op_r(e, 0, 0, 0x0fb6, 2, RAX, RAX);
        st(e, in->res, RAX);
        e->fuse_ok = true; e->fuse_cc = cmp_cc(in->op); e->fuse_res = in->res;
        return true;
      }
      ld(e, RAX, in->a, ext);
      if (e->isconst[in->b] && fits32(cval(e, in->b, ext))) { op_r(e, 0, 1, 0x81, 1, 7, RAX); u32(e, (uint32_t)cval(e, in->b, ext)); }
      else { ld(e, RCX, in->b, ext); alu(e, CMP, RAX, RCX); }
      op_r(e, 0, 0, 0x0f90u + (unsigned)cmp_cc(in->op), 2, 0, RAX);
      op_r(e, 0, 0, 0x0fb6, 2, RAX, RAX);
      st(e, in->res, RAX);
      e->fuse_ok = true; e->fuse_cc = cmp_cc(in->op); e->fuse_res = in->res; /* mov/movzx/setcc leave the flags alone */
      return true;
    }
    case RCH_OP_FADD: case RCH_OP_FSUB: case RCH_OP_FMUL: case RCH_OP_FDIV: {
      uint32_t opc = in->op == RCH_OP_FADD ? 0x0f58 : in->op == RCH_OP_FSUB ? 0x0f5c : in->op == RCH_OP_FMUL ? 0x0f59 : 0x0f5e;
      ldx(e, 0, in->a);
      if (e->fvreg[in->b] >= 0) op_r(e, t == RCH_F32 ? 0xf3 : 0xf2, 0, opc, 2, 0, e->fvreg[in->b]);
      else op_m(e, t == RCH_F32 ? 0xf3 : 0xf2, 0, opc, 2, 0, RBP, voff(e, in->b));
      canon_f(e, t);
      stx(e, in->res, 0);
      return true;
    }
    case RCH_OP_FNEG:
      ld(e, RAX, in->a, EXT_Z);
      if (t == RCH_F32) { op_r(e, 0, 0, 0x81, 1, 6, RAX); u32(e, 0x80000000u); }
      else { mov_ri(e, RCX, (uint64_t)1 << 63); alu(e, XOR, RAX, RCX); }
      st(e, in->res, RAX);
      return true;
    case RCH_OP_FCMP_EQ: case RCH_OP_FCMP_LT: case RCH_OP_FCMP_LE: case RCH_OP_FCMP_UNO: {
      int pfx = t == RCH_F32 ? 0 : 0x66;
      uint32_t x = in->op == RCH_OP_FCMP_LT || in->op == RCH_OP_FCMP_LE ? in->b : in->a;
      uint32_t y = x == in->a ? in->b : in->a;
      ldx(e, 0, x);
      if (e->fvreg[y] >= 0) op_r(e, pfx, 0, 0x0f2e, 2, 0, e->fvreg[y]);
      else op_m(e, pfx, 0, 0x0f2e, 2, 0, RBP, voff(e, y));
      switch (in->op) {
        case RCH_OP_FCMP_EQ:
          op_r(e, 0, 0, 0x0f90u + CC_E, 2, 0, RAX);
          op_r(e, 0, 0, 0x0f90u + CC_NP, 2, 0, RCX);
          op_r(e, 0, 0, 0x20, 1, RCX, RAX);
          break;
        case RCH_OP_FCMP_LT: op_r(e, 0, 0, 0x0f90u + CC_A, 2, 0, RAX); break;
        case RCH_OP_FCMP_LE: op_r(e, 0, 0, 0x0f90u + CC_AE, 2, 0, RAX); break;
        default: op_r(e, 0, 0, 0x0f90u + CC_P, 2, 0, RAX); break;
      }
      op_r(e, 0, 0, 0x0fb6, 2, RAX, RAX);
      st(e, in->res, RAX);
      return true;
    }
    case RCH_OP_ZEXT: case RCH_OP_TRUNC: case RCH_OP_BITCAST: case RCH_OP_PTRTOINT: case RCH_OP_INTTOPTR:
      ld(e, RAX, in->a, EXT_Z); st(e, in->res, RAX);
      return true;
    case RCH_OP_SEXT: ld(e, RAX, in->a, EXT_S); st(e, in->res, RAX); return true;
    case RCH_OP_FPTOSI: f2i(e, in, true); return true;
    case RCH_OP_FPTOUI: f2i(e, in, false); return true;
    case RCH_OP_SITOFP: i2f(e, in, true); return true;
    case RCH_OP_UITOFP: i2f(e, in, false); return true;
    case RCH_OP_FPEXT:
      ldx(e, 0, in->a); op_r(e, 0xf3, 0, 0x0f5a, 2, 0, 0); canon_f(e, RCH_F64); stx(e, in->res, 0);
      return true;
    case RCH_OP_FPTRUNC:
      ldx(e, 0, in->a); op_r(e, 0xf2, 0, 0x0f5a, 2, 0, 0); canon_f(e, RCH_F32); stx(e, in->res, 0);
      return true;
    case RCH_OP_LOAD:
      ld(e, RCX, in->a, EXT_Z);
      ld_mem(e, RAX, RCX, 0, tbytes(t), EXT_Z);
      st(e, in->res, RAX);
      return true;
    case RCH_OP_STORE:
      ld(e, RCX, in->a, EXT_Z); ld(e, RAX, in->b, EXT_Z);
      st_mem(e, RCX, 0, RAX, tbytes(t));
      return true;
    case RCH_OP_SLOTADDR:
      op_m(e, 0, 1, 0x8d, 1, RAX, RBP, e->slot_off[in->a]);
      st(e, in->res, RAX);
      return true;
    case RCH_OP_GLOBALADDR:
      if (!(in->a & RCH_SYM_FUNC_BIT) && (e->m->globals[in->a].flags & RCH_GF_TLS)) {
        /* initial-exec model: rax = [x@GOTTPOFF] + fs:0 */
        if (e->os != OS_LINUX) {
          rch_diag_add(e->dl, "E0001", RCH_SEV_ERROR, (int32_t)e->f->index, -1, -1, "thread-local globals are only supported on Linux");
          e->fail = true;
          return false;
        }
        u8(e, 0x48); u8(e, 0x8b); u8(e, 0x05); u32(e, 0);                       /* mov rax, [rip+x@gottpoff] */
        rch_obj_add_reloc(e->o, e->text_sec, e->code->len - 4, RELOC_TLS_IE, objsym(e, in->a), -4);
        u8(e, 0x64); u8(e, 0x48); u8(e, 0x8b); u8(e, 0x0c); u8(e, 0x25); u32(e, 0); /* mov rcx, fs:0 */
        u8(e, 0x48); u8(e, 0x01); u8(e, 0xc8);                                  /* add rax, rcx */
        st(e, in->res, RAX);
        return true;
      }
      sym_addr(e, RAX, in->a);
      st(e, in->res, RAX);
      return true;
    case RCH_OP_MEMCPY:
      ld(e, RDI, in->a, EXT_Z); ld(e, RSI, in->b, EXT_Z); ld(e, RCX, in->c, EXT_Z);
      u8(e, 0xf3); u8(e, 0xa4);
      return true;
    case RCH_OP_MEMMOVE: {
      size_t pfwd, pdone;
      ld(e, RDI, in->a, EXT_Z); ld(e, RSI, in->b, EXT_Z); ld(e, RCX, in->c, EXT_Z);
      alu(e, CMP, RDI, RSI);
      pfwd = jcc8(e, CC_BE);                                                  /* dst <= src: copy forwards */
      alu(e, ADD, RSI, RCX); alu(e, ADD, RDI, RCX);
      op_r(e, 0, 1, 0x83, 1, 5, RSI); u8(e, 1);                               /* sub rsi, 1 */
      op_r(e, 0, 1, 0x83, 1, 5, RDI); u8(e, 1);
      u8(e, 0xfd);                                                            /* std */
      u8(e, 0xf3); u8(e, 0xa4);
      u8(e, 0xfc);                                                            /* cld */
      pdone = jmp8(e);
      here8(e, pfwd);
      u8(e, 0xf3); u8(e, 0xa4);
      here8(e, pdone);
      return true;
    }
    case RCH_OP_MEMSET:
      ld(e, RDI, in->a, EXT_Z); ld(e, RAX, in->b, EXT_Z); ld(e, RCX, in->c, EXT_Z);
      u8(e, 0xf3); u8(e, 0xaa);
      return true;
    case RCH_OP_PTRADD:
      ld(e, RAX, in->a, EXT_Z); ld(e, RCX, in->b, EXT_S);
      alu(e, ADD, RAX, RCX);
      st(e, in->res, RAX);
      return true;
    case RCH_OP_BR:
      edge_moves(e, &in->edges[0]);
      if (in->edges[0].to->scratch != bi + 1) jmp_block(e, in->edges[0].to->scratch);
      return true;
    case RCH_OP_BRIF: {
      size_t p;
      if (fuse && fuse_res == in->a) {
        p = jcc32(e, fuse_cc ^ 1); /* branch on the compare's own flags: jump when the condition is false */
      } else {
        ld(e, RAX, in->a, EXT_Z);
        test_rax(e);
        p = jcc32(e, CC_E);
      }
      edge_moves(e, &in->edges[0]);
      jmp_block(e, in->edges[0].to->scratch);
      here32(e, p);
      edge_moves(e, &in->edges[1]);
      if (in->edges[1].to->scratch != bi + 1) jmp_block(e, in->edges[1].to->scratch);
      return true;
    }
    case RCH_OP_SWITCH: {
      swctx sc;
      uint32_t nc = in->nedges - 1, q;
      ld(e, RAX, in->a, EXT_Z);
      sc.in = in; sc.t = t; sc.bi = bi;
      sc.ord = rch_arena_alloc(&e->m->arena, (nc + 1) * 4, 4);
      for (q = 0; q < nc; q++) sc.ord[q] = q;
      sw_sort(&sc, nc);
      sw_range(e, &sc, 0, nc);
      return true;
    }
    case RCH_OP_RET:
      if (in->a != RCH_NOVAL) {
        unsigned rt = e->f->vtype[in->a];
        if (rt == RCH_F32 || rt == RCH_F64) ldx(e, 0, in->a); else ld(e, RAX, in->a, EXT_Z);
      }
      for (k = 0; (int)k < e->nsaved; k++) op_m(e, 0, 1, 0x8b, 1, e->saved_reg[k], RBP, e->saved_off[k]);
      u8(e, 0xc9); u8(e, 0xc3);
      return true;
    case RCH_OP_SETRET2: case RCH_OP_GETRET2: {
      bool isset = in->op == RCH_OP_SETRET2;
      unsigned r1 = isset ? e->m->sigs[e->f->sig].ret : 0, t2 = in->type;
      unsigned idx = 0;
      { const rch_ins *base = e->f->blocks[bi]->ins, *q = in; while (q > base && q[-1].op == in->op && idx < 4) { q--; idx++; } }
      if (idx) { rch_diag_add(e->dl, "E0003", RCH_SEV_ERROR, (int32_t)e->f->index, -1, -1, "more than two return registers are not supported on this target"); e->fail = true; return true; }
      if (!isset) {
        const rch_ins *pc = in - 1 - idx;
        r1 = e->m->sigs[pc->op == RCH_OP_CALL ? e->m->funcs[pc->a]->sig : pc->aux].ret;
      }
      if (t2 == RCH_F32 || t2 == RCH_F64) {
        int x = (r1 == RCH_F32 || r1 == RCH_F64) ? 1 : 0;
        if (isset) ldx(e, x, in->a); else stx(e, in->res, x);
      } else {
        int r = (r1 == RCH_F32 || r1 == RCH_F64) ? RAX : RDX;
        if (isset) ld(e, r, in->a, EXT_Z); else st(e, in->res, r);
      }
      return true;
    }
    case RCH_OP_SALLOC:
      ld(e, RAX, in->a, EXT_Z);
      u8(e, 0x48); u8(e, 0x83); u8(e, 0xc0); u8(e, 0x0f);   /* add rax, 15 */
      u8(e, 0x48); u8(e, 0x83); u8(e, 0xe0); u8(e, 0xf0);   /* and rax, -16 */
      u8(e, 0x48); u8(e, 0x29); u8(e, 0xc4);                /* sub rsp, rax */
      u8(e, 0x48); u8(e, 0x89); u8(e, 0xe0);                /* mov rax, rsp */
      st(e, in->res, RAX);
      return true;
    case RCH_OP_SSAVE:
      u8(e, 0x48); u8(e, 0x89); u8(e, 0xe0);
      st(e, in->res, RAX);
      return true;
    case RCH_OP_SRESTORE:
      ld(e, RAX, in->a, EXT_Z);
      u8(e, 0x48); u8(e, 0x89); u8(e, 0xc4);                /* mov rsp, rax */
      return true;
    case RCH_OP_ARGAREA:
      op_m(e, 0, 1, 0x8d, 1, RAX, RBP, 16);
      st(e, in->res, RAX);
      return true;
    case RCH_OP_RAWCODE: { const rch_global *g = &e->m->globals[in->a]; rch_buf_put(e->code, g->init, g->init_len); return true; }
    case RCH_OP_UNREACHABLE: u8(e, 0x0f); u8(e, 0x0b); return true;
    case RCH_OP_TRAP: mov_ri(e, RAX, in->a); u8(e, 0x0f); u8(e, 0x0b); return true;
    case RCH_OP_CALL: case RCH_OP_CALL_INDIRECT: lower_call(e, in); return true;
    case RCH_OP_SELECT:
      ld(e, RCX, in->a, EXT_Z); ld(e, RAX, in->b, EXT_Z); ld(e, RDX, in->c, EXT_Z);
      alu(e, 0x85, RCX, RCX);
      op_r(e, 0, 1, 0x0f44, 2, RAX, RDX);
      st(e, in->res, RAX);
      return true;
    case RCH_OP_ICONST: case RCH_OP_FCONST:
      if (in->op == RCH_OP_ICONST && e->isconst[in->res]) return true; /* rematerialised at every use */
      mov_ri(e, RAX, rch_ins_imm64(in));
      st(e, in->res, RAX);
      return true;
    case RCH_OP_UADD_OVF: case RCH_OP_SADD_OVF: case RCH_OP_USUB_OVF: case RCH_OP_SSUB_OVF:
    case RCH_OP_UMUL_OVF: case RCH_OP_SMUL_OVF:
      lower_ovf(e, in);
      return true;
    case RCH_OP_ALOAD: {
      unsigned nb = tbytes(t);
      ld(e, RCX, in->a, EXT_Z);
      align_check(e, nb);
      ld_mem(e, RAX, RCX, 0, nb, EXT_Z);
      st(e, in->res, RAX);
      return true;
    }
    case RCH_OP_ASTORE: {
      unsigned nb = tbytes(t);
      ld(e, RCX, in->a, EXT_Z); ld(e, RAX, in->b, EXT_Z);
      align_check(e, nb);
      amem(e, false, nb, 0x86, 0x87, 1, RAX);
      return true;
    }
    case RCH_OP_ARMW_XCHG: case RCH_OP_ARMW_ADD: case RCH_OP_ARMW_SUB: case RCH_OP_ARMW_AND:
    case RCH_OP_ARMW_OR: case RCH_OP_ARMW_XOR: {
      unsigned nb = tbytes(t);
      ld(e, RCX, in->a, EXT_Z); ld(e, RAX, in->b, EXT_Z);
      align_check(e, nb);
      if (in->op == RCH_OP_ARMW_XCHG) amem(e, false, nb, 0x86, 0x87, 1, RAX);
      else if (in->op == RCH_OP_ARMW_ADD) amem(e, true, nb, 0x0fc0, 0x0fc1, 2, RAX);
      else if (in->op == RCH_OP_ARMW_SUB) {
        op_r(e, 0, 1, 0xf7, 1, 3, RAX);
        amem(e, true, nb, 0x0fc0, 0x0fc1, 2, RAX);
      } else {
        size_t loop;
        mov_rr(e, RDX, RAX);
        ld_mem(e, RAX, RCX, 0, nb, EXT_Z);
        loop = e->code->len;
        mov_rr(e, R8, RAX);
        alu(e, in->op == RCH_OP_ARMW_AND ? AND : in->op == RCH_OP_ARMW_OR ? OR_ : XOR, R8, RDX);
        amem(e, true, nb, 0x0fb0, 0x0fb1, 2, R8);
        back8(e, CC_NE, loop);
      }
      st(e, in->res, RAX);
      return true;
    }
    case RCH_OP_ACAS: {
      unsigned nb = tbytes(t);
      ld(e, RCX, in->a, EXT_Z); ld(e, RAX, in->b, EXT_Z); ld(e, RDX, in->c, EXT_Z);
      align_check(e, nb);
      amem(e, true, nb, 0x0fb0, 0x0fb1, 2, RDX);
      st(e, in->res, RAX);
      return true;
    }
    case RCH_OP_FENCE: u8(e, 0x0f); u8(e, 0xae); u8(e, 0xf0); return true;
    default:
      rch_diag_add(e->dl, "E0002", RCH_SEV_ERROR, (int32_t)e->f->index, -1, -1, "unsupported opcode 0x%04x", in->op);
      e->fail = true;
      return false;
  }
  (void)nblocks;
}

/* --------------------------------------------------------- functions */

typedef struct wctx { uint64_t *w; uint64_t wt; uint32_t *lo, *hi; uint32_t pos; } wctx;
static void w_use(void *c, uint32_t *v) {
  wctx *x = c;
  x->w[*v] += x->wt;
  if (x->pos < x->lo[*v]) x->lo[*v] = x->pos;
  if (x->pos > x->hi[*v]) x->hi[*v] = x->pos;
}

/* Give the most used integer values a callee-saved register. Values share a
 * register when their live intervals (in block order, stretched over loops
 * and back to the branches that feed block arguments) do not overlap. */
static void pick_regs(em *e, rch_func *f) {
  static const int regs[5] = {RBX, R12, R13, R14, R15};
  static const int cregs[4] = {R8, R9, R10, R11}; /* caller-saved: only for intervals without clobbering instructions */
  size_t bi, q, nv = f->nvals;
  uint64_t *w = rch_arena_alloc(&e->m->arena, (nv + 1) * 8, 8);
  uint32_t *lo = rch_arena_alloc(&e->m->arena, (nv + 1) * 4, 4);
  uint32_t *hi = rch_arena_alloc(&e->m->arena, (nv + 1) * 4, 4);
  uint32_t *bs = rch_arena_alloc(&e->m->arena, (f->nblocks + 1) * 4, 4);
  uint32_t *be = rch_arena_alloc(&e->m->arena, (f->nblocks + 1) * 4, 4);
  uint8_t *depth = rch_arena_alloc(&e->m->arena, f->nblocks + 1, 1);
  uint8_t *done = rch_arena_alloc(&e->m->arena, nv + 1, 1);
  uint32_t pos = 0, *clob;
  uint32_t *cilo[4], *cihi[4];
  size_t cnass[4] = {0};
  uint32_t *ilo[5], *ihi[5];
  size_t nass[5] = {0};
  wctx c;
  int k;
  e->vreg = rch_arena_alloc(&e->m->arena, (nv + 1), 1);
  memset(e->vreg, 0xff, nv + 1);
  e->fvreg = rch_arena_alloc(&e->m->arena, (nv + 1), 1);
  memset(e->fvreg, 0xff, nv + 1);
  e->nsaved = 0;
  memset(w, 0, (nv + 1) * 8);
  memset(done, 0, nv + 1);
  memset(depth, 0, f->nblocks + 1);
  for (q = 0; q < nv; q++) { lo[q] = 0xffffffffu; hi[q] = 0; }
  c.w = w; c.lo = lo; c.hi = hi;
  for (bi = 0; bi < f->nblocks; bi++) {
    const rch_block *b = f->blocks[bi];
    bs[bi] = pos++;
    pos += (uint32_t)b->nins;
    be[bi] = pos++;
    for (q = 0; q < b->nins; q++)
      for (k = 0; (uint32_t)k < b->ins[q].nedges; k++) {
        size_t t = b->ins[q].edges[k].to->scratch, z;
        if (t <= bi) for (z = t; z <= bi; z++) if (depth[z] < 4) depth[z]++;
      }
  }
  for (bi = 0; bi < f->nblocks; bi++) {
    rch_block *b = f->blocks[bi];
    c.wt = (uint64_t)1 << (3 * depth[bi]);
    for (q = 0; q < b->nargs; q++) {
      uint32_t a = b->argv[q];
      w[a] += c.wt;
      if (bs[bi] < lo[a]) lo[a] = bs[bi];
      if (bs[bi] > hi[a]) hi[a] = bs[bi];
    }
    for (q = 0; q < b->nins; q++) {
      uint32_t r = b->ins[q].res;
      c.pos = bs[bi] + 1 + (uint32_t)q;
      if (r != RCH_NOVAL) {
        w[r] += c.wt;
        if (c.pos < lo[r]) lo[r] = c.pos;
        if (c.pos > hi[r]) hi[r] = c.pos;
      }
      rch_ins_foreach_use(&b->ins[q], w_use, &c);
      /* an edge writes the target's block arguments at this branch */
      for (k = 0; (uint32_t)k < b->ins[q].nedges; k++) {
        const rch_edge *ed = &b->ins[q].edges[k];
        size_t z;
        for (z = 0; z < ed->to->nargs; z++) {
          uint32_t a = ed->to->argv[z];
          if (c.pos < lo[a]) lo[a] = c.pos;
          if (c.pos > hi[a]) hi[a] = c.pos;
        }
      }
    }
  }
  /* positions of instructions that use r8-r11 or the argument registers */
  clob = rch_arena_alloc(&e->m->arena, ((size_t)pos + 2) * 4, 4);
  {
    uint32_t cnt = 0, pp = 0;
    for (bi = 0; bi < f->nblocks; bi++) {
      const rch_block *b = f->blocks[bi];
      clob[pp++] = cnt;
      for (q = 0; q < b->nins; q++) {
        switch (b->ins[q].op) {
          case RCH_OP_CALL: case RCH_OP_CALL_INDIRECT: case RCH_OP_MEMCPY: case RCH_OP_MEMMOVE: case RCH_OP_MEMSET:
          case RCH_OP_ARMW_XCHG: case RCH_OP_ARMW_ADD: case RCH_OP_ARMW_SUB: case RCH_OP_ARMW_AND:
          case RCH_OP_ARMW_OR: case RCH_OP_ARMW_XOR: case RCH_OP_ACAS: cnt++; break;
          default: break;
        }
        clob[pp++] = cnt;
      }
      clob[pp++] = cnt;
    }
  }

  /* stretch intervals over loops: a value touching a loop body lives through all of it */
  {
    int changed = 1;
    while (changed) {
      changed = 0;
      for (bi = 0; bi < f->nblocks; bi++) {
        const rch_block *b = f->blocks[bi];
        for (q = 0; q < b->nins; q++)
          for (k = 0; (uint32_t)k < b->ins[q].nedges; k++) {
            size_t t = b->ins[q].edges[k].to->scratch;
            uint32_t L, H, v;
            if (t > bi) continue;
            L = bs[t]; H = be[bi];
            for (v = 0; v < nv; v++) {
              if (lo[v] > hi[v]) continue;
              if (lo[v] <= H && hi[v] >= L && (lo[v] < L || hi[v] > H)) {
                /* live into or out of the loop: must cover it entirely */
                if (lo[v] > L) { lo[v] = L; changed = 1; }
                if (hi[v] < H) { hi[v] = H; changed = 1; }
              }
            }
          }
      }
    }
  }
  for (k = 0; k < 5; k++) {
    ilo[k] = rch_arena_alloc(&e->m->arena, (nv + 1) * 4, 4);
    ihi[k] = rch_arena_alloc(&e->m->arena, (nv + 1) * 4, 4);
  }
  for (k = 0; k < 4; k++) {
    cilo[k] = rch_arena_alloc(&e->m->arena, (nv + 1) * 4, 4);
    cihi[k] = rch_arena_alloc(&e->m->arena, (nv + 1) * 4, 4);
  }
  for (;;) {
    uint32_t best = 0, v;
    uint64_t bw = 1; /* touched at least twice; callee-saved registers need four touches to pay for the save/restore */
    int placed = 0, callfree;
    for (v = 0; v < nv; v++) {
      unsigned t = f->vtype[v];
      if (done[v] || e->isconst[v] || t == RCH_F32 || t == RCH_F64 || w[v] <= bw || lo[v] > hi[v]) continue;
      bw = w[v]; best = v + 1;
    }
    if (!best) break;
    v = best - 1;
    done[v] = 1;
    /* no clobbering instruction inside the interval, and not a parameter (those are moved in the prologue) */
    callfree = lo[v] > bs[0] + 0 && clob[hi[v]] == clob[lo[v] > 0 ? lo[v] - 1 : 0];
    if (callfree && f->nblocks) {
      size_t z2;
      for (z2 = 0; z2 < f->blocks[0]->nargs; z2++) if (f->blocks[0]->argv[z2] == v) callfree = 0;
    }
    for (k = 0; k < 4 && callfree && !placed; k++) {
      size_t z;
      int clash = 0;
      for (z = 0; z < cnass[k]; z++) if (lo[v] <= cihi[k][z] && hi[v] >= cilo[k][z]) { clash = 1; break; }
      if (clash) continue;
      cilo[k][cnass[k]] = lo[v]; cihi[k][cnass[k]++] = hi[v];
      e->vreg[v] = (int8_t)cregs[k];
      placed = 1;
    }
    if (placed) continue;
    if (w[v] <= 3) continue;
    for (k = 0; k < 5 && !placed; k++) {
      size_t z;
      int clash = 0;
      for (z = 0; z < nass[k]; z++) if (lo[v] <= ihi[k][z] && hi[v] >= ilo[k][z]) { clash = 1; break; }
      if (clash) continue;
      ilo[k][nass[k]] = lo[v]; ihi[k][nass[k]++] = hi[v];
      e->vreg[v] = (int8_t)regs[k];
      placed = 1;
    }
  }
  for (k = 0; k < 5; k++) if (nass[k]) e->saved_reg[e->nsaved++] = regs[k];
  /* floating-point values: xmm8-xmm11 are caller-saved everywhere, so only call-free live ranges qualify.
   * Win64 treats xmm6+ as callee-saved, so those targets keep floats in memory. */
  if (e->os != OS_WINDOWS && !is_win64(e, e->m->sigs[f->sig].cc)) {
    uint32_t *flo[4], *fhi[4];
    size_t fnass[4] = {0};
    for (k = 0; k < 4; k++) { flo[k] = rch_arena_alloc(&e->m->arena, (nv + 1) * 4, 4); fhi[k] = rch_arena_alloc(&e->m->arena, (nv + 1) * 4, 4); }
    memset(done, 0, nv + 1);
    for (;;) {
      uint32_t best = 0, v;
      uint64_t bw = 1;
      int placed = 0;
      for (v = 0; v < nv; v++) {
        unsigned t = f->vtype[v];
        if (done[v] || (t != RCH_F32 && t != RCH_F64) || w[v] <= bw || lo[v] > hi[v]) continue;
        bw = w[v]; best = v + 1;
      }
      if (!best) break;
      v = best - 1;
      done[v] = 1;
      if (clob[hi[v]] != clob[lo[v]]) continue;
      for (k = 0; k < 4 && !placed; k++) {
        size_t z;
        int clash = 0;
        for (z = 0; z < fnass[k]; z++) if (lo[v] <= fhi[k][z] && hi[v] >= flo[k][z]) { clash = 1; break; }
        if (clash) continue;
        flo[k][fnass[k]] = lo[v]; fhi[k][fnass[k]++] = hi[v];
        e->fvreg[v] = (int8_t)(8 + k);
        placed = 1;
      }
    }
  }
}


static void emit_func(em *e, rch_func *f) {
  static const int gp[6] = {RDI, RSI, RDX, RCX, R8, R9};
  const rch_sigdef *sg = &e->m->sigs[f->sig];
  size_t start, bi, maxn = 0, q;
  int64_t cur;
  uint32_t k, ng = 0, nx = 0, ns = 0;
  int32_t frame;
  e->f = f;
  e->nfix = e->ndiv = e->nal = 0;
  e->last_loc = 0;
  e->block_off = rch_arena_alloc(&e->m->arena, f->nblocks * sizeof(size_t), 8);
  e->slot_off = rch_arena_alloc(&e->m->arena, (f->nslots + 1) * sizeof(int32_t), 4);
  for (bi = 0; bi < f->nblocks; bi++) {
    const rch_block *b = f->blocks[bi];
    f->blocks[bi]->scratch = (uint32_t)bi;
    for (q = 0; q < b->nins; q++) {
      const rch_ins *in = &b->ins[q];
      uint32_t z;
      for (z = 0; z < in->nedges; z++) if (in->edges[z].nargs > maxn) maxn = in->edges[z].nargs;
    }
  }
  e->isconst = rch_arena_alloc(&e->m->arena, f->nvals + 1, 1);
  e->ival = rch_arena_alloc(&e->m->arena, (f->nvals + 1) * 8, 8);
  memset(e->isconst, 0, f->nvals + 1);
  for (bi = 0; bi < f->nblocks; bi++) {
    const rch_block *b = f->blocks[bi];
    for (q = 0; q < b->nins; q++) {
      const rch_ins *in = &b->ins[q];
      if (in->op == RCH_OP_ICONST && in->res != RCH_NOVAL && f->vtype[in->res] != RCH_F32 && f->vtype[in->res] != RCH_F64) {
        e->isconst[in->res] = 1;
        e->ival[in->res] = rch_ins_imm64(in);
      }
    }
  }
  pick_regs(e, f);
  if (is_win64(e, sg->cc)) { /* rsi and rdi are callee-saved on Win64 but serve as rep movs/stos operands here */
    bool uses = false;
    for (bi = 0; bi < f->nblocks && !uses; bi++)
      for (q = 0; q < f->blocks[bi]->nins; q++)
        if (f->blocks[bi]->ins[q].op == RCH_OP_MEMCPY || f->blocks[bi]->ins[q].op == RCH_OP_MEMMOVE || f->blocks[bi]->ins[q].op == RCH_OP_MEMSET) { uses = true; break; }
    if (uses) { e->saved_reg[e->nsaved++] = RSI; e->saved_reg[e->nsaved++] = RDI; }
  }
  e->vbase = 8 * e->nsaved;
  for (k = 0; (int)k < e->nsaved; k++) e->saved_off[k] = -8 * ((int32_t)k + 1);
  e->vslot = rch_arena_alloc(&e->m->arena, (f->nvals + 1) * 4, 4);
  cur = e->vbase + 8 * (int64_t)rch_assign_frame_slots(e->m, f, e->isconst, e->vreg, e->fvreg, e->vslot);
  if (getenv("RCH_DBG")) fprintf(stderr, "func %u nvals %u vslots %lld maxn %u slots %u\n", (unsigned)f->index, (unsigned)f->nvals, (long long)((cur - e->vbase) / 8), (unsigned)maxn, (unsigned)f->nslots);
  { uint8_t *suse = rch_slots_in_use(e->m, f);
  for (q = 0; q < f->nslots; q++) {
    uint32_t al;
    if (!suse[q]) { e->slot_off[q] = 0; continue; }
    al = f->slots[q].align ? f->slots[q].align : 1;
    if (al > 16) {
      rch_diag_add(e->dl, "E0003", RCH_SEV_ERROR, (int32_t)f->index, -1, -1, "stack slot alignment above 16 is not supported");
      e->fail = true;
      return;
    }
    cur += (int64_t)f->slots[q].size;
    cur = (cur + al - 1) / al * al;
    e->slot_off[q] = (int32_t)-cur;
  }
  }
  cur += 8 * (int64_t)maxn;
  e->scratch_off = (int32_t)-(cur - 8 * (int64_t)maxn + 8);
  frame = (int32_t)((cur + 15) & ~15);
  if (cur > 0x3fffffff) { e->fail = true; return; }

  while (e->code->len % 16) u8(e, 0x90);
  start = e->code->len;
  { /* attribute the prologue to the function's first source line */
    size_t zb, zq;
    for (zb = 0; zb < f->nblocks && !e->last_loc; zb++)
      for (zq = 0; zq < f->blocks[zb]->nins; zq++) {
        uint32_t lc = f->blocks[zb]->ins[zq].loc;
        if (lc && lc < e->m->nlocs) {
          lrow row;
          row.off = start; row.loc = lc;
          RCH_PUSH(&e->m->arena, e->lines, e->nlines, e->caplines, row);
          e->last_loc = lc;
          break;
        }
      }
  }
  {
    finfo *fi = &e->fi[f->index];
    int32_t nsub = frame - 8 * e->nsaved;
    memset(fi, 0, sizeof *fi);
    fi->start = (uint32_t)start;
    u8(e, 0x55);
    fi->off[fi->nops] = (uint32_t)(e->code->len - start); fi->reg[fi->nops++] = RBP | 0x80; /* push rbp */
    u8(e, 0x48); u8(e, 0x89); u8(e, 0xe5);
    fi->off[fi->nops] = (uint32_t)(e->code->len - start); fi->reg[fi->nops++] = 0xff;        /* set frame pointer */
    for (k = 0; (int)k < e->nsaved; k++) {
      int r = e->saved_reg[k];
      if (r >= 8) u8(e, 0x41);
      u8(e, 0x50u + (unsigned)(r & 7));
      fi->off[fi->nops] = (uint32_t)(e->code->len - start); fi->reg[fi->nops++] = (uint8_t)r | 0x80;
    }
    if (nsub) {
      rex(e, 1, 0, RSP); u8(e, 0x81); u8(e, 0xec); u32(e, (uint32_t)nsub);
      fi->alloc = (uint32_t)nsub;
      fi->off[fi->nops] = (uint32_t)(e->code->len - start); fi->reg[fi->nops++] = 0xfe;      /* allocate */
    }
    fi->prolog = (uint32_t)(e->code->len - start);
    /* touch the new pages from the top down so that guard pages are hit in order */
    for (k = 4096; (int32_t)k < nsub; k += 4096) {
      op_m(e, 0, 1, 0x83, 1, 1, RSP, nsub - (int32_t)k); u8(e, 0);
    }
  }
  e->pro_end[f->index] = e->code->len;
  e->fn_nsaved[f->index] = (uint8_t)e->nsaved;
  for (k = 0; (int)k < e->nsaved; k++) { e->fn_saved[f->index][k] = (int8_t)e->saved_reg[k]; e->fn_saved_off[f->index][k] = e->saved_off[k]; }
  if (f->nblocks) {
    const rch_block *eb = f->blocks[0];
    bool win = is_win64(e, sg->cc);
    static const int gpw[4] = {RCX, RDX, R8, R9};
    if (win) { /* functions that read their argument area expect the register arguments in the home slots */
      bool ua = false;
      for (bi = 0; bi < f->nblocks && !ua; bi++)
        for (q = 0; q < f->blocks[bi]->nins; q++) if (f->blocks[bi]->ins[q].op == RCH_OP_ARGAREA) { ua = true; break; }
      if (ua) for (k = 0; k < 4; k++) st_mem(e, RBP, 16 + 8 * (int32_t)k, gpw[k], 8);
    }
    for (k = 0; k < eb->nargs; k++) {
      unsigned t = f->vtype[eb->argv[k]];
      int32_t off = voff(e, eb->argv[k]);
      bool fl = t == RCH_F32 || t == RCH_F64;
      int reg = -1, xr = -1;
      if (win) { if (k < 4) { if (fl) xr = (int)k; else reg = gpw[k]; } }
      else if (fl) { if (nx < 8) xr = (int)nx++; }
      else if (ng < 6 && !(sg->params[k] & RCH_PARAM_STACK)) reg = gp[ng++];
      if (xr >= 0 && e->fvreg[eb->argv[k]] >= 0) op_r(e, 0, 0, 0x0f28, 2, e->fvreg[eb->argv[k]], xr);
      else if (xr >= 0) op_m(e, t == RCH_F32 ? 0xf3 : 0xf2, 0, 0x0f11, 2, xr, RBP, off);
      else if (reg >= 0) {
        if (e->vreg[eb->argv[k]] >= 0) alu(e, 0x89, e->vreg[eb->argv[k]], reg);
        else st_mem(e, RBP, off, reg, tbytes(t));
      } else {
        op_m(e, 0, 1, 0x8b, 1, RAX, RBP, 16 + 8 * (win ? (int32_t)k : (int32_t)ns++));
        stq(e, eb->argv[k], RAX);
      }
    }
  }
  (void)sg;
  for (bi = 0; bi < f->nblocks; bi++) {
    const rch_block *b = f->blocks[bi];
    e->block_off[bi] = e->code->len;
    e->fuse_ok = false;
    for (q = 0; q < b->nins && !e->fail; q++) {
      uint32_t lc = b->ins[q].loc;
      if (lc && lc != e->last_loc && lc < e->m->nlocs) {
        lrow row;
        row.off = e->code->len; row.loc = lc;
        RCH_PUSH(&e->m->arena, e->lines, e->nlines, e->caplines, row);
        e->last_loc = lc;
      }
      lower_ins(e, &b->ins[q], (uint32_t)bi, (uint32_t)f->nblocks);
    }
    if (e->fail) return;
  }
  for (q = 0; q < e->nfix; q++)
    rch_buf_patch32(e->code, e->fixes[q].pos, (uint32_t)(e->block_off[e->fixes[q].target] - (e->fixes[q].pos + 4)));
  if (e->ndiv) {
    for (q = 0; q < e->ndiv; q++) rch_buf_patch32(e->code, e->div_fix[q], (uint32_t)(e->code->len - (e->div_fix[q] + 4)));
    mov_ri(e, RAX, RCH_TRAP_DIV); u8(e, 0x0f); u8(e, 0x0b);
  }
  if (e->nal) {
    for (q = 0; q < e->nal; q++) rch_buf_patch32(e->code, e->al_fix[q], (uint32_t)(e->code->len - (e->al_fix[q] + 4)));
    mov_ri(e, RAX, RCH_TRAP_UNALIGNED); u8(e, 0x0f); u8(e, 0x0b);
  }
  {
    obj_sym *s = &e->o->syms[e->fsym[f->index]];
    s->sec = e->text_sec;
    s->value = start;
    s->size = e->code->len - start;
  }
}


/* .eh_frame: one CIE and one FDE per function (rbp-based frames only). */
static void emit_ehframe(em *e) {
  int32_t sec = rch_obj_add_section(e->o, ".eh_frame", SEC_EHFRAME, SECF_READ | SECF_ALLOC, 8);
  rch_buf *b = &e->o->secs[sec].data;
  size_t cie = b->len, i, at, end;
  static const uint8_t cie_body[] = {1, 'z', 'R', 0, 1, 0x78, 16, 1, 0x1b, 0x0c, 7, 8, 0x90, 1};
  rch_buf_u32(b, 0);
  rch_buf_u32(b, 0);
  rch_buf_put(b, cie_body, sizeof cie_body);
  while ((b->len - cie) % 8) rch_buf_u8(b, 0);
  rch_buf_patch32(b, cie, (uint32_t)(b->len - cie - 4));
  for (i = 0; i < e->m->nfuncs; i++) {
    const obj_sym *s = &e->o->syms[e->fsym[i]];
    static const uint8_t cfi[] = {0x41, 0x0e, 0x10, 0x86, 0x02, 0x43, 0x0d, 0x06};

    uint32_t z;
    if (s->sec != e->text_sec || !s->size) continue;
    at = b->len;
    rch_buf_u32(b, 0);
    rch_buf_u32(b, (uint32_t)(at + 4 - cie));
    rch_buf_u32(b, 0);
    rch_obj_add_reloc(e->o, sec, b->len - 4, RELOC_PC32, e->fsym[i], 0);
    rch_buf_u32(b, (uint32_t)s->size);
    rch_buf_u8(b, 0);
    rch_buf_put(b, cfi, sizeof cfi);
    if (e->fn_nsaved[i]) {
      rch_buf_u8(b, 0x04); /* DW_CFA_advance_loc4: to the end of the prologue (after `mov rbp, rsp`) */
      rch_buf_u32(b, (uint32_t)(e->pro_end[i] - s->value - 4));
      for (z = 0; z < e->fn_nsaved[i]; z++) {
        int r = e->fn_saved[i][z], dwr = r == RBX ? 3 : r == RSI ? 4 : r == RDI ? 5 : r;
        rch_buf_u8(b, 0x80u | (unsigned)dwr);
        rch_buf_u8(b, (uint32_t)((-e->fn_saved_off[i][z] + 16) / 8));
      }
    }
    while ((b->len - at) % 8) rch_buf_u8(b, 0);
    end = b->len;
    rch_buf_patch32(b, at, (uint32_t)(end - at - 4));
  }
}


/* Windows x64 unwind data: one RUNTIME_FUNCTION per function in .pdata and an
 * UNWIND_INFO (frame register rbp, codes in reverse prologue order) in .xdata. */
static void emit_pdata(em *e) {
  int32_t sp, sx;
  rch_buf *pd, *xd;
  size_t i;
  if (e->os != OS_WINDOWS) return;
  sp = rch_obj_add_section(e->o, ".pdata", SEC_PDATA, SECF_READ | SECF_ALLOC, 4);
  sx = rch_obj_add_section(e->o, ".xdata", SEC_XDATA, SECF_READ | SECF_ALLOC, 4);
  pd = &e->o->secs[sp].data;
  xd = &e->o->secs[sx].data;
  for (i = 0; i < e->m->nfuncs; i++) {
    const obj_sym *s = &e->o->syms[e->fsym[i]];
    const finfo *fi = &e->fi[i];
    uint8_t codes[64][2];
    unsigned nc = 0, z;
    char nm[32];
    int32_t xs;
    size_t xoff;
    if (s->sec != e->text_sec || !s->size) continue;
    for (z = fi->nops; z-- > 0;) {
      uint8_t r = fi->reg[z];
      uint32_t o = fi->off[z] ;
      /* fi->off[] already holds the end of each prologue instruction */
      uint32_t endo = fi->off[z];
      (void)o;
      if (r == 0xff) { codes[nc][0] = (uint8_t)endo; codes[nc++][1] = 3; }
      else if (r == 0xfe) {
        uint32_t a = fi->alloc;
        if (a <= 128) { codes[nc][0] = (uint8_t)endo; codes[nc++][1] = (uint8_t)(2 | (((a / 8) - 1) << 4)); }
        else if (a / 8 <= 0xffff) {
          codes[nc][0] = (uint8_t)endo; codes[nc++][1] = 1;
          codes[nc][0] = (uint8_t)((a / 8) & 0xff); codes[nc++][1] = (uint8_t)((a / 8) >> 8);
        } else {
          codes[nc][0] = (uint8_t)endo; codes[nc++][1] = (uint8_t)(1 | (1 << 4));
          codes[nc][0] = (uint8_t)(a & 0xff); codes[nc++][1] = (uint8_t)((a >> 8) & 0xff);
          codes[nc][0] = (uint8_t)((a >> 16) & 0xff); codes[nc++][1] = (uint8_t)(a >> 24);
        }
      } else { codes[nc][0] = (uint8_t)endo; codes[nc++][1] = (uint8_t)(0 | ((r & 0x0f) << 4)); }
    }
    xoff = xd->len;
    rch_buf_u8(xd, 1);                       /* version 1, no flags */
    rch_buf_u8(xd, (uint8_t)fi->prolog);
    rch_buf_u8(xd, (uint8_t)nc);
    rch_buf_u8(xd, (uint8_t)(RBP | 0));      /* frame register rbp, offset 0 */
    for (z = 0; z < nc; z++) { rch_buf_u8(xd, codes[z][0]); rch_buf_u8(xd, codes[z][1]); }
    if (nc & 1) rch_buf_u16(xd, 0);
    snprintf(nm, sizeof nm, "$unwind$%zu", i);
    xs = rch_obj_add_symbol(e->o, nm, sx, xoff, 0, BIND_LOCAL, SYM_DATA, 0);
    rch_buf_u32(pd, 0); rch_obj_add_reloc(e->o, sp, pd->len - 4, RELOC_ADDR32NB, e->fsym[i], 0);
    rch_buf_u32(pd, (uint32_t)s->size); rch_obj_add_reloc(e->o, sp, pd->len - 4, RELOC_ADDR32NB, e->fsym[i], (int64_t)s->size);
    rch_buf_u32(pd, 0); rch_obj_add_reloc(e->o, sp, pd->len - 4, RELOC_ADDR32NB, xs, 0);
  }
}

/* ------------------------------------------------------------- module */

rch_status rch_x86_64_emit(rch_module *m, int os, unsigned options, rch_obj **out, rch_diag_list *dl) {
  em E, *e = &E;
  rch_obj *o;
  size_t i;
  memset(e, 0, sizeof *e);
  o = rch_obj_new(m->host, ARCH_X86_64, os);
  if (!o) return RCH_ERR_NOMEM;
  e->m = m; e->o = o; e->dl = dl; e->os = os;
  e->text_sec = rch_obj_add_section(o, ".text", SEC_TEXT, SECF_READ | SECF_EXEC | SECF_ALLOC, 16);
  e->fsym = rch_arena_alloc(&m->arena, (m->nfuncs + 1) * sizeof(int32_t), 4);
  e->gsym = rch_arena_alloc(&m->arena, (m->nglobals + 1) * sizeof(int32_t), 4);
  e->fi = rch_arena_alloc(&m->arena, (m->nfuncs + 1) * sizeof(finfo), 8);
  e->pro_end = rch_arena_alloc(&m->arena, (m->nfuncs + 1) * sizeof(size_t), 8);
  e->fn_nsaved = rch_arena_alloc(&m->arena, m->nfuncs + 1, 1);
  e->fn_saved = rch_arena_alloc(&m->arena, (m->nfuncs + 1) * 8, 1);
  e->fn_saved_off = rch_arena_alloc(&m->arena, (m->nfuncs + 1) * 8 * 4, 4);

  {
    rch_status gs = rch_emit_globals(m, o, os, e->fsym, e->gsym, dl);
    if (gs != RCH_OK) return gs;
  }
  e->code = &o->secs[e->text_sec].data; /* sections are all created: the array no longer moves */
  for (i = 0; i < m->nfuncs; i++) {
    rch_func *f = m->funcs[i];
    if (!f->nblocks || f->link == RCH_LINK_EXTERN_DECL) continue;
    emit_func(e, f);
    if (e->fail) { rch_v1_obj_free(o); return RCH_ERR_SELECT; }
  }
  if (!(options & RCH_OPT_NO_UNWIND)) { if (os == OS_WINDOWS) emit_pdata(e); else if (os == OS_LINUX) emit_ehframe(e); }
  if (os != OS_MACOS && !(options & RCH_OPT_NO_DEBUG)) rch_emit_dwarf(e->m, e->o, e->os, e->text_sec, e->fsym, e->lines, e->nlines, e->code->len);
  if (os == OS_LINUX) rch_obj_add_section(o, ".note.GNU-stack", SEC_NOTE_STACK, 0, 1);
  *out = o;
  return RCH_OK;
}
