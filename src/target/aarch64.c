/* aarch64.c - AArch64 backend (AAPCS64, ELF).
 *
 * Same strategy as the baseline x86-64 selector: every IR value owns an 8-byte
 * frame slot (addressed off x29), each instruction loads its operands into
 * scratch registers x9..x15, computes in 64 bits and stores the result with the
 * value's width. Loads always extend to 64 bits, so the upper bits of a slot
 * never matter. Integer constants are rematerialised instead of stored.
 *
 * Frame: [x29+0] saved x29, [x29+8] saved x30, then the value slots, the
 * stack slots and the parallel-move scratch area. x29 == sp after the prologue.
 */
#include <stdio.h>
#include "target.h"

enum { X0 = 0, X9 = 9, X10 = 10, X11 = 11, X12 = 12, X13 = 13, X16 = 16, X19 = 19, FP = 29, LR = 30, SPR = 31, XZR = 31 };
enum { C_EQ = 0, C_NE = 1, C_HS = 2, C_LO = 3, C_MI = 4, C_VS = 6, C_HI = 8, C_LS = 9, C_GE = 10, C_LT = 11, C_GT = 12, C_LE = 13 };
enum { EXT_Z = 0, EXT_S = 1 };

typedef struct fix { size_t pos; uint32_t target; } fix;

typedef struct em {
  rch_arena scratch;
  rch_module *m;
  rch_obj *o;
  rch_diag_list *dl;
  rch_buf *code;
  int32_t text_sec;
  const rch_func *f;
  int32_t *fsym, *gsym;
  bool fail;
  size_t *block_off;
  fix *fixes;
  size_t nfix, capfix;
  int32_t scratch_off;
  int32_t frame;
  bool fuse_ok;
  int fuse_cc;
  uint32_t fuse_res;
  int32_t *slot_off;
  lrow *lines;
  size_t nlines, caplines;
  uint32_t last_loc;
  uint8_t *isconst;
  uint64_t *ival;
  size_t *fn_p1, *fn_p2, *fn_p3;
  int32_t *fn_frame, *fn_saveoff;
  uint32_t *fn_mask;
  uint32_t *vslot;
  int8_t *vreg;        /* value -> callee-saved x19+k, or -1 */
  int8_t *fvreg;       /* floating-point value -> callee-saved d8+k, or -1 */
  bool apple;          /* Apple arm64 ABI: stack arguments keep their natural size, variadic arguments live on the stack */
  uint32_t fsaved_mask;
  uint32_t *fn_fmask;
  uint32_t saved_mask; /* callee-saved registers this function uses */
  int32_t save_off;
} em;

/* ---------------------------------------------------------------- encoder */

static void w32(em *e, uint32_t v) { rch_buf_u32(e->code, v); }
static unsigned tbytes(unsigned t) { return rch_type_bytes(t); }

static void patch19(em *e, size_t pos, size_t target) {
  int64_t d = ((int64_t)target - (int64_t)pos) / 4;
  uint32_t w;
  if (d < -(1 << 18) || d >= (1 << 18)) { e->fail = true; return; }
  memcpy(&w, e->code->data + pos, 4);
  w |= ((uint32_t)d & 0x7ffffu) << 5;
  rch_buf_patch32(e->code, pos, w);
}
static void here19(em *e, size_t pos) { patch19(e, pos, e->code->len); }

static size_t bcond(em *e, int cc) { size_t p = e->code->len; w32(e, 0x54000000u | (unsigned)cc); return p; }
static size_t cbz_(em *e, int r, bool nz) { size_t p = e->code->len; w32(e, (nz ? 0xb5000000u : 0xb4000000u) | (unsigned)r); return p; }

static void movk_seq(em *e, int rd, uint64_t v) {
  int h, first = 1, zc = 0, oc = 0;
  for (h = 0; h < 4; h++) {
    if (((v >> (16 * h)) & 0xffff) != 0) zc++;
    if (((v >> (16 * h)) & 0xffff) != 0xffff) oc++;
  }
  if (oc < zc) { /* start from all ones: movn, then movk for the halves that are not 0xffff */
    for (h = 0; h < 4; h++) {
      uint32_t part = (uint32_t)((v >> (16 * h)) & 0xffff);
      if (part == 0xffff) continue;
      if (first) w32(e, 0x92800000u | (unsigned)h << 21 | (~part & 0xffffu) << 5 | (unsigned)rd);
      else w32(e, 0xf2800000u | (unsigned)h << 21 | part << 5 | (unsigned)rd);
      first = 0;
    }
    if (first) w32(e, 0x92800000u | (unsigned)rd); /* all ones */
    return;
  }
  for (h = 0; h < 4; h++) {
    uint32_t part = (uint32_t)((v >> (16 * h)) & 0xffff);
    if (part == 0) continue;
    w32(e, (first ? 0xd2800000u : 0xf2800000u) | (unsigned)h << 21 | part << 5 | (unsigned)rd);
    first = 0;
  }
  if (first) w32(e, 0xd2800000u | (unsigned)rd); /* zero */
}
static void mov_ri(em *e, int rd, uint64_t v) { movk_seq(e, rd, v); }

/* extended-register add/sub so that register 31 means sp */
static void addx(em *e, int rd, int rn, int rm) { w32(e, 0x8b206000u | (unsigned)rm << 16 | (unsigned)rn << 5 | (unsigned)rd); }
static void subx(em *e, int rd, int rn, int rm) { w32(e, 0xcb206000u | (unsigned)rm << 16 | (unsigned)rn << 5 | (unsigned)rd); }

static void add_imm(em *e, int rd, int rn, int64_t v) { /* rd = rn + v, any v */
  if (v >= 0 && v < 4096) w32(e, 0x91000000u | (unsigned)v << 10 | (unsigned)rn << 5 | (unsigned)rd);
  else if (v < 0 && v > -4096) w32(e, 0xd1000000u | (unsigned)(-v) << 10 | (unsigned)rn << 5 | (unsigned)rd);
  else { mov_ri(e, X16, (uint64_t)v); addx(e, rd, rn, X16); }
}
static void sub_sp(em *e, uint32_t v) {
  if (v < 4096) w32(e, 0xd1000000u | v << 10 | (unsigned)SPR << 5 | SPR);
  else { mov_ri(e, X16, v); subx(e, SPR, SPR, X16); }
}
static void add_sp(em *e, uint32_t v) {
  if (v < 4096) w32(e, 0x91000000u | v << 10 | (unsigned)SPR << 5 | SPR);
  else { mov_ri(e, X16, v); addx(e, SPR, SPR, X16); }
}

static void alu_rrr(em *e, uint32_t op, int rd, int rn, int rm) { w32(e, op | (unsigned)rm << 16 | (unsigned)rn << 5 | (unsigned)rd); }
#define A_ADD 0x8b000000u
#define A_SUB 0xcb000000u
#define A_AND 0x8a000000u
#define A_ORR 0xaa000000u
#define A_EOR 0xca000000u
#define A_SUBS 0xeb000000u
#define A_ADDS 0xab000000u
#define A_MUL 0x9b007c00u
#define A_UDIV 0x9ac00800u
#define A_SDIV 0x9ac00c00u
#define A_LSLV 0x9ac02000u
#define A_LSRV 0x9ac02400u
#define A_ASRV 0x9ac02800u
#define A_UMULH 0x9bc07c00u
#define A_SMULH 0x9b407c00u

static void mov_rr(em *e, int rd, int rn) { if (rd != rn) alu_rrr(e, A_ORR, rd, XZR, rn); }
static void cmp_rr(em *e, int rn, int rm) { alu_rrr(e, A_SUBS, XZR, rn, rm); }
static void cmp0(em *e, int rn) { w32(e, 0xf1000000u | (unsigned)rn << 5 | XZR); }
static void cset(em *e, int rd, int cc) { w32(e, 0x9a9f07e0u | (unsigned)(cc ^ 1) << 12 | (unsigned)rd); }
static void csel(em *e, int rd, int rn, int rm, int cc) { w32(e, 0x9a800000u | (unsigned)rm << 16 | (unsigned)cc << 12 | (unsigned)rn << 5 | (unsigned)rd); }
static void msub(em *e, int rd, int rn, int rm, int ra) { w32(e, 0x9b008000u | (unsigned)rm << 16 | (unsigned)ra << 10 | (unsigned)rn << 5 | (unsigned)rd); }

static void sext(em *e, int rd, int rn, unsigned bits) {
  uint32_t op = bits == 8 ? 0x93401c00u : bits == 16 ? 0x93403c00u : 0x93407c00u;
  w32(e, op | (unsigned)rn << 5 | (unsigned)rd);
}

/* load/store with an unsigned scaled offset; anything else goes through x16 */
static void memop(em *e, uint32_t base_op, unsigned size, int rt, int rn, int64_t off) {
  if (off >= 0 && off % size == 0 && off / size < 4096) { w32(e, base_op | (uint32_t)(off / size) << 10 | (unsigned)rn << 5 | (unsigned)rt); return; }
  mov_ri(e, X16, (uint64_t)off);
  addx(e, X16, rn, X16);
  w32(e, base_op | (unsigned)X16 << 5 | (unsigned)rt);
}

static void ld_mem(em *e, int rt, int rn, int64_t off, unsigned nb, int ext) {
  switch (nb) {
    case 1: memop(e, ext ? 0x39800000u : 0x39400000u, 1, rt, rn, off); break;
    case 2: memop(e, ext ? 0x79800000u : 0x79400000u, 2, rt, rn, off); break;
    case 4: memop(e, ext ? 0xb9800000u : 0xb9400000u, 4, rt, rn, off); break;
    default: memop(e, 0xf9400000u, 8, rt, rn, off); break;
  }
}
static void st_mem(em *e, int rt, int rn, int64_t off, unsigned nb) {
  switch (nb) {
    case 1: memop(e, 0x39000000u, 1, rt, rn, off); break;
    case 2: memop(e, 0x79000000u, 2, rt, rn, off); break;
    case 4: memop(e, 0xb9000000u, 4, rt, rn, off); break;
    default: memop(e, 0xf9000000u, 8, rt, rn, off); break;
  }
}

static int32_t voff(em *e, uint32_t v) { return 16 + (int32_t)(8 * e->vslot[v]); }

static uint64_t cval(em *e, uint32_t v, int ext) {
  uint64_t x = e->ival[v];
  switch (tbytes(e->f->vtype[v])) {
    case 1: return ext ? (uint64_t)(int64_t)(int8_t)x : (uint64_t)(uint8_t)x;
    case 2: return ext ? (uint64_t)(int64_t)(int16_t)x : (uint64_t)(uint16_t)x;
    case 4: return ext ? (uint64_t)(int64_t)(int32_t)x : (uint64_t)(uint32_t)x;
    default: return x;
  }
}

static void ld(em *e, int reg, uint32_t v, int ext) {
  if (e->isconst[v]) { mov_ri(e, reg, cval(e, v, ext)); return; }
  if (e->fvreg[v] >= 0) { /* raw bits of a floating-point value held in d8+k */
    int fr = 8 + e->fvreg[v];
    if (e->f->vtype[v] == RCH_F32) { w32(e, 0x1e260000u | (unsigned)fr << 5 | (unsigned)reg); if (ext) w32(e, 0x93407c00u | (unsigned)reg << 5 | (unsigned)reg); }
    else w32(e, 0x9e660000u | (unsigned)fr << 5 | (unsigned)reg);
    return;
  }
  if (e->vreg[v] >= 0) {
    int r = X19 + e->vreg[v];
    switch (tbytes(e->f->vtype[v])) {
      case 1: w32(e, (ext ? 0x93401c00u : 0x53001c00u) | (unsigned)r << 5 | (unsigned)reg); break; /* sxtb x / uxtb w */
      case 2: w32(e, (ext ? 0x93403c00u : 0x53003c00u) | (unsigned)r << 5 | (unsigned)reg); break;                /* sxth x / uxth w */
      case 4: w32(e, ext ? (0x93407c00u | (unsigned)r << 5 | (unsigned)reg) : (0x2a0003e0u | (unsigned)r << 16 | (unsigned)reg)); break; /* sxtw / mov w */
      default: mov_rr(e, reg, r); break;
    }
    return;
  }
  ld_mem(e, reg, FP, voff(e, v), tbytes(e->f->vtype[v]), ext);
}
static void st(em *e, uint32_t v, int reg) {
  if (e->fvreg[v] >= 0) {
    int fr = 8 + e->fvreg[v];
    w32(e, (e->f->vtype[v] == RCH_F32 ? 0x1e270000u : 0x9e670000u) | (unsigned)reg << 5 | (unsigned)fr);
    return;
  }
  if (e->vreg[v] >= 0) mov_rr(e, X19 + e->vreg[v], reg);
  else st_mem(e, reg, FP, voff(e, v), tbytes(e->f->vtype[v]));
}

static bool isf(unsigned t) { return t == RCH_F32 || t == RCH_F64; }
static void fmov_ff(em *e, int fd, int fn, bool s32) { if (fd != fn) w32(e, (s32 ? 0x1e204000u : 0x1e604000u) | (unsigned)fn << 5 | (unsigned)fd); }
static void ldf(em *e, int fr, uint32_t v) {
  if (e->fvreg[v] >= 0) { fmov_ff(e, fr, 8 + e->fvreg[v], e->f->vtype[v] == RCH_F32); return; }
  if (e->f->vtype[v] == RCH_F32) memop(e, 0xbd400000u, 4, fr, FP, voff(e, v)); else memop(e, 0xfd400000u, 8, fr, FP, voff(e, v));
}
static void stf(em *e, uint32_t v, int fr) {
  if (e->fvreg[v] >= 0) { fmov_ff(e, 8 + e->fvreg[v], fr, e->f->vtype[v] == RCH_F32); return; }
  if (e->f->vtype[v] == RCH_F32) memop(e, 0xbd000000u, 4, fr, FP, voff(e, v)); else memop(e, 0xfd000000u, 8, fr, FP, voff(e, v));
}

static void trap_inline(em *e, uint32_t code) { mov_ri(e, X0, code); w32(e, 0); }

/* skip the following trap when register r is non-zero */
static void trap_if_zero(em *e, int r, uint32_t code) {
  size_t p = cbz_(e, r, true);
  trap_inline(e, code);
  here19(e, p);
}

static void push_fix(em *e, size_t pos, uint32_t target) {
  fix f;
  f.pos = pos; f.target = target;
  RCH_PUSH(&e->m->arena, e->fixes, e->nfix, e->capfix, f);
}
static void jmp_block(em *e, uint32_t target) { push_fix(e, e->code->len, target); w32(e, 0x14000000u); }

/* ----------------------------------------------------------- symbols */

static int32_t objsym(em *e, uint32_t s) { return (s & RCH_SYM_FUNC_BIT) ? e->fsym[s & ~RCH_SYM_FUNC_BIT] : e->gsym[s]; }

static void sym_addr(em *e, int reg, uint32_t s) {
  bool loc = rch_is_local_sym(e->m, s);
  w32(e, 0x90000000u | (unsigned)reg);
  rch_obj_add_reloc(e->o, e->text_sec, e->code->len - 4, loc ? RELOC_PAGE21 : RELOC_GOT_PAGE21, objsym(e, s), 0);
  if (loc) w32(e, 0x91000000u | (unsigned)reg << 5 | (unsigned)reg);
  else w32(e, 0xf9400000u | (unsigned)reg << 5 | (unsigned)reg);
  rch_obj_add_reloc(e->o, e->text_sec, e->code->len - 4, loc ? RELOC_PAGEOFF12 : RELOC_GOT_LO12, objsym(e, s), 0);
}

/* ------------------------------------------------------ block arguments */

typedef struct { bool isc; int reg; int freg; int32_t off; uint64_t imm; } vloc; /* constant, x register, d register (freg >= 0) or frame slot */
static bool vloc_eq(vloc a, vloc b) {
  if (a.isc || b.isc) return false;
  if (a.freg >= 0 || b.freg >= 0) return a.freg == b.freg;
  if (a.reg >= 0 || b.reg >= 0) return a.reg == b.reg;
  return a.off == b.off;
}
static vloc vloc_of(em *e, uint32_t v) {
  vloc l;
  l.isc = e->isconst[v]; l.imm = l.isc ? cval(e, v, 0) : 0; l.off = voff(e, v);
  l.reg = !l.isc && e->vreg[v] >= 0 ? X19 + e->vreg[v] : -1;
  l.freg = e->fvreg[v] >= 0 ? 8 + e->fvreg[v] : -1;
  return l;
}

static void vloc_move(em *e, vloc d, vloc s) {
  int t = d.reg >= 0 ? d.reg : X9;
  if (vloc_eq(d, s)) return;
  if (d.freg >= 0 || s.freg >= 0) { /* floating-point register involved: 64-bit raw moves */
    if (d.freg >= 0 && s.freg >= 0) w32(e, 0x1e604000u | (unsigned)s.freg << 5 | (unsigned)d.freg);
    else if (d.freg >= 0) {
      if (s.reg >= 0) w32(e, 0x9e670000u | (unsigned)s.reg << 5 | (unsigned)d.freg);
      else memop(e, 0xfd400000u, 8, d.freg, FP, s.off);
    } else {
      if (d.reg >= 0) w32(e, 0x9e660000u | (unsigned)s.freg << 5 | (unsigned)d.reg);
      else memop(e, 0xfd000000u, 8, s.freg, FP, d.off);
    }
    return;
  }
  if (s.isc) mov_ri(e, t, s.imm);
  else if (s.reg >= 0) mov_rr(e, t, s.reg);
  else memop(e, 0xf9400000u, 8, t, FP, s.off);
  if (d.reg < 0) memop(e, 0xf9000000u, 8, t, FP, d.off);
}

static void edge_moves(em *e, const rch_edge *ed) {
  uint32_t k, n = ed->nargs, left = 0;
  vloc src[64], dst[64];
  uint8_t pend[64];
  if (!n) return;
  if (n > 64) {
    for (k = 0; k < n; k++) {
      vloc s, d;
      s = vloc_of(e, ed->args[k]);
      d.isc = false; d.reg = -1; d.freg = -1; d.imm = 0; d.off = e->scratch_off + (int32_t)(8 * k);
      vloc_move(e, d, s);
    }
    for (k = 0; k < n; k++) {
      vloc s, d;
      s.isc = false; s.reg = -1; s.freg = -1; s.imm = 0; s.off = e->scratch_off + (int32_t)(8 * k);
      d = vloc_of(e, ed->to->argv[k]);
      vloc_move(e, d, s);
    }
    return;
  }
  for (k = 0; k < n; k++) {
    uint32_t a = ed->args[k], d = ed->to->argv[k];
    src[k] = vloc_of(e, a);
    dst[k] = vloc_of(e, d);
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
      vloc tmp;
      uint32_t z;
      for (k = 0; k < n && !pend[k]; k++) {}
      tmp.isc = false; tmp.reg = -1; tmp.freg = -1; tmp.imm = 0; tmp.off = e->scratch_off;
      vloc_move(e, tmp, dst[k]);
      for (z = 0; z < n; z++) if (pend[z] && vloc_eq(src[z], dst[k])) src[z] = tmp;
    }
  }
}

/* ------------------------------------------------------------ floats */

/* canonicalise a NaN in d0/s0 */
static void canon_f(em *e, unsigned t) {
  size_t p;
  w32(e, t == RCH_F32 ? 0x1e202000u : 0x1e602000u); /* fcmp s0/d0, s0/d0 */
  p = bcond(e, 7);                                  /* b.vc: ordered */
  if (t == RCH_F32) { mov_ri(e, X9, 0x7fc00000u); w32(e, 0x1e270120u); }                 /* fmov s0, w9 */
  else { mov_ri(e, X9, 0x7ff8000000000000ull); w32(e, 0x9e670120u); }                    /* fmov d0, x9 */
  here19(e, p);
}

static void f2i(em *e, const rch_ins *in, bool sgn) {
  unsigned n = rch_type_bits(in->type);
  bool s32 = e->f->vtype[in->a] == RCH_F32;
  ldf(e, 0, in->a);
  if (sgn) w32(e, (s32 ? 0x9e380000u : 0x9e780000u)); else w32(e, (s32 ? 0x9e390000u : 0x9e790000u)); /* fcvtz[su] x0.. */
  /* the encodings above write x0: move to x9 */
  mov_rr(e, X9, X0);
  if (n < 64) {
    if (sgn) {
      uint64_t mx = ((uint64_t)1 << (n - 1)) - 1, mn = (uint64_t)0 - ((uint64_t)1 << (n - 1));
      mov_ri(e, X10, mx); cmp_rr(e, X9, X10); csel(e, X9, X9, X10, C_LT);
      mov_ri(e, X10, mn); cmp_rr(e, X9, X10); csel(e, X9, X9, X10, C_GT);
    } else {
      uint64_t mx = ((uint64_t)1 << n) - 1;
      mov_ri(e, X10, mx); cmp_rr(e, X9, X10); csel(e, X9, X9, X10, C_LO);
    }
  }
  st(e, in->res, X9);
}

static void i2f(em *e, const rch_ins *in, bool sgn) {
  bool d = in->type == RCH_F64;
  ld(e, X9, in->a, sgn ? EXT_S : EXT_Z);
  w32(e, (sgn ? (d ? 0x9e620120u : 0x9e220120u) : (d ? 0x9e630120u : 0x9e230120u))); /* scvtf/ucvtf d0/s0, x9 */
  stf(e, in->res, 0);
}

/* ------------------------------------------------------- overflow ops */

static void lower_ovf(em *e, const rch_ins *in) {
  unsigned bits = rch_type_bits(in->type), op = in->op;
  bool sgn = op == RCH_OP_SADD_OVF || op == RCH_OP_SSUB_OVF || op == RCH_OP_SMUL_OVF;
  ld(e, X9, in->a, sgn ? EXT_S : EXT_Z);
  ld(e, X10, in->b, sgn ? EXT_S : EXT_Z);
  if (bits == 64) {
    switch (op) {
      case RCH_OP_UADD_OVF: alu_rrr(e, A_ADDS, X9, X9, X10); cset(e, X9, C_HS); break;
      case RCH_OP_USUB_OVF: alu_rrr(e, A_SUBS, X9, X9, X10); cset(e, X9, C_LO); break;
      case RCH_OP_SADD_OVF: alu_rrr(e, A_ADDS, X9, X9, X10); cset(e, X9, C_VS); break;
      case RCH_OP_SSUB_OVF: alu_rrr(e, A_SUBS, X9, X9, X10); cset(e, X9, C_VS); break;
      case RCH_OP_UMUL_OVF: alu_rrr(e, A_UMULH, X11, X9, X10); cmp0(e, X11); cset(e, X9, C_NE); break;
      default:
        alu_rrr(e, A_MUL, X11, X9, X10);
        alu_rrr(e, A_SMULH, X12, X9, X10);
        w32(e, 0x937ffc00u | (unsigned)X11 << 5 | (unsigned)X11); /* asr x11, x11, #63 */
        cmp_rr(e, X12, X11); cset(e, X9, C_NE);
        break;
    }
  } else {
    switch (op) {
      case RCH_OP_UADD_OVF: case RCH_OP_SADD_OVF: alu_rrr(e, A_ADD, X9, X9, X10); break;
      case RCH_OP_USUB_OVF: case RCH_OP_SSUB_OVF: alu_rrr(e, A_SUB, X9, X9, X10); break;
      default: alu_rrr(e, A_MUL, X9, X9, X10); break;
    }
    if (sgn) { sext(e, X11, X9, bits); cmp_rr(e, X9, X11); cset(e, X9, C_NE); }
    else { mov_ri(e, X11, ((uint64_t)1 << bits) - 1); cmp_rr(e, X9, X11); cset(e, X9, C_HI); }
  }
  st(e, in->res, X9);
}

static int cmp_cc(unsigned op) {
  switch (op) {
    case RCH_OP_EQ: return C_EQ;
    case RCH_OP_NE: return C_NE;
    case RCH_OP_ULT: return C_LO;
    case RCH_OP_ULE: return C_LS;
    case RCH_OP_SLT: return C_LT;
    default: return C_LE;
  }
}

/* exclusive/acquire/release memory forms by access size */
static uint32_t sz_op(unsigned nb, uint32_t b, uint32_t h, uint32_t w, uint32_t x) { return nb == 1 ? b : nb == 2 ? h : nb == 4 ? w : x; }

static void align_check(em *e, int rn, unsigned nb) {
  size_t p;
  unsigned k = nb == 2 ? 1 : nb == 4 ? 2 : 3;
  if (nb <= 1) return;
  w32(e, 0xf2400000u | (k - 1) << 10 | (unsigned)rn << 5 | XZR); /* tst rn, #(nb-1) */
  p = bcond(e, C_EQ);
  trap_inline(e, RCH_TRAP_UNALIGNED);
  here19(e, p);
}

/* ---------------------------------------------------------- epilogue */

static void epilogue(em *e) {
  { unsigned rk, n = 0;
    for (rk = 0; rk < 10; rk++) if (e->saved_mask >> rk & 1) memop(e, 0xf9400000u, 8, X19 + (int)rk, FP, e->save_off + 8 * (int32_t)n++);
    for (rk = 0; rk < 8; rk++) if (e->fsaved_mask >> rk & 1) memop(e, 0xfd400000u, 8, 8 + (int)rk, FP, e->save_off + 8 * (int32_t)n++); }
  w32(e, 0x910003bfu);                                      /* mov sp, x29 */
  w32(e, 0xa94003e0u | (unsigned)LR << 10 | (unsigned)FP);  /* ldp x29, x30, [sp] */
  add_sp(e, (uint32_t)e->frame);
  w32(e, 0xd65f03c0u);                                      /* ret */
}

/* --------------------------------------------------------- lowering */

/* byte offset of the next stack-passed argument. AAPCS64 uses 8-byte slots; Apple packs arguments at their natural size. */
static uint32_t stk_alloc(const em *e, uint32_t *cur, unsigned type, bool variadic) {
  uint32_t sz = (e->apple && !variadic) ? rch_type_bytes(type) : 8, at;
  if (sz == 0) sz = 8;
  at = (*cur + sz - 1) / sz * sz;
  *cur = at + sz;
  return at;
}

static void lower_call(em *e, const rch_ins *in) {
  const rch_module *m = e->m;
  const rch_sigdef *sg;
  uint32_t k, ng = 0, nx = 0, so = 0, pad;
  uint8_t kind[256];
  uint32_t soff[256], ssz[256];
  if (in->op == RCH_OP_CALL) sg = &m->sigs[m->funcs[in->a]->sig]; else sg = &m->sigs[in->aux];
  if (in->nargs > 256) { e->fail = true; return; }
  for (k = 0; k < in->nargs; k++) {
    unsigned t = sg->params[k] & 0x0f;
    bool va = e->apple && sg->fixed && k >= sg->fixed - 1; /* Apple: variadic arguments are always on the stack */
    if (sg->params[k] & RCH_PARAM_SRET) kind[k] = 8; /* x8 */
    else if (va) kind[k] = 0xff;
    else if (isf(t)) kind[k] = nx < 8 ? (uint8_t)(0x40 + nx++) : 0xff;
    else kind[k] = ng < 8 ? (uint8_t)(ng++) : 0xff;
    if (kind[k] == 0xff) { soff[k] = stk_alloc(e, &so, t, va); ssz[k] = (e->apple && !va) ? rch_type_bytes(t) : 8; }
  }
  pad = (so + 15) & ~15u;
  if (pad) sub_sp(e, pad);
  for (k = 0; k < in->nargs; k++) if (kind[k] == 0xff) {
    ld(e, X9, in->args[k], EXT_Z);
    st_mem(e, X9, SPR, soff[k], ssz[k]);
  }
  for (k = 0; k < in->nargs; k++) {
    if (kind[k] == 0xff) continue;
    if (kind[k] >= 0x40) ldf(e, kind[k] - 0x40, in->args[k]); else ld(e, kind[k], in->args[k], EXT_Z);
  }
  if (in->op == RCH_OP_CALL_INDIRECT) ld(e, X16, in->a, EXT_Z);
  if (in->op == RCH_OP_CALL) {
    w32(e, 0x94000000u);
    rch_obj_add_reloc(e->o, e->text_sec, e->code->len - 4, RELOC_CALL, e->fsym[in->a], 0);
  } else w32(e, 0xd63f0000u | (unsigned)X16 << 5);
  if (pad) add_sp(e, pad);
  if (in->res != RCH_NOVAL) {
    if (isf(e->f->vtype[in->res])) stf(e, in->res, 0); else st(e, in->res, X0);
  }
}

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
    mov_ri(e, X10, in->cases[s->ord[mid]] & rch_type_mask(s->t));
    cmp_rr(e, X9, X10);
    p = bcond(e, C_HS);
    sw_range(e, s, lo, mid);
    here19(e, p);
    sw_range(e, s, mid, hi);
    return;
  }
  for (i = lo; i < hi; i++) {
    size_t p;
    uint32_t k = s->ord[i];
    mov_ri(e, X10, in->cases[k] & rch_type_mask(s->t));
    cmp_rr(e, X9, X10);
    p = bcond(e, C_NE);
    edge_moves(e, &in->edges[k + 1]);
    jmp_block(e, in->edges[k + 1].to->scratch);
    here19(e, p);
  }
  edge_moves(e, &in->edges[0]);
  jmp_block(e, in->edges[0].to->scratch);
}

static bool lower_ins(em *e, const rch_ins *in, uint32_t bi) {
  unsigned t = in->type, bits = rch_type_bits(t);
  bool fuse = e->fuse_ok;
  int fuse_cc = e->fuse_cc;
  uint32_t fuse_res = e->fuse_res;
  e->fuse_ok = false;
  switch (in->op) {
    case RCH_OP_ADD: case RCH_OP_SUB: case RCH_OP_MUL: case RCH_OP_AND: case RCH_OP_OR: case RCH_OP_XOR: {
      uint32_t opc = in->op == RCH_OP_ADD ? A_ADD : in->op == RCH_OP_SUB ? A_SUB : in->op == RCH_OP_MUL ? A_MUL
                   : in->op == RCH_OP_AND ? A_AND : in->op == RCH_OP_OR ? A_ORR : A_EOR;
      ld(e, X9, in->a, EXT_Z); ld(e, X10, in->b, EXT_Z);
      alu_rrr(e, opc, X9, X9, X10);
      st(e, in->res, X9);
      return true;
    }
    case RCH_OP_SHL: case RCH_OP_LSHR: case RCH_OP_ASHR:
      ld(e, X9, in->a, in->op == RCH_OP_ASHR ? EXT_S : EXT_Z);
      if (e->isconst[in->b]) mov_ri(e, X10, cval(e, in->b, 0) & (bits - 1));
      else { ld(e, X10, in->b, EXT_Z); mov_ri(e, X11, bits - 1); alu_rrr(e, A_AND, X10, X10, X11); }
      alu_rrr(e, in->op == RCH_OP_SHL ? A_LSLV : in->op == RCH_OP_LSHR ? A_LSRV : A_ASRV, X9, X9, X10);
      st(e, in->res, X9);
      return true;
    case RCH_OP_UDIV: case RCH_OP_UREM:
      ld(e, X9, in->a, EXT_Z); ld(e, X10, in->b, EXT_Z);
      trap_if_zero(e, X10, RCH_TRAP_DIV);
      if (in->op == RCH_OP_UDIV) alu_rrr(e, A_UDIV, X9, X9, X10);
      else { alu_rrr(e, A_UDIV, X11, X9, X10); msub(e, X9, X11, X10, X9); }
      st(e, in->res, X9);
      return true;
    case RCH_OP_SDIV: case RCH_OP_SREM: {
      size_t p1, p2;
      ld(e, X9, in->a, EXT_S); ld(e, X10, in->b, EXT_S);
      trap_if_zero(e, X10, RCH_TRAP_DIV);
      mov_ri(e, X11, (uint64_t)0 - ((uint64_t)1 << (bits - 1)));
      cmp_rr(e, X9, X11);
      p1 = bcond(e, C_NE);
      w32(e, 0xb1000400u | (unsigned)X10 << 5 | XZR); /* cmn x10, #1 */
      p2 = bcond(e, C_NE);
      trap_inline(e, RCH_TRAP_DIV);
      here19(e, p1); here19(e, p2);
      if (in->op == RCH_OP_SDIV) alu_rrr(e, A_SDIV, X9, X9, X10);
      else { alu_rrr(e, A_SDIV, X11, X9, X10); msub(e, X9, X11, X10, X9); }
      st(e, in->res, X9);
      return true;
    }
    case RCH_OP_NEG: ld(e, X9, in->a, EXT_Z); alu_rrr(e, A_SUB, X9, XZR, X9); st(e, in->res, X9); return true;
    case RCH_OP_NOT: ld(e, X9, in->a, EXT_Z); w32(e, 0xaa2003e0u | (unsigned)X9 << 16 | (unsigned)X9); st(e, in->res, X9); return true;
    case RCH_OP_CTPOP:
      ld(e, X9, in->a, EXT_Z);
      w32(e, 0x9e670120u);                       /* fmov d0, x9 */
      w32(e, 0x0e205800u);                       /* cnt v0.8b, v0.8b */
      w32(e, 0x0e31b800u);                       /* addv b0, v0.8b */
      w32(e, 0x1e260009u);                       /* fmov w9, s0 */
      st(e, in->res, X9);
      return true;
    case RCH_OP_CLZ:
      ld(e, X9, in->a, EXT_Z);
      w32(e, 0xdac01000u | (unsigned)X9 << 5 | X9);                 /* clz x9, x9 */
      if (bits < 64) w32(e, 0xd1000000u | (64 - bits) << 10 | (unsigned)X9 << 5 | X9);
      st(e, in->res, X9);
      return true;
    case RCH_OP_CTZ:
      ld(e, X9, in->a, EXT_Z);
      if (bits < 64) { mov_ri(e, X10, (uint64_t)1 << bits); alu_rrr(e, A_ORR, X9, X9, X10); } /* a zero input gives bits */
      w32(e, 0xdac00000u | (unsigned)X9 << 5 | X9);                 /* rbit x9, x9 */
      w32(e, 0xdac01000u | (unsigned)X9 << 5 | X9);                 /* clz x9, x9 */
      st(e, in->res, X9);
      return true;
    case RCH_OP_BSWAP:
      ld(e, X9, in->a, EXT_Z);
      if (bits > 8) {
        w32(e, 0xdac00c00u | (unsigned)X9 << 5 | X9);               /* rev x9, x9 */
        if (bits < 64) w32(e, 0xd340fc00u | (64 - bits) << 16 | (unsigned)X9 << 5 | X9); /* lsr x9, x9, #64-bits */
      }
      st(e, in->res, X9);
      return true;
    case RCH_OP_FSQRT:
      ldf(e, 0, in->a);
      w32(e, t == RCH_F32 ? 0x1e21c000u : 0x1e61c000u);              /* fsqrt s0/d0, s0/d0 */
      canon_f(e, t);
      stf(e, in->res, 0);
      return true;
    case RCH_OP_FFLOOR: case RCH_OP_FCEIL: case RCH_OP_FTRUNC: case RCH_OP_FNEAREST: {
      uint32_t w = in->op == RCH_OP_FFLOOR ? 0x1e654000u : in->op == RCH_OP_FCEIL ? 0x1e64c000u : in->op == RCH_OP_FTRUNC ? 0x1e65c000u : 0x1e644000u;
      ldf(e, 0, in->a);
      w32(e, t == RCH_F32 ? (w & ~0x00400000u) : w);                 /* frintm / frintp / frintz / frintn */
      canon_f(e, t);
      stf(e, in->res, 0);
      return true;
    }
    case RCH_OP_FABS:
      ld(e, X9, in->a, EXT_Z);
      mov_ri(e, X10, t == RCH_F32 ? 0x7fffffffu : 0x7fffffffffffffffull);
      alu_rrr(e, A_AND, X9, X9, X10);
      st(e, in->res, X9);
      return true;
    case RCH_OP_MEMMOVE: {
      size_t pf, top, pz1, pz2;
      ld(e, X9, in->a, EXT_Z); ld(e, X10, in->b, EXT_Z); ld(e, X11, in->c, EXT_Z);
      cmp_rr(e, X9, X10);
      pf = bcond(e, C_LS);                                           /* dst <= src: forward */
      top = e->code->len;
      pz1 = cbz_(e, X11, false);
      w32(e, 0xd1000400u | (unsigned)X11 << 5 | X11);                /* sub x11, x11, #1 */
      w32(e, 0x38606800u | (unsigned)X11 << 16 | (unsigned)X10 << 5 | X12); /* ldrb w12, [x10, x11] */
      w32(e, 0x38206800u | (unsigned)X11 << 16 | (unsigned)X9 << 5 | X12);  /* strb w12, [x9, x11] */
      w32(e, 0x14000000u | ((uint32_t)((int64_t)(top - e->code->len) / 4) & 0x3ffffffu));
      here19(e, pf);
      top = e->code->len;
      pz2 = cbz_(e, X11, false);
      w32(e, 0x38401400u | (unsigned)X10 << 5 | (unsigned)X12);
      w32(e, 0x38001400u | (unsigned)X9 << 5 | (unsigned)X12);
      w32(e, 0xd1000400u | (unsigned)X11 << 5 | (unsigned)X11);
      w32(e, 0x14000000u | ((uint32_t)((int64_t)(top - e->code->len) / 4) & 0x3ffffffu));
      here19(e, pz1); here19(e, pz2);
      return true;
    }
    case RCH_OP_EQ: case RCH_OP_NE: case RCH_OP_ULT: case RCH_OP_ULE: case RCH_OP_SLT: case RCH_OP_SLE: {
      int ext = (in->op == RCH_OP_SLT || in->op == RCH_OP_SLE) ? EXT_S : EXT_Z;
      ld(e, X9, in->a, ext); ld(e, X10, in->b, ext);
      cmp_rr(e, X9, X10);
      cset(e, X9, cmp_cc(in->op));
      st(e, in->res, X9);
      e->fuse_ok = true; e->fuse_cc = cmp_cc(in->op); e->fuse_res = in->res;
      return true;
    }
    case RCH_OP_FADD: case RCH_OP_FSUB: case RCH_OP_FMUL: case RCH_OP_FDIV: {
      uint32_t opc = in->op == RCH_OP_FADD ? 0x1e202800u : in->op == RCH_OP_FSUB ? 0x1e203800u : in->op == RCH_OP_FMUL ? 0x1e200800u : 0x1e201800u;
      if (t == RCH_F64) opc |= 0x00400000u;
      ldf(e, 0, in->a); ldf(e, 1, in->b);
      w32(e, opc | 1u << 16); /* op d0, d0, d1 */
      canon_f(e, t);
      stf(e, in->res, 0);
      return true;
    }
    case RCH_OP_FNEG:
      ld(e, X9, in->a, EXT_Z);
      mov_ri(e, X10, t == RCH_F32 ? 0x80000000u : (uint64_t)1 << 63);
      alu_rrr(e, A_EOR, X9, X9, X10);
      st(e, in->res, X9);
      return true;
    case RCH_OP_FCMP_EQ: case RCH_OP_FCMP_LT: case RCH_OP_FCMP_LE: case RCH_OP_FCMP_UNO: {
      int cc = in->op == RCH_OP_FCMP_EQ ? C_EQ : in->op == RCH_OP_FCMP_LT ? C_MI : in->op == RCH_OP_FCMP_LE ? C_LS : C_VS;
      ldf(e, 0, in->a); ldf(e, 1, in->b);
      w32(e, (e->f->vtype[in->a] == RCH_F32 ? 0x1e212000u : 0x1e612000u)); /* fcmp s0/d0, s1/d1 */
      cset(e, X9, cc);
      st(e, in->res, X9);
      return true;
    }
    case RCH_OP_ZEXT: case RCH_OP_TRUNC: case RCH_OP_BITCAST: case RCH_OP_PTRTOINT: case RCH_OP_INTTOPTR:
      ld(e, X9, in->a, EXT_Z); st(e, in->res, X9);
      return true;
    case RCH_OP_SEXT: ld(e, X9, in->a, EXT_S); st(e, in->res, X9); return true;
    case RCH_OP_FPTOSI: f2i(e, in, true); return true;
    case RCH_OP_FPTOUI: f2i(e, in, false); return true;
    case RCH_OP_SITOFP: i2f(e, in, true); return true;
    case RCH_OP_UITOFP: i2f(e, in, false); return true;
    case RCH_OP_FPEXT:
      ldf(e, 0, in->a); w32(e, 0x1e22c000u); canon_f(e, RCH_F64); stf(e, in->res, 0); /* fcvt d0, s0 */
      return true;
    case RCH_OP_FPTRUNC:
      ldf(e, 0, in->a); w32(e, 0x1e624000u); canon_f(e, RCH_F32); stf(e, in->res, 0); /* fcvt s0, d0 */
      return true;
    case RCH_OP_LOAD:
      ld(e, X10, in->a, EXT_Z);
      ld_mem(e, X9, X10, 0, tbytes(t), EXT_Z);
      st(e, in->res, X9);
      return true;
    case RCH_OP_STORE:
      ld(e, X10, in->a, EXT_Z); ld(e, X9, in->b, EXT_Z);
      st_mem(e, X9, X10, 0, tbytes(t));
      return true;
    case RCH_OP_SLOTADDR:
      add_imm(e, X9, FP, e->slot_off[in->a]);
      st(e, in->res, X9);
      return true;
    case RCH_OP_SETRET2: case RCH_OP_GETRET2: {
      bool isset = in->op == RCH_OP_SETRET2;
      unsigned r1 = isset ? e->m->sigs[e->f->sig].ret : 0, t2 = in->type;
      unsigned idx = 0;
      { const rch_ins *base = e->f->blocks[bi]->ins, *q = in; while (q > base && q[-1].op == in->op && idx < 4) { q--; idx++; } }
      if (!isset) {
        const rch_ins *pc = in - 1 - idx;
        r1 = e->m->sigs[pc->op == RCH_OP_CALL ? e->m->funcs[pc->a]->sig : pc->aux].ret;
      }
      if (isf(t2)) {
        int x = isf(r1) ? 1 + (int)idx : 0;
        if (isset) ldf(e, x, in->a); else stf(e, in->res, x);
      } else {
        int r = isf(r1) ? X0 : 1;
        if (isset) ld(e, r, in->a, EXT_Z); else st(e, in->res, r);
      }
      return true;
    }
    case RCH_OP_SALLOC:
      ld(e, X9, in->a, EXT_Z);
      add_imm(e, X9, X9, 15);
      mov_ri(e, X10, ~(uint64_t)15);
      alu_rrr(e, A_AND, X9, X9, X10);
      subx(e, SPR, SPR, X9);
      w32(e, 0x910003e0u | (unsigned)X9);                   /* mov x9, sp */
      st(e, in->res, X9);
      return true;
    case RCH_OP_SSAVE:
      w32(e, 0x910003e0u | (unsigned)X9);
      st(e, in->res, X9);
      return true;
    case RCH_OP_SRESTORE:
      ld(e, X9, in->a, EXT_Z);
      w32(e, 0x91000000u | (unsigned)X9 << 5 | 31u);        /* mov sp, x9 */
      return true;
    case RCH_OP_ARGAREA:
      add_imm(e, X9, FP, e->frame);
      st(e, in->res, X9);
      return true;
    case RCH_OP_GLOBALADDR:
      if (!(in->a & RCH_SYM_FUNC_BIT) && (e->m->globals[in->a].flags & RCH_GF_TLS)) {
        /* initial-exec: x9 = tpidr_el0 + [x10 = GOT entry of the offset] */
        w32(e, 0xd53bd040u | (unsigned)X9);
        w32(e, 0x90000000u | (unsigned)X10);
        rch_obj_add_reloc(e->o, e->text_sec, e->code->len - 4, RELOC_TLSIE_PAGE21, objsym(e, in->a), 0);
        w32(e, 0xf9400000u | (unsigned)X10 << 5 | (unsigned)X10);
        rch_obj_add_reloc(e->o, e->text_sec, e->code->len - 4, RELOC_TLSIE_LO12, objsym(e, in->a), 0);
        alu_rrr(e, A_ADD, X9, X9, X10);
        st(e, in->res, X9);
        return true;
      }
      sym_addr(e, X9, in->a);
      st(e, in->res, X9);
      return true;
    case RCH_OP_MEMCPY: {
      size_t top, p;
      ld(e, X9, in->a, EXT_Z); ld(e, X10, in->b, EXT_Z); ld(e, X11, in->c, EXT_Z);
      top = e->code->len;
      p = cbz_(e, X11, false);
      w32(e, 0x38401400u | (unsigned)X10 << 5 | (unsigned)X12); /* ldrb w12, [x10], #1 */
      w32(e, 0x38001400u | (unsigned)X9 << 5 | (unsigned)X12);  /* strb w12, [x9], #1 */
      w32(e, 0xd1000400u | (unsigned)X11 << 5 | (unsigned)X11);  /* sub x11, x11, #1 */
      w32(e, 0x14000000u | ((uint32_t)((int64_t)(top - e->code->len) / 4) & 0x3ffffffu));
      here19(e, p);
      return true;
    }
    case RCH_OP_MEMSET: {
      size_t top, p;
      ld(e, X9, in->a, EXT_Z); ld(e, X10, in->b, EXT_Z); ld(e, X11, in->c, EXT_Z);
      top = e->code->len;
      p = cbz_(e, X11, false);
      w32(e, 0x38001400u | (unsigned)X9 << 5 | (unsigned)X10);  /* strb w10, [x9], #1 */
      w32(e, 0xd1000400u | (unsigned)X11 << 5 | (unsigned)X11);
      w32(e, 0x14000000u | ((uint32_t)((int64_t)(top - e->code->len) / 4) & 0x3ffffffu));
      here19(e, p);
      return true;
    }
    case RCH_OP_PTRADD:
      ld(e, X9, in->a, EXT_Z); ld(e, X10, in->b, EXT_S);
      alu_rrr(e, A_ADD, X9, X9, X10);
      st(e, in->res, X9);
      return true;
    case RCH_OP_BR:
      edge_moves(e, &in->edges[0]);
      if (in->edges[0].to->scratch != bi + 1) jmp_block(e, in->edges[0].to->scratch);
      return true;
    case RCH_OP_BRIF: {
      size_t p;
      if (fuse && fuse_res == in->a) p = bcond(e, fuse_cc ^ 1);
      else { ld(e, X9, in->a, EXT_Z); p = cbz_(e, X9, false); }
      edge_moves(e, &in->edges[0]);
      jmp_block(e, in->edges[0].to->scratch);
      here19(e, p);
      edge_moves(e, &in->edges[1]);
      if (in->edges[1].to->scratch != bi + 1) jmp_block(e, in->edges[1].to->scratch);
      return true;
    }
    case RCH_OP_SWITCH: {
      swctx sc;
      uint32_t nc = in->nedges - 1, q;
      ld(e, X9, in->a, EXT_Z);
      sc.in = in; sc.t = t; sc.bi = bi;
      sc.ord = rch_arena_alloc(&e->scratch, (nc + 1) * 4, 4);
      for (q = 0; q < nc; q++) sc.ord[q] = q;
      sw_sort(&sc, nc);
      sw_range(e, &sc, 0, nc);
      return true;
    }
    case RCH_OP_RET:
      if (in->a != RCH_NOVAL) {
        if (isf(e->f->vtype[in->a])) ldf(e, 0, in->a); else ld(e, X0, in->a, EXT_Z);
      }
      epilogue(e);
      return true;
    case RCH_OP_RAWCODE: { const rch_global *g = &e->m->globals[in->a]; rch_buf_put(e->code, g->init, g->init_len); return true; }
    case RCH_OP_UNREACHABLE: w32(e, 0); return true;
    case RCH_OP_TRAP: trap_inline(e, in->a); return true;
    case RCH_OP_CALL: case RCH_OP_CALL_INDIRECT: lower_call(e, in); return true;
    case RCH_OP_SELECT:
      ld(e, X10, in->a, EXT_Z); ld(e, X9, in->b, EXT_Z); ld(e, X11, in->c, EXT_Z);
      cmp0(e, X10);
      csel(e, X9, X9, X11, C_NE);
      st(e, in->res, X9);
      return true;
    case RCH_OP_ICONST: case RCH_OP_FCONST:
      if (in->op == RCH_OP_ICONST && e->isconst[in->res]) return true;
      mov_ri(e, X9, rch_ins_imm64(in));
      st(e, in->res, X9);
      return true;
    case RCH_OP_UADD_OVF: case RCH_OP_SADD_OVF: case RCH_OP_USUB_OVF: case RCH_OP_SSUB_OVF:
    case RCH_OP_UMUL_OVF: case RCH_OP_SMUL_OVF:
      lower_ovf(e, in);
      return true;
    case RCH_OP_ALOAD: {
      unsigned nb = tbytes(t);
      ld(e, X10, in->a, EXT_Z);
      align_check(e, X10, nb);
      w32(e, sz_op(nb, 0x08dffc00u, 0x48dffc00u, 0x88dffc00u, 0xc8dffc00u) | (unsigned)X10 << 5 | (unsigned)X9);
      st(e, in->res, X9);
      return true;
    }
    case RCH_OP_ASTORE: {
      unsigned nb = tbytes(t);
      ld(e, X10, in->a, EXT_Z); ld(e, X9, in->b, EXT_Z);
      align_check(e, X10, nb);
      w32(e, sz_op(nb, 0x089ffc00u, 0x489ffc00u, 0x889ffc00u, 0xc89ffc00u) | (unsigned)X10 << 5 | (unsigned)X9);
      w32(e, 0xd5033bbfu); /* dmb ish: make the store sequentially consistent against later loads */
      return true;
    }
    case RCH_OP_ARMW_XCHG: case RCH_OP_ARMW_ADD: case RCH_OP_ARMW_SUB: case RCH_OP_ARMW_AND:
    case RCH_OP_ARMW_OR: case RCH_OP_ARMW_XOR: {
      unsigned nb = tbytes(t);
      size_t top;
      ld(e, X10, in->a, EXT_Z); ld(e, X11, in->b, EXT_Z);
      align_check(e, X10, nb);
      top = e->code->len;
      w32(e, sz_op(nb, 0x085ffc00u, 0x485ffc00u, 0x885ffc00u, 0xc85ffc00u) | (unsigned)X10 << 5 | (unsigned)X9); /* ldaxr x9 */
      switch (in->op) {
        case RCH_OP_ARMW_XCHG: mov_rr(e, X12, X11); break;
        case RCH_OP_ARMW_ADD: alu_rrr(e, A_ADD, X12, X9, X11); break;
        case RCH_OP_ARMW_SUB: alu_rrr(e, A_SUB, X12, X9, X11); break;
        case RCH_OP_ARMW_AND: alu_rrr(e, A_AND, X12, X9, X11); break;
        case RCH_OP_ARMW_OR: alu_rrr(e, A_ORR, X12, X9, X11); break;
        default: alu_rrr(e, A_EOR, X12, X9, X11); break;
      }
      w32(e, sz_op(nb, 0x0800fc00u, 0x4800fc00u, 0x8800fc00u, 0xc800fc00u) | (unsigned)X13 << 16 | (unsigned)X10 << 5 | (unsigned)X12); /* stlxr w13, x12, [x10] */
      { /* cbnz w13, top */
        int64_t d = ((int64_t)top - (int64_t)e->code->len) / 4;
        w32(e, 0x35000000u | ((uint32_t)d & 0x7ffffu) << 5 | (unsigned)X13);
      }
      st(e, in->res, X9);
      return true;
    }
    case RCH_OP_ACAS: {
      unsigned nb = tbytes(t);
      size_t top, p;
      ld(e, X10, in->a, EXT_Z); ld(e, X11, in->b, EXT_Z); ld(e, X12, in->c, EXT_Z);
      align_check(e, X10, nb);
      top = e->code->len;
      w32(e, sz_op(nb, 0x085ffc00u, 0x485ffc00u, 0x885ffc00u, 0xc85ffc00u) | (unsigned)X10 << 5 | (unsigned)X9);
      cmp_rr(e, X9, X11);
      p = bcond(e, C_NE);
      w32(e, sz_op(nb, 0x0800fc00u, 0x4800fc00u, 0x8800fc00u, 0xc800fc00u) | (unsigned)X13 << 16 | (unsigned)X10 << 5 | (unsigned)X12);
      {
        int64_t d = ((int64_t)top - (int64_t)e->code->len) / 4;
        w32(e, 0x35000000u | ((uint32_t)d & 0x7ffffu) << 5 | (unsigned)X13);
      }
      here19(e, p);
      w32(e, 0xd5033f5fu); /* clrex */
      st(e, in->res, X9);
      return true;
    }
    case RCH_OP_FENCE: w32(e, 0xd5033bbfu); return true;
    default:
      rch_diag_add(e->dl, "E0002", RCH_SEV_ERROR, (int32_t)e->f->index, -1, -1, "unsupported opcode 0x%04x", in->op);
      e->fail = true;
      return false;
  }
}

/* --------------------------------------------------------- functions */

static void emit_func_inner(em *e, rch_func *f) {
  const rch_sigdef *sg = &e->m->sigs[f->sig];
  size_t start, bi, maxn = 0, q;
  int64_t cur;
  uint32_t k, ng = 0, nx = 0, so = 0;
  e->f = f;
  e->nfix = 0;
  e->last_loc = 0;
  e->block_off = rch_arena_alloc(&e->scratch, f->nblocks * sizeof(size_t) + 8, 8);
  e->slot_off = rch_arena_alloc(&e->scratch, (f->nslots + 1) * sizeof(int32_t), 4);
  e->isconst = rch_arena_alloc(&e->scratch, f->nvals + 1, 1);
  e->ival = rch_arena_alloc(&e->scratch, (f->nvals + 1) * 8, 8);
  memset(e->isconst, 0, f->nvals + 1);
  for (bi = 0; bi < f->nblocks; bi++) {
    const rch_block *b = f->blocks[bi];
    f->blocks[bi]->scratch = (uint32_t)bi;
    for (q = 0; q < b->nins; q++) {
      const rch_ins *in = &b->ins[q];
      uint32_t z;
      for (z = 0; z < in->nedges; z++) if (in->edges[z].nargs > maxn) maxn = in->edges[z].nargs;
      if (in->op == RCH_OP_ICONST && in->res != RCH_NOVAL && !isf(f->vtype[in->res])) {
        e->isconst[in->res] = 1;
        e->ival[in->res] = rch_ins_imm64(in);
      }
    }
  }
  e->vreg = rch_arena_alloc(&e->scratch, f->nvals + 1, 1);
  e->saved_mask = rch_assign_callee_saved(e->m, (rch_func *)f, e->isconst, 10, e->vreg, false);
  e->fvreg = rch_arena_alloc(&e->scratch, f->nvals + 1, 1);
  e->fsaved_mask = rch_assign_callee_saved(e->m, (rch_func *)f, e->isconst, 8, e->fvreg, true);
  e->vslot = rch_arena_alloc(&e->scratch, (f->nvals + 1) * 4, 4);
  cur = 16 + 8 * (int64_t)rch_assign_frame_slots(e->m, (rch_func *)f, e->isconst, e->vreg, e->fvreg, e->vslot);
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
    cur = (cur + al - 1) / al * al;
    e->slot_off[q] = (int32_t)cur;
    cur += (int64_t)f->slots[q].size;
  }
  }
  cur = (cur + 7) / 8 * 8;
  e->scratch_off = (int32_t)cur;
  cur += 8 * (int64_t)maxn;
  e->save_off = (int32_t)cur;
  cur += 8 * (int64_t)__builtin_popcount(e->saved_mask);
  cur += 8 * (int64_t)__builtin_popcount(e->fsaved_mask);
  if (cur > 0x3fffffff) { e->fail = true; return; }
  e->frame = (int32_t)((cur + 15) & ~15);

  while (e->code->len % 16) w32(e, 0xd503201fu); /* nop */
  start = e->code->len;
  {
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
  sub_sp(e, (uint32_t)e->frame);
  e->fn_p1[f->index] = e->code->len;
  w32(e, 0xa90003e0u | (unsigned)LR << 10 | (unsigned)FP);       /* stp x29, x30, [sp] */
  w32(e, 0x910003e0u | (unsigned)FP);                            /* mov x29, sp */
  e->fn_p2[f->index] = e->code->len;
  e->fn_frame[f->index] = e->frame;
  { /* save the callee-saved registers this function allocates */
    unsigned rk, n = 0;
    for (rk = 0; rk < 10; rk++) if (e->saved_mask >> rk & 1) memop(e, 0xf9000000u, 8, X19 + (int)rk, FP, e->save_off + 8 * (int32_t)n++);
    for (rk = 0; rk < 8; rk++) if (e->fsaved_mask >> rk & 1) memop(e, 0xfd000000u, 8, 8 + (int)rk, FP, e->save_off + 8 * (int32_t)n++);
  }
  e->fn_p3[f->index] = e->code->len;
  e->fn_mask[f->index] = e->saved_mask;
  e->fn_fmask[f->index] = e->fsaved_mask;
  e->fn_saveoff[f->index] = e->save_off;
  if (f->nblocks) {
    const rch_block *eb = f->blocks[0];
    for (k = 0; k < eb->nargs; k++) {
      unsigned t = f->vtype[eb->argv[k]];
      int32_t off = voff(e, eb->argv[k]);
      int vr = e->vreg[eb->argv[k]] >= 0 ? X19 + e->vreg[eb->argv[k]] : -1;
      if (sg->params[k] & RCH_PARAM_SRET) {
        if (vr >= 0) mov_rr(e, vr, 8); else st_mem(e, 8, FP, off, 8);
        continue;
      }
      if (isf(t)) {
        int fv = e->fvreg[eb->argv[k]];
        if (nx < 8) {
          if (fv >= 0) fmov_ff(e, 8 + fv, (int)nx++, t == RCH_F32);
          else memop(e, t == RCH_F32 ? 0xbd000000u : 0xfd000000u, t == RCH_F32 ? 4 : 8, (int)nx++, FP, off);
          continue;
        }
        if (fv >= 0) { memop(e, t == RCH_F32 ? 0xbd400000u : 0xfd400000u, t == RCH_F32 ? 4 : 8, 8 + fv, FP, e->frame + (int64_t)stk_alloc(e, &so, t, false)); continue; }
      } else if (ng < 8) {
        if (vr >= 0) mov_rr(e, vr, (int)ng++); else st_mem(e, (int)ng++, FP, off, tbytes(t));
        continue;
      }
      {
        unsigned nb = (e->apple && tbytes(t)) ? tbytes(t) : 8;
        int64_t so_ = e->frame + (int64_t)stk_alloc(e, &so, t, false);
        if (vr >= 0) { ld_mem(e, vr, FP, so_, nb, EXT_Z); continue; }
        ld_mem(e, X9, FP, so_, nb, EXT_Z);
        memop(e, 0xf9000000u, 8, X9, FP, off);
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
      lower_ins(e, &b->ins[q], (uint32_t)bi);
    }
    if (e->fail) return;
  }
  for (q = 0; q < e->nfix; q++) {
    int64_t d = ((int64_t)e->block_off[e->fixes[q].target] - (int64_t)e->fixes[q].pos) / 4;
    if (d < -(1 << 25) || d >= (1 << 25)) { e->fail = true; return; }
    rch_buf_patch32(e->code, e->fixes[q].pos, 0x14000000u | ((uint32_t)d & 0x3ffffffu));
  }
  {
    obj_sym *s = &e->o->syms[e->fsym[f->index]];
    s->sec = e->text_sec;
    s->value = start;
    s->size = e->code->len - start;
  }
}

static void uleb(rch_buf *b, uint64_t v) {
  do { uint8_t c = v & 0x7f; v >>= 7; if (v) c |= 0x80; rch_buf_u8(b, c); } while (v);
}

/* .eh_frame: CIE (code align 4, data align -8, return column x30) and one FDE per function. */
static void emit_ehframe(em *e) {
  int32_t sec = rch_obj_add_section(e->o, ".eh_frame", SEC_EHFRAME, SECF_READ | SECF_ALLOC, 8);
  rch_buf *b = &e->o->secs[sec].data;
  size_t cie = b->len, i, at, end;
  static const uint8_t cie_body[] = {1, 'z', 'R', 0, 4, 0x78, 30, 1, 0x1b, 0x0c, 31, 0};
  rch_buf_u32(b, 0);
  rch_buf_u32(b, 0);
  rch_buf_put(b, cie_body, sizeof cie_body);
  while ((b->len - cie) % 8) rch_buf_u8(b, 0);
  rch_buf_patch32(b, cie, (uint32_t)(b->len - cie - 4));
  int32_t eh_tsym = rch_obj_add_symbol(e->o, ".text", e->text_sec, 0, 0, BIND_LOCAL, SYM_SECTION, 0);
  for (i = 0; i < e->m->nfuncs; i++) {
    const obj_sym *s = &e->o->syms[e->fsym[i]];
    uint32_t fr;
    if (s->sec != e->text_sec || !s->size) continue;
    fr = (uint32_t)e->fn_frame[i];
    at = b->len;
    rch_buf_u32(b, 0);
    rch_buf_u32(b, (uint32_t)(at + 4 - cie));
    rch_buf_u32(b, 0);
    rch_obj_add_reloc(e->o, sec, b->len - 4, RELOC_PC32, eh_tsym, (int64_t)s->value);
    rch_buf_u32(b, (uint32_t)s->size);
    rch_buf_u8(b, 0);
    rch_buf_u8(b, 0x04); rch_buf_u32(b, (uint32_t)((e->fn_p1[i] - s->value) / 4)); /* after the stack allocation */
    rch_buf_u8(b, 0x0e); uleb(b, fr);                                               /* def_cfa_offset frame */
    rch_buf_u8(b, 0x04); rch_buf_u32(b, (uint32_t)((e->fn_p2[i] - e->fn_p1[i]) / 4)); /* after mov x29, sp */
    rch_buf_u8(b, 0x0d); rch_buf_u8(b, FP);                                         /* def_cfa_register x29 */
    rch_buf_u8(b, 0x80u | FP); uleb(b, fr / 8);
    rch_buf_u8(b, 0x80u | LR); uleb(b, fr / 8 - 1);
    if (e->fn_mask[i] || e->fn_fmask[i]) { /* callee-saved registers are stored after the prologue's last save */
      unsigned rk, n = 0;
      rch_buf_u8(b, 0x04); rch_buf_u32(b, (uint32_t)((e->fn_p3[i] - e->fn_p2[i]) / 4));
      for (rk = 0; rk < 10; rk++) if (e->fn_mask[i] >> rk & 1) {
        rch_buf_u8(b, 0x80u | (19 + rk)); uleb(b, (fr - (uint32_t)e->fn_saveoff[i] - 8 * n) / 8);
        n++;
      }
      for (rk = 0; rk < 8; rk++) if (e->fn_fmask[i] >> rk & 1) {
        rch_buf_u8(b, 0x05); uleb(b, 72 + rk); uleb(b, (fr - (uint32_t)e->fn_saveoff[i] - 8 * n) / 8); /* DW_CFA_offset_extended: d8 = DWARF register 72 */
        n++;
      }
    }
    while ((b->len - at) % 8) rch_buf_u8(b, 0);
    end = b->len;
    rch_buf_patch32(b, at, (uint32_t)(end - at - 4));
  }
}

/* per-function working arrays live in a scratch arena that is dropped after each function */
static void emit_func(em *e, rch_func *f) {
  emit_func_inner(e, f);
  rch_arena_release(&e->scratch);
}

rch_status rch_aarch64_emit(rch_module *m, int os, unsigned options, rch_obj **out, rch_diag_list *dl) {
  em E, *e = &E;
  rch_obj *o;
  size_t i;
  memset(e, 0, sizeof *e);
  rch_arena_init(&e->scratch, m->host);
  if (os != OS_LINUX && os != OS_MACOS) {
    rch_diag_add(dl, "E0001", RCH_SEV_ERROR, -1, -1, -1, "the AArch64 backend only supports Linux and macOS");
    return RCH_ERR_SELECT;
  }
  o = rch_obj_new(m->host, ARCH_AARCH64, os);
  if (!o) return RCH_ERR_NOMEM;
  e->m = m; e->o = o; e->dl = dl; e->apple = os == OS_MACOS;
  e->text_sec = rch_obj_add_section(o, ".text", SEC_TEXT, SECF_READ | SECF_EXEC | SECF_ALLOC, 16);
  e->fsym = rch_arena_alloc(&m->arena, (m->nfuncs + 1) * sizeof(int32_t), 4);
  e->gsym = rch_arena_alloc(&m->arena, (m->nglobals + 1) * sizeof(int32_t), 4);
  e->fn_p1 = rch_arena_alloc(&m->arena, (m->nfuncs + 1) * sizeof(size_t), 8);
  e->fn_p2 = rch_arena_alloc(&m->arena, (m->nfuncs + 1) * sizeof(size_t), 8);
  e->fn_frame = rch_arena_alloc(&m->arena, (m->nfuncs + 1) * sizeof(int32_t), 4);
  e->fn_saveoff = rch_arena_alloc(&m->arena, (m->nfuncs + 1) * sizeof(int32_t), 4);
  e->fn_mask = rch_arena_alloc(&m->arena, (m->nfuncs + 1) * sizeof(uint32_t), 4);
  e->fn_fmask = rch_arena_alloc(&m->arena, (m->nfuncs + 1) * sizeof(uint32_t), 4);
  e->fn_p3 = rch_arena_alloc(&m->arena, (m->nfuncs + 1) * sizeof(size_t), 8);
  {
    rch_status gs = rch_emit_globals(m, o, os, e->fsym, e->gsym, dl);
    if (gs != RCH_OK) return gs;
  }
  e->code = &o->secs[e->text_sec].data;
  for (i = 0; i < m->nfuncs; i++) {
    rch_func *f = m->funcs[i];
    if (!f->nblocks || f->link == RCH_LINK_EXTERN_DECL) continue;
    emit_func(e, f);
    if (e->fail) { rch_v1_obj_free(o); return RCH_ERR_SELECT; }
  }
  if (os == OS_LINUX) {
    if (!(options & RCH_OPT_NO_UNWIND)) emit_ehframe(e);
    if (!(options & RCH_OPT_NO_DEBUG)) rch_emit_dwarf(e->m, e->o, OS_LINUX, e->text_sec, e->fsym, e->lines, e->nlines, e->code->len);
    rch_obj_add_section(o, ".note.GNU-stack", SEC_NOTE_STACK, 0, 1);
  }
  *out = o;
  return RCH_OK;
}
