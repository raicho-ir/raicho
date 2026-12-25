/* riscv64.c - RV64GC backend (LP64D psABI, ELF), uncompressed instructions only.
 *
 * Same baseline strategy as the other backends: every IR value owns an 8-byte
 * frame slot addressed off s0 (== sp after the prologue); each instruction loads
 * its operands into scratch registers, computes in 64 bits and stores the result
 * with the value's width. Loads always extend, so slot upper bits never matter.
 *
 * Frame: [s0+0] saved s0, [s0+8] saved ra, then value slots, stack slots and the
 * parallel-move scratch area.
 */
#include <stdio.h>
#include "target.h"

enum { ZERO = 0, RA = 1, SP = 2, TP = 4, T0 = 5, T1 = 6, T2 = 7, S0 = 8, A0 = 10, A2 = 12, A3 = 13, A4 = 14, A5 = 15, A6 = 16, T3 = 28, T4 = 29, T5 = 30, T6 = 31 };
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
  bool va_area;
  bool fuse_ok;
  unsigned fuse_op;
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
  int8_t *vreg;        /* value -> callee-saved register (s1, s2..s11), or -1 */
  int8_t *fvreg;       /* floating-point value -> fs0..fs11, or -1 */
  uint32_t fsaved_mask;
  uint32_t *fn_fmask;
  uint32_t saved_mask;
  int32_t save_off;
  unsigned nlabels;
} em;

/* ---------------------------------------------------------------- encoder */

static void w32(em *e, uint32_t v) { rch_buf_u32(e->code, v); }
static unsigned tbytes(unsigned t) { return rch_type_bytes(t); }

static uint32_t rt(uint32_t op, uint32_t f3, uint32_t f7, int rd, int rs1, int rs2) {
  return op | (uint32_t)rd << 7 | f3 << 12 | (uint32_t)rs1 << 15 | (uint32_t)rs2 << 20 | f7 << 25;
}
static uint32_t it(uint32_t op, uint32_t f3, int rd, int rs1, int32_t imm) {
  return op | (uint32_t)rd << 7 | f3 << 12 | (uint32_t)rs1 << 15 | ((uint32_t)imm & 0xfffu) << 20;
}
static uint32_t stt(uint32_t op, uint32_t f3, int rs1, int rs2, int32_t imm) {
  return op | ((uint32_t)imm & 0x1fu) << 7 | f3 << 12 | (uint32_t)rs1 << 15 | (uint32_t)rs2 << 20 | (((uint32_t)imm >> 5) & 0x7fu) << 25;
}
static uint32_t bt(uint32_t f3, int rs1, int rs2) { return 0x63u | f3 << 12 | (uint32_t)rs1 << 15 | (uint32_t)rs2 << 20; }

/* branch offsets: patched in place */
static void patchB(em *e, size_t pos, size_t target) {
  int64_t d = (int64_t)target - (int64_t)pos;
  uint32_t w, u = (uint32_t)d;
  if (d < -4096 || d > 4094) { e->fail = true; rch_diag_add(e->dl, "E0004", RCH_SEV_ERROR, (int32_t)e->f->index, -1, -1, "conditional branch out of range"); return; }
  memcpy(&w, e->code->data + pos, 4);
  w |= ((u >> 12) & 1u) << 31 | ((u >> 5) & 0x3fu) << 25 | ((u >> 1) & 0xfu) << 8 | ((u >> 11) & 1u) << 7;
  rch_buf_patch32(e->code, pos, w);
}
static uint32_t encJ(int64_t d) {
  uint32_t u = (uint32_t)d;
  return 0x6fu | ((u >> 20) & 1u) << 31 | ((u >> 1) & 0x3ffu) << 21 | ((u >> 11) & 1u) << 20 | ((u >> 12) & 0xffu) << 12;
}
static void hereB(em *e, size_t pos) { patchB(e, pos, e->code->len); }
static size_t brA(em *e, uint32_t f3, int rs1, int rs2) { size_t p = e->code->len; w32(e, bt(f3, rs1, rs2)); return p; }
#define BEQ 0
#define BNE 1
#define BLT 4
#define BGE 5
#define BLTU 6
#define BGEU 7

static void li(em *e, int rd, uint64_t v) {
  int64_t sv = (int64_t)v;
  int32_t lo;
  if (sv >= -2048 && sv < 2048) { w32(e, it(0x13, 0, rd, ZERO, (int32_t)sv)); return; }
  if (sv >= INT32_MIN && sv <= INT32_MAX) {
    int32_t hi = (int32_t)(((sv + 0x800) >> 12) & 0xfffff);
    lo = (int32_t)(sv - ((int64_t)(int32_t)(hi << 12)));
    w32(e, 0x37u | (uint32_t)rd << 7 | (uint32_t)hi << 12);
    if (lo) w32(e, it(0x1b, 0, rd, rd, lo)); /* addiw */
    return;
  }
  lo = (int32_t)((sv << 52) >> 52);
  li(e, rd, (uint64_t)((int64_t)(v - (uint64_t)(int64_t)lo) >> 12));
  w32(e, it(0x13, 1, rd, rd, 12));               /* slli rd, rd, 12 */
  if (lo) w32(e, it(0x13, 0, rd, rd, lo));
}

static void addi(em *e, int rd, int rs, int64_t v) { /* rd = rs + v, any v */
  if (v >= -2048 && v < 2048) w32(e, it(0x13, 0, rd, rs, (int32_t)v));
  else { li(e, T6, (uint64_t)v); w32(e, rt(0x33, 0, 0, rd, rs, T6)); }
}
static void sub_sp(em *e, uint32_t v) {
  if (v <= 2048) w32(e, it(0x13, 0, SP, SP, -(int32_t)v));
  else { li(e, T6, v); w32(e, rt(0x33, 0, 0x20, SP, SP, T6)); }
}
static void add_sp(em *e, uint32_t v) { addi(e, SP, SP, v); }

#define R_ADD(e, rd, a, b) w32(e, rt(0x33, 0, 0, rd, a, b))
static void alu(em *e, uint32_t f3, uint32_t f7, int rd, int a, int b) { w32(e, rt(0x33, f3, f7, rd, a, b)); }
static void mv(em *e, int rd, int rs) { if (rd != rs) w32(e, it(0x13, 0, rd, rs, 0)); }

static void sext(em *e, int rd, int rs, unsigned bits) {
  int sh = 64 - (int)bits;
  w32(e, it(0x13, 1, rd, rs, sh));
  w32(e, it(0x13, 5, rd, rd, sh | 0x400));
}

/* loads/stores with a 12-bit offset; larger offsets go through t6 */
static void memop(em *e, bool store, uint32_t opc, uint32_t f3, int r, int base, int64_t off) {
  if (off < -2048 || off >= 2048) { li(e, T6, (uint64_t)off); R_ADD(e, T6, base, T6); base = T6; off = 0; }
  if (store) w32(e, stt(opc, f3, base, r, (int32_t)off)); else w32(e, it(opc, f3, r, base, (int32_t)off));
}
static void ld_mem(em *e, int r, int base, int64_t off, unsigned nb, int ext) {
  switch (nb) {
    case 1: memop(e, false, 0x03, ext ? 0 : 4, r, base, off); break;
    case 2: memop(e, false, 0x03, ext ? 1 : 5, r, base, off); break;
    case 4: memop(e, false, 0x03, ext ? 2 : 6, r, base, off); break;
    default: memop(e, false, 0x03, 3, r, base, off); break;
  }
}
static void st_mem(em *e, int r, int base, int64_t off, unsigned nb) {
  memop(e, true, 0x23, nb == 1 ? 0 : nb == 2 ? 1 : nb == 4 ? 2 : 3, r, base, off);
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

#define NSAVED 11
#define NFSAVED 12
static int freg_of(int k) { return k < 2 ? 8 + k : 16 + k; } /* fs0, fs1, fs2..fs11 = f8, f9, f18..f27 */
static int sreg(int k) { return k == 0 ? 9 : 17 + k; } /* s1, s2..s11 = x9, x18..x27 */
static int vr(em *e, uint32_t v) { return e->vreg[v] >= 0 ? sreg(e->vreg[v]) : -1; }

static void ld(em *e, int reg, uint32_t v, int ext) {
  if (e->isconst[v]) { li(e, reg, cval(e, v, ext)); return; }
  if (e->fvreg[v] >= 0) { /* raw bits of a floating-point value held in an f register */
    int fr = freg_of(e->fvreg[v]);
    if (e->f->vtype[v] == RCH_F32) {
      w32(e, rt(0x53, 0, 0x70, reg, fr, 0)); /* fmv.x.w (sign-extends) */
      if (!ext) { w32(e, it(0x13, 1, reg, reg, 32)); w32(e, it(0x13, 5, reg, reg, 32)); }
    } else w32(e, rt(0x53, 0, 0x71, reg, fr, 0)); /* fmv.x.d */
    return;
  }
  if (e->vreg[v] >= 0) {
    int r = sreg(e->vreg[v]);
    switch (tbytes(e->f->vtype[v])) {
      case 1: if (ext) sext(e, reg, r, 8); else w32(e, it(0x13, 7, reg, r, 255)); break;
      case 2: if (ext) sext(e, reg, r, 16); else { w32(e, it(0x13, 1, reg, r, 48)); w32(e, it(0x13, 5, reg, reg, 48)); } break;
      case 4: if (ext) w32(e, it(0x1b, 0, reg, r, 0)); else { w32(e, it(0x13, 1, reg, r, 32)); w32(e, it(0x13, 5, reg, reg, 32)); } break;
      default: mv(e, reg, r); break;
    }
    return;
  }
  ld_mem(e, reg, S0, voff(e, v), tbytes(e->f->vtype[v]), ext);
}
static void st(em *e, uint32_t v, int reg) {
  if (e->fvreg[v] >= 0) {
    w32(e, rt(0x53, 0, e->f->vtype[v] == RCH_F32 ? 0x78 : 0x79, freg_of(e->fvreg[v]), reg, 0)); /* fmv.w.x / fmv.d.x */
    return;
  }
  if (e->vreg[v] >= 0) mv(e, sreg(e->vreg[v]), reg);
  else st_mem(e, reg, S0, voff(e, v), tbytes(e->f->vtype[v]));
}

static bool isf(unsigned t) { return t == RCH_F32 || t == RCH_F64; }
static void fmv_ff(em *e, int fd, int fs, bool s32) { if (fd != fs) w32(e, rt(0x53, 0, s32 ? 0x10 : 0x11, fd, fs, fs)); } /* fsgnj */
static void ldf(em *e, int fr, uint32_t v) {
  if (e->fvreg[v] >= 0) { fmv_ff(e, fr, freg_of(e->fvreg[v]), e->f->vtype[v] == RCH_F32); return; }
  memop(e, false, 0x07, e->f->vtype[v] == RCH_F32 ? 2 : 3, fr, S0, voff(e, v));
}
static void stf(em *e, uint32_t v, int fr) {
  if (e->fvreg[v] >= 0) { fmv_ff(e, freg_of(e->fvreg[v]), fr, e->f->vtype[v] == RCH_F32); return; }
  memop(e, true, 0x27, e->f->vtype[v] == RCH_F32 ? 2 : 3, fr, S0, voff(e, v)); }

/* the psABI keeps 32-bit values sign-extended in registers */
static void ldarg(em *e, int reg, uint32_t v) { ld(e, reg, v, tbytes(e->f->vtype[v]) == 4 ? EXT_S : EXT_Z); }

static void trap_inline(em *e, uint32_t code) { li(e, A0, code); w32(e, 0); }
static void trap_if_zero(em *e, int r, uint32_t code) {
  size_t p = brA(e, BNE, r, ZERO);
  trap_inline(e, code);
  hereB(e, p);
}

static void push_fix(em *e, size_t pos, uint32_t target) {
  fix f;
  f.pos = pos; f.target = target;
  RCH_PUSH(&e->m->arena, e->fixes, e->nfix, e->capfix, f);
}
static void jmp_block(em *e, uint32_t target) { push_fix(e, e->code->len, target); w32(e, 0x6fu); }

/* ----------------------------------------------------------- symbols */

static int32_t objsym(em *e, uint32_t s) { return (s & RCH_SYM_FUNC_BIT) ? e->fsym[s & ~RCH_SYM_FUNC_BIT] : e->gsym[s]; }

/* auipc rd + (addi | ld): the low half's relocation names a label at the auipc */
static void pcrel_pair(em *e, int rd, int32_t sym, obj_reloc_kind hi, obj_reloc_kind lo, bool load) {
  size_t pos = e->code->len;
  char nm[32];
  int32_t lab;
  snprintf(nm, sizeof nm, ".Lpcrel%u", e->nlabels++);
  w32(e, 0x17u | (uint32_t)rd << 7);
  lab = rch_obj_add_symbol(e->o, nm, e->text_sec, pos, 0, BIND_LOCAL, SYM_NOTYPE, 0);
  rch_obj_add_reloc(e->o, e->text_sec, pos, hi, sym, 0);
  if (load) w32(e, it(0x03, 3, rd, rd, 0)); else w32(e, it(0x13, 0, rd, rd, 0));
  rch_obj_add_reloc(e->o, e->text_sec, pos + 4, lo, lab, 0);
}

static void sym_addr(em *e, int reg, uint32_t s) {
  bool loc = rch_is_local_sym(e->m, s);
  if (loc) pcrel_pair(e, reg, objsym(e, s), RELOC_PAGE21, RELOC_PAGEOFF12, false);
  else pcrel_pair(e, reg, objsym(e, s), RELOC_GOT_PAGE21, RELOC_GOT_LO12, true);
}

/* ------------------------------------------------------ block arguments */

typedef struct { bool isc; int reg; int freg; int32_t off; uint64_t imm; } vloc; /* constant, x register, f register or frame slot */
static bool vloc_eq(vloc a, vloc b) {
  if (a.isc || b.isc) return false;
  if (a.freg >= 0 || b.freg >= 0) return a.freg == b.freg;
  if (a.reg >= 0 || b.reg >= 0) return a.reg == b.reg;
  return a.off == b.off;
}
static vloc vloc_of(em *e, uint32_t v) {
  vloc l;
  l.isc = e->isconst[v]; l.imm = l.isc ? cval(e, v, 0) : 0; l.off = voff(e, v);
  l.reg = !l.isc ? vr(e, v) : -1;
  l.freg = e->fvreg[v] >= 0 ? freg_of(e->fvreg[v]) : -1;
  return l;
}

static void vloc_move(em *e, vloc d, vloc s) {
  int t = d.reg >= 0 ? d.reg : T0;
  if (vloc_eq(d, s)) return;
  if (d.freg >= 0 || s.freg >= 0) { /* floating-point register involved: 64-bit raw moves */
    if (d.freg >= 0 && s.freg >= 0) w32(e, rt(0x53, 0, 0x11, d.freg, s.freg, s.freg));
    else if (d.freg >= 0) {
      if (s.reg >= 0) w32(e, rt(0x53, 0, 0x79, d.freg, s.reg, 0));
      else memop(e, false, 0x07, 3, d.freg, S0, s.off);
    } else {
      if (d.reg >= 0) w32(e, rt(0x53, 0, 0x71, d.reg, s.freg, 0));
      else memop(e, true, 0x27, 3, s.freg, S0, d.off);
    }
    return;
  }
  if (s.isc) li(e, t, s.imm);
  else if (s.reg >= 0) mv(e, t, s.reg);
  else memop(e, false, 0x03, 3, t, S0, s.off);
  if (d.reg < 0) memop(e, true, 0x23, 3, t, S0, d.off);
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

/* the F/D extensions always return the canonical NaN, so no extra canonicalisation is needed */
static uint32_t fop(bool dbl, uint32_t f7s) { return f7s | (dbl ? 1u : 0u); }

static void f2i(em *e, const rch_ins *in, bool sgn) {
  unsigned n = rch_type_bits(in->type);
  bool dbl = e->f->vtype[in->a] == RCH_F64;
  ldf(e, 0, in->a);
  w32(e, rt(0x53, 2, fop(dbl, 0x50), T1, 0, 0));                         /* feq t1, f0, f0 */
  w32(e, rt(0x53, 1, fop(dbl, 0x60), T0, 0, sgn ? 2 : 3));               /* fcvt.l[u].{s,d} t0, f0, rtz */
  alu(e, 0, 0x20, T1, ZERO, T1);                                         /* NaN -> 0 */
  alu(e, 7, 0, T0, T0, T1);
  if (n < 64) {
    if (sgn) {
      uint64_t mx = ((uint64_t)1 << (n - 1)) - 1, mn = (uint64_t)0 - ((uint64_t)1 << (n - 1));
      size_t p;
      li(e, T1, mx); p = brA(e, BLT, T0, T1); mv(e, T0, T1); hereB(e, p);
      li(e, T1, mn); p = brA(e, BGE, T0, T1); mv(e, T0, T1); hereB(e, p);
    } else {
      size_t p;
      li(e, T1, ((uint64_t)1 << n) - 1); p = brA(e, BLTU, T0, T1); mv(e, T0, T1); hereB(e, p);
    }
  }
  st(e, in->res, T0);
}

static void i2f(em *e, const rch_ins *in, bool sgn) {
  bool dbl = in->type == RCH_F64;
  ld(e, T0, in->a, sgn ? EXT_S : EXT_Z);
  w32(e, rt(0x53, 0, fop(dbl, 0x68), 0, T0, sgn ? 2 : 3));               /* fcvt.{s,d}.l[u] f0, t0 */
  stf(e, in->res, 0);
}

/* ------------------------------------------------------- overflow ops */

static void snez(em *e, int rd, int rs) { alu(e, 3, 0, rd, ZERO, rs); }

static void lower_ovf(em *e, const rch_ins *in) {
  unsigned bits = rch_type_bits(in->type), op = in->op;
  bool sgn = op == RCH_OP_SADD_OVF || op == RCH_OP_SSUB_OVF || op == RCH_OP_SMUL_OVF;
  ld(e, T0, in->a, sgn ? EXT_S : EXT_Z);
  ld(e, T1, in->b, sgn ? EXT_S : EXT_Z);
  if (bits == 64) {
    switch (op) {
      case RCH_OP_UADD_OVF: alu(e, 0, 0, T2, T0, T1); alu(e, 3, 0, T0, T2, T0); break;      /* sum < a */
      case RCH_OP_USUB_OVF: alu(e, 3, 0, T0, T0, T1); break;                                 /* a < b */
      case RCH_OP_SADD_OVF:
        alu(e, 0, 0, T2, T0, T1);
        alu(e, 2, 0, T3, T1, ZERO);        /* b < 0 */
        alu(e, 2, 0, T0, T2, T0);          /* sum < a */
        alu(e, 4, 0, T0, T0, T3);
        break;
      case RCH_OP_SSUB_OVF:
        alu(e, 0, 0x20, T2, T0, T1);
        alu(e, 2, 0, T3, ZERO, T1);        /* b > 0 */
        alu(e, 2, 0, T0, T2, T0);          /* diff < a */
        alu(e, 4, 0, T0, T0, T3);
        break;
      case RCH_OP_UMUL_OVF: alu(e, 3, 1, T2, T0, T1); snez(e, T0, T2); break;               /* mulhu */
      default:
        alu(e, 0, 1, T2, T0, T1);                                                            /* mul */
        alu(e, 1, 1, T3, T0, T1);                                                            /* mulh */
        w32(e, it(0x13, 5, T2, T2, 63 | 0x400));                                            /* srai t2, t2, 63 */
        alu(e, 4, 0, T0, T3, T2);
        snez(e, T0, T0);
        break;
    }
  } else {
    switch (op) {
      case RCH_OP_UADD_OVF: case RCH_OP_SADD_OVF: alu(e, 0, 0, T0, T0, T1); break;
      case RCH_OP_USUB_OVF: case RCH_OP_SSUB_OVF: alu(e, 0, 0x20, T0, T0, T1); break;
      default: alu(e, 0, 1, T0, T0, T1); break;
    }
    if (sgn) { sext(e, T2, T0, bits); alu(e, 4, 0, T0, T0, T2); snez(e, T0, T0); }
    else { li(e, T2, ((uint64_t)1 << bits) - 1); alu(e, 3, 0, T0, T2, T0); }              /* mask < result */
  }
  st(e, in->res, T0);
}

/* branch taken when the comparison is FALSE, on t0/t1 */
static size_t br_false(em *e, unsigned op) {
  switch (op) {
    case RCH_OP_EQ: return brA(e, BNE, T0, T1);
    case RCH_OP_NE: return brA(e, BEQ, T0, T1);
    case RCH_OP_ULT: return brA(e, BGEU, T0, T1);
    case RCH_OP_ULE: return brA(e, BLTU, T1, T0);
    case RCH_OP_SLT: return brA(e, BGE, T0, T1);
    default: return brA(e, BLT, T1, T0);
  }
}

static void align_check(em *e, int rn, unsigned nb) {
  size_t p;
  if (nb <= 1) return;
  w32(e, it(0x13, 7, T3, rn, (int32_t)(nb - 1)));
  p = brA(e, BEQ, T3, ZERO);
  trap_inline(e, RCH_TRAP_UNALIGNED);
  hereB(e, p);
}

#define FENCE_RW_RW 0x0330000fu
#define FENCE_R_RW 0x0220000fu
#define FENCE_RW_W 0x0310000fu

static uint32_t amo(uint32_t f5, uint32_t f3, int rd, int rs1, int rs2) {
  return 0x2fu | (uint32_t)rd << 7 | f3 << 12 | (uint32_t)rs1 << 15 | (uint32_t)rs2 << 20 | 3u << 25 | f5 << 27;
}

static void bback(em *e, uint32_t f3, int rs1, int rs2, size_t top) {
  size_t p = brA(e, f3, rs1, rs2);
  patchB(e, p, top);
}

/* read-modify-write / compare-exchange. a = addr (t1), operand/expected in t2, new value (cas) in a6.
 * Result: old value zero-extended in t0 (word/dword) or t5 (narrow). */
static int lower_atomic_rmw(em *e, const rch_ins *in) {
  unsigned nb = tbytes(in->type);
  bool cas = in->op == RCH_OP_ACAS;
  size_t top, done = 0;
  int res;
  ld(e, T1, in->a, EXT_Z); ld(e, T2, in->b, EXT_Z);
  if (cas) ld(e, A6, in->c, EXT_Z);
  align_check(e, T1, nb);
  if (nb >= 4) {
    uint32_t f3 = nb == 4 ? 2 : 3;
    res = T0;
    top = e->code->len;
    w32(e, amo(2, f3, T0, T1, ZERO));
    if (nb == 4) { w32(e, it(0x13, 1, T0, T0, 32)); w32(e, it(0x13, 5, T0, T0, 32)); }
    if (cas) { done = brA(e, BNE, T0, T2); mv(e, T3, A6); }
    else switch (in->op) {
      case RCH_OP_ARMW_XCHG: mv(e, T3, T2); break;
      case RCH_OP_ARMW_ADD: alu(e, 0, 0, T3, T0, T2); break;
      case RCH_OP_ARMW_SUB: alu(e, 0, 0x20, T3, T0, T2); break;
      case RCH_OP_ARMW_AND: alu(e, 7, 0, T3, T0, T2); break;
      case RCH_OP_ARMW_OR: alu(e, 6, 0, T3, T0, T2); break;
      default: alu(e, 4, 0, T3, T0, T2); break;
    }
    w32(e, amo(3, f3, T4, T1, T3));
    bback(e, BNE, T4, ZERO, top);
    if (cas) hereB(e, done);
  } else {
    res = T5;
    w32(e, it(0x13, 7, T6, T1, -4));                 /* aligned word address */
    w32(e, it(0x13, 7, T3, T1, 3));
    w32(e, it(0x13, 1, T3, T3, 3));                  /* bit shift */
    li(e, A2, nb == 1 ? 0xffu : 0xffffu);
    alu(e, 1, 0, T4, A2, T3);                        /* shifted mask */
    top = e->code->len;
    w32(e, amo(2, 2, T0, T6, ZERO));
    alu(e, 5, 0, T5, T0, T3);
    alu(e, 7, 0, T5, T5, A2);                        /* old field */
    if (cas) { done = brA(e, BNE, T5, T2); mv(e, A3, A6); }
    else switch (in->op) {
      case RCH_OP_ARMW_XCHG: mv(e, A3, T2); break;
      case RCH_OP_ARMW_ADD: alu(e, 0, 0, A3, T5, T2); break;
      case RCH_OP_ARMW_SUB: alu(e, 0, 0x20, A3, T5, T2); break;
      case RCH_OP_ARMW_AND: alu(e, 7, 0, A3, T5, T2); break;
      case RCH_OP_ARMW_OR: alu(e, 6, 0, A3, T5, T2); break;
      default: alu(e, 4, 0, A3, T5, T2); break;
    }
    alu(e, 7, 0, A3, A3, A2);
    alu(e, 1, 0, A3, A3, T3);
    w32(e, it(0x13, 4, A4, T4, -1));                 /* ~mask */
    alu(e, 7, 0, A4, T0, A4);
    alu(e, 6, 0, A4, A4, A3);
    w32(e, amo(3, 2, A5, T6, A4));
    bback(e, BNE, A5, ZERO, top);
    if (cas) hereB(e, done);
  }
  return res;
}

/* ---------------------------------------------------------- epilogue */

static void epilogue(em *e) {
  { unsigned rk, n = 0;
    for (rk = 0; rk < NSAVED; rk++) if (e->saved_mask >> rk & 1) memop(e, false, 0x03, 3, sreg((int)rk), S0, e->save_off + 8 * (int32_t)n++);
    for (rk = 0; rk < NFSAVED; rk++) if (e->fsaved_mask >> rk & 1) memop(e, false, 0x07, 3, freg_of((int)rk), S0, e->save_off + 8 * (int32_t)n++); }
  w32(e, it(0x13, 0, SP, S0, 0));                  /* mv sp, s0 */
  w32(e, it(0x03, 3, RA, SP, 8));                  /* ld ra, 8(sp) */
  w32(e, it(0x03, 3, S0, SP, 0));                  /* ld s0, 0(sp) */
  add_sp(e, (uint32_t)e->frame);
  w32(e, it(0x67, 0, ZERO, RA, 0));                /* ret */
}

/* --------------------------------------------------------- lowering */

static void lower_call(em *e, const rch_ins *in) {
  const rch_module *m = e->m;
  const rch_sigdef *sg;
  uint32_t k, ng = 0, nx = 0, ns = 0, pad, si = 0;
  uint8_t kind[256];
  if (in->op == RCH_OP_CALL) sg = &m->sigs[m->funcs[in->a]->sig]; else sg = &m->sigs[in->aux];
  if (in->nargs > 256) { e->fail = true; return; }
  for (k = 0; k < in->nargs; k++) {
    unsigned t = sg->params[k] & 0x0f;
    bool vararg = sg->fixed && k >= sg->fixed - 1; /* LP64D: variadic arguments use the integer convention */
    if (isf(t) && !vararg) kind[k] = nx < 8 ? (uint8_t)(0x40 + nx++) : 0xff;
    else kind[k] = ng < 8 ? (uint8_t)(ng++) : 0xff;
    if (kind[k] == 0xff) ns++;
  }
  pad = (ns * 8 + 15) & ~15u;
  if (pad) sub_sp(e, pad);
  for (k = 0; k < in->nargs; k++) if (kind[k] == 0xff) {
    ld(e, T0, in->args[k], EXT_Z);
    memop(e, true, 0x23, 3, T0, SP, 8 * si++);
  }
  for (k = 0; k < in->nargs; k++) {
    if (kind[k] == 0xff) continue;
    if (kind[k] >= 0x40) ldf(e, 10 + kind[k] - 0x40, in->args[k]); else ldarg(e, A0 + kind[k], in->args[k]);
  }
  if (in->op == RCH_OP_CALL_INDIRECT) ld(e, T6, in->a, EXT_Z);
  if (in->op == RCH_OP_CALL) {
    w32(e, 0x17u | (uint32_t)RA << 7);                         /* auipc ra, 0 */
    w32(e, it(0x67, 0, RA, RA, 0));                            /* jalr ra, 0(ra) */
    rch_obj_add_reloc(e->o, e->text_sec, e->code->len - 8, RELOC_CALL, e->fsym[in->a], 0);
  } else w32(e, it(0x67, 0, RA, T6, 0));
  if (pad) add_sp(e, pad);
  if (in->res != RCH_NOVAL) {
    if (isf(e->f->vtype[in->res])) stf(e, in->res, 10); else st(e, in->res, A0);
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
    li(e, T1, in->cases[s->ord[mid]] & rch_type_mask(s->t));
    p = brA(e, BGEU, T0, T1);
    sw_range(e, s, lo, mid);
    hereB(e, p);
    sw_range(e, s, mid, hi);
    return;
  }
  for (i = lo; i < hi; i++) {
    size_t p;
    uint32_t k = s->ord[i];
    li(e, T1, in->cases[k] & rch_type_mask(s->t));
    p = brA(e, BNE, T0, T1);
    edge_moves(e, &in->edges[k + 1]);
    jmp_block(e, in->edges[k + 1].to->scratch);
    hereB(e, p);
  }
  edge_moves(e, &in->edges[0]);
  jmp_block(e, in->edges[0].to->scratch);
}

static bool lower_ins(em *e, const rch_ins *in, uint32_t bi) {
  unsigned t = in->type, bits = rch_type_bits(t);
  bool fuse = e->fuse_ok;
  unsigned fuse_op = e->fuse_op;
  uint32_t fuse_res = e->fuse_res;
  e->fuse_ok = false;
  switch (in->op) {
    case RCH_OP_ADD: case RCH_OP_SUB: case RCH_OP_MUL: case RCH_OP_AND: case RCH_OP_OR: case RCH_OP_XOR:
      ld(e, T0, in->a, EXT_Z); ld(e, T1, in->b, EXT_Z);
      switch (in->op) {
        case RCH_OP_ADD: alu(e, 0, 0, T0, T0, T1); break;
        case RCH_OP_SUB: alu(e, 0, 0x20, T0, T0, T1); break;
        case RCH_OP_MUL: alu(e, 0, 1, T0, T0, T1); break;
        case RCH_OP_AND: alu(e, 7, 0, T0, T0, T1); break;
        case RCH_OP_OR: alu(e, 6, 0, T0, T0, T1); break;
        default: alu(e, 4, 0, T0, T0, T1); break;
      }
      st(e, in->res, T0);
      return true;
    case RCH_OP_SHL: case RCH_OP_LSHR: case RCH_OP_ASHR:
      ld(e, T0, in->a, in->op == RCH_OP_ASHR ? EXT_S : EXT_Z);
      if (e->isconst[in->b]) li(e, T1, cval(e, in->b, 0) & (bits - 1));
      else { ld(e, T1, in->b, EXT_Z); w32(e, it(0x13, 7, T1, T1, (int32_t)(bits - 1))); }
      if (in->op == RCH_OP_SHL) alu(e, 1, 0, T0, T0, T1);
      else if (in->op == RCH_OP_LSHR) alu(e, 5, 0, T0, T0, T1);
      else alu(e, 5, 0x20, T0, T0, T1);
      st(e, in->res, T0);
      return true;
    case RCH_OP_UDIV: case RCH_OP_UREM:
      ld(e, T0, in->a, EXT_Z); ld(e, T1, in->b, EXT_Z);
      trap_if_zero(e, T1, RCH_TRAP_DIV);
      alu(e, in->op == RCH_OP_UDIV ? 5 : 7, 1, T0, T0, T1);
      st(e, in->res, T0);
      return true;
    case RCH_OP_SDIV: case RCH_OP_SREM: {
      size_t p1, p2;
      ld(e, T0, in->a, EXT_S); ld(e, T1, in->b, EXT_S);
      trap_if_zero(e, T1, RCH_TRAP_DIV);
      li(e, T2, (uint64_t)0 - ((uint64_t)1 << (bits - 1)));
      p1 = brA(e, BNE, T0, T2);
      w32(e, it(0x13, 0, T3, ZERO, -1));
      p2 = brA(e, BNE, T1, T3);
      trap_inline(e, RCH_TRAP_DIV);
      hereB(e, p1); hereB(e, p2);
      alu(e, in->op == RCH_OP_SDIV ? 4 : 6, 1, T0, T0, T1);
      st(e, in->res, T0);
      return true;
    }
    case RCH_OP_NEG: ld(e, T0, in->a, EXT_Z); alu(e, 0, 0x20, T0, ZERO, T0); st(e, in->res, T0); return true;
    case RCH_OP_NOT: ld(e, T0, in->a, EXT_Z); w32(e, it(0x13, 4, T0, T0, -1)); st(e, in->res, T0); return true;
    case RCH_OP_CTPOP:
      ld(e, T0, in->a, EXT_Z);
      w32(e, it(0x13, 5, T1, T0, 1));                                 /* x -= (x >> 1) & 0x55.. */
      li(e, T2, 0x5555555555555555ull); alu(e, 7, 0, T1, T1, T2); alu(e, 0, 0x20, T0, T0, T1);
      li(e, T2, 0x3333333333333333ull);                               /* x = (x & 0x33..) + ((x >> 2) & 0x33..) */
      alu(e, 7, 0, T1, T0, T2); w32(e, it(0x13, 5, T0, T0, 2)); alu(e, 7, 0, T0, T0, T2); alu(e, 0, 0, T0, T0, T1);
      w32(e, it(0x13, 5, T1, T0, 4)); alu(e, 0, 0, T0, T0, T1);       /* x = (x + (x >> 4)) & 0x0f.. */
      li(e, T2, 0x0f0f0f0f0f0f0f0full); alu(e, 7, 0, T0, T0, T2);
      li(e, T2, 0x0101010101010101ull); alu(e, 0, 1, T0, T0, T2);     /* * 0x0101.. >> 56 */
      w32(e, it(0x13, 5, T0, T0, 56));
      st(e, in->res, T0);
      return true;
    case RCH_OP_CLZ: case RCH_OP_CTZ: {
      size_t pz, top, pd;
      bool lz = in->op == RCH_OP_CLZ;
      ld(e, T0, in->a, EXT_Z);
      li(e, T1, bits);
      pz = brA(e, BEQ, T0, ZERO);                                     /* zero input: result = bits */
      li(e, T1, 0);
      li(e, T2, lz ? (uint64_t)1 << (bits - 1) : 1);
      top = e->code->len;
      alu(e, 7, 0, T3, T0, T2);
      pd = brA(e, BNE, T3, ZERO);
      if (lz) w32(e, it(0x13, 5, T2, T2, 1)); else w32(e, it(0x13, 1, T2, T2, 1));
      w32(e, it(0x13, 0, T1, T1, 1));
      w32(e, encJ((int64_t)top - (int64_t)e->code->len));
      hereB(e, pz); hereB(e, pd);
      st(e, in->res, T1);
      return true;
    }
    case RCH_OP_BSWAP: {
      unsigned nbytes = bits / 8, i;
      ld(e, T0, in->a, EXT_Z);
      if (nbytes == 1) { st(e, in->res, T0); return true; }
      li(e, T1, 0);
      for (i = 0; i < nbytes; i++) {
        if (i) w32(e, it(0x13, 5, T2, T0, (int32_t)(8 * i))); else mv(e, T2, T0);
        w32(e, it(0x13, 7, T2, T2, 255));
        if (nbytes - 1 - i) w32(e, it(0x13, 1, T2, T2, (int32_t)(8 * (nbytes - 1 - i))));
        alu(e, 6, 0, T1, T1, T2);
      }
      st(e, in->res, T1);
      return true;
    }
    case RCH_OP_FSQRT:
      ldf(e, 0, in->a);
      w32(e, rt(0x53, 0, fop(t == RCH_F64, 0x2c), 0, 0, 0));          /* fsqrt: returns the canonical NaN */
      stf(e, in->res, 0);
      return true;
    case RCH_OP_FFLOOR: case RCH_OP_FCEIL: case RCH_OP_FTRUNC: case RCH_OP_FNEAREST: {
      bool dbl = t == RCH_F64;
      uint32_t rm = in->op == RCH_OP_FFLOOR ? 2 : in->op == RCH_OP_FCEIL ? 3 : in->op == RCH_OP_FTRUNC ? 1 : 0;
      size_t ps, pn;
      ldf(e, 0, in->a);
      w32(e, rt(0x53, 2, fop(dbl, 0x10), 1, 0, 0));                   /* fsgnjx f1, f0, f0 = |x| */
      li(e, T0, dbl ? 0x4330000000000000ull : 0x4b000000ull);          /* 2^52 / 2^23 */
      w32(e, rt(0x53, 0, dbl ? 0x79 : 0x78, 2, T0, 0));              /* fmv.{d,w}.x f2, t0 */
      w32(e, rt(0x53, 1, fop(dbl, 0x50), T1, 1, 2));                  /* flt t1, |x|, 2^52 */
      ps = brA(e, BEQ, T1, ZERO);                                     /* big or NaN: already integral */
      w32(e, rt(0x53, rm, fop(dbl, 0x60), T0, 0, 2));                 /* fcvt.l.{s,d} t0, f0, rm */
      w32(e, rt(0x53, 0, fop(dbl, 0x68), 1, T0, 2));                  /* fcvt.{s,d}.l f1, t0 */
      w32(e, rt(0x53, 0, fop(dbl, 0x10), 0, 1, 0));                   /* fsgnj f0, f1, f0: keep the sign (-0) */
      hereB(e, ps);
      w32(e, rt(0x53, 2, fop(dbl, 0x50), T1, 0, 0));                  /* feq t1, f0, f0 */
      pn = brA(e, BNE, T1, ZERO);
      li(e, T0, dbl ? 0x7ff8000000000000ull : 0x7fc00000u);
      w32(e, rt(0x53, 0, dbl ? 0x79 : 0x78, 0, T0, 0));
      hereB(e, pn);
      stf(e, in->res, 0);
      return true;
    }
    case RCH_OP_FABS:
      ld(e, T0, in->a, EXT_Z);
      li(e, T1, t == RCH_F32 ? 0x7fffffffu : 0x7fffffffffffffffull);
      alu(e, 7, 0, T0, T0, T1);
      st(e, in->res, T0);
      return true;
    case RCH_OP_MEMMOVE: {
      size_t pf, top, pz1, pz2;
      ld(e, T0, in->a, EXT_Z); ld(e, T1, in->b, EXT_Z); ld(e, T2, in->c, EXT_Z);
      pf = brA(e, BGEU, T1, T0);                                      /* src >= dst: forward */
      top = e->code->len;
      pz1 = brA(e, BEQ, T2, ZERO);
      w32(e, it(0x13, 0, T2, T2, -1));
      alu(e, 0, 0, T3, T1, T2); w32(e, it(0x03, 4, T4, T3, 0));       /* lbu t4, src[n] */
      alu(e, 0, 0, T3, T0, T2); w32(e, stt(0x23, 0, T3, T4, 0));      /* sb t4, dst[n] */
      w32(e, encJ((int64_t)top - (int64_t)e->code->len));
      hereB(e, pf);
      top = e->code->len;
      pz2 = brA(e, BEQ, T2, ZERO);
      w32(e, it(0x03, 4, T3, T1, 0));
      w32(e, stt(0x23, 0, T0, T3, 0));
      w32(e, it(0x13, 0, T1, T1, 1));
      w32(e, it(0x13, 0, T0, T0, 1));
      w32(e, it(0x13, 0, T2, T2, -1));
      w32(e, encJ((int64_t)top - (int64_t)e->code->len));
      hereB(e, pz1); hereB(e, pz2);
      return true;
    }
    case RCH_OP_EQ: case RCH_OP_NE: case RCH_OP_ULT: case RCH_OP_ULE: case RCH_OP_SLT: case RCH_OP_SLE: {
      int ext = (in->op == RCH_OP_SLT || in->op == RCH_OP_SLE) ? EXT_S : EXT_Z;
      ld(e, T0, in->a, ext); ld(e, T1, in->b, ext);
      switch (in->op) {
        case RCH_OP_EQ: alu(e, 4, 0, T2, T0, T1); w32(e, it(0x13, 3, T2, T2, 1)); break;
        case RCH_OP_NE: alu(e, 4, 0, T2, T0, T1); snez(e, T2, T2); break;
        case RCH_OP_ULT: alu(e, 3, 0, T2, T0, T1); break;
        case RCH_OP_ULE: alu(e, 3, 0, T2, T1, T0); w32(e, it(0x13, 4, T2, T2, 1)); break;
        case RCH_OP_SLT: alu(e, 2, 0, T2, T0, T1); break;
        default: alu(e, 2, 0, T2, T1, T0); w32(e, it(0x13, 4, T2, T2, 1)); break;
      }
      st(e, in->res, T2);
      e->fuse_ok = true; e->fuse_op = in->op; e->fuse_res = in->res;
      return true;
    }
    case RCH_OP_FADD: case RCH_OP_FSUB: case RCH_OP_FMUL: case RCH_OP_FDIV: {
      uint32_t f7 = in->op == RCH_OP_FADD ? 0 : in->op == RCH_OP_FSUB ? 4 : in->op == RCH_OP_FMUL ? 8 : 12;
      ldf(e, 0, in->a); ldf(e, 1, in->b);
      w32(e, rt(0x53, 0, fop(t == RCH_F64, f7), 0, 0, 1));
      stf(e, in->res, 0);
      return true;
    }
    case RCH_OP_FNEG:
      ld(e, T0, in->a, EXT_Z);
      li(e, T1, t == RCH_F32 ? 0x80000000u : (uint64_t)1 << 63);
      alu(e, 4, 0, T0, T0, T1);
      st(e, in->res, T0);
      return true;
    case RCH_OP_FCMP_EQ: case RCH_OP_FCMP_LT: case RCH_OP_FCMP_LE: case RCH_OP_FCMP_UNO: {
      bool dbl = e->f->vtype[in->a] == RCH_F64;
      ldf(e, 0, in->a); ldf(e, 1, in->b);
      if (in->op == RCH_OP_FCMP_UNO) {
        w32(e, rt(0x53, 2, fop(dbl, 0x50), T0, 0, 0));
        w32(e, rt(0x53, 2, fop(dbl, 0x50), T1, 1, 1));
        alu(e, 7, 0, T0, T0, T1);
        w32(e, it(0x13, 4, T0, T0, 1));
      } else {
        w32(e, rt(0x53, in->op == RCH_OP_FCMP_EQ ? 2 : in->op == RCH_OP_FCMP_LT ? 1 : 0, fop(dbl, 0x50), T0, 0, 1));
      }
      st(e, in->res, T0);
      return true;
    }
    case RCH_OP_ZEXT: case RCH_OP_TRUNC: case RCH_OP_BITCAST: case RCH_OP_PTRTOINT: case RCH_OP_INTTOPTR:
      ld(e, T0, in->a, EXT_Z); st(e, in->res, T0);
      return true;
    case RCH_OP_SEXT: ld(e, T0, in->a, EXT_S); st(e, in->res, T0); return true;
    case RCH_OP_FPTOSI: f2i(e, in, true); return true;
    case RCH_OP_FPTOUI: f2i(e, in, false); return true;
    case RCH_OP_SITOFP: i2f(e, in, true); return true;
    case RCH_OP_UITOFP: i2f(e, in, false); return true;
    case RCH_OP_FPEXT:
      ldf(e, 0, in->a); w32(e, rt(0x53, 0, 0x21, 0, 0, 0)); stf(e, in->res, 0);   /* fcvt.d.s */
      return true;
    case RCH_OP_FPTRUNC:
      ldf(e, 0, in->a); w32(e, rt(0x53, 0, 0x20, 0, 0, 1)); stf(e, in->res, 0);   /* fcvt.s.d */
      return true;
    case RCH_OP_LOAD:
      ld(e, T1, in->a, EXT_Z);
      ld_mem(e, T0, T1, 0, tbytes(t), EXT_Z);
      st(e, in->res, T0);
      return true;
    case RCH_OP_STORE:
      ld(e, T1, in->a, EXT_Z); ld(e, T0, in->b, EXT_Z);
      st_mem(e, T0, T1, 0, tbytes(t));
      return true;
    case RCH_OP_SLOTADDR:
      addi(e, T0, S0, e->slot_off[in->a]);
      st(e, in->res, T0);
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
      if (isf(t2)) {
        int x = isf(r1) ? 11 : 10;
        if (isset) ldf(e, x, in->a); else stf(e, in->res, x);
      } else {
        int r = isf(r1) ? A0 : A0 + 1;
        if (isset) ldarg(e, r, in->a); else st(e, in->res, r);
      }
      return true;
    }
    case RCH_OP_SALLOC:
      ld(e, T0, in->a, EXT_Z);
      addi(e, T0, T0, 15);
      li(e, T1, ~(uint64_t)15);
      alu(e, 7, 0, T0, T0, T1);
      w32(e, rt(0x33, 0, 0x20, SP, SP, T0));                /* sub sp, sp, t0 */
      mv(e, T0, SP);
      st(e, in->res, T0);
      return true;
    case RCH_OP_SSAVE:
      mv(e, T0, SP);
      st(e, in->res, T0);
      return true;
    case RCH_OP_SRESTORE:
      ld(e, T0, in->a, EXT_Z);
      mv(e, SP, T0);
      return true;
    case RCH_OP_ARGAREA:
      addi(e, T0, S0, e->frame);
      st(e, in->res, T0);
      return true;
    case RCH_OP_GLOBALADDR:
      if (!(in->a & RCH_SYM_FUNC_BIT) && (e->m->globals[in->a].flags & RCH_GF_TLS)) {
        pcrel_pair(e, T1, objsym(e, in->a), RELOC_TLSIE_PAGE21, RELOC_TLSIE_LO12, true);
        alu(e, 0, 0, T0, T1, TP);
        st(e, in->res, T0);
        return true;
      }
      sym_addr(e, T0, in->a);
      st(e, in->res, T0);
      return true;
    case RCH_OP_MEMCPY: {
      size_t top, p;
      ld(e, T0, in->a, EXT_Z); ld(e, T1, in->b, EXT_Z); ld(e, T2, in->c, EXT_Z);
      top = e->code->len;
      p = brA(e, BEQ, T2, ZERO);
      w32(e, it(0x03, 4, T3, T1, 0));
      w32(e, stt(0x23, 0, T0, T3, 0));
      w32(e, it(0x13, 0, T1, T1, 1));
      w32(e, it(0x13, 0, T0, T0, 1));
      w32(e, it(0x13, 0, T2, T2, -1));
      w32(e, encJ((int64_t)top - (int64_t)e->code->len));
      hereB(e, p);
      return true;
    }
    case RCH_OP_MEMSET: {
      size_t top, p;
      ld(e, T0, in->a, EXT_Z); ld(e, T1, in->b, EXT_Z); ld(e, T2, in->c, EXT_Z);
      top = e->code->len;
      p = brA(e, BEQ, T2, ZERO);
      w32(e, stt(0x23, 0, T0, T1, 0));
      w32(e, it(0x13, 0, T0, T0, 1));
      w32(e, it(0x13, 0, T2, T2, -1));
      w32(e, encJ((int64_t)top - (int64_t)e->code->len));
      hereB(e, p);
      return true;
    }
    case RCH_OP_PTRADD:
      ld(e, T0, in->a, EXT_Z); ld(e, T1, in->b, EXT_S);
      alu(e, 0, 0, T0, T0, T1);
      st(e, in->res, T0);
      return true;
    case RCH_OP_BR:
      edge_moves(e, &in->edges[0]);
      if (in->edges[0].to->scratch != bi + 1) jmp_block(e, in->edges[0].to->scratch);
      return true;
    case RCH_OP_BRIF: {
      size_t p;
      if (fuse && fuse_res == in->a) p = br_false(e, fuse_op);
      else { ld(e, T0, in->a, EXT_Z); p = brA(e, BEQ, T0, ZERO); }
      edge_moves(e, &in->edges[0]);
      jmp_block(e, in->edges[0].to->scratch);
      hereB(e, p);
      edge_moves(e, &in->edges[1]);
      if (in->edges[1].to->scratch != bi + 1) jmp_block(e, in->edges[1].to->scratch);
      return true;
    }
    case RCH_OP_SWITCH: {
      swctx sc;
      uint32_t nc = in->nedges - 1, q;
      ld(e, T0, in->a, EXT_Z);
      sc.in = in; sc.t = t; sc.bi = bi;
      sc.ord = rch_arena_alloc(&e->scratch, (nc + 1) * 4, 4);
      for (q = 0; q < nc; q++) sc.ord[q] = q;
      sw_sort(&sc, nc);
      sw_range(e, &sc, 0, nc);
      return true;
    }
    case RCH_OP_RET:
      if (in->a != RCH_NOVAL) {
        if (isf(e->f->vtype[in->a])) ldf(e, 10, in->a); else ldarg(e, A0, in->a);
      }
      epilogue(e);
      return true;
    case RCH_OP_RAWCODE: { const rch_global *g = &e->m->globals[in->a]; rch_buf_put(e->code, g->init, g->init_len); return true; }
    case RCH_OP_UNREACHABLE: w32(e, 0); return true;
    case RCH_OP_TRAP: trap_inline(e, in->a); return true;
    case RCH_OP_CALL: case RCH_OP_CALL_INDIRECT: lower_call(e, in); return true;
    case RCH_OP_SELECT: {
      size_t p;
      ld(e, T1, in->a, EXT_Z); ld(e, T0, in->b, EXT_Z); ld(e, T2, in->c, EXT_Z);
      p = brA(e, BNE, T1, ZERO);
      mv(e, T0, T2);
      hereB(e, p);
      st(e, in->res, T0);
      return true;
    }
    case RCH_OP_ICONST: case RCH_OP_FCONST:
      if (in->op == RCH_OP_ICONST && e->isconst[in->res]) return true;
      li(e, T0, rch_ins_imm64(in));
      st(e, in->res, T0);
      return true;
    case RCH_OP_UADD_OVF: case RCH_OP_SADD_OVF: case RCH_OP_USUB_OVF: case RCH_OP_SSUB_OVF:
    case RCH_OP_UMUL_OVF: case RCH_OP_SMUL_OVF:
      lower_ovf(e, in);
      return true;
    case RCH_OP_ALOAD: {
      unsigned nb = tbytes(t);
      ld(e, T1, in->a, EXT_Z);
      align_check(e, T1, nb);
      w32(e, FENCE_RW_RW);
      ld_mem(e, T0, T1, 0, nb, EXT_Z);
      w32(e, FENCE_R_RW);
      st(e, in->res, T0);
      return true;
    }
    case RCH_OP_ASTORE: {
      unsigned nb = tbytes(t);
      ld(e, T1, in->a, EXT_Z); ld(e, T0, in->b, EXT_Z);
      align_check(e, T1, nb);
      w32(e, FENCE_RW_W);
      st_mem(e, T0, T1, 0, nb);
      w32(e, FENCE_RW_RW);
      return true;
    }
    case RCH_OP_ARMW_XCHG: case RCH_OP_ARMW_ADD: case RCH_OP_ARMW_SUB: case RCH_OP_ARMW_AND:
    case RCH_OP_ARMW_OR: case RCH_OP_ARMW_XOR: case RCH_OP_ACAS: {
      int r = lower_atomic_rmw(e, in);
      st(e, in->res, r);
      return true;
    }
    case RCH_OP_FENCE: w32(e, FENCE_RW_RW); return true;
    default:
      rch_diag_add(e->dl, "E0002", RCH_SEV_ERROR, (int32_t)e->f->index, -1, -1, "unsupported opcode 0x%04x", in->op);
      e->fail = true;
      return false;
  }
}

/* --------------------------------------------------------- functions */

static void emit_func_inner(em *e, rch_func *f) {
  size_t start, bi, maxn = 0, q;
  int64_t cur;
  uint32_t k, ng = 0, nx = 0, ns = 0;
  e->f = f;
  e->nfix = 0;
  e->last_loc = 0;
  e->va_area = false;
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
  e->saved_mask = rch_assign_callee_saved(e->m, (rch_func *)f, e->isconst, NSAVED, e->vreg, false);
  e->fvreg = rch_arena_alloc(&e->scratch, f->nvals + 1, 1);
  e->fsaved_mask = rch_assign_callee_saved(e->m, (rch_func *)f, e->isconst, NFSAVED, e->fvreg, true);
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
  { /* argarea users get the integer argument registers spilled right below the stack arguments (a contiguous va_list area) */
    size_t zb, zq;
    for (zb = 0; zb < f->nblocks && !e->va_area; zb++)
      for (zq = 0; zq < f->blocks[zb]->nins; zq++) if (f->blocks[zb]->ins[zq].op == RCH_OP_ARGAREA) { e->va_area = true; break; }
    if (e->va_area) cur = (cur + 15) / 16 * 16 + 64;
    else e->va_area = false;
  }
  if (cur > 0x3fffffff) { e->fail = true; return; }
  e->frame = (int32_t)((cur + 15) & ~15);

  while (e->code->len % 16) w32(e, 0x00000013u); /* nop */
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
  w32(e, stt(0x23, 3, SP, S0, 0));                /* sd s0, 0(sp) */
  w32(e, stt(0x23, 3, SP, RA, 8));                /* sd ra, 8(sp) */
  w32(e, it(0x13, 0, S0, SP, 0));                 /* mv s0, sp */
  e->fn_p2[f->index] = e->code->len;
  e->fn_frame[f->index] = e->frame;
  {
    unsigned rk, n = 0;
    for (rk = 0; rk < NSAVED; rk++) if (e->saved_mask >> rk & 1) memop(e, true, 0x23, 3, sreg((int)rk), S0, e->save_off + 8 * (int32_t)n++);
    for (rk = 0; rk < NFSAVED; rk++) if (e->fsaved_mask >> rk & 1) memop(e, true, 0x27, 3, freg_of((int)rk), S0, e->save_off + 8 * (int32_t)n++);
  }
  e->fn_p3[f->index] = e->code->len;
  e->fn_mask[f->index] = e->saved_mask;
  e->fn_fmask[f->index] = e->fsaved_mask;
  e->fn_saveoff[f->index] = e->save_off;
  if (e->va_area) {
    unsigned ai;
    for (ai = 0; ai < 8; ai++) memop(e, true, 0x23, 3, A0 + (int)ai, S0, e->frame - 64 + 8 * (int32_t)ai);
  }
  if (f->nblocks) {
    const rch_block *eb = f->blocks[0];
    for (k = 0; k < eb->nargs; k++) {
      unsigned t = f->vtype[eb->argv[k]];
      int32_t off = voff(e, eb->argv[k]);
      int pr = vr(e, eb->argv[k]);
      if (isf(t)) {
        int fv = e->fvreg[eb->argv[k]];
        if (nx < 8) {
          if (fv >= 0) fmv_ff(e, freg_of(fv), 10 + (int)nx++, t == RCH_F32);
          else memop(e, true, 0x27, t == RCH_F32 ? 2 : 3, 10 + (int)nx++, S0, off);
          continue;
        }
        if (fv >= 0) { memop(e, false, 0x07, t == RCH_F32 ? 2 : 3, freg_of(fv), S0, e->frame + 8 * (int64_t)ns++); continue; }
      } else if (ng < 8) {
        if (pr >= 0) mv(e, pr, A0 + (int)ng++); else st_mem(e, A0 + (int)ng++, S0, off, tbytes(t));
        continue;
      }
      if (pr >= 0) { memop(e, false, 0x03, 3, pr, S0, e->frame + 8 * (int64_t)ns++); continue; }
      memop(e, false, 0x03, 3, T0, S0, e->frame + 8 * (int64_t)ns++);
      memop(e, true, 0x23, 3, T0, S0, off);
    }
  }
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
    int64_t d = (int64_t)e->block_off[e->fixes[q].target] - (int64_t)e->fixes[q].pos;
    if (d < -(1 << 20) || d >= (1 << 20)) { e->fail = true; return; }
    rch_buf_patch32(e->code, e->fixes[q].pos, encJ(d));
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

/* .eh_frame: code align 1, data align -8, return column ra (x1); CFA is sp, then s0 once it is set */
static void emit_ehframe(em *e) {
  int32_t sec = rch_obj_add_section(e->o, ".eh_frame", SEC_EHFRAME, SECF_READ | SECF_ALLOC, 8);
  rch_buf *b = &e->o->secs[sec].data;
  size_t cie = b->len, i, at, end;
  static const uint8_t cie_body[] = {1, 'z', 'R', 0, 1, 0x78, 1, 1, 0x1b, 0x0c, 2, 0};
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
    rch_buf_u8(b, 0x04); rch_buf_u32(b, (uint32_t)(e->fn_p1[i] - s->value));
    rch_buf_u8(b, 0x0e); uleb(b, fr);
    rch_buf_u8(b, 0x04); rch_buf_u32(b, (uint32_t)(e->fn_p2[i] - e->fn_p1[i]));
    rch_buf_u8(b, 0x0d); rch_buf_u8(b, S0);
    rch_buf_u8(b, 0x80u | S0); uleb(b, fr / 8);
    rch_buf_u8(b, 0x80u | RA); uleb(b, fr / 8 - 1);
    if (e->fn_mask[i] || e->fn_fmask[i]) {
      unsigned rk, n = 0;
      rch_buf_u8(b, 0x04); rch_buf_u32(b, (uint32_t)(e->fn_p3[i] - e->fn_p2[i]));
      for (rk = 0; rk < NSAVED; rk++) if (e->fn_mask[i] >> rk & 1) {
        rch_buf_u8(b, 0x80u | (unsigned)sreg((int)rk)); uleb(b, (fr - (uint32_t)e->fn_saveoff[i] - 8 * n) / 8);
        n++;
      }
      for (rk = 0; rk < NFSAVED; rk++) if (e->fn_fmask[i] >> rk & 1) {
        rch_buf_u8(b, 0x05); uleb(b, (uint32_t)(32 + freg_of((int)rk))); /* DW_CFA_offset_extended: f0 = DWARF register 32 */
        uleb(b, (fr - (uint32_t)e->fn_saveoff[i] - 8 * n) / 8);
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

rch_status rch_riscv64_emit(rch_module *m, int os, unsigned options, rch_obj **out, rch_diag_list *dl) {
  em E, *e = &E;
  rch_obj *o;
  size_t i;
  memset(e, 0, sizeof *e);
  rch_arena_init(&e->scratch, m->host);
  if (os != OS_LINUX) {
    rch_diag_add(dl, "E0001", RCH_SEV_ERROR, -1, -1, -1, "the RISC-V backend only supports Linux");
    return RCH_ERR_SELECT;
  }
  o = rch_obj_new(m->host, ARCH_RISCV64, os);
  if (!o) return RCH_ERR_NOMEM;
  e->m = m; e->o = o; e->dl = dl;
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
  if (!(options & RCH_OPT_NO_UNWIND)) emit_ehframe(e);
  if (!(options & RCH_OPT_NO_DEBUG)) rch_emit_dwarf(e->m, e->o, OS_LINUX, e->text_sec, e->fsym, e->lines, e->nlines, e->code->len);
  rch_obj_add_section(o, ".note.GNU-stack", SEC_NOTE_STACK, 0, 1);
  *out = o;
  return RCH_OK;
}
