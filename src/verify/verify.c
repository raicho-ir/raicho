/* verify.c - IR verifier (spec section 11): levels L1 structure, L2 types, L3 dominance */
#include "../cfg.h"

typedef struct vctx {
  const rch_module *m;
  const rch_func *f;
  rch_diag_list *dl;
  int32_t fi;
  int32_t bi, ii; /* current location */
} vctx;

#define E(c, code, ...) rch_diag_add((c)->dl, code, RCH_SEV_ERROR, (c)->fi, (c)->bi, (c)->ii, __VA_ARGS__)
#define W(c, code, ...) rch_diag_add((c)->dl, code, RCH_SEV_WARNING, (c)->fi, (c)->bi, (c)->ii, __VA_ARGS__)

#define MAX_FUNC_INS 1000000u
#define MAX_FUNC_BLOCKS 100000u
#define MAX_BLOCK_ARGS 65535u
#define MAX_CALL_ARGS 4096u
#define MAX_SWITCH_CASES 1000000u
#define MAX_SLOT_TOTAL ((uint64_t)1 << 30)

static unsigned tv(const vctx *c, uint32_t v) { return v < c->f->nvals ? c->f->vtype[v] : 0xff; }

static bool val_ok(vctx *c, uint32_t v, const char *what) {
  if (v >= c->f->nvals) {
    E(c, "V0007", "%s: value index %u out of range", what, v);
    return false;
  }
  return true;
}

static bool is_scalar(unsigned t) { return rch_type_is_int(t) || rch_type_is_float(t) || t == RCH_PTR; }

static void check_type_eq(vctx *c, uint32_t v, unsigned want, const char *what) {
  unsigned got = tv(c, v);
  if (got != want)
    E(c, "V0201", "%s has type %s, expected %s", what, got == 0xff ? "?" : rch_type_name(got), rch_type_name(want));
}

static void check_edge(vctx *c, const rch_edge *e, const rch_func *f) {
  uint32_t k;
  const rch_block *to = e->to;
  if (!to) { E(c, "V0007", "branch target missing"); return; }
  if (to->func != f) { E(c, "V0106", "branch target belongs to another function"); return; }
  if (f->nblocks && to == f->blocks[0]) E(c, "V0105", "branch to the entry block");
  if (e->nargs != to->nargs) {
    E(c, "V0209", "branch passes %u arguments, target takes %u", e->nargs, to->nargs);
    return;
  }
  for (k = 0; k < e->nargs; k++) {
    if (!val_ok(c, e->args[k], "branch argument")) continue;
    if (tv(c, e->args[k]) != to->argty[k])
      E(c, "V0210", "branch argument %u has type %s, target expects %s", k, rch_type_name(tv(c, e->args[k])), rch_type_name(to->argty[k]));
  }
}

static void check_args(vctx *c, const rch_ins *i, const rch_sigdef *sd) {
  uint32_t k;
  if (i->nargs > MAX_CALL_ARGS) { E(c, "V0501", "call has %u arguments", i->nargs); return; }
  if (i->nargs != sd->nparams) {
    E(c, "V0211", "call passes %u arguments, signature takes %u", i->nargs, sd->nparams);
    return;
  }
  for (k = 0; k < i->nargs; k++) {
    if (!val_ok(c, i->args[k], "call argument")) continue;
    if (tv(c, i->args[k]) != (sd->params[k] & 0x0f))
      E(c, "V0211", "call argument %u has type %s, expected %s", k, rch_type_name(tv(c, i->args[k])), rch_type_name(sd->params[k] & 0x0f));
  }
}

static void check_flags(vctx *c, const rch_ins *i, const rch_opinfo *oi) {
  uint8_t fl = i->flags;
  bool mem = oi->cls == CL_LOAD || oi->cls == CL_STORE;
  bool atomic = (oi->flags & OPF_ATOMIC) && oi->cls != CL_FENCE;
  if (fl & RCH_FLAG_RESERVED) E(c, "V0404", "reserved flag bit 3 is set");
  if ((fl & RCH_ORDER_MASK)) {
    if (atomic) E(c, "V0403", "memory ordering bits need an extension that is not declared");
    else E(c, "V0404", "ordering bits are only meaningful for atomic instructions");
  }
  if (!mem && (fl >> RCH_ALIGN_SHIFT)) E(c, "V0404", "alignment bits on an instruction that has none");
  if ((fl & RCH_FLAG_VOLATILE) && (!mem || !(c->m->req_exts & (1u << RCH_EXT_VOLATILE))))
    E(c, "V0404", "volatile flag used without extension 0x06 on a load/store");
  if (mem && i->type && (1u << (fl >> RCH_ALIGN_SHIFT)) > rch_type_bytes(i->type))
    E(c, "V0205", "alignment %u exceeds the access width", 1u << (fl >> RCH_ALIGN_SHIFT));
}

static void check_ins(vctx *c, const rch_ins *i, const rch_block *b) {
  const rch_module *m = c->m;
  const rch_opinfo *oi = rch_opinfo_get(i->op);
  unsigned t = i->type;
  if (!oi) { E(c, "V0007", "unknown opcode 0x%04x", i->op); return; }
  if (t > RCH_V128) { E(c, "V0007", "type id %u out of range", t); return; }
  /* operand range */
  if (((oi->vmask & VA) && i->a != RCH_NOVAL && !val_ok(c, i->a, "operand a")) ||
      ((oi->vmask & VB) && !val_ok(c, i->b, "operand b")) || ((oi->vmask & VC) && !val_ok(c, i->c, "operand c")))
    return;
  if ((oi->flags & OPF_TYPED) && !is_scalar(t) && oi->cls != CL_SWITCH) {
    E(c, "V0202", "'%s' used with type %s", oi->name, rch_type_name(t));
    return;
  }
  check_flags(c, i, oi);
  switch (oi->cls) {
    case CL_BIN:
      if (!rch_type_is_int(t)) { E(c, "V0202", "'%s' needs an integer type", oi->name); break; }
      check_type_eq(c, i->a, t, "operand a");
      check_type_eq(c, i->b, t, "operand b");
      break;
    case CL_UN:
      if (!rch_type_is_int(t)) { E(c, "V0202", "'%s' needs an integer type", oi->name); break; }
      check_type_eq(c, i->a, t, "operand");
      break;
    case CL_CMP:
      if (!rch_type_is_intlike(t)) { E(c, "V0202", "'%s' needs an integer or pointer type", oi->name); break; }
      check_type_eq(c, i->a, t, "operand a");
      check_type_eq(c, i->b, t, "operand b");
      break;
    case CL_FBIN: case CL_FCMP:
      if (!rch_type_is_float(t)) { E(c, "V0202", "'%s' needs a floating-point type", oi->name); break; }
      check_type_eq(c, i->a, t, "operand a");
      check_type_eq(c, i->b, t, "operand b");
      break;
    case CL_FUN:
      if (!rch_type_is_float(t)) { E(c, "V0202", "'%s' needs a floating-point type", oi->name); break; }
      check_type_eq(c, i->a, t, "operand");
      break;
    case CL_CONV: {
      unsigned s = tv(c, i->a), d = t;
      switch (i->op) {
        case RCH_OP_ZEXT: case RCH_OP_SEXT:
          if (!rch_type_is_int(s) || !rch_type_is_int(d)) E(c, "V0202", "%s needs integer types", oi->name);
          else if (rch_type_bits(d) <= rch_type_bits(s)) E(c, "V0203", "%s must widen (%s -> %s)", oi->name, rch_type_name(s), rch_type_name(d));
          break;
        case RCH_OP_TRUNC:
          if (!rch_type_is_int(s) || !rch_type_is_int(d)) E(c, "V0202", "trunc needs integer types");
          else if (rch_type_bits(d) >= rch_type_bits(s)) E(c, "V0203", "trunc must narrow (%s -> %s)", rch_type_name(s), rch_type_name(d));
          break;
        case RCH_OP_FPTOSI: case RCH_OP_FPTOUI:
          if (!rch_type_is_float(s) || !rch_type_is_int(d)) E(c, "V0202", "%s converts float to integer", oi->name);
          break;
        case RCH_OP_SITOFP: case RCH_OP_UITOFP:
          if (!rch_type_is_int(s) || !rch_type_is_float(d)) E(c, "V0202", "%s converts integer to float", oi->name);
          break;
        case RCH_OP_FPEXT:
          if (s != RCH_F32 || d != RCH_F64) E(c, "V0203", "fpext is f32 -> f64");
          break;
        case RCH_OP_FPTRUNC:
          if (s != RCH_F64 || d != RCH_F32) E(c, "V0203", "fptrunc is f64 -> f32");
          break;
        case RCH_OP_BITCAST:
          if (!((rch_type_is_int(s) && rch_type_is_float(d)) || (rch_type_is_float(s) && rch_type_is_int(d))))
            E(c, "V0202", "bitcast converts between integer and floating-point types");
          else if (rch_type_bits(s) != rch_type_bits(d)) E(c, "V0203", "bitcast needs equal widths");
          break;
        case RCH_OP_PTRTOINT:
          if (s != RCH_PTR) E(c, "V0201", "ptrtoint operand must be ptr");
          else if (!rch_type_is_int(d) || rch_type_bits(d) != RCH_PTR_BITS) E(c, "V0204", "ptrtoint result must be %u bits wide", RCH_PTR_BITS);
          break;
        case RCH_OP_INTTOPTR:
          if (d != RCH_PTR) E(c, "V0201", "inttoptr result must be ptr");
          else if (!rch_type_is_int(s) || rch_type_bits(s) != RCH_PTR_BITS) E(c, "V0204", "inttoptr operand must be %u bits wide", RCH_PTR_BITS);
          break;
      }
      break;
    }
    case CL_LOAD:
      check_type_eq(c, i->a, RCH_PTR, "address");
      break;
    case CL_STORE:
      check_type_eq(c, i->a, RCH_PTR, "address");
      check_type_eq(c, i->b, t, "stored value");
      break;
    case CL_SLOTADDR:
      if (i->a >= c->f->nslots) E(c, "V0007", "stack slot %u out of range", i->a);
      break;
    case CL_GLOBALADDR:
      if ((i->a & RCH_SYM_FUNC_BIT) ? (i->a & ~RCH_SYM_FUNC_BIT) >= m->nfuncs : i->a >= m->nglobals)
        E(c, "V0007", "symbol out of range");
      break;
    case CL_RAWCODE:
      if ((i->a & RCH_SYM_FUNC_BIT) || i->a >= m->nglobals || !m->globals[i->a].has_init || !m->globals[i->a].init_len)
        E(c, "V0007", "rawcode needs an initialized data global");
      break;
    case CL_MEMCPY:
      check_type_eq(c, i->a, RCH_PTR, "destination");
      check_type_eq(c, i->b, RCH_PTR, "source");
      check_type_eq(c, i->c, RCH_I64, "length");
      break;
    case CL_MEMSET:
      check_type_eq(c, i->a, RCH_PTR, "destination");
      check_type_eq(c, i->b, RCH_I8, "byte value");
      check_type_eq(c, i->c, RCH_I64, "length");
      break;
    case CL_PTRADD:
      check_type_eq(c, i->a, RCH_PTR, "pointer");
      check_type_eq(c, i->b, RCH_I64, "offset");
      break;
    case CL_BR:
      if (i->nedges != 1) E(c, "V0007", "br needs exactly one edge"); else check_edge(c, &i->edges[0], c->f);
      break;
    case CL_BRIF:
      if (i->nedges != 2) { E(c, "V0007", "brif needs two edges"); break; }
      if (tv(c, i->a) != RCH_I8) E(c, "V0206", "brif condition must be i8");
      check_edge(c, &i->edges[0], c->f);
      check_edge(c, &i->edges[1], c->f);
      break;
    case CL_SWITCH: {
      uint32_t k, q;
      if (i->nedges < 1) { E(c, "V0007", "switch needs a default edge"); break; }
      if (!rch_type_is_int(t)) { E(c, "V0202", "switch needs an integer type"); break; }
      check_type_eq(c, i->a, t, "switch condition");
      if (i->nedges - 1 > MAX_SWITCH_CASES) E(c, "V0501", "switch has too many cases");
      for (k = 0; k < i->nedges; k++) check_edge(c, &i->edges[k], c->f);
      for (k = 0; k + 1 < i->nedges; k++) {
        if (i->cases[k] & ~rch_type_mask(t)) E(c, "V0207", "switch case value does not fit %s", rch_type_name(t));
        if (i->nedges - 1 <= 4096)
          for (q = 0; q < k; q++)
            if (i->cases[q] == i->cases[k]) { E(c, "V0207", "duplicate switch case"); break; }
      }
      if (i->nedges - 1 > 4096) {
        /* O(n log n) duplicate detection for large switches */
        uint64_t *tmp = rch_host_alloc(c->m->host, (i->nedges) * sizeof(uint64_t), 8);
        if (tmp) {
          uint32_t n = i->nedges - 1;
          memcpy(tmp, i->cases, n * 8);
          /* simple heap-free shell sort */
          { uint32_t gap, x, y; for (gap = n / 2; gap; gap /= 2) for (x = gap; x < n; x++) { uint64_t v = tmp[x]; for (y = x; y >= gap && tmp[y - gap] > v; y -= gap) tmp[y] = tmp[y - gap]; tmp[y] = v; } }
          for (k = 1; k < n; k++) if (tmp[k] == tmp[k - 1]) { E(c, "V0207", "duplicate switch case"); break; }
          rch_host_free(c->m->host, tmp, i->nedges * sizeof(uint64_t), 8);
        }
      }
      break;
    }
    case CL_RET: {
      const rch_sigdef *sd = rch_func_sigdef(c->f);
      if (sd->ret2 && (i == b->ins || i[-1].op != RCH_OP_SETRET2)) E(c, "V0201", "ret in a multi-register function needs a preceding setret2");
      if (sd->ret == RCH_VOID) {
        if (i->a != RCH_NOVAL) E(c, "V0201", "ret returns a value from a void function");
      } else if (i->a == RCH_NOVAL)
        E(c, "V0201", "ret without a value in a function returning %s", rch_type_name(sd->ret));
      else
        check_type_eq(c, i->a, sd->ret, "returned value");
      break;
    }
    case CL_SALLOC: check_type_eq(c, i->a, RCH_I64, "allocation size"); break;
    case CL_SRESTORE: check_type_eq(c, i->a, RCH_PTR, "saved stack pointer"); break;
    case CL_SETRET2: {
      const rch_sigdef *sd = rch_func_sigdef(c->f);
      size_t pos = (size_t)(i - b->ins), run = 1, q;
      if (!sd->ret2) E(c, "V0201", "setret2 in a function without a second return register");
      else if (t != sd->ret2) E(c, "V0201", "setret2 type %s, the signature has %s", rch_type_name(t), rch_type_name(sd->ret2));
      check_type_eq(c, i->a, t, "operand");
      for (q = pos + 1; q < b->nins && b->ins[q].op == RCH_OP_SETRET2; q++) run++;
      if (pos + run >= b->nins || b->ins[pos + run].op != RCH_OP_RET || (sd->ret2 && run > sd->nr2)) E(c, "V0201", "setret2 must directly precede ret (at most %u of them)", (unsigned)sd->nr2);
      break;
    }
    case CL_GETRET2: {
      const rch_sigdef *sd = NULL;
      size_t q = (size_t)(i - b->ins), cnt = 0;
      while (q > 0 && b->ins[q - 1].op == RCH_OP_GETRET2) { q--; cnt++; }
      if (q > 0) {
        const rch_ins *pc = &b->ins[q - 1];
        if (pc->op == RCH_OP_CALL && pc->a < m->nfuncs) sd = &m->sigs[m->funcs[pc->a]->sig];
        else if (pc->op == RCH_OP_CALL_INDIRECT && pc->aux < m->nsigs) sd = &m->sigs[pc->aux];
      }
      if (!sd || sd->ret2 != t || cnt >= sd->nr2) E(c, "V0201", "getret2 must directly follow a call with a matching multi-register signature");
      break;
    }
    case CL_CALL:
      if (i->a >= m->nfuncs) { E(c, "V0007", "call target %u out of range", i->a); break; }
      check_args(c, i, &m->sigs[m->funcs[i->a]->sig]);
      break;
    case CL_CALLI:
      check_type_eq(c, i->a, RCH_PTR, "callee");
      if (i->aux >= m->nsigs) { E(c, "V0007", "signature %u out of range", i->aux); break; }
      check_args(c, i, &m->sigs[i->aux]);
      break;
    case CL_SELECT:
      if (tv(c, i->a) != RCH_I8) E(c, "V0206", "select condition must be i8");
      check_type_eq(c, i->b, t, "operand b");
      check_type_eq(c, i->c, t, "operand c");
      break;
    case CL_ICONST:
      if (!rch_type_is_int(t)) { E(c, "V0202", "iconst needs i8..i64"); break; }
      if ((uint64_t)rch_sext_bits(rch_ins_imm64(i), rch_type_bits(t)) != rch_ins_imm64(i))
        E(c, "V0208", "iconst value does not fit %s", rch_type_name(t));
      break;
    case CL_FCONST:
      if (!rch_type_is_float(t)) { E(c, "V0202", "fconst needs f32 or f64"); break; }
      if (t == RCH_F32 && (rch_ins_imm64(i) >> 32)) E(c, "V0208", "fconst.f32 has bits above 32");
      break;
    case CL_OVF:
      if (!rch_type_is_int(t)) { E(c, "V0202", "'%s' needs an integer type", oi->name); break; }
      check_type_eq(c, i->a, t, "operand a");
      check_type_eq(c, i->b, t, "operand b");
      break;
    case CL_ALOAD: case CL_ASTORE: case CL_ARMW: case CL_ACAS:
      if (tv(c, i->a) != RCH_PTR) E(c, "V0401", "atomic address must be ptr");
      if (!rch_type_is_intlike(t)) { E(c, "V0402", "atomic type must be an integer or ptr"); break; }
      if (oi->vmask & VB) check_type_eq(c, i->b, t, "operand b");
      if (oi->vmask & VC) check_type_eq(c, i->c, t, "operand c");
      break;
    default: break;
  }
  (void)b;
}

static void verify_function(vctx *c, const rch_func *f) {
  size_t bi, j, nins_total = 0;
  uint32_t k;
  const rch_sigdef *sd = &c->m->sigs[f->sig];
  uint64_t slot_total = 0;
  rch_cfg *g;
  uint32_t *defblk, *defidx;
  uint32_t *uses;

  c->f = f;
  c->bi = c->ii = -1;
  if (f->sig >= c->m->nsigs) { E(c, "V0007", "signature index out of range"); return; }
  if (f->nblocks == 0) {
    if (f->link != RCH_LINK_EXTERN_DECL) E(c, "V0101", "function '%s' has no entry block", f->name);
    return;
  }
  if (f->nblocks > MAX_FUNC_BLOCKS) E(c, "V0501", "function has %u blocks", (unsigned)f->nblocks);
  for (k = 0; k < f->nslots; k++) slot_total += f->slots[k].size;
  if (slot_total > MAX_SLOT_TOTAL) E(c, "V0501", "stack slots total %llu bytes", (unsigned long long)slot_total);
  for (k = 0; k < f->nslots; k++)
    if (f->slots[k].align == 0 || (f->slots[k].align & (f->slots[k].align - 1))) E(c, "V0205", "stack slot %u alignment is not a power of two", k);

  /* ---- L1: structure */
  for (bi = 0; bi < f->nblocks; bi++) {
    const rch_block *b = f->blocks[bi];
    c->bi = (int32_t)bi;
    c->ii = -1;
    nins_total += b->nins;
    if (b->nargs > MAX_BLOCK_ARGS) E(c, "V0501", "block has %u arguments", b->nargs);
    if (bi > 0 && b->label && !strcmp(b->label, "entry")) E(c, "V0101", "block named 'entry' is not first");
    if (b->nins == 0 || !rch_ins_is_term(&b->ins[b->nins - 1])) {
      E(c, "V0102", "block has no terminator");
    }
    for (j = 0; j + 1 < b->nins; j++)
      if (rch_ins_is_term(&b->ins[j])) {
        c->ii = (int32_t)j;
        E(c, "V0103", "terminator in the middle of a block");
        break;
      }
  }
  if (nins_total > MAX_FUNC_INS) { c->bi = c->ii = -1; E(c, "V0501", "function has %u instructions", (unsigned)nins_total); }
  c->bi = 0; c->ii = -1;
  {
    const rch_block *e = f->blocks[0];
    if (e->nargs != sd->nparams) E(c, "V0104", "entry takes %u arguments, signature has %u", e->nargs, sd->nparams);
    else
      for (k = 0; k < e->nargs; k++)
        if (e->argty[k] != (sd->params[k] & 0x0f)) { E(c, "V0104", "entry argument %u has type %s, signature has %s", k, rch_type_name(e->argty[k]), rch_type_name(sd->params[k])); break; }
  }

  /* ---- L2: types (one linear pass) */
  {
    size_t idx = 0;
    for (bi = 0; bi < f->nblocks; bi++) {
      const rch_block *b = f->blocks[bi];
      for (j = 0; j < b->nins; j++, idx++) {
        const rch_ins *in = &b->ins[j];
        c->bi = (int32_t)bi;
        c->ii = (int32_t)idx;
        check_ins(c, in, b);
        if (in->res != RCH_NOVAL && in->res >= f->nvals) E(c, "V0007", "result id out of range");
      }
    }
  }

  /* ---- L3: definitions, block-arg scoping, dominance */
  g = rch_cfg_build((rch_func *)f);
  defblk = rch_host_alloc(c->m->host, (f->nvals + 1) * 4, 8);
  defidx = rch_host_alloc(c->m->host, (f->nvals + 1) * 4, 8);
  uses = rch_host_alloc(c->m->host, (f->nvals + 1) * 4, 8);
  for (k = 0; k < f->nvals; k++) defblk[k] = CFG_NONE;
  for (bi = 0; bi < f->nblocks; bi++) {
    const rch_block *b = f->blocks[bi];
    for (k = 0; k < b->nargs; k++)
      if (b->argv[k] < f->nvals) { defblk[b->argv[k]] = (uint32_t)bi; defidx[b->argv[k]] = CFG_NONE; }
    for (j = 0; j < b->nins; j++)
      if (b->ins[j].res != RCH_NOVAL && b->ins[j].res < f->nvals) {
        if (defblk[b->ins[j].res] != CFG_NONE) { c->bi = (int32_t)bi; c->ii = (int32_t)j; E(c, "V0007", "value %u defined twice", b->ins[j].res); }
        defblk[b->ins[j].res] = (uint32_t)bi;
        defidx[b->ins[j].res] = (uint32_t)j;
      }
  }
  {
    size_t idx = 0;
    for (bi = 0; bi < f->nblocks; bi++) {
      rch_block *b = f->blocks[bi];
      bool reach = rch_cfg_reachable(g, (uint32_t)bi);
      for (j = 0; j < b->nins; j++, idx++) {
        rch_ins *in = &b->ins[j];
        const rch_opinfo *oi = rch_opinfo_get(in->op);
        uint32_t *vals[3];
        int nv = 0, q;
        uint32_t e2, z;
        if (!oi) continue;
        c->bi = (int32_t)bi;
        c->ii = (int32_t)idx;
        if ((oi->vmask & VA) && in->a != RCH_NOVAL) vals[nv++] = &in->a;
        if (oi->vmask & VB) vals[nv++] = &in->b;
        if (oi->vmask & VC) vals[nv++] = &in->c;
        {
          /* gather all uses */
          uint32_t *list[3 + 1];
          for (q = 0; q < nv; q++) list[q] = vals[q];
          for (q = 0; q < nv; q++) {
            uint32_t v = *list[q];
            if (v >= f->nvals) continue;
            uses[v]++;
            if (defblk[v] == CFG_NONE) { E(c, "V0007", "use of undefined value %u", v); continue; }
            if (defidx[v] == CFG_NONE && defblk[v] != (uint32_t)bi) { E(c, "V0303", "block argument %u used outside its block", v); continue; }
            if (!reach) continue;
            if (defblk[v] == (uint32_t)bi) { if (defidx[v] != CFG_NONE && defidx[v] >= j) E(c, "V0301", "value %u used before its definition", v); }
            else if (!rch_cfg_dominates(g, defblk[v], (uint32_t)bi)) E(c, "V0302", "definition of value %u does not dominate this use", v);
          }
        }
        for (z = 0; z < in->nargs; z++) {
          uint32_t v = in->args[z];
          if (v >= f->nvals) continue;
          uses[v]++;
          if (defblk[v] == CFG_NONE) { E(c, "V0007", "use of undefined value %u", v); continue; }
          if (defidx[v] == CFG_NONE && defblk[v] != (uint32_t)bi) { E(c, "V0303", "block argument %u used outside its block", v); continue; }
          if (!reach) continue;
          if (defblk[v] == (uint32_t)bi) { if (defidx[v] != CFG_NONE && defidx[v] >= j) E(c, "V0301", "value %u used before its definition", v); }
          else if (!rch_cfg_dominates(g, defblk[v], (uint32_t)bi)) E(c, "V0302", "definition of value %u does not dominate this use", v);
        }
        for (e2 = 0; e2 < in->nedges; e2++)
          for (z = 0; z < in->edges[e2].nargs; z++) {
            uint32_t v = in->edges[e2].args[z];
            if (v >= f->nvals) continue;
            uses[v]++;
            if (defblk[v] == CFG_NONE) { E(c, "V0007", "use of undefined value %u", v); continue; }
            if (defidx[v] == CFG_NONE && defblk[v] != (uint32_t)bi) { E(c, "V0303", "block argument %u used outside its block", v); continue; }
            if (!reach) continue;
            if (defblk[v] == (uint32_t)bi) { if (defidx[v] != CFG_NONE && defidx[v] >= j) E(c, "V0301", "value %u used before its definition", v); }
            else if (!rch_cfg_dominates(g, defblk[v], (uint32_t)bi)) E(c, "V0302", "definition of value %u does not dominate this use", v);
          }
      }
    }
  }
  /* ---- warnings */
  c->ii = -1;
  for (bi = 0; bi < f->nblocks; bi++) {
    c->bi = (int32_t)bi;
    if (!rch_cfg_reachable(g, (uint32_t)bi)) W(c, "V0902", "block is unreachable");
  }
  {
    size_t idx = 0;
    for (bi = 0; bi < f->nblocks; bi++)
      for (j = 0; j < f->blocks[bi]->nins; j++, idx++) {
        const rch_ins *in = &f->blocks[bi]->ins[j];
        const rch_opinfo *oi = rch_opinfo_get(in->op);
        if (oi && in->res != RCH_NOVAL && in->res < f->nvals && !uses[in->res] && !(oi->flags & OPF_SIDEFX) && oi->cls != CL_CALL && oi->cls != CL_CALLI) {
          c->bi = (int32_t)bi; c->ii = (int32_t)idx;
          W(c, "V0903", "value %u is never used", in->res);
        }
      }
  }
  rch_host_free(c->m->host, defblk, (f->nvals + 1) * 4, 8);
  rch_host_free(c->m->host, defidx, (f->nvals + 1) * 4, 8);
  rch_host_free(c->m->host, uses, (f->nvals + 1) * 4, 8);
  rch_cfg_free(g);
}

rch_status rch_v1_verify(rch_module *m, unsigned flags, rch_diag_list **out) {
  rch_diag_list *dl = rch_diag_new(m->host);
  vctx c;
  size_t fi;
  rch_status st = RCH_OK;
  if (!dl) return RCH_ERR_NOMEM;
  memset(&c, 0, sizeof c);
  c.m = m;
  c.dl = dl;
  if (m->req_exts & ~RCH_SUPPORTED_REQUIRED_EXTS) {
    c.fi = c.bi = c.ii = -1;
    E(&c, "V0003", "unknown or unsupported required extension");
  }
  for (fi = 0; fi < m->nfuncs; fi++) {
    c.fi = (int32_t)fi;
    verify_function(&c, m->funcs[fi]);
  }
  if (dl->errors) st = RCH_ERR_VERIFY;
  else if ((flags & RCH_VERIFY_STRICT) && dl->n) st = RCH_ERR_VERIFY;
  if (out) *out = dl; else rch_v1_diag_free(dl);
  return st;
}
