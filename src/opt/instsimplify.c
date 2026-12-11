/* instsimplify.c - constant folding, algebraic identities, strength reduction */
#include "opt.h"

typedef struct sctx {
  rch_func *f;
  bool *isc;
  uint64_t *cv; /* zero-extended constant value */
  uint32_t *repl;
} sctx;

static uint32_t resolve(const sctx *s, uint32_t v) {
  while (v < s->f->nvals && s->repl[v] != CFG_NONE) v = s->repl[v];
  return v;
}

static bool fold_ovf(unsigned op, unsigned bits, uint64_t a, uint64_t b) {
  uint64_t mask = bits >= 64 ? ~(uint64_t)0 : (((uint64_t)1 << bits) - 1);
  int64_t sa = rch_sext_bits(a, bits), sb = rch_sext_bits(b, bits), r;
  a &= mask; b &= mask;
  switch (op) {
    case RCH_OP_UADD_OVF: return bits >= 64 ? (a + b) < a : (a + b) > mask;
    case RCH_OP_USUB_OVF: return a < b;
    case RCH_OP_UMUL_OVF: return bits >= 64 ? (a != 0 && (a * b) / a != b) : (a * b) > mask;
    case RCH_OP_SADD_OVF: if (bits >= 64) return __builtin_add_overflow(sa, sb, &r); r = sa + sb; return r != rch_sext_bits((uint64_t)r, bits);
    case RCH_OP_SSUB_OVF: if (bits >= 64) return __builtin_sub_overflow(sa, sb, &r); r = sa - sb; return r != rch_sext_bits((uint64_t)r, bits);
    default: if (bits >= 64) return __builtin_mul_overflow(sa, sb, &r); r = sa * sb; return r != rch_sext_bits((uint64_t)r, bits);
  }
}

/* try to fold a binary op on two constants */
bool rch_fold_bin(unsigned op, unsigned t, uint64_t a, uint64_t b, uint64_t *out) {
  unsigned bits = rch_type_bits(t);
  uint64_t m = rch_type_mask(t);
  int64_t sa = rch_sext_bits(a, bits), sb = rch_sext_bits(b, bits);
  switch (op) {
    case RCH_OP_ADD: *out = (a + b) & m; return true;
    case RCH_OP_SUB: *out = (a - b) & m; return true;
    case RCH_OP_MUL: *out = (a * b) & m; return true;
    case RCH_OP_AND: *out = a & b; return true;
    case RCH_OP_OR: *out = a | b; return true;
    case RCH_OP_XOR: *out = a ^ b; return true;
    case RCH_OP_SHL: *out = (a << (b & (bits - 1))) & m; return true;
    case RCH_OP_LSHR: *out = a >> (b & (bits - 1)); return true;
    case RCH_OP_ASHR: *out = (uint64_t)(sa >> (b & (bits - 1))) & m; return true;
    case RCH_OP_UDIV: if (!b) return false; *out = a / b; return true;
    case RCH_OP_UREM: if (!b) return false; *out = a % b; return true;
    case RCH_OP_SDIV: case RCH_OP_SREM: {
      int64_t mn = bits >= 64 ? INT64_MIN : -(int64_t)((uint64_t)1 << (bits - 1));
      if (!sb || (sa == mn && sb == -1)) return false;
      *out = (uint64_t)(op == RCH_OP_SDIV ? sa / sb : sa % sb) & m;
      return true;
    }
    case RCH_OP_EQ: *out = a == b; return true;
    case RCH_OP_NE: *out = a != b; return true;
    case RCH_OP_ULT: *out = a < b; return true;
    case RCH_OP_ULE: *out = a <= b; return true;
    case RCH_OP_SLT: *out = sa < sb; return true;
    case RCH_OP_SLE: *out = sa <= sb; return true;
    default:
      if (op >= RCH_OP_UADD_OVF && op <= RCH_OP_SMUL_OVF) { *out = fold_ovf(op, bits, a, b); return true; }
      return false;
  }
}

static void to_iconst(sctx *s, rch_ins *in, unsigned t, uint64_t v) {
  uint32_t res = in->res;
  uint32_t loc = in->loc;
  memset(in, 0, sizeof *in);
  in->op = RCH_OP_ICONST;
  in->type = (uint8_t)t;
  in->res = res;
  in->loc = loc;
  rch_ins_set_imm64(in, (uint64_t)rch_sext_bits(v, rch_type_bits(t)));
  s->isc[res] = true;
  s->cv[res] = v & rch_type_mask(t);
}

static int ispow2(uint64_t v) {
  int k = 0;
  if (!v || (v & (v - 1))) return -1;
  while (!(v & 1)) { v >>= 1; k++; }
  return k;
}

/* returns: 0 nothing, 1 rewritten in place to a constant, 2 replaced by value `*rv` (instruction removable) */
static int simplify(sctx *s, rch_ins *in, uint32_t *rv, rch_block *b, uint32_t *at) {
  const rch_opinfo *oi = rch_opinfo_get(in->op);
  unsigned t = in->type, bits = rch_type_bits(t);
  uint64_t m = rch_type_mask(t), out;
  uint32_t a = in->a, c2 = in->b;
  bool ca, cb;
  if (!oi || in->res == RCH_NOVAL) return 0;
  if (oi->cls == CL_BIN || oi->cls == CL_CMP || oi->cls == CL_OVF) {
    if (oi->cls == CL_CMP && !rch_type_is_int(t)) goto cmp_same_only;
    ca = s->isc[a]; cb = s->isc[c2];
    if (ca && cb) {
      if (rch_fold_bin(in->op, t, s->cv[a], s->cv[c2], &out)) {
        to_iconst(s, in, (oi->cls == CL_BIN) ? t : RCH_I8, out);
        return 1;
      }
      return 0;
    }
    if (ca && !cb && (oi->flags & OPF_COMM)) {
      uint32_t tmp = in->a; in->a = in->b; in->b = tmp;
      a = in->a; c2 = in->b; ca = false; cb = true;
    }
    if (oi->cls == CL_BIN && cb) {
      uint64_t k = s->cv[c2];
      switch (in->op) {
        case RCH_OP_ADD: case RCH_OP_SUB: case RCH_OP_OR: case RCH_OP_XOR:
          if (k == 0) { *rv = a; return 2; }
          if (in->op == RCH_OP_OR && k == m) { to_iconst(s, in, t, m); return 1; }
          break;
        case RCH_OP_MUL:
          if (k == 1) { *rv = a; return 2; }
          if (k == 0) { to_iconst(s, in, t, 0); return 1; }
          { int sh = ispow2(k);
            if (sh > 0) {
              rch_ins z;
              memset(&z, 0, sizeof z);
              z.op = RCH_OP_ICONST; z.type = (uint8_t)t; z.res = rch_func_newval(s->f, t);
              rch_ins_set_imm64(&z, (uint64_t)sh);
              s->repl = s->repl; /* arrays are sized by the caller to cover new ids (see pass entry) */
              rch_block_insert(b, *at, &z);
              (*at)++;
              in = &b->ins[*at];
              in->op = RCH_OP_SHL; in->b = z.res;
              s->isc[z.res] = true; s->cv[z.res] = (uint64_t)sh;
              return 0;
            } }
          break;
        case RCH_OP_AND:
          if (k == 0) { to_iconst(s, in, t, 0); return 1; }
          if (k == m) { *rv = a; return 2; }
          break;
        case RCH_OP_SHL: case RCH_OP_LSHR: case RCH_OP_ASHR:
          if ((k & (bits - 1)) == 0) { *rv = a; return 2; }
          break;
        case RCH_OP_UDIV: case RCH_OP_SDIV:
          if (k == 1) { *rv = a; return 2; }
          if (in->op == RCH_OP_UDIV) {
            int sh = ispow2(k);
            if (sh > 0) {
              rch_ins z;
              memset(&z, 0, sizeof z);
              z.op = RCH_OP_ICONST; z.type = (uint8_t)t; z.res = rch_func_newval(s->f, t);
              rch_ins_set_imm64(&z, (uint64_t)sh);
              rch_block_insert(b, *at, &z);
              (*at)++;
              in = &b->ins[*at];
              in->op = RCH_OP_LSHR; in->b = z.res;
              s->isc[z.res] = true; s->cv[z.res] = (uint64_t)sh;
              return 0;
            }
          }
          break;
        case RCH_OP_UREM: case RCH_OP_SREM:
          if (k == 1) { to_iconst(s, in, t, 0); return 1; }
          if (in->op == RCH_OP_UREM && ispow2(k) > 0) {
            rch_ins z;
            memset(&z, 0, sizeof z);
            z.op = RCH_OP_ICONST; z.type = (uint8_t)t; z.res = rch_func_newval(s->f, t);
            rch_ins_set_imm64(&z, (uint64_t)rch_sext_bits(k - 1, bits));
            rch_block_insert(b, *at, &z);
            (*at)++;
            in = &b->ins[*at];
            in->op = RCH_OP_AND; in->b = z.res;
            s->isc[z.res] = true; s->cv[z.res] = k - 1;
            return 0;
          }
          break;
      }
    }
  cmp_same_only:
    if (a == c2) {
      switch (in->op) {
        case RCH_OP_SUB: case RCH_OP_XOR: to_iconst(s, in, t, 0); return 1;
        case RCH_OP_AND: case RCH_OP_OR: *rv = a; return 2;
        case RCH_OP_EQ: case RCH_OP_ULE: case RCH_OP_SLE: to_iconst(s, in, RCH_I8, 1); return 1;
        case RCH_OP_NE: case RCH_OP_ULT: case RCH_OP_SLT: to_iconst(s, in, RCH_I8, 0); return 1;
      }
    }
    return 0;
  }
  switch (oi->cls) {
    case CL_UN:
      if (s->isc[a]) {
        uint64_t x = s->cv[a] & m, r;
        unsigned bits = rch_type_bits(t);
        switch (in->op) {
          case RCH_OP_NEG: r = (0 - x) & m; break;
          case RCH_OP_NOT: r = ~x & m; break;
          case RCH_OP_CTPOP: r = (uint64_t)__builtin_popcountll(x); break;
          case RCH_OP_CLZ: r = x ? (uint64_t)__builtin_clzll(x) - (64 - bits) : bits; break;
          case RCH_OP_CTZ: r = x ? (uint64_t)__builtin_ctzll(x) : bits; break;
          case RCH_OP_BSWAP: r = bits == 8 ? x : __builtin_bswap64(x) >> (64 - bits); break;
          default: return 0;
        }
        to_iconst(s, in, t, r);
        return 1;
      }
      return 0;
    case CL_CONV:
      if (!s->isc[a]) return 0;
      {
        unsigned st = s->f->vtype[a];
        if (in->op == RCH_OP_ZEXT || in->op == RCH_OP_PTRTOINT) { to_iconst(s, in, t, s->cv[a]); return 1; }
        if (in->op == RCH_OP_SEXT) { to_iconst(s, in, t, (uint64_t)rch_sext_bits(s->cv[a], rch_type_bits(st)) & m); return 1; }
        if (in->op == RCH_OP_TRUNC) { to_iconst(s, in, t, s->cv[a] & m); return 1; }
      }
      return 0;
    case CL_SELECT:
      if (s->isc[a]) { *rv = s->cv[a] ? in->b : in->c; return 2; }
      if (in->b == in->c) { *rv = in->b; return 2; }
      return 0;
    case CL_PTRADD:
      if (s->isc[in->b] && s->cv[in->b] == 0) { *rv = in->a; return 2; }
      return 0;
    default: return 0;
  }
}

typedef struct app_ctx { const sctx *s; } app_ctx;
static void apply_fn(void *c, uint32_t *v) { *v = resolve(((app_ctx *)c)->s, *v); }

void rch_pass_instsimplify(rch_opt_ctx *ctx, rch_func *f) {
  const rch_host_t *h = f->m->host;
  int round;
  if (!f->nblocks) return;
  for (round = 0; round < 8; round++) {
    sctx s;
    size_t bi;
    uint32_t j, cap = f->nvals + 4096;
    bool any = false;
    /* arrays are over-allocated: strength reduction may create new constants */
    s.f = f;
    s.isc = rch_host_alloc(h, cap, 1);
    s.cv = rch_host_alloc(h, (size_t)cap * 8, 8);
    s.repl = rch_host_alloc(h, (size_t)cap * 4, 8);
    for (j = 0; j < cap; j++) s.repl[j] = CFG_NONE;
    for (bi = 0; bi < f->nblocks; bi++)
      for (j = 0; j < f->blocks[bi]->nins; j++) {
        const rch_ins *in = &f->blocks[bi]->ins[j];
        if (in->op == RCH_OP_ICONST) { s.isc[in->res] = true; s.cv[in->res] = rch_ins_imm64(in) & rch_type_mask(in->type); }
      }
    for (bi = 0; bi < f->nblocks; bi++) {
      rch_block *b = f->blocks[bi];
      for (j = 0; j < b->nins; j++) {
        uint32_t rv = 0, before = j;
        int r;
        if (f->nvals + 8 >= cap) break; /* out of scratch space: stop for this round */
        r = simplify(&s, &b->ins[j], &rv, b, &j);
        if (r == 2) { s.repl[b->ins[j].res] = rv; any = true; }
        else if (r == 1) any = true;
        else if (j != before) any = true;
      }
    }
    if (any) {
      app_ctx ac;
      ac.s = &s;
      for (bi = 0; bi < f->nblocks; bi++) {
        rch_block *b = f->blocks[bi];
        for (j = 0; j < b->nins; j++) rch_ins_foreach_use(&b->ins[j], apply_fn, &ac);
      }
      for (bi = 0; bi < f->nblocks; bi++) {
        rch_block *b = f->blocks[bi];
        for (j = b->nins; j-- > 0;)
          if (b->ins[j].res != RCH_NOVAL && b->ins[j].res < cap && s.repl[b->ins[j].res] != CFG_NONE) rch_block_remove(b, j);
      }
    }
    rch_host_free(h, s.isc, cap, 1);
    rch_host_free(h, s.cv, (size_t)cap * 8, 8);
    rch_host_free(h, s.repl, (size_t)cap * 4, 8);
    if (!any) break;
  }
  rch_opt_localize_args(f);
}
