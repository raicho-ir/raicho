/* interp.c - reference interpreter (spec section 16.1): the semantic oracle.
 * Deliberately naive.  Shares only the parser and verifier with the optimizer. */
#include <math.h>
#include "../internal.h"

#define FUNC_TAG ((uint64_t)1 << 62)
#define MAX_DEPTH 2000

typedef struct region {
  uint8_t *data;
  uint8_t *init; /* NULL = fully initialized */
  uint64_t size;
  bool alive;
} region;

typedef struct ext_entry {
  const char *name;
  rch_extern_fn fn;
  void *ctx;
} ext_entry;

struct rch_interp {
  const rch_module *m;
  const rch_host_t *host;
  region *regs;
  size_t nregs, capregs;
  uint64_t *gbase; /* global pointer values */
  uint64_t fuel, steps;
  ext_entry *ext;
  size_t next, capext;
  int depth;
  /* outcome of the current run */
  rch_run_kind kind;
  uint32_t trap_code;
  char reason[96];
};

typedef struct frame {
  const rch_func *f;
  uint64_t *regv;
  uint64_t *slotptr;
} frame;

/* ----------------------------------------------------------- utilities */

static void set_ub(rch_interp *it, const char *msg) {
  if (it->kind == RCH_RUN_OK) {
    it->kind = RCH_RUN_UB;
    strncpy(it->reason, msg, sizeof it->reason - 1);
  }
}
static void set_trap(rch_interp *it, uint32_t code) {
  if (it->kind == RCH_RUN_OK) {
    it->kind = RCH_RUN_TRAP;
    it->trap_code = code;
  }
}
static void set_timeout(rch_interp *it, const char *msg) {
  if (it->kind == RCH_RUN_OK) {
    it->kind = RCH_RUN_TIMEOUT;
    strncpy(it->reason, msg, sizeof it->reason - 1);
  }
}

static uint32_t region_new(rch_interp *it, uint64_t size, bool track_init) {
  region r;
  memset(&r, 0, sizeof r);
  r.size = size;
  r.alive = true;
  r.data = rch_host_alloc(it->host, size ? (size_t)size : 1, 16);
  if (track_init) r.init = rch_host_alloc(it->host, size ? (size_t)size : 1, 1);
  if (it->nregs >= it->capregs) {
    size_t nc = it->capregs ? it->capregs * 2 : 64;
    region *n = rch_host_alloc(it->host, nc * sizeof(region), 8);
    if (it->nregs) memcpy(n, it->regs, it->nregs * sizeof(region));
    rch_host_free(it->host, it->regs, it->capregs * sizeof(region), 8);
    it->regs = n;
    it->capregs = nc;
  }
  it->regs[it->nregs++] = r;
  return (uint32_t)it->nregs; /* ids start at 1 so that pointer 0 is never valid */
}

static void region_kill(rch_interp *it, uint32_t id) {
  region *r = &it->regs[id - 1];
  rch_host_free(it->host, r->data, r->size ? (size_t)r->size : 1, 16);
  rch_host_free(it->host, r->init, r->size ? (size_t)r->size : 1, 1);
  r->data = NULL;
  r->init = NULL;
  r->alive = false;
}

/* bounds-checked access: returns host pointer or NULL (and records UB) */
static uint8_t *access(rch_interp *it, uint64_t ptr, uint64_t len, bool write, bool need_init) {
  uint32_t id = (uint32_t)(ptr >> 32);
  uint64_t off = ptr & 0xffffffffu;
  region *r;
  if (ptr & FUNC_TAG) { set_ub(it, "memory access through a function pointer"); return NULL; }
  if (id == 0 || id > it->nregs) { set_ub(it, "access to unallocated memory"); return NULL; }
  r = &it->regs[id - 1];
  if (!r->alive) { set_ub(it, "access to a region whose lifetime has ended"); return NULL; }
  if (off > r->size || len > r->size - off) { set_ub(it, "out-of-bounds access"); return NULL; }
  if (r->init) {
    uint64_t k;
    if (write) for (k = 0; k < len; k++) r->init[off + k] = 1;
    else if (need_init) for (k = 0; k < len; k++) if (!r->init[off + k]) { set_ub(it, "read of uninitialized stack slot"); return NULL; }
  }
  return r->data + off;
}

static uint64_t rd_le(const uint8_t *p, unsigned n) {
  uint64_t v = 0;
  unsigned k;
  for (k = 0; k < n; k++) v |= (uint64_t)p[k] << (8 * k);
  return v;
}
static void wr_le(uint8_t *p, unsigned n, uint64_t v) {
  unsigned k;
  for (k = 0; k < n; k++) p[k] = (uint8_t)(v >> (8 * k));
}

/* NaN canonicalization (spec 6.2) */
static uint64_t canon(unsigned type, uint64_t bits) {
  if (type == RCH_F32) {
    uint32_t u = (uint32_t)bits;
    float f;
    memcpy(&f, &u, 4);
    if (f != f) return 0x7fc00000u;
  } else {
    double d;
    memcpy(&d, &bits, 8);
    if (d != d) return 0x7ff8000000000000ull;
  }
  return bits;
}
void rch_float_canon(unsigned type, uint64_t *bits) { *bits = canon(type, *bits); }

static double f64of(uint64_t b) { double d; memcpy(&d, &b, 8); return d; }
static float f32of(uint64_t b) { uint32_t u = (uint32_t)b; float f; memcpy(&f, &u, 4); return f; }
static uint64_t bits64(double d) { uint64_t b; memcpy(&b, &d, 8); return b; }
static uint64_t bits32(float f) { uint32_t u; memcpy(&u, &f, 4); return u; }

static uint64_t sat_fptosi(double d, unsigned bits) {
  int64_t mx = bits >= 64 ? INT64_MAX : (int64_t)(((uint64_t)1 << (bits - 1)) - 1);
  int64_t mn = bits >= 64 ? INT64_MIN : -mx - 1;
  if (d != d) return 0;
  if (d >= (double)mx + 1.0 || d >= 9223372036854775808.0) return (uint64_t)mx;
  if (d <= (double)mn) return (uint64_t)mn;
  return (uint64_t)(int64_t)d;
}
static uint64_t sat_fptoui(double d, unsigned bits) {
  uint64_t mx = bits >= 64 ? ~(uint64_t)0 : (((uint64_t)1 << bits) - 1);
  if (d != d || d <= 0.0) return 0;
  if (bits >= 64) {
    if (d >= 18446744073709551616.0) return mx;
    if (d >= 9223372036854775808.0) return (uint64_t)(int64_t)(d - 9223372036854775808.0) + ((uint64_t)1 << 63);
    return (uint64_t)(int64_t)d;
  }
  if (d >= (double)mx + 1.0) return mx;
  return (uint64_t)d;
}

static bool ovf_op(unsigned op, unsigned bits, uint64_t a, uint64_t b) {
  uint64_t mask = bits >= 64 ? ~(uint64_t)0 : (((uint64_t)1 << bits) - 1);
  int64_t sa = rch_sext_bits(a, bits), sb = rch_sext_bits(b, bits);
  a &= mask; b &= mask;
  switch (op) {
    case RCH_OP_UADD_OVF: return bits >= 64 ? (a + b) < a : ((a + b) > mask);
    case RCH_OP_USUB_OVF: return a < b;
    case RCH_OP_UMUL_OVF:
      if (bits >= 64) return a != 0 && (a * b) / a != b;
      return (a * b) > mask;
    case RCH_OP_SADD_OVF: {
      if (bits >= 64) { int64_t r; return __builtin_add_overflow(sa, sb, &r); }
      { int64_t r = sa + sb; return r != rch_sext_bits((uint64_t)r, bits); }
    }
    case RCH_OP_SSUB_OVF: {
      if (bits >= 64) { int64_t r; return __builtin_sub_overflow(sa, sb, &r); }
      { int64_t r = sa - sb; return r != rch_sext_bits((uint64_t)r, bits); }
    }
    case RCH_OP_SMUL_OVF: {
      if (bits >= 64) { int64_t r; return __builtin_mul_overflow(sa, sb, &r); }
      { int64_t r = sa * sb; return r != rch_sext_bits((uint64_t)r, bits); }
    }
  }
  return false;
}

/* ----------------------------------------------------------- execution */

static bool exec_function(rch_interp *it, const rch_func *f, const uint64_t *args, size_t nargs, uint64_t *ret);

static const rch_func *func_of_ptr(rch_interp *it, uint64_t p) {
  if (!(p & FUNC_TAG)) { set_ub(it, "call through a non-function pointer"); return NULL; }
  if ((p & ~FUNC_TAG) >= it->m->nfuncs) { set_ub(it, "call through an invalid function pointer"); return NULL; }
  return it->m->funcs[p & ~FUNC_TAG];
}

static uint64_t sym_ptr(rch_interp *it, uint32_t s) {
  if (s & RCH_SYM_FUNC_BIT) return FUNC_TAG | (s & ~RCH_SYM_FUNC_BIT);
  return it->gbase[s];
}

static bool call_ext(rch_interp *it, const rch_func *f, const uint64_t *args, size_t n, uint64_t *ret) {
  size_t k;
  for (k = 0; k < it->next; k++)
    if (!strcmp(it->ext[k].name, f->name)) {
      *ret = it->ext[k].fn(it->ext[k].ctx, args, n);
      return true;
    }
  set_ub(it, "call to an unresolved external function");
  return false;
}

static bool exec_function(rch_interp *it, const rch_func *f, const uint64_t *args, size_t nargs, uint64_t *ret) {
  const rch_module *m = it->m;
  const rch_sigdef *sd = &m->sigs[f->sig];
  const rch_block *b;
  uint64_t *regv, *slots = NULL;
  uint32_t *slotid = NULL;
  size_t k;
  uint32_t ip;
  bool ok = true;
  if (f->nblocks == 0) return call_ext(it, f, args, nargs, ret);
  if (++it->depth > MAX_DEPTH) { it->depth--; set_timeout(it, "call depth limit"); return false; }
  regv = rch_host_alloc(it->host, (f->nvals + 1) * sizeof(uint64_t), 8);
  slotid = rch_host_alloc(it->host, (f->nslots + 1) * sizeof(uint32_t), 4);
  (void)slots;
  for (k = 0; k < f->nslots; k++) slotid[k] = region_new(it, f->slots[k].size, true);
  b = f->blocks[0];
  for (k = 0; k < b->nargs && k < nargs; k++) regv[b->argv[k]] = args[k] & rch_type_mask(b->argty[k]);
  *ret = 0;
  for (;;) {
    bool jumped = false;
    for (ip = 0; ip < b->nins && !jumped; ip++) {
      const rch_ins *in = &b->ins[ip];
      const rch_opinfo *oi = rch_opinfo_get(in->op);
      unsigned t = in->type, bits = rch_type_bits(t);
      uint64_t mask = rch_type_mask(t);
      uint64_t A = 0, B = 0, C = 0, r = 0;
      if (++it->steps > it->fuel) { set_timeout(it, "fuel exhausted"); ok = false; goto done; }
      if (oi->vmask & VA && in->a != RCH_NOVAL) A = regv[in->a];
      if (oi->vmask & VB) B = regv[in->b];
      if (oi->vmask & VC) C = regv[in->c];
      switch (in->op) {
        case RCH_OP_ADD: r = A + B; break;
        case RCH_OP_SUB: r = A - B; break;
        case RCH_OP_MUL: r = A * B; break;
        case RCH_OP_UDIV: if (B == 0) { set_trap(it, RCH_TRAP_DIV); ok = false; goto done; } r = A / B; break;
        case RCH_OP_UREM: if (B == 0) { set_trap(it, RCH_TRAP_DIV); ok = false; goto done; } r = A % B; break;
        case RCH_OP_SDIV: case RCH_OP_SREM: {
          int64_t sa = rch_sext_bits(A, bits), sb = rch_sext_bits(B, bits);
          int64_t mn = bits >= 64 ? INT64_MIN : -(int64_t)((uint64_t)1 << (bits - 1));
          if (sb == 0 || (sa == mn && sb == -1)) { set_trap(it, RCH_TRAP_DIV); ok = false; goto done; }
          r = (uint64_t)(in->op == RCH_OP_SDIV ? sa / sb : sa % sb);
          break;
        }
        case RCH_OP_AND: r = A & B; break;
        case RCH_OP_OR: r = A | B; break;
        case RCH_OP_XOR: r = A ^ B; break;
        case RCH_OP_SHL: r = A << (B & (bits - 1)); break;
        case RCH_OP_LSHR: r = A >> (B & (bits - 1)); break;
        case RCH_OP_ASHR: r = (uint64_t)(rch_sext_bits(A, bits) >> (B & (bits - 1))); break;
        case RCH_OP_NEG: r = 0 - A; break;
        case RCH_OP_NOT: r = ~A; break;
        case RCH_OP_CTPOP: r = (uint64_t)__builtin_popcountll(A); break;
        case RCH_OP_CLZ: r = A ? (uint64_t)__builtin_clzll(A) - (64 - bits) : bits; break;
        case RCH_OP_CTZ: r = A ? (uint64_t)__builtin_ctzll(A) : bits; break;
        case RCH_OP_BSWAP: r = bits == 8 ? A : __builtin_bswap64(A) >> (64 - bits); break;
        case RCH_OP_EQ: r = A == B; mask = 1; break;
        case RCH_OP_NE: r = A != B; mask = 1; break;
        case RCH_OP_ULT: r = A < B; mask = 1; break;
        case RCH_OP_ULE: r = A <= B; mask = 1; break;
        case RCH_OP_SLT: r = rch_sext_bits(A, bits) < rch_sext_bits(B, bits); mask = 1; break;
        case RCH_OP_SLE: r = rch_sext_bits(A, bits) <= rch_sext_bits(B, bits); mask = 1; break;
        case RCH_OP_FADD: case RCH_OP_FSUB: case RCH_OP_FMUL: case RCH_OP_FDIV:
          if (t == RCH_F32) {
            volatile float x = f32of(A), y = f32of(B), z;
            switch (in->op) { case RCH_OP_FADD: z = x + y; break; case RCH_OP_FSUB: z = x - y; break; case RCH_OP_FMUL: z = x * y; break; default: z = x / y; }
            r = canon(t, bits32(z));
          } else {
            volatile double x = f64of(A), y = f64of(B), z;
            switch (in->op) { case RCH_OP_FADD: z = x + y; break; case RCH_OP_FSUB: z = x - y; break; case RCH_OP_FMUL: z = x * y; break; default: z = x / y; }
            r = canon(t, bits64(z));
          }
          break;
        case RCH_OP_FABS: r = A & ~(t == RCH_F32 ? 0x80000000u : 0x8000000000000000ull); break;
        case RCH_OP_FSQRT: case RCH_OP_FFLOOR: case RCH_OP_FCEIL: case RCH_OP_FTRUNC: case RCH_OP_FNEAREST:
          if (t == RCH_F32) {
            volatile float x = f32of(A), z;
            switch (in->op) { case RCH_OP_FSQRT: z = sqrtf(x); break; case RCH_OP_FFLOOR: z = floorf(x); break; case RCH_OP_FCEIL: z = ceilf(x); break;
                              case RCH_OP_FTRUNC: z = truncf(x); break; default: z = nearbyintf(x); }
            r = canon(t, bits32(z));
          } else {
            volatile double x = f64of(A), z;
            switch (in->op) { case RCH_OP_FSQRT: z = sqrt(x); break; case RCH_OP_FFLOOR: z = floor(x); break; case RCH_OP_FCEIL: z = ceil(x); break;
                              case RCH_OP_FTRUNC: z = trunc(x); break; default: z = nearbyint(x); }
            r = canon(t, bits64(z));
          }
          break;
        case RCH_OP_FNEG: r = A ^ (t == RCH_F32 ? 0x80000000u : 0x8000000000000000ull); break;
        case RCH_OP_FCMP_EQ: case RCH_OP_FCMP_LT: case RCH_OP_FCMP_LE: case RCH_OP_FCMP_UNO: {
          double x = t == RCH_F32 ? (double)f32of(A) : f64of(A), y = t == RCH_F32 ? (double)f32of(B) : f64of(B);
          mask = 1;
          if (in->op == RCH_OP_FCMP_EQ) r = x == y; else if (in->op == RCH_OP_FCMP_LT) r = x < y;
          else if (in->op == RCH_OP_FCMP_LE) r = x <= y; else r = (x != x) || (y != y);
          break;
        }
        case RCH_OP_ZEXT: r = A; break;
        case RCH_OP_SEXT: r = (uint64_t)rch_sext_bits(A, rch_type_bits(m->funcs[f->index]->vtype[in->a])); break;
        case RCH_OP_TRUNC: r = A; break;
        case RCH_OP_FPTOSI: case RCH_OP_FPTOUI: {
          unsigned st = f->vtype[in->a];
          double d = st == RCH_F32 ? (double)f32of(A) : f64of(A);
          r = in->op == RCH_OP_FPTOSI ? sat_fptosi(d, bits) : sat_fptoui(d, bits);
          break;
        }
        case RCH_OP_SITOFP: {
          int64_t s = rch_sext_bits(A, rch_type_bits(f->vtype[in->a]));
          r = t == RCH_F32 ? bits32((float)s) : bits64((double)s);
          break;
        }
        case RCH_OP_UITOFP: r = t == RCH_F32 ? bits32((float)A) : bits64((double)A); break;
        case RCH_OP_FPEXT: r = canon(RCH_F64, bits64((double)f32of(A))); break;
        case RCH_OP_FPTRUNC: r = canon(RCH_F32, bits32((float)f64of(A))); break;
        case RCH_OP_BITCAST: case RCH_OP_PTRTOINT: case RCH_OP_INTTOPTR: r = A; break;
        case RCH_OP_LOAD: {
          uint8_t *p = access(it, A, rch_type_bytes(t), false, true);
          if (!p) { ok = false; goto done; }
          r = rd_le(p, rch_type_bytes(t));
          break;
        }
        case RCH_OP_STORE: {
          uint8_t *p = access(it, A, rch_type_bytes(t), true, false);
          if (!p) { ok = false; goto done; }
          wr_le(p, rch_type_bytes(t), B);
          break;
        }
        case RCH_OP_SLOTADDR: r = (uint64_t)slotid[in->a] << 32; mask = ~(uint64_t)0; break;
        case RCH_OP_GLOBALADDR: r = sym_ptr(it, in->a); mask = ~(uint64_t)0; break;
        case RCH_OP_MEMCPY: case RCH_OP_MEMMOVE: {
          uint8_t *d, *s;
          if (C > 0xffffffffu) { set_ub(it, "memcpy length too large"); ok = false; goto done; }
          s = access(it, B, C, false, true);
          if (!s) { ok = false; goto done; }
          d = access(it, A, C, true, false);
          if (!d) { ok = false; goto done; }
          memmove(d, s, (size_t)C);
          break;
        }
        case RCH_OP_MEMSET: {
          uint8_t *d;
          if (C > 0xffffffffu) { set_ub(it, "memset length too large"); ok = false; goto done; }
          d = access(it, A, C, true, false);
          if (!d) { ok = false; goto done; }
          memset(d, (int)(B & 0xff), (size_t)C);
          break;
        }
        case RCH_OP_PTRADD:
          r = (A & ~(uint64_t)0xffffffffu) | ((A + B) & 0xffffffffu);
          if (A & FUNC_TAG) r = A + B;
          mask = ~(uint64_t)0;
          break;
        case RCH_OP_BR: case RCH_OP_BRIF: case RCH_OP_SWITCH: {
          const rch_edge *e;
          uint32_t q;
          uint64_t tmp[256];
          if (in->op == RCH_OP_BR) e = &in->edges[0];
          else if (in->op == RCH_OP_BRIF) e = &in->edges[A ? 0 : 1];
          else {
            e = &in->edges[0];
            for (q = 0; q + 1 < in->nedges; q++)
              if (in->cases[q] == A) { e = &in->edges[q + 1]; break; }
          }
          for (q = 0; q < e->nargs && q < 256; q++) tmp[q] = regv[e->args[q]];
          for (q = 0; q < e->nargs && q < 256; q++) regv[e->to->argv[q]] = tmp[q];
          b = e->to;
          jumped = true;
          continue;
        }
        case RCH_OP_RET:
          *ret = in->a == RCH_NOVAL ? 0 : A;
          goto done;
        case RCH_OP_UNREACHABLE: set_ub(it, "unreachable executed"); ok = false; goto done;
        case RCH_OP_TRAP: set_trap(it, in->a); ok = false; goto done;
        case RCH_OP_CALL: case RCH_OP_CALL_INDIRECT: {
          uint64_t av[256], rv = 0;
          const rch_func *callee;
          uint32_t q;
          if (in->op == RCH_OP_CALL) callee = m->funcs[in->a];
          else { callee = func_of_ptr(it, A); if (!callee) { ok = false; goto done; } }
          if (in->nargs > 256) { set_ub(it, "too many call arguments for the interpreter"); ok = false; goto done; }
          for (q = 0; q < in->nargs; q++) av[q] = regv[in->args[q]];
          if (in->op == RCH_OP_CALL_INDIRECT) {
            const rch_sigdef *cs = &m->sigs[callee->sig], *is = &m->sigs[in->aux];
            if (cs->ret != is->ret || cs->nparams != is->nparams || memcmp(cs->params, is->params, cs->nparams)) {
              set_ub(it, "indirect call with a mismatched signature"); ok = false; goto done;
            }
          }
          if (!exec_function(it, callee, av, in->nargs, &rv)) { ok = false; goto done; }
          r = rv;
          mask = ~(uint64_t)0;
          if (in->res != RCH_NOVAL) mask = rch_type_mask(f->vtype[in->res]);
          break;
        }
        case RCH_OP_SELECT: r = A ? B : C; break;
        case RCH_OP_ICONST: r = rch_ins_imm64(in); break;
        case RCH_OP_FCONST: r = rch_ins_imm64(in); break;
        case RCH_OP_UADD_OVF: case RCH_OP_SADD_OVF: case RCH_OP_USUB_OVF: case RCH_OP_SSUB_OVF:
        case RCH_OP_UMUL_OVF: case RCH_OP_SMUL_OVF:
          r = ovf_op(in->op, bits, A, B);
          mask = 1;
          break;
        case RCH_OP_ALOAD: case RCH_OP_ASTORE: case RCH_OP_ARMW_XCHG: case RCH_OP_ARMW_ADD: case RCH_OP_ARMW_SUB:
        case RCH_OP_ARMW_AND: case RCH_OP_ARMW_OR: case RCH_OP_ARMW_XOR: case RCH_OP_ACAS: {
          unsigned nb = rch_type_bytes(t);
          uint8_t *p;
          uint64_t old;
          if (A % nb) { set_trap(it, RCH_TRAP_UNALIGNED); ok = false; goto done; }
          p = access(it, A, nb, in->op != RCH_OP_ALOAD, in->op != RCH_OP_ASTORE);
          if (!p) { ok = false; goto done; }
          old = rd_le(p, nb);
          switch (in->op) {
            case RCH_OP_ALOAD: r = old; break;
            case RCH_OP_ASTORE: wr_le(p, nb, B); break;
            case RCH_OP_ARMW_XCHG: wr_le(p, nb, B); r = old; break;
            case RCH_OP_ARMW_ADD: wr_le(p, nb, old + B); r = old; break;
            case RCH_OP_ARMW_SUB: wr_le(p, nb, old - B); r = old; break;
            case RCH_OP_ARMW_AND: wr_le(p, nb, old & B); r = old; break;
            case RCH_OP_ARMW_OR: wr_le(p, nb, old | B); r = old; break;
            case RCH_OP_ARMW_XOR: wr_le(p, nb, old ^ B); r = old; break;
            case RCH_OP_ACAS: if (old == B) wr_le(p, nb, C); r = old; break;
          }
          break;
        }
        case RCH_OP_FENCE: break;
        default: set_ub(it, "unsupported opcode"); ok = false; goto done;
      }
      if (in->res != RCH_NOVAL) {
        unsigned rt = f->vtype[in->res];
        regv[in->res] = r & rch_type_mask(rt);
      }
      (void)mask;
    }
    if (!jumped) { set_ub(it, "fell off the end of a block"); ok = false; goto done; }
  }
done:
  for (k = 0; k < f->nslots; k++) region_kill(it, slotid[k]);
  rch_host_free(it->host, regv, (f->nvals + 1) * sizeof(uint64_t), 8);
  rch_host_free(it->host, slotid, (f->nslots + 1) * sizeof(uint32_t), 4);
  it->depth--;
  if (ok && sd->ret != RCH_VOID) *ret &= rch_type_mask(sd->ret);
  return ok;
}

/* ----------------------------------------------------------------- API */

rch_interp *rch_v1_interp_new(const rch_module *m) {
  const rch_host_t *h = m->host;
  rch_interp *it = rch_host_alloc(h, sizeof *it, 16);
  size_t g, k;
  if (!it) return NULL;
  it->m = m;
  it->host = h;
  it->fuel = 10000000;
  it->gbase = rch_host_alloc(h, (m->nglobals + 1) * 8, 8);
  for (g = 0; g < m->nglobals; g++) {
    const rch_global *gl = &m->globals[g];
    uint32_t id = region_new(it, gl->size, false);
    region *r = &it->regs[id - 1];
    if (gl->has_init) memcpy(r->data, gl->init, (size_t)(gl->init_len < gl->size ? gl->init_len : gl->size));
    it->gbase[g] = (uint64_t)id << 32;
  }
  for (g = 0; g < m->nglobals; g++) {
    const rch_global *gl = &m->globals[g];
    region *r = &it->regs[(it->gbase[g] >> 32) - 1];
    for (k = 0; k < gl->nrelocs; k++) {
      uint64_t v = sym_ptr(it, gl->relocs[k].target) + (uint64_t)gl->relocs[k].addend;
      if (gl->relocs[k].off + 8 <= gl->size) wr_le(r->data + gl->relocs[k].off, 8, v);
    }
  }
  return it;
}

void rch_v1_interp_free(rch_interp *it) {
  size_t k;
  if (!it) return;
  for (k = 0; k < it->nregs; k++)
    if (it->regs[k].alive) region_kill(it, (uint32_t)k + 1);
  rch_host_free(it->host, it->regs, it->capregs * sizeof(region), 8);
  rch_host_free(it->host, it->gbase, (it->m->nglobals + 1) * 8, 8);
  for (k = 0; k < it->next; k++) rch_host_free(it->host, (void *)it->ext[k].name, strlen(it->ext[k].name) + 1, 1);
  rch_host_free(it->host, it->ext, it->capext * sizeof(ext_entry), 8);
  rch_host_free(it->host, it, sizeof *it, 16);
}

void rch_v1_interp_set_fuel(rch_interp *it, uint64_t fuel) { it->fuel = fuel; }

void rch_v1_interp_set_extern(rch_interp *it, const char *name, rch_extern_fn fn, void *ctx) {
  size_t n = strlen(name) + 1;
  char *copy;
  if (it->next >= it->capext) {
    size_t nc = it->capext ? it->capext * 2 : 8;
    ext_entry *e = rch_host_alloc(it->host, nc * sizeof(ext_entry), 8);
    if (it->next) memcpy(e, it->ext, it->next * sizeof(ext_entry));
    rch_host_free(it->host, it->ext, it->capext * sizeof(ext_entry), 8);
    it->ext = e;
    it->capext = nc;
  }
  copy = rch_host_alloc(it->host, n, 1);
  memcpy(copy, name, n);
  it->ext[it->next].name = copy;
  it->ext[it->next].fn = fn;
  it->ext[it->next].ctx = ctx;
  it->next++;
}

rch_status rch_v1_interp_run(rch_interp *it, const char *func, const uint64_t *args, size_t nargs, rch_run_result *res) {
  const rch_func *f = rch_v1_func_find(it->m, func);
  uint64_t ret = 0;
  memset(res, 0, sizeof *res);
  if (!f) return RCH_ERR_ARG;
  it->kind = RCH_RUN_OK;
  it->steps = 0;
  it->depth = 0;
  it->reason[0] = 0;
  if (nargs != it->m->sigs[f->sig].nparams) return RCH_ERR_ARG;
  exec_function(it, f, args, nargs, &ret);
  res->kind = it->kind;
  res->steps = it->steps;
  if (it->kind == RCH_RUN_OK) res->value = ret;
  else if (it->kind == RCH_RUN_TRAP) res->trap_code = it->trap_code;
  else memcpy(res->reason, it->reason, sizeof res->reason);
  return RCH_OK;
}

uint64_t rch_v1_interp_memhash(const rch_interp *it) {
  uint64_t h = 1469598103934665603ull;
  size_t g, k;
  for (g = 0; g < it->m->nglobals; g++) {
    const region *r = &it->regs[(it->gbase[g] >> 32) - 1];
    for (k = 0; k < r->size; k++) { h ^= r->data[k]; h *= 1099511628211ull; }
  }
  return h;
}
