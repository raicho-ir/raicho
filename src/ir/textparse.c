/* textparse.c - text (.rcht) -> IR */
#include "internal.h"

enum { T_EOF, T_ID, T_PCT, T_AT, T_NUM, T_STR, T_PUNCT, T_ARROW };

typedef struct tok {
  int kind;
  const char *s;
  size_t n;
  uint32_t line, col;
  bool bol;
  bool isfloat;
  uint64_t num;
  double fnum;
  char *str; /* decoded string for T_STR / quoted @names */
  size_t slen;
} tok;

typedef struct vent {
  const char *name;
  size_t n;
  uint32_t id;
  bool defined;
} vent;

typedef struct barg {
  const char *name;
  size_t n;
  uint32_t id;
} barg;

typedef struct blkargs {
  barg *v;
  uint32_t cnt;
} blkargs;

typedef struct parser {
  const rch_host_t *host;
  rch_module *m;
  rch_arena ta; /* parser scratch */
  tok *t;
  size_t nt, capt, pos;
  rch_diag_list *dl;
  bool bad;
  /* per-function state */
  rch_func *f;
  rch_block *cur;
  vent *vt;
  size_t vcap, vcount;
  blkargs *bargs; /* per block: block-argument names are scoped to their block */
  size_t nbargs, capbargs;
  const char *lastfail;
} parser;

#define ERR(p, code, tk, ...) do { (p)->bad = true; rch_diag_add_pos((p)->dl, code, (tk)->line, (tk)->col, __VA_ARGS__); } while (0)

/* ----------------------------------------------------------------- lexer */

static bool idstart(int c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'; }
static bool idchar(int c) { return idstart(c) || (c >= '0' && c <= '9') || c == '.' || c == '$'; }
static bool isdig(int c) { return c >= '0' && c <= '9'; }

static int hexv(int c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static double parse_double(const char *s, size_t n) {
  /* small, locale-free decimal float parser (sufficient for fconst sugar) */
  double v = 0, frac = 0.1;
  size_t i = 0;
  int neg = 0, ex = 0, exneg = 0;
  if (i < n && (s[i] == '-' || s[i] == '+')) neg = s[i++] == '-';
  while (i < n && isdig(s[i])) v = v * 10 + (s[i++] - '0');
  if (i < n && s[i] == '.') {
    i++;
    while (i < n && isdig(s[i])) { v += (s[i++] - '0') * frac; frac /= 10; }
  }
  if (i < n && (s[i] == 'e' || s[i] == 'E')) {
    i++;
    if (i < n && (s[i] == '-' || s[i] == '+')) exneg = s[i++] == '-';
    while (i < n && isdig(s[i])) ex = ex * 10 + (s[i++] - '0');
    while (ex--) v = exneg ? v / 10 : v * 10;
  }
  return neg ? -v : v;
}

static bool push_tok(parser *p, tok t) {
  if (p->nt >= p->capt) {
    size_t nc = p->capt ? p->capt * 2 : 256;
    tok *n = rch_arena_alloc(&p->ta, nc * sizeof(tok), 8);
    if (p->nt) memcpy(n, p->t, p->nt * sizeof(tok));
    p->t = n;
    p->capt = nc;
  }
  p->t[p->nt++] = t;
  return true;
}

static bool lex_string(parser *p, const char *src, size_t len, size_t *i, tok *t, uint32_t line, uint32_t col) {
  size_t j = *i + 1, n = 0;
  char *buf = rch_arena_alloc(&p->ta, len - *i + 1, 1);
  while (j < len && src[j] != '"') {
    if (src[j] == '\\' && j + 1 < len) j++;
    if (src[j] == '\n') break;
    buf[n++] = src[j++];
  }
  if (j >= len || src[j] != '"') {
    rch_diag_add_pos(p->dl, "P0001", line, col, "unterminated string");
    p->bad = true;
    return false;
  }
  buf[n] = 0;
  t->str = buf;
  t->slen = n;
  *i = j + 1;
  return true;
}

static bool lex(parser *p, const char *src, size_t len) {
  size_t i = 0;
  uint32_t line = 1;
  size_t ls = 0;
  bool bol = true;
  while (i < len) {
    int c = (unsigned char)src[i];
    tok t;
    memset(&t, 0, sizeof t);
    if (c == '\n') { line++; i++; ls = i; bol = true; continue; }
    if (c == ' ' || c == '\t' || c == '\r') { i++; continue; }
    if (c == ';') { while (i < len && src[i] != '\n') i++; continue; }
    t.line = line;
    t.col = (uint32_t)(i - ls + 1);
    t.bol = bol;
    bol = false;
    t.s = src + i;
    if (c == '%' || c == '@') {
      size_t j = i + 1;
      t.kind = c == '%' ? T_PCT : T_AT;
      if (c == '@' && j < len && src[j] == '"') {
        if (!lex_string(p, src, len, &j, &t, t.line, t.col)) return false;
        t.s = t.str;
        t.n = t.slen;
        i = j;
      } else {
        while (j < len && idchar((unsigned char)src[j]) ) j++;
        if (j == i + 1) { rch_diag_add_pos(p->dl, "P0001", t.line, t.col, "empty name"); p->bad = true; return false; }
        t.s = src + i + 1;
        t.n = j - i - 1;
        i = j;
      }
    } else if (c == '"') {
      size_t j = i;
      t.kind = T_STR;
      if (!lex_string(p, src, len, &j, &t, t.line, t.col)) return false;
      t.s = t.str; t.n = t.slen;
      i = j;
    } else if (isdig(c) || (c == '-' && i + 1 < len && isdig((unsigned char)src[i + 1]))) {
      size_t j = i;
      int neg = 0;
      t.kind = T_NUM;
      if (src[j] == '-') { neg = 1; j++; }
      if (src[j] == '0' && j + 1 < len && (src[j + 1] == 'x' || src[j + 1] == 'X')) {
        uint64_t v = 0;
        j += 2;
        while (j < len && hexv((unsigned char)src[j]) >= 0) v = (v << 4) | (uint64_t)hexv((unsigned char)src[j++]);
        t.num = neg ? 0 - v : v;
      } else {
        uint64_t v = 0;
        size_t k = j;
        while (k < len && isdig((unsigned char)src[k])) v = v * 10 + (uint64_t)(src[k++] - '0');
        if (k < len && (src[k] == '.' || src[k] == 'e' || src[k] == 'E') && !(src[k] == '.' && k + 1 < len && idstart((unsigned char)src[k + 1]) && src[k+1] != 'e' && src[k+1] != 'E')) {
          size_t st = i;
          if (src[k] == '.') { k++; while (k < len && isdig((unsigned char)src[k])) k++; }
          if (k < len && (src[k] == 'e' || src[k] == 'E')) {
            size_t q = k + 1;
            if (q < len && (src[q] == '-' || src[q] == '+')) q++;
            if (q < len && isdig((unsigned char)src[q])) { k = q; while (k < len && isdig((unsigned char)src[k])) k++; }
          }
          t.isfloat = true;
          t.fnum = parse_double(src + st, k - st);
          j = k;
        } else {
          j = k;
          t.num = neg ? 0 - v : v;
        }
      }
      t.n = j - i;
      i = j;
    } else if (idstart(c)) {
      size_t j = i;
      while (j < len && idchar((unsigned char)src[j])) j++;
      t.kind = T_ID;
      t.n = j - i;
      i = j;
    } else if (c == '-' && i + 1 < len && src[i + 1] == '>') {
      t.kind = T_ARROW;
      t.n = 2;
      i += 2;
    } else if (strchr("(){}[],:=+!&*", c)) {
      t.kind = T_PUNCT;
      t.n = 1;
      i++;
    } else {
      rch_diag_add_pos(p->dl, "P0001", t.line, t.col, "unexpected character '%c'", c);
      p->bad = true;
      return false;
    }
    push_tok(p, t);
  }
  {
    tok e;
    memset(&e, 0, sizeof e);
    e.kind = T_EOF;
    e.line = line;
    e.bol = true;
    push_tok(p, e);
  }
  return true;
}

/* ------------------------------------------------------------- helpers */

static tok *cur(parser *p) { return &p->t[p->pos]; }
static tok *peek(parser *p, size_t k) { return &p->t[p->pos + k < p->nt ? p->pos + k : p->nt - 1]; }
static void adv(parser *p) { if (p->pos + 1 < p->nt) p->pos++; }
static bool is_punct(const tok *t, char c) { return t->kind == T_PUNCT && t->s[0] == c; }
static bool is_id(const tok *t, const char *s) {
  return t->kind == T_ID && strlen(s) == t->n && !memcmp(t->s, s, t->n);
}
static bool accept(parser *p, char c) {
  if (is_punct(cur(p), c)) { adv(p); return true; }
  return false;
}
static bool expect(parser *p, char c) {
  if (accept(p, c)) return true;
  ERR(p, "P0001", cur(p), "expected '%c'", c);
  return false;
}

static const char *tokname(parser *p, const tok *t) { return rch_arena_strndup(&p->ta, t->s, t->n); }

static int parse_type(parser *p) {
  tok *t = cur(p);
  int ty;
  if (t->kind != T_ID || (ty = rch_type_from_name(t->s, t->n)) < 0) {
    ERR(p, "P0004", t, "expected a type");
    return -1;
  }
  adv(p);
  return ty;
}

/* ----------------------------------------------------------- value table */

static uint64_t hashn(const char *s, size_t n) {
  uint64_t h = 1469598103934665603ull;
  while (n--) { h ^= (uint8_t)*s++; h *= 1099511628211ull; }
  return h;
}

static vent *vlookup(parser *p, const char *s, size_t n, bool create) {
  size_t i;
  if (p->vcap == 0 || (p->vcount + 1) * 2 > p->vcap) {
    size_t nc = p->vcap ? p->vcap * 2 : 256, k;
    vent *nv = rch_arena_alloc(&p->ta, nc * sizeof(vent), 8);
    for (k = 0; k < p->vcap; k++)
      if (p->vt[k].name) {
        size_t j = hashn(p->vt[k].name, p->vt[k].n) & (nc - 1);
        while (nv[j].name) j = (j + 1) & (nc - 1);
        nv[j] = p->vt[k];
      }
    p->vt = nv;
    p->vcap = nc;
  }
  i = hashn(s, n) & (p->vcap - 1);
  while (p->vt[i].name) {
    if (p->vt[i].n == n && !memcmp(p->vt[i].name, s, n)) return &p->vt[i];
    i = (i + 1) & (p->vcap - 1);
  }
  if (!create) return NULL;
  p->vt[i].name = rch_arena_strndup(&p->ta, s, n);
  p->vt[i].n = n;
  p->vt[i].id = RCH_NOVAL;
  p->vcount++;
  return &p->vt[i];
}

/* returns the value id for a name, creating a pending value if unseen */
static uint32_t vref(parser *p, const tok *t) {
  vent *e;
  if (p->cur && p->cur->id < p->nbargs) {
    const blkargs *ba = &p->bargs[p->cur->id];
    uint32_t q;
    for (q = 0; q < ba->cnt; q++)
      if (ba->v[q].n == t->n && !memcmp(ba->v[q].name, t->s, t->n)) return ba->v[q].id;
  }
  e = vlookup(p, t->s, t->n, true);
  if (e->id == RCH_NOVAL) e->id = rch_func_newval(p->f, 0);
  return e->id;
}

/* define a value name; returns id (reusing a forward-referenced one) */
static uint32_t vdef(parser *p, const tok *t, unsigned type) {
  vent *e = vlookup(p, t->s, t->n, true);
  if (e->defined) {
    ERR(p, "P0005", t, "value %%%s defined twice", tokname(p, t));
    return RCH_NOVAL;
  }
  if (e->id == RCH_NOVAL) e->id = rch_func_newval(p->f, type);
  p->f->vtype[e->id] = (uint8_t)type;
  e->defined = true;
  rch_v1_value_set_name(p->f, e->id, tokname(p, t));
  return e->id;
}

/* -------------------------------------------------------- instructions */

static rch_ins mkins(unsigned op, unsigned type) {
  rch_ins i;
  memset(&i, 0, sizeof i);
  i.op = (uint16_t)op;
  i.type = (uint8_t)type;
  i.res = RCH_NOVAL;
  return i;
}

static uint32_t emit_const(parser *p, unsigned type, const tok *t) {
  rch_ins i;
  if (rch_type_is_float(type)) {
    uint64_t bits;
    i = mkins(RCH_OP_FCONST, type);
    if (t->isfloat) {
      if (type == RCH_F32) { float f = (float)t->fnum; uint32_t u; memcpy(&u, &f, 4); bits = u; }
      else memcpy(&bits, &t->fnum, 8);
    } else {
      /* integer literal for a float operand = raw bit pattern */
      bits = t->num;
    }
    rch_ins_set_imm64(&i, type == RCH_F32 ? bits & 0xffffffffu : bits);
  } else {
    if (t->isfloat) { ERR(p, "P0004", t, "float literal for integer operand"); return RCH_NOVAL; }
    i = mkins(RCH_OP_ICONST, type);
    rch_ins_set_imm64(&i, (uint64_t)rch_sext_bits(t->num, rch_type_bits(type)));
  }
  i.res = rch_func_newval(p->f, type);
  rch_block_append(p->cur, &i);
  return i.res;
}

/* parse a value operand: %name or a literal of the expected type */
static uint32_t pval(parser *p, unsigned expect_type) {
  tok *t = cur(p);
  if (t->kind == T_PCT) { adv(p); return vref(p, t); }
  if (t->kind == T_NUM) {
    uint32_t v;
    if (expect_type == 0) { ERR(p, "P0004", t, "cannot infer the type of this literal"); return RCH_NOVAL; }
    adv(p);
    v = emit_const(p, expect_type, t);
    return v;
  }
  ERR(p, "P0001", t, "expected a value");
  return RCH_NOVAL;
}

static rch_block *find_block(parser *p, const tok *t) {
  size_t i;
  for (i = 0; i < p->f->nblocks; i++) {
    const char *l = p->f->blocks[i]->label;
    if (l && strlen(l) == t->n && !memcmp(l, t->s, t->n)) return p->f->blocks[i];
  }
  ERR(p, "P0003", t, "unknown block '%s'", tokname(p, t));
  return NULL;
}

static bool parse_edge(parser *p, rch_edge *e) {
  tok *t = cur(p);
  uint32_t k = 0;
  uint32_t args[256];
  rch_block *to;
  if (t->kind != T_ID) { ERR(p, "P0001", t, "expected a block label"); return false; }
  adv(p);
  to = find_block(p, t);
  if (!to) return false;
  e->to = to;
  e->nargs = 0;
  e->args = NULL;
  if (accept(p, '(')) {
    if (!is_punct(cur(p), ')')) {
      do {
        unsigned ty = k < to->nargs ? to->argty[k] : 0;
        if (k >= 256) { ERR(p, "P0001", cur(p), "too many branch arguments"); return false; }
        args[k] = pval(p, ty);
        if (args[k] == RCH_NOVAL) return false;
        k++;
      } while (accept(p, ','));
    }
    if (!expect(p, ')')) return false;
  }
  e->nargs = k;
  e->args = rch_arena_alloc(&p->m->arena, k ? k * 4 : 4, 4);
  if (k) memcpy(e->args, args, k * 4);
  return true;
}

static int split_type(const tok *t, size_t *namelen) {
  /* "add.i32" -> name "add", type i32; returns type or -1 */
  size_t i;
  for (i = t->n; i > 0; i--)
    if (t->s[i - 1] == '.') {
      int ty = rch_type_from_name(t->s + i, t->n - i);
      if (ty >= 0) { *namelen = i - 1; return ty; }
      break;
    }
  *namelen = t->n;
  return -1;
}

static bool parse_sig_inline(parser *p, uint32_t *sigout) {
  uint8_t params[256];
  size_t np = 0;
  int ret = RCH_VOID, cc = RCH_CC_C;
  if (!expect(p, '(')) return false;
  if (!is_punct(cur(p), ')')) {
    do {
      int ty = parse_type(p);
      if (ty < 0 || np >= 256) return false;
      if (accept(p, '!')) ty |= 0x80;
      if (accept(p, '&')) ty |= 0x40;
      params[np++] = (uint8_t)ty;
    } while (accept(p, ','));
  }
  if (!expect(p, ')')) return false;
  if (cur(p)->kind == T_ARROW) {
    adv(p);
    ret = parse_type(p);
    if (ret < 0) return false;
    if (accept(p, '+')) {
      int r2 = parse_type(p);
      if (r2 < 0) return false;
      ret |= r2 << 4;
      if (accept(p, '*')) {
        if (cur(p)->kind != T_NUM || cur(p)->num < 2 || cur(p)->num > 3) { ERR(p, "P0001", cur(p), "bad extra-return count"); return false; }
        ret |= (int)(cur(p)->num - 1) << 8;
        adv(p);
      }
    }
  }
  if (is_id(cur(p), "cc") && is_punct(peek(p, 1), '=')) {
    tok *c;
    adv(p); adv(p);
    c = cur(p);
    if (is_id(c, "c")) cc = 0; else if (is_id(c, "fast")) cc = 1; else if (is_id(c, "sysv")) cc = 2;
    else if (is_id(c, "win64")) cc = 3; else { ERR(p, "P0001", c, "unknown calling convention"); return false; }
    adv(p);
    if (is_id(cur(p), "va") && is_punct(peek(p, 1), '=')) {
      adv(p); adv(p);
      if (cur(p)->kind != T_NUM || cur(p)->isfloat || cur(p)->num > np) { ERR(p, "P0001", cur(p), "bad variadic fixed-parameter count"); return false; }
      cc |= (int)(cur(p)->num + 1) << 8;
      adv(p);
    }
  }
  *sigout = rch_sig_intern(p->m, (unsigned)cc, (unsigned)ret, params, np);
  return true;
}

/* sugar: the type a literal takes at operand position `pos` */
static unsigned lit_type(const rch_opinfo *oi, unsigned ty, int pos) {
  switch (oi->cls) {
    case CL_PTRADD: return pos == 1 ? RCH_I64 : 0;
    case CL_MEMCPY: return pos == 2 ? RCH_I64 : 0;
    case CL_MEMSET: return pos == 1 ? RCH_I8 : pos == 2 ? RCH_I64 : 0;
    case CL_SELECT: return pos == 0 ? RCH_I8 : ty;
    case CL_STORE: case CL_ASTORE: case CL_ARMW: return pos == 1 ? ty : 0;
    case CL_ACAS: return pos >= 1 ? ty : 0;
    case CL_LOAD: case CL_ALOAD: return 0;
    case CL_CONV: return 0;
    default: return ty;
  }
}

static bool parse_instruction(parser *p) {
  tok *first = cur(p), *resname = NULL, *opt;
  rch_ins i;
  const rch_opinfo *oi;
  size_t nl;
  int ty;
  uint32_t k;
  if (first->kind == T_PCT && is_punct(peek(p, 1), '=')) {
    resname = first;
    adv(p); adv(p);
  }
  opt = cur(p);
  if (opt->kind != T_ID) { ERR(p, "P0001", opt, "expected an instruction"); return false; }
  adv(p);
  ty = split_type(opt, &nl);
  oi = rch_opinfo_byname(opt->s, nl);
  if (!oi && ty >= 0) { /* name may itself end like a type, e.g. none today */ }
  if (!oi) { ERR(p, "P0002", opt, "unknown instruction '%s'", tokname(p, opt)); return false; }
  if ((oi->flags & OPF_TYPED) && ty < 0) { ERR(p, "P0004", opt, "'%s' needs a type suffix", oi->name); return false; }
  if (!(oi->flags & OPF_TYPED) && ty >= 0) { ERR(p, "P0004", opt, "'%s' takes no type suffix", oi->name); return false; }
  i = mkins(oi->op, ty < 0 ? 0 : (unsigned)ty);
  switch (oi->cls) {
    case CL_BIN: case CL_CMP: case CL_FBIN: case CL_FCMP: case CL_OVF: case CL_ARMW: case CL_ASTORE:
    case CL_STORE: case CL_PTRADD: case CL_SETRET2: case CL_SALLOC: case CL_SRESTORE: case CL_UN: case CL_FUN: case CL_CONV: case CL_LOAD: case CL_ALOAD:
    case CL_MEMCPY: case CL_MEMSET: case CL_SELECT: case CL_ACAS: {
      uint32_t *slot[3];
      int n = 0, q;
      if (oi->vmask & VA) slot[n++] = &i.a;
      if (oi->vmask & VB) slot[n++] = &i.b;
      if (oi->vmask & VC) slot[n++] = &i.c;
      for (q = 0; q < n; q++) {
        if (q && !expect(p, ',')) return false;
        *slot[q] = pval(p, lit_type(oi, i.type, q));
        if (*slot[q] == RCH_NOVAL) return false;
      }
      if (oi->cls == CL_LOAD || oi->cls == CL_STORE) {
        for (;;) {
          tok *a = cur(p);
          if (is_id(a, "align") && is_punct(peek(p, 1), '=')) {
            uint64_t v;
            unsigned lg = 0;
            adv(p); adv(p);
            if (cur(p)->kind != T_NUM) { ERR(p, "P0001", cur(p), "expected alignment"); return false; }
            v = cur(p)->num;
            adv(p);
            if (v == 0 || (v & (v - 1)) || v > 32768) { ERR(p, "P0001", a, "alignment must be a power of two"); return false; }
            while ((1ull << lg) < v) lg++;
            i.flags = (uint8_t)((i.flags & 0x0f) | (lg << RCH_ALIGN_SHIFT));
          } else if (is_id(a, "volatile")) {
            adv(p);
            i.flags |= RCH_FLAG_VOLATILE;
          } else
            break;
        }
      }
      break;
    }
    case CL_SLOTADDR:
      if (cur(p)->kind != T_NUM) { ERR(p, "P0001", cur(p), "expected slot number"); return false; }
      i.a = (uint32_t)cur(p)->num;
      adv(p);
      break;
    case CL_GLOBALADDR: case CL_RAWCODE: {
      tok *n = cur(p);
      int32_t g;
      size_t q;
      if (n->kind != T_AT) { ERR(p, "P0001", n, "expected @symbol"); return false; }
      adv(p);
      g = -1;
      for (q = 0; q < p->m->nglobals; q++)
        if (strlen(p->m->globals[q].name) == n->n && !memcmp(p->m->globals[q].name, n->s, n->n)) { g = (int32_t)q; break; }
      if (g >= 0) i.a = (uint32_t)g;
      else {
        rch_func *fn = NULL;
        for (q = 0; q < p->m->nfuncs; q++)
          if (strlen(p->m->funcs[q]->name) == n->n && !memcmp(p->m->funcs[q]->name, n->s, n->n)) fn = p->m->funcs[q];
        if (!fn) { ERR(p, "P0003", n, "unknown symbol '@%s'", tokname(p, n)); return false; }
        i.a = fn->index | RCH_SYM_FUNC_BIT;
      }
      break;
    }
    case CL_ICONST: case CL_FCONST: {
      tok *n = cur(p);
      if (n->kind != T_NUM) { ERR(p, "P0001", n, "expected a constant"); return false; }
      adv(p);
      if (oi->cls == CL_ICONST) {
        if (!rch_type_is_intlike(i.type)) { ERR(p, "P0004", opt, "iconst needs an integer type"); return false; }
        rch_ins_set_imm64(&i, (uint64_t)rch_sext_bits(n->num, rch_type_bits(i.type)));
      } else {
        uint64_t bits;
        if (!rch_type_is_float(i.type)) { ERR(p, "P0004", opt, "fconst needs a float type"); return false; }
        if (n->isfloat) {
          if (i.type == RCH_F32) { float f = (float)n->fnum; uint32_t u; memcpy(&u, &f, 4); bits = u; }
          else memcpy(&bits, &n->fnum, 8);
        } else
          bits = n->num;
        rch_ins_set_imm64(&i, i.type == RCH_F32 ? bits & 0xffffffffu : bits);
      }
      break;
    }
    case CL_BR:
      i.nedges = 1;
      i.edges = rch_arena_alloc(&p->m->arena, sizeof(rch_edge), 8);
      if (!parse_edge(p, &i.edges[0])) return false;
      break;
    case CL_BRIF:
      i.a = pval(p, RCH_I8);
      if (i.a == RCH_NOVAL || !expect(p, ',')) return false;
      i.nedges = 2;
      i.edges = rch_arena_alloc(&p->m->arena, 2 * sizeof(rch_edge), 8);
      if (!parse_edge(p, &i.edges[0]) || !expect(p, ',') || !parse_edge(p, &i.edges[1])) return false;
      break;
    case CL_SWITCH: {
      rch_edge es[1024];
      uint64_t cs[1024];
      size_t nc = 0;
      i.a = pval(p, i.type);
      if (i.a == RCH_NOVAL || !expect(p, ',')) return false;
      if (!is_id(cur(p), "default")) { ERR(p, "P0001", cur(p), "expected 'default'"); return false; }
      adv(p);
      if (!parse_edge(p, &es[0])) return false;
      while (accept(p, ',')) {
        if (!is_id(cur(p), "case")) { ERR(p, "P0001", cur(p), "expected 'case'"); return false; }
        adv(p);
        if (cur(p)->kind != T_NUM) { ERR(p, "P0001", cur(p), "expected case value"); return false; }
        if (nc >= 1023) { ERR(p, "P0001", cur(p), "too many switch cases for the text parser"); return false; }
        cs[nc] = cur(p)->num & rch_type_mask(i.type);
        adv(p);
        if (!expect(p, ':') || !parse_edge(p, &es[nc + 1])) return false;
        nc++;
      }
      i.nedges = (uint32_t)(nc + 1);
      i.edges = rch_arena_alloc(&p->m->arena, (nc + 1) * sizeof(rch_edge), 8);
      memcpy(i.edges, es, (nc + 1) * sizeof(rch_edge));
      i.cases = rch_arena_alloc(&p->m->arena, (nc ? nc : 1) * 8, 8);
      if (nc) memcpy(i.cases, cs, nc * 8);
      break;
    }
    case CL_RET: {
      tok *n = cur(p);
      i.a = RCH_NOVAL;
      if (n->line == opt->line && (n->kind == T_PCT || n->kind == T_NUM))
        i.a = pval(p, rch_func_sigdef(p->f)->ret);
      if (i.a == RCH_NOVAL && n->line == opt->line && (n->kind == T_PCT || n->kind == T_NUM)) return false;
      break;
    }
    case CL_UNREACHABLE: case CL_FENCE: case CL_GETRET2: case CL_ARGAREA: case CL_SSAVE: break;
    case CL_TRAP:
      if (cur(p)->kind != T_NUM) { ERR(p, "P0001", cur(p), "expected trap code"); return false; }
      i.a = (uint32_t)cur(p)->num;
      adv(p);
      break;
    case CL_CALL: {
      tok *n = cur(p);
      rch_func *fn = NULL;
      size_t q;
      uint32_t args[512];
      uint32_t na = 0;
      if (n->kind != T_AT) { ERR(p, "P0001", n, "expected @function"); return false; }
      adv(p);
      for (q = 0; q < p->m->nfuncs; q++)
        if (strlen(p->m->funcs[q]->name) == n->n && !memcmp(p->m->funcs[q]->name, n->s, n->n)) { fn = p->m->funcs[q]; break; }
      if (!fn) { ERR(p, "P0003", n, "unknown function '@%s'", tokname(p, n)); return false; }
      i.a = fn->index;
      if (!expect(p, '(')) return false;
      if (!is_punct(cur(p), ')')) {
        const rch_sigdef *sd = &p->m->sigs[fn->sig];
        do {
          if (na >= 512) { ERR(p, "P0001", cur(p), "too many call arguments"); return false; }
          args[na] = pval(p, na < sd->nparams ? sd->params[na] : 0);
          if (args[na] == RCH_NOVAL) return false;
          na++;
        } while (accept(p, ','));
      }
      if (!expect(p, ')')) return false;
      i.nargs = na;
      i.args = rch_arena_alloc(&p->m->arena, na ? na * 4 : 4, 4);
      if (na) memcpy(i.args, args, na * 4);
      break;
    }
    case CL_CALLI: {
      uint32_t args[512];
      uint32_t na = 0;
      const rch_sigdef *sd;
      i.a = pval(p, RCH_PTR);
      if (i.a == RCH_NOVAL || !expect(p, ',')) return false;
      if (!is_id(cur(p), "sig")) { ERR(p, "P0001", cur(p), "expected 'sig(...)'"); return false; }
      adv(p);
      if (!parse_sig_inline(p, &i.aux)) return false;
      sd = &p->m->sigs[i.aux];
      if (!expect(p, '(')) return false;
      if (!is_punct(cur(p), ')')) {
        do {
          if (na >= 512) { ERR(p, "P0001", cur(p), "too many call arguments"); return false; }
          args[na] = pval(p, na < sd->nparams ? sd->params[na] : 0);
          if (args[na] == RCH_NOVAL) return false;
          na++;
        } while (accept(p, ','));
      }
      if (!expect(p, ')')) return false;
      i.nargs = na;
      i.args = rch_arena_alloc(&p->m->arena, na ? na * 4 : 4, 4);
      if (na) memcpy(i.args, args, na * 4);
      break;
    }
    default: ERR(p, "P0002", opt, "unsupported instruction"); return false;
  }
  (void)k;
  if (rch_ins_has_result(p->m, &i)) {
    unsigned rt = rch_ins_result_type(p->m, &i);
    if (resname) {
      i.res = vdef(p, resname, rt);
      if (i.res == RCH_NOVAL) return false;
    } else
      i.res = rch_func_newval(p->f, rt);
  } else if (resname) {
    ERR(p, "P0001", resname, "this instruction produces no value");
    return false;
  }
  {
    rch_ins *ap = rch_block_append(p->cur, &i);
    /* optional source location: loc("file", line, col) */
    if (is_id(cur(p), "loc") && is_punct(peek(p, 1), '(')) {
      tok *ft, *lt, *ct;
      adv(p); adv(p);
      ft = cur(p);
      if (ft->kind != T_STR) { ERR(p, "P0001", ft, "expected a file name string"); return false; }
      adv(p);
      if (!expect(p, ',')) return false;
      lt = cur(p);
      if (lt->kind != T_NUM) { ERR(p, "P0001", lt, "expected a line number"); return false; }
      adv(p);
      if (!expect(p, ',')) return false;
      ct = cur(p);
      if (ct->kind != T_NUM) { ERR(p, "P0001", ct, "expected a column number"); return false; }
      adv(p);
      if (!expect(p, ')')) return false;
      ap->loc = rch_loc_intern(p->m, rch_file_intern(p->m, ft->str), (uint32_t)lt->num, (uint32_t)ct->num);
    }
  }
  return true;
}

/* -------------------------------------------------------------- toplevel */

static void skip_braced(parser *p) {
  int depth = 0;
  while (cur(p)->kind != T_EOF) {
    if (is_punct(cur(p), '{')) depth++;
    if (is_punct(cur(p), '}')) {
      depth--;
      if (depth == 0) { adv(p); return; }
    }
    adv(p);
  }
}

static const char *tok_cstr(parser *p, const tok *t) {
  return t->kind == T_STR || (t->kind == T_AT && t->str) ? rch_arena_strndup(&p->m->arena, t->s, t->n) : rch_arena_strndup(&p->m->arena, t->s, t->n);
}

static bool match_enum(const tok *t, const char *const *names, size_t n, uint8_t *out) {
  size_t i;
  if (t->kind != T_ID) return false;
  for (i = 0; i < n; i++)
    if (strlen(names[i]) == t->n && !memcmp(names[i], t->s, t->n)) { *out = (uint8_t)i; return true; }
  return false;
}

static const char *const vis_names[] = {"default", "hidden", "protected"};
static const char *const link_names[] = {"external", "internal", "weak", "comdat", "extern_decl"};
static const char *const dll_names[] = {"none", "import", "export"};
static const char *const tls_names[] = {"gd", "ld", "ie", "le"};

static bool parse_attr_common(parser *p, uint8_t *vis, uint8_t *link, uint8_t *dll) {
  tok *k = cur(p);
  tok *v;
  adv(p); adv(p); /* key, '=' */
  v = cur(p);
  if (is_id(k, "vis")) { if (!match_enum(v, vis_names, 3, vis)) { ERR(p, "P0001", v, "bad visibility"); return false; } }
  else if (is_id(k, "link")) { if (!match_enum(v, link_names, 5, link)) { ERR(p, "P0001", v, "bad linkage"); return false; } }
  else if (is_id(k, "dll")) { if (!match_enum(v, dll_names, 3, dll)) { ERR(p, "P0001", v, "bad dll attribute"); return false; } }
  adv(p);
  return true;
}

static bool parse_global(parser *p, int pass) {
  tok *name, *t;
  uint64_t size = 0;
  uint32_t align = 1, g;
  uint8_t vis = 0, link = 0, dll = 0, flags = 0, tlsm = 0;
  const char *section = NULL;
  uint8_t *init = NULL;
  size_t ninit = 0, capinit = 0;
  bool has_init = false;
  struct { uint64_t off; tok sym; int64_t add; } rel[64];
  size_t nrel = 0;
  adv(p); /* 'global' */
  name = cur(p);
  if (name->kind != T_AT) { ERR(p, "P0001", name, "expected @name"); return false; }
  adv(p);
  if (!expect(p, ':') || !expect(p, '[')) return false;
  if (cur(p)->kind != T_NUM) { ERR(p, "P0001", cur(p), "expected size"); return false; }
  size = cur(p)->num;
  adv(p);
  if (!is_id(cur(p), "x")) { ERR(p, "P0001", cur(p), "expected 'x'"); return false; }
  adv(p);
  if (!is_id(cur(p), "i8")) { ERR(p, "P0004", cur(p), "globals are byte arrays ([N x i8])"); return false; }
  adv(p);
  if (!expect(p, ']')) return false;
  for (;;) {
    t = cur(p);
    if (t->kind == T_ID && is_punct(peek(p, 1), '=') && !is_id(t, "bytes") && !is_id(t, "const")) {
      if (is_id(t, "align")) {
        adv(p); adv(p);
        if (cur(p)->kind != T_NUM) { ERR(p, "P0001", cur(p), "expected number"); return false; }
        align = (uint32_t)cur(p)->num;
        adv(p);
      } else if (is_id(t, "tls")) {
        adv(p); adv(p);
        if (!match_enum(cur(p), tls_names, 4, &tlsm)) { ERR(p, "P0001", cur(p), "bad tls model"); return false; }
        flags |= RCH_GF_TLS;
        adv(p);
      } else if (is_id(t, "section")) {
        adv(p); adv(p);
        if (cur(p)->kind != T_STR) { ERR(p, "P0001", cur(p), "expected section string"); return false; }
        section = tok_cstr(p, cur(p));
        adv(p);
      } else if (is_id(t, "vis") || is_id(t, "link") || is_id(t, "dll")) {
        if (!parse_attr_common(p, &vis, &link, &dll)) return false;
      } else {
        ERR(p, "P0001", t, "unknown global attribute '%s'", tokname(p, t));
        return false;
      }
    } else if (is_id(t, "const")) {
      flags |= RCH_GF_CONST;
      adv(p);
    } else if (is_punct(t, '=') && is_id(peek(p, 1), "bytes")) {
      adv(p); adv(p);
      if (!expect(p, '(')) return false;
      has_init = true;
      if (cur(p)->kind != T_STR) { ERR(p, "P0001", cur(p), "expected a hex string"); return false; }
      {
        tok *b = cur(p);
        size_t q;
        if (b->n % 2) { ERR(p, "P0001", b, "odd number of hex digits"); return false; }
        capinit = b->n / 2 + 1;
        init = rch_arena_alloc(&p->ta, capinit, 1);
        for (q = 0; q + 1 < b->n + 1 && q < b->n; q += 2) {
          int h1 = hexv((unsigned char)b->s[q]), h2 = hexv((unsigned char)b->s[q + 1]);
          if (h1 < 0 || h2 < 0) { ERR(p, "P0001", b, "bad hex digit"); return false; }
          init[ninit++] = (uint8_t)(h1 * 16 + h2);
        }
        adv(p);
      }
      if (!expect(p, ')')) return false;
    } else if (is_id(t, "reloc") && is_punct(peek(p, 1), '(')) {
      adv(p); adv(p);
      if (nrel >= 64) { ERR(p, "P0001", t, "too many relocations"); return false; }
      if (cur(p)->kind != T_NUM) { ERR(p, "P0001", cur(p), "expected offset"); return false; }
      rel[nrel].off = cur(p)->num;
      adv(p);
      if (!expect(p, ',')) return false;
      if (cur(p)->kind != T_AT) { ERR(p, "P0001", cur(p), "expected @symbol"); return false; }
      rel[nrel].sym = *cur(p);
      adv(p);
      if (!expect(p, ',')) return false;
      if (cur(p)->kind != T_NUM) { ERR(p, "P0001", cur(p), "expected addend"); return false; }
      rel[nrel].add = (int64_t)cur(p)->num;
      adv(p);
      if (!expect(p, ')')) return false;
      nrel++;
    } else
      break;
  }
  if (pass == 0) {
    g = rch_v1_global_new(p->m, tok_cstr(p, name), size, align);
    rch_v1_global_set_attrs(p->m, g, (rch_vis)vis, (rch_link)link, (rch_dll)dll, flags);
    if (flags & RCH_GF_TLS) p->m->globals[g].tlsmodel = tlsm;
    if (section) rch_v1_global_set_section(p->m, g, section);
    if (has_init) rch_v1_global_set_init(p->m, g, init, ninit);
  } else {
    int32_t gi = rch_global_find(p->m, tok_cstr(p, name));
    size_t q, w;
    for (q = 0; q < nrel && gi >= 0; q++) {
      uint32_t target = 0;
      bool found = false;
      for (w = 0; w < p->m->nglobals; w++)
        if (strlen(p->m->globals[w].name) == rel[q].sym.n && !memcmp(p->m->globals[w].name, rel[q].sym.s, rel[q].sym.n)) { target = (uint32_t)w; found = true; break; }
      if (!found)
        for (w = 0; w < p->m->nfuncs; w++)
          if (strlen(p->m->funcs[w]->name) == rel[q].sym.n && !memcmp(p->m->funcs[w]->name, rel[q].sym.s, rel[q].sym.n)) { target = (uint32_t)w | RCH_SYM_FUNC_BIT; found = true; break; }
      if (!found) { ERR(p, "P0003", &rel[q].sym, "unknown symbol in reloc"); return false; }
      rch_v1_global_add_reloc(p->m, (uint32_t)gi, rel[q].off, target, rel[q].add);
    }
  }
  return true;
}

static bool parse_func_header(parser *p, rch_func **out, int pass, bool *has_body) {
  tok *name;
  uint8_t params[256];
  size_t np = 0;
  int ret = RCH_VOID;
  uint8_t cc = 0, vis = 0, link = 0, dll = 0;
  unsigned fixedn = 0;
  unsigned fl = 0;
  uint32_t sig;
  rch_func *f = NULL;
  adv(p); /* 'func' */
  name = cur(p);
  if (name->kind != T_AT) { ERR(p, "P0001", name, "expected @name"); return false; }
  adv(p);
  if (!expect(p, '(')) return false;
  if (!is_punct(cur(p), ')')) {
    do {
      int ty = parse_type(p);
      if (ty < 0) return false;
      if (np >= 256) { ERR(p, "P0001", cur(p), "too many parameters"); return false; }
      if (accept(p, '!')) ty |= 0x80;
      if (accept(p, '&')) ty |= 0x40;
      params[np++] = (uint8_t)ty;
    } while (accept(p, ','));
  }
  if (!expect(p, ')')) return false;
  if (cur(p)->kind == T_ARROW) {
    adv(p);
    ret = parse_type(p);
    if (ret < 0) return false;
    if (accept(p, '+')) {
      int r2 = parse_type(p);
      if (r2 < 0) return false;
      ret |= r2 << 4;
      if (accept(p, '*')) {
        if (cur(p)->kind != T_NUM || cur(p)->num < 2 || cur(p)->num > 3) { ERR(p, "P0001", cur(p), "bad extra-return count"); return false; }
        ret |= (int)(cur(p)->num - 1) << 8;
        adv(p);
      }
    }
  }
  for (;;) {
    tok *t = cur(p);
    if (t->kind == T_ID && is_punct(peek(p, 1), '=')) {
      if (is_id(t, "cc")) {
        adv(p); adv(p);
        if (is_id(cur(p), "c")) cc = 0; else if (is_id(cur(p), "fast")) cc = 1;
        else if (is_id(cur(p), "sysv")) cc = 2; else if (is_id(cur(p), "win64")) cc = 3;
        else { ERR(p, "P0001", cur(p), "unknown calling convention"); return false; }
        adv(p);
      } else if (is_id(t, "va")) {
        adv(p); adv(p);
        if (cur(p)->kind != T_NUM || cur(p)->isfloat || cur(p)->num > np) { ERR(p, "P0001", cur(p), "bad variadic fixed-parameter count"); return false; }
        fixedn = (unsigned)cur(p)->num + 1;
        adv(p);
      } else if (is_id(t, "attrs")) {
        adv(p); adv(p);
        if (!expect(p, '[')) return false;
        while (!is_punct(cur(p), ']')) {
          tok *a = cur(p);
          if (is_id(a, "noinline")) fl |= RCH_FN_NOINLINE;
          else if (is_id(a, "always_inline")) fl |= RCH_FN_ALWAYS_INLINE;
          else if (is_id(a, "noreturn")) fl |= RCH_FN_NORETURN;
          else if (is_id(a, "cold")) fl |= RCH_FN_COLD;
          else { ERR(p, "P0001", a, "unknown function attribute"); return false; }
          adv(p);
          accept(p, ',');
        }
        adv(p);
      } else if (is_id(t, "vis") || is_id(t, "link") || is_id(t, "dll")) {
        if (!parse_attr_common(p, &vis, &link, &dll)) return false;
      } else {
        ERR(p, "P0001", t, "unknown function attribute '%s'", tokname(p, t));
        return false;
      }
    } else
      break;
  }
  *has_body = is_punct(cur(p), '{');
  sig = rch_sig_intern(p->m, (unsigned)cc | fixedn << 8, (unsigned)ret, params, np);
  if (pass == 0) {
    f = rch_func_create(p->m, tok_cstr(p, name), sig);
    f->vis = vis; f->link = link; f->dll = dll; f->fflags = fl;
  } else
    f = rch_v1_func_find(p->m, tok_cstr(p, name));
  *out = f;
  return f != NULL;
}

static bool parse_body(parser *p, rch_func *f) {
  size_t save, depth;
  tok *end;
  p->f = f;
  p->cur = NULL;
  p->vt = NULL;
  p->vcap = p->vcount = 0;
  p->nbargs = 0;
  adv(p); /* '{' */
  /* pre-scan: slots and block headers */
  save = p->pos;
  depth = 0;
  while (cur(p)->kind != T_EOF && !(is_punct(cur(p), '}') && depth == 0)) {
    tok *t = cur(p);
    if (t->bol && is_id(t, "slot") && peek(p, 1)->kind == T_NUM) {
      uint64_t size = 0, align = 1;
      adv(p); adv(p);
      if (!expect(p, ':')) return false;
      while (cur(p)->kind == T_ID && is_punct(peek(p, 1), '=')) {
        tok *k = cur(p);
        adv(p); adv(p);
        if (cur(p)->kind != T_NUM) { ERR(p, "P0001", cur(p), "expected number"); return false; }
        if (is_id(k, "size")) size = cur(p)->num; else if (is_id(k, "align")) align = cur(p)->num;
        adv(p);
      }
      rch_v1_func_slot_new(f, size, (uint32_t)align);
      continue;
    }
    if (t->bol && t->kind == T_ID && (is_punct(peek(p, 1), '(') || is_punct(peek(p, 1), ':')) ) {
      uint8_t types[256];
      uint32_t na = 0;
      tok *args[256];
      rch_block *b;
      adv(p);
      if (accept(p, '(')) {
        if (!is_punct(cur(p), ')')) {
          do {
            tok *an = cur(p);
            int ty;
            if (an->kind != T_PCT) { ERR(p, "P0001", an, "expected a block argument"); return false; }
            adv(p);
            if (!expect(p, ':')) return false;
            ty = parse_type(p);
            if (ty < 0 || na >= 256) return false;
            args[na] = an;
            types[na++] = (uint8_t)ty;
          } while (accept(p, ','));
        }
        if (!expect(p, ')')) return false;
      }
      if (!expect(p, ':')) return false;
      b = rch_block_create(f, na, types);
      b->label = rch_arena_strndup(&p->m->arena, t->s, t->n);
      {
        uint32_t q, z;
        blkargs *ba;
        if (b->id >= p->capbargs) {
          size_t nc = p->capbargs ? p->capbargs * 2 : 64;
          blkargs *nb2;
          while (nc <= b->id) nc *= 2;
          nb2 = rch_arena_alloc(&p->ta, nc * sizeof(blkargs), 8);
          if (p->nbargs) memcpy(nb2, p->bargs, p->nbargs * sizeof(blkargs));
          p->bargs = nb2;
          p->capbargs = nc;
        }
        while (p->nbargs <= b->id) p->nbargs++;
        ba = &p->bargs[b->id];
        ba->cnt = na;
        ba->v = rch_arena_alloc(&p->ta, (na ? na : 1) * sizeof(barg), 8);
        for (q = 0; q < na; q++) {
          for (z = 0; z < q; z++)
            if (ba->v[z].n == args[q]->n && !memcmp(ba->v[z].name, args[q]->s, args[q]->n)) { ERR(p, "P0005", args[q], "block argument defined twice"); return false; }
          ba->v[q].name = args[q]->s;
          ba->v[q].n = args[q]->n;
          ba->v[q].id = b->argv[q];
          rch_v1_value_set_name(f, b->argv[q], tokname(p, args[q]));
        }
      }
      continue;
    }
    if (is_punct(t, '(')) depth++;
    if (is_punct(t, ')') && depth) depth--;
    adv(p);
  }
  p->pos = save;
  if (f->nblocks == 0) { ERR(p, "P0001", cur(p), "function body has no blocks"); return false; }
  /* pass 2: instructions */
  {
    size_t bi = 0;
    while (cur(p)->kind != T_EOF && !is_punct(cur(p), '}')) {
      tok *t = cur(p);
      if (t->bol && is_id(t, "slot") && peek(p, 1)->kind == T_NUM) {
        adv(p); adv(p); adv(p);
        while (cur(p)->kind == T_ID && is_punct(peek(p, 1), '=')) { adv(p); adv(p); adv(p); }
        continue;
      }
      if (t->bol && t->kind == T_ID && (is_punct(peek(p, 1), '(') || is_punct(peek(p, 1), ':'))) {
        adv(p);
        if (accept(p, '(')) {
          while (!is_punct(cur(p), ')') && cur(p)->kind != T_EOF) adv(p);
          adv(p);
        }
        adv(p); /* ':' */
        p->cur = f->blocks[bi++];
        continue;
      }
      if (!p->cur) { ERR(p, "P0001", t, "instruction outside a block"); return false; }
      if (!parse_instruction(p)) return false;
    }
  }
  end = cur(p);
  if (!is_punct(end, '}')) { ERR(p, "P0001", end, "missing '}'"); return false; }
  adv(p);
  /* any name referenced but never defined? */
  {
    size_t q;
    for (q = 0; q < p->vcap; q++)
      if (p->vt[q].name && !p->vt[q].defined) {
        rch_diag_add_pos(p->dl, "P0003", end->line, end->col, "undefined value %%%s", p->vt[q].name);
        p->bad = true;
      }
  }
  return !p->bad;
}

static bool parse_top(parser *p, int pass) {
  p->pos = 0;
  while (cur(p)->kind != T_EOF) {
    tok *t = cur(p);
    if (is_id(t, "ext")) {
      uint32_t req = 0, opt = 0;
      adv(p);
      while (cur(p)->kind == T_ID && is_punct(peek(p, 1), '=')) {
        tok *k = cur(p);
        adv(p); adv(p);
        if (cur(p)->kind != T_NUM) { ERR(p, "P0001", cur(p), "expected number"); return false; }
        if (is_id(k, "required")) req = (uint32_t)cur(p)->num; else opt = (uint32_t)cur(p)->num;
        adv(p);
      }
      if (pass == 0) rch_v1_module_set_exts(p->m, req, opt);
    } else if (is_id(t, "global")) {
      if (!parse_global(p, pass)) return false;
    } else if (is_id(t, "func")) {
      rch_func *f;
      bool body;
      if (!parse_func_header(p, &f, pass, &body)) return false;
      if (body) {
        if (pass == 0) skip_braced(p);
        else if (!parse_body(p, f)) return false;
      }
    } else {
      ERR(p, "P0001", t, "expected 'func', 'global' or 'ext'");
      return false;
    }
  }
  return true;
}

rch_module *rch_v1_text_parse(const rch_host_t *host, const char *src, size_t len, rch_diag_list **diags) {
  parser p;
  rch_module *m;
  rch_diag_list *dl;
  if (!host) host = rch_v1_host_default();
  dl = rch_diag_new(host);
  m = rch_v1_module_new(host);
  if (!m || !dl) { rch_v1_diag_free(dl); rch_v1_module_free(m); return NULL; }
  memset(&p, 0, sizeof p);
  p.host = host;
  p.m = m;
  p.dl = dl;
  rch_arena_init(&p.ta, host);
  if (!lex(&p, src, len) || !parse_top(&p, 0) || !parse_top(&p, 1) || p.bad) {
    if (!dl->errors) rch_diag_add_pos(dl, "P0001", 0, 0, "parse error");
    rch_arena_release(&p.ta);
    rch_v1_module_free(m);
    if (diags) *diags = dl; else rch_v1_diag_free(dl);
    return NULL;
  }
  rch_arena_release(&p.ta);
  if (diags) *diags = dl; else rch_v1_diag_free(dl);
  return m;
}
