/* textprint.c - IR -> text (.rcht) */
#include "internal.h"

static const char *const vis_n[] = {"default", "hidden", "protected"};
static const char *const link_n[] = {"external", "internal", "weak", "comdat", "extern_decl"};
static const char *const dll_n[] = {"none", "import", "export"};
static const char *const cc_n[] = {"c", "fast", "sysv", "win64"};
static const char *const tls_n[] = {"gd", "ld", "ie", "le"};

typedef struct pr {
  rch_buf *o;
  const rch_module *m;
  const rch_func *f;
} pr;

static void pval(pr *p, uint32_t v) {
  rch_buf_u8(p->o, '%');
  if (v < p->f->capnames && p->f->vname && p->f->vname[v])
    rch_buf_str(p->o, p->f->vname[v]);
  else
    rch_buf_printf(p->o, "v%u", v);
}

static void plabel(pr *p, const rch_block *b) {
  if (b->label)
    rch_buf_str(p->o, b->label);
  else
    rch_buf_printf(p->o, "bb%u", b->id);
}

static void pedge(pr *p, const rch_edge *e) {
  uint32_t k;
  plabel(p, e->to);
  if (e->nargs) {
    rch_buf_u8(p->o, '(');
    for (k = 0; k < e->nargs; k++) {
      if (k) rch_buf_str(p->o, ", ");
      pval(p, e->args[k]);
    }
    rch_buf_u8(p->o, ')');
  }
}

static void pstr(rch_buf *o, const char *s) {
  rch_buf_u8(o, '"');
  for (; *s; s++) {
    if (*s == '"' || *s == '\\') rch_buf_u8(o, '\\');
    rch_buf_u8(o, (uint8_t)*s);
  }
  rch_buf_u8(o, '"');
}

static bool plain_ident(const char *s) {
  const char *q = s;
  if (!*s) return false;
  for (; *q; q++) {
    char c = *q;
    bool alpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '.' || c == '$';
    if (!alpha && !(q != s && c >= '0' && c <= '9')) return false;
  }
  return true;
}

static void pname(rch_buf *o, const char *n) {
  if (plain_ident(n)) rch_buf_str(o, n);
  else pstr(o, n);
}

static void psym(pr *p, uint32_t s) {
  const char *n = (s & RCH_SYM_FUNC_BIT) ? (((s & ~RCH_SYM_FUNC_BIT) < p->m->nfuncs)
                                                ? p->m->funcs[s & ~RCH_SYM_FUNC_BIT]->name : "?")
                                          : (s < p->m->nglobals ? p->m->globals[s].name : "?");
  rch_buf_u8(p->o, '@');
  pname(p->o, n);
}

static void psig(pr *p, const rch_sigdef *s) {
  uint32_t k;
  rch_buf_u8(p->o, '(');
  for (k = 0; k < s->nparams; k++) {
    if (k) rch_buf_str(p->o, ", ");
    rch_buf_str(p->o, rch_type_name(s->params[k] & 0x0f));
    if (s->params[k] & 0x80) rch_buf_u8(p->o, '!');
    if (s->params[k] & 0x40) rch_buf_u8(p->o, '&');
  }
  rch_buf_str(p->o, ") -> ");
  rch_buf_str(p->o, rch_type_name(s->ret));
  if (s->ret2) { rch_buf_str(p->o, "+"); rch_buf_str(p->o, rch_type_name(s->ret2)); if (s->nr2 > 1) rch_buf_printf(p->o, "*%u", (unsigned)s->nr2); }
  rch_buf_str(p->o, " cc=");
  rch_buf_str(p->o, s->cc < 4 ? cc_n[s->cc] : "c");
  if (s->fixed) rch_buf_printf(p->o, " va=%u", (unsigned)(s->fixed - 1));
}

static void pins(pr *p, const rch_ins *i) {
  rch_buf *o = p->o;
  const rch_opinfo *oi = rch_opinfo_get(i->op);
  uint32_t k;
  rch_buf_str(o, "  ");
  if (!oi) {
    rch_buf_printf(o, "; unknown opcode 0x%04x\n", i->op);
    return;
  }
  if (i->res != RCH_NOVAL) {
    pval(p, i->res);
    rch_buf_str(o, " = ");
  }
  rch_buf_str(o, oi->name);
  if (oi->flags & OPF_TYPED) {
    rch_buf_u8(o, '.');
    rch_buf_str(o, rch_type_name(i->type));
  }
  switch (oi->cls) {
    case CL_BIN: case CL_CMP: case CL_FBIN: case CL_FCMP: case CL_OVF: case CL_ASTORE: case CL_ARMW:
    case CL_STORE: case CL_PTRADD: case CL_MEMCPY: case CL_MEMSET: case CL_SELECT: case CL_ACAS:
    case CL_UN: case CL_SETRET2: case CL_SALLOC: case CL_SRESTORE: case CL_FUN: case CL_CONV: case CL_LOAD: case CL_ALOAD: {
      uint8_t vm = oi->vmask;
      rch_buf_u8(o, ' ');
      if (vm & VA) pval(p, i->a);
      if (vm & VB) { rch_buf_str(o, ", "); pval(p, i->b); }
      if (vm & VC) { rch_buf_str(o, ", "); pval(p, i->c); }
      if (oi->cls == CL_LOAD || oi->cls == CL_STORE) {
        unsigned al = i->flags >> RCH_ALIGN_SHIFT;
        if (al) rch_buf_printf(o, " align=%u", 1u << al);
        if (i->flags & RCH_FLAG_VOLATILE) rch_buf_str(o, " volatile");
      }
      break;
    }
    case CL_SLOTADDR: rch_buf_printf(o, " %u", i->a); break;
    case CL_GLOBALADDR: case CL_RAWCODE: rch_buf_u8(o, ' '); psym(p, i->a); break;
    case CL_ICONST: rch_buf_printf(o, " %lld", (long long)rch_sext_bits(rch_ins_imm64(i), rch_type_bits(i->type))); break;
    case CL_FCONST: rch_buf_printf(o, " 0x%llx", (unsigned long long)rch_ins_imm64(i)); break;
    case CL_BR: rch_buf_u8(o, ' '); pedge(p, &i->edges[0]); break;
    case CL_BRIF:
      rch_buf_u8(o, ' ');
      pval(p, i->a);
      rch_buf_str(o, ", ");
      pedge(p, &i->edges[0]);
      rch_buf_str(o, ", ");
      pedge(p, &i->edges[1]);
      break;
    case CL_SWITCH:
      rch_buf_u8(o, ' ');
      pval(p, i->a);
      rch_buf_str(o, ", default ");
      pedge(p, &i->edges[0]);
      for (k = 1; k < i->nedges; k++) {
        rch_buf_printf(o, ", case %lld: ", (long long)rch_sext_bits(i->cases[k - 1], rch_type_bits(i->type)));
        pedge(p, &i->edges[k]);
      }
      break;
    case CL_RET:
      if (i->a != RCH_NOVAL) { rch_buf_u8(o, ' '); pval(p, i->a); }
      break;
    case CL_TRAP: rch_buf_printf(o, " %u", i->a); break;
    case CL_CALL:
      rch_buf_str(o, " @");
      pname(o, i->a < p->m->nfuncs ? p->m->funcs[i->a]->name : "?");
      rch_buf_u8(o, '(');
      for (k = 0; k < i->nargs; k++) { if (k) rch_buf_str(o, ", "); pval(p, i->args[k]); }
      rch_buf_u8(o, ')');
      break;
    case CL_CALLI:
      rch_buf_u8(o, ' ');
      pval(p, i->a);
      rch_buf_str(o, ", sig");
      if (i->aux < p->m->nsigs) psig(p, &p->m->sigs[i->aux]);
      rch_buf_u8(o, '(');
      for (k = 0; k < i->nargs; k++) { if (k) rch_buf_str(o, ", "); pval(p, i->args[k]); }
      rch_buf_u8(o, ')');
      break;
    default: break;
  }
  if (i->loc && i->loc < p->m->nlocs) {
    const rch_loc *lc = &p->m->locs[i->loc];
    rch_buf_str(o, " loc(");
    pstr(o, lc->file < p->m->nfiles ? p->m->files[lc->file] : "");
    rch_buf_printf(o, ", %u, %u)", (unsigned)lc->line, (unsigned)lc->col);
  }
  rch_buf_u8(o, '\n');
}

static void pfunc(pr *p, const rch_func *f) {
  rch_buf *o = p->o;
  const rch_sigdef *s = &p->m->sigs[f->sig];
  size_t bi, k;
  uint32_t j;
  p->f = f;
  rch_buf_str(o, "func @");
  pname(o, f->name);
  rch_buf_u8(o, '(');
  for (j = 0; j < s->nparams; j++) {
    if (j) rch_buf_str(o, ", ");
    rch_buf_str(o, rch_type_name(s->params[j] & 0x0f));
    if (s->params[j] & 0x80) rch_buf_u8(o, '!');
    if (s->params[j] & 0x40) rch_buf_u8(o, '&');
  }
  rch_buf_str(o, ") -> ");
  rch_buf_str(o, rch_type_name(s->ret));
  if (s->ret2) { rch_buf_str(o, "+"); rch_buf_str(o, rch_type_name(s->ret2)); if (s->nr2 > 1) rch_buf_printf(o, "*%u", (unsigned)s->nr2); }
  rch_buf_str(o, " cc=");
  rch_buf_str(o, s->cc < 4 ? cc_n[s->cc] : "c");
  if (s->fixed) rch_buf_printf(o, " va=%u", (unsigned)(s->fixed - 1));
  if (f->vis) rch_buf_printf(o, " vis=%s", vis_n[f->vis % 3]);
  if (f->link) rch_buf_printf(o, " link=%s", link_n[f->link % 5]);
  if (f->dll) rch_buf_printf(o, " dll=%s", dll_n[f->dll % 3]);
  if (f->fflags) {
    int first = 1;
    static const struct { unsigned bit; const char *n; } fl[] = {
        {RCH_FN_NOINLINE, "noinline"}, {RCH_FN_ALWAYS_INLINE, "always_inline"},
        {RCH_FN_NORETURN, "noreturn"}, {RCH_FN_COLD, "cold"}};
    rch_buf_str(o, " attrs=[");
    for (k = 0; k < 4; k++)
      if (f->fflags & fl[k].bit) {
        if (!first) rch_buf_str(o, ", ");
        rch_buf_str(o, fl[k].n);
        first = 0;
      }
    rch_buf_u8(o, ']');
  }
  if (f->nblocks == 0) {
    rch_buf_str(o, "\n\n");
    return;
  }
  rch_buf_str(o, " {\n");
  for (k = 0; k < f->nslots; k++)
    rch_buf_printf(o, "  slot %u: size=%llu align=%u\n", (unsigned)k, (unsigned long long)f->slots[k].size, f->slots[k].align);
  for (bi = 0; bi < f->nblocks; bi++) {
    const rch_block *b = f->blocks[bi];
    if (bi == 0 && !b->label)
      rch_buf_str(o, "entry");
    else
      plabel(p, b);
    if (b->nargs) {
      rch_buf_u8(o, '(');
      for (j = 0; j < b->nargs; j++) {
        if (j) rch_buf_str(o, ", ");
        pval(p, b->argv[j]);
        rch_buf_str(o, ": ");
        rch_buf_str(o, rch_type_name(b->argty[j]));
      }
      rch_buf_u8(o, ')');
    }
    rch_buf_str(o, ":\n");
    for (j = 0; j < b->nins; j++) pins(p, &b->ins[j]);
  }
  rch_buf_str(o, "}\n\n");
}

static void pglobal(pr *p, const rch_global *g) {
  rch_buf *o = p->o;
  size_t k;
  rch_buf_str(o, "global @");
  pname(o, g->name);
  rch_buf_printf(o, ": [%llu x i8] align=%u", (unsigned long long)g->size, g->align);
  if (g->vis) rch_buf_printf(o, " vis=%s", vis_n[g->vis % 3]);
  if (g->link) rch_buf_printf(o, " link=%s", link_n[g->link % 5]);
  if (g->dll) rch_buf_printf(o, " dll=%s", dll_n[g->dll % 3]);
  if (g->flags & RCH_GF_CONST) rch_buf_str(o, " const");
  if (g->flags & RCH_GF_TLS) rch_buf_printf(o, " tls=%s", tls_n[g->tlsmodel & 3]);
  if (g->section) {
    rch_buf_str(o, " section=");
    pstr(o, g->section);
  }
  if (g->has_init) {
    rch_buf_str(o, " = bytes(\"");
    for (k = 0; k < g->init_len; k++) rch_buf_printf(o, "%02x", g->init[k]);
    rch_buf_str(o, "\")");
  }
  for (k = 0; k < g->nrelocs; k++) {
    rch_buf_printf(o, " reloc(%llu, ", (unsigned long long)g->relocs[k].off);
    psym(p, g->relocs[k].target);
    rch_buf_printf(o, ", %lld)", (long long)g->relocs[k].addend);
  }
  rch_buf_u8(o, '\n');
}

void rch_text_write_module(const rch_module *m, rch_buf *out) {
  pr p;
  size_t k;
  p.o = out;
  p.m = m;
  p.f = NULL;
  if (m->req_exts || m->opt_exts)
    rch_buf_printf(out, "ext required=%u optional=%u\n", m->req_exts, m->opt_exts);
  for (k = 0; k < m->nglobals; k++) pglobal(&p, &m->globals[k]);
  if (m->nglobals) rch_buf_u8(out, '\n');
  for (k = 0; k < m->nfuncs; k++) pfunc(&p, m->funcs[k]);
}

rch_status rch_v1_text_print(const rch_module *m, rch_write_cb cb, void *ctx) {
  rch_buf b;
  int rc;
  rch_buf_init(&b, m->host);
  rch_text_write_module(m, &b);
  if (b.failed) {
    rch_buf_free(&b);
    return RCH_ERR_NOMEM;
  }
  rc = cb(ctx, b.data, b.len);
  rch_buf_free(&b);
  return rc ? RCH_ERR_IO : RCH_OK;
}
