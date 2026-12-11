/* jit.c - in-memory loading of compiled modules.
 *
 * A module is compiled to the common object model and then linked into one
 * host-allocated block: code pages (made executable afterwards), then data,
 * bss and a GOT. Calls and references to symbols defined elsewhere (earlier
 * modules, or the host via resolve) go through a GOT slot plus a small jump
 * stub in the code pages so that they work at any distance.
 */
#include "../obj/obj.h"

typedef struct jit_sym {
  char *name;
  void *addr;
} jit_sym;

typedef struct jit_image {
  void *base;
  size_t size;
} jit_image;

struct rch_jit {
  const rch_host_t *host;
  const rch_target *target;
  rch_arena arena;
  jit_sym *syms;
  size_t nsyms, capsyms;
  jit_image *imgs;
  size_t nimgs, capimgs;
};

rch_jit *rch_v1_jit_new(const rch_host_t *host, const rch_target *t) {
  rch_jit *j;
  if (!host) host = rch_v1_host_default();
  if (!host->exec_alloc || !host->exec_protect || !t) return NULL;
  j = rch_host_alloc(host, sizeof *j, 16);
  if (!j) return NULL;
  j->host = host;
  j->target = t;
  rch_arena_init(&j->arena, host);
  return j;
}

void rch_v1_jit_free(rch_jit *j) {
  size_t i;
  if (!j) return;
  for (i = 0; i < j->nimgs; i++) j->host->exec_free(j->host->ctx, j->imgs[i].base, j->imgs[i].size);
  rch_arena_release(&j->arena);
  rch_host_free(j->host, j, sizeof *j, 16);
}

void *rch_v1_jit_lookup(rch_jit *j, const char *name) {
  size_t i;
  if (!j || !name) return NULL;
  for (i = 0; i < j->nsyms; i++) if (!strcmp(j->syms[i].name, name)) return j->syms[i].addr;
  return NULL;
}

static size_t page_up(size_t n) { return (n + 4095) & ~(size_t)4095; }

rch_status rch_v1_jit_add(rch_jit *j, rch_module *m) {
  rch_pipeline *p;
  rch_obj *o = NULL;
  rch_status st;
  size_t i, textsz = 0, datasz = 0, nsym, total, gotoff, stubbase;
  size_t *secoff;
  uint8_t *base;
  uint64_t *got;
  uint8_t *stubs;
  void **symaddr;
  bool *symext;
  if (!j || !m) return RCH_ERR_ARG;
  p = rch_v1_pipeline_parse("FAST");
  st = rch_v1_compile(m, j->target, p, RCH_RA_FAST, &o);
  rch_v1_pipeline_free(p);
  if (st != RCH_OK) return st;

  nsym = o->nsyms;
  secoff = rch_host_alloc(j->host, (o->nsecs + 1) * sizeof(size_t), 8);
  symaddr = rch_host_alloc(j->host, (nsym + 1) * sizeof(void *), 8);
  symext = rch_host_alloc(j->host, (nsym + 1), 1);
  if (!secoff || !symaddr || !symext) { st = RCH_ERR_NOMEM; goto out; }

  /* layout: executable sections first (+ one stub per symbol), then the rest */
  for (i = 0; i < o->nsecs; i++) {
    obj_sec *s = &o->secs[i];
    if (!(s->flags & SECF_ALLOC) || (s->kind == SEC_EHFRAME || s->kind == SEC_PDATA || s->kind == SEC_XDATA || s->kind == SEC_DRECTVE)) continue;
    if (s->flags & SECF_EXEC) {
      textsz = (textsz + s->align - 1) / s->align * s->align;
      secoff[i] = textsz;
      textsz += s->data.len;
    }
  }
  stubbase = (textsz + 15) & ~(size_t)15;
  textsz = stubbase + nsym * 8;
  textsz = page_up(textsz);
  for (i = 0; i < o->nsecs; i++) {
    obj_sec *s = &o->secs[i];
    size_t sz;
    if (!(s->flags & SECF_ALLOC) || (s->kind == SEC_EHFRAME || s->kind == SEC_PDATA || s->kind == SEC_XDATA || s->kind == SEC_DRECTVE) || (s->flags & SECF_EXEC)) continue;
    datasz = (datasz + s->align - 1) / s->align * s->align;
    secoff[i] = textsz + datasz;
    sz = s->kind == SEC_BSS ? (size_t)s->bss_size : s->data.len;
    datasz += sz;
  }
  datasz = (datasz + 7) & ~(size_t)7;
  gotoff = textsz + datasz;
  total = gotoff + nsym * 8;
  base = (uint8_t *)j->host->exec_alloc(j->host->ctx, total);
  if (!base) { st = RCH_ERR_HOST; goto out; }
  memset(base, 0, total);
  got = (uint64_t *)(void *)(base + gotoff);
  stubs = base + stubbase;

  for (i = 0; i < o->nsecs; i++) {
    obj_sec *s = &o->secs[i];
    if (!(s->flags & SECF_ALLOC) || (s->kind == SEC_EHFRAME || s->kind == SEC_PDATA || s->kind == SEC_XDATA || s->kind == SEC_DRECTVE) || s->kind == SEC_BSS) continue;
    if (s->data.len) memcpy(base + secoff[i], s->data.data, s->data.len);
  }
  for (i = 0; i < nsym; i++) {
    const obj_sym *s = &o->syms[i];
    if (s->sec >= 0) symaddr[i] = base + secoff[s->sec] + s->value;
    else {
      void *a = rch_v1_jit_lookup(j, s->name);
      if (!a) a = j->host->resolve ? j->host->resolve(j->host->ctx, s->name) : NULL;
      if (!a) { st = RCH_ERR_HOST; j->host->exec_free(j->host->ctx, base, total); goto out; }
      symaddr[i] = a;
      symext[i] = true;
    }
    got[i] = (uint64_t)(uintptr_t)symaddr[i];
    stubs[i * 8 + 0] = 0xff; stubs[i * 8 + 1] = 0x25; /* jmp [rip+disp32] */
    { int32_t d = (int32_t)((int64_t)(base + gotoff + i * 8) - (int64_t)(stubs + i * 8 + 6)); memcpy(stubs + i * 8 + 2, &d, 4); }
  }
  for (i = 0; i < o->nrelocs; i++) {
    const obj_reloc *r = &o->relocs[i];
    obj_sec *s = &o->secs[r->sec];
    uint8_t *P;
    int64_t v;
    if (!(s->flags & SECF_ALLOC) || (s->kind == SEC_EHFRAME || s->kind == SEC_PDATA || s->kind == SEC_XDATA || s->kind == SEC_DRECTVE)) continue;
    P = base + secoff[r->sec] + r->off;
    switch (r->kind) {
      case RELOC_PC32: case RELOC_CALL: {
        int64_t S = (int64_t)(uintptr_t)symaddr[r->sym];
        if (symext[r->sym] || (S + r->addend - (int64_t)(uintptr_t)P) > INT32_MAX || (S + r->addend - (int64_t)(uintptr_t)P) < INT32_MIN)
          S = (int64_t)(uintptr_t)(stubs + (size_t)r->sym * 8);
        v = S + r->addend - (int64_t)(uintptr_t)P;
        if (v > INT32_MAX || v < INT32_MIN) { st = RCH_ERR_OBJ; goto fail; }
        { int32_t d = (int32_t)v; memcpy(P, &d, 4); }
        break;
      }
      case RELOC_GOTPC32: {
        v = (int64_t)(uintptr_t)(base + gotoff + (size_t)r->sym * 8) + r->addend - (int64_t)(uintptr_t)P;
        { int32_t d = (int32_t)v; memcpy(P, &d, 4); }
        break;
      }
      case RELOC_ABS64: {
        uint64_t a = (uint64_t)(uintptr_t)symaddr[r->sym] + (uint64_t)r->addend;
        memcpy(P, &a, 8);
        break;
      }
      default: st = RCH_ERR_OBJ; goto fail;
    }
  }
  if (j->host->exec_protect(j->host->ctx, base, textsz, RCH_PROT_RX)) { st = RCH_ERR_HOST; goto fail; }
  for (i = 0; i < nsym; i++) {
    const obj_sym *s = &o->syms[i];
    jit_sym js;
    if (s->sec < 0 || s->bind == BIND_LOCAL) continue;
    js.name = rch_arena_strdup(&j->arena, s->name);
    js.addr = symaddr[i];
    RCH_PUSH(&j->arena, j->syms, j->nsyms, j->capsyms, js);
  }
  {
    jit_image im;
    im.base = base; im.size = total;
    RCH_PUSH(&j->arena, j->imgs, j->nimgs, j->capimgs, im);
  }
  st = RCH_OK;
  goto out;
fail:
  j->host->exec_free(j->host->ctx, base, total);
out:
  if (secoff) rch_host_free(j->host, secoff, (o->nsecs + 1) * sizeof(size_t), 8);
  if (symaddr) rch_host_free(j->host, symaddr, (nsym + 1) * sizeof(void *), 8);
  if (symext) rch_host_free(j->host, symext, nsym + 1, 1);
  rch_v1_obj_free(o);
  return st;
}
