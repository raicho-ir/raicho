/* obj.c - common object model */
#include "obj.h"
#include <stdio.h>

rch_obj *rch_obj_new(const rch_host_t *host, int arch, int os) {
  rch_obj *o = rch_host_alloc(host, sizeof *o, 16);
  if (!o) return NULL;
  o->host = host;
  rch_arena_init(&o->arena, host);
  o->arch = arch;
  o->os = os;
  return o;
}

int32_t rch_obj_add_section(rch_obj *o, const char *name, rch_seckind kind, uint32_t flags, uint32_t align) {
  obj_sec s;
  memset(&s, 0, sizeof s);
  s.name = rch_arena_strdup(&o->arena, name);
  s.kind = kind;
  s.flags = flags;
  s.align = align ? align : 1;
  s.comdat_sym = -1;
  rch_buf_init(&s.data, o->host);
  RCH_PUSH(&o->arena, o->secs, o->nsecs, o->capsecs, s);
  return (int32_t)(o->nsecs - 1);
}

int32_t rch_obj_find_section(const rch_obj *o, const char *name) {
  size_t i;
  for (i = 0; i < o->nsecs; i++) if (!strcmp(o->secs[i].name, name)) return (int32_t)i;
  return -1;
}

int32_t rch_obj_add_symbol(rch_obj *o, const char *name, int32_t sec, uint64_t value, uint64_t size,
                           obj_bind bind, obj_symtype type, uint8_t vis) {
  obj_sym s;
  memset(&s, 0, sizeof s);
  s.name = rch_arena_strdup(&o->arena, name);
  s.sec = sec; s.value = value; s.size = size; s.bind = bind; s.type = type; s.vis = vis;
  RCH_PUSH(&o->arena, o->syms, o->nsyms, o->capsyms, s);
  return (int32_t)(o->nsyms - 1);
}

int32_t rch_obj_find_symbol(const rch_obj *o, const char *name) {
  size_t i;
  for (i = 0; i < o->nsyms; i++) if (!strcmp(o->syms[i].name, name)) return (int32_t)i;
  return -1;
}

void rch_obj_add_reloc(rch_obj *o, int32_t sec, uint64_t off, obj_reloc_kind kind, int32_t sym, int64_t addend) {
  obj_reloc r;
  r.sec = sec; r.off = off; r.kind = kind; r.sym = sym; r.addend = addend;
  RCH_PUSH(&o->arena, o->relocs, o->nrelocs, o->caprelocs, r);
}

static void resolve_aliases(rch_obj *o) {
  size_t i;
  for (i = 0; i < o->nsyms; i++) {
    obj_sym *s = &o->syms[i];
    if (s->alias_plus1) {
      const obj_sym *t = &o->syms[s->alias_plus1 - 1];
      s->sec = t->sec; s->value = t->value; s->size = t->size; s->type = t->type;
    }
  }
}

rch_status rch_v1_obj_write(const rch_obj *o, rch_write_cb cb, void *ctx) {
  rch_buf b;
  resolve_aliases((rch_obj *)o);
  bool ok;
  int rc;
  rch_buf_init(&b, o->host);
  ok = o->os == OS_WINDOWS ? rch_coff_write(o, &b) : o->os == OS_MACOS ? rch_macho_write(o, &b) : rch_elf_write(o, &b);
  if (!ok || b.failed) { rch_buf_free(&b); return RCH_ERR_OBJ; }
  rc = cb(ctx, b.data, b.len);
  rch_buf_free(&b);
  return rc ? RCH_ERR_IO : RCH_OK;
}

rch_status rch_v1_obj_write_exe(const rch_obj *o, int format, const char *entry, rch_write_cb cb, void *ctx,
                                char *err, size_t errn) {
  rch_buf b;
  bool ok;
  int rc;
  if (err && errn) err[0] = 0;
  rch_buf_init(&b, o ? o->host : rch_v1_host_default());
  if (format == RCH_EXE_MZ) ok = rch_exe_write_mz(&b);
  else if (!o || (format != RCH_EXE_ELF && format != RCH_EXE_PE && format != RCH_EXE_MACHO)) { rch_buf_free(&b); return RCH_ERR_ARG; }
  else if (format == RCH_EXE_MACHO) {
    if (o->os != OS_MACOS) { if (err && errn) snprintf(err, errn, "the macho format needs a macOS target (x86_64-macos, aarch64-macos)"); rch_buf_free(&b); return RCH_ERR_TARGET; }
    ok = rch_exe_link_macho(o, entry, &b, err, errn) != 0;
  }
  else if (o->os == OS_MACOS) { if (err && errn) snprintf(err, errn, "macOS objects cannot be linked here: link the .o with the system linker (clang/ld)"); rch_buf_free(&b); return RCH_ERR_TARGET; }
  else if (o->arch != ARCH_X86_64 && format != RCH_EXE_ELF) { if (err && errn) snprintf(err, errn, "only x86-64 objects can be linked into PE images"); rch_buf_free(&b); return RCH_ERR_TARGET; }
  else ok = rch_exe_link_elf_pe(o, format == RCH_EXE_PE ? 1 : 0, entry, &b, err, errn) != 0;
  if (!ok || b.failed) { rch_buf_free(&b); return RCH_ERR_LINK; }
  rc = cb(ctx, b.data, b.len);
  rch_buf_free(&b);
  return rc ? RCH_ERR_IO : RCH_OK;
}

rch_status rch_v1_obj_write_so(const rch_obj *o, const char *soname, rch_write_cb cb, void *ctx, char *err, size_t errn) {
  rch_buf b;
  int rc;
  if (err && errn) err[0] = 0;
  if (!o || o->os != OS_LINUX) { if (err && errn) snprintf(err, errn, "shared libraries are built for Linux targets only"); return RCH_ERR_TARGET; }
  rch_buf_init(&b, o->host);
  if (!rch_exe_link_so(o, soname, &b, err, errn) || b.failed) { rch_buf_free(&b); return RCH_ERR_LINK; }
  rc = cb(ctx, b.data, b.len);
  rch_buf_free(&b);
  return rc ? RCH_ERR_IO : RCH_OK;
}

void rch_v1_obj_free(rch_obj *o) {
  size_t i;
  const rch_host_t *h;
  if (!o) return;
  h = o->host;
  for (i = 0; i < o->nsecs; i++) rch_buf_free(&o->secs[i].data);
  rch_arena_release(&o->arena);
  rch_host_free(h, o, sizeof *o, 16);
}

/* ---- public object-building API (used by assemblers built on top of the library) ---- */
rch_obj *rch_v1_obj_create(int arch, int os) { return rch_obj_new(rch_v1_host_default(), arch, os); }
int32_t rch_v1_obj_section(rch_obj *o, const char *name, int kind, unsigned flags, unsigned align) {
  return rch_obj_add_section(o, name, (rch_seckind)kind, flags, align);
}
void rch_v1_obj_section_data(rch_obj *o, int32_t sec, const uint8_t *data, size_t len, uint64_t bss_size) {
  obj_sec *s = &o->secs[sec];
  if (len) rch_buf_put(&s->data, data, len);
  s->bss_size = bss_size;
}
void rch_v1_obj_section_align(rch_obj *o, int32_t sec, unsigned align) { if (align > o->secs[sec].align) o->secs[sec].align = align; }
int32_t rch_v1_obj_symbol(rch_obj *o, const char *name, int32_t sec, uint64_t value, uint64_t size, int bind, int type, int vis) {
  return rch_obj_add_symbol(o, name, sec, value, size, (obj_bind)bind, (obj_symtype)type, (uint8_t)vis);
}
void rch_v1_obj_reloc(rch_obj *o, int32_t sec, uint64_t off, int kind, int32_t sym, int64_t addend) {
  rch_obj_add_reloc(o, sec, off, (obj_reloc_kind)kind, sym, addend);
}
