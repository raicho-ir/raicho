/* elf.c - ELF64 relocatable writer (x86-64 and AArch64) */
#include "obj.h"

#define SHT_PROGBITS 1
#define SHT_SYMTAB 2
#define SHT_STRTAB 3
#define SHT_RELA 4
#define SHT_NOBITS 8
#define SHT_GROUP 17
#define SHT_X86_64_UNWIND 0x70000001u

#define SHF_WRITE 1u
#define SHF_ALLOC 2u
#define SHF_EXECINSTR 4u
#define SHF_GROUP 0x200u
#define SHF_TLS 0x400u

typedef struct strtab {
  rch_buf b;
} strtab;

static uint32_t st_add(strtab *s, const char *n) {
  uint32_t off = (uint32_t)s->b.len;
  rch_buf_str(&s->b, n);
  rch_buf_u8(&s->b, 0);
  return off;
}

typedef struct shdr {
  uint32_t name, type;
  uint64_t flags, addr, offset, size;
  uint32_t link, info;
  uint64_t align, entsize;
} shdr;

static uint32_t reloc_type(const rch_obj *o, obj_reloc_kind k, bool *ok) {
  *ok = true;
  if (o->arch == ARCH_X86_64) {
    switch (k) {
      case RELOC_PC32: return 2;
      case RELOC_CALL: return 4;
      case RELOC_ABS64: return 1;
      case RELOC_ABS32: return 10;
      case RELOC_ABS32S: return 11;
      case RELOC_GOTPC32: return 42;
      case RELOC_TLS_GD: return 19;
      case RELOC_TLS_LD: return 20;
      case RELOC_DTPOFF32: return 21;
      case RELOC_TLS_IE: return 22;
      case RELOC_TLS_LE: return 23;
      default: break;
    }
  } else if (o->arch == ARCH_RISCV64) {
    switch (k) {
      case RELOC_PC32: return 57;   /* R_RISCV_32_PCREL */
      case RELOC_CALL: return 19;   /* R_RISCV_CALL_PLT */
      case RELOC_ABS64: return 2;
      case RELOC_ABS32: return 1;
      case RELOC_PAGE21: return 23; /* PCREL_HI20 */
      case RELOC_PAGEOFF12: case RELOC_GOT_LO12: case RELOC_TLSIE_LO12: return 24; /* PCREL_LO12_I */
      case RELOC_GOT_PAGE21: return 20;
      case RELOC_TLSIE_PAGE21: return 21;
      default: break;
    }
  } else {
    switch (k) {
      case RELOC_PC32: return 261;
      case RELOC_CALL: return 283;
      case RELOC_ABS64: return 257;
      case RELOC_ABS32: return 258;
      case RELOC_PAGE21: return 275;
      case RELOC_PAGEOFF12: return 277;
      case RELOC_GOT_PAGE21: return 311;
      case RELOC_GOT_LO12: return 312;
      case RELOC_TLSIE_PAGE21: return 541;
      case RELOC_TLSIE_LO12: return 542;
      default: break;
    }
  }
  *ok = false;
  return 0;
}

bool rch_elf_write(const rch_obj *o, rch_buf *out) {
  const rch_host_t *h = o->host;
  size_t ns = o->nsecs, i, j;
  strtab shstr, str;
  shdr *sh;
  size_t nsh = 0;
  uint32_t *symmap;   /* obj symbol -> ELF symbol index */
  uint32_t *secmap;   /* obj section -> ELF section index */
  size_t nlocal = 1, nsym_elf = 1;
  rch_buf symtab, rela_buf;
  uint32_t first_global;
  bool ok = true;
  size_t symtab_idx, strtab_idx, shstr_idx;
  size_t *rela_idx;
  uint64_t *sec_off;
  size_t ngroups = 0, *group_of; /* per obj section: comdat group ELF index or 0 */
  (void)j;

  rch_buf_init(&shstr.b, h); rch_buf_init(&str.b, h); rch_buf_init(&symtab, h); rch_buf_init(&rela_buf, h);
  rch_buf_u8(&shstr.b, 0); rch_buf_u8(&str.b, 0);
  sh = rch_host_alloc(h, (ns * 3 + 8) * sizeof(shdr), 8);
  symmap = rch_host_alloc(h, (o->nsyms + 1) * 4, 8);
  secmap = rch_host_alloc(h, (ns + 1) * 4, 8);
  rela_idx = rch_host_alloc(h, (ns + 1) * sizeof(size_t), 8);
  group_of = rch_host_alloc(h, (ns + 1) * sizeof(size_t), 8);
  sec_off = rch_host_alloc(h, (ns * 3 + 8) * 8, 8);
  nsh = 1; /* null section */
  for (i = 0; i < ns; i++) secmap[i] = (uint32_t)nsh++;
  /* comdat groups come after the content sections */
  for (i = 0; i < ns; i++)
    if (o->secs[i].comdat_sym >= 0) { group_of[i] = nsh++; ngroups++; }
  /* rela sections for sections that have relocations */
  for (i = 0; i < ns; i++) {
    bool has = false;
    for (j = 0; j < o->nrelocs; j++) if (o->relocs[j].sec == (int32_t)i) { has = true; break; }
    if (has) rela_idx[i] = nsh++;
  }
  symtab_idx = nsh++;
  strtab_idx = nsh++;
  shstr_idx = nsh++;

  /* symbols: null, locals, then globals/weak */
  {
    uint32_t idx = 1;
    for (i = 0; i < o->nsyms; i++) if (o->syms[i].bind == BIND_LOCAL) symmap[i] = idx++;
    nlocal = idx;
    for (i = 0; i < o->nsyms; i++) if (o->syms[i].bind != BIND_LOCAL) symmap[i] = idx++;
    nsym_elf = idx;
    first_global = (uint32_t)nlocal;
  }
  rch_buf_zero(&symtab, 24);
  {
    size_t pass;
    for (pass = 0; pass < 2; pass++)
      for (i = 0; i < o->nsyms; i++) {
        const obj_sym *s = &o->syms[i];
        uint8_t info, other = 0;
        uint32_t shndx;
        if ((pass == 0) != (s->bind == BIND_LOCAL)) continue;
        info = (uint8_t)(((s->bind == BIND_LOCAL ? 0 : s->bind == BIND_GLOBAL ? 1 : 2) << 4) |
                         (s->type == SYM_FUNC ? 2 : s->type == SYM_DATA ? 1 : s->type == SYM_TLS ? 6 : s->type == SYM_SECTION ? 3 : 0));
        other = s->vis == RCH_VIS_HIDDEN ? 2 : s->vis == RCH_VIS_PROTECTED ? 3 : 0;
        shndx = s->sec < 0 ? 0 : secmap[s->sec];
        rch_buf_u32(&symtab, st_add(&str, s->name));
        rch_buf_u8(&symtab, info);
        rch_buf_u8(&symtab, other);
        rch_buf_u16(&symtab, shndx);
        rch_buf_u64(&symtab, s->value);
        rch_buf_u64(&symtab, s->size);
      }
  }

  /* section header table assembled after layout */
  {
    uint64_t off = 64;
    memset(sh, 0, (nsh + 1) * sizeof(shdr));
    /* content sections */
    for (i = 0; i < ns; i++) {
      const obj_sec *s = &o->secs[i];
      shdr *x = &sh[secmap[i]];
      uint64_t al = s->align ? s->align : 1;
      x->name = st_add(&shstr, s->name);
      x->type = SHT_PROGBITS;
      if (s->flags & SECF_ALLOC) x->flags |= SHF_ALLOC;
      if (s->flags & SECF_WRITE) x->flags |= SHF_WRITE;
      if (s->flags & SECF_EXEC) x->flags |= SHF_EXECINSTR;
      if (s->kind == SEC_TLS_DATA || s->kind == SEC_TLS_BSS) x->flags |= SHF_TLS;
      if (s->kind == SEC_EHFRAME && o->arch == ARCH_X86_64) x->type = SHT_X86_64_UNWIND;
      if (s->comdat_sym >= 0) x->flags |= SHF_GROUP;
      if (s->kind == SEC_BSS || s->kind == SEC_TLS_BSS) { x->type = SHT_NOBITS; x->size = s->bss_size; }
      else x->size = s->data.len;
      x->align = al;
      off = (off + al - 1) & ~(al - 1);
      x->offset = off;
      if (x->type != SHT_NOBITS) off += x->size;
    }
    /* groups */
    for (i = 0; i < ns; i++)
      if (group_of[i]) {
        shdr *x = &sh[group_of[i]];
        off = (off + 3) & ~(uint64_t)3;
        x->name = st_add(&shstr, ".group");
        x->type = SHT_GROUP;
        x->link = (uint32_t)symtab_idx;
        x->info = symmap[o->secs[i].comdat_sym];
        x->align = 4;
        x->entsize = 4;
        x->offset = off;
        x->size = 8;
        off += 8;
      }
    /* relocation sections */
    for (i = 0; i < ns; i++)
      if (rela_idx[i]) {
        shdr *x = &sh[rela_idx[i]];
        size_t n = 0;
        char nm[96];
        size_t nl = strlen(o->secs[i].name);
        for (j = 0; j < o->nrelocs; j++) if (o->relocs[j].sec == (int32_t)i) n++;
        nl = nl < 90 ? nl : 90;
        memcpy(nm, ".rela", 5);
        memcpy(nm + 5, o->secs[i].name, nl);
        nm[5 + nl] = 0;
        x->name = st_add(&shstr, nm);
        x->type = SHT_RELA;
        x->flags = 0x40; /* SHF_INFO_LINK */
        x->link = (uint32_t)symtab_idx;
        x->info = secmap[i];
        x->align = 8;
        x->entsize = 24;
        off = (off + 7) & ~(uint64_t)7;
        x->offset = off;
        x->size = n * 24;
        off += x->size;
      }
    {
      shdr *x = &sh[symtab_idx];
      x->name = st_add(&shstr, ".symtab");
      x->type = SHT_SYMTAB;
      x->link = (uint32_t)strtab_idx;
      x->info = first_global;
      x->align = 8;
      x->entsize = 24;
      off = (off + 7) & ~(uint64_t)7;
      x->offset = off;
      x->size = symtab.len;
      off += x->size;
      x = &sh[strtab_idx];
      x->name = st_add(&shstr, ".strtab");
      x->type = SHT_STRTAB;
      x->align = 1;
      x->offset = off;
      x->size = str.b.len;
      off += x->size;
      x = &sh[shstr_idx];
      x->name = st_add(&shstr, ".shstrtab");
      x->type = SHT_STRTAB;
      x->align = 1;
      x->offset = off;
      x->size = shstr.b.len; /* includes this name: it was added just above */
      off += x->size;
    }
    (void)sec_off;
    /* ---- emit */
    rch_buf_put(out, "\x7f" "ELF", 4);
    rch_buf_u8(out, 2); rch_buf_u8(out, 1); rch_buf_u8(out, 1); rch_buf_u8(out, 0);
    rch_buf_zero(out, 8);
    rch_buf_u16(out, 1);                                /* ET_REL */
    rch_buf_u16(out, o->arch == ARCH_X86_64 ? 62 : o->arch == ARCH_RISCV64 ? 243 : 183); /* EM_X86_64 / EM_RISCV / EM_AARCH64 */
    rch_buf_u32(out, 1);
    rch_buf_u64(out, 0); rch_buf_u64(out, 0);
    {
      uint64_t shoff = (off + 7) & ~(uint64_t)7;
      rch_buf_u64(out, shoff);
      rch_buf_u32(out, o->arch == ARCH_RISCV64 ? 4u : 0u); /* EF_RISCV_FLOAT_ABI_DOUBLE */
      rch_buf_u16(out, 64); rch_buf_u16(out, 0); rch_buf_u16(out, 0);
      rch_buf_u16(out, 64); rch_buf_u16(out, (uint32_t)nsh); rch_buf_u16(out, (uint32_t)shstr_idx);
      for (i = 0; i < ns; i++) {
        shdr *x = &sh[secmap[i]];
        if (x->type == SHT_NOBITS) continue;
        while (out->len < x->offset) rch_buf_u8(out, 0);
        rch_buf_put(out, o->secs[i].data.data, o->secs[i].data.len);
      }
      for (i = 0; i < ns; i++)
        if (group_of[i]) {
          while (out->len < sh[group_of[i]].offset) rch_buf_u8(out, 0);
          rch_buf_u32(out, 1); /* GRP_COMDAT */
          rch_buf_u32(out, secmap[i]);
        }
      for (i = 0; i < ns; i++)
        if (rela_idx[i]) {
          while (out->len < sh[rela_idx[i]].offset) rch_buf_u8(out, 0);
          for (j = 0; j < o->nrelocs; j++) {
            const obj_reloc *r = &o->relocs[j];
            bool rok;
            uint32_t t;
            if (r->sec != (int32_t)i) continue;
            t = reloc_type(o, r->kind, &rok);
            if (!rok) { ok = false; continue; }
            rch_buf_u64(out, r->off);
            rch_buf_u64(out, ((uint64_t)symmap[r->sym] << 32) | t);
            rch_buf_u64(out, (uint64_t)r->addend);
          }
        }
      while (out->len < sh[symtab_idx].offset) rch_buf_u8(out, 0);
      rch_buf_put(out, symtab.data, symtab.len);
      rch_buf_put(out, str.b.data, str.b.len);
      rch_buf_put(out, shstr.b.data, shstr.b.len);
      while (out->len < shoff) rch_buf_u8(out, 0);
      for (i = 0; i < nsh; i++) {
        const shdr *x = &sh[i];
        rch_buf_u32(out, x->name);
        rch_buf_u32(out, x->type);
        rch_buf_u64(out, x->flags);
        rch_buf_u64(out, x->addr);
        rch_buf_u64(out, x->offset);
        rch_buf_u64(out, x->size);
        rch_buf_u32(out, x->link);
        rch_buf_u32(out, x->info);
        rch_buf_u64(out, x->align);
        rch_buf_u64(out, x->entsize);
      }
    }
  }
  rch_host_free(h, sh, (ns * 3 + 8) * sizeof(shdr), 8);
  rch_host_free(h, symmap, (o->nsyms + 1) * 4, 8);
  rch_host_free(h, secmap, (ns + 1) * 4, 8);
  rch_host_free(h, rela_idx, (ns + 1) * sizeof(size_t), 8);
  rch_host_free(h, group_of, (ns + 1) * sizeof(size_t), 8);
  rch_host_free(h, sec_off, (ns * 3 + 8) * 8, 8);
  rch_buf_free(&shstr.b); rch_buf_free(&str.b); rch_buf_free(&symtab); rch_buf_free(&rela_buf);
  (void)nsym_elf; (void)ngroups;
  return ok && !out->failed;
}
