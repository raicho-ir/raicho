/* ldin.c - reading ELF64 relocatable objects and ar archives, merging several inputs into one object */
#include "obj.h"
#include <stdio.h>
#include <stdlib.h>

typedef struct { uint32_t name, type; uint64_t flags, addr, off, size; uint32_t link, info; uint64_t align, entsize; } eshdr;

static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t rd64(const uint8_t *p) { return (uint64_t)rd32(p) | (uint64_t)rd32(p + 4) << 32; }

static void seterr(char *err, size_t n, const char *fmt, const char *a) {
  if (err && n) snprintf(err, n, fmt, a ? a : "");
}

static int reloc_kind(int arch, uint32_t t, obj_reloc_kind *k) {
  if (arch == ARCH_X86_64) {
    switch (t) {
      case 1: *k = RELOC_ABS64; return 1;
      case 2: *k = RELOC_PC32; return 1;
      case 4: *k = RELOC_CALL; return 1;
      case 9: case 41: case 42: *k = RELOC_GOTPC32; return 1;
      case 10: *k = RELOC_ABS32; return 1;
      case 11: *k = RELOC_ABS32S; return 1;
      case 19: *k = RELOC_TLS_GD; return 1;
      case 20: *k = RELOC_TLS_LD; return 1;
      case 21: *k = RELOC_DTPOFF32; return 1;
      case 22: *k = RELOC_TLS_IE; return 1;
      case 23: *k = RELOC_TLS_LE; return 1;
      default: return 0;
    }
  } else if (arch == ARCH_RISCV64) {
    switch (t) {
      case 57: *k = RELOC_PC32; return 1;
      case 19: *k = RELOC_CALL; return 1;
      case 2: *k = RELOC_ABS64; return 1;
      case 1: *k = RELOC_ABS32; return 1;
      case 23: *k = RELOC_PAGE21; return 1;
      case 24: *k = RELOC_PAGEOFF12; return 1;
      case 20: *k = RELOC_GOT_PAGE21; return 1;
      case 21: *k = RELOC_TLSIE_PAGE21; return 1;
      default: return 0;
    }
  }
  switch (t) {
    case 261: *k = RELOC_PC32; return 1;
    case 283: case 282: *k = RELOC_CALL; return 1;
    case 257: *k = RELOC_ABS64; return 1;
    case 258: *k = RELOC_ABS32; return 1;
    case 275: *k = RELOC_PAGE21; return 1;
    case 277: *k = RELOC_PAGEOFF12; return 1;
    case 311: *k = RELOC_GOT_PAGE21; return 1;
    case 312: *k = RELOC_GOT_LO12; return 1;
    case 541: *k = RELOC_TLSIE_PAGE21; return 1;
    case 542: *k = RELOC_TLSIE_LO12; return 1;
    default: return 0;
  }
}

/* parse one ELF64 ET_REL object */
static rch_obj *read_elf(const uint8_t *d, size_t len, const char *name, char *err, size_t errn) {
  rch_obj *o;
  uint64_t shoff;
  uint32_t shnum, shstrndx, i, symtab = 0;
  int arch, *secmap;
  int32_t *symmap;
  eshdr *sh;
  size_t nsym;
  const uint8_t *symp, *strp;
  uint64_t strsz;

  if (len < 64 || memcmp(d, "\x7f" "ELF", 4) || d[4] != 2 || d[5] != 1) { seterr(err, errn, "%s: not an ELF64 little-endian file", name); return NULL; }
  if (rd16(d + 16) != 1) { seterr(err, errn, "%s: not a relocatable object", name); return NULL; }
  { uint16_t m = rd16(d + 18); arch = m == 62 ? ARCH_X86_64 : m == 183 ? ARCH_AARCH64 : m == 243 ? ARCH_RISCV64 : -1; }
  if (arch < 0) { seterr(err, errn, "%s: unsupported machine type", name); return NULL; }
  shoff = rd64(d + 40); shnum = rd16(d + 60); shstrndx = rd16(d + 62);
  if (!shoff || !shnum || shoff + (uint64_t)shnum * 64 > len) { seterr(err, errn, "%s: bad section table", name); return NULL; }
  sh = calloc(shnum, sizeof *sh);
  secmap = calloc(shnum, sizeof(int));
  if (!sh || !secmap) { free(sh); free(secmap); seterr(err, errn, "%s: out of memory", name); return NULL; }
  for (i = 0; i < shnum; i++) {
    const uint8_t *p = d + shoff + (uint64_t)i * 64;
    sh[i].name = rd32(p); sh[i].type = rd32(p + 4); sh[i].flags = rd64(p + 8); sh[i].addr = rd64(p + 16);
    sh[i].off = rd64(p + 24); sh[i].size = rd64(p + 32); sh[i].link = rd32(p + 40); sh[i].info = rd32(p + 44);
    sh[i].align = rd64(p + 48); sh[i].entsize = rd64(p + 56);
    if (sh[i].type != 8 && sh[i].type != 0 && (sh[i].off > len || sh[i].size > len - sh[i].off)) { free(sh); free(secmap); seterr(err, errn, "%s: section out of range", name); return NULL; }
  }
  o = rch_obj_new(rch_v1_host_default(), arch, OS_LINUX);
  if (!o) { free(sh); free(secmap); return NULL; }
  const uint8_t *shstr = shstrndx < shnum ? d + sh[shstrndx].off : NULL;
  for (i = 0; i < shnum; i++) {
    const char *nm = shstr ? (const char *)shstr + sh[i].name : "";
    secmap[i] = -1;
    if (sh[i].type == 2) symtab = i;
    if (sh[i].type != 1 && sh[i].type != 8 && sh[i].type != 14 && sh[i].type != 15) continue; /* progbits, nobits, init/fini arrays */
    if (!(sh[i].flags & 2)) continue; /* non-alloc: debug, comments */
    if (!strcmp(nm, ".eh_frame") || !strncmp(nm, ".note", 5)) continue;
    {
      rch_seckind k;
      uint32_t fl = SECF_READ | SECF_ALLOC;
      int32_t si;
      if (sh[i].flags & 0x400) k = sh[i].type == 8 ? SEC_TLS_BSS : SEC_TLS_DATA;
      else if (sh[i].type == 8) k = SEC_BSS;
      else if (sh[i].flags & 4) k = SEC_TEXT;
      else if (sh[i].flags & 1) k = SEC_DATA;
      else k = SEC_RODATA;
      if (sh[i].flags & 1) fl |= SECF_WRITE;
      if (sh[i].flags & 4) fl |= SECF_EXEC;
      si = rch_obj_add_section(o, nm, k, fl, (uint32_t)(sh[i].align ? sh[i].align : 1));
      if (sh[i].type == 8) o->secs[si].bss_size = sh[i].size;
      else rch_buf_put(&o->secs[si].data, d + sh[i].off, (size_t)sh[i].size);
      secmap[i] = si;
    }
  }
  if (!symtab) { free(sh); free(secmap); return o; }
  symp = d + sh[symtab].off; nsym = (size_t)(sh[symtab].size / 24);
  strp = d + sh[sh[symtab].link].off; strsz = sh[sh[symtab].link].size;
  symmap = calloc(nsym + 1, sizeof(int32_t));
  for (i = 0; i < nsym; i++) {
    const uint8_t *s = symp + (size_t)i * 24;
    uint32_t nmo = rd32(s);
    uint8_t info = s[4], other = s[5];
    uint16_t shn = rd16(s + 6);
    uint64_t val = rd64(s + 8), size = rd64(s + 16);
    int bind = info >> 4, type = info & 15;
    int32_t sec = -1;
    obj_symtype st = type == 2 ? SYM_FUNC : type == 1 ? SYM_DATA : type == 6 ? SYM_TLS : type == 3 ? SYM_SECTION : SYM_NOTYPE;
    const char *sn = nmo < strsz ? (const char *)strp + nmo : "";
    symmap[i] = -1;
    if (i == 0 || type == 4) continue; /* null, FILE */
    if (shn == 0xfff2) { /* COMMON: allocate in a bss section of its own */
      sec = rch_obj_add_section(o, ".bss.common", SEC_BSS, SECF_READ | SECF_WRITE | SECF_ALLOC, (uint32_t)(val ? val : 1));
      o->secs[sec].bss_size = size; val = 0; st = SYM_DATA;
    } else if (shn == 0xfff1) { continue; } /* SHN_ABS */
    else if (shn != 0 && shn < shnum) { sec = secmap[shn]; if (sec < 0) continue; }
    if (type == 3 && sec < 0) continue;
    symmap[i] = rch_obj_add_symbol(o, sn, sec, val, size, bind == 0 ? BIND_LOCAL : bind == 2 ? BIND_WEAK : BIND_GLOBAL, st, (uint8_t)(other & 3));
  }
  for (i = 0; i < shnum; i++) {
    uint64_t n, j;
    int32_t target;
    if (sh[i].type != 4) continue;
    target = sh[i].info < shnum ? secmap[sh[i].info] : -1;
    if (target < 0) continue;
    n = sh[i].size / 24;
    for (j = 0; j < n; j++) {
      const uint8_t *r = d + sh[i].off + j * 24;
      uint64_t info = rd64(r + 8);
      uint32_t si = (uint32_t)(info >> 32), t = (uint32_t)info;
      obj_reloc_kind k;
      if (!reloc_kind(arch, t, &k)) {
        char b[48]; snprintf(b, sizeof b, "%u", t);
        seterr(err, errn, "%s: unsupported relocation type", name); (void)b;
        if (err && errn) snprintf(err, errn, "%s: unsupported relocation type %u", name, t);
        free(sh); free(secmap); free(symmap); rch_v1_obj_free(o); return NULL;
      }
      if (si >= nsym || symmap[si] < 0) continue; /* against a dropped section */
      rch_obj_add_reloc(o, target, rd64(r), k, symmap[si], (int64_t)rd64(r + 16));
    }
  }
  free(sh); free(secmap); free(symmap);
  return o;
}


/* ---- COFF / AMD64 ---- */
static rch_obj *read_coff(const uint8_t *d, size_t len, const char *name, char *err, size_t errn) {
  uint32_t symptr, nsyms, i;
  uint16_t nsec, optsz;
  rch_obj *o;
  int32_t *secmap, *symmap;
  const uint8_t *shp, *strtab;
  if (len < 20 || rd16(d) != 0x8664) { seterr(err, errn, "%s: not an AMD64 COFF object", name); return NULL; }
  nsec = rd16(d + 2); symptr = rd32(d + 8); nsyms = rd32(d + 12); optsz = rd16(d + 16);
  shp = d + 20 + optsz;
  if (20 + (size_t)optsz + (size_t)nsec * 40 > len || (nsyms && symptr + (uint64_t)nsyms * 18 > len)) { seterr(err, errn, "%s: truncated COFF file", name); return NULL; }
  strtab = d + symptr + (size_t)nsyms * 18;
  o = rch_obj_new(rch_v1_host_default(), ARCH_X86_64, OS_WINDOWS);
  secmap = calloc((size_t)nsec + 1, sizeof(int32_t));
  symmap = calloc((size_t)nsyms + 1, sizeof(int32_t));
  for (i = 0; i < nsec; i++) {
    const uint8_t *h = shp + (size_t)i * 40;
    char nm[300];
    uint32_t chars = rd32(h + 36), raw = rd32(h + 20), sz = rd32(h + 16), vsz = rd32(h + 8);
    rch_seckind k;
    uint32_t fl = SECF_ALLOC | SECF_READ;
    unsigned al;
    int32_t si;
    secmap[i] = -1;
    if (h[0] == '/') { uint32_t off = (uint32_t)atoi((const char *)h + 1); snprintf(nm, sizeof nm, "%s", (const char *)strtab + off); }
    else { memcpy(nm, h, 8); nm[8] = 0; }
    if ((chars & 0x02000000) || (chars & 0x00000200) || !strncmp(nm, ".debug", 6) || !strcmp(nm, ".drectve")) continue; /* discardable, info, debug */
    if (chars & 0x80) k = SEC_BSS;
    else if (!strcmp(nm, ".pdata")) k = SEC_PDATA;
    else if (!strcmp(nm, ".xdata")) k = SEC_XDATA;
    else if (chars & 0x20) k = (chars & 0x1000) ? SEC_COMDAT_TEXT : SEC_TEXT;
    else if (chars & 0x80000000u) k = (chars & 0x1000) ? SEC_COMDAT_DATA : SEC_DATA;
    else k = SEC_RODATA;
    if (chars & 0x80000000u) fl |= SECF_WRITE;
    if (chars & 0x20000000u) fl |= SECF_EXEC;
    al = (chars >> 20) & 15; al = al ? 1u << (al - 1) : 1;
    si = rch_obj_add_section(o, nm, k, fl, al);
    if (k == SEC_BSS) o->secs[si].bss_size = sz ? sz : vsz;
    else if (sz) {
      if ((uint64_t)raw + sz > len) { seterr(err, errn, "%s: section out of range", name); free(secmap); free(symmap); return NULL; }
      rch_buf_put(&o->secs[si].data, d + raw, sz);
    }
    secmap[i] = si;
  }
  for (i = 0; i < nsyms; i++) {
    const uint8_t *s = d + symptr + (size_t)i * 18;
    char nm[300];
    int16_t sn = (int16_t)rd16(s + 12);
    uint8_t cls = s[16], naux = s[17];
    uint32_t val = rd32(s + 8);
    int32_t sec = -1;
    obj_symtype st = (rd16(s + 14) & 0xf0) == 0x20 ? SYM_FUNC : SYM_NOTYPE;
    obj_bind bind = cls == 2 ? BIND_GLOBAL : cls == 105 ? BIND_WEAK : BIND_LOCAL;
    symmap[i] = -1;
    if (rd32(s) == 0) snprintf(nm, sizeof nm, "%s", (const char *)strtab + rd32(s + 4));
    else { memcpy(nm, s, 8); nm[8] = 0; }
    if (cls == 103 || sn == -2 || sn == -1) { i += naux; continue; } /* file, debug, absolute */
    if (sn > 0) { if ((size_t)sn > nsec || secmap[sn - 1] < 0) { i += naux; continue; } sec = secmap[sn - 1]; }
    else if (cls == 2 && val) { /* common */
      sec = rch_obj_add_section(o, ".bss.common", SEC_BSS, SECF_READ | SECF_WRITE | SECF_ALLOC, 16);
      o->secs[sec].bss_size = val; val = 0; st = SYM_DATA;
    }
    if (cls == 3 && sn > 0 && val == 0) st = SYM_SECTION;
    if (cls == 6) { i += naux; continue; } /* label */
    symmap[i] = rch_obj_add_symbol(o, nm, sec, val, 0, bind, st, 0);
    i += naux;
  }
  for (i = 0; i < nsec; i++) {
    const uint8_t *h = shp + (size_t)i * 40;
    uint32_t relptr = rd32(h + 24), nrel = rd16(h + 32), j;
    if (secmap[i] < 0 || !nrel) continue;
    if ((rd32(h + 36) & 0x01000000) && nrel == 0xffff) nrel = rd32(d + relptr); /* extended relocation count: unsupported detail kept simple */
    for (j = 0; j < nrel; j++) {
      const uint8_t *r = d + relptr + (size_t)j * 10;
      uint32_t off = rd32(r), si = rd32(r + 4), t = rd16(r + 8);
      obj_reloc_kind k; int sz = 4; int64_t extra = 0;
      uint8_t *p;
      obj_sec *sc = &o->secs[secmap[i]];
      switch (t) {
        case 1: k = RELOC_ABS64; sz = 8; break;
        case 2: k = RELOC_ABS32; break;
        case 3: k = RELOC_ADDR32NB; break;
        case 4: k = RELOC_PC32; extra = -4; break;
        case 5: case 6: case 7: case 8: case 9: k = RELOC_PC32; extra = -4 - (int64_t)(t - 4); break;
        case 10: k = RELOC_SECTION; sz = 2; break;
        case 11: k = RELOC_SECREL32; break;
        default: seterr(err, errn, "%s: unsupported COFF relocation type", name); free(secmap); free(symmap); return NULL;
      }
      if (si >= nsyms || symmap[si] < 0) continue;
      if (sc->kind == SEC_BSS || (uint64_t)off + sz > sc->data.len) continue;
      p = sc->data.data + off;
      { int64_t a;
        if (sz == 8) { a = (int64_t)rd64(p); } else if (sz == 2) a = 0; else a = (int32_t)rd32(p);
        memset(p, 0, (size_t)sz);
        rch_obj_add_reloc(o, secmap[i], off, k, symmap[si], a + extra); }
    }
  }
  free(secmap); free(symmap);
  return o;
}

static rch_obj *read_any(const uint8_t *d, size_t len, const char *name, char *err, size_t errn) {
  if (len >= 4 && !memcmp(d, "\x7f" "ELF", 4)) return read_elf(d, len, name, err, errn);
  return read_coff(d, len, name, err, errn);
}

static const char *const crt_msvcrt[] = {
  "memcpy","memmove","memset","memcmp","memchr","strlen","strcpy","strncpy","strcat","strncat","strcmp","strncmp","strcoll","strchr","strrchr",
  "strstr","strpbrk","strspn","strcspn","strtok","strerror","strxfrm","isalnum","isalpha","iscntrl","isdigit","isgraph","islower","isprint",
  "ispunct","isspace","isupper","isxdigit","tolower","toupper","malloc","calloc","realloc","free","abort","exit","_exit","atexit","abs","labs",
  "div","ldiv","atoi","atol","atof","strtol","strtoul","strtod","rand","srand","qsort","bsearch","getenv","system","printf","fprintf","sprintf",
  "vprintf","vfprintf","vsprintf","scanf","fscanf","sscanf","puts","putchar","fputs","fputc","putc","getchar","fgetc","getc","fgets","ungetc",
  "fopen","fclose","fflush","fread","fwrite","fseek","ftell","rewind","feof","ferror","remove","rename","perror","tmpfile","setbuf","setvbuf",
  "clearerr","__iob_func","_errno","__getmainargs","_fileno","_snprintf","_vsnprintf","_strdup","_stricmp","_strnicmp","_getcwd","_chdir","_unlink",
  "_open","_close","_read","_write","_lseek","_isatty","_getpid","_access","_mkdir","_rmdir","_putenv","_setmode","_environ","signal","raise",
  "sin","cos","tan","asin","acos","atan","atan2","sinh","cosh","tanh","exp","log","log10","pow","sqrt","ceil","floor","fabs","fmod","ldexp","frexp","modf",
  "time","clock","difftime","localtime","gmtime","mktime","strftime","ctime","asctime","_setjmp","longjmp","_time64","_localtime64","_gmtime64",0};
static const char *const crt_ucrt[] = {
  "round","trunc","cbrt","hypot","log2","fmax","fmin","strtof","llabs","strtoll","strtoull","lround","llround","rint","nearbyint","expm1","log1p",
  "remainder","copysign","scalbn","fdim","fma","roundf","truncf","sinf","cosf","tanf","sqrtf","powf","expf","logf","floorf","ceilf","fabsf","fmodf",
  "atan2f","atanf","log10f","hypotf","_aligned_malloc","_aligned_free","aligned_alloc","lrint","llrint","tgamma","lgamma","erf","erfc","exp2",0};
/* POSIX names that msvcrt only provides with a leading underscore */
static const char *posix_alias(const char *n) {
  static const char *const t[][2] = {{"open","_open"},{"read","_read"},{"write","_write"},{"close","_close"},{"lseek","_lseek"},{"unlink","_unlink"},
    {"getcwd","_getcwd"},{"chdir","_chdir"},{"access","_access"},{"isatty","_isatty"},{"getpid","_getpid"},{"mkdir","_mkdir"},{"rmdir","_rmdir"},
    {"dup","_dup"},{"dup2","_dup2"},{"fileno","_fileno"},{"putenv","_putenv"},{"fdopen","_fdopen"},{"chmod","_chmod"},{"umask","_umask"},
    {"stricmp","_stricmp"},{"strnicmp","_strnicmp"},{"strupr","_strupr"},{"strlwr","_strlwr"},{"mktemp","_mktemp"},{"tempnam","_tempnam"},{0,0}};
  int i;
  for (i = 0; t[i][0]; i++) if (!strcmp(n, t[i][0])) return t[i][1];
  return 0;
}
static int in_list(const char *const *l, const char *n) { for (; *l; l++) if (!strcmp(*l, n)) return 1; return 0; }

/* undefined symbols of a Windows link become imports: C library names from msvcrt.dll / ucrtbase.dll, others from kernel32 */
typedef struct { rch_obj *dst; char **names; size_t *idx; size_t cap; } deftab;
static long dt_find(const deftab *t, const char *name);
static void windows_imports(rch_obj *d, const deftab *defs) {
  size_t i;
  for (i = 0; i < d->nsyms; i++) {
    obj_sym *s = &d->syms[i];
    char buf[300];
    const char *dll = 0, *nm = s->name;
    if (s->sec >= 0 || s->bind == BIND_LOCAL || !s->name[0] || strchr(s->name, '!')) continue;
    if (defs->cap && dt_find(defs, s->name) >= 0) continue; /* defined by one of the inputs */
    if (!strcmp(nm, "snprintf")) { dll = "msvcrt.dll"; nm = "_snprintf"; }
    else if (!strcmp(nm, "vsnprintf")) { dll = "msvcrt.dll"; nm = "_vsnprintf"; }
    else if (!strcmp(nm, "strdup")) { dll = "msvcrt.dll"; nm = "_strdup"; }
    else if (!strcmp(nm, "strcasecmp")) { dll = "msvcrt.dll"; nm = "_stricmp"; }
    else if (!strcmp(nm, "strncasecmp")) { dll = "msvcrt.dll"; nm = "_strnicmp"; }
    else if (!strcmp(nm, "setjmp")) { dll = "msvcrt.dll"; nm = "_setjmp"; }
    else if (!strcmp(nm, "hypot")) { dll = "msvcrt.dll"; nm = "_hypot"; }
    else if (posix_alias(nm)) { dll = "msvcrt.dll"; nm = posix_alias(nm); }
    else if (in_list(crt_msvcrt, nm)) dll = "msvcrt.dll";
    else if (in_list(crt_ucrt, nm)) dll = "ucrtbase.dll";
    if (!dll) continue;
    snprintf(buf, sizeof buf, "%s!%s", dll, nm);
    s->name = rch_arena_strdup(&d->arena, buf);
  }
}

/* ---- merging ---- */

static uint64_t hstr(const char *s) { uint64_t h = 1469598103934665603ull; while (*s) { h ^= (uint8_t)*s++; h *= 1099511628211ull; } return h; }

static long dt_find(const deftab *t, const char *name) {
  size_t i = hstr(name) & (t->cap - 1);
  while (t->names[i]) { if (!strcmp(t->names[i], name)) return (long)i; i = (i + 1) & (t->cap - 1); }
  return -1 - (long)i;
}

/* the global definition table is rebuilt lazily: slots hold names defined in dst */
typedef struct { rch_obj *dst; deftab t; size_t ndef; } mstate;

static void dt_grow(mstate *m) {
  size_t i, ncap = m->t.cap ? m->t.cap * 2 : 1024;
  char **nn = calloc(ncap, sizeof *nn);
  size_t *ni = calloc(ncap, sizeof *ni);
  deftab nt; nt.names = nn; nt.idx = ni; nt.cap = ncap;
  for (i = 0; i < m->t.cap; i++) if (m->t.names[i]) {
    size_t j = hstr(m->t.names[i]) & (ncap - 1);
    while (nn[j]) j = (j + 1) & (ncap - 1);
    nn[j] = m->t.names[i]; ni[j] = m->t.idx[i];
  }
  free(m->t.names); free(m->t.idx);
  m->t = nt;
}

/* append src into dst; returns 0 on success */
static int merge_obj(mstate *m, const rch_obj *src, const char *name, char *err, size_t errn) {
  rch_obj *d = m->dst;
  size_t i, secbase = d->nsecs, symbase = d->nsyms;
  if (src->arch != d->arch || src->os != d->os) { seterr(err, errn, "%s: architecture differs from the other inputs", name); return 1; }
  for (i = 0; i < src->nsecs; i++) {
    const obj_sec *s = &src->secs[i];
    int32_t n = rch_obj_add_section(d, s->name, s->kind, s->flags, s->align);
    if (s->data.len) rch_buf_put(&d->secs[n].data, s->data.data, s->data.len);
    d->secs[n].bss_size = s->bss_size;
  }
  for (i = 0; i < src->nsyms; i++) {
    const obj_sym *s = &src->syms[i];
    int32_t ni = rch_obj_add_symbol(d, s->name, s->sec < 0 ? -1 : (int32_t)(s->sec + secbase), s->value, s->size, s->bind, s->type, s->vis);
    obj_sym *ns = &d->syms[ni];
    if (s->bind == BIND_LOCAL || s->type == SYM_SECTION || !s->name[0]) continue;
    if (s->sec < 0) continue;
    if (m->ndef * 2 >= m->t.cap) dt_grow(m);
    {
      long f = dt_find(&m->t, ns->name);
      if (f >= 0) {
        obj_sym *old = &d->syms[m->t.idx[f]];
        if (old->bind == BIND_WEAK && ns->bind != BIND_WEAK) { old->sec = -1; old->bind = BIND_WEAK; m->t.idx[f] = (size_t)ni; }
        else if (ns->bind == BIND_WEAK) { ns->sec = -1; }
        else if (src->secs[s->sec].kind == SEC_COMDAT_TEXT || src->secs[s->sec].kind == SEC_COMDAT_DATA) { ns->sec = -1; ns->bind = BIND_WEAK; }
        else { seterr(err, errn, "duplicate symbol '%s'", ns->name); return 1; }
      } else {
        m->t.names[-1 - f] = ns->name; m->t.idx[-1 - f] = (size_t)ni; m->ndef++;
      }
    }
  }
  for (i = 0; i < src->nrelocs; i++) {
    const obj_reloc *r = &src->relocs[i];
    rch_obj_add_reloc(d, (int32_t)(r->sec + secbase), r->off, r->kind, (int32_t)(r->sym + symbase), r->addend);
  }
  return 0;
}

/* names that are still undefined in dst */
static int undefined_now(mstate *m, const char *name) {
  return m->t.cap == 0 || dt_find(&m->t, name) < 0;
}

typedef struct { const char *name; rch_obj *o; int used; } member;

static int has_unresolved_ref(mstate *m, const rch_obj *mem) {
  size_t i;
  for (i = 0; i < mem->nsyms; i++) {
    const obj_sym *s = &mem->syms[i];
    if (s->sec >= 0 && s->bind != BIND_LOCAL && s->type != SYM_SECTION && s->name[0]) {
      /* member defines something dst needs: dst has an undefined global/weak ref to it */
      size_t j;
      if (!undefined_now(m, s->name)) continue;
      for (j = 0; j < m->dst->nsyms; j++) {
        const obj_sym *u = &m->dst->syms[j];
        if (u->sec < 0 && u->bind == BIND_GLOBAL && !strcmp(u->name, s->name)) return 1;
      }
    }
  }
  return 0;
}


/* gather .init_array* / .fini_array* sections into one section each and define __{init,fini}_array_{start,end} */
static int prio_of(const char *name, const char *base) {
  size_t bl = strlen(base);
  if (strncmp(name, base, bl)) return -1;
  if (!name[bl]) return 65536;
  if (name[bl] == '.') return atoi(name + bl + 1);
  return -1;
}
static void collect_arrays(rch_obj *d, const char *base, const char *sname, const char *ename) {
  size_t i, n = 0, *idx = NULL, *ord;
  int32_t ns, np;
  uint64_t total = 0;
  size_t *basev;
  for (i = 0; i < d->nsecs; i++) if (prio_of(d->secs[i].name, base) >= 0) n++;
  idx = calloc(n + 1, sizeof *idx);
  basev = calloc(d->nsecs + 1, sizeof *basev);
  ord = idx;
  n = 0;
  for (i = 0; i < d->nsecs; i++) if (prio_of(d->secs[i].name, base) >= 0) ord[n++] = i;
  { size_t a, b; /* stable insertion sort by priority */
    for (a = 1; a < n; a++) { size_t v = ord[a]; int pv = prio_of(d->secs[v].name, base); b = a; while (b > 0 && prio_of(d->secs[ord[b - 1]].name, base) > pv) { ord[b] = ord[b - 1]; b--; } ord[b] = v; } }
  ns = rch_obj_add_section(d, base, SEC_DATA, SECF_READ | SECF_WRITE | SECF_ALLOC, 8);
  for (i = 0; i < n; i++) {
    obj_sec *o = &d->secs[ord[i]];
    basev[ord[i]] = (size_t)total;
    if (o->data.len) rch_buf_put(&d->secs[ns].data, o->data.data, o->data.len);
    total += o->data.len;
  }
  if (!total) rch_buf_zero(&d->secs[ns].data, 8);
  { size_t r;
    for (r = 0; r < d->nrelocs; r++) {
      obj_reloc *rl = &d->relocs[r];
      size_t k;
      for (k = 0; k < n; k++) if (rl->sec == (int32_t)ord[k]) { rl->sec = ns; rl->off += basev[ord[k]]; break; }
    } }
  for (i = 0; i < n; i++) { rch_buf_free(&d->secs[ord[i]].data); rch_buf_init(&d->secs[ord[i]].data, d->host); }
  np = rch_obj_add_symbol(d, sname, ns, 0, 0, BIND_GLOBAL, SYM_NOTYPE, 0); (void)np;
  rch_obj_add_symbol(d, ename, ns, total, 0, BIND_GLOBAL, SYM_NOTYPE, 0);
  free(idx); free(basev);
}

rch_status rch_v1_link_inputs(const rch_link_input *in, size_t n, rch_obj **out, char *err, size_t errn) {
  mstate m;
  size_t i;
  member *mem = NULL;
  size_t nmem = 0, capmem = 0;
  *out = NULL;
  if (err && errn) err[0] = 0;
  memset(&m, 0, sizeof m);
  m.dst = NULL;
  /* pass 1: parse everything; objects are merged immediately, archive members are queued */
  for (i = 0; i < n; i++) {
    const uint8_t *d = in[i].data;
    size_t len = in[i].len;
    if (len >= 8 && !memcmp(d, "!<arch>\n", 8)) {
      size_t p = 8;
      const uint8_t *longnames = NULL; size_t lnlen = 0;
      while (p + 60 <= len) {
        char nm[64];
        size_t sz = 0, k;
        const uint8_t *h = d + p;
        memcpy(nm, h, 16); nm[16] = 0;
        for (k = 48; k < 58 && h[k] >= '0' && h[k] <= '9'; k++) sz = sz * 10 + (h[k] - '0');
        p += 60;
        if (p + sz > len) break;
        if (!strncmp(nm, "// ", 3)) { longnames = d + p; lnlen = sz; }
        else if (nm[0] == '/' && (nm[1] == ' ' || nm[1] == 0)) { /* symbol table: ignored, members are scanned */ }
        else if (!strncmp(nm, "/SYM64/", 7)) { }
        else if (sz >= 20 && (!memcmp(d + p, "\x7f" "ELF", 4) || (d[p] == 0x64 && d[p + 1] == 0x86))) {
          char mn[256];
          char *slash;
          rch_obj *o;
          if (nm[0] == '/' && longnames && nm[1] >= '0' && nm[1] <= '9') {
            size_t off = (size_t)atol(nm + 1), q = 0;
            while (off + q < lnlen && longnames[off + q] != '/' && longnames[off + q] != '\n' && q < sizeof mn - 1) { mn[q] = (char)longnames[off + q]; q++; }
            mn[q] = 0;
          } else { memcpy(mn, nm, 16); mn[16] = 0; slash = strchr(mn, '/'); if (slash) *slash = 0; }
          { char full[300]; snprintf(full, sizeof full, "%s(%s)", in[i].name ? in[i].name : "archive", mn);
            o = read_any(d + p, sz, full, err, errn);
            if (!o) { return RCH_ERR_LINK; }
            if (nmem >= capmem) { capmem = capmem ? capmem * 2 : 64; mem = realloc(mem, capmem * sizeof *mem); }
            { char *cp = malloc(strlen(full) + 1); memcpy(cp, full, strlen(full) + 1); mem[nmem].name = cp; } mem[nmem].o = o; mem[nmem].used = 0; nmem++; }
        }
        p += sz + (sz & 1);
      }
    } else {
      rch_obj *o = read_any(d, len, in[i].name ? in[i].name : "input", err, errn);
      if (!o) return RCH_ERR_LINK;
      if (!m.dst) {
        m.dst = rch_obj_new(rch_v1_host_default(), o->arch, o->os);
        m.t.cap = 0; dt_grow(&m);
      }
      if (merge_obj(&m, o, in[i].name ? in[i].name : "input", err, errn)) { rch_v1_obj_free(o); return RCH_ERR_LINK; }
      rch_v1_obj_free(o);
    }
  }
  if (!m.dst) {
    if (nmem) { m.dst = rch_obj_new(rch_v1_host_default(), mem[0].o->arch, mem[0].o->os); dt_grow(&m); }
    else { seterr(err, errn, "no input files", NULL); return RCH_ERR_LINK; }
  }
  /* pass 2: pull archive members that define a currently undefined symbol, until nothing changes */
  for (;;) {
    int changed = 0;
    size_t k;
    for (k = 0; k < nmem; k++) {
      if (mem[k].used) continue;
      if (has_unresolved_ref(&m, mem[k].o)) {
        if (merge_obj(&m, mem[k].o, mem[k].name, err, errn)) return RCH_ERR_LINK;
        mem[k].used = 1; changed = 1;
      }
    }
    if (!changed) break;
  }
  for (i = 0; i < nmem; i++) { rch_v1_obj_free(mem[i].o); free((void *)mem[i].name); }
  free(mem);
  if (m.dst->os == OS_WINDOWS) windows_imports(m.dst, &m.t);
  free(m.t.names); free(m.t.idx);
  if (m.dst->os == OS_WINDOWS) (void)0;
  else collect_arrays(m.dst, ".init_array", "__init_array_start", "__init_array_end");
  if (m.dst->os != OS_WINDOWS) collect_arrays(m.dst, ".fini_array", "__fini_array_start", "__fini_array_end");
  *out = m.dst;
  return RCH_OK;
}

