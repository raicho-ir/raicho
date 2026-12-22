/* obj.h - common object model (spec 15.2): sections, symbols, relocations */
#ifndef RCH_OBJ_H
#define RCH_OBJ_H
#include "../internal.h"

typedef enum { SEC_TEXT, SEC_RODATA, SEC_DATA, SEC_BSS, SEC_TLS_DATA, SEC_TLS_BSS, SEC_EHFRAME, SEC_NOTE_STACK,
               SEC_CUSTOM, SEC_PDATA, SEC_XDATA, SEC_DRECTVE, SEC_DEBUG_LINE, SEC_DEBUG_INFO, SEC_DEBUG_ABBREV,
               SEC_DEBUG_STR, SEC_DEBUG_S, SEC_DEBUG_T, SEC_COMDAT_TEXT, SEC_COMDAT_DATA } rch_seckind;

#define SECF_READ 1u
#define SECF_WRITE 2u
#define SECF_EXEC 4u
#define SECF_ALLOC 8u

typedef struct obj_sec {
  char *name;
  rch_seckind kind;
  uint32_t flags;
  uint32_t align;
  rch_buf data;
  uint64_t bss_size;
  int32_t comdat_sym; /* symbol index owning a COMDAT group, -1 = none */
} obj_sec;

typedef enum { BIND_LOCAL, BIND_GLOBAL, BIND_WEAK } obj_bind;
typedef enum { SYM_NOTYPE, SYM_FUNC, SYM_DATA, SYM_TLS, SYM_SECTION } obj_symtype;

typedef struct obj_sym {
  char *name;
  int32_t sec;        /* section index or -1 for undefined */
  uint64_t value, size;
  obj_bind bind;
  obj_symtype type;
  uint8_t vis;        /* rch_vis */
  bool dllimport;
  int32_t alias_plus1; /* 1 + index of the symbol this one is another name for (0 = none) */
} obj_sym;

/* common relocation names; the writers map them to ELF/COFF numbers */
typedef enum {
  RELOC_PC32,      /* S + A - P, 32-bit */
  RELOC_CALL,      /* call target (PLT32 / CALL26 / REL32) */
  RELOC_ABS64,
  RELOC_ABS32,
  RELOC_GOTPC32,   /* GOT-relative load (x86-64 REX_GOTPCRELX) */
  RELOC_PAGE21, RELOC_PAGEOFF12,
  RELOC_TLS_GD, RELOC_TLS_LD, RELOC_TLS_IE, RELOC_TLS_LE, RELOC_DTPOFF32,
  RELOC_SECREL32, RELOC_SECTION, RELOC_ADDR32NB,
  RELOC_GOT_PAGE21, RELOC_GOT_LO12, RELOC_TLSIE_PAGE21, RELOC_TLSIE_LO12, /* AArch64 GOT / initial-exec TLS */
  RELOC_ABS32S     /* S + A, 32-bit sign-extended (x86-64 R_X86_64_32S) */
} obj_reloc_kind;

typedef struct obj_reloc {
  uint64_t off;
  int32_t sec;   /* section the relocation applies to */
  obj_reloc_kind kind;
  int32_t sym;
  int64_t addend;
} obj_reloc;

struct rch_obj {
  const rch_host_t *host;
  rch_arena arena;
  int arch, os;
  obj_sec *secs;
  size_t nsecs, capsecs;
  obj_sym *syms;
  size_t nsyms, capsyms;
  obj_reloc *relocs;
  size_t nrelocs, caprelocs;
  /* bookkeeping for the writers */
  size_t text_sec, rodata_sec, data_sec, bss_sec;
};

#define ARCH_X86_64 0
#define ARCH_AARCH64 1
#define ARCH_RISCV64 2
#define OS_LINUX 0
#define OS_WINDOWS 1
#define OS_MACOS 2

rch_obj *rch_obj_new(const rch_host_t *host, int arch, int os);
int32_t rch_obj_add_section(rch_obj *o, const char *name, rch_seckind kind, uint32_t flags, uint32_t align);
int32_t rch_obj_find_section(const rch_obj *o, const char *name);
int32_t rch_obj_add_symbol(rch_obj *o, const char *name, int32_t sec, uint64_t value, uint64_t size,
                           obj_bind bind, obj_symtype type, uint8_t vis);
int32_t rch_obj_find_symbol(const rch_obj *o, const char *name);
void rch_obj_add_reloc(rch_obj *o, int32_t sec, uint64_t off, obj_reloc_kind kind, int32_t sym, int64_t addend);

bool rch_elf_write(const rch_obj *o, rch_buf *out);
bool rch_coff_write(const rch_obj *o, rch_buf *out);
bool rch_macho_write(const rch_obj *o, rch_buf *out);
int rch_exe_link_macho(const rch_obj *o, const char *entry, rch_buf *out, char *err, size_t errn);
int rch_exe_link_elf_pe(const rch_obj *o, int fmt, const char *entry, rch_buf *out, char *err, size_t errn);
bool rch_exe_write_mz(rch_buf *out);
int rch_exe_link_so(const rch_obj *o, const char *soname, rch_buf *out, char *err, size_t errn);

#endif
