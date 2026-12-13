/* raicho: command line driver.
 *   raicho asm    in.rcht -o out.rchb     text -> binary
 *   raicho dis    in.rchb [-o out.rcht]   binary -> text
 *   raicho verify in.{rcht,rchb} [--strict]
 *   raicho opt    in -P PRESET -o out     optimise (text or binary out by extension)
 *   raicho run    in -f func [args...]    reference interpreter
 *   raicho jit    in -f func [args...]    compile in memory and call
 *   raicho cc     in -t x86_64-linux -o out.o [-P PRESET]
 *   raicho exe    in -t TARGET [-F elf|pe|mz] [-e ENTRY] -o out
 * Input format is detected from the file contents (magic "RCHO"). */
#include <stdio.h>
#ifdef _WIN32
#define RCH_HOST_TARGET "x86_64-windows"
#else
#define RCH_HOST_TARGET "x86_64-linux"
#endif
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include "raicho.h"

int rch_link_main(int argc, char **argv);

static int usage(void) {
  fprintf(stderr,
          "usage: raicho <asm|dis|verify|opt|run|jit|cc|exe|link> input [options]\n"
          "  -o FILE      output file ('-' = stdout)\n"
          "  --kernel     freestanding/kernel object: no unwind tables, no debug info\n  --no-unwind  omit .eh_frame/.pdata     -g0  omit line tables\n  -P PRESET    O0 | FAST | FULL | FULL+ | MAX | FULL@1.0\n"
          "  -f FUNC      function to run (run)\n"
          "  -t TARGET    target triple (cc, exe)\n"
          "  -F FORMAT    executable format: elf | pe | mz (exe)\n"
          "  -e SYMBOL    entry symbol (exe; default _start, else main)\n"
          "  --fuel N     interpreter step limit\n"
          "  --strict     treat warnings as errors (verify)\n");
  return 2;
}

static unsigned char *read_file(const char *path, size_t *len) {
  FILE *f = strcmp(path, "-") ? fopen(path, "rb") : stdin;
  unsigned char *buf = NULL;
  size_t n = 0, cap = 0, r;
  if (!f) { perror(path); return NULL; }
  for (;;) {
    if (n + 4096 + 1 > cap) { cap = cap ? cap * 2 : 8192; buf = (unsigned char *)realloc(buf, cap); }
    r = fread(buf + n, 1, cap - n - 1, f);
    if (r == 0) break;
    n += r;
  }
  if (f != stdin) fclose(f);
  buf[n] = 0;
  *len = n;
  return buf;
}

static int write_cb(void *ctx, const void *d, size_t n) { return fwrite(d, 1, n, (FILE *)ctx) != n; }

static FILE *open_out(const char *path) {
  FILE *f;
  if (!path || !strcmp(path, "-")) return stdout;
  f = fopen(path, "wb");
  if (!f) perror(path);
  return f;
}

static void print_diags(const char *file, rch_diag_list *dl) {
  size_t i, n;
  if (!dl) return;
  n = rch_diag_count(dl);
  for (i = 0; i < n; i++) {
    uint32_t line = rch_diag_line(dl, i);
    fprintf(stderr, "%s:", file);
    if (line) fprintf(stderr, "%u:%u:", line, rch_diag_col(dl, i));
    fprintf(stderr, " %s %s: %s", rch_diag_severity(dl, i) == RCH_SEV_ERROR ? "error" : "warning",
            rch_diag_code(dl, i), rch_diag_message(dl, i));
    if (rch_diag_func(dl, i) >= 0) fprintf(stderr, " [func %d block %d inst %d]", rch_diag_func(dl, i),
                                           rch_diag_block(dl, i), rch_diag_inst(dl, i));
    fputc('\n', stderr);
  }
}

static rch_module *load_any(const char *path) {
  size_t len;
  unsigned char *src = read_file(path, &len);
  rch_diag_list *dl = NULL;
  rch_module *m;
  if (!src) return NULL;
  if (len >= 4 && !memcmp(src, "RCHO", 4)) m = rch_module_load_ex(NULL, src, len, &dl);
  else m = rch_text_parse(NULL, (const char *)src, len, &dl);
  if (!m) print_diags(path, dl);
  rch_diag_free(dl);
  free(src);
  return m;
}

static int ends_with(const char *s, const char *suf) {
  size_t a = strlen(s), b = strlen(suf);
  return a >= b && !strcmp(s + a - b, suf);
}

static int emit_module(rch_module *m, const char *out, int binary) {
  FILE *f = open_out(out);
  rch_status st;
  if (!f) return 1;
  st = binary ? rch_module_write(m, write_cb, f) : rch_text_print(m, write_cb, f);
  if (f != stdout) fclose(f);
  if (st != RCH_OK) { fprintf(stderr, "raicho: write failed (%d)\n", (int)st); return 1; }
  return 0;
}

int main(int argc, char **argv) {
  const char *cmd, *in = NULL, *out = NULL, *preset = "FULL", *func = NULL, *target = RCH_HOST_TARGET, *fmt = NULL, *entry = NULL;
  uint64_t fuel = 0, args[64];
  size_t nargs = 0;
  int strict = 0, i, rc = 0;
  unsigned copts = RCH_OPT_PIC;
  rch_module *m;
  const char *extra[64];
  size_t nextra = 0;
  if (argc < 3) return usage();
  cmd = argv[1];
  if (!strcmp(cmd, "link")) return rch_link_main(argc - 1, argv + 1);
  for (i = 2; i < argc; i++) {
    if (!strcmp(argv[i], "-o") && i + 1 < argc) out = argv[++i];
    else if (!strcmp(argv[i], "-P") && i + 1 < argc) preset = argv[++i];
    else if (!strcmp(argv[i], "-f") && i + 1 < argc) func = argv[++i];
    else if (!strcmp(argv[i], "-t") && i + 1 < argc) target = argv[++i];
    else if (!strcmp(argv[i], "-F") && i + 1 < argc) fmt = argv[++i];
    else if (!strcmp(argv[i], "-e") && i + 1 < argc) entry = argv[++i];
    else if (!strcmp(argv[i], "--fuel") && i + 1 < argc) fuel = strtoull(argv[++i], NULL, 0);
    else if (!strcmp(argv[i], "--strict")) strict = 1;
    else if (!strcmp(argv[i], "--kernel")) copts |= RCH_OPT_KERNEL;
    else if (!strcmp(argv[i], "--no-unwind")) copts |= RCH_OPT_NO_UNWIND;
    else if (!strcmp(argv[i], "-g0")) copts |= RCH_OPT_NO_DEBUG;
    else if (!in) in = argv[i];
    else if (!strcmp(cmd, "exe") && nextra < 64) extra[nextra++] = argv[i];
    else if (nargs < 64) args[nargs++] = argv[i][0] == '-' ? (uint64_t)strtoll(argv[i], NULL, 0) : strtoull(argv[i], NULL, 0);
  }
  if (!in) return usage();
  m = load_any(in);
  if (!m) return 1;
  if (nextra) { /* exe: several inputs are linked into one module first */
    rch_module *mods[65], *linked = NULL;
    rch_diag_list *ldl = NULL;
    size_t k, n = 0;
    mods[n++] = m;
    for (k = 0; k < nextra; k++) {
      mods[n] = load_any(extra[k]);
      if (!mods[n]) return 1;
      n++;
    }
    if (rch_link_modules(mods, n, &linked, &ldl) != RCH_OK) {
      for (k = 0; ldl && k < rch_diag_count(ldl); k++) fprintf(stderr, "link: %s: %s\n", rch_diag_code(ldl, k), rch_diag_message(ldl, k));
      rch_diag_free(ldl);
      return 1;
    }
    rch_diag_free(ldl);
    for (k = 0; k < n; k++) rch_module_free(mods[k]);
    m = linked;
  }

  if (!strcmp(cmd, "asm")) {
    rc = emit_module(m, out, 1);
  } else if (!strcmp(cmd, "dis")) {
    rc = emit_module(m, out, 0);
  } else if (!strcmp(cmd, "verify")) {
    rch_diag_list *dl = NULL;
    rch_status st = rch_verify(m, strict ? RCH_VERIFY_STRICT : RCH_VERIFY_FULL, &dl);
    print_diags(in, dl);
    rch_diag_free(dl);
    rc = st == RCH_OK ? 0 : 1;
    if (!rc) fprintf(stderr, "%s: ok\n", in);
  } else if (!strcmp(cmd, "opt")) {
    rch_diag_list *dl = NULL;
    rch_pipeline *p = rch_pipeline_parse(preset);
    if (!p) { fprintf(stderr, "raicho: bad preset '%s'\n", preset); rc = 2; }
    else {
      rch_status st = rch_optimize(m, p, &dl);
      print_diags(in, dl);
      rch_diag_free(dl);
      rch_pipeline_free(p);
      rc = st != RCH_OK ? 1 : emit_module(m, out, out && ends_with(out, ".rchb"));
    }
  } else if (!strcmp(cmd, "run")) {
    rch_interp *it = rch_interp_new(m);
    rch_run_result r;
    if (!func) { fprintf(stderr, "raicho run: -f FUNC required\n"); rc = 2; }
    else if (!it) { fprintf(stderr, "raicho: cannot create interpreter\n"); rc = 1; }
    else {
      if (fuel) rch_interp_set_fuel(it, fuel);
      if (rch_interp_run(it, func, args, nargs, &r) != RCH_OK) { fprintf(stderr, "raicho: run failed\n"); rc = 1; }
      else switch (r.kind) {
        case RCH_RUN_OK: printf("ok %lld\n", (long long)r.value); break;
        case RCH_RUN_TRAP: printf("trap 0x%x\n", r.trap_code); rc = 3; break;
        case RCH_RUN_UB: printf("ub %s\n", r.reason); rc = 4; break;
        default: printf("timeout %s\n", r.reason); rc = 5; break;
      }
    }
    rch_interp_free(it);
  } else if (!strcmp(cmd, "jit")) {
    /* compile in memory and call FUNC with up to 6 integer arguments */
    rch_target *t = rch_target_get(target);
    rch_jit *j = t ? rch_jit_new(NULL, t) : NULL;
    typedef uint64_t (*fn6)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
    if (!func) { fprintf(stderr, "raicho jit: -f FUNC required\n"); rc = 2; }
    else if (!j) { fprintf(stderr, "raicho: JIT unavailable for target '%s'\n", target); rc = 1; }
    else if (rch_jit_add(j, m) != RCH_OK) { fprintf(stderr, "raicho: JIT compile failed\n"); rc = 1; }
    else {
      fn6 f = (fn6)rch_jit_lookup(j, func);
      if (!f) { fprintf(stderr, "raicho: no symbol '%s'\n", func); rc = 1; }
      else printf("ok %lld\n", (long long)f(nargs > 0 ? args[0] : 0, nargs > 1 ? args[1] : 0, nargs > 2 ? args[2] : 0,
                                              nargs > 3 ? args[3] : 0, nargs > 4 ? args[4] : 0, nargs > 5 ? args[5] : 0));
    }
    rch_jit_free(j);
  } else if (!strcmp(cmd, "cc")) {
    rch_target *t = rch_target_get(target);
    rch_pipeline *p = rch_pipeline_parse(preset);
    rch_obj *o = NULL;
    rch_diag_list *dl = NULL;
    if (!t) { fprintf(stderr, "raicho: unsupported target '%s'\n", target); rc = 2; }
    else if (!p) { fprintf(stderr, "raicho: bad preset '%s'\n", preset); rc = 2; }
    else {
      rch_status st = rch_compile_ex(m, t, p, RCH_RA_FAST, copts, &o, &dl);
      print_diags(in, dl);
      rch_diag_free(dl);
      if (st != RCH_OK) { fprintf(stderr, "raicho: compile failed (%d)\n", (int)st); rc = 1; }
      else {
        FILE *f = open_out(out);
        rc = !f || rch_obj_write(o, write_cb, f) != RCH_OK;
        if (f && f != stdout) fclose(f);
      }
    }
    if (p) rch_pipeline_free(p);
    if (o) rch_obj_free(o);
  } else if (!strcmp(cmd, "exe")) {
    rch_target *t = rch_target_get(target);
    rch_pipeline *p = rch_pipeline_parse(preset);
    rch_obj *o = NULL;
    rch_diag_list *dl = NULL;
    int format;
    if (!fmt) fmt = strstr(target, "windows") || strstr(target, "mingw") ? "pe" : strstr(target, "macos") || strstr(target, "darwin") ? "macho" : "elf";
    format = !strcmp(fmt, "elf") ? RCH_EXE_ELF : !strcmp(fmt, "pe") ? RCH_EXE_PE : !strcmp(fmt, "mz") ? RCH_EXE_MZ : !strcmp(fmt, "macho") ? RCH_EXE_MACHO : -1;
    if (!t) { fprintf(stderr, "raicho: unsupported target '%s'\n", target); rc = 2; }
    else if (!p) { fprintf(stderr, "raicho: bad preset '%s'\n", preset); rc = 2; }
    else if (format < 0) { fprintf(stderr, "raicho: unknown format '%s' (elf, pe, mz, macho)\n", fmt); rc = 2; }
    else {
      rch_status st = RCH_OK;
      if (format != RCH_EXE_MZ) {
        st = rch_compile_ex(m, t, p, RCH_RA_FAST, copts, &o, &dl);
        print_diags(in, dl);
        rch_diag_free(dl);
      }
      if (st != RCH_OK) { fprintf(stderr, "raicho: compile failed (%d)\n", (int)st); rc = 1; }
      else {
        char err[256];
        FILE *f = open_out(out);
        if (!f) rc = 1;
        else {
          st = rch_obj_write_exe(o, format, entry, write_cb, f, err, sizeof err);
          if (st != RCH_OK) { fprintf(stderr, "raicho: link failed: %s\n", err[0] ? err : "error"); rc = 1; }
          if (f != stdout) fclose(f);
          if (st == RCH_OK && (format == RCH_EXE_ELF || format == RCH_EXE_MACHO) && out && strcmp(out, "-")) chmod(out, 0755);
        }
      }
    }
    if (p) rch_pipeline_free(p);
    if (o) rch_obj_free(o);
  } else {
    rc = usage();
  }
  rch_module_free(m);
  return rc;
}
