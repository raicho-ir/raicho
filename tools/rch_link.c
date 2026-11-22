/* raicho link: merge several modules (text or binary) into one module.
 *   raicho link a.rcht b.rchb ... -o out.rchb|out.rcht */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "raicho.h"

static int write_cb(void *ctx, const void *d, size_t n) { return fwrite(d, 1, n, (FILE *)ctx) != n; }

static rch_module *load(const char *path) {
  FILE *f = fopen(path, "rb");
  unsigned char *buf = NULL;
  size_t n = 0, cap = 0, r;
  rch_diag_list *dl = NULL;
  rch_module *m;
  if (!f) { perror(path); return NULL; }
  for (;;) {
    if (n + 4097 > cap) { cap = cap ? cap * 2 : 8192; buf = (unsigned char *)realloc(buf, cap); }
    r = fread(buf + n, 1, cap - n - 1, f);
    if (!r) break;
    n += r;
  }
  fclose(f);
  buf[n] = 0;
  m = (n >= 4 && !memcmp(buf, "RCHO", 4)) ? rch_module_load_ex(NULL, buf, n, &dl) : rch_text_parse(NULL, (const char *)buf, n, &dl);
  if (!m && dl) {
    size_t i;
    for (i = 0; i < rch_diag_count(dl); i++) fprintf(stderr, "%s: %s: %s\n", path, rch_diag_code(dl, i), rch_diag_message(dl, i));
  }
  rch_diag_free(dl);
  free(buf);
  return m;
}

int rch_link_main(int argc, char **argv) {
  rch_module *mods[256], *out = NULL;
  size_t n = 0, i;
  const char *outp = NULL;
  rch_diag_list *dl = NULL;
  int rc = 1;
  for (i = 1; i < (size_t)argc; i++) {
    if (!strcmp(argv[i], "-o") && i + 1 < (size_t)argc) outp = argv[++i];
    else if (n < 256) { mods[n] = load(argv[i]); if (!mods[n]) return 1; n++; }
  }
  if (!n || !outp) { fprintf(stderr, "usage: raicho link in... -o out\n"); return 2; }
  if (rch_link_modules(mods, n, &out, &dl) != RCH_OK) {
    for (i = 0; dl && i < rch_diag_count(dl); i++) fprintf(stderr, "link: %s: %s\n", rch_diag_code(dl, i), rch_diag_message(dl, i));
  } else {
    FILE *f = fopen(outp, "wb");
    size_t l = strlen(outp);
    if (f) {
      rch_status st = (l > 5 && !strcmp(outp + l - 5, ".rcht")) ? rch_text_print(out, write_cb, f) : rch_module_write(out, write_cb, f);
      fclose(f);
      rc = st == RCH_OK ? 0 : 1;
    }
  }
  rch_diag_free(dl);
  rch_module_free(out);
  for (i = 0; i < n; i++) rch_module_free(mods[i]);
  return rc;
}
