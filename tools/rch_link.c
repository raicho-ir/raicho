/* rch_link: placeholder for the Raicho module linker (merges .rchb modules).
 * Linking is currently done by the system linker on emitted objects. */
#include <stdio.h>
int rch_link_main(int argc, char **argv) {
  (void)argc; (void)argv;
  fprintf(stderr, "raicho link: not implemented\n");
  return 2;
}
