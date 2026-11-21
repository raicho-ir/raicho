#!/bin/sh
# Regenerates the rch_* -> rch_v1_* alias block in include/raicho.h.
set -e
hdr="${1:-include/raicho.h}"
tmp="$(mktemp)"
names="$(grep -o 'rch_v1_[a-z0-9_]*' "$hdr" | sort -u)"
awk -v names="$names" '
  BEGIN { n = split(names, a, "\n") }
  /BEGIN-ALIASES/ {
    print
    for (i = 1; i <= n; i++) {
      short = a[i]; sub(/^rch_v1_/, "rch_", short)
      printf "#define %s %s\n", short, a[i]
    }
    skip = 1; next
  }
  /END-ALIASES/ { skip = 0 }
  !skip { print }
' "$hdr" > "$tmp"
mv "$tmp" "$hdr"
