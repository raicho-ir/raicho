/* types.c - scalar type helpers */
#include "internal.h"

unsigned rch_type_bits(unsigned t) {
  switch (t) {
    case RCH_I8: return 8;
    case RCH_I16: return 16;
    case RCH_I32: return 32;
    case RCH_I64: return 64;
    case RCH_F32: return 32;
    case RCH_F64: return 64;
    case RCH_PTR: return RCH_PTR_BITS;
    case RCH_V128: return 128;
    default: return 0;
  }
}

unsigned rch_type_bytes(unsigned t) { return rch_type_bits(t) / 8; }

static const char *const type_names[] = {"void", "i8", "i16", "i32", "i64", "f32", "f64", "ptr", "v128"};

const char *rch_type_name(unsigned t) { return t < 9 ? type_names[t] : "?"; }

int rch_type_from_name(const char *s, size_t n) {
  unsigned i;
  for (i = 0; i < 9; i++)
    if (strlen(type_names[i]) == n && memcmp(type_names[i], s, n) == 0) return (int)i;
  return -1;
}

uint64_t rch_type_mask(unsigned t) {
  unsigned b = rch_type_bits(t);
  if (b == 0) return 0;
  return b >= 64 ? ~(uint64_t)0 : (((uint64_t)1 << b) - 1);
}

int64_t rch_sext_bits(uint64_t v, unsigned bits) {
  if (bits >= 64 || bits == 0) return (int64_t)v;
  {
    uint64_t m = (uint64_t)1 << (bits - 1);
    v &= (((uint64_t)1 << bits) - 1);
    return (int64_t)((v ^ m) - m);
  }
}
