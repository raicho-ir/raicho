#!/usr/bin/env python3
"""Random IR generator for optimizer/backend differential fuzzing.
usage: gen.py SEED  -> prints an .rcht module with function @f(i32,i32)->i32"""
import random, sys
r = random.Random(int(sys.argv[1]))
BIN = ["add", "sub", "mul", "and", "or", "xor", "shl", "lshr", "ashr"]
CMP = ["eq", "ne", "ult", "ule", "slt", "sle"]
out = ["func @f(i32, i32) -> i32 cc=c {", "  slot 0: size=16 align=8"]
nblocks = r.randint(3, 7)
uid = 0
def new():
    global uid
    uid += 1
    return "%%t%d" % uid
def operand(pool):
    return r.choice(pool) if pool and r.random() < 0.8 else str(r.choice([0, 1, 2, 3, 7, 255, 65535, 0x7fffffff, 0x80000000, 0xffffffff, r.randint(0, 1000)]))
def body(pool, lines):
    for _ in range(r.randint(2, 9)):
        k = r.random()
        d = new()
        if k < 0.55:
            op = r.choice(BIN)
            lines.append("  %s = %s.i32 %s, %s" % (d, op, operand(pool), operand(pool)))
        elif k < 0.70:
            c = new()
            lines.append("  %s = %s.i32 %s, %s" % (c, r.choice(CMP), operand(pool), operand(pool)))
            lines.append("  %s = select.i32 %s, %s, %s" % (d, c, operand(pool), operand(pool)))
        elif k < 0.80:
            dv = new(); dn = new()
            lines.append("  %s = or.i32 %s, 1" % (dv, operand(pool)))
            lines.append("  %s = %s.i32 %s, %s" % (d, r.choice(["udiv", "urem", "sdiv", "srem"]), operand(pool), dv))
            if "sdiv" in lines[-1] or "srem" in lines[-1]:
                # avoid INT_MIN / -1 trap: force divisor positive
                lines[-2] = "  %s = and.i32 %s, 0xffff" % (dv, operand(pool))
                lines.insert(len(lines) - 1, "  %s = or.i32 %s, 1" % (dn, dv))
                lines[-1] = lines[-1].rsplit(",", 1)[0] + ", %s" % dn
        elif k < 0.90:
            off = r.choice([0, 4, 8, 12])
            p = new(); s = new()
            lines.append("  %s = slotaddr 0" % s)
            lines.append("  %s = ptradd %s, %d" % (p, s, off))
            if r.random() < 0.5:
                lines.append("  store.i32 %s, %s" % (p, operand(pool)))
                lines.append("  %s = load.i32 %s" % (d, p))
            else:
                lines.append("  %s = load.i32 %s" % (d, p))
        else:
            lines.append("  %s = neg.i32 %s" % (d, operand(pool)))
        pool.append(d)
blocks = []
for b in range(nblocks):
    lines = []
    if b == 0:
        lines.append("entry(%a: i32, %b: i32):")
        pool = ["%a", "%b"]
        lines.append("  %si = slotaddr 0")
        for o in (0, 4, 8, 12):
            lines.append("  %%pi%d = ptradd %%si, %d" % (o, o))
            lines.append("  store.i32 %%pi%d, 0" % o)
    else:
        lines.append("b%d(%%x%d: i32, %%y%d: i32):" % (b, b, b))
        pool = ["%%x%d" % b, "%%y%d" % b]
    body(pool, lines)
    if b == nblocks - 1:
        lines.append("  ret %s" % operand(pool))
    else:
        def tgt():
            t = r.randint(b + 1, nblocks - 1)
            return "b%d(%s, %s)" % (t, operand(pool), operand(pool))
        if r.random() < 0.6:
            c = new()
            lines.append("  %s = %s.i32 %s, %s" % (c, r.choice(CMP), operand(pool), operand(pool)))
            lines.append("  brif %s, %s, %s" % (c, tgt(), tgt()))
        else:
            lines.append("  br %s" % tgt())
    blocks.append(lines)
# optional counted loop spliced before the last block
for l in blocks: out.extend(l)
out.append("}")
print("\n".join(out))
