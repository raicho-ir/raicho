#!/usr/bin/env python3
"""Random counted-loop generator (exercises the unroller). usage: genloop.py SEED"""
import random, sys
r = random.Random(int(sys.argv[1]))
n = 0
def new():
    global n
    n += 1
    return "%%t%d" % n
cmp_ = r.choice(["eq", "ne", "ult", "ule", "slt", "sle"])
init = r.choice([0, 1, 2, 5, 0xfffffffe])
step = r.choice([1, 1, 2, 3, 0xffffffff])
bound = r.choice([0, 1, 3, 7, 10, 12, 20, 0x7fffffff])
selfloop = r.random() < 0.4
swap = r.random() < 0.3   # compare (bound, i) instead of (i, bound)
cond_continue_first = r.random() < 0.7
def ops(pool, k):
    ls = []
    for _ in range(k):
        d = new()
        op = r.choice(["add", "sub", "mul", "xor", "and", "or", "shl", "lshr"])
        a = r.choice(pool)
        b = r.choice(pool + [str(r.randint(0, 9))])
        ls.append("  %s = %s.i32 %s, %s" % (d, op, a, b))
        pool.append(d)
    return ls
out = ["func @f(i32, i32) -> i32 cc=c {", "entry(%a: i32, %b: i32):", "  br head(%d, %%a, %%b)" % init if False else "  br head(%d, 0, %%a, %%b)" % init]
# head(i, acc, a, b)
H = ["head(%i: i32, %acc: i32, %x: i32, %y: i32):"]
pool = ["%i", "%acc", "%x", "%y"]
H += ops(pool, r.randint(0, 3))
i2 = new()
if selfloop:
    H += ops(pool, r.randint(1, 3))
    H.append("  %s = add.i32 %%i, %d" % (i2, step))
    acc2 = pool[-1]
else:
    H.append("  %s = add.i32 %%i, %d" % (i2, step))
c = new()
lhs, rhs = ("%i", str(bound)) if not swap else (str(bound), "%i")
H.append("  %s = %s.i32 %s, %s" % (c, cmp_, lhs, rhs))
if selfloop:
    # continue while condition holds
    H.append("  brif %s, head(%s, %s, %%x, %%y), exit(%s)" % (c, i2, pool[-1] if pool[-1] not in ("%i",) else "%acc", pool[-1]))
    out += H
else:
    H.append("  brif %s, body(%s, %s, %%x, %%y), exit(%s)" % (c, "%i", pool[-1], pool[-1]))
    out += H
    B = ["body(%i2: i32, %acc2: i32, %x2: i32, %y2: i32):"]
    p2 = ["%i2", "%acc2", "%x2", "%y2"]
    B += ops(p2, r.randint(1, 4))
    ni = new()
    B.append("  %s = add.i32 %%i2, %d" % (ni, step))
    B.append("  br head(%s, %s, %%x2, %%y2)" % (ni, p2[-1]))
    out += B
out += ["exit(%r: i32):", "  ret %r", "}"]
print("\n".join(out))
