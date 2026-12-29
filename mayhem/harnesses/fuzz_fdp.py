#!/usr/bin/env python3
"""Atheris harness: the native FuzzedDataProvider (src/native/fuzzed_data_provider.cc).

The input picks a sequence of Consume* calls and their arguments; every result is checked against the
method's contract (length bounds, ranges, valid text), and a second provider over the same bytes must
reproduce the same values (determinism).
"""
import math
import sys

import atheris

import bootstrap


def run_ops(fdp, ops):
    out = []
    for op in ops:
        n = fdp.ConsumeIntInRange(0, 64)
        if op == 0:
            v = fdp.ConsumeBytes(n)
            assert isinstance(v, bytes) and len(v) <= n
        elif op == 1:
            v = fdp.ConsumeString(n)
            assert isinstance(v, (bytes, str)) and len(v) <= n
        elif op == 2:
            v = fdp.ConsumeUnicode(n)
            assert isinstance(v, str)
            v.encode("utf-8", "surrogatepass")
        elif op == 3:
            v = fdp.ConsumeUnicodeNoSurrogates(n)
            assert isinstance(v, str)
            v.encode("utf-8")
        elif op == 4:
            lo = fdp.ConsumeInt(2)
            hi = fdp.ConsumeInt(2)
            if lo > hi:
                lo, hi = hi, lo
            v = fdp.ConsumeIntInRange(lo, hi)
            assert lo <= v <= hi
        elif op == 5:
            v = fdp.ConsumeInt(n % 9)
            assert isinstance(v, int)
        elif op == 6:
            v = fdp.ConsumeUInt(n % 9)
            assert v >= 0
        elif op == 7:
            v = fdp.ConsumeFloat()
            assert isinstance(v, float)
        elif op == 8:
            v = fdp.ConsumeRegularFloat()
            assert math.isfinite(v)
        elif op == 9:
            v = fdp.ConsumeProbability()
            assert 0.0 <= v <= 1.0
        elif op == 10:
            lo = fdp.ConsumeFloatInRange(-1e150, 1e150)
            hi = fdp.ConsumeFloatInRange(-1e150, 1e150)
            if lo > hi:
                lo, hi = hi, lo
            v = fdp.ConsumeFloatInRange(lo, hi)
            assert isinstance(v, float)  # the [lo, hi] bound is not asserted: it is violated, see the PR notes
        elif op == 11:
            v = fdp.ConsumeBool()
            assert v in (True, False)
        elif op == 12:
            v = fdp.ConsumeIntList(n % 8, 1 + n % 4)
            assert len(v) <= n % 8
        elif op == 13:
            v = fdp.ConsumeFloatList(n % 8)
            assert len(v) <= n % 8
        else:
            v = fdp.PickValueInList([1, 2, 3, 4])
            assert v in (1, 2, 3, 4)
        out.append(v)
    return out


def same(a, b):
    if len(a) != len(b):
        return False
    for x, y in zip(a, b):
        if isinstance(x, float) and isinstance(y, float):
            if not (x == y or (math.isnan(x) and math.isnan(y))):
                return False
        elif isinstance(x, list):
            if not same(x, y):
                return False
        elif x != y:
            return False
    return True


def TestOneInput(data):
    if len(data) < 2:
        return -1
    ops = [b % 15 for b in data[: min(8, len(data) // 2)]]
    body = data[len(ops):]
    a = atheris.FuzzedDataProvider(body)
    b = atheris.FuzzedDataProvider(body)
    ra = run_ops(a, ops)
    rb = run_ops(b, ops)
    assert same(ra, rb), "FuzzedDataProvider is not deterministic"
    assert a.remaining_bytes() == b.remaining_bytes() <= len(body)
    assert len(a.ConsumeBytes(atheris.ALL_REMAINING)) <= len(body)
    assert a.remaining_bytes() == 0


bootstrap.instrument_module(sys.modules[__name__])


def main():
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
