#!/usr/bin/env python3
"""Atheris harness (ported from the legacy mayhemheroes integration): atheris.patch_code, itself instrumented.

Atheris does not instrument itself, so the harness bootstraps coverage for patch_code by running the
Instrumentor over patch_code's own code object (and its nested code objects), then feeds it code objects
compiled from the fuzz input.
"""
import sys
import types
import warnings

import atheris
import atheris.instrument_bytecode as instrument_bytecode
import atheris.version_dependent as version_dependent
from atheris.instrument_bytecode import Instrumentor

import bootstrap
import fuzz_helpers

# patch_code's work happens in the Instrumentor (disassembler, rewriter, assembler) it calls, not in its own few
# lines, so instrument those modules too; otherwise the run sees only patch_code's thin wrapper (76-90 edges).
bootstrap.instrument_module(version_dependent)
bootstrap.instrument_module(instrument_bytecode)


def bootstrap_instrumentation(code):
    patch_inst = Instrumentor(code)
    patch_inst.trace_control_flow()
    patch_inst.trace_data_flow()

    for i in range(len(patch_inst.consts)):
        if isinstance(patch_inst.consts[i], types.CodeType):
            name = patch_inst.consts[i].co_name
            if name == "<lambda>" or name == "<module>" or name[0] != "<" or name[-1] != ">":
                patch_inst.consts[i] = bootstrap_instrumentation(patch_inst.consts[i])

    return patch_inst.to_code()


instrumented_patch_code = types.FunctionType(
    bootstrap_instrumentation(atheris.patch_code.__code__),
    atheris.patch_code.__globals__,
    atheris.patch_code.__name__,
    atheris.patch_code.__defaults__,
    atheris.patch_code.__closure__,
)


NAMES = ["a", "b", "c", "x", "y", "f", "g", "self", "items", "_"]
BINOPS = ["+", "-", "*", "//", "%", "**", "<<", ">>", "&", "|", "^", "@"]
CMPOPS = ["<", "<=", "==", "!=", ">", ">=", "in", "not in", "is", "is not"]


def gen_expr(fdp, depth):
    """A random Python expression built from the fuzz bytes."""
    n = fdp.ConsumeIntInRange(0, 17 if depth > 0 else 4)
    name = NAMES[fdp.ConsumeIntInRange(0, len(NAMES) - 1)]
    if n == 0:
        return name
    if n == 1:
        return "(%d)" % fdp.ConsumeIntInRange(-300, 70000)
    if n == 2:
        return repr(fdp.ConsumeUnicodeNoSurrogates(fdp.ConsumeIntInRange(0, 8)))
    if n == 3:
        return repr(fdp.ConsumeBytes(fdp.ConsumeIntInRange(0, 8)))
    if n == 4:
        return ["None", "True", "False", "...", "(1.5)", "(2j)"][fdp.ConsumeIntInRange(0, 5)]
    sub = lambda: gen_expr(fdp, depth - 1)
    if n == 5:
        return "(%s %s %s)" % (sub(), BINOPS[fdp.ConsumeIntInRange(0, len(BINOPS) - 1)], sub())
    if n == 6:
        return "(%s %s %s)" % (sub(), CMPOPS[fdp.ConsumeIntInRange(0, len(CMPOPS) - 1)], sub())
    if n == 7:
        return "(%s %s %s)" % (sub(), ["and", "or"][fdp.ConsumeIntInRange(0, 1)], sub())
    if n == 8:
        return "(not %s)" % sub()
    if n == 9:
        return "%s(%s, %s)" % (name, sub(), sub())
    if n == 10:
        return "%s.%s" % (sub(), name)
    if n == 11:
        return "%s[%s]" % (sub(), sub())
    if n == 12:
        return "[%s for %s in %s if %s]" % (sub(), name, sub(), sub())
    if n == 13:
        return "{%s: %s, **%s}" % (sub(), sub(), sub())
    if n == 14:
        return "(%s if %s else %s)" % (sub(), sub(), sub())
    if n == 15:
        return "(lambda %s=%s, *r, **k: %s)" % (name, sub(), sub())
    if n == 16:
        return "f'{%s!r:>{%s}}'" % (name, name)
    return "(%s, %s, *%s)" % (sub(), sub(), sub())


def gen_block(fdp, depth, indent):
    pad = "    " * indent
    out = []
    for _ in range(fdp.ConsumeIntInRange(1, 3)):
        out.extend(gen_stmt(fdp, depth, indent))
    return out or [pad + "pass"]


def gen_stmt(fdp, depth, indent):
    pad = "    " * indent
    name = NAMES[fdp.ConsumeIntInRange(0, len(NAMES) - 1)]
    e = lambda: gen_expr(fdp, 2)
    n = fdp.ConsumeIntInRange(0, 17 if depth > 0 else 5)
    if n == 0:
        return [pad + "%s = %s" % (name, e())]
    if n == 1:
        return [pad + "%s %s= %s" % (name, BINOPS[fdp.ConsumeIntInRange(0, len(BINOPS) - 1)], e())]
    if n == 2:
        return [pad + e()]
    if n == 3:
        return [pad + "def _r():", pad + "    return %s" % e()]
    if n == 4:
        return [pad + "assert %s, %s" % (e(), e())]
    if n == 5:
        return [pad + "del %s" % name]
    sub = lambda: gen_block(fdp, depth - 1, indent + 1)
    if n == 6:
        return [pad + "if %s:" % e()] + sub() + [pad + "elif %s:" % e()] + sub() + [pad + "else:"] + sub()
    if n == 7:
        return [pad + "while %s:" % e()] + sub() + [pad + "    break", pad + "else:"] + sub()
    if n == 8:
        return [pad + "for %s in %s:" % (name, e())] + sub() + [pad + "    continue"]
    if n == 9:
        return ([pad + "try:"] + sub() + [pad + "except (%s, ValueError) as %s:" % (name, name)] + sub()
                + [pad + "else:"] + sub() + [pad + "finally:"] + sub())
    if n == 10:
        return [pad + "with %s as %s, %s:" % (e(), name, e())] + sub()
    if n == 11:
        return [pad + "def %s(p, *a, k=%s, **kw):" % (name, e())] + sub()
    if n == 12:
        return [pad + "class %s(%s):" % (name.capitalize() or "C", e())] + sub()
    if n == 13:
        return [pad + "async def %s(%s):" % (name, name), pad + "    async with %s as %s:" % (e(), name)] + [
            "    " + l for l in sub()] + [pad + "    async for %s in %s:" % (name, e()), pad + "        await %s" % e()]
    if n == 14:
        return [pad + "def %s():" % name, pad + "    yield %s" % e(), pad + "    yield from %s" % e()]
    if n == 15:
        return [pad + "match %s:" % e(), pad + "    case [1, *%s] if %s:" % (name, e())] + [
            "    " + l for l in sub()] + [pad + "    case {'k': 1} | None:", pad + "        pass",
            pad + "    case _:", pad + "        pass"]
    if n == 16:
        return [pad + "def %s():" % name, pad + "    global %s" % name, pad + "    %s = %s" % (name, e())]
    return [pad + "import %s as %s" % (["os", "sys", "re"][fdp.ConsumeIntInRange(0, 2)], name)]


def gen_source(fdp):
    lines = []
    for _ in range(fdp.ConsumeIntInRange(1, 4)):
        lines.extend(gen_stmt(fdp, 2, 0))
    return "\n".join(lines) + "\n"


warnings.simplefilter("ignore")  # generated code trips SyntaxWarnings (`x is 1`, ...); not interesting


def TestOneInput(data):
    fdp = fuzz_helpers.EnhancedFuzzedDataProvider(data)
    # A random program from a small Python grammar driven by the fuzz bytes, so (nearly) every input compiles and
    # reaches patch_code's rewriting of many opcodes, rather than dying in compile() on a SyntaxError.
    source = gen_source(fdp)
    try:
        code = compile(source, "<fuzz>", "exec")
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        # the grammar is built to always compile; reject (never patch) anything the compiler still refuses
        return -1
    # trace_control_flow=False: rewriting a code object WITH control-flow counters from inside the libFuzzer loop
    # segfaults libFuzzer (see the PR notes), so the loop patches data flow only; the control-flow rewriter is
    # only its start-up use above is exercised (the start-up bootstrap does trace it, which is safe).
    instrumented_patch_code(code, True, False)


def main():
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
