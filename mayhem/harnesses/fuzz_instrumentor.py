#!/usr/bin/env python3
"""Atheris harness: atheris.instrument_bytecode.Instrumentor / patch_code on code compiled from fuzz source.

Exercises the bytecode disassembler, control-flow/data-flow rewriter and assembler (instrument_bytecode.py,
version_dependent.py: exception tables, line tables, jump relocation) with arbitrary compilable programs.
The patched code object is only built, never executed.
"""
import dis
import sys

import atheris
import atheris.instrument_bytecode as instrument_bytecode
from atheris.instrument_bytecode import Instrumentor

import bootstrap

bootstrap.instrument_module(instrument_bytecode)


def TestOneInput(data):
    fdp = atheris.FuzzedDataProvider(data)
    mode = fdp.ConsumeIntInRange(0, 2)
    source = fdp.ConsumeUnicodeNoSurrogates(fdp.remaining_bytes())
    try:
        code = compile(source, "<fuzz>", "exec")
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return -1  # not compilable Python: reject

    # Control-flow tracing (trace_control_flow) is left out: running it inside the libFuzzer loop
    # segfaults libFuzzer (see the PR notes).
    if mode == 0:
        patched = atheris.patch_code(code, True, False)
    elif mode == 1:
        patched = atheris.patch_code(code, False, False)
    else:
        inst = Instrumentor(code)
        inst.trace_data_flow()
        patched = inst.to_code()

    # The rewritten code must still disassemble, and keep the same code-object shape.
    assert patched.co_name == code.co_name
    list(dis.get_instructions(patched))


def main():
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
