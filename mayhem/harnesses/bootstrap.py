"""Self-instrumentation helper for the atheris harnesses.

atheris does not instrument itself (instrument_imports skips its own modules), so a harness that wants
libFuzzer coverage inside atheris's Python code rewrites those function bodies in place at start-up, the
same bootstrap the legacy fuzz_inception harness used for patch_code: run the Instrumentor over the code
object (and its nested code objects) before atheris.Fuzz().
"""
import types

from atheris.instrument_bytecode import Instrumentor


def _bootstrap(code):
    inst = Instrumentor(code)
    inst.trace_control_flow()
    inst.trace_data_flow()
    for i, const in enumerate(inst.consts):
        if isinstance(const, types.CodeType):
            inst.consts[i] = _bootstrap(const)
    return inst.to_code()


def instrument_module(mod):
    """Instrument every function and method defined in `mod`, in place."""
    for obj in list(vars(mod).values()):
        if isinstance(obj, types.FunctionType) and obj.__module__ == mod.__name__:
            obj.__code__ = _bootstrap(obj.__code__)
        elif isinstance(obj, type) and obj.__module__ == mod.__name__:
            for attr in list(vars(obj).values()):
                if isinstance(attr, types.FunctionType):
                    attr.__code__ = _bootstrap(attr.__code__)
