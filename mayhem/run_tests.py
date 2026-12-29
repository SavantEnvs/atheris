#!/usr/bin/env python3
"""Run atheris's own known-answer unit tests (src/*_test.py) against the in-tree normal-flags build.

Each test file is run as a script, as upstream does (mockutils.main installs the mock libFuzzer); the
unittest summaries are added up and printed as one RUNTESTS line for mayhem/test.sh.
"""
import os
import re
import subprocess
import sys

SRC = os.environ.get("SRC", "/mayhem")
MODULES = [
    "fuzzed_data_provider_test",
    "regex_match_generation_test",
    "instrument_bytecode_test",
    "version_dependent_test",
    "str_hook_test",
]

env = dict(os.environ)
env["PYTHONPATH"] = os.pathsep.join([os.path.join(SRC, "mayhem", ".pylib"), os.path.join(SRC, "src")])


def count(pattern, out):
    m = re.search(pattern, out)
    return int(m.group(1)) if m else 0


tests = failed = skipped = 0
for m in MODULES:
    p = subprocess.run([sys.executable, os.path.join(SRC, "src", m + ".py")], env=env, cwd=SRC,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    out = p.stdout
    print("=== %s (rc=%d)" % (m, p.returncode))
    print(out)
    ran = re.search(r"^Ran (\d+) tests?", out, re.M)
    if not ran:
        failed += 1  # the module did not run at all
        continue
    fl = count(r"failures=(\d+)", out) + count(r"errors=(\d+)", out)
    if p.returncode != 0 and fl == 0:
        fl = 1
    tests += int(ran.group(1))
    skipped += count(r"skipped=(\d+)", out)
    failed += fl

print("RUNTESTS tests=%d passed=%d failed=%d skipped=%d" % (tests, tests - failed - skipped, failed, skipped))
sys.exit(1 if failed else 0)
