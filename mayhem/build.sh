#!/usr/bin/env bash
#
# mayhem/build.sh — build the checked-out atheris (sanitized native extensions) into mayhem/.pylib,
# the ELF launchers for each Python harness, and the unit-test launcher. Re-runnable and offline:
# build deps (pybind11, setuptools) are installed in the image by the Dockerfile.
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}"
SRC="${SRC:-/mayhem}"
cd "$SRC"

PYLIB="$SRC/mayhem/.pylib"
PYLIB_TEST="$PYLIB"

# 1) atheris itself, installed in-tree. The harnesses fuzz the Python code (patch_code, Instrumentor, gen_match)
#    and the native FuzzedDataProvider through the Python API. The C++ extensions are built with DWARF 3 but
#    WITHOUT the ASan/UBSan runtime: an ASan-instrumented atheris needs asan_with_fuzzer.so preloaded into
#    python3, and with it libFuzzer's TracePC segfaults on the first (empty) input here (see the PR notes).
rm -rf "$PYLIB" build atheris.egg-info
export CC CXX
export CFLAGS="$DEBUG_FLAGS" CXXFLAGS="$DEBUG_FLAGS" LDFLAGS=""
python3 -m pip install --no-build-isolation --no-deps --no-index --no-compile --no-cache-dir \
    --target "$PYLIB" .
rm -rf build atheris.egg-info

PRELOAD=""

# 3) one ELF launcher per harness (+ the unit-test runner).
build_launcher() {
  local out="$1" script="$2" lib="${3:-$PYLIB}" preload="${4-$PRELOAD}"
  [ -f "$script" ] || { echo "missing $script" >&2; exit 1; }
  "$CC" $DEBUG_FLAGS -O1 -DPY_SCRIPT="\"$script\"" -DPYLIB="\"$lib\"" -DHARNESS_DIR="\"$SRC/mayhem/harnesses\"" \
      ${preload:+-DPRELOAD="\"$preload\""} -o "$SRC/$out.tmp" mayhem/launcher.c
  mv -f "$SRC/$out.tmp" "$SRC/$out"
}

for h in mayhem/harnesses/fuzz_*.py; do
  name="$(basename "$h" .py)"
  build_launcher "${name//_/-}" "$SRC/$h"
done
build_launcher atheris-tests "$SRC/mayhem/run_tests.py" "$PYLIB_TEST" ""

echo "build.sh complete:"
ls -la "$SRC"/fuzz-* "$SRC/atheris-tests"
