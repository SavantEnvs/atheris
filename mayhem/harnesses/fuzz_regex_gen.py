#!/usr/bin/env python3
"""Atheris harness: RegEx match generation (atheris.gen_match, src/function_hooks.py).

The input is a regex pattern (str); gen_match parses it with the stdlib's sre parser and
synthesises a matching literal, the code behind atheris's re-module hooks.
"""
import re
import sys

import atheris
import atheris.function_hooks as function_hooks

import bootstrap

bootstrap.instrument_module(function_hooks)


def TestOneInput(data):
    fdp = atheris.FuzzedDataProvider(data)
    # str patterns only: gen_match on a bytes pattern raises TypeError for `.` (`literals += "a"`), an
    # upstream bug recorded in the PR notes rather than hidden by a filter.
    pattern = fdp.ConsumeUnicodeNoSurrogates(fdp.remaining_bytes())
    try:
        re.compile(pattern)
    except (re.error, RecursionError, OverflowError):
        return -1  # not a valid pattern: reject
    if len(pattern) > 128:
        return -1  # gen_match repeats literals `minimum` times; keep each input small
    atheris.gen_match(pattern)


def main():
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
