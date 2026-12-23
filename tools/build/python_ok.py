#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""python_ok.py -- exit 0 when this interpreter can run the build tools.

It needs tomllib. kconfiglib is in the tree (third_party/kconfiglib), so every
olddefconfig expands a configuration the same way whatever the host has installed.
"""
import importlib.util
import sys


def ok():
    return sys.modules.get("tomllib", True) is not None and importlib.util.find_spec("tomllib") is not None


if __name__ == "__main__":
    sys.exit(0 if ok() else 1)
