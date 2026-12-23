#!/bin/sh
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# The interpreter the build tools run under: the first of the arguments, python3.14 to python3.11 and
# python3 that tools/build/python_ok.py accepts; python3 when none does.
here=$(dirname "$0")
for p in "$@" python3.14 python3.13 python3.12 python3.11 python3; do
    "$p" "$here/python_ok.py" >/dev/null 2>&1 && { echo "$p"; exit 0; }
done
echo python3
