#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Check the palette and interpreter arguments for the make configuration frontend."""

import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

PALETTE = """
path=fg:white,bg:black,bold
separator=fg:white,bg:brightblack,bold
list=fg:white,bg:black
selection=fg:black,bg:white,bold
inv-list=fg:red,bg:black
inv-selection=fg:red,bg:white
help=path
show-help=list
frame=fg:black,bg:white,bold
body=fg:white,bg:black
edit=fg:black,bg:white
jump-edit=edit
text=list
""".split()


def check_config(goal, python_arg, env, expected):
    out = subprocess.run(
        ["make", "-s", goal, python_arg], cwd=azos_tools.ROOT, env=env,
        text=True, stdout=subprocess.PIPE, check=True,
    ).stdout.split("\0")
    if out[1:] != ["tools/build/kconfig_level.py", "--menu", ""]:
        raise SystemExit(f"{goal}: expected Python arguments ['tools/build/kconfig_level.py', '--menu'], got {out[1:-1]!r}")
    # Kconfiglib copies the referenced style at the point of assignment.
    if out[0].split() != expected:
        raise SystemExit(f"{goal}: expected MENUCONFIG_STYLE {expected!r}, got {out[0]!r}")


def check():
    with tempfile.TemporaryDirectory() as tmp:
        fake = Path(tmp) / "python"
        fake.write_text('#!/bin/sh\nprintf \'%s\\000\' "$MENUCONFIG_STYLE" "$@"\n')
        fake.chmod(0o755)
        python_arg = f"PYTHON={shlex.quote(str(fake))}"
        env = os.environ.copy()
        for name in ("MENUCONFIG_STYLE", "MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS"):
            env.pop(name, None)
        for goal in ("config", "menuconfig", "nconfig"):
            check_config(goal, python_arg, env, PALETTE)
        env["MENUCONFIG_STYLE"] = "monochrome"
        check_config("config", python_arg, env, ["monochrome"])


if __name__ == "__main__":
    check()
