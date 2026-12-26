#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Stand-in for qemu-system-* on the gate's PATH: note the console and the accelerator, then become QEMU.

The gate (tools/gate/ci_check.sh) links this file as qemu-system-<arch> in a
directory it puts first on PATH. When CI_QTAP_REG names a file, one line per
console file is appended to it: the file the process' stdout is (a row writes
`>"$log"`) and every `-serial file:...` / `-chardev file,path=...` target, then
a tab and the CPUs of the machine.
The row's verdict then judges those files (tools/gate/console_judge.py). Every
start is seen here with its final arguments, so the accelerator is tagged here
too, and a row that says X86_TCG=<reason> does not start under anything else.

The process is replaced (exec), so the pid a row keeps and kills is QEMU's.
"""

import fcntl
import os
import sys

# realpath: the gate starts this file through a link in another directory.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), "../lib"))
import azos_tools  # noqa: E402,F401
import qemu_accel  # noqa: E402

F_GETPATH = 50  # macOS: the path of an open descriptor


def stdout_path():
    if sys.platform == "linux":
        path = os.readlink("/proc/self/fd/1")
        return path if os.path.isfile(path) else None
    try:
        raw = fcntl.fcntl(1, F_GETPATH, b"\0" * 1024)
    except OSError:  # a pipe or a terminal: nothing to judge
        return None
    return raw.split(b"\0", 1)[0].decode(errors="replace") or None


def arg_paths(args):
    out = []
    for a in args:
        for part in a.split(","):
            for key in ("file:", "path="):
                if part.startswith(key):
                    out.append(part[len(key):])
    return out


def real_qemu(name):
    here = os.path.dirname(os.path.abspath(sys.argv[0]))
    for d in os.environ.get("PATH", "").split(os.pathsep):
        if d and os.path.abspath(d) != here:
            cand = os.path.join(d, name)
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return cand
    sys.exit(f"qemu_tap: no {name} on PATH outside {here}")


def main():
    name = os.path.basename(sys.argv[0])
    args = sys.argv[1:]
    need = os.environ.get(qemu_accel.X86_TCG)
    if need and name == "qemu-system-x86_64" and qemu_accel.running_accel(args) != "tcg":
        sys.exit(f"qemu_tap: this row runs only under TCG ({need}), not under {qemu_accel.running_accel(args)}")
    qemu_accel.note(name.removeprefix("qemu-system-"), args)
    reg = os.environ.get("CI_QTAP_REG")
    if reg:
        paths = [p for p in [stdout_path()] + arg_paths(args) if p]
        if paths:
            with open(reg, "a", encoding="utf-8") as f:
                f.write("".join(f"{p}\t{qemu_accel.cpus(args)}\n" for p in paths))
    real = real_qemu(name)
    os.execv(real, [real] + args)


if __name__ == "__main__":
    main()
