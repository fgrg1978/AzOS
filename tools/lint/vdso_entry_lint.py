#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""No native program issues a raw syscall instruction (Kconfig SYSCALL_VDSO_ONLY).

Every native call branches to its number's entry in the vDSO code page
(`azos_abi::vdso::syscall_entry`), which traps. This lint fails when an `asm!`
or `global_asm!` string in the native userspace sources (`userspace/`, libsys,
stdrt), or a line of a hand-written `.S` there, is a trap instruction itself:
riscv64 `ecall`, aarch64 `svc #0`, x86_64 `syscall`.

The exceptions are named with their count, so one more raw trap in them fails
too:

  * libsys `rv32.rs`: AzOS-micro (riscv32, no MMU, no vDSO);
  * vsbench `abi_linux.rs`: Linux numbers, run as a Linux task;
  * abichild: the foreign-mode program, whose traps are reflected;
  * lxrt: the Linux `rt_sigreturn` trampolines, entered in foreign mode;
  * abitest: `raw_getpid` and `unknown_syscall`, the tests that the kernel
    refuses a raw trap and answers a number with no entry;
  * captest: `raw_syscall3`, the test that a retired number with no vDSO
    entry is refused.

Comments and byte strings are not looked at.

    python3 tools/lint/vdso_entry_lint.py              lint the tree (exit 1 on a finding)
    python3 tools/lint/vdso_entry_lint.py --self-test  a planted raw trap must turn it red
"""

import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = os.path.realpath(azos_tools.ROOT)
SCAN = ("userspace", "crates/core/libsys", "crates/core/stdrt")
SKIP_DIRS = {"target", "third_party", "vendor", ".git"}
ALLOWED = {
    "crates/core/libsys/src/rv32.rs": 5,
    "userspace/bench/vsbench/src/abi_linux.rs": 8,
    "userspace/tests/abichild/src/main.rs": 9,
    "userspace/services/lxrt/src/main.rs": 2,
    "userspace/tests/abitest/src/syscall_entry.rs": 3,
    "userspace/tests/captest/src/main.rs": 3,
}
TRAP = r"(?:ecall|svc\s+#?0|syscall)"
RS_TRAP = re.compile(r'(?<![bA-Za-z0-9_])"\s*' + TRAP + r'\s*(?:;[^"]*|\\n)?"')
S_TRAP = re.compile(r"^\s*(?:[0-9A-Za-z_]+:\s*)?" + TRAP + r"\s*(?:[#;].*)?$")


def count(path):
    n = 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            s = line.strip()
            if path.endswith(".rs"):
                if s.startswith("//"):
                    continue
                n += len(RS_TRAP.findall(line))
            elif not s.startswith("#") and S_TRAP.match(line):
                n += 1
    return n


def lint(root):
    bad = []
    for top in SCAN:
        for d, dirs, files in os.walk(os.path.join(root, top)):
            dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
            for name in files:
                if not name.endswith((".rs", ".S", ".s")):
                    continue
                p = os.path.join(d, name)
                rel = os.path.relpath(p, root)
                n = count(p)
                want = ALLOWED.get(rel, 0)
                if n != want:
                    bad.append(f"{rel}: {n} raw syscall instruction(s), {want} allowed: branch to azos_abi::vdso::syscall_entry(nr)")
    for rel in ALLOWED:
        if not os.path.exists(os.path.join(root, rel)):
            bad.append(f"{rel}: named as an exception and gone: drop it from ALLOWED")
    return bad


def self_test():
    with tempfile.TemporaryDirectory() as t:
        for rel in ALLOWED:
            os.makedirs(os.path.dirname(os.path.join(t, rel)), exist_ok=True)
            with open(os.path.join(t, rel), "w") as f:
                f.write('asm!("ecall");\n' * ALLOWED[rel])
        os.makedirs(os.path.join(t, "crates/core/libsys/src"), exist_ok=True)
        lib = os.path.join(t, "crates/core/libsys/src/lib.rs")
        with open(lib, "w") as f:
            f.write('// "ecall",\nout(b" syscall ");\nasm!("jalr {entry}");\n')
        if lint(t):
            print("self-test: a clean tree was refused:", lint(t))
            return 1
        cases = ['asm!(\n    "ecall",\n);\n', 'asm!("svc #0");\n', 'asm!("    syscall\\n");\n']
        for c in cases:
            with open(lib, "w") as f:
                f.write(c)
            if not lint(t):
                print("self-test: a raw trap passed:", c)
                return 1
        with open(lib, "w") as f:
            f.write("")
        s = os.path.join(t, "userspace/x/a.S")
        os.makedirs(os.path.dirname(s))
        with open(s, "w") as f:
            f.write("    li a7, 1\n    ecall\n")
        if not lint(t):
            print("self-test: a raw trap in a .S passed")
            return 1
        os.remove(s)
        os.truncate(os.path.join(t, "userspace/bench/vsbench/src/abi_linux.rs"), 0)
        if not lint(t):
            print("self-test: a stale raw trap allowance passed")
            return 1
    print("vdso_entry_lint self-test: ok")
    return 0


def main():
    if "--self-test" in sys.argv[1:]:
        return self_test()
    bad = lint(ROOT)
    for b in bad:
        print(b)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
