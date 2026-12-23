#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""A gate test image has all three bindings the shell needs to start it.

tools/lint/test_images.tsv lists each image the gate starts from the shell. For every
line the sources must hold:

  * a seccomp row: `image: "<image>"` in crates/core/caps/src/seccomp.rs;
  * a topology row: the image's name constant in crates/core/topology/src/builder.rs, passed
    to `push_task`, or the `image:` of an entry of `TEST_ROWS` (builder/test_rows.rs);
  * the shell's launch grant: a capability with `CapPerms::EXEC` whose target is that
    constant, in builder.rs or builder/shell.rs.

An image the topology builds only for a gate feature (a `*-test` constant) must be listed. The
file itself is written by tools/lint/test_images_gen.py from `TEST_ROWS`, and must equal what it writes.

    python3 tools/lint/test_image_lint.py              check the tree (exit 1 on a finding)
    python3 tools/lint/test_image_lint.py --self-test  a missing binding or line must turn it red
"""

import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
from azos_tools import ROOT
from codestrip import strip_c
import test_images_gen

TABLE = "tools/lint/test_images.tsv"
SECCOMP = "crates/core/caps/src/seccomp.rs"
BUILDER = "crates/core/topology/src/builder.rs"
SHELL = "crates/core/topology/src/builder/shell.rs"
TEST_ROWS = "crates/core/topology/src/builder/test_rows.rs"


def code(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        return strip_c(f.read())


def table(path=TABLE):
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        rows = [l.rstrip("\n").split("\t") for l in f if l.strip() and not l.startswith("#")]
    return rows


def findings(rows, seccomp, builder, shell):
    out = []
    grants = builder + shell
    listed = set()
    for row in rows:
        if len(row) != 4:
            out.append(f"{TABLE}: a line needs image, feature, abi and constant: {row}")
            continue
        image, _, _, const = row
        if not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", const):
            out.append(f"{TABLE}: invalid topology constant {const!r} for {image}")
            continue
        listed.add(const)
        if not re.search(r'image:\s*"%s"' % re.escape(image), seccomp):
            out.append(f"{image}: no seccomp row (`image: \"{image}\"` in {SECCOMP})")
        if not re.search(r'const\s+%s\s*:\s*&\[u8\]\s*=\s*b"%s"' % (const, re.escape(image)), builder):
            out.append(f"{image}: {const} is not defined as b\"{image}\" in {BUILDER}")
        if not re.search(r"push_task\(\s*MaybeStr::from_bytes\(%s\)|\bimage:\s*%s\b" % (const, const), builder):
            out.append(f"{image}: no topology row (no `push_task` of {const} in {BUILDER}, no entry in {TEST_ROWS})")
        spelled = r"perms:\s*CapPerms::EXEC,\s*target:\s*MaybeStr::from_bytes\(%s\)" % const
        if not re.search(r"%s|=\s*launch\(\s*%s\s*\)\s*;" % (spelled, const), grants):
            out.append(f"{image}: no shell launch grant (no CapPerms::EXEC on {const} in {BUILDER} or {SHELL})")
    for const in re.findall(r'#\[cfg\(feature = "[a-z0-9-]+-test"\)\]\s*pub const (TASK_\w+_IMAGE)\b', builder):
        if const not in listed:
            out.append(f"{const} is a gate-only image but has no line in {TABLE}")
    return out


def check():
    out = findings(table(), code(SECCOMP), code(BUILDER) + code(TEST_ROWS), code(SHELL))
    with open(os.path.join(ROOT, TABLE), encoding="utf-8") as f:
        if f.read() != test_images_gen.expected():
            out.append(f"{TABLE} is not what {TEST_ROWS} says: python3 tools/lint/test_images_gen.py --write")
    return out


SEC = 'ImageProfile { image: "X.ELF", syscalls: sys_nrs![SYS_EXIT] }'
TOP = ('#[cfg(feature = "x-test")]\npub const TASK_X_IMAGE: &[u8] = b"X.ELF";\n'
       'topo.push_task(MaybeStr::from_bytes(TASK_X_IMAGE), name, prio, &[])')
GRANT = 'CapSpec { kind: CapKind::Node,\n perms: CapPerms::EXEC,\n target: MaybeStr::from_bytes(TASK_X_IMAGE), transfer: false }'
ROW = [["X.ELF", "x-test", "native", "TASK_X_IMAGE"]]


def self_test():
    bad = []
    if findings(ROW, SEC, TOP, GRANT):
        bad.append("a complete image was flagged")
    if findings(ROW, SEC, TOP, "const X_LAUNCH: CapSpec = launch(TASK_X_IMAGE);"):
        bad.append("a launch() grant was flagged")
    if findings(ROW, SEC, TOP.replace("topo.push_task(MaybeStr::from_bytes(TASK_X_IMAGE), name, prio, &[])", "TestRow { image: TASK_X_IMAGE, }"), GRANT):
        bad.append("a table entry was flagged")
    cases = {
        "a missing seccomp row": (ROW, "", TOP, GRANT, "no seccomp row"),
        "a missing topology row": (ROW, SEC, TOP.replace("push_task(", "push_other("), GRANT, "no topology row"),
        "a missing shell grant": (ROW, SEC, TOP, GRANT.replace("EXEC", "RW"), "no shell launch grant"),
        "a launch() grant of another image": (ROW, SEC, TOP, "const X_LAUNCH: CapSpec = launch(TASK_Y_IMAGE);", "no shell launch grant"),
        "a misnamed constant": (ROW, SEC, TOP.replace('b"X.ELF"', 'b"Y.ELF"'), GRANT, "is not defined"),
        "an unlisted gate image": ([], SEC, TOP, GRANT, "no line in"),
        "a short line": ([["X.ELF"]], SEC, TOP, GRANT, "needs image"),
        "an invalid identifier": ([["X.ELF", "x-test", "native", "["]], SEC, TOP, GRANT, "invalid topology constant"),
    }
    for what, (rows, sec, top, grant, want) in cases.items():
        got = findings(rows, sec, top, grant)
        if not any(want in g for g in got):
            bad.append(f"{what} was not found: {got}")
    return bad


def main(argv):
    if "--self-test" in argv:
        bad = self_test()
        for b in bad:
            print(f"test_image_lint self-test: {b}")
        return 1 if bad else 0
    out = check()
    for o in out:
        print(f"test_image_lint: {o}")
    return 1 if out else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
