#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""test_images_gen.py: tools/lint/test_images.tsv, written from the table of test rows.

The images the gate starts from the shell are the entries of `TEST_ROWS`
(crates/core/topology/src/builder/test_rows.rs) with `shell_grant: true`; this tool reads
that table as text and writes one line per entry (image, feature, personality, the name
constant of the image in builder.rs), then the package tool's, a row the configuration adds.

    python3 tools/lint/test_images_gen.py            check: the file is what the table says (exit 1)
    python3 tools/lint/test_images_gen.py --write    rewrite the file
    python3 tools/lint/test_images_gen.py --self-test
"""

import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
from azos_tools import ROOT
from codestrip import strip_c

TABLE = "crates/core/topology/src/builder/test_rows.rs"
BUILDER = "crates/core/topology/src/builder.rs"
LISTING = "tools/lint/test_images.tsv"
CONFIG_ROWS = [("AZPKG.ELF", "-", "native", "TASK_PKG_IMAGE")]
HEADER = """# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Written by tools/lint/test_images_gen.py from `TEST_ROWS` (crates/core/topology/src/builder/test_rows.rs); never by hand.
# The images the gate starts from the shell beyond the shell's own tools (SH_LAUNCHES in
# crates/core/topology/src/builder.rs), and the three bindings each needs: a seccomp row
# (crates/core/caps/src/seccomp.rs), a topology row and the shell's launch grant. Without one
# of the three the shell refuses the image and only a QEMU boot shows it. tools/lint/test_image_lint.py
# reads the sources; tests/host/topology-tests (test_images.rs, built with each feature) and
# tests/host/seccomp-tests (test_images.rs) check the built tables.
# `feature` is the gate feature that adds the row, or - when only the configuration does;
# `abi` is the row's personality (native or linux).
# image	feature	abi	topology const
"""


def entries(table_text):
    """The `TestRow { .. }` bodies of `TEST_ROWS`, in order."""
    start = table_text.index("pub const TEST_ROWS")
    out, i = [], table_text.index("TestRow {", table_text.index("=", start))
    while True:
        depth, j = 0, table_text.index("{", i)
        k = j
        while True:
            c = table_text[k]
            depth += c == "{"
            depth -= c == "}"
            k += 1
            if depth == 0:
                break
        out.append(table_text[j + 1:k - 1])
        nxt = table_text.find("TestRow {", k)
        if nxt < 0:
            return out
        i = nxt


def lines(table_text, builder_text):
    """`(image, feature, personality, constant)` of every entry the shell starts, then the configuration's rows."""
    out = []
    for body in entries(table_text):
        grant = re.search(r"\bshell_grant:\s*(true|false)", body)
        if not grant:
            raise SystemExit(f"test_images_gen: an entry of TEST_ROWS has no shell_grant: {body[:60]!r}")
        if grant.group(1) != "true":
            continue
        const = re.search(r"\bimage:\s*(TASK_\w+_IMAGE)\b", body).group(1)
        feature = re.search(r'\bfeature:\s*"([^"]+)"', body).group(1)
        abi = re.search(r"\babi:\s*(None|Some\(PersonalityId::(\w+)\))", body)
        personality = "native" if abi.group(1) == "None" else abi.group(2).lower()
        image = re.search(r'const\s+%s\s*:\s*&\[u8\]\s*=\s*b"([^"]+)"' % const, builder_text)
        if not image:
            raise SystemExit(f"test_images_gen: {const} is not defined in {BUILDER}")
        out.append((image.group(1), feature, personality, const))
    return out + CONFIG_ROWS


def text(rows):
    return HEADER + "".join("\t".join(r) + "\n" for r in rows)


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        return strip_c(f.read())


def expected():
    return text(lines(read(TABLE), read(BUILDER)))


def self_test():
    table = '''pub const TEST_ROWS: &[TestRow] = &[
    #[cfg(feature = "a-test")]
    TestRow { slot: Slot::P, enabled: true, feature: "a-test", abi: Some(PersonalityId::LINUX), shell_grant: true,
        image: TASK_A_IMAGE, caps: &[X, Y], },
    TestRow { slot: Slot::P, enabled: IPC, feature: "ipc", abi: None, shell_grant: false, image: TASK_B_IMAGE, },
    TestRow { slot: Slot::P, enabled: true, feature: "b-test", abi: None, shell_grant: true, image: TASK_C_IMAGE, },
];
'''
    builder = 'const TASK_A_IMAGE: &[u8] = b"A.ELF";\npub const TASK_C_IMAGE: &[u8] = b"C.ELF";\n'
    got = lines(table, builder)
    bad = []
    if got != [("A.ELF", "a-test", "linux", "TASK_A_IMAGE"), ("C.ELF", "b-test", "native", "TASK_C_IMAGE")] + CONFIG_ROWS:
        bad.append(f"the entries were read as {got}")
    if len(entries(table)) != 3:
        bad.append("an entry was missed")
    try:
        lines(table.replace("shell_grant: true", "shell_grant: maybe", 1), builder)
        bad.append("an entry with no shell_grant was accepted")
    except SystemExit:
        pass
    return bad


def main(argv):
    if "--self-test" in argv:
        bad = self_test()
        for b in bad:
            print(f"test_images_gen self-test: {b}")
        return 1 if bad else 0
    want = expected()
    path = os.path.join(ROOT, LISTING)
    if "--write" in argv:
        with open(path, "w", encoding="utf-8") as f:
            f.write(want)
        return 0
    with open(path, encoding="utf-8") as f:
        if f.read() == want:
            return 0
    print(f"test_images_gen: {LISTING} is not what {TABLE} says: python3 tools/lint/test_images_gen.py --write")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
