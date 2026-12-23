#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Fixtures of the image rows of the topology gate (`topology: image ...`).

pick CAPS.TOM [--have NAME ...]   print the first row the component manager starts that a row
                                  may lose its image without the boot changing: `start = true`,
                                  no `image`, no `install`, not `required`, not one of the rows
                                  the console session needs; with --have, only a row whose
                                  image is one of the given file names (the volume's root).
edit CAPS.TOM ROW MODE OUT        write CAPS.TOM with ROW changed: `deferred` (the row waits for
                                  a package: install = "deferred", filled_by a digest nobody
                                  has) or `path` (image = "/fat/ALT/ROW").
--self-test                       the two on a fixed text.

Both refuse (exit 1, a line on stderr) when the text has no such row: a fixture that silently
changes nothing would make its row pass without judging anything.
"""
import re
import sys

KEEP = {"COMPMGR.ELF", "NAMESD.ELF", "LOGD.ELF", "TERMD.ELF", "SH.ELF"}
NO_FILLER = "0" * 64
ALT_DIR = "ALT"


def sections(text):
    """(row name, first line index, last line index + 1) of every `[task.NAME]` section."""
    lines = text.split("\n")
    heads = [(i, m.group(1)) for i, l in enumerate(lines) if (m := re.fullmatch(r"\[task\.([^\]]+)\]", l.strip()))]
    out = []
    for k, (i, name) in enumerate(heads):
        end = len(lines)
        for j in range(i + 1, len(lines)):
            if lines[j].lstrip().startswith("["):
                end = j
                break
        out.append((name, i, end))
    return lines, out


def keys(lines, a, b):
    found = {}
    for l in lines[a + 1:b]:
        m = re.match(r"([a-z_0-9]+)\s*=\s*(.*)", l.strip())
        if m:
            found[m.group(1)] = m.group(2).strip()
    return found


def pick(text, have=None):
    lines, rows = sections(text)
    for name, a, b in rows:
        k = keys(lines, a, b)
        if name in KEEP or k.get("start") != "true" or "image" in k or "install" in k or k.get("required") == "true":
            continue
        if have is not None and name.upper() not in have:
            continue
        return name
    return None


def edit(text, row, mode):
    lines, rows = sections(text)
    for name, a, b in rows:
        if name == row:
            if mode == "deferred":
                add = ['install = "deferred"', 'filled_by = { image_sha256 = "%s" }' % NO_FILLER]
            elif mode == "path":
                add = ['image = "/fat/%s/%s"' % (ALT_DIR, row)]
            else:
                raise SystemExit("row_edit: unknown mode %s" % mode)
            return "\n".join(lines[:a + 1] + add + lines[a + 1:])
    return None


SAMPLE = (
    "format = \"1.12\"\n[task.COMPMGR.ELF]\nstart = true\n[task.NAMESD.ELF]\nstart = true\n"
    "[task.LAZY.ELF]\nstart = false\n[task.GONE.ELF]\nrequired = true\nstart = true\n"
    "[task.PLAIN.ELF]\nstart = true\ncaps = []\n[task.AFTER.ELF]\nstart = true\n"
)


def self_test():
    assert pick(SAMPLE) == "PLAIN.ELF", pick(SAMPLE)
    assert pick(SAMPLE, {"AFTER.ELF"}) == "AFTER.ELF"
    assert pick(SAMPLE, {"NAMESD.ELF", "LAZY.ELF"}) is None
    d = edit(SAMPLE, "PLAIN.ELF", "deferred")
    assert 'install = "deferred"' in d and NO_FILLER in d and d.count("[task.PLAIN.ELF]\ninstall") == 1
    assert pick(d) == "AFTER.ELF", "an edited row is not picked again"
    p = edit(SAMPLE, "PLAIN.ELF", "path")
    assert 'image = "/fat/ALT/PLAIN.ELF"' in p
    assert edit(SAMPLE, "NOPE.ELF", "path") is None
    print("row_edit self-test ok")


def main(argv):
    if argv[1:] == ["--self-test"]:
        return self_test()
    if len(argv) >= 3 and argv[1] == "pick":
        have = None
        if "--have" in argv:
            have = {n.upper() for n in argv[argv.index("--have") + 1:]}
        row = pick(open(argv[2]).read(), have)
        if row is None:
            print("row_edit: no row to take the image from", file=sys.stderr)
            return 1
        print(row)
        return 0
    if len(argv) == 6 and argv[1] == "edit":
        out = edit(open(argv[2]).read(), argv[3], argv[4])
        if out is None:
            print("row_edit: no row %s" % argv[3], file=sys.stderr)
            return 1
        open(argv[5], "w").write(out)
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
