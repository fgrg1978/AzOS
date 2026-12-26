#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""What a removal took: the functions, tests, gate rows and Kconfig options one commit has and another lost.

    removal_names.py [--meant GLOB]... BASE [HEAD]

A name that left one file and came to another moved, and is not lost. `--meant` names the paths the removal is about; a
name lost anywhere else is red, and so is an option that is gone while a file still asks for it. Without `--meant` every
lost name is printed and only such an option is red. Reads the two commits, not the working tree.
Exit 0 nothing red, 1 something red, 2 usage, a commit that is not there or a range that changes no file it reads.
"""
import argparse
import collections
import fnmatch
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import codestrip  # noqa: E402

RUST = re.compile(r"(?P<test>#\[test\]\s*(?:#\[[^\]]*\]\s*)*)?(?:(?<=\s)|^)(?:pub(?:\([^)]*\))?\s+)?(?:(?:const|async|unsafe|safe|extern\s*(?:\"[^\"]*\")?)\s+)*"
                  r"fn\s+(?P<name>\w+)", re.M)
KTEST = re.compile(r"\bktest(?:_late)?!\s*[({]\s*(?:#\[[^\]]*\]\s*)*(?:pub\s+)?fn\s+(\w+)")
SHELL = re.compile(r"^[ \t]*([A-Za-z_]\w*)\(\)\s*\{", re.M)
PYTHON = re.compile(r"^[ \t]*(?:async\s+)?def\s+(\w+)", re.M)
OPTION = re.compile(r"^[ \t]*(?:menu)?config\s+(\w+)[ \t]*$", re.M)
ASKS = re.compile(r"\bCONFIG_(\w+)|\bazos_limits::([A-Z]\w*)")
LEFT = ("function", "test", "row", "option")
Name = collections.namedtuple("Name", "kind name")


def names(path, text):
    """The multiset of the names a file defines."""
    path = path[:-3] if path.endswith(".sh.in") else path
    base = os.path.basename(path)
    if path.startswith("tools/gate/rows/") and base.endswith(".tsv"):
        return collections.Counter(Name("row", line.split("\t")[0]) for line in text.split("\n") if "\t" in line and line[0] != "#")
    if codestrip.kind(path) is None:
        return collections.Counter()
    code = codestrip.strip(path, text)
    if base.endswith(".rs"):
        kernel = set(KTEST.findall(code))
        return collections.Counter(Name("test" if m["test"] or m["name"] in kernel else "function", m["name"]) for m in RUST.finditer(code))
    if base.endswith(".sh"):
        return collections.Counter(Name("function", n) for n in SHELL.findall(code))
    if base.endswith(".py"):
        return collections.Counter(Name("test" if n.startswith("test_") else "function", n) for n in PYTHON.findall(code))
    if base.startswith("Kconfig"):
        return collections.Counter(Name("option", n) for n in OPTION.findall(code))
    return collections.Counter()


def lost(before, after):
    """[(path, Name, how many)] of the names of `before` that `after` has nowhere new; each maps a path to its text."""
    gone, come = {}, collections.Counter()
    for path in sorted(set(before) | set(after)):
        a, b = names(path, before.get(path, "")), names(path, after.get(path, ""))
        gone[path] = a - b
        come += b - a
    out = []
    # A file that is gone gives its names to the new places first: what a kept file lost is then what stays.
    for path in sorted(gone, key=lambda p: (p in after, p)):
        for name, n in sorted(gone[path].items()):
            moved = min(n, come[name])
            come[name] -= moved
            if n > moved:
                out.append((path, name, n - moved))
    return out


def judge(found, meant, asked):
    """[(red?, line)]: `asked` maps an option to the paths that still ask for it."""
    out = []
    for path, (kind, name), n in sorted(found, key=lambda f: (LEFT.index(f[1].kind), f)):
        why = []
        if meant and not any(fnmatch.fnmatch(path, g) for g in meant):
            why.append("not a path the removal is about")
        if kind == "option" and asked.get(name):
            why.append("still asked for in " + ", ".join(sorted(asked[name])[:3]))
        out.append((bool(why), f"{kind}\t{name}{f' x{n}' if n > 1 else ''}\t{path}" + (f"\t{'; '.join(why)}" if why else "")))
    return out


def git(root, *args, ok=(0,)):
    r = subprocess.run(["git", "-C", root, *args], capture_output=True)
    if r.returncode not in ok:
        raise ValueError(r.stderr.decode(errors="replace").strip() or f"git {args[0]} failed")
    return r.stdout.decode("utf-8", errors="replace")


def texts(root, base, head):
    """({path: text at base}, {path: text at head}) of the files that differ."""
    before, after = {}, {}
    fields = git(root, "diff", "--no-renames", "--name-status", "-z", base, head).split("\0")
    for state, path in zip(fields[::2], fields[1::2]):
        if codestrip.kind(path) is None and not path.endswith(".sh.in"):
            continue
        if state != "A":
            before[path] = git(root, "show", f"{base}:{path}")
        if state != "D":
            after[path] = git(root, "show", f"{head}:{path}")
    return before, after


def still_asked(root, head, options):
    """{option: paths of `head` whose code asks for it}, documents apart."""
    out = collections.defaultdict(set)
    if not options:
        return out
    words = [w for o in sorted(options) for w in ("-e", f"CONFIG_{o}", "-e", f"azos_limits::{o}")]
    for hit in git(root, "grep", "-lzwF", *words, head, "--", ".", ":!*.md", ":!third_party", ok=(0, 1)).split("\0"):
        path = hit.partition(":")[2]
        if path and codestrip.kind(path):
            code = codestrip.strip(path, git(root, "show", f"{head}:{path}"))
            for option in {a or b for a, b in ASKS.findall(code)} & set(options):
                out[option].add(path)
    return out


def main(argv, root=azos_tools.ROOT):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--meant", action="append", default=[], metavar="GLOB")
    ap.add_argument("base")
    ap.add_argument("head", nargs="?", default="HEAD")
    a = ap.parse_args(argv)
    try:
        before, after = texts(root, a.base, a.head)
        if not before:
            raise ValueError(f"{a.base}..{a.head} changes no file with names")
        found = lost(before, after)
        lines = judge(found, a.meant, still_asked(root, a.head, {n.name for _, n, _ in found if n.kind == "option"}))
    except ValueError as e:
        print(f"removal: {e}", file=sys.stderr)
        return 2
    for red, line in lines:
        print(("RED\t" if red else "lost\t") + line)
    count = collections.Counter(n.kind for _, n, k in found for _ in range(k))
    print("removal: " + ", ".join(f"{count[k]} {k}s" for k in LEFT) + f" lost, {sum(red for red, _ in lines)} red")
    return int(any(red for red, _ in lines))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
