#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""A name in a code span of the public text names something that exists.

Over every public `*.md` (not `CHANGELOG.md`, which keeps removed names on purpose; not `third_party/`, not
`rfcs/`) and the `help` blocks and comments of every `Kconfig*` file (top level and `config/`), a code span is
scanned for:

  * `a::b::C`: every segment is an identifier of a tracked source file or a path component of the tree
    (`std`, `core`, `alloc`, `crate`, `self`, `super` and `Self` are skipped);
  * `ALL_CAPS_NAME` (with an underscore): an identifier of a tracked non-markdown file, or the tail of one
    (`RING3_DRIVERS` for `STRUCTURE_RING3_DRIVERS`); `CONFIG_X` is judged against the symbols the Kconfig files
    declare (`config`, `menuconfig`, `choice`), never against the identifiers of code;
  * a repo-relative path, in the files `tools/lint/doc_lint.py` does not cover (it covers `Documentation/`,
    `README.md` and `ARCHITECTURE.md`).

The identifiers come from the code, not from prose: Rust and `#` comment lines (sh, py, mk, toml, tsv), Kconfig help, this lint and the tables
that quote public lines (`tools/lint/public_docs_lint.tsv`, `tools/lint/neg_claims.tsv`) are not read.

Fenced blocks are skipped. `tools/lint/doc_refs.tsv` holds the justified exceptions, `file-glob<TAB>name-glob<TAB>
reason` (a row that matches nothing, or has no reason, is a finding). `tools/lint/doc_refs.baseline` holds the
misses that exist today, `file<TAB>name`; it only goes down: a listed name that no longer misses is a finding
(`--prune` drops those rows), and a new miss is never added by a tool.

    python3 tools/lint/doc_refs.py              lint the tree
    python3 tools/lint/doc_refs.py --prune      drop baseline rows that no longer miss
    python3 tools/lint/doc_refs.py --self-test  the canary: a planted stale name in a fixture must turn it red
"""

import fnmatch
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import doc_lint  # noqa: E402
import public_docs_lint  # noqa: E402

ROOT = os.path.realpath(azos_tools.ROOT)
ALLOW = "tools/lint/doc_refs.tsv"
BASELINE = "tools/lint/doc_refs.baseline"
OUTSIDE = public_docs_lint.OUTSIDE
# The lint's own files and the tables that quote public lines: a name there resolves nothing.
NOT_INDEXED = ("tools/lint/doc_refs.py", ALLOW, BASELINE, public_docs_lint.ALLOW, "tools/lint/neg_claims.tsv")
SKIP_FIRST = {"std", "core", "alloc", "crate", "self", "super", "Self"}
TEXT_SUFFIX = (".rs", ".toml", ".py", ".sh", ".mk", ".tsv", ".s", ".S", ".ld", ".h", ".c", ".json", ".yml", ".yaml",
               ".txt", ".tla", ".cfg", ".dts", ".dtsi", ".golden", ".baseline", ".in", ".lock")
MAX_BYTES = 8_000_000

COMMENT_LINE = re.compile(r"(?m)^[ \t]*//.*$")
HASH_COMMENT_LINE = re.compile(r"(?m)^[ \t]*#.*$")
HASH_COMMENT_SUFFIX = (".sh", ".py", ".mk", ".toml", ".tsv")
KCONFIG_DECL = re.compile(r"(?m)^[ \t]*(?:menuconfig|config|choice)[ \t]+([A-Za-z0-9_]+)")
KCONFIG_HELP = re.compile(r"(?m)^([ \t]*)(?:---)?help(?:---)?[ \t]*\n(?:\1[ \t]+.*\n|[ \t]*\n)*")
IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
PATH_REF = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+")
CAPS_REF = re.compile(r"(?<![A-Za-z0-9_])[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+(?![A-Za-z0-9_])")
CAPS_ID = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+")


def is_text(rel):
    base = os.path.basename(rel)
    return rel.endswith(TEXT_SUFFIX) or base.startswith(("Kconfig", "Makefile", "defconfig")) or "." not in base


def code_text(rel, text):
    """The text whose identifiers count: no Rust comment line, no Kconfig help (both are prose, which may be stale)."""
    if rel.endswith(".rs"):
        return COMMENT_LINE.sub("", text)
    if os.path.basename(rel).startswith("Kconfig"):
        return KCONFIG_HELP.sub("", text)
    if rel.endswith(HASH_COMMENT_SUFFIX):
        return HASH_COMMENT_LINE.sub("", text)
    return text


class Index:
    """Every identifier of the tracked non-markdown files, the tails of the ALL_CAPS ones, every path component and
    every Kconfig symbol."""

    def __init__(self, root, files):
        self.idents, self.tails, self.parts, self.symbols = set(), set(), set(), set()
        for rel in files:
            if rel.endswith(".md") or rel.startswith(OUTSIDE) or rel in NOT_INDEXED:
                continue
            self.parts.update(os.path.splitext(p)[0] for p in rel.split("/"))
            full = os.path.join(root, rel)
            if not is_text(rel) or not os.path.isfile(full) or os.path.getsize(full) > MAX_BYTES:
                continue
            with open(full, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
            self.idents.update(IDENT.findall(code_text(rel, text)))
            if os.path.basename(rel).startswith("Kconfig"):
                self.symbols.update(KCONFIG_DECL.findall(text))
        for name in self.idents:
            if CAPS_ID.fullmatch(name):
                parts = name.split("_")
                self.tails.update("_".join(parts[i:]) for i in range(1, len(parts)))

    def has_path(self, ref):
        segs = ref.split("::")
        if segs[0] in ("std", "core", "alloc"):
            return True
        segs = [s for s in segs if s not in SKIP_FIRST]
        return all(s in self.idents or s in self.parts for s in segs)

    def has_caps(self, name):
        if name.startswith("CONFIG_"):
            return name[len("CONFIG_"):] in self.symbols
        return name in self.idents or name in self.tails


def spans(rel, full):
    """(line, span text) of every code span of a file: markdown outside fences, or Kconfig help lines."""
    if rel.endswith(".md"):
        with open(full, encoding="utf-8", errors="replace") as fh:
            return [(no, tok) for no, kind, tok in doc_lint.scan(fh.read()) if kind == "span"]
    return [(no, m.group(2)) for no, text in public_docs_lint.kconfig_help(full)
            for m in doc_lint.CODE_SPAN.finditer(text)]


def misses(root, tree, index, files):
    """[(rel, line, name, why)] of every name that resolves to nothing."""
    out, covered = [], set(doc_lint.doc_files(tree))
    kconfig = [f for f in files if public_docs_lint.is_kconfig(f)]
    for rel in public_docs_lint.public_md(files, changelog=False) + kconfig:
        for no, tok in spans(rel, os.path.join(root, rel)):
            names = set()
            for m in PATH_REF.finditer(tok):
                if not index.has_path(m.group(0)):
                    names.add((m.group(0), "names no identifier of the tree"))
            for m in CAPS_REF.finditer(tok):
                if not index.has_caps(m.group(0)):
                    names.add((m.group(0), "names no identifier of the tree"))
            if rel not in covered:
                for p in doc_lint.span_paths(tok, tree):
                    if p.split("/")[0] in tree.top and not tree.exists(p) and not p.startswith(doc_lint.PRIVATE_PREFIXES):
                        names.add((p, "names no file"))
            out.extend((rel, no, n, why) for n, why in sorted(names))
    return out


def lint(root, prune=False):
    tree = doc_lint.Tree(root)
    files = sorted(tree.files)
    allow, findings = public_docs_lint.tsv_rows(ALLOW, public_docs_lint.read_text(root, ALLOW), 3,
                                                "file-glob<TAB>name-glob<TAB>reason")
    base, bad = public_docs_lint.tsv_rows(BASELINE, public_docs_lint.read_text(root, BASELINE), 2, "file<TAB>name")
    findings += bad
    base = {tuple(r) for r in base}
    index = Index(root, files)
    used_allow, used_base = set(), set()
    for rel, no, name, why in misses(root, tree, index, files):
        hit = [i for i, (fg, ng, _) in enumerate(allow) if fnmatch.fnmatch(rel, fg) and fnmatch.fnmatch(name, ng)]
        if hit:
            used_allow.update(hit)
            continue
        if (rel, name) in base:
            used_base.add((rel, name))
            continue
        findings.append("%s:%d: `%s` %s" % (rel, no, name, why))
    for i, (fg, ng, _) in enumerate(allow):
        if i not in used_allow:
            findings.append("%s: unused exception row: %s %s" % (ALLOW, fg, ng))
    stale = sorted(base - used_base)
    if prune and stale:
        drop_rows(os.path.join(root, BASELINE), set(stale))
        stale = []
    findings += ["%s: `%s` in %s no longer misses: remove the row (--prune)" % (BASELINE, name, rel)
                 for rel, name in stale]
    return findings


def drop_rows(path, gone):
    with open(path, encoding="utf-8") as fh:
        lines = fh.readlines()
    keep = [l for l in lines if l.startswith("#") or not l.strip() or tuple(l.rstrip("\n").split("\t")) not in gone]
    with open(path, "w", encoding="utf-8") as fh:
        fh.writelines(keep)


def _w(root, rel, text):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text)


def self_test():
    ok = True
    code = ("pub const MAX_THINGS: u32 = 4;\npub struct Table;\nimpl Table { pub fn put(&self) {} }\n"
            "const STRUCTURE_RING3_DRIVERS: u32 = 1;\n")
    kconfig = "config FOO_BAR\n\tbool\n\thelp\n\t  Fine.\n"

    def case(label, files, needle, prune=False):
        nonlocal ok
        with tempfile.TemporaryDirectory() as root:
            _w(root, "crates/core/abi/src/lib.rs", code)
            _w(root, "config/Kconfig.x", kconfig)
            _w(root, "README.md", "# AzOS\n")
            for rel, t in files.items():
                _w(root, rel, t)
            got = lint(root, prune)
            good = (not got) if needle is None else any(needle in g for g in got)
            print("  %-48s %s" % (label, "ok" if good else "FAIL"))
            if not good:
                ok = False
                print("      " + "; ".join(got[:3] or ["(no findings)"]))

    case("clean tree is green", {"Documentation/a.md": "`MAX_THINGS`, `abi::Table::put`, `FOO_BAR`, `RING3_DRIVERS`, "
                                 "`CONFIG_FOO_BAR`, `std::fmt::Debug`, `crate::Table`\n"}, None)
    case("stale ALL_CAPS name", {"Documentation/a.md": "`OLD_NAME`\n"}, "a.md:1: `OLD_NAME`")
    case("stale a::b name", {"Documentation/a.md": "`Table::gone`\n"}, "`Table::gone`")
    case("stale name inside a call", {"Documentation/a.md": "`f(Table::gone())`\n"}, "`Table::gone`")
    case("stale name in a markdown outside Documentation", {"sdk/README.md": "`OLD_NAME`\n"}, "sdk/README.md:1")
    case("stale name in Kconfig help", {"config/Kconfig.y": "config Y\n\thelp\n\t  Set `OLD_NAME`.\n"}, "Kconfig.y:3: `OLD_NAME`")
    case("missing path in a markdown outside doc_lint", {"sdk/README.md": "`crates/core/abi/src/gone.rs`\n"}, "gone.rs")
    case("missing path in Kconfig help", {"config/Kconfig.y": "config Y\n\thelp\n\t  See `crates/core/abi/src/gone.rs`.\n"}, "abi/src/gone.rs")
    case("path in Documentation is doc_lint's", {"Documentation/a.md": "`mk/gone.mk`\n"}, None)
    case("fenced block is skipped", {"Documentation/a.md": "```\n`OLD_NAME`\n```\n"}, None)
    case("CHANGELOG keeps removed names", {"CHANGELOG.md": "`OLD_NAME`\n"}, None)
    case("a name quoted only in a lint table", {"Documentation/a.md": "`OLD_NAME`\n",
                                                "tools/lint/neg_claims.tsv": "x\tOLD_NAME\ty\n"}, "`OLD_NAME`")
    case("a name only in a Rust comment", {"Documentation/a.md": "`OLD_NAME`\n",
                                           "crates/y/src/lib.rs": "// OLD_NAME was here\n"}, "`OLD_NAME`")
    for suffix, comment in ((".sh", "# OLD_NAME"), (".py", "  # OLD_NAME"), (".mk", "# OLD_NAME"),
                            (".toml", "# OLD_NAME"), (".tsv", "# OLD_NAME")):
        case("a name only in a %s # comment" % suffix, {"Documentation/a.md": "`OLD_NAME`\n",
                                                        "tools/x/y" + suffix: comment + "\n"}, "`OLD_NAME`")
    case("a name in code of a script", {"Documentation/a.md": "`OLD_NAME`\n", "tools/x/y.sh": "OLD_NAME=1\n"}, None)
    case("CONFIG_X needs a Kconfig symbol", {"Documentation/a.md": "`CONFIG_MAX_THINGS`\n"}, "`CONFIG_MAX_THINGS`")
    case("CONFIG_X of a Kconfig symbol", {"Documentation/a.md": "`CONFIG_FOO_BAR=y`\n"}, None)
    case("CONFIG_X of a choice symbol", {"Documentation/a.md": "`CONFIG_PICK_ONE`\n",
                                         "config/Kconfig.z": "choice PICK_ONE\n\tprompt \"p\"\nendchoice\n"}, None)
    case("a name only in Kconfig help", {"Documentation/a.md": "`OLD_NAME`\n",
                                         "config/Kconfig.y": "config Y\n\tbool\n\thelp\n\t  OLD_NAME.\n"}, "a.md:1")
    case("exception row silences", {"Documentation/a.md": "`OLD_NAME`\n",
                                    ALLOW: "Documentation/*.md\tOLD_*\tnamed on purpose\n"}, None)
    case("unused exception row is a finding", {ALLOW: "Documentation/*.md\tOLD_*\tx\n"}, "unused exception")
    case("exception row without reason", {ALLOW: "Documentation/*.md\tOLD_*\t\n"}, "a row is file-glob")
    case("baseline row silences", {"Documentation/a.md": "`OLD_NAME`\n", BASELINE: "Documentation/a.md\tOLD_NAME\n"}, None)
    case("stale baseline row is a finding", {"Documentation/a.md": "`MAX_THINGS`\n",
                                             BASELINE: "Documentation/a.md\tOLD_NAME\n"}, "no longer misses")
    case("--prune drops a stale baseline row", {"Documentation/a.md": "`MAX_THINGS`\n",
                                                BASELINE: "Documentation/a.md\tOLD_NAME\n"}, None, prune=True)
    return ok


def main():
    if "--self-test" in sys.argv:
        sys.exit(0 if self_test() else 1)
    findings = lint(ROOT, prune="--prune" in sys.argv)
    for f in findings:
        print(f)
    sys.exit(1 if findings else 0)


if __name__ == "__main__":
    main()
