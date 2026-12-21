#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""What a Kconfig, preset or lock edit reaches (tools/build/affected.py reads it).

  config_reach(paths, texts, kconfigs, find)   (paths of the files that read the symbols the edit changes, reason | None)
  lock_reach(old, new)               the local package names a lock edit can change
  manifest_edges(text)               the manifest lines that can change the dependency graph
  path_deps(text)                    the path dependencies a manifest names

A symbol's readers are the sources that name it (`azos_limits::NAME`, `CONFIG_NAME`), the sources and manifests that
name the cargo feature its `# cargo-feature:` tag emits, and the symbols that depend on, select or default from it.
Anything the parse cannot place (a menu, `if` or `source` line changed, an unreadable file) returns a reason and the
caller validates the whole tree.
"""
import os
import re
import subprocess

BLOCK = re.compile(r"^\s*(?:menu)?config\s+(\w+)\s*$")
STRUCT = re.compile(r"^\s*(?:choice|endchoice|menu|endmenu|if|endif|comment|source|mainmenu)\b")
TAG = re.compile(r"^\s*#\s*cargo-feature:\s*(\S+)")
DIRECTIVE = re.compile(r"^\s*#\s*(?:cargo-feature|safety-read):")
HELP = re.compile(r"^\s*(?:help|---help---)\s*$")
REFS = re.compile(r"^\s*(?:depends\s+on|select|imply|default|range|visible\s+if|def_bool|def_tristate)\b(.*)")
SYMBOL = re.compile(r"\b[A-Z][A-Z0-9_]+\b")
DEFLINE = re.compile(r"^(?:CONFIG_(\w+)=(.*)|# CONFIG_(\w+) is not set)\s*$")
MAX_SYMBOLS = 300
SAFETY_LIST = "crates/core/safety-list/build.rs"


def parse_kconfig(text):
    """(symbol -> its lines without prose or help, the lines outside every block that carry meaning).
    A `choice` group is a block of its own, `choice:<first member>`, whose last line lists the members."""
    blocks, rest, cur, help_at = {}, [], None, None
    head, key, members = None, None, []
    for line in text.splitlines():
        indent = len(line) - len(line.lstrip())
        if help_at is not None and (not line.strip() or indent > help_at):
            continue
        help_at = None
        m = BLOCK.match(line)
        if m:
            cur = m.group(1)
            blocks[cur] = []
            if head is not None:
                key = "choice:" + cur
                blocks[key], head = head, None
            members.append(cur)
        elif re.match(r"\s*choice\b", line):
            cur, head, key, members = None, [], None, []
        elif re.match(r"\s*endchoice\b", line):
            cur = None
            if key:
                blocks[key].append("members " + " ".join(members))
            key, members = None, []
        elif STRUCT.match(line):
            cur = None
            rest.append(line.strip())
        elif DIRECTIVE.match(line) or (line.strip() and not line.lstrip().startswith("#")):
            (blocks[cur] if cur else rest if head is None else head).append(line.strip())
            if HELP.match(line):
                help_at = indent
    return blocks, rest


def parse_defconfig(text):
    out = {}
    for line in text.splitlines():
        m = DEFLINE.match(line)
        if m:
            out[m.group(1) or m.group(3)] = m.group(2) or "n"
    return out


def refs(lines):
    """(symbols a block's value depends on, symbols it selects or implies)."""
    deps, sel = set(), set()
    for line in lines:
        m = REFS.match(line)
        if m:
            tokens = set(SYMBOL.findall(re.sub(r'"[^"]*"', "", m.group(1))))
            (sel if re.match(r"\s*(?:select|imply)\b", line) else deps).update(tokens)
    return deps, sel


def git_lines(root, *args):
    r = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True)
    return r.stdout.splitlines() if r.returncode == 0 else []


def grep(root, rev, patterns, pathspec):
    """Paths holding any of the extended-regex patterns (the tree at rev, or the working tree)."""
    args = ["grep", "-l", "-E"] + sum((["-e", p] for p in patterns), []) + ([rev] if rev else []) + ["--"] + pathspec
    out = git_lines(root, *args)
    if not rev:
        out += git_lines(root, "grep", "--untracked", "-l", "-E", *sum((["-e", p] for p in patterns), []), "--", *pathspec)
    return sorted({o[len(rev) + 1:] if rev and o.startswith(rev + ":") else o for o in out})


def tree_kconfigs(root, rev):
    """Every tracked Kconfig file: the central tree under config/ and the ones that sit next to their code."""
    if rev:
        names = git_lines(root, "ls-tree", "-r", "--name-only", rev)
    else:
        names = git_lines(root, "ls-files", "-co", "--exclude-standard")
    return [n for n in names if os.path.basename(n).startswith("Kconfig")]


def closure(changed, old_blocks, new_blocks):
    """The symbols whose value an edit of `changed` can move: the changed ones, what they select, what depends on them."""
    deps = {s: refs(l)[0] for s, l in new_blocks.items()}
    sel = {}
    for blocks in (old_blocks, new_blocks):
        for s, l in blocks.items():
            sel.setdefault(s, set()).update(refs(l)[1])
    hit, todo = set(changed), list(changed)
    while todo:
        s = todo.pop()
        near = set(sel.get(s, ())) | {b for b, d in deps.items() if s in d}
        for b in near - hit:
            hit.add(b)
            todo.append(b)
    return hit


def readers(root, rev, symbols, features):
    """Paths that read the symbols or the cargo features they emit."""
    pats = [r"(^|[^A-Za-z0-9_])(CONFIG_)?(%s)([^A-Za-z0-9_]|$)" % "|".join(sorted(symbols))]
    out = set(grep(root, rev, pats, ["*.rs", "*.S", "*.s", "*.c", "*.h", "*.ld", "*.toml", "*.py", "*.sh", "*.mk", "Makefile", "*.json"]))
    if features:
        f = "|".join(re.escape(x) for x in sorted(features))
        out |= set(grep(root, rev, [r'feature[[:space:]]*=[[:space:]]*"(%s)"' % f], ["*.rs"]))
        out |= set(grep(root, rev, [r'^(%s)[[:space:]]*=' % f, r'/(%s)"' % f], ["*Cargo.toml"]))
    return sorted(out)


def config_reach(paths, texts, kconfigs, find):
    """(reader paths, reason). texts(path) -> (old, new); kconfigs: every Kconfig file; find(symbols, features) -> reader paths.
    reason is set when the edit cannot be placed: the caller falls back to the whole tree."""
    changed, features, extra, old_all, new_all = set(), set(), [], {}, {}
    for p in paths:
        old, new = texts(p)
        if "/defconfigs/" in p or "/fragments/" in p:
            a, b = parse_defconfig(old), parse_defconfig(new)
            changed |= {s for s in set(a) | set(b) if a.get(s) != b.get(s)}
            continue
        if os.path.basename(p).startswith("Kconfig") and p != "config/Kconfig.userspace":
            (ob, orest), (nb, nrest) = parse_kconfig(old), parse_kconfig(new)
            if orest != nrest:
                if any("safety-read:" not in l for l in set(orest) ^ set(nrest)):
                    return [], "%s: a menu, if, source or comment line changed" % p
                extra.append(SAFETY_LIST)
            changed |= {s for s in set(ob) | set(nb) if ob.get(s) != nb.get(s)}
            for k in [k for k in changed if k.startswith("choice:")]:
                changed |= {m for blocks in (ob, nb) for l in blocks.get(k, ()) if l.startswith("members ") for m in l.split()[1:]}
            continue
        return [], "%s is not a Kconfig or preset file" % p
    for f in kconfigs:
        old, new = texts(f)
        old_all.update(parse_kconfig(old)[0])
        new_all.update(parse_kconfig(new)[0])
    hit = {s for s in closure(changed, old_all, new_all) if not s.startswith("choice:")}
    if len(hit) > MAX_SYMBOLS:
        return [], "%d symbols follow from the edit (over %d)" % (len(hit), MAX_SYMBOLS)
    for blocks in (old_all, new_all):
        for s in hit:
            for line in blocks.get(s, ()):
                m = TAG.match(line)
                if m:
                    features.add(m.group(1))
    return sorted(set(extra) | (set(find(hit, features)) if hit else set())), None


def manifest_edges(text):
    """The lines of a manifest that can change the dependency graph: all but comments, the description, [lints] tables
    and [features] lines that turn on no optional dependency (`dep:`)."""
    out, sec = [], None
    for line in text.splitlines():
        line = re.sub(r"\s#.*$", "", line).strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            sec = line
        if sec and (sec == "[lints]" or sec.startswith("[lints.")):
            continue
        if (sec != "[features]" or "dep:" in line) and not line.startswith("description"):
            out.append((sec, line))
    return out


def path_deps(text):
    """The `path` values of a manifest's dependency tables."""
    out = set()
    for sec, line in manifest_edges(text):
        m = re.search(r'\bpath\s*=\s*"([^"]+)"', line)
        if m and sec and "dependencies" in sec:
            out.add(m.group(1))
    return out


def packages(lock):
    """name -> (comparison key, dependency names, local), merged over versions."""
    out = {}
    for chunk in lock.split("[[package]]")[1:]:
        name = re.search(r'^name = "([^"]+)"', chunk, re.M)
        if not name:
            continue
        deps = re.search(r"^dependencies = \[(.*?)^\]", chunk, re.M | re.S)
        dep_names = {d.split()[0] for d in re.findall(r'"([^"]+)"', deps.group(1))} if deps else set()
        key = re.sub(r"\s+", " ", chunk.strip())
        local = "source = " not in chunk
        prev = out.get(name.group(1), ("", set(), local))
        out[name.group(1)] = (prev[0] + key, prev[1] | dep_names, local and prev[2])
    return out


def lock_reach(old, new):
    """Names of the local packages that changed or depend, through the lock, on a package that did."""
    a, b = packages(old), packages(new)
    changed = {n for n in set(a) | set(b) if (a.get(n) or ("",))[0] != (b.get(n) or ("",))[0]}
    rev, local = {}, {n for n, v in {**a, **b}.items() if v[2]}
    for pk in (a, b):
        for n, v in pk.items():
            for d in v[1]:
                rev.setdefault(d, set()).add(n)
    hit, todo = set(changed), list(changed)
    while todo:
        for up in rev.get(todo.pop(), ()):
            if up not in hit:
                hit.add(up)
                todo.append(up)
    return hit & local
