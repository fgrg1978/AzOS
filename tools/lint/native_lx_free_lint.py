#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Lint: the native side never depends on the Linux layer, so Linux compiles out completely.

The Linux layer is the lx driver environment (crates/drivers/lx/, lxsrv) and the
Linux personality (linux-abi, linux_rt, lxrt): LINUX below. Its features are the
`# cargo-feature:` tags of config/axes/Kconfig.personality, closed over the crate
graph: a feature that turns a Linux feature on, in its crate or in a dependency,
is one, and so is every dependency feature a Linux feature turns on. From each
root in ROOTS every path dependency is followed through every [dependencies] and
[build-dependencies] table, target tables, optional ones and `workspace = true`
entries included. The rules:

  edge     a dependency that resolves into LINUX is optional and every feature
           that turns it on is a Linux feature (no implicit feature); a `default`
           list or a dependency's `features = [...]` names no Linux feature, no
           Kconfig option outside the personality file maps to one, and a root's
           untagged feature that turns Linux on is a test hook (HOOK);
  build    a build script (build.rs and the files it includes) reads no Linux-layer
           data, so a native build is the same with or without third_party/linux;
  items    an item, field or variant whose name says lx or linux, in a crate that
           ITEM_ROOTS reach, sits under a cfg that holds only with a Linux feature
           (or cfg(test)), itself or through an enclosing module or block;
           the scheduler's process-copy engine also requires a personality;
  roots    every root exists;
  foreign  the foreign-ABI calls (`foreign_entry`, `foreign_fork`, `foreign_resume`) are the crate FOREIGN's, and
           only the images of FOREIGN_USERS (the Linux runtime and the ABI test and benchmark programs) name it
           in a `[dependencies]` or `[build-dependencies]` table: libsys, stdrt, the runtime core and every other
           native crate link no fork;
  posix    the handle-as-integer file calls are the crate POSIX_COMPAT's, and only the images of POSIX_USERS name it
           the same way.

  python3 tools/lint/native_lx_free_lint.py              check (a gate lint)
  python3 tools/lint/native_lx_free_lint.py --self-test  the lint's own canaries
"""
import glob
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
from dep_direction_lint import dep_table, manifests  # noqa: E402
from host_cfg_features import manifest_entries  # noqa: E402

ROOTS = ("kernel", "crates/core/relobj", "crates/core/azmod", "crates/drivers/kit", "userspace/drivers/ina_drv")
# The crates whose items are read: what AzOS-micro links, and the native hardware bus.
ITEM_ROOTS = ("micro", "crates/drivers/hwbus", "crates/drivers/bus")
LINUX = ("crates/drivers/lx/", "crates/core/linux-abi/", "userspace/lib/linux_rt/", "userspace/lib/lx-sys/",
         "userspace/services/lxrt/", "userspace/services/lxsrv/")
FOREIGN = "userspace/lib/lx-sys"
FOREIGN_USERS = (
    "userspace/services/lxrt", "userspace/tests/abichild", "userspace/tests/abitest", "userspace/tests/ipctest",
    "userspace/bench/vsbench", "userspace/bench/latbench",
)
# The POSIX compatibility crate: relibc (built from its own work tree, outside this workspace) and the Linux runtime.
POSIX_COMPAT = "userspace/lib/posix-compat"
POSIX_USERS = ("userspace/services/lxrt",)
KCONFIG = "config/axes/Kconfig.personality"
# The process-copy engine is personality-only. The register hand-off is shared
# with native spawn and threads, and deliberately excluded here.
FORK_GATES = {"personality-linux", "personality-foreign"}
FORK_ITEMS = {
    "sys_fork_impl", "sys_fork_impl_hooked", "fork_hooked_inner", "child_resume_pc",
    "resume_pc_after", "ForkRefusalSite", "FORK_REFUSAL_SITES", "FORK_REFUSAL_COUNTS",
    "fork_refusal_site_name", "note_fork_refusal", "CLONE_INVARIANT_WARNINGS",
    "note_clone_invariant", "fork_refusal_counts", "ROW_CAP", "row_claim_for_fork", "row_cap",
}
# Dependency features both sides turn on, so Linux turning one on does not make it a Linux feature:
# sealed frame runs back the native system image (Kconfig SHARED_SYSIMAGE) and the Linux runtime's
# shared segments.
SHARED = {("crates/core/mm", "sealed")}
# A build script that names one of these reads Linux-layer data.
LX_DATA = ("crates/drivers/lx", "third_party/linux", "tools/build/lx_", "userspace/lib/linux_rt",
           "userspace/services/lx", "crates/core/linux-abi")
# Items whose name says Linux and that stay: the personality id the native ABI names every
# personality by; the in-kernel translator's PI-futex owner names, which go with that
# translator; and the built-in topology's Linux application rows, which are const-gated on
# Kconfig PERSONALITY_LINUX because every topology consumer (host tools, ring-3 services)
# builds them from the configuration, not from the kernel's features.
ALLOW = {
    ("crates/core/abi/src/personality.rs", "LINUX"),
    ("crates/core/sync/src/pi_futex.rs", "LinuxTid"),
    ("crates/core/topology/src/builder.rs", "LINUX_RUNTIME_PAGES"),
    ("crates/core/topology/src/builder.rs", "LINUX_FORK_INSTANCES_TEST"),
    ("crates/core/topology/src/builder.rs", "LX_LAUNCHES"),
    ("crates/core/topology/src/builder.rs", "SH_CAPS_UNLOCKED_LX"),
}
HOOK = re.compile(r"-(canary|test|smoke|probe)$")
PATH = re.compile(r'\bpath\s*=\s*"([^"]+)"')
WS = re.compile(r"\bworkspace\s*=\s*true")
OPTIONAL = re.compile(r"\boptional\s*=\s*true\b")
STR = re.compile(r'"([^"]*)"')
TAG = re.compile(r"^\s*#\s*cargo-feature:\s*(\S+)")


def says_linux(name):
    return bool(re.search(r"(^|_)(lx|linux|lxsrv|lxrt|lxbase)(_|$)", name.lower())
                or re.search(r"(^|[a-z0-9])(Linux|Lx)([A-Z0-9_]|$)", name))


def in_linux(rel):
    return (rel.rstrip("/") + "/").startswith(LINUX)


class Crate:
    def __init__(self, rel):
        self.rel = rel
        self.features = {}
        self.deps = {}

    def close(self, gates):
        """`gates` grown by every feature of this crate that turns one of them on."""
        changed = True
        while changed:
            changed = False
            for f, items in self.features.items():
                if f not in gates and any(i in gates for i in items):
                    gates.add(f)
                    changed = True
        return gates


def read_crate(root, rel, ws):
    c = Crate(rel)
    dotted = {}
    for table, key, value in manifest_entries(os.path.join(root, rel, "Cargo.toml")):
        if table == "features":
            c.features[key] = STR.findall(value)
            continue
        edge, dep = dep_table(table)
        if not edge:
            continue
        if dep:
            dotted.setdefault(dep, []).append(key + " = " + value)
        else:
            dotted.setdefault(key, []).append(value)
    for key, parts in dotted.items():
        value = " ".join(parts)
        if WS.search(value):
            target = ws.get(key)
        else:
            m = PATH.search(value)
            target = os.path.normpath(os.path.join(rel, m.group(1))) if m else None
        if target:
            fm = re.search(r"\bfeatures\s*=\s*\[([^\]]*)\]", value)
            c.deps[key] = (target, bool(OPTIONAL.search(value)), STR.findall(fm.group(1)) if fm else [])
    return c


def workspace_paths(root):
    """{dependency key: crate dir} of the root manifest's [workspace.dependencies]."""
    ws = {}
    top = os.path.join(root, "Cargo.toml")
    if not os.path.exists(top):
        return ws
    for table, key, value in manifest_entries(top):
        m = PATH.search(value)
        if table == "workspace.dependencies" and m:
            ws[key] = os.path.normpath(m.group(1))
    return ws


def tags(paths):
    out = set()
    for path in paths:
        out |= {m.group(1) for m in map(TAG.match, open(path, encoding="utf-8")) if m}
    return out


class Graph:
    def __init__(self, root, shared=SHARED):
        self.root = root
        self.shared = shared
        self.ws = workspace_paths(root)
        self.crates = {}
        own = os.path.join(root, KCONFIG)
        self.tags = tags([own] if os.path.exists(own) else [])
        every = glob.glob(os.path.join(root, "config", "**", "Kconfig*"), recursive=True)
        menu = os.path.join(root, "config", "Kconfig")
        if os.path.exists(menu):
            every += [os.path.join(root, m) for m in re.findall(r'^source "([^"]+)"', open(menu, encoding="utf-8").read(), re.M)
                      if not m.startswith("config/")]
        self.native_tags = tags(p for p in every if os.path.abspath(p) != os.path.abspath(own)) - self.tags
        self.gates = {}

    def crate(self, rel):
        if rel not in self.crates:
            if not os.path.exists(os.path.join(self.root, rel, "Cargo.toml")):
                return None
            self.crates[rel] = read_crate(self.root, rel, self.ws)
        return self.crates[rel]

    def dep_feature(self, c, item):
        """(crate dir, feature) a `dep/feature` entry of `c` names, or None."""
        dep, _, feat = item.partition("/")
        dep = dep.rstrip("?")
        if feat and dep in c.deps and self.crate(c.deps[dep][0]):
            return c.deps[dep][0], feat
        return None

    def load(self, starts):
        todo = list(starts)
        while todo:
            c = self.crate(todo.pop())
            if not c:
                continue
            todo += [t for t, _, _ in c.deps.values() if t not in self.crates]
        for rel, c in self.crates.items():
            self.gates[rel] = c.close({f for f in c.features if f in self.tags})
        changed = True
        while changed:
            changed = False
            for rel, c in list(self.crates.items()):
                for f, items in c.features.items():
                    for item in items:
                        hit = self.dep_feature(c, item)
                        if not hit:
                            continue
                        t, feat = hit
                        if (t, feat) in self.shared:
                            continue
                        self.gates.setdefault(t, set())
                        if f in self.gates[rel] and feat not in self.gates[t]:
                            self.gates[t].add(feat)
                            self.crates[t].close(self.gates[t])
                            changed = True
                        if f not in self.gates[rel] and feat in self.gates[t]:
                            self.gates[rel].add(f)
                            c.close(self.gates[rel])
                            changed = True

    def edge_errors(self, c, key):
        """Why the edge from `c` to its dependency `key` is not a Linux-gated one ([] when it is)."""
        target, optional, _ = c.deps[key]
        if not optional:
            return [f"{c.rel} -> {target}: not optional"]
        on = [f for f, items in c.features.items()
              if any(i == "dep:" + key or i == key or i.startswith(key + "/") for i in items)]
        errs = []
        if not any(i == "dep:" + key for items in c.features.values() for i in items):
            errs.append(f"{c.rel} -> {target}: no `dep:{key}` (the implicit feature `{key}` is no Linux feature)")
        errs += [f"{c.rel} -> {target}: turned on by `{f}`, no Linux feature" for f in on if f not in self.gates[c.rel]]
        return errs


def check(root, roots=ROOTS, item_roots=ITEM_ROOTS, shared=SHARED):
    """Every rule broken, as text."""
    g = Graph(root, shared)
    errs = [f"{r}: no Cargo.toml (update ROOTS)" for r in roots if not os.path.exists(os.path.join(root, r, "Cargo.toml"))]
    g.load([r for r in roots + item_roots if os.path.exists(os.path.join(root, r, "Cargo.toml"))])
    native = reach(g, [r for r in roots if r in g.crates], errs)
    for r in roots:
        for bad in sorted(f for f in g.gates.get(r, ()) if f not in g.tags and not HOOK.search(f)):
            errs.append(f"{r}: `{bad}` turns Linux on and is neither a {KCONFIG} feature nor a test hook")
    for rel in sorted(native):
        c = g.crates[rel]
        for bad in sorted(set(c.features.get("default", ())) & g.gates[rel]):
            errs.append(f"{rel}: default turns on the Linux feature `{bad}`")
        for bad in sorted(g.gates[rel] & g.native_tags):
            errs.append(f"{rel}: `{bad}`, a Kconfig option's feature outside {KCONFIG}, turns Linux on")
        for key, (target, optional, feats) in c.deps.items():
            if target in native and not optional:
                for bad in sorted(set(feats) & g.gates.get(target, set())):
                    errs.append(f"{rel} -> {target}: features = [\"{bad}\"] turns a Linux feature on")
        errs += build_errors(root, rel)
    for rel in sorted(reach(g, [r for r in item_roots if r in g.crates], [])):
        errs += item_errors(root, rel, g.gates[rel])
    sched = "crates/core/sched"
    if sched in native:
        errs += item_errors(root, sched, g.gates[sched] & FORK_GATES, names=FORK_ITEMS)
    return errs


def foreign_errors(root, foreign=FOREIGN, users=FOREIGN_USERS):
    """Every crate that depends on `foreign` and is neither it nor one of `users`."""
    if not os.path.exists(os.path.join(root, foreign, "Cargo.toml")):
        return [f"{foreign}: no Cargo.toml (update FOREIGN)"]
    ws = workspace_paths(root)
    errs = [f"{r}: no Cargo.toml (update FOREIGN_USERS)" for r in users if not os.path.exists(os.path.join(root, r, "Cargo.toml"))]
    for rel, _, _ in manifests(root):
        if rel != foreign and rel not in users and any(t == foreign for t, _, _ in read_crate(root, rel, ws).deps.values()):
            errs.append(f"{rel} -> {foreign}: only {', '.join(users)} may link it")
    return errs


def reach(g, starts, errs):
    """The native crates reached from `starts`, stopping at Linux-gated edges; bad edges into errs."""
    seen = {s: None for s in starts}
    todo = list(starts)
    while todo:
        cur = todo.pop()
        c = g.crates.get(cur)
        if not c:
            continue
        for key, (target, _, _) in c.deps.items():
            if in_linux(target):
                chain, at = [], cur
                while at:
                    chain.append(at)
                    at = seen[at]
                errs += [" -> ".join(reversed(chain)) + f" -> {target}: " + e.split(": ", 1)[1] for e in g.edge_errors(c, key)]
                continue
            if target not in seen:
                seen[target] = cur
                todo.append(target)
    return {s for s in seen if s in g.crates}


# ── build: the data a build script reads ────────────────────────────────

def build_errors(root, rel):
    script = "build.rs"
    for table, key, value in manifest_entries(os.path.join(root, rel, "Cargo.toml")):
        if table == "package" and key == "build":
            if value.strip() == "false":
                return []
            script = value.strip().strip('"')
    files, todo = [], [os.path.join(root, rel, script)]
    while todo:
        f = todo.pop()
        if f in files or not os.path.exists(f):
            continue
        files.append(f)
        text = open(f, encoding="utf-8").read()
        here = os.path.dirname(f)
        todo += [os.path.normpath(os.path.join(here, m.group(1))) for m in re.finditer(r'#\[path\s*=\s*"([^"]+)"\]', text)]
        todo += [os.path.join(here, m.group(1) + ".rs") for m in re.finditer(r"^\s*mod\s+(\w+)\s*;", text, re.M)]
    errs = []
    for f in files:
        for n, line in enumerate(open(f, encoding="utf-8"), 1):
            errs += [f"{os.path.relpath(f, root)}:{n}: a native build script reads Linux-layer data ({needle})"
                     for needle in LX_DATA if needle in line]
    return errs


# ── items: names that say Linux outside a Linux cfg ──────────────────────

TOKEN = re.compile(r"""
    (?P<ws>\s+) | (?P<lc>//[^\n]*) | (?P<bc>/\*.*?\*/) |
    (?P<attr>\#!?\[) |
    (?P<str>b?r(?P<h>\#*)".*?"(?P=h) | b?"(?:\\.|[^"\\])*") |
    (?P<chr>b?'(?:\\.|[^'\\])'(?!\w)) | (?P<life>'\w+) |
    (?P<id>[A-Za-z_][A-Za-z0-9_]*!?) | (?P<num>[0-9][A-Za-z0-9_.]*) |
    (?P<p>::|=>|->|[{}()\[\];,:<>=&*#.!?|+\-/%^@$~])
    """, re.S | re.X)


def tokens(text):
    out, i = [], 0
    while i < len(text):
        m = TOKEN.match(text, i)
        if not m:
            i += 1
            continue
        i = m.end()
        kind = "str" if m.lastgroup == "h" else m.lastgroup
        if kind in ("ws", "lc", "bc"):
            continue
        if kind == "attr":
            depth, j = 1, i
            while j < len(text) and depth:
                depth += {"[": 1, "]": -1}.get(text[j], 0)
                j += 1
            out.append(("attr", text[m.start():j]))
            i = j
            continue
        out.append((kind, m.group(0)))
    return out


def cfg_gated(expr, gates):
    """Does the cfg predicate `expr` hold only with a Linux feature (or under test)?"""
    expr = expr.strip()
    m = re.match(r'feature\s*=\s*"([^"]+)"$', expr)
    if m:
        return m.group(1) in gates
    if expr == "test":
        return True
    m = re.match(r"(any|all|not)\s*\((.*)\)$", expr, re.S)
    if not m:
        return False
    parts, depth, cur = [], 0, ""
    for ch in m.group(2):
        if ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
            continue
        depth += {"(": 1, ")": -1}.get(ch, 0)
        cur += ch
    if cur.strip():
        parts.append(cur)
    if m.group(1) == "any":
        return bool(parts) and all(cfg_gated(p, gates) for p in parts)
    if m.group(1) == "all":
        return any(cfg_gated(p, gates) for p in parts)
    return False


def attr_gated(attr, gates):
    m = re.match(r"#!?\[\s*cfg\s*\((.*)\)\s*\]$", attr, re.S)
    return bool(m) and cfg_gated(m.group(1), gates)


def skip_group(toks, i):
    """Index after the balanced group that opens at toks[i]."""
    pairs = {"{": "}", "(": ")", "[": "]"}
    want = [pairs[toks[i][1]]]
    i += 1
    while i < len(toks) and want:
        kind, t = toks[i]
        if kind == "p" and t in pairs:
            want.append(pairs[t])
        elif kind == "p" and t == want[-1]:
            want.pop()
        i += 1
    return i


KEYWORDS = {"fn", "struct", "enum", "union", "const", "static", "mod", "type", "trait", "impl", "use", "extern"}
MODIFIERS = {"pub", "unsafe", "async", "default", "crate", "self", "super", "in", "mut", "safe", "auto"}


def items(toks, i, end, gated, gates, report, child):
    """Walk the items of one item scope toks[i:end]: a file, a module, an impl or trait block."""
    pending = False
    while i < end:
        kind, t = toks[i]
        if kind == "attr":
            if t.startswith("#!"):
                gated = gated or attr_gated(t, gates)
            else:
                pending = pending or attr_gated(t, gates)
            i += 1
            continue
        on = gated or pending
        if kind == "id" and t in KEYWORDS:
            j = i + 1
            if t == "extern" and j < end and toks[j][0] == "str":
                j += 1
            if t == "extern" and j < end and toks[j][1] in ("fn", "crate"):
                t = toks[j][1]
                j += 1
            name = toks[j][1] if j < end and toks[j][0] == "id" else ""
            if t not in ("impl", "use", "extern") and name:
                report(name, on)
            while j < end and not (toks[j][0] == "p" and toks[j][1] in "{;"):
                if toks[j][0] == "p" and toks[j][1] in "([":
                    k = skip_group(toks, j)
                    if t in ("struct", "union") and toks[j][1] == "(":
                        fields(toks, j + 1, k - 1, on, gates, report, tuple_=True)
                    j = k
                    continue
                if toks[j][0] == "p" and toks[j][1] == "=" and t in ("const", "static", "type"):
                    while j < end and toks[j][1] != ";":
                        j = skip_group(toks, j) if toks[j][0] == "p" and toks[j][1] in "([{" else j + 1
                    break
                j += 1
            if j < end and toks[j][1] == "{":
                k = skip_group(toks, j)
                if t in ("struct", "union"):
                    fields(toks, j + 1, k - 1, on, gates, report)
                elif t == "enum":
                    variants(toks, j + 1, k - 1, on, gates, report)
                elif t in ("mod", "impl", "trait", "extern"):
                    items(toks, j + 1, k - 1, on, gates, report, child)
                i = k
            else:
                if t == "mod" and name:
                    child(name, on)
                i = j + 1
            pending = False
            continue
        if kind == "id" and t.endswith("!"):
            j = i + 1
            if t == "macro_rules!" and j < end and toks[j][0] == "id":
                if says_linux(toks[j][1]):
                    report(toks[j][1], on)
                j += 1
            if j < end and toks[j][0] == "p" and toks[j][1] in "({[":
                i = skip_group(toks, j)
                if i < end and toks[i][1] == ";":
                    i += 1
            else:
                i = j
            pending = False
            continue
        if kind == "p" and t in "{([":
            pending = pending and toks[i - 1][1] == "pub"
            i = skip_group(toks, i)
            continue
        if kind == "p" and t == ";":
            pending = False
        i += 1


def fields(toks, i, end, gated, gates, report, tuple_=False):
    pending, start = False, True
    while i < end:
        kind, t = toks[i]
        if kind == "attr":
            pending = pending or attr_gated(t, gates)
            i += 1
            continue
        if kind == "p" and t in "{([":
            i = skip_group(toks, i)
            start = False
            continue
        if kind == "p" and t == ",":
            pending, start = False, True
            i += 1
            continue
        if start and kind == "id" and t not in MODIFIERS:
            if not tuple_ and i + 1 < end and toks[i + 1][1] == ":" and says_linux(t):
                report(t, gated or pending)
            start = False
        i += 1


def variants(toks, i, end, gated, gates, report):
    pending, start = False, True
    while i < end:
        kind, t = toks[i]
        if kind == "attr":
            pending = pending or attr_gated(t, gates)
            i += 1
            continue
        if kind == "p" and t in "{([":
            i = skip_group(toks, i)
            continue
        if kind == "p" and t == ",":
            pending, start = False, True
            i += 1
            continue
        if start and kind == "id":
            if says_linux(t):
                report(t, gated or pending)
            start = False
        i += 1


def item_errors(root, rel, gates, names=None):
    src = os.path.join(root, rel, "src")
    todo = [(os.path.join(src, f), False) for f in ("lib.rs", "main.rs") if os.path.exists(os.path.join(src, f))]
    errs, done = [], set()
    while todo:
        path, gated = todo.pop()
        if path in done or not os.path.exists(path):
            continue
        done.add(path)
        toks = tokens(open(path, encoding="utf-8").read())
        short = os.path.relpath(path, root)
        here, base = os.path.dirname(path), os.path.basename(path)
        sub = here if base in ("lib.rs", "main.rs", "mod.rs") else os.path.join(here, base[:-3])
        paths = {}
        for k, (kind, t) in enumerate(toks):
            m = re.match(r'#\[\s*path\s*=\s*"([^"]+)"\s*\]', t) if kind == "attr" else None
            if m:
                j = next((j for j in range(k + 1, min(k + 12, len(toks))) if toks[j][1] == "mod"), None)
                if j is not None and j + 1 < len(toks):
                    paths[toks[j + 1][1]] = os.path.normpath(os.path.join(here, m.group(1)))

        def report(name, on, short=short):
            if names is not None:
                if name in names and not on:
                    errs.append(f"{short}: `{name}` is compiled without a personality feature")
            elif says_linux(name) and not on and (short, name) not in ALLOW:
                errs.append(f"{short}: `{name}` says Linux and is compiled without a Linux feature")

        def child(name, on, sub=sub, paths=paths):
            p = paths.get(name) or os.path.join(sub, name + ".rs")
            if not os.path.exists(p):
                p = os.path.join(sub, name, "mod.rs")
            todo.append((p, on))

        items(toks, 0, len(toks), gated, gates, report, child)
    return errs


# ── self-test ────────────────────────────────────────────────────────────

def self_test():
    bad = []

    def expect(what, cond):
        if not cond:
            bad.append(what)

    with tempfile.TemporaryDirectory() as d:
        def w(rel, text):
            p = os.path.join(d, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8") as f:
                f.write(text)

        w("Cargo.toml", '[workspace]\nmembers = ["kernel"]\n[workspace.dependencies]\n'
                        'azos_mid = { path = "crates/core/mid" }\n')
        w(KCONFIG, "config LX_SERVER\n    # cargo-feature: lx-server\n    bool \"x\"\n")
        w("config/subsys/Kconfig.net", "config NET\n    # cargo-feature: net\n    bool \"x\"\n")
        w("kernel/Cargo.toml", '[package]\nname = "k"\n[dependencies]\nazos_mid = { workspace = true }\n'
                               '[features]\nlx-server = ["azos_mid/lx"]\n')
        w("crates/core/mid/Cargo.toml", '[package]\nname = "azos_mid"\n[dependencies]\n'
                                       'azos_leaf = { path = "../leaf" }\n[features]\nlx = []\n')
        w("crates/core/leaf/Cargo.toml", '[package]\nname = "azos_leaf"\n')
        w("crates/drivers/lx/loader/Cargo.toml", '[package]\nname = "azos_lx_loader"\n')
        w("crates/core/linux-abi/Cargo.toml", '[package]\nname = "azos_linux_abi"\n')
        roots = ("kernel",)
        items_of = ("crates/core/mid",)
        expect("a clean tree passes", check(d, roots, ()) == [])
        w("crates/core/leaf/Cargo.toml", '[package]\nname = "azos_leaf"\n'
                                        "[target.'cfg(target_os = \"none\")'.dependencies]\n"
                                        'azos_lx_loader = { path = "../../drivers/lx/loader", optional = true }\n')
        errs = check(d, roots, ())
        expect("canary: an optional target dependency two hops down is caught",
               len(errs) == 1 and errs[0].startswith("kernel -> crates/core/mid -> crates/core/leaf -> crates/drivers/lx/loader"))
        w("crates/core/leaf/Cargo.toml", '[package]\nname = "azos_leaf"\n[dependencies.lx]\n'
                                        'package = "lx_emul"\npath = "../../drivers/lx/emul"\n')
        w("crates/drivers/lx/emul/Cargo.toml", '[package]\nname = "lx_emul"\n')
        expect("canary: a dotted dependency table is caught", len(check(d, roots, ())) == 1)
        w("crates/core/leaf/Cargo.toml", '[package]\nname = "azos_leaf"\n')
        w("Cargo.toml", '[workspace]\n[workspace.dependencies]\nazos_mid = { path = "crates/drivers/lx/emul" }\n')
        expect("canary: a workspace dependency is followed", len(check(d, roots, ())) == 1)
        expect("canary: a missing root fails", check(d, ("nowhere",), ()) != [])
        w("Cargo.toml", '[workspace]\n[workspace.dependencies]\nazos_mid = { path = "crates/core/mid" }\n')

        # The personality crates: reached only through an optional edge a Linux feature turns on.
        gated = ('[package]\nname = "azos_mid"\n[dependencies]\nazos_leaf = { path = "../leaf" }\n'
                 'azos_linux_abi = { path = "../linux-abi", optional = true }\n'
                 '[features]\nlx = ["dep:azos_linux_abi"]\n')
        w("crates/core/mid/Cargo.toml", gated)
        expect("a Linux-gated personality edge passes", check(d, roots, ()) == [])
        w("crates/core/mid/Cargo.toml", gated + 'probe = ["dep:azos_linux_abi"]\n')
        expect("canary: a personality crate a native feature turns on is caught",
               any("turned on by `probe`" in e for e in check(d, roots, ())))
        w("crates/core/mid/Cargo.toml", gated.replace('lx = ["dep:azos_linux_abi"]', "lx = []"))
        expect("canary: an implicit feature on a personality crate is caught",
               any("implicit feature" in e for e in check(d, roots, ())))
        w("crates/core/mid/Cargo.toml", gated + 'default = ["lx"]\n')
        expect("canary: a default Linux feature is caught", any("default turns on" in e for e in check(d, roots, ())))
        w("crates/core/mid/Cargo.toml", gated + 'net = ["lx"]\n')
        expect("canary: a native Kconfig option that turns Linux on is caught",
               any("`net`, a Kconfig option" in e for e in check(d, roots, ())))
        w("crates/core/mid/Cargo.toml", gated)
        kernel = ('[package]\nname = "k"\n[dependencies]\nazos_mid = { workspace = true }\n'
                  '[features]\nlx-server = ["azos_mid/lx"]\n')
        w("kernel/Cargo.toml", kernel + 'board = ["lx-server"]\n')
        expect("canary: an untagged root feature that turns Linux on is caught",
               any("`board` turns Linux on" in e for e in check(d, roots, ())))
        w("kernel/Cargo.toml", kernel + 'lx-wx-canary = ["lx-server"]\n')
        expect("a root's test hook may turn Linux on", check(d, roots, ()) == [])
        w("kernel/Cargo.toml", kernel)

        # A dependency feature both a native option and Linux turn on is shared only when SHARED names it.
        w("crates/core/mid/Cargo.toml", gated + 'seal = []\n')
        w("kernel/Cargo.toml", kernel.replace('["azos_mid/lx"]', '["azos_mid/lx", "azos_mid/seal"]') + 'net = ["azos_mid/seal"]\n')
        expect("canary: a feature Linux turns on and a native option needs is caught", check(d, roots, (), set()) != [])
        expect("a feature both sides need passes when SHARED names it",
               check(d, roots, (), {("crates/core/mid", "seal")}) == [])
        w("crates/core/mid/Cargo.toml", gated)
        w("kernel/Cargo.toml", kernel)

        # Build scripts read no Linux-layer data.
        w("crates/core/leaf/build.rs", "mod ids;\nfn main() {}\n")
        w("crates/core/leaf/ids.rs", 'pub fn f() { let _ = "tools/build/lx_device_table.py"; }\n')
        expect("canary: a build script's module that runs lx_device_table is caught",
               any("ids.rs:1" in e and "Linux-layer data" in e for e in check(d, roots, ())))
        w("crates/core/leaf/ids.rs", "pub fn f() {}\n")
        expect("a build script without Linux data passes", check(d, roots, ()) == [])

        # Items: a name that says Linux sits under a Linux cfg.
        w("crates/core/mid/src/lib.rs",
          '#[cfg(feature = "lx")]\npub mod lxpart;\nmod plain;\n'
          'pub struct Task {\n    pub name: u8,\n    #[cfg(feature = "lx")]\n    pub lx_class: u8,\n}\n'
          'pub enum Binding {\n    None,\n    #[cfg(feature = "lx")]\n    Linux { class: u8 },\n}\n'
          '#[cfg(test)]\nmod tests {\n    fn linux_case() {}\n}\n'
          'fn f() { let lx_class = 1; let _ = lx_class; }\n'
          'pub const ROW: Task = Task { name: 0, lx_class: 0 };\n')
        w("crates/core/mid/src/lxpart.rs", "pub fn linux_table() {}\npub const LX_MAX: u8 = 1;\n")
        w("crates/core/mid/src/plain.rs", "pub fn native() {}\n")
        expect("gated items pass", check(d, roots, items_of) == [])
        w("crates/core/mid/src/plain.rs", "pub fn native() {}\npub static LINUX_TABLE: u8 = 0;\n")
        expect("canary: a cfg-less Linux static in a plain module is caught",
               any("`LINUX_TABLE`" in e for e in check(d, roots, items_of)))
        w("crates/core/mid/src/plain.rs", "pub struct Row {\n    pub lx_class: u8,\n}\n")
        expect("canary: a cfg-less Linux field is caught", any("`lx_class`" in e for e in check(d, roots, items_of)))
        w("crates/core/mid/src/plain.rs", "pub enum Choice {\n    Native(u8),\n    Linux { m: u8 },\n}\n")
        expect("canary: a cfg-less Linux variant is caught", any("`Linux`" in e for e in check(d, roots, items_of)))
        w("crates/core/mid/Cargo.toml", gated + "other = []\n")
        w("crates/core/mid/src/plain.rs", '#[cfg(any(feature = "lx", feature = "other"))]\npub fn linux_x() {}\n')
        expect("canary: a cfg that holds without a Linux feature is caught",
               any("`linux_x`" in e for e in check(d, roots, items_of)))
        w("crates/core/mid/src/plain.rs", '#[cfg(all(feature = "lx", feature = "other"))]\npub fn linux_x() {}\n')
        expect("a cfg that needs a Linux feature passes", check(d, roots, items_of) == [])
        w("crates/core/mid/src/plain.rs", '#[cfg(feature = "lx")]\npub(super) const LX_X: u8 = 0;\npub(super) const LX_Y: u8 = 0;\n')
        errs = check(d, roots, items_of)
        expect("canary: a cfg covers the pub(super) item it is on and not the one after it: " + "; ".join(errs),
               len(errs) == 1 and "`LX_Y`" in errs[0])
        w("crates/core/mid/src/plain.rs", "pub fn linux_x() {}\n")
        w("crates/core/mid/src/lib.rs", '#[cfg(feature = "other")]\nmod plain;\n')
        expect("canary: a module gated by a native feature does not gate its items",
               any("`linux_x`" in e for e in check(d, roots, items_of)))
        w("kernel/Cargo.toml", '[package]\nname = "k"\n[dependencies]\nazos_mid = { workspace = true }\n'
                               '[features]\nlx-server = ["azos_mid/lx", "azos_mid/other"]\n')
        errs = check(d, roots, items_of)
        expect("a dependency feature a Linux feature turns on is a Linux feature there: " + "; ".join(errs), errs == [])
    with tempfile.TemporaryDirectory() as d:
        def w(rel, text):
            p = os.path.join(d, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8") as f:
                f.write(text)

        w("Cargo.toml", '[workspace]\n[workspace.dependencies]\nazos_fx = { path = "lib/fx" }\n')
        w("lib/fx/Cargo.toml", '[package]\nname = "azos_fx"\n')
        w("img/Cargo.toml", '[package]\nname = "img"\n[dependencies]\nazos_fx = { path = "../lib/fx" }\n')
        w("svc/Cargo.toml", '[package]\nname = "svc"\n')
        expect("an image that hosts a foreign runtime may link the calls", foreign_errors(d, "lib/fx", ("img",)) == [])
        expect("canary: a crate outside the list that links the calls is caught", len(foreign_errors(d, "lib/fx", ())) == 1)
        w("svc/Cargo.toml", '[package]\nname = "svc"\n[dependencies]\nazos_fx = { workspace = true }\n')
        expect("canary: a workspace dependency on the calls is caught",
               any(e.startswith("svc -> lib/fx") for e in foreign_errors(d, "lib/fx", ("img",))))
        w("svc/Cargo.toml", '[package]\nname = "svc"\n[target.\'cfg(unix)\'.build-dependencies]\nazos_fx = { path = "../lib/fx" }\n')
        expect("canary: a build dependency on the calls is caught",
               any(e.startswith("svc -> lib/fx") for e in foreign_errors(d, "lib/fx", ("img",))))
        w("svc/Cargo.toml", '[package]\nname = "svc"\n[dev-dependencies]\nazos_fx = { path = "../lib/fx" }\n')
        expect("a test-only dependency is no link", foreign_errors(d, "lib/fx", ("img",)) == [])
        expect("canary: a missing crate fails", foreign_errors(d, "lib/nowhere", ("img",)) != [])
        expect("canary: a missing user fails", foreign_errors(d, "lib/fx", ("img", "gone")) != [])
    with tempfile.TemporaryDirectory() as d:
        def w(rel, text):
            p = os.path.join(d, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8") as f:
                f.write(text)

        w("Cargo.toml", '[workspace]\n[workspace.dependencies]\nazos_posix_compat = { path = "' + POSIX_COMPAT + '" }\n')
        w(POSIX_COMPAT + "/Cargo.toml", '[package]\nname = "azos_posix_compat"\n')
        for u in POSIX_USERS:
            w(u + "/Cargo.toml", '[package]\nname = "u"\n[dependencies]\nazos_posix_compat = { workspace = true }\n')
        w("userspace/tests/native/Cargo.toml", '[package]\nname = "n"\n[dependencies]\nazos_posix_compat = { workspace = true }\n')
        errs = foreign_errors(d, POSIX_COMPAT, POSIX_USERS)
        expect("canary: a native test image that links the POSIX crate is caught: " + "; ".join(errs),
               len(errs) == 1 and errs[0].startswith("userspace/tests/native -> " + POSIX_COMPAT))

        # The fork engine has a source gate even when the linker would discard it.
        rel = "crates/core/sched"
        w(rel + "/src/lib.rs", "mod process;\n")
        fork = '#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]\n' \
               'pub fn sys_fork_impl() {}\n'
        w(rel + "/src/process.rs", fork)
        expect("the personality fork gate passes", not item_errors(d, rel, FORK_GATES, names=FORK_ITEMS))
        w(rel + "/src/process.rs", fork.split("\n", 1)[1])
        expect("canary: removing the fork cfg is caught",
               any("`sys_fork_impl`" in e for e in item_errors(d, rel, FORK_GATES, names=FORK_ITEMS)))
    for b in bad:
        print("native_lx_free_lint self-test: FAIL " + b)
    if not bad:
        print("native_lx_free_lint self-test: ok")
    return 1 if bad else 0


def main():
    if "--self-test" in sys.argv[1:]:
        return self_test()
    errs = check(azos_tools.ROOT) + foreign_errors(azos_tools.ROOT) + foreign_errors(azos_tools.ROOT, POSIX_COMPAT, POSIX_USERS)
    for e in errs:
        print("native_lx_free_lint: " + e)
    if errs:
        return 1
    print(f"native_lx_free_lint: {len(ROOTS)} native roots and {len(ITEM_ROOTS)} item roots, nothing reaches the Linux layer")
    return 0


if __name__ == "__main__":
    sys.exit(main())
