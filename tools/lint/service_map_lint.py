#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Lint: the kernel's 9 service groups and the edges that cross them.

tools/lint/areas/core-abi/services.tsv places every crate the kernel links in one of the 9 groups (arch, memory,
irq-time, scheduler, caps-ipc, syscall, io, boot-security, diagnostics), in `base` (core-abi and sync) or in
`outside` (no group names it yet); files of the kernel crate go by `path` row, or by `root` row when the file is
composition root by nature (it binds several groups; a root file is not counted and every root row states why).
From outside a group only its contract crate (role `contract`) may be used; member access is allowed only for
existing (unit, crate) pairs in service_edges.baseline. The aggregate baseline also limits edges and references per
ordered group pair. `--update-baseline` only removes exceptions or lowers counts.

An edge is a (unit, crate) pair: unit = a crate (Cargo dependency or source use of its `azos_*` name) or a file of
the kernel crate (source use). A reference is one `azos_*` identifier in code with comments, strings and
`#[cfg(test)]` modules removed (files they name with `mod x;` or `#[path]` are not read). A crate renamed by `as` counts at every use of the new name.
Approximation: names are matched, so a re-export counts for the crate that names it and cfg-gated code counts for every feature.

  service_map_lint.py [--report | --update-baseline | --self-test]
"""
import os
import re
import subprocess
import sys
import tempfile
from collections import defaultdict
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
from dep_direction_lint import graph  # noqa: E402

ROOT = azos_tools.ROOT
MAP = "tools/lint/areas/core-abi/services.tsv"
BASELINE = "tools/lint/service_map.baseline"
EDGE_BASELINE = "tools/lint/service_edges.baseline"
KERNEL = "azos_kernel"
GROUPS = ("arch", "memory", "irq-time", "scheduler", "caps-ipc", "syscall", "io", "boot-security", "diagnostics")
SPECIAL = ("base", "outside", "test")
ROOT_GROUP = "root"
SKIP_PATH = re.compile(r"(^|/)(tests?|smokes|fuzz|benches)/|ktests?|canary_rt|_smoke\.rs$")
IDENT = re.compile(r"\b(?:azos_[a-z0-9_]+|wcet_macro)\b")
ALIAS = re.compile(r"\b(azos_[a-z0-9_]+)(?:\s*::\s*(?:\{\s*)?self)?\s+as\s+(\w+)")
NOISE = re.compile(r"//[^\n]*|/\*.*?\*/|'(?:\\.|[^\\'\n])'|\"(?:\\.|[^\"\\])*\"", re.S)
CFG_TEST = re.compile(r"#\[cfg\(test\)\]\s*(?:pub\s+)?mod\s+\w+\s*\{")
TEST_MOD = re.compile(
    r'(?:#\[path\s*=\s*"([^"]+)"\]\s*)?#\[cfg\(test\)\]\s*(?:#\[path\s*=\s*"([^"]+)"\]\s*)?(?:pub\s+)?mod\s+(\w+)\s*;'
)
CONTRACT_CODE = re.compile(
    r"\bimpl\b|\bfn\b[^;{}]*\{|=\s*\{|\bstatic\s+(?:mut\s+)?\w+\s*:"
    r"|\bconst\s+\w+\s*:(?!\s*[\w:&'<>\s]+;)|\b\w+\s*!(?!=)"
)


def read_map(path):
    """{crates: {name: (group, role)}, paths: [(prefix, group)], lanes: [(lane, file, fns)]}; a root row is a path row of group root"""
    out = {"crates": {}, "paths": [], "lanes": [], "scope": [], "roots": {}}
    contracts = set()
    with open(path, encoding="utf-8") as f:
        for ln, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            p = line.split("\t")
            kind = p[0]
            if kind == "crate" and len(p) in (3, 4):
                if p[1] in out["crates"]:
                    raise ValueError(f"{path}:{ln}: {p[1]} placed twice")
                name, group = p[1:3]
                role = p[3] if len(p) == 4 else "member"
                if role not in ("member", "contract"):
                    raise ValueError(f"{path}:{ln}: unknown crate role {role!r}")
                if role == "contract":
                    if group not in GROUPS or group in contracts:
                        raise ValueError(f"{path}:{ln}: invalid or duplicate contract for {group}")
                    contracts.add(group)
                out["crates"][name] = (group, role)
            elif kind == "path" and len(p) == 3 and p[2] != ROOT_GROUP:
                out["paths"].append((p[1], p[2]))
            elif kind == "root" and len(p) == 3 and p[2].strip():
                out["paths"].append((p[1], ROOT_GROUP))
                out["roots"][p[1]] = p[2]
            elif kind == "scope" and len(p) == 2:
                out["scope"].append(p[1])
            elif kind == "lane" and len(p) == 4:
                out["lanes"].append((p[1], p[2], p[3].split(",")))
            else:
                raise ValueError(f"{path}:{ln}: malformed row {line!r}")
    used = [g for g, _ in out["crates"].values()] + [g for _, g in out["paths"]]
    bad = [g for g in used if g not in GROUPS + SPECIAL + (ROOT_GROUP,)]
    if bad:
        raise ValueError(f"{path}: unknown group {sorted(set(bad))}")
    return out


def closure(edges, top=KERNEL):
    adj = defaultdict(set)
    for a, b in edges:
        adj[a].add(b)
    seen, todo = set(), [top]
    while todo:
        c = todo.pop()
        if c not in seen:
            seen.add(c)
            todo.extend(adj[c])
    return seen


def strip(text):
    """The code of a Rust file: comments, strings, char literals and #[cfg(test)] modules blanked."""
    text = NOISE.sub(" ", text)
    while True:
        m = CFG_TEST.search(text)
        if not m:
            return text
        depth, i = 1, m.end()
        while depth and i < len(text):
            depth += (text[i] == "{") - (text[i] == "}")
            i += 1
        text = text[:m.start()] + text[i:]


def references(code):
    """Every crate name in the code, a use through a crate alias (`use azos_x as y;`, `y::f`) included."""
    names = IDENT.findall(code)
    for crate, alias in set(ALIAS.findall(code)):
        names += [crate] * len(re.findall(rf"(?<![\w:.])(?:::)?{alias}\s*::", code))
    return names


def test_module_files(root, files):
    """The files that `#[cfg(test)] [#[path = ".."]] mod x;` declarations of `files` pull in."""
    out = set()
    for rel in files:
        with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as h:
            text = h.read()
        here = os.path.dirname(rel)
        stem = os.path.basename(rel)[:-3]
        sub = here if stem in ("mod", "lib", "main") else os.path.join(here, stem)
        for m in TEST_MOD.finditer(text):
            path = m.group(1) or m.group(2)
            if path:
                out.add(os.path.normpath(os.path.join(here, path)))
            else:
                out.update((os.path.join(sub, m.group(3) + ".rs"), os.path.join(sub, m.group(3), "mod.rs")))
    return out


def rs_files(root, dir_):
    base = os.path.join(root, dir_, "src")
    found = []
    for dp, dns, fns in os.walk(base):
        dns.sort()
        for fn in sorted(fns):
            rel = os.path.relpath(os.path.join(dp, fn), root)
            if fn.endswith(".rs") and not SKIP_PATH.search(rel):
                found.append(rel)
    tests = test_module_files(root, found)
    return [f for f in found if f not in tests]


def kernel_groups(mp, files):
    """{file of the kernel crate: group of the longest path row}; a file no row names is an error."""
    out = {}
    for f in files:
        rows = [(len(p), g) for p, g in mp["paths"] if f.startswith(p)]
        top = max(rows, default=(0, None))
        if len({g for n, g in rows if n == top[0]}) > 1:
            raise ValueError(f"{MAP}: {f} is placed twice")
        out[f] = top[1]
    if None in out.values():
        raise ValueError(f"{MAP}: files with no path row {sorted(f for f, g in out.items() if g is None)}")
    return out


def units(root, mp, pkgs, clo):
    """[(unit name, group, file)] over the production source of the kernel's crates."""
    out = []
    for c in sorted(clo):
        files = list(rs_files(root, pkgs[c]))
        if c == KERNEL:
            for f, g in kernel_groups(mp, files).items():
                out.append((f, g, f))
        else:
            out.extend((c, mp["crates"][c][0], f) for f in files)
    return out


def counted(ga, gb, role):
    return ga != gb and gb != "base" and role != "contract" and not {ga, gb} & {ROOT_GROUP, "test"}


def check_contracts(root, mp, pkgs):
    for crate, (_, role) in mp["crates"].items():
        if role != "contract" or crate not in pkgs:
            continue
        directory = Path(root) / pkgs[crate]
        if (directory / "build.rs").exists():
            raise ValueError(f"{crate}: contract crates cannot have a build script")
        for path in sorted((directory / "src").rglob("*.rs")):
            code = NOISE.sub(" ", path.read_text(encoding="utf-8"))
            if re.search(r"\bdyn\b", code):
                raise ValueError(f"{path}: contract crates cannot use dyn")
            if CONTRACT_CODE.search(code):
                raise ValueError(f"{path}: contract crates must contain declarations only")


def measure(root, mp, pkgs, edges, stale_out=None):
    """Return counts by group pair and the set of cross-group member edges. A row for a crate the kernel does not link
    goes into `stale_out` when it is given, and the ratchet still measures the real edges; a crate without a row stops it."""
    clo = closure(edges)
    missing = sorted(c for c in clo if c != KERNEL and c not in mp["crates"])
    stale = sorted(c for c in mp["crates"] if c not in clo)
    if missing or (stale and stale_out is None):
        raise ValueError(f"{MAP}: crates without a row {missing}, rows for crates the kernel does not link {stale}")
    if stale_out is not None:
        stale_out.extend(stale)
    idents = {c.replace("-", "_"): c for c in clo}
    pairs = defaultdict(lambda: [set(), 0])
    for a, b in edges:
        if a in clo and b in clo and a != KERNEL:
            ga, (gb, role) = mp["crates"][a][0], mp["crates"][b]
            if counted(ga, gb, role):
                pairs[(ga, gb)][0].add((a, b))
    for name, ga, f in units(root, mp, pkgs, clo):
        with open(os.path.join(root, f), encoding="utf-8", errors="replace") as h:
            code = strip(h.read())
        for ident in references(code):
            b = idents.get(ident)
            if b and b in mp["crates"] and counted(ga, *mp["crates"][b]) and name != b:
                pairs[(ga, mp["crates"][b][0])][0].add((name, b))
                pairs[(ga, mp["crates"][b][0])][1] += 1
    counts = {k: (len(v[0]), v[1]) for k, v in pairs.items()}
    return counts, {edge for edges, _ in pairs.values() for edge in edges}


def read_edges(path):
    with path.open(encoding="utf-8") as f:
        rows = (line.split() for line in f if line.strip() and not line.startswith("#"))
        return {(source, target) for source, *targets in rows for target in targets}


def write_edges(path, edges):
    targets = defaultdict(list)
    for source, target in sorted(edges):
        targets[source].append(target)
    with path.open("w", encoding="utf-8") as f:
        f.write("# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only\n"
                "# SPDX-FileCopyrightText: 2026 Fernando Rodriguez\n"
                "# Private member dependencies: source unit, tab, space-separated destination crates.\n")
        for source, deps in targets.items():
            f.write(f"{source}\t{' '.join(deps)}\n")


def check_edges(edges, path, *, update=False):
    base = read_edges(path)
    new = edges - base
    if new:
        detail = "\n".join(f"  {source} -> {target}" for source, target in sorted(new))
        raise ValueError(f"new dependencies on private service members (use the group's contract):\n{detail}")
    if update:
        write_edges(path, edges)
    return len(base - edges)


def read_counts(path, nkey):
    """{key tuple: count tuple} of a ratchet file: nkey text columns, then integers."""
    out = {}
    if os.path.exists(path):
        for line in open(path, encoding="utf-8"):
            if line.strip() and not line.startswith("#"):
                f = line.rstrip("\n").split("\t")
                out[tuple(f[:nkey])] = tuple(int(x) for x in f[nkey:])
    return out


def update_counts(path, what, counts):
    """Write the ratchet file: the lines it has, lowered to today's counts; a new file takes every count."""
    base = read_counts(path, len(next(iter(counts))) if counts else 0)
    keep = {k: tuple(map(min, v, base[k])) for k, v in counts.items() if k in base} if base else counts
    with open(path, "w", encoding="utf-8") as f:
        f.write("# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only\n# SPDX-FileCopyrightText: 2026 Fernando Rodriguez\n")
        f.write(f"# {what} Lines may only go down.\n")
        f.writelines("\t".join(k + tuple(map(str, v))) + "\n" for k, v in sorted(keep.items()))
    return len(keep)


def judge(counts, base):
    """(errors: counts above their baseline line, lines that went down)"""
    zero = lambda v: (0,) * len(v)  # noqa: E731
    errors = [f"{' '.join(k)}: {v} (baseline {base.get(k, zero(v))})" for k, v in sorted(counts.items())
              if any(x > y for x, y in zip(v, base.get(k, zero(v))))]
    return errors, sorted(k for k, v in base.items() if any(x < y for x, y in zip(counts.get(k, zero(v)), v)))


class Checks:
    """The self-tests' report line and failure count."""
    fails = 0

    def __call__(self, name, ok):
        self.fails += not ok
        print(f"  {'ok  ' if ok else 'FAIL'} {name}")


def workspace(td, crates):
    """Write a workspace under td: crates = {name: (dependency names, lib.rs text)}."""
    with open(os.path.join(td, "Cargo.toml"), "w") as h:
        h.write("[workspace]\nmembers = []\n")
    for name, (deps, code) in crates.items():
        d = os.path.join(td, "crates", name)
        os.makedirs(os.path.join(d, "src"))
        with open(os.path.join(d, "Cargo.toml"), "w") as h:
            h.write(f'[package]\nname = "{name}"\nversion = "0.1.0"\n[dependencies]\n'
                    + "".join(f'{x} = {{ path = "../{x}" }}\n' for x in deps))
        with open(os.path.join(d, "src/lib.rs"), "w") as h:
            h.write(code)


def self_test():
    check = Checks()
    with tempfile.TemporaryDirectory() as td:
        workspace(td, {"azos_kernel": (["azos_a", "azos_b", "azos_c", "azos_d"], ""), "azos_b": ([], ""),
                       "azos_c": ([], ""), "azos_d": ([], ""),
                       "azos_a": (["azos_b", "azos_c"], "use azos_b::x; // azos_c\nfn f() { azos_b::y(); \"azos_c\"; }\n"
                                  "#[cfg(test)]\nmod t { use azos_c::z; }\n")})
        mp = {"crates": {"azos_a": ("memory", "member"), "azos_b": ("io", "member"),
                         "azos_c": ("base", "member"), "azos_d": ("io", "member")},
              "paths": [("crates/azos_kernel/", ROOT_GROUP)]}
        lib = os.path.join(td, "crates", "azos_a", "src", "lib.rs")
        with open(lib, "a") as h:
            h.write('#[cfg(test)]\n#[path = "t.rs"]\nmod tests;\n')
        with open(os.path.join(os.path.dirname(lib), "t.rs"), "w") as h:
            h.write("use azos_d::q;\n")
        pkgs, edges = graph(td)
        counts, private = measure(td, mp, pkgs, edges)
        check("one edge and two references; comment, string, cfg(test), an out-of-line test module and base do not count",
              counts == {("memory", "io"): (1, 2)} and private == {("azos_a", "azos_b")})
        stale, with_stale = [], dict(mp, crates=dict(mp["crates"], azos_zz=("io", "member")))
        check("a row for a crate the kernel does not link is reported and the ratchet still measures",
              measure(td, with_stale, pkgs, edges, stale) == (counts, private) and stale == ["azos_zz"])
        with open(lib, encoding="utf-8") as h:
            code = h.read()
        with open(lib, "w", encoding="utf-8") as h:
            h.write(code.replace("#[cfg(test)]\n#[path", "#[path"))
        check("the same out-of-line module without cfg(test) counts",
              measure(td, mp, pkgs, edges)[0] == {("memory", "io"): (2, 3)})
        for rename, use in (("use azos_b as q;", "q::y();"), ("use azos_b::{self as q};", "q::y();"),
                            ("extern crate azos_b as q;", "::q::y();")):
            with open(lib, "w", encoding="utf-8") as h:
                h.write(f'{rename}\nfn f() {{ {use} q::z(); x::q::w(); }}\n#[cfg(test)]\n#[path = "t.rs"]\nmod tests;\n')
            check(f"`{rename}` hides no reference", measure(td, mp, pkgs, edges)[0] == {("memory", "io"): (1, 3)})
        with open(lib, "w", encoding="utf-8") as h:
            h.write(code)
        service_map = Path(td) / MAP
        service_map.parent.mkdir(parents=True)
        service_map.write_text(
            "".join(f"crate\t{name}\t{group}\n" for name, (group, _) in mp["crates"].items())
            + "root\tcrates/azos_kernel/\ttest root\n", encoding="utf-8"
        )
        (Path(td) / BASELINE).write_text("memory\tio\t1\t2\n", encoding="utf-8")
        base = Path(td) / EDGE_BASELINE
        write_edges(base, private)
        with redirect_stdout(StringIO()):
            admitted = main([], root=td)
        crate_a = Path(td) / pkgs["azos_a"]
        for file in ("Cargo.toml", "src/lib.rs"):
            path = crate_a / file
            code = path.read_text(encoding="utf-8")
            path.write_text(code.replace("azos_b", "azos_d"), encoding="utf-8")
        swapped_counts, _ = measure(td, mp, *graph(td))
        with redirect_stdout(StringIO()) as output:
            rejected = main([], root=td)
            update_rejected = main(["--update-baseline"], root=td)
        check("replacing a private edge fails even when both group counts are unchanged",
              admitted == 0 and swapped_counts == counts and rejected and update_rejected
              and "azos_a -> azos_d" in output.getvalue() and read_edges(base) == private)
        check("removing a private edge prunes its exception", check_edges(set(), base, update=True) == 1
              and not read_edges(base))
        mp["crates"]["azos_d"] = ("io", "contract")
        check("a contract crate may be used from outside", measure(td, mp, *graph(td)) == ({}, set()))
        path = Path(td) / pkgs["azos_d"] / "src/lib.rs"
        service_map.write_text(service_map.read_text().replace("azos_d\tio\n", "azos_d\tio\tcontract\n"))
        (Path(td) / BASELINE).write_text("", encoding="utf-8")
        for code, error in (
            ("/// No dyn or fn body here.\npub trait Service { fn run(&self); }", ""),
            ("pub trait Service { fn run(&self, other: &dyn Service); }", "cannot use dyn"),
            ("pub trait Service { fn run(&self) {} }", "declarations only"),
            ("pub trait Service { const LANES: usize; const NAME: &'static str; }", ""),
            ("pub trait Service { const LANES: usize = 0; }", "declarations only"),
            ("pub trait Service { const IDS: [u8; 2] = [0, 1]; }", "declarations only"),
            ("pub static LANES: usize = 0;", "declarations only"),
        ):
            path.write_text(code, encoding="utf-8")
            with redirect_stdout(StringIO()) as output:
                status = main([], root=td)
            check(f"contract lint: {error or 'declarations pass'}",
                  status == 2 and error in output.getvalue() if error else status == 0)
        service_map = Path(td) / "services.tsv"
        service_map.write_text("crate\tazos_b\tio\tcontract\ncrate\tazos_d\tio\tcontract\n", encoding="utf-8")
        try:
            read_map(service_map)
            rejected = False
        except ValueError as exc:
            rejected = "duplicate contract for io" in str(exc)
        check("two contracts for one service are rejected", rejected)
        for what, row in (("a root row without a reason", "root\tkernel/a.rs\t\n"),):
            service_map.write_text(row, encoding="utf-8")
            try:
                read_map(service_map)
                rejected = False
            except ValueError as exc:
                rejected = "malformed row" in str(exc)
            check(f"{what} is rejected", rejected)
        placed = {"paths": [("kernel/a.rs", ROOT_GROUP), ("kernel/a.rs", "io")]}
        try:
            kernel_groups(placed, ["kernel/a.rs"])
            rejected = False
        except ValueError as exc:
            rejected = "placed twice" in str(exc)
        check("a file named by a root row and a path row is rejected", rejected)
        mp["crates"]["azos_b"] = ("io", "member")
        mp["paths"] = []
        for what, bad in (("a kernel file with no path row", mp["paths"]), ("a crate with no row", None)):
            if bad is None:
                del mp["crates"]["azos_c"]
            try:
                measure(td, mp, pkgs, edges)
                check(f"{what} is an error", False)
            except ValueError:
                check(f"{what} is an error", True)
    key = ("memory", "io")
    check("a count above its baseline line goes red", len(judge({key: (2, 3)}, {key: (1, 3)})[0]) == 1)
    check("a count below its line passes and is reported", judge({key: (1, 1)}, {key: (1, 3)}) == ([], [key]))
    check("a pair with no line goes red", len(judge({key: (1, 1)}, {})[0]) == 1)
    return check.fails


def cli(name, argv, self_test, compute, baseline, what, hint, *, root=ROOT):
    """The shared command line. compute() -> (counts, lines for --report/--list, summary)."""
    if "--self-test" in argv:
        n = self_test()
        print("self-test:", "FAIL" if n else "ok")
        return 1 if n else 0
    try:
        counts, lines, summary = compute()
    except (ValueError, OSError, subprocess.CalledProcessError) as e:
        print(f"{name}: {e}")
        return 2
    path = os.path.join(root, baseline)
    if "--report" in argv or "--list" in argv:
        print("\n".join(lines))
        return 0
    if "--update-baseline" in argv:
        print(f"baseline written: {update_counts(path, what, counts)} lines")
        return 0
    errors, gone = judge(counts, read_counts(path, len(next(iter(counts))) if counts else 0))
    if errors:
        print("\n".join(errors) + "\n" + hint)
        return 1
    print(f"{name}: {summary}, all within the baseline" + (f"; {len(gone)} lines went down, run --update-baseline" if gone else ""))
    return 0


def main(argv, *, root=ROOT):
    stale = []

    def compute():
        mp = read_map(os.path.join(root, MAP))
        pkgs, dependencies = graph(root)
        check_contracts(root, mp, pkgs)
        counts, edges = measure(root, mp, pkgs, dependencies, stale)
        removed = 0
        if not {"--report", "--list"}.intersection(argv):
            removed = check_edges(edges, Path(root) / EDGE_BASELINE, update="--update-baseline" in argv)
        rows = sorted(counts.items(), key=lambda kv: (-kv[1][0], -kv[1][1]))
        lines = [f"{a:>14} -> {b:<14} {e:5d} edges {r:6d} refs" for (a, b), (e, r) in rows]
        summary = f"{len(mp['crates'])} crates placed, {len(edges)} cross-group edges in {len(counts)} pairs"
        if removed:
            summary += f"; {removed} private edges removed, run --update-baseline"
        return counts, lines, summary

    status = cli("service_map_lint", argv, self_test, compute, BASELINE, "service_map_lint.py ratchet: from group, to group, edges, references.",
                 "a new edge from a group to another group's crate: use that group's contract crate (services.tsv)", root=root)
    if stale:
        print(f"service_map_lint: {MAP}: rows for crates the kernel does not link {stale}: remove them")
    return status or (1 if stale and not {"--report", "--list"}.intersection(argv) else 0)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
