#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""What a change affects: the crates, ISAs, host suites and gate rows a validation has to cover, and its lane.

  affected.py [--base REV] [--rev TIP] [--files PATH...] [--explain] [--json]
  affected.py --conflict A.json B.json     exit 1 when the two lanes overlap
  affected.py --self-test

The paths are `git diff --name-only REV` of the working tree (REV default HEAD), `REV..TIP` with --rev (rows are then
picked by their deps globs only: the gate sources of the working tree are not TIP's), or the paths given.
Output, one line each:
  scope full <reason>          anything unsure: validate everything (the lane is the whole tree)
  ws -p <name> ...             root-workspace crates to type-check: the changed crates and every crate that depends on them
  ext <dir> ...                crates outside the root workspace (own Cargo.lock), same rule
  kernel <isa> ...             ISAs whose kernel `make check` must run: arch/<isa> paths only that ISA, common code all three
  host <tests/host/dir> ...    host suites whose crate graph reaches a changed path
  micro [CMD]                  CMD (`make micro-check`, the riscv32 MCU image) when the diff reaches the crate graph of micro/
                               or is full; bare `micro` when it does not. compile_one.sh scope `micro` runs it
  rows <key> ...               tier-n1 gate rows the diff maps to; n2 rows are named as rows-n2
  lane <token> ...             crate:<dir> tokens are hard (branches sharing one validate in turn); kernel:<isa> is soft
                               (they validate at once, the merge re-checks that kernel); `*` is the whole tree
Everything is the reuse of tools/gate (gate_rows.crate_graph, compile_plan.plan, rows_for_diff.rank_rows).
"""
import fnmatch
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402,F401
import affected_inputs  # noqa: E402
import compile_plan  # noqa: E402
import gate_rows  # noqa: E402
import rows_for_diff  # noqa: E402

ROOT = gate_rows.ROOT
MAX_CRATES = int(os.environ.get("AFFECTED_MAX_CRATES", "60"))
NO_COMPILE = ["Documentation/**", "rfcs/**", "*.md", "tools/*.tsv", "tools/gate/**", "tools/lint/**", "tools/test/**",
              "tools/dev/**", "tools/bench/**", "tests/qemu/**", "tests/*.md", "tools/image/**", "tools/sign/**",
              "tools/build/test_*", "tools/build/defconfig_menu.py", "tools/build/gen_defconfigs.py", "tools/build/gen_domain_matrix.py",
              "tools/build/gen_feature_matrix.py", "tools/build/gen_config_index.py", "tools/build/gen_abi_tables.py", "tools/build/make_help.txt",
              "tools/build/affected.py", "tools/build/affected_inputs.py", "tools/build/fetch.py", "userspace/lib/tls-probe/vendor.py", "tools/build/third_party_fetch.sh", "tools/build/prune_build.py", "tools/build/wcet_points.py",
              "mk/images.mk", "mk/host.mk", "mk/lints.mk"]
FULL = ["Cargo.toml", "rust-toolchain.toml", ".cargo/**", "*/.cargo/**", "Kconfig", "config/Kconfig*",
        "Makefile", "mk/**", "third_party/**", "tools/build/**", "tools/lib/**",
        "kernel/build.rs", "kernel/linker-common.ld", "deny.toml"]
LIMITS = "crates/core/limits"
MICRO = "micro"
MICRO_CMD = "make micro-check"
GRAPH = ["*/Cargo.toml", "*/*/Cargo.toml", "*/*/*/Cargo.toml", "*/*/*/*/Cargo.toml"]


def beside_code_kconfig(path):
    """A Kconfig file that lives next to the code it configures, outside config/ (the root Kconfig is the build's own)."""
    return not path.startswith("config/") and path != "Kconfig" and os.path.basename(path).startswith("Kconfig")


def match(path, globs):
    """fnmatch, `dir/**` for a whole tree; unlike rows_for_diff.match no mk/*.mk is read as the Makefile."""
    return any(fnmatch.fnmatch(path, g) or (g.endswith("/**") and path.startswith(g[:-2])) for g in globs)


def diff_paths(base, rev):
    if rev:
        out = subprocess.run(["git", "diff", "--name-only", "--no-renames", "%s..%s" % (base, rev)], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout.split()
        return sorted(out)
    return rows_for_diff.changed(base)


def reverse_graph(graph):
    """(crate -> crates that depend on it, dir/ -> crates that pull a file of that dir in with #[path] or include!)."""
    rev, pulled = {}, {}
    for c, deps in graph.items():
        for d in deps:
            if d.startswith("file:"):
                pulled.setdefault(os.path.dirname(d[5:]) + "/", set()).add(c)
            else:
                rev.setdefault(d, set()).add(c)
    return rev, pulled


def touched_crates(paths, graph):
    """(crates owning a path or pulling it in, paths no crate owns)."""
    _, pulled = reverse_graph(graph)
    crates, loose = set(), []
    for p in paths:
        hit = False
        for d, users in pulled.items():
            if p.startswith(d):
                crates |= users
                hit = True
        c = gate_rows.owning_crate(p)
        if c:
            crates.add(c)
            hit = True
        if not hit:
            loose.append(p)
    return crates, loose


def with_dependents(crates, graph):
    rev, _ = reverse_graph(graph)
    seen, todo = set(crates), list(crates)
    while todo:
        for up in rev.get(todo.pop(), ()):
            if up not in seen:
                seen.add(up)
                todo.append(up)
    return seen


def members(root=ROOT):
    """root-workspace crate dir -> package name."""
    out = subprocess.run(["cargo", "metadata", "--no-deps", "--offline", "--format-version", "1"], cwd=root,
                         capture_output=True, text=True, check=True).stdout
    return {os.path.relpath(os.path.dirname(p["manifest_path"]), root): p["name"] for p in json.loads(out)["packages"]}


def lock_root(crate, locks):
    d = crate
    while d and d not in locks:
        d = os.path.dirname(d)
    return d or crate


def lock_crates(path, old, new, member, locks, graph):
    """(crate dirs a lock edit reaches, reason | None)."""
    names = affected_inputs.lock_reach(old, new)
    if os.path.dirname(path) in locks:
        return {c for c in graph if names and lock_root(c, locks) == os.path.dirname(path) and c not in member}, None
    by_name = {n: d for d, n in member.items()}
    if any(n not in by_name for n in names):
        by_name = {**crate_names(graph), **by_name}
    unknown = sorted(n for n in names if n not in by_name)
    return {by_name[n] for n in names if n in by_name}, ("%s: package %s is no workspace member" % (path, unknown[0]) if unknown else None)


def edges_edited(path, texts):
    """True when a manifest edit can change the dependency graph (a new manifest, or any line outside [features])."""
    if texts is None:
        return True
    old, new = texts(path)
    return not old or affected_inputs.manifest_edges(old) != affected_inputs.manifest_edges(new)


def new_path_deps(crate, old, new):
    """The crate dirs a manifest edit adds as path dependencies."""
    return {os.path.normpath(os.path.join(crate, d)) for d in affected_inputs.path_deps(new) - affected_inputs.path_deps(old)}


def crate_names(graph):
    """package name -> crate dir, from the manifests of the graph's crates."""
    out = {}
    for d in graph:
        try:
            m = re.search(r'^name\s*=\s*"([^"]+)"', open(os.path.join(ROOT, d, "Cargo.toml")).read(), re.M)
        except OSError:
            continue
        if m:
            out[m.group(1)] = d
    return out


def analyse(paths, graph=None, ws=None, locks=None, cells=None, rows=None, texts=None, find=None, kconfigs=()):
    """The plan dict for paths; every input after paths can be given for a test. texts(path) -> (old, new) text of a
    Kconfig, preset or lock file; find(symbols, features) -> the paths that read them."""
    graph = gate_rows.crate_graph() if graph is None else graph
    plan = {"paths": list(paths), "full": None, "ws": [], "ext": [], "kernel": [], "presets": [], "host": [],
            "micro": False, "micro_cmd": MICRO_CMD, "rows": [], "rows_n2": [], "why": []}
    code = [p for p in paths if p.startswith("third_party/") or not match(p, NO_COMPILE)]  # NO_COMPILE wins over FULL: its globs are narrower
    if not code:
        plan["why"].append("no compiled path: nothing to type-check")
        plan["lane"] = ["doc:" + p for p in paths[:8]] or ["empty"]
        return plan
    member = members() if ws is None else ws
    locks = {os.path.dirname(f) for f in subprocess.run(["git", "ls-files", "*Cargo.lock"], cwd=ROOT, capture_output=True,
                                                        text=True).stdout.split()} - {""} if locks is None else locks
    cfg = [p for p in code if (p.startswith("config/") and not match(p, FULL)) or beside_code_kconfig(p)]
    lks = [p for p in code if os.path.basename(p) == "Cargo.lock" and not match(p, FULL)]
    scan = [p for p in code if p not in cfg and p not in lks]
    pulled, own, solo = [], set(), set()
    if cfg:
        hits, why = (None, "no file texts") if texts is None else affected_inputs.config_reach(cfg, texts, kconfigs, find)
        if why:
            plan["full"] = "%s: %s" % (cfg[0], why)
        else:
            solo.add(LIMITS)
            pulled = [h for h in hits if not match(h, NO_COMPILE) and not h.startswith("config/")]
            scan += [h for h in pulled if not h.endswith("Cargo.toml")]
            own |= {gate_rows.owning_crate(h) for h in pulled if h.endswith("Cargo.toml")} - {None, "kernel"}
            plan["why"].append("config: %d file(s) read what %s changes" % (len(pulled), ", ".join(cfg[:2])))
    for p in lks:
        why = None
        if texts is None:
            why = "no file texts"
        else:
            dirs, why = lock_crates(p, *texts(p), member, locks, graph)
            own |= dirs
            pulled += [d + "/Cargo.toml" for d in dirs]
        if why:
            plan["full"] = plan["full"] or why
    links = set()
    for p in scan:
        c = gate_rows.owning_crate(p)
        if match(p, FULL):
            plan["full"] = plan["full"] or "%s is build-wide" % p
        elif not match(p, GRAPH) or c is None or not edges_edited(p, texts):
            continue
        elif c == "kernel":
            plan["full"] = plan["full"] or "%s edits the kernel's dependencies" % p
        elif texts is not None and re.fullmatch(r"tests/host/[^/]+/Cargo\.toml", p) and not reverse_graph(graph)[0].get(c):
            links |= new_path_deps(c, *texts(p))
            plan["why"].append("%s: a leaf host suite's manifest, lane of the path dependencies it adds" % p)
        else:
            plan["why"].append("%s edits a manifest: the dependency graph may change, lane `graph`" % p)
    plan["links"] = sorted(links)
    crates, loose = touched_crates(scan, graph)
    if loose and not plan["full"]:
        plan["full"] = "%s belongs to no crate" % loose[0]
    cells = compile_plan.plan(scan + cfg + [d for d in pulled if d.endswith("Cargo.toml")], graph=graph)[0] if cells is None else cells
    plan["kernel"] = [i for i in ("riscv64", "aarch64", "x86_64") if any(c[0] == i for c in cells)]
    plan["presets"] = sorted({c[1] for c in cells})
    deps = with_dependents(crates | own, graph) | solo
    plan["ws"] = sorted(member[c] for c in deps if c in member and c != "kernel" and not c.startswith("tests/host/"))
    plan["ext"] = sorted({lock_root(c, locks) for c in deps if c not in member and not c.startswith("tests/host/")
                          and not c.startswith("file:") and c in graph})
    plan["host"] = rows_for_diff.host_suites(scan + pulled, graph)
    deps |= set(plan["host"])
    if len(plan["ws"]) + len(plan["ext"]) > MAX_CRATES and not plan["full"]:
        plan["full"] = "%d crates affected (over %d)" % (len(plan["ws"]) + len(plan["ext"]), MAX_CRATES)
    for c in sorted(crates):
        plan["why"].append("%s: %d dependent crate(s)" % (c, len(with_dependents({c}, graph)) - 1))
    plan["micro"] = bool(plan["full"]) or MICRO in deps
    plan["lane"] = lane(plan, deps, crates)
    if rows is not None:
        plan["rows"], plan["rows_n2"] = rows
    return plan


def lane(plan, deps, touched=()):
    """The tokens of a branch. `crate:<dir>` is hard: two branches that share one validate one after the other. `kernel:<isa>`
    is soft: the kernel is every branch's common leaf, so branches sharing only it validate at once and the serialized merge
    re-checks that ISA's kernel when the other landed first. A manifest edit or a fallback takes the whole tree (`*`)."""
    if plan["full"] or any("lane `graph`" in w for w in plan["why"]):
        return ["*"]
    hard = {"crate:" + c for c in deps if c != "kernel" or "kernel" in touched} | {"crate:" + c for c in plan.get("links", ())}
    return sorted(hard | {"kernel:" + i for i in plan["kernel"]})


def conflict(a, b):
    """True when a and b must validate one after the other."""
    la, lb = a["lane"], b["lane"]
    hard = lambda l: {t for t in l if not t.startswith("kernel:")}
    return "*" in la or "*" in lb or bool(hard(la) & hard(lb))


def recheck(a, b):
    """The ISAs whose kernel the merge step re-checks when a landed while b validated: the soft tokens they share."""
    return sorted(t[7:] for t in set(a["lane"]) & set(b["lane"]) if t.startswith("kernel:"))


def file_texts(base, rev):
    """texts(path) -> (text at base, text at rev or in the working tree)."""
    def show(at, path):
        if at is None:
            full = os.path.join(ROOT, path)
            return open(full, encoding="utf-8").read() if os.path.isfile(full) else ""
        r = subprocess.run(["git", "show", "%s:%s" % (at, path)], cwd=ROOT, capture_output=True, text=True)
        return r.stdout if r.returncode == 0 else ""
    return lambda path: (show(base, path), show(rev, path))


def pick_rows(base, paths, with_lines):
    man = gate_rows.read_manifest()
    fns = gate_rows.functions(azos_tools.gate_text())
    lines = rows_for_diff.gate_lines(base) if with_lines else set()
    n1, n2, _ = rows_for_diff.rank_rows(paths, lines, man, gate_rows.rows(), fns, rows_for_diff.fast_rows())
    return n1, n2


def self_test():
    bad = []
    g = {"kernel": {"arch/x86_64", "arch/riscv", "crates/core/mm", "crates/drivers/pci"},
         "arch/x86_64": set(), "arch/riscv": set(), "crates/core/mm": {"crates/core/limits"}, "crates/core/limits": set(),
         "crates/fs/other": {"crates/core/limits"}, "crates/drivers/pci": {"crates/core/mm"},
         "crates/fs/azfs": {"crates/core/mm"}, "tests/host/azfs-tests": {"crates/fs/azfs", "tests/host/azfs-tests/shim"},
         "tests/host/azfs-tests/shim": set(),
         "userspace/svc/a": {"crates/core/mm"}, "crates/core/abi": set(),
         "micro": {"crates/core/abi", "crates/core/limits"}}
    ws = {"kernel": "azos", "arch/x86_64": "arch_x86", "arch/riscv": "arch_riscv", "crates/core/mm": "mm",
          "crates/drivers/pci": "pci", "crates/fs/azfs": "azfs", "crates/core/limits": "limits", "crates/fs/other": "other", "tests/host/azfs-tests": "azfs_tests"}
    def owner(path):
        d = os.path.dirname(path)
        while d and d not in g:
            d = os.path.dirname(d)
        return d or None
    real, gate_rows.owning_crate = gate_rows.owning_crate, owner
    cells = lambda *isas: [(i, "generic") for i in isas]
    A = lambda p, c, **kw: analyse(p, g, ws, {"userspace/svc/a"}, c, **kw)

    def t(cond, what):
        if not cond:
            bad.append(what)
    x86 = A(["arch/x86_64/src/iommu.rs"], cells("x86_64"))
    t(x86["kernel"] == ["x86_64"] and x86["lane"] == ["crate:arch/x86_64", "kernel:x86_64"], "arch change: one ISA %r" % x86["lane"])
    t(recheck(x86, A(["arch/x86_64/src/b.rs"], cells("x86_64"))) == ["x86_64"], "two x86 changes share the x86 kernel")
    rv = A(["arch/riscv/src/a.rs"], cells("riscv64"))
    t(not conflict(x86, rv), "x86 and riscv arch changes are disjoint")
    mm = A(["crates/core/mm/src/a.rs"], cells("riscv64", "aarch64", "x86_64"))
    t(mm["ws"] == ["azfs", "mm", "pci"] and mm["ext"] == ["userspace/svc/a"], "reverse dependents of mm: %r %r" % (mm["ws"], mm["ext"]))
    t(mm["host"] == ["tests/host/azfs-tests"], "host suite reached through azfs: %r" % mm["host"])
    t({"kernel:riscv64", "kernel:aarch64", "kernel:x86_64"} <= set(mm["lane"]), "mm takes every kernel")
    t(not conflict(mm, x86) and recheck(mm, x86) == ["x86_64"], "common crate and an ISA's arch crate: parallel, kernel re-check on x86_64")
    t(not conflict(mm, rv) or "crate:arch/riscv" in mm["lane"], "mm does not own arch/riscv")
    kn = A(["kernel/src/a.rs"], cells("riscv64", "aarch64", "x86_64"))
    t(conflict(kn, mm) is False and conflict(kn, kn), "kernel source is hard only against itself")
    fs = A(["crates/fs/azfs/src/a.rs"], [])
    t(fs["kernel"] == [] and fs["ws"] == ["azfs"] and conflict(fs, rv) is False, "azfs only: no kernel, disjoint from riscv")
    t(conflict(fs, mm), "azfs is a dependent of mm")
    t(A(["Cargo.lock"], cells("riscv64"))["full"] is not None, "root lock: full")
    t(A(["tools/build/limits_split.py"], [])["lane"] == ["*"], "build tool: whole tree")
    t(A(["Documentation/x.md"], [])["ws"] == [], "docs: no scope")
    t(A(["crates/fs/azfs/Cargo.toml"], [])["lane"] == ["*"], "manifest edit: whole tree")
    t(A(["mk/images.mk"], [])["full"] is None and A(["mk/images.mk"], [])["ws"] == [], "image rules compile nothing")
    t(A(["mk/kernel.mk"], [])["full"] is not None, "kernel rules: full")
    t(A(["crates/core/mm/src/a.rs", "Documentation/x.md"], cells("riscv64"))["ws"] == ["azfs", "mm", "pci"], "docs beside code do not widen")
    t(A(["kernel/build.rs"], cells("riscv64"))["full"] is not None, "a crate's own build-wide file: full")
    t(A(["weird/x.rs"], [])["full"] is not None, "path of no crate: full")
    mi = A(["crates/core/abi/src/a.rs"], [])
    t(mi["micro"] and mi["micro_cmd"] == "make micro-check" and "crate:micro" in mi["lane"], "a crate micro pulls: the micro scope, lane crate:micro")
    t(render(mi, False).split("\n")[4] == "micro make micro-check", "the micro scope is rendered with its command")
    t(A(["micro/src/a.rs"], [])["micro"] and A(["micro/topology/CAPS.in"], [])["micro"], "a path of micro itself: the micro scope")
    t(not A(["Documentation/x.md"], [])["micro"] and render(A(["Documentation/x.md"], []), False).split("\n")[4] == "micro", "docs: no micro scope")
    t(not mm["micro"] and not x86["micro"] and not fs["micro"], "a crate micro does not pull: no micro scope")
    t(A(["mk/kernel.mk"], [])["micro"] and A(["Cargo.lock"], cells("riscv64"))["micro"], "a full validation includes micro")
    t(A(["crates/core/limits/src/a.rs"], [])["micro"], "limits reaches micro")

    kc = "config/subsys/Kconfig.x"
    base = ("config FOO_MS\n    int \"foo\"\n    range 1 9\n    default 5\n    help\n      text\n\n"
            "config BAR\n    bool\n    default y if FOO_MS > 1\n\nconfig SEL\n    bool\n\nconfig QUX\n    bool\n"
            "config FEAT\n    bool \"f\"\n    # cargo-feature: feat-x\n\nif ARCH\nconfig IN_IF\n    bool\nendif\n")
    seen = {}

    def cfg(new, old=base, path=kc, readers=("crates/core/mm/src/a.rs",)):
        seen.clear()
        def find(syms, feats):
            seen.update(syms=set(syms), feats=set(feats))
            return list(readers)
        return A([path], cells("riscv64"), texts=lambda f: (base, base) if f == kc and path != kc else (old, new), find=find, kconfigs=[kc])
    c = cfg(base.replace("range 1 9", "range 2 9"))
    t(c["ws"] == ["azfs", "limits", "mm", "pci"] and c["full"] is None, "a symbol edit reaches its readers and the limits crate, not limits' dependents: %r" % c["ws"])
    t("crate:crates/core/limits" in c["lane"] and "*" not in c["lane"] and conflict(c, c) and conflict(c, fs), "a Kconfig edit: hard on limits and the readers' dependents")
    t(not conflict(c, rv) and "other" not in c["ws"], "a Kconfig edit leaves an unrelated ISA crate alone")
    t(seen["syms"] == {"FOO_MS", "BAR"}, "the symbols that depend on an edited one follow: %r" % seen["syms"])
    t(cfg(base.replace("    bool\n\nconfig QUX", "    bool\n    select FOO_MS\n\nconfig QUX"))["ws"] != [] and seen["syms"] == {"SEL", "FOO_MS", "BAR"},
      "an added select reaches its target and what depends on it: %r" % seen["syms"])
    t(cfg(base.replace("text\n", "other text\n"))["ws"] == ["limits"] and not seen, "a help-only edit reads no file: %r" % seen)
    t(cfg(base.replace("config FEAT\n    bool \"f\"", "config FEAT\n    bool \"g\""))["ws"] != [] and seen["feats"] == {"feat-x"} and seen["syms"] == {"FEAT"},
      "a symbol's cargo-feature tag is looked up: %r" % seen)
    t(cfg(base.replace("if ARCH", "if ARCH2"))["full"] is not None, "an `if` line edit: whole tree")
    grp = base + "choice\n    prompt \"p\"\n    default M1\n    help\n      h\n\n    config M1\n        bool \"m1\"\n    config M2\n        bool \"m2\"\nendchoice\n"
    t(cfg(grp)["full"] is None and {"M1", "M2"} <= seen["syms"], "a new choice group: its members, no whole tree: %r" % seen)
    t(cfg(grp.replace("default M1", "default M2"), old=grp)["full"] is None and {"M1", "M2"} <= seen["syms"], "a choice's default edit reaches every member")
    c = cfg(base.replace("range 1 9", "range 2 9"), path="third_party/ports/Kconfig")
    t(c["full"] is None and seen["syms"] == {"FOO_MS", "BAR"} and "limits" in c["ws"], "a Kconfig beside its code is a symbol edit, not third_party's whole tree: %r" % c["why"])
    t(cfg(base, path="config/other.txt")["full"] is not None, "a file in config/ that is no Kconfig or preset: whole tree")
    t(cfg(base.replace("range 1 9", "range 2 9"), readers=("Makefile",))["full"] is not None, "a Makefile that reads the symbol: whole tree")
    c = cfg(base.replace("range 1 9", "range 2 9"), readers=("tools/gate/x.sh", "Documentation/a.md"))
    t(c["ws"] == ["limits"] and c["full"] is None, "readers in the gate or docs compile nothing")
    d = cfg("CONFIG_FOO_MS=7\nCONFIG_QUX=y\n", old="CONFIG_FOO_MS=5\n# CONFIG_QUX is not set\n", path="config/defconfigs/a-riscv64.config")
    t(seen["syms"] == {"FOO_MS", "BAR", "QUX"} and d["full"] is None, "a defconfig edit: the symbols whose value differs: %r" % seen)
    lock = lambda dep_ver, extra="": ('[[package]]\nname = "mm"\nversion = "0.1.0"\ndependencies = [\n "serde",\n]\n\n'
                                       '[[package]]\nname = "serde"\nversion = "%s"\nsource = "registry"\n\n%s' % (dep_ver, extra))
    lk = lambda a, b, path="Cargo.lock": A([path], cells("riscv64"), texts=lambda _p: (a, b))
    l = lk(lock("1.0.1"), lock("1.0.2"))
    t(l["ws"] == ["azfs", "mm", "pci"] and l["full"] is None and "*" not in l["lane"], "a lock edit reaches the workspace crates that resolve the changed package: %r" % l["ws"])
    t(lk(lock("1.0.1"), lock("1.0.1", '[[package]]\nname = "unused"\nversion = "1"\nsource = "registry"\n'))["ws"] == [], "a package nobody local uses reaches no crate")
    t(lk(lock("1.0.1"), lock("1.0.2", '[[package]]\nname = "ghost"\nversion = "1"\n'))["full"] is not None, "a local package that is no workspace member: whole tree")
    t(lk(lock("1.0.1"), lock("1.0.2"), "userspace/svc/a/Cargo.lock")["ext"] == ["userspace/svc/a"], "an own lock reaches its own crates")
    manifest = lambda extra, feat="x = []": "[package]\nname = \"azfs\"\n# c\n[dependencies]\nmm = {}%s\n[features]\n%s\n" % (extra, feat)
    mf = lambda a, b: A(["crates/fs/azfs/Cargo.toml"], [], texts=lambda _p: (a, b))["lane"]
    t(mf(manifest(""), manifest("", "y = []")) != ["*"], "a [features]-only manifest edit keeps its lane")
    t(mf(manifest(""), manifest("\nz = {}")) == ["*"], "a new dependency takes the whole tree")
    lints = '[lints]\nworkspace = true\n[lints.rust]\nunexpected_cfgs = { level = "warn", check-cfg = ["cfg(x)"] }\n'
    t(mf(manifest(""), manifest("") + lints) == ["crate:crates/fs/azfs", "crate:tests/host/azfs-tests"], "a [lints] edit keeps its lane")
    t(A(["Cargo.toml"], [])["full"] is not None, "the workspace manifest: whole tree")
    for tool in ("userspace/lib/tls-probe/vendor.py", "tools/build/affected_inputs.py"):
        t(os.path.isfile(os.path.join(ROOT, tool)) and A([tool], [])["lane"] == ["doc:" + tool], "%s compiles nothing" % tool)
    kern = lambda a, b: A(["kernel/Cargo.toml"], cells("riscv64", "aarch64", "x86_64"), texts=lambda _p: (a, b))
    k = kern(manifest(""), manifest("", "x = []\ny-canary = []"))
    t(k["full"] is None and "crate:kernel" in k["lane"] and "*" not in k["lane"], "a [features]-only kernel manifest edit: the kernel's lane %r" % k["lane"])
    t(kern(manifest(""), manifest("\nz = {}"))["full"] is not None, "a kernel dependency edit: whole tree")
    t(kern(manifest(""), manifest("", 'x = []\nuse-robot = [\n "dep:z",\n]'))["full"] is not None, "a kernel feature that turns on an optional dependency: whole tree")
    hm = lambda path, extra: A([path], [], texts=lambda _p: (manifest(""), manifest(extra)))
    h = hm("tests/host/azfs-tests/Cargo.toml", '\nlimits = { path = "../../../crates/core/limits" }')
    t(h["full"] is None and h["ws"] == [] and h["host"] == ["tests/host/azfs-tests"]
      and h["lane"] == ["crate:crates/core/limits", "crate:tests/host/azfs-tests"], "a leaf host suite's new dependency: that suite only %r" % h["lane"])
    t(conflict(h, A(["crates/core/limits/src/a.rs"], [])), "a leaf host suite's new dependency validates after a change of that dependency")
    t(hm("tests/host/azfs-tests/shim/Cargo.toml", "\nz = {}")["lane"] == ["*"], "a host shim a suite depends on: whole tree")
    t(hm("tests/host/azfs-tests/new-shim/Cargo.toml", "\nz = {}")["lane"] == ["*"], "a shim absent from the checkout is not a leaf suite")
    gate_rows.owning_crate = real
    tree = gate_rows.crate_graph()
    pulled = sorted(d for d in tree.get(MICRO, ()) if not d.startswith("file:"))
    t(bool(pulled), "micro/Cargo.toml names no path dependency in the tree's crate graph")
    for d in pulled:
        t(analyse([d + "/src/lib.rs"], tree, {}, set(), [])["micro"], "micro depends on %s: a change there takes the micro scope" % d)
    t(not analyse(["Documentation/x.md"], tree, {}, set(), [])["micro"], "the real tree: docs take no micro scope")
    for b in bad:
        print("affected self-test: FAIL " + b)
    if not bad:
        print("affected self-test: ok")
    return 1 if bad else 0


def render(plan, explain):
    out = []
    if plan["full"]:
        out.append("scope full " + plan["full"])
    out.append("ws " + " ".join("-p " + n for n in plan["ws"]))
    out.append("ext " + " ".join(plan["ext"]))
    out.append("kernel " + " ".join(plan["kernel"]))
    out.append("host " + " ".join(plan["host"]))
    out.append("micro" + (" " + plan["micro_cmd"] if plan["micro"] else ""))
    out.append("rows " + " | ".join(plan["rows"]))
    if plan["rows_n2"]:
        out.append("rows-n2 " + " | ".join(plan["rows_n2"]))
    out.append("lane " + " ".join(plan["lane"]))
    if explain:
        out += ["# " + w for w in plan["why"]]
    return "\n".join(out)


def main(argv):
    if "--self-test" in argv:
        return self_test()
    if "--conflict" in argv:
        i = argv.index("--conflict")
        a, b = (json.load(open(f)) for f in argv[i + 1:i + 3])
        return 1 if conflict(a, b) else 0
    opt = lambda k, d=None: argv[argv.index(k) + 1] if k in argv else d
    base, rev = opt("--base", "HEAD"), opt("--rev")
    if rev and "--base" not in argv:
        base = subprocess.run(["git", "merge-base", "main", rev], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
    paths = None
    if "--files" in argv:
        i = argv.index("--files") + 1
        paths = []
        while i < len(argv) and not argv[i].startswith("--"):
            paths.append(argv[i])
            i += 1
    files = paths is not None
    paths = paths if files else diff_paths(base, rev)
    plan = analyse(paths, texts=file_texts(base, rev),
                   kconfigs=affected_inputs.tree_kconfigs(ROOT, rev),
                   find=lambda syms, feats: affected_inputs.readers(ROOT, rev, syms, feats))
    plan["rows"], plan["rows_n2"] = pick_rows(base, paths, not files and not rev)
    print(json.dumps(plan, indent=1) if "--json" in argv else render(plan, "--explain" in argv))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
