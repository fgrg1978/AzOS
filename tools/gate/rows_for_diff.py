#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Map a git diff to the gate rows and host suites it needs (the N1 tier).

  rows_for_diff.py [--base REV] [--files PATH...] --rows   gate row keys, one per line
  rows_for_diff.py [--base REV] [--files PATH...] --host   host suite dirs (tests/host/*)
  rows_for_diff.py ... --explain                           why each row was picked
  rows_for_diff.py --self-test                             canaries for the ranking and the suite graph

The diff is the working tree (tracked changes and untracked files) against
REV (default HEAD), or the paths given with --files. A row is picked when:
  * a changed path matches one of its deps globs in tools/gate/rows/*.tsv;
  * the change is to a gate source (azos_tools.gate_sources()) and a changed line is in the row's call
    or in the body of the function it runs;
  * a changed path is CORE (build graph, config, boot, trap, the gate's own
    helpers): then the representative rows of CI_TIER=fast (FAST_ROWS).
Only tier n1 rows are printed; n2 rows a change maps to are named on stderr,
for `make ci`. At most GATE_N1_MAX_ROWS rows (default 16) are printed, in this
order; the rest are named on stderr:
  1. the per-ISA smoke boots (only the aarch64 one when every changed path is ARM_FIRST code);
  2. rows that name a changed file itself (a glob with no wildcard: the
     marker, plant and script deps gate_rows.py writes) or whose gate call or
     function was edited, the row with the fewest deps globs first;
  3. the FAST_ROWS of a CORE change;
  4. the other deps hits, the row whose glob names the path most specifically
     first.
Within a step the gate's order holds. So a change to a smoke file runs the
rows that wait for its output before the CORE rows it also triggers.

A host suite is picked when a changed path is in it, or in a crate it reaches
through its dependencies (gate_rows.crate_graph: `path =` and `workspace = true`
dependencies of any Cargo.toml in the repository, and the files its sources
pull in with `#[path]` or `include!`, with the modules beside them).
"""

import fnmatch
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402,F401
import gate_rows  # noqa: E402

ROOT = gate_rows.ROOT
SMOKES = ["boot + SMP scheduling", "aarch64 kernel boots (EL1, -smp 4)"]
ARM_SMOKES = SMOKES[1:]
# Code above the kernel and the ports: one aarch64 boot proves it first, the other ISAs run at `make ci`.
ARM_FIRST = ["userspace/**", "crates/drivers/**", "crates/fs/**", "crates/net/**", "crates/domains/**",
             "crates/lib/**", "Documentation/**", "tests/host/**", "sdk/**", "third_party/**"]
CORE = ["Cargo.toml", "Cargo.lock", "kernel/Cargo.toml", "kernel/build.rs", "Kconfig",
        "config/**", "*/Kconfig*", "crates/core/limits/**", "arch/api/**", "kernel/src/main.rs",
        "kernel/src/boot/**", "kernel/src/entry/riscv64/irq.rs", "kernel/src/entry/riscv64/trap.rs", "kernel/src/smokes/**",
        "kernel/src/entry/*/asm.rs", "kernel/src/tasks/create.rs",
        "arch/*/boot/*.ld", "kernel/linker-common.ld", ".cargo/**", "rust-toolchain.toml", "Makefile",
        "tools/gate/gate_pgroup.sh"]
# The gate's shared helpers: a change there can move any row.
GATE_HELPERS = ["qemu_run", "kq", "kbuild", "a64_kbuild", "a64_kbuild_out", "par",
                "par_ready", "job_disk", "make_disk", "row_disk", "try_disk", "fresh_disk", "ci_marker"]


def git(*args):
    return subprocess.run(["git"] + list(args), cwd=ROOT, capture_output=True,
                          text=True).stdout


def changed(base):
    names = set(git("diff", "--name-only", base).split())
    names |= set(git("ls-files", "-o", "--exclude-standard").split())
    return sorted(names)


def gate_lines(base):
    """New-side line numbers changed in the gate's sources, as lines of azos_tools.gate_text()."""
    paths = azos_tools.gate_sources()
    changes = {rel: set() for rel in paths}
    diff = git("diff", "--no-renames", "-U0", base, "--", *paths)
    rel = None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            rel = line[4:].removeprefix("b/")
        elif rel in changes and (hunk := re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", line)):
            start, n = int(hunk[1]), int(hunk[2] or "1")
            changes[rel].update(range(start, start + max(n, 1)))

    spans = list(azos_tools.gate_line_map())
    unmapped = {rel: edits.copy() for rel, edits in changes.items()}
    out = set()
    for rel, first, last, physical in spans:
        hit = {n for n in changes[rel] if physical <= n <= physical + last - first}
        unmapped[rel] -= hit
        out.update(first + n - physical for n in hit)
    # A new shard or an edit to its section boundaries can change every row
    # it dispatches. A changed load or dispatch in the engine can affect all.
    whole = {rel for rel, edits in unmapped.items() if edits}
    whole.update(git("ls-files", "--others", "--exclude-standard", "--", *paths).splitlines())
    for rel, first, last, _ in spans:
        if rel in whole or azos_tools.GATE_MAIN in whole:
            out.update(range(first, last + 1))
    return out


def specificity(path, globs):
    """Length of the literal prefix of the longest glob that matches `path`
    (0 when none does): a row that names the changed file outranks one that
    only names its directory tree."""
    return max((len(re.split(r"[*?\[]", g, maxsplit=1)[0]) for g in globs if match(path, [g])), default=0)


def match(path, globs):
    if path.startswith("mk/") and path.endswith(".mk"):
        path = "Makefile"  # the Makefile's included files trigger what the Makefile does
    for g in globs:
        if fnmatch.fnmatch(path, g) or (g.endswith("/**") and path.startswith(g[:-2])):
            return True
    return False


def fast_rows():
    text = azos_tools.gate_text()
    m = re.search(r"^FAST_ROWS='\n(.*?)^'", text, re.S | re.M)
    return [l for l in (m.group(1).splitlines() if m else []) if l.strip()]


# Ranks (see the module docstring): every step outranks the ones after it.
SMOKE_RANK, DIRECT_RANK, CORE_RANK = 3 * 10 ** 6, 2 * 10 ** 6, 10 ** 6


def names_file(path, globs):
    """A glob with no wildcard that matches `path`: the row names the file."""
    return any(not re.search(r"[*?\[]", g) and match(path, [g]) for g in globs)


def smoke_rows(paths):
    """Both ISAs' smoke boots, the aarch64 one alone when every path is ARM_FIRST code naming no other ISA."""
    arm_first = paths and all(match(p, ARM_FIRST) and not match(p, CORE) and not re.search(r"riscv|rv64|x86", p) for p in paths)
    return ARM_SMOKES if arm_first else SMOKES


def rank_rows(paths, lines, man, rs, fns, fast):
    """(n1 keys in print order, n2 keys, key -> reason) for a diff."""
    picked, why, rank = [], {}, {}

    def add(key, reason, score):
        if key not in why:
            picked.append(key)
        if score > rank.get(key, -1):
            rank[key], why[key] = score, reason

    for k in smoke_rows(paths):
        add(k, "smoke boot", SMOKE_RANK)
    core = [p for p in paths if match(p, CORE)]
    helper_hit = any(lines & set(range(fns[f][0], fns[f][1] + 1)) for f in GATE_HELPERS if f in fns)
    if core or helper_hit:
        for k in fast:
            add(k, "core change: %s" % (core[0] if core else "gate helper"), CORE_RANK)
    for r in rs:
        tier, deps = man.get(r["key"], ("n2", ""))
        globs = deps.split()
        # Fewer globs, a narrower row: it breaks ties among the direct rows
        # (the 84 ktest rows name every file their hooks gate).
        direct = DIRECT_RANK - len(globs)
        hit = [p for p in paths if match(p, globs)]
        named = [p for p in hit if names_file(p, globs)]
        if named:
            add(r["key"], "names: %s" % named[0], direct)
        elif hit:
            add(r["key"], "deps: %s" % hit[0], max(specificity(p, globs) for p in hit))
        a, b = r["range"]
        if lines and (r["line"] in lines or (a and lines & set(range(a, b + 1)))):
            add(r["key"], "gate row edited", direct)
    n1, n2 = [], []
    for k in picked:
        (n1 if man.get(k, ("n1",))[0] == "n1" or k in SMOKES else n2).append(k)
    n1.sort(key=lambda k: -rank[k])  # stable: gate order within a rank
    return n1, n2, why


def pick_rows(paths, lines, explain):
    man = gate_rows.read_manifest()
    fns = gate_rows.functions(azos_tools.gate_text())
    n1, n2, why = rank_rows(paths, lines, man, gate_rows.rows(), fns, fast_rows())
    cap = int(os.environ.get("GATE_N1_MAX_ROWS", "16"))
    kept, dropped = n1[:cap], n1[cap:]
    if n2:
        sys.stderr.write("rows_for_diff: %d n2 row(s) also map to this diff (make ci): %s\n"
                         % (len(n2), " | ".join(n2)))
    if dropped:
        sys.stderr.write("rows_for_diff: %d n1 row(s) over GATE_N1_MAX_ROWS=%d (make ci): %s\n"
                         % (len(dropped), cap, " | ".join(dropped)))
    for k in kept:
        print("%s\t%s" % (k, why[k]) if explain else k)


SECCOMP_SUITE = "tests/host/seccomp-tests"
SECCOMP_SOURCES = SECCOMP_SUITE + "/src/image_profiles/sources.rs"


def seccomp_dirs(text):
    """The directories of the files the suite scans (its `src!` and `include_str!` entries): it reads them by path, not through a manifest."""
    files = re.findall(r'src!\("([^"]+)"\)', text) + re.findall(r'include_str!\("(?:\.\./)+([^"]+)"\)', text)
    return {os.path.dirname(f) + "/" for f in files if os.path.dirname(f)}


def seccomp_reached(paths, text=None):
    """True when a path is under a scanned directory or under a ring-3 image crate's src (userspace/**/src)."""
    if text is None:
        try:
            text = open(os.path.join(ROOT, SECCOMP_SOURCES), encoding="utf-8").read()
        except OSError:
            text = ""
    dirs = seccomp_dirs(text)
    return any(re.match(r"userspace/.+/src/", p) or any(p.startswith(d) for d in dirs) for p in paths)


def host_suites(paths, graph=None):
    """The host suites (tests/host/*) a change to `paths` reaches."""
    graph = gate_rows.crate_graph() if graph is None else graph
    rev, pulled = {}, {}
    for c, deps in graph.items():
        for dep in deps:
            if dep.startswith("file:"):
                # A file pulled in with `#[path]` or `include!` counts by its
                # directory: the modules it declares (`mod x;`) sit there.
                # A separate table, so that `kernel/x.ld` does not make its
                # reader a dependent of the kernel crate.
                pulled.setdefault(os.path.dirname(dep[5:]) + "/", set()).add(c)
            else:
                rev.setdefault(dep, set()).add(c)
    touched = set()
    for p in paths:
        for d, users in pulled.items():
            if p.startswith(d):
                touched |= users
        c = gate_rows.owning_crate(p)
        if c:
            touched.add(c)
    seen, todo = set(touched), list(touched)
    while todo:
        for up in rev.get(todo.pop(), ()):
            if up not in seen:
                seen.add(up)
                todo.append(up)
    if seccomp_reached(paths):
        seen.add(SECCOMP_SUITE)
    return sorted(c for c in seen if re.fullmatch(r"tests/host/[^/]+", c))


def self_test():
    bad = []

    def expect(what, ok):
        if not ok:
            bad.append(what)

    # Ranking: a smoke file is CORE, so its FAST_ROWS come with it; the row
    # that names the file must still make the cap, after the smoke boots.
    fast = ["fast %d" % i for i in range(20)]
    rs = [dict(key=k, line=0, range=(0, 0)) for k in SMOKES + fast + ["tree", "wide", "named"]]
    man = {k: ("n1", "kernel/**") for k in fast}
    man.update({k: ("n1", "") for k in SMOKES})
    man["tree"] = ("n1", "kernel/src/smokes/**")
    man["named"] = ("n1", "kernel/src/smokes/x.rs crates/core/x/**")
    man["wide"] = ("n1", "kernel/src/smokes/x.rs " + " ".join("crates/w%d/**" % i for i in range(9)))
    man["fast 3"] = ("n1", "kernel/** kernel/src/smokes/x.rs crates/a/**")  # core and direct
    n1, _, why = rank_rows(["kernel/src/smokes/x.rs"], set(), man, rs, {}, fast)
    expect("smoke boots not first: %r" % n1[:2], n1[:2] == SMOKES)
    expect("canary: the row naming the changed smoke file misses the cap of 16: %r" % n1[:16],
           "named" in n1[:16])
    expect("the narrower direct row does not rank first: %r" % n1[2:5], n1[2:5] == ["named", "fast 3", "wide"])
    expect("a core row ranks above a direct one", n1.index("fast 0") > n1.index("wide"))
    expect("a Kconfig beside its code is CORE like config/", match("third_party/ports/Kconfig", CORE) and not match("third_party/ports/README.md", CORE))
    expect("canary: a core row that names the file explains itself as core: %r" % why.get("fast 3"),
           why.get("fast 3") == "names: kernel/src/smokes/x.rs")
    expect("canary: a dir glob counts as naming the file: %r" % n1, n1.index("tree") > n1.index("fast 19"))
    # The aarch64 smoke alone for code above the ports; both for anything the ISAs share or name.
    for diff, want in ((["userspace/services/logd/src/main.rs", "tests/host/x/src/lib.rs"], ARM_SMOKES),
                       (["crates/drivers/virtio/src/lib.rs"], ARM_SMOKES),
                       (["crates/core/sched/src/lib.rs"], SMOKES), (["arch/aarch64/src/mmu/mod.rs"], SMOKES),
                       (["kernel/src/tasks/create.rs"], SMOKES), (["config/arch/Kconfig.isa-x86_64"], SMOKES),
                       (["userspace/services/logd/src/main.rs", "kernel/src/main.rs"], SMOKES),
                       (["tests/host/riscv-tests/src/lib.rs"], SMOKES), (["crates/drivers/x86-hpet/src/lib.rs"], SMOKES),
                       (["Makefile"], SMOKES), ([], SMOKES)):
        expect("canary: smoke set of %r is %r, not %r" % (diff, smoke_rows(diff), want), smoke_rows(diff) == want)
    n1, _, _ = rank_rows(["userspace/services/logd/src/main.rs"], set(), man, rs, {}, fast)
    expect("canary: an arm-first change still runs the riscv smoke: %r" % n1[:2],
           n1[:1] == ARM_SMOKES and SMOKES[0] not in n1)
    # On the real manifest: every n1 row that names a smoke file makes the
    # cap when there is room for it.
    gman = gate_rows.read_manifest()
    grs = gate_rows.rows()
    fns = gate_rows.functions(azos_tools.gate_text())
    f = "kernel/src/smokes/drivers.rs"
    n1, _, _ = rank_rows([f], set(), gman, grs, fns, fast_rows())
    want = [r["key"] for r in grs if gman.get(r["key"], ("n2",))[0] == "n1"
            and names_file(f, gman[r["key"]][1].split())]
    expect("no n1 row names %s" % f, want)
    expect("canary: a row naming %s is past the cap: %r" % (f, [k for k in want if k not in n1[:16]]),
           all(k in n1[:16] for k in want))

    # Suites: an edge only `workspace = true` gives, and a module beside a
    # file a suite pulls in with `#[path]`.
    graph = gate_rows.crate_graph()
    expect("canary: crates/core/syscall -> crates/core/limits (workspace = true) lost",
           "crates/core/limits" in graph.get("crates/core/syscall", ()))
    expect("canary: crates/core/sync -> crates/core/limits/core (a renamed path dependency) lost",
           "crates/core/limits/core" in graph.get("crates/core/sync", ()))
    # arch-api-tests reaches crates/core/limits only through `azos_limits =
    # { workspace = true }`, its own and arch/api's.
    lim = "crates/core/limits/src/lib.rs"
    expect("canary: %s does not reach arch-api-tests through a workspace dep" % lim,
           "tests/host/arch-api-tests" in host_suites([lim]))
    toy = {"tests/host/zz-tests": {"file:crates/core/sched/src/scheduler/wake.rs"},
           "tests/host/ld-tests": {"file:arch/x86_64/boot/linker-x86_64-limine.ld"},
           "kernel": {"crates/core/limits"}}
    expect("canary: a module beside an included file reaches no suite",
           host_suites(["crates/core/sched/src/scheduler/wake/preempt.rs"], toy) == ["tests/host/zz-tests"])
    expect("canary: the reader of kernel/x.ld depends on the kernel crate",
           host_suites([lim], toy) == [])
    expect("canary: a path outside every crate reaches a suite",
           host_suites(["Documentation/building.md"], toy) == [])
    src = 'src!("crates/drivers/ina219/src/chip.rs"), include_str!("../../../../crates/x/src/y.rs")'
    expect("canary: a ring-3 image crate src does not reach seccomp-tests",
           seccomp_reached(["userspace/services/tracectl/src/capture.rs"], "")
           and "tests/host/seccomp-tests" in host_suites(["userspace/services/tracectl/src/capture.rs"], toy))
    expect("canary: a directory sources.rs names is not scanned", seccomp_reached(["crates/drivers/ina219/src/other.rs"], src)
           and seccomp_reached(["crates/x/src/z.rs"], src))
    expect("canary: an unrelated crate reaches seccomp-tests", not seccomp_reached(["crates/fs/azfs/src/lib.rs"], src))
    for b in bad:
        print("rows_for_diff self-test: FAIL " + b)
    if not bad:
        print("rows_for_diff self-test: ok (ranking, %d rows naming %s, suite graph)" % (len(want), f))
    return 1 if bad else 0


def main(argv):
    if "--self-test" in argv:
        return self_test()
    base = "HEAD"
    files = None
    if "--base" in argv:
        base = argv[argv.index("--base") + 1]
    if "--files" in argv:
        i = argv.index("--files") + 1
        files = []
        while i < len(argv) and not argv[i].startswith("--"):
            files.append(argv[i])
            i += 1
    paths = files if files is not None else changed(base)
    lines = set() if files is not None else gate_lines(base)
    if files is not None and any(azos_tools.is_gate_source(f) for f in files):
        for rel, first, last, _ in azos_tools.gate_line_map():
            if rel in files or azos_tools.GATE_MAIN in files:
                lines.update(range(first, last + 1))
    if "--host" in argv:
        for s in host_suites(paths):
            print(s)
    else:
        pick_rows(paths, lines, "--explain" in argv)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
