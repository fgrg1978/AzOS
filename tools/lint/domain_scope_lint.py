#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Domain scope lint: a domain-restricted family exists only in its domains.

tools/lint/domain_scope.tsv lists families of options (a glob over symbol
names), a mode and the domains each may exist in. The lint takes the
availability analysis of tools/build/gen_domain_matrix.py
(Documentation/domain-matrix.md) and fails on:

    only     a symbol AVAILABLE in a domain outside the family's list (strict:
             the feature exists only there)
    default  a symbol ON BY DEFAULT outside the list, or NOT AVAILABLE in some
             domain (a driver stays selectable by hand everywhere; the robot
             turns it on)
    common   a symbol NOT AVAILABLE in some domain (a shared mechanism)

It reports every violation; an `only` option that is unavailable only because
another violating option of the family is (it depends on it) is marked `via`,
and the others are the roots to fix.

    python3 tools/lint/domain_scope_lint.py             lint the tree
    python3 tools/lint/domain_scope_lint.py --family F  lint one family of the data file
    python3 tools/lint/domain_scope_lint.py --self-test canaries on a synthetic tree
"""

import fnmatch
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import gen_domain_matrix as gdm  # noqa: E402

ROOT = azos_tools.ROOT
DATA = "tools/lint/domain_scope.tsv"


MODES = ("only", "default", "common")


def load_families(path):
    """[(family, mode, glob, set of domains, reason)] from the data file."""
    out = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if not line.strip() or line.startswith("#"):
                continue
            cols = line.rstrip("\n").split("\t")
            if len(cols) != 5 or not all(c.strip() for c in cols) or cols[1] not in MODES:
                raise SystemExit(f"domain_scope_lint: {path}:{n}: want family, mode ({'/'.join(MODES)}), "
                                 "glob, domains, reason, tab-separated")
            out.append((cols[0], cols[1], cols[2], {d for d in cols[3].split(",")}, cols[4]))
    return out


def lint(root, data, only=None):
    """(violations, notes, domains). A violation is (family, symbol, domain,
    what, root). `what` is `available` (mode only: the symbol can be enabled
    outside its domains), `default-on` (mode default: it is on by default
    outside them) or `unavailable` (mode common: it cannot be enabled in a
    domain). For `available`, root is True when the symbol is available there
    on its own and False when it needs another violating symbol of the family."""
    from kconfiglib import BOOL, TRISTATE

    fams = [f for f in load_families(data) if only is None or f[0] == only]
    domains, rows, kconf, per = gdm.analyse(root)
    names = [d[0] for d in domains]
    on = {(it.name, d) for _, _, it, _, cells, _ in rows for d, (a, v) in cells.items()
          if a and v not in ("n", "") and getattr(it, "name", None)}
    notes = []
    for fam, mode, glob, allowed, _ in fams:
        for d in allowed - set(names):
            notes.append(f"{fam} {glob}: unknown domain {d}")
    members = {}  # symbol -> (family, mode, allowed)
    for fam, mode, glob, allowed, _ in fams:
        hits = [s for s in kconf.unique_defined_syms if fnmatch.fnmatchcase(s.name, glob)]
        if not hits:
            notes.append(f"{fam} {glob}: matches no symbol")
        for s in hits:
            members.setdefault(s, (fam, mode, allowed))
    cwd = os.getcwd()
    os.chdir(root)
    try:
        out = []
        viol = {}  # domain -> [symbol] of mode only available outside its domains
        for dname, _, _ in domains:
            poss, ev = per[dname][2:]
            for s, (fam, mode, allowed) in members.items():
                avail = gdm.sym_available(s, poss, ev)
                if mode == "only" and dname not in allowed and avail:
                    viol.setdefault(dname, []).append(s)
                elif mode == "default" and dname not in allowed and (s.name, dname) in on:
                    out.append((fam, s.name, dname, "default-on", True))
                elif mode in ("default", "common") and not avail:
                    out.append((fam, s.name, dname, "unavailable", True))
        presets = {d[0]: d[1] for d in domains}
        for dname, syms in sorted(viol.items()):
            fixed, _ = gdm.domain_fixed(kconf, presets[dname])
            bools = [s for s in syms if s.type in (BOOL, TRISTATE)]
            for s in syms:
                pins = dict(fixed)
                pins.update({o.name: gdm.N for o in bools if o is not s})
                poss, ev = gdm.solve(kconf, pins)
                out.append((members[s][0], s.name, dname, "available", gdm.sym_available(s, poss, ev)))
    finally:
        os.chdir(cwd)
    out.sort()
    return out, notes, names, on


def report(violations, notes, names, on, say=print):
    for n in notes:
        say(f"note: {n}")
    if not violations:
        say("domain_scope_lint: ok")
        return 0
    by = {}
    for fam, sym, dom, what, rootc in violations:
        by.setdefault((fam, sym, what, rootc), []).append(dom)
    say(f"domain_scope_lint: {len(violations)} violation(s) in {len(by)} symbol(s)")
    for (fam, sym, what, rootc), doms in sorted(by.items()):
        shown = "all other domains" if len(doms) == len(names) - 1 else ", ".join(doms)
        if what == "available":
            ons = sorted(d for d in doms if (sym, d) in on)
            extra = f"; on by default in {', '.join(ons)}" if ons else ""
            say(f"  {fam}: {sym} available in {shown} [{'root' if rootc else 'via'}]{extra}")
        elif what == "default-on":
            say(f"  {fam}: {sym} on by default in {shown}")
        else:
            say(f"  {fam}: {sym} not available in {shown}")
    return 1


def self_test():
    bad = []
    with tempfile.TemporaryDirectory() as d:
        ingress = "config ESTOP_INGRESS\n\tbool \"Ingress\"\n\tdepends on ESTOP\n"
        with open(os.path.join(d, "Kconfig"), "w") as f:
            f.write(gdm.SELF_KCONFIG + ingress)
        data = os.path.join(d, "scope.tsv")

        def run(rows, kconfig=None):
            if kconfig is not None:
                with open(os.path.join(d, "Kconfig"), "w") as f:
                    f.write(kconfig)
            with open(data, "w") as f:
                f.write("".join("\t".join(r) + "\n" for r in rows))
            return lint(d, data)

        v, *_ = run([("estop", "only", "ESTOP*", "robot", "t")])
        if v:
            bad.append(f"a scoped family reported {v}")
        leaky = gdm.SELF_KCONFIG.replace("\tdepends on USE_ROBOT\n\tdefault y", "\tdefault y") + ingress
        v, *_ = run([("estop", "only", "ESTOP*", "robot", "t")], leaky)
        got = {(s, dom): r for _, s, dom, w, r in v if w == "available"}
        if ("ESTOP", "generic") not in got or ("ESTOP", "server") not in got:
            bad.append(f"a family option available outside its domain passed: {sorted(got)}")
        if ("ESTOP", "robot") in got:
            bad.append("the allowed domain was reported")
        if got.get(("ESTOP", "generic")) is not True or got.get(("ESTOP_INGRESS", "generic")) is not False:
            bad.append(f"root / via marks wrong: {got}")
        v, *_ = run([("estop", "only", "ESTOP*", "robot,server", "t")], leaky)
        if any(dom == "server" for _, _, dom, _, _ in v):
            bad.append("a second allowed domain was reported")
        # mode default: available everywhere, on by default only in the listed domains
        v, *_ = run([("drv", "default", "ROBOT_ON", "robot", "t")], gdm.SELF_KCONFIG)
        if v:
            bad.append(f"a default only in its domain reported {v}")
        v, *_ = run([("drv", "default", "ROBOT_ON", "server", "t")])
        if not any(w == "default-on" and dom == "robot" for _, _, dom, w, _ in v):
            bad.append("a default-on outside the listed domains passed")
        # mode common: available in every domain
        v, *_ = run([("core", "common", "COMMON", "robot", "t")])
        if v:
            bad.append(f"a common option reported {v}")
        v, *_ = run([("core", "common", "ESTOP", "robot", "t")])
        if not any(w == "unavailable" and dom == "generic" for _, _, dom, w, _ in v):
            bad.append("a common option unavailable in a domain passed")
        _, notes, *_ = run([("estop", "only", "NOSUCH*", "robot", "t")])
        if not any("matches no symbol" in n for n in notes):
            bad.append("an empty glob was not noted")
    for b in bad:
        print("domain_scope_lint self-test FAIL:", b)
    if not bad:
        print("domain_scope_lint self-test ok")
    return 1 if bad else 0


def main():
    if "--self-test" in sys.argv[1:]:
        return self_test()
    only = None
    if "--family" in sys.argv:
        only = sys.argv[sys.argv.index("--family") + 1]
    v, notes, names, on = lint(ROOT, os.path.join(ROOT, DATA), only)
    return report(v, notes, names, on)


if __name__ == "__main__":
    sys.exit(main())
