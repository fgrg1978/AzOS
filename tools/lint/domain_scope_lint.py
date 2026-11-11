#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Domain scope lint: a domain-restricted family exists only in its domains.

tools/lint/domain_scope.tsv lists families of options (a glob over symbol
names) and the domains each may exist in. The lint takes the availability
analysis of tools/build/gen_domain_matrix.py (Documentation/domain-matrix.md)
and fails when a symbol of a family is AVAILABLE in a domain outside the
family's list. It reports every violation; an option that is unavailable only
because another violating option of the family is (it depends on it) is marked
`via`, and the others are the roots to fix.

    python3 tools/lint/domain_scope_lint.py             lint the tree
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


def load_families(path):
    """[(family, glob, set of domains, reason)] from the data file."""
    out = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if not line.strip() or line.startswith("#"):
                continue
            cols = line.rstrip("\n").split("\t")
            if len(cols) != 4 or not all(c.strip() for c in cols):
                raise SystemExit(f"domain_scope_lint: {path}:{n}: want 4 tab-separated columns")
            out.append((cols[0], cols[1], {d for d in cols[2].split(",")}, cols[3]))
    return out


def lint(root, data):
    """(violations, notes, domains). A violation is (family, symbol, domain,
    default value, root): root is True when the symbol is available there on
    its own, False when it needs another violating symbol of the family."""
    from kconfiglib import BOOL, TRISTATE

    fams = load_families(data)
    domains, _, kconf, per = gdm.analyse(root)
    names = [d[0] for d in domains]
    notes = []
    for fam, glob, allowed, _ in fams:
        for d in allowed - set(names):
            notes.append(f"{fam} {glob}: unknown domain {d}")
    members = {}  # symbol -> (family, allowed)
    for fam, glob, allowed, _ in fams:
        hits = [s for s in kconf.unique_defined_syms if fnmatch.fnmatchcase(s.name, glob)]
        if not hits:
            notes.append(f"{fam} {glob}: matches no symbol")
        for s in hits:
            members.setdefault(s, (fam, allowed))
    cwd = os.getcwd()
    os.chdir(root)
    try:
        viol = {}  # (symbol, domain) -> True
        for dname, _, _ in domains:
            poss, ev = per[dname][2:]
            for s, (fam, allowed) in members.items():
                if dname not in allowed and gdm.sym_available(s, poss, ev):
                    viol[(s, dname)] = True
        out = []
        by_dom = {}
        for (s, dname) in viol:
            by_dom.setdefault(dname, []).append(s)
        presets = {d[0]: d[1] for d in domains}
        for dname, syms in sorted(by_dom.items()):
            fixed, _ = gdm.domain_fixed(kconf, presets[dname])
            bools = [s for s in syms if s.type in (BOOL, TRISTATE)]
            for s in syms:
                pins = dict(fixed)
                pins.update({o.name: gdm.N for o in bools if o is not s})
                poss, ev = gdm.solve(kconf, pins)
                root_cause = gdm.sym_available(s, poss, ev)
                out.append((members[s][0], s.name, dname, root_cause))
    finally:
        os.chdir(cwd)
    out.sort()
    return out, notes, names


def default_on(root):
    """{(symbol name, domain)} for options whose default is on in a domain."""
    domains, rows, _, _ = gdm.analyse(root)
    on = set()
    for _, _, it, _, cells, _ in rows:
        for d, (a, v) in cells.items():
            if a and v not in ("n", "") and getattr(it, "name", None):
                on.add((it.name, d))
    return on


def report(violations, notes, names, on, say=print):
    for n in notes:
        say(f"note: {n}")
    if not violations:
        say("domain_scope_lint: ok")
        return 0
    by = {}
    for fam, sym, dom, rootc in violations:
        by.setdefault((fam, sym, rootc), []).append(dom)
    say(f"domain_scope_lint: {len(violations)} violation(s) in {len(by)} symbol(s)")
    for (fam, sym, rootc), doms in sorted(by.items()):
        shown = "all other domains" if len(doms) == len(names) - 1 else ", ".join(doms)
        ons = sorted(d for d in doms if (sym, d) in on)
        extra = f"; on by default in {', '.join(ons)}" if ons else ""
        say(f"  {fam}: {sym} available in {shown} [{'root' if rootc else 'via'}]{extra}")
    return 1


def self_test():
    bad = []
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "Kconfig"), "w") as f:
            f.write(gdm.SELF_KCONFIG + "config ESTOP_INGRESS\n\tbool \"Ingress\"\n\tdepends on ESTOP\n")
        data = os.path.join(d, "scope.tsv")
        with open(data, "w") as f:
            f.write("estop\tESTOP*\trobot\tt\n")
        v, notes, names = lint(d, data)
        if v:
            bad.append(f"a scoped family reported {v}")
        with open(os.path.join(d, "Kconfig"), "w") as f:
            f.write(gdm.SELF_KCONFIG.replace("\tdepends on USE_ROBOT\n\tdefault y",
                                             "\tdefault y")
                    + "config ESTOP_INGRESS\n\tbool \"Ingress\"\n\tdepends on ESTOP\n")
        v, notes, names = lint(d, data)
        got = {(s, dom): r for _, s, dom, r in v}
        if ("ESTOP", "generic") not in got or ("ESTOP", "server") not in got:
            bad.append(f"a family option available outside its domain passed: {sorted(got)}")
        if ("ESTOP", "robot") in got:
            bad.append("the allowed domain was reported")
        if got.get(("ESTOP", "generic")) is not True or got.get(("ESTOP_INGRESS", "generic")) is not False:
            bad.append(f"root / via marks wrong: {got}")
        with open(data, "w") as f:
            f.write("estop\tNOSUCH*\trobot\tt\n")
        _, notes, _ = lint(d, data)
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
    v, notes, names = lint(ROOT, os.path.join(ROOT, DATA))
    return report(v, notes, names, default_on(ROOT))


if __name__ == "__main__":
    sys.exit(main())
