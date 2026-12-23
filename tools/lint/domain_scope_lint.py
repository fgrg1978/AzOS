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
    default  a symbol ON BY DEFAULT outside the list, OFF BY DEFAULT inside
             the list, or NOT AVAILABLE in some domain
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
import domain_constraints  # noqa: E402
import domain_scope_defaults  # noqa: E402
import domain_scope_limits  # noqa: E402
import domain_scope_safety  # noqa: E402
import gen_domain_matrix as gdm  # noqa: E402

ROOT = azos_tools.ROOT
DATA = "tools/lint/domain_scope.tsv"


MODES = ("only", "default", "common", "optin")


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
            if (cols[1] == "optin") != (cols[3] == "-"):
                raise SystemExit(f"domain_scope_lint: {path}:{n}: an optin row has `-` as its domains and no other row does")
            out.append((cols[0], cols[1], cols[2], {d for d in cols[3].split(",")}, cols[4]))
    return out


def lint(root, data, only=None, check_tree=False):
    """Return violations, notes, domains, enabled defaults and limits errors.

    A violation is (family, symbol, domain,
    what, root). `what` is `available` (mode only: the symbol can be enabled
    outside its domains), `default-on` (mode default: it is on by default
    outside them), `default-off` (mode default: expected on), or `unavailable`
    (mode common or default: it cannot be enabled in a domain).
    For `available`, root is True when the symbol is available there
    on its own and False when it needs another violating symbol of the family."""
    from kconfiglib import BOOL, TRISTATE

    every = load_families(data)
    optin = [(f[0], f[2].split(",")) for f in every if f[1] == "optin"]
    fams = [f for f in every if f[1] != "optin" and (only is None or f[0] == only)]
    domains, _, kconf, per = gdm.analyse(root)
    names = [d[0] for d in domains]
    on = {(s.name, d) for d in names for s in kconf.unique_defined_syms
          if per[d][1][id(s)] in ("y", "m")}
    notes = []
    for fam, mode, glob, allowed, _ in fams:
        for d in sorted(allowed - set(names)):
            message = f"{fam} {glob}: unknown domain {d}"
            if mode == "default":
                raise SystemExit(message)
            notes.append(message)
    members = {}  # symbol -> (family, mode, allowed)
    for fam, mode, glob, allowed, _ in fams:
        hits = [s for s in kconf.unique_defined_syms if fnmatch.fnmatchcase(s.name, glob)]
        if mode == "default" and (not hits or any(s.orig_type not in (BOOL, TRISTATE) for s in hits)):
            raise SystemExit(f"{fam} {glob}: default family must match bool or tristate symbols")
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
                elif mode == "default" and dname in allowed and (s.name, dname) not in on:
                    out.append((fam, s.name, dname, "default-off", True))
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
    errors = []
    if check_tree:
        errors += [f"limits: {e}" for e in domain_scope_limits.lint(
            kconf, domain_scope_limits.load_axes(), domain_scope_limits.load_debt())]
        vocab, rows = domain_constraints.load()
        values = {d: {s.name: per[d][1][id(s)] for s in kconf.unique_defined_syms} for d in names}
        errors += [f"constraints: {e}" for e in domain_constraints.lint(names, values, vocab, rows)]
        table, boards = domain_constraints.load_ptprot()
        pt = domain_constraints.pt_inputs(kconf, domains, gdm.config_values)
        errors += [f"constraints: {e}" for e in domain_constraints.lint_ptprot(names, pt, table)]
        errors += [f"constraints: {e}" for e in domain_constraints.lint_boards(kconf, boards)]
        errors += [f"constraints: {e}" for e in domain_constraints.lint_pool(
            pt, domain_scope_limits.load_scale(), domain_constraints.load_ptram(domain_scope_limits.load_scale()))]
        errors += [f"scale: {e}" for e in domain_scope_limits.lint_scale(kconf, domain_scope_limits.load_scale())]
        errors += [f"defaults: {e}" for e in domain_scope_defaults.lint_allow_list(
            kconf, domain_scope_defaults.load_debt())]
        errors += [f"safety: {e}" for e in domain_scope_safety.lint(kconf, domain_scope_safety.load())]
        dead = domain_scope_defaults.default_dead(kconf, kconf.syms["ARCH_RISCV64"].choice, [d[1] for d in domains])
        errors += [f"dead: {e}" for e in domain_scope_defaults.lint_dead(dead, optin)]
    return out, notes, names, on, errors


def report(violations, notes, names, on, say=print, errors=()):
    for n in notes:
        say(f"note: {n}")
    if not violations:
        if errors:
            say(f"domain_scope_lint: {len(errors)} error(s)")
        else:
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
        elif what == "default-off":
            say(f"  {fam}: {sym} off by default in {shown}")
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
        if not any(w == "default-off" and dom == "server" for _, _, dom, w, _ in v):
            bad.append("a default-off inside the listed domains passed")
        hidden = gdm.SELF_KCONFIG + '\nconfig HIDDEN\n\tdef_bool USE_ROBOT\n'
        v, *_ = run([("drv", "default", "HIDDEN", "robot", "t")], hidden)
        if not any(w == "unavailable" and dom == "server" for _, _, dom, w, _ in v):
            bad.append("a default family unavailable outside its domain passed")
        if any(dom == "robot" for _, _, dom, _, _ in v):
            bad.append("a hidden symbol on by default in its domain failed")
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
        bad.extend(domain_scope_limits.self_test())
        bad.extend(domain_scope_defaults.self_test())
        bad.extend(domain_scope_safety.self_test())
        bad.extend(domain_constraints.self_test())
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
    v, notes, names, on, errors = lint(ROOT, os.path.join(ROOT, DATA), only, check_tree=only is None)
    status = report(v, notes, names, on, errors=errors)
    for error in errors:
        print(error)
    return status or int(bool(errors))


if __name__ == "__main__":
    sys.exit(main())
