#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""A crate with no unsafe forbids it: #![forbid(unsafe_code)] on every crate root.

The crates are those of tools/lint/unsafe_budget.py (the same file walk: tests, target/ and
third_party/ excluded). tools/lint/forbid_unsafe.tsv lists the crates that have no unsafe and no
forbid today. A crate outside the list with no unsafe and no forbid fails, so a new crate starts
with the attribute. A listed crate that now forbids, or gained unsafe, or is gone, fails until
--update drops it: the list only goes down. The guardian of a component adds the attribute to its
listed crates when it works there. The count of unsafe is unsafe_budget.py's.

  forbid_unsafe_lint.py              check the tree against the list (the gate row)
  forbid_unsafe_lint.py --update     rewrite the list from the tree
  forbid_unsafe_lint.py --self-test  the tool's own canaries, on fixtures
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import unsafe_budget  # noqa: E402

ROOT = azos_tools.ROOT
BASELINE = "tools/lint/forbid_unsafe.tsv"


def bare_crates(root):
    """The crates with no unsafe and no #![forbid(unsafe_code)] on a root."""
    total = {}
    for rel, (counts, _) in unsafe_budget.file_counts(root).items():
        name = unsafe_budget.crate_of(root, rel)
        total[name] = total.get(name, 0) + sum(counts.values())
    return sorted(c for c, n in total.items() if n == 0 and not unsafe_budget.forbids_unsafe(root, c))


def load_baseline(root):
    with open(os.path.join(root, BASELINE), encoding="utf-8") as fh:
        return sorted(l.strip() for l in fh if l.strip() and not l.startswith("#"))


def write_baseline(root, crates):
    path = os.path.join(root, BASELINE)
    with open(path, encoding="utf-8") as fh:
        header = [l for l in fh if l.startswith("#")]
    with open(path, "w", encoding="utf-8") as fh:
        fh.writelines(header + [c + "\n" for c in crates])


def compare(cur, base):
    fails = ["%s: no unsafe and no #![forbid(unsafe_code)] on its crate roots; add the attribute" % c
             for c in cur if c not in base]
    fails += ["%s: forbids unsafe, has unsafe now, or is gone; forbid_unsafe_lint.py --update drops it" % c
              for c in base if c not in cur]
    return fails


def self_test():
    bad = []

    def eq(name, got, want):
        if got != want:
            bad.append("%s: got %r, want %r" % (name, got, want))

    eq("a new crate without the attribute fails", len(compare(["a", "b"], ["a"])), 1)
    eq("a listed crate passes", compare(["a"], ["a"]), [])
    eq("a crate that forbids now asks for --update", len(compare([], ["a"])), 1)
    with tempfile.TemporaryDirectory() as d:
        def put(rel, text):
            p = os.path.join(d, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as fh:
                fh.write(text)
        for name, text in (("plain", "pub fn a() {}\n"), ("forbids", "#![forbid(unsafe_code)]\npub fn a() {}\n"),
                           ("unsafe_user", "pub fn a() { unsafe { b() } }\n")):
            put("crates/%s/Cargo.toml" % name, "")
            put("crates/%s/src/lib.rs" % name, text)
        os.system("git init -q %s && git -C %s add -A" % (d, d))
        eq("canary: only the crate with neither is found", bare_crates(d), ["crates/plain"])
        put("crates/forbids/src/lib.rs", "pub fn a() {}\n")
        os.system("git -C %s add -A" % d)
        eq("canary: a lost forbid is found", bare_crates(d), ["crates/forbids", "crates/plain"])
        os.makedirs(os.path.join(d, "tools/lint"))
        with open(os.path.join(d, BASELINE), "w") as fh:
            fh.write("# SPDX\n")
        write_baseline(d, ["crates/plain"])
        eq("baseline round trip", load_baseline(d), ["crates/plain"])
    for b in bad:
        print("forbid_unsafe self-test FAIL: " + b)
    if not bad:
        print("forbid_unsafe self-test: ok")
    return 1 if bad else 0


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    cur = bare_crates(ROOT)
    if argv == ["--update"]:
        write_baseline(ROOT, cur)
        print("forbid_unsafe: %d crates listed" % len(cur))
        return 0
    if argv:
        print(__doc__)
        return 2
    fails = compare(cur, load_baseline(ROOT))
    for f in fails:
        print("FAIL: " + f)
    if not fails:
        print("forbid_unsafe ok: %d crates still without the attribute, none new" % len(cur))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
