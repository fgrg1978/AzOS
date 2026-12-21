#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Land-time hint: a branch that touches config/**/Kconfig* may leave generated docs stale.

  config_doc_hint.py [--base REV]   the diff REV...HEAD (default main); when it touches a
                                    Kconfig file under config/, run the --check of every
                                    generator and name the stale docs, their regenerate
                                    command and the guardian MAINTAINERS.tsv gives each; exit 1
                                    when one is stale
  config_doc_hint.py --self-test    canaries on a fixture
"""

import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "../.."))
sys.path.insert(0, os.path.join(HERE, "../lint"))
import maintainers_lint  # noqa: E402

TRIGGER = re.compile(r"^config/(.*/)?Kconfig[^/]*$")
GENERATORS = [
    ("tools/build/gen_domain_matrix.py", "Documentation/domain-matrix.md"),
    ("tools/build/gen_feature_matrix.py", "Documentation/os-feature-matrix.md"),
    ("tools/build/gen_config_index.py", "Documentation/config.md"),
]


def triggered(paths):
    return [p for p in paths if TRIGGER.match(p)]


def changed(root, base):
    out = subprocess.run(["git", "-C", root, "diff", "--name-only", base + "...HEAD"],
                         check=True, capture_output=True, text=True).stdout
    return out.split()


def run_check(root, gen):
    return subprocess.run([sys.executable, os.path.join(root, gen), "--check"], cwd=root,
                          capture_output=True).returncode


def owners(root, docs):
    rules = maintainers_lint.read_table(os.path.join(root, maintainers_lint.TABLE))
    return maintainers_lint.judge(docs, rules)[2]


def report(root, paths, run=run_check):
    hit = triggered(paths)
    if not hit:
        return 0, []
    stale = [(gen, doc) for gen, doc in GENERATORS if run(root, gen) != 0]
    own = owners(root, [d for _, d in stale])
    lines = ["config_doc_hint: %s changed" % ", ".join(hit)]
    for gen, doc in stale:
        lines.append("  stale %s (owner %s): python3 %s" % (doc, own.get(doc, "orphan"), gen))
    return (1 if stale else 0), lines


def self_test():
    bad = []

    def expect(what, ok):
        if not ok:
            bad.append(what)
    expect("canary: a config Kconfig is not seen", triggered(["config/a/Kconfig.x"]) == ["config/a/Kconfig.x"])
    expect("canary: config/Kconfig is not seen", triggered(["config/Kconfig"]) == ["config/Kconfig"])
    expect("canary: an unrelated path triggers",
           not triggered(["kernel/src/main.rs", "config/a/defconfig", "Documentation/Kconfig.md"]))
    expect("no trigger runs no generator", report(ROOT, ["a.rs"], lambda r, g: 1) == (0, []))
    rc, lines = report(ROOT, ["config/x/Kconfig"], lambda r, g: 1 if "domain" in g else 0)
    expect("canary: a stale doc exits 0", rc == 1)
    expect("owner named %r" % lines, any("domain-matrix.md (owner domains)" in ln for ln in lines))
    expect("canary: a fresh doc is listed", not any("config.md" in ln for ln in lines))
    expect("canary: all fresh exits 1", report(ROOT, ["config/x/Kconfig"], lambda r, g: 0)[0] == 0)
    for b in bad:
        print("config_doc_hint self-test: FAIL " + b)
    if not bad:
        print("config_doc_hint self-test: ok")
    return 1 if bad else 0


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    base = argv[argv.index("--base") + 1] if "--base" in argv else "main"
    rc, lines = report(ROOT, changed(ROOT, base))
    print("\n".join(lines))
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
