#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""A gate pattern for a passing ktest line ends in `$`.

`^ok [0-9]+ - name` also matches `ok 7 - name # SKIP why`: a test that did not run counts as
one that passed. The pattern for a named passing test is anchored (`...name$`) so the skip line
cannot satisfy it. A row that expects the skip names its whole reason, anchored too (`...name # SKIP why$`).

  ok_anchor_lint.py            every source of the gate
  ok_anchor_lint.py --self-test
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parent.parent / "lib"))
import azos_tools  # noqa: E402

SEP = r"(?: |\\s[+*]?|\[\[:space:\]\][+*]?)"
OK_LINE = re.compile(
    r"(?<!not )\^ok" + SEP + r"(?:\[0-9\]\+|\\d\+|\[0-9\]\*)" + SEP + "-" + SEP + r"([A-Za-z0-9_]+)"
    r"(?![A-Za-z0-9_$]|\[\[:space:\]\]\*\$| # SKIP [^$'\\]+\$)")


def unanchored(text):
    """(line number, name) of each passing-test pattern without its `$`."""
    return [(n, m.group(1)) for n, line in enumerate(text.splitlines(), 1) if not line.lstrip().startswith("#")
            for m in OK_LINE.finditer(line)]


def findings(root):
    sources = [azos_tools.GATE_TEMPLATE, *azos_tools.gate_pieces(root), *(p for p in azos_tools.gate_sources(root)
                                                                           if p != azos_tools.GATE_MAIN)]
    for path in sources:
        for number, name in unanchored((Path(root) / path).read_text()):
            yield f"{path}:{number}: `^ok N - {name}` is not anchored with `$`: a `# SKIP` line satisfies it"


def self_test():
    bad = ['want="^ok [0-9]+ - a_test"', "grep -E '^ok [0-9]+ - a_test # x'", r"grep -E '^ok\s+\d+ - a_test'",
           "x=$'^ok [0-9]+ - one$\\n^ok [0-9]+ - two'",
           "want='^ok [0-9]+ - a_test # SKIP why'"]
    good = ["want='^ok [0-9]+ - a_test$'", "grep -E '^ok [0-9]+ - a_test[[:space:]]*$'",
            "want=$'^ok [0-9]+ - a_test # SKIP the rule is off$\\n^ok [0-9]+ - two$'",
            "want='^not ok [0-9]+ - a_test # reason'", "# '^ok [0-9]+ - a_test'", "grep -c '^ok '"]
    errs = [f"missed: {s}" for s in bad if not unanchored(s)]
    errs += [f"false positive: {s}" for s in good if unanchored(s)]
    if unanchored(bad[3]) != [(1, "two")]:
        errs.append("a list of anchored and unanchored lines reports the wrong one")
    return errs


def main(argv):
    if argv == ["--self-test"]:
        errs = self_test()
        print("\n".join(errs) if errs else "ok_anchor_lint self-test ok")
        return 1 if errs else 0
    found = list(findings(azos_tools.ROOT))
    print("\n".join(found))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
