#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Judge the topology suite's run with the neverallow rules switched off (feature `neverallow-canary`).

    neverallow_pins.py < OUTPUT-OF-THE-RUN

Nothing lists the tests here. The rules are read from crates/core/topology/src/neverallow.rs and what
each test expects from its source in tests/host/topology-tests/src. Exit 0 only when

  * every rule has a failed test that expects a refusal by that rule, by its id: directly, through a
    function of the test's file or through a constant of it. An id in a plain list is not such a test;
  * every failed test is one that asks the rules;
  * the run reached its end: it counts as many failures as it names.

A test that expects several rules stops at its first failed assertion, so for the later ones this shows
that they are tested there and not that their own assertion fails.
"""
import os
import re
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../..")
RULES = "crates/core/topology/src/neverallow.rs"
TESTS = "tests/host/topology-tests/src"
EXPECTED = re.compile(r'(?:\bid == |\brule\(|\bSome\(|\.id,\s*)"([a-z0-9-]+)"')
ASKS = re.compile(r"\bneverallow::|\bRULES\b|\bNeverallowRefusal\b|\bAdmissionError::Neverallow\b")
FAILED = re.compile(r"^test ([A-Za-z0-9_:]+) \.\.\. FAILED$", re.M)
RESULT = re.compile(r"^test result: FAILED\. \d+ passed; (\d+) failed", re.M)


def rule_ids(source):
    ids = re.findall(r'^    Rule \{\n\s+id: "([a-z0-9-]+)",', source, re.M)
    if not ids or len(ids) != len(re.findall(r"^\s+id: ", source, re.M)):
        raise SystemExit(f"neverallow pins: the rules of {RULES} are not written as this tool reads them")
    return ids


def functions(source):
    """{name: (is a test, text)} of the functions at the left margin, without comment lines."""
    found, test, name, text = {}, False, None, []
    for line in source.splitlines():
        if line.lstrip().startswith("//"):
            continue
        head = re.match(r"(?:pub(?:\([a-z]+\))? )?(?:const )?fn (\w+)", line)
        if name is None and head:
            name, text = head.group(1), []
        if name is None:
            test = line == "#[test]" or (test and line.startswith("#["))
            continue
        text.append(line)
        if line == "}" or (len(text) == 1 and line.endswith("}")):
            found[name] = (test, "\n".join(text))
            name, test = None, False
    return found


def tests_of(module, source):
    """{module::test: its text and that of the functions it calls, the file's string constants written out}."""
    fns = functions(source)
    constants = dict(re.findall(r'^const (\w+): &str = ("[^"]*");', source, re.M))

    def reached(name, seen):
        seen.add(name)
        text = fns[name][1]
        for other in fns:
            if other not in seen and re.search(rf"\b{other}\(", fns[name][1]):
                text += "\n" + reached(other, seen)
        return text

    out = {}
    for name, (is_test, _) in fns.items():
        if is_test:
            out[f"{module}::{name}"] = re.sub(r"\b[A-Z][A-Z0-9_]*\b", lambda m: constants.get(m.group(), m.group()), reached(name, set()))
    return out


def faults(rules, tests, output):
    """What is wrong with the run `output`, one line each."""
    failed = FAILED.findall(output)
    counts = [int(n) for n in RESULT.findall(output)]
    if counts != [len(failed)]:
        return [f"the run did not end: {len(failed)} failed tests named, counted {counts or 'none'}"]
    held = {i for t in failed for i in EXPECTED.findall(tests.get(t, ""))}
    out = [f"{r}: no test that expects this rule's refusal failed" for r in rules if r not in held]
    return out + [f"{t} failed and does not ask the rules" for t in failed if not ASKS.search(tests.get(t, ""))]


def read_tree(root):
    def text(path):
        with open(path, encoding="utf-8") as f:
            return f.read()

    folder, tests = os.path.join(root, TESTS), {}
    for name in sorted(os.listdir(folder)):
        if name.endswith(".rs"):
            tests.update(tests_of(name[:-3], text(os.path.join(folder, name))))
    return rule_ids(text(os.path.join(root, RULES))), tests


def main():
    rules, tests = read_tree(ROOT)
    output = sys.stdin.read()
    wrong = faults(rules, tests, output)
    for line in wrong:
        print(line)
    if not wrong:
        print(f"{len(rules)} rules, each expected by one of the {len(FAILED.findall(output))} tests that failed")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
