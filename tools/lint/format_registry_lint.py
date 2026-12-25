#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""format_registry_lint.py: the CAPS.TOML format minors and the package refusal steps are two lists.

  crates/core/topology/src/minors.rs  `enum Minor` and `RESERVED`: the format minors
  crates/core/pkg/src/step.rs         `enum Step` and `RESERVED`: the refusal steps

A number is never repeated and never skipped: the variants and the reserved numbers together run
1, 2, 3 ... without a hole. A reserved number may be below the last variant: the layer that took it
is not in the tree yet. Around the lists:

  * no `pub const NAME_MINOR: u16 = <digits>` outside minors.rs: a minor constant is derived from the
    registry, never a second place that says the number; the one exception is `CAPS_FORMAT_MINOR`
    (the ABI snapshot reads the version of the surface from a literal), which must be the newest minor;
  * the names of `azos_packages::step_name` (userspace/lib/packages/src/lib.rs) are the names of the
    steps, in order;
  * every `format minor N` of Documentation/design/static-topology.md names a minor in use or
    reserved.

  format_registry_lint.py              check the tree
  format_registry_lint.py --self-test  the checks on fixtures (a repeated, a skipped, a stray number)
"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = azos_tools.ROOT
MINORS = "crates/core/topology/src/minors.rs"
PARSER = "crates/core/topology/src/parser.rs"
STEPS = "crates/core/pkg/src/step.rs"
PACKAGES = "userspace/lib/packages/src/lib.rs"
DOC = "Documentation/design/static-topology.md"
TOPOLOGY_SRC = "crates/core/topology/src"


def block(text, head):
    """The body of the braces that follow `head`, or None."""
    m = re.search(re.escape(head) + r"[^{=]*[{\[]", text)
    if not m:
        return None
    close = {"{": "}", "[": "]"}[m.group(0)[-1]]
    depth, i = 1, m.end()
    while i < len(text) and depth:
        depth += text[i] == m.group(0)[-1]
        depth -= text[i] == close
        i += 1
    return text[m.end():i - 1]


def variants(text, enum):
    body = block(text, "pub enum " + enum)
    if body is None:
        return None
    return [(m.group(1), int(m.group(2))) for m in re.finditer(r"^\s*([A-Z]\w*)\s*=\s*(\d+)\s*,", body, re.M)]


def reserved(text):
    body = block(text, "pub const RESERVED")
    if body is None:
        return None
    # the type's brackets come first: take the initialiser
    init = text[text.index("= [", text.index("pub const RESERVED")) + 3:]
    body = block("[" + init, "") if False else init[: init.index("];")]
    return [int(n) for n in re.findall(r"\(\s*(\d+)\s*,", body)]


def check_list(label, text):
    errs = []
    enum = "Minor" if label == "minors" else "Step"
    vs = variants(text, enum)
    res = reserved(text)
    if vs is None or not vs:
        return ["%s: no `pub enum %s` with numbered variants" % (label, enum)]
    if res is None:
        return ["%s: no `pub const RESERVED`" % label]
    nums = [n for _, n in vs]
    for name, n in vs:
        if nums.count(n) > 1:
            errs.append("%s: number %d is repeated (%s)" % (label, n, name))
    if res != sorted(res):
        errs.append("%s: the reserved numbers are not in order" % label)
    for n in res:
        if n in nums or res.count(n) > 1:
            errs.append("%s: reserved number %d is taken" % (label, n))
    expect = 1
    for n, name in sorted([(n, name) for name, n in vs] + [(n, "the reserved number %d" % n) for n in res]):
        if n > expect:
            errs.append("%s: number %d is skipped before %s" % (label, expect, name))
        expect = max(expect, n + 1)
    return sorted(set(errs))


def stray_constants(root):
    errs = []
    base = os.path.join(root, TOPOLOGY_SRC)
    for dirpath, _, files in os.walk(base):
        for f in files:
            rel = os.path.relpath(os.path.join(dirpath, f), root)
            if not f.endswith(".rs") or rel == MINORS:
                continue
            for i, line in enumerate(open(os.path.join(root, rel), encoding="utf-8"), 1):
                if "CAPS_FORMAT_MINOR" in line:
                    continue
                if re.match(r"\s*pub const \w*MINOR\w*\s*:\s*u16\s*=\s*\d+\s*;", line):
                    errs.append("%s:%d: a format minor written as a number: derive it from `minors::Minor`" % (rel, i))
    return errs


def check_latest(minors_text, parser_text):
    nums = [int(n) for n in re.findall(r"^\s*\w+ = (\d+),", minors_text.split("pub const RESERVED")[0], re.M)]
    m = re.search(r"pub const CAPS_FORMAT_MINOR:\s*u16\s*=\s*(\d+)\s*;", parser_text)
    if not m or not nums:
        return ["%s: no `CAPS_FORMAT_MINOR` literal" % PARSER]
    if int(m.group(1)) != max(nums):
        return ["%s: CAPS_FORMAT_MINOR is %s, the newest minor is %d" % (PARSER, m.group(1), max(nums))]
    return []


def step_names(text):
    return re.findall(r'Step::\w+\s*=>\s*"([^"]*)"', text)


def client_names(text):
    m = re.search(r"const PACKAGE:\s*\[&str;\s*(\d+)\]\s*=\s*\[(.*?)\];", text, re.S)
    if not m:
        return None, None
    return int(m.group(1)), re.findall(r'"([^"]*)"', m.group(2))


def check_client(steps_text, client_text):
    errs = []
    want = step_names(steps_text)
    n, got = client_names(client_text)
    if got is None:
        return ["%s: no `const PACKAGE` list of step names" % PACKAGES]
    if n != len(got):
        errs.append("%s: PACKAGE says %d names and lists %d" % (PACKAGES, n, len(got)))
    if got[1:] != want:
        errs.append("%s: the step names are not the registry's (%d against %d, first difference at %s)" % (
            PACKAGES, len(got) - 1, len(want),
            next((i + 1 for i, (a, b) in enumerate(zip(got[1:], want)) if a != b), min(len(got) - 1, len(want)) + 1)))
    return errs


def check_doc(minors_text, doc_text):
    vs = variants(minors_text, "Minor") or []
    known = {n for _, n in vs} | set(reserved(minors_text) or [])
    errs = []
    for m in re.finditer(r"format minor (\d+)", doc_text):
        if int(m.group(1)) not in known:
            errs.append("%s: `format minor %s` is not in the registry" % (DOC, m.group(1)))
    return sorted(set(errs))


def read(root, rel):
    with open(os.path.join(root, rel), encoding="utf-8") as fh:
        return fh.read()


def run(root):
    errs = []
    minors, steps = read(root, MINORS), read(root, STEPS)
    errs += check_list("minors", minors)
    errs += check_list("steps", steps)
    errs += stray_constants(root)
    errs += check_latest(minors, read(root, PARSER))
    errs += check_client(steps, read(root, PACKAGES))
    errs += check_doc(minors, read(root, DOC))
    return errs


def self_test():
    ok = """pub enum Minor {
    A = 1,
    B = 2,
    C = 3,
}
pub const RESERVED: [(u16, &str); 2] = [
    (4, "x"),
    (5, "y"),
];
"""
    assert check_list("minors", ok) == [], check_list("minors", ok)
    repeated = ok.replace("C = 3", "C = 2")
    assert any("repeated" in e for e in check_list("minors", repeated)), "a repeated number passes"
    skipped = ok.replace("C = 3", "C = 4").replace("(4, \"x\")", "(5, \"x\")").replace("(5, \"y\")", "(6, \"y\")")
    assert any("skipped" in e for e in check_list("minors", skipped)), "a skipped number passes"
    reserved_gap = ok.replace("(5, \"y\")", "(7, \"y\")")
    assert any("skipped before the reserved number 7" in e for e in check_list("minors", reserved_gap)), "a gap in the reserved list passes"
    reserved_clash = ok.replace("(4, \"x\")", "(3, \"x\")")
    assert any("reserved number 3 is taken" in e for e in check_list("minors", reserved_clash)), "a reserved number in use passes"
    held = ok.replace("C = 3", "C = 5").replace("(4, \"x\")", "(3, \"x\")").replace("(5, \"y\")", "(4, \"y\")")
    assert check_list("minors", held) == [], "a number held below the last one in use is refused"
    held_gap = held.replace("(4, \"y\")", "(6, \"y\")")
    assert any("number 4 is skipped" in e for e in check_list("minors", held_gap)), "a hole below the last one passes"
    unordered = held.replace("(3, \"x\")", "(9, \"x\")").replace("(4, \"y\")", "(3, \"y\")").replace("(9, \"x\")", "(4, \"x\")")
    assert any("not in order" in e for e in check_list("minors", unordered)), "an unordered reserved list passes"
    assert check_latest(ok, "pub const CAPS_FORMAT_MINOR: u16 = 3;") == []
    assert check_latest(ok, "pub const CAPS_FORMAT_MINOR: u16 = 2;"), "a stale CAPS_FORMAT_MINOR passes"
    steps = 'Step::A => "one",\nStep::B => "two",\n'
    good = 'const PACKAGE: [&str; 3] = [\n"ok", "one", "two",\n];'
    assert check_client(steps, good) == []
    assert check_client(steps, good.replace('"two"', '"2"')), "a renamed step passes"
    assert check_client(steps, good.replace("; 3]", "; 4]")), "a wrong length passes"
    assert check_client(steps, good.replace('"two",', "")), "a missing name passes"
    assert check_doc(ok, "a key (format minor 3) and (format minor 5)") == []
    assert check_doc(ok, "format minor 9"), "an unregistered doc minor passes"
    print("format_registry_lint self-test: ok")
    return 0


def main(argv):
    if argv[1:] == ["--self-test"]:
        return self_test()
    if argv[1:]:
        print(__doc__, file=sys.stderr)
        return 2
    errs = run(ROOT)
    for e in errs:
        print("format_registry_lint: " + e)
    if errs:
        return 1
    print("format_registry_lint: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
