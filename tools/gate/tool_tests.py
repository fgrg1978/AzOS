#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Run the Python tests of the build, gate and lint tools (tests/host/gate-tools-tests/test_*.py), in parallel.

  tool_tests.py [FILE...]      every test file, or the named ones (`test_ci_split`)
  tool_tests.py --case NAME    one test method, reported as `test FILE::Class::NAME ... ok` (tools/test/mutate.py)
  tool_tests.py --builds       also the files that build images with cargo (BUILDS), which nothing else runs in parallel with
  tool_tests.py --changed PATH...   the test files a change of these paths can turn red (reaching), and ALWAYS; --list prints them only
  --root TREE                  the tree under test (default: this one)

Each file is a process of its own with a clean environment, so no test sees the caller's build settings or another
file's modules; a long file is split into one process per test method. The last line counts the files that ran against
the files present. TOOL_TESTS_JOBS sets the workers (default: the CPUs), TOOL_TESTS_TIMEOUT_S the limit of one process.
Exit 0: every file ran and passed. 1: a test failed, or a file ran no test. 2: a Python package is missing, or no such test.
"""
import argparse
import ast
import collections
import concurrent.futures
import os
import re
import subprocess
import sys
import time

DIR = "tests/host/gate-tools-tests"
SPLIT = frozenset(("test_shell_rows", "test_power_button_row", "test_gate_out", "test_gate_lanes"))
# These start first: one that starts late sets the time of the whole run.
LONG = SPLIT | {"test_kernel_variants", "test_move_paths", "test_user_lto", "test_linux_native", "test_configured_build", "test_size_cells",
                "test_gate_rows_tree"}
# What these judge can turn red with any change of the tree, so --changed always takes them.
ALWAYS = frozenset(("test_gate_rows_tree",))
BUILDS = frozenset(("test_image_overflow",))
KEPT = ("PATH", "HOME", "USER", "TMPDIR", "AZOS_COMPANION_DIR")
MISSING = re.compile(r"^(?:ModuleNotFoundError|ImportError): No module named '([\w.]+)'", re.M)
RAN = re.compile(r"^Ran (\d+) tests? in ", re.M)
SKIPPED = re.compile(r"\.\.\. skipped (.+)$", re.M)
Result = collections.namedtuple("Result", "name method code out seconds")


def cases(path):
    """[Class.method] of a test file."""
    with open(path, encoding="utf-8") as f:
        tree = ast.parse(f.read())
    return [f"{c.name}.{m.name}" for c in tree.body if isinstance(c, ast.ClassDef)
            for m in c.body if isinstance(m, ast.FunctionDef) and m.name.startswith("test")]


def present(root):
    return sorted(f[:-3] for f in os.listdir(os.path.join(root, DIR)) if re.fullmatch(r"test_\w+\.py", f))


def tool_files(root):
    out = []
    for d, _, names in os.walk(os.path.join(root, "tools")):
        out += [os.path.relpath(os.path.join(d, n), root) for n in names if n.endswith((".py", ".sh"))]
    return sorted(out)


def read(root, rel):
    try:
        with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def imports(text, rel):
    base = os.path.basename(rel)
    return base.endswith(".py") and re.search(rf"^\s*(?:import|from)\s+(?:[\w.]+\.)?{re.escape(base[:-3])}\b", text, re.M) is not None


def names(text, rel):
    """Whether text names the file rel: by its path, its file name, or (a .py) as an imported module."""
    return rel in text or re.search(rf"(?<![\w.-]){re.escape(os.path.basename(rel))}(?![\w-])", text) is not None or imports(text, rel)


def reaching(root, paths):
    """(test files of DIR a change of paths can turn red, changed tool files no test reaches). A changed tools/ or helper .py
    reaches every tools/ module that imports it, again and again; a test file reaches when it names any of them (path, file
    name or import), and a changed test file reaches itself. When in doubt a test is taken: one too many costs time, one too
    few hides a red."""
    there = present(root)
    tests = ({os.path.basename(p)[:-3] for p in paths if os.path.dirname(p) == DIR} | ALWAYS) & set(there)
    code = [p for p in paths if (p.startswith("tools/") or os.path.dirname(p) == DIR) and p.endswith((".py", ".sh"))
            and not os.path.basename(p).startswith("test_")]
    texts = {t: read(root, t) for t in tool_files(root) if t.endswith(".py")}
    seen, todo, by = set(code), list(code), collections.defaultdict(set)
    while todo:
        rel = todo.pop()
        for t, text in texts.items():
            if t not in seen and imports(text, rel):
                seen.add(t)
                by[rel].add(t)
                todo.append(t)
    tests_text = {f: read(root, f"{DIR}/{f}.py") for f in there}
    hit = collections.defaultdict(set)
    for rel in seen:
        for f, text in tests_text.items():
            if names(text, rel):
                hit[rel].add(f)
                tests.add(f)

    def covered(rel):
        return bool(hit[rel]) or any(covered(t) for t in by[rel])
    return sorted(tests), sorted(p for p in code if os.path.exists(os.path.join(root, p)) and not covered(p))


def run(root, name, method, limit):
    env = {k: os.environ[k] for k in KEPT if k in os.environ}
    env.update(LANG="en_US.UTF-8", CARGO_NET_OFFLINE="true")
    start = time.monotonic()
    cmd = [sys.executable, "-B", f"{DIR}/{name}.py", "-v"] + ([method] if method else [])
    try:
        p = subprocess.run(cmd, cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True, errors="replace", timeout=limit)
        code, out = p.returncode, p.stdout
    except subprocess.TimeoutExpired as e:
        code, out = -1, (e.stdout or b"").decode(errors="replace") + f"\nno end after {limit} s"
    return Result(name, method, code, out, time.monotonic() - start)


def judge(r):
    """(what went wrong or "", the missing package or "")."""
    package = MISSING.search(r.out) if r.code else None
    if package:
        return f"needs the Python package {package.group(1)}", package.group(1)
    if r.code:
        failed = re.findall(r"^(?:FAIL|ERROR): (\S+)", r.out, re.M)
        return " ".join(failed) or next((l for l in reversed(r.out.splitlines()) if l.strip()), f"exit {r.code}"), ""
    ran = RAN.search(r.out)
    # A file without unittest prints its own `PASS` lines.
    if ran.group(1) == "0" if ran else not re.search(r"^PASS ", r.out, re.M):
        return "ran no test", ""
    return "", ""


def one_case(root, name, limit):
    found = [(f, m) for f in present(root) for m in cases(os.path.join(root, DIR, f + ".py")) if m.endswith("." + name)]
    for f, method in found:
        r = run(root, f, method, limit)
        bad, _ = judge(r)
        print(r.out if bad else "", end="")
        said = "FAILED" if bad else "ignored" if SKIPPED.search(r.out) else "ok"
        print(f"test {f}::{method.replace('.', '::')} ... {said}")
        if bad:
            return 1
    return 0 if found else 2


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="*")
    ap.add_argument("--case")
    ap.add_argument("--builds", action="store_true")
    ap.add_argument("--changed", nargs="+", metavar="PATH")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--root", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))
    a = ap.parse_args(argv)
    root, limit = os.path.abspath(a.root), int(os.environ.get("TOOL_TESTS_TIMEOUT_S") or 300)
    if a.case:
        return one_case(root, a.case, limit)
    if a.files and a.changed:
        ap.error("test files or --changed, not both")
    if a.changed:
        tests, alone = reaching(root, a.changed)
        for rel in alone:
            print(f"no tool test reaches {rel}", file=sys.stderr if a.list else sys.stdout)
        if a.list:
            print("".join(t + "\n" for t in tests), end="")
            return 0
        if not tests:
            print(f"tool_tests: no test file reaches the {len(a.changed)} changed paths")
            return 0
        a.files, a.builds = tests, True
    there = present(root)
    asked = [os.path.basename(f).removesuffix(".py") for f in a.files] or [f for f in there if a.builds or f not in BUILDS]
    unknown = sorted(set(asked) - set(there))
    if unknown:
        print("tool_tests: no such test file: " + " ".join(unknown))
        return 2
    units = [(f, m) for f in asked if f not in BUILDS for m in (cases(os.path.join(root, DIR, f + ".py")) if f in SPLIT else [""])]
    units.sort(key=lambda u: u[0] not in LONG)
    start = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(int(os.environ.get("TOOL_TESTS_JOBS") or os.cpu_count() or 4)) as pool:
        results = list(pool.map(lambda u: run(root, *u, limit), units))
    results += [run(root, f, "", limit) for f in asked if f in BUILDS]
    red, packages = set(), collections.defaultdict(set)
    for r in results:
        bad, package = judge(r)
        if package:
            packages[package].add(r.name)
        if bad:
            red.add(r.name)
            print(f"RED {r.name}{' ' + r.method if r.method else ''}: {bad}")
            if not package:
                print("".join(f"    {line}\n" for line in r.out.splitlines()[-25:]), end="")
        for why in sorted(set(SKIPPED.findall(r.out))):
            print(f"skipped in {r.name}: {why}")
    for package, files in sorted(packages.items()):
        print(f"MISSING PACKAGE {package}: `{sys.executable} -m pip` does not have it; not run: {' '.join(sorted(files))}")
    left = [f for f in there if f not in asked]
    slow = max(results, key=lambda r: r.seconds, default=None)
    print(f"tool_tests: {len({r.name for r in results})} of {len(there)} files ran, {len(red)} red, {len(results)} processes, "
          f"{time.monotonic() - start:.0f} s" + (f" (longest {slow.name} {slow.seconds:.0f} s)" if slow else "")
          + (f"; left out: {' '.join(left)}" if left and not a.files else ""))
    return 2 if packages else int(bool(red) or not results)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
