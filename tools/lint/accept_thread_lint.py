#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The thread a program started as is the one that accepts calls.

The kernel stamps the endpoint a topology row grants with the thread the program started as and delivers the calls to
no other. A thread made by `thread::create` that accepts gets none, and says nothing.

Fails when a function handed to `thread::create` (or `create_with_tls`) reaches an accept: an `accept_*` or `accept`
call of `ipc`, or `accept_blocking`, in its body or in a function of the same file it calls. An entry that is a
variable, or that is not in the file, cannot be followed: it is counted and named, not failed. `userspace/tests/` and
`userspace/bench/` make endpoints of their own on any thread and are not scanned.

    python3 tools/lint/accept_thread_lint.py              lint the tree (exit 1 on a finding)
    python3 tools/lint/accept_thread_lint.py --self-test  the canary: the defect must turn red on a synthetic file
"""

import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = os.path.realpath(azos_tools.ROOT)
SKIP = ("userspace/tests/", "userspace/bench/")
CREATE = re.compile(r"\bthread::create(?:_with_tls)?\(\s*([\w:]+)")
ACCEPT = re.compile(r"\bipc::accept\w*\(|\baccept_(?:msg|blocking)\w*\(")
FN = re.compile(r"\bfn\s+(\w+)")
CALL = re.compile(r"(?<![\w.:!])(\w+)\(")


def scrub(text):
    """Strings and comments blanked, so neither a brace nor a name in them counts."""
    keep = re.compile(r'//[^\n]*|/\*.*?\*/|b?"(?:\\.|[^"\\])*"|b?\'(?:\\.|[^\'\\])\'', re.S)
    return keep.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)


def bodies(code):
    """`{name: body}` of the functions of a scrubbed file."""
    out = {}
    for m in FN.finditer(code):
        at = m.end()
        while at < len(code) and code[at] not in "{;":
            at += 1
        if at == len(code) or code[at] == ";":
            continue
        depth, end = 0, at
        while end < len(code):
            depth += {"{": 1, "}": -1}.get(code[end], 0)
            end += 1
            if depth == 0:
                break
        out[m.group(1)] = code[at:end]
    return out


def judge(text):
    """`([(entry, path to the accept)], [entry that cannot be followed])`."""
    code = scrub(text)
    fns = bodies(code)
    bad, unknown = [], []
    for entry in CREATE.findall(code):
        if entry not in fns:
            unknown.append(entry)
            continue
        todo, seen = [[entry]], {entry}
        while todo:
            path = todo.pop()
            if ACCEPT.search(fns[path[-1]]):
                bad.append((entry, " -> ".join(path)))
                break
            for callee in CALL.findall(fns[path[-1]]):
                if callee in fns and callee not in seen:
                    seen.add(callee)
                    todo.append(path + [callee])
    return bad, unknown


def lint():
    files = subprocess.run(["git", "-C", ROOT, "ls-files", "-z", "userspace"], capture_output=True, check=True, text=True).stdout
    red, scanned, unknown = 0, 0, []
    for rel in files.split("\0"):
        if not rel.endswith(".rs") or rel.startswith(SKIP):
            continue
        with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
            text = f.read()
        if "thread::create" not in text:
            continue
        scanned += 1
        bad, lost = judge(text)
        unknown += ["%s: %s" % (rel, e) for e in lost]
        for entry, path in bad:
            red += 1
            print("%s: the thread `%s` accepts calls (%s); the kernel delivers them to the thread the program started as"
                  % (rel, entry, path))
    if not scanned:
        print("accept_thread_lint: no file makes a thread: nothing was checked")
        return 1
    print("accept_thread_lint: %d files make threads, %d accept on one, %d entries not followed%s"
          % (scanned, red, len(unknown), "".join("\n  " + u for u in unknown)))
    return 1 if red else 0


def self_test():
    good = '''extern "C" fn clock(_: u64) -> ! { loop { sys::sleep(1); } }
fn serve() -> ! { loop { let _ = sys::ipc::accept_msg(&mut r); } }
fn main() { sys::thread::create(clock, top, 0, p); serve() }'''
    direct = good.replace("create(clock", "create(serve")
    through = good.replace("sys::sleep(1);", "serve()")
    quoted = good.replace("sys::sleep(1);", 'log("ipc::accept_msg("); // serve()\n')
    cases = [("good", good, 0, 0), ("direct", direct, 1, 0), ("through a call", through, 1, 0),
             ("in a string or a comment", quoted, 0, 0), ("a variable", good.replace("create(clock", "create(entry"), 0, 1)]
    ok = True
    for name, text, bad, unknown in cases:
        b, u = judge(text)
        if (len(b), len(u)) != (bad, unknown):
            print("self-test: %s: %s %s" % (name, b, u))
            ok = False
    print("accept_thread_lint self-test: %s" % ("ok" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(self_test() if sys.argv[1:] == ["--self-test"] else lint())
