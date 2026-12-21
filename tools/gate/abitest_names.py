#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""abitest's checks of one group, named in its source, against the `ok` lines of a boot log.

  abitest_names.py SOURCE PREFIX LOG [FLOOR]
                                       exit 0 when the names of the `[ABITEST]   ok   PREFIX...` lines
                                       of LOG are, with multiplicity, the string literals of SOURCE
                                       that start with PREFIX; else print the missing and the
                                       unexpected names and exit 1 (2: no such literal, unreadable file).
                                       With FLOOR, a source naming fewer checks than FLOOR also exits 1:
                                       deleting a check from the source must not pass.
  abitest_names.py --self-test
"""
import contextlib
import io
import re
import sys
import tempfile
from collections import Counter
from pathlib import Path

CHAR = re.compile(r"b?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]{1,6}\}|.)|[^\\'\n])'")
RAW = re.compile(r'b?r(#*)"')
ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "\\": "\\", '"': '"', "'": "'"}


def string_literals(text):
    """The values of the Rust string and byte-string literals of `text`, comments skipped."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        ident_before = i > 0 and (text[i - 1].isalnum() or text[i - 1] == "_")
        if text.startswith("//", i):
            i = text.find("\n", i)
            i = n if i < 0 else i
        elif text.startswith("/*", i):
            depth, i = 1, i + 2
            while i < n and depth:
                if text.startswith("/*", i):
                    depth, i = depth + 1, i + 2
                elif text.startswith("*/", i):
                    depth, i = depth - 1, i + 2
                else:
                    i += 1
        elif not ident_before and (m := RAW.match(text, i)):
            end = text.find('"' + m[1], m.end())
            end = n if end < 0 else end
            out.append(text[m.end():end])
            i = end + 1 + len(m[1])
        elif c == '"' or (c == "b" and not ident_before and text.startswith('b"', i)):
            i += 1 if c == '"' else 2
            value = []
            while i < n and text[i] != '"':
                if text[i] != "\\":
                    value.append(text[i])
                    i += 1
                    continue
                e = text[i + 1:i + 2]
                if e == "\n":
                    i += 2
                    while i < n and text[i] in " \t\r\n":
                        i += 1
                elif e == "x":
                    value.append(chr(int(text[i + 2:i + 4], 16)))
                    i += 4
                elif e == "u":
                    close = text.index("}", i)
                    value.append(chr(int(text[i + 3:close], 16)))
                    i = close + 1
                else:
                    value.append(ESCAPES.get(e, e))
                    i += 2
            out.append("".join(value))
            i += 1
        elif (c == "'" or (c == "b" and not ident_before)) and (m := CHAR.match(text, i)):
            i = m.end()
        else:
            i += 1
    return out


def compare(source_text, prefix, log_text, floor=0):
    """(missing, unexpected) names, each a sorted list with one entry per occurrence; a source with fewer than `floor` names reports `floor` as missing."""
    want = Counter(s for s in string_literals(source_text) if s.startswith(prefix))
    if not want:
        raise ValueError(f"no string literal starting with {prefix!r} in the source")
    if sum(want.values()) < floor:
        return [f"{prefix}at least {floor} checks, the source names {sum(want.values())}"], []
    line = re.compile(r"\[ABITEST\]   ok   (" + re.escape(prefix) + r".*?) rc=-?[0-9]+\s*$")
    got = Counter(m[1] for m in map(line.search, log_text.splitlines()) if m)
    return sorted((want - got).elements()), sorted((got - want).elements())


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    if len(argv) not in (3, 4) or (len(argv) == 4 and not argv[3].isdigit()):
        print(__doc__, file=sys.stderr)
        return 2
    source, prefix, log = argv[:3]
    floor = int(argv[3]) if len(argv) == 4 else 0
    try:
        src = Path(source).read_text(errors="replace")
        text = Path(log).read_bytes().decode(errors="replace")
        missing, unexpected = compare(src, prefix, text, floor)
    except (OSError, ValueError) as e:
        print(f"abitest_names: {e}")
        return 2
    for name in missing:
        print(f"missing: {name}")
    for name in unexpected:
        print(f"unexpected: {name}")
    return 1 if missing or unexpected else 0


SOURCE = r'''
/// The `views: ... not granted` lines go red; b"views: in a doc comment" is not a check.
fn check_views() {
    out(b"[ABITEST] views: public=");
    let q = '"';
    let r: &'static [u8] = b"\"";
    expect_true(b"views: the public region is granted", public > 0);
    expect_true(b"views: the admin region is granted against the task view", admin > 0);
    for (k, name) in keys.iter().zip([&b"views: inspect.names is not granted"[..], b"views: inspect.rpc is not granted"]) {
        expect_true(name, k < 0);
    }
    /* expect_true(b"views: a check in a block comment", true); */
    // expect_true(b"views: a check in a line comment", true);
    expect_eq(b"views: the child is reaped", got, child);
}
'''
NAMES = ["views: the public region is granted", "views: the admin region is granted against the task view",
         "views: inspect.names is not granted", "views: inspect.rpc is not granted", "views: the child is reaped"]


def log_of(names):
    head = "boot\r\n[ABITEST] views: public=1 admin=1 views=0\r\n"
    return head + "".join(f"[ABITEST]   ok   {n} rc=0\r\n" for n in names) + "[ABITEST]  FAIL  views: other rc=-1\n"


def self_test():
    wrapped = SOURCE.replace('b"views: the admin region is granted against the task view"',
                             'b"views: the admin region is granted \\\n        against the task view"')
    assert wrapped != SOURCE
    cases = [
        ("every check ok once", SOURCE, log_of(NAMES), 0),
        ("a label wrapped onto the next line", wrapped, log_of(NAMES), 0),
        ("one ok line in place of another", SOURCE, log_of(NAMES[:-1] + NAMES[:1]), 1),
        ("one ok line dropped", SOURCE, log_of(NAMES[1:]), 1),
        ("one ok line twice", SOURCE, log_of(NAMES + NAMES[:1]), 1),
        ("an ok line the source does not name", SOURCE, log_of(NAMES + ["views: not a check"]), 1),
        ("a source with no check", "fn f() {}\n", log_of(NAMES), 2),
        ("a floor the source meets", SOURCE, log_of(NAMES), 0, "5"),
        ("a check deleted from the source and its ok line: below the floor", SOURCE.replace(
            'expect_eq(b"views: the child is reaped", got, child);', ""), log_of(NAMES[:-1]), 1, "5"),
    ]
    fails = 0
    with tempfile.TemporaryDirectory() as tmp:
        for what, src, log, want, *floor in cases:
            Path(tmp, "src.rs").write_text(src)
            Path(tmp, "log").write_text(log)
            with contextlib.redirect_stdout(io.StringIO()):
                got = main([str(Path(tmp, "src.rs")), "views: ", str(Path(tmp, "log")), *floor])
            if got != want:
                print(f"FAIL: {what}: exit {got}, expected {want}")
                fails += 1
    print("ok" if not fails else f"{fails} case(s) failed")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
