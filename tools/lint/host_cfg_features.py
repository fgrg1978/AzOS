#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Every feature a host test crate's pulled-in sources test is one the crate declares.

Host crates under tests/host/ (shims included) compile kernel and crate files
through `#[path = "..."]`. rustc checks each `feature = "x"` in those files
against the crate that compiles them, so a canary added to one kernel file
fails `-D warnings` ("unexpected cfg condition value") in every host crate that
pulls it in and lacks `x`. This lint follows each crate's `#[path]`s (and the
plain `mod x;` files under a pulled-in file, and `include!`d .rs files) and
reports each name neither its [features], its optional dependencies nor its
`[lints.rust] unexpected_cfgs` check-cfg `cfg(feature, values(...))` declare.
A crate whose unexpected_cfgs level is "allow" is skipped, with a note. Code
rustc never checks on a host is left out: an item under a cfg that is false on
every host (`target_os = "none"`, `kani`), and what an `allow(unexpected_cfgs)`
covers. Any other cfg (target_arch, test, a feature) may hold on some host or
suite run, so its code counts.

    python3 tools/lint/host_cfg_features.py              lint (exit 1 on a finding)
    python3 tools/lint/host_cfg_features.py --fix        declare each missing name as `name = []`
    python3 tools/lint/host_cfg_features.py --self-test  the canary: a fixture tree with a hit,
                                                          a miss and a nested path
"""

import os
import re
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

HOST = os.path.join("tests", "host")
SKIP_DIRS = {"target", ".git", ".cargo", "__pycache__"}
# Strings are kept (feature names live in them), comments are dropped (prose mentions cfgs).
TOKEN_RE = re.compile(r'r(#*)"[\s\S]*?"\1|b?"(?:\\[\s\S]|[^"\\])*"|b?\'(?:\\[^\']{1,10}|[^\\\'])\'|//[^\n]*|/\*[\s\S]*?\*/')
FEATURE_RE = re.compile(r'\bfeature\s*=\s*"([^"]+)"')
MOD_RE = re.compile(r'((?:#\s*\[[^\]]*\]\s*)*)(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+([A-Za-z_]\w*)\s*;')
PATH_ATTR_RE = re.compile(r'#\s*\[\s*path\s*=\s*"([^"]+)"\s*\]')
INCLUDE_RE = re.compile(r'\binclude!\s*\(\s*"([^"]+\.rs)"\s*\)')
VALUES_RE = re.compile(r'cfg\s*\(\s*feature\s*,\s*values\s*\(([^)]*)\)')


def strip_comments(text):
    return TOKEN_RE.sub(lambda m: " " * len(m.group(0)) if m.group(0).startswith("/") else m.group(0), text)


def blank_literals(code):
    """`code` with each string and char literal's insides blanked, offsets kept: for brace matching."""
    return TOKEN_RE.sub(lambda m: m.group(0)[0] + " " * (len(m.group(0)) - 2) + m.group(0)[-1], code)


def split_args(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur)
    return [a.strip() for a in out]


def cfg_value(pred):
    """True, False or None (unknown) for a cfg predicate on a host test build. Only what is
    certain is decided: no host target is `target_os = "none"`, and no host suite runs under kani."""
    pred = pred.strip()
    m = re.match(r'(any|all|not)\s*\((.*)\)$', pred, re.S)
    if m:
        vals = [cfg_value(a) for a in split_args(m.group(2))]
        if m.group(1) == "not":
            return None if not vals or vals[0] is None else not vals[0]
        if m.group(1) == "all":
            return False if False in vals else (True if all(v is True for v in vals) else None)
        return True if True in vals else (False if all(v is False for v in vals) else None)
    if re.fullmatch(r'target_os\s*=\s*"none"', pred) or pred == "kani":
        return False
    return None


ATTR_RE = re.compile(r'#\s*(!?)\s*\[')


def attr_end(blank, i):
    """Index just past the `]` closing the attribute whose `[` is at `i`."""
    depth = 0
    for j in range(i, len(blank)):
        if blank[j] == "[":
            depth += 1
        elif blank[j] == "]":
            depth -= 1
            if depth == 0:
                return j + 1
    return len(blank)


def silences(body):
    """An attribute body that drops what it covers from the check: a false cfg, or allow(unexpected_cfgs)."""
    m = re.match(r'\s*cfg\s*\((.*)\)\s*$', body, re.S)
    if m and cfg_value(m.group(1)) is False:
        return True
    return bool(re.match(r'\s*(allow|expect)\s*\([^)]*\bunexpected_cfgs\b', body))


def item_end(blank, i):
    """End of the item (or statement, field, arm) starting at `i`, after its attributes."""
    depth, assign, generic = 0, False, False
    j = i
    while j < len(blank):
        ch = blank[j]
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
            if depth < 0:
                return j
        elif ch == "{":
            if depth == 0:
                k, d = j, 0
                while k < len(blank):
                    if blank[k] == "{":
                        d += 1
                    elif blank[k] == "}":
                        d -= 1
                        if d == 0:
                            break
                    k += 1
                if not assign:
                    return k + 1
                j = k
            else:
                depth += 1
        elif ch == "}":
            if depth == 0:
                return j
            depth -= 1
        elif depth == 0:
            if ch == ";":
                return j + 1
            if ch == "=" and blank[j + 1:j + 2] not in ("=", ">") and blank[j - 1:j] not in ("=", "!", "<", ">"):
                assign = True
            elif ch == "<":
                generic = True
            elif ch == "," and not generic:
                return j
        j += 1
    return len(blank)


def live_code(text):
    """The file's code without comments and without what a false cfg or an unexpected_cfgs allow covers;
    None when an inner attribute drops the whole file."""
    code = strip_comments(text)
    blank = blank_literals(code)
    cut, pos = [], 0
    for m in ATTR_RE.finditer(blank):
        if m.start() < pos:
            continue
        start = m.start()
        end = attr_end(blank, m.end() - 1)
        if m.group(1):
            if silences(code[m.end():end - 1]):
                return None
            pos = end
            continue
        drop, j = False, start
        while True:
            a = ATTR_RE.match(blank, j)
            if not a or a.group(1):
                break
            e = attr_end(blank, a.end() - 1)
            drop = drop or silences(code[a.end():e - 1])
            j = e
            while j < len(blank) and blank[j].isspace():
                j += 1
        pos = j
        if drop:
            pos = item_end(blank, j)
            cut.append((start, pos))
    out, last = [], 0
    for a, b in cut:
        out.append(code[last:a])
        last = b
    out.append(code[last:])
    return "".join(out)


def read_live(path):
    try:
        return live_code(open(path, encoding="utf-8").read())
    except (OSError, UnicodeDecodeError):
        return None


def crates(root):
    out = []
    for d, subs, names in os.walk(os.path.join(root, HOST)):
        subs[:] = sorted(s for s in subs if s not in SKIP_DIRS)
        if "Cargo.toml" in names:
            out.append(d)
    return sorted(out)


def crate_roots(crate):
    """The crate's target roots; everything else of it is reached through their `mod`s."""
    out = [os.path.join(crate, f) for f in ("build.rs", "src/lib.rs", "src/main.rs")]
    for sub in ("src/bin", "tests", "benches", "examples"):
        d = os.path.join(crate, sub)
        if os.path.isdir(d):
            for n in sorted(os.listdir(d)):
                p = os.path.join(d, n)
                out.append(p if n.endswith(".rs") else os.path.join(p, "main.rs"))
    for table, key, value in manifest_entries(os.path.join(crate, "Cargo.toml")):
        if table in ("lib", "bin", "test", "bench", "example") and key == "path":
            out.append(os.path.normpath(os.path.join(crate, value.strip('"'))))
    return sorted({p for p in out if os.path.isfile(p)})


def links(path, code):
    """The files `code` (the live code of `path`) brings in: `#[path]` targets, `mod x;` files, `include!`d .rs."""
    d = os.path.dirname(path)
    stem = os.path.splitext(os.path.basename(path))[0]
    out = []
    for m in MOD_RE.finditer(code):
        p = PATH_ATTR_RE.search(m.group(1))
        if p:
            out.append((os.path.normpath(os.path.join(d, p.group(1))), True))
            continue
        for c in (os.path.join(d, m.group(2) + ".rs"), os.path.join(d, m.group(2), "mod.rs"),
                  os.path.join(d, stem, m.group(2) + ".rs"), os.path.join(d, stem, m.group(2), "mod.rs")):
            if os.path.isfile(c):
                out.append((os.path.normpath(c), False))
                break
    for m in INCLUDE_RE.finditer(code):
        out.append((os.path.normpath(os.path.join(d, m.group(1))), True))
    return out


def pulled_files(crate):
    """{file outside `crate`: its live code} for what the crate compiles, and the unresolved #[path] targets."""
    own = os.path.abspath(crate)
    seen, pulled, missing = set(), {}, set()
    todo = crate_roots(crate)
    seen.update(todo)
    while todo:
        f = todo.pop()
        code = read_live(f)
        if code is None:
            continue
        if os.path.commonpath([os.path.abspath(f), own]) != own:
            pulled[f] = code
        for t, explicit in links(f, code):
            if t in seen:
                continue
            if not os.path.isfile(t):
                if explicit:
                    missing.add((t, f))
                continue
            seen.add(t)
            todo.append(t)
    return pulled, sorted(missing)


def manifest_entries(path):
    """(table, key, value text) for each `key = value` of a Cargo.toml, a value spread over
    lines joined onto one. Line-based: the gate's python3 may be the system 3.9, without tomllib."""
    out, table, buf, depth = [], "", "", 0
    for line in open(path, encoding="utf-8").read().split("\n"):
        masked = re.sub(r'"[^"]*"|\'[^\']*\'', lambda m: "_" * len(m.group(0)), line)
        code = line[:masked.index("#")] if "#" in masked else line
        mcode = masked[:len(code)]
        if not buf:
            h = re.match(r'\s*\[\[?\s*([^\]]+?)\s*\]\]?\s*$', code)
            if h:
                table = h.group(1).replace('"', "")
                continue
        buf += " " + code
        depth += mcode.count("{") + mcode.count("[") - mcode.count("}") - mcode.count("]")
        if depth > 0:
            continue
        m = re.match(r'\s*("[^"]+"|[A-Za-z0-9_.-]+)\s*=\s*(.*)$', buf, re.S)
        if m:
            out.append((table, m.group(1).strip('"'), m.group(2).strip()))
        buf, depth = "", 0
    return out


def declared(manifest):
    """(names, allowed): the feature names the crate declares, and whether unexpected_cfgs is silenced."""
    names, allowed = set(), False
    deps = ("dependencies", "dev-dependencies", "build-dependencies")
    for table, key, value in manifest_entries(manifest):
        if table == "features":
            names.add(key)
        elif table in deps and re.search(r'\boptional\s*=\s*true\b', value):
            names.add(key)
        elif table.split(".")[0] in deps and table.count(".") == 1 and key == "optional" and value == "true":
            names.add(table.split(".")[1])
        elif (table, key) in (("lints.rust", "unexpected_cfgs"), ("lints", "rust.unexpected_cfgs")):
            level = re.match(r'"(\w+)"', value) or re.search(r'\blevel\s*=\s*"(\w+)"', value)
            allowed = bool(level) and level.group(1) == "allow"
            for m in VALUES_RE.finditer(value):
                if re.search(r'\bany\s*\(\s*\)', m.group(1)):
                    allowed = True
                names.update(re.findall(r'"([^"]+)"', m.group(1)))
    return names, allowed


def findings(root):
    """[(crate_rel, feature, source_rel)], notes."""
    out, notes = [], []
    for crate in crates(root):
        rel = os.path.relpath(crate, root)
        names, allowed = declared(os.path.join(crate, "Cargo.toml"))
        if allowed:
            notes.append("%s: unexpected_cfgs allowed in [lints.rust]; not checked" % rel)
            continue
        files, missing = pulled_files(crate)
        for t, f in missing:
            notes.append("%s: #[path] target %s (in %s) not found" % (rel, os.path.relpath(t, root), os.path.relpath(f, root)))
        hits = {}
        for f in sorted(files):
            for name in FEATURE_RE.findall(files[f]):
                if name not in names and name not in hits:
                    hits[name] = os.path.relpath(f, root)
        out += [(rel, n, hits[n]) for n in sorted(hits)]
    return out, notes


def fix(root, found, say=print):
    by_crate = {}
    for crate, name, src in found:
        by_crate.setdefault(crate, []).append((name, src))
    for crate, items in by_crate.items():
        manifest = os.path.join(root, crate, "Cargo.toml")
        lines = open(manifest, encoding="utf-8").read().splitlines()
        add = []
        for src in sorted({s for _, s in items}):
            add.append("# Pulled in by #[path] from %s." % src)
            add += ["%s = []" % n for n, s in items if s == src]
        start = next((i for i, l in enumerate(lines) if l.strip() == "[features]"), None)
        if start is None:
            lines += ["", "[features]"] + add
        else:
            end = next((i for i in range(start + 1, len(lines)) if lines[i].lstrip().startswith("[")), len(lines))
            while end > start + 1 and not lines[end - 1].strip():
                end -= 1
            lines[end:end] = add
        open(manifest, "w", encoding="utf-8").write("\n".join(lines) + "\n")
        say("%s: declared %s" % (crate, ", ".join(n for n, _ in items)))


def self_test():
    tmp = tempfile.mkdtemp(prefix="host_cfg_features.")
    try:
        def put(rel, text):
            p = os.path.join(tmp, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, "w", encoding="utf-8").write(text)
        put("kernel/src/a.rs", '// cfg(feature = "in-comment")\n#[cfg(feature = "hit")] fn h() {}\n'
            'fn m() { if cfg!(feature = "miss") {} }\n#[path = "deep/b.rs"]\nmod b;\nmod c;\n'
            '#[cfg(target_os = "none")]\nmod bare { fn k() { if cfg!(feature = "bare-only") {} } }\n'
            '#[cfg(not(target_os = "none"))] const X: u8 = if cfg!(feature = "miss") { 1 } else { 0 };\n'
            '#[allow(unexpected_cfgs)]\n#[path = "deep/quiet.rs"]\nmod quiet;\n')
        put("kernel/src/deep/quiet.rs", '#[cfg(feature = "quiet-only")] fn q() {}\n')
        put("kernel/src/deep/b.rs", '#[cfg_attr(any(feature = "hit", not(feature = "nested-miss")), inline)] fn b() {}\n')
        put("kernel/src/c.rs", '#[cfg(all(feature = "child-miss"))] fn c() {}\n')
        put("kernel/src/other.rs", '#[cfg(feature = "unreached")] fn o() {}\n')
        put("tests/host/one-tests/Cargo.toml", '[package]\nname = "one"\n\n[features]\nhit = []\n\n[profile.release]\nopt-level = 1\n')
        put("tests/host/one-tests/src/lib.rs", '#[path = "../../../../kernel/src/a.rs"]\npub mod a;\n')
        put("tests/host/one-tests/shims/s/Cargo.toml", '[package]\nname = "s"\n\n[lints.rust]\n'
            "unexpected_cfgs = { level = \"warn\", check-cfg = ['cfg(feature, values(\"miss\", \"nested-miss\"))'] }\n")
        put("tests/host/one-tests/shims/s/src/lib.rs", '#[path = "../../../../../../kernel/src/a.rs"]\nmod a;\n')
        put("tests/host/quiet-tests/Cargo.toml", '[package]\nname = "q"\n\n[lints.rust]\nunexpected_cfgs = "allow"\n')
        put("tests/host/quiet-tests/src/lib.rs", '#[path = "../../../../kernel/src/a.rs"]\nmod a;\n')
        found, notes = findings(tmp)
        want = [("tests/host/one-tests", "child-miss", "kernel/src/c.rs"),
                ("tests/host/one-tests", "miss", "kernel/src/a.rs"),
                ("tests/host/one-tests", "nested-miss", "kernel/src/deep/b.rs"),
                ("tests/host/one-tests/shims/s", "child-miss", "kernel/src/c.rs"),
                ("tests/host/one-tests/shims/s", "hit", "kernel/src/a.rs")]
        if sorted(found) != want:
            print("host_cfg_features self-test: found %r, want %r" % (sorted(found), want))
            return 1
        if not any(n.startswith("tests/host/quiet-tests:") for n in notes):
            print("host_cfg_features self-test: the allowed crate was not noted: %r" % notes)
            return 1
        fix(tmp, found, say=lambda _: None)
        again, _ = findings(tmp)
        toml = open(os.path.join(tmp, "tests/host/one-tests/Cargo.toml"), encoding="utf-8").read()
        if again or toml.index("miss = []") > toml.index("[profile.release]"):
            print("host_cfg_features self-test: --fix left %r or wrote outside [features]:\n%s" % (again, toml))
            return 1
        return 0
    finally:
        shutil.rmtree(tmp)


def main(argv):
    if "--self-test" in argv:
        return self_test()
    root = os.path.realpath(azos_tools.ROOT)
    found, notes = findings(root)
    for n in notes:
        print("note: " + n)
    for crate, name, src in found:
        print("%s: %s (from %s)" % (crate, name, src))
    if found and "--fix" in argv:
        fix(root, found)
        return 0
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
