#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Remove the comments a script can judge: separators, commented-out code, restatements.

  comment_strip.py --dry-run [PATH...]   counts per class and per file; changes nothing
  comment_strip.py --apply PATH...       rewrite those .rs/.S files (a directory: its tracked ones)
  comment_strip.py --self-test           canaries on fixtures

A candidate is a whole-line `//` comment outside any string, raw string or block
comment. Four classes, applied until nothing changes (so a second run is a no-op):

  banner   a block of rule lines (`// -----`, `// =====`, box art) with no letters or
           digits, or the rule lines at the top or bottom of a block that has text
  empty    a lone `//`, or a `//` at the top or bottom of a block
  code     a block whose every line parses as Rust (statement, item, attribute, brace,
           match arm); .rs only
  restate  a one-line comment of at most six words whose words are all the identifiers
           of the next code line (or an operator's name: `increment` for `+=`)

Never touched: `///` and `//!`, a trailing comment after code, block comments, a block
holding SAFETY, a licence word or a reason word (why, because, must, never, order, ...),
a restating comment with punctuation, the line above `#[test]` or a test function, and in
.S files anything but separators (`//` and `#` rule lines, a lone `//`). Code-class blocks
are judged on their strings and nested comments only: an identifier named `order` is code.
Blank lines the removal leaves doubled, or next to a brace, go with it.

third_party/ is skipped. The tracked files come from `git ls-files`.
"""

import argparse
import contextlib
import io
import os
import random
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import codestrip  # noqa: E402
import comment_ratio  # noqa: E402
import test_names  # noqa: E402

ROOT = azos_tools.ROOT
CLASSES = ("banner", "empty", "code", "restate")
SKIP_DIRS = ("third_party/",)

PROTECTED = set("""why because must never invariant invariants race order ordering lock locks locked abi linux spec
safety safe unsafe todo fixme xxx hack note warn warning bug workaround caveat spdx license licence copyright permission
warranty since otherwise however but although unless should ensure ensures guarantee guarantees assume assumes
assumption required requires careful beware dangerous hardware errata erratum quirk deadlock panic atomic atomics
fence barrier rfc section chapter table not no nor without neither nothing none only""".split())
MARKERS = re.compile(r"SAFETY|SPDX|Copyright|Licen[sc]e|\b(?:TODO|FIXME|XXX|HACK)\b", re.I)

RULE = re.compile(r"^[-=_*#~/\\\u2500-\u2503\u2550]{3,}$")
BOX = re.compile(r"^[-=_*#~/\\+|<>^ \u2500-\u259f]{3,}$")

CODE_STRONG = [re.compile(p) for p in (
    r"^#!?\[[^\]]*\]$",
    r"^(pub(\([\w: ]+\))?\s+)?(let|const|static|use|type|mod|extern crate)\b.*;$",
    r"^(return|break|continue)\b[^.]*;$",
    r"^(pub(\([\w: ]+\))?\s+)?(unsafe\s+|const\s+|async\s+|extern\s+\"C\"\s+)*(fn|struct|enum|impl|trait|mod|union)\b.*[{;]$",
    r"^(\}\s*)?(else if|else|if|while|for|match|loop|unsafe)\b.*\{$",
    r"^[\w:|\s()\"'&_.]+=>\s.*[,{]$",
)]
CODE_WEAK = [re.compile(p) for p in (
    r"^[}\])]+[,;]?$",
    r"^\{$",
    r"^\w+\s*:\s*[^\s].*,$",
    r"^[\w:.]+(::<[^>]*>)?\([^()]*\)(\.\w+(\([^()]*\))?)*\??,?$",
    r"^\.\w+(::<[^>]*>)?\(.*\)[,;]?$",
)]
STMT_END = re.compile(r";$")
STMT_HINT = re.compile(r"[(=\[]|::|\.\w|->|!")
BARE_RUN = re.compile(r"(?:\b[A-Za-z]+\b ){4,}\b[A-Za-z]+\b")

STOP = set("a an the to of is are be it its this that and then so we now here as".split())
OPS = [
    ("+=", "add increment inc plus sum bump"), ("-=", "sub decrement dec minus subtract"),
    (" + ", "add plus sum"), (" - ", "sub minus subtract"), (" * ", "multiply mul times"),
    (" / ", "divide div"), (" = ", "set assign store init initialize update"),
    ("==", "equal equals compare check"), ("!=", "differ compare check"),
    ("<", "compare check less"), (">", "compare check greater"),
    ("&&", "and both"), ("||", "or either"), ("!", "not negate"),
    ("(", "call invoke run"), ("[", "index"), ("&", "ref reference borrow"),
    ("?", "propagate error"), (" as ", "cast convert"),
]
KEYWORDS = {
    "return": "return give yield", "break": "stop exit leave", "continue": "skip next",
    "loop": "loop iterate repeat", "while": "loop iterate repeat", "for": "loop iterate repeat each over",
    "if": "check when whether test", "let": "create define declare bind get compute init",
    "fn": "function define declare", "match": "switch dispatch handle", "use": "import",
    "struct": "define type", "mut": "mutable",
}
MAX_WORDS = 6
DIRECTIONS = set("to from into onto".split())
VERBS = set("""add append assign bump call check clear compare compute copy count create decrement disable divide drop
enable exit fetch fill flush free get increment init initialize insert iterate load loop mask multiply pop print push read
release reset return set skip store subtract sum unmask update wait write""".split())


def tracked(root):
    out = subprocess.run(["git", "-C", root, "ls-files", "-z"], check=True, capture_output=True)
    names = os.fsdecode(out.stdout).split("\0")
    checkout = os.path.realpath(root)
    return [p for p in sorted(names) if p.endswith((".rs", ".S")) and not p.startswith(SKIP_DIRS)
            and os.path.realpath(os.path.join(root, p)) == os.path.join(checkout, p)
            and os.path.isfile(os.path.join(root, p))]


def asm_hash_rule(line):
    s = line.lstrip(" \t")
    return s.startswith("#") and "/*" not in s and "*/" not in s and RULE.fullmatch(s[1:].strip().replace(" ", ""))


def code_starts(text, rust):
    """One bool per line: does it begin outside block comments, and a `//` line outside strings too.

    Each line gets a marker that tools/lib/codestrip.py keeps in code and strings and drops in
    block comments; of a `//` line in code only the marker and the indent are left."""
    lines = text.split("\n")
    if rust:
        groups = [[k] for k in range(len(lines))]
    else:
        lines = [l.replace("#", "//", 1) if asm_hash_rule(l) else l for l in lines]
        groups = splice_groups(lines)
    logical = ["".join(lines[k].rstrip(" \t")[:-1] for k in g[:-1]) + lines[g[-1]] for g in groups]
    marked = codestrip.strip_c("\n".join("\x01" + l for l in logical), rust).split("\n")
    out = [False] * len(lines)
    for g, l, m in zip(groups, logical, marked):
        out[g[0]] = m.startswith("\x01") and (not l.lstrip(" \t").startswith("//") or not m[1:].strip())
    return out


def splice_groups(lines):
    """The physical lines of each logical line: the preprocessor joins a line ending in a backslash
    to the next one before it sees comments, so `/\\` then `*` opens a block comment."""
    groups, cur = [], []
    for k, l in enumerate(lines):
        cur.append(k)
        if not continues(l):
            groups.append(cur)
            cur = []
    if cur:
        groups.append(cur)
    return groups


def kind_of(line, at_code):
    """'doc', 'inner', 'plain' for a whole-line comment outside strings, else None."""
    s = line.lstrip(" \t")
    if not at_code or not s.startswith("//"):
        return None
    if s.startswith("//!"):
        return "inner"
    if s.startswith("///") and not s.startswith("////"):
        return "doc"
    return "plain"


def body_of(line):
    return line.lstrip(" \t")[2:].strip()


def protected_prose(text):
    return bool(MARKERS.search(text)) or any(w in PROTECTED for w in re.findall(r"[a-z]+", text.lower()))


def code_kind(body):
    b = body.strip()
    if not b:
        return None
    if any(p.match(b) for p in CODE_STRONG):
        return "strong"
    prose = BARE_RUN.search(b) or re.search(r"[a-z]\. [A-Z]", b)
    if not prose and STMT_END.search(b) and STMT_HINT.search(b):
        return "strong"
    if not prose and any(p.match(b) for p in CODE_WEAK):
        return "weak"
    return None


RUST_KW = set("""as async await break const continue crate dyn else enum extern fn for if impl in let loop match mod move
mut pub ref return self Self static struct super trait type union unsafe use where while""".split())


def syntax_ok(line):
    """No two operands (identifiers, numbers, literals) side by side: prose is not a Rust fragment."""
    s = re.sub(r"/\*.*?\*/", " ", line)
    s = re.sub(r'"(?:\\.|[^"\\])*"', " \0 ", s).split("//")[0]
    s = re.sub(r"'(?:\\.[^']*|[^'\\])'", " \0 ", s)
    s = re.sub(r"'\w+", " ' ", s)
    prev = False
    for t in re.findall(r"[A-Za-z_]\w*|\d\w*|\0|\S", s):
        operand = t == "\0" or (t[0].isalnum() or t[0] == "_") and t not in RUST_KW
        if operand and prev:
            return False
        prev = operand
    return True


def code_tokens(line):
    s = re.sub(r"/\*.*?\*/", " ", line)
    s = re.sub(r'"(?:\\.|[^"\\])*"', " \0 ", s).split("//")[0]
    s = re.sub(r"'(?:\\.[^']*|[^'\\])'", " \0 ", s)
    return re.findall(r"[A-Za-z_]\w*|\d\w*|\0|\S", s)


def prose_word_in_code(line):
    """A reason word reads as an identifier only next to punctuation: `order =`, `lock()`, `Ordering::`;
    between two words (`use only if idle;`) it is prose."""
    toks = code_tokens(line)
    for i, t in enumerate(toks):
        if (t[0].isalpha() or t[0] == "_") and t not in RUST_KW and protected_prose(t):
            near = [toks[j] for j in (i - 1, i + 1) if 0 <= j < len(toks)]
            if not any(not (n[0].isalnum() or n[0] in "_\0") for n in near):
                return True
    return False


def code_block_ok(bodies):
    """Every non-empty line is code and one of them is a statement or an item."""
    kinds = [code_kind(b) for b in bodies if b]
    if not kinds or None in kinds or "strong" not in kinds or not all(syntax_ok(b) for b in bodies):
        return False
    if any(prose_word_in_code(b) for b in bodies):
        return False
    for b in bodies:
        quoted = " ".join(re.findall(r'"[^"]*"', b) + re.findall(r"/\*(.*?)(?:\*/|$)", b)) + " " + (
            b.split("//", 1)[1] if "//" in b else "")
        if protected_prose(quoted):
            return False
    return True


def subwords(ident):
    ident = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", ident)
    return [w for w in re.split(r"[_\s]+", ident.lower()) if w]


def stem(w):
    for suf in ("ing", "ed", "es", "s"):
        if len(w) > len(suf) + 2 and w.endswith(suf):
            return w[:-len(suf)]
    return w


def restates(comment, code, protect=True):
    """Is every content word of the comment an identifier word of `code` or an operator's name?"""
    if not re.fullmatch(r"[A-Za-z0-9 ]+", comment) or (protect and protected_prose(comment)):
        return False
    words = comment.lower().split()
    if len(words) > MAX_WORDS:
        return False
    masked = re.sub(r'"(?:\\.|[^"\\])*"', lambda m: "_" * len(m.group()), code)
    if "//" in masked:
        code = code[:masked.index("//")]
    seq = [sw for ident in re.findall(r"[A-Za-z_][A-Za-z0-9_]*|\d+", code) for sw in subwords(ident)]
    direct = set(seq)
    code_dirs = direct & DIRECTIONS
    if code_dirs and set(words) & DIRECTIONS != code_dirs:
        return False
    content = [w for w in words if w not in STOP or w in direct]
    if len(content) < 2 or content[0] not in VERBS and stem(content[0]) not in VERBS:
        return False
    syn = set()
    for op, names in OPS:
        if op in code:
            syn.update(names.split())
    for kw, names in KEYWORDS.items():
        if kw in direct:
            syn.update(names.split())

    def at(w):
        for i, d in enumerate(seq):
            if stem(w) == stem(d) or (len(d) >= 3 and w.startswith(d)) or (len(d) >= 4 and len(w) >= 4 and d.startswith(w)):
                return i
        return -1

    hits = loose = 0
    places = []
    for w in content:
        i = at(w)
        if i >= 0:
            hits += 1
            places.append(i)
        elif w in syn:
            loose += 1
    return hits >= 1 and hits + loose == len(content) and places == sorted(places)


def is_test_site(code):
    c = code.strip()
    fn = test_names.FN_RE.match(c)
    return test_names.TEST_ATTR.match(c) or (fn and "test" in fn[1])


def blocks(kinds):
    """[(first, last)] of consecutive plain-comment lines."""
    out, i = [], 0
    while i < len(kinds):
        if kinds[i] == "plain":
            j = i
            while j + 1 < len(kinds) and kinds[j + 1] == "plain":
                j += 1
            out.append((i, j))
            i = j + 1
        else:
            i += 1
    return out


def pass_once(lines, starts, rust, protect, want):
    """{index: class} of the lines to remove in this pass."""
    kinds = [kind_of(l, a) for l, a in zip(lines, starts)]
    test_lines = {n for n, _ in test_names.tests_in("\n".join(lines))} if rust and protect else set()
    drop = {}
    for a, b in blocks(kinds):
        if rust and protect and b + 1 < len(lines) and (b + 2 in test_lines or is_test_site(lines[b + 1])):
            continue
        bodies = [body_of(lines[k]) for k in range(a, b + 1)]
        text = "\n".join(bodies)
        if protect and (MARKERS.search(text) or (protected_prose(text) and not code_block_ok(bodies))):
            continue
        alnum = any(re.search(r"[A-Za-z0-9]", x) for x in bodies)
        if "banner" in want and not alnum and all(BOX.match(x) or not x for x in bodies):
            for k in range(a, b + 1):
                drop[k] = "empty" if not bodies[k - a] else "banner"
            continue
        if "banner" in want:
            for k in (a, b):
                if RULE.match(bodies[k - a].replace(" ", "")):
                    drop[k] = "banner"
        if "empty" in want:
            for k in (a, b):
                if not bodies[k - a]:
                    drop[k] = "empty"
        if "code" in want and rust and code_block_ok(bodies):
            for k in range(a, b + 1):
                drop[k] = "empty" if not bodies[k - a] else "code"
            continue
        if "restate" in want and rust and a == b and a + 1 < len(lines):
            nxt = lines[a + 1]
            ns = nxt.lstrip(" \t")
            if ns and not ns.startswith(("//", "/*")):
                if re.search(r"[A-Za-z_]", ns) and restates(bodies[0], ns, protect):
                    drop[a] = "restate"
    return drop


def continues(line):
    return line.rstrip(" \t").endswith("\\")


def tidy(lines, idx, gone):
    """Remove `gone`, and the blank lines that would double, follow a `{` or precede a `}`."""
    kept = [k for k in range(len(lines)) if k not in gone]
    kill = set()
    for pos, k in enumerate(kept):
        prev = kept[pos - 1] if pos else -1
        if prev == k - 1:
            continue
        top = pos == 0 or lines[kept[pos - 1]].strip() == "" and (
            pos == 1 or lines[kept[pos - 2]].rstrip().endswith("{") or lines[kept[pos - 2]].strip() == "")
        after_open = pos > 0 and lines[prev].rstrip().endswith("{")
        if lines[k].strip() == "" and (top or after_open or (pos > 0 and lines[prev].strip() == "")) and not (
                pos > 0 and continues(lines[prev])):
            kill.add(k)
        if pos > 0 and lines[prev].strip() == "" and (lines[k].lstrip().startswith("}") or top) and not (
                pos > 1 and continues(lines[kept[pos - 2]])):
            kill.add(prev)
    kept = [k for k in kept if k not in kill]
    return [lines[k] for k in kept], [idx[k] for k in kept]


def strip_text(text, rust=True, protect=True, want=CLASSES):
    """(new text, [(original 1-based line, class, comment, next line)])."""
    if "\r" in text:
        return text, []
    lines = text.split("\n")
    idx = list(range(len(lines)))
    removed = []
    while True:
        t = "\n".join(lines)
        starts = code_starts(t, rust)
        drop = pass_once(lines, starts, rust, protect, want) if rust else asm_pass(lines, starts, protect, want)
        drop = {k: c for k, c in drop.items() if not continues(lines[k]) and not (k and continues(lines[k - 1]))}
        if not drop:
            break
        for k in sorted(drop):
            nxt = lines[k + 1] if k + 1 < len(lines) else ""
            removed.append((idx[k] + 1, drop[k], lines[k].strip(), nxt.strip()))
        lines, idx = tidy(lines, idx, set(drop))
    return "\n".join(lines), removed


def asm_pass(lines, starts, protect, want):
    """.S: the `//` separators and empties as in Rust, plus `#` rule lines; never an instruction comment."""
    drop = pass_once(lines, starts, False, protect, want)
    if "banner" in want:
        for k, (l, a) in enumerate(zip(lines, starts)):
            if a and asm_hash_rule(l):
                drop[k] = "banner"
    return drop


def scan_files(root, paths, protect=True, want=CLASSES):
    """{path: (new text, removed, old text)} for the files a removal changes, plus the counts."""
    res = {}
    for p in paths:
        with open(os.path.join(root, p), encoding="utf-8", errors="surrogateescape", newline="") as f:
            old = f.read()
        new, rem = strip_text(old, p.endswith(".rs"), protect, want)
        if rem:
            res[p] = (new, rem, old)
    return res


def comment_lines(root, paths):
    tot = {"doc": 0, "inner": 0, "plain": 0}
    for p in paths:
        if p.endswith(".rs"):
            with open(os.path.join(root, p), encoding="utf-8", errors="replace") as f:
                _, n = comment_ratio.classify(f.read())
            for k in tot:
                tot[k] += n[k]
    return tot


def expand(root, args):
    allp = tracked(root)
    out = []
    for a in args:
        rel = os.path.relpath(os.path.abspath(a), root)
        hit = [p for p in allp if rel == "." or p == rel or p.startswith(rel.rstrip("/") + "/")]
        if not hit:
            print("comment_strip: no tracked .rs/.S file under %s" % a, file=sys.stderr)
            return None
        out.extend(hit)
    return sorted(set(out))


def report(root, paths, show_files, sample, seed, protect=True):
    res = scan_files(root, paths, protect)
    per = {c: 0 for c in CLASSES}
    for p, (_, rem, _) in res.items():
        for r in rem:
            per[r[1]] += 1
    rust_total = sum(len(rem) for p, (_, rem, _) in res.items() if p.endswith(".rs"))
    cl = comment_lines(root, paths)
    print("files scanned %d, changed %d" % (len(paths), len(res)))
    for c in CLASSES:
        print("  %-8s %d" % (c, per[c]))
    allc = sum(cl.values())
    print("removed %d of %d Rust comment lines (%.2f %%); of %d plain comment lines %.2f %%"
          % (rust_total, allc, 100.0 * rust_total / max(allc, 1), cl["plain"], 100.0 * rust_total / max(cl["plain"], 1)))
    rows = sorted(((len(r[1]), p) for p, r in res.items()), reverse=True)
    for n, p in (rows if show_files else rows[:20]):
        print("  %6d  %s" % (n, p))
    if sample:
        flat = [(p, r) for p, (_, rem, _) in sorted(res.items()) for r in rem]
        rnd = random.Random(seed)
        for p, r in rnd.sample(flat, min(sample, len(flat))):
            print("%s:%d [%s] %s  >>  %s" % (p, r[0], r[1], r[2], r[3]))
    return 0


def write_files(root, res):
    """Write each new text unless the file changed since the scan; [paths left alone]."""
    stale = []
    for p, (new, _, old) in sorted(res.items()):
        full = os.path.join(root, p)
        with open(full, encoding="utf-8", errors="surrogateescape", newline="") as f:
            if f.read() != old:
                stale.append(p)
                continue
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(full), prefix=".comment_strip.")
        try:
            with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
                f.write(new)
            os.chmod(tmp, os.stat(full).st_mode & 0o7777)
            os.replace(tmp, full)
        except BaseException:
            os.unlink(tmp)
            raise
    return stale


def apply(root, paths):
    res = scan_files(root, paths)
    stale = write_files(root, res)
    for p in stale:
        print("comment_strip: %s changed since the scan, left alone" % p, file=sys.stderr)
    print("comment_strip: rewrote %d of %d files, removed %d lines"
          % (len(res) - len(stale), len(paths), sum(len(r[1]) for p, r in res.items() if p not in stale)))
    return 1 if stale else 0


def self_test():
    bad = []

    def expect(what, ok):
        if not ok:
            bad.append(what)

    def run(src, **kw):
        return strip_text(src, **kw)[0]

    def kept(src, **kw):
        return run(src, **kw) == src

    expect("rule edges go, title stays",
           run("fn a() {}\n// ------\n// Title\n// ------\nfn b() {}\n") == "fn a() {}\n// Title\nfn b() {}\n")
    expect("titled rule stays", kept("// ---- Title ----\nfn b() {}\n"))
    expect("interior rule stays", kept("// a\n// ----\n// b\nfn b() {}\n"))
    expect("pure box art goes", run("fn a() {}\n// +----+\n// |    |\n// +----+\nfn b() {}\n") == "fn a() {}\nfn b() {}\n")
    expect("labelled box stays", kept("// +----+\n// | A  |\n// +----+\nfn b() {}\n"))
    expect("slash banner goes", run("//////////\nfn b() {}\n") == "fn b() {}\n")
    expect("lone empty goes", run("fn a() {}\n//\nfn b() {}\n") == "fn a() {}\nfn b() {}\n")
    expect("empty at the edge goes", run("//\n// text here is long enough\n//\nfn b() {}\n") == "// text here is long enough\nfn b() {}\n")
    expect("interior empty stays", kept("// first paragraph\n//\n// second paragraph\nfn b() {}\n"))
    expect("doc stays", kept("/// -----\n///\n//! ====\nfn b() {}\n"))
    expect("trailing comment stays", kept("let x = 1; // -----\n"))
    expect("commented-out code goes",
           run("fn a() {\n    // let x = foo(1);\n    // if x > 2 {\n    //     bar();\n    // }\n    baz();\n}\n") == "fn a() {\n    baz();\n}\n")
    expect("code after prose stays", kept("// the old way was\n// let x = foo(1);\nfn b() {}\n"))
    expect("prose with a semicolon stays", kept("// wait for the bus; then go\nfn b() {}\n"))
    expect("SAFETY block stays", kept("// SAFETY: x\n// foo();\nunsafe { foo() }\n"))
    expect("code with a reason word in a string stays", kept('// let s = "must not";\nfn b() {}\n'))
    expect("code named order goes", run("// let order = Ordering::Acquire;\nfn b() {}\n") == "fn b() {}\n")
    expect("restating goes", run("fn a() {\n    // increment i\n    i += 1;\n}\n") == "fn a() {\n    i += 1;\n}\n")
    expect("restating by name", run("// set page size\nconst PAGE_SIZE: usize = 4096;\n") == "const PAGE_SIZE: usize = 4096;\n")
    expect("added words stay", kept("// increment i by one page\ni += 1;\n"))
    expect("a question stays", kept("// free pages?\nfree_pages();\n"))
    expect("reason word stays", kept("// increment i because overflow\ni += 1;\n"))
    expect("unit stays", kept("// 4 KiB\nconst PAGE: usize = 4096;\n"))
    expect("test fn stays", kept("// add foo test\nfn add_foo_test() {}\n"))
    expect("code above test attribute stays", kept("// return x;\n#[test]\nfn addition() {}\n"))
    expect("comment between test attribute and function stays", kept("#[test]\n// clear cache\nfn clear_cache() {}\n"))
    expect("canary: without protection the test fn comment goes",
           run("// add foo test\nfn add_foo_test() {}\n", protect=False) == "fn add_foo_test() {}\n")
    expect("a one-word label stays", kept("// ports\nlet port = 22;\n"))
    expect("a negation stays", kept("// free pages, not bytes\nfree_pages();\n"))
    expect("string content stays", kept('let s = "\n// -----\n//\n";\n'))
    expect("raw string stays", kept('let s = r#"\n// -----\n"#;\nlet t = r"\n//\n";\n'))
    expect("block comment stays", kept("/*\n// -----\n// i += 1;\n*/\nfn b() {}\n"))
    expect("nested block comment stays", kept("/* a /* b */\n//\n*/\nfn b() {}\n"))
    expect("char and lifetime do not open a string",
           run("let c = '\"';\nfn f<'a>(x: &'a str) {}\n//\nfn b() {}\n") == "let c = '\"';\nfn f<'a>(x: &'a str) {}\nfn b() {}\n")
    expect("escaped quote stays inside the string", kept('let s = "a \\" \n// ----\n";\n'))
    expect("SPDX header stays", kept("// SPDX-License-Identifier: X\n// -----\nfn b() {}\n"))
    expect("blank lines collapse", run("a();\n\n// -----\n\nb();\n") == "a();\n\nb();\n")
    expect("blank after a brace goes", run("fn a() {\n\n    // ----\n    b();\n}\n") == "fn a() {\n    b();\n}\n")
    expect("raw C string keeps its bytes", kept('let s = cr#"a"b\n// -----\n"#;\nfn b() {}\n'))
    expect("canary: a plain raw string and a raw byte string still hold",
           kept('let s = br#"a"b\n// -----\n"#;\nlet t = r#"a"b\n//\n"#;\n'))
    expect("hash rule inside assembly string stays", kept('.ascii "begin\n# ----\nend"\n', rust=False))
    expect("hash opening a CPP comment stays", kept('# /*----\n.error "unused"\n*/\n', rust=False))
    expect("define continuation keeps the next line out",
           run("#define M \\\n// -----\n.text\n", rust=False) == "#define M \\\n// -----\n.text\n")
    expect("blank after a continuation stays", run("#define M \\\n\n// ----\n}\n", rust=False) == "#define M \\\n\n}\n")
    expect("a separator that continues stays", kept("a:\n// ---- \\\n.text\n", rust=False))
    expect("prose that scans as a return stays", kept("// return only after release;\nfn b() {}\n"))
    expect("canary: a real return goes", run("// return x;\nfn b() {}\n") == "fn b() {}\n")
    expect("prose in a block comment keeps the code", kept("// let x = foo(/* must hold */ 1);\nfn b() {}\n"))
    expect("direction of the operands stays", kept("// copy dst to src\ncopy(src, dst);\n"))
    expect("an operand named a keeps its position", kept("// copy a to dst\ncopy(dst, a);\n"))
    expect("the word limit includes articles", kept("// now we increment the count of this\ncount += 1;\n"))
    expect("canary: the same direction goes", run("// copy src to dst\ncopy(src, dst);\n") == "copy(src, dst);\n")
    expect("prose in the shape of a use stays", kept("// use only if idle;\nfn b() {}\n"))
    expect("canary: a reason word next to punctuation is code",
           run("// let lock = x.lock();\nfn b() {}\n") == "fn b() {}\n")
    expect("opposite direction in the name stays", kept("// copy dst to src\ncopy_dst_from_src();\n"))
    expect("canary: the same direction in the name goes",
           run("// copy dst from src\ncopy_dst_from_src();\n") == "copy_dst_from_src();\n")
    expect("words of a trailing comment are not code", kept("// wait forever\nwait(); // forever?\n"))
    expect("a block comment opened across a splice keeps its end",
           kept("/\\\n* begin\n// ----- */\n.text\n", rust=False))
    expect("canary: an unspliced separator goes",
           run("/\n* begin\n// -----\n.text\n", rust=False) == "/\n* begin\n.text\n")
    expect("CRLF file untouched", kept("// ----\r\nfn b() {}\r\n"))
    asm = "// ------\n// mov x0, x1\n//\n// ldr x2, [x0]\n# ----\n#define X 1\n.text\n"
    expect(".S separators go, instructions and paragraph breaks stay",
           run(asm, rust=False) == "// mov x0, x1\n//\n// ldr x2, [x0]\n#define X 1\n.text\n")
    once = run("// ----\n// let x = 1;\n//\n// i += 1\ni += 1;\n")
    expect("idempotent", run(once) == once)
    expect("long banner reaches a fixed point", run("// ----\n" * 21 + "// Title\n") == "// Title\n")
    expect("canary: without protection a SAFETY rule block goes",
           run("// ----\n// SAFETY\n// ----\nfn b() {}\n", protect=False) == "// SAFETY\nfn b() {}\n")
    expect("a reason word keeps a covered comment", kept("// set lock flag\nlet lock_flag = 1;\n"))
    expect("canary: without protection that comment goes",
           run("// set lock flag\nlet lock_flag = 1;\n", protect=False) == "let lock_flag = 1;\n")
    with test_names.isolated_git(), tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "third_party"))
        for rel, t in (("a.rs", "// ----\nfn a() {}\n"), ("third_party/b.rs", "// ----\nfn b() {}\n"), ("c.S", "// ----\n")):
            with open(os.path.join(d, rel), "w") as f:
                f.write(t)
        subprocess.run(["git", "init", "-q", d], check=True)
        subprocess.run(["git", "-C", d, "add", "-A"], check=True)
        expect("third_party skipped", tracked(d) == ["a.rs", "c.S"])
        write_files(d, scan_files(d, tracked(d)))
        with open(os.path.join(d, "a.rs")) as f:
            expect("apply rewrites", f.read() == "fn a() {}\n")
        with open(os.path.join(d, "third_party/b.rs")) as f:
            expect("apply leaves third_party", f.read().startswith("// ----"))
        expect("second apply finds nothing", scan_files(d, tracked(d)) == {})
        with open(os.path.join(d, "a.rs"), "w") as f:
            f.write("// ----\nfn a() {}\n")
        res = scan_files(d, ["a.rs"])
        with open(os.path.join(d, "a.rs"), "w") as f:
            f.write("// ----\nfn a() { edited(); }\n")
        expect("a file edited after the scan is left alone", write_files(d, res) == ["a.rs"])
        with open(os.path.join(d, "a.rs")) as f:
            expect("the edit survives", f.read() == "// ----\nfn a() { edited(); }\n")
        src = ("fn a() {\n    // ----------\n    // let x = foo(1);\n    // bar(x);\n\n"
               "    // Keep the queue full so the device never stalls.\n    baz();\n}\n")
        with open(os.path.join(d, "a.rs"), "w") as f:
            f.write(src)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            report(d, ["a.rs"], True, 0, 0)
        with open(os.path.join(d, "a.rs")) as f:
            expect("dry-run changes nothing", f.read() == src)
        expect("dry-run counts the separator", "  banner   1\n" in out.getvalue())
        expect("dry-run counts the commented-out code", "  code     2\n" in out.getvalue())
        expect("canary: the real comment stays", "Keep the queue full" in strip_text(src)[0])
    for b in bad:
        print("comment_strip self-test: FAIL " + b)
    if not bad:
        print("comment_strip self-test: ok")
    return 1 if bad else 0


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    flags = [a for a in argv if a.startswith("--")]
    args = [a for a in argv if not a.startswith("--")]
    if "--apply" in flags and (flags != ["--apply"] or not args):
        print("usage: comment_strip.py --apply PATH...", file=sys.stderr)
        return 2
    if "--apply" in flags:
        paths = expand(ROOT, args)
        return 2 if paths is None else apply(ROOT, paths)
    if "--dry-run" in flags:
        parser = argparse.ArgumentParser(allow_abbrev=False)
        parser.add_argument("--dry-run", action="store_true")
        parser.add_argument("--files", action="store_true")
        parser.add_argument("--sample", type=int, default=0)
        parser.add_argument("--seed", type=int, default=0)
        parser.add_argument("paths", nargs="*")
        opts = parser.parse_intermixed_args(argv)
        if opts.sample < 0:
            parser.error("--sample must be nonnegative")
        paths = expand(ROOT, opts.paths) if opts.paths else tracked(ROOT)
        return 2 if paths is None else report(ROOT, paths, opts.files, opts.sample, opts.seed)
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
