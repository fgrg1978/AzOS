#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""One overflow rule for the ring-0 parsers of untrusted input: arithmetic that refuses, never one that panics.

The kernel's release profile keeps overflow-checks on and panics abort, so an overflow on bytes
from a wire, a medium or the firmware is a board reset. In a ring-0 parser the arithmetic on such
values is written `checked_*` (refuse the input), `saturating_*` (a bound that is meant), or
`wrapping_*` (sequence numbers, sums). A ring-0 parser is a tracked .rs file of the kernel
workspace (kernel/, crates/) under RING0_PARSERS, or whose name has a parser word
(parser_shared_state_lint.PARSER_WORDS); tests, #[cfg(test)] modules and const items are out.

A site is a binary `+ - * <<` or its compound assignment with a value on the left and a value on
the right; two plain numbers, trait bounds (`Copy + Send`) and a keyword on the left (`&mut *p`,
`return -1`) are not. Each file with sites has a row `path<TAB>count` in
tools/lint/areas/<owner>/overflow_policy.tsv, and the count only goes down:

  a file above its row, or a file with sites and no row            FAIL: use checked arithmetic
  a file below its row, a row whose file is out of scope or gone   FAIL until --update lowers it
  a row in the shard of an area that does not own its path         FAIL

  overflow_policy_lint.py              check the tree against the tables (the gate row)
  overflow_policy_lint.py --report     every file in scope, its count and its row
  overflow_policy_lint.py --sites PATH the sites of one file, with their line numbers
  overflow_policy_lint.py --update     lower the rows to the counts and drop the stale ones; raises none
  overflow_policy_lint.py --self-test  the tool's own canaries, on fixtures
"""
import glob
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import codestrip  # noqa: E402
from parser_shared_state_lint import PARSER_WORDS  # noqa: E402

ROOT = azos_tools.ROOT
TABLE = "overflow_policy.tsv"
RING0 = ("kernel/", "crates/")
RING0_PARSERS = (
    "crates/net/stack/src/",
    "crates/fs/src/fat32", "crates/fs/src/azvol/", "crates/fs/src/probe.rs",
    "crates/drivers/block/src/partition.rs", "crates/drivers/api/src/partition.rs",
    "crates/drivers/usb/src/usbcore/desc.rs",
    "crates/drivers/dtb/src/",
    "crates/core/devif/src/acpi", "crates/drivers/tpm/src/acpi.rs",
    "kernel/src/entry/x86_64/ext/acpi_service.rs",
    "crates/core/image/src/elf",
)
KEYWORDS = {"mut", "return", "in", "if", "while", "match", "let", "ref", "move", "break", "yield", "else", "dyn", "impl",
            "where", "as", "const", "static"}
STRING = re.compile(r'b?"(?:\\.|[^"\\])*"|b?\'(?:\\.|[^\'\\])\'')
SITE = re.compile(r"([\w')\]])[ \t]*(<<=?|[+\-*]=?)[ \t]*(?=[\w(&!*\-\[])")
LEFT = re.compile(r"('?)(\w+)$")
RIGHT = re.compile(r"[ \t]*(\w+)")
CONST_NAME = re.compile(r"[A-Z][A-Z0-9_]*")
# `asm` is reassembly in ring 3; in ring 0 it names the inline-assembly files of the entry code.
NOT_PARSERS = {"asm"}
NUMBER = re.compile(r"(?:0x[0-9a-fA-F_]+|0b[01_]+|0o[0-7_]+|\d[\d_]*)(?:[iu](?:8|16|32|64|128|size))?")
TEST_MOD = re.compile(r"#\[cfg\((?:test|all\(test[^\]]*|any\(test[^\]]*)\)\]\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{")
CONST_ITEM = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const|static)\s+[A-Z_][A-Z0-9_]*\s*:")


def in_scope(path):
    if not path.endswith(".rs") or not path.startswith(RING0) or "/tests/" in path or "/benches/" in path:
        return False
    stem = os.path.basename(path)[:-3]
    return path.startswith(RING0_PARSERS) or any(w in PARSER_WORDS - NOT_PARSERS for w in re.split(r"[_-]", stem))


def constant(token):
    """A number or a CONST: an overflow between two of them is a compile error, not a reset."""
    return bool(NUMBER.fullmatch(token) or CONST_NAME.fullmatch(token))


def blank_test_modules(src):
    """The bodies of #[cfg(test)] modules as blank lines, line numbers kept."""
    out, at = [], 0
    for m in TEST_MOD.finditer(src):
        if m.start() < at:
            continue
        depth, i = 1, m.end()
        while i < len(src) and depth:
            depth += {"{": 1, "}": -1}.get(src[i], 0)
            i += 1
        out.append(src[at:m.start()])
        out.append(re.sub(r"[^\n]", "", src[m.start():i]))
        at = i
    out.append(src[at:])
    return "".join(out)


def camel(w):
    return bool(w) and w[0].isupper() and any(c.islower() for c in w)


def sites(path, src):
    """(line number, text) of every arithmetic site of a file."""
    text = blank_test_modules(codestrip.strip(path, src))
    found, const_depth = [], 0
    for n, raw in enumerate(text.split("\n"), 1):
        line = STRING.sub('""', raw)
        if const_depth or CONST_ITEM.match(line):
            const_depth = 0 if line.rstrip().endswith(";") else 1
            continue
        for m in SITE.finditer(line):
            lm = LEFT.search(line, 0, m.start(1) + 1)
            quote, left = (lm.group(1), lm.group(2)) if lm else ("", "")
            rm = RIGHT.match(line, m.end())
            right = rm.group(1) if rm else ""
            if quote or left in KEYWORDS or (camel(left) and camel(right)):
                continue
            if constant(left) and constant(right):
                continue
            found.append((n, raw.strip()))
    return found


def scan(root):
    out = subprocess.run(["git", "ls-files", "-z", "--", "*.rs"], cwd=root, capture_output=True, text=True, check=True).stdout
    counts = {}
    for f in sorted(out.split("\0")):
        if in_scope(f) and os.path.isfile(os.path.join(root, f)):
            with open(os.path.join(root, f), encoding="utf-8", errors="replace") as fh:
                counts[f] = len(sites(f, fh.read()))
    return counts


def shards(root):
    return sorted(glob.glob(os.path.join(root, "tools/lint/areas/*", TABLE)))


def rows(root):
    """{path: (count, shard area)}; a malformed or repeated row is a failure of its own."""
    out, bad = {}, []
    for shard in shards(root):
        area = os.path.basename(os.path.dirname(shard))
        with open(shard, encoding="utf-8") as fh:
            for n, line in enumerate(fh, 1):
                if not line.strip() or line.startswith("#"):
                    continue
                path, _, count = line.rstrip("\n").partition("\t")
                if not count.strip().isdigit():
                    bad.append("%s:%d: not `path<TAB>count`" % (shard, n))
                elif path in out:
                    bad.append("%s: listed twice" % path)
                else:
                    out[path] = (int(count), area)
    return out, bad


def judge(counts, table, owner_of):
    fails = []
    for path, n in sorted(counts.items()):
        base = table.get(path, (0, None))[0]
        if n > base:
            fails.append("%s: %d arithmetic sites, the row allows %d; write the new ones checked_/saturating_/wrapping_" % (path, n, base))
        elif n < base:
            fails.append("%s: %d sites, below its row of %d; --update lowers it" % (path, n, base))
    for path, (base, area) in sorted(table.items()):
        if path not in counts:
            fails.append("%s: out of scope or gone; --update drops the row" % path)
        elif owner_of(path) != area:
            fails.append("%s: the row is in areas/%s but its path belongs to %s" % (path, area, owner_of(path)))
    return fails


def owner_fn(root):
    import area_tables
    cache = {}

    def owner(path):
        if path not in cache:
            cache.update(area_tables.owners(root, [path]))
        return cache[path]
    return owner


HEADER = ("# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only\n"
          "# SPDX-FileCopyrightText: 2026 Fernando Rodriguez\n"
          "# Unchecked arithmetic sites in ring-0 parsers (tools/lint/overflow_policy_lint.py): path, TAB, count. It only goes down.\n")


def update(root, counts):
    """Lower every row to its file's count and drop stale rows; a count above its row stays a failure."""
    changed = 0
    for shard in shards(root):
        with open(shard, encoding="utf-8") as fh:
            lines = fh.readlines()
        keep = []
        for line in lines:
            path, _, count = line.rstrip("\n").partition("\t")
            if not line.strip() or line.startswith("#"):
                keep.append(line)
            elif path in counts and count.strip().isdigit():
                new = min(int(count), counts[path])
                keep.append("%s\t%d\n" % (path, new) if new else "")
                changed += new != int(count)
            else:
                changed += 1
        with open(shard, "w", encoding="utf-8") as fh:
            fh.writelines(keep)
    return changed


def self_test():
    bad = []

    def eq(name, got, want):
        if got != want:
            bad.append("%s: got %r, want %r" % (name, got, want))

    def n(src):
        return len(sites("crates/x/src/wire.rs", src))

    eq("canary: a sum of two fields is a site", n("let end = off + len;\n"), 1)
    eq("canary: a product and a shift are sites", n("let b = count * size; let s = v << k;\n"), 2)
    eq("canary: a compound assignment is a site", n("total += len;\nleft -= 1;\n"), 2)
    eq("canary: a call result and an index are operands", n("let x = a.len() - hdr[2];\n"), 1)
    eq("checked arithmetic is not", n("let end = off.checked_add(len)?;\nlet s = seq.wrapping_add(1);\n"), 0)
    eq("two numbers are not", n("let k = 4 * 1024;\n"), 0)
    eq("constants are not", n("let total = vfs::MAX_FILES + 1;\nlet m = PAGE << SHIFT;\n"), 0)
    eq("canary: a constant and a value are a site", n("let total = HDR::SIZE + payload.len();\n"), 1)
    eq("a const item is not", n("const MAX: usize = PAGE * 4;\npub const B: u32 = 1 << 12;\n"), 0)
    eq("a const item over lines is not", n("const T: [u8; 2] = [\n    A + 1,\n    B,\n];\nlet x = y + z;\n"), 1)
    eq("a trait bound is not", n("fn f<T: Copy + Send>(t: T) {}\n"), 0)
    eq("a lifetime bound is not", n("fn f(b: Box<dyn Fn() + 'static>) {}\n"), 0)
    eq("a deref and a unary minus are not", n("let r = &mut *p;\nreturn -1;\nlet v = -x;\n"), 0)
    eq("an arrow and a pointer type are not", n("fn f(p: *const u8) -> *mut u8 { p as *mut u8 }\n"), 0)
    eq("comments and strings are not", n("// a + b\nlet s = \"a + b\";\n"), 0)
    eq("canary: a test module is not, the code after it is",
       n("#[cfg(test)]\nmod tests {\n    fn t() { let x = a + b; }\n}\nlet y = c + d;\n"), 1)
    eq("line numbers are kept", [s[0] for s in sites("crates/x/src/wire.rs", "/* a\n b */\nlet y = c + d;\n")], [3])
    eq("scope: a ring-0 parser word", in_scope("crates/x/src/codec.rs"), True)
    eq("scope: a listed ring-0 tree", in_scope("crates/net/stack/src/tcp.rs"), True)
    eq("scope: ring 3 is not", in_scope("userspace/lib/tls/src/wire.rs"), False)
    eq("scope: other kernel code is not", in_scope("kernel/src/sched/queue.rs"), False)
    eq("scope: tests are not", in_scope("crates/net/stack/tests/wire.rs"), False)
    owner = lambda p: "net"
    eq("canary: a site with no row fails", len(judge({"p": 1}, {}, owner)), 1)
    eq("canary: a count above its row fails", len(judge({"p": 3}, {"p": (2, "net")}, owner)), 1)
    eq("a count at its row passes", judge({"p": 2}, {"p": (2, "net")}, owner), [])
    eq("a clean file with no row passes", judge({"p": 0}, {}, owner), [])
    eq("a count below its row fails until lowered", len(judge({"p": 1}, {"p": (2, "net")}, owner)), 1)
    eq("a stale row fails", len(judge({}, {"p": (2, "net")}, owner)), 1)
    eq("a row in the wrong shard fails", len(judge({"p": 2}, {"p": (2, "fs")}, owner)), 1)
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "crates/x/src"))
        os.makedirs(os.path.join(d, "tools/lint/areas/net"))
        with open(os.path.join(d, "crates/x/src/dns.rs"), "w") as fh:
            fh.write("let a = b + c;\nlet d = e * f;\n")
        with open(os.path.join(d, "crates/x/src/util.rs"), "w") as fh:
            fh.write("let a = b + c;\n")
        with open(os.path.join(d, "tools/lint/areas/net", TABLE), "w") as fh:
            fh.write(HEADER + "crates/x/src/dns.rs\t5\ncrates/x/src/gone.rs\t1\n")
        os.system("git init -q %s && git -C %s add -A" % (d, d))
        counts = scan(d)
        eq("a scan counts the parser and skips the rest", counts, {"crates/x/src/dns.rs": 2})
        eq("--update lowers one row and drops one", update(d, counts), 2)
        eq("the rows after --update", rows(d), ({"crates/x/src/dns.rs": (2, "net")}, []))
        eq("--update raises nothing", (update(d, {"crates/x/src/dns.rs": 9}), rows(d)[0]), (0, {"crates/x/src/dns.rs": (2, "net")}))
    for b in bad:
        print("overflow_policy self-test FAIL: " + b)
    if not bad:
        print("overflow_policy self-test: ok")
    return 1 if bad else 0


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    if len(argv) == 2 and argv[0] == "--sites":
        with open(os.path.join(ROOT, argv[1]), encoding="utf-8", errors="replace") as fh:
            for n, text in sites(argv[1], fh.read()):
                print("%s:%d: %s" % (argv[1], n, text))
        return 0
    counts = scan(ROOT)
    if argv == ["--update"]:
        print("overflow_policy: %d rows lowered or dropped" % update(ROOT, counts))
        return 0
    table, bad = rows(ROOT)
    if argv == ["--report"]:
        for path, n in sorted(counts.items()):
            print("%s\t%d\t%s" % (path, n, table.get(path, ("no row",))[0]))
        return 0
    if argv:
        print(__doc__)
        return 2
    fails = bad + judge(counts, table, owner_fn(ROOT))
    for f in fails:
        print("FAIL: " + f)
    if not fails:
        print("overflow_policy ok: %d ring-0 parsers, %d unchecked sites, none grew" % (len(counts), sum(counts.values())))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
