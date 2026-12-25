#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""State shared across principals in parsers: no new global cache, interner or scratch buffer.

A parser that keeps a `static` cache, interner or scratch buffer lets one peer's input change how
a later peer's input is read or answered (a JSON key cache shared by requests did exactly that).
A parser module is a tracked .rs file whose name has a parser word (wire, codec, dns, dhcp, ...) or
that sits under a network-facing tree (NET_TREES); tests and third_party are out. Inside one, a
`static` is flagged by the shape of its type, never by its name: it is `static mut`, sits in a
`thread_local!` or `lazy_static!`, or its type holds shared-mutable storage (SpinLock, Mutex,
UnsafeCell, RefCell, OnceCell, Lazy, AtomicPtr, Cache, ...). The type is followed through the
`type`, `struct`, `enum` and `union` definitions of the same crate, so a cache wrapped in an
aliased or neutrally named newtype (in any file of the crate) is found. Plain atomics and read-only
tables are not.

Every flagged static has a row `path::NAME<TAB>reason` in tools/lint/areas/<owner>/parser_shared_state.tsv:
a real reason says why no principal can see another's bytes (keyed by an authenticated tuple, wiped
on release, one principal); `unreviewed` is today's debt. The check fails for a flagged static with
no row, for a row whose static is gone or whose reason is empty, for a row in the shard of an area
that does not own its path, and for more `unreviewed` rows than UNREVIEWED_MAX. The number only
goes down: lower it when a row gets a reason, `--update` drops the stale rows and adds none.

  parser_shared_state_lint.py              check the tree against the tables (the gate row)
  parser_shared_state_lint.py --report     the flagged statics and their rows
  parser_shared_state_lint.py --update     drop the rows whose static is gone
  parser_shared_state_lint.py --self-test  the tool's own canaries, on fixtures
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

ROOT = azos_tools.ROOT
TABLE = "parser_shared_state.tsv"
UNREVIEWED_MAX = 6
NET_TREES = ("userspace/lib/rpc/", "userspace/lib/quic/", "userspace/lib/tls/", "userspace/lib/zenoh/",
             "userspace/lib/mcp/", "userspace/services/rpcsrv/", "userspace/services/rpcquic/", "userspace/services/zenohd/",
             "userspace/services/mcpd/", "userspace/services/sshd/")
PARSER_WORDS = {"parse", "parser", "decode", "decoder", "codec", "wire", "asm", "reasm", "dns", "dhcp", "http", "json", "tlv",
                "asn", "der", "x509", "cbor", "descriptor", "manifest", "proto", "packet", "header",
                "handshake", "arp", "icmp", "ndp", "tftp", "mqtt", "nmea", "ubx", "elf", "idl"}
WRAPPERS = re.compile(r"\b(UnsafeCell|SpinLock|Mutex|RwLock|RefCell|Cell|OnceCell|OnceLock|LazyLock|LazyCell|Lazy|OnceObj|SetOnce|TryCell|AtomicPtr|Cache)\b")
STATIC = re.compile(r"(?m)^[ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?static[ \t]+(mut[ \t]+|ref[ \t]+)?([A-Za-z_]\w*)[ \t]*:")
DEFINITION = re.compile(r"\b(?:type|struct|enum|union)\s+([A-Za-z_]\w*)")
LOCAL_MACRO = re.compile(r"\b(thread_local|lazy_static)!\s*\{")
OPEN, CLOSE = "([{<", ")]}>"


def in_scope(path):
    if "/tests/" in path or path.startswith(("tests/", "third_party/")) or not path.endswith(".rs"):
        return False
    stem = os.path.basename(path)[:-3]
    return path.startswith(NET_TREES) or any(w in PARSER_WORDS for w in re.split(r"[_-]", stem))


def type_text(src, at):
    """The type after `NAME:` up to its `=`; None for a declaration with no initialiser."""
    depth, i = 0, at
    while i < len(src):
        c = src[i]
        if src.startswith("->", i):
            i += 2
            continue
        if c in OPEN:
            depth += 1
        elif c in CLOSE:
            depth -= 1
        elif depth <= 0 and c == "=":
            return src[at:i]
        elif depth <= 0 and c == ";":
            return None
        i += 1
    return None


def span_end(src, at, depth=0):
    """End of the item that starts at `at`: a `;` at depth 0, or the closer that ends its first body."""
    for i in range(at, len(src)):
        c = src[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth < 0 or (depth == 0 and c == "}"):
                return i
        elif c == ";" and depth == 0:
            return i
    return len(src)


def definitions(src):
    """name -> the text of its type, struct, enum or union definition (same-named ones are joined)."""
    out = {}
    for m in DEFINITION.finditer(src):
        out[m.group(1)] = out.get(m.group(1), "") + " " + src[m.end():span_end(src, m.end())]
    return out


def holds_shared_state(ty, defs):
    """True when `ty`, followed through the crate's definitions, names shared-mutable storage."""
    seen, todo, text = set(), [ty], []
    while todo:
        t = todo.pop()
        text.append(t)
        for name in re.findall(r"[A-Za-z_]\w*", t):
            if name not in seen and name in defs:
                seen.add(name)
                todo.append(defs[name])
    return bool(WRAPPERS.search(" ".join(text)))


def macro_spans(src):
    return [(m.end(), span_end(src, m.end(), 1)) for m in LOCAL_MACRO.finditer(src)]


def flagged(text, defs):
    """Names of the shared statics in a source text; `defs` are the definitions of its crate."""
    src = text.replace("\r", "")
    local = macro_spans(src)
    found = []
    for m in STATIC.finditer(src):
        ty = type_text(src, m.end())
        if ty is None:
            continue
        if (m.group(1) or "").startswith("mut") or any(a <= m.start() < b for a, b in local) or holds_shared_state(ty, defs):
            found.append(m.group(2))
    return sorted(set(found))


def crate_dirs(root):
    out = subprocess.run(["git", "ls-files", "-z", "--", "*Cargo.toml"], cwd=root, capture_output=True, text=True, check=True).stdout
    return {os.path.dirname(f) for f in out.split("\0") if f}


def crate_of(path, dirs):
    d = os.path.dirname(path)
    while d and d not in dirs:
        d = os.path.dirname(d)
    return d


def scan(root):
    out = subprocess.run(["git", "ls-files", "-z", "--", "*.rs"], cwd=root, capture_output=True, text=True, check=True).stdout
    files = sorted(f for f in out.split("\0") if f.endswith(".rs") and os.path.isfile(os.path.join(root, f)))
    dirs = crate_dirs(root)
    wanted = {crate_of(f, dirs) for f in files if in_scope(f)}
    texts, defs = {}, {}
    for f in files:
        c = crate_of(f, dirs)
        if c in wanted and "/tests/" not in f and not f.startswith(("tests/", "third_party/")):
            with open(os.path.join(root, f), encoding="utf-8", errors="replace") as fh:
                texts[f] = codestrip.strip(f, fh.read())
            for name, body in definitions(texts[f]).items():
                defs.setdefault(c, {})[name] = defs.get(c, {}).get(name, "") + body
    return ["%s::%s" % (f, n) for f in sorted(texts) if in_scope(f) for n in flagged(texts[f], defs.get(crate_of(f, dirs), {}))]


def shards(root):
    return sorted(glob.glob(os.path.join(root, "tools/lint/areas/*", TABLE)))


def rows(root):
    """(key, reason, shard area, line number) of every row."""
    out = []
    for shard in shards(root):
        area = os.path.basename(os.path.dirname(shard))
        with open(shard, encoding="utf-8") as fh:
            for n, line in enumerate(fh, 1):
                if line.strip() and not line.startswith("#"):
                    key, _, reason = line.rstrip("\n").partition("\t")
                    out.append((key, reason.strip(), area, n))
    return out


def judge(keys, table, owner_of, unreviewed_max):
    fails, seen = [], {}
    for key, reason, area, n in table:
        if key in seen:
            fails.append("%s: listed twice" % key)
        seen[key] = reason
        if key not in keys:
            fails.append("%s: no such shared static any more; --update drops the row" % key)
        elif not reason:
            fails.append("%s: the row has no reason" % key)
        if owner_of(key.split("::")[0]) != area:
            fails.append("%s: the row is in areas/%s but its path belongs to %s" % (key, area, owner_of(key.split("::")[0])))
    fails += ["%s: shared static in a parser, no row; keep no cross-principal state or list it with the reason" % k
              for k in sorted(keys) if k not in seen]
    n = sum(1 for r in seen.values() if r == "unreviewed")
    if n > unreviewed_max:
        fails.append("%d unreviewed rows, the limit is %d: the number only goes down" % (n, unreviewed_max))
    return fails


def owner_fn(root):
    import area_tables
    cache = {}

    def owner(path):
        if path not in cache:
            cache.update(area_tables.owners(root, [path]))
        return cache[path]
    return owner


def update(root, keys):
    dropped = 0
    for shard in shards(root):
        with open(shard, encoding="utf-8") as fh:
            lines = fh.readlines()
        keep = [l for l in lines if not l.strip() or l.startswith("#") or l.split("\t")[0] in keys]
        dropped += len(lines) - len(keep)
        with open(shard, "w", encoding="utf-8") as fh:
            fh.writelines(keep)
    return dropped


def self_test():
    bad = []

    def eq(name, got, want):
        if got != want:
            bad.append("%s: got %r, want %r" % (name, got, want))

    cache = "static DNS_CACHE: SpinLock<[Entry; 8]> = SpinLock::new([Entry::EMPTY; 8]);\n"
    eq("canary: a locked cache is flagged", flagged(cache, {}), ["DNS_CACHE"])
    eq("canary: a static mut is flagged", flagged("static mut TMP: [u8; 64] = [0; 64];\n", {}), ["TMP"])
    eq("canary: a thread_local is flagged", flagged("thread_local! {\n    static X: u8 = { 0 };\n}\n", {}), ["X"])
    eq("canary: a lazy_static is flagged", flagged("lazy_static! {\n    static ref T: Map = Map::new();\n}\n", {}), ["T"])
    eq("a counter is not", flagged("static SENT: AtomicU32 = AtomicU32::new(0);\n", {}), [])
    eq("a read-only table is not", flagged("static NAMES: [&str; 2] = [\"a\", \"b\"];\n", {}), [])
    eq("a name alone is not", flagged("static KEY_CACHE: Table = Table::new();\n", {}), [])
    eq("an extern declaration is not", flagged("extern \"Rust\" { static HOOK: fn(); }\n", {}), [])
    eq("a function type with an arrow", flagged("static F: SpinLock<fn() -> u8> = SpinLock::new(g);\n", {}), ["F"])
    eq("an atomic pointer is flagged", flagged("static P: AtomicPtr<Entry> = AtomicPtr::new(null_mut());\n", {}), ["P"])
    eq("canary: a try-lock or write-once cell is flagged",
       flagged("static A: TryCell<[u8; 64]> = TryCell::new([0; 64]);\nstatic B: SetOnce<Peer> = SetOnce::new();\n", {}), ["A", "B"])
    defs = definitions("struct Slot(UnsafeCell<[u8; 64]>);\ntype Guarded<T> = SpinLock<T>;\n"
                       "pub struct Memo { inner: Mutex<HashMap<u64, u64>> }\nstruct Wrapped(Memo);\nstruct Plain { n: u32 }\n"
                       "type Pair = (Plain, [u8; 4]);\nenum E { A(Cell<u8>), B }\n")
    for name, src in (("a newtype over UnsafeCell", "static S: Slot = Slot::new();"),
                      ("an alias of SpinLock", "static G: Guarded<[Entry; 8]> = Guarded::new([E; 8]);"),
                      ("a struct field holding a Mutex", "static M: Memo = Memo::new();"),
                      ("a newtype of a newtype", "static W: Wrapped = Wrapped(Memo::new());"),
                      ("an enum variant holding a Cell", "static V: E = E::B;")):
        eq("canary: %s is flagged" % name, len(flagged(src + "\n", defs)), 1)
    eq("a plain struct is not", flagged("static P: Plain = Plain { n: 0 };\n", defs), [])
    eq("a tuple alias without a wrapper is not", flagged("static T: Pair = (Plain { n: 0 }, [0; 4]);\n", defs), [])
    eq("scope: a parser file", in_scope("crates/x/src/wire.rs"), True)
    eq("scope: a net tree", in_scope("userspace/lib/rpc/src/lib.rs"), True)
    eq("scope: other code", in_scope("kernel/src/sched/queue.rs"), False)
    eq("scope: a test tree", in_scope("userspace/lib/rpc/tests/wire.rs"), False)
    owner = lambda p: "net"
    eq("a flagged static with no row fails", len(judge(["p::A"], [], owner, 0)), 1)
    eq("a row with a reason passes", judge(["p::A"], [("p::A", "keyed by node", "net", 1)], owner, 0), [])
    eq("a stale row fails", len(judge([], [("p::A", "r", "net", 1)], owner, 0)), 1)
    eq("a row without reason fails", len(judge(["p::A"], [("p::A", "", "net", 1)], owner, 0)), 1)
    eq("a row in the wrong shard fails", len(judge(["p::A"], [("p::A", "r", "fs", 1)], owner, 0)), 1)
    eq("unreviewed above the cap fails", len(judge(["p::A"], [("p::A", "unreviewed", "net", 1)], owner, 0)), 1)
    eq("unreviewed at the cap passes", judge(["p::A"], [("p::A", "unreviewed", "net", 1)], owner, 1), [])
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "crates/x/src"))
        os.makedirs(os.path.join(d, "tools/lint/areas/net"))
        with open(os.path.join(d, "crates/x/Cargo.toml"), "w") as fh:
            fh.write("")
        with open(os.path.join(d, "crates/x/src/dns.rs"), "w") as fh:
            fh.write("// static OLD_CACHE: Mutex<u8> = x;\n" + cache + "static HIDDEN: Neutral = Neutral::new();\n")
        with open(os.path.join(d, "crates/x/src/util.rs"), "w") as fh:
            fh.write("pub struct Neutral(UnsafeCell<[u8; 64]>);\nstatic NOT_A_PARSER: Mutex<u8> = Mutex::new(0);\n")
        with open(os.path.join(d, "tools/lint/areas/net", TABLE), "w") as fh:
            fh.write("# h\ncrates/x/src/dns.rs::DNS_CACHE\tkeyed\ncrates/x/src/dns.rs::GONE\tkeyed\n")
        os.system("git init -q %s && git -C %s add -A" % (d, d))
        keys = scan(d)
        eq("a scan sees a newtype defined in another file of the crate", keys,
       ["crates/x/src/dns.rs::DNS_CACHE", "crates/x/src/dns.rs::HIDDEN"])
        eq("--update drops the stale row only", update(d, keys), 1)
        eq("the kept rows", [r[0] for r in rows(d)], ["crates/x/src/dns.rs::DNS_CACHE"])
    for b in bad:
        print("parser_shared_state self-test FAIL: " + b)
    if not bad:
        print("parser_shared_state self-test: ok")
    return 1 if bad else 0


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    keys = scan(ROOT)
    if argv == ["--update"]:
        print("parser_shared_state: %d stale rows dropped" % update(ROOT, keys))
        return 0
    if argv == ["--report"]:
        reasons = {k: r for k, r, _, _ in rows(ROOT)}
        for k in keys:
            print("%s\t%s" % (k, reasons.get(k, "NO ROW")))
        return 0
    if argv:
        print(__doc__)
        return 2
    fails = judge(set(keys), rows(ROOT), owner_fn(ROOT), UNREVIEWED_MAX)
    for f in fails:
        print("FAIL: " + f)
    if not fails:
        print("parser_shared_state ok: %d shared statics in parsers, all with a reason" % len(keys))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
