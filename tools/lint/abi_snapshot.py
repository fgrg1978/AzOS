#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""abi_snapshot.py: every ABI surface of AzOS against tools/lint/abi_snapshot.tsv.

A surface is a set of stable facts read from its sources as text, with no
build: syscall numbers, SYS_INVOKE op words, CapKind and handle widths, error
codes, the fields of the structs that cross a boundary (order and type), the
sizes and offsets the tree asserts, record, wire and package format constants
and their tags, IDL interfaces (id, level, methods in order), libsys's public
functions and re-exports, the topology keywords and the Kconfig symbol names.

An IDL method's fact is its signature with its delivery and failure
attributes. Its tuning (`#[deadline_ns]`, `#[budget_us]`) and its effect word
(`#[effect]`) are `attr IFACE.METHOD.NAME` facts of their own: the tuning is
never refused, and the effect class only rises, with the interface's level. An
`#[unstable]` method is a `method~` fact, with `attr~` facts, outside the
promise: never refused; it becomes stable as a new `method` fact with the
level raised. A method fact carries its op number, resolved as the macro
does (by position among the stable ones from 1, among the unstable ones from
UNSTABLE_OP_BASE), so two stable methods swapped are refused. A type marked
`#[azos_idl::unstable_layout]` is a `layout~` fact, outside the promise.

Every surface has a `major.minor` (one or more version specs below: a
`Version::new(M, m)` constant, a major and a minor constant, or the level of
each IDL interface), and froze at 1.0 (azos_abi::version::ABI_V1) or at the
major it had. Each surface has a status in the snapshot, `@status`:

  report   a difference is printed and the lint passes;
  frozen   the tree must equal the snapshot, but for additions: a frozen
           surface only grows by adding, and an addition raises its minor (an
           IDL method its interface's level). A removal, a change, another
           major, a lower minor, or an addition with no minor raised is
           refused, by the check and by --write; an addition with its minor
           raised is recorded with --write.

  abi_snapshot.py                 compare the tree with the snapshot
  abi_snapshot.py --write         record the tree (keeps every @status)
  abi_snapshot.py --rev REV       compare a git revision instead (nothing written)
  abi_snapshot.py --rev B --base A  what revision B changes against revision A
  abi_snapshot.py --locate        surface, key and file:line of every fact
  abi_snapshot.py --surface NAME  only that surface (repeatable)
  abi_snapshot.py --self-test     the lint's own canaries
"""
import argparse
import hashlib
import io
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import driver_envs  # noqa: E402

REPO = azos_tools.ROOT
TSV = "tools/lint/abi_snapshot.tsv"
STATUSES = ("report", "frozen")
RUST_KINDS = {"const", "struct", "enum", "fn", "use", "type", "size", "tag", "iface", "kw"}


class Src:
    """One source of a surface: a file, every .rs file under a directory,
    every .rs file under `roots` holding `grep`, or a file `reader(text, path)`
    turns into facts."""

    def __init__(self, path, kinds=None, ns="", structs=None, priv=False, bodies=(), grep=None,
                 roots=(), skip=(), kconfig=False, reader=None):
        self.path, self.ns, self.priv, self.bodies = path, ns, priv, tuple(bodies)
        self.kinds = set(kinds.split(",")) if kinds else {"const", "struct", "enum", "fn", "size", "tag"}
        self.structs = re.compile(structs) if structs else None
        self.grep, self.roots, self.skip, self.kconfig = grep, tuple(roots), tuple(skip), kconfig
        self.reader = reader


A = "crates/core/abi/src/"
# azos_abi modules deliberately in no surface, each with why (none today).
OUTSIDE_V1 = {}
ABI = "syscall:const ABI"

# name, version specs, sources. A spec is a key whose value is a
# `Version::new(M, m)`, a (major key, minor key) pair, "surface:spec" for
# another surface's, or "iface" (each interface's own `iface NAME` fact, its
# level the minor of its methods).
SURFACES = [
    ("syscall", ["const ABI"], [Src(A + "lib.rs", kinds="const"), Src(A + "syscall_nr.rs")]),
    ("invoke", [ABI], [Src(A + "invoke.rs", bodies=("op", "op_kind", "op_class", "op_of"))]),
    ("cap", [ABI], [Src(A + "cap.rs", priv=True)]),
    ("errors", ["const STATUS_VERSION"], [Src(A + "error.rs"), Src(A + "families.rs"), Src(A + "call_error.rs"),
                                          Src(A + "exit_note.rs"), Src(A + "fault.rs")]),
    ("spawn", [("const SPAWN_REQ_MAJOR", "const SPAWN_REQ_MINOR"), ("const STARTUP_MAJOR", "const STARTUP_MINOR"), ABI],
     [Src(A + "ushell.rs")]),
    ("io_ring", [("const IO_RING_MAJOR", "const IO_RING_MINOR")], [Src(A + "io_ring.rs")]),
    ("ipc_msg", [("const MSG_MAJOR", "const MSG_MINOR")], [Src(A + "ipc_msg.rs")]),
    ("vdso", ["const VDSO_LAYOUT", "const VDSO_TASK"], [Src(A + "vdso.rs")]),
    ("abi_types", [ABI], [Src(A + f) for f in ("time.rs", "types.rs", "foreign.rs", "nic_queue.rs",
                                                "power.rs", "sensor_sample.rs", "trace.rs", "rt_levels.rs",
                                                "version.rs", "fs.rs", "mem.rs", "net.rs", "personality.rs", "mobility.rs", "budget.rs", "keys_ops.rs")]),
    ("libsys", [ABI], [Src("crates/core/libsys/src", kinds="fn,use,const,struct,enum")]),
    ("idl", [ABI, "iface"], [Src("crates/core/idl/src/lib.rs", kinds="const"),
                        Src("", kinds="iface", grep="#[azos_interface(", roots=("crates", "userspace"),
                            skip=("crates/core/idl/", "crates/core/idl-macros/", "userspace/tests/"))]),
    ("records", ["const record::VERSION_OF"],
     [Src("crates/core/rings/src/region/record.rs", kinds="const,struct,tag", ns="record::",
          structs="Envelope|RingSpec"),
      Src("crates/core/records/src/lib.rs", kinds="const", ns="records::")]),
    ("seclog", ["const VERSION_OF"],
     [Src("crates/core/seclog/src/lib.rs", kinds="const,enum,struct,tag",
          structs="Event|Anchor|Seal|Loss|Held", bodies=("canon",)),
      Src("crates/core/seclog/src/chain.rs", kinds="tag"), Src("crates/core/seclog/src/text.rs", kinds="const,tag")]),
    ("decision", [("const COMPACT_MAJOR", "const COMPACT_MINOR"), ("const FULL_MAJOR", "const FULL_MINOR")],
     [Src("crates/core/decision/src/prov.rs", kinds="const,struct,size")]),
    ("rpc", [("const VERSION", "const VERSION_MINOR")],
     [Src("userspace/lib/rpc/src/wire.rs", kinds="const,enum,struct,tag", structs="Header|Caveat|Token",
          bodies=("put_header", "get_header", "put_desc", "get_desc", "get_data", "put_token", "get_token")),
      Src("userspace/lib/rpc/src/chan.rs", kinds="tag")]),
    ("estop", [("const VERSION", "const VERSION_MINOR")],
     [Src("crates/core/actuation/src/estop_ingress.rs", kinds="const,enum,struct,tag", structs="Release|View")]),
    ("pkg", [("const pkg::FORMAT", "const pkg::FORMAT_MINOR"), ("const idx::FORMAT", "const idx::FORMAT_MINOR"),
             ("const idx::BODY_FORMAT", "const idx::BODY_FORMAT_MINOR")],
     [Src("crates/core/pkg/src/container.rs", kinds="const,enum,tag", ns="pkg::"),
      Src("crates/core/pkg/src/index.rs", kinds="const,enum,tag", ns="idx::")]),
    ("image", [("const OTA_HEADER_VERSION", "const OTA_HEADER_MINOR"), ("const DELTA_FORMAT", "const DELTA_FORMAT_MINOR"),
               ABI],
     [Src("crates/core/image/src/lib.rs", kinds="const"), Src("crates/core/ota/src/pure.rs", kinds="const,tag"),
      Src("crates/core/crypto/src/sig.rs", kinds="const,tag")]),
    ("topology", [("const CONFIG_SIG_VERSION", "const CONFIG_SIG_MINOR"), "const VERSION_OF"],
     [Src("crates/core/topology/src/verify.rs", kinds="const,tag"),
      Src("crates/core/topology/src/signed.rs", kinds="const,enum"),
      Src("crates/core/topology/src/parser.rs", kinds="kw,const")]),
    # The contracts third parties build against: extensions, Linux driver
    # modules, the resident monitor, auditors of the security log.
    ("ext_api", [("const API_LEVEL", "const API_MINOR")], [Src("crates/core/ext-api/src/lib.rs", kinds="const,struct,enum,fn,type")]),
    ("lx_host", [("const HOST_ABI_VERSION", "const HOST_ABI_MINOR")],
     [Src(driver_envs.row(azos_tools.ROOT, "lx")["host_abi"], reader=lambda t, p: symbol_facts(t, p)),
      Src(driver_envs.row(azos_tools.ROOT, "lx")["server_crate"] + "/src/main.rs", reader=lambda t, p: lx_host_facts(t, p))]),
    ("hyp", [("const hyp::ABI_VERSION", "const hyp::ABI_MINOR")], [Src("crates/core/hyp-api/src/lib.rs", ns="hyp::")]),
    ("audit", [("const CONTRACT_VERSION", "const CONTRACT_MINOR")],
     [Src("userspace/lib/audit/src/lib.rs", kinds="const,struct,enum,fn,use,type")]),
    ("kconfig", [], [Src("", kconfig=True)]),
]
SURFACE_NAMES = [s[0] for s in SURFACES]
VKEYS = {n: v for n, v, _ in SURFACES}

# Families of numbers that name one thing each: two keys with one value is a
# collision two branches can land without a textual conflict.
UNIQUE = {
    "syscall": [r"const SYS_(?!NR_RESERVED_UPPER)\w+", r"const PORT_SRC_\w+", r"const PORT_EVENT_(?!\w*OFFSET)\w+"],
    "invoke": [r"const \w+(?=$)"],
    "cap": [r"const SHM_\w+"],
    "seclog": [r"const kind::\w+"],
    "rpc": [r"const cav::\w+"],
}


# ---- reading sources: the working tree or a git revision -----------------

class Tree:
    def __init__(self, root):
        self.root = root

    def read(self, rel):
        try:
            with open(os.path.join(self.root, rel), encoding="utf-8") as f:
                return f.read()
        except (FileNotFoundError, NotADirectoryError, IsADirectoryError):
            return None

    def files(self, rel):
        out, base = [], os.path.join(self.root, rel)
        for d, subs, names in os.walk(base):
            subs[:] = sorted(s for s in subs if s not in ("target", ".git") and not s.startswith("."))
            out += [os.path.relpath(os.path.join(d, n), self.root) for n in names]
        return sorted(out)

    def grep(self, needle, roots):
        hits = []
        for r in roots:
            for p in self.files(r):
                if p.endswith(".rs") and needle in (self.read(p) or ""):
                    hits.append(p)
        return hits


class Rev:
    def __init__(self, repo, rev):
        self.repo, self.rev, self.cache, self.cat = repo, rev, {}, None

    def _git(self, *args):
        return subprocess.run(["git", "-C", self.repo, *args], capture_output=True, text=True, check=False)

    def read(self, rel):
        if rel not in self.cache:
            if self.cat is None:
                self.cat = subprocess.Popen(["git", "-C", self.repo, "cat-file", "--batch"],
                                            stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            self.cat.stdin.write(f"{self.rev}:{rel}\n".encode())
            self.cat.stdin.flush()
            head = self.cat.stdout.readline().split()
            if len(head) == 3 and head[1] == b"blob":
                body = self.cat.stdout.read(int(head[2]) + 1)[:-1]
                self.cache[rel] = body.decode("utf-8", "replace")
            else:
                self.cache[rel] = None
        return self.cache[rel]

    def files(self, rel):
        r = self._git("ls-tree", "-r", "--name-only", self.rev, "--", rel or ".")
        return sorted(r.stdout.split())

    def grep(self, needle, roots):
        r = self._git("grep", "-l", "-F", needle, self.rev, "--", *[f"{x}/*.rs" for x in roots])
        return sorted(line.split(":", 1)[1] for line in r.stdout.split() if ":" in line)


# ---- a small Rust scanner: comments out, string interiors masked ----------

def scan(src):
    """(code, mask): comments blanked in both (newlines kept); in `mask` the
    inside of every string and char literal is blanked too, so brackets can be
    counted on it. Both have the length of `src`."""
    code, mask, i, n = list(src), list(src), 0, len(src)

    def blank(a, b, both):
        for k in range(a, b):
            if src[k] != "\n":
                mask[k] = " "
                if both:
                    code[k] = " "

    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            blank(i, j, True)
            i = j
        elif src.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif src.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            blank(i, j, True)
            i = j
        elif c == '"' or (c in "br" and re.match(r'(?:b?r#*"|b")', src[i:i + 8])
                          and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_"))):
            m = re.match(r'(b?)(r)(#*)"', src[i:i + 8])
            if m:
                close = '"' + m.group(3)
                start = i + len(m.group(0))
                j = src.find(close, start)
                j = n if j < 0 else j
                blank(start, j, False)
                i = j + len(close)
            else:
                start = i + (2 if c == "b" else 1)
                j = start
                while j < n and src[j] != '"':
                    j += 2 if src[j] == "\\" else 1
                blank(start, j, False)
                i = j + 1
        elif c == "'":
            m = re.match(r"'(?:\\u\{[0-9a-fA-F]+\}|\\x[0-9a-fA-F]{2}|\\.|[^\\'\n])'", src[i:i + 12])
            if m:
                blank(i + 1, i + len(m.group(0)) - 1, False)
                i += len(m.group(0))
            else:
                i += 1
        else:
            i += 1
    return "".join(code), "".join(mask)


OPEN, CLOSE = "([{", ")]}"


def match_close(mask, i):
    """Index just past the bracket that closes the one at `i`."""
    depth, n = 0, len(mask)
    while i < n:
        c = mask[i]
        if c in OPEN:
            depth += 1
        elif c in CLOSE:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def split_top(code, mask, a, b, sep=","):
    """Pieces of code[a:b] split at `sep` outside any bracket or angle pair."""
    out, depth, angle, start = [], 0, 0, a
    for k in range(a, b):
        c = mask[k]
        if c in OPEN:
            depth += 1
        elif c in CLOSE:
            depth -= 1
        elif c == "<" and depth == 0:
            angle += 1
        elif c == ">" and depth == 0 and angle and mask[k - 1] != "-":
            angle -= 1
        elif c == sep and depth == 0 and angle == 0:
            out.append(code[start:k])
            start = k + 1
    out.append(code[start:b])
    return [p for p in out if p.strip()]


def norm(s):
    s = re.sub(r"\s+", " ", s).strip()
    return re.sub(r" ?([^\w\s\"']) ?", r"\1", s)


ATTR = re.compile(r"#!?\[")
# Macros whose body is a list of items (libsys's `word64!` puts a cfg on each).
ITEM_MACROS = {"word64"}
VIS = r"(?:pub(?:\([^)]*\))?\s+)?"
ITEM = re.compile(r"(?P<vis>pub(?:\((?P<restr>[^)]*)\))?\s+)?(?P<rest>.*)", re.S)


class Fact:
    __slots__ = ("key", "value", "where")

    def __init__(self, key, value, where):
        self.key, self.value, self.where = key, value, where


def strip_attrs(code, mask, a, b):
    """(attrs, start of the item): the outer attributes at code[a:b]."""
    attrs = []
    while True:
        while a < b and code[a].isspace():
            a += 1
        m = ATTR.match(code, a)
        if not m or a >= b:
            return attrs, a
        end = match_close(mask, m.end() - 1)
        attrs.append(norm(code[m.end():end - 1]))
        a = end


def line_of(src, pos):
    return src.count("\n", 0, pos) + 1


def items(src, code, mask, a, b, scope, pub_scope, out, s, path):
    """Walk the items of code[a:b] and append the facts `s` asks for."""
    i = a
    while i < b:
        attrs, i = strip_attrs(code, mask, i, b)
        if i >= b:
            break
        # The head runs to the first `;` or body `{` at depth 0.
        j, depth = i, 0
        head_end = None
        while j < b:
            c = mask[j]
            if c in "([":
                j = match_close(mask, j)
                continue
            if c == "{":
                head_end = j
                break
            if c == ";":
                break
            j += 1
        if j >= b and head_end is None:
            break
        head = code[i:head_end if head_end is not None else j]
        m = ITEM.match(head.strip())
        public = bool(m.group("vis")) and not m.group("restr")
        rest = m.group("rest")
        skipped = any(x.startswith("cfg(test") or x == "test" for x in attrs)
        kw = re.match(r"(?:default\s+)?(?:const\s+|async\s+|unsafe\s+|extern\s+\"[^\"]*\"\s+)*fn\s+(\w+)", rest)
        cst = re.match(r"(?:const|static)\s+(?:mut\s+)?(\w+)\s*:", rest)
        where = f"{path}:{line_of(src, i)}"
        if head_end is not None and not cst and not re.match(r"(?:use|type)\b", rest):
            body_end = match_close(mask, head_end)
        else:
            # A `;` item; a const or use whose value holds a block runs on to its `;`.
            k = head_end if head_end is not None else j
            while k < b and mask[k] != ";":
                k = match_close(mask, k) if mask[k] in OPEN else k + 1
            body_end = None
            j = k
        nxt = (body_end if body_end is not None else j + 1)
        if skipped:
            i = nxt
            continue
        visible = public or pub_scope == "trait"
        if kw:
            name = kw.group(1)
            if visible and "fn" in s.kinds and pub_scope != "trait":
                out.append(Fact(f"fn {s.ns}{scope}{name}", norm(head), where))
            if name in s.bodies and body_end is not None:
                digest = hashlib.sha256(norm(code[head_end:body_end]).encode()).hexdigest()[:16]
                out.append(Fact(f"body {s.ns}{scope}{name}", digest, where))
            if pub_scope == "trait" and "iface" in s.kinds and scope:
                named = [(re.match(r"\w*", x).group(0), x) for x in attrs]
                sig = " ".join(f"#[{x}]" for n, x in named if n not in METHOD_ATTRS and n != "unstable")
                mark = "~" if any(n == "unstable" for n, _ in named) else ""
                out.append(Fact(f"method{mark} {scope}{name}", norm(sig + " " + head), where))
                for n, x in named:
                    if n in METHOD_ATTRS:
                        v = x[len(n):].lstrip("=").strip("()")
                        out.append(Fact(f"attr{mark} {scope}{name}.{n}", canon_effect(v) if n == "effect" else v, where))
        elif cst:
            name = cst.group(1)
            full = code[i:j]
            if (visible or s.priv) and name != "_" and "const" in s.kinds:
                val = norm(full[full.index(":", full.index(name)) + 1:])
                out.append(Fact(f"const {s.ns}{scope}{name}", val, where))
        elif rest.startswith("struct") and "iface" in s.kinds and "azos_idl::unstable_layout" in attrs:
            out.append(Fact("layout~ " + re.match(r"struct\s+(\w+)", rest).group(1), "unstable", where))
        elif rest.startswith("struct"):
            sm = re.match(r"struct\s+(\w+)", rest)
            if sm and public and "struct" in s.kinds and (not s.structs or s.structs.fullmatch(sm.group(1))):
                struct_facts(sm.group(1), attrs, rest, code, mask, head_end, body_end, where, out, s)
        elif rest.startswith("enum"):
            em = re.match(r"enum\s+(\w+)", rest)
            if em and public and "enum" in s.kinds and body_end is not None:
                enum_facts(em.group(1), attrs, code, mask, head_end, body_end, where, out, s)
        elif re.match(r"type\b", rest):
            tm = re.match(r"type\s+(\w+)", rest)
            if tm and public and "type" in s.kinds:
                full = norm(code[i:j])
                out.append(Fact(f"type {s.ns}{scope}{tm.group(1)}", full[full.find("=") + 1:], where))
        elif re.match(r"use\b", rest):
            if public and "use" in s.kinds:
                for p in expand_use(norm(code[i:j])[len("pub use"):].strip()):
                    out.append(Fact(f"use {p}", "re-export", where))
        elif body_end is not None and re.match(r"(?:unsafe\s+)?impl\b", rest):
            im = re.match(r"(?:unsafe\s+)?impl(?:<.*?>)?\s+(?:[\w:<>, ]+\s+for\s+)?([\w:]+)", rest, re.S)
            nm = im.group(1).split("::")[-1] if im else "impl"
            items(src, code, mask, head_end + 1, body_end - 1, f"{scope}{nm}::", "impl", out, s, path)
        elif body_end is not None and re.match(r"(\w+)!\s*$", rest) and rest.split("!")[0] in ITEM_MACROS:
            items(src, code, mask, head_end + 1, body_end - 1, scope, pub_scope, out, s, path)
        elif body_end is not None and rest.startswith("mod"):
            mm = re.match(r"mod\s+(\w+)", rest)
            if mm and public:
                items(src, code, mask, head_end + 1, body_end - 1, f"{scope}{mm.group(1)}::", "mod", out, s, path)
        elif body_end is not None and re.match(r"(?:unsafe\s+)?trait\s+(\w+)", rest):
            tm = re.match(r"(?:unsafe\s+)?trait\s+(\w+)", rest)
            iface = [x for x in attrs if x.startswith("azos_interface(")]
            if iface and "iface" in s.kinds:
                out.append(Fact(f"iface {tm.group(1)}", iface[0][len("azos_interface("):-1], where))
                start = len(out)
                items(src, code, mask, head_end + 1, body_end - 1, f"{tm.group(1)}.", "trait", out, s, path)
                number_methods(out[start:])
        i = nxt


def struct_facts(name, attrs, rest, code, mask, head_end, body_end, where, out, s):
    repr_ = ",".join(x for x in attrs if x.startswith("repr(")) or "repr(Rust)"
    if body_end is None:
        tm = re.match(r"struct\s+\w+(?:<[^>]*>)?\s*\((.*)\)", rest, re.S)
        fields = [norm(re.sub(r"^pub(\([^)]*\))?\s+", "", f.strip())) for f in (tm.group(1).split(",") if tm else [])]
        out.append(Fact(f"struct {s.ns}{name}", f"{repr_} tuple({', '.join(x for x in fields if x)})", where))
        return
    pieces = split_top(code, mask, head_end + 1, body_end - 1)
    n = 0
    for p in pieces:
        p = re.sub(r"#\[[^\]]*\]", "", p).strip()
        fm = re.match(r"(?:pub(?:\([^)]*\))?\s+)?(\w+)\s*:\s*(.+)$", p, re.S)
        if fm:
            out.append(Fact(f"field {s.ns}{name}.{fm.group(1)}", f"#{n} {norm(fm.group(2))}", where))
            n += 1
    out.append(Fact(f"struct {s.ns}{name}", f"{repr_} fields={n}", where))


def enum_facts(name, attrs, code, mask, head_end, body_end, where, out, s):
    repr_ = ",".join(x for x in attrs if x.startswith("repr(")) or "repr(Rust)"
    pieces = split_top(code, mask, head_end + 1, body_end - 1)
    n = 0
    for p in pieces:
        p = re.sub(r"#\[[^\]]*\]", "", p).strip()
        vm = re.match(r"(\w+)\s*(.*)$", p, re.S)
        if not vm:
            continue
        tail = norm(vm.group(2))
        out.append(Fact(f"variant {s.ns}{name}::{vm.group(1)}", tail if tail.startswith("=") else f"#{n} {tail}".strip(), where))
        n += 1
    out.append(Fact(f"enum {s.ns}{name}", repr_, where))


SIZE = re.compile(r"(?:core::mem::)?(size_of|align_of)::<(\w+)>\(\)$")
OFFSET = re.compile(r"(?:core::mem::)?offset_of!\((\w+),\s*(\w+)\)$")


def size_facts(text, mask, where, out, s):
    """Facts from the size, align and offset asserts in `text`."""
    for m in re.finditer(r"\bassert(_eq)?!\s*\(", mask):
        end = match_close(mask, m.end() - 1)
        arg, amask = text[m.end():end - 1], mask[m.end():end - 1]
        if m.group(1):
            parts = split_top(arg, amask, 0, len(arg))
            if len(parts) < 2:
                continue
            lhs, rhs = norm(parts[0]), norm(parts[1])
        else:
            k = amask.find("==")
            if k < 0:
                continue
            lhs, rhs = norm(arg[:k]), norm(arg[k + 2:])
        sm, om = SIZE.match(lhs), OFFSET.match(lhs)
        if sm:
            out.append(Fact(f"{'size' if sm.group(1) == 'size_of' else 'align'} {sm.group(2)}", rhs, where))
        elif om:
            out.append(Fact(f"offset {om.group(1)}.{om.group(2)}", rhs, where))


def expand_use(path):
    m = re.match(r"^(.*?)\{(.*)\}$", path)
    if not m:
        return [path]
    inner, depth, cur, parts = m.group(2), 0, "", []
    for c in inner:
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
        if c == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += c
    parts.append(cur)
    out = []
    for p in (x.strip() for x in parts if x.strip()):
        out += expand_use(m.group(1) + p)
    return out


TAG = re.compile(r'\bb"((?:azos|AZOS)[^"]*)"')
KW = re.compile(r'(?:^|[|(\s])b?"([a-z][a-z0-9_.\-]*)"\s*(?=\||=>)')


def rust_facts(src, path, s):
    code, mask = scan(src)
    out = []
    if s.kinds & {"const", "struct", "enum", "fn", "use", "iface"} or s.bodies:
        items(src, code, mask, 0, len(code), "", "", out, s, path)
    if "size" in s.kinds:
        for m in re.finditer(r"\bassert(?:_eq)?!", mask):
            line = line_of(src, m.start())
            stmt_end = match_close(mask, mask.index("(", m.end()))
            size_facts(code[m.start():stmt_end], mask[m.start():stmt_end], f"{path}:{line}", out, s)
    if "tag" in s.kinds:
        for m in TAG.finditer(code):
            out.append(Fact(f"tag {m.group(1)}", "domain", f"{path}:{line_of(src, m.start())}"))
    if "kw" in s.kinds:
        for m in KW.finditer(code):
            out.append(Fact(f"kw {m.group(1)}", "key", f"{path}:{line_of(src, m.start())}"))
    return out


KCONFIG_SYM = re.compile(r"^[ \t]*(?:menu)?config[ \t]+(\w+)[ \t]*$", re.M)
KCONFIG_TYPE = re.compile(r"^[ \t]*(bool|tristate|int|hex|string)\b", re.M)


def kconfig_files(tree):
    out = [p for p in ["Kconfig"] if tree.read(p) is not None]
    for p in tree.files("config"):
        b = os.path.basename(p)
        if b.startswith("Kconfig") and b != "Kconfig.userspace" and ".tmp." not in b:
            out.append(p)
    menu = tree.read("config/Kconfig") or ""
    out += [p for p in re.findall(r'^source "([^"]+)"', menu, re.M) if not p.startswith("config/") and tree.read(p) is not None]
    return out


def kconfig_facts(src, path):
    out = []
    for m in KCONFIG_SYM.finditer(src):
        t = KCONFIG_TYPE.search(src, m.end())
        out.append(Fact(f"{m.group(1)}", t.group(1) if t else "?", f"{path}:{line_of(src, m.start())}"))
    return out


def symbol_facts(src, path):
    """`sym NAME` for each line of a symbol list; `#` starts a comment."""
    out = []
    for n, line in enumerate(src.splitlines(), 1):
        name = line.split("#", 1)[0].strip()
        if name:
            out.append(Fact(f"sym {name}", "export", f"{path}:{n}"))
    return out


LX_HOST_FN = re.compile(r"\bfn\s+host_abi\s*\(")
LX_HOST_VERSION = re.compile(r"\bpub\s+const\s+(HOST_ABI_VERSION|HOST_ABI_MINOR)\s*:([^=;]+)=([^;]+);")
LX_HOST_ARM = re.compile(r'b"(\w+)"\s*=>\s*\w+\s+as\s+((?:unsafe\s+)?extern\s+"C"\s+fn\s*\([^)]*\)(?:\s*->\s*[\w*\s]+?)?)\s+as\s+usize')


def lx_host_facts(src, path):
    """The server's `HOST_ABI_VERSION`, and `sig NAME` with its C type for each
    arm of its `host_abi` resolver."""
    code, mask = scan(src)
    out = [Fact(f"const {v.group(1)}", norm(f"{v.group(2)}={v.group(3)}"), f"{path}:{line_of(src, v.start())}")
           for v in LX_HOST_VERSION.finditer(code)]
    m = LX_HOST_FN.search(code)
    if not m:
        return out
    body = mask.index("{", m.end())
    end = match_close(mask, body)
    return out + [Fact(f"sig {a.group(1)}", norm(a.group(2)), f"{path}:{line_of(src, body + a.start())}")
                  for a in LX_HOST_ARM.finditer(code[body:end])]


class MissingSource(Exception):
    pass


def uncovered(tree, only=None):
    """azos_abi modules no surface names: every one is ABI or is listed in OUTSIDE_V1."""
    named = {p for _, _, srcs in SURFACES for s in srcs for p in (s.path,) if p.startswith(A)}
    return sorted(p for p in tree.files(A) if p.endswith(".rs") and p not in named and p not in OUTSIDE_V1)


def extract(tree, only=None, strict=False):
    """{surface: {key: Fact}} for every surface (or `only`). `strict`: a source
    that is not there is an error, not a silent gap in the snapshot."""
    res = {}
    for name, _, srcs in SURFACES:
        if only and name not in only:
            continue
        facts = {}
        for s in srcs:
            if s.kconfig:
                pairs = [(p, kconfig_facts) for p in kconfig_files(tree)]
            elif s.reader:
                pairs = [(s.path, s.reader)]
            elif s.grep:
                pairs = [(p, None) for p in tree.grep(s.grep, s.roots) if not p.startswith(s.skip)]
            elif s.path.endswith(".rs"):
                pairs = [(s.path, None)]
            else:
                pairs = [(p, None) for p in tree.files(s.path) if p.endswith(".rs")]
            for p, fn in pairs:
                text = tree.read(p)
                if text is None:
                    if strict:
                        raise MissingSource(f"{name}: source {p} does not exist")
                    continue
                got = fn(text, p) if fn else rust_facts(text, p, s)
                for f in got:
                    if f.key in facts and facts[f.key].value != f.value:
                        vals = set(facts[f.key].value.split(" | ")) | {f.value}
                        facts[f.key] = Fact(f.key, " | ".join(sorted(vals)), facts[f.key].where)
                    elif f.key not in facts:
                        facts[f.key] = f
        res[name] = facts
    return res


# ---- the snapshot --------------------------------------------------------

def load(path):
    status, facts = {}, {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) != 3:
                raise SystemExit(f"abi_snapshot: bad row in {TSV}: {line!r}")
            surf, key, val = parts
            if key == "@status":
                if val not in STATUSES:
                    raise SystemExit(f"abi_snapshot: {surf}: @status must be one of {STATUSES}")
                status[surf] = val
            else:
                facts.setdefault(surf, {})[key] = val
    return status, facts


HEADER = """# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# tools/lint/abi_snapshot.py: the ABI facts of every surface, <surface><TAB><key><TAB><value>.
# `@status` is report (a difference is printed) or frozen (removal or change only with a version bump).
# Regenerate with `python3 tools/lint/abi_snapshot.py --write`; flipping a status is a reviewed edit.
"""


def dump(path, status, facts):
    with open(path, "w", encoding="utf-8") as f:
        f.write(HEADER)
        for surf in SURFACE_NAMES:
            f.write(f"{surf}\t@status\t{status.get(surf, 'report')}\n")
            for k in sorted(facts.get(surf, {})):
                f.write(f"{surf}\t{k}\t{facts[surf][k]}\n")


# ---- versions: every surface's major.minor ----------------------------------

VERSION_NEW = re.compile(r"(?:Version|Header)::new\(([^,()]+),([^,()]+)")


def spec_keys(surf):
    """The fact keys of `surf` its own version specs read."""
    out = set()
    for v in VKEYS[surf]:
        for k in (v if isinstance(v, tuple) else (v,)):
            if k != "iface" and not (":" in k and k.split(":", 1)[0] in SURFACE_NAMES):
                out.add(k)
    return out


def number(snap, surf, expr, depth=0):
    """The integer `expr` (a literal, or the name of an integer or `Version`
    constant of `surf`, `.major`/`.minor` of one) stands for, or None."""
    expr = re.sub(r"\s+as\s+\w+$", "", expr.strip())
    if re.fullmatch(r"\d[\d_]*", expr):
        return int(expr.replace("_", ""))
    if re.fullmatch(r"0x[0-9a-fA-F_]+", expr):
        return int(expr.replace("_", ""), 16)
    m = re.fullmatch(r"([A-Za-z_]\w*(?:::\w+)*)(?:\.(major|minor))?", expr)
    if not m or depth > 4:
        return None
    name = m.group(1).split("::")[-1]
    val = next((v for k, v in snap.get(surf, {}).items() if k.startswith("const ") and k.split("::")[-1].split(" ")[-1] == name), None)
    if val is None:
        return None
    if m.group(2):
        pair = parse_version(snap, surf, val, depth + 1)
        return None if pair is None else pair[0 if m.group(2) == "major" else 1]
    return number(snap, surf, val.split("=", 1)[-1], depth + 1)


def parse_version(snap, surf, val, depth=0):
    """(major, minor) of a `Version::new(a, b)` value, or None."""
    m = VERSION_NEW.search(val or "")
    if not m:
        return None
    a, b = number(snap, surf, m.group(1), depth), number(snap, surf, m.group(2), depth)
    return None if a is None or b is None else (a, b)


def version_of(snap, surf, spec):
    """(major, minor) the spec `spec` of `surf` reads in `snap`, or None."""
    if isinstance(spec, tuple):
        # A major whose minor constant is not there yet is that major's .0.
        a, b = (number(snap, surf, snap.get(surf, {}).get(k, "").split("=", 1)[-1]) if k in snap.get(surf, {}) else None
                for k in spec)
        return None if a is None else (a, 0 if b is None else b)
    if ":" in spec and spec.split(":", 1)[0] in SURFACE_NAMES:
        s2, k2 = spec.split(":", 1)
        return version_of(snap, s2, k2)
    return parse_version(snap, surf, snap.get(surf, {}).get(spec))


def spec_name(spec):
    return "+".join(spec) if isinstance(spec, tuple) else spec


UNSTABLE_OP_BASE = 0x8000


def number_methods(facts):
    """Put the op number the macro gives each method of one interface in
    front of its fact, unless every method names its own (`#[op=..]`)."""
    methods = [f for f in facts if f.key.split(" ", 1)[0] in ("method", "method~")]
    if any(f.value.startswith("#[op=") for f in methods):
        return
    rank = {"method": 0, "method~": 0}
    for f in methods:
        kind = f.key.split(" ", 1)[0]
        n = rank[kind] + 1 if kind == "method" else UNSTABLE_OP_BASE + rank[kind]
        rank[kind] += 1
        f.value = f"#[op={n}]{f.value}"


def canon_effect(v):
    """`#[effect(..)]` words as class then `physical`, whatever their order."""
    w = [x for x in v.split(",") if x]
    return ",".join([x for x in w if x != "physical"] + [x for x in w if x == "physical"])


# IDL method attributes recorded apart from the signature (see the top).
METHOD_ATTRS = ("deadline_ns", "budget_us", "effect")
EFFECT_CLASSES = ("safe", "reversible", "irreversible")


def outside_promise(key):
    """An IDL fact a frozen surface never refuses: an unstable method, a tuning value."""
    return key.startswith(("method~ ", "attr~ ", "layout~ ")) or bool(re.match(r"attr \S+\.(?:deadline_ns|budget_us)$", key))


def effect_rises(a, b):
    """Does the `#[effect]` word `b` hold an agent at least as tightly as `a`,
    and differ: a class no lower and `physical` not dropped?"""
    rank = lambda v: max((EFFECT_CLASSES.index(w) for w in v.split(",") if w in EFFECT_CLASSES), default=-1)  # noqa: E731
    phys = lambda v: "physical" in v.split(",")  # noqa: E731
    return a != b and rank(b) >= rank(a) and phys(b) >= phys(a)


def iface_of(key):
    """The interface a key of the IDL surface belongs to, or None."""
    m = re.match(r"(?:iface|method|attr)~? (\w+)", key)
    return m.group(1) if m else None


def iface_parts(v):
    """{field: value} of an `iface` fact (`id=7,level=2,words=4`)."""
    return dict(p.split("=", 1) for p in (v or "").split(",") if "=" in p)


# Facts an addition moves: a bound, a mask or a list of what is known. With
# the surface's minor raised, such a fact may only extend.
GROWS = re.compile(r"const (?:\w+::)*\w*(?:_KNOWN|_ALL|RESERVED_UPPER|LAST|_COUNT|CAP_TYPED_SYSCALLS)$")


def grows(key, a, b):
    """Does fact `key` only extend from `a` to `b`: a struct with more fields
    at the end, a larger size, or a bound, mask or list of `GROWS` that keeps
    every old value?"""
    if key.startswith("struct "):
        fa, fb = re.search(r"fields=(\d+)", a), re.search(r"fields=(\d+)", b)
        return bool(fa and fb) and int(fb.group(1)) > int(fa.group(1)) and \
            re.sub(r"fields=\d+", "", a) == re.sub(r"fields=\d+", "", b)
    if key.startswith("size "):
        return a.isdigit() and b.isdigit() and int(b) > int(a)
    if not GROWS.match(key) or "=" not in a or "=" not in b:
        return False
    (ta, va), (tb, vb) = a.split("=", 1), b.split("=", 1)
    if ta != tb:
        return False
    if va.isdigit() and vb.isdigit():
        return int(vb) > int(va)
    la, lb = re.fullmatch(r"&\[(.*?),?\]", va), re.fullmatch(r"&\[(.*?),?\]", vb)
    if la and lb:
        xa, xb = la.group(1).split(","), lb.group(1).split(",")
        return len(xb) > len(xa) and xb[:len(xa)] == xa
    terms = lambda v: set(v.split("|"))  # noqa: E731
    return "|" in vb and terms(va) < terms(vb)


def compare(old, new, status, only=None):
    """[(surface, status, adds, dels, chgs, breaking)]: `breaking` lists, as
    (key, why), what a frozen surface does not take. A frozen surface only
    grows by adding, and an addition raises its minor: a removal, a change,
    another major, a lower minor, or an addition with no minor raised is
    breaking."""
    res = []
    for surf in SURFACE_NAMES:
        if only and surf not in only:
            continue
        o, n = old.get(surf, {}), new.get(surf, {})
        adds = sorted(k for k in n if k not in o)
        dels = sorted(k for k in o if k not in n)
        chgs = sorted(k for k in n if k in o and n[k] != o[k])
        breaking, raised = [], False
        for spec in VKEYS[surf]:
            if spec == "iface":
                continue
            vo, vn = version_of(old, surf, spec), version_of(new, surf, spec)
            if vo and not vn:
                breaking.append((spec_name(spec), "its version is gone"))
            elif vo and vn and vn[0] != vo[0]:
                breaking.append((spec_name(spec), f"another major ({vo[0]}.{vo[1]} -> {vn[0]}.{vn[1]})"))
            elif vo and vn and vn[1] < vo[1]:
                breaking.append((spec_name(spec), f"a lower minor ({vo[0]}.{vo[1]} -> {vn[0]}.{vn[1]})"))
            elif vn and (not vo or vn[1] > vo[1]):
                raised = True
        own = spec_keys(surf)

        def level_raised(k):
            i = iface_of(k)
            return f"iface {i}" not in o or (int(iface_parts(n.get(f"iface {i}")).get("level", "0") or 0)
                                             > int(iface_parts(o.get(f"iface {i}")).get("level", "0") or 0))
        for k in dels:
            if k not in own and not outside_promise(k):
                breaking.append((k, "removed"))
        for k in chgs:
            if k in own or outside_promise(k):
                continue
            if k.startswith("attr ") and k.endswith(".effect"):
                if not effect_rises(o[k], n[k]):
                    breaking.append((k, "an effect class lowered"))
                elif not level_raised(k):
                    breaking.append((k, "an effect class raised without its level raised"))
                continue
            if k.startswith("iface "):
                a, b = iface_parts(o[k]), iface_parts(n[k])
                la, lb = int(a.get("level", "0") or 0), int(b.get("level", "0") or 0)
                if {x: y for x, y in a.items() if x != "level"} != {x: y for x, y in b.items() if x != "level"} or lb < la:
                    breaking.append((k, "changed"))
                continue
            if not (raised and grows(k, o[k], n[k])):
                breaking.append((k, "changed"))
        for k in adds:
            if k in own or outside_promise(k):
                continue
            i = iface_of(k) if "iface" in VKEYS[surf] else None
            ok_ = level_raised(k) if i is not None else raised
            if not ok_:
                breaking.append((k, "added without its minor raised"))
        if adds or dels or chgs:
            res.append((surf, status.get(surf, "report"), adds, dels, chgs, breaking))
    return res


def report(diffs, old, new, out=sys.stdout, limit=40):
    rc = 0
    for surf, st, adds, dels, chgs, breaking in diffs:
        n = len(adds) + len(dels) + len(chgs)
        if st == "frozen" and breaking:
            rc = 1
            verdict = (f"FROZEN, {len(breaking)} refused: a frozen surface only grows by adding, "
                       "and each addition raises its minor")
        elif st == "frozen":
            rc = 1
            verdict = "FROZEN, an addition with its minor raised: record it with --write"
        else:
            verdict = "report"
        print(f"{surf}: {n} difference(s) [{verdict}]{versions(old, new, surf)}", file=out)
        rows = [f"  + {k}\t{new[surf][k]}" for k in adds] + [f"  - {k}\t{old[surf][k]}" for k in dels]
        rows += [f"  ~ {k}\t{old[surf][k]} -> {new[surf][k]}" for k in chgs]
        if st == "frozen":
            rows = [f"  ! {k}: {why}" for k, why in breaking] + rows
        for r in rows[:limit]:
            print(r, file=out)
        if len(rows) > limit:
            print(f"  ... {len(rows) - limit} more", file=out)
    return rc


def versions(old, new, surf):
    """`; versioned by SPEC OLD -> NEW` for each version spec, but the
    per-interface ones."""
    shown = []
    for v in VKEYS[surf]:
        if v == "iface":
            continue
        a, b = version_of(old, surf, v), version_of(new, surf, v)
        fa, fb = (f"{x[0]}.{x[1]}" if x else "(none)" for x in (a, b))
        name = spec_name(v)
        name = name.split(":", 1)[1] if name.split(":", 1)[0] in SURFACE_NAMES else name
        shown.append(f"{name} {fa}" + (f" -> {fb}" if a != b else ""))
    return f"; versioned by {', '.join(shown)}" if shown else ""


def collisions(new):
    """["surface: value named by k1, k2"] for every UNIQUE family that repeats a value."""
    out = []
    for surf, rxs in UNIQUE.items():
        for rx in rxs:
            r = re.compile(rx)
            seen = {}
            for k in sorted(new.get(surf, {})):
                v = new[surf][k]
                if not r.match(k) or (surf == "invoke" and "=op(" not in v):
                    continue
                seen.setdefault(re.sub(r"_", "", v.split("=", 1)[-1]), []).append(k)
            out += [f"{surf}: {v} is named by {', '.join(ks)}" for v, ks in seen.items() if len(ks) > 1]
    return out


def flat(ex):
    return {s: {k: f.value for k, f in d.items()} for s, d in ex.items()}


# ---- self-test -------------------------------------------------------------

SAMPLE = r'''
/// doc { not a brace
pub const A: u64 = 1; // }
pub const B: [u8; 4] = *b"AZ{}";
pub const C: u32 = {
    let x = 3;
    x + 1
};
pub(crate) const HIDDEN: u8 = 9;
#[repr(C)]
#[derive(Clone)]
pub struct S {
    pub a: u32,
    /* } */ b: [u64; A as usize],
    pub c: Option<(u8, u16)>,
}
const _: () = assert!(core::mem::size_of::<S>() == 24);
#[repr(u8)]
pub enum E { X = 1, #[doc = "y"] Y = 2 }
pub enum F { P(u8), Q { r: u8 } }
impl S {
    pub const LEN: usize = 52;
    pub const fn new() -> Self { S { a: 0, b: [0; 1], c: None } }
    fn private(&self) {}
}
pub mod kind { pub const EV: u16 = 1; }
mod hidden { pub const NO: u16 = 1; }
#[cfg(test)]
mod tests { pub const NO: u16 = 2; }
pub use a::b::{c, d::{e, f}};
word64! { pub fn wrapped(x: u64) -> u64 { x } }
#[azos_interface(id = 7, level = 2)]
pub trait Svc {
    #[op = 3]
    #[idempotent]
    #[deadline_ns = 5]
    #[effect(safe)]
    fn get(&mut self, x: u32) -> u64;
    #[op = 4]
    #[unstable]
    #[effect(irreversible)]
    fn later(&mut self);
}
#[azos_interface(id = 8, level = 1)]
pub trait Pos {
    #[unstable]
    fn soon(&mut self);
    #[effect(physical, reversible)]
    fn one(&mut self);
    fn two(&self);
}
#[azos_idl::unstable_layout]
pub struct Slot { pub a: u64 }
fn put_header(x: u8) -> u8 { x + 1 }
pub type T = fn(u8) -> u8;
const K: &str = "a { b";
fn kw(b: &[u8]) { match b { b"alpha" | b"beta" => {}, _ => {} } let _ = b"azos/test/v1"; }
'''


def self_test():
    fails = []

    def ok(cond, what):
        if not cond:
            fails.append(what)

    s = Src("x.rs", kinds="const,struct,enum,fn,use,type,size,tag,iface,kw", bodies=("put_header",))
    got = {f.key: f.value for f in rust_facts(SAMPLE, "x.rs", s)}
    ok(got.get("const A") == "u64=1", f"const A: {got.get('const A')}")
    ok(got.get("const B") == '[u8;4]=*b"AZ{}"', f"const B: {got.get('const B')}")
    ok("const C" in got and "x+1" in got["const C"], "a const whose value is a block")
    ok("const HIDDEN" not in got, "pub(crate) const is not ABI")
    ok(got.get("field S.a") == "#0 u32" and got.get("field S.b") == "#1 [u64;A as usize]", "field order and type")
    ok(got.get("field S.c") == "#2 Option<(u8,u16)>", f"field with a generic: {got.get('field S.c')}")
    ok(got.get("struct S", "").startswith("repr(C) fields=3"), f"struct S: {got.get('struct S')}")
    ok(got.get("size S") == "24", "size assert")
    ok(got.get("variant E::X") == "=1" and got.get("variant E::Y") == "=2", "enum discriminants")
    ok(got.get("variant F::P", "").startswith("#0") and got.get("variant F::Q", "").startswith("#1"), "enum ordinals")
    ok(got.get("const S::LEN") == "usize=52" and "fn S::new" in got and "fn S::private" not in got, "impl items")
    ok("const kind::EV" in got and "const hidden::NO" not in got and "const tests::NO" not in got, "module scopes")
    ok({"use a::b::c", "use a::b::d::e", "use a::b::d::f"} <= set(got), "use expansion")
    ok("fn wrapped" in got, "items inside word64!")
    ok(got.get("iface Svc") == "id=7,level=2" and "op=3" in got.get("method Svc.get", ""), "IDL interface")
    ok(got.get("method Svc.get") == "#[op=3]#[idempotent]fn get(&mut self,x:u32)->u64"
       and got.get("attr Svc.get.deadline_ns") == "5" and got.get("attr Svc.get.effect") == "safe",
       f"IDL tuning and effect apart from the signature: {got.get('method Svc.get')}")
    ok("method~ Svc.later" in got and "method Svc.later" not in got and "attr~ Svc.later.effect" in got,
       "an unstable IDL method")
    ok(got.get("method Pos.one", "").startswith("#[op=1]") and got.get("method Pos.two", "").startswith("#[op=2]")
       and got.get("method~ Pos.soon", "").startswith("#[op=32768]"), "positional op numbers, unstable from the base")
    ok(got.get("attr Pos.one.effect") == "reversible,physical", f"effect words in order: {got.get('attr Pos.one.effect')}")
    ok(got.get("layout~ Slot") == "unstable", "an unstable layout")
    swap = {"idl": {"iface Pos": "id=8,level=1", "method Pos.one": "#[op=1]fn one(&mut self)", "method Pos.two": "#[op=2]fn two(&self)"}}
    swapped = {"idl": {"iface Pos": "id=8,level=1", "method Pos.one": "#[op=2]fn one(&mut self)", "method Pos.two": "#[op=1]fn two(&self)"}}
    ok("body put_header" in got and "tag azos/test/v1" in got, "body digest and tag")
    ok("kw alpha" in got and "kw beta" in got, "topology keyword arms")
    ok(got.get("type T") == "fn(u8)->u8", f"type alias: {got.get('type T')}")
    syms = {f.key for f in symbol_facts("# head\nlxh_a\n\nmemset  # libc\n", "HOST_ABI")}
    ok(syms == {"sym lxh_a", "sym memset"}, f"symbol list: {syms}")
    host = 'pub const HOST_ABI_VERSION: u32 = 7;\n' \
           'fn other(n: &[u8]) { match n { b"lx_t" => t as extern "C" fn() as usize as u64 } }\n' \
           'fn host_abi(n: &[u8]) -> Option<u64> { Some(match n {\n' \
           '  b"lxh_a" => lxh_a as extern "C" fn(usize) -> *mut u8 as usize as u64,\n' \
           '  b"memset" => memset as unsafe extern "C" fn(*mut u8, i32, usize) -> *mut u8 as usize as u64,\n' \
           '  _ => return None, }) }\n'
    sigs = {f.key: f.value for f in lx_host_facts(host, "main.rs")}
    ok(sigs == {"const HOST_ABI_VERSION": "u32=7", "sig lxh_a": 'extern "C" fn(usize)->*mut u8',
                "sig memset": 'unsafe extern "C" fn(*mut u8,i32,usize)->*mut u8'},
       f"the host_abi resolver's arms only: {sigs}")

    ex = flat(extract(Tree(REPO)))
    rpc = ex.get("rpc", {})
    ok("variant Kind::Hello" in rpc and "field Header.ctr" in rpc, "the real rpc surface has Kind and Header")
    ok(re.fullmatch(r"u64=\d+", ex.get("syscall", {}).get("const SYS_INVOKE", "")), "the real syscall table")
    ok(len(ex.get("kconfig", {})) > 500, "the Kconfig symbols")
    ok(any(k.startswith("iface ") for k in ex.get("idl", {})), "the IDL interfaces")
    ok(re.fullmatch(r"u16=\d+", ex.get("ext_api", {}).get("const API_LEVEL", "")), "the real ext_api has its API_LEVEL")
    ok(re.fullmatch(r"u64=\d+", ex.get("hyp", {}).get("const hyp::ABI_VERSION", "")), "the real hyp API has its ABI_VERSION")
    lx = ex.get("lx_host", {})
    ok({k[4:] for k in lx if k.startswith("sym ")} == {k[4:] for k in lx if k.startswith("sig ")} != set(),
       "every HOST_ABI symbol has its signature in lxsrv's resolver")
    ok(re.fullmatch(r"u32=\d+", lx.get("const HOST_ABI_VERSION", "")), "the real lx host ABI has its HOST_ABI_VERSION")

    status = {n: "report" for n in SURFACE_NAMES}
    status["rpc"] = "frozen"
    sink = open(os.devnull, "w")

    def run(new):
        return report(compare(ex, new, status), ex, new, out=sink)

    def breaks(old, new, st=status, only=None):
        return [k for d in compare(old, new, st, only) for k, _ in d[5]]

    def copy(t):
        return {k: dict(v) for k, v in t.items()}

    def minor_up(t, surf, key, by=1):
        typ, val = t[surf][key].split("=", 1)
        t[surf][key] = f"{typ}={int(val) + by}"
        return t

    ok(run(ex) == 0, "the tree against itself")
    ok(version_of(ex, "rpc", ("const VERSION", "const VERSION_MINOR")) is not None, "the real rpc surface has its major.minor")
    for surf in SURFACE_NAMES:
        for spec in VKEYS[surf]:
            if spec != "iface" and ex.get(surf):
                ok(version_of(ex, surf, spec) is not None, f"{surf}: {spec_name(spec)} reads as major.minor")
    mut = copy(ex)
    mut["rpc"]["const HEADER_BYTES"] = "usize=49"
    ok(run(mut) == 1, "canary: a frozen surface changed and passed")
    ok(breaks(ex, mut) == ["const HEADER_BYTES"], "the refused row is named")
    ok(breaks(ex, minor_up(copy(mut), "rpc", "const VERSION_MINOR")) == ["const HEADER_BYTES"],
       "canary: a minor raise covered a change of a frozen surface")
    gone = copy(ex)
    del gone["rpc"]["variant Kind::Bye"]
    ok(run(gone) == 1 and breaks(ex, gone) == ["variant Kind::Bye"], "canary: a removed frozen fact passed")
    added = copy(ex)
    added["rpc"]["variant Kind::New"] = "=10"
    ok(breaks(ex, added) == ["variant Kind::New"], "canary: an addition without its minor raised passed")
    ok(not breaks(ex, minor_up(copy(added), "rpc", "const VERSION_MINOR")), "an addition with the minor raised is taken")
    ok(run(minor_up(copy(added), "rpc", "const VERSION_MINOR")) == 1, "an addition still asks for --write")
    major = copy(added)
    major["rpc"]["const VERSION"] = "u8=2"
    ok("const VERSION+const VERSION_MINOR" in breaks(ex, major), "canary: another major passed")
    low = minor_up(copy(ex), "rpc", "const VERSION_MINOR", by=0)
    low["rpc"]["const VERSION_MINOR"] = "u8=0"
    high = minor_up(copy(ex), "rpc", "const VERSION_MINOR", by=2)
    ok("const VERSION+const VERSION_MINOR" in breaks(high, low), "canary: a lower minor passed")
    bare = copy(ex)
    del bare["rpc"]["const VERSION_MINOR"]
    renumbered = copy(ex)
    renumbered["rpc"]["const VERSION"] = "u8=9"
    ok("const VERSION+const VERSION_MINOR" in breaks(bare, renumbered), "canary: a renumbered major whose minor appears passed")
    ok(not breaks(bare, ex), "a minor constant that appears at 0 is no change")
    # What an addition moves: a struct's field count, a size, a bound, a mask, a list.
    ipo = {"ipc_msg": {"const MSG_MAJOR": "u16=1", "const MSG_MINOR": "u16=0", "struct MsgDesc": "repr(C) fields=2",
                       "field MsgDesc.a": "#0 u32", "field MsgDesc.b": "#1 u32", "size MsgDesc": "8",
                       "const LABEL_KNOWN": "u32=LABEL_A|LABEL_B"}}
    ipn = copy(ipo)
    ipn["ipc_msg"].update({"struct MsgDesc": "repr(C) fields=3", "field MsgDesc.c": "#2 u32", "size MsgDesc": "12",
                           "const LABEL_C": "u32=4", "const LABEL_KNOWN": "u32=LABEL_A|LABEL_B|LABEL_C"})
    ok(sorted(breaks(ipo, ipn, {n: "frozen" for n in SURFACE_NAMES}, ["ipc_msg"])) ==
       sorted(["const LABEL_C", "const LABEL_KNOWN", "field MsgDesc.c", "size MsgDesc", "struct MsgDesc"]),
       "canary: a field appended with the minor unchanged passed")
    ipn["ipc_msg"]["const MSG_MINOR"] = "u16=1"
    ok(not breaks(ipo, ipn, {n: "frozen" for n in SURFACE_NAMES}, ["ipc_msg"]), "a field appended with the minor raised is taken")
    ipr = copy(ipn)
    ipr["ipc_msg"]["const LABEL_KNOWN"] = "u32=LABEL_A|LABEL_C"
    ok(breaks(ipo, ipr, {n: "frozen" for n in SURFACE_NAMES}, ["ipc_msg"]) == ["const LABEL_KNOWN"],
       "canary: a mask that lost a bit passed")
    ips = copy(ipn)
    ips["ipc_msg"]["size MsgDesc"] = "4"
    ok(breaks(ipo, ips, {n: "frozen" for n in SURFACE_NAMES}, ["ipc_msg"]) == ["size MsgDesc"], "canary: a struct that shrank passed")
    sco = {"syscall": {"const ABI": "version::Version=version::Version::new(1,0)", "const SYS_NR_RESERVED_UPPER": "u64=31",
                       "const CAP_TYPED_SYSCALLS": "&[u64]=&[SYS_A,SYS_B,]"}}
    scn = copy(sco)
    scn["syscall"].update({"const ABI": "version::Version=version::Version::new(1,1)", "const SYS_C": "u64=31",
                           "const SYS_NR_RESERVED_UPPER": "u64=32", "const CAP_TYPED_SYSCALLS": "&[u64]=&[SYS_A,SYS_B,SYS_C,]"})
    ok(not breaks(sco, scn, {n: "frozen" for n in SURFACE_NAMES}, ["syscall"]), "a syscall appended with the ABI minor raised is taken")
    scr = copy(scn)
    scr["syscall"]["const CAP_TYPED_SYSCALLS"] = "&[u64]=&[SYS_C,SYS_A,SYS_B,]"
    ok(breaks(sco, scr, {n: "frozen" for n in SURFACE_NAMES}, ["syscall"]) == ["const CAP_TYPED_SYSCALLS"],
       "canary: a list reordered passed")
    rep = copy(ex)
    rep["syscall"]["const SYS_INVOKE"] = "u64=21"
    ok(run(rep) == 0, "a report surface fails nothing")

    # A Version-valued spec, a cross-surface one, and the IDL's per-interface level.
    st_all = {n: "frozen" for n in SURFACE_NAMES}
    syso = {"syscall": {"const ABI": "version::Version=version::Version::new(1,0)", "const SYS_A": "u64=1"},
            "invoke": {"const OP_A": "u16=op(1)"}}
    sysn = copy(syso)
    sysn["invoke"]["const OP_B"] = "u16=op(2)"
    ok(breaks(syso, sysn, st_all, ["invoke"]) == ["const OP_B"], "canary: an op added with the ABI minor unchanged passed")
    sysn["syscall"]["const ABI"] = "version::Version=version::Version::new(1,1)"
    ok(not breaks(syso, sysn, st_all, ["invoke", "syscall"]), "the ABI's minor covers an op added to invoke")
    sysn["syscall"]["const ABI"] = "version::Version=version::Version::new(2,0)"
    ok(breaks(syso, sysn, st_all, ["syscall"]) == ["const ABI"], "canary: the ABI's major moved and passed")
    resolved = {"seclog": {"const VERSION": "u8=6", "const VERSION_OF": "Version=Version::new(VERSION as u16,0)"}}
    ok(version_of(resolved, "seclog", "const VERSION_OF") == (6, 0), "a version naming another constant resolves")
    idl = copy(ex)
    m = next(k for k in idl["idl"] if k.startswith("method "))
    iface = "iface " + m.split(" ", 1)[1].split(".")[0]
    idl["idl"][m] = idl["idl"][m] + "x"
    ok(breaks(ex, idl, st_all, ["idl"]) == [m], "canary: an IDL method changed and passed")
    lvl = copy(ex)
    lvl["idl"][m + "2"] = "#[op=99] fn more(&mut self)"
    ok(breaks(ex, lvl, st_all, ["idl"]) == [m + "2"], "canary: an IDL method added without its level raised passed")
    lvl["idl"][iface] = re.sub(r"level=(\d+)", lambda x: f"level={int(x.group(1)) + 1}", lvl["idl"][iface])
    ok(not breaks(ex, lvl, st_all, ["idl"]), "the interface's level raised covers the method it adds")
    renum = copy(ex)
    renum["idl"][iface] = re.sub(r"id=(\d+)", lambda x: f"id={int(x.group(1)) + 1000}", renum["idl"][iface])
    ok(breaks(ex, renum, st_all, ["idl"]) == [iface], "canary: an interface renumbered passed")
    att = copy(ex)
    att["idl"]["attr Fresh.go.deadline_ns"] = "1"
    att["idl"]["iface Fresh"] = "id=999,level=1"
    att["idl"]["method Fresh.go"] = "#[op=1] fn go(&mut self)"
    att["idl"]["attr Fresh.go.effect"] = "reversible"
    att["idl"]["method~ Fresh.soon"] = "#[op=2] fn soon(&mut self)"
    att["idl"]["attr~ Fresh.soon.effect"] = "irreversible"
    tuned = copy(att)
    tuned["idl"]["attr Fresh.go.deadline_ns"] = "2"
    tuned["idl"]["method~ Fresh.soon"] = "#[op=2] fn soon(&mut self,x:u8)"
    tuned["idl"]["attr~ Fresh.soon.effect"] = "safe"
    ok(not breaks(att, tuned, st_all, ["idl"]), "a tuning value or an unstable method changed is refused")
    del tuned["idl"]["attr Fresh.go.deadline_ns"]
    del tuned["idl"]["method~ Fresh.soon"]
    ok(not breaks(att, tuned, st_all, ["idl"]), "a tuning value or an unstable method dropped is refused")
    low = copy(att)
    low["idl"]["attr Fresh.go.effect"] = "safe"
    ok(breaks(att, low, st_all, ["idl"]) == ["attr Fresh.go.effect"], "canary: an effect class lowered passed")
    low["idl"]["attr Fresh.go.effect"] = "irreversible"
    ok(breaks(att, low, st_all, ["idl"]) == ["attr Fresh.go.effect"], "canary: an effect raised without the level passed")
    low["idl"]["iface Fresh"] = "id=999,level=2"
    ok(not breaks(att, low, st_all, ["idl"]), "an effect raised with the level")
    gone = copy(att)
    del gone["idl"]["attr Fresh.go.effect"]
    ok(breaks(att, gone, st_all, ["idl"]) == ["attr Fresh.go.effect"], "canary: an effect declaration dropped passed")
    decl = copy(att)
    decl["idl"]["attr Fresh.go.budget_us"] = "9"
    decl["idl"]["attr Fresh.other.effect"] = "safe"
    ok(breaks(att, decl, st_all, ["idl"]) == ["attr Fresh.other.effect"], "canary: an effect declared without the level passed")
    ok(breaks(swap, swapped, st_all, ["idl"]) == ["method Pos.one", "method Pos.two"], "canary: two stable methods swapped passed")
    fresh = copy(ex)
    fresh["idl"]["iface Fresh"] = "id=999,level=1"
    fresh["idl"]["method Fresh.go"] = "#[op=1] fn go(&mut self)"
    ok(not breaks(ex, fresh, st_all, ["idl"]), "a new interface needs no level raised elsewhere")
    if not ex.get("audit"):
        buf = io.StringIO()
        ok(report(compare(ex, ex, status), ex, ex, out=buf) == 0 and not buf.getvalue(),
           "an absent surface fails nothing")

    two = {"cap": {"const SHM_A": "u32=0x5354_0001", "const SHM_B": "u32=0x5354_0002"}}
    ok(not collisions(two), "two SHM ids with two values")
    two["cap"]["const SHM_B"] = "u32=0x53540001"
    ok(collisions(two), "canary: two SHM ids with one value passed")
    located = extract(Tree(REPO))
    ok(not uncovered(Tree(REPO)), "every azos_abi module is in a surface")
    ok(uncovered(Tree(REPO), None) == [] and "crates/core/abi/src/orphan.rs" in uncovered(
        type("T", (), {"files": lambda self, r: ["crates/core/abi/src/orphan.rs"]})()), "canary: a module in no surface passed")
    ghost = [("g", [], [Src(A + "no_such_file.rs")])]
    saved = SURFACES[:]
    SURFACES[:] = ghost
    try:
        extract(Tree(REPO), strict=True)
        ok(False, "canary: a missing source passed")
    except MissingSource:
        pass
    finally:
        SURFACES[:] = saved
    ok(extract(Tree(REPO), only=["nope"], strict=True) == {}, "strict extract of nothing")
    ok(all(re.search(r":\d+$", f.where) for d in located.values() for f in d.values()), "every fact has a file:line")
    sink.close()
    if fails:
        for f in fails:
            print(f"abi_snapshot self-test: FAIL {f}")
        return 1
    print("abi_snapshot self-test: ok")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--force-unbumped", action="store_true",
                    help="with --write: record what a frozen surface refuses (a reviewed exception)")
    ap.add_argument("--rev")
    ap.add_argument("--base", help="with --rev: compare against this revision instead of the snapshot")
    ap.add_argument("--locate", action="store_true")
    ap.add_argument("--surface", action="append", choices=SURFACE_NAMES)
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--snapshot", default=os.path.join(REPO, TSV))
    a = ap.parse_args()
    if a.self_test:
        return self_test()
    tree = Rev(REPO, a.rev) if a.rev else Tree(REPO)
    try:
        ex = extract(tree, strict=not a.rev)
    except MissingSource as e:
        print(f"abi_snapshot: {e}")
        return 1
    if not a.rev and not a.surface:
        loose = uncovered(tree)
        if loose:
            print(f"abi_snapshot: azos_abi modules in no surface: {', '.join(loose)}")
            return 1
    if a.locate:
        for surf, d in ex.items():
            if a.surface and surf not in a.surface:
                continue
            for k in sorted(d):
                print(f"{surf}\t{k}\t{d[k].where}")
        return 0
    new = flat(ex)
    status, old = load(a.snapshot) if os.path.exists(a.snapshot) else ({}, {})
    if a.base:
        if not a.rev:
            print("abi_snapshot: --base needs --rev")
            return 2
        old = flat(extract(Rev(REPO, a.base)))
    diffs = compare(old, new, status, a.surface)
    if a.write:
        if a.rev or a.surface:
            print("abi_snapshot: --write records the whole working tree (no --rev, no --surface)")
            return 2
        bad = [(s, b) for s, st, _, _, _, b in diffs if st == "frozen" and b]
        if bad and not a.force_unbumped:
            report(diffs, old, new)
            print("abi_snapshot: refused: a frozen surface only grows by adding, each addition with its minor raised")
            return 1
        dump(a.snapshot, status, new)
        print(f"abi_snapshot: wrote {TSV}: {sum(len(v) for v in new.values())} facts")
        return 0
    rc = report(diffs, old, new)
    for c in collisions(new):
        print(f"abi_snapshot: COLLISION {c}")
        rc = 1
    for surf in SURFACE_NAMES:
        if not new.get(surf):
            print(f"abi_snapshot: {surf}: absent (none of its sources is in this tree)")
    frozen = [s for s in SURFACE_NAMES if status.get(s) == "frozen"]
    drift = sum(1 for d in diffs if d[1] == "report")
    print(f"abi_snapshot: {len(new)} surfaces, {sum(len(v) for v in new.values())} facts; "
          f"frozen: {', '.join(frozen) or 'none'}; report surfaces that differ: {drift}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
