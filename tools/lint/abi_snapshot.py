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

The numbers of one field form a space (SPACES below): capability kinds and
types, memobj kinds and attribute bits, port event types, caveat kinds, the
flag words. The lint refuses a number two names share, two flags that share a
bit, a number that does not fit its field's width (read from the tree), a
flag mask that is not the union of its bits, and the overlapping fields of a
creation word; a space nine tenths full is an advisory. Each struct of a
versioned page (PAGE_STRUCTS) needs the offset of every field and its size
asserted, and its fields must not overlap in declaration order.

Every surface has a `major.minor` (one or more version specs below: a
`Version::new(M, m)` constant, a major and a minor constant, or the level of
each IDL interface), and froze at 1.0 (azos_abi::version::ABI_V1) or at the
major it had. Each surface has a status in the snapshot, `@status`:

  report   --write records any change;
  provisional  as report, for a surface whose shape is not final: it freezes
           after the shapes of the surfaces that carry it settle (handles,
           invoke node ops, spawn and startup, io_ring);
  frozen   --write records additions only: a frozen surface only grows by
           adding, and an addition raises its minor (an IDL method its
           interface's level). A removal, a change, another major, a lower
           minor, or an addition with no minor raised is refused, by the
           check and by --write. A security fix that needs another major is
           recorded with `--security-break`, which leaves an `@break` row
           with the major and its reason. FROZEN names these surfaces, each
           with one version, and FROZEN_FACTS the facts frozen inside a
           surface that is not: a status taken back is refused, but for the
           one reopening a line of abi_thaws.tsv names (abi_thaws.py).

The check also compares the tree with the table of the merge base with main
(`--against REV`, or $ABI_BASE, names another): a frozen fact changed in the
sources and in the table by one hand is refused all the same.

The recorded table must equal the tree whatever the status: a difference
nobody recorded is refused (`stale`). A table that only a frozen surface kept
honest described another ABI for whole blocks, and the check said ok.

  abi_snapshot.py                 compare the tree with the snapshot
  abi_snapshot.py --write         record the tree (keeps every @status)
  abi_snapshot.py --write --security-break SURFACE=MAJOR:REASON
                                  record that surface's next major too
  abi_snapshot.py --against REV   the base whose frozen facts the tree keeps
  abi_snapshot.py --rev REV       compare a git revision instead (nothing written)
  abi_snapshot.py --rev B --base A  what revision B changes against revision A
  abi_snapshot.py --locate        surface, key and file:line of every fact
  abi_snapshot.py --surface NAME  only that surface (repeatable)
  abi_snapshot.py --self-test     the lint's own canaries
"""
import argparse
import ast
import hashlib
import io
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import abi_thaws  # noqa: E402
import driver_envs  # noqa: E402

REPO = azos_tools.ROOT
TSV = "tools/lint/abi_snapshot.tsv"
STATUSES = ("report", "provisional", "frozen")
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
# azos_abi modules deliberately in no surface, each with why.
OUTSIDE_V1 = {A + "fixed.rs": "how a reader of ushell.rs cuts the fixed fields from the tails: no number and no layout"}
ABI = "syscall:const ABI"
# The kernel's own packing of a table slot, declared beside the handle word it is not part of.
INTERNAL_CAP = re.compile(r"\w+ (?:slot_word::\w+|CapHandle::MAX_CAPS_PER_TASK_MIRROR)$")


def cap_facts(text, path, internal):
    """The facts of cap.rs that are the wire's, or the kernel's own (`internal`)."""
    src = Src(path, kinds="const,struct,enum,fn,size,tag,type", priv=True)
    return [f for f in rust_facts(text, path, src) if bool(INTERNAL_CAP.match(f.key)) == internal]


SPAWN_REQ_KEY = re.compile(r"\w+ (?:SPAWN_\w+|MOVE_\w+|LEND_AT_MAX|count_cstrs|console_argv|(?:SpawnReq|SpawnReqError|Move)\b.*)$")
STARTUP_KEY = re.compile(r"\w+ (?:STARTUP_\w+|START_SEED_\w+|ROLE_\w+|SHAPE_\w+|layout_startup|startup_size|role_entry|role_set"
                         r"|(?:StartupBlock|StartSeedSlot|RoleEntry|Role|Shape)\b.*)$")


def ushell_part(key):
    """The surface of a fact of ushell.rs: the request and the block each have their own version, the rest is `ABI`'s."""
    return "spawn_req" if SPAWN_REQ_KEY.match(key) else "startup" if STARTUP_KEY.match(key) else "abi_types"


def ushell(part):
    return Src(A + "ushell.rs", reader=lambda t, p: [f for f in rust_facts(t, p, Src(p)) if ushell_part(f.key) == part])


# A surface an earlier table has -> where each of its facts is now.
RENAMED = {"spawn": ushell_part}


# name, version specs, sources. A spec is a key whose value is a
# `Version::new(M, m)`, a (major key, minor key) pair, "surface:spec" for
# another surface's, or "iface" (each interface's own `iface NAME` fact, its
# level the minor of its methods).
SURFACES = [
    ("syscall", ["const ABI"], [Src(A + "lib.rs", kinds="const"), Src(A + "syscall_nr.rs"),
                                Src(A + "syscall_nr.rs", reader=lambda t, p: arm_facts(t, p, "args_named", "names"))]),
    ("invoke", [ABI], [Src(A + "invoke.rs", bodies=("op", "op_kind", "op_class", "op_of")),
                       Src(A + "invoke.rs", reader=lambda t, p: arm_facts(t, p, "op_words", "words"))]),
    ("cap", [ABI], [Src(A + "cap.rs", reader=lambda t, p: cap_facts(t, p, False)), Src(A + "registry.rs"),
                    Src("crates/core/caps/src/cap.rs", kinds="const", ns="caps::",
                        reader=lambda t, p: [f for f in rust_facts(t, p, Src(p, kinds="const", ns="caps::"))
                                             if re.fullmatch(r"const caps::caveat::\w+", f.key)])]),
    ("cap_internal", [], [Src(A + "cap.rs", reader=lambda t, p: cap_facts(t, p, True))]),
    ("errors", ["const STATUS_VERSION"], [Src(A + "error.rs"), Src(A + "families.rs"), Src(A + "call_error.rs"),
                                          Src(A + "exit_note.rs"), Src(A + "fault.rs")]),
    ("spawn_req", [("const SPAWN_REQ_MAJOR", "const SPAWN_REQ_MINOR")], [ushell("spawn_req")]),
    ("startup", [("const STARTUP_MAJOR", "const STARTUP_MINOR")], [ushell("startup")]),
    ("io_ring", [("const IO_RING_MAJOR", "const IO_RING_MINOR")], [Src(A + "io_ring.rs")]),
    ("ipc_msg", [("const MSG_MAJOR", "const MSG_MINOR")], [Src(A + "ipc_msg.rs")]),
    ("vdso", ["const VDSO_LAYOUT", "const VDSO_TASK"],
     [Src(A + "vdso.rs"), Src("crates/core/mm/src/vdso.rs", kinds="struct,size", structs="VdsoData|VdsoTaskPage|VdsoSensorSlot")]),
    ("abi_types", [ABI], [Src(A + f) for f in ("time.rs", "trace.rs", "rt_levels.rs", "version.rs", "fs.rs", "mem.rs", "mobility.rs",
                                                "budget.rs", "keys_ops.rs", "permit.rs")] + [ushell("abi_types")]),
    # Each freezes after its own last user, not with abi_types.
    ("abi_package", [ABI], [Src(A + "package.rs")]),
    ("abi_power", [ABI], [Src(A + "power.rs")]),
    ("abi_sensor", [ABI], [Src(A + "sensor_sample.rs")]),
    ("abi_net", [ABI], [Src(A + "net.rs")]),
    ("abi_guid", [ABI], [Src(A + "guid.rs")]),
    # Places kept on the frozen surfaces: a constant moves to its surface, with the minor raised, when it is served.
    ("abi_reserved", [ABI], [Src(A + "reserved.rs")]),
    ("nicq", [ABI], [Src(A + "nic_queue.rs")]),
    # The Linux personality's: never frozen.
    ("abi_foreign", [ABI], [Src(A + "foreign.rs"), Src(A + "personality.rs")]),
    ("libsys", [ABI], [Src("crates/core/libsys/src", kinds="fn,use,const,struct,enum")]),
    ("idl", [ABI, "iface"], [Src("crates/core/idl/src/lib.rs", kinds="const"),
                        Src("", kinds="iface", grep="#[azos_interface(", roots=("crates", "userspace"),
                            skip=("crates/core/idl/", "crates/core/idl-macros/", "userspace/tests/"))]),
    ("records", ["const record::VERSION_OF"],
     [Src("crates/core/rings/src/region/record.rs", kinds="const,struct,tag", ns="record::",
          structs="Envelope|RingSpec")]),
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
             ("const idx::BODY_FORMAT", "const idx::BODY_FORMAT_MINOR"),
             ("const meta::META_FORMAT", "const meta::META_FORMAT_MINOR")],
     [Src("crates/core/pkg/src/container.rs", kinds="const,enum,tag", ns="pkg::"),
      Src("crates/core/pkg/src/index.rs", kinds="const,enum,tag", ns="idx::"),
      Src("crates/core/pkg/src/meta.rs", kinds="const,kw", ns="meta::"),
      Src("Documentation/packages.md", reader=lambda t, p: reservation_facts(t, p))]),
    ("image", [("const OTA_HEADER_VERSION", "const OTA_HEADER_MINOR"), ("const DELTA_FORMAT", "const DELTA_FORMAT_MINOR"),
               ABI],
     [Src("crates/core/image/src/lib.rs", kinds="const"), Src("crates/core/ota/src/pure.rs", kinds="const,tag"),
      Src("crates/core/crypto/src/sig.rs", kinds="const,tag")]),
    ("topology", [("const CONFIG_SIG_VERSION", "const CONFIG_SIG_MINOR"), "const VERSION_OF"],
     [Src("crates/core/topology/src/verify.rs", kinds="const,tag"),
      Src("crates/core/topology/src/signed.rs", kinds="const,enum"),
      Src("crates/core/topology/src/parser.rs", kinds="kw,const"),
      Src("crates/core/topology/src/minors.rs", kinds="enum"),
      Src("Documentation/topology.md", reader=lambda t, p: reservation_facts(t, p))]),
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
    "errors": [r"variant Status::\w+", r"variant FaultKind::\w+", r"const FAULT_KIND_\w+"],
    "seclog": [r"const kind::\w+"],
    "rpc": [r"const cav::\w+"],
    "idl": [r"iface \w+"],
}
# A family whose unique value is one field of its fact (an interface's `id`, not its level).
UNIQUE_FIELD = {"idl": "id"}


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
        elif body_end is not None and rest.strip() == "statuses!" and "enum" in s.kinds:
            # The Status discriminants live in the macro invocation, not the enum template.
            for row in split_top(code, mask, head_end + 1, body_end - 1, sep=";"):
                m = re.match(r"\s*(\w+)\s*=\s*(\d+)\s*,", row)
                if m:
                    out.append(Fact(f"variant Status::{m.group(1)}", f"={m.group(2)}", where))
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


def arm_facts(src, path, name, word):
    """`WORD PATTERN` = its value for each arm of the `match` in fn `name`; an
    arm that is a `match` itself is read into (`SYS_CAP_INFO/CAP_INFO_LOOKUP`)."""
    code, mask = scan(src)
    fn = re.search(rf"\bfn {name}\s*\(", mask)
    if not fn:
        return []
    out, flat_shifts = [], re.sub("<<|>>", "  ", mask)

    def arms(at, prefix):
        a = mask.index("{", re.compile(r"\bmatch\b").search(mask, at).end())
        for piece in split_top(code, flat_shifts, a + 1, match_close(mask, a) - 1):
            at = code.index(piece, a)
            pat, _, val = piece.partition("=>")
            pat, _, guard = pat.partition(" if ")
            for p in pat.split("|"):
                key = prefix + norm(p) + (f" if {norm(guard)}" if guard else "")
                if re.match(r"\s*match\b", val):
                    arms(at + len(piece) - len(val), key + "/")
                else:
                    out.append(Fact(f"{word} {key}", norm(val), f"{path}:{line_of(src, at + len(piece) - len(piece.lstrip()))}"))

    arms(match_close(mask, fn.end() - 1), "")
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


def reservation_facts(src, path):
    """The key and section names recorded in the format reservation table."""
    return [Fact(f"reservation {m.group(1)}", "name", f"{path}:{line_of(src, m.start())}")
            for m in re.finditer(r"^\| `([^`]+)` \|", src, re.M)]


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
                    if f.key.startswith("iface ") and f.key in facts and \
                            facts[f.key].where.rsplit(":", 1)[0] != f.where.rsplit(":", 1)[0]:
                        # One name defined in two files is two interfaces: keep both, even when equal.
                        facts[f.key] = Fact(f.key, f"{facts[f.key].value} | {f.value}", facts[f.key].where)
                    elif f.key in facts and facts[f.key].value != f.value:
                        vals = set(facts[f.key].value.split(" | ")) | {f.value}
                        facts[f.key] = Fact(f.key, " | ".join(sorted(vals)), facts[f.key].where)
                    elif f.key not in facts:
                        facts[f.key] = f
        res[name] = facts
    return res


# ---- the snapshot --------------------------------------------------------

def read_table(text):
    """(status, facts, breaks) as the table says them: `breaks` is {(surface, major): reason}."""
    status, facts, breaks = {}, {}, {}
    for line in text.splitlines():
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
        elif key == "@break":
            major, _, reason = val.partition(" ")
            if not major.isdigit() or not reason.strip():
                raise SystemExit(f"abi_snapshot: {surf}: @break is a major and its reason: {val!r}")
            breaks[surf, int(major)] = reason
        else:
            facts.setdefault(surf, {})[key] = val
    return status, facts, breaks


def settle(status, facts):
    """(status, facts, gone) under today's surfaces: the facts of a `RENAMED` one go where they are now, with its
    status when that place has none. `gone`: the frozen surfaces no surface stands for."""
    status, facts, gone = dict(status), {s: dict(d) for s, d in facts.items()}, []
    for surf in sorted({*status, *facts} - set(SURFACE_NAMES)):
        st, rows, part = status.pop(surf, "report"), facts.pop(surf, {}), RENAMED.get(surf)
        if part is None:
            gone += [surf] if st == "frozen" else []
            continue
        for k, v in rows.items():
            facts.setdefault(part(k), {})[k] = v
            status.setdefault(part(k), st)
    return status, facts, gone


def load(path):
    """(status, facts, breaks, gone) of the table at `path`, settled."""
    with open(path, encoding="utf-8") as f:
        status, facts, breaks = read_table(f.read())
    status, facts, gone = settle(status, facts)
    return status, facts, breaks, gone


HEADER = """# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# tools/lint/abi_snapshot.py: the ABI facts of every surface, <surface><TAB><key><TAB><value>.
# `@status`: report or provisional (--write records any change) or frozen (additions only). A tree the table does not describe is refused.
# `@break`: a major a frozen surface took for a security fix, and why.
# Regenerate with `python3 tools/lint/abi_snapshot.py --write`; flipping a status is a reviewed edit.
"""


def dump(path, status, facts, breaks):
    with open(path, "w", encoding="utf-8") as f:
        f.write(HEADER)
        for surf in SURFACE_NAMES:
            st = status.get(surf, "frozen" if surf in FROZEN else "report")
            f.write(f"{surf}\t@status\t{st}\n")
            for (s, major), reason in sorted(breaks.items()):
                if s == surf:
                    f.write(f"{surf}\t@break\t{major} {reason}\n")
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
    m = re.fullmatch(r"(\w+)::(\w+)\.number\(\)", expr)
    if m:
        # A registry enum (`Minor`): the number of a variant, or of the newest one.
        held = {k.rsplit("::", 1)[-1]: v for k, v in snap.get(surf, {}).items() if k.startswith(f"variant {m.group(1)}::")}
        nums = {k: int(v[1:]) for k, v in held.items() if re.fullmatch(r"=\d+", v)}
        return max(nums.values(), default=None) if m.group(2) == "LATEST" else nums.get(m.group(2))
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


# Facts of a surface that is frozen as a whole but whose shape is still open: they are reported, never
# refused, and freeze when this table drops them. The methods of a ring-3 file system that go by a cursor and
# by one name at a time, the file record (its times go to nanoseconds and it gets a length), the way a spawn carries its arguments, the ops of a group of tasks that serve one
# endpoint (off in every preset), and the socket type with its ops (the role classes of the Net kind replace them).
PROVISIONAL_FACTS = {
    "syscall": re.compile(r"const (?:IO_MAX_BYTES|READDIR_NAME_BYTES|STAT_(?:BYTES|OFF_\w+))$"),
    "cap": re.compile(r"const ty::SOCKET$"),
    "invoke": re.compile(r"const (?:NODE_(?:STATAT|BIND|CONNECT|SEND|RECV|SENDTO|RECVFROM"
                         r"|MCAST_JOIN|MCAST_LEAVE|LISTEN|ACCEPT)|DOMAIN_(?:SOCKET|NET_GETIP)|ENDPOINT_(?:JOIN|LEAVE)|CLASS_SERVE)$"),
    "idl": re.compile(r"(?:method|attr) (?:Node\.(?:read|write|seek)|Dir\.(?:readdir|statat))\b"),
    # Each step of the layout series appends words, so the extent of the page moves with it. `ClockOffsets` is what a
    # reader makes of the words, and takes the rate of layout 1.3.
    "vdso": re.compile(r"const VDSO_DATA_END$|size VdsoData$"),
    "abi_types": re.compile(r"(?:field|offset|size|struct) (?:ClockOffsets|Stat)\b|const ClockOffsets::ZERO$"
                            r"|fn Stat::(?:from_bytes|to_bytes)$"),
    "spawn_req": re.compile(r"(?:field|offset) SpawnReq\.(?:argc|argv_bytes)$"
                            r"|fn (?:console_argv|SpawnReq::(?:check_header|check_shape|read_len))$"),
    "startup": re.compile(r"(?:field|offset) StartupBlock\.(?:argc|argv|argv_bytes)$|fn (?:layout_startup|startup_size)$"),
}

# Facts of a native surface that serve the Linux personality alone: tracked where their numbers live (so no native
# name takes one) and never part of the promise.
FOREIGN_FACTS = {
    "syscall": re.compile(r"const (?:SYS_FOREIGN_\w+|SYS_GETPID|SUBREAPER_\w+|FUTEX_OP_PI_NAME|FUTEX_PI_FOREIGN|MODULE_ARG_MAX)$"),
    "invoke": re.compile(r"const (?:DOMAIN_CHILD_CAP|DOMAIN_SUBREAPER|DOMAIN_SET_CLEAR_TID|NODE_SEEK)$"),
    # The number of FILE_CURSOR stays checked: it shares its word with FILE_END and every offset.
    "abi_types": re.compile(r"variant Place::Cursor$|(?:struct Cursor|field Cursor\.\w+|fn Cursor::\w+)$"),
}
NEVER_FROZEN = ("cap_internal", "abi_foreign", "libsys", "kconfig")
# The frozen surfaces. The table's `@status` says so too; one set back there is refused without its line in abi_thaws.tsv.
FROZEN = ("errors", "spawn_req", "startup", "ipc_msg", "abi_types", "records")
# The facts frozen inside a surface that is not: a frozen layout holds these numbers of `cap` (the rights of `CapDesc` and
# `Move`, the caveats of an rpc token, the types a role admits). A plain string: the check reads it from the base's text too.
FROZEN_FACTS = {
    "cap": r"const caveat::\w+$|const CapPerms::\w+$|variant CapKind::\w+$|const ty::(?!SOCKETS?$|RESERVED$)\w+$",
}


def outside_promise(key, surf=None):
    """A fact a frozen surface never refuses: an unstable IDL method, a tuning value, a provisional or a foreign fact."""
    pf = PROVISIONAL_FACTS.get(surf)
    arm = re.match(r"(?:words|names) (\w+)", key)
    if arm:
        key = f"const {arm.group(1)}"
    if surf in FOREIGN_FACTS and FOREIGN_FACTS[surf].match(key):
        return True
    return (key.startswith(("method~ ", "attr~ ", "layout~ ")) or bool(re.match(r"attr \S+\.(?:deadline_ns|budget_us)$", key))
            or bool(pf and pf.match(key)))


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
GROWS = re.compile(r"const (?:\w+::)*(?:\w*(?:_KNOWN|_ALL|RESERVED_UPPER|LAST|_COUNT|CAP_TYPED_SYSCALLS)"
                   r"|(?:LOGIN|SIGNER|SSH)_OPS|ALL|ANON|FILE|NEXT_FREE|COUNTED_EFFECTS|TRACE_CLASSES|STARTUP_ROLES"
                   r"|SPAWN_REQ_SIZE|STARTUP_BLOCK_SIZE|RETIRED|MSG_SEND_FLAGS)$")
# The structs that may get a field at the end: each says its size. An element of an array may not, or the second one of an
# older program is read at the wrong place.
GROWING_SIZES = ("size MsgDesc", "size SpawnReq", "size StartupBlock")


def grows(key, a, b):
    """Does fact `key` only extend from `a` to `b`: a struct with more fields
    at the end, a larger size, one more word or register named, or a bound,
    mask or list of `GROWS` that keeps every old value?"""
    if key.startswith("struct "):
        fa, fb = re.search(r"fields=(\d+)", a), re.search(r"fields=(\d+)", b)
        return bool(fa and fb) and int(fb.group(1)) > int(fa.group(1)) and \
            re.sub(r"fields=\d+", "", a) == re.sub(r"fields=\d+", "", b)
    if key.startswith("size "):
        return key in GROWING_SIZES and a.isdigit() and b.isdigit() and int(b) > int(a)
    if key.startswith(("words ", "names ")):
        # A call that names one more register, or an op one more word, takes what it refused.
        na, nb = (re.fullmatch(r"(?:first\()?(\d+)\)?", v) for v in (a, b))
        return bool(na and nb) and int(nb.group(1)) > int(na.group(1))
    if not GROWS.match(key) or "=" not in a or "=" not in b:
        return False
    (ta, va), (tb, vb) = a.split("=", 1), b.split("=", 1)
    if re.sub(r";\d+\]$", "]", ta) != re.sub(r";\d+\]$", "]", tb):
        return False
    na, nb = (re.fullmatch(r"(\d+)(\+.*)?", v) for v in (va, vb))
    if na and nb:
        return na.group(2) == nb.group(2) and int(nb.group(1)) > int(na.group(1))
    la, lb = re.fullmatch(r"&?\[(.*?),?\]", va), re.fullmatch(r"&?\[(.*?),?\]", vb)
    if la and lb:
        xa, xb = la.group(1).split(","), lb.group(1).split(",")
        return len(xb) > len(xa) and xb[:len(xa)] == xa
    terms = lambda v: set(re.sub(r"^Self\((.*)\)$", r"\1", v).split("|"))  # noqa: E731
    return "|" in vb and terms(va) < terms(vb)


def compare(old, new, status, only=None, held=None):
    """[(surface, status, adds, dels, chgs, breaking)]: `breaking` lists, as
    (key, why), what a frozen surface does not take. A frozen surface only
    grows by adding, and an addition raises its minor: a removal, a change,
    another major, a lower minor, or an addition with no minor raised is
    breaking. Of a surface that is not frozen, only a removal or a change of
    its facts in `held` ({surface: regex}, `FROZEN_FACTS`) is."""
    held = FROZEN_FACTS if held is None else held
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
            if k not in own and not outside_promise(k, surf):
                breaking.append((k, "removed"))
        for k in chgs:
            if k in own or outside_promise(k, surf):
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
            if k in own or outside_promise(k, surf):
                continue
            i = iface_of(k) if "iface" in VKEYS[surf] else None
            ok_ = level_raised(k) if i is not None else raised
            if not ok_:
                breaking.append((k, "added without its minor raised"))
        st = status.get(surf, "report")
        if st != "frozen":
            breaking = [(k, why) for k, why in breaking if surf in held and k in o and re.match(held[surf], k)]
        if adds or dels or chgs:
            res.append((surf, st, adds, dels, chgs, breaking))
    return res


def parse_break(arg):
    """((surface, major), reason) of a `--security-break SURFACE=MAJOR:REASON`, or None."""
    m = re.fullmatch(r"(\w+)=(\d+):\s*(\S.*)", arg)
    return ((m.group(1), int(m.group(2))), m.group(3).strip()) if m and m.group(1) in SURFACE_NAMES else None


def takes_break(old, new, surf, asked):
    """Does one of `asked` name the major `surf` moves to: some version of it that goes up by one major, to that one?"""
    for spec in VKEYS[surf]:
        if spec == "iface":
            continue
        vo, vn = version_of(old, surf, spec), version_of(new, surf, spec)
        if vo and vn and vn[0] == vo[0] + 1 and (surf, vn[0]) in asked:
            return True
    return False


def frozen_in(text):
    """(FROZEN, FROZEN_FACTS) of a text of this lint; empty where it had none."""
    got = {"FROZEN": (), "FROZEN_FACTS": {}}
    for node in ast.parse(text or "").body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and getattr(node.targets[0], "id", None) in got:
            got[node.targets[0].id] = ast.literal_eval(node.value)
    return got["FROZEN"], got["FROZEN_FACTS"]


def against_base(table, lint, new, status, breaks, thaws=("", ""), frozen=FROZEN):
    """What the tree `new` breaks of what the base froze: `table` and `lint` are the texts of the base's table and of its
    copy of this file. Another major passes only with an `@break` row the base does not have, and an open surface
    only with a line the base does not have: `thaws` is the base's and the tree's abi_thaws.tsv."""
    names, held = frozen_in(lint)
    bst, bf, bb = read_table(table)
    bst, bf, gone = settle({**bst, **dict.fromkeys(names, "frozen")}, bf)
    fails = [f"{s} was frozen and no surface stands for it" for s in gone]
    kept = [s for s, st in bst.items() if st == "frozen"]
    open_now = {s: tuple(version_of(t, s, VKEYS[s][0]) for t in (bf, new))
                for s in kept if s not in frozen and status.get(s) == "provisional"}
    opened, bad = abi_thaws.judge(*thaws, open_now)
    fails += bad
    kept = [s for s in kept if s not in opened]
    fails += [f"{s} was frozen and is not any more" for s in kept if s not in frozen or status.get(s) != "frozen"]
    for surf, rx in held.items():
        if surf not in frozen:
            left = FROZEN_FACTS.get(surf, r"(?!)")
            fails += [f"{surf}: {k} was frozen and is not any more" for k in bf.get(surf, {})
                      if re.match(rx, k) and not re.match(left, k)]
    fresh = {b for b in breaks if b not in bb}
    for surf, _, _, _, _, breaking in compare(bf, new, dict.fromkeys(kept, "frozen"), held=held):
        if breaking and not takes_break(bf, new, surf, fresh):
            fails += [f"{surf}: {k}: {why}" for k, why in breaking]
    return fails


def base_rev(repo, asked):
    """The commit the tree is held against: `asked`, $ABI_BASE, or the merge base with main; None when there is none."""
    asked = asked or os.environ.get("ABI_BASE")
    args = ["rev-parse", "--verify", "-q", asked + "^{commit}"] if asked else ["merge-base", "main", "HEAD"]
    r = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, check=False)
    return r.stdout.strip() or None if r.returncode == 0 else None


def thawed(status):
    """The surfaces of `FROZEN` whose recorded status is another."""
    return [s for s in FROZEN if status.get(s) != "frozen"]


def report(diffs, old, new, out=sys.stdout, limit=40):
    rc = 0
    for surf, st, adds, dels, chgs, breaking in diffs:
        n = len(adds) + len(dels) + len(chgs)
        if st == "frozen" and breaking:
            rc = 1
            verdict = (f"FROZEN, {len(breaking)} refused: a frozen surface only grows by adding, "
                       "and each addition raises its minor")
        elif breaking:
            rc = 1
            verdict = f"{st}, {len(breaking)} refused: these facts are frozen, a frozen layout holds them"
        elif st == "frozen":
            rc = 1
            verdict = "FROZEN, an addition with its minor raised: record it with --write"
        else:
            verdict = st if st == "provisional" else "report"
        print(f"{surf}: {n} difference(s) [{verdict}]{versions(old, new, surf)}", file=out)
        rows = [f"  + {k}\t{new[surf][k]}" for k in adds] + [f"  - {k}\t{old[surf][k]}" for k in dels]
        rows += [f"  ~ {k}\t{old[surf][k]} -> {new[surf][k]}" for k in chgs]
        rows = [f"  ! {k}: {why}" for k, why in breaking] + rows
        for r in rows[:limit]:
            print(r, file=out)
        if len(rows) > limit:
            print(f"  ... {len(rows) - limit} more", file=out)
    return rc


def stale(diffs):
    """What to say when the recorded table is not the tree's, in any status; `None` when it is."""
    if not diffs:
        return None
    return (f"STALE: the recorded table describes another ABI in {', '.join(d[0] for d in diffs)}: "
            "record the tree with --write")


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


def unique_values(surf, v):
    """[(canonical, shown)] for each alternative of a UNIQUE fact; a number in any base compares as one."""
    out = []
    for alt in v.split(" | "):
        x = iface_parts(alt).get(UNIQUE_FIELD[surf], "") if surf in UNIQUE_FIELD else alt.split("=", 1)[-1]
        x = x.replace("_", "")
        try:
            out.append((str(int(x, 0)), x))
        except ValueError:
            out.append((x, x))
    return out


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
                for canon, shown in unique_values(surf, v):
                    seen.setdefault(canon, (shown, []))[1].append(k)
            out += [f"{surf}: {shown} is named by {', '.join(ks)}" for shown, ks in seen.values() if len(ks) > 1]
    return out


# Fields whose inline array is sized by a named constant (surface, field) -> why it may stay.
# `format`: the wire format fixes the length. `limit`: a policy ceiling written into the layout,
# held until the layout carries its length and the ceiling becomes a runtime value (K10.65); a new
# one is refused.
ARRAY_BOUNDS = {
    # One place for each named word (MEMORY_*), no ceiling: `told` says which count, the call how many bytes fit and were written.
    ("invoke", "DomainMemory.uses"): "format",
    ("invoke", "EndpointDerive.args"): "limit", ("invoke", "EndpointDerive.kinds"): "limit",
    ("startup", "StartSeedSlot.bytes"): "format",
    ("io_ring", "IoRing.cq_entries"): "limit", ("io_ring", "IoRing.data_buf"): "limit",
    ("io_ring", "IoRing.sq_entries"): "limit", ("io_ring", "IoRing.cq_handles"): "limit",
    ("ipc_msg", "MsgDesc.caps"): "format", ("ipc_msg", "MsgDesc.words"): "format",
    ("libsys", "FastRequest.words"): "limit",
    ("vdso", "VdsoTaskPage.sensors"): "limit",
    ("seclog", "Held.by_class"): "format", ("seclog", "Held.subjects"): "limit", ("seclog", "Loss.by_class"): "format",
    ("decision", "Compact.parts"): "limit",
    ("rpc", "Token.list"): "limit", ("rpc", "Token.sig"): "format",
    ("estop", "Release.sig"): "format",
    ("hyp", "hyp::DeriveReq.info"): "limit", ("hyp", "hyp::DeriveReq.salt"): "limit",
    ("hyp", "hyp::LockDesc.ram"): "limit", ("hyp", "hyp::Guarded.ranges"): "limit",
}
ARRAY_FIELD = re.compile(r"^#\d+ \[.*;([A-Za-z_][\w:]*)(?: as usize)?\]$")


def limit_arrays(new):
    """A field whose inline array is sized by a named constant and is not in ARRAY_BOUNDS: a layout that
    holds a policy limit. The length belongs in the layout and the limit in policy (Kconfig, per-Domain
    budget), so a new one is refused; a generic length (`N`) is the caller's."""
    out = []
    seen = set()
    for surf, facts in new.items():
        for k, v in facts.items():
            m = ARRAY_FIELD.match(v) if k.startswith("field ") else None
            if not m or len(m.group(1)) == 1:
                continue
            key = (surf, k[6:])
            seen.add(key)
            if key not in ARRAY_BOUNDS:
                out.append(f"{surf}: {k[6:]} is an inline array sized by {m.group(1)}: carry its length in the layout "
                           "and keep the limit as policy (K10.65), or add it to ARRAY_BOUNDS with its reason")
    out += [f"ARRAY_BOUNDS names {s}: {f}, which is not an array sized by a constant any more: drop the row"
            for (s, f) in sorted(ARRAY_BOUNDS) if (s, f) not in seen]
    return out


# ---- number spaces: the numbers of one field, as the tree names them -------

class Space:
    """One field's number space. `kind`: enum (one number per name, below
    2^width), bits (flag masks that share no bit and fit the width), captype
    (kind | class << kind bits), fields (bit ranges of one word that do not
    overlap), version (Version constants whose parts fit their words).
    `members`: (surface, regex over fact keys) pairs, or for `fields`
    (surface, name, shift, width) rows, which with `tiles` must also leave no
    gap. `minors`: the members are the named minors of one layout and `mask` is
    (surface, key) of its version: the minors are unique, run 1..n with no
    gap (including reserved steps) and the version's minor is the highest published one. `width`: an int, ("expr", surface, text)
    or ("type", surface, "field S.f"). `mask`: (surface, key) of a fact that
    must equal the union of the members. `owner`: who a new number is asked
    from, named in the message of a collision."""

    def __init__(self, name, kind, members, width=None, mask=None, tiles=False, owner=None):
        self.name, self.kind, self.members, self.width, self.mask = name, kind, members, width, mask
        self.tiles, self.owner = tiles, owner


KIND_WIDTH = ("expr", "cap", "CapHandle::KIND_BITS - lg2(CapType::CLASSES)")
CAVEAT_WIDTH = ("expr", "cap", "caveat::KIND_BITS")
OP_CLASS_WIDTH = ("expr", "cap", "op_class::BITS")
NUMBERS = "caps-syscall asks, core-abi writes the constant"


def handle_word(name, mod, total, zero=True, check=False):
    """The fields of one handle word of the registry, high to low."""
    names = [("zero", "ZERO")] * zero + [("type", "TYPE")] + [("check", "CHECK")] * check + [("generation", "GEN"), ("slot", "SLOT")]
    return Space(name, "fields", [("cap", f"{mod} {label}", f"{mod}::{k}_SHIFT", f"{mod}::{k}_BITS")
                                  for label, k in names], total, tiles=True, owner="core-abi")
HWCAP_WIDTH = ("type", "vdso", "field VdsoData.hwcap")

SPACES = [
    Space("capability kind", "enum", [("cap", r"variant CapKind::\w+"), ("cap", r"const reserved_kind::\w+")], KIND_WIDTH,
          owner=NUMBERS),
    Space("capability type", "captype", [("cap", r"const ty::\w+")], ("expr", "cap", "CapHandle::KIND_BITS"), owner=NUMBERS),
    handle_word("handle word 32", "word32", 32, zero=False),
    handle_word("handle word 64", "word64", 64, check=True),
    handle_word("handle word micro", "micro32", 32),
    Space("memobj kind", "enum", [("syscall", r"const SHM_KIND_\w+")],
          ("expr", "syscall", "SHM_CREATE_ATTR_SHIFT - SHM_CREATE_KIND_SHIFT")),
    Space("memobj attribute bits", "bits", [("syscall", r"const SHM_ATTR_(?!KNOWN|SECRET_EXCLUDES)\w+")],
          ("expr", "syscall", "lg2(SHM_CREATE_CLONE) - SHM_CREATE_ATTR_SHIFT")),
    Space("memobj creation word", "fields", [
        ("syscall", "kind", "SHM_CREATE_KIND_SHIFT", "SHM_CREATE_ATTR_SHIFT - SHM_CREATE_KIND_SHIFT"),
        ("syscall", "attributes", "SHM_CREATE_ATTR_SHIFT", "lg2(SHM_CREATE_CLONE) - SHM_CREATE_ATTR_SHIFT"),
        ("syscall", "clone", "lg2(SHM_CREATE_CLONE)", "1"),
        ("abi_types", "mobility class", "MO_CREATE_SHIFT", "lg2((MO_CREATE_MASK >> MO_CREATE_SHIFT) + 1)"),
    ], 64),
    Space("port event type", "enum", [("syscall", r"const PORT_EVENT_(?!\w*OFFSET)\w+")],
          ("type", "syscall", "field PortEventInfo.source_type")),
    Space("caveat kind", "enum", [("cap", r"const caveat::(?!CAVEATS|COUNT_BITS|KIND_BITS)\w+")], CAVEAT_WIDTH, owner=NUMBERS),
    *[Space(f"op class {kind}", "enum", [("cap", rf"const op_class::{kind}::\w+")], OP_CLASS_WIDTH, owner=NUMBERS)
      for kind in ("device", "queue", "endpoint", "domain", "node", "net")],
    Space("net role", "enum", [("cap", r"const net_class::\w+")], ("expr", "cap", "lg2(CapType::CLASSES)"), owner=NUMBERS),
    Space("vdso layout version", "version", [("vdso", r"const VDSO_LAYOUT"), ("vdso", r"const VDSO_TASK")]),
    Space("vdso layout minors", "minors", [("vdso", r"const VDSO_LAYOUT_MINOR_\w+")], None, ("vdso", "const VDSO_LAYOUT"), owner="core-abi"),
    Space("vdso task minors", "minors", [("vdso", r"const VDSO_TASK_MINOR_\w+")], None, ("vdso", "const VDSO_TASK"), owner="core-abi"),
    Space("io_ring minors", "minors", [("io_ring", r"const IO_RING_MINOR_\w+")], None, ("io_ring", "const IO_RING_MINOR"), owner="core-abi"),
    Space("ipc message minors", "minors", [("ipc_msg", r"const MSG_MINOR_\w+"), ("abi_reserved", r"const MSG_MINOR_\w+")], None, ("ipc_msg", "const MSG_MINOR"), owner="core-abi"),
    Space("spawn request minors", "minors", [("spawn_req", r"const SPAWN_REQ_MINOR_\w+")], None, ("spawn_req", "const SPAWN_REQ_MINOR"),
          owner="core-abi"),
    Space("startup block minors", "minors", [("startup", r"const STARTUP_MINOR_\w+")], None, ("startup", "const STARTUP_MINOR"),
          owner="core-abi"),
    Space("vdso flags", "bits", [("vdso", r"const VDSO_FLAG_\w+")], ("type", "vdso", "field VdsoData.flags")),
    Space("hwcap aarch64", "bits", [("vdso", r"const HWCAP_A64_(?!ALL)\w+")], HWCAP_WIDTH),
    Space("hwcap riscv64", "bits", [("vdso", r"const HWCAP_RV_(?!ALL)\w+")], HWCAP_WIDTH),
    Space("hwcap x86_64", "bits", [("vdso", r"const HWCAP_X86_(?!ALL)\w+")], HWCAP_WIDTH),
    Space("io_ring sqe flags", "bits", [("io_ring", r"const SQE_F_(?!KNOWN|MULTISHOT)\w+")], ("type", "io_ring", "field SqEntry.flags"),
          ("io_ring", "const SQE_F_KNOWN")),
    Space("io_ring sqe flags with reserved", "bits", [("io_ring", r"const SQE_F_(?!KNOWN)\w+")], ("type", "io_ring", "field SqEntry.flags")),
    Space("io_ring sqe fields", "bits", [("io_ring", r"const SQE_(?:P\d|ADDR|REG)")], None, ("io_ring", "const SQE_FIELDS_ALL")),
    Space("io_ring cqe flags", "bits", [("io_ring", r"const CQE_F_\w+")], ("type", "io_ring", "field CqEntry.flags")),
    Space("ipc label bits", "bits", [("ipc_msg", r"const LABEL_(?!KNOWN|WIDE)\w+")], ("type", "ipc_msg", "field MsgDesc.label"),
          ("ipc_msg", "const LABEL_KNOWN")),
    Space("ipc message flags", "bits", [("ipc_msg", r"const MSG_(?:KEEP|HANDOVER|FOR|MORE|LATE|BADGED)"),
                                        ("abi_reserved", r"const MSG_OUTCOME_MASK")],
          ("type", "ipc_msg", "field MsgDesc.flags")),
    Space("spawn flags", "bits", [("spawn_req", r"const SPAWN_F_(?!KNOWN)\w+"), ("abi_reserved", r"const SPAWN_F_\w+")],
          ("type", "spawn_req", "field SpawnReq.flags")),
    Space("budget kind", "enum", [("abi_types", r"variant ResourceKind::\w+"),
                                  ("abi_types", r"const (?:CPU|ENERGY|ACCEL_TIME|RECOMPUTABLE_MEMORY|COUNTED_EFFECTS)"),
                                  ("abi_reserved", r"const BUDGET_\w+")], 8),
    Space("decision present bits", "bits", [("decision", r"const PRESENT_\w+")], ("type", "decision", "field ProvenanceRecord.present")),
    Space("capability rights", "bits", [("cap", r"const CapPerms::(?:READ|WRITE|EXEC|DUP|TRANSFER|MAP)")], None,
          ("cap", "const CapPerms::ALL")),
    Space("mmap flags", "bits", [("abi_types", r"const MapFlags::(?:SHARED|PRIVATE|POPULATE|LOCKED|EXACT)")], None,
          ("abi_types", "const MapFlags::ALL")),
    Space("hypervisor invariants", "bits", [("hyp", r"const hyp::INV_(?!BOOT_LOCKED)\w+")], None),
]

# Where a number has one home, a second declaration is the drift this lint exists to stop: (surface,
# fact regex, where the number lives).
ONE_HOME = [("cap", r"const caps::caveat::\w+", "azos_abi::cap::caveat"), ("rpc", r"const cav::\w+", "azos_abi::cap::caveat")]

# Structs inside a versioned page: every field has its offset asserted, in
# order, none overlapping the next; the struct has its size asserted.
PAGE_STRUCTS = [
    ("vdso", ("VdsoData", "VdsoTaskPage", "VdsoSensorSlot")),
    ("abi_types", ("ClockWords", "ClockRateWords", "CounterWords")),
    ("io_ring", ("IoRing", "RingTail", "Geometry", "SqEntry", "CqEntry")),
]

TYPE_BITS = {f"{p}{n}": n for p in ("u", "i", "AtomicU", "AtomicI") for n in (8, 16, 32, 64)}
SAFE_AST = (ast.Expression, ast.BinOp, ast.UnaryOp, ast.Constant, ast.Call, ast.Name, ast.Load, ast.Add, ast.Sub,
            ast.Mult, ast.LShift, ast.RShift, ast.BitOr, ast.BitAnd, ast.BitXor, ast.USub, ast.FloorDiv, ast.Div)


class Unresolved(Exception):
    pass


class Eval:
    """Integers from fact values: a literal, the name of another constant, and
    `+ - * << >> | & ^`, `lg2(power of two)`, `Self(..)` and `as T` seen through."""
    PATH = re.compile(r"(?<!\w)[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*")

    def __init__(self, snap):
        self.snap, self.by_last = snap, {}
        for s, d in snap.items():
            for k, v in d.items():
                if k.startswith("const "):
                    self.by_last.setdefault(k[6:].split("::")[-1], []).append((s, k[6:], v))

    def const(self, surf, path, depth):
        hits = self.by_last.get(path.split("::")[-1], [])
        pick = ([h for h in hits if h[1] == path and h[0] == surf] or [h for h in hits if h[1] == path]
                or [h for h in hits if h[0] == surf] or hits)
        if len({h[2] for h in pick}) != 1:
            raise Unresolved(path)
        return self.value(pick[0][0], pick[0][2], depth + 1)

    def size_of(self, surf, typ, depth):
        sizes = {v for d in self.snap.values() for k, v in d.items() if k == f"size {typ}"}
        if len(sizes) != 1:
            raise Unresolved(typ)
        return self.value(surf, sizes.pop(), depth + 1)

    def value(self, surf, fact, depth=0):
        """The integer of a fact value (`type=expr`, `=n`), or None."""
        return self.calc(surf, fact.split("=", 1)[-1] if "=" in fact else fact, depth)

    def calc(self, surf, text, depth=0):
        try:
            return self.expr(surf, text, depth)
        except (Unresolved, SyntaxError, ValueError, ZeroDivisionError, RecursionError):
            return None

    def expr(self, surf, text, depth=0):
        if depth > 8 or " | " in text:
            raise Unresolved(text)
        t = re.sub(r"\s+as\s+\w+", "", text)
        t = re.sub(r"if\s*cfg!\([^()]*\)\s*\{[^{}]*\}\s*else\s*\{([^{}]*)\}", r"(\1)", t)
        t = re.sub(r"\bSelf\(", "(", t)
        t = re.sub(r"(?:core::mem::)?size_of::<(\w+)>\(\)", lambda m: str(self.size_of(surf, m.group(1), depth)), t)
        t = re.sub(r"\b(0[xbo][0-9a-fA-F_]+|\d[\d_]*)[ui](?:8|16|32|64|size)\b", r"\1", t)

        def name(m):
            p = m.group(0)
            if p == "lg2":
                return p
            return str(self.const(surf, p, depth))

        node = ast.parse(self.PATH.sub(name, t).strip(), mode="eval")

        def ev(n):
            if not isinstance(n, SAFE_AST):
                raise Unresolved(text)
            if isinstance(n, ast.Expression):
                return ev(n.body)
            if isinstance(n, ast.Constant):
                if not isinstance(n.value, int):
                    raise Unresolved(text)
                return n.value
            if isinstance(n, ast.UnaryOp):
                return -ev(n.operand)
            if isinstance(n, ast.Call):
                if not (isinstance(n.func, ast.Name) and n.func.id == "lg2" and len(n.args) == 1):
                    raise Unresolved(text)
                x = ev(n.args[0])
                if x <= 0 or x & (x - 1):
                    raise Unresolved(text)
                return x.bit_length() - 1
            if isinstance(n, ast.BinOp):
                a, b, op = ev(n.left), ev(n.right), type(n.op)
                ops = {ast.Add: lambda: a + b, ast.Sub: lambda: a - b, ast.Mult: lambda: a * b, ast.LShift: lambda: a << b,
                       ast.RShift: lambda: a >> b, ast.BitOr: lambda: a | b, ast.BitAnd: lambda: a & b,
                       ast.BitXor: lambda: a ^ b, ast.FloorDiv: lambda: a // b,
                       ast.Div: lambda: (abs(a) // abs(b)) * (-1 if (a < 0) != (b < 0) else 1)}
                return ops[op]()
            raise Unresolved(text)

        return ev(node)

    def width(self, spec):
        """Bits of a space's field, or None when it names none."""
        if spec is None or isinstance(spec, int):
            return spec
        kind, surf, what = spec
        if kind == "expr":
            return self.value(surf, what)
        typ = re.sub(r"^#\d+\s+", "", self.snap.get(surf, {}).get(what, ""))
        return TYPE_BITS.get(typ)


def space_values(sp, snap, ev, fails):
    """[(name, number)] of a space's members; what cannot be read is a failure."""
    out, kinds = [], {}
    for surf, rx in sp.members:
        r = re.compile(rx)
        found = [k for k in sorted(snap.get(surf, {})) if r.fullmatch(k)]
        if not found:
            fails.append(f"{sp.name}: no fact matches {rx} in {surf} (the family moved or was renamed)")
        for k in found:
            v, nm = snap[surf][k], k.split(" ", 1)[1]
            if sp.kind == "captype":
                kw = ev.width(KIND_WIDTH)
                for kind, cls in re.findall(r"CapType::new\(CapKind::(\w+),([\w:]+)\)", v):
                    kv = ev.value("cap", snap["cap"].get(f"variant CapKind::{kind}", ""))
                    cv = ev.calc("cap", cls)
                    if kv is None or kw is None or cv is None:
                        fails.append(f"{sp.name}: cannot read {nm}")
                    else:
                        out.append((nm, kv | cv << kw))
                continue
            n = ev.value(surf, v)
            if n is None:
                fails.append(f"{sp.name}: cannot read the number of {nm} ({v})")
            else:
                out.append((nm, n))
    return out


def check_fields(sp, snap, ev, fails):
    total, spans = sp.width, []
    for surf, label, shift, width in sp.members:
        a, w = ev.calc(surf, shift), ev.calc(surf, width)
        if a is None or w is None:
            fails.append(f"{sp.name}: cannot read the range of {label}")
            continue
        spans.append((a, a + w, label))
    for a0, b0, l0 in spans:
        if b0 > total:
            fails.append(f"{sp.name}: {l0} (bits {a0}..{b0 - 1}) is past the {total}-bit word")
    for i, (a0, b0, l0) in enumerate(spans):
        for a1, b1, l1 in spans[i + 1:]:
            if a0 < b1 and a1 < b0:
                fails.append(f"{sp.name}: {l0} (bits {a0}..{b0 - 1}) and {l1} (bits {a1}..{b1 - 1}) overlap")
    if sp.tiles and len(spans) == len(sp.members):
        free = [b for b in range(total) if not any(a <= b < e for a, e, _ in spans)]
        if free:
            fails.append(f"{sp.name}: bits {free[0]}..{free[-1]} belong to no field" if len(free) > 1
                         else f"{sp.name}: bit {free[0]} belongs to no field")


def check_minors(sp, snap, ev, fails):
    """All named minors are unique and contiguous; the version names the last published minor."""
    named, published = [], []
    for surf, rx in sp.members:
        reserved = rx.replace("_MINOR_", "_RESERVED_")
        for k in sorted(k for k in snap.get(surf, {}) if re.fullmatch(rx, k) or re.fullmatch(reserved, k)):
            n = ev.value(surf, snap[surf][k])
            if n is None:
                fails.append(f"{sp.name}: cannot read {k[6:]}")
            else:
                named.append((k[6:], n))
                if re.fullmatch(rx, k):
                    published.append(n)
    seen = {}
    for name, n in named:
        seen.setdefault(n, []).append(name)
    fails += [f"{sp.name}: minor {n} is named by {', '.join(ns)}" for n, ns in sorted(seen.items()) if len(ns) > 1]
    top = max(seen, default=0)
    fails += [f"{sp.name}: no constant names minor {n}" for n in range(1, top) if n not in seen]
    surf, key = sp.mask
    if key not in snap.get(surf, {}):
        fails.append(f"{sp.name}: no fact {key[6:]} in {surf}")
        return
    pair = parse_version(snap, surf, snap[surf][key])
    minor = pair[1] if pair else ev.value(surf, snap[surf][key])
    if minor is None:
        fails.append(f"{sp.name}: cannot read the minor of {key[6:]}")
    elif minor != max(published, default=0):
        fails.append(f"{sp.name}: {key[6:]} says minor {minor} but the highest named minor is {max(published, default=0)}")


def check_space(sp, snap, ev, fails, warns):
    if sp.kind == "fields":
        return check_fields(sp, snap, ev, fails)
    if sp.kind == "minors":
        return check_minors(sp, snap, ev, fails)
    if sp.kind == "version":
        for surf, rx in sp.members:
            found = [k for k in sorted(snap.get(surf, {})) if re.fullmatch(rx, k)]
            if not found:
                fails.append(f"{sp.name}: no fact matches {rx} in {surf}")
            for k in found:
                pair = parse_version(snap, surf, snap[surf][k])
                if pair is None or pair[0] < 1 or max(pair) > 0xFFFF:
                    fails.append(f"{sp.name}: {k[6:]} is not a major.minor of 16 bits each (major from 1)")
        return
    vals = space_values(sp, snap, ev, fails)
    w = ev.width(sp.width)
    if sp.width is not None and w is None:
        fails.append(f"{sp.name}: its field width {sp.width[2]} cannot be read")
    if sp.kind == "bits":
        for i, (a, x) in enumerate(vals):
            if x == 0:
                fails.append(f"{sp.name}: {a} has no bit")
            for b, y in vals[i + 1:]:
                if x & y:
                    fails.append(f"{sp.name}: {a} and {b} share bits {x & y:#x}")
        union = 0
        for _, x in vals:
            union |= x
        if w is not None:
            fails += [f"{sp.name}: {a} = {x:#x} does not fit the {w}-bit field" for a, x in vals if x >> w]
            if w and bin(union).count("1") * 10 >= 9 * w:
                warns.append(f"{sp.name}: {bin(union).count('1')} of {w} bits used")
        if sp.mask:
            m = ev.value(sp.mask[0], snap.get(sp.mask[0], {}).get(sp.mask[1], ""))
            if m is None:
                fails.append(f"{sp.name}: cannot read {sp.mask[1][6:]}")
            elif m != union:
                fails.append(f"{sp.name}: {sp.mask[1][6:]} is {m:#x} but its bits are {union:#x}")
        return
    seen = {}
    for a, x in vals:
        seen.setdefault(x, []).append(a)
    fails += [f"{sp.name}: {x} is named by {', '.join(ns)}" for x, ns in sorted(seen.items()) if len(ns) > 1]
    if w is not None and vals:
        fails += [f"{sp.name}: {a} = {x} does not fit the {w}-bit field" for a, x in vals if x >> w]
        top = max(x for _, x in vals) + 1
        if top * 10 >= 9 * (1 << w):
            warns.append(f"{sp.name}: {top} of {1 << w} numbers used")


def type_bytes(snap, ev, surf, typ):
    typ = re.sub(r"^(?:\w+::)+", "", typ.strip())
    if typ in TYPE_BITS:
        return TYPE_BITS[typ] // 8
    m = re.fullmatch(r"\[(.+);(.+)\]", typ)
    if m:
        el, n = type_bytes(snap, ev, surf, m.group(1)), ev.value(surf, m.group(2))
        return None if el is None or n is None else el * n
    sizes = {v for s in snap.values() for k, v in s.items() if k == f"size {typ}"}
    return ev.value(surf, sizes.pop()) if len(sizes) == 1 else None


def check_layouts(snap, ev, fails):
    for surf, names in PAGE_STRUCTS:
        d = snap.get(surf, {})
        for name in names:
            fields = sorted((int(re.match(r"#(\d+)", v).group(1)), k.split(".", 1)[1], v.split(" ", 1)[1])
                            for k, v in d.items() if k.startswith(f"field {name}."))
            if not fields:
                fails.append(f"{surf}: struct {name} of a versioned page has no fields (moved or renamed)")
                continue
            total = ev.value(surf, d.get(f"size {name}", "")) if f"size {name}" in d else None
            if total is None:
                fails.append(f"{surf}: struct {name} of a versioned page has no size assert")
            prev, prev_end = None, 0
            for _, f, typ in fields:
                key = f"offset {name}.{f}"
                if key not in d:
                    fails.append(f"{surf}: {name}.{f} has no offset assert (a field added or grown in place moves the ones after it)")
                    continue
                off = ev.value(surf, d[key])
                if off is None:
                    fails.append(f"{surf}: cannot read the offset of {name}.{f} ({d[key]})")
                    continue
                if prev is not None and off < prev_end:
                    fails.append(f"{surf}: {name}.{f} at {off} overlaps {prev} (which ends at {prev_end})")
                size = type_bytes(snap, ev, surf, typ)
                prev, prev_end = f, off + (size if size is not None else 1)
            if total is not None and prev_end > total:
                fails.append(f"{surf}: {name}.{prev} ends at {prev_end}, past the struct's size {total}")


def check_one_home(snap, fails):
    for surf, rx, home in ONE_HOME:
        fails += [f"{k[6:]} is declared in {surf}: its number lives in {home} and is imported, never copied"
                  for k in sorted(snap.get(surf, {})) if re.fullmatch(rx, k)]


def check_spaces(new):
    """(failures, warnings) of every number space, field range and page layout."""
    ev, fails, warns = Eval(new), [], []
    for sp in SPACES:
        before = len(fails)
        check_space(sp, new, ev, fails, warns)
        if sp.owner:
            fails[before:] = [f"{f} [{sp.owner}]" for f in fails[before:]]
    check_layouts(new, ev, fails)
    check_one_home(new, fails)
    return sorted(set(fails)), warns

def spawn_abi_carries_no_schema_or_cwd_field(new):
    """The native spawn contract carries roles and bytes, without ambient configuration or schemas."""
    return [f"spawn: {key} is outside the native spawn contract"
            for key in (*new.get("spawn_req", {}), *new.get("startup", {}))
            if re.match(r"field (SpawnReq|StartupBlock|Move|RoleEntry)\.\w*(cwd|schema|env)\w*", key)]


def flat(ex):
    return {s: {k: f.value for k, f in d.items()} for s, d in ex.items()}


# ---- self-test -------------------------------------------------------------

class MemTree(Tree):
    """A tree of `{path: text}` in memory."""
    def __init__(self, src):
        super().__init__(None)
        self.src = src

    def read(self, rel):
        return self.src.get(rel)

    def files(self, rel):
        return sorted(p for p in self.src if p.startswith(rel.rstrip("/") + "/"))


def iface_src(name, iid, level=1):
    return f"#[azos_interface(id = {iid}, level = {level})]\npub trait {name} {{\n    #[idempotent]\n    fn get(&self) -> u32;\n}}\n"


def idl_collisions(src):
    return [c for c in collisions(flat(extract(MemTree(src), only=["idl"]))) if c.startswith("idl: ")]


def duplicate_interface_id_is_refused():
    one = "crates/a/src/lib.rs"
    fails = []
    if not idl_collisions({one: iface_src("A", "0x10") + iface_src("B", "16", level=2)}):
        fails.append("canary: two interfaces with one id (another spelling, another level) passed")
    if idl_collisions({one: iface_src("A", "0x10") + iface_src("B", "0x11")}):
        fails.append("two interfaces with two ids refused")
    return fails


def duplicate_id_across_crates_is_refused():
    a, b = "crates/a/src/lib.rs", "userspace/b/src/lib.rs"
    fails = []
    if not idl_collisions({a: iface_src("A", "0x20"), b: iface_src("B", "0x20")}):
        fails.append("canary: one id in two crates passed")
    if not idl_collisions({a: iface_src("Same", "0x30"), b: iface_src("Same", "0x30")}):
        fails.append("canary: one interface name and id in two crates passed")
    if idl_collisions({a: iface_src("A", "0x20"), b: iface_src("B", "0x21")}):
        fails.append("two crates with two ids refused")
    return fails


def a_stale_table_is_refused():
    fails = []
    for st in STATUSES:
        for old, new in (({"const X": "u16=1"}, {"const X": "u16=2"}), ({}, {"const X": "u16=1"}), ({"const X": "u16=1"}, {})):
            if not stale(compare({"invoke": old}, {"invoke": new}, {"invoke": st}, ["invoke"])):
                fails.append(f"canary: a {st} surface recorded as {old} passed for a tree of {new}")
    same = {"invoke": {"const X": "u16=1"}}
    if stale(compare(same, same, {"invoke": "report"}, ["invoke"])):
        fails.append("a table equal to its tree refused")
    return fails


ARMS = '''
pub const fn named(op: u16, a: &[u64; 6]) -> u8 {
    const fn first(n: u32) -> u8 { (1u8 << n) - 1 }
    match op {
        A | B => 0, // two names
        C => match a[1] {
            0 | SUB => first(3) | 1 << 5,
            _ => ALL,
        },
        D | E if a[1] != 0 => first(2),
        _ => crate::MAX,
    }
}
'''


def every_named_word_is_a_fact():
    got = {f.key: f.value for f in arm_facts(ARMS, "x.rs", "named", "words")}
    want = {"words A": "0", "words B": "0", "words C/0": "first(3)|1<<5", "words C/SUB": "first(3)|1<<5", "words C/_": "ALL",
            "words D if a[1]!=0": "first(2)", "words E if a[1]!=0": "first(2)", "words _": "crate::MAX"}
    fails = [] if got == want else [f"the arms of a word table: {got}"]
    if arm_facts(ARMS, "x.rs", "other", "words"):
        fails.append("arms of a fn that is not there")
    if not grows("words A", "1", "2") or grows("words A", "2", "1") or not grows("names A", "first(1)", "first(2)") \
            or grows("names A", "first(2)", "first(2)|1<<5"):
        fails.append("canary: a word table that names fewer words grew")
    if not outside_promise("words DOMAIN_SOCKET", "invoke") or outside_promise("words NODE_OPENAT", "invoke"):
        fails.append("the words of an op have the op's promise")
    if not outside_promise("const STAT_BYTES", "syscall") or not outside_promise("field Stat.mtime", "abi_types") \
            or outside_promise("const STATFS_BYTES", "syscall") or outside_promise("struct StatFs", "abi_types"):
        fails.append("the file record is provisional, and the volume record is not")
    # The real tables: an op or a call with no arm in them names every word.
    for path, name, word, key in ((A + "invoke.rs", "op_words", "words", "words DOMAIN_WAIT"),
                                  (A + "syscall_nr.rs", "args_named", "names", "names SYS_CAP_INFO/CAP_INFO_LOOKUP")):
        if key not in {f.key for f in arm_facts(Tree(REPO).read(path) or "", path, name, word)}:
            fails.append(f"canary: {name} gives no fact {key}")
    return fails


def set_fact(t, surf, key, value):
    """A copy of the table `t` with one fact set, or taken away (`None`)."""
    out = {s: dict(d) for s, d in t.items()}
    if value is None:
        del out[surf][key]
    else:
        out[surf][key] = value
    return out


def a_frozen_surface_only_grows():
    """On the tree itself: what each frozen surface refuses, and the additions its version covers."""
    fails = []
    ex = flat(extract(Tree(REPO), only={*FROZEN, "syscall", "cap"}))
    st = dict.fromkeys(SURFACE_NAMES, "frozen")

    def refused(new, surf, st=st):
        return sorted(k for d in compare(ex, new, st, [surf]) for k, _ in d[5])

    def raised(new, home, key):
        typ, val = ex[home][key].split("=", 1)
        n = number(ex, home, val)
        new[home][key] = f"{typ}={n + 1}" if n is not None else \
            re.sub(r"(\d+)\)$", lambda m: f"{int(m.group(1)) + 1})", ex[home][key])
        return new

    fails += [f"canary: the frozen surface {s} has {len(VKEYS[s])} versions" for s in FROZEN if len(VKEYS[s]) != 1]

    for surf, key, value in (
            ("errors", "variant Status::Medium", "=60"), ("errors", "variant Status::CrossDevice", None),
            ("errors", "variant FaultKind::Alignment", "=6"),
            ("ipc_msg", "offset MsgDesc.endpoint", "48"), ("ipc_msg", "field CapDesc.handle", "#0 u32"),
            ("ipc_msg", "const MSG_MIN_SIZE", "usize=336"),
            ("records", "field record::Envelope.cpu", "#6 u8"), ("records", "const record::SOURCE_SECURITY", "u8=6"),
            ("startup", "field RoleEntry.handle", "#0 u32"), ("spawn_req", "offset Move.at", "16"),
            ("spawn_req", "const SPAWN_REQ_MIN_SIZE", "usize=72"), ("startup", "const STARTUP_MIN_SIZE", "usize=72"),
            ("abi_types", "const ClockId::KIND_TAI", "u8=3"), ("abi_types", "const op::SIGN", None),
            ("abi_types", "const StopReason::OPERATOR", None), ("abi_types", "const FILE_CURSOR", "u64=u64::MAX-1")):
        if key not in ex[surf]:
            fails.append(f"{surf}: {key} is no fact of the tree")
        elif refused(set_fact(ex, surf, key, value), surf) != [key]:
            fails.append(f"canary: {surf}: {key} set to {value} passed")
    # Named by the current size, a minimum would rise with the struct and refuse every older program.
    for surf, key in (("ipc_msg", "const MSG_MIN_SIZE"), ("spawn_req", "const SPAWN_REQ_MIN_SIZE"), ("startup", "const STARTUP_MIN_SIZE")):
        if not re.fullmatch(r"usize=\d+", ex[surf].get(key, "")):
            fails.append(f"canary: {surf}: {key} is not a number: {ex[surf].get(key)}")

    def one_field_more(surf, name):
        return re.sub(r"fields=(\d+)", lambda m: f"fields={int(m.group(1)) + 1}", ex[surf][f"struct {name}"])

    # An element of an array does not grow, whatever its minor says.
    for surf, name, key in (("ipc_msg", "CapDesc", "const MSG_MINOR"), ("spawn_req", "Move", "const SPAWN_REQ_MINOR"),
                            ("startup", "RoleEntry", "const STARTUP_MINOR")):
        size = ex[surf][f"size {name}"]
        new = {s: dict(d) for s, d in ex.items()}
        new[surf].update({f"field {name}.newest": "#99 u64", f"offset {name}.newest": size, f"size {name}": str(int(size) + 8),
                          f"struct {name}": one_field_more(surf, name)})
        if refused(raised(new, surf, key), surf) != [f"size {name}"]:
            fails.append(f"canary: {name}, an element of an array, grew")

    # The numbers of `cap` that frozen layouts hold are frozen while the surface is not.
    open_cap = {"cap": "provisional"}
    for key, value in (("const caveat::QUOTA", "u8=14"), ("const caveat::CAVEATS_MAX", "usize=16"),
                       ("const CapPerms::WRITE", "Self=Self(0b100_0000)"), ("variant CapKind::Port", "=14"),
                       ("const ty::PORT", "CapType=CapType::new(CapKind::Port,1)"), ("const ty::RETIRED", None)):
        if refused(set_fact(ex, "cap", key, value), "cap", open_cap) != [key]:
            fails.append(f"canary: cap: {key} set to {value} passed")
    for key, value in (("const ty::SOCKET", None), ("const word32::SLOT_BITS", "u32=1"), ("const caveat::NEWEST", "u8=14")):
        if refused(set_fact(ex, "cap", key, value), "cap", open_cap):
            fails.append(f"cap: {key} is refused, and only the numbers a frozen layout holds are frozen")
    if refused(raised(set_fact(ex, "cap", "const ty::RETIRED", ex["cap"]["const ty::RETIRED"].replace(";1]", ";2]")[:-1]
                               + ",CapType::new(CapKind::Queue,3)]"), "syscall", "const ABI"), "cap", open_cap):
        fails.append("one more retired type is refused")

    request, types = ex["spawn_req"], ex["abi_types"]
    block_field = {"field StartupBlock.newest": "#99 u64", "offset StartupBlock.newest": "64",
                   "struct StartupBlock": one_field_more("startup", "StartupBlock"), "const STARTUP_BLOCK_SIZE": "usize=72"}
    for home, key in (("spawn_req", "const SPAWN_REQ_MINOR"), ("syscall", "const ABI")):
        new = {s: dict(d) for s, d in ex.items()}
        new["startup"].update(block_field)
        if refused(raised(new, home, key), "startup") != sorted(block_field):
            fails.append(f"canary: a field of the startup block passed under {key}")
    for surf, home, key, add in (
            ("errors", "errors", "const STATUS_VERSION", {"variant Status::Newest": "=60"}),
            ("errors", "errors", "const STATUS_VERSION", {"variant FaultKind::Newest": "=6"}),
            ("records", "records", "const record::VERSION_OF", {"const record::SOURCE_NEWEST": "u8=6"}),
            ("spawn_req", "spawn_req", "const SPAWN_REQ_MINOR", {
                "const SPAWN_F_NEWEST": "u32=64", "const SPAWN_F_KNOWN": request["const SPAWN_F_KNOWN"] + "|SPAWN_F_NEWEST"}),
            ("startup", "startup", "const STARTUP_MINOR", block_field),
            ("startup", "startup", "const STARTUP_MINOR", {
                "const ROLE_NEWEST": "u16=8", "const STARTUP_ROLES": ex["startup"]["const STARTUP_ROLES"].replace("=5+", "=6+")}),
            ("abi_types", "syscall", "const ABI", {
                "const op::NEWEST": "u64=19", "const LOGIN_OPS": types["const LOGIN_OPS"] + "|1<<op::NEWEST",
                "const NEXT_FREE": "u8=9", "const MapFlags::NEWEST": "Self=Self(32)",
                "const MapFlags::ALL": types["const MapFlags::ALL"].replace(")", "|32)")})):
        new = {s: dict(d) for s, d in ex.items()}
        new[surf].update(add)
        if refused(new, surf) != sorted(add):
            fails.append(f"canary: {surf}: {', '.join(add)} added with no minor raised passed")
        left = refused(raised(new, home, key), surf)
        if left:
            fails.append(f"{surf}: {', '.join(left)} refused with {key} raised to {new[home][key]}")
    return fails


def a_frozen_surface_stays_frozen():
    fails = []
    held, _, _, gone = load(os.path.join(REPO, TSV))
    gone += thawed(held)
    if gone:
        fails.append(f"frozen in the lint and not in the table: {', '.join(gone)}")
    for surf in FROZEN:
        if thawed({**dict.fromkeys(FROZEN, "frozen"), surf: "report"}) != [surf]:
            fails.append(f"canary: {surf} set back to report passed")
    if set(FROZEN) & set(NEVER_FROZEN):
        fails.append("a surface is frozen and never frozen")
    old = {"rpc": {"const VERSION": "u8=2", "const VERSION_MINOR": "u8=2"}}
    new = {"rpc": {"const VERSION": "u8=3", "const VERSION_MINOR": "u8=0"}}
    if parse_break("rpc=3:the field leaks") != (("rpc", 3), "the field leaks"):
        fails.append("a security break does not parse")
    if any(parse_break(a) for a in ("rpc=3:", "rpc=3: ", "rpc=3", "nowhere=3:why")):
        fails.append("canary: a security break with no reason or no surface parsed")
    if not takes_break(old, new, "rpc", {("rpc", 3)}):
        fails.append("the named major is refused")
    if takes_break(old, new, "rpc", {("rpc", 4)}) or takes_break(old, new, "rpc", {("estop", 3)}) \
            or takes_break(old, old, "rpc", {("rpc", 2)}):
        fails.append("canary: a break of another major, of another surface, or with no major moved passed")
    return fails


def a_change_in_both_files_is_refused():
    """The base's table and lint against a tree whose own table was changed with it."""
    fails = []
    lint = "FROZEN = ('ipc_msg', 'spawn')\nFROZEN_FACTS = {'cap': r'const caveat::\\w+$'}\n"
    table = ("ipc_msg\t@status\tfrozen\nipc_msg\tconst MSG_MAJOR\tu8=2\nipc_msg\tconst MSG_MINOR\tu8=2\nipc_msg\tconst HEADER_BYTES\tusize=48\n"
             "spawn\t@status\tprovisional\nspawn\tfield RoleEntry.handle\t#0 u64\nspawn\toffset Move.at\t24\n"
             "cap\t@status\tprovisional\ncap\tconst caveat::QUOTA\tu8=2\ncap\tconst word32::SLOT_BITS\tu32=10\n")
    tree = settle(*read_table(table)[:2])[1]
    now = dict.fromkeys(FROZEN, "frozen")
    third = set_fact(set_fact(tree, "ipc_msg", "const MSG_MAJOR", "u8=3"), "ipc_msg", "const HEADER_BYTES", "usize=49")
    if against_base(table, lint, tree, now, {}):
        fails.append(f"a tree equal to its base is refused: {against_base(table, lint, tree, now, {})}")
    if against_base(table, lint, set_fact(tree, "cap", "const word32::SLOT_BITS", "u32=12"), now, {}):
        fails.append("a fact the base did not freeze is refused")
    if against_base(table, lint, third, now, {("ipc_msg", 3): "why"}):
        fails.append("a major with its own @break row is refused")
    for what, args in (
            ("a frozen fact changed", (table, lint, set_fact(tree, "ipc_msg", "const HEADER_BYTES", "usize=49"), now, {})),
            ("a fact of a renamed surface changed", (table, lint, set_fact(tree, "startup", "field RoleEntry.handle", "#0 u32"), now, {})),
            ("a frozen number of cap changed", (table, lint, set_fact(tree, "cap", "const caveat::QUOTA", "u8=14"), now, {})),
            ("another major with no @break row", (table, lint, third, now, {})),
            ("another major under the base's own @break row", (table + "ipc_msg\t@break\t3 why\n", lint, third, now, {("ipc_msg", 3): "why"})),
            ("a surface thawed", (table, lint, tree, {**now, "ipc_msg": "report"}, {})),
            ("a surface dropped", (table, "FROZEN = ('nowhere',)\n", tree, now, {})),
            ("the frozen facts of cap dropped", (table, "FROZEN_FACTS = {'cap': r'const word32::\\w+$'}\n", tree, now, {}))):
        if not against_base(*args):
            fails.append(f"canary: {what} against the base passed")
    if frozen_in(Tree(REPO).read("tools/lint/abi_snapshot.py")) != (FROZEN, FROZEN_FACTS):
        fails.append("the frozen sets do not read from the text of this file")
    return fails


def a_reopening_needs_its_own_line():
    return abi_thaws.read(Tree(REPO).read(abi_thaws.TSV))[1] + abi_thaws.canary(against_base)


def the_kernels_own_packing_is_no_abi():
    ex = flat(extract(Tree(REPO), only={"cap", "cap_internal"}))
    fails = [f"canary: {k} is a fact of the surface cap" for k in ex["cap"] if "slot_word::" in k or "_MIRROR" in k]
    if not any("slot_word::" in k for k in ex["cap_internal"]) or any(not INTERNAL_CAP.match(k) for k in ex["cap_internal"]):
        fails.append("cap_internal is not the slot word")
    if "variant CapKind::Net" not in ex["cap"]:
        fails.append("cap lost its kinds")
    return fails


CANARIES = {f.__name__: f for f in (duplicate_interface_id_is_refused, duplicate_id_across_crates_is_refused,
                                    a_stale_table_is_refused, every_named_word_is_a_fact, a_frozen_surface_only_grows,
                                    a_frozen_surface_stays_frozen, a_change_in_both_files_is_refused,
                                    a_reopening_needs_its_own_line, the_kernels_own_packing_is_no_abi)}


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
    reg = {"s": {"variant E::X": "=1", "variant E::Y": "=2"}}
    ok([number(reg, "s", f"E::{v}.number()") for v in ("X", "LATEST", "Z")] == [1, 2, None], "the numbers of a registry enum")
    statuses = {f.key: f.value for f in rust_facts('statuses! { One = 1, "one"; Two = 2, "two"; }', "error.rs", s)}
    ok(statuses == {"variant Status::One": "=1", "variant Status::Two": "=2"}, "status macro discriminants")
    statuses["variant Status::Two"] = "=1"
    ok(collisions({"errors": statuses}), "canary: duplicate native status number")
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
    reservations = reservation_facts("| `root` | Root. |\n| `[object.NAME]` | Object. |", "formats.md")
    ok([f.key for f in reservations] == ["reservation root", "reservation [object.NAME]"], "format reservation names")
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
    status["io_ring"] = "provisional"
    sink = open(os.devnull, "w")

    def run(new):
        return report(compare(ex, new, status), ex, new, out=sink)

    def breaks(old, new, st=status, only=None):
        return [k for d in compare(old, new, st, only) for k, _ in d[5]]

    def copy(t):
        return {k: dict(v) for k, v in t.items()}

    def minor_up(t, surf, key, by=1):
        typ, val = t[surf][key].split("=", 1)
        t[surf][key] = f"{typ}={number(t, surf, val) + by}"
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
    major = minor_up(copy(added), "rpc", "const VERSION")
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
    zero_minor = copy(ex)
    zero_minor["rpc"]["const VERSION_MINOR"] = "u8=0"
    ok(not breaks(bare, zero_minor), "a minor constant that appears at 0 is no change")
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
    # A new label alone is additive; existing bits and the descriptor stay put.
    ipc_status = {"ipc_msg": "frozen"}
    labels = copy(ex)
    labels["ipc_msg"]["const LABEL_NEW"] = "u32=1<<5"
    labels["ipc_msg"]["const LABEL_KNOWN"] += "|LABEL_NEW"
    ok(set(breaks(ex, labels, ipc_status, ["ipc_msg"])) == {"const LABEL_NEW", "const LABEL_KNOWN"},
       "canary: a new label without its minor raised passed")
    ok(not breaks(ex, minor_up(copy(labels), "ipc_msg", "const MSG_MINOR"), ipc_status, ["ipc_msg"]),
       "a new label with only its minor raised is taken")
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
    st_frozen = {n: "frozen" for n in SURFACE_NAMES}
    for surf, key in [("invoke", "const NODE_BIND"), ("invoke", "const NODE_SEEK"), ("invoke", "const ENDPOINT_JOIN"), ("invoke", "const CLASS_SERVE"), ("syscall", "const READDIR_NAME_BYTES"),
                      ("spawn_req", "field SpawnReq.argv_bytes"), ("spawn_req", "fn console_argv"), ("idl", "method Node.write"),
                      ("idl", "method Dir.readdir"), ("vdso", "const VDSO_DATA_END"), ("vdso", "size VdsoData"),
                      ("abi_types", "struct ClockOffsets"), ("syscall", "const SYS_FOREIGN_FORK"), ("invoke", "const DOMAIN_CHILD_CAP")]:
        ok(key in ex[surf], f"{surf}: {key} is a real fact")
        edited, dropped = copy(ex), copy(ex)
        edited[surf][key] += "x"
        del dropped[surf][key]
        ok(not breaks(ex, edited, st_frozen, [surf]) and not breaks(ex, dropped, st_frozen, [surf]),
           f"{surf}: {key} is provisional, a frozen surface does not refuse it")
    for surf, key in [("invoke", "const NODE_READ"), ("invoke", "const NODE_WRITE"), ("invoke", "const NODE_READDIR"),
                      ("invoke", "const NODE_FSYNC"), ("invoke", "const NODE_OPENAT"), ("syscall", "const SYS_INVOKE"),
                      ("spawn_req", "field SpawnReq.nmoves"), ("spawn_req", "fn SpawnReq::from_bytes"), ("idl", "method Node.fsync"),
                      ("vdso", "const VDSO_COUNTER_BASE_OFFSET"), ("vdso", "offset VdsoData.rng_gen")]:
        ok(key in ex[surf], f"{surf}: {key} is a real fact")
        edited = copy(ex)
        edited[surf][key] += "x"
        ok(breaks(ex, edited, st_frozen, [surf]) == [key], f"canary: {surf}: {key} is frozen, a change to it is refused")
    ok("const SYS_FOREIGN_FORK" in ex["syscall"] and "const FOREIGN_FRAME_SIZE" in ex["abi_foreign"]
       and "const FOREIGN_FRAME_SIZE" not in ex["abi_types"] and "struct Desc" in ex["nicq"] and "struct Desc" not in ex["abi_types"],
       "the foreign and the NIC queue definitions are outside abi_types")
    prov = copy(ex)
    prov["io_ring"]["const IO_RING_MAJOR"] = "u16=9"
    shown = io.StringIO()
    ok(report(compare(ex, prov, status), ex, prov, out=shown) == 0 and "[provisional]" in shown.getvalue(),
       "a provisional surface that changed is named and fails nothing")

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

    arr = {"spawn_req": {"field Fresh.items": "#1 [u32;FRESH_MAX]", "field SpawnReq.moves": "#12 [Move;SPAWN_MAX_MOVES]"}}
    ok(any("Fresh.items" in m for m in limit_arrays(arr)), "canary: a new inline array sized by a limit passed")
    ok(not any("Fresh.items" in m for m in limit_arrays({"spawn_req": {"field Fresh.items": "#1 [u32;N]"}})),
       "an array sized by a generic length is the caller's")
    ok(limit_arrays(ex) == [], "the tree's inline arrays are all accounted for")
    ok(not spawn_abi_carries_no_schema_or_cwd_field(ex), "the spawn contract is native")
    for field in ("SpawnReq.cwd_ptr", "Move.schema_id", "StartupBlock.env"):
        ok(spawn_abi_carries_no_schema_or_cwd_field({"spawn_req": {"field " + field: "#1 u64"}}),
           f"canary: native spawn field {field} passed")

    two = {"cap": {"const SHM_A": "u32=0x5354_0001", "const SHM_B": "u32=0x5354_0002"}}
    ok(not collisions(two), "two SHM ids with two values")
    two["cap"]["const SHM_B"] = "u32=0x53540001"
    ok(collisions(two), "canary: two SHM ids with one value passed")
    for canary in CANARIES.values():
        fails += canary()
    spaces_fail, spaces_warn = check_spaces(ex)
    ok(not spaces_fail, f"the tree's number spaces: {spaces_fail[:3]}")
    ev = Eval({"s": {"const A": "u32=1<<3", "const B": "u8=Self(0x10u8)", "const C": "u64=A|B as u64"}})
    ok(ev.value("s", "u32=A|B") == 24 and ev.value("s", "u64=C") == 24 and ev.value("s", "u8=lg2(1<<5)+1") == 6,
       "numbers read as the compiler does")
    ok(ev.value("s", 'u32=A|if cfg!(feature="x"){B}else{0}') == 8, "a canary-gated number reads as it does with the feature off")
    ok(ev.value("s", "u8=NOPE") is None and ev.value("s", "u8=lg2(3)") is None and ev.value("s", "u8=A | B") is None,
       "a name that is not there, a non power of two and a joined value read as nothing")
    ok(ev.value("s", "u32=7/2") == 3 and ev.value("s", "i32=-7/2") == -3
       and ev.value("s", "i32=7/-2") == -3 and ev.value("s", "u32=7/0") is None,
       "integer division truncates toward zero and refuses zero divisors")
    syn = {"s": {f"const K_{i}": f"u8={i}" for i in range(15)}}
    sp = Space("syn", "enum", [("s", r"const K_\w+")], 4)
    f, w = [], []
    check_space(sp, syn, Eval(syn), f, w)
    ok(not f and len(w) == 1 and "15 of 16" in w[0], f"a space 90% full warns and passes: {f} {w}")
    syn["s"]["const K_X"] = "u8=16"
    f, w = [], []
    check_space(sp, syn, Eval(syn), f, w)
    ok(any("does not fit the 4-bit" in x for x in f), "canary: a number past the field's width passed")
    f = []
    check_space(Space("none", "enum", [("s", r"const NOTHING_\w+")], 4), syn, Eval(syn), f, [])
    ok(any("no fact matches" in x for x in f), "canary: a family that scans nothing passed")

    def mutated(path, old, new, surfs):
        """check_spaces on the tree with `old` replaced by `new` in `path`; the failures."""
        class Patched(Tree):
            def read(self, rel):
                t = Tree.read(self, rel)
                if rel == path:
                    ok(old in t, f"canary did not land: {old!r} in {path}")
                    t = t.replace(old, new, 1)
                return t
        return check_spaces({**ex, **flat(extract(Patched(REPO), only=surfs))})[0]

    abi = "crates/core/abi/src/"
    caps_caveats = "pub mod caveat {"
    rpc_caveats = "pub mod cav {"
    for path, old, new, surfs, needle in [
        (abi + "cap.rs", "    Thread = 9,", "    Thread = 8,", ["cap"], "capability kind: 8 is named by"),
        (abi + "cap.rs", "    Net = 11,", "    Net = 16,", ["cap"], "Net = 16 does not fit the 4-bit"),
        (abi + "cap.rs", "CapType::new(CapKind::MemObj, super::reserved_class::SEALED),", "CapType::new(CapKind::MemObj, 1),", ["cap"],
         "capability type:"),
        (abi + "cap.rs", "CapType::new(CapKind::Node, 2);", "CapType::new(CapKind::Node, 1);", ["cap"], "capability type:"),
        (abi + "syscall_nr.rs", "SHM_ATTR_VOLATILE: u64 = 4;", "SHM_ATTR_VOLATILE: u64 = 2;", ["syscall"], "attribute bits: SHM_ATTR_"),
        (abi + "syscall_nr.rs", "SHM_ATTR_VOLATILE: u64 = 4;", "SHM_ATTR_VOLATILE: u64 = 1 << 8;", ["syscall"],
         "SHM_ATTR_VOLATILE = 0x100 does not fit the 8-bit"),
        (abi + "syscall_nr.rs", "SHM_KIND_CONTIG: u64 = 2;", "SHM_KIND_CONTIG: u64 = 0;", ["syscall"], "memobj kind: 0 is named by"),
        (abi + "syscall_nr.rs", "SHM_CREATE_CLONE: u64 = 1 << 24;", "SHM_CREATE_CLONE: u64 = 1 << 28;", ["syscall"],
         "creation word: clone"),
        (abi + "mobility.rs", "MO_CREATE_SHIFT: u32 = 28;", "MO_CREATE_SHIFT: u32 = 20;", ["abi_types"], "creation word: attributes"),
        (abi + "syscall_nr.rs", "PORT_EVENT_LAZY: u8 = 11;", "PORT_EVENT_LAZY: u8 = 10;", ["syscall"], "port event type: 10 is named by"),
        (abi + "registry.rs", "pub const QUOTA: u8 = 2;", "pub const QUOTA: u8 = 1;", ["cap"], "caveat kind: 1 is named by"),
        (abi + "registry.rs", "pub const PCI_CFG: u8 = 13;", "pub const PCI_CFG: u8 = 14;", ["cap"], "op class device: 14 is named by"),
        (abi + "registry.rs", "pub const PROMISC: u8 = 11;", "pub const PROMISC: u8 = 16;", ["cap"], "PROMISC = 16 does not fit the 4-bit"),
        (abi + "registry.rs", "pub const KIND_BITS: u32 = 7;", "pub const KIND_BITS: u32 = 3;", ["cap"], "NET = 12 does not fit the 3-bit"),
        ("crates/core/caps/src/cap.rs", caps_caveats, caps_caveats + "\n    pub const WINDOW: u8 = 11;", ["cap"],
         "caps::caveat::WINDOW is declared in cap"),
        ("userspace/lib/rpc/src/wire.rs", rpc_caveats, rpc_caveats + "\n    pub const WINDOW: u8 = 9;", ["rpc"],
         "cav::WINDOW is declared in rpc"),
        (abi + "registry.rs", "pub const TYPE_SHIFT: u32 = 57;", "pub const TYPE_SHIFT: u32 = 58;", ["cap"], "handle word 64: word64 zero"),
        (abi + "registry.rs", "pub const CHECK_BITS: u32 = 17;", "pub const CHECK_BITS: u32 = 16;", ["cap"],
         "handle word 64: bit 56 belongs to no field"),
        (abi + "registry.rs", "pub const SLOT_BITS: u32 = 9;", "pub const SLOT_BITS: u32 = 10;", ["cap"], "handle word micro: micro32 generation"),
        (abi + "vdso.rs", "pub const VDSO_LAYOUT_MINOR_RNG: u16 = 1;", "pub const VDSO_LAYOUT_MINOR_RNG: u16 = 1;\npub const VDSO_LAYOUT_MINOR_CLOCK2: u16 = 1;",
         ["vdso"], "vdso layout minors: minor 1 is named by"),
        (abi + "vdso.rs", "Version::new(1, VDSO_LAYOUT_MINOR_NCPU);", "Version::new(1, 5);", ["vdso"],
         "VDSO_LAYOUT says minor 5 but the highest named minor is 4"),
        (abi + "vdso.rs", "pub const VDSO_LAYOUT_MINOR_NCPU: u16 = 4;", "pub const VDSO_LAYOUT_MINOR_NCPU: u16 = 5;",
         ["vdso"], "vdso layout minors: no constant names minor 4"),
        (abi + "vdso.rs", "pub const VDSO_TASK_RESERVED_RUNTIME: u16 = 2;", "pub const VDSO_TASK_RESERVED_RUNTIME: u16 = 3;",
         ["vdso"], "vdso task minors: minor 3 is named by"),
        (abi + "vdso.rs", "pub const VDSO_TASK_RESERVED_UNUSED: u16 = 1;", "",
         ["vdso"], "vdso task minors: no constant names minor 1"),
        (abi + "io_ring.rs", "pub const IO_RING_MINOR: u16 = IO_RING_MINOR_RESTRICT;", "pub const IO_RING_MINOR: u16 = 9;", ["io_ring"],
         "IO_RING_MINOR says minor 9 but the highest named minor is 8"),
        (abi + "ushell.rs", "pub const STARTUP_MINOR: u16 = 0;", "pub const STARTUP_MINOR: u16 = 1;", ["startup"],
         "STARTUP_MINOR says minor 1 but the highest named minor is 0"),
        (abi + "ipc_msg.rs", "LABEL_USER: u32 = 1 << 2;", "LABEL_USER: u32 = 1 << 1;", ["ipc_msg"], "ipc label bits: LABEL_"),
        (abi + "ipc_msg.rs", "MSG_LATE: u32 = 1 << 29;", "MSG_LATE: u32 = 1 << 30;", ["ipc_msg"], "ipc message flags: MSG_"),
        (abi + "ipc_msg.rs", "MSG_FOR: u32 = 1 << 2;", "MSG_FOR: u32 = 1 << 1;", ["ipc_msg"], "ipc message flags: MSG_"),
        (abi + "reserved.rs", "SPAWN_F_CLOSED: u32 = 64;", "SPAWN_F_CLOSED: u32 = 32;", ["spawn_req", "abi_reserved"], "spawn flags: SPAWN_F_"),
        (abi + "reserved.rs", "BUDGET_STORAGE_BYTES: u8 = 8;", "BUDGET_STORAGE_BYTES: u8 = 7;", ["abi_types", "abi_reserved"], "budget kind: 7 is named by"),
        (abi + "ipc_msg.rs", "MSG_MINOR_REQUEST: u16 = 4;", "MSG_MINOR_REQUEST: u16 = 3;", ["ipc_msg"],
         "ipc message minors: minor 3 is named by"),
        (abi + "vdso.rs", "HWCAP_A64_AES: u64 = 1 << 1;", "HWCAP_A64_AES: u64 = 1 << 0;", ["vdso"], "hwcap aarch64: HWCAP_A64_"),
        (abi + "io_ring.rs", "SQE_F_KNOWN: u16 = SQE_F_LINK\n    | SQE_F_FIXED\n", "SQE_F_KNOWN: u16 = SQE_F_LINK\n", ["io_ring"],
         "SQE_F_KNOWN is 0x5 but its bits are 0x7"),
        (abi + "vdso.rs", "Version::new(1, VDSO_LAYOUT_MINOR_NCPU);", "Version::new(1, 70000);", ["vdso"],
         "vdso layout version: VDSO_LAYOUT is not a major.minor"),
        (abi + "time.rs", "    boot: Word64,\n}", "    boot: Word64,\n    extra: Word64,\n}", ["abi_types"],
         "ClockWords.extra has no offset assert"),
        (abi + "time.rs", "    assert!(offset_of!(ClockWords, boot) == 24);\n", "", ["abi_types"], "ClockWords.boot has no offset assert"),
        (abi + "time.rs", "size_of::<ClockWords>() == 32", "size_of::<ClockWords>() == 40", ["abi_types"],
         "VdsoData.rng_gen at 120 overlaps clock"),
        (abi + "time.rs", "offset_of!(ClockWords, tai) == 16", "offset_of!(ClockWords, tai) == 4", ["abi_types"],
         "ClockWords.tai at 4 overlaps"),
        (abi + "vdso.rs", "VDSO_RNG_GEN_OFFSET: usize = 120;", "VDSO_RNG_GEN_OFFSET: usize = 112;", ["vdso"],
         "VdsoData.rng_gen at 112 overlaps clock"),
        (abi + "io_ring.rs", "    assert!(offset_of!(Geometry, map_len) == 40);\n", "", ["io_ring"], "Geometry.map_len has no offset assert"),
        ("crates/core/mm/src/vdso.rs", "    assert!(core::mem::offset_of!(VdsoData, _pad) == azos_abi::vdso::VDSO_ONLINE_MASK_LEN_OFFSET + 4);\n", "", ["vdso"],
         "VdsoData._pad has no offset assert"),
        ("crates/core/mm/src/vdso.rs", "    assert!(offset_of!(VdsoTaskPage, _series) == a::VTP_RUNTIME_NS);\n", "", ["vdso"],
         "VdsoTaskPage._series has no offset assert"),
        ("crates/core/mm/src/vdso.rs", "    assert!(core::mem::size_of::<VdsoTaskPage>() == 768);\n", "", ["vdso"],
         "VdsoTaskPage of a versioned page has no size assert"),
    ]:
        got = mutated(path, old, new, surfs)
        ok(any(needle in x for x in got), f"canary: {old!r} -> {new!r} passed ({needle}); got {got[:2]}")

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
    ap.add_argument("--security-break", action="append", default=[], metavar="SURFACE=MAJOR:REASON",
                    help="with --write: record the next major of a frozen surface, with the security reason")
    ap.add_argument("--against", metavar="REV", help="the base whose frozen facts the tree keeps (default: $ABI_BASE, the merge base with main)")
    ap.add_argument("--rev")
    ap.add_argument("--base", help="with --rev: compare against this revision instead of the snapshot")
    ap.add_argument("--locate", action="store_true")
    ap.add_argument("--surface", action="append", choices=SURFACE_NAMES)
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--canary", action="append", choices=sorted(CANARIES), help="run one self-test canary")
    ap.add_argument("--snapshot", default=os.path.join(REPO, TSV))
    a = ap.parse_args()
    if a.canary:
        fails = [f for name in a.canary for f in CANARIES[name]()]
        for f in fails:
            print(f"abi_snapshot canary: FAIL {f}")
        if not fails:
            print(f"abi_snapshot canary: ok ({', '.join(a.canary)})")
        return 1 if fails else 0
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
    status, old, breaks, gone = load(a.snapshot) if os.path.exists(a.snapshot) else ({}, {}, {}, [])
    if gone:
        print(f"abi_snapshot: frozen in the table and named by no surface: {', '.join(gone)}")
        return 1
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
        asked = dict(filter(None, map(parse_break, a.security_break)))
        if len(asked) != len(a.security_break):
            print("abi_snapshot: --security-break is SURFACE=MAJOR:REASON, once per surface")
            return 2
        broken = [s for s, _, _, _, _, b in diffs if b]
        if [s for s, _ in asked if s not in broken] or [s for s in broken if not takes_break(old, new, s, asked)]:
            report(diffs, old, new)
            print("abi_snapshot: refused: a frozen surface only grows by adding, each addition with its minor raised")
            return 1
        dump(a.snapshot, status, new, {**breaks, **asked})
        print(f"abi_snapshot: wrote {TSV}: {sum(len(v) for v in new.values())} facts")
        return 0
    rc = report(diffs, old, new)
    old_table = None if a.rev else stale(diffs)
    if old_table:
        print(f"abi_snapshot: {old_table}")
        rc = 1
    for c in collisions(new):
        print(f"abi_snapshot: COLLISION {c}")
        rc = 1
    if not a.rev:
        broken, warns = check_spaces(new)
        for c in broken:
            print(f"abi_snapshot: SPACE {c}")
            rc = 1
        for c in warns:
            print(f"abi_snapshot: advisory: {c}")
    for surf in SURFACE_NAMES:
        if not new.get(surf):
            print(f"abi_snapshot: {surf}: absent (none of its sources is in this tree)")
    for line in limit_arrays(new) + spawn_abi_carries_no_schema_or_cwd_field(new):
        print(f"abi_snapshot: {line}")
        rc = 1
    for surf in NEVER_FROZEN:
        if status.get(surf) == "frozen":
            print(f"abi_snapshot: {surf} is no part of the native promise and is never frozen")
            rc = 1
    if not a.rev and not a.surface:
        base = base_rev(REPO, a.against)
        at = Rev(REPO, base) if base else None
        table = at.read(TSV) if at else None
        if table is None:
            print("abi_snapshot: no base to hold the tree against: name one with --against or $ABI_BASE")
            rc = 1
        thaws = (at.read(abi_thaws.TSV), tree.read(abi_thaws.TSV)) if at else None
        for line in against_base(table, at.read("tools/lint/abi_snapshot.py"), new, status, breaks, thaws) if table is not None else []:
            print(f"abi_snapshot: BASE {base[:10]}: {line}")
            rc = 1
    for surf in thawed(status):
        print(f"abi_snapshot: {surf} is frozen and its @status says {status.get(surf, 'nothing')}")
        rc = 1
    frozen = [s for s in SURFACE_NAMES if status.get(s) == "frozen"]
    provisional = [s for s in SURFACE_NAMES if status.get(s) == "provisional"]
    print(f"abi_snapshot: {len(new)} surfaces, {sum(len(v) for v in new.values())} facts; "
          f"frozen: {', '.join(frozen) or 'none'}; provisional: {', '.join(provisional) or 'none'}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
