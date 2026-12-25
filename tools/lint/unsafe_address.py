#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Unsafe address: a safe function that follows an address it was given is unsafe code with a safe name.

tools/lint/unsafe_budget.py counts the word `unsafe`; a crate with #![forbid(unsafe_code)] can still
write anywhere through a safe function that takes an address. This lint counts those, per file:
  fns      safe functions other modules can call (`pub`, `pub(..)`; a function of a trait or of a trait
           impl) with a parameter that is an address and that the body follows in an unsafe block. An
           address is a raw pointer or NonNull, or a usize, u64, PhysAddr or VirtAddr that the body turns
           into a pointer. An offset added to a base before the cast is one too.
  structs  structs with a `pub` address field that a safe function of their crate follows: a struct
           literal is safe code and can hold any number.
To follow is to dereference, read or write through the pointer, or pass it to a call in an unsafe block.
A function that follows its parameter passes that on to its callers in the same file and, when it is a
free function, in the same crate.

Not seen: a plain number handed to an unsafe function of another file, to a system call or to asm!; an
address stored in a private field and followed later; a follower of another crate; a type alias of an address.

tools/lint/areas/<area>/unsafe_address.tsv holds `PATH<TAB>FNS<TAB>STRUCTS` for each file above zero. A
count above its row, or a file without one, fails, and --update refuses it. A count below its row fails
until --update lowers the row. The fix is `unsafe fn`, or a type that owns the memory (a slice, a handle).
tools/lint/areas/<area>/unsafe_address_ok.tsv holds `PATH<TAB>NAME<TAB>REASON` for a function or struct
that is not counted because it checks the address against something real (a table, an allocator, the
length of a mapping it owns): NAME as --report prints it, REASON says what it is checked against and is
required. A row that no longer excuses anything fails.

  unsafe_address.py              check the tree (the gate row)
  unsafe_address.py --update     lower the rows to the tree; refuses any rise
  unsafe_address.py --report     every hit, `path:line kind name`, and the count per area
  unsafe_address.py --self-test  the tool's canaries, on fixtures
"""
import gc
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "."))
import area_tables
import maintainers_lint
import unsafe_budget

ROOT = unsafe_budget.ROOT
BASELINE = "tools/lint/unsafe_address.tsv"
EXCUSED = "tools/lint/unsafe_address_ok.tsv"
KINDS = ("fns", "structs")
SPDX = "# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only\n# SPDX-FileCopyrightText: 2026 Fernando Rodriguez\n"
HEADER = SPDX + (
    "# Unsafe address debt (tools/lint/unsafe_address.py): safe functions that follow an address they\n"
    "# are given, and structs whose public address such a function follows. Rows only go down:\n"
    "# python3 tools/lint/unsafe_address.py --update\n"
    "# path\tfns\tstructs\n"
)
REASON_MIN = 20

NUMBERS = {"usize", "u64"}
ADDRESSES = {"PhysAddr", "VirtAddr"}
# On a pointer: methods that go through it, and methods that give another pointer into the same place.
FOLLOWS = {"read", "read_volatile", "read_unaligned", "write", "write_volatile", "write_unaligned", "write_bytes",
           "as_ref", "as_mut", "as_uninit_ref", "as_uninit_mut", "replace", "swap", "drop_in_place", "copy_to",
           "copy_from", "copy_to_nonoverlapping", "copy_from_nonoverlapping"}
KEEPS = {"add", "sub", "offset", "byte_add", "byte_sub", "byte_offset", "wrapping_add", "wrapping_sub",
         "wrapping_offset", "wrapping_byte_add", "wrapping_byte_sub", "cast", "cast_mut", "cast_const", "as_ptr",
         "as_mut_ptr"}
# Calls through which a number is still the same address; any other call looks it up or computes something else.
SAME_NUMBER = KEEPS | {"checked_add", "checked_sub", "saturating_add", "saturating_sub", "unwrap", "expect", "ok_or",
                       "as_usize", "as_u64", "get", "new", "from", "into", "addr", "expose_provenance", "clone",
                       "next_multiple_of", "PhysAddr", "VirtAddr", "Some", "Ok"}
TRANSLATES = re.compile(r"phys|virt|align|untag|canonical|_to_va|_to_pa|p2v|v2p")
MAKES_POINTER = {"with_exposed_provenance", "with_exposed_provenance_mut", "without_provenance",
                 "without_provenance_mut", "from_exposed_addr", "from_exposed_addr_mut"}
# Safe calls common inside an unsafe block: they take the pointer and do not follow it.
HARMLESS = {"is_null", "drop", "eq", "ptr_eq", "black_box", "from", "addr_of", "addr_of_mut",
            "is_some", "is_none", "size_of_val", "assert", "debug_assert", "assert_eq", "debug_assert_eq", "matches"}
# Types whose constructor keeps the pointer; any other `T::new(pointer)` in an unsafe block promises to use it.
KEEPERS = {"NonNull", "AtomicPtr", "PhysAddr", "VirtAddr", "Cell", "UnsafeCell", "Pin", "Option"}
# Calls that write their later arguments: only the first is followed.
FIRST_ONLY = {"write", "write_volatile", "write_unaligned", "write_bytes", "replace"}
# Methods of a safe container that keep the value they are given.
STORES = FOLLOWS | {"store", "push", "push_back", "push_front", "insert", "set", "compare_exchange",
                    "compare_exchange_weak", "contains", "remove", "unwrap_or", "extend", "put", "fill", "load"}
KEYWORDS = {"if", "while", "match", "return", "in", "else", "for", "move", "mut", "let", "loop", "break", "unsafe",
            "as", "ref", "const", "dyn", "box", "await", "where"}
ASM_REG = {"in", "inout", "inlateout"}

_UNSAFE_BLOCK = re.compile(r"\bunsafe\s*\{")
_POINTER = re.compile(r"\*\s*(?:const|mut)\b|NonNull|PhysAddr|VirtAddr|_provenance|from_exposed_addr")
_TEST_MOD = re.compile(r"#\[cfg\((?:all\()?test\b[^\]]*\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*;"
                       r"|#!\[cfg\((?:all\()?test\b")
_STRUCT = re.compile(r"^[ \t]*pub(?:\([^)]*\))?[ \t]+struct[ \t]+\w+[^;{(]*(?:\{[^}]*\}|\([^;]*\)[^;]*;)", re.M)


def is_p(t, c):
    return t[0] == "p" and t[1] in c


def split_args(toks, a, b):
    """The comma-separated parts of toks[a:b] as (from, to), minding brackets and generics."""
    out, depth, angle, start = [], 0, 0, a
    for i in range(a, b):
        t = toks[i]
        if is_p(t, "([{"):
            depth += 1
        elif is_p(t, ")]}"):
            depth -= 1
        elif t == ("p", "<") and depth == 0:
            angle += 1
        elif t == ("p", ">") and depth == 0 and angle and toks[i - 1] != ("p", "-"):
            angle -= 1
        elif t == ("p", ",") and depth == 0 and angle == 0:
            out.append((start, i))
            start = i + 1
    if start < b:
        out.append((start, b))
    return out


def skip_generics(toks, i):
    """Index past the `<..>` that opens at toks[i]; i itself when none does."""
    if not (i < len(toks) and toks[i] == ("p", "<")):
        return i
    depth = 0
    while i < len(toks):
        if toks[i] == ("p", "<"):
            depth += 1
        elif toks[i] == ("p", ">") and toks[i - 1] != ("p", "-"):
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return i


def address_kind(ty):
    """'ptr', 'addr' (a number that is known to be an address), 'num' or None for the tokens of a type."""
    if ty[:1] and ty[0][1] in ("fn", "extern", "unsafe", "impl", "dyn"):
        return None
    words = [t[1] for t in ty if t[0] == "id"]
    if any(t == ("p", "*") and ty[k + 1][1] in ("const", "mut") for k, t in enumerate(ty[:-1])) or "NonNull" in words:
        return "ptr"
    if ty[:1] == [("p", "&")] or not words:
        return None
    if any(is_p(t, "([") for t in ty) or not set(words[:-1]) <= {"Option", "crate", "super", "azos_mm", "mm", "addr"}:
        return None
    return "num" if words[-1] in NUMBERS else "addr" if words[-1] in ADDRESSES else None


class Fn:
    """One function with a body. params: [(names, type tokens)]; `self` is not one of them."""

    def __init__(self, name, owner, mods, line_at, params, body, safe, open_, method):
        self.name, self.owner, self.line_at, self.body = name, owner, line_at, body
        self.params, self.safe, self.open, self.method = params, safe, open_, method
        self.label = "::".join(mods + ([owner] if owner else []) + [name])


def parse(src):
    """-> (tokens, offsets, [Fn], {struct: {pub address field: kind}}, {struct: offset}); tests left out."""
    pos = []
    toks = unsafe_budget.lex(src, pos)
    fns, structs, where, scopes, ends = [], {}, {}, [], set()
    i, n = 0, len(toks)
    while i < n:
        t = toks[i]
        while scopes and i >= scopes[-1][0]:
            scopes.pop()
        if t == ("p", "#") and i + 1 < n:
            inner = toks[i + 1] == ("p", "!")
            j = i + 1 + inner
            if j < n and toks[j] == ("p", "["):
                end = unsafe_budget._match(toks, j, "[", "]")
                if unsafe_budget._is_test_attr("".join(x[1] for x in toks[j + 1:end - 1])):
                    if inner and not scopes:
                        return toks, pos, [], {}, {}
                    if not inner:
                        while end + 1 < n and toks[end] == ("p", "#") and toks[end + 1] == ("p", "["):
                            end = unsafe_budget._match(toks, end + 1, "[", "]")
                        end = unsafe_budget._skip_item(toks, end, set())
                i = end
                continue
        if t[0] != "id":
            i += 1
            continue
        word = t[1]
        if word in ("mod", "trait") and i + 2 < n and toks[i + 1][0] == "id":
            j = body_at(toks, i + 2)
            if j is not None:
                scopes.append((unsafe_budget._match(toks, j, "{", "}"), word, toks[i + 1][1], word == "trait"))
                i = j + 1
                continue
        elif word == "impl" and (i == 0 or toks[i - 1][1] in ("unsafe", "default", "}", ";", "]", "{")):
            j = body_at(toks, i + 1)
            if j is not None:
                head = toks[skip_generics(toks, i + 1):j]
                cut = next((k for k, x in enumerate(head) if x == ("id", "where")), len(head))
                head = head[:cut]
                by_trait = next((k for k, x in enumerate(head) if x == ("id", "for") and head[k + 1:k + 2] != [("p", "<")]),
                                None)
                scopes.append((unsafe_budget._match(toks, j, "{", "}"), "impl",
                               type_name(head[by_trait + 1:] if by_trait is not None else head), by_trait is not None))
                i = j + 1
                continue
        elif word == "struct" and i + 1 < n and toks[i + 1][0] == "id":
            fields = pub_fields(toks, i + 2)
            if fields and visible(toks, i):
                structs[toks[i + 1][1]] = fields
                where[toks[i + 1][1]] = pos[i]
        elif word == "fn" and i + 1 < n and (toks[i + 1][0] == "id" or toks[i + 1] == ("p", "$")):
            f = function(toks, pos, i, scopes)
            if f:
                fns.append(f)
        i += 1
    return toks, pos, fns, structs, where


def body_at(toks, i):
    """Index of the `{` that opens the body of the item whose header is at i; None when a `;` comes first."""
    depth = 0
    while i < len(toks):
        if is_p(toks[i], "(["):
            depth += 1
        elif is_p(toks[i], ")]"):
            depth -= 1
        elif depth == 0 and toks[i] == ("p", "{"):
            return i
        elif depth <= 0 and is_p(toks[i], ";}"):
            return None
        i += 1
    return None


def type_name(ty):
    """The last path segment of a type, its generics and references dropped."""
    name, depth = "", 0
    for k, t in enumerate(ty):
        if t == ("p", "<"):
            depth += 1
        elif t == ("p", ">") and ty[k - 1] != ("p", "-"):
            depth -= 1
        elif depth == 0 and t[0] == "id" and t[1] not in ("mut", "dyn", "const"):
            name = t[1]
    return name


def visible(toks, i):
    """The item whose keyword is at i is `pub` or `pub(..)`, past its other qualifiers."""
    i -= 1
    while i >= 0 and (toks[i][0] == "str" or toks[i][1] in ("const", "async", "unsafe", "extern")):
        i -= 1
    if i >= 0 and toks[i] == ("p", ")"):
        inside = toks[i - 1][1]
        while i >= 0 and toks[i] != ("p", "("):
            i -= 1
        return i > 0 and toks[i - 1] == ("id", "pub") and inside != "self"
    return i >= 0 and toks[i] == ("id", "pub") or (i > 0 and toks[i - 1] == ("p", "$") and toks[i][1] == "vis")


def pub_fields(toks, i):
    """{name: kind} of the pub address fields of the struct whose generics start at i; "" for a tuple field."""
    i = skip_generics(toks, i)
    out = {}
    while i < len(toks) and not is_p(toks[i], "{(;"):
        i += 1
    if i >= len(toks) or toks[i] == ("p", ";"):
        return out
    close = {"{": "}", "(": ")"}[toks[i][1]]
    named = close == "}"
    for a, b in split_args(toks, i + 1, unsafe_budget._match(toks, i, toks[i][1], close) - 1):
        while toks[a:a + 2] == [("p", "#"), ("p", "[")]:
            a = unsafe_budget._match(toks, a + 1, "[", "]")
        if a >= b or toks[a] != ("id", "pub"):
            continue
        a += 1
        if a < b and toks[a] == ("p", "(") and toks[a + 1][1] in ("crate", "super", "in", "self"):
            a = unsafe_budget._match(toks, a, "(", ")")
        kind = address_kind(toks[a + 2:b] if named else toks[a:b])
        if kind and a < b:
            out[toks[a][1] if named else ""] = kind
    return out


def function(toks, pos, i, scopes):
    """The Fn whose `fn` keyword is at i; None for a declaration."""
    j = i + 1
    name = toks[j][1]
    if name == "$":
        j += 1
        name += toks[j][1]
    if name.startswith("$") and j + 1 < len(toks) and toks[j + 1] == ("p", ">"):
        return None
    j = skip_generics(toks, j + 1)
    if j >= len(toks) or toks[j] != ("p", "("):
        return None
    close = unsafe_budget._match(toks, j, "(", ")")
    start = body_at(toks, close)
    if start is None:
        return None
    params, method = [], False
    for a, b in split_args(toks, j + 1, close - 1):
        while toks[a:a + 2] == [("p", "#"), ("p", "[")]:
            a = unsafe_budget._match(toks, a + 1, "[", "]")
        colon = next((k for k in range(a, b) if toks[k] == ("p", ":")), None)
        if ("id", "self") in toks[a:colon if colon else b]:
            method = True
        elif colon:
            params.append(([x[1] for x in toks[a:colon] if x[0] == "id" and x[1] not in ("mut", "ref", "_")],
                           toks[colon + 1:b]))
    k, safe = i - 1, True
    while k >= 0 and (toks[k][0] == "str" or toks[k][1] in ("const", "async", "unsafe", "extern")):
        safe = safe and toks[k][1] != "unsafe"
        k -= 1
    holder = next((s for s in reversed(scopes) if s[1] != "mod"), None)
    owner = holder[2] if holder else None
    mods = [s[2] for s in scopes if s[1] == "mod"]
    return Fn(name, owner, mods, pos[i], params, (start, unsafe_budget._match(toks, start, "{", "}")), safe,
              bool(holder and holder[3]) or visible(toks, i), method)


class Body:
    """What one function body does with the addresses it is given. `reached` collects their sources:
    a parameter's position, or (struct, field)."""

    def __init__(self, toks, fn, fields, helpers, crate):
        self.t, self.fn, self.helpers, self.crate = toks, fn, helpers, crate
        self.vars, self.holders, self.reached = {}, {}, set()
        for k, (names, ty) in enumerate(fn.params):
            kind = address_kind(ty)
            for name in names if kind else ():
                self.vars[name] = kind, frozenset([k])
            held = type_name([x for x in ty if x != ("p", "&")])
            if held in fields and not kind:
                self.holders.update((name, held) for name in names)
        if fn.owner in fields and fn.method:
            self.holders["self"] = fn.owner
        self.fields = fields

    def run(self):
        toks = self.t
        if not self.vars and not self.holders:
            return self.reached
        i, end = self.fn.body
        until, binds = 0, []
        while i < end:
            while binds and i >= binds[-1][0]:
                self.bind(*binds.pop())
            t = toks[i]
            if t[0] == "id":
                if t[1] == "unsafe" and toks[i + 1] == ("p", "{"):
                    until = max(until, unsafe_budget._match(toks, i + 1, "{", "}"))
                elif t[1] == "let":
                    b = self.binding(i, end)
                    if b:
                        binds.append(b)
                elif t[1] in self.vars or t[1] in self.holders:
                    atom = self.atom(i)
                    if atom:
                        self.use(atom, i < until)
            i += 1
        return self.reached

    def binding(self, i, end):
        """(end of the value, its start, names) of the `let` at i."""
        toks, eq, depth = self.t, i, 0
        while eq < end and not (depth == 0 and toks[eq] == ("p", "=")):
            if is_p(toks[eq], "([{"):
                depth += 1
            elif is_p(toks[eq], ")]}"):
                depth -= 1
            elif depth == 0 and toks[eq] == ("p", ";"):
                return None
            eq += 1
        colon = next((k for k in range(i, eq) if toks[k] == ("p", ":") and toks[k + 1] != ("p", ":")
                      and toks[k - 1] != ("p", ":")), eq)
        names = [x[1] for x in toks[i + 1:colon] if x[0] == "id" and x[1] not in ("mut", "ref", "Some", "Ok", "_")]
        cond = toks[i - 1][1] in ("if", "while", "&")
        j, depth = eq + 1, 0
        while j < end:
            if is_p(toks[j], "([") or (toks[j] == ("p", "{") and not (cond and depth == 0)):
                depth += 1
            elif is_p(toks[j], ")]") or (toks[j] == ("p", "}") and depth):
                depth -= 1
            elif depth == 0 and (is_p(toks[j], ";{}") or toks[j] == ("id", "else")):
                break
            if depth < 0:
                break
            j += 1
        return j, eq + 1, names

    def bind(self, end, start, names):
        parts = split_args(self.t, start + 1, end - 1) if self.t[start] == ("p", "(") \
            and unsafe_budget._match(self.t, start, "(", ")") == end else []
        if len(names) > 1 and len(parts) == len(names):
            held = [(name,) + self.value(*part) for name, part in zip(names, parts)]
            for name, kind, src in held:
                self.vars.pop(name, None)
                self.holders.pop(name, None)
                if kind:
                    self.vars[name] = kind, src
            return
        kind, src = self.value(start, end)
        for name in names:
            self.vars.pop(name, None)
            self.holders.pop(name, None)
            if kind and len(names) == 1:
                self.vars[name] = kind, src

    def value(self, a, b):
        """What toks[a:b] evaluates to: ('ptr' | 'num' | None, sources)."""
        kind, src = None, frozenset()
        i = a
        while i < b:
            named = self.t[i][1]
            atom = self.atom(i) if named in self.vars or named in self.holders else None
            if atom:
                k = self.handed_on(atom, a, b)
                if k:
                    kind = "ptr" if "ptr" in (k, kind) else "addr" if "addr" in (k, kind) else k
                    src |= atom[3]
                i = max(i, atom[1] - 1)
            i += 1
        return kind, src

    def handed_on(self, atom, lo, hi):
        """The kind the value of an expression keeps from an atom inside it."""
        toks = self.t
        a, b, kind, _ = atom
        while True:
            if b < hi and toks[b] == ("p", "?"):
                b += 1
                continue
            if b < hi and toks[b] == ("p", ".") and toks[b + 1][0] == "id":
                name = toks[b + 1][1]
                if name not in SAME_NUMBER or b + 2 >= hi:
                    return None
                if kind != "ptr" and name in ("as_ptr", "as_mut_ptr"):
                    kind = "ptr"
                elif name in ("addr", "expose_provenance"):
                    kind = "num"
                b = self.past_args(b + 2)
                continue
            if b < hi and toks[b] == ("id", "as"):
                if toks[b + 1] == ("p", "*"):
                    kind, b = "ptr", self.past_type(b + 1)
                else:
                    if toks[b + 1][1] not in ("usize", "u64", "isize", "i64"):
                        return None
                    kind, b = "addr" if kind == "addr" else "num", b + 2
                continue
            if a - 1 >= lo and toks[a - 1] == ("p", "*") and self.unary(a - 1):
                return None
            if b < hi and (is_p(toks[b], "%") or toks[b] == ("p", ">") or toks[b] == ("p", "<")
                           or (toks[b] == ("p", "=") and toks[b + 1] == ("p", "=")) or toks[b] == ("p", "!")):
                return None
            if b < hi and toks[b] == ("p", "&") and kind != "ptr" and toks[b + 1] != ("p", "!") and toks[b + 1] != ("p", "&"):
                return None
            if a - 1 >= lo and (is_p(toks[a - 1], "<>|!") or toks[a - 2:a] in ([("p", "=")] * 2, [("p", "!"), ("p", "=")],
                                                                              [("p", "&")] * 2)):
                return None
            if b < hi and toks[b] == ("p", "{"):
                return None
            opened = self.enclosing(a, lo)
            if opened is None:
                return kind
            if toks[opened] == ("p", "["):
                return None
            close = unsafe_budget._match(toks, opened, toks[opened][1], {"(": ")", "{": "}"}[toks[opened][1]])
            if toks[opened] == ("p", "{"):
                if not is_p(toks[b], "},") and not self.operand(b) or toks[opened - 1][1][:1].isupper():
                    return None
                a, b = opened, close
                if a - 1 >= lo and toks[a - 1] == ("id", "unsafe"):
                    a -= 1
                continue
            callee = self.callee(opened)
            if callee:
                name, start, method = callee
                if method or not (name in SAME_NUMBER or name in MAKES_POINTER or TRANSLATES.search(name)):
                    return None
                kind = "ptr" if name in MAKES_POINTER else "addr" if TRANSLATES.search(name) and kind == "num" else kind
                a, b = start, close
            else:
                a, b = opened, close

    def operand(self, b):
        """The token at b goes on with a sum."""
        return is_p(self.t[b], "+-*|")

    def enclosing(self, i, lo):
        """The innermost bracket open at i, not before lo."""
        depth = 0
        for k in range(i - 1, lo - 1, -1):
            if is_p(self.t[k], ")]}"):
                depth += 1
            elif is_p(self.t[k], "([{"):
                if depth == 0:
                    return k
                depth -= 1
        return None

    def callee(self, opened):
        """(name, start of its path, called as a method) of the call whose `(` is at opened, or None."""
        toks, k = self.t, opened - 1
        if toks[k] == ("p", ">"):
            depth = 0
            while k > 0:
                if toks[k] == ("p", ">") and toks[k - 1] != ("p", "-"):
                    depth += 1
                elif toks[k] == ("p", "<"):
                    depth -= 1
                    if depth == 0:
                        break
                k -= 1
            k -= 3
        if toks[k] == ("p", "!"):
            k -= 1
        if toks[k][0] != "id" or toks[k][1] in KEYWORDS:
            return None
        name, start = toks[k][1], k
        while start > 2 and toks[start - 1] == ("p", ":") and toks[start - 2] == ("p", ":"):
            if toks[start - 3][0] != "id":
                break
            start -= 3
        return name, start, toks[k - 1] == ("p", ".")

    def past_args(self, i):
        """Index past `::<..>` and `(..)` at i."""
        if self.t[i:i + 2] == [("p", ":"), ("p", ":")]:
            i = skip_generics(self.t, i + 2)
        return unsafe_budget._match(self.t, i, "(", ")") if self.t[i] == ("p", "(") else i

    def past_type(self, i):
        """Index past the pointer type at i."""
        toks = self.t
        while toks[i] == ("p", "*") and toks[i + 1][1] in ("const", "mut"):
            i += 2
        if is_p(toks[i], "(["):
            return unsafe_budget._match(toks, i, toks[i][1], {"(": ")", "[": "]"}[toks[i][1]])
        while i < len(toks) and (toks[i][0] == "id" or toks[i] == ("p", ":") or toks[i] == ("p", "$")):
            i += 1
            if toks[i] == ("p", "<") and toks[i - 1][0] == "id":
                i = skip_generics(toks, i)
            if toks[i][0] == "id" and toks[i - 1][0] == "id":
                break
        return i

    def unary(self, k):
        """The `*` at k dereferences: nothing before it that a product could start with."""
        p = self.t[k - 1]
        return not (p[0] in ("str", "chr") or is_p(p, ")]?") or (p[0] == "id" and p[1] not in KEYWORDS))

    def atom(self, i):
        """(from, to, kind, sources) of the address named at i: a variable, or a public field of a holder."""
        toks = self.t
        t = toks[i]
        if t[0] != "id" or (toks[i - 1] == ("p", ".") and toks[i - 2] != ("p", ".")) \
                or toks[i - 2:i] == [("p", ":")] * 2 or toks[i + 1:i + 3] == [("p", ":")] * 2:
            return None
        if t[1] in self.holders and toks[i + 1] == ("p", "."):
            held = self.holders[t[1]]
            named = toks[i + 2][0] == "id" and toks[i + 2][1] != "as"  # the lexer drops the number of a tuple field
            field = toks[i + 2][1] if named else ""
            kind = self.fields[held].get(field)
            if kind and not (named and toks[i + 3] == ("p", "(")):
                return i, i + 2 + named, kind, frozenset([(held, field)])
        if t[1] in self.vars:
            return (i, i + 1) + self.vars[t[1]]
        return None

    def use(self, atom, in_unsafe):
        """Walk outwards from the address until something follows it or it stops being an address."""
        toks = self.t
        a, b, kind, src = atom
        while True:
            nxt = toks[b]
            if nxt == ("p", "?"):
                b += 1
                continue
            if nxt == ("p", ".") and toks[b + 1][0] == "id":
                name = toks[b + 1][1]
                if kind == "ptr" and name in FOLLOWS and is_p(toks[b + 2], "(:"):
                    return self.reach(src, in_unsafe)
                if name not in SAME_NUMBER:
                    return None
                if kind != "ptr" and name in ("as_ptr", "as_mut_ptr"):
                    kind = "ptr"
                elif name in ("addr", "expose_provenance"):
                    kind = "num"
                b = self.past_args(b + 2)
                continue
            if nxt == ("id", "as"):
                if toks[b + 1] == ("p", "*"):
                    kind, b = "ptr", self.past_type(b + 1)
                elif toks[b + 1][1] in ("usize", "u64"):
                    kind, b = "addr" if kind == "addr" else "num", b + 2
                else:
                    return None
                continue
            prev = toks[a - 1]
            if prev == ("p", "*") and self.unary(a - 1):
                return self.reach(src, in_unsafe) if kind == "ptr" else None
            opened = self.enclosing(a, self.fn.body[0])
            if opened is None or toks[opened] != ("p", "("):
                return None
            close = unsafe_budget._match(toks, opened, "(", ")")
            callee = self.callee(opened)
            if callee is None:
                if prev == ("p", ")") and self.asm_operand(a) and kind == "ptr":
                    return self.reach(src, in_unsafe)
                if any(toks[k] == ("p", ",") for k in range(a, close)) and split_args(toks, opened + 1, close - 1)[1:]:
                    return None
                if kind == "ptr" and not (opened == a - 1 and close == b + 1):
                    return None
                if kind != "ptr" and not self.arithmetic(opened + 1, close - 1):
                    return None
                a, b = opened, close
                continue
            name, start, method = callee
            args = split_args(toks, opened + 1, close - 1)
            at = next((k for k, (x, y) in enumerate(args) if x <= a and b <= y), None)
            if at is None:
                return None
            known = self.helper(name, start, method)
            if known is not None:
                safe, follows = known
                if at in follows and (safe or in_unsafe):
                    self.reached |= src
                return None
            if prev == ("p", ")") and self.asm_operand(a) and kind == "ptr":
                return self.reach(src, in_unsafe)
            whole = args[at] == (a, b)
            if kind != "ptr" and not method and (name in MAKES_POINTER or name in SAME_NUMBER or TRANSLATES.search(name)):
                kind = "ptr" if name in MAKES_POINTER else "addr" if TRANSLATES.search(name) else kind
                a, b = start, close
                continue
            if kind == "num" or not whole or name in HARMLESS or name[:1].isupper():
                return None
            if name in ("new", "new_unchecked") and (start == opened - 1 or self.t[start][1] in KEEPERS):
                return None
            if (name in FIRST_ONLY and at) or (method and name in STORES):
                return None
            return self.reach(src, in_unsafe)

    def arithmetic(self, a, b):
        """toks[a:b] adds up an address: no comparison in it."""
        return not any(is_p(self.t[k], "<>!") or self.t[k:k + 2] == [("p", "=")] * 2 for k in range(a, b)
                       if self.t[k + 1] != self.t[k] and self.t[k - 1] != self.t[k])

    def asm_operand(self, a):
        """The value at a follows an `in(..)` register class."""
        depth, k = 0, a - 1
        while k > 0:
            depth += (self.t[k] == ("p", ")")) - (self.t[k] == ("p", "("))
            if depth == 0:
                return self.t[k - 1][1] in ASM_REG
            k -= 1
        return False

    def helper(self, name, start, method):
        """(safe, followed parameter positions) of a function of this file, None when it is not one."""
        toks = self.t
        if method:
            owner = self.fn.owner if toks[start - 2] == ("id", "self") and toks[start - 3] != ("p", ".") else "?"
        elif toks[start][1] != name:
            owner = next(toks[k][1] for k in range(start, len(toks)) if toks[k + 3] == ("id", name))
            owner = self.fn.owner if owner == "Self" else owner
        else:
            owner = None
        found = self.helpers.get((owner, name))
        if found is None and owner != "?" and not method and owner is not None:
            found = self.helpers.get((None, name)) if not owner[:1].isupper() else None
        if found is None and not method and (owner is None or toks[start][1] in ("super", "crate", "self")):
            found = self.crate(name)
        return found

    def reach(self, src, in_unsafe):
        if in_unsafe:
            self.reached |= src


def hits(parsed, fields, crate):
    """-> ([Fn hit], {struct followed}, {free fn: (safe, followed positions)}) of one parsed file. `fields`:
    the structs its crate knows; `crate(name)`: a free fn of its other files, as nearest() finds it."""
    toks, _, fns, _, _ = parsed
    helpers = {}
    for f in fns:
        old = helpers.get((f.owner, f.name), (True, frozenset()))
        helpers[f.owner, f.name] = old[0] and f.safe, old[1]
    reached = {}
    todo = [f for f in fns if any(address_kind(ty) or type_name([x for x in ty if x != ("p", "&")]) in fields
                                  for _, ty in f.params) or (f.method and f.owner in fields)]
    changed = True
    while changed:
        changed = False
        for f in todo:
            reached[f] = Body(toks, f, fields, helpers, crate).run()
            safe, follows = helpers[f.owner, f.name]
            more = follows | {x for x in reached[f] if isinstance(x, int)}
            if more != follows:
                helpers[f.owner, f.name] = safe, more
                changed = True  # its callers follow too
    return ([f for f in todo if f.safe and f.open and any(isinstance(x, int) for x in reached.get(f, ()))],
            {x[0] for f in todo if f.safe for x in reached.get(f, ()) if not isinstance(x, int)},
            {name: v for (owner, name), v in helpers.items() if owner is None})


def nearest(free, rel, name):
    """(safe, followed positions) of free fn `name` as file `rel` would call it: of the files that define one, the
    file that shares most of its path (each ISA has its own copy of a hook). None when two are as near, or when it
    follows nothing."""
    if name in FOLLOWS:
        return None
    near = {}
    for other, v in free.get(name, {}).items():
        near.setdefault(len(os.path.commonprefix([rel.split("/"), other.split("/")])), []).append(v)
    best = near[max(near)] if near else ()
    return best[0] if len(best) == 1 and best[0][1] else None


def crate_hits(files, text, parsed, structs):
    """-> ({path: [Fn hit]}, {(struct, path, offset) followed}) of the files of one crate. A file that follows no
    pointer itself is parsed only when it names a free fn that follows its parameter."""
    found, followed, free = {}, set(), {}
    todo = [rel for rel in files if rel in parsed]
    while todo:
        fresh = set()
        for rel in todo:
            if rel not in parsed:
                parsed[rel] = parse(text[rel])
            known = {}
            for name, defs in structs.items():
                own = [d for d in defs if d[0] == rel] or defs
                if len(own) == 1:
                    known[name] = own[0]
            found[rel], held, defined = hits(parsed[rel], {name: d[1] for name, d in known.items()},
                                             lambda name, rel=rel: nearest(free, rel, name))
            followed |= {(name,) + known[name][::2] for name in held}
            for name, v in defined.items():
                if v[1] - free.get(name, {}).get(rel, v)[1] or (v[1] and rel not in free.get(name, {})):
                    fresh.add(name)
                free.setdefault(name, {})[rel] = v
        calls = [name + end for name in fresh for end in ("(", "::<")]
        todo = [rel for rel in files if any(c in text[rel] for c in calls)]
    return found, followed


def scan(root):
    """-> {path: [(kind, name, line)]} for the tracked non-test files with at least one hit."""
    gc.disable()  # millions of tokens and no cycles: collecting costs a quarter of the run
    text, excluded = {}, set()
    for rel in unsafe_budget.tracked_rs(root):
        with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as f:
            text[rel] = f.read()
        if _TEST_MOD.search(text[rel]):
            _, test_mods, test_file, _, _ = unsafe_budget.count(text[rel])
            excluded |= unsafe_budget.test_files(rel, test_mods, test_file)
    dirs, crates, parsed, structs = {}, {}, {}, {}
    for rel, src in text.items():
        if rel in excluded or unsafe_budget._under_excluded_mod(rel, excluded):
            continue
        d = os.path.dirname(rel)
        if d not in dirs:
            dirs[d] = unsafe_budget.crate_of(root, rel)
        crates.setdefault(dirs[d], []).append(rel)
        named = []
        if _UNSAFE_BLOCK.search(src) and _POINTER.search(src):
            parsed[rel] = parse(src)
            named = [(name, fields, parsed[rel][4][name]) for name, fields in parsed[rel][3].items()]
        elif "struct" in src:
            for m in _STRUCT.finditer(src):
                named += [(name, fields, m.start()) for name, fields in parse(m.group())[3].items()]
        for name, fields, at in named:
            structs.setdefault(dirs[d], {}).setdefault(name, []).append((rel, fields, at))
    out = {}
    for crate, files in crates.items():
        found, followed = crate_hits(files, text, parsed, structs.get(crate, {}))
        for rel, fns in found.items():
            for f in fns:
                out.setdefault(rel, []).append(("fns", f.label, text[rel].count("\n", 0, f.line_at) + 1))
        for name, rel, at in followed:
            out.setdefault(rel, []).append(("structs", name, text[rel].count("\n", 0, at) + 1))
    return {rel: sorted(v, key=lambda h: (h[2], h[1])) for rel, v in sorted(out.items())}


def read_tables(root):
    """-> ({path: (fns, structs)}, {(path, name): where}, problems)."""
    base, excused, bad = {}, {}, []
    try:
        for part, no, f in _rows(root, BASELINE):
            if len(f) != 3 or not all(x.isdigit() for x in f[1:]) or not any(map(int, f[1:])):
                raise SystemExit(f"{part}:{no}: want PATH<TAB>FNS<TAB>STRUCTS above zero, got {f!r}")
            base[f[0]] = tuple(map(int, f[1:]))
        for part, no, f in _rows(root, EXCUSED):
            if len(f) != 3 or len(f[2].strip()) < REASON_MIN:
                raise SystemExit(f"{part}:{no}: want PATH<TAB>NAME<TAB>REASON, the reason saying what the address is "
                                 f"checked against, got {f!r}")
            excused[f[0], f[1]] = f"{os.path.relpath(part, root)}:{no}"
        for table in (BASELINE, EXCUSED):
            if area_tables.exists(os.path.join(root, table)):
                bad += area_tables.misplaced(root, table, lambda f: [f[0]])
    except ValueError as e:
        raise SystemExit(str(e))
    return base, excused, bad


def _rows(root, table):
    path = os.path.join(root, table)
    return area_tables.rows(path) if area_tables.exists(path) else ()


def judge(found, base, excused):
    """-> (counts, grew, stale): the hits without a reason per file, and the messages against the tables."""
    counts, used = {}, set()
    for rel, hs in found.items():
        used |= {(rel, name) for _, name, _ in hs} & set(excused)
        left = [h for h in hs if (rel, h[1]) not in excused]
        if left:
            counts[rel] = tuple(sum(h[0] == k for h in left) for k in KINDS)
    grew, stale = [], []
    for rel in sorted(set(base) | set(counts)):
        old, new = base.get(rel, (0, 0)), counts.get(rel, (0, 0))
        for kind, b, c in zip(KINDS, old, new):
            if c > b:
                names = " ".join(f"{n}:{line}" for k, n, line in found[rel] if k == kind and (rel, n) not in excused)
                grew.append(f"{rel}: {kind} {b} -> {c} ({names})")
            elif c < b:
                stale.append(f"{rel}: {kind} {b} -> {c}")
    unused = [f"{excused[k]}: {k[0]} {k[1]} is not a hit, delete the row" for k in sorted(set(excused) - used)]
    return counts, grew, stale, unused


def check(root):
    if not area_tables.exists(os.path.join(root, BASELINE)):
        print(f"FAIL: {BASELINE} is missing (python3 tools/lint/unsafe_address.py --update)")
        return 1
    base, excused, bad = read_tables(root)
    counts, grew, stale, unused = judge(scan(root), base, excused)
    for m in bad + unused:
        print("FAIL: " + m)
    for m in grew:
        print("FAIL (a safe function follows an address it is given: make it `unsafe fn` or take a slice or a "
              "handle): " + m)
    for m in stale:
        print("FAIL (stale, lower it: python3 tools/lint/unsafe_address.py --update): " + m)
    if bad or unused or grew or stale:
        return 1
    fns, structs = (sum(v[k] for v in counts.values()) for k in (0, 1))
    print(f"unsafe address ok: {fns} functions and {structs} structs in {len(counts)} files, {len(excused)} with a reason")
    return 0


def update(root):
    base, excused, _ = read_tables(root)
    counts, grew, _, _ = judge(scan(root), base, excused)
    if grew and area_tables.exists(os.path.join(root, BASELINE)):
        for m in grew:
            print("REFUSED (the rows only go down): " + m)
        return 1
    area_tables.write(os.path.join(root, BASELINE), HEADER, (f"{p}\t{f}\t{s}\n" for p, (f, s) in sorted(counts.items())))
    return 0


def report(root):
    _, excused, _ = read_tables(root)
    found = scan(root)
    for rel, hs in found.items():
        for kind, name, line in hs:
            print(f"{rel}:{line} {kind[:-1]} {name}" + (" (reason given)" if (rel, name) in excused else ""))
    owner = area_tables.owners(root, found) if found else {}
    per = {}
    for rel, (f, s) in judge(found, {}, excused)[0].items():
        a = per.setdefault(owner[rel], [0, 0])
        a[0] += f
        a[1] += s
    print("area\tfns\tstructs")
    for area, (f, s) in sorted(per.items(), key=lambda kv: (-sum(kv[1]), kv[0])):
        print(f"{area}\t{f}\t{s}")
    print(f"total\t{sum(v[0] for v in per.values())}\t{sum(v[1] for v in per.values())}")
    return 0


# (what, source, the names it must hit); every bad sample is paired with the nearest good one.
SAMPLES = (
    ("raw pointer read", "pub fn f(p: *const u8) -> u8 { unsafe { *p } }", ["f"]),
    ("unsafe fn", "pub unsafe fn f(p: *const u8) -> u8 { unsafe { *p } }", []),
    ("private", "fn f(p: *const u8) -> u8 { unsafe { *p } }", []),
    ("pub(self)", "pub(self) fn f(p: *const u8) -> u8 { unsafe { *p } }", []),
    ("pub(crate), pub(super)", "pub(crate) fn f(p: *mut u8) { unsafe { p.write(0) } }\n"
     "pub(super) fn g(p: *mut u8) { unsafe { p.add(1).write_volatile(0) } }", ["f", "g"]),
    ("pointer not followed", "pub fn f(p: *const u8) -> bool { unsafe { tick() }; p.is_null() }", []),
    ("pointer stored", "pub fn f(p: *mut u8) { unsafe { S.push(p) }; unsafe { slot.write(p) } }", []),
    ("reference", "pub fn f(p: &u8) -> u8 { unsafe { *(p as *const u8) } }", []),
    ("array length", "pub fn f(p: &mut [u8; 4 * N]) { unsafe { g(p.as_mut_ptr()) } }", []),
    ("number cast inside", "pub fn f(a: usize, v: u32) { unsafe { core::ptr::write_volatile(a as *mut u32, v) } }", ["f"]),
    ("number cast before", "pub fn f(a: u64) -> u32 {\n    let p = (a as usize + 8) as *const u32;\n    unsafe { p.read() }\n}", ["f"]),
    ("number not an address", "pub fn f(a: usize) -> u8 { let p = TABLE[a] as *const u8; unsafe { *p } }", []),
    ("number looked up", "pub fn f(a: usize) -> u8 { let p = find(a) as *const u8; unsafe { *p } }", []),
    ("number compared", "pub fn f(a: usize) -> u8 { let p = if a == 0 { BASE } else { HIGH }; unsafe { *(p as *const u8) } }", []),
    ("number as an index", "pub fn f(&self, i: usize) -> u8 { unsafe { *self.p.add(i) } }", []),
    ("shadowed", "pub fn f(a: usize) -> u8 { let a = table(a); unsafe { *(a as *const u8) } }", []),
    ("translated", "pub fn f(pa: usize) { unsafe { zero(phys_to_virt(pa), 4096) } }", ["f"]),
    ("typed address", "pub fn f(pa: PhysAddr) { let v = phys_to_virt(pa.as_usize()); unsafe { zero(v) } }", ["f"]),
    ("plain number handed on", "pub fn f(n: usize) { unsafe { wait(n) } }", []),
    ("provenance", "pub fn f(a: usize) -> u8 { unsafe { *core::ptr::with_exposed_provenance::<u8>(a) } }", ["f"]),
    ("reference made", "pub fn f<'a>(a: usize) -> &'a u8 { unsafe { &*(a as *const u8) } }", ["f"]),
    ("slice made", "pub fn f<'a>(a: usize, n: usize) -> &'a [u8] { unsafe { core::slice::from_raw_parts(a as *const u8, n) } }", ["f"]),
    ("NonNull", "pub fn f(p: core::ptr::NonNull<u8>) -> u8 { unsafe { *p.as_ptr() } }", ["f"]),
    ("tuple let", "pub fn f(k: *mut u8, i: usize) { let (a, b) = (k.wrapping_add(i), i); unsafe { copy(a, b) } }", ["f"]),
    ("asm operand", 'pub fn f(p: *mut u8, n: usize) { unsafe { asm!("st {}, {}", in(reg) p, in(reg) n) } }', ["f"]),
    ("multi-line signature",
     "pub(crate) fn f<const N: usize>(\n    // where to write\n    at: usize,\n    from: &[u8; N],\n) -> Result<(), E>\n"
     "where\n    E: Copy,\n{\n    unsafe {\n        core::ptr::copy_nonoverlapping(\n            from.as_ptr(),\n            at as *mut u8,\n"
     "            N,\n        )\n    };\n    Ok(())\n}", ["f"]),
    ("multi-line, taking a slice", "pub fn f(\n    at: &mut [u8],\n    n: usize,\n) {\n    unsafe { copy(at.as_mut_ptr(), n) }\n}", []),
    ("generic", "pub fn f<T: Copy, F: Fn(usize) -> *mut T>(p: *const T, g: F) -> T { unsafe { core::ptr::read::<T>(p) } }", ["f"]),
    ("generic callback", "pub fn f<T, F: Fn(*mut T) -> usize>(g: F, n: usize) -> usize { unsafe { tick() }; n }", []),
    ("macro body", "macro_rules! m { ($name:ident, $t:ty) => { pub fn $name(a: usize) -> $t { unsafe { *(a as *const $t) } } } }",
     ["$name"]),
    ("macro body, unsafe", "macro_rules! m { ($name:ident) => { pub unsafe fn $name(a: usize) -> u8 { unsafe { *(a as *const u8) } } } }", []),
    ("comments and strings", "// pub fn f(p: *const u8) -> u8 { unsafe { *p } }\n/* pub fn g(a: usize) { unsafe { *(a as *mut u8) = 0 } } */\n"
     "/// `unsafe { *(a as *const u8) }`\npub fn h(a: usize) -> &'static str { unsafe { tick() }; \"unsafe { *(a as *const u8) }\" }", []),
    ("test code", "#[cfg(test)]\nmod t { pub fn f(p: *const u8) -> u8 { unsafe { *p } } }\n#[test]\npub fn g(p: *const u8) { unsafe { *p } }", []),
    ("private helper", "fn h(a: usize) -> u8 { unsafe { *(a as *const u8) } }\npub fn f(a: usize) -> u8 { h(a) }", ["f"]),
    ("unsafe helper", "unsafe fn h(a: usize) -> u8 { unsafe { *(a as *const u8) } }\npub fn f(a: usize) -> u8 { unsafe { h(a) } }", ["f"]),
    ("helper, other argument", "fn h(a: usize, n: u64) -> u8 { unsafe { *(a as *const u8) } }\npub fn f(n: u64) -> u8 { h(BASE, n) }", []),
    ("method helper", "impl R { fn h(&self, a: usize) -> u8 { unsafe { *(a as *const u8) } }\npub fn f(&self, a: usize) -> u8 { self.h(a) } }",
     ["R::f"]),
    ("trait impl", "impl Mem for M { fn read(&self, a: u64) -> u8 { unsafe { *(a as *const u8) } } }", ["M::read"]),
    ("inherent private", "impl M { fn read(&self, a: u64) -> u8 { unsafe { *(a as *const u8) } } }", []),
    ("trait default", "pub trait T { fn g(&self, p: *const u8); fn f(&self, p: *const u8) -> u8 { unsafe { *p } } }", ["T::f"]),
    ("public address field", "pub struct R<T> { pub base: usize, n: T }\nimpl<T> R<T> { pub fn f(&self) -> u8 { unsafe { *(self.base as *const u8) } } }",
     ["R"]),
    ("private address field", "pub struct R { base: usize }\nimpl R { pub fn f(&self) -> u8 { unsafe { *(self.base as *const u8) } } }", []),
    ("public pointer field, private fn", "pub struct R { pub(crate) p: *mut u8 }\nimpl R { fn f(&self) { unsafe { self.p.write(0) } } }", ["R"]),
    ("public field of an argument", "pub struct R { pub base: u64 }\npub fn f(r: &R) -> u8 { unsafe { *(r.base as *const u8) } }", ["R"]),
    ("public tuple field", "pub struct R(pub usize);\nimpl R { pub fn f(&self) -> u8 { unsafe { *(self.0 as *const u8) } } }", ["R"]),
    ("public field followed by unsafe fn only", "pub struct R { pub p: *mut u8 }\nimpl R { pub unsafe fn f(&self) { unsafe { self.p.write(0) } } }", []),
    ("public field not an address", "pub struct R { pub n: usize, p: *mut u8 }\nimpl R { pub fn f(&self) { unsafe { self.p.add(self.n).write(0) } } }", []),
)


def self_test():
    fails = []

    def eq(name, got, want):
        if got != want:
            fails.append(f"{name}: got {got!r}, want {want!r}")

    for name, src, want in SAMPLES:
        parsed = parse(src)
        fns, held, _ = hits(parsed, parsed[3], lambda _: None)
        eq(name, sorted([f.label for f in fns] + sorted(held)), sorted(want))

    put = unsafe_budget._put
    reason = "checked against the frame table of the allocator"
    with tempfile.TemporaryDirectory() as root:
        os.makedirs(os.path.join(root, area_tables.AREAS))
        put(root, maintainers_lint.TABLE, "**\tother\na/**\tka\n")
        put(root, "a/Cargo.toml", "")
        put(root, "a/src/lib.rs", "pub fn f(p: *const u8) -> u8 { unsafe { *p } }\n#[cfg(test)]\nmod t;\n")
        put(root, "a/src/t.rs", "pub fn t(p: *const u8) -> u8 { unsafe { *p } }\n")
        put(root, "a/src/word.rs", "pub fn word(a: usize) -> u32 {\n    unsafe { *(a as *const u32) }\n}\n")
        put(root, "a/src/ring.rs", "pub struct Ring {\n    pub base: usize,\n}\n\nimpl Ring {\n"
                                   "    pub fn head(&self) -> u32 { super::word::word(self.base) }\n}\n")
        put(root, "a/tests/it.rs", "pub fn t(p: *const u8) -> u8 { unsafe { *p } }\n")
        put(root, "b/Cargo.toml", "")
        for isa, body in (("x", "unsafe { *p }"), ("y", "0")):
            put(root, f"b/src/{isa}/hook.rs", f"pub fn hook(p: *const u8) -> u8 {{ {body} }}\nfn k(q: *const u8) {{ unsafe {{ go() }} }}\n")
            put(root, f"b/src/{isa}/entry.rs", "impl Entry for E { fn at(&self, p: *const u8) -> u8 { crate::hook::hook(p) } }\n")
        subprocess.run(["git", "-C", root, "init", "-q"], check=True)
        subprocess.run(["git", "-C", root, "add", "-A"], check=True)

        def run(*argv):
            old = sys.argv, sys.stdout
            sys.argv, sys.stdout = ["unsafe_address.py"] + list(argv), open(os.devnull, "w")
            try:
                return main(root)
            finally:
                sys.stdout.close()
                sys.argv, sys.stdout = old

        def excuse(*rows):
            put(root, "tools/lint/areas/ka/unsafe_address_ok.tsv", "".join("\t".join(r) + "\n" for r in rows))

        eq("scan", scan(root), {
            "a/src/lib.rs": [("fns", "f", 1)], "a/src/ring.rs": [("structs", "Ring", 1)], "a/src/word.rs": [("fns", "word", 1)],
            "b/src/x/entry.rs": [("fns", "E::at", 1)], "b/src/x/hook.rs": [("fns", "hook", 1)]})
        eq("missing table fails", run(), 1)
        eq("first update", run("--update"), 0)
        eq("rows sit in the owner's area", [p.parent.name for p in area_tables.shards(os.path.join(root, BASELINE))], ["ka", "other"])
        eq("equal passes", run(), 0)
        put(root, "a/src/lib.rs", "pub fn f(p: *const u8) -> u8 { unsafe { *p } }\npub fn g(p: *const u8) -> u8 { unsafe { *p } }\n"
                                  "#[cfg(test)]\nmod t;\n")
        eq("growth fails", run(), 1)
        eq("update refuses growth", run("--update"), 1)
        eq("refused update leaves the row", read_tables(root)[0]["a/src/lib.rs"], (1, 0))
        excuse(("a/src/lib.rs", "g", reason))
        eq("a reason passes", run(), 0)
        excuse(("a/src/lib.rs", "g", reason), ("a/src/lib.rs", "h", reason))
        eq("a reason for nothing fails", run(), 1)
        for bad in (("a/src/lib.rs", "g"), ("a/src/lib.rs", "g", ""), ("a/src/lib.rs", "g", "safe")):
            excuse(bad)
            try:
                run()
                fails.append(f"a row with no reason accepted: {bad!r}")
            except SystemExit:
                pass
        excuse(("b/src/x/hook.rs", "hook", reason))
        eq("a reason in another area fails", bool(read_tables(root)[2]), True)
        os.remove(os.path.join(root, "tools/lint/areas/ka/unsafe_address_ok.tsv"))
        put(root, "a/src/lib.rs", "pub unsafe fn f(p: *const u8) -> u8 { unsafe { *p } }\n#[cfg(test)]\nmod t;\n")
        eq("a shrink is stale", run(), 1)
        eq("update lowers", run("--update"), 0)
        eq("the row is gone", "a/src/lib.rs" in read_tables(root)[0], False)
        eq("lowered passes", run(), 0)
        put(root, "a/src/new.rs", "pub fn n(a: u64) { unsafe { *(a as *mut u8) = 0 } }\n")
        subprocess.run(["git", "-C", root, "add", "-A"], check=True)
        eq("a new file starts at 0", run(), 1)
        for bad in ("a/src/word.rs\tx\t0\n", "a/src/word.rs\t0\t0\n", "a/src/word.rs\t1\n"):
            put(root, "tools/lint/areas/ka/unsafe_address.tsv", bad)
            try:
                read_tables(root)
                fails.append(f"malformed row accepted: {bad!r}")
            except SystemExit:
                pass
    if fails:
        print("unsafe_address self-test FAILED:\n  " + "\n  ".join(fails))
        return 1
    print("unsafe_address self-test ok")
    return 0


def main(root=ROOT):
    args = sys.argv[1:]
    if args == ["--self-test"]:
        return self_test()
    if args == ["--update"]:
        return update(root)
    if args == ["--report"]:
        return report(root)
    if args:
        print(__doc__)
        return 2
    return check(root)


if __name__ == "__main__":
    sys.exit(main())
