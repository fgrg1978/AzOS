# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Which check covers which case of an item, read from the tests and the gate rows.

A ring-3 check is linked by its data flow: the call whose result the assertion compares gives
the item, and the status it compares with gives the case. What data flow cannot say (a race, a
death, a service's row) is a mark, one comment line above the check, its function or the row:

    // covers: SYS_CAP_REVOKE race           # covers: svc:logd death

Over a row a loop prints several times, a word in brackets says which: `red (lent-canary)`.
A mark is believed only when the code under it reaches what it names (see Evidence.mark).
"""
import collections
import glob
import os
import re
import shlex
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "."))
import azos_tools  # noqa: E402
import codestrip  # noqa: E402
import covitems  # noqa: E402

Hit = collections.namedtuple("Hit", "item case level isa check")
PROGRAMS = ("ntest", "abitest", "captest", "ipctest", "stress", "mempress", "sdktest", "accel", "syscall_test")
CHECK_CALL = re.compile(r'\b(check|report|expect_\w+)\(\s*b?"')
LIBRARY = ("crates/core/libsys/src", "crates/core/rt-core/src")
MARK = re.compile(r"^\s*(?://|#)\s*covers:\s*(.+?)\s*$")
FN = re.compile(r"\bfn\s+(\w+)")
CALL = re.compile(r"(?<![\w.:])((?:\w+::)*)([a-z_]\w*)(?:::<[^;(){}]*?>)?\s*\(")
METHOD = re.compile(r"\.([a-z_]\w*)(?:::<[^;(){}]*?>)?\s*\(")
BIND = r"(?:let\s+(?:mut\s+)?|(?:if|while)\s+let\s+|\bmatch\s+)"
IDENT = re.compile(r"\b([a-z_]\w*)\b(?!\s*(?:::|\())")
WORDS = {"let", "mut", "ref", "if", "else", "match", "return", "as", "in", "for", "while", "loop", "move", "true", "false",
         "self", "sys", "u64", "u32", "u8", "usize", "isize", "i32", "i64", "unsafe", "t", "env", "crate", "e", "c", "i"}
# Method names the standard library also has: never read as a call of the system library.
STD = {"map", "map_err", "map_or", "map_or_else", "and_then", "ok", "err", "is_ok", "is_err", "unwrap", "unwrap_or", "len",
       "load", "store", "swap", "take", "next", "get", "iter", "read", "write", "close", "wait", "wake", "call", "send", "recv",
       "raw", "name", "code", "word", "bits", "new", "from", "into", "clone", "drop", "push", "pop", "min", "max", "bind", "lock"}
# What a test's own helper waits, reads the clock, carries an entry or bails out with is not what its caller checks.
WAITS = {"SYS_FUTEX_WAIT", "SYS_FUTEX_WAKE", "SYS_SLEEP_UNTIL", "SYS_YIELD", "DOMAIN_UPTIME", "SYS_RING_SETUP", "SYS_RING_ENTER",
         "SYS_EXIT", "SYS_THREAD_EXIT"}
FINDS = {"SYS_CAP_INFO", "CAP_INFO_LOOKUP", "CAP_INFO_ENDPOINT", "CAP_INFO_LAUNCH", "CAP_INFO_SWAP"}
RACES = re.compile(r"\b(thread::create(?:_with_tls)?|thread_create|thread|start_thread|start|spawn\w*|crowd|fork)\s*\(")
DIES = re.compile(r"\b(stop|end|exit|thread_exit|kill\w*|reap\w*|crowd|spawn\w*|start_server|start_child)\s*\(")
# Typed errors whose variant is not spelled like the status it carries.
ALIAS = {"WrongKind": "CapKind", "Stale": "CapStale", "MissingPerms": "CapPerms", "OverQuota": "Quota", "NotHolder": "NotOwner"}
REFUSES = re.compile(r"\b(refus\w*|denied|cannot|not granted|ungranted|forged|EPERM|no longer)\b|-> ?-?E?[A-Z]")
ARCH = {"riscv64": "rv", "aarch64": "arm", "x86_64": "x86"}
NOT_BOOTED = re.compile(r"^(host|opt_host|opt_canary|mutant|zpool_host|domain_host|subdir_host|tools_test|kernel_lto|user_lto)")


def mask(text):
    """`text` with the inside of strings and chars blanked, so braces and words in them do not count."""
    return re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.[^\']*|[^\'\\\n])\'',
                  lambda m: m[0][0] + re.sub(r"[^\n]", " ", m[0][1:-1]) + m[0][-1], text, flags=re.S)


def close_of(masked, at, pair="{}"):
    """The index after the bracket that closes the one at `at`."""
    depth = 0
    for m in re.compile("[" + re.escape(pair) + "]").finditer(masked, at):
        depth += 1 if m[0] == pair[0] else -1
        if depth == 0:
            return m.end()
    return len(masked)


def value_end(masked, bound):
    """Where the value a `let`, an assignment or an `if let` binds ends."""
    at, depth, block = bound.end(), 0, bool(re.match(r"(if|while|match)\b", bound[0]))
    while at < len(masked):
        c = masked[at]
        if depth == 0 and (c == ";" or (block and c == "{")):
            break
        depth += {"(": 1, "[": 1, "{": 1, ")": -1, "]": -1, "}": -1}.get(c, 0)
        at += 1
    return at


class Fn:
    __slots__ = ("name", "file", "mod", "start", "body", "masked", "line", "head", "cfg")

    def __init__(self, name, file, start, body, masked, line, head):
        self.name, self.file, self.start, self.body, self.masked, self.line, self.head = name, file, start, body, masked, line, head
        self.mod = os.path.basename(file)[:-3]
        if self.mod in ("mod", "lib", "main"):
            self.mod = ""


def functions(rel, src):
    """Every function of a Rust file, comments gone and line numbers kept."""
    if "fn " not in src:
        return []
    text = codestrip.strip_c(src)
    masked, out = mask(text), []
    for m in FN.finditer(masked):
        # The first brace or semicolon outside `[u8; 16]`.
        at, depth = m.end(), 0
        while at < len(masked) and (depth or masked[at] not in "{;"):
            depth += {"[": 1, "]": -1}.get(masked[at], 0)
            at += 1
        if at >= len(masked) or masked[at] == ";":
            continue
        end = close_of(masked, at)
        head = text[max(0, text.rfind("\n\n", 0, m.start())):m.start()][-600:]
        head = head[max(head.rfind("}\n"), head.rfind(";\n")) + 1:]
        out.append(Fn(m[1], rel, at, text[at:end], masked[at:end], text.count("\n", 0, m.start()) + 1, head))
    return out


class Library:
    """The system library's functions and the calls each one ends in."""

    def __init__(self, root, native):
        self.tokens = {i.id for i in native if re.fullmatch(r"[A-Z][A-Z0-9_]+", i.id)}
        self.token_re = re.compile(r"\b(" + "|".join(sorted(self.tokens, key=len, reverse=True)) + r")\b") if self.tokens else None
        self.methods = collections.defaultdict(set)
        for i in native:
            if re.fullmatch(r"[A-Z]\w*\.\w+", i.id):
                self.methods[i.id.split(".")[0]].add(i.id.split(".")[1])
        self.by_name, self.by_path = collections.defaultdict(list), {}
        for p in sorted(sum((glob.glob(os.path.join(root, d, "*.rs")) for d in LIBRARY), [])):
            # The 32-bit twins keep the names of the calls they replace.
            if p.endswith("rv32.rs"):
                continue
            for f in functions(os.path.relpath(p, root), covitems.read(root, os.path.relpath(p, root))):
                self.by_name[f.name].append(f)
                self.by_path[f.mod, f.name] = f
        self.subs = {i.id for i in native if i.note}
        self.numbers = {v.split("=")[-1]: k[6:] for k, v in covitems.snapshot(root).get("syscall", {}).items() if k.startswith("const SYS_")}
        self.memo = {}

    def lands(self, fn):
        """What calling `fn` ends in. A sub-operation counts at the first function that names it, and only while
        few are named: the common entry further down names them all."""
        return (self.reach(fn) - self.subs) | self.nearest(fn, 0)

    def nearest(self, fn, depth):
        own = self.direct(fn.body) & self.subs
        if not own and depth < 3:
            for callee in self.callees(fn):
                own |= self.nearest(callee, depth + 1)
        return own if len(own) < 4 else set()

    def callees(self, fn):
        for path, name in CALL.findall(fn.masked):
            callee = self.by_path.get((fn.mod, name)) if not path else None
            callee = callee or (self.resolve(path, name) if path or name not in STD else None)
            if callee and callee is not fn:
                yield callee

    def direct(self, text):
        out = set(self.token_re.findall(text)) if self.token_re else set()
        # A raw trap names its call by number: `issue_nr4(5, ...)`.
        out |= {self.numbers.get(n, "") for n in re.findall(r"\b(?:issue|syscall)\w*\(\s*(\d+)\s*,", text)} & self.tokens
        for iface in re.findall(r"\b(\w+)Client\b", text):
            for m in self.methods.get(iface, ()):
                if re.search(r"\.%s\s*\(" % m, text):
                    out.add(f"{iface}.{m}")
        return out

    def resolve(self, path, name):
        parts = [p for p in path.split("::") if p and p not in ("sys", "azos_libsys", "crate", "self", "super")]
        if parts:
            return self.by_path.get((parts[-1], name)) if (parts[-1], name) in self.by_path else None
        if ("", name) in self.by_path:
            return self.by_path["", name]
        cands = self.by_name.get(name, [])
        return cands[0] if len(cands) == 1 else None

    def reach(self, fn):
        key = fn.file, fn.start
        if key not in self.memo:
            self.memo[key] = set()
            out = self.direct(fn.body)
            for callee in self.callees(fn):
                out |= self.reach(callee)
            self.memo[key] = out
        return self.memo[key]

    def called(self, text, local=(), imports=None):
        """The native items a piece of code calls, itself or through the library. `imports`: the names its file
        takes in with `use`; None when any name of the library may be meant."""
        out = self.direct(text)
        for path, name in CALL.findall(mask(text)):
            if path or (name not in local and (imports is None or name in imports)):
                f = self.resolve(path, name)
                if f:
                    out |= self.lands(f)
        for name in METHOD.findall(mask(text)):
            cands = self.by_name.get(name, []) if name not in STD else []
            if len(cands) == 1:
                out |= self.lands(cands[0])
        return out


class Program:
    """One ring-3 test program: its functions, its checks and what each check asserts."""

    def __init__(self, root, name, lib, statuses, words):
        self.name, self.lib, self.statuses, self.words, self.imports = name, lib, statuses, dict(words), {}
        self.fns, self.marks, self.consts, self.entries = [], [], {}, {}
        for p in sorted(glob.glob(os.path.join(root, "userspace/tests", name, "src/**/*.rs"), recursive=True)):
            rel = os.path.relpath(p, root)
            src = covitems.read(root, rel)
            self.fns += functions(rel, src)
            self.words.update(re.findall(r"const ([A-Z]\w+): \w+ = -?\(?(?:\w+::)*Status::([A-Z]\w+)", src))
            self.consts.update(re.findall(r"\b(?:const|static) ([A-Z]\w+): \[&\[u8\];[^=]*=\s*(\[.*?\]);", src, re.S))
            self.entries.update(re.findall(r"\bconst ([A-Z]\w+): \[fn\(\);[^=]*=\s*(\[.*?\]);", src, re.S))
            self.imports[rel] = set(re.findall(r"\w+", " ".join(re.findall(r"^\s*(?:pub )?use ([^;]+);", src, re.M))))
            self.marks += [(rel, no, m[1]) for no, l in enumerate(src.splitlines(), 1) if (m := MARK.match(l))]
        self.local = collections.defaultdict(list)
        for f in self.fns:
            self.local[f.name].append(f)
        self.memo = {}

    def called(self, fn, text):
        ops = self.lib.called(text, self.local, self.imports[fn.file])
        # A client by name, or a closure that makes one: `let ask = || BlockClient::new(..)`, `ask().used(0)`.
        for var, made, iface in re.findall(r"let (?:mut )?(\w+) = (\|\| )?(?:\w+::)*(\w+)Client::new", fn.masked):
            use = r"\b%s%s\.(\w+)\(" % (var, r"\(\)" if made else "")
            ops |= {f"{iface}.{m}" for m in re.findall(use, mask(text)) if m in self.lib.methods.get(iface, ())}
        return ops

    @staticmethod
    def subject(ops):
        """Without what only carries the operation, or finds the handle for it: the check is not about that."""
        for minor in ({"SYS_INVOKE"}, FINDS):
            if ops - minor:
                ops = ops - minor
        return ops

    def reach(self, fn, seen=None):
        """Every native item the function gets to, through this program and the library."""
        seen = set() if seen is None else seen
        if (fn.file, fn.start) in seen:
            return set()
        seen.add((fn.file, fn.start))
        out = self.lib.called(fn.body, self.local, self.imports[fn.file])
        for _, name in CALL.findall(fn.masked):
            for g in self.local.get(name, ()):
                out |= self.reach(g, seen)
        # Children picked by index from a constant list of functions.
        for name in set(re.findall(r"\b[A-Z][A-Z0-9_]+\b", fn.masked)) & set(self.entries):
            for entry in re.findall(r"\w+", self.entries[name]):
                for g in self.local.get(entry, ()):
                    out |= self.reach(g, seen)
        # A thread entry or a child's mode is named, not called.
        for name in set(re.findall(r"\b[a-z_]\w*\b", fn.masked)) & set(self.local):
            if re.search(r"[(,]\s*%s\s*[,)]" % name, fn.masked):
                for g in self.local[name]:
                    out |= self.reach(g, seen)
        return out

    def scope(self, fn):
        """The function, and the ones that run when it starts this program again in a mode: `b"rt" => rt_child()`."""
        out = [fn]
        for mode in re.findall(r'b"(\w+)"', fn.body):
            for host in self.fns:
                for arm in re.finditer(r'b"%s"\s*=>([^\n]*)' % mode, host.body):
                    out += [g for _, name in CALL.findall(arm[1]) for g in self.local.get(name, ())]
        return out

    def around(self, fn):
        """The code of the function's scope and of the local functions it calls or hands over."""
        fns = self.scope(fn)
        near = {n for f in fns for n in re.findall(r"\b[a-z_]\w*\b", f.masked)} & set(self.local)
        return "\n".join(f.body for f in fns + [g for n in sorted(near) for g in self.local[n]])

    def labels(self, fn):
        """The check names a function writes, itself or through a constant list."""
        text = fn.body + "".join(self.consts.get(n, "") for n in set(re.findall(r"\b[A-Z][A-Z0-9_]+\b", fn.masked)))
        return [s for s in re.findall(r'b"((?:\\.|[^"\\])*)"', text) if len(s) > 11]

    def said(self, text):
        """The statuses an assertion compares with."""
        out = set()
        for m in re.finditer(r"(!=\s*)?(?:(?:\w+\()?\s*(?:Err\()?\b(?:sys::)?(?:\w*Status|\w+Error)::([A-Z][a-z]\w*)|\b([A-Z][A-Z_]{2,})\b)", text):
            name = ALIAS.get(m[2], m[2]) or self.words.get(m[3] or "", "")
            if name in self.statuses and not m[1]:
                out.add(name)
        return out

    def asserted(self, fn, at, args):
        """(items, statuses) of the assertion whose arguments are `args`, by the nearest call that feeds it."""
        text, seen, said = args, set(), self.said(args)
        before = fn.masked[:at]
        for _ in range(5):
            ops, more = self.called(fn, text), []
            for _, name in CALL.findall(mask(text)):
                for g in self.local.get(name, ()):
                    ops |= self.called(g, g.body) - WAITS
                    said |= self.said(g.body) if len(g.body) < 400 else set()
            if ops:
                return self.subject(ops), said
            for name in IDENT.findall(mask(text)):
                if name in WORDS or name in seen:
                    continue
                seen.add(name)
                last = None
                for last in re.finditer(BIND + r"[^=;{}]*\b%s\b[^=;{}]*=(?!=)|(?<![\w.])%s\s*=(?!=)" % (name, name), before):
                    pass
                arm = None
                if last is None:
                    for arm in re.finditer(r"\bmatch\s+([^{}]*)\{(?=[^{}]*(?:\{[^{}]*\}[^{}]*)*\b\w+\([^()]*\b%s\b)" % name, before):
                        pass
                if last:
                    more.append(fn.body[last.end():value_end(before, last)])
                elif arm:
                    more.append(arm[1])
            if not more:
                break
            text = "\n".join(more)
            # A comparison made earlier, or a name for the status itself: `let refused = -(Status::CapPerms as isize)`.
            said |= set().union(*(self.said(m) for m in more if re.search(r"==|matches!", m) or not CALL.search(mask(m))))
        return set(), said

    def checks(self):
        """(function, line, label, items, statuses, refuses) of every check with a literal name."""
        for fn in self.fns:
            for m in CHECK_CALL.finditer(fn.body):
                if fn.masked[m.start()] == " ":
                    continue
                opening = fn.body.index("(", m.start())
                args = fn.body[opening + 1:close_of(fn.masked, opening, "()") - 1]
                label = re.match(r'\s*b?"((?:\\.|[^"\\])*)"', args)
                name = re.sub(r"\\\n\s*", "", label[1])
                rest = args[label.end():].lstrip(", \n")
                line = fn.line + fn.body.count("\n", 0, m.start())
                # `false`: the branch where the call before failed. `FAIL`: what a phase prints as it stops.
                if re.match(r"false\b", rest) or name.startswith("FAIL"):
                    continue
                items, said = self.asserted(fn, m.start(), rest)
                wants_code = m[1] == "expect_errno" and not re.search(r",\s*\d+\s*$", rest)
                refuses = bool(said) or wants_code or m[1] == "expect_err" or bool(REFUSES.search(name))
                yield fn, line, name, items, said, refuses


def isas_of(fn):
    m = set(re.findall(r'target_arch\s*=\s*"(\w+)"', fn.head[fn.head.rfind("#[cfg("):] if "#[cfg(" in fn.head else ""))
    return {ARCH[a] for a in m if a in ARCH} if m and "not(" not in fn.head else set(covitems.ISAS)


def shell_words(lines, first):
    """The words of the gate command that starts at line `first`, strings and a list `name=(...)` kept whole across lines."""
    text = "\n".join(lines[first:first + 90])
    q, i, listed = "", 0, bool(re.match(r"\s*(?:local )?\w+=\(", text))
    while i < len(text):
        c = text[i]
        if q:
            if c == "\\" and q == '"':
                i += 1
            elif c == q:
                q = ""
        elif c in "\"'":
            q = c
        elif c == "\\":
            i += 1
        elif c == ")" and listed:
            listed = False
        elif c == "\n" and not listed:
            break
        i += 1
    try:
        return shlex.split(text[:i].replace("\\\n", " "), comments=True)
    except ValueError:
        return []


def typed(script):
    """(command, the other words of its stage) of every command a shell script types, in order."""
    out = []
    for part in re.split(r"[\n|;&]+", script):
        # `!` types without waiting for the prompt, `#` and `^` talk to the harness.
        words = [w for w in part.lstrip("!").split() if not re.fullmatch(r"[A-Z_]+=.*", w)]
        if words and re.fullmatch(r"[\w./-]*[a-zA-Z][\w-]*(\.ELF)?", words[0]):
            out.append((re.sub(r"\.elf$", "", words[0].rsplit("/", 1)[-1].lower()), [w.strip("<>\"'") for w in words[1:]]))
    return out


def complains(answer, cmd, words):
    """Is `answer` a complaint about this use of `cmd`? The shell names the command, or the file the command was given."""
    if re.match(r"(sh: )?%s: " % re.escape(cmd), answer):
        return True
    m = re.match(r"sh: (\S+): ", answer)
    return bool(m) and any(w and (m[1] == w or m[1].endswith("/" + w)) for w in words)


def code_of(body):
    """A row's function without its comments: what it says of an option there tests nothing."""
    return codestrip.strip("row.sh", body)


def option_names(symbols):
    """A reader of names: the options whose whole name, as words, a test's or a row's name says."""
    words = {tuple(s[7:].lower().split("_")): s for s in symbols}
    longest = max(map(len, words), default=0)

    def said(name):
        w = re.findall(r"[a-z0-9]+", name.lower())
        return {words[k] for n in range(1, longest + 1) for i in range(len(w) - n + 1) if (k := tuple(w[i:i + n])) in words}
    return said


class Evidence:
    def __init__(self, root, items, tags, rows, isa_of, gate_lines):
        self.root, self.items, self.tags = root, {i.key: i for i in items}, tags
        self.hits, self.findings = collections.defaultdict(set), []
        self.scanned, self.tests = collections.Counter(), collections.defaultdict(set)
        symbols = [i.id for i in items if i.list == "kernel" and i.id.startswith("CONFIG_")]
        self.by_name, self.by_word = option_names(symbols), {s[7:]: s for s in symbols}
        self.by_word.update({tags[s[7:]]: s for s in symbols if s[7:] in tags})
        self.native = [i for i in items if i.list == "native"]
        snap = covitems.snapshot(root)
        self.statuses = {k.split("::")[1] for k in snap.get("errors", {}) if k.startswith("variant Status::")}
        self.words = {k[6:]: m[1] for s in ("libsys", "errors") for k, v in snap.get(s, {}).items()
                      if k.startswith("const ") and (m := re.search(r"Status::([A-Z]\w+)", v))}
        self.lib = Library(root, self.native)
        self.rows, self.isa_of, self.lines = rows, isa_of, gate_lines
        # The gate text holds the rows; what several of them type stands between their functions, in the row files.
        self.shared = [covitems.read(root, p).splitlines() for p in azos_tools.gate_sources(root)]
        self.fn_rows = collections.Counter(r["fn"] for r in rows)
        self.texts = [" ".join([r["key"], r["env"], *r["args"]]) for r in rows]

    def add(self, lst, ident, case, level, check, isa=""):
        if (lst, ident) in self.items:
            self.hits[lst, ident].add(Hit((lst, ident), case, level, isa, check))

    @staticmethod
    def is_canary(row, text):
        return bool(re.search(r"canary|(?<!\w)FAIL(?!\w)", text)) or "mutant" in row["fn"]

    def booted(self, program):
        """The ISAs a row boots the whole program on."""
        up, out = program.upper(), set()
        for r, text in zip(self.rows, self.texts):
            if NOT_BOOTED.match(r["fn"]) or self.is_canary(r, text):
                continue
            if re.search(r"\b%s\b" % program, r["key"]) or re.search(r"\b%s\\*\] (ALL PASSED|done)" % up, text):
                out.add(self.isa_of(r))
        return out

    def error_case(self, status):
        return "right" if status in covitems.REFUSED_RIGHT else "exhaust" if status in covitems.EXHAUSTED else "err:" + status

    def ring3(self):
        canaries = [(r["key"], t + " " + self.own_branch(r)) for r, t in zip(self.rows, self.texts)
                    if self.is_canary(r, t) and not NOT_BOOTED.match(r["fn"])]
        for prog in PROGRAMS:
            p = Program(self.root, prog, self.lib, self.statuses, self.words)
            isas, marked = self.booted(prog), {(f, n): t for f, n, t in p.marks}
            for fn, line, name, ops, said, refuses in p.checks():
                self.scanned["ring-3 checks"] += 1
                where = f"{prog}: {name}"
                here = isas & isas_of(fn)
                red = [k for k, t in canaries if len(name) > 11 and name in t]
                for op in ops:
                    if not refuses:
                        for i in sorted(here):
                            self.add("native", op, "good", "ring3", where, i)
                    elif len({self.owner(o) for o in ops}) == 1:
                        for s in said:
                            self.add("native", op, self.error_case(s), "ring3", where, "")
                        self.add("native", op, "refused", "ring3", where, "")
                    for k in red:
                        self.add("native", op, "red", "ring3", f"{k} -> {name}", "")
                if not refuses and ops:
                    self.rights(fn, name, prog)
            for (rel, no), text in marked.items():
                self.program_mark(p, rel, no, text, isas, canaries)

    def owner(self, op):
        """The call a sub-operation belongs to."""
        return self.items["native", op].note or op

    def own_branch(self, row):
        """The part of a canary row's function that judges this row: all of it when every row of the function is a
        canary, else the `case` arm or the `if` its arguments choose."""
        if all(self.is_canary(r, t) for r, t in zip(self.rows, self.texts) if r["fn"] == row["fn"]):
            return row["body"]
        out = []
        for a in {a for a in row["args"] if re.fullmatch(r"[\w-]{3,}", a)}:
            out += re.findall(r"(?ms)^\s*(?:[\w|-]*\|)?%s(?:\|[\w|-]*)?\)(.*?);;" % re.escape(a), row["body"])
            out += re.findall(r'(?s)= "?%s"? \](.*?)\b(?:fi|elif|else)\b' % re.escape(a), row["body"])
        return " ".join(out)

    def rights(self, fn, name, prog):
        for right in re.findall(r"CapPerms::(READ|WRITE|EXEC|DUP|TRANSFER|MAP)\b", fn.body):
            self.add("native", "CapPerms::" + right, "held", "ring3", f"{prog}: {name}", "")

    def bad_mark(self, where, why):
        self.findings.append(f"{where}: covers mark: {why}")

    def mark_parts(self, where, text):
        """[(list, item, case)] of a mark, or a finding for each part that names nothing."""
        ident, *cases = text.split()
        lists = [l for l in ("native", "user", "kernel") if (l, ident) in self.items]
        if not lists or not cases:
            self.bad_mark(where, f"`{text}` is not `ITEM CASE...` with an item of the table")
            return []
        out = []
        for case in cases:
            owner = [l for l in lists if any(n.split("@")[0] == case for n in self.items[l, ident].needs)]
            if owner:
                out += [(lst, ident, case) for lst in owner]
            else:
                self.bad_mark(where, f"{ident} needs no case `{case}`")
        return out

    def program_mark(self, p, rel, no, text, isas, canaries):
        where = f"{rel}:{no}"
        fns = [f for f in p.fns if f.file == rel]
        inside = [f for f in fns if f.line <= no <= f.line + f.body.count("\n")]
        fn = max(inside, key=lambda f: f.line) if inside else min((f for f in fns if f.line > no), key=lambda f: f.line, default=None)
        if fn is None:
            return self.bad_mark(where, "no function below it")
        reach, body = set().union(*(p.reach(f) for f in p.scope(fn))), p.around(fn)
        name = next((n for f, l, n, *_ in p.checks() if f is fn and l > no), fn.name) if inside else fn.name
        labels = [name] if inside else p.labels(fn)
        for lst, ident, case in self.mark_parts(where, text):
            base = self.items[lst, ident].note if ident not in reach else ident
            if lst != "native" or (base not in reach and not ident.startswith("CapPerms::")):
                self.bad_mark(where, f"`{fn.name}` never reaches {ident}")
            elif case == "race" and not RACES.search(body):
                self.bad_mark(where, f"`{fn.name}` starts nothing that could race {ident}")
            elif case == "death" and not DIES.search(body):
                self.bad_mark(where, f"`{fn.name}` ends nothing during {ident}")
            elif case.split(":")[0] in ("err", "right", "exhaust") and case not in map(self.error_case, p.said(body)):
                self.bad_mark(where, f"`{fn.name}` compares nothing with the status of `{case}`")
            elif case in ("red", "measure", "limit"):
                self.bad_mark(where, f"`{case}` is a gate row's to show, not a check's")
            else:
                for i in sorted(isas & isas_of(fn)) if case == "good" else [""]:
                    self.add(lst, ident, case, "ring3", f"{p.name}: {name}", i)
                for k, t in canaries:
                    if any(len(n) > 11 and n in t for n in labels):
                        self.add(lst, ident, "red", "ring3", f"{k} -> {name}", "")

    def kernel_tests(self):
        """Host suites and in-kernel tests: whole-body evidence, a level of its own."""
        option = re.compile(r"CONFIG_(\w+)|feature = \"([\w-]+)\"|azos_config::(?:\w+::)?([A-Z]\w+)")
        nev = {i.id.split(":")[1] for i in self.items.values() if i.id.startswith("neverallow:")}
        for level, tops in (("host", ("tests/host",)), ("ktest", ("kernel/src",))):
            for top in tops:
                for p in sorted(glob.glob(os.path.join(self.root, top, "**/*.rs"), recursive=True)):
                    rel = os.path.relpath(p, self.root)
                    if "/target/" in rel:
                        continue
                    src = covitems.read(self.root, rel)
                    if not re.search(r"\bktest(_late)?!" if level == "ktest" else r"#\[test\]", src):
                        continue
                    lines = src.splitlines()
                    marks = {no: m[1] for no, l in enumerate(lines, 1) if (m := MARK.match(l))}
                    for fn in functions(rel, src):
                        if level == "host" and "#[test]" not in fn.head:
                            continue
                        self.scanned[level + " tests"] += 1
                        what = f"{rel}::{fn.name}"
                        ops = self.lib.direct(fn.body)
                        said = set(re.findall(r"\bStatus::([A-Z]\w+)", fn.body)) & self.statuses
                        for op in ops:
                            self.add("native", op, "good", level, what)
                            for s in said if len(ops) == 1 else ():
                                self.add("native", op, self.error_case(s), level, what)
                        for t in option.findall(fn.head + fn.body):
                            sym = self.by_word.get(t[0] or t[1] or t[2])
                            if sym:
                                self.add("kernel", sym, "test", level, what)
                                self.tests[fn.name].add(sym)
                        for sym in self.by_name(fn.name):
                            self.add("kernel", sym, "test", level, what)
                            self.tests[fn.name].add(sym)
                        for r in re.findall(r'"([a-z][\w-]+)"', fn.body):
                            if r in nev:
                                self.add("kernel", "neverallow:" + r, "test", level, what)
                                self.tests[fn.name].add("neverallow:" + r)
                        top = fn.line - fn.head.count("\n") - 3
                        while top > 0 and lines[top - 1].lstrip().startswith(("//", "#[")):
                            top -= 1
                        for no in [n for n in marks if top < n < fn.line]:
                            for lst, ident, case in self.mark_parts(f"{rel}:{no}", marks.pop(no)):
                                self.kernel_mark(f"{rel}:{no}", lst, ident, case, level, what, fn, src)
                    for no in marks:
                        self.bad_mark(f"{rel}:{no}", "not above a test")

    def kernel_mark(self, where, lst, ident, case, level, what, fn, src):
        words = {ident, ident.split(":")[-1], ident.replace("CONFIG_", ""), self.tags.get(ident.replace("CONFIG_", ""), ident)}
        if lst != "kernel" or case != "test":
            self.bad_mark(where, "a host or kernel test shows only the `test` case of a kernel item")
        elif not any(w in src for w in words) and "// covers: " + ident not in src:
            self.bad_mark(where, f"the file never names {ident}")
        else:
            self.add(lst, ident, case, level, what)
            self.tests[fn.name].add(ident)

    def ledgers(self):
        """Invariants and safety requirements: their own traces already tie a test to each."""
        import safety_core_trace
        for (lst, ident), i in self.items.items():
            if ident.startswith("INV-"):
                for t in i.note.split():
                    self.add(lst, ident, "test", "host", t)
                    self.tests[t].add(ident)
        for ident, tests in safety_core_trace.trace(self.root)[2].items():
            for rel, name in tests:
                self.add("kernel", ident, "test", "ktest" if rel.startswith("kernel/") else "host", f"{rel}::{name}")
                self.tests[name].add(ident)

    def gate_rows(self):
        """Boot rows: shell scripts, options a row selects, services it names, canaries and marks."""
        svc = {i.id[4:]: re.compile(r"\b(%s)\b" % "|".join([re.escape(i.id[4:]), *map(re.escape, i.note.split())]))
               for i in self.items.values() if i.id.startswith("svc:")}
        options = re.compile(r"CONFIG_(\w+)=[yn]|(?<![\w-])([a-z][a-z0-9]*(?:-[a-z0-9]+)*)(?![\w-])")
        for r, text in zip(self.rows, self.texts):
            canary = self.is_canary(r, text)
            level = "host" if NOT_BOOTED.match(r["fn"]) else "ktest" if "ktest" in r["fn"] else "boot"
            isa = self.isa_of(r)
            self.scanned["gate rows"] += 1
            if r["fn"] in ("ushell_row", "port_shell_row"):
                text += " " + self.shell_row(r, isa)
            feats = " ".join([r["env"], *r["args"][1:4]]).replace(",", " ")
            named = {self.by_word.get(m[1] or m[2]) for m in options.finditer(feats)} | self.by_name(r["key"])
            for sym in named - {None}:
                self.add("kernel", sym, "red" if canary else "test", level, r["key"])
                if level == "boot":
                    self.add("user", sym, "red" if canary else "boot", "boot", r["key"])
            if canary:
                for ident in set().union(*(self.tests.get(w, ()) for a in r["args"] for w in re.findall(r"\w+", a))):
                    self.add("kernel", ident, "red", level, r["key"])
            if level != "boot":
                continue
            own = r["body"] if self.fn_rows[r["fn"]] <= 12 else ""
            for s, rx in svc.items():
                # A canary shows a service only when the row itself, not its helper, names it.
                if rx.search(text) or (not canary and rx.search(own)):
                    if canary:
                        self.add("user", "svc:" + s, "red", "boot", r["key"])
                    else:
                        self.add("user", "svc:" + s, "good", "boot", r["key"], isa)
        self.row_marks()

    def built_with(self, r):
        """The options the row's own function turns on, `CONFIG_X_$1=y` read with the row's arguments: what a mark on the row may name."""
        if self.fn_rows[r["fn"]] > 12:
            return set()
        code = code_of(r["body"])
        names = {m[1] + end for m in re.finditer(r"CONFIG_(\w+?)(\$\{?\w+\}?)?=y", code) for end in (r["args"] if m[2] else [""])}
        return {self.by_word.get(n) for n in names}

    def shell_row(self, r, isa):
        words = shell_words(self.lines, r["line"] - 1)
        at = next((k for k, w in enumerate(words) if w in ("PASS", "FAIL")), None)
        if at is None or at + 3 > len(words):
            return ""
        script, answers = self.shell_script(r), [a for w in words[at + 3:] for a in self.listed(w, r["line"])]
        asked = collections.defaultdict(list)
        for cmd, given in typed(script):
            asked[cmd].append(given)
        for cmd, uses in asked.items():
            if words[at] == "FAIL":
                self.add("user", "cmd:" + cmd, "red", "boot", r["key"])
                continue
            # Asked once and answered with its complaint: that is the wrong use, and no sign that it works.
            wrong = any(complains(a, cmd, given) for a in answers for given in uses)
            if wrong:
                self.add("user", "cmd:" + cmd, "bad", "boot", r["key"])
            if not wrong or len(uses) > 1:
                self.add("user", "cmd:" + cmd, "good", "boot", r["key"], isa)
        return " ".join([script, words[at + 2], *answers])

    def assigned(self, name, line):
        """The words of the assignment a row at `line` reads `$name` from: the last one above it, else the only one
        a row file makes outside its functions."""
        above = [n for n in range(line) if re.match(r"\s*(?:local )?%s=" % name, self.lines[n])]
        if above:
            return shell_words(self.lines, above[-1])
        outside = [(f, n) for f in self.shared for n, l in enumerate(f) if l.startswith(name + "=")]
        return shell_words(*outside[0]) if len(outside) == 1 else []

    def listed(self, word, line):
        """The answers a word of a row stands for: the list `"${name[@]}"` holds, or itself."""
        m = re.fullmatch(r"\$\{(\w+)\[@\]\}", word)
        words = self.assigned(m[1], line) if m else []
        if not words:
            return [word]
        words = [words[0].split("=", 1)[1].removeprefix("("), *words[1:]]
        return [w for w in [*words[:-1], words[-1].removesuffix(")")] if w]

    def shell_script(self, r):
        """What a shell row types, each line that is a variable read."""
        words = shell_words(self.lines, r["line"] - 1)
        at = next((k for k, w in enumerate(words) if w in ("PASS", "FAIL")), None)
        script = words[at + 1] if at is not None and at + 1 < len(words) else ""
        def value(m):
            words = self.assigned(m[1], r["line"])
            return words[-1].split("=", 1)[-1] if words else ""
        return re.sub(r"(?m)^\$\{?(\w+)\}?$", value, script)

    def row_marks(self):
        starts = collections.defaultdict(list)
        for r, text in zip(self.rows, self.texts):
            starts[r["line"]].append((r, text))
        for no, line in enumerate(self.lines, 1):
            m = MARK.match(line)
            if not m:
                continue
            below = next((starts[n] for n in range(no + 1, no + 40) if n in starts), None)
            where = f"gate row under `{line.strip()}`"
            mark, _, only = m[1].partition(" (")
            below = [(r, text) for r, text in below or () if only.rstrip(")") in text]
            if not below:
                self.bad_mark(where, "no row below it")
                continue
            for lst, ident, case in self.mark_parts(where, mark):
                names = [re.split(r"[:.]", ident.replace("CONFIG_", ""))[-1]]
                names += self.items[lst, ident].note.split() if ident.startswith("svc:") else []
                word = "|".join(map(re.escape, names))
                if ident.startswith("CONFIG_"):
                    word = r"(?<![A-Z0-9_])(?:CONFIG_)?%s(?![A-Z0-9_])" % word
                for r, text in below:
                    option = ident.startswith("CONFIG_")
                    text += " " + (code_of(r["body"]) if option else r["body"]) + " ".join(shell_words(self.lines, r["line"] - 1))
                    if r["fn"] == "ushell_row":
                        text += " " + self.shell_row(r, self.isa_of(r))
                    level = "host" if NOT_BOOTED.match(r["fn"]) else "ktest" if "ktest" in r["fn"] else "boot"
                    ring3 = any(h.check.startswith(p + ": ") for h in self.hits.get((lst, ident), ()) for p in PROGRAMS
                                if h.level == "ring3" and re.search(r"\b%s\b" % p, text, re.I))
                    if (not ring3 and not re.search(word, text, re.I) and self.tags.get(ident[7:], "\0") not in text
                            and ident not in self.built_with(r)):
                        self.bad_mark(where, f"the row `{r['key']}` never names {ident}")
                    elif case == "red" and not self.is_canary(r, text):
                        self.bad_mark(where, f"the row `{r['key']}` is no canary")
                    else:
                        self.add(lst, ident, case, level, r["key"], self.isa_of(r) if case == "good" else "")

    def mutants(self):
        for line in covitems.read(self.root, "tools/test/mutants.tsv").splitlines():
            f = line.split("\t")
            if line.startswith("#") or len(f) < 7:
                continue
            self.scanned["mutants"] += 1
            hit = self.tests.get(f[5].split("::")[-1], set())
            hit = hit | {self.by_word[w] for w in re.findall(r"CONFIG_(\w+)|feature = \"([\w-]+)\"", f[2] + f[3] + f[6])
                         for w in w if w in self.by_word}
            for ident in hit:
                self.add("kernel", ident, "red", "host", f"mutant {f[0]}")
            for op in self.lib.direct(f[2]):
                self.add("native", op, "red", "host", f"mutant {f[0]}")

    def benches(self):
        """A lane measures what it calls. No lane has a limit unless a row says so with a mark."""
        for p in sorted(glob.glob(os.path.join(self.root, "userspace/bench/*/src/*.rs"))):
            rel = os.path.relpath(p, self.root)
            if rel.endswith("abi_linux.rs"):
                continue
            for fn in functions(rel, covitems.read(self.root, rel)):
                self.scanned["bench functions"] += 1
                for op in self.lib.called(fn.body):
                    self.add("native", op, "measure", "ring3", f"{rel}::{fn.name}")

    def collect(self):
        self.ring3()
        self.kernel_tests()
        self.ledgers()
        self.gate_rows()
        self.mutants()
        self.benches()
        return self.hits
