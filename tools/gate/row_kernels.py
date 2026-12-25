# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Which ISA's kernel each gate row builds, read from the shell functions it runs.

A kernel compiles in the seccomp image table of its ISA, and a CI_TIER=rows run makes only the
tables its rows need: `tables`, the ISA each row declares (gate_rows.isa_of) and every kernel its
functions build. `undeclared` names the QEMU rows where the two disagree: the declared ISA also
decides the row's kernel flush, host tools and dependencies.

The reader follows the tests a row function makes on its ISA (`if [ "$isa" = rv ]`, `case`,
`[ ... ] && a || b`) and the ISA word a caller passes on. A build under any other condition counts.
"""
import re

ISAS = frozenset(("rv", "arm", "x86"))
WORDS = {"rv": "rv", "riscv64": "rv", "arm": "arm", "aarch64": "arm", "a64": "arm", "x86": "x86", "x86_64": "x86"}
WORD_RE = re.compile(r"(?<![\w-])(riscv64|rv|aarch64|arm|a64|x86_64|x86)(?![\w-])")
TEST = r'\[\s+"?\$\{?\w+\}?"?\s+(!?=)\s+"?(\w+)"?\s+\]'
BUILDS = (("rv", re.compile(r'(?<![\w"-])kbuild\s+["$\w]')), ("arm", re.compile(r"\ba64_kbuild(_out)?\s")),
          ("x86", re.compile(r"\bmake\s[^|;&]*(?<![\w-])x86_64(?![\w-])")))
CARGO_RE = re.compile(r'"?\$\{?CARGO\}?"?\s+(?:build|check)\b([^|;&]*)')
ONE_LINE_RE = re.compile(r"^\s*([A-Za-z_]\w*)\(\)\s*\{ (.*); \}\s*(?:#.*)?$", re.M)
# The crates that compile the table in, by the names a row gives cargo.
TABLE_CRATES = ("azos_kernel", "azos_caps", "azos_syscall")
# The gate's own machinery: it builds what a row asked for, never a kernel of its own choice.
DRIVER = frozenset(("kbuild", "a64_kbuild", "a64_kbuild_out", "printf", "ci_kflush", "par", "par_row", "ci_row",
                    "ci_row_begin", "ci_row_open", "build", "build_board", "bad", "ok", "skip_row"))


def statements(body):
    """The body's logical lines, one shell statement each: `if t; then a; else b; fi` is four."""
    out = []
    for line in body.replace("\\\n", " ").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        line = re.sub(r";;", "\n;;\n", line)
        line = re.sub(r"^(case\b.*?\bin)\s+(?=\S)", r"\1\n", line)
        line = re.sub(r"(?:;|(?<=\})|(?<=\n))\s*(then|else|elif|fi|do|done|esac)\b", r"\n\1", line)
        line = re.sub(r"(^|\n)(then|else|do)\s+(?=\S)", r"\1\2\n", line)
        out += [s.strip() for s in line.split("\n") if s.strip()]
    return out


def branches(cond):
    """(row ISAs of the true branch, of the false one) of an `if`'s condition."""
    m = re.match(r"\s*" + TEST + r"\s*(&&|$)", cond)
    if not m or m.group(2) not in WORDS:
        return ISAS, ISAS
    yes = frozenset((WORDS[m.group(2)],))
    yes = yes if m.group(1) == "=" else ISAS - yes
    return yes, (ISAS - yes if not m.group(3) else ISAS)


def left_guard(text):
    """The row ISAs that reach what follows `text` on its line: `[ "$isa" = arm ] && ... || `."""
    live = ISAS
    for m in re.finditer(TEST + r"\s*(&&|\|\|)", text):
        if m.group(2) not in WORDS:
            continue
        yes = frozenset((WORDS[m.group(2)],))
        yes = yes if m.group(1) == "=" else ISAS - yes
        other = "||" if m.group(3) == "&&" else "&&"
        taken = (m.group(3) == "&&") != (other in text[m.end():])
        live &= yes if taken else ISAS - yes
    return live


def cargo_isas(args):
    """The ISAs of a cargo call that compiles a table in: a target held in a variable is the row's own."""
    crate = re.search(r"(?:^|\s)-p\s+(\S+)", args)
    if crate and crate.group(1) not in TABLE_CRATES or not crate and "--select" not in args:
        return ()
    target = re.search(r"--target[ =](\S+)", args)
    if not target and not re.search(r"\s\$", re.sub(r"--[\w-]+[ =]\S+", "", args)):
        return ("rv",)
    named = target and next((i for w, i in WORDS.items() if target.group(1).strip('"').startswith(w)), None)
    return (named,) if named else tuple(sorted(ISAS))


def functions(text, fns):
    """`fns` (gate_rows.functions) and the functions written on one line, which it leaves out."""
    one = {m.group(1): (0, 0, "\n" + m.group(2)) for m in ONE_LINE_RE.finditer(text)}
    return {**one, **fns}


class Reader:
    def __init__(self, fns):
        self.fns, self.memo = fns, {}

    def builds(self, name, stack=()):
        """{(kernel ISA, the row ISAs that reach the build)} of one function and what it calls."""
        if name in self.memo or name in stack or name not in self.fns:
            return self.memo.get(name, set())
        out, chain = set(), []  # chain: [kind, row ISAs here, row ISAs left for the next branch]

        def live():
            here = ISAS
            for frame in chain:
                here &= frame[1]
            return here

        for s in statements(self.fns[name][2].partition("\n")[2]):
            word = s.split(None, 1)[0]
            top = chain[-1] if chain else None
            if word in ("else", ";;") and top and top[0] in ("if", "case"):
                top[1] = top[2]
                continue
            if word in ("fi", "esac", "done") and top:
                chain.pop()
                continue
            text = s
            if word == "elif" and top:
                top[1] = top[2]
            elif top and top[0] == "case":
                arm = re.match(r'\(?((?:"[^"]*"|[^\s()"])+(?:\s*\|\s*[^\s()]+)*)\)(.*)', s)
                if arm:
                    named = frozenset(WORDS[w] for w in WORD_RE.findall(arm.group(1)))
                    top[1] = named or top[2]
                    top[2] = top[2] - named
                    text = arm.group(2)
            self.scan(text, live(), name, stack, out)
            if word in ("if", "elif"):
                yes, no = branches(s[len(word):])
                if word == "if":
                    chain.append(["if", yes, no])
                elif top:
                    top[1], top[2] = top[2] & yes, top[2] & no
            elif word == "case" and s.endswith(" in"):
                chain.append(["case", ISAS, ISAS])
            elif word in ("for", "while", "until"):
                chain.append(["loop", ISAS, ISAS])
        out = {(k, on) for k, on in out if on}
        if not stack:
            self.memo[name] = out
        return out

    def scan(self, text, live, name, stack, out):
        for isa, pat in BUILDS:
            for m in pat.finditer(text):
                out.add((isa, live & left_guard(text[:m.start()])))
        for m in CARGO_RE.finditer(text):
            named = cargo_isas(m.group(1))
            here = live & left_guard(text[:m.start()])
            out |= {(isa, here if len(named) == 1 else here & {isa}) for isa in named}
        for m in re.finditer(r"(?<![\w$./\"'-])([A-Za-z_]\w+)(?![\w=(/.-])", text):
            callee = m.group(1)
            if callee not in self.fns or callee == name or callee in DRIVER:
                continue
            here = live & left_guard(text[:m.start()])
            passed = {WORDS[w] for w in WORD_RE.findall(re.split(r"[;|&]", text[m.end():])[0])}
            for isa, on in self.builds(callee, stack + (name,)):
                if len(passed) == 1:
                    out.add((isa, here if passed & on else frozenset()))
                else:
                    out.add((isa, here & on))

    def of_row(self, row, isa):
        """The kernel ISAs the row builds. The ISA word among its arguments picks the branches, else `isa`."""
        words = {WORDS[a] for a in row["args"] if a in WORDS}
        runs = words if len(words) == 1 else {isa}
        return {k for k, on in self.builds(row["fn"]) if on & runs}


def tables(keys, rows, fns, isa_of):
    """The ISAs whose image table a run of these rows needs. Host suites compile the riscv64 one in. A key
    no `par` call names (a lint, a build row, a row read from another's log) needs the ISA its label
    names, else either table the gate makes: with a wrong label its build fails, it reads no stale table."""
    reader, by, out = Reader(fns), {}, set()
    for r in rows:
        by.setdefault(r["key"], []).append(r)
    for key in keys:
        if key not in by:
            named = {WORDS[w] for w in WORD_RE.findall(key)}
            out |= named if len(named) == 1 else {"rv", "arm"}
        for r in by.get(key, ()):
            own = "rv" if "-h" in r["flags"] else isa_of(r)
            out |= {own} | reader.of_row(r, isa_of(r))
    return out


def undeclared(rows, fns, isa_of):
    """(key, declared ISA, other ISA) of every QEMU row that names or builds another ISA than its own."""
    reader, bad = Reader(fns), []
    for r in rows:
        if "-h" in r["flags"]:
            continue
        words = {WORDS[a] for a in r["args"] if a in WORDS}
        other = reader.of_row(r, isa_of(r)) | (words if len(words) == 1 else set())
        bad += [(r["key"], isa_of(r), k) for k in sorted(other - {isa_of(r)})]
    return bad
