#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Every call of a gate function passes the arguments that function reads.

The gate runs under `set -u`: a row function that reads `$3` of a call with two arguments does not fail its row, it ends
the shell the row runs in, and every row after it in that shell never runs. An argument counts as read when the body
names `$N` and never tests it (`${N:-}`, `${N:+}`, `$#`). A function that hands its own `"$@"` on needs what the function
it calls needs. Called by gate_rows.py --check and its self-test.

  row_args.py              exit 1 with every call that is short
  row_args.py --self-test"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

RESERVED = frozenset("if then elif else do while until ! { } time".split())
# Commands that run the function named after them.
PREFIXES = frozenset(("logged", "command", "exec"))
# Functions that stand in front of a program and take its arguments.
SHIMS = frozenset(("bash", "printf"))
ASSIGN = re.compile(r"[A-Za-z_]\w*(?:\[[^]]*\])?\+?=")
HEREDOC = re.compile(r"<<-?[ \t]*(['\"\\]?)([A-Za-z_]\w*)\1")
REDIRECT = re.compile(r"&>>?|[<>]&(?:-|\d+-?)|[<>]&|<<<|<>|>\||>>|[<>]")
PARAM = re.compile(r"\$(?:(\d)|\{(\d+)(:?[-+=?])?|(#|\{#\})|([@*])|\{([@*])(?::(\d+))?)")
DEFINE = re.compile(r"^([ \t]*)([A-Za-z_]\w*)\(\)[ \t]*\{", re.M)
LIBRARY = re.compile(r'^\. "\$(CI_GATE_SRC|REPO_ROOT|\{REPO_ROOT\})/([^"$\n]+\.sh)"', re.M)
SPREADS = re.compile(r'"\$\{\w+\[@\](?:[^"]*)\}"|\$\{\w+\[[@*]\]')


class Lexer:
    """The simple commands of a shell text, `(offset, words)`, its uses of the positional parameters, and the spans no
    expansion happens in (`cut`: single-quoted text, comments, the bodies of quoted heredocs)."""

    def __init__(self, text):
        self.text, self.commands, self.params, self.cut = text, [], [], []
        self.run(0, False)
        self.commands.sort(key=lambda c: c[0])
        self.params.sort()

    def param(self, i):
        m = PARAM.match(self.text, i)
        if m:
            name = m[1] or m[2] or ("#" if m[4] else "@")
            self.params.append((i, name, bool(m[3]), int(m[7] or 1)))

    def dollar(self, i):
        """The end of the expansion that starts at `$`."""
        t = self.text
        self.param(i)
        if t.startswith("$((", i):
            depth, j = 2, i + 3
            while j < len(t) and depth:
                if t[j] == "$":
                    j = self.dollar(j)
                    continue
                depth += (t[j] == "(") - (t[j] == ")")
                j += 1
            return j
        if t.startswith("$(", i):
            return self.run(i + 2, True)
        if t.startswith("${", i):
            j = i + 2
            while j < len(t) and t[j] != "}":
                j = self.quoted(j)
            return j + 1
        return i + 1

    def quoted(self, i, double=False):
        """The end of the character, quote or expansion at `i`."""
        t = self.text
        c = t[i]
        if c == "\\":
            return i + 2
        if c == "$":
            if not double and t.startswith("$'", i):
                j = i + 2
                while j < len(t) and t[j] != "'":
                    j += 2 if t[j] == "\\" else 1
                self.cut.append((i, j + 1))
                return j + 1
            return self.dollar(i)
        if c == "`":
            end = t.find("`", i + 1)
            inner = Lexer(t[i + 1:end])
            self.commands += [(i + 1 + at, words) for at, words in inner.commands]
            self.params += [(i + 1 + p[0],) + p[1:] for p in inner.params]
            self.cut += [(i + 1 + a, i + 1 + b) for a, b in inner.cut]
            return end + 1
        if c == "'" and not double:
            end = t.find("'", i + 1)
            end = len(t) if end < 0 else end + 1
            self.cut.append((i, end))
            return end
        if c == '"' and not double:
            j = i + 1
            while j < len(t) and t[j] != '"':
                j = self.quoted(j, True)
            return j + 1
        return i + 1

    def heredocs(self, i, pending):
        t = self.text
        for quote, name in pending:
            while i < len(t):
                end = t.find("\n", i)
                end = len(t) if end < 0 else end
                line, start, i = t[i:end], i, end + 1
                if line.strip() == name:
                    break
                if quote:
                    self.cut.append((start, end))
                else:
                    j = start
                    while j < end:
                        j = self.dollar(j) if t[j] == "$" else j + 1 + (t[j] == "\\")
                    i = max(i, j)
        return i

    def run(self, i, nested):
        t = self.text
        words, start, at, drop, pending, stack = [], None, i, False, [], []

        def word(end):
            nonlocal start, at, drop
            if start is None:
                return
            w, begin, start = t[start:end], start, None
            if drop:
                drop = False
                return
            if not words:
                if w in RESERVED:
                    return
                at = begin
                if w == "case":
                    stack.append("case")
                elif w == "esac" and "case" in stack:
                    while stack.pop() != "case":
                        pass
            words.append(w)

        def command(end, keep=True):
            nonlocal words, drop
            word(end)
            if words and keep:
                self.commands.append((at, words))
            words, drop = [], False

        while i < len(t):
            c = t[i]
            if c == "\\" and t.startswith("\\\n", i):
                word(i)
                i += 2
            elif c in " \t":
                word(i)
                i += 1
            elif c == "\n":
                command(i)
                i = self.heredocs(i + 1, pending)
                pending = []
            elif c == "#" and start is None:
                end = t.find("\n", i)
                end = len(t) if end < 0 else end
                self.cut.append((i, end))
                i = end
            elif c in ";|" or c == "&" and not t.startswith("&>", i):
                command(i)
                i += 1
            elif c == "(":
                if start is not None and t[i - 1] == "=":
                    depth, i = 1, i + 1
                    while i < len(t) and depth:
                        if t[i] == "#" and t[i - 1] in " \t\n":
                            i = t.find("\n", i)
                        depth += (t[i] == "(") - (t[i] == ")")
                        i = self.quoted(i)
                elif start is not None and t.startswith("()", i):
                    start = None
                    i += 2
                elif t.startswith("((", i) and not words and start is None:
                    end = t.find("))", i)
                    i = end + 2
                else:
                    command(i)
                    stack.append("(")
                    i += 1
            elif c == ")":
                word(i)
                if stack and stack[-1] == "case":
                    command(i, keep=False)
                elif stack:
                    command(i)
                    stack.pop()
                else:
                    command(i)
                    if nested:
                        return i + 1
                i += 1
            elif c in "<>" and t.startswith("(", i + 1):
                start = i if start is None else start
                i = self.run(i + 2, True)
            elif c in "<>&":
                doc = HEREDOC.match(t, i) if not t.startswith("<<<", i) else None
                if start is not None and re.fullmatch(r"\d+|\{\w+\}", t[start:i]):
                    start = None
                word(i)
                if doc:
                    pending.append((doc[1], doc[2]))
                    i = doc.end()
                else:
                    op = REDIRECT.match(t, i)
                    drop = not re.fullmatch(r"[<>]&(?:-|\d+-?)", op[0])
                    i = op.end()
            else:
                start = i if start is None else start
                i = self.quoted(i)
        command(i)
        return i


def functions(text):
    """{name: (start, end)}: the extent of each function's body. The last definition of a name counts."""
    out = {}
    for m in DEFINE.finditer(text):
        eol = text.find("\n", m.end())
        eol = len(text) if eol < 0 else eol
        closed = re.search(r"\}[ \t]*(?:#.*)?$", text[m.end():eol])
        if m[2] in SHIMS:
            continue
        if closed:
            out[m[2]] = (m.end(), m.end() + closed.start())
            continue
        end = re.compile(r"^" + re.escape(m[1]) + r"\}", re.M).search(text, eol)
        if end:
            out[m[2]] = (m.end(), end.start())
    return out


def called(words, names):
    """(function, its argument words) of a simple command, or None."""
    words = list(words)
    while words and (ASSIGN.match(words[0]) or words[0] in RESERVED or words[0] in PREFIXES):
        words.pop(0)
    if not words:
        return None
    verb, args = words[0], words[1:]
    if verb == "par":
        while args and re.fullmatch(r"-\w", args[0]):
            args = args[2 if args[0] == "-n" else 1:]
        args = args[1:]
    elif verb in ("par_row", "host_job"):
        while verb == "par_row" and args and re.fullmatch(r"-\w", args[0]):
            args = args[2 if args[0] == "-n" else 1:]
    else:
        return (verb, args) if verb in names else None
    return (args[0], args[1:]) if args and args[0] in names else None


def short_calls(text):
    """(offset, function, arguments passed, arguments read) of each call that passes too few."""
    fns = functions(text)
    own = {}
    for name, (a, b) in fns.items():
        body = list(text[a:b])
        for other, (x, y) in fns.items():
            if other != name and a < x and y <= b:
                body[x - a:y - a] = [c if c == "\n" else " " for c in body[x - a:y - a]]
        own[name] = Lexer("".join(body))
    needs, passes = {}, {}
    for name, lexed in own.items():
        shifts = []
        for at, words in lexed.commands:
            if words[0] == "shift":
                by = words[1] if len(words) > 1 else "1"
                shifts.append((at, int(by) if by.isdigit() else None))
            elif words[0] == "set" and "--" in words:
                shifts.append((at, None))
        tested = {int(n) for _, n, guarded, _ in lexed.params if guarded and n.isdigit()}
        counted = any(n == "#" for _, n, _, _ in lexed.params)

        def moved(at):
            by = [n for where, n in shifts if where < at]
            return None if None in by else sum(by)
        need = 0
        if not counted:
            for at, n, guarded, _ in lexed.params:
                if n.isdigit() and int(n) and int(n) not in tested and moved(at) is not None:
                    need = max(need, int(n) + moved(at))
        needs[name] = need
        passes[name] = []
        for at, words in lexed.commands:
            call = called(words, fns)
            if not call or counted or moved(at) is None:
                continue
            for k, w in enumerate(call[1]):
                spread = re.fullmatch(r'"\$(?:@|\{@(?::(\d+))?\})"', w)
                if spread:
                    passes[name].append((call[0], k, moved(at) + int(spread[1] or 1) - 1))
                    break
    changed = True
    while changed:
        changed = False
        for name, through in passes.items():
            for callee, before, skipped in through:
                wanted = needs[callee] - before
                if wanted > 0 and wanted + skipped > needs[name]:
                    needs[name], changed = wanted + skipped, True
    out = []
    for at, words in Lexer(text).commands:
        call = called(words, fns)
        if not call or any(re.search(r"\$[@*]|\$\{[@*]", w) or SPREADS.search(w) for w in call[1]):
            continue
        if len(call[1]) < needs[call[0]]:
            out.append((at, call[0], len(call[1]), needs[call[0]]))
    return out, needs


def libraries(root):
    """The shell files the gate's main script sources beside its rows, which gate_text leaves out."""
    with open(os.path.join(root, azos_tools.GATE_MAIN), encoding="utf-8") as f:
        found = LIBRARY.findall(f.read())
    here = os.path.dirname(azos_tools.GATE_MAIN)
    names = [os.path.join(here, path) if base == "CI_GATE_SRC" else path for base, path in found]
    return [n for n in dict.fromkeys(names) if n not in azos_tools.gate_sources(root)]


def check(root=azos_tools.ROOT):
    text = azos_tools.gate_text(root)
    for name in libraries(root):
        with open(os.path.join(root, name), encoding="utf-8") as f:
            text += f.read()
    short, needs = short_calls(text)
    spans = list(azos_tools.gate_line_map(root))
    for at, name, passed, read in short:
        where = azos_tools.gate_locate(text.count("\n", 0, at) + 1, spans=spans) or ("a sourced file", 0)
        print("gate_rows: %s:%d: %s reads %d arguments, this call passes %d" % (*where, name, read, passed))
    if sum(1 for n in needs.values() if n) < 200:
        print("gate_rows: only %d functions with arguments found in the gate" % sum(1 for n in needs.values() if n))
        return 1
    return 1 if short else 0


def self_test():
    text = """row() { # row <label> <features> <expected> [append]
    local label="$1" extra="$2" want="$3"; local -a app=()
    [ -n "${4:-}" ] && app=(-append "$4")
    awk '{ print $7 }' "$log"; echo "\\$8 $(sed -n 's/$/$9/p' "$log" | cat)"
    case "$want" in
        a) echo a ;;
        *) echo b; sh -c "$(case x in y) echo "$3" ;; esac)" ;;
    esac
    cat <<'EOF'
$9 it's
EOF
}
off() { TAG=off row "$@"; }
one() { off "$1" "" "${@:2}"; }
moved() { local label="$1"; shift; row "$label" "$@"; }
counted() { if [ $# -gt 1 ]; then echo "$2"; fi; }
replaced() { echo "$1"; set -- a b c; echo "$3"; }
outer() {
    inner() { echo "$6"; }
    inner 1 2 3 4 5 6
    echo "$1"
}
"""
    good = ['par "k" row "k" "" ""', 'par -s -n 2 "k" off "k" "" "" >/dev/null 2>&1', 'row "k" "" "a b" "canary=x" # row "k"',
            'if row "k" \\\n    "" "$(row "k" "" "")"; then :; fi', "A=1 one k ''", "moved k '' ''", "counted x", "outer x", "replaced x",
            'par_row row "k" "" "a\n b"', 'host_job row "k" , "" || true', 'x=$(row "a" b "c") && row "${a[@]}"']
    bad = ['par "k" row "k" ""', 'par "k" off "k" ""', 'par -h "k" off "k" "" >/dev/null 2>&1', 'one "k"', 'moved "k" ""', "outer",
           'par_row -n 2 row "k" ""', 'host_job row "k" || true', 'x="$(row "a" \'b\')"', "if ! row a b; then :; fi",
           'for i in a; do\n    par "k ($i)" row "k ($i)" "" \\\n        # c\ndone']
    wrong = []
    for call in good:
        hit = short_calls(text + call + "\n")[0]
        if hit:
            wrong.append("a full call is refused: %r %r" % (call, hit))
    for call in bad:
        hit = short_calls(text + call + "\n")[0]
        if len(hit) != 1:
            wrong.append("canary: a short call passes: %r %r" % (call, hit))
    return wrong


def main(argv):
    if argv == ["--self-test"]:
        wrong = self_test()
        print("\n".join(wrong) if wrong else "row_args self-test: ok")
        return 1 if wrong else 0
    return check()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
