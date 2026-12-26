#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Every fixed text a gate row waits for or forbids in a log is still printed by some source.

A row that waits for a text nobody prints is red on a good boot. One that forbids such a text is worse: it stays green
whatever happens. The texts are read from the shell of the gate:

  - the pattern of a grep over a log ("$log", "$log2", "$raw_log"...), and of any grep that names a [TAG];
  - every other quoted word that names a [TAG]: lists of a loop, arrays, stop patterns, `#wait` lines of a shell script.

Messages of the row itself (echo, printf, why=...) are not read. A regular expression is cut into its alternatives, and
each into the texts between what is not fixed. Each must be in a string of the kernel, a crate or a program: comments and
test modules do not count. A format hole stands for a number, a name the tree has, or another string, so a common word
in the place of a hole is not seen as wrong. What a program outside those sources prints is named, with its reason, in
gate_text_lint.tsv.

  gate_text_lint.py              exit 1 with every text no source prints
  gate_text_lint.py --self-test"""
import collections
import functools
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import row_args  # noqa: E402

NAME = "name"
LIST = "tools/lint/gate_text_lint.tsv"
PRINTERS = ("kernel", "crates", "arch", "userspace", "micro", "sdk")
HOST_TEST = re.compile(r"^(?:crates|kernel|arch)/.*(?:/tests/|[/_]tests?\.rs$)")
HOLE = "\0"

# The strings of a source. ------------------------------------------------------------------------------------------------

TOKEN = re.compile(r'''//[^\n]*|/\*.*?\*/|b?r(#*)"(.*?)"\1|"((?:[^"\\]|\\.)*)"|'(?:\\[^\n]{1,8}?|[^\\'\n])'|[A-Za-z_]\w+''', re.S)
PYTHON = re.compile(r'''#[^\n]*|(""")(?:.*?)"""|"((?:[^"\\\n]|\\.)*)"|'((?:[^'\\\n]|\\.)*)\'''', re.S)
ESCAPE = re.compile(r"\\(?:\n\s*|x([0-7][0-9a-fA-F])|u\{[^}]*\}|(.))", re.S)
TESTS = re.compile(r"^#\[cfg\((?:test|all\(test.*)\)\]\s*\n(?:#.*\n)*\s*(?:pub )?mod \w+ \{", re.M)
# A line of its own: what follows its string is another line.
WHOLE_LINE = re.compile(r"(?:ln|err|warn|info|panic|assert|bail)!\(\s*$")


def unescape(text):
    text = ESCAPE.sub(lambda m: chr(int(m[1], 16)) if m[1] else {None: "", "n": "\n", "t": "\t", "r": "", "0": ""}.get(m[2], m[2]), text)
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


def holes(text, percent):
    text = text.replace("{{", "\1").replace("}}", "\2")
    text = re.sub(r"\{[^{}]*\}", HOLE, text)
    if percent:
        text = re.sub(r"%[-0-9.*]*(?:l|z|h)*[a-zA-Z]", HOLE, text)
    return text.replace("\1", "{").replace("\2", "}")


def strings(path, text):
    """(the lines of its strings with HOLE for what is not fixed, the words of its code)."""
    lines, words = [], set()
    python = path.endswith(".py")
    cut = None if python else TESTS.search(text)
    text = text[:cut.start()] if cut else text
    for m in (PYTHON if python else TOKEN).finditer(text):
        raw = m[2] if python else m[3]
        if python:
            raw = raw if raw is not None else m[3]
            if raw is None:
                continue
        if raw is not None:
            said = unescape(raw)
        elif m[2] is not None:
            said = m[2]
        else:
            if m[0][0] not in "/'":
                words.add(m[0])
            continue
        said = holes(said, python or path.endswith((".c", ".h"))).split("\n")
        if not WHOLE_LINE.search(text, max(0, m.start() - 40), m.start()):
            said[-1] += HOLE
        lines += [line for line in said if len(line.strip(HOLE + " ")) > 1]
    return lines, words


# What the sources print. ------------------------------------------------------------------------------------------------

TAG = re.compile(r"\\?\[[A-Za-z][\w.-]*\\?\]")
EDGE = " (),:;=->#+{}|'\"]"
WORDY = re.compile(r"[\w-]")
REPORT = re.compile(r"(?:\[?[A-Z]+TEST\] +)?(?:ok|FAIL)  +(?=\S)|(?:not )?ok [\0\d]+ - ")


def letters(text):
    """Those of its words, not of its numbers and addresses."""
    return len(re.sub(r"\w*\d\w*|[\W_]", "", text))


def starts(lines):
    return "".join("\n" + line.replace(HOLE, "").strip(EDGE[:-1]) for line in lines) + "\n"


class Printed:
    def __init__(self, files, names=()):
        """`files`: (path, text) of each source. `names`: words of the tree that a hole may stand for."""
        self.lines, self.whose, self.of, self.names, self.words = [], [], {}, set(names), set(names)
        for path, text in files:
            lines, words = strings(path, text)
            self.words |= words
            self.of[path] = starts(lines)
            self.lines += lines
            self.whose += [path] * len(lines)
        self.all = "\n".join(self.lines)
        self.words |= set(re.findall(r"\w+", self.all)) | set(re.findall(r"\w+(?:-\w+)+", self.all))
        self.starts = starts(self.lines)
        self.index, self.formats = collections.defaultdict(list), collections.defaultdict(list)
        for at, line in enumerate(self.lines):
            if HOLE in line.strip(HOLE):
                self.formats[self.whose[at]].append(at)
            for word in set(re.findall(r"[A-Za-z]{3,}|[A-Z]{2}", line)):
                self.index[word].append(at)

    def vouched(self, fill, path, first, nested=False):
        """Whether each part of what a hole must have printed is a string of the same file, the start of any string (not
        when the text starts there), a number, or a name: a whole string, or a word that is no plain one and that the tree has. One plain word at most;
        the tag of another file only after a text of this one (`first` is false). A hole may also hold a format of the
        same file, with holes of its own."""
        rest, near, plain = fill.strip(EDGE), [self.of[path]], 0
        for _ in range(16):
            if not rest or (" " in rest or len(rest) > 7) and "\n" + rest in (self.of[path] if first else self.starts):
                return True
            end = next((n for n in range(len(rest), 1, -1)
                        if any("\n" + rest[:n].rstrip() + ("" if n > 3 else "\n") in said for said in near)
                        and not (WORDY.match(rest[n - 1]) and WORDY.match(rest[n:n + 1]))), 0)
            skip = re.match(r"0x\w*|\d\w*\b|\w{1,2}\b|\[[\w-]+\]|\[|[^\s:,;=()\[\]'\"]+", rest)
            if not end and skip and skip[0][0] == "[":
                others = [said for said in self.of.values() if not first and "\n" + skip[0] in said]
                near += others
                skip = skip if others else None if first and rest != "[" else re.match(r"\[", rest)
            elif not end and skip and len(skip[0]) > 2 and not skip[0][0].isdigit():
                plain += skip[0].isalpha() and skip[0].islower()
                skip = skip if plain < 2 and (self.name(skip[0].rstrip(".")) or "{" in fill and skip[0] in self.words) else None
            if not end and not skip:
                return not nested and any(self.said_by(at, text, True) for at in self.formats[path]
                                          for text in {rest, fill.strip(EDGE)})
            rest = rest[end or skip.end():].strip(EDGE)
        return False

    def said_by(self, at, text, nested=False):
        """Whether line `at` can be read as `text`: it must say a part of it itself, a tag or a word."""
        fills = align(text, self.lines[at], nested)
        return (fills is not None and len(re.sub(r"[\s\0]", "", text)) - len(re.sub(r"\s", "", "".join(fills))) >= 3
                and all(self.vouched(fill, self.whose[at], text.startswith(fill), nested) for fill in fills))

    def name(self, word):
        return word in self.names or word in self.words and not (word.isalpha() and word.islower()) or "\n%s\n" % word in self.starts or (
            bool(re.search(r"[A-Z\d./@]", word)) and all({part, part.lower()} & self.names or re.search(r"\d", part) or len(part) < 3
                                                        for part in re.findall(r"[^\W_]+", word)))

    @functools.cache
    def has(self, text):
        report = REPORT.match(text)
        if report:
            text = text[report.end():]
        if text in self.all or text in self.words:
            return True
        near = collections.Counter()
        for word in sorted(set(re.findall(r"[A-Za-z]{3,}|[A-Z]{2}", text))):
            for at in self.index.get(word, ()):
                near[at] += 1 / len(self.index[word])
        if any(self.said_by(at, text) for at, _ in near.most_common(600)):
            return True
        # A line of several prints.
        parts = [part.strip() for part in text.split(HOLE) if letters(part) >= 4]
        return len(parts) > 1 and all(map(self.has, parts))


def align(text, line, whole=False):
    """What the holes of `line` hold when `text` is a part of it, whole words, with the fewest letters in holes; None
    when it is not. `whole`: it starts where the line does."""
    end = len(line)

    def open_holes(states):
        for at in sorted(states):
            while at < end and line[at] == HOLE and (at + 1 not in states or states[at + 1][0] < states[at][0]):
                states[at + 1] = states[at]
                at += 1
        return states

    def edge(at):
        """No word goes on across `at`."""
        return not (0 < at < end and line[at - 1].isalnum() and line[at].isalnum())

    states = {at: (0, "") for at in range(1 if whole else end)
              if (at == 0 or line[at] == "[" if TAG.match(text) else edge(at) or not text[0].isalnum())}
    for c in text:
        then = {}
        if c == HOLE:
            best = (-1, "")
            for at in range(min(states), end + 1):
                best = max(best, states.get(at, best))
                then[at] = (best[0], best[1] + HOLE)
            states = then
            continue
        for at, (score, mask) in states.items():
            if at == end:
                continue
            if line[at] == HOLE:
                step = (at, score, mask + c)
            elif line[at] == c:
                step = (at + 1, score + 1, mask + (" " if c == " " else HOLE))
            else:
                continue
            if step[0] not in then or then[step[0]][0] < step[1]:
                then[step[0]] = step[1:]
        if not then:
            return None
        states = open_holes(then)
    states = {at: state for at, state in states.items() if edge(at) or not text[-1].isalnum()}
    return [fill for fill in max(states.values())[1].split(HOLE) if fill.strip()] if states else None


# The texts of a row. ----------------------------------------------------------------------------------------------------

VARIABLE = re.compile(r"\$(?:\w+|[@*#?$!-])")
MESSAGES = frozenset("echo printf builtin par par_row host_job skip_row bad ok python3 sed awk tr cut trap".split())
SAYS = re.compile(r"(?:\w*why|\w*note|missing|verdict|msg|label|what|reason|bad|X86_TCG)\+?=")
A_LOG = re.compile(r"\$\{?\w*log\w*\}?", re.I)
FORBIDS = re.compile(r"\w*(?:FORBID|FAIL_RE|OFF_MARKS|_BAD)\w*\+?=")
RED = r"(?:\w*why=|verdict=|bad\b|bad=|return 1|fail=)"


def word_text(word):
    """The text of a shell word, HOLE for each expansion."""
    lexer, out, at, quoted = row_args.Lexer(""), [], 0, False
    lexer.text = word
    while at < len(word):
        c = word[at]
        if c == "'" and not quoted:
            end = word.find("'", at + 1)
            end = len(word) if end < 0 else end
            out.append(word[at + 1:end])
            at = end + 1
        elif c == '"':
            quoted, at = not quoted, at + 1
        elif word.startswith("$'", at) and not quoted:
            end = lexer.quoted(at)
            out.append(re.sub(r"\\([nt'\\])", lambda m: {"n": "\n", "t": "\t"}.get(m[1], m[1]), word[at + 2:end - 1]))
            at = end
        elif c == "\\":
            keep = quoted and word[at + 1:at + 2] not in ('"', "\\", "$", "`")
            out.append("\\" if keep else word[at + 1:at + 2].strip("\n"))
            at += 1 if keep else 2
        elif c == "$" and (VARIABLE.match(word, at) or word[at + 1:at + 2] in ("(", "{")):
            end = VARIABLE.match(word, at).end() if VARIABLE.match(word, at) else lexer.dollar(at)
            out.append("\n" if word[at:end] in ("$nl", "${nl}") else HOLE)
            at = end
        elif c == "`":
            out.append(HOLE)
            at = lexer.quoted(at)
        else:
            out.append(c)
            at += 1
    return "".join(out)


def extended(basic):
    """A basic regular expression as an extended one."""
    def swap(m):
        return m[0][1] if m[0][0] == "\\" and m[0][1] in "|(){}+?" else m[0] if m[0][0] == "\\" else "\\" + m[0]
    return re.sub(r"\\.|[|(){}+?]", swap, basic, flags=re.S)


def alternatives(regex):
    """The texts a regular expression accepts, HOLE for what it leaves open."""
    at = 0

    def group():
        nonlocal at
        done, now = [], [""]
        while at < len(regex) and regex[at] != ")":
            c = regex[at]
            at += 1
            if c == "|":
                done, now = done + now, [""]
                continue
            if c == "(":
                at += 2 if regex.startswith("?:", at) else 0
                atom = group()
                at += 1
            elif c == "[":
                m = re.compile(r"\^?\]?(?:\[:\w+:\]|[^\]])*").match(regex, at)
                atom = [m[0]] if len(m[0]) == 1 else [HOLE]
                at = m.end() + 1
            elif c == "\\":
                atom = [HOLE] if regex[at:at + 1] in tuple("sSdDwWbB<>") else [regex[at:at + 1]]
                at += 1
            else:
                edge = c == "^" and regex[max(0, at - 2):at - 1] in ("", "|", "(") or c == "$" and regex[at:at + 1] in ("", "|", ")")
                atom = [""] if edge else [HOLE] if c == "." else [c]
            many = re.compile(r"[*+?]|\{[\d,]+\}").match(regex, at)
            if many:
                at = many.end()
                atom = atom + [""] if many[0] == "?" else [a + HOLE for a in atom] if many[0] == "+" else [HOLE]
            atom = atom if len(now) * len(atom) <= 200 else [HOLE]
            now = [a + b for a in now for b in atom]
        return done + now

    out = []
    while at < len(regex):
        out += group()
        at += 1
    return out


def fixed(readings):
    for text in "\n".join(readings).split("\n"):
        text = re.sub(r"^[^\w\[]+|[\s\0:,;=(]+$", "", re.sub(HOLE + "+", HOLE, text))
        if max(map(letters, text.split(HOLE))) >= 4:
            yield text


def grep_pattern(words):
    """(its pattern, whether it reads a log, its dialect) of a grep."""
    options, rest = "", []
    for word in words[1:]:
        if word == "--" or re.fullmatch(r"-[a-zA-Z]*\d*", word) and not rest:
            options += word
        elif not (word.isdigit() and not rest):
            rest.append(word)
    if not rest:
        return None
    return rest[0], any(A_LOG.search(w) for w in rest[1:]), "F" if "F" in options else "E" if re.search("[EP]", options) else "B"


def forbidden(text, at, words):
    """Whether the row turns red when the grep at `at` finds its text."""
    if re.search(r"!\s*$", text[max(0, at - 8):at]):
        return False
    end = at + sum(len(w) + 1 for w in words)
    found = re.compile(r"[^\n]*?(&&|\|\||\s*\bthen\b)").match(text, min(end, len(text)) - 1)
    return bool(found and found[1] != "||" and re.compile(r"\s*(?:\{\s*)?" + RED).match(text, found.end()))


def texts(shell):
    """(line, forbidden, the texts it may mean) of each pattern: more than one list when the dialect is not known."""
    for at, words in row_args.Lexer(shell).commands:
        while len(words) > 1 and row_args.ASSIGN.match(words[0]) and not words[0].endswith(")"):
            words = words[1:]
        verb, blind = words[0], False
        if verb in MESSAGES:
            continue
        items = words
        dialect = None
        if verb in ("grep", "qgrep"):
            pattern = grep_pattern(words)
            if not pattern or not (pattern[1] or TAG.search(pattern[0])):
                continue
            items, dialect, blind = [pattern[0]], pattern[2], forbidden(shell, at, words)
        for item in items:
            if SAYS.match(item):
                continue
            red = blind or bool(FORBIDS.match(item))
            assigned = row_args.ASSIGN.match(item)
            item = item[assigned.end():] if assigned else item
            listed = [w for _, ws in row_args.Lexer(item[1:-1].replace("\n", " ")).commands for w in ws] if item.startswith("(") else [item]
            for one in listed:
                if dialect:
                    said = word_text(one)
                    lists = [[said] if dialect == "F" else alternatives(said if dialect == "E" else extended(said))]
                else:
                    lists = [[], []]
                    for line in word_text(one).split("\n"):
                        command = re.match(r"#(?:wait|count \d+) |re:", line)
                        line = line[command.end():] if command else line
                        if TAG.search(line) and not line.startswith(("#", "!")):
                            regex = command or re.search(r"\\[][.]", line)
                            lists[0] += alternatives(line) if regex else line.split("|")
                            lists[1] += alternatives(extended(line)) if regex else [line]
                lists = [found for found in map(list, map(fixed, lists)) if found]
                if lists:
                    yield shell.count("\n", 0, at) + 1, red, lists


# The check. -------------------------------------------------------------------------------------------------------------

def read(root, path):
    with open(os.path.join(root, path), encoding="utf-8", errors="replace") as f:
        return f.read()


def outside(root):
    """(text, who prints it, its strings or None) of each line of the list. Who is NAME for a word a row makes up itself."""
    for line in read(root, LIST).splitlines():
        if line and not line.startswith("#"):
            text, who, why = line.split("\t")
            assert why.strip(), "%s: %s has no reason" % (LIST, text)
            yield text, who, Printed([(who, read(root, who))]) if "/" in who else None


def stale(shell, printed, listed, used):
    """(line, forbidden, text) of each text of `shell` nobody prints. `used` gets the listed texts it needs."""
    def lost(text):
        if printed.has(text):
            return False
        for known, who, own in listed:
            if who != NAME and known in text and (own is None or own.has(text)):
                used.add((known, who))
                return False
        return True

    for line, red, lists in texts(shell):
        for text in min(([t for t in found if lost(t)] for found in lists), key=len):
            yield line, red, text.replace(HOLE, "*")


def tracked(root, *globs):
    return [p for p in subprocess.run(["git", "-C", root, "ls-files", "-z", "--", *globs], check=True, capture_output=True,
                                      text=True).stdout.split("\0") if p]


def names(root):
    """What a hole may print by name: files, programs (compmgr says SH.ELF), and what the configuration and the build quote."""
    found = {w for p in tracked(root) for part in p.split("/") for w in (part, part.split(".")[0], *re.findall(r"[^\W_]+", part), part.upper(), part.replace("-", "").upper())}
    for path in tracked(root, "config", "mk", "tools/build", "tools/image", "userspace/*.toml", "crates/*.toml", "*.dts"):
        for said in re.findall(r"\"([^\"\s]+)\"", read(root, path)):
            found |= {said, *re.findall(r"[^\W_]+", said)}
    for path in tracked(root, "*.ids"):
        found |= set(re.findall(r"^[\w-]+", read(root, path), re.M))
    return found


def check(root):
    paths = [p for p in tracked(root, *PRINTERS) if p.endswith((".rs", ".S", ".c", ".h")) and not HOST_TEST.search(p)]
    listed, used, bad, seen = list(outside(root)), set(), [], 0
    made_up = [text for text, who, _ in listed if who == NAME]
    printed = Printed([(p, read(root, p)) for p in paths], names(root).union(made_up, *(re.findall(r"[^\W_]+", w) for w in made_up)))
    gate = [azos_tools.GATE_TEMPLATE, *azos_tools.gate_pieces(root), *(p for p in azos_tools.gate_sources(root) if p != azos_tools.GATE_MAIN)]
    for path in gate:
        shell = read(root, path)
        used |= {(word, NAME) for word in made_up if word in shell}
        seen += sum(len(lists[0]) for _, _, lists in texts(shell))
        bad += [(red, "%s:%d" % (path, line), text) for line, red, text in stale(shell, printed, listed, used)]
    unused = [(text, who) for text, who, _ in listed if (text, who) not in used]
    return seen, sorted(set(bad), key=lambda b: (not b[0], b[1])), unused


SOURCE = r'''
/// The old line was "[NVME] completions by polling".
fn a() {
    kprintln!("[NVME] {} controller(s), the boot disk's completions by {}", n, how);
    print("[drv] "); print("FAIL: "); print(why("the device is gone"));
    check("a store faults");
    kprintln!("[SWAP] refused: {}", format_args!("volume {} is on no disk", name));
    kprintln!("[NET] {}: link up, \
               {} Mb/s", name, speed);
}
fn how() -> &'static str { if msi { "interrupt" } else { "polling" } }
#[cfg(test)]
mod tests {
    fn b() { assert!(log.contains("[NVME] completions by interrupt")); }
}
'''


def self_test():
    printed = Printed([("a.rs", SOURCE)], {"igc"})
    listed = [("[peer]", "a peer", None), ("[tool]", "t.py", Printed([("t.py", 'print(f"[tool] {n} frames")')]))]
    good = ["""grep -aqF "the boot disk's completions by interrupt" "$log" || why=x""",
            r"""grep -aqE '^\[NVME\] [0-9]+ controller\(s\), the boot|\[NET\] (igc): link up' "$log" """,
            r"""grep -aq '\[NVME\] 1 controller(s)\|link up' "$log" """,
            """for w in '[drv] FAIL: the device is gone' '[ABITEST]   ok   a store faults'; do :; done""",
            """echo '[OLD] nobody prints this'; why="no '[OLD] line at all'" """,
            """stop="[NET] $nic: link up"; grep -q 'CONFIG_NOT_A_LOG=y or so' "$cfg" """,
            r"""grep -aqE '^\[SWAP\] refused: volume [a-z0-9]+ is on no disk$|\[drv\] .*the device is gone' "$log" """,
            """grep -aqF '[peer] any text at all' "$log"; grep -aqF '[tool] 5 frames' "$log" """,
            r"""script="#wait \[NET\] igc: link up${nl}ls /not/a/text" """]
    bad = [("""grep -aqF "[NVME] completions by" "$log" || why=x""", False),
           ("""if grep -aqF "[NVME] completions by" "$log"; then why=x; fi""", True),
           ("""grep -aqF 'the old words of it' "$log" && bad""", True),
           ("""if ! grep -aqF "[NVME] completions by" "$log"; then why=x; fi""", False),
           (r"""USH_FORBID='link up|\[NET\] link went away'""", True),
           ("""for w in '[NET] igc: link up' '[NET] igc: no carrier'; do :; done""", False),
           (r"""script="#wait \[NET\] igc: no carrier" """, False),
           ("""if grep -aqF '[SWAP] refused: volume root is on two disks' "$log"
then
    bad; fi""", True),
           ("""grep -aqF '[drv] FATAL the device is gone' "$log" || why=x""", False),
           ("""LC_ALL=C grep -aqF '[SWAP] retired: volume' "$log" || why=x""", False),
           ("""grep -aqF '[tool] 5 packets' "$log" """, False),
           ("""marks=('[NET] igc: link up' "[NET] igc: gone for good")""", False)]
    wrong = []
    for shell in good:
        wrong += ["refused: %s: %s" % (shell, hit[2]) for hit in stale(shell, printed, listed, set())]
        if "echo" not in shell and not list(texts(shell)):
            wrong.append("no text read: %s" % shell)
    for shell, red in bad:
        hits = list(stale(shell, printed, listed, set()))
        if [hit[1] for hit in hits] != [red]:
            wrong.append("not one %s text: %s: %s" % ("forbidden" if red else "awaited", shell, hits))
    return wrong


def main(argv):
    if argv == ["--self-test"]:
        wrong = self_test()
        print("\n".join(wrong) if wrong else "gate_text_lint self-test: ok")
        return 1 if wrong else 0
    seen, bad, unused = check(azos_tools.ROOT)
    for red, where, text in bad:
        print("%s: %s: %s" % (where, "FORBIDDEN and never printed, so the check is blind" if red else "waited for and never printed", text))
    for text, who in unused:
        print("%s: no row needs `%s` (%s)" % (LIST, text, who))
    if seen < 1000:
        print("gate_text_lint: only %d texts read from the gate" % seen)
    if bad or unused or seen < 1000:
        print("gate_text_lint: %d text(s) no source prints: write what the source says now; what another program prints goes in %s" % (len(bad), LIST))
        return 1
    print("gate_text_lint: ok (%d texts)" % seen)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
