# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The images and logs a row could share with a row that runs beside it, for gate_rows.py --check.

A path is the row's own when it starts at $ROW_DIR or at a folder mktemp -d made, straight, through names that only ever
hold such a path, or through what every caller hands a function. Two more are no artifact of a row: a volume only the
helpers of ci/disk.sh read, and what the one maker of a folder writes there (`if mkdir "$dir"`) for the others to `cat`."""
from collections import Counter
from pathlib import Path
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import row_args  # noqa: E402

ROW_PATHS = Path(azos_tools.ROOT) / "tools/gate/row_paths.tsv"

# Match artifact path words, including assignments, redirects and QEMU file= options.
ARTIFACT_RE = re.compile(
    r'''(?:^|[\s='"<>,])((?:\$\{[^}\n]*\}|[\w/.$:+@%~-])+\.(?:log|img|qcow2|raw))(?=$|[\s'";,):])'''
)
VOLUME = r"\$\{?AZOS_OUT(?::\?)?\}?/build/(?:disk|kernel-)[^\s\";|&)]*\.img"
# The volume or kernel image a helper of tools/gate/ci/disk.sh makes or copies under its lock: only the row's copy is an artifact of the row.
HELPER_VOLUME = re.compile(r'\b((?:row|make|try|fresh|job)_disk)((?:\s+"?' + VOLUME + r'"?)+)')
PRIVATE_PATH = re.compile(r"^(?:\$ROW_DIR|\$\{ROW_DIR(?::\?)?\})/")
SHELL_VALUE = re.compile(r'(?:^|[\s;(])(\w+)=("[^"\n]*"|[^\s;]*)|\bfor\s+(\w+)\s+in\b', re.M)
SHELL_VAR = re.compile(r"\$(?:(\w+)|\{(\w+)(?::\?)?\})")
SHELL_COMMAND = re.compile(
    r"(?:^|&&|[;|(])\s*(?:(?:if|elif|then|else|do|!|\{)\s+|\w+=\S+\s+)*([a-zA-Z_]\w*)\b"
)
SPREAD = re.compile(r'"\$(?:@|\{@(?::(\d+))?\})"')
CLAIM = re.compile(r'(\s*)if mkdir "\$(\w+)" 2>/dev/null; then')


def private(path, names):
    if ".." in path.split("/"):
        return False
    var = SHELL_VAR.match(path)
    return bool(PRIVATE_PATH.match(path + "/") or path.startswith("$(mktemp -d ") or (var and (var[1] or var[2]) in names))


class Function:
    """What a function assigns, declares and calls."""

    def __init__(self, name, body, fns):
        self.body, self.held, self.hidden = body, {}, set()
        for var, value, loop in SHELL_VALUE.findall(body):
            self.held.setdefault(var or loop, []).append(value.strip('"'))
        code = [line for line in body.splitlines() if not line.lstrip().startswith("#")]
        self.code = "\n".join(line.split(" #", 1)[0] for line in code)
        import gate_rows

        lines = [line.split(" #", 1)[0] for _, line in gate_rows.joined_lines(body)]
        self.reaches = {c for line in lines for c in SHELL_COMMAND.findall(re.sub(r"\b\w+\(\)", "", line)) if c in fns}
        # Functions defined in this one: judged too, with what their callers hand them.
        self.defines = {c for line in lines for c in SHELL_COMMAND.findall(line) if c in fns} - self.reaches - {name}
        own = body
        for inner, (a, b) in row_args.functions(body).items():
            if inner != name:
                own = own[:a] + re.sub(r"[^\n]", " ", own[a:b]) + own[b:]
        self.calls, self.moved = {}, False
        for _, words in row_args.Lexer(own).commands:
            verb = next((w for w in words if not row_args.ASSIGN.match(w)), "")
            # `NAME=value command` gives the name to that command alone.
            for word in words[:words.index(verb)] if verb else ():
                self.held.setdefault(word.split("=")[0], []).append("")
            self.moved |= verb in ("shift", "set")
            if verb in ("local", "declare", "read"):
                for word in words:
                    var = re.match(r"(\w+)(?==|$)", word)
                    if var and verb == "read":
                        self.held.setdefault(var[1], []).append("")
                    elif var:
                        self.hidden.add(var[1])
            call = row_args.called(words, fns)
            if call:
                self.calls.setdefault(call[0], []).append(call[1])
            for word in words:
                if word in fns and not (call and word == call[0]):
                    self.calls.setdefault(word, []).append(None)

    def private_names(self, given):
        """The names that only ever hold a path of the row's own; `given` are those of the callers, "1" for $1."""
        names = {n for n in given if n not in self.held and n not in self.hidden and not (self.moved and n.isdigit())}
        while True:
            more = {n for n, values in self.held.items() if n not in names and any(private(v, names) for v in values)
                    and all(private(v, names | {n}) for v in values)}
            if not more:
                return names
            names |= more

    def hands(self, callee, names):
        """The private names `callee` starts with: the caller's, and the arguments that are private in every call."""
        own = {n for n in names if not n.isdigit()}
        every = None
        for args in self.calls.get(callee, [None]):
            got = set()
            for k, word in enumerate(args or (), 1):
                spread = SPREAD.fullmatch(word)
                if spread:
                    first = int(spread[1] or 1)
                    got |= {str(k + int(n) - first) for n in names if n.isdigit() and int(n) >= first}
                # An unquoted name is no word or several: what follows has no known place.
                if spread or row_args.SPREADS.search(word) or re.search(r"\$\{?[@*]", word) or word.startswith("$"):
                    break
                if private(word.strip('"'), names):
                    got.add(str(k))
            every = got if every is None else every & got
        return frozenset(own | every)

    def volumes(self, below):
        """The names that only hold a volume, which only the helpers read: `below` are the functions this one reaches."""
        out = set()
        for name, values in self.held.items():
            if not all(re.fullmatch(VOLUME, v) for v in values):
                continue
            use = r'"?\$(?:' + name + r"\b|\{" + name + r'(?::\?)?\})"?(?=[\s;)]|$)'
            rest = re.sub(r"\b(?:row|fresh|job)_disk\s+" + use + r"|\[ -[efs] " + use + r'|\becho\s+"(?:(?!\$\()[^"\n])*"', "", self.code)
            rest = re.sub(r'\b(?:make|try)_disk(?:\s+"[^"\n]*")*?\s+' + use, "", rest)
            named = re.compile(r"\$\{?" + name + r"\b")
            if not named.search(rest) and not any(
                    named.search(f.code) and name not in f.held and name not in f.hidden for f in below):
                out.add(name)
        return out


def shared_row_paths(text):
    import gate_rows

    fns = {name: body for name, (_, _, body) in gate_rows.functions(text).items()}
    for line in text.splitlines():
        match = gate_rows.FN_RE.match(line)
        if match and line.rstrip().endswith("}"):
            fns[match[2]] = line[match.end():]
    paths = Counter()

    def scan(owner, line, names=frozenset()):
        if line.lstrip().startswith("#"):
            return
        for path in ARTIFACT_RE.findall(HELPER_VOLUME.sub(r"\1", line.split(" #", 1)[0])):
            if not private(path, names):
                paths[owner, path] += 1

    given = {}
    for _, line in gate_rows.joined_lines(text):
        call = gate_rows.PAR_RE.match(line)
        if not call:
            continue
        _, verb, rest = call.groups()
        _, fn, _, _ = gate_rows.par_args(verb, rest)
        if fn:
            given[fn] = frozenset()
            scan(f"{fn} (call)", line)
    known, reached, todo = {}, set(), [fn for fn in given if fn in fns]
    while todo:
        fn = todo.pop()
        if fn not in reached:
            reached.add(fn)
            known[fn] = Function(fn, fns[fn], fns)
            todo += known[fn].reaches | known[fn].defines
    # What a callee holds is what every function that calls it hands it.
    todo = [fn for fn in given if fn in fns]
    while todo or reached - given.keys():
        if not todo:
            todo = [min(reached - given.keys())]
            given[todo[0]] = frozenset()
        fn = todo.pop()
        if fn not in known:
            known[fn] = Function(fn, fns[fn], fns)
        names = known[fn].private_names(given[fn])
        for callee in known[fn].reaches | known[fn].calls.keys():
            handed = known[fn].hands(callee, names)
            if callee not in given or handed & given[callee] != given[callee]:
                given[callee] = handed & given.get(callee, handed)
                todo.append(callee)
    for fn in reached:
        this, below, more = known[fn], set(), [fn]
        while more:
            for callee in known[more.pop()].reaches - below:
                below.add(callee)
                more.append(callee)
        names, volumes = this.private_names(given[fn]), this.volumes([known[c] for c in below - {fn}])
        claims, end = set(), None
        for _, line in gate_rows.joined_lines(this.body):
            claim = CLAIM.fullmatch(line)
            if claim and len(this.held.get(claim[2], ())) == 1:
                claims.add(claim[2])
                end = claim[1] + "fi", claim[2]
            elif end and line == end[0]:
                end = None
            line = re.sub(r"\b(\w+)=\"?" + VOLUME + '"?', lambda m: "" if m[1] in volumes else m[0], line)
            line = re.sub(r'\bcat "\$(\w+)/[^"\s]*"', lambda m: "" if m[1] in claims else m[0], line)
            scan(fn, line, names | {end[1]} if end else names)
    return paths


def read_row_paths(path):
    allowed = Counter()
    for line in path.read_text().splitlines():
        if line and not line.startswith("#"):
            fn, name, count = line.split("\t")
            allowed[fn, name] = int(count)
    return allowed


def check_row_paths(text=None, baseline=ROW_PATHS):
    allowed = read_row_paths(baseline)
    actual = shared_row_paths(azos_tools.gate_text() if text is None else text)
    added, removed = actual - allowed, allowed - actual
    for fn, path in sorted(added):
        print(f"gate_rows: {fn}: shared row artifact {path}; use $ROW_DIR")
    for fn, path in sorted(removed):
        print(f"gate_rows: {fn}: lower the baseline for {path} in {baseline.name}")
    return int(bool(added or removed))


def write_row_paths(text=None, baseline=ROW_PATHS):
    """Rewrite the baseline, only ever lower."""
    allowed = read_row_paths(baseline)
    actual = shared_row_paths(azos_tools.gate_text() if text is None else text)
    for fn, path in sorted(actual - allowed):
        print(f"gate_rows: {fn}: shared row artifact {path}; use $ROW_DIR (the baseline never rises)")
    if actual - allowed:
        return 1
    baseline.write_text(
        "# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only\n"
        "# SPDX-FileCopyrightText: 2026 Fernando Rodriguez\n"
        "# Generated by gate_rows.py --write-row-paths. Remove entries as rows move to $ROW_DIR.\n"
        "# Legacy shared artifacts in par rows: function, path, occurrences.\n"
        + "".join(f"{fn}\t{path}\t{count}\n" for (fn, path), count in sorted(actual.items()))
    )
    return 0
