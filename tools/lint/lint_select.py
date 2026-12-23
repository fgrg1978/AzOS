#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Which lints of `tools/gate/gate_tier.sh lints` a diff reaches.

  lint_select.py [--base REV] [--files PATH...] [--explain]   the selected labels, one per line
  lint_select.py --check       tools/lint/areas/*/lint_paths.tsv and gate_tier.sh name the same lints, every
                               file a lint's scripts read or import is declared for it, and every row of
                               lint_paths.tsv and lint_select.tsv sits in the file of the area that owns it
  lint_select.py --self-test   canaries for the selection, the check and tools/lint/lint_touched.sh; each
                               row of tools/lint/lint_select.tsv must select its lint
  --table PATH                 another lint_paths.tsv (one flat file)

The table is one file per area (tools/lint/areas/<area>/lint_paths.tsv, merged in area order): one
row per lint, its label, TAB, globs separated by spaces, in the file of an area that owns one of
the lint's scripts. `@name` rows define a glob set any row may name, in any file; the `*` row
selects every lint; both belong to build-gate. fnmatch globs: `*` crosses `/`; a path under mk/
counts as Makefile; `-` = no path beyond the scripts its gate_tier.sh block names.

The diff is the working tree against REV (default HEAD; tools/gate/rows_for_diff.py's
changed()), or the paths given. A lint is selected when a changed path matches its
globs in lint_paths.tsv or the `*` row's, or is a script its gate_tier.sh block names
(with the files beside it that share the script's stem). A block is the line of a
`lint "<label>"` call, through the `fi` of an `if lint ...; then`.
Deny by default: a changed path under tools/, or a .tsv or .baseline anywhere, that
no lint claims by a script glob or a narrow row glob (one naming a file, or a directory
below tools/<role>/) selects every lint.
Every run checks first: a lint of gate_tier.sh with no row, a row with no lint, or a file
under tools/ (or a .tsv, .baseline) that a lint's block, its scripts (not the globs: those are
data), the modules they import and the scripts they run name, and the lint does not declare,
exits 2: run the whole tier.
Only the tools/lib functions a script uses count; any other module counts whole.
"""

import ast
import fnmatch
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "../gate"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "."))
import area_tables  # noqa: E402
import rows_for_diff  # noqa: E402

ROOT = rows_for_diff.ROOT
TABLE = os.path.join(ROOT, "tools/lint/lint_paths.tsv")
GATE_TIER = os.path.join(ROOT, "tools/gate/gate_tier.sh")
CALL = re.compile(r'\blint "([^"]+)"')
SCRIPT = re.compile(r"tools/[\w/.*-]+")
DATA = (".tsv", ".baseline")
TOKEN = re.compile(r"[\w./*?-]+")
WILD = re.compile(r"[*?[]")
RUNNERS = {"run", "call", "check_call", "check_output", "Popen", "system", "getoutput", "spec_from_file_location",
           "run_path", "execv", "execvp"}


def read_table(path):
    """(where, line) of every line of the table: the per-area files, or one flat file."""
    return [("%s:%d" % (part, number), line) for part, number, line in area_tables.numbered(path)]


def text_table(text):
    return [("lint_paths.tsv:%d" % n, line) for n, line in enumerate(text.splitlines(), 1)]


def load_table(items):
    """(label -> globs, globs of the `*` row, errors) from (where, line) pairs; a set may be defined in any file."""
    raw, errors = {}, []
    for where, line in items:
        if not line.strip() or line.startswith("#"):
            continue
        key, _, rest = line.rstrip("\n").partition("\t")
        if not rest.split():
            errors.append("%s: %r has no globs (write - for none)" % (where, key))
        if key in raw:
            errors.append("%s: %r twice" % (where, key))
        else:
            raw[key] = (where, rest.split())
    sets = {}

    def expand(key, stack=()):
        if key in sets:
            return sets[key]
        where, tokens = raw[key]
        globs = []
        for g in tokens:
            if not g.startswith("@"):
                globs += [] if g == "-" else [g]
            elif g in stack + (key,):
                errors.append("%s: %s names itself" % (where, g))
            elif g not in raw:
                errors.append("%s: %s is not defined" % (where, g))
            else:
                globs += expand(g, stack + (key,))
        sets[key] = globs
        return globs

    rows = {k: expand(k) for k in raw if k != "*" and not k.startswith("@")}
    for k in raw:
        expand(k)
    return rows, sets.get("*", []), errors


def gate_lints(text, blocks=None):
    """label -> the script globs its block names, in gate_tier.sh order (blocks: label -> block text)."""
    out, lines, i = {}, text.splitlines(), 0
    while i < len(lines):
        m = CALL.search(lines[i])
        if not m or lines[i].lstrip().startswith("#"):
            i += 1
            continue
        block = [lines[i]]
        if re.search(r";\s*then\s*$", lines[i]):
            while i + 1 < len(lines) and lines[i].rstrip() != "fi":
                i += 1
                block.append(lines[i])
        scripts = []
        for s in SCRIPT.findall("\n".join(block)):
            scripts.append(s)
            if "*" not in s:
                scripts.append(os.path.splitext(s)[0] + ".*")
        out[m.group(1)] = list(dict.fromkeys(scripts))
        if blocks is not None:
            blocks[m.group(1)] = "\n".join(block)
        i += 1
    return out


def narrow(glob):
    """A glob that names a file, or files below tools/<role>/<x> (deny by default ignores the rest)."""
    fixed = WILD.split(glob, 1)[0]
    parts = fixed.split("/")
    return fixed == glob or (len(parts) >= 3 and parts[2] != "")


def guarded(path):
    return path.startswith("tools/") or path.endswith(DATA)


class Deps:
    """The files under tools/ (and the .tsv, .baseline anywhere) that scripts read, import or run."""

    def __init__(self, root=ROOT):
        self.root = root
        out = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"], cwd=root,
                             capture_output=True, text=True).stdout.splitlines()
        self.files = sorted(f for f in out if guarded(f) and os.path.isfile(os.path.join(root, f)))
        self.base, self.dirs = {}, {}
        for f in self.files:
            self.base.setdefault(os.path.basename(f), []).append(f)
            d = os.path.dirname(f)
            while d:
                self.dirs.setdefault(d, []).append(f)
                d = os.path.dirname(d)
        self.memo = {}

    def resolve(self, pat, sdir):
        key = (pat, sdir)
        if key not in self.memo:
            self.memo[key] = self._resolve(pat, sdir)
        return self.memo[key]

    def _resolve(self, pat, sdir):
        pat = re.sub(r"^(\*/|/)+", "", pat)
        if not re.search(r"[A-Za-z0-9_]{2}", WILD.sub("", pat)) or ("/" not in pat and "." not in pat):
            return set()
        wild = WILD.search(pat)
        if wild and "/" not in pat[:wild.start()]:
            return set()
        hits = set()
        for c in {pat, os.path.normpath(os.path.join(sdir, pat))}:
            if c.startswith(".."):
                continue
            if wild:
                hits.update(fnmatch.filter(self.files, c))
            elif c in self.base.get(os.path.basename(c), ()):
                hits.add(c)
            elif c.count("/") >= 2:
                hits.update(self.dirs.get(c, ()))
        if not hits and "/" not in pat and not wild and pat.endswith(DATA + (".json", ".py", ".sh")):
            hits.update(self.base.get(pat, ()))
        return hits

    def code(self, path):
        """A Python or shell file (not a table or a text the block or a script names)."""
        full = os.path.join(self.root, path)
        if path.endswith((".py", ".sh")) or not os.path.isfile(full):
            return os.path.isfile(full)
        if os.path.splitext(path)[1]:
            return False
        with open(full, "rb") as f:
            return f.read(2) == b"#!"

    def modules(self, name):
        rel = name.replace(".", "/")
        cands = self.base.get(rel.rsplit("/", 1)[-1] + ".py", []) + self.base.get("__init__.py", [])
        return [f for f in cands if f.endswith(("/" + rel + ".py", "/" + rel + "/__init__.py"))]

    def parse(self, path):
        """(imports [(module, names used or None)], reads, runs, symbols) of one file, memoised."""
        if path in self.memo:
            return self.memo[path]
        with open(os.path.join(self.root, path), errors="replace") as f:
            src = f.read()
        res = ([], set(), set(), None)
        if path.endswith(".py"):
            try:
                res = py_refs(ast.parse(src), path.startswith("tools/lib/"))
            except SyntaxError:
                res = ([], set(), set(TOKEN.findall(src)), None)
        else:
            res[2].update(t for l in src.splitlines() if not l.lstrip().startswith("#") for t in TOKEN.findall(l))
        self.memo[path] = res
        return res

    def of(self, scripts, text=""):
        """dep -> (the file that names it, how) for scripts and the block text that runs them."""
        out, queue = {}, [(s, None) for s in scripts]
        for t in TOKEN.findall("\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))):
            for d in self.resolve(t, ""):
                out.setdefault(d, ("gate_tier.sh", "names"))
        seen = set()
        while queue:
            path, used = queue.pop()
            if (path, used) in seen or not self.code(path):
                continue
            seen.add((path, used))
            imports, reads, runs, symbols = self.parse(path)
            if symbols is not None and used is not None:
                reads, runs, imports = symbols(used)
            for mod, names in imports:
                for d in self.modules(mod):
                    out.setdefault(d, (path, "imports"))
                    queue.append((d, names))
            for pats, how in ((reads, "reads"), (runs, "runs")):
                for p in pats:
                    for d in self.resolve(p, os.path.dirname(path)) - {path}:
                        out.setdefault(d, (path, how))
                        if how == "runs":
                            queue.append((d, None))
        return out


def _strings(n):
    """The path-like tokens of the string literals and string-building expressions under n."""
    found = []
    for sub in ast.walk(n):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            found += TOKEN.findall(sub.value)
        elif isinstance(sub, (ast.JoinedStr, ast.BinOp, ast.Call)):
            pat = _pattern(sub)
            if WILD.search(pat):
                found += TOKEN.findall(pat)
    return found


def _collect(node, attrs=None):
    """(reads, runs, names) under node; attrs gets each `name.attr` seen."""
    reads, runs, names = set(), set(), set()
    for n in ast.walk(node):
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            reads.update(TOKEN.findall(n.value))
        elif isinstance(n, ast.Name):
            names.add(n.id)
        elif isinstance(n, ast.Attribute) and attrs is not None and isinstance(n.value, ast.Name):
            attrs.append((n.value.id, n.attr))
        if isinstance(n, (ast.JoinedStr, ast.BinOp, ast.Call)):
            pat = _pattern(n)
            if WILD.search(pat):
                reads.update(TOKEN.findall(pat))
        if isinstance(n, ast.Call):
            f = n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "")
            if f in RUNNERS:
                runs.update(t for a in list(n.args) + [k.value for k in n.keywords] for t in _strings(a))
        elif isinstance(n, (ast.List, ast.Tuple)):
            if any((isinstance(e, ast.Constant) and e.value in ("python3", "python", "bash", "sh"))
                   or (isinstance(e, ast.Attribute) and e.attr == "executable") for e in n.elts):
                runs.update(t for e in n.elts for t in _strings(e))
    return reads, runs, names


def _pattern(n):
    """A string-building expression as a glob: what is not a literal becomes `*`."""
    if isinstance(n, ast.Constant) and isinstance(n.value, str):
        return n.value
    if isinstance(n, ast.JoinedStr):
        return "".join(_pattern(v) if isinstance(v, ast.Constant) else "*" for v in n.values)
    if isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Add, ast.Div)):
        return _pattern(n.left) + ("/" if isinstance(n.op, ast.Div) else "") + _pattern(n.right)
    if isinstance(n, ast.Call):
        f = n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "")
        if f in ("join", "Path", "PurePath", "joinpath") and n.args:
            return "/".join(_pattern(a) for a in n.args)
    return "*"


def py_refs(tree, by_symbol):
    bound, attrs = {}, []
    reads, runs, _ = _collect(tree, attrs)

    def imports_of(node):
        found = []
        for n in ast.walk(node):
            if isinstance(n, ast.Import):
                for a in n.names:
                    bound[a.asname or a.name.split(".")[0]] = a.name
                    found.append([a.name, set()])
            elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
                names = None if any(a.name == "*" for a in n.names) else {a.name for a in n.names}
                found.append([n.module, names])
                found += [["%s.%s" % (n.module, a.name), None] for a in n.names if a.name != "*"]
        return found

    def freeze(found):
        for base, attr in attrs:
            for imp in found:
                if base in bound and imp[0] == bound[base] and imp[1] is not None:
                    imp[1].add(attr)
        return [(m, frozenset(u) if u is not None else None) for m, u in found]

    whole = freeze(imports_of(tree))
    if not by_symbol:
        return whole, reads, runs, None
    table, always = {}, []
    for st in tree.body:
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            table[st.name] = _collect(st) + (imports_of(st),)
        elif isinstance(st, (ast.Assign, ast.AnnAssign)):
            targets = st.targets if isinstance(st, ast.Assign) else [st.target]
            for t in targets:
                for name in ast.walk(t):
                    if isinstance(name, ast.Name):
                        table[name.id] = _collect(st) + (imports_of(st),)
        elif not (isinstance(st, ast.Expr) and isinstance(st.value, ast.Constant)) and not (
                isinstance(st, ast.If) and "__main__" in ast.dump(st.test)):
            always.append(_collect(st) + (imports_of(st),))

    def symbols(used):
        """(reads, runs, imports) of the module-level code and of the symbols `used` reaches."""
        todo = set(table) if used is None else set(used) | {n for _, _, ns, _ in always for n in ns}
        done, r, x, found = set(), set(), set(), []
        for rr, xx, _, ii in always:
            r |= rr
            x |= xx
            found += ii
        while todo:
            name = todo.pop()
            if name in done or name not in table:
                continue
            done.add(name)
            rr, xx, ns, ii = table[name]
            r |= rr
            x |= xx
            found += ii
            todo |= ns & set(table)
        return r, x, freeze(found)

    return whole, reads, runs, symbols


def undeclared(rows, every, gate, blocks, deps=None):
    """[(label, file that names it, dep)] for each dep a lint does not declare."""
    deps = deps or Deps()
    out = []
    for label, scripts in gate.items():
        concrete = [g for g in scripts if not WILD.search(g)]
        for dep, (by, how) in sorted(deps.of(concrete, blocks.get(label, "")).items()):
            if not rows_for_diff.match(dep, every + scripts + rows.get(label, [])):
                out.append((label, by, "%s %s" % (how, dep)))
    return out


def check(rows, gate):
    errors = ["lint_paths.tsv has no row for %r (a lint of gate_tier.sh)" % k for k in gate if k not in rows]
    errors += ["lint_paths.tsv row %r names no lint of gate_tier.sh" % k for k in rows if k not in gate]
    return errors


def dead_globs(rows, every, tracked):
    """Row globs that name one file or directory by its literal path and match nothing tracked."""
    files = set(tracked)
    dirs = {f.rsplit("/", 1)[0] + "/" for f in tracked if "/" in f}
    return ["lint_paths.tsv row %r: %s names no tracked file" % (k, g)
            for k, globs in sorted(dict(rows, **{"*": every}).items()) for g in globs
            if not WILD.search(g) and g not in files and not any(d.startswith(g.rstrip("/") + "/") for d in dirs)]


def lint_subject(root, gate):
    """The files a lint_paths.tsv row is about: the scripts of its lint; none for a set or the `*` row."""
    tracked = subprocess.run(["git", "ls-files", "tools"], cwd=root, capture_output=True, text=True).stdout.split()
    scripts = {}

    def subject(fields):
        label = fields[0]
        if label not in scripts:
            scripts[label] = [] if label == "*" or label.startswith("@") else list(dict.fromkeys(
                f for g in gate.get(label, []) for f in tracked if rows_for_diff.match(f, [g])))
        return scripts[label]
    return subject


def misplaced(root, gate):
    """Rows of the per-area tables that sit in an area owning none of what they are about."""
    return (area_tables.misplaced(root, "tools/lint/lint_paths.tsv", lint_subject(root, gate))
            + area_tables.misplaced(root, "tools/lint/lint_select.tsv", lambda fields: fields[:1]))


def select(paths, rows, every, gate):
    """[(label, why)] in gate_tier.sh order."""
    for p in paths:
        if guarded(p) and not rows_for_diff.match(p, every) and not any(
                rows_for_diff.match(p, [g for g in scripts + rows.get(label, []) if narrow(g)])
                for label, scripts in gate.items()):
            return [(label, "%s: no lint claims it, every lint" % p) for label in gate]
    picked = []
    for label, scripts in gate.items():
        for p in paths:
            if rows_for_diff.match(p, every):
                why = "%s: every lint" % p
            elif rows_for_diff.match(p, scripts):
                why = "%s: its script" % p
            elif rows_for_diff.match(p, rows.get(label, [])):
                why = p
            else:
                continue
            picked.append((label, why))
            break
    return picked


def load(deps=True):
    rows, every, errors = load_table(read_table(TABLE))
    blocks = {}
    with open(GATE_TIER) as f:
        gate = gate_lints(f.read(), blocks)
    errors += check(rows, gate)
    tracked = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True).stdout.split()
    errors += dead_globs(rows, every, tracked)
    if deps and not errors:
        errors += ["%r does not declare what %s %s" % u for u in undeclared(rows, every, gate, blocks)]
    return rows, every, gate, errors


def expect_scan(expect):
    """Deps on a scratch tree: imports, tools/lib by function, joins, f-strings, runs, shell."""
    tree = {
        "tools/lib/libx.py": "import os\ndef a():\n    return os.path.join('tools/lint', 'a_data.tsv')\n"
                             "def b():\n    return 'tools/lint/b_data.tsv'\nTOP = 'tools/lint/c_data.tsv'\n"
                             "def c():\n    import lazy_used\n    return lazy_used\n"
                             "def d():\n    import lazy_unused\n    return lazy_unused\n",
        "tools/lint/one.py": "import subprocess\nimport libx\nfrom helper import H\nlibx.a()\nlibx.c()\n"
                             "subprocess.run(['python3', 'tools/build/run_me.py'])\nAPI = f'tools/lint/api/{H}.tsv'\n",
        "tools/lint/lazy_used.py": "import os\nos.path.join('tools/lint', 'lu.tsv')\n",
        "tools/lint/lazy_unused.py": "import os\nos.path.join('tools/lint', 'ln.tsv')\n",
        "tools/lint/helper.py": "import os\nH = open(os.path.join(os.path.dirname(__file__), 'h.tsv'))\n",
        "tools/build/run_me.py": "open('tools/build/r.tsv')\n",
        "tools/lint/two.sh": "#!/bin/sh\n# tools/lint/c_data.tsv in a comment\npython3 \"$(dirname \"$0\")/sub.py\"\n",
        "tools/lint/sub.py": "import os\nos.path.join(os.path.dirname(__file__), 's.tsv')\n",
    }
    for data in ("a_data", "b_data", "c_data", "h", "unrelated", "api/x", "lu", "ln"):
        tree["tools/lint/%s.tsv" % data] = ""
    tree["tools/build/r.tsv"] = tree["tools/lint/s.tsv"] = ""
    with tempfile.TemporaryDirectory() as tmp:
        for rel, text in tree.items():
            os.makedirs(os.path.dirname(os.path.join(tmp, rel)), exist_ok=True)
            with open(os.path.join(tmp, rel), "w") as f:
                f.write(text)
        subprocess.run(["git", "init", "-q", tmp], check=True)
        deps = Deps(tmp)
        one, two = set(deps.of(["tools/lint/one.py"])), set(deps.of(["tools/lint/two.sh"]))
    want = {"tools/lib/libx.py", "tools/lint/helper.py", "tools/lint/h.tsv", "tools/lint/a_data.tsv",
            "tools/build/run_me.py", "tools/build/r.tsv", "tools/lint/api/x.tsv"}
    expect("scan: imports (transitive), runs, joins, f-strings", want <= one)
    expect("scan: an unused tools/lib function or constant, an unread table, not counted",
           not one & {"tools/lint/b_data.tsv", "tools/lint/c_data.tsv", "tools/lint/unrelated.tsv"})
    expect("scan: a tools/lib import inside a used function is followed, one inside an unused function is not",
           {"tools/lint/lazy_used.py", "tools/lint/lu.tsv"} <= one
           and not one & {"tools/lint/lazy_unused.py", "tools/lint/ln.tsv"})
    expect("scan: a shell script's python3 run, and what it reads; not its comments",
           {"tools/lint/sub.py", "tools/lint/s.tsv"} <= two and "tools/lint/c_data.tsv" not in two)


def self_test():
    bad = []

    def expect(what, ok):
        print("  %-60s %s" % (what, "ok" if ok else "FAIL"))
        if not ok:
            bad.append(what)

    gate = gate_lints('lint "a" && { python3 tools/lint/a_lint.py; }\n'
                      'if lint "b"; then\n    python3 tools/lint/b.py\n    bash tools/zz/*.sh\nfi\n'
                      '# lint "c" in a comment\n[ "$tier" = n0 ] && python3 tools/lint/n0.py\n')
    expect("blocks: one-liner and if..fi, comment and n0 lines skipped",
           list(gate) == ["a", "b"] and "tools/lint/b.py" in gate["b"] and "tools/zz/*.sh" in gate["b"])
    rows, every, errs = load_table(text_table("@s\t*.rs\n*\ttools/lib/**\na\tkernel/** @s\nb\t-\n"))
    expect("table: sets expand, - is empty", not errs and rows == {"a": ["kernel/**", "*.rs"], "b": []})
    sel = lambda paths: [k for k, _ in select(paths, rows, every, gate)]  # noqa: E731
    expect("a path selects its lint and not another", sel(["kernel/x.c"]) == ["a"])
    expect("a set glob selects", sel(["crates/y/src/z.rs"]) == ["a"])
    expect("a script selects its lint, and its data file", sel(["tools/lint/b.py"]) == ["b"]
           and sel(["tools/lint/a_lint.tsv"]) == ["a"])
    expect("the * row selects every lint", sel(["tools/lib/azos_tools.py"]) == ["a", "b"])
    expect("an unmapped path selects none", sel(["README.md"]) == [])
    expect("the check passes on a matching table", check(rows, gate) == [])
    tracked = ["kernel/x.c", "tools/lint/a_lint.py", "docs/y.md"]
    expect("dead globs: a literal path no file has is named; files, dirs and wildcards are not",
           dead_globs({"a": ["kernel/x.c", "kernel", "docs/", "tools/*/a_lint.py", "tools/lint/gone.py"]}, ["docs/y.md"], tracked)
           == ["lint_paths.tsv row 'a': tools/lint/gone.py names no tracked file"]
           and dead_globs({}, ["no/such.c"], tracked) == ["lint_paths.tsv row '*': no/such.c names no tracked file"])
    expect("canary: an emptied table fails the check", len(check(load_table([])[0], gate)) == 2)
    expect("canary: an undefined set, a row with no globs", len(load_table(text_table("a\t@x\nb\t\n"))[2]) == 2)

    expect("deny by default: a new tools/ file no glob names selects every lint",
           sel(["tools/lint/zz_new_helper.py"]) == ["a", "b"])
    expect("... and one only a broad glob names", sel(["tools/zz/x.sh"]) == ["a", "b"])
    expect("... and a new table outside tools/", sel(["crates/y/z.tsv"]) == ["a", "b"])
    expect("narrow globs: a file, a stem, a dir below tools/<role>/; not tools/<role>/**",
           [narrow(g) for g in ("tools/zz/x.tsv", "tools/zz/x.*", "tools/zz/api/**", "tools/zz/**", "*.rs")]
           == [True, True, True, False, False])
    expect_scan(expect)

    real_rows, real_every, real_gate, errs = load()
    expect("the real table and gate_tier.sh agree (%d lints)" % len(real_gate), not errs and len(real_gate) > 0)
    for e in errs:
        print("      " + e)
    slow = ("neverallow presets", "profile-cut lint")
    hit = lambda path: [k for k, _ in select([path], real_rows, real_every, real_gate) if k in slow]  # noqa: E731
    expect("a leaf crate manifest selects the profile-cut lint only (cargo tree reads it)",
           hit("crates/drivers/zz/Cargo.toml") == ["profile-cut lint"])
    expect("a host suite's own lock selects no profile-cut lint", "profile-cut lint" not in hit("tests/host/zz/Cargo.lock"))
    expect("the root, kernel, topology and limits manifests and the lock select both",
           all(sorted(hit(f)) == sorted(slow) for f in ("Cargo.toml", "kernel/Cargo.toml", "Cargo.lock",
                                                       "crates/core/topology/Cargo.toml", "crates/core/limits/Cargo.toml")))
    pairs = [fields for _, _, fields in area_tables.rows(os.path.join(HERE, "lint_select.tsv"))]
    missed = ["%s -> %s" % (p, label) for p, label in pairs
              if label not in [k for k, _ in select([p], real_rows, real_every, real_gate)]]
    expect("each of the %d lint_select.tsv files selects its lint" % len(pairs), pairs and not missed)
    for m in missed:
        print("      not selected: " + m)
    every_label = list(real_gate)
    for new in ("tools/lint/zz_unmapped_helper.py", "tools/build/zz_unmapped.py", "config/zz_unmapped.tsv"):
        expect("new %s selects all %d lints" % (new, len(every_label)),
               [k for k, _ in select([new], real_rows, real_every, real_gate)] == every_label)
    table = "".join(area_tables.lines(TABLE))
    path, label = next((p, k) for p, k in pairs if re.search(r"(?m)^%s\t.* %s( |$)" % (re.escape(k), re.escape(p)), table))
    with tempfile.TemporaryDirectory() as tmp:
        cut = os.path.join(tmp, "lint_paths.tsv")
        with open(cut, "w") as o:
            o.write(re.sub(r"(?m)^(%s\t.*) %s( |$)" % (re.escape(label), re.escape(path)), r"\1\2", table))
        r = subprocess.run([sys.executable, __file__, "--check", "--table", cut], capture_output=True, text=True)
        expect("canary: %s cut from %r, --check exits 2 naming it" % (path, label),
               r.returncode == 2 and "%r" % label in r.stderr and path in r.stderr)
        with open(cut, "w") as o:
            o.write(re.sub(r"(?m)^(%s\t.*)$" % re.escape(label), r"\1 tools/zz_no_such_file.py", table, count=1))
        r = subprocess.run([sys.executable, __file__, "--check", "--table", cut], capture_output=True, text=True)
        expect("canary: a glob naming no file added to %r, --check exits 2 naming it" % label,
               r.returncode == 2 and "tools/zz_no_such_file.py names no tracked file" in r.stderr)
    with tempfile.TemporaryDirectory() as tmp:
        for rel, text in (("MAINTAINERS.tsv", "**\tbuild-gate\ntools/zz/**\tzz\n"),
                          ("tools/lint/areas/build-gate/lint_paths.tsv", "b\t*.rs\n"),
                          ("tools/lint/areas/zz/lint_paths.tsv", "a\t*.rs\n"),
                          ("tools/lint/areas/build-gate/lint_select.tsv", "tools/zz/x.sh\tb\n")):
            os.makedirs(os.path.dirname(os.path.join(tmp, rel)), exist_ok=True)
            with open(os.path.join(tmp, rel), "w") as o:
                o.write(text)
        subprocess.run(["git", "init", "-q", tmp], check=True)
        for rel in ("tools/zz/b.py", "tools/lint/a_lint.py"):
            os.makedirs(os.path.dirname(os.path.join(tmp, rel)), exist_ok=True)
            open(os.path.join(tmp, rel), "w").close()
        subprocess.run(["git", "add", "-A"], cwd=tmp, check=True)
        wrong = misplaced(tmp, {"a": ["tools/lint/a_lint.py"], "b": ["tools/zz/b.py"]})
        expect("canary: a lint row and a path row placed in the wrong area are refused", len(wrong) == 3
               and "row of build-gate, belongs to zz: b" in wrong[0] and "row of zz, belongs to build-gate: a" in wrong[1]
               and "row of build-gate, belongs to zz: tools/zz/x.sh" in wrong[2])
    tool = os.path.join(HERE, "lint_touched.sh")
    env = dict(os.environ, GATE_DRY="1", LINT_FILES="tools/lint/areas/build-gate/hooks.tsv")
    r = subprocess.run(["bash", tool], env=env, capture_output=True, text=True)
    lines = r.stdout.splitlines()
    expect("lint_touched.sh dry run: hooks.tsv selects the hooks lint",
           r.returncode == 0 and any(l.split()[:2] == ["hooks", "lint"] for l in lines))
    expect("... and not the zbc crc constants", not any("zbc crc" in l for l in lines))
    expect("... and runs none", not any(l.rstrip().endswith(" s") for l in lines))
    env["LINT_FILES"] = "README.unmapped"
    r = subprocess.run(["bash", tool], env=env, capture_output=True, text=True)
    anywhere = {k for k, g in real_rows.items() if "*" in g}
    got = {l.split("  ")[1].strip() for l in r.stdout.splitlines() if l.startswith("  ")}
    expect("an unmapped path selects only the %d every-path lints" % len(anywhere), r.returncode == 0 and got == anywhere)
    with tempfile.TemporaryDirectory() as tmp:
        env["LINT_TABLE"] = os.path.join(tmp, "lint_paths.tsv")
        with open(env["LINT_TABLE"], "w") as o:
            o.write(re.sub(r"(?m)(?<=\t)\*$", " ".join(Deps().files), table))
        r = subprocess.run(["bash", tool], env=env, capture_output=True, text=True)
        expect("... and with those narrowed to the files they read, 0 lints selected, exit 0",
               r.returncode == 0 and "0 lints selected" in r.stdout)
        open(env["LINT_TABLE"], "w").close()
        r = subprocess.run(["bash", tool], env=env, capture_output=True, text=True)
        expect("canary: an emptied map refuses to select (exit 2)", r.returncode == 2)
    with tempfile.TemporaryDirectory() as tmp:
        for d in ("tools/lint", "tools/gate"):
            os.makedirs(os.path.join(tmp, d))
        copy = os.path.join(tmp, "tools/lint/lint_touched.sh")
        shutil.copy(tool, copy)
        with open(os.path.join(tmp, "tools/lint/lint_select.py"), "w") as o:
            o.write("print('alpha\\twhy')\nprint('beta lint\\twhy')\n")
        with open(os.path.join(tmp, "tools/gate/gate_tier.sh"), "w") as o:
            o.write('if [ "$GATE_LINT_ONLY" = alpha ]; then echo "  alpha...ok"; exit 0; fi\n'
                    'echo "  beta lint...FAIL"; echo "      boom"; exit 1\n')
        env = dict(os.environ, LINT_FILES="x", GATE_BASE="HEAD", GATE_LINT_JOBS="2", BUILDQ="0")
        r = subprocess.run(["bash", copy], env=env, capture_output=True, text=True)
        rows = [l.split() for l in r.stdout.splitlines() if l.endswith(" s")]
        expect("GATE_LINT_JOBS=2: a timed row per lint in selection order, the red one with its output, exit 1",
               r.returncode == 1 and [x[:2] for x in rows] == [["alpha", "ok"], ["beta", "lint"]] and "boom" in r.stdout
               and r.stdout.rstrip().endswith("2 jobs"))
        r = subprocess.run(["bash", copy], env=dict(env, GATE_LINT_JOBS="0"), capture_output=True, text=True)
        expect("canary: GATE_LINT_JOBS=0 is refused (exit 2)", r.returncode == 2)
    r = subprocess.run(["bash", GATE_TIER, "lints"], env=dict(os.environ, GATE_LINT_ONLY="conflict markers"),
                       capture_output=True, text=True)
    ran = [l for l in r.stdout.splitlines() if "..." in l]
    expect("GATE_LINT_ONLY runs that lint of gate_tier.sh alone", len(ran) == 1 and "conflict markers" in ran[0])
    print("lint_select self-test: %s" % ("FAIL: " + ", ".join(bad) if bad else "ok"))
    return 1 if bad else 0


def main(argv):
    global TABLE
    if "--table" in argv:
        TABLE = argv[argv.index("--table") + 1]
    if "--self-test" in argv:
        return self_test()
    rows, every, gate, errors = load()
    for e in errors:
        print("lint_select: " + e, file=sys.stderr)
    if errors:
        return 2
    if "--check" in argv:
        wrong = misplaced(ROOT, gate)
        for e in wrong:
            print("lint_select: " + e, file=sys.stderr)
        if wrong:
            return 1
        print("lint_select: %d lints, each with a row that declares what its scripts read" % len(gate))
        return 0
    if "--files" in argv:
        paths = [a for a in argv[argv.index("--files") + 1:] if not a.startswith("--")]
    else:
        base = argv[argv.index("--base") + 1] if "--base" in argv else "HEAD"
        paths = rows_for_diff.changed(base)
    for label, why in select(paths, rows, every, gate):
        print("%s\t%s" % (label, why) if "--explain" in argv else label)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
