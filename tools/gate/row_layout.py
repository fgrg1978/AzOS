# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""At each call in the engine, show inventory tools the original shell scope."""
import os
import re
import shlex
import sys
from collections import defaultdict
from functools import lru_cache
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import maintainers_lint  # noqa: E402
import mutate  # noqa: E402

MAIN = azos_tools.GATE_MAIN
ROWS = "tools/gate/rows"
NAME = r"gate_rows_[a-z0-9_]+"
CALL = re.compile(r'^\s*(' + NAME + r') "\$@"\n$')
WORDS = re.compile(r"[a-z][a-z0-9_]*=[\"'(]")
ROW = re.compile(r"\s*(?:[A-Z_]+=\S* )*(?:par|par_row|host_job)\s")
DEF = re.compile(r'^(' + NAME + r')\(\) \{\n$')
END = "} # gate rows\n"
# Engine helpers named like a row runner that record a verdict, not run a row.
NOT_RUNNERS = frozenset({"skip_row"})


def part_name(rel):
    """`rows/<area>.sh` -> <area>; a drop-in `rows/<area>.d/<name>.sh` -> <area>.d/<name>."""
    return rel[len(ROWS) + 1:-len(".sh")]


def part_area(part):
    return part.partition(".d/")[0]


def source(part):
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*(\.d/[a-z0-9][a-z0-9_-]*)?", part):
        raise ValueError(f"invalid area name: {part!r}")
    return f'. "$CI_GATE_SRC/rows/{part}.sh" || exit 2\n'


def sections(root, sources):
    """Yield (path, physical start line, consecutive lines) in execution order."""
    files = {rel: (Path(root) / rel).read_text().splitlines(keepends=True) for rel in sources}
    engine = files.pop(MAIN)
    loads = [line for line in engine if line.startswith('. "$CI_GATE_SRC/rows/')]
    if not loads and not any(CALL.fullmatch(line) for line in engine) and not any(
            DEF.fullmatch(line) for lines in files.values() for line in lines):
        # Also used for inventories of older checkouts.
        for rel, lines in [(MAIN, engine), *files.items()]:
            if lines and not lines[-1].endswith("\n"):
                lines[-1] += "\n"
            yield rel, 1, lines
        return

    if loads != [source(part_name(rel)) for rel in sorted(files)]:
        raise ValueError("ci_check.sh must source every rows/*.sh and rows/*.d/*.sh once in name order")
    blocks = {}
    for rel, lines in files.items():
        i = 0
        while i < len(lines):
            if not lines[i].strip() or lines[i].startswith("#"):
                i += 1
                continue
            if WORDS.match(lines[i]):
                # Words several sections type, up to the next blank line.
                while i < len(lines) and lines[i].strip():
                    if ROW.match(lines[i]):
                        raise ValueError(f"{rel}:{i + 1}: a row outside its section")
                    i += 1
                continue
            match = DEF.fullmatch(lines[i])
            if not match:
                raise ValueError(f"{rel}:{i + 1}: expected a gate row section")
            name = match[1]
            if name in blocks:
                raise ValueError(f"{rel}:{i + 1}: duplicate section {name}")
            end = lines.index(END, i + 1)
            blocks[name] = rel, i + 2, lines[i + 1:end]
            i = end + 1
    start = 0
    for i, line in enumerate(engine):
        call = CALL.fullmatch(line)
        if call or line in loads:
            if start < i:
                yield MAIN, start + 1, engine[start:i]
            if call:
                if call[1] not in blocks:
                    raise ValueError(f"{MAIN}:{i + 1}: missing or repeated section {call[1]}")
                yield blocks.pop(call[1])
            start = i + 1
    if start < len(engine):
        yield MAIN, start + 1, engine[start:]
    if blocks:
        raise ValueError("uncalled gate row section: " + next(iter(blocks)))


def path_owner(root):
    rules = maintainers_lint.read_table(Path(root) / "MAINTAINERS.tsv")

    @lru_cache(maxsize=None)
    def owner(path):
        _, doubles, owners, _ = maintainers_lint.judge([path], rules)
        if doubles:
            raise ValueError(f"ambiguous MAINTAINERS owner for {path}")
        return owners.get(path)

    return owner


def row_areas(root, rows, manifest, placed=None):
    """Resolve the path tested by a call through the same rules as the file lint.

    `placed` ({line: area}) is where each call is written: that area keeps the row when it owns a
    dependency common to all iterations of its shell template. Several areas may own one, and which
    comes first changes with the inferred closure, so the order must not move a row.
    Otherwise prefer the file a mutant row breaks and that mutant's suite, then the row's host suite, then a
    row-specific gate script, then the first owned dependency.
    """
    owner = path_owner(root)
    mutants = mutate.group(mutate.read_mutants(root))
    by_line = defaultdict(list)
    for row in rows:
        by_line[row["line"]].append(row)
    result = {}
    for line, variants in by_line.items():
        row = variants[0]
        deps = [manifest[r["key"]][1].split() for r in variants]
        common = set(deps[0]).intersection(*deps[1:])
        suite_paths = ["tests/host/" + a + "/Cargo.toml" for a in row["args"]
                       if re.fullmatch(r"[\w-]+-tests|flight-sim", a)]
        shared = [p for p in deps[0] if p in common]
        broken = mutants.get(row["args"][1], []) if row["fn"] == "mutant_row" and len(row["args"]) > 1 else []
        broken_paths = [m["file"] for m in broken] + [
            (m["suite"] if "/" in m["suite"] else "tests/host/" + m["suite"]) + "/Cargo.toml" for m in broken]
        paths = (broken_paths + suite_paths + [p for p in shared if p.startswith("tests/host/")] +
                 [p for p in shared if p.startswith("tools/gate/") and p in row["body"]
                  and (owner(p) != "gate" or p.endswith(("_row.py", "_row.sh")))] + shared)
        # Some legacy records carry only '-' but their runner names its suite.
        if not any(p != "-" for p in paths):
            paths += ["tests/host/" + p + "/Cargo.toml"
                      for p in re.findall(r"\b([\w-]+-tests)\b", row["body"])]
        owners = [area for area in map(owner, paths) if area]
        here = (placed or {}).get(line)
        result[line] = here if here in owners else next(iter(owners), "gate")
    return result


def call_end(lines, start):
    """Include continuations and the multi-line quoted scripts passed to rows."""
    buf = ""
    for i in range(start, len(lines)):
        buf += lines[i]
        if lines[i].endswith("\\\n"):
            continue
        try:
            shlex.split(buf, comments=True)
        except ValueError:
            continue
        return i + 1
    raise ValueError(f"unfinished row at line {start + 1}")


def direct_sites(root, text, rows):
    """Serial checks predate the keyed inventory. Use their actual suite or tool."""
    import gate_rows

    lines = text.splitlines(keepends=True)
    fns = gate_rows.functions(text)
    inside = {n for a, b, _ in fns.values() for n in range(a, b + 1)}
    starts = {r["line"] - 1 for r in rows}
    indexed = {i for start in starts for i in range(start, call_end(lines, start))}
    owner = path_owner(root)
    end = 0
    for i, line in enumerate(lines):
        inline = re.match(r'^\s*\w+\(\) \{.*\}; ci_row "([^"]+)"', line)
        if i < end or (i + 1 in inside and not inline) or i in indexed:
            continue
        direct = re.match(r'^\s*(ci_row|test_host_features|test_host|build_board|build)\s+"([^"]+)"', line)
        guard = re.match(r'^\s*if ci_row_begin "([^"]+)"; then', line)
        bare = gate_rows.LABEL_RE.match(line)
        runner = re.match(r"^\s*([a-z][a-z0-9_]*_rows?)\s+", line)
        scheduled = re.match(r'^\s*(?:\[[^\n]+?\] && )?(par|host_job)\s+', line)
        loop_guard = re.match(r'^\s*ci_row_begin "([^"]+)" \|\| \{ ci_row_end; continue; \}', line)
        if inline:
            label, fn, end = inline[1], "", i + 1
        elif loop_guard:
            # The skip must continue the loop in the same shell frame.
            label, fn = loop_guard[1], ""
            i = next(j for j in range(i - 1, -1, -1) if lines[j].lstrip().startswith("for "))
            indent = re.match(r"[ \t]*", lines[i])[0]
            end = lines.index(indent + "done\n", i + 1) + 1
        elif guard:
            label, fn = guard[1], ""
            j = next((j for j in range(i + 1, len(lines)) if re.search(r"\bci_row_end\s*$", lines[j])), None)
            if j is None:
                raise ValueError(f"unfinished ci_row_begin at line {i + 1}")
            end = j + (2 if lines[j].strip() == "ci_row_end" else 1)
        elif direct:
            end = call_end(lines, i)
            label = direct[2]
            words = gate_rows.split_tolerant(line)
            fn = words[2] if direct[1] == "ci_row" else direct[1]
        elif bare and i + 1 < len(lines) and lines[i + 1].startswith("if "):
            label, fn = bare[1], ""
            end = lines.index("fi\n", i + 1) + 1
        elif runner and runner[1] in fns and runner[1] not in NOT_RUNNERS:
            label = fn = runner[1]
            end = call_end(lines, i)
        elif scheduled:
            words = gate_rows.split_tolerant(line[scheduled.end():])
            if len(words) < 2:
                raise ValueError(f"unfinished row at line {i + 1}")
            label, fn = words[:2] if scheduled[1] == "par" else words[1::-1]
            end = call_end(lines, i)
        else:
            continue
        # A continued environment assignment applies to this command alone.
        while i and lines[i - 1].endswith("\\\n"):
            i -= 1
        call = "".join(lines[i:end])
        body = fns.get(fn, (0, 0, ""))[2] if fn not in ("build", "build_board", "test_host", "test_host_features") else ""
        paths = gate_rows.PATH_RE.findall(gate_rows._code(call + "\n" + body))
        probes = [probe for p in paths for probe in (p + "/Cargo.toml", p)
                  if probe == p or "." not in p.rsplit("/", 1)[-1]]
        area = next((owner(p) for p in probes if owner(p)), "gate")
        yield i, end, area, label, fn
