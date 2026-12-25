#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Move files and directories and rewrite every path that names them, in one step.

MOVES file: `SOURCE<TAB>DESTINATION[<TAB>OWNER]`, `#` lines and blanks ignored; a directory ends in `/`.
A move keeps the owner the table gave the file, unless OWNER names the area that owns the destination.

  move_paths.py MOVES --apply            git mv, then rewrite tables, gate rows, service map, MAINTAINERS,
                                         Cargo.toml `path`, include!/#[path], Kconfig `source`, docs; re-place
                                         per-area baseline rows; run the generators that have a writer
  move_paths.py MOVES --check [--against REV]
                                         nothing names a source any more; every path-keyed baseline row names
                                         an existing file; with --against, the rows equal REV's rows re-keyed
                                         (no counter changed, none added or lost)
  move_paths.py MOVES --replay BRANCH --base REV --onto REV
                                         the changes of BRANCH since BASE, replayed on ONTO (a tree where MOVES
                                         is applied): prints the commit; a conflict lists its files
  move_paths.py MOVES --docs FILE...     rewrite the paths in files outside the tree (briefs, cards)
  move_paths.py --oracle OLD NEW         apply the renames git finds between two revisions to the table files of
                                         OLD and compare them with the ones of NEW

Only tracked text files are rewritten; third_party/ is left alone and reported. A path is a token: it is not
preceded by a path character and not followed by one, so `a/b.rs` never rewrites `a/b.rs.bak`.
"""
import argparse
import os
import posixpath
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import area_tables  # noqa: E402
import maintainers_lint  # noqa: E402

SKIP_DIRS = ("third_party/",)
RELOCATED = ("file_size.tsv", "unsafe_debt.tsv", "test_names.tsv", "mmio_accessors.tsv", "duplication.tsv",
             "unsafe_budget.tsv", "unsafe_address.tsv", "unsafe_address_ok.tsv")
WRITERS = (("tools/gate/gen_driver.py", "--write"), ("tools/gate/gate_rows.py", "--write"))
TABLE_NAMES = re.compile(r"(\.tsv|\.baseline)\Z|(\A|/)(MAINTAINERS|Kconfig[^/]*|Cargo\.toml)\Z")
BOUND_BEFORE = r"(?:(?<![\w./-])|(?<=\)/)|(?<=\}/))"
BOUND_AFTER = r"(?![\w-]|\.\w)"
INCLUDE = r"""(?P<rpre>(?:include|include_str|include_bytes)!\(\s*|#\[path\s*=\s*)"(?P<rel>[^"]+)\""""
CARGO_PATH = r"""(?P<cpre>\bpath\s*=\s*)"(?P<crel>[^"]+)\""""


def git(root, *args, check=True):
    done = subprocess.run(["git", "-C", str(root)] + list(args), capture_output=True, text=True)
    if check and done.returncode:
        raise RuntimeError("git %s: %s" % (" ".join(args), done.stderr.strip()))
    return done.stdout


def read_moves(path):
    moves = []
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split("\t")
        if len(fields) not in (2, 3) or not all(fields):
            raise ValueError("%s:%d: want SOURCE<TAB>DESTINATION[<TAB>OWNER]" % (path, number))
        moves.append((fields[0].rstrip("/"), fields[1].rstrip("/"), fields[2] if len(fields) == 3 else None,
                      fields[0].endswith("/")))
    return moves


class Plan:
    """What moves, and how a path or a text changes with it."""

    def __init__(self, moves, tracked, validate=True):
        self.moves = moves
        self.tracked = sorted(tracked)
        self.dirs = {}
        self.files = {}
        self.owner_of = {}
        for src, dst, owner, is_dir in moves:
            if is_dir:
                self.dirs[src] = dst
            else:
                self.files[src] = dst
            self.owner_of[src] = owner
        self.map = {}
        for path in self.tracked:
            new = self.new_path(path)
            if new != path:
                self.map[path] = new
        if validate:
            self.validate()
        self.token = re.compile(BOUND_BEFORE + "(?P<tok>" + "|".join(
            re.escape(s) for s in sorted(list(self.dirs) + list(self.files), key=len, reverse=True)) + ")" + BOUND_AFTER)

    def new_path(self, path):
        if path in self.files:
            return self.files[path]
        parts = path.split("/")
        for n in range(len(parts), 0, -1):
            head = "/".join(parts[:n])
            if head in self.dirs:
                return self.dirs[head] + path[len(head):]
        return path

    def validate(self):
        problems = []
        known = set(self.tracked)
        for src, dst, _, is_dir in self.moves:
            hit = [p for p in self.tracked if p == src or p.startswith(src + "/")]
            if not hit or (not is_dir and src not in known):
                problems.append("%s: no tracked file to move" % src)
            if is_dir and src in known:
                problems.append("%s: listed as a directory, tracked as a file" % src)
        targets = {}
        for old, new in self.map.items():
            if new in targets:
                problems.append("%s and %s both move to %s" % (targets[new], old, new))
            targets[new] = old
            if new in known and new not in self.map:
                problems.append("%s: destination of %s already exists" % (new, old))
        if problems:
            raise ValueError("\n".join(problems))

    def source_of(self, path):
        """The MOVES source that covers a tracked path."""
        if path in self.files:
            return path
        parts = path.split("/")
        for n in range(len(parts), 0, -1):
            if "/".join(parts[:n]) in self.dirs:
                return "/".join(parts[:n])
        return None

    def rewrite(self, old_path, text):
        """The text of the file at old_path, as it reads after the moves."""
        new_path = self.new_path(old_path)
        here_old, here_new = posixpath.dirname(old_path), posixpath.dirname(new_path)
        name = posixpath.basename(old_path)

        def relative(m, pre, rel):
            if rel.startswith("/") or "$" in rel or "{" in rel:
                return m.group(0)
            target = posixpath.normpath(posixpath.join(here_old, rel))
            if target.startswith(".."):
                return m.group(0)
            new = posixpath.relpath(self.new_path(target), here_new or ".")
            if new == posixpath.normpath(rel):
                return m.group(0)
            return '%s"%s"' % (m.group(pre), new)

        def sub(m):
            if m.groupdict().get("rel"):
                return relative(m, "rpre", m.group("rel"))
            if m.groupdict().get("crel"):
                return relative(m, "cpre", m.group("crel"))
            return self.new_path(m.group("tok"))

        extra = INCLUDE if old_path.endswith(".rs") else CARGO_PATH if name == "Cargo.toml" else None
        pattern = re.compile(extra + "|" + self.token.pattern) if extra else self.token
        return pattern.sub(sub, text)

    def leftovers(self, files):
        """(file, line number, line) that still name a source path."""
        found = []
        sources = sorted(list(self.dirs) + list(self.files), key=len, reverse=True)
        for path, text in files:
            for number, line in enumerate(text.splitlines(), 1):
                if any(s in line for s in sources) and self.token.search(line):
                    found.append((path, number, line.strip()[:160]))
        return found


def tracked_files(root):
    return [p for p in git(root, "ls-files", "-z").split("\0") if p]


def is_text(data):
    return b"\0" not in data


def read_tree(root, paths):
    out = {}
    for path in paths:
        try:
            data = (Path(root) / path).read_bytes()
        except OSError:
            continue
        if is_text(data):
            out[path] = data.decode("utf-8", errors="surrogateescape")
    return out


def owners_of(rules, files):
    missing, ambiguous, owner, _ = maintainers_lint.judge(sorted(files), rules)
    if missing or ambiguous:
        raise ValueError("ownership: unowned %s, ambiguous %s" % (list(missing)[:3], dict(list(dict(ambiguous).items())[:3]) if ambiguous else []))
    return owner


def table_files(root):
    """MAINTAINERS.d/*.tsv when the directory exists, else the flat MAINTAINERS.tsv."""
    shards = sorted((Path(root) / "MAINTAINERS.d").glob("*.tsv"))
    return [str(p) for p in shards] or [str(Path(root) / "MAINTAINERS.tsv")]


def read_rules(root, texts=None):
    """The ownership rules of a tree; texts maps a root-relative table file to text that replaces its content."""
    texts = texts or {}
    with tempfile.TemporaryDirectory() as tmp:
        flat = Path(tmp) / "MAINTAINERS.tsv"
        flat.write_text("".join(
            texts.get(os.path.relpath(name, root), Path(name).read_text(encoding="utf-8")) for name in table_files(root)),
            encoding="utf-8")
        return maintainers_lint.read_table(flat)


def add_owner_rows(root, plan, before, written):
    """Rows that keep (or give) each moved file the owner the MOVES file says."""
    sharded = (Path(root) / "MAINTAINERS.d").is_dir()
    fixes = []
    after_rules = read_rules(root, written)
    new_files = [plan.new_path(p) for p in plan.tracked]
    after = owners_of(after_rules, new_files)
    for old in plan.tracked:
        new = plan.new_path(old)
        wanted = plan.owner_of.get(plan.source_of(old)) or before[old]
        if after[new] != wanted:
            if new == old:
                raise ValueError("rewriting changed the owner of %s: %s -> %s" % (old, before[old], after[new]))
            fixes.append((new, wanted))
    for new, owner in fixes:
        if sharded:
            rel = "MAINTAINERS.d/%s.tsv" % owner
        else:
            rel = "MAINTAINERS.tsv"
        prior = written.get(rel)
        if prior is None:
            path = Path(root) / rel
            prior = path.read_text(encoding="utf-8") if path.exists() else (
                "# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only\n"
                "# SPDX-FileCopyrightText: 2026 Fernando Rodriguez\n")
        written[rel] = prior.rstrip("\n") + "\n%s\t%s\n" % (new, owner)
    return fixes


def partition(root, name, rows):
    """area -> rows of a per-area baseline, by the owner of the file each row names."""
    column = area_tables.TABLES[name]
    column = column if isinstance(column, int) else column[0]
    fields = [row.rstrip("\n").split("\t") for row in rows]
    paths = [("Cargo.toml" if f[0].startswith("@") else posixpath.join(f[0], "Cargo.toml")) if name == "unsafe_budget.tsv"
             else f[column] for f in fields]
    owner = owners_of(read_rules(root), paths)
    parts = {}
    for path, row in zip(paths, rows):
        parts.setdefault(owner[path], []).append(row)
    return parts


def relocate_rows(root):
    """Move a row of a per-area baseline to the shard of the area that now owns its file."""
    moved = []
    for name in RELOCATED:
        if name not in area_tables.TABLES:
            continue
        parts = area_tables.shards(Path(root) / "tools/lint" / name)
        if not parts:
            continue
        current = {}
        headers = {}
        for part in parts:
            area = part.parent.name
            text = part.read_text(encoding="utf-8").splitlines(keepends=True)
            headers[area] = [l for l in text if l.startswith("#")]
            current[area] = [l for l in text if l.strip() and not l.startswith("#")]
        wanted = partition(root, name, [l for rows in current.values() for l in rows])
        for area in sorted(set(current) | set(wanted)):
            have, want = current.get(area, []), wanted.get(area, [])
            if sorted(have) == sorted(want):
                continue
            keep = [l for l in have if l in want]
            rows = keep + [l for l in want if l not in keep]
            if have == sorted(have):
                rows = sorted(rows)
            path = Path(root) / "tools/lint/areas" / area / name
            path.parent.mkdir(parents=True, exist_ok=True)
            head = headers.get(area) or next(iter(headers.values()))
            if rows:
                path.write_text("".join(head) + "".join(rows), encoding="utf-8")
            elif path.exists():
                path.unlink()
            moved.append("%s/%s: %d -> %d rows" % (area, name, len(have), len(rows)))
    return moved


def merge_collisions(text):
    """Equal rows collapse; rows of one key that differ only in their last counter are summed."""
    seen = {}
    out = []
    changed = False
    for line in text.splitlines(keepends=True):
        if not line.strip() or line.startswith("#") or "\t" not in line:
            out.append(line)
            continue
        fields = line.rstrip("\n").split("\t")
        key = tuple(fields[:-1]) if fields[-1].isdigit() else tuple(fields)
        if key in seen:
            index = seen[key]
            prior = out[index].rstrip("\n").split("\t")
            if fields[-1].isdigit() and prior[-1].isdigit():
                prior[-1] = str(int(prior[-1]) + int(fields[-1]))
                out[index] = "\t".join(prior) + "\n"
            changed = True
            continue
        seen[key] = len(out)
        out.append(line)
    return "".join(out), changed


def apply(root, plan, merge_counters=False, regen=True, out=print):
    root = Path(root)
    tracked = plan.tracked
    texts = read_tree(root, [p for p in tracked if not p.startswith(SKIP_DIRS)])
    before_rules = read_rules(root)
    before = owners_of(before_rules, tracked)
    rewritten = {}
    for path, text in texts.items():
        new = plan.rewrite(path, text)
        if new != text:
            rewritten[path] = new
    maint = {}
    for name in table_files(root):
        rel = os.path.relpath(name, root)
        if rel in rewritten:
            maint[plan.new_path(rel)] = rewritten[rel]
    merged = []
    if merge_counters:
        for path, text in list(rewritten.items()):
            if path.endswith(".tsv"):
                text, changed = merge_collisions(text)
                rewritten[path] = text
                if changed:
                    merged.append(path)
    for old, new in sorted(plan.map.items()):
        (root / new).parent.mkdir(parents=True, exist_ok=True)
        git(root, "mv", old, new)
    for path, text in rewritten.items():
        (root / plan.new_path(path)).write_text(text, encoding="utf-8", errors="surrogateescape")
    fixes = add_owner_rows(root, plan, before, maint)
    for rel, text in maint.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    placed = relocate_rows(root)
    git(root, "add", "-A")
    out("move_paths: %d files moved, %d files rewritten, %d owner rows added, %d baseline shards re-placed"
        % (len(plan.map), len(rewritten), len(fixes), len(placed)))
    for line in placed:
        out("  re-placed " + line)
    for path in merged:
        out("  merged counters in " + path)
    if regen:
        for tool, flag in WRITERS:
            if (root / tool).is_file():
                done = subprocess.run([sys.executable, str(root / tool), flag], cwd=root, capture_output=True, text=True)
                out("  %s %s: %s" % (tool, flag, "ok" if done.returncode == 0 else "exit %d: %s" % (
                    done.returncode, (done.stdout + done.stderr).strip()[-300:])))
        git(root, "add", "-A")
    after = read_tree(root, [p for p in git(root, "ls-files", "-z").split("\0") if p and not p.startswith(SKIP_DIRS)])
    left = plan.leftovers(sorted(after.items()))
    for path, number, line in left:
        out("  still names an old path: %s:%d: %s" % (path, number, line))
    return len(left)


KEYED = {"file_size.tsv": 0, "unsafe_debt.tsv": 0, "test_names.tsv": 0, "mmio_accessors.tsv": 1,
         "unsafe_address.tsv": 0, "unsafe_address_ok.tsv": 0}


def check(root, plan, against=None, out=print):
    root = Path(root)
    bad = 0
    files = tracked_files(root)
    texts = read_tree(root, [p for p in files if not p.startswith(SKIP_DIRS)])
    for path, number, line in plan.leftovers(sorted(texts.items())):
        out("FAIL %s:%d names a moved path: %s" % (path, number, line))
        bad += 1
    known = set(files)
    for name, column in KEYED.items():
        if not area_tables.exists(root / "tools/lint" / name):
            continue
        for part, number, fields in area_tables.rows(root / "tools/lint" / name):
            if len(fields) > column and fields[column] not in known:
                out("FAIL %s:%d: key %s names no tracked file" % (part.relative_to(root), number, fields[column]))
                bad += 1
    if against:
        bad += compare_rows(root, plan, against, out)
    return bad


def baseline_rows(root, rev, files):
    """name -> multiset of (key columns re-read, counters) of the path-keyed baselines at rev."""
    rows = {}
    for path in files:
        base = posixpath.basename(path)
        if base in KEYED and "tools/lint" in path:
            text = git(root, "show", "%s:%s" % (rev, path), check=False)
            for line in text.splitlines():
                if line.strip() and not line.startswith("#"):
                    rows.setdefault(base, []).append(line)
    return rows


def compare_rows(root, plan, against, out):
    listed = git(root, "ls-tree", "-r", "--name-only", against).split("\n")
    old_rows = baseline_rows(root, against, [p for p in listed if p])
    now = {}
    for name in KEYED:
        path = Path(root) / "tools/lint" / name
        now[name] = sorted("\t".join(f) for _, _, f in area_tables.rows(path)) if area_tables.exists(path) else []
    bad = 0
    for name in KEYED:
        want = sorted(plan.rewrite("tools/lint/%s" % name, l + "\n").rstrip("\n") for l in old_rows.get(name, []))
        if want != now[name]:
            gone = [l for l in want if l not in now[name]][:5]
            new = [l for l in now[name] if l not in want][:5]
            out("FAIL %s differs from %s re-keyed: missing %s, extra %s" % (name, against, gone, new))
            bad += 1
    return bad


def replay(root, moves, branch, base, onto, out=print):
    """Replay the branch's changes since base on onto: merge three trees, base and branch both moved the same way."""
    root = Path(root)
    made = []

    def moved_commit(rev, message):
        tree = tempfile.mkdtemp(prefix="move-replay-")
        git(root, "worktree", "add", "--detach", tree, rev)
        made.append(tree)
        apply(tree, Plan(moves, tracked_files(tree)), regen=False, out=lambda *_: None)
        git(tree, "-c", "user.name=move_paths", "-c", "user.email=move_paths@localhost", "commit", "-q",
            "--allow-empty", "-m", message)
        return git(tree, "rev-parse", "HEAD").strip()

    try:
        base_moved = moved_commit(base, "base, moved")
        branch_moved = moved_commit(branch, "branch, moved")
        done = subprocess.run(["git", "-C", str(root), "merge-tree", "--write-tree", "--name-only",
                               "--merge-base=" + base_moved, onto, branch_moved], capture_output=True, text=True)
        lines = done.stdout.splitlines()
        if done.returncode:
            stop = lines.index("") if "" in lines else len(lines)
            out("conflict: " + " ".join(lines[1:stop]))
            return None
        subject = git(root, "log", "-1", "--format=%s", branch).strip()
        commit = git(root, "-c", "user.name=move_paths", "-c", "user.email=move_paths@localhost", "commit-tree",
                     lines[0], "-p", onto, "-m", "%s (replayed on the moved paths)" % subject).strip()
        out(commit)
        return commit
    finally:
        for tree in made:
            git(root, "worktree", "remove", "--force", tree, check=False)


def rewrite_docs(plan, files, out=print):
    changed = 0
    for name in files:
        path = Path(name)
        text = path.read_text(encoding="utf-8", errors="surrogateescape")
        new = plan.rewrite(posixpath.basename(name), text)
        if new != text:
            path.write_text(new, encoding="utf-8", errors="surrogateescape")
            changed += 1
        for _, number, line in plan.leftovers([(name, new)]):
            out("  still names an old path: %s:%d: %s" % (name, number, line))
    out("move_paths: %d of %d files rewritten" % (changed, len(files)))
    return changed


def oracle(root, old, new, out=print):
    """Apply the renames git finds between two revisions to the files of the old one; compare with the new one.

    Per file and per destination path, the number of references the rewritten old file holds is set against the
    number the hand-fixed new file holds: a reference only the hand-fixed file has is one the tool missed."""
    root = Path(root)
    pairs = []
    for line in git(root, "diff", "-M", "--name-status", old, new).splitlines():
        fields = line.split("\t")
        if fields[0].startswith("R") and fields[1] != fields[2]:
            pairs.append((fields[1], fields[2]))
    plan = Plan([(a, b, None, False) for a, b in pairs],
                [p for p in git(root, "ls-tree", "-r", "--name-only", old).split("\n") if p])
    with tempfile.NamedTemporaryFile("w", suffix=".txt") as patterns:
        patterns.write("".join(a + "\n" for a, _ in pairs))
        patterns.flush()
        hits = git(root, "grep", "-l", "-F", "-f", patterns.name, old, check=False).splitlines()
    candidates = sorted({h.split(":", 1)[1] for h in hits if not h.split(":", 1)[1].startswith(SKIP_DIRS)}
                        | {a for a, _ in pairs if TABLE_NAMES.search(a)})
    dest = re.compile(BOUND_BEFORE + "(?P<tok>" + "|".join(re.escape(b) for _, b in pairs) + ")" + BOUND_AFTER)
    equal = tool_more = 0
    missed = []
    for path in candidates:
        before = git(root, "show", "%s:%s" % (old, path), check=False)
        target = plan.new_path(path)
        want = git(root, "show", "%s:%s" % (new, target), check=False)
        if not before or not want:
            continue
        got = Counter(m.group("tok") for m in dest.finditer(plan.rewrite(path, before)))
        hand = Counter(m.group("tok") for m in dest.finditer(want))
        for token in sorted(set(got) | set(hand)):
            if got[token] == hand[token]:
                equal += 1
            elif got[token] > hand[token]:
                tool_more += 1
            else:
                missed.append((target, token, got[token], hand[token]))
    out("oracle: %d renames, %d files read; per file and destination: %d equal, %d with more references from the tool "
        "(lines the hand fix dropped), %d with more in the hand-fixed file" % (
            len(pairs), len(candidates), equal, tool_more, len(missed)))
    for target, token, mine, theirs in missed:
        out("  hand-fixed has more: %s: %s (tool %d, hand %d)" % (target, token, mine, theirs))
    return equal, tool_more, missed


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("moves", nargs="?")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--against")
    ap.add_argument("--replay")
    ap.add_argument("--base")
    ap.add_argument("--onto")
    ap.add_argument("--docs", nargs="+")
    ap.add_argument("--oracle", nargs=2)
    ap.add_argument("--merge-counters", action="store_true")
    ap.add_argument("--no-regen", action="store_true")
    ap.add_argument("--root", default=str(azos_tools.ROOT))
    args = ap.parse_args(argv)
    root = Path(args.root)
    if args.oracle:
        oracle(root, *args.oracle)
        return 0
    if not args.moves:
        ap.error("MOVES file needed")
    moves = read_moves(args.moves)
    if args.docs:
        files = tracked_files(root)
        rewrite_docs(Plan(moves, files), args.docs)
        return 0
    if args.replay:
        return 0 if replay(root, moves, args.replay, args.base, args.onto) else 1
    plan = Plan(moves, tracked_files(root), validate=not args.check)
    if args.apply:
        return 1 if apply(root, plan, args.merge_counters, not args.no_regen) else 0
    if args.check:
        bad = check(root, plan, args.against)
        print("move_paths: check %s" % ("failed: %d" % bad if bad else "ok"))
        return 1 if bad else 0
    ap.error("one of --apply, --check, --replay, --docs, --oracle")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
