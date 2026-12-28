#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Mutation runner: put one behaviour's bug back from outside the code and require its test to fail.

tools/test/mutants.tsv holds one row per edit: id, file, the exact source
snippet, its replacement, the host suite (tests/host/<name>, or a repo path),
the test that must fail, and extra `cargo test` arguments (`-` for none). An
argument `kconfig:CONFIG_X=y[+CONFIG_Y=n]` is not cargo's: the suite builds
under tools/test/host_env.sh with those lines set, for a test that returns
early when the default configuration has an option off; `preset:NAME` puts a
shipped preset in that configuration's place, for an option it cannot have. A run, with the mutant
or before it, whose test prints HOST SKIP (tests/host/host_skip.rs) or NOT RUN
is an error: neither survived nor caught. The
suite gate-tools-tests has no cargo: its Python test methods run under
tools/gate/tool_tests.py, and its rows take no arguments.
Snippets escape a newline as \\n, a tab as \\t and a backslash as \\\\. Rows that
share an id are one mutant, applied together.

A run never edits the checkout. Each suite has a scratch copy of the tree
under $AZOS_OUT/mutate/<suite>/tree (every tracked, untracked and ignored
single file but *.img and third_party/, which is symlinks but for MIRRORED), synced before
each mutant and locked while one runs, with its own target dir
$AZOS_OUT/target/mutate/<suite>. The mutant is applied there, the suite runs
`cargo test --release <args> -- <test>`, and the copy is restored on every
exit (an interrupt included; a killed run is repaired by the next sync, which
rewrites any file that differs from the checkout with a new mtime, so cargo
never reuses a mutated build). The test first runs without the mutant and must
pass (once per suite, args and test in a run): a test red without the mutant is
an error, not a kill. A mutant passes when its test fails and no other
test that ran does; it fails when the test passes (survived), the suite does
not compile, the test did not run, or a snippet does not match its file
exactly once (stale).

  mutate.py --id ID [--id ID ...]   run those mutants
  mutate.py --all                   run every mutant
  mutate.py --list                  the ids, their suite and test
  mutate.py --check                 static: every row applies once, its suite and test exist, and a gate row
                                    (`mutant_row`) or the nightly job (tools/gate/nightly_mutants.py) runs it, and names
                                    the options its test needs and the default configuration has off
  mutate.py --from-canaries F... [--write]
        turn inline canary features into rows: each `cfg!(feature = "F")` term
        (`&& !cfg!`, `!cfg! &&`, `|| cfg!`, `cfg! ||`), each `if cfg!(F) {..}`
        and `if !cfg!(F) {..}` block, with or without one `else {..}` (the mutant
        runs the other arm in its place; any other if shape is refused by name),
        each `#[cfg(feature = "F")]`
        item and `#[cfg(not(feature = "F"))]` pair. Prints
        the rows, the edits and what it could not convert (`manual:`); --write
        deletes the cfgs, the features from the Cargo.toml files that declare or
        forward them, turns the gate's `host_canary_row` for F into
        `host_job mutant_row "<label>" <id>`, and appends the rows
  mutate.py --operators FILE SUITE [FILTER]
        a mutant per condition of FILE above `#[cfg(test)]` (spaced `== != < <= > >=
        && ||` swapped, `!` dropped, `return true|false;` first in a one-line `-> bool`
        fn), each run against SUITE's tests; lists survivors (no test failed)
  mutate.py --self-test             canaries on a fixture tree with a stub cargo
"""

import contextlib
import fcntl
import glob
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../gate"))
import azos_tools  # noqa: E402
import host_skips  # noqa: E402
import nightly_rows  # noqa: E402
import out_dir  # noqa: E402
import row_args  # noqa: E402

MUTANTS = "tools/test/mutants.tsv"
COLS = ("id", "file", "snippet", "replacement", "suite", "test", "args")
HEADER = ("# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only\n"
          "# SPDX-FileCopyrightText: 2026 Fernando Rodriguez\n"
          "# Mutants (tools/test/mutate.py): each row puts a bug back in a scratch copy of the\n"
          "# tree and names the test that must fail. Rows sharing an id apply together.\n"
          "# Snippets escape newline, tab and backslash as \\n, \\t, \\\\.\n"
          "# " + "\t".join(COLS) + "\n")
MIRROR_SKIP = ("third_party/",)
MIRRORED = ("third_party/patches/sunset/",)  # ours to break: copied like any other crate
ROW_FILES = ("tools/gate/rows/**/*.sh", "tools/gate/ci/**/*.sh", "tools/gate/ci/*.in")
NIGHTLY_ROWS = "tools/gate/rows/nightly"
NIGHTLY_JOB = "tools/gate/nightly_mutants.py"
NIGHTLY_COMMAND = re.compile(r"\s*(?:nice\s+(?:-n\s+-?\d+\s+)?)?"
                             r"(?:tools/build/build_slot\.sh\s+(?:l1|agent|land)\s+)?"
                             r"python3\s+" + re.escape(NIGHTLY_JOB) + r"\s*")
ROW_ID = re.compile(r'''(['"]?)([a-z0-9][a-z0-9-]*)\1''')
# A gate row that hands its mutant a configuration: any other run of that mutant is on the default one, where its test may be blind.
ROW_CONFIG_RE = re.compile(r'\bKCONFIG_CONFIG=\S+\s+(?:host_job\s+)?mutant_row\s+(?:"[^"]*"|\S+)\s+([^\s;&|]+)')
# A row's args word naming the Kconfig lines its test needs (tools/test/host_env.sh HOST_ENV_LINES).
KCONFIG_ARG = "kconfig:"
KCONFIG_ARG_RE = re.compile(r"kconfig:CONFIG_[A-Z0-9_]+=[A-Za-z0-9_]+(\+CONFIG_[A-Z0-9_]+=[A-Za-z0-9_]+)*")
PRESET_ARG = "preset:"
HOST_ENV = os.path.join(os.path.dirname(os.path.abspath(__file__)), "host_env.sh")
# What a host test that returns early on an option prints (tests/host/host_skip.rs); not anchored: stderr may land mid-line.
HOST_SKIP_RE = re.compile(r"HOST SKIP (\S+): needs (\S+)")
# What a host test that lacks a program of the host prints (tests/host/host_tool.rs).
TOOL_SKIP_RE = re.compile(r"HOST SKIP (\S+): lacks tool (\S+)")
# What libtest captured of one test, and the line of a test that checked nothing.
CAPTURED_RE = re.compile(r"^---- (\S+) stdout ----\n(.*?)(?=^---- \S+ stdout ----$|^(?:successes|failures|test result):|\Z)", re.M | re.S)
NOT_RUN_RE = re.compile(r"^\s*(NOT RUN\b[^\n]*)", re.M)
TIMEOUT_MARK = "mutate: timeout"
# Seconds. A cold release build of the largest host suite takes minutes, more on a loaded machine; the test without the
# mutant has nothing measured yet; with it, ten times its own time, never under two minutes.
BUILD_DEADLINE = 3600
FIRST_RUN_DEADLINE = 1800
RUN_FLOOR, RUN_FACTOR = 120, 10


class Interrupted(Exception):
    pass


def unescape(s):
    return re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t", "\\": "\\"}.get(m.group(1), "\\" + m.group(1)), s)


def escape(s):
    return s.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n")


def read_mutants(root):
    path = os.path.join(root, MUTANTS)
    rows = []
    if not os.path.isfile(path):
        return rows
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if not line.strip() or line.startswith("#"):
                continue
            p = line.rstrip("\n").split("\t")
            if len(p) != len(COLS):
                raise SystemExit("mutate: %s:%d: %d columns, want %d" % (MUTANTS, n, len(p), len(COLS)))
            r = dict(zip(COLS, p))
            r["snippet"], r["replacement"] = unescape(r["snippet"]), unescape(r["replacement"])
            r["line"] = n
            rows.append(r)
    return rows


def group(rows):
    out = {}
    for r in rows:
        out.setdefault(r["id"], []).append(r)
    return out


def id_conflicts(rows):
    """The rows of one mutant sit together and agree; a reused id elsewhere is another mutant under its name."""
    errs = []
    at = {}
    for i, r in enumerate(rows):
        at.setdefault(r["id"], []).append(i)
    for mid, rs in group(rows).items():
        if at[mid][-1] - at[mid][0] != len(rs) - 1:
            errs.append("%s: the id is repeated at lines %s; one mutant's rows are adjacent"
                        % (mid, ", ".join(str(r["line"]) for r in rs)))
        if len({(r["suite"], r["test"], r["args"]) for r in rs}) > 1:
            errs.append("%s: rows disagree on the suite, test or args" % mid)
        if len({(r["file"], r["snippet"]) for r in rs}) < len(rs):
            errs.append("%s: two rows mutate the same snippet of one file" % mid)
    return errs


def read_code(root, pattern):
    """The files of `pattern` as one text: no comment line, a continued line joined."""
    out = []
    for path in sorted(glob.glob(os.path.join(root, pattern), recursive=True)):
        with open(path, encoding="utf-8") as f:
            out += [ln for ln in f.read().split("\n") if not ln.lstrip().startswith("#")]
    return "\n".join(out).replace("\\\n", " ")


def gate_row_ids(root):
    """{mutant id: label} for literal IDs in shell calls to `mutant_row`."""
    ids = {}
    for pattern in ROW_FILES:
        for path in sorted(glob.glob(os.path.join(root, pattern), recursive=True)):
            for _, words in row_args.Lexer(Path(path).read_text(encoding="utf-8")).commands:
                call = row_args.called(words, {"mutant_row"})
                if call and len(call[1]) >= 2:
                    label, ident = call[1][:2]
                    if match := ROW_ID.fullmatch(ident):
                        ids[match[2]] = label.strip("\"'")
    return ids


def without_row(root):
    """The ids no gate row runs, in file order: what the nightly job runs."""
    rowed = gate_row_ids(root)
    return [mid for mid in group(read_mutants(root)) if mid not in rowed]


def nightly_job(root):
    """Does a nightly row run the entire job of the mutants with no gate row?"""
    return any(NIGHTLY_COMMAND.fullmatch(command) for _, command, _ in nightly_rows.rows(Path(root, NIGHTLY_ROWS)))


def is_python(suite):
    return suite == "gate-tools-tests"


def suite_dir(suite):
    return suite if "/" in suite else "tests/host/" + suite


def apply_rows(text_of, rows):
    """{file: mutated text} for one mutant, or raises ValueError naming the stale row."""
    texts = {}
    for r in rows:
        f = r["file"]
        t = texts[f] if f in texts else text_of(f)
        if t is None:
            raise ValueError("%s: no such file" % f)
        n = t.count(r["snippet"])
        if n != 1:
            raise ValueError("%s:%d: the snippet matches %s in %s" % (MUTANTS, r["line"], n or "nothing", f))
        if r["snippet"] == r["replacement"]:
            raise ValueError("%s:%d: the replacement is the snippet" % (MUTANTS, r["line"]))
        texts[f] = t.replace(r["snippet"], r["replacement"])
    return texts


def git_list(root, *args):
    out = subprocess.run(["git", "-C", root, "ls-files", "-z"] + list(args), check=True,
                         capture_output=True).stdout.decode("utf-8", "replace")
    return [p for p in out.split("\0") if p]


def is_shared(path):
    return path.startswith(MIRROR_SKIP) and not path.startswith(MIRRORED)


def link_shared(root, tree, rel="third_party"):
    """Symlinks for what is shared. A directory on the way to a mirrored one is a real one."""
    src, dst = os.path.join(os.path.realpath(root), rel), os.path.join(tree, rel)
    if rel + "/" in MIRRORED or not os.path.isdir(src) and not os.path.isfile(src):
        return
    if not any(m.startswith(rel + "/") for m in MIRRORED):
        if not os.path.lexists(dst):
            os.symlink(src, dst)
        return
    if os.path.islink(dst):
        os.remove(dst)
    os.makedirs(dst, exist_ok=True)
    for name in os.listdir(src):
        link_shared(root, tree, rel + "/" + name)


def source_files(root):
    files = set(git_list(root, "--cached", "--others", "--exclude-standard"))
    for p in git_list(root, "--others", "--ignored", "--exclude-standard", "--directory"):
        if p == "tools/keys/":
            # The directory is ignored whole. A suite verifies with the public halves of the test keys; no private half is copied.
            files.update(os.path.relpath(k, root) for k in glob.glob(os.path.join(root, p, "test_*pub.bin")))
        elif not p.endswith("/") and not p.endswith(".img"):
            files.add(p)
    return sorted(p for p in files if not is_shared(p) and "/target/" not in "/" + p)


def write_now(path, data):
    """Write `data` with a fresh mtime (cargo then rebuilds whatever read the old bytes)."""
    with open(path, "wb") as f:
        f.write(data)


def sync(root, tree):
    """Make `tree` a copy of the checkout's files; returns the number written."""
    os.makedirs(tree, exist_ok=True)
    link_shared(root, tree)
    man_path = tree + ".manifest.json"
    try:
        with open(man_path) as f:
            old = set(json.load(f))
    except (OSError, ValueError):
        old = set()
    files = [p for p in source_files(root) if os.path.lexists(os.path.join(root, p))]
    wrote = 0
    for rel in files:
        s, d = os.path.join(root, rel), os.path.join(tree, rel)
        if os.path.islink(s):
            if not os.path.islink(d) or os.readlink(d) != os.readlink(s):
                if os.path.lexists(d):
                    os.remove(d)
                os.makedirs(os.path.dirname(d), exist_ok=True)
                os.symlink(os.readlink(s), d)
                wrote += 1
            continue
        if not os.path.isfile(s):
            continue
        try:
            ds, ss = os.stat(d), os.stat(s)
        except FileNotFoundError:
            os.makedirs(os.path.dirname(d), exist_ok=True)
            shutil.copy2(s, d)
            wrote += 1
            continue
        if ds.st_size == ss.st_size and ds.st_mtime_ns == ss.st_mtime_ns:
            continue
        with open(s, "rb") as f:
            sb = f.read()
        with open(d, "rb") as f:
            if f.read() == sb:
                continue
        write_now(d, sb)
        wrote += 1
    for rel in old - set(files):
        d = os.path.join(tree, rel)
        if os.path.lexists(d) and not os.path.isdir(d):
            os.remove(d)
    with open(man_path, "w") as f:
        json.dump(files, f)
    return wrote


def test_results(out):
    results = re.findall(r"^test ([^\n]+?) \.\.\. (ok|FAILED|ignored)\b", out, re.M)
    return results, [name for name, s in results if s == "FAILED"]


def returned_early(out, test):
    """Why `test` checked nothing although it passed, or None: its HOST SKIP line, or a NOT RUN line it printed."""
    def is_mine(name):
        return name == test or name.endswith("::" + test)
    need = next((need for name, need in HOST_SKIP_RE.findall(out) if is_mine(name)), None)
    if need:
        return "returned early, it needs %s: the row's args name %s%s" % (need, KCONFIG_ARG, need)
    tool = next((tool for name, tool in TOOL_SKIP_RE.findall(out) if is_mine(name)), None)
    if tool:
        return "returned early: this host lacks the tool %s" % tool
    said = next((m.group(1) for name, body in CAPTURED_RE.findall(out) if is_mine(name) for m in [NOT_RUN_RE.search(body)] if m), None)
    return "returned early: %s" % said[:200] if said else None


def judge(out, test, rc):
    """(ok, line) from cargo test's output."""
    early = returned_early(out, test)
    if early:
        return False, "error: with the mutant, test %s %s" % (test, early)
    results, failed = test_results(out)
    mine = [s for name, s in results if name == test or name.endswith("::" + test)]
    others = [name for name in failed if not (name == test or name.endswith("::" + test))]
    if not results and rc != 0:
        err = next((ln for ln in out.splitlines() if ln.startswith("error")), "cargo exited %d" % rc)
        return False, "did not compile: " + err[:200]
    if not {"ok", "FAILED"} & set(mine):
        return False, "test %s did not run" % test
    if "FAILED" not in mine:
        return False, "survived: %s passed" % test
    if others:
        return False, "%s failed, and so did %s" % (test, " ".join(others[:4]))
    m = re.search(r"panicked at [^\n]*\n([^\n]*)", out)
    return True, "caught: %s failed%s" % (test, (" (" + m.group(1).strip()[:160] + ")") if m else "")


def judge_unmutated(out, test, rc):
    """(ok, line) of the run before the mutant: the test must run and pass, and not return early."""
    early = returned_early(out, test)
    if early:
        return False, "test %s %s" % (test, early)
    results, _ = test_results(out)
    mine = [s for name, s in results if name == test or name.endswith("::" + test)]
    if not results and rc != 0:
        err = next((ln for ln in out.splitlines() if ln.startswith("error")), "cargo exited %d" % rc)
        return False, "did not compile without the mutant: " + err[:200]
    if not {"ok", "FAILED"} & set(mine):
        return False, "test %s did not run without the mutant" % test
    if "ok" not in mine or "FAILED" in mine:
        return False, "test red without the mutant: %s" % test
    return True, ""


def split_args(args):
    """(cargo arguments, {variable of host_env.sh: value}) of a row's args: `kconfig:` and `preset:` words are not cargo's."""
    env = {}
    for word, var in ((KCONFIG_ARG, "HOST_ENV_LINES"), (PRESET_ARG, "HOST_ENV_PRESET")):
        said = [a[len(word):] for a in args if a.startswith(word)]
        if said:
            env[var] = "+".join(said)
    return [a for a in args if not a.startswith((KCONFIG_ARG, PRESET_ARG))], env


def test_command(tree, suite, args, test, key, out_root, build=False):
    """(cmd, cwd, env) of `cargo test --release <args> -- --show-output <test>` (a Python suite: tool_tests.py) in the scratch tree;
    `build`: `--no-run` in place of the test, None for a Python suite.
    Kconfig lines or a preset in the args: under tools/test/host_env.sh with them, in a target dir of their own."""
    if build and is_python(suite):
        return None
    args, config = split_args(args)
    if config:
        key += "-" + hashlib.sha1(json.dumps(config, sort_keys=True).encode()).hexdigest()[:10]
    env = dict(os.environ, CARGO_TARGET_DIR=os.path.join(out_root, "target", "mutate", key))
    env.pop("CARGO_MANIFEST_DIR", None)
    for var in ("HOST_ENV_LINES", "HOST_ENV_PRESET"):
        env.pop(var, None)
    cmd = [os.environ.get("CARGO", "cargo"), "test", "--release"] + args + (["--no-run"] if build else ["--", "--show-output", test])
    if config:
        # The checkout's script, like the runner below: the configuration is not the mutant's to change.
        env.update(config)
        cmd = [HOST_ENV] + cmd
    if is_python(suite):
        # The checkout's runner, not the scratch copy's: a mutant of the runner must not judge itself.
        cmd = [sys.executable, "-B", os.path.join(os.path.dirname(os.path.abspath(__file__)), "../gate/tool_tests.py"), "--root", tree, "--case", test]
    return cmd, os.path.join(tree, suite_dir(suite)), env


def alive_pid(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        pass
    return True


def kill_group(pgid, sig):
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pgid, sig)


def spawn(cmd, cwd, env, timeout):
    """(output, exit code, seconds, ended in time) of `cmd` in a process group of its own, which is ended whole at `timeout` and on any exit."""
    start = time.monotonic()
    proc = subprocess.Popen(cmd, cwd=cwd, env=env, start_new_session=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    try:
        out, _ = proc.communicate(timeout=timeout)
        return out, proc.returncode, time.monotonic() - start, True
    except subprocess.TimeoutExpired:
        kill_group(proc.pid, signal.SIGKILL)
        out, _ = proc.communicate()
        return out, -signal.SIGKILL, time.monotonic() - start, False
    finally:
        if proc.poll() is None:
            kill_group(proc.pid, signal.SIGTERM)
            try:
                proc.wait(10)
            except subprocess.TimeoutExpired:
                kill_group(proc.pid, signal.SIGKILL)
                proc.wait()
        kill_group(proc.pid, signal.SIGKILL)


def run_test(tree, suite, args, test, key, out_root, timeout):
    """(output, exit code) of one build and run under `timeout` (--operators); a run it ended carries TIMEOUT_MARK."""
    out, rc, _, in_time = spawn(*test_command(tree, suite, args, test, key, out_root), timeout)
    return (out, rc) if in_time else (out + "\n" + TIMEOUT_MARK + "\n", rc)


def run_deadline(seconds):
    """The deadline of a test that ran in `seconds` without the mutant."""
    return max(RUN_FLOOR, RUN_FACTOR * seconds)


def run_timed(tree, suite, args, test, key, out_root, deadline, without=False):
    """(output, exit code, seconds of the test, None or the line of a hang): the build under BUILD_DEADLINE, then the test under `deadline`."""
    build = test_command(tree, suite, args, test, key, out_root, build=True)
    out = ""
    if build:
        out, rc, took, in_time = spawn(*build, BUILD_DEADLINE)
        if not in_time:
            return out, rc, took, "hung: the build of %s did not end in %d s" % (suite, BUILD_DEADLINE)
        if rc != 0:
            return out, rc, took, None
    ran, rc, took, in_time = spawn(*test_command(tree, suite, args, test, key, out_root), deadline)
    if not in_time:
        return out + ran, rc, took, "hung: test %s did not end in %d s%s: a test that hangs needs a deadline of its own" % (
            test, deadline, " without the mutant" if without else "")
    return out + ran, rc, took, None


@contextlib.contextmanager
def scratch(root, out_root, suite):
    """(tree, key) of `suite`'s scratch copy, synced with the checkout and locked."""
    key = suite_dir(suite).replace("/", "-")
    base = os.path.join(out_root, "mutate", key)
    os.makedirs(base, exist_ok=True)
    with open(os.path.join(base, "lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        sync(root, os.path.join(base, "tree"))
        yield os.path.join(base, "tree"), key


def target_of(rows):
    """(suite, args, test) of a mutant."""
    r = rows[0]
    return r["suite"], () if r["args"] in ("", "-") else tuple(shlex.split(r["args"])), r["test"]


def unmutated_verdict(tree, suite, args, test, key, out_root):
    """(ok, line, seconds of the test) of the run without the mutant."""
    out, rc, took, hung = run_timed(tree, suite, args, test, key, out_root, FIRST_RUN_DEADLINE, without=True)
    if hung:
        return False, hung, took
    return judge_unmutated(out, test, rc) + (took,)


def prime(root, mutants, out_root, unmutated):
    """Fill `unmutated` before any mutant: one build for each suite and args, where a run between two mutants would build again."""
    for suite, args, test in sorted({target_of(rows) for rows in mutants}):
        with scratch(root, out_root, suite) as (tree, key):
            unmutated[suite, args, test] = unmutated_verdict(tree, suite, list(args), test, key, out_root)


def run_mutant(root, mid, rows, out_root, unmutated=None, judges=(judge_unmutated, judge), timeout=None):
    """`unmutated` caches, per suite, args and test, the verdict of the run without the mutant."""
    suite = rows[0]["suite"]
    for r in rows[1:]:
        if (r["suite"], r["test"], r["args"]) != (suite, rows[0]["test"], rows[0]["args"]):
            return False, "rows of %s disagree on the suite, test or args" % mid
    _, args, test = target_of(rows)
    args = list(args)
    with scratch(root, out_root, suite) as (tree, key):
        paths = [suite_dir(suite)] + [r["file"] for r in rows]
        if any(not os.path.realpath(os.path.join(tree, p)).startswith(os.path.realpath(tree) + os.sep) for p in paths):
            return False, "suite and mutant files must be inside the scratch copy"

        def text_of(f):
            try:
                with open(os.path.join(tree, f), encoding="utf-8") as fh:
                    return fh.read()
            except OSError:
                return None
        try:
            mutated = apply_rows(text_of, rows)
        except ValueError as e:
            return False, "stale: %s" % e
        # A test already red would make any mutant look caught.
        ukey = (suite, tuple(args), test)
        if unmutated is None or ukey not in unmutated:
            if timeout is None:
                verdict = unmutated_verdict(tree, suite, args, test, key, out_root)
            else:
                out, rc = run_test(tree, suite, args, test, key, out_root, timeout)
                verdict = judges[0](out, test, rc) + (None,)
            if unmutated is not None:
                unmutated[ukey] = verdict
        else:
            verdict = unmutated[ukey]
        if not verdict[0]:
            return verdict[:2]
        try:
            for f, t in mutated.items():
                write_now(os.path.join(tree, f), t.encode("utf-8"))
            if timeout is not None:
                out, rc = run_test(tree, suite, args, test, key, out_root, timeout)
                return judges[1](out, test, rc)
            out, rc, _, hung = run_timed(tree, suite, args, test, key, out_root, run_deadline(verdict[2]))
            return (False, hung) if hung else judges[1](out, test, rc)
        finally:
            for f in mutated:
                with open(os.path.join(root, f), "rb") as fh:
                    write_now(os.path.join(tree, f), fh.read())


def on_signal(signum, _frame):
    raise Interrupted("signal %d" % signum)


def run_ids(root, ids):
    for s in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(s, on_signal)
    muts = group(read_mutants(root))
    out_root = out_dir.out_root(root)
    bad = 0
    unmutated = {}
    if len(ids) > 1:
        try:
            prime(root, [muts[i] for i in ids if i in muts], out_root, unmutated)
        except (Interrupted, KeyboardInterrupt) as e:
            print("mutate: interrupted before the first mutant (%s)" % (str(e) or "SIGINT"))
            return 130
        ids = sorted(ids, key=lambda i: target_of(muts[i])[:2] if i in muts else ("", ()))
    for mid in ids:
        if mid not in muts:
            print("mutate: %s: no such mutant in %s" % (mid, MUTANTS))
            bad = 1
            continue
        try:
            ok, msg = run_mutant(root, mid, muts[mid], out_root, unmutated)
        except (Interrupted, KeyboardInterrupt) as e:
            print("mutate: %s: interrupted (%s); the scratch copy is restored" % (mid, str(e) or "SIGINT"))
            return 130
        print("mutate: %s %s" % (mid, msg), flush=True)
        bad |= not ok
    return 1 if bad else 0


def known_tests(root):
    import test_names
    python = os.path.join(root, suite_dir("gate-tools-tests"))
    own = {n for f in glob.glob(os.path.join(python, "test_*.py"))
           for n in re.findall(r"^    def (test_\w+)\(", open(f, encoding="utf-8").read(), re.M)}
    return own | {n for ts in test_names.scan(root).values() for _, n in ts}


def run_by_nothing(root):
    """A mutant neither a gate row nor the nightly job runs, and a gate row that names no mutant."""
    ids = group(read_mutants(root))
    rowed = gate_row_ids(root)
    out = ["gate row %r names mutant %s, which %s lacks" % (label, i, MUTANTS)
           for i, label in rowed.items() if i not in ids]
    if not nightly_job(root):
        out += ["%s: nothing runs it: no `mutant_row` gate row, and no row of %s/*.tsv starts %s" % (i, NIGHTLY_ROWS, NIGHTLY_JOB)
                for i in ids if i not in rowed]
    return out


def configured_outside(root):
    """Mutants whose gate row, not their own, says what they are built with."""
    return ["%s: its gate row sets KCONFIG_CONFIG: the lines go in its args, %sCONFIG_X=val" % (i, KCONFIG_ARG)
            for p in ROW_FILES for i in ROW_CONFIG_RE.findall(read_code(root, p))]


def kconfig_arg_errors(row):
    """What is wrong with a row's `kconfig:` words: one at most, CONFIG_X=val joined by +, and not on the Python suite."""
    args = target_of([row])[1]
    words = [a for a in args if a.startswith(KCONFIG_ARG)]
    errs = ["%r is not kconfig:CONFIG_X=val[+CONFIG_Y=val]" % w for w in words if not KCONFIG_ARG_RE.fullmatch(w)]
    if len(words) > 1:
        errs.append("%d kconfig: words, one at most" % len(words))
    if sum(a.startswith(PRESET_ARG) for a in args) > 1:
        errs.append("more than one preset: word")
    if any(a.startswith((KCONFIG_ARG, PRESET_ARG)) for a in args) and is_python(row["suite"]):
        errs.append("the Python suite builds no Kconfig")
    return errs


def unnamed_needs(root, rows, cell=host_skips.cell):
    """Mutants whose test needs an option (`host_needs!`) the suites' configuration has off and their args do not set."""
    needs, errs, cells = {}, [], {}
    for suite, _, test, need in host_skips.sites(root)[0]:
        needs.setdefault((suite, test), set()).update(need)
    for mid, rs in group(rows).items():
        suite, args, test = target_of(rs)
        need = needs.get((suite, test))
        if not need:
            continue
        config = split_args(list(args))[1]
        preset = config.get("HOST_ENV_PRESET", "")
        if preset not in cells:
            cells[preset] = cell(root, preset)
        lacks = cells[preset].lacks(need, [ln for ln in config.get("HOST_ENV_LINES", "").split("+") if ln])
        if lacks:
            errs.append("%s: test %s needs %s: the row's args name %s%s" % (mid, test, "+".join(sorted(lacks)), KCONFIG_ARG, "+".join(sorted(need))))
    return errs


def check(root):
    rows = read_mutants(root)
    errs = []
    tests = known_tests(root)

    def text_of(f):
        try:
            with open(os.path.join(root, f), encoding="utf-8") as fh:
                return fh.read()
        except OSError:
            return None
    for mid, rs in group(rows).items():
        if "," in mid or mid.endswith("-canary") or not re.match(r"^[a-z0-9][a-z0-9-]*$", mid):
            errs.append("%s: an id is lower-case words joined by '-', not ending in -canary" % mid)
        try:
            apply_rows(text_of, rs)
        except ValueError as e:
            errs.append("%s: %s" % (mid, e))
        for r in rs:
            if is_shared(r["file"]):
                errs.append("%s: %s is not mirrored (third_party is shared)" % (mid, r["file"]))
            if not is_python(r["suite"]) and not os.path.isfile(os.path.join(root, suite_dir(r["suite"]), "Cargo.toml")):
                errs.append("%s: no suite %s" % (mid, r["suite"]))
            if r["test"] not in tests:
                errs.append("%s: no test named %s" % (mid, r["test"]))
        errs += ["%s: %s" % (mid, e) for e in kconfig_arg_errors(rs[0])]
    errs += unnamed_needs(root, rows)
    errs += id_conflicts(rows)
    errs += run_by_nothing(root) + configured_outside(root)
    for e in errs:
        print("mutate: " + e)
    print("mutate: %d mutants, %d rows%s" % (len(group(rows)), len(rows), ", stale or broken: %d" % len(errs) if errs else ""))
    return 1 if errs else 0


# ── --operators ──────────────────────────────────────────────────────────────

OPS = {"==": ("!=",), "!=": ("==",), "<": ("<=", ">="), "<=": ("<", ">"), ">": (">=", "<="), ">=": (">", "<"),
       "&&": ("||",), "||": ("&&",)}
OP_RE = re.compile(r"(?<= )(==|!=|<=|>=|&&|\|\||<|>)(?= )")
NOT_RE = re.compile(r"(?<![\w)\]!])!(?=[\w(])")
BOOL_FN_RE = re.compile(r"^\s*(pub(\([^)]*\))? )?(const )?fn \w+.*\) -> bool \{$")
LIT_RE = re.compile(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)\'')


def operator_sites(text):
    """[(line, column, what, mutated line)] for operator sites above `#[cfg(test)]`."""
    out = []
    for n, line in enumerate(text.split("\n"), 1):
        s = line.strip()
        if s == "#[cfg(test)]":
            break
        if s.startswith(("//", "/*", "*", "#")):
            continue
        lits = [m.span() for m in LIT_RE.finditer(line)]
        cut = next((i for i in range(len(line) - 1) if line.startswith("//", i)
                    and not any(a <= i < b for a, b in lits)), len(line))
        def free(i):
            return i < cut and not any(a <= i < b for a, b in lits)
        for m in OP_RE.finditer(line):
            if free(m.start()) and not line[:m.start()].endswith("move "):
                for new in OPS[m.group(1)]:
                    out.append((n, m.start() + 1, "`%s` -> `%s`" % (m.group(1), new), line[:m.start()] + new + line[m.end():]))
        for m in NOT_RE.finditer(line):
            if free(m.start()):
                out.append((n, m.start() + 1, "`!` dropped", line[:m.start()] + line[m.end():]))
        if BOOL_FN_RE.match(line):
            for v in ("true", "false"):
                out.append((n, len(line) + 1, "returns %s first" % v, line + " return %s;" % v))
    return out


def judge_any_unmutated(out, _test, rc):
    results, failed = test_results(out)
    if failed:
        return False, "red without the mutants: " + " ".join(failed[:4])
    if rc:
        detail = next((line for line in out.splitlines() if line.startswith("error")), "cargo exited %d" % rc)
        return False, "baseline failed: " + detail
    if not any(status == "ok" for _, status in results):
        return False, "no test ran without the mutants (cargo exited %d)" % rc
    return True, ""


def judge_any(out, _test, rc):
    """(True killed | False survived | None unviable, line)."""
    if rc == -signal.SIGKILL and out.endswith("\n" + TIMEOUT_MARK + "\n"):
        return True, "killed: timeout"
    results, failed = test_results(out)
    if failed:
        return True, "killed by " + failed[0]
    if rc or not any(status == "ok" for _, status in results):
        return None, "unviable: incomplete test run (cargo exited %d)" % rc
    return False, "survived"


def operators(root, rel, suite, test="", timeout=300):
    if not os.path.isfile(os.path.join(root, suite_dir(suite), "Cargo.toml")):
        print("mutate: no suite %s" % suite)
        return 2
    if not os.path.isfile(os.path.join(root, rel)):
        print("mutate: %s: no such file" % rel)
        return 2
    with open(os.path.join(root, rel), encoding="utf-8") as fh:
        text = fh.read()
    lines, out_root, unmutated, tally = text.split("\n"), out_dir.out_root(root), {}, {True: 0, False: 0, None: 0}
    sites = operator_sites(text)
    for k, (n, column, what, new) in enumerate(sites):
        snip, rep = unique_snippet(lines, n - 1, n, [new])
        row = dict(id="op%d" % k, file=rel, snippet=snip, replacement=rep, suite=suite, test=test, args="-", line=n)
        ok, msg = run_mutant(root, row["id"], [row], out_root, unmutated, (judge_any_unmutated, judge_any), timeout)
        if not unmutated or not all(v[0] for v in unmutated.values()):
            print("mutate: operators %s: %s" % (rel, msg))
            return 1
        tally[ok] += 1
        print("mutate: %s:%d:%d: %s: %s" % (rel, n, column, what, msg))
    print("mutate: operators %s: %d mutants, %d killed, %d survived, %d unviable"
          % (rel, len(sites), tally[True], tally[False], tally[None]))
    return 1 if tally[False] or not tally[True] else 0


# ── --from-canaries ──────────────────────────────────────────────────────────

def term_forms(f):
    c = r'cfg!\(\s*feature\s*=\s*"%s"\s*\)' % re.escape(f)
    # (pattern, production text, mutant text)
    return [
        (re.compile(r"\s*&&\s*!\s*" + c), "", " && false"),
        (re.compile(r"!\s*" + c + r"\s*&&\s*"), "", "false && "),
        (re.compile(r"\s*\|\|\s*" + c), "", " || true"),
        (re.compile(c + r"\s*\|\|\s*"), "", "true || "),
    ]


def item_end(lines, i):
    """Index past the item starting at line i (brace-matched, or to the `;` that ends it)."""
    depth, seen = 0, False
    for j in range(i, len(lines)):
        code = re.sub(r'"(?:\\.|[^"\\])*"|//.*', "", lines[j])
        for ch in code:
            if ch == "{":
                depth += 1
                seen = True
            elif ch == "}":
                depth -= 1
        if (seen and depth <= 0) or (not seen and code.rstrip().endswith(";")):
            return j + 1
    return len(lines)


def if_shape(lines, i):
    """(then end, else line, end) of the `if .. {` opening line i, as line indexes: `else line`
    is None for `if .. { .. }` and the `} else {` line otherwise; `end` is past the closing `}`.
    None for any other shape (`} else if`, a brace on a line with code, a one-line if)."""
    depth, j, else_line, then_end = 1, i + 1, None, None
    while j < len(lines):
        code = re.sub(r'"(?:\\.|[^"\\])*"|//.*', "", lines[j])
        for ch in code:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    if then_end is None and re.match(r"^\s*\}\s*else\s*\{\s*$", code):
                        then_end = else_line = j
                        depth = 1
                        break
                    if code.strip() != "}":
                        return None
                    nxt = lines[j + 1].lstrip() if j + 1 < len(lines) else ""
                    if nxt.startswith("else"):
                        return None
                    return (then_end if then_end is not None else j), else_line, j + 1
        j += 1
    return None


def convert_file(text, f):
    """(production text, [(final start line, final end line, mutant lines)], [manual notes]).
    A site's final lines [a, b) of the production text become the mutant lines."""
    lines = text.split("\n")
    out, sites, manual = [], [], []
    attr_on = re.compile(r'^\s*#\[cfg\(\s*feature\s*=\s*"%s"\s*\)\]\s*$' % re.escape(f))
    attr_off = re.compile(r'^\s*#\[cfg\(\s*not\(\s*feature\s*=\s*"%s"\s*\)\s*\)\]\s*$' % re.escape(f))
    any_ref = re.compile(r'feature\s*=\s*"%s"' % re.escape(f))
    any_ref_cfg = re.compile(r'cfg!\(\s*feature\s*=\s*"%s"\s*\)' % re.escape(f))
    if_block = re.compile(r'^(\s*)if\s+(!\s*)?cfg!\(\s*feature\s*=\s*"%s"\s*\)\s*\{\s*$' % re.escape(f))
    i = 0
    while i < len(lines):
        ln = lines[i]
        if attr_on.match(ln) or attr_off.match(ln):
            on_first = bool(attr_on.match(ln))
            e1 = item_end(lines, i + 1)
            j = e1
            while j < len(lines) and not lines[j].strip():
                j += 1
            second = attr_off if on_first else attr_on
            if j < len(lines) and second.match(lines[j]):
                e2 = item_end(lines, j + 1)
                on_item = lines[i + 1:e1] if on_first else lines[j + 1:e2]
                off_item = lines[j + 1:e2] if on_first else lines[i + 1:e1]
                a = len(out)
                out.extend(off_item)
                sites.append((a, len(out), on_item))
                i = e2
                continue
            if on_first:
                sites.append((len(out), len(out), lines[i + 1:e1]))
                i = e1
                continue
            manual.append("%s:%d: a #[cfg(not(feature))] item with no canary arm" % (f, i + 1))
            out.append(ln)
            i += 1
            continue
        blk = if_block.match(ln)
        if blk:
            shape = if_shape(lines, i)
            ind = blk.group(1)
            inner = ind + "    "

            def unwraps(arm):
                return not any(x.strip() and not x.startswith(inner) for x in arm) and not any(
                    re.match(re.escape(inner) + r"let\b", x) for x in arm)
            if shape is None:
                manual.append("%s:%d: %s (an if shape the tool does not convert)" % (f, i + 1, ln.strip()))
                out.append(ln)
                i += 1
                continue
            then_end, else_line, e = shape
            body = lines[i + 1:then_end]
            if any_ref.search("\n".join(lines[i + 1:e])):
                manual.append("%s:%d: %s" % (f, i + 1, ln.strip()))
                out.append(ln)
                i += 1
                continue
            if else_line is not None:
                # `if cfg!(F) { a } else { b }`: the build runs `b`, the mutant `a` in its place.
                other = lines[else_line + 1:e - 1]
                canary, kept = (other, body) if blk.group(2) else (body, other)
                if not (unwraps(canary) and unwraps(kept)):
                    manual.append("%s:%d: %s (a top-level let or an odd indent)" % (f, i + 1, ln.strip()))
                    out.append(ln)
                    i += 1
                    continue
                a = len(out)
                out.extend(ind + x[len(inner):] if x.strip() else x for x in kept)
                sites.append((a, len(out), [ind + x[len(inner):] if x.strip() else x for x in canary]))
                i = e
                continue
            if not blk.group(2):
                # `if cfg!(F) { .. }`: only the canary runs it, so it goes; the mutant puts it back.
                sites.append((len(out), len(out), [any_ref_cfg.sub("true", x) for x in lines[i:e]]))
                i = e
                continue
            # `if !cfg!(F) { .. }`: always run, unwrapped; a `let` at its top would leak.
            if not unwraps(body):
                manual.append("%s:%d: %s (a top-level let or an odd indent)" % (f, i + 1, ln.strip()))
                out.append(ln)
                i += 1
                continue
            a = len(out)
            out.extend(ind + x[len(inner):] if x.strip() else x for x in body)
            sites.append((a, len(out), [ind + "if false {"] + body + [lines[e - 1]]))
            i = e
            continue
        if any_ref.search(ln):
            prod, mut = ln, ln
            for rx, p, m in term_forms(f):
                if rx.search(prod):
                    prod = rx.sub(p, prod, count=1)
                    mut = rx.sub(m, mut, count=1)
            if any_ref.search(prod):
                manual.append("%s:%d: %s" % (f, i + 1, ln.strip()))
                out.append(ln)
            else:
                sites.append((len(out), len(out) + 1, [mut]))
                out.append(prod)
            i += 1
            continue
        out.append(ln)
        i += 1
    return "\n".join(out), sites, manual


def unique_snippet(final_lines, a, b, mut_lines):
    """(snippet, replacement): the site's lines, grown by context lines until the snippet is unique."""
    full = "\n".join(final_lines)
    lo, hi = a, b
    while True:
        snip = "\n".join(final_lines[lo:hi])
        rep = "\n".join(final_lines[lo:a] + mut_lines + final_lines[b:hi])
        if a == b:   # an insertion: anchor on the lines around it
            snip = "\n".join(final_lines[lo:hi]) + ("\n" if hi < len(final_lines) and lo == hi else "")
        if snip and snip.strip() and full.count(snip) == 1:
            return snip, rep
        if lo == 0 and hi >= len(final_lines):
            return None, None
        lo, hi = max(0, lo - 1), min(len(final_lines), hi + 1)


def gate_canary_rows(gate_file_text, f):
    """[(start line, end line, label, suite, features, test, extra)] of the host_canary_row calls naming f."""
    lines = gate_file_text.split("\n")
    out, i = [], 0
    while i < len(lines):
        j = i
        joined = lines[i]
        while joined.endswith("\\") and j + 1 < len(lines):
            j += 1
            joined = joined[:-1] + " " + lines[j].strip()
        if re.match(r"^\s*host_job\s+host_canary_row\s", joined):
            toks = shlex.split(joined.split(" #", 1)[0])[2:]
            if len(toks) >= 4 and f in toks[2].split(","):
                out.append((i, j + 1, toks[0], toks[1], toks[2], toks[3], " ".join(toks[4:])))
        i = j + 1
    return out


def cargo_feature_edit(text, names):
    """`text` with each `[features]` line `<name> = [...]` for a name in `names` removed, and a
    comment paragraph left with no feature under it removed with it."""
    lines = text.split("\n")
    feat = re.compile(r'^\s*"?([A-Za-z0-9_-]+)"?\s*=')
    in_feat, out, para = False, [], []
    removed = []

    def flush():
        kept = [x for x in para if x[1] is not True]
        feats = [x for x in para if x[1] in (True, False)]
        if feats and all(x[1] is True for x in feats):
            pass
        else:
            out.extend(x[0] for x in kept)
        para.clear()
    for ln in lines:
        s = ln.strip()
        if s.startswith("["):
            flush()
            in_feat = s == "[features]"
            out.append(ln)
            continue
        if not in_feat:
            out.append(ln)
            continue
        if not s:
            flush()
            out.append(ln)
            continue
        if s.startswith("#"):
            if para and para[-1][1] is not None:
                flush()
            para.append((ln, None))
            continue
        m = feat.match(ln)
        if m and m.group(1) in names:
            removed.append(m.group(1))
            para.append((ln, True))
        else:
            para.append((ln, False))
    flush()
    return drop_empty_features("\n".join(out)), removed


def drop_empty_features(text):
    """`text` without a `[features]` table left holding nothing."""
    return re.sub(r"\n*^\[features\][ \t]*\n(?:[ \t]*\n)*(?=\[|\Z)", "\n", text, flags=re.M).rstrip("\n") + "\n"


def mutant_id(crate_dir, f):
    short = re.sub(r"^canary-|-canary$", "", f)
    name = os.path.basename(crate_dir)
    return short if short.startswith(name + "-") else "%s-%s" % (name, short)


def from_canaries(root, feats, write=False):
    tracked = git_list(root, "--cached")
    rs_files = [p for p in tracked if p.endswith(".rs") and not p.startswith(MIRROR_SKIP)]
    tomls = [p for p in tracked if p.endswith("Cargo.toml") and not p.startswith(MIRROR_SKIP)]
    gate_paths = azos_tools.gate_sources(root)
    texts = {}

    def text(p):
        if p not in texts:
            with open(os.path.join(root, p), encoding="utf-8") as fh:
                texts[p] = fh.read()
        return texts[p]
    new_rows, edits, manual, row_edits, toml_names = [], {}, [], [], {}
    for f in feats:
        ref = re.compile(r'feature\s*=\s*"%s"' % re.escape(f))
        users = [p for p in rs_files if ref.search(text(p))]
        decl = [p for p in tomls if re.search(r'(?m)^\s*"?%s"?\s*=' % re.escape(f), text(p))]
        crate = next((os.path.dirname(p) for p in decl if not p.startswith("tests/")), os.path.dirname(decl[0]) if decl else "")
        grows = [(g, r) for g in gate_paths for r in gate_canary_rows(text(g), f)]
        if not users:
            manual.append("%s: no cfg site in a tracked .rs file" % f)
            continue
        if not grows:
            manual.append("%s: no host_canary_row names it (a QEMU canary stays inline)" % f)
            continue
        per_file = {}
        for p in users:
            prod, sites, man = convert_file(edits.get(p, text(p)), f)
            if man:
                manual.extend("%s (%s)" % (m, f) for m in man)
            per_file[p] = (prod, sites)
        if any(man_line.endswith("(%s)" % f) for man_line in manual):
            continue
        for k, (g, (a, b, label, suite, fs, test, extra)) in enumerate(grows):
            mid = mutant_id(crate, f) + ("-%d" % (k + 1) if len(grows) > 1 else "")
            rest = ",".join(x for x in fs.split(",") if x != f)
            args = " ".join(x for x in (("--features " + rest) if rest else "", extra) if x) or "-"
            for p, (prod, sites) in per_file.items():
                fl = prod.split("\n")
                for (sa, sb, mut) in sites:
                    snip, rep = unique_snippet(fl, sa, sb, mut)
                    if snip is None:
                        manual.append("%s: %s: no unique snippet" % (f, p))
                        continue
                    new_rows.append({"id": mid, "file": p, "snippet": snip, "replacement": rep,
                                     "suite": suite, "test": test, "args": args})
            row_edits.append((g, a, b, '%shost_job mutant_row "%s" %s' % (
                re.match(r"^\s*", text(g).split("\n")[a]).group(0), label, mid)))
        for p, (prod, _) in per_file.items():
            edits[p] = prod
        for p in decl:
            toml_names.setdefault(p, set()).add(f)
        for p in tomls:
            if re.search(r'"[A-Za-z0-9_-]+/%s"' % re.escape(f), text(p)):
                fwd = re.findall(r'(?m)^\s*"?([A-Za-z0-9_-]+)"?\s*=\s*\[\s*"[A-Za-z0-9_-]+/%s"\s*\]' % re.escape(f), text(p))
                if fwd:
                    toml_names.setdefault(p, set()).update(fwd)
                else:
                    manual.append("%s: %s forwards it inside a longer list" % (f, p))
    for r in new_rows:
        print("row: " + "\t".join(escape(r[c]) for c in COLS))
    for g, a, b, new in row_edits:
        print("gate: %s:%d-%d -> %s" % (g, a + 1, b, new.strip()))
    for p in sorted(edits):
        print("edit: %s" % p)
    for p in sorted(toml_names):
        print("cargo: %s drops %s" % (p, " ".join(sorted(toml_names[p]))))
    for m in manual:
        print("manual: " + m)
    if write and new_rows:
        for p, t in edits.items():
            with open(os.path.join(root, p), "w", encoding="utf-8") as fh:
                fh.write(t)
        for p, names in toml_names.items():
            t, _ = cargo_feature_edit(text(p), names)
            with open(os.path.join(root, p), "w", encoding="utf-8") as fh:
                fh.write(t)
        for g in {e[0] for e in row_edits}:
            ls = text(g).split("\n")
            for _, a, b, new in sorted((e for e in row_edits if e[0] == g), key=lambda e: -e[1]):
                ls[a:b] = [new]
            with open(os.path.join(root, g), "w", encoding="utf-8") as fh:
                fh.write("\n".join(ls))
        path = os.path.join(root, MUTANTS)
        fresh = not os.path.isfile(path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            if fresh:
                fh.write(HEADER)
            for r in new_rows:
                fh.write("\t".join(escape(r[c]) for c in COLS) + "\n")
    return new_rows, manual


# ── self-test ────────────────────────────────────────────────────────────────

STUB_CARGO = r'''#!/usr/bin/env python3
import os, sys, time
src = open("src/lib.rs").read()
if "--no-run" in sys.argv:
    if "BROKEN" in src:
        print("error[E0425]: cannot find value `BROKEN`"); sys.exit(101)
    if "BUILD_HANG" in src:
        time.sleep(30)
    sys.exit(0)
if "HANG" in src:
    import subprocess
    child = subprocess.Popen(["sleep", "30"])
    open(os.environ["STUB_PIDS"], "a").write("%d\n" % child.pid)
    child.wait()
if os.environ.get("STUB_MARK") and "MUTATED" in src:
    open(os.environ["STUB_MARK"], "w").write("started")
    time.sleep(30)
if "BROKEN" in src:
    print("error[E0425]: cannot find value `BROKEN`"); sys.exit(101)
if any(a.startswith("kconfig:") for a in sys.argv):
    print("error: cargo was given a kconfig: word"); sys.exit(101)
if "SAYS_NOTHING" in src and "--show-output" in sys.argv:
    print("test tests::guard ... ok\ntest tests::guard_too ... ok\n\nsuccesses:\n\n---- tests::guard%s stdout ----\nNOT RUN: X is off\n\n"
          % ("_too" if "OF_ANOTHER" in src else ""))
    print("successes:\n    tests::guard\n\ntest result: ok."); sys.exit(0)
if "NEEDS_X" in src and os.environ.get("HOST_ENV_LINES") != "CONFIG_X=y":
    sys.stderr.write("HOST SKIP tests::guard: needs CONFIG_X=y\n"); sys.stderr.flush()
    print("test tests::guard ... ok"); print("test result: ok."); sys.exit(0)
guard = "FAILED" if "MUTATED" in src or "PRE_RED" in src else "ok"
print("test tests::guard ... " + guard)
print("test tests::other ... " + ("FAILED" if "BOTH" in src else "ok"))
print("test result: %s." % ("ok" if guard == "ok" else "FAILED"))
sys.exit(0 if guard == "ok" and "BOTH" not in src else 101)
'''


PRED_RS = """pub fn allowed(level: u32, root: bool) -> bool {
    if root && level >= 3 {
        return true;
    }
    level > 7 // "a > b" stays
}

#[cfg(test)]
mod tests {
    use super::allowed;
    #[test]
    fn root_needs_level_three() {
        assert!(allowed(3, true) && !allowed(2, true) && !allowed(3, false) && allowed(9, false));
    }
}
"""


def operators_self_test(expect):
    """--operators against the real cargo: the untested `level > 7` boundary survives, the rest is killed."""
    import contextlib
    import io
    sites = [w for _, _, w, _ in operator_sites('if !ok && s != "a == b" { // x < y\n') + operator_sites(
        "let f = move || a;\n#[cfg(test)]\nif a == b {\n")]
    expect("operator sites skip strings, comments, closures and tests %r" % sites,
           sites == ["`&&` -> `||`", "`!=` -> `==`", "`!` dropped"])
    expect("a partial or all-ignored baseline cannot kill mutants",
           not judge_any_unmutated("test t ... ok\n", "", 101)[0]
           and not judge_any_unmutated("test t ... ignored\n", "", 0)[0])
    with tempfile.TemporaryDirectory() as d:
        def with_cargo(script, fn, *args):
            cargo = shutil.which("cargo") or "cargo"
            if script:
                cargo = os.path.join(d, "stub")
                with open(cargo, "w") as fh:
                    fh.write("#!/bin/sh\n" + script)
                os.chmod(cargo, 0o755)
            keep = {k: os.environ.get(k) for k in ("CARGO", "AZOS_OUT")}
            os.environ.update(CARGO=cargo, AZOS_OUT=os.path.join(d, "out"))
            try:
                with contextlib.redirect_stdout(io.StringIO()) as buf:
                    return fn(*args), buf.getvalue()
            finally:
                for k, v in keep.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v
        (out, rc), _ = with_cargo("sleep 30\n", run_test, d, d, [], "", "hang", d, 1)
        expect("canary: a hung mutant is a timeout kill %r" % out, judge_any(out, "", rc) == (True, "killed: timeout"))
        root, lib = os.path.join(d, "repo"), os.path.join(d, "repo", "crates", "pred", "src", "lib.rs")
        os.makedirs(os.path.dirname(lib))
        with open(os.path.join(root, "crates", "pred", "Cargo.toml"), "w") as fh:
            fh.write('[package]\nname = "pred"\nversion = "0.1.0"\nedition = "2021"\n\n[workspace]\n')
        with open(lib, "w") as fh:
            fh.write(PRED_RS)
        subprocess.run("git init -q && git add -A", shell=True, cwd=root, check=True)
        rc, o = with_cargo("", operators, root, "crates/pred/src/lib.rs", "crates/pred")
        expect("operators: the untested boundary survives, the tested ones are killed: %s" % o,
               rc == 1 and "lib.rs:5:11: `>` -> `>=`: survived" in o and "lib.rs:2:22: `>=` -> `>`: killed" in o
               and "7 mutants, 6 killed, 1 survived, 0 unviable" in o)
        with open(lib) as fh:
            expect("operators leave the checkout alone", fh.read() == PRED_RS)
        expect("canary: no condition or no file is not a pass", with_cargo("", operators, root, "crates/pred/Cargo.toml",
               "crates/pred")[0] == 1 and with_cargo("", operators, root, "absent.rs", "crates/pred")[0] == 2)
        rc, o = with_cargo("echo 'test tests::t ... FAILED'\nexit 101\n", operators, root, "crates/pred/src/lib.rs",
                           "crates/pred")
        expect("canary: a suite red without the mutants kills nothing: %s" % o,
               rc == 1 and "red without the mutants: tests::t" in o and "survived" not in o)

def self_test():
    import contextlib
    import io
    bad = []

    def expect(what, ok):
        if not ok:
            bad.append(what)
    expect("escape round trip", unescape(escape("a\tb\n\\n c")) == "a\tb\n\\n c")
    expect("judge caught", judge("test x::t ... FAILED\ntest x::u ... ok\n", "t", 101)[0])
    expect("canary: a survivor caught", not judge("test x::t ... ok\n", "t", 0)[0])
    expect("canary: a compile error caught", not judge("error[E1]: x\n", "t", 101)[0])
    expect("canary: another failure caught", not judge("test t ... FAILED\ntest u ... FAILED\n", "t", 101)[0])
    expect("canary: a test that did not run caught", not judge("test u ... ok\n", "t", 0)[0])
    for j, line in ((judge, "test t did not run"), (judge_unmutated, "test t did not run without the mutant")):
        expect("canary: an ignored test is not a run", j("test x::t ... ignored\n", "t", 0) == (False, line))

    def mrow(mid, snippet, test="t", line=0):
        return dict(id=mid, file="f.rs", snippet=snippet, replacement="x", suite="s", test=test, args="-", line=line)
    expect("one mutant over two adjacent rows", id_conflicts([mrow("a", "p"), mrow("a", "q"), mrow("b", "p")]) == [])
    expect("canary: an id reused further down",
           any("repeated at lines 1, 3" in e for e in id_conflicts([mrow("a", "p", line=1), mrow("b", "p", line=2),
                                                                     mrow("a", "q", line=3)])))
    expect("canary: rows of one id on two tests", any("disagree" in e for e in id_conflicts([mrow("a", "p"),
                                                                                              mrow("a", "q", "u")])))
    expect("canary: one snippet mutated twice", any("same snippet" in e for e in id_conflicts([mrow("a", "p"),
                                                                                                mrow("a", "p")])))
    with tempfile.TemporaryDirectory() as d:
        root, out = os.path.join(d, "repo"), os.path.join(d, "out")

        def put(rel, t):
            p = os.path.join(root, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as fh:
                fh.write(t)
        put("crates/pipe/Cargo.toml", '[package]\nname = "pipe"\n\n[dependencies]\n\n[features]\n'
            "std = []\n# Canary: no EOF.\ncanary-no-eof = []\n# Canary: a block.\nblock-canary = []\nskip-wake-canary = []\n"
            "wrap-canary = []\n")
        put("crates/odd/Cargo.toml", '[package]\nname = "odd"\n\n[features]\nodd-canary = []\n')
        put("crates/pipe/src/lib.rs", "fn read() {\n    if gone && !cfg!(feature = \"canary-no-eof\") {\n        eof();\n"
            "    }\n    if nb {\n        x();\n    }\n}\n#[cfg(not(feature = \"block-canary\"))]\nfn wait() {\n"
            "    sleep();\n}\n#[cfg(feature = \"block-canary\")]\nfn wait() {\n    spin();\n}\n"
            "fn close() {\n    drop_end();\n    if cfg!(feature = \"skip-wake-canary\") {\n        return;\n    }\n    wake();\n"
            "    if !cfg!(feature = \"skip-wake-canary\") {\n        bell();\n    }\n}\n"
            "fn drop_one(&mut self) {\n    if cfg!(feature = \"wrap-canary\") {\n        self.dropped += 1;\n"
            "    } else {\n        self.dropped = self.dropped.saturating_add(1);\n    }\n}\n")
        put("crates/odd/src/lib.rs", "fn a() {\n    if cfg!(feature = \"odd-canary\") {\n        x();\n    } else if y {\n"
            "        z();\n    }\n    let s = if cfg!(feature = \"odd-canary\") { 4 } else { 8 };\n}\n")
        put("tests/host/pipe-tests/Cargo.toml", '[package]\nname = "pipe-tests"\n\n[features]\n'
            '# Forwards.\ncanary-no-eof = ["pipe/canary-no-eof"]\nblock-canary = ["pipe/block-canary"]\n')
        put("tests/host/pipe-tests/src/lib.rs", "#[test]\nfn guard() {}\n#[test]\nfn other() {}\n")
        put("tests/host/red-tests/Cargo.toml", '[package]\nname = "red-tests"\n')
        put("tests/host/red-tests/src/lib.rs", "#[test]\nfn guard() {} // PRE_RED\n")
        put("tests/host/needs-tests/Cargo.toml", '[package]\nname = "needs-tests"\n')
        put("tests/host/needs-tests/src/lib.rs", "#[test]\nfn guard() {} // NEEDS_X\n")
        put("tests/host/quiet-tests/Cargo.toml", '[package]\nname = "quiet-tests"\n')
        put("tests/host/quiet-tests/src/lib.rs", "#[test]\nfn guard() {} // SAYS_NOTHING\n")
        put("tests/host/hang-tests/Cargo.toml", '[package]\nname = "hang-tests"\n')
        put("tests/host/hang-tests/src/lib.rs", "#[test]\nfn guard() {} // HANG\n")
        put("tools/gate/ci_check.sh", 'host_job host_canary_row "pipe: eof canary" pipe-tests canary-no-eof \\\n'
            '    guard\nhost_job host_canary_row "pipe: block canary" pipe-tests block-canary other\n'
            'host_job host_canary_row "pipe: wake canary" pipe-tests skip-wake-canary guard\n'
            'host_job host_canary_row "pipe: wrap canary" pipe-tests wrap-canary guard\n'
            'host_job host_canary_row "pipe: odd canary" pipe-tests odd-canary guard\n')
        put("third_party/big/x.rs", "shared\n")
        put("third_party/patches/sunset/src/lib.rs", "ours\n")
        put("third_party/patches/other/src/lib.rs", "shared\n")
        put(".gitignore", "ignored.rs\ntools/keys/\n")
        for k in ("test_pub.bin", "test_priv.bin", "prod_pub.bin"):
            put("tools/keys/" + k, "k")
        put("ignored.rs", "generated\n")
        stub = os.path.join(d, "cargo")
        with open(stub, "w") as fh:
            fh.write(STUB_CARGO)
        os.chmod(stub, 0o755)
        subprocess.run(["git", "init", "-q", root], check=True)
        subprocess.run(["git", "-C", root, "add", "-A"], check=True)
        subprocess.run(["git", "-C", root, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "x"], check=True)
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            odd_rows, odd_man = from_canaries(root, ["odd-canary"])
        expect("canary: an else-if and a one-line if are refused by name %r %r" % (odd_rows, odd_man),
               not odd_rows and len(odd_man) == 2 and all("odd-canary" in m for m in odd_man)
               and any("else" in m or "shape" in m for m in odd_man))
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            rows, man = from_canaries(root, ["canary-no-eof", "block-canary", "skip-wake-canary", "wrap-canary"],
                                      write=True)
        expect("from-canaries rows %r %r" % (rows, man), len(rows) == 5 and not man)
        with open(os.path.join(root, "crates/pipe/src/lib.rs")) as fh:
            lib = fh.read()
        expect("cfgs deleted %r" % lib, "cfg" not in lib and "if gone {" in lib and "sleep()" in lib and "spin" not in lib
               and "drop_end();\n    wake();\n    bell();\n}" in lib)
        expect("canary: an if/else keeps the build's arm %r" % lib,
               "fn drop_one(&mut self) {\n    self.dropped = self.dropped.saturating_add(1);\n}" in lib)
        with open(os.path.join(root, "crates/pipe/Cargo.toml")) as fh:
            ct = fh.read()
        expect("features dropped %r" % ct, "canary" not in ct.lower() and "std = []" in ct)
        with open(os.path.join(root, "tests/host/pipe-tests/Cargo.toml")) as fh:
            st = fh.read()
        expect("forwards dropped %r" % st, "canary" not in st and "[features]" not in st and st.endswith('"pipe-tests"\n'))
        expect("a kept table kept", drop_empty_features("[features]\nx = []\n\n[deps]\n") == "[features]\nx = []\n\n[deps]\n")
        expect("an empty middle table dropped", drop_empty_features("[a]\n\n[features]\n\n[b]\nc = 1\n") == "[a]\n[b]\nc = 1\n")
        with open(os.path.join(root, "tools/gate/ci_check.sh")) as fh:
            g = fh.read()
        expect("gate rows %r" % g, g == 'host_job mutant_row "pipe: eof canary" pipe-no-eof\n'
               'host_job mutant_row "pipe: block canary" pipe-block\n'
               'host_job mutant_row "pipe: wake canary" pipe-skip-wake\n'
               'host_job mutant_row "pipe: wrap canary" pipe-wrap\n'
               'host_job host_canary_row "pipe: odd canary" pipe-tests odd-canary guard\n')
        muts = group(read_mutants(root))
        expect("ids %r" % sorted(muts), sorted(muts) == ["pipe-block", "pipe-no-eof", "pipe-skip-wake", "pipe-wrap"])
        wr = apply_rows(lambda f: lib, muts["pipe-wrap"])["crates/pipe/src/lib.rs"]
        expect("the if/else mutant runs the canary arm in place %r" % wr,
               "fn drop_one(&mut self) {\n    self.dropped += 1;\n}" in wr)
        wk = apply_rows(lambda f: lib, muts["pipe-skip-wake"])["crates/pipe/src/lib.rs"]
        expect("the block mutants reinstate both blocks %r" % wk,
               "drop_end();\n    if true {\n        return;\n    }\n    wake();\n    if false {\n        bell();\n    }\n}" in wk)
        expect("the eof mutant reinstates the canary",
               apply_rows(lambda f: lib, muts["pipe-no-eof"])["crates/pipe/src/lib.rs"].count("if gone && false {") == 1)
        expect("the block mutant swaps the item",
               "spin();" in apply_rows(lambda f: lib, muts["pipe-block"])["crates/pipe/src/lib.rs"])
        # The stub cargo fails `guard` only when the source says MUTATED.
        with open(os.path.join(root, MUTANTS), "a") as fh:
            fh.write("caught\ttests/host/pipe-tests/src/lib.rs\tfn guard() {}\tfn guard() { MUTATED }\tpipe-tests\tguard\t-\n")
            fh.write("survives\ttests/host/pipe-tests/src/lib.rs\tfn other() {}\tfn other() { 1; }\tpipe-tests\tguard\t-\n")
            fh.write("broken\ttests/host/pipe-tests/src/lib.rs\tfn other() {}\tfn other() { BROKEN }\tpipe-tests\tguard\t-\n")
            fh.write("stale\ttests/host/pipe-tests/src/lib.rs\tfn absent() {}\tx\tpipe-tests\tguard\t-\n")
            fh.write("both\ttests/host/pipe-tests/src/lib.rs\tfn guard() {}\tfn guard() { MUTATED BOTH }\tpipe-tests\tguard\t-\n")
            fh.write("redbase\ttests/host/red-tests/src/lib.rs\tfn guard() {}\tfn guard() { MUTATED }\tred-tests\tguard\t-\n")
            fh.write("needs-unnamed\ttests/host/needs-tests/src/lib.rs\tfn guard() {}\tfn guard() { MUTATED }\tneeds-tests\tguard\t-\n")
            fh.write("needs-named\ttests/host/needs-tests/src/lib.rs\tfn guard() {}\tfn guard() { MUTATED }\tneeds-tests\tguard\t"
                     "kconfig:CONFIG_X=y\n")
            fh.write("quiet\ttests/host/quiet-tests/src/lib.rs\tfn guard() {}\tfn guard() { MUTATED }\tquiet-tests\tguard\t-\n")
            fh.write("quietened\ttests/host/pipe-tests/src/lib.rs\tfn guard() {}\tfn guard() { SAYS_NOTHING }\tpipe-tests\tguard\t-\n")
            fh.write("skipped\ttests/host/pipe-tests/src/lib.rs\tfn guard() {}\tfn guard() { NEEDS_X }\tpipe-tests\tguard\t-\n")
            fh.write("quiet-other\ttests/host/pipe-tests/src/lib.rs\tfn guard() {}\tfn guard() { SAYS_NOTHING OF_ANOTHER }\t"
                     "pipe-tests\tguard\t-\n")
            fh.write("hangs\ttests/host/pipe-tests/src/lib.rs\tfn guard() {}\tfn guard() { HANG }\tpipe-tests\tguard\t-\n")
            fh.write("build-hangs\ttests/host/pipe-tests/src/lib.rs\tfn guard() {}\tfn guard() { BUILD_HANG }\tpipe-tests\tguard\t-\n")
            fh.write("first-hangs\ttests/host/hang-tests/src/lib.rs\tfn guard() {}\tfn guard() { MUTATED }\thang-tests\tguard\t-\n")
        subprocess.run(["git", "-C", root, "add", "-A"], check=True)
        subprocess.run(["git", "-C", root, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "y"], check=True)
        env_keep = {k: os.environ.get(k) for k in ("CARGO", "AZOS_OUT", "STUB_MARK", "HOST_ENV_LINES")}
        os.environ.update(CARGO=stub, AZOS_OUT=out, HOST_ENV_LINES="CONFIG_X=y")
        os.environ.pop("STUB_MARK", None)
        host_env_keep = globals()["HOST_ENV"]
        stub_env = os.path.join(d, "host_env.sh")
        with open(stub_env, "w") as fh:
            fh.write('#!/bin/sh\n[ "$HOST_ENV_LINES" = CONFIG_X=y ] || exit 99\nexec "$@"\n')
        os.chmod(stub_env, 0o755)
        globals()["HOST_ENV"] = stub_env
        try:
            with contextlib.redirect_stdout(io.StringIO()) as buf:
                rc_c = run_ids(root, ["caught"])
                rc = {m: run_ids(root, [m]) for m in ("survives", "broken", "stale", "both", "absent-id", "redbase", "needs-unnamed",
                                                       "quiet", "quietened", "skipped", "quiet-other")}
                rc_n = run_ids(root, ["needs-named"])
            expect("a caught mutant fails: %s" % buf.getvalue(), rc_c == 0)
            expect("canary: a test red without the mutant counts as a kill: %s" % buf.getvalue(),
                   "mutate: redbase test red without the mutant: guard" in buf.getvalue())
            expect("canary: a test that returned early on an option counts as a run: %s" % buf.getvalue(),
                   "mutate: needs-unnamed test guard returned early, it needs CONFIG_X=y: the row's args name kconfig:CONFIG_X=y"
                   in buf.getvalue())
            for m, line in (("quiet", "test guard returned early: NOT RUN: X is off"),
                            ("quietened", "error: with the mutant, test guard returned early: NOT RUN: X is off"),
                            ("skipped", "error: with the mutant, test guard returned early, it needs CONFIG_X=y: the row's args "
                                        "name kconfig:CONFIG_X=y"),
                            ("quiet-other", "survived: guard passed")):
                expect("canary: a test that checked nothing is judged: %s in %s" % (line, buf.getvalue()),
                       "mutate: %s %s\n" % (m, line) in buf.getvalue())
            expect("a row's kconfig: lines reach host_env.sh and not cargo, and its test runs: %s" % buf.getvalue(),
                   rc_n == 0 and "mutate: needs-named caught" in buf.getvalue())
            expect("split_args", split_args(["--features", "a", "kconfig:CONFIG_X=y+CONFIG_Y=n", "preset:p-q+r"])
                   == (["--features", "a"], {"HOST_ENV_LINES": "CONFIG_X=y+CONFIG_Y=n", "HOST_ENV_PRESET": "p-q+r"})
                   and split_args(["x"]) == (["x"], {}))
            for args, n in (("kconfig:CONFIG_X=y", 0), ("kconfig:CONFIG_X=y+CONFIG_Y=n --features a", 0), ("kconfig:X=y", 1), ("preset:p", 0), ("preset:p preset:q", 1),
                            ("kconfig:CONFIG_X=y+", 1), ("kconfig:CONFIG_X=y kconfig:CONFIG_Y=y", 1)):
                expect("kconfig_arg_errors(%r) has %d" % (args, n), len(kconfig_arg_errors(dict(mrow("a", "p"), args=args))) == n)
            expect("canary: a kconfig: word on the Python suite passes",
                   kconfig_arg_errors(dict(mrow("a", "p"), suite="gate-tools-tests", args="kconfig:CONFIG_X=y")) != [])
            for m, v in rc.items():
                expect("canary: mutant %s passes" % m, v == 1)
            tree = os.path.join(out, "mutate", "tests-host-pipe-tests", "tree")
            with open(os.path.join(tree, "tests/host/pipe-tests/src/lib.rs")) as fh:
                expect("scratch restored", "MUTATED" not in fh.read())
            linked = {p: os.path.islink(os.path.join(tree, "third_party", p)) for p in ("big", "patches", "patches/other", "patches/sunset")}
            expect("third_party is symlinks but for the mirrored crate: %r" % linked,
                   linked == {"big": True, "patches": False, "patches/other": True, "patches/sunset": False}
                   and os.path.isfile(os.path.join(tree, "third_party/patches/sunset/src/lib.rs")))
            expect("an ignored file is mirrored", os.path.isfile(os.path.join(tree, "ignored.rs")))
            expect("of the keys only the test ones' public halves are mirrored",
                   os.listdir(os.path.join(tree, "tools/keys")) == ["test_pub.bin"])
            st = subprocess.run(["git", "-C", root, "status", "--porcelain"], capture_output=True, text=True).stdout
            expect("checkout untouched: %r" % st, st == "")
            # A mutated file left behind by a killed run is repaired by the next sync.
            p = os.path.join(tree, "tests/host/pipe-tests/src/lib.rs")
            write_now(p, b"fn guard() { MUTATED }\n")
            sync(root, tree)
            with open(p) as fh:
                expect("canary: sync keeps a mutated file", "MUTATED" not in fh.read())
            # An interrupt mid-run restores the copy.
            mark = os.path.join(d, "mark")
            env = dict(os.environ, STUB_MARK=mark)
            proc = subprocess.Popen([sys.executable, os.path.abspath(__file__), "--root", root, "--id", "caught"],
                                    env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            for _ in range(200):
                if os.path.exists(mark):
                    break
                time.sleep(0.05)
            with open(p) as fh:
                expect("the mutant is applied while it runs", "MUTATED" in fh.read())
            proc.send_signal(signal.SIGTERM)
            o, _ = proc.communicate(20)
            with open(p) as fh:
                expect("canary: an interrupt leaves the copy mutated: %s" % o, "MUTATED" not in fh.read())
            expect("an interrupt is not a pass", proc.returncode == 130)
            expect("a test that ran 0.5 s or 60 s without the mutant gets 120 s or 600 s", (run_deadline(0.5), run_deadline(60)) == (120, 600))
            pids = os.path.join(d, "pids")
            limits = {k: globals()[k] for k in ("BUILD_DEADLINE", "FIRST_RUN_DEADLINE", "RUN_FLOOR", "RUN_FACTOR")}
            globals().update(BUILD_DEADLINE=2, FIRST_RUN_DEADLINE=2, RUN_FLOOR=2, RUN_FACTOR=1)
            os.environ["STUB_PIDS"] = pids
            try:
                start = time.monotonic()
                with contextlib.redirect_stdout(io.StringIO()) as buf:
                    hung = {m: run_ids(root, [m]) for m in ("hangs", "build-hangs", "first-hangs")}
                took = time.monotonic() - start
            finally:
                globals().update(limits)
                os.environ.pop("STUB_PIDS", None)
            o = buf.getvalue()
            for m, line in (("hangs", "hung: test guard did not end in 2 s: a test that hangs needs a deadline of its own"),
                            ("build-hangs", "hung: the build of pipe-tests did not end in 2 s"),
                            ("first-hangs", "hung: test guard did not end in 2 s without the mutant: a test that hangs needs a "
                                            "deadline of its own")):
                expect("canary: a planted hang is %r, a failure: %s" % (line, o), "mutate: %s %s\n" % (m, line) in o and hung[m] == 1)
            expect("canary: a hang ends at its deadline, not the stub's 30 s: %.1f s" % took, took < 20)
            with open(pids) as fh:
                left = [int(x) for x in fh.read().split()]
            for _ in range(40):
                alive = [x for x in left if alive_pid(x)]
                if not alive:
                    break
                time.sleep(0.05)
            expect("canary: the hung test's own child outlives its process group: %r of %r" % (alive, left), len(left) == 2 and not alive)
        finally:
            globals()["HOST_ENV"] = host_env_keep
            for k, v in env_keep.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
    operators_self_test(expect)
    for b in bad:
        print("mutate self-test: FAIL " + b)
    if not bad:
        print("mutate self-test: ok")
    return 1 if bad else 0


def main(argv):
    root = azos_tools.ROOT
    if len(argv) >= 2 and argv[0] == "--root":
        root, argv = argv[1], argv[2:]
    if argv == ["--self-test"]:
        return self_test()
    if argv == ["--check"]:
        return check(root)
    if argv == ["--list"]:
        for mid, rs in group(read_mutants(root)).items():
            print("%s\t%s\t%s\t%d edit(s)" % (mid, rs[0]["suite"], rs[0]["test"], len(rs)))
        return 0
    if argv == ["--all"]:
        return run_ids(root, list(group(read_mutants(root))))
    if argv and argv[0] == "--id":
        ids = [a for a in argv[1:] if a != "--id"]
        if ids and len(ids) * 2 == len(argv):
            return run_ids(root, ids)
    if argv and argv[0] == "--operators" and len(argv) in (3, 4):
        return operators(root, *argv[1:])
    if argv and argv[0] == "--from-canaries":
        write = "--write" in argv
        feats = [a for a in argv[1:] if a != "--write"]
        if feats:
            rows, manual = from_canaries(root, feats, write)
            return 1 if manual else 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
