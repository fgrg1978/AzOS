#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Inventory of the gate's rows (tools/gate/ci_check.sh), read from the script.

Every `par` / `par_row` call is a row: its key, flags, the function it runs,
the call's line, the function body's line range, and what the body shows:
the kernel features it builds, the QEMU options it passes, and the hazards
that keep it out of a shared boot (a peer or fixed host port, a disk, a
network, fault injection, wall-clock judgement, more than one boot).

  gate_rows.py --check-areas   verify shell and TSV placement against MAINTAINERS.d/
  gate_rows.py --check-functions
                         no column-0 function is defined twice across the gate's sources, and
                         every call passes the arguments its function reads (row_args.py)
  gate_rows.py --write   regenerate tools/gate/rows/*.tsv (tier + deps per row),
                         keeping the tier and deps of rows already listed and
                         adding the sources each row demonstrably reads
                         (required_deps: its suite, scripts, fixtures, image,
                         features, markers)
  gate_rows.py --check   the manifest names exactly the gate's row keys,
                         every QEMU row whose deps name the robot domain
                         builds a robot kernel (its features close over
                         `use-robot`), and every row's deps cover what it
                         demonstrably reads (--check-deps), and every
                         host_canary_row / host_feature_row filter names a
                         test fn of its suite (--check-filters)
  gate_rows.py --check-deps
                         that last check alone: one line per row and source
                         its deps miss, with the rule that found it
  gate_rows.py --check-filters
                         that filter check alone
  gate_rows.py --check-linux-native
                         every linux row has a native, abi or gap line in linux_native.tsv
  gate_rows.py --check-row-paths  reject new shared log and image paths in par rows
  gate_rows.py --write-row-paths  regenerate the legacy shared artifact baseline
  gate_rows.py --robot-features
                         the kernel features whose closure in kernel/Cargo.toml
                         names `use-robot`: the gate builds a kernel that asks
                         for one from the robot cell, every other from the
                         generic one (tools/gate/ci_check.sh, ci_robot_feats)
  gate_rows.py --linux-features
                         the kernel features whose closure in kernel/Cargo.toml
                         names the Linux personality: the gate builds a
                         kernel that asks for one from the cell with +linux, every
                         other from the one without (ci_check.sh, ci_lx_feats)
  gate_rows.py --groups  the boot-group table: rows that only grep one boot,
                         grouped by (ISA, features, QEMU options)
  gate_rows.py --icount  rows that boot under -icount (load-independent
                         candidates for GATE_JOBS above 4)
  gate_rows.py --needs   read row keys on stdin, print them and, after them,
                         every row they need (tools/gate/gate_needs.tsv), transitively
  gate_rows.py --isa    read row keys on stdin, print `<isa>\t<key>` for each:
                         rv, arm, x86, host (a host job) or any (no `par` row)
  gate_rows.py --tables read row keys on stdin, print the ISAs whose image table
                         their kernels and host suites compile in (tools/gate/row_kernels.py)
  gate_rows.py --selfbuild rv|arm
                         rows whose own function builds that ISA's kernel
                         (kbuild/kq, a64_kbuild): under CI_TIER=rows the gate
                         does not build a deferred top-level kernel for them
  gate_rows.py --ktap [LOG]
                         the gate's log (LOG or stdin) as a KTAP result stream
  gate_rows.py --dry-run [--tier n1|n2] [--match REGEX]
                         the rows the gate would run, as a KTAP plan; runs
                         nothing and starts no QEMU
  gate_rows.py --self-test
                         canaries for the two modes above and for each
                         required-deps rule

Result protocol (KTAP, as the Linux kernel's kselftest prints it): a
`KTAP version 1` line, the plan `1..N`, then one line per row,
  ok N - name                  the row passed
  not ok N - name # reason     the row failed; reason is the first detail line
  ok N - name # SKIP reason    the row was not run (tier, missing tool)
and a closing `# Totals: pass:P fail:F skip:S`. The exit status of --ktap is 1
when any row failed or the log holds no row. The gate prints
`  <label>...  ok|FAIL|skipped (..)|SKIP (..)` and `bash tools/gate/ci_check.sh | tee
LOG; gate_rows.py --ktap LOG` converts it; the gate's own output is unchanged.

The manifests in tools/gate/rows/*.tsv contain `key<TAB>tier<TAB>deps`, where tier is
n1 (may run in `make check1` when the diff maps to it) or n2 (full gate only),
and deps is a space-separated list of path globs (tools/gate/rows_for_diff.py).
"""

import fnmatch
import functools
import os
from collections import Counter
from pathlib import Path
import re
import shlex
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../test"))
import azos_tools  # noqa: E402
import ci_split  # noqa: E402
import host_skips  # noqa: E402
import row_args  # noqa: E402
import row_layout  # noqa: E402

ROOT = azos_tools.ROOT
MANIFEST = row_layout.ROWS + "/*.tsv"
MANIFEST_GLOBS = (MANIFEST, row_layout.ROWS + "/*.d/*.tsv")
NEEDS = os.path.join(ROOT, "tools/gate/gate_needs.tsv")
LINUX_NATIVE = os.path.join(ROOT, "tools/gate/linux_native.tsv")
LINUX_ROW_RE = re.compile(r"^(x86_64 |userland: )?linux")
LINUX_NATIVE_KINDS = ("native", "abi", "gap")
ROW_PATHS = Path(ROOT) / "tools/gate/row_paths.tsv"

PAR_RE = re.compile(r"^\s*((?:[A-Z_][A-Z0-9_]*=(?:\"[^\"]*\"|'[^']*'|\S*)\s+)*)(par|par_row|host_job)\s+(.*)$")
FOR_RE = re.compile(r'^(\s*)for\s+(\w+)\s+in\s+([^;$`()]+?)\s*;\s*do\s*$')
ASSIGN_RE = re.compile(r'^\s*(\w+)=(?:"([^"$`]*)"|([\w.-]+))\s*$')
# `name=a; [ "$loopvar" = x ] && name=b`: a name derived from a loop variable.
DERIVE_RE = re.compile(r'^\s*(\w+)=([\w.-]+);\s*\[\s+"\$(\w+)"\s+=\s+([\w.-]+)\s+\]\s*&&\s*\1=([\w.-]+)\s*$')
IF_RE = re.compile(r'^(\s*)if\s+\[\s+"\$(\w+)"\s+(=|!=)\s+"?([\w.-]+)"?\s+\]\s*;\s*then\s*$')
VAR_RE = re.compile(r'\$\{(\w+)(?:(%%|%|##|#)([^}]*))?\}|\$(\w+)')
FN_RE = re.compile(r'^(\s*)([a-zA-Z_][a-zA-Z_0-9]*)\(\)\s*\{')

# The rows that boot a std program (the SDK, `*-unknown-azos`) and what builds one.
STD_ROW_RE = r"sdktest|^sh: (rg|fd) "
STD_DEPS = "crates/core/stdrt/** sdk/std/** tools/build/sdk_std.py third_party/ports/** third_party/patches/** third_party/VENDOR_PIN"

# Subsystem -> (key/function/feature regex, path globs). A row depends on the
# paths of every subsystem its key, function or features name.
SUBSYS = [
    ("net", r"network|dhcp|tcp|udp|\barp\b|link|nic\b|\bnet\b|net-|slirp|companion|tftp",
     "crates/net/** crates/drivers/net/** crates/drivers/usb-net/** crates/drivers/virtio/**"),
    ("fs", r"\bfs\b|fat|crash log|pstore|boot count|storage|mmc|disk|volume|journal|seed",
     "crates/fs/** crates/drivers/block/** crates/drivers/usb-msc/** crates/drivers/virtio/src/virtio/blk.rs "
     "crates/drivers/virtio/src/virtio/blk_proto.rs kernel/src/pstore.rs"),
    ("sched", r"sched|rt7|edf|cbs|pifast|portwait|preempt|timer|tick|idle|smp|deadline|\bpi\b|pi-|nr_cpus|nrcpus|percpu|cpuid",
     "crates/core/sched/** crates/core/percpu/** crates/core/sync/** crates/core/sched-core/** kernel/src/tasks/** kernel/src/rt_smoke.rs"),
    ("ipc", r"ipc|port|ring|stream|channel|census",
     "crates/core/ipc/** crates/core/channel/** crates/core/rings/**"),
    ("mm", r"\bmm\b|mem|tlb|cow|w\^x|wx|mprot|guard|granule|huge|quota|fork|heap|slab|oom",
     "crates/core/mm/** crates/core/percpu/**"),
    ("user", r"userspace|abitest|ipctest|captest|\bsh\b|sh:|shell|seccomp|threads|orphan|zombie|exit|natfork|proc|abi|syscall|futex",
     "userspace/** crates/core/abi/** crates/core/syscall/** crates/core/libsys/** sdk/targets/**"),
    # The std programs (the SDK, `*-unknown-azos`) are built from the port layer, the std overlay and the
    # vendored crates, and the ported tools from their upstream sources and patches.
    ("std", STD_ROW_RE, STD_DEPS),
    ("drivers", r"driver|ina219|buzzer|gpio|i2c|uart|console|pci|rng|entropy|sensor|camera|virtio|ramfb|hdmi|irq|pl011|restart|supervis|placed",
     "crates/drivers/** kernel/src/drv_supervisor.rs kernel/src/console_mode.rs kernel/src/boot/launch.rs"),
    ("security", r"secure boot|secboot|topology|\bota\b|ota:|config|signed|seccomp|\bcap|toposign|key|tamper|crypto|spectre",
     "crates/core/topology/** crates/core/ota/** crates/core/crypto/** crates/core/config/** crates/core/azos-config/**"),
    ("safety", r"safety|e-stop|estop|watchdog|wdt|envelope|reflex|geofence|actuation|behavior|panic|safe mode",
     "crates/core/actuation/** crates/domains/robot/** crates/drivers/rc-esc/** crates/drivers/kill-switch/** crates/lib/control/** kernel/src/panic.rs kernel/src/behavior_*.rs"),
    ("personality", r"linux|personality|foreign|lxrt|linux_rt|natfork",
     "crates/core/linux-abi/** crates/core/personality/** userspace/lib/linux_rt/** userspace/services/lxrt/** "
     "crates/core/syscall/src/linux.rs crates/core/syscall/src/linux_native.rs crates/core/syscall/src/foreign.rs "
     "crates/core/syscall/src/foreign_fork.rs crates/core/sched/src/foreign.rs crates/core/sched/src/signal_state.rs "
     "kernel/src/trap/foreign.rs userspace/tests/lxhello/** userspace/tests/lxthreads/**"),
    ("trace", r"trace|flight recorder", "crates/core/trace/** crates/core/rings/** kernel/src/lat_trace.rs"),
    ("energy", r"energy|power|thermal", "crates/core/energy/** crates/drivers/power/** crates/drivers/thermal/**"),
    ("ml", r"\bml\b|ml |ml-|gguf|mlsrv|infsrv", "userspace/lib/ml/** userspace/services/infsrv/**"),
    ("inspect", r"inspect|views",
     "crates/core/inspect/** userspace/lib/inspect/** kernel/src/boot/inspect*.rs crates/core/ipc/src/inspect_region.rs "
     "userspace/** crates/core/abi/** crates/core/libsys/** crates/core/topology/**"),
]
ARCH_DEPS = {
    "rv": "arch/riscv/** arch/riscv/boot/linker.ld kernel/src/entry/**",
    "arm": "arch/aarch64/** arch/aarch64/boot/linker-aarch64.ld kernel/src/entry/**",
    "x86": "arch/x86_64/** arch/x86_64/boot/linker-x86_64.ld kernel/src/entry/**",
}
# Classes that keep a row out of a shared boot, and the evidence for each.
HAZARDS = [
    ("peer", r"fake_companion|hostfwd|guestfwd|9000|peer|socket,|-s\b|gdb|ota_server|\bserve\b"),
    # A stock image (file=build/<x>.img, a private copy per boot) is part of
    # the group key, not a hazard; an image the row makes or edits is.
    ("disk", r"fresh_disk|make_disk|row_disk|try_disk|mcopy|mtools|dd if=|truncate|mkfs"),
    ("net", r"-netdev|virtio-net|-nic\b"),
    ("fault", r"canary|inject|panic|crash|kill|fault|reboot|reset|tamper|corrupt|watchdog|wdt|exhaust|storm"),
    ("wallclock", r"date \+%s|SECONDS|wall.?clock|-rtc|latbench|per second|/s\b"),
    ("stdin", r"fifo|exec 9>|printf .*>&9"),
]
QEMU_RE = re.compile(r'"\$QEMU(?:_RV|_A64)?"|qemu-system-|qemu_run|a64_qemu_run|entseed_boot|kq ')


def joined_lines(text):
    """(start line, logical line) with backslash continuations joined."""
    out, buf, start = [], "", None
    for i, line in enumerate(text.splitlines(), 1):
        if start is None:
            start = i
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        out.append((start, buf + line))
        buf, start = "", None
    return out


def functions(text):
    """name -> (first line, last line, body)."""
    lines = text.splitlines()
    fns, i = {}, 0
    while i < len(lines):
        m = FN_RE.match(lines[i])
        if m and not lines[i].rstrip().endswith("}"):
            end = m.group(1) + "}"
            j = i + 1
            while j < len(lines) and not lines[j].startswith(end):
                j += 1
            fns[m.group(2)] = (i + 1, j + 1, "\n".join(lines[i:j + 1]))
        i += 1
    return fns


GENERIC = {"qemu_run", "a64_qemu_run", "kq"}
KB_RE = re.compile(r'^\s*(a64_kbuild|kbuild)\s+"([^"$]*)"')


def split_tolerant(text):
    """shlex.split, keeping the words before a quote left open at the end of
    the line (a row's script argument is a multi-line string)."""
    lex = shlex.shlex(text, posix=True)
    lex.whitespace_split = True
    lex.commenters = ""
    toks = []
    while True:
        try:
            t = lex.get_token()
        except ValueError:
            return toks
        if t is None:
            return toks
        toks.append(t)


def par_args(verb, rest):
    toks = split_tolerant(rest.split(" #", 1)[0])
    flags = []
    if verb != "host_job":
        while toks and toks[0].startswith("-") and len(toks[0]) == 2:
            flag = toks.pop(0)
            if flag == "-n" and toks:
                flag += " " + toks.pop(0)
            flags.append(flag)
    if len(toks) < 2:
        return None, None, [], flags
    if verb == "host_job":
        return toks[1], toks[0], toks[1:], ["-a", "-h"]
    if verb == "par_row":
        return toks[1], toks[0], toks[1:], flags
    return toks[0], toks[1], toks[2:], flags


def _vars_in(*texts):
    return {a or b for t in texts for a, _, _, b in VAR_RE.findall(t)}


def _trim(value, op, pat):
    """The shell's `${v%pat}`, `${v%%pat}`, `${v#pat}` and `${v##pat}`."""
    cuts = range(len(value) + 1)
    if op[0] == "%":
        for i in (cuts if op == "%%" else reversed(cuts)):
            if fnmatch.fnmatchcase(value[i:], pat):
                return value[:i]
    else:
        for i in (reversed(cuts) if op == "##" else cuts):
            if fnmatch.fnmatchcase(value[:i], pat):
                return value[i:]
    return value


def _subst(text, env):
    def one(m):
        name = m.group(1) or m.group(4)
        if name not in env:
            return m.group(0)
        return _trim(env[name], m.group(2), m.group(3)) if m.group(2) else env[name]
    return VAR_RE.sub(one, text)


# The verbs' own definitions pass a row through, they are none.
ROW_VERBS = {"par", "par_row", "host_job"}
# Labels known only when the gate runs, with what counts them instead of the tables.
RUNTIME_LABELS = {
    "fuzz: ${fuzz_spec#*:}": "tools/gate/ledger_expect.py fuzz_keys expands `fuzz.sh list`",
}


def _expansions(loops, derived, consts, used):
    """Every {var: value} binding of the loop variables (and the names derived
    from them) in `used`, one per iteration combination."""
    need = set(used)
    for v in list(need):
        if v in derived:
            need.add(derived[v][0])
    combos = [dict()]
    for v, vals in loops:
        if v in need:
            combos = [dict(c, **{v: x}) for c in combos for x in vals]
    for c in combos:
        for name, (src, table, default) in derived.items():
            if name in used and src in c:
                c[name] = table.get(c[src], default)
        for name, val in consts.items():
            c.setdefault(name, val)
    return combos


def called_bodies(body, fns):
    """The bodies of the gate functions `body` calls, transitively: a row
    whose function only calls the functions that boot QEMU (a group such as
    `aarch64_captest_group`) boots it all the same."""
    seen, todo, out = set(), [body], []
    while todo:
        text = todo.pop()
        for name in re.findall(r"^\s*([A-Za-z_]\w*)\b", text, re.M):
            if name in fns and name not in seen:
                seen.add(name)
                out.append(fns[name][2])
                todo.append(fns[name][2])
    return "\n".join(out)


# Match artifact path words, including assignments, redirects and QEMU file= options.
ARTIFACT_RE = re.compile(
    r'''(?:^|[\s='"<>,])((?:\$\{[^}\n]*\}|[\w/.$:+@%~-])+\.(?:log|img|qcow2|raw))(?=$|[\s'";,):])'''
)
# The volume a helper of tools/gate/ci/disk.sh makes or copies under its lock: only the row's copy is an artifact of the row.
HELPER_VOLUME = re.compile(r'''\b((?:row|make|try|fresh|job)_disk)((?:\s+"?\$\{?AZOS_OUT(?::\?)?\}?/build/disk[^\s";|&)]*\.img"?)+)''')
PRIVATE_PATH = re.compile(r"^(?:\$ROW_DIR|\$\{ROW_DIR(?::\?)?\})/")
SHELL_VALUE = re.compile(r'(?:^|[\s;(])(\w+)=("[^"\n]*"|[^\s;]*)|\bfor\s+(\w+)\s+in\b', re.M)
SHELL_VAR = re.compile(r"\$(?:(\w+)|\{(\w+)(?::\?)?\})")
SHELL_COMMAND = re.compile(
    r"(?:^|&&|[;|(])\s*(?:(?:if|elif|then|else|do|!|\{)\s+|\w+=\S+\s+)*([a-zA-Z_]\w*)\b"
)


def private_names(body):
    """The variables of a function that only ever hold a path under $ROW_DIR."""
    held = {}
    for name, value, loop in SHELL_VALUE.findall(body):
        held.setdefault(name or loop, []).append(value.strip('"'))
    return {name for name, values in held.items()
            if all(PRIVATE_PATH.match(v) and ".." not in v.split("/") for v in values)}


def shared_row_paths(text):
    fns = functions(text)
    for line in text.splitlines():
        match = FN_RE.match(line)
        if match and line.rstrip().endswith("}"):
            fns[match[2]] = (0, 0, line[match.end():])
    pending = set()
    paths = Counter()

    def scan(owner, line, private=frozenset()):
        if line.lstrip().startswith("#"):
            return
        for path in ARTIFACT_RE.findall(HELPER_VOLUME.sub(r"\1", line.split(" #", 1)[0])):
            var = SHELL_VAR.match(path)
            own = PRIVATE_PATH.match(path) or (var and (var[1] or var[2]) in private)
            if not own or ".." in path.split("/"):
                paths[owner, path] += 1

    for _, line in joined_lines(text):
        call = PAR_RE.match(line)
        if not call:
            continue
        _, verb, rest = call.groups()
        _, fn, _, _ = par_args(verb, rest)
        if fn:
            pending.add(fn)
            scan(f"{fn} (call)", line)
    seen = set()
    while pending:
        fn = pending.pop()
        if fn in seen or fn not in fns:
            continue
        seen.add(fn)
        private = private_names(fns[fn][2])
        for _, line in joined_lines(fns[fn][2]):
            scan(fn, line, private)
            pending.update(SHELL_COMMAND.findall(line.split(" #", 1)[0]))
    return paths


def check_row_paths(text=None, baseline=ROW_PATHS):
    allowed = Counter()
    for line in baseline.read_text().splitlines():
        if line and not line.startswith("#"):
            fn, path, count = line.split("\t")
            allowed[fn, path] = int(count)
    actual = shared_row_paths(azos_tools.gate_text() if text is None else text)
    added, removed = actual - allowed, allowed - actual
    for fn, path in sorted(added):
        print(f"gate_rows: {fn}: shared row artifact {path}; use $ROW_DIR")
    for fn, path in sorted(removed):
        print(f"gate_rows: {fn}: lower the baseline for {path} in {baseline.name}")
    return int(bool(added or removed))


def write_row_paths():
    paths = shared_row_paths(azos_tools.gate_text())
    ROW_PATHS.write_text(
        "# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only\n"
        "# SPDX-FileCopyrightText: 2026 Fernando Rodriguez\n"
        "# Generated by gate_rows.py --write-row-paths. Remove entries as rows move to $ROW_DIR.\n"
        "# Legacy shared artifacts in par rows: function, path, occurrences.\n"
        + "".join(f"{fn}\t{path}\t{count}\n" for (fn, path), count in sorted(paths.items()))
    )


def rows(text=None, lost=None):
    """The gate's rows. A key built from a literal `for v in a b; do` loop
    variable (or a name derived from one) is expanded once per iteration, so
    the manifest names every label the gate prints. A key that keeps any
    other shell variable cannot be known statically: it is left out, and
    `(line, key)` goes to `lost` (check_lost_labels refuses it)."""
    text = text if text is not None else azos_tools.gate_text()
    fns = functions(text)
    current = {"rv": "qemu", "arm": "qemu"}  # the kernel a top-level row boots
    in_fn, in_verb = set(), set()
    for name, (a, b, _) in fns.items():
        in_fn.update(range(a, b + 1))
        if name in ROW_VERBS:
            in_verb.update(range(a, b + 1))
    out = []
    loops, derived, consts = [], {}, {}  # loops: (indent, var, [values])
    conds = []  # open `if [ "$v" = x ]` blocks on a loop variable: [indent, v, op, x]
    for ln, line in joined_lines(text):
        f = FOR_RE.match(line)
        if f:
            loops.append((f.group(1), f.group(2), [w.strip("\"'") for w in f.group(3).split()]))
            continue
        im = IF_RE.match(line)
        if im and im.group(2) in {lp[1] for lp in loops} | set(derived):
            conds.append([im.group(1), im.group(2), im.group(3), im.group(4)])
            continue
        cm = re.match(r"^(\s*)(else|fi)\b", line)
        if cm and conds and conds[-1][0] == cm.group(1):
            if cm.group(2) == "fi":
                conds.pop()
            else:
                conds[-1][2] = "!=" if conds[-1][2] == "=" else "="
            continue
        d = re.match(r"^(\s*)done\b", line)
        if d:
            ind = d.group(1)
            while loops and len(loops[-1][0]) >= len(ind):
                loops.pop()
            while conds and len(conds[-1][0]) >= len(ind):
                conds.pop()
            continue
        dm = DERIVE_RE.match(line)
        if dm and any(lp[1] == dm.group(3) for lp in loops):
            prev = derived.get(dm.group(1))
            table = dict(prev[1]) if prev and prev[0] == dm.group(3) else {}
            table[dm.group(4)] = dm.group(5)
            derived[dm.group(1)] = (dm.group(3), table, dm.group(2))
            continue
        am = ASSIGN_RE.match(line)
        if am and not line.lstrip().startswith("#"):
            consts[am.group(1)] = am.group(2) if am.group(2) is not None else am.group(3)
            continue
        k = KB_RE.match(line)
        if k:
            current["arm" if k.group(1) == "a64_kbuild" else "rv"] = k.group(2) or "default"
        m = PAR_RE.match(line)
        if not m or line.lstrip().startswith("#"):
            continue
        env, verb, rest = m.group(1), m.group(2), m.group(3)
        key, fn, args, flags = par_args(verb, rest)
        if not fn:
            continue
        if "$" in key:
            used = _vars_in(key) | _vars_in(*args) | {c[1] for c in conds}
            variants, seen_keys = [], set()
            for env_v in _expansions([(v, vals) for _, v, vals in loops], derived, consts, used):
                k2 = _subst(key, env_v)
                if any((env_v.get(c[1]) == c[3]) != (c[2] == "=") for c in conds):
                    continue  # inside an `if` this iteration does not take
                if "$" in k2:
                    if lost is not None and ln not in in_verb and (ln, key) not in lost:
                        lost.append((ln, key))
                    continue
                if k2 not in seen_keys:
                    seen_keys.add(k2)
                    variants.append((k2, [_subst(a, env_v) for a in args]))
        else:
            variants = [(key, args)]
        body = fns.get(fn, (0, 0, "")) if fn not in GENERIC else (0, 0, "")
        for key_i, args_i in variants:
            if fn == "kq" and args_i:
                prior = args_i[0]
            else:
                prior = current["arm" if fn == "a64_qemu_run" else "rv"]
            out.append({
                "prior": prior if fn in GENERIC else None,
                "key": key_i, "line": ln, "flags": flags, "fn": fn, "args": args_i,
                "env": env.strip(), "body": body[2], "range": (body[0], body[1]),
                "boots": called_bodies(body[2], fns),
                "in_fn": ln in in_fn,
                "template": key if key_i != key else None,
            })
    return out


def isa_of(r):
    s = " ".join([r["key"], r["fn"]] + r["args"])
    # A whole word: `fence-arm-canary` is a riscv64 row's feature.
    if re.search(r"aarch64|(?<![\w-])(arm|a64)(?![\w-])", s):
        return "arm"
    if re.search(r"x86", s):
        return "x86"
    return "rv"


def features_of(r):
    # A selection may hold Kconfig lines (`CONFIG_RV_V_PROBE=y`, tools/build/kconfig_to_cargo.py).
    feats = [a for a in r["args"] if re.fullmatch(r"[a-z0-9][a-z0-9,_-]*",
                                                  re.sub(r"CONFIG_[A-Z0-9_]+=\w+", "x", a)) and
             ("qemu" in a or "," in a or a.endswith(("-smoke", "-canary")))]
    if r["prior"]:
        feats.append(r["prior"])
    for m in re.finditer(r'(?:a64_kbuild|kbuild|kq)\s+"([^"$]*)"', r["body"]):
        feats.append(m.group(1))
    for m in re.finditer(r'--features\s+"?([a-z0-9,_-]+)', r["body"]):
        feats.append(m.group(1))
    # A kernel build's `--select` list (tools/gate/ci_cargo.py) leaves out the board
    # its QEMU cell already is: it builds what `--features qemu,<list>` did.
    for m in re.finditer(r'--select\s+"?((?:[a-z0-9_-]|CONFIG_[A-Z0-9_]+=\w+|,)+)', r["body"]):
        feats.append("qemu," + m.group(1))
    return sorted(set(feats)) or ["qemu"]


def qemu_opts(r):
    s = " ".join(r["args"]) + "\n" + r["body"]
    opts = []
    for pat in (r"-smp\s+\"?(\d+)", r"-cpu\s+\"?([\w,=-]+)", r"-icount\s+\"?([\w,=-]+)",
                r"-m\s+\"?(\d+\w?)", r"virtualization=on", r"gic-version=\d"):
        m = re.search(pat, s)
        if m:
            opts.append(m.group(0).replace('"', ""))
    return " ".join(opts)


def disks_of(r):
    s = " ".join(r["args"]) + "\n" + r["body"]
    # The gate spells the image `file=$AZOS_OUT/build/<name>`; the column shows `<name>`'s path under the root.
    return " ".join(sorted(set(re.findall(r"file=(?:\$AZOS_OUT/)?(build/[\w./-]+?)(?:,|\"|\s|$)", s)))) or "-"  # out-dir-lint: ok


def hazards(r):
    head = " ".join([r["key"], r["fn"], r["env"]] + r["args"])
    s = head + "\n" + r["body"]
    # Fault injection is named by the row (its key, features, arguments); a
    # body's own panic/kill handling is how every row stops QEMU.
    hz = [name for name, pat in HAZARDS if re.search(pat, head if name == "fault" else s)]
    if any(f in ("-s", "-w") or f.startswith("-n") for f in r["flags"]):
        hz.append("serial")
    if len(QEMU_RE.findall(r["body"])) > 1:
        hz.append("multiboot")
    return hz


def deps_of(r):
    # Every Kconfig line starts with CONFIG_: that word names no subsystem.
    s = " ".join([r["key"], r["fn"]] + r["args"] + features_of(r)).replace("CONFIG_", "").lower()
    globs = []
    for _, pat, g in SUBSYS:
        if re.search(pat, s):
            globs += g.split()
    if not r["flags"] or "-a" not in r["flags"]:
        globs += ARCH_DEPS[isa_of(r)].split()
    return " ".join(dict.fromkeys(globs))


def tier_of(r):
    hz = hazards(r)
    # A Linux-personality row drives one private boot through ushell_row's
    # fifo and gives it a wall-clock limit: those are the helper's mechanics
    # (its body is what the hazard patterns see), not the row's own hazards,
    # so such a row may run in `make check1` when the diff maps to it.
    if r["fn"] == "ushell_row" and r["key"].startswith("linux:"):
        own = hazards(dict(r, body=""))
        if not {"serial", "peer", "wallclock"} & set(own):
            return "n1"
    if "serial" in hz or "peer" in hz or "wallclock" in hz:
        return "n2"
    return "n1"


def manifest_files(root=ROOT):
    """(part, path) of every manifest table: `<area>` or a drop-in `<area>.d/<name>`, in the order of the .sh parts."""
    base = Path(root) / row_layout.ROWS
    found = {str(p.relative_to(base))[:-len(".tsv")]: p for g in MANIFEST_GLOBS for p in Path(root).glob(g)}
    return sorted(found.items(), key=lambda kv: str(kv[1]))


def manifest_entries(root=ROOT):
    """(part, key, tier, deps) of every manifest line; the part is `<area>` or `<area>.d/<name>`."""
    files = manifest_files(root)
    legacy = Path(root) / "tools/gate/gate_rows.tsv"
    if not files and legacy.is_file():
        files = [(legacy.stem, legacy)]
    for part, path in files:
        for n, line in enumerate(path.read_text().splitlines(), 1):
            if line and not line.startswith("#"):
                fields = line.split("\t")
                if len(fields) != 3:
                    raise ValueError(f"{path}:{n}: expected key, tier and deps")
                yield part, *fields


def read_manifest(root=ROOT):
    m, where = {}, {}
    for part, key, tier, deps in manifest_entries(root):
        if key in m:
            raise ValueError(f"duplicate manifest key {key} in {where[key]}.tsv and {part}.tsv")
        m[key] = (tier, deps)
        where[key] = part
    return m


def part_of(rel):
    return row_layout.part_name(rel) if rel.startswith(row_layout.ROWS + "/") else None


def placed(parts):
    """{line: area} of the rows written in an area's file; a row left in the engine has none."""
    return {line: row_layout.part_area(part) for line, part in parts.items() if part}


def check_areas(root=ROOT):
    if (Path(root) / "tools/gate/gate_rows.tsv").exists():
        raise ValueError("unexpected unsplit gate_rows.tsv alongside area files")
    directory = Path(root) / row_layout.ROWS
    if {part_of(rel) for rel in azos_tools.gate_sources(root)[1:]} != {part for part, _ in manifest_files(root)}:
        raise ValueError("each gate area and each drop-in needs a matching .sh and .tsv")
    sections = list(azos_tools.gate_sections(root))
    text = "".join(line for _, _, lines in sections for line in lines)
    paths = [rel for rel, _, lines in sections for _ in lines]
    rs = rows(text)
    manifest = read_manifest(root)
    if {r["key"] for r in rs} != manifest.keys():
        print("gate_rows: shell and manifest row keys disagree")
        return 1
    owners = row_layout.row_areas(root, rs, manifest, placed({r["line"]: part_of(paths[r["line"] - 1]) for r in rs}))
    tables = {key: part for part, key, _, _ in manifest_entries(root)}
    bad = 0
    first = {}
    for r in rs:
        key, line = r["key"], r["line"]
        owner = owners[line]
        part = part_of(paths[line - 1])
        if part is None or row_layout.part_area(part) != owner or tables[key] != part:
            print(f"gate_rows: {key!r} belongs in rows/{owner}.* or rows/{owner}.d/* "
                  f"(found {paths[line - 1]} and rows/{tables[key]}.tsv)")
            bad = 1
        if paths[first.setdefault(key, line) - 1] != paths[line - 1]:
            print(f"gate_rows: row {key!r} is defined in {paths[first[key] - 1]} and in {paths[line - 1]}")
            bad = 1
    for i, _, area, label, _ in row_layout.direct_sites(root, text, rs):
        part = part_of(paths[i])
        if part is None or row_layout.part_area(part) != area:
            print(f"gate_rows: {label!r} belongs in rows/{area}.sh or rows/{area}.d/* (found {paths[i]})")
            bad = 1
    return bad


HEADER = """# Gate rows: key, tier, deps (tools/gate/gate_rows.py --write keeps listed rows, and
# adds the sources a row demonstrably reads: gate_rows.py required_deps).
# tier n1: `make check1` may run the row when the diff touches one of its deps.
# tier n2: only the full gate (`make ci`) runs it. deps: space-separated globs.
"""


def write_manifest():
    old = read_manifest()
    manifest = {}
    rs = rows()
    for r in rs:
        key = r["key"]
        if key in manifest:
            continue
        tier, deps = old[key] if key in old else (tier_of(r), deps_of(r))
        # Keep hand-written globs, adding uncovered dependencies and marker files.
        globs = deps.split()
        globs += sorted(g for g, (cause, _) in required_deps(r).items()
                        if g not in globs and (cause == "marker" or not glob_covered(g, globs)))
        manifest[key] = tier, " ".join(globs)
    parts = {r["line"]: part_of(locate(r["line"])[0]) for r in rs}
    areas = row_layout.row_areas(ROOT, rs, manifest, placed(parts))
    by_key = {}
    for r in rs:
        part = parts[r["line"]]
        by_key.setdefault(r["key"], part if ".d/" in (part or "") else areas[r["line"]])
    tables = {}
    for key, (tier, deps) in manifest.items():
        tables.setdefault(by_key[key], []).append(f"{key}\t{tier}\t{deps}\n")
    directory = Path(ROOT) / row_layout.ROWS
    for area in tables.keys() | {part for part, _ in manifest_files(ROOT)}:
        path = directory / (area + ".tsv")
        new = HEADER + "".join(tables.get(area, []))
        if not path.exists() or path.read_text() != new:
            path.write_text(new)
    return len(manifest)


def check_lost_labels(text=None, known=None):
    """A row whose label keeps a variable the tables cannot expand would drop
    out of every table, and with it its tier, deps and verdict count."""
    where = (lambda ln: "line %d" % ln) if text is not None else (lambda ln: "%s:%s" % (locate(ln) or ("gate text", ln)))
    text = text if text is not None else azos_tools.gate_text()
    known = RUNTIME_LABELS if known is None else known
    lost = []
    rows(text, lost)
    bad = 0
    for ln, key in lost:
        if key not in known:
            print("gate_rows: row '%s' (%s) keeps a variable the tables cannot expand; write its labels literally"
                  % (key, where(ln)))
            bad = 1
    for key in sorted(set(known) - {k for _, k in lost}):
        print("gate_rows: RUNTIME_LABELS names '%s', which no row uses" % key)
        bad = 1
    return bad


def check_manifest():
    text = azos_tools.gate_text()
    keys = {r["key"] for r in rows()}
    bad_label = 0
    for r in rows():
        # An expanded label is real only if the gate text holds the template
        # it came from (a literal one: the label itself).
        if ('"%s' % (r["template"] or r["key"])) not in text:
            print("gate_rows: row '%s' is not printed by tools/gate/ci_check.sh" % r["key"])
            bad_label = 1
    man = read_manifest()
    missing = sorted(keys - set(man))
    stale = sorted(set(man) - keys)
    for k in missing:
        print("gate_rows: no manifest line for row '%s' (run tools/gate/gate_rows.py --write)" % k)
    for k in stale:
        print("gate_rows: manifest names '%s', which no row uses" % k)
    bad = [k for k, (t, _) in man.items() if t not in ("n1", "n2")]
    for k in bad:
        print("gate_rows: row '%s' has tier '%s' (n1 or n2)" % (k, man[k][0]))
    return 1 if (missing or stale or bad or bad_label) else 0


CARGO_TOML = os.path.join(ROOT, "kernel", "Cargo.toml")
GATE_ROBOT = "use-robot"
# A row that depends on the robot domain (its deps name these): the gate runs
# it on the robot cell, so its kernel features must close over `use-robot`.
ROBOT_DEPS = ("crates/domains/robot/", "crates/drivers/rc-esc/", "crates/lib/control/", "/Kconfig.robot")


def robot_deps_of(deps):
    """The deps a robot-domain row is judged by: the robot Kconfig files that
    only configure a driver (every driver row reads them) do not make a row a
    robot row; the robot symbols file (Kconfig.robot, wherever the tree keeps
    it) does."""
    return " ".join(d for d in deps.split()
                    if "/Kconfig." not in d or d.endswith("/Kconfig.robot")) + " "


def kconfig_at(*places):
    """Where the tree keeps a Kconfig file a row reads: the first of PLACES
    that is a file (beside its code in a tree laid out that way, under config/
    in the older one); the first when none is."""
    return next((p for p in places if os.path.isfile(os.path.join(ROOT, p))), places[0])


def cargo_features(path):
    """The [features] table of a Cargo.toml: name -> list of entries. tomllib
    where the Python has it (3.11+); else the table's own shape, `name = [
    "a", "b" ]` over one or more lines, which is all kernel/Cargo.toml writes
    there (the gate's python3 may be the system 3.9)."""
    try:
        import tomllib
        with open(path, "rb") as f:
            return tomllib.load(f).get("features", {})
    except ImportError:
        pass
    features, cur, buf, inside = {}, None, "", False
    for line in open(path, encoding="utf-8"):
        s = line.split("#", 1)[0].strip()
        if cur is None and s.startswith("[") and s.endswith("]"):
            inside = s == "[features]"
            continue
        if not inside or not s:
            continue
        if cur is None:
            m = re.match(r'^"?([A-Za-z0-9_.-]+)"?\s*=\s*(.*)$', s)
            if not m:
                continue
            cur, buf = m.group(1), m.group(2)
        else:
            buf += " " + s
        if "]" in buf:
            features[cur] = re.findall(r'"([^"]*)"', buf)
            cur, buf = None, ""
    return features


def robot_features(features=None):
    """The kernel features whose closure (kernel/Cargo.toml [features], through
    the kernel's own features only) contains `use-robot`."""
    if features is None:
        features = cargo_features(CARGO_TOML)
    memo = {}

    def robot(f, seen=()):
        if f in memo:
            return memo[f]
        if f == "use-robot":
            return True
        if f not in features or f in seen:
            return False
        r = any(robot(x, seen + (f,)) for x in features[f] if "/" not in x and not x.startswith("dep:"))
        memo[f] = r
        return r
    return sorted(f for f in features if robot(f))


LINUX_ENTRY_RE = re.compile(r"linux|personality-(?!foreign)")


def linux_features(features=None):
    """The kernel features whose closure (kernel/Cargo.toml [features]) names the
    Linux personality, in a name or in a crate feature it turns on."""
    if features is None:
        features = cargo_features(CARGO_TOML)
    memo = {}

    def linux(f, seen=()):
        if f in memo:
            return memo[f]
        if f in seen:
            return False
        r = bool(LINUX_ENTRY_RE.search(f)) or any(
            linux(x, seen + (f,)) if "/" not in x else bool(LINUX_ENTRY_RE.search(x))
            for x in features.get(f, []) if not x.startswith("dep:"))
        memo[f] = r
        return r
    return sorted(f for f in features if linux(f))


FEATS_STR_RE = re.compile(r'"([a-z0-9_/,-]*[a-z0-9]),?(?:\$\w+|\$\{\w+\})?"')


_LISTS = {}


def named_lists(gate):
    """`name="a,b"` lines of the gate: name -> the lists it is given."""
    if gate not in _LISTS:
        named = _LISTS[gate] = {}
        for m in re.finditer(r'^\s*(?:local )?(\w+)="([^" ]*)"', gate, re.M):
            named.setdefault(m.group(1), []).append(m.group(2))
    return _LISTS[gate]


def listed_features(text, named, depth=3):
    """The plain names of a comma list, those of the `$name` lists in it included."""
    memo = _FEATURES.setdefault(id(named), (named, {}))[1]
    if (text, depth) not in memo:
        memo[text, depth] = _listed_features(text, named, depth)
    return memo[text, depth]


_FEATURES = {}


def _listed_features(text, named, depth):
    out = set()
    for item in text.split(","):
        name = re.fullmatch(r"\$\{?(\w+)\}?", item)
        if re.fullmatch(r"[a-z0-9][a-z0-9_-]*", item):
            out.add(item)
        elif name and depth:
            for value in named.get(name.group(1), []):
                out |= listed_features(value, named, depth - 1)
    return out


def row_features(r):
    """Every feature a row's build may name: what features_of reads, the quoted
    feature lists in its body and arguments (a `feats=` local, an argument passed
    on), and the gate's KTEST_FEATS* lists where the body names them."""
    out = {f for fs in features_of(r) for f in fs.split(",")}
    text = r["body"] + " " + " ".join(r["args"])
    for m in FEATS_STR_RE.finditer(text):
        out |= set(m.group(1).split(","))
    gate = _gate_text()
    # A list may mix features with Kconfig lines and with other lists (`"qemu,a-smoke,$drone,CONFIG_X=y"`, `"$stall"`).
    for quoted in set(re.findall(r'"([^" ]*)"', text)) | {a for a in r["args"] if "$" in a and " " not in a}:
        out |= listed_features(quoted, named_lists(gate))
    for v in set(re.findall(r"\$\{?(KTEST_FEATS\w*)", text)):
        for m in re.finditer(r"^\s*%s=\"([a-z0-9_/,-]+)\"" % v, gate, re.M):
            out |= set(m.group(1).split(","))
    return {f for f in out if f}


_GATE_TEXT = None


def _gate_text():
    global _GATE_TEXT
    if _GATE_TEXT is None:
        _GATE_TEXT = azos_tools.gate_text()
    return _GATE_TEXT


def check_robot_rows(rs=None, man=None, robot=None):
    """Every QEMU row whose deps name the robot domain builds with a feature
    that closes over `use-robot`, so the gate runs it on the robot cell."""
    rs = rs if rs is not None else rows()
    man = man if man is not None else read_manifest()
    robot = set(robot if robot is not None else robot_features())
    bad = []
    seen = set()
    for r in rs:
        if r["key"] in seen or not is_qemu_row(r):
            continue
        seen.add(r["key"])
        deps = man.get(r["key"], ("", ""))[1]
        if not any(d in robot_deps_of(deps) for d in ROBOT_DEPS):
            continue
        if not row_features(r) & robot and "$ROBOT_AARCH64_CONFIG" not in r["body"]:
            bad.append(r["key"])
    for k in bad:
        print("gate_rows: row '%s' depends on the robot domain but builds no robot kernel "
              "(add `use-robot` to its features)" % k)
    return 1 if bad else 0


# The first `printf "  %-26s" "<label>..."` of a row function.
LABEL_RE = re.compile(r'printf\s+"\s*%-26s"\s+"([^"]*?)(?:\.\.\.)?"')
# `name="$2"` / `name="${3:-default}"`: a local bound to a positional argument.
BIND_RE = re.compile(r'\b(\w+)="\$(?:(\d)|\{(\d)(?::-([^}"]*))?\})"')


def printed_label(r):
    """The label row `r`'s function prints for its own arguments, or None when
    it is not decided by them (a loop variable, a command substitution)."""
    m = LABEL_RE.search(r["body"])
    if not m:
        return None
    binds = {}
    for name, d1, d2, dflt in BIND_RE.findall(r["body"]):
        binds[name] = (int(d1 or d2), dflt)
    args, unknown = r["args"], []

    def val(name):
        if name.isdigit():
            idx, dflt = int(name), ""
        elif name in binds:
            idx, dflt = binds[name]
        else:
            unknown.append(name)
            return ""
        return args[idx - 1] if 0 < idx <= len(args) else dflt

    label = re.sub(r"\$\{(\w+)\}|\$(\w+)", lambda v: val(v.group(1) or v.group(2)), m.group(1))
    return None if unknown or "$" in label else label


def duplicate_functions(sources):
    """name -> [(path, line)] of each column-0 function defined more than once in {path: text}."""
    seen = {}
    for path, text in sources.items():
        for n, line in enumerate(text.splitlines(), 1):
            m = ci_split.DEF.match(line)
            if m:
                seen.setdefault(m[1], []).append((path, n))
    return {name: where for name, where in seen.items() if len(where) > 1}


def check_functions(root=ROOT):
    """The gate's sources define each function once: a second definition replaces the first from the
    moment it runs, so the rows between the two use one body and the rows after it the other."""
    sources = {rel: (Path(root) / rel).read_text() for rel in azos_tools.gate_sources(root)}
    # gate_sources enumerates row fragments. The driver also loads shell libraries.
    main = azos_tools.GATE_MAIN
    for base, path in re.findall(r'^\. "\$(CI_GATE_SRC|REPO_ROOT|\{REPO_ROOT\})/([^"$\n]+\.sh)"', sources[main], re.M):
        rel = str(Path(main).parent / path) if base == "CI_GATE_SRC" else path
        if rel not in sources:
            sources[rel] = (Path(root) / rel).read_text()
    bad = 0
    for name, where in sorted(duplicate_functions(sources).items()):
        print(f"gate_rows: function {name} is defined {len(where)} times: " + ", ".join(f"{p}:{n}" for p, n in where))
        bad = 1
    return bad


def check_labels(rs=None):
    """A row prints its label and the log is read by label (`--ktap`), so two
    keys must not print one: a verdict by label would be the other row's."""
    rs = rs if rs is not None else rows()
    seen, bad = {}, []
    for r in rs:
        if r["fn"] in GENERIC:
            continue
        lab = printed_label(r)
        if lab is None:
            continue
        other = seen.setdefault((r["fn"], lab), r["key"])
        if other != r["key"]:
            bad.append((r["key"], other, lab))
    for k, other, lab in bad:
        print("gate_rows: rows '%s' and '%s' both print '%s...'" % (other, k, lab))
    return 1 if bad else 0


# ── Required deps: the sources a row demonstrably reads ──────────────────────
#
# The SUBSYS tags above are a guess from a row's name. These rules are read
# from what the row runs, and `--check` fails when a row's manifest deps miss
# one (`--write` adds them, and keeps every hand-written glob):
#   crate    a host suite the row runs (host_canary_row's suite, a crate dir
#            the row names): the suite and every crate it reaches through
#            `path =` and `workspace = true` dependencies, and the files its
#            sources pull in with `#[path]` / `include!`;
#   script   a tools/ file the row runs, and the tools/ modules a Python one
#            imports;
#   fixture  any other repository path the row names;
#   image    the disk image the row boots: the ring-3 programs the image's own
#            rule adds (its autorun ELF, the ELFs it lists, those of the image
#            it copies), with their userspace/ libraries. Not their kernel-side
#            crates (abi, libsys, rings): every boot reads those, and the
#            subsystem tags already name them;
#   feature  a kernel feature the row builds, beyond the base (`qemu`) every
#            gate kernel builds: the optional crates it turns on (`dep:x`, or
#            `x/f` for an optional `x`) and, for a test hook (a feature named
#            `*-smoke`, `*-canary`, `*-test` or `ktest`), the files whose cfg
#            names it, but not a registry (a main.rs, mod.rs or lib.rs whose
#            cfg names HUB_FEATURES hooks or more: kernel/src/main.rs and
#            kernel/src/smokes/mod.rs dispatch the smokes, the code is
#            elsewhere). A canary's plant in shared code (fat32.rs, 40 hooks)
#            is the canary, and counts;
#   marker   a quoted string the row waits for or greps (in its call, or in
#            the body of a function at most MARKER_FN_ROWS rows run), found in
#            the code (not the comments) of at most MARKER_MAX_SOURCES files. `--write`
#            names them even under a dir glob that already covers them:
#            tools/gate/rows_for_diff.py ranks a row by its most specific glob, so
#            the row that reads a file's output outranks the rows that only
#            build its crate (the bench row and crates/domains/robot/bench).
# A path the row only names as the prefix of a shell expansion
# (`config/defconfigs/$cell.config`) is no dependency. Comment lines are not
# read. A function at least SHARED_FN_ROWS rows reach (kbuild, make_disk, ...)
# is the gate's infrastructure, not one row's: its paths are not counted.
SHARED_FN_ROWS = 100
MARKER_FN_ROWS = 3
MARKER_MAX_SOURCES = 3
HUB_FEATURES = 8
REGISTRY_FILES = ("main.rs", "mod.rs", "lib.rs")
TEST_HOOK_RE = re.compile(r"(-smoke|-canary|-test)$|^ktest$")
SRC_ROOTS = ("kernel/", "arch/", "crates/", "userspace/", "micro/", "sdk/")
PATH_RE = re.compile(r"(?<![\w.$/-])(?:\$\{?REPO_ROOT\}?/)?((?:tools|tests|userspace|arch|crates|kernel|config"
                     r"|sdk|micro|formal|Documentation)/[\w.+-]+(?:/[\w.+-]+)*)")
IMG_RE = re.compile(r"\b(disk[\w-]*)\.img\b")
STR_RE = re.compile(r'"((?:[^"\\$`]|\\.)*)"|\'([^\']*)\'')
WORD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{3,}")
DOUBLE_QUOTED = r'"(?:[^"\\]|\\[\s\S])*"'


def comment_re(*line_comments):
    return r"(?P<comment>//[^\n]*|/\*" + "".join("|" + c for c in line_comments) + ")"


RUST_TOKENS = re.compile(
    r'(?<!\w)[bc]?r(?P<hashes>#*)"[\s\S]*?"(?P=hashes)|'
    r"'(?:[^'\\\n]|\\(?:u\{[0-9a-fA-F_]+\}|x[0-9a-fA-F]{2}|[^\n]))'|"
    + DOUBLE_QUOTED + "|" + comment_re()
)
C_TOKENS = re.compile(r"'(?:[^'\\\n]|\\[^\n])*'|" + DOUBLE_QUOTED + "|" + comment_re())
ASM_TOKENS = re.compile(DOUBLE_QUOTED + "|" + comment_re(r"#[^\n]*"))
ARM_ASM_TOKENS = re.compile(DOUBLE_QUOTED + "|" + comment_re(r"(?m:^[ \t]*#[^\n]*)"))
SHELL_TOKENS = re.compile(
    r"\\[\s\S]|(?P<comment>(?:^|(?<=[\s;|&()<>]))#[^\n]*)|'[^']*'|" + DOUBLE_QUOTED
)
BLOCK_DELIMITER = re.compile(r"/\*|\*/")
DEP_SEC_RE = re.compile(r"^\[(?:target\.[^\]]*\.)?(?:dev-|build-)?dependencies(?:\.([\w-]+))?\]$")
INCLUDE_RE = re.compile(r'#\[path\s*=\s*"([^"]+)"\]|include(?:_str|_bytes)?!\(\s*"([^"]+)"')

_REPO = {}


def _cached(name, build):
    key = ROOT, name
    if key not in _REPO:
        _REPO[key] = build()
    return _REPO[key]


def locate(line):
    """azos_tools.gate_locate over the gate read once."""
    return azos_tools.gate_locate(line, ROOT, _cached("spans", lambda: list(azos_tools.gate_line_map(ROOT))))


def _read(rel):
    try:
        with open(os.path.join(ROOT, rel), encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def repo_files():
    """Tracked and untracked (not ignored) files, third_party/ left out."""
    def build():
        import subprocess
        out = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"], cwd=ROOT,
                             capture_output=True, text=True).stdout.splitlines()
        if not out:
            for d, subs, fs in os.walk(ROOT):
                subs[:] = [s for s in subs if not s.startswith(".") and s not in ("target", "third_party")]
                out += [os.path.relpath(os.path.join(d, f), ROOT) for f in fs]
        files = sorted(f for f in out if f and not f.startswith("third_party/"))
        dirs = set()
        for f in files:
            d = os.path.dirname(f)
            while d and d not in dirs:
                dirs.add(d)
                d = os.path.dirname(d)
        crates = {os.path.dirname(f) for f in files if os.path.basename(f) == "Cargo.toml"} - {""}
        return files, set(files), dirs, crates
    return _cached("files", build)


def owning_crate(path):
    crates = repo_files()[3]
    d = os.path.dirname(path)
    while d and d not in crates:
        d = os.path.dirname(d)
    return d or None


def toml_deps(path):
    """[name, path or None, workspace?, optional?] per dependency of a
    Cargo.toml, every dependency table included (dev, build, target)."""
    out, sec, table = [], False, None
    for line in _read(path).splitlines():
        s = line.split("#", 1)[0].strip()
        if s.startswith("["):
            m = DEP_SEC_RE.match(s)
            sec, table = bool(m), (m.group(1) if m else None)
            if table:
                out.append([table, None, False, False])
            continue
        if not sec or not s:
            continue
        if table:
            p = re.match(r'path\s*=\s*"([^"]+)"', s)
            if p:
                out[-1][1] = p.group(1)
            out[-1][2] |= bool(re.match(r"workspace\s*=\s*true", s))
            out[-1][3] |= bool(re.match(r"optional\s*=\s*true", s))
            continue
        m = re.match(r'^"?([\w-]+)"?(\.workspace)?\s*=\s*(.*)$', s)
        if m:
            rest = m.group(3)
            p = re.search(r'path\s*=\s*"([^"]+)"', rest)
            out.append([m.group(1), p.group(1) if p else None,
                        bool(m.group(2)) or bool(re.search(r"workspace\s*=\s*true", rest)),
                        bool(re.search(r"optional\s*=\s*true", rest))])
    return out


def _workspace_paths():
    def build():
        t, sec = {}, False
        for line in _read("Cargo.toml").splitlines():
            s = line.split("#", 1)[0].strip()
            if s.startswith("["):
                sec = s == "[workspace.dependencies]"
            elif sec:
                m = re.match(r'^"?([\w-]+)"?\s*=\s*\{.*\bpath\s*=\s*"([^"]+)"', s)
                if m:
                    t[m.group(1)] = os.path.normpath(m.group(2))
        return t
    return _cached("ws", build)


def dep_dir(crate, name, path, ws):
    """The repository dir of one dependency of `crate`, or None (crates.io,
    vendored, outside the tree)."""
    if path:
        q = os.path.normpath(os.path.join(crate, path))
    elif ws:
        q = _workspace_paths().get(name)
    else:
        return None
    if not q or q.startswith("..") or q.startswith("third_party"):
        return None
    return q


def pulled_files(path, src, fileset):
    """The repository files a Rust source pulls in with `#[path]` or `include!`, comments aside."""
    here = os.path.dirname(path)
    found = (os.path.normpath(os.path.join(here, m.group(1) or m.group(2)))
             for m in INCLUDE_RE.finditer(_uncommented(path, src)))
    return {q for q in found if q in fileset}


def crate_graph():
    """crate dir -> the crate dirs it depends on, and `file:<path>` for a
    file its sources pull in from outside it (`#[path]`, `include!`)."""
    def build():
        files, fileset, _, crates = repo_files()
        by_crate = {}
        for f in files:
            if f.endswith(".rs"):
                by_crate.setdefault(owning_crate(f), []).append(f)
        graph = {}
        for c in sorted(crates):
            # An optional dependency of the kernel or a core crate on an
            # extension's crate that the crate's own `use-robot` turns on (the
            # only way tools/lint/extension_lint.py allows) is live only in a
            # robot kernel, whose `use-robot` names the crate itself and which
            # `feature_deps` follows: it is not in the plain closure.
            robot_deps = set()
            if c == "kernel" or c.startswith("crates/core/"):
                robot_deps = {e[4:] for e in cargo_features(os.path.join(ROOT, c, "Cargo.toml")).get(GATE_ROBOT, [])
                              if e.startswith("dep:")}
            deps = {d for d in (dep_dir(c, n, p, w) for n, p, w, o in toml_deps(c + "/Cargo.toml")
                                if not (o and n in robot_deps
                                        and (dep_dir(c, n, p, w) or "").startswith("crates/domains/")))
                    if d}
            for f in by_crate.get(c, ()):
                deps |= {"file:" + q for q in pulled_files(f, _read(f), fileset) if not q.startswith(c + "/")}
            graph[c] = deps
        return graph
    return _cached("graph", build)


def crate_closure(crate):
    return _cached("closure:" + crate, lambda: _closure(crate))


def _closure(crate):
    graph, out, todo = crate_graph(), set(), [crate]
    while todo:
        x = todo.pop()
        if x not in out:
            out.add(x)
            if not x.startswith("file:"):
                todo.extend(graph.get(x, ()))
    return out


def _closure_globs(crate, only=None):
    return [x[5:] if x.startswith("file:") else x + "/**" for x in sorted(crate_closure(crate))
            if only is None or x.replace("file:", "").startswith(only)]


def image_programs():
    """disk image stem (`disk-uhello`) -> the ring-3 program dirs its own
    rule in mk/images.mk adds, and the image stems it is copied from."""
    def build():
        images = _read("mk/images.mk").replace("$(AARCH64_PG_SUFFIX)", "")
        dirs = dict(re.findall(r"^(\w+)_DIR\s*:=\s*(\S+)", _read("mk/vars.mk"), re.M))
        on_disk = {}
        for v, name in re.findall(r"\$\((\w+?)_ELF(?:_AARCH64|_X86_64|_BOARD)?\)\s+::(\w+)\.ELF", images):
            on_disk.setdefault(name, v)

        def var_dir(v):
            return dirs.get(re.sub(r"_ELFS?(?:_AARCH64|_X86_64|_BOARD|_RISCV64)?$", "", v))
        progs, bases = {}, {}
        for stem, elf in re.findall(r"^\$\(OUT_BUILD\)/(disk[\w-]*)\.img:\s+AUTORUN_ELF\w*\s*:=\s*/fat/(\w+)\.ELF",
                                    images, re.M):
            d = var_dir(on_disk[elf]) if elf in on_disk else None
            if d:
                progs.setdefault(stem, set()).add(d)
        for _, line in joined_lines(images):
            m = re.match(r"^\$\(OUT_BUILD\)/(disk[\w-]*)\.img:([^=]*)$", line)
            if m:
                for v in re.findall(r"\$\((\w+_ELFS?(?:_AARCH64|_X86_64)?)\)", m.group(2)):
                    if var_dir(v):
                        progs.setdefault(m.group(1), set()).add(var_dir(v))
                bases.setdefault(m.group(1), set()).update(
                    re.findall(r"\$\(OUT_BUILD\)/(disk[\w-]*)\.img", m.group(2)))
        return progs, bases
    return _cached("images", build)


def image_dirs(stem, seen=()):
    progs, bases = image_programs()
    out = set(progs.get(stem, ()))
    for b in bases.get(stem, ()):
        if b not in seen and b != stem:
            out |= image_dirs(b, seen + (stem,))
    return out


def _uncommented(path, src):
    """The source with its comments removed; strings and character literals stay."""
    ext = os.path.splitext(path)[1]
    if ext == ".S":
        tokens = ARM_ASM_TOKENS if "aarch64" in path.split("/") else ASM_TOKENS
    else:
        tokens = {".rs": RUST_TOKENS, ".sh": SHELL_TOKENS}.get(ext, C_TOKENS)
    code, start, end = [], 0, 0
    while match := tokens.search(src, end):
        end = match.end()
        if match["comment"] is None:
            continue
        code.append(src[start:match.start()])
        if match[0] == "/*":
            depth = 1
            for delimiter in BLOCK_DELIMITER.finditer(src, end):
                if delimiter[0] == "*/":
                    depth -= 1
                elif ext == ".rs":
                    depth += 1
                if depth == 0:
                    end = delimiter.end()
                    break
            else:
                end = len(src)
        start = end
    code.append(src[start:])
    return " ".join(code)


def _sources():
    """Product code (no comments), its word index and the cfg(feature) sites."""
    def build():
        code, index, feat_files = {}, {}, {}
        for f in repo_files()[0]:
            if not f.startswith(SRC_ROOTS) or not f.endswith((".rs", ".c", ".h", ".S", ".ld", ".sh")):
                continue
            t = _read(f)
            code[f] = _uncommented(f, t)
            for w in set(WORD_RE.findall(code[f])):
                index.setdefault(w, set()).add(f)
            if f.endswith((".rs", ".c", ".h", ".S")) and 'feature' in t:
                c = owning_crate(f)
                for feat in set(re.findall(r'feature\s*=\s*"([\w-]+)"', t)):
                    feat_files.setdefault((c, feat), set()).add(f)
        return code, index, feat_files
    return _cached("src", build)


def _literal_runs(marker):
    """The literal runs of a marker; an escaped bracket or dot is literal text."""
    keep = {"\\[": "\x01", "\\]": "\x02", "\\.": "\x03"}
    for esc, ch in keep.items():
        marker = marker.replace(esc, ch)
    runs = re.split(r"\$\{[^}]*\}|\$\w+|\\.|[\[\](){}|*+?^$.0-9\"']", marker)
    for ch, lit in zip(keep.values(), "[]."):
        runs = [r.replace(ch, lit) for r in runs]
    return runs


def producers(marker):
    """Files whose code (comments excluded) holds the longest marker run of at
    least 10 characters, or None if more than MARKER_MAX_SOURCES files do."""
    frag = max(_literal_runs(marker), key=len, default="").strip()
    return _cached("marker:" + frag, lambda: _producers(frag)), frag


def _producers(frag):
    words = WORD_RE.findall(frag)
    if len(frag) < 10 or not words:
        return []
    code, index, _ = _sources()
    cand = None
    for w in sorted(words, key=lambda w: len(index.get(w, ()))):
        cand = index.get(w, set()) if cand is None else cand & index.get(w, set())
        if len(cand) <= 2 * MARKER_MAX_SOURCES:
            break
    hits = []
    for f in sorted(cand):
        if frag in code[f]:
            hits.append(f)
            if len(hits) > MARKER_MAX_SOURCES:
                return None
    return hits


def _kernel():
    def build():
        feats = cargo_features(CARGO_TOML)
        deps, optional = {}, set()
        for n, p, w, opt in toml_deps("kernel/Cargo.toml"):
            d = dep_dir("kernel", n, p, w)
            if d:
                deps[n] = d
                if opt:
                    optional.add(n)
        base, todo = set(), ["qemu"]
        while todo:
            f = todo.pop()
            if f in feats and f not in base:
                base.add(f)
                todo += [e for e in feats[f] if "/" not in e and not e.startswith("dep:")]
        return feats, deps, optional, base
    return _cached("kernel", build)


def feature_deps(features):
    """{glob: why} for the kernel features a row builds (see above)."""
    feats, deps, optional, base = _kernel()
    feat_files = _sources()[2]

    def count_hooks():
        n = {}
        for (_, f), files in feat_files.items():
            if TEST_HOOK_RE.search(f):
                for x in files:
                    n[x] = n.get(x, 0) + 1
        return n
    hooks_of = _cached("hooks", count_hooks)
    out, seen = {}, set()

    def dep_globs(d, why):
        """The crate a feature turns on and every path dependency below it."""
        for g in _closure_globs(d):
            out.setdefault(g, why)

    def hook_files(crate, f, why):
        if TEST_HOOK_RE.search(f):
            for x in sorted(feat_files.get((crate, f), ())):
                if hooks_of.get(x, 0) < HUB_FEATURES or os.path.basename(x) not in REGISTRY_FILES:
                    out.setdefault(x, why)

    # `crate?/feature` acts only when something else turns the optional crate on:
    # its test hooks are the row's only then.
    on, weak_hooks = set(), []
    todo = [f for f in features if f in feats and f not in base]
    while todo:
        f = todo.pop(0)
        if f in seen:
            continue
        seen.add(f)
        hook_files("kernel", f, "feature " + f)
        for e in feats[f]:
            if e.startswith("dep:"):
                if e[4:] in deps:
                    on.add(e[4:])
                    dep_globs(deps[e[4:]], "feature %s turns on %s" % (f, e[4:]))
            elif "/" in e:
                name, sub = e.split("/", 1)
                weak = name.endswith("?")
                name = name.rstrip("?")
                if name not in deps:
                    continue
                if name in optional and not weak:
                    on.add(name)
                    dep_globs(deps[name], "feature %s turns on %s" % (f, name))
                if weak and name in optional:
                    weak_hooks.append((name, sub, "feature %s (%s)" % (f, e)))
                else:
                    hook_files(deps[name], sub, "feature %s (%s)" % (f, e))
            elif e in feats:
                if e not in base:
                    todo.append(e)
            elif e in optional:  # an optional dependency's implicit feature
                on.add(e)
                dep_globs(deps[e], "feature %s turns on %s" % (f, e))
    for name, sub, why in weak_hooks:
        if name in on:
            hook_files(deps[name], sub, why)
    return out


def _fn_fan():
    """gate function -> how many rows reach it (their own function included)."""
    def build():
        text = _gate_text()
        fns = functions(text)
        reach = {}
        call_re = re.compile(r"(?:^|[;&|(]|\bthen|\bdo|\belse)\s*([A-Za-z_]\w*)\b", re.M)
        for name, (_, _, body) in fns.items():
            seen, todo = [], [name]
            while todo:
                for c in call_re.findall(_code(fns[todo.pop()][2])):
                    if c in fns and c not in seen and c != name:
                        seen.append(c)
                        todo.append(c)
            reach[name] = seen
        fan = {}
        for r in rows(text):
            for f in set(reach.get(r["fn"], [])) | {r["fn"]}:
                fan[f] = fan.get(f, 0) + 1
        return fns, reach, fan
    return _cached("fan", build)


def _strip_comment(line):
    """A shell line without its comment (a `#` that starts a word outside
    quotes)."""
    quote, prev = None, " "
    for i, ch in enumerate(line):
        if quote:
            if ch == quote and (quote == "'" or prev != "\\"):
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch == "#" and prev in " \t;":
            return line[:i]
        prev = ch
    return line


def _code(text):
    return "\n".join(_strip_comment(l) for l in text.splitlines() if not l.lstrip().startswith("#"))


def call_text(line):
    """The whole `par`/`par_row` call that starts at gate line `line`, its
    multi-line quoted arguments (a shell script, markers) included."""
    lines = _cached("gate_lines", lambda: _gate_text().splitlines())
    buf = ""
    for i in range(line - 1, min(line + 400, len(lines))):
        buf += lines[i] + "\n"
        if lines[i].endswith("\\"):
            continue
        try:
            shlex.split(buf.replace("\\\n", " "))
            return _code(buf)
        except ValueError:
            continue
    return lines[line - 1]


def _script_imports(path):
    out = []
    for m in re.finditer(r"^\s*(?:from\s+(\w+)\s+import|import\s+(\w+))", _read(path), re.M):
        mod = "tools/%s.py" % (m.group(1) or m.group(2))
        if mod in repo_files()[1] and mod != path:
            out.append(mod)
    return out


@functools.lru_cache(maxsize=None)
def _path_globs(p):
    """The globs a repository path the row names stands for: a crate, its
    closure; a Python tool, itself and the tools/ modules it imports."""
    _, fileset, dirs, crates = repo_files()
    if p in crates:
        return _closure_globs(p)
    if p in fileset:
        return [p] + (_script_imports(p) if p.startswith("tools/") and p.endswith(".py") else [])
    if p in dirs:
        return [p + "/**"]
    return []


# A kernel build of one of the three ISAs, as the gate spells it: the x86_64
# `make` goal, the aarch64 bare-metal target, the riscv64 `--select` build.
KERNEL_BUILD_RE = re.compile(r"\bmake x86_64\b|--target aarch64-unknown-none-softfloat|-p azos_kernel|\bbuild --release --select\b")


def _mutants():
    """{id: [rows]} of tools/test/mutants.tsv (the mutant rows' suites and files)."""
    def build():
        import mutate
        return mutate.group(mutate.read_mutants(ROOT))
    return _cached("mutants", build)


def required_deps(r):
    """{glob: (cause, why)}: the sources the row demonstrably reads (the rules
    above), whatever its manifest line says."""
    fns, reach, fan = _fn_fan()
    call = r["call"] if "call" in r else call_text(r["line"])
    own = _code(r["body"] or "")
    called = "\n".join(_code(fns[f][2]) for f in reach.get(r["fn"], [])
                       if f in fns and fan.get(f, 0) < SHARED_FN_ROWS)
    text = "\n".join((call, own, called))
    req = {}

    def add(globs, cause, why):
        for x in globs:
            req.setdefault(x, (cause, why))
    if "x86" == isa_of(r) and "-a" not in (r["flags"] or ""):
        add(ARCH_DEPS["x86"].split(), "arch", "an x86 row boots this ISA")
    elif KERNEL_BUILD_RE.search(text):
        # A host job (`-a`: no QEMU of its own) that builds a kernel builds the
        # one of the ISA its label names: that ISA's sources change its bytes.
        add(ARCH_DEPS[isa_of(r)].split(), "arch", "the row builds this ISA's kernel")
    if re.search(STD_ROW_RE, r["key"].lower()):
        add(STD_DEPS.split(), "std", "a std program (the SDK) is built from the port layer, the std overlay and the vendored crates")
    if (r["fn"] == "entropy_process_row" or r["key"].endswith(": sdktest boots")
            or r["key"].startswith("linux: static ELF under the personality")
            or r["key"] == "x86_64 linux: hosted by the ring-3 runtime"):
        add(["crates/core/crypto/**", "kernel/src/boot/entropy_pool.rs", "crates/core/mm/src/vdso.rs",
             "crates/core/abi/**", "crates/core/libsys/**",
             kconfig_at("kernel/src/boot/Kconfig.entropy", "config/subsys/Kconfig.entropy")], "entropy", "the image consumes the kernel generator")
    if r["fn"] == "entropy_process_row":
        add(["crates/core/sched/**", "crates/core/libsys/**", "crates/core/topology/**",
             "crates/core/abi/**", "crates/core/syscall/**", "crates/core/caps/src/seccomp.rs",
             "kernel/src/boot/seams.rs", "arch/api/**", "mk/images.mk", "mk/userspace.mk"],
            "entropy", "native startup and endpoint authority")
    if r["fn"] == "process_random_bench_row":
        add(["crates/core/crypto/**", "tests/host/crypto-tests/**"], "bench", "the timed draw paths")
    if r["fn"] in ("host_canary_row", "host_feature_row", "host_group_row", "opt_s_canary_row",
                   "opt_s_group_row", "opt_2_group_row") and len(r["args"]) > 1:
        suite = r["args"][1] if "/" in r["args"][1] else "tests/host/" + r["args"][1]
        add(_path_globs(suite), "crate", "suite " + suite)
    if r["fn"] == "tools_test_row" and len(r["args"]) > 1:
        add(["tests/host/gate-tools-tests/" + r["args"][1]], "script", "the test the row runs")
    if r["fn"] == "mutant_row" and len(r["args"]) > 1:
        add(["tools/test/mutants.tsv"], "script", "the mutant's rows")
        for m in _mutants().get(r["args"][1], []):
            suite = m["suite"] if "/" in m["suite"] else "tests/host/" + m["suite"]
            add(_path_globs(suite), "crate", "suite " + suite)
            add([m["file"]], "mutant", "mutant " + r["args"][1])
    for m in PATH_RE.finditer(text):
        p, nxt = m.group(1), text[m.end():m.end() + 2]
        if nxt[:1] in ("$", "{") or nxt == "/$":
            continue  # the prefix of a shell expansion
        p = p.rstrip(".")
        cause = "crate" if p in repo_files()[3] else "script" if p.startswith("tools/") else "fixture"
        add(_path_globs(p), cause, p)
    for stem in IMG_RE.findall(text):
        for d in sorted(image_dirs(stem)):
            add(_closure_globs(d, only="userspace/"), "image", stem + ".img")
    for x, why in feature_deps(sorted(row_features(r))).items():
        add([x], "feature", why)
    lits = [a or b for a, b in STR_RE.findall(call)]
    if r["fn"] in fns and fan.get(r["fn"], 0) <= MARKER_FN_ROWS:
        lits += [a or b for a, b in STR_RE.findall(own)]
    for s in lits:
        hits, frag = producers(s)
        if hits:
            add(hits, "marker", "'%s'" % frag)
    return req


def glob_covered(glob, deps):
    """A required glob is covered when a manifest glob matches it: a dir glob
    (`a/b/**`) by itself or a dir glob above it, a file by any glob that
    matches the file (tools/gate/rows_for_diff.py's rule)."""
    if glob.endswith("/**"):
        d = glob[:-3]
        return any(x.endswith("/**") and (d == x[:-3] or d.startswith(x[:-3] + "/")) for x in deps)
    import fnmatch
    return glob in deps or any(fnmatch.fnmatch(glob, x) or (x.endswith("/**") and glob.startswith(x[:-2]))
                               for x in deps if "*" in x or "?" in x or "[" in x)


def missing_deps(r, deps):
    return {g: v for g, v in required_deps(r).items() if not glob_covered(g, deps)}


def check_deps(rs=None, man=None, quiet=False):
    """Every row's manifest deps cover the sources it demonstrably reads."""
    rs = rs if rs is not None else rows()
    man = man if man is not None else read_manifest()
    bad, seen = 0, set()
    for r in rs:
        if r["key"] in seen:
            continue
        seen.add(r["key"])
        miss = missing_deps(r, man.get(r["key"], ("n2", ""))[1].split())
        for g, (cause, why) in sorted(miss.items()):
            if not quiet:
                print("gate_rows: row '%s' reads %s (%s: %s), not in its deps "
                      "(tools/gate/gate_rows.py --write adds it)" % (r["key"], g, cause, why))
        bad |= bool(miss)
    return 1 if bad else 0


FILTER_ROWS = ("host_canary_row", "host_feature_row")
PATH_ATTR_RE = re.compile(r'#\[path\s*=\s*"([^"]+)"\]|(?<!\w)include!\(\s*"([^"]+\.rs)"')
RUST_COMMENT_LINE_RE = re.compile(r"^\s*//.*$", re.M)


MOD_DECL_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*;", re.M)


def suite_sources(suite, root=ROOT):
    """The .rs text a host suite's tests can come from: its own tree plus every
    file it pulls in with #[path], and the `mod x;` files below those (a
    #[path] file's children sit beside it, or below `<stem>/` for a non-mod.rs file,
    nested by inline modules)."""
    top = os.path.join(root, suite if "/" in suite else "tests/host/" + suite)
    todo = [(os.path.join(d, f), False) for d, _, fs in os.walk(top) for f in fs if f.endswith(".rs")]
    seen, text = set(), []
    while todo:
        p, pulled = todo.pop()
        if p in seen:
            continue
        seen.add(p)
        with open(p, encoding="utf-8", errors="replace") as f:
            src = f.read()
        text.append(src)
        here = os.path.dirname(p)
        for m in PATH_ATTR_RE.finditer(src):
            q = os.path.normpath(os.path.join(here, m.group(1) or m.group(2)))
            if os.path.isfile(q):
                todo.append((q, True))
        if pulled:
            name = os.path.basename(p)
            below = [] if name in ("mod.rs", "lib.rs", "main.rs") else [d for d, _, _ in os.walk(os.path.join(here, name[:-3]))]
            for m in MOD_DECL_RE.finditer(src):
                todo += [(q, True) for d in [here] + below
                         for q in (os.path.join(d, m.group(1) + ".rs"), os.path.join(d, m.group(1), "mod.rs"))
                         if os.path.isfile(q)]
    return "\n".join(text)


TEST_FN_RE = re.compile(r"\bfn\s+(\w+)")
MACRO_TEST_RE = re.compile(r"^\s*(\w+)\s*:", re.M)


def test_names(src):
    """Every name a filter can end in: a fn, or a macro-made test `name: fn`."""
    code = RUST_COMMENT_LINE_RE.sub("", src)
    return set(TEST_FN_RE.findall(code)) | set(MACRO_TEST_RE.findall(code))


def check_filters(rs=None, sources=suite_sources, quiet=False):
    """Every host_canary_row / host_feature_row filter names a test fn of its
    suite: a filter that matches nothing runs zero tests."""
    rs = rs if rs is not None else rows()
    bad, seen, cache = 0, set(), {}
    for r in rs:
        if r["fn"] not in FILTER_ROWS or len(r["args"]) < 4 or r["key"] in seen:
            continue
        seen.add(r["key"])
        suite, filt = r["args"][1], r["args"][3]
        if "$" in suite or "$" in filt:
            continue
        if suite not in cache:
            cache[suite] = test_names(sources(suite))
        if filt.split("::")[-1] not in cache[suite]:
            if not quiet:
                print("gate_rows: row '%s' filters on '%s', which is no test fn of %s" % (r["key"], filt, suite))
            bad = 1
    return bad


EARLY_RETURN_RE = re.compile(r"^[ \t]*if !?azos_limits[^{\n]*\{\s*return;?\s*\}", re.M)
# Files whose bare early returns another block converts; an entry whose file has none left fails.
BARE_OWED = {"tests/host/syscall-tests/src/motor_guards.rs": "the motor block"}


def host_skip_sites(root=ROOT):
    """Every host_needs! the host suites run as (suite, module path, test fn, needed lines), and every bare early return on an
    option as file:line: any of tests/host, and those of the tests a suite takes in from another crate."""
    sites, found = host_skips.sites(root)
    bare = {(f, line) for f, line, _, asks in found if "azos_limits::" in asks}
    for d, ds, fs in os.walk(os.path.join(root, "tests/host")):
        ds[:] = [x for x in ds if x != "target"]
        for p in (os.path.join(d, f) for f in fs if f.endswith(".rs")):
            with open(p, encoding="utf-8", errors="replace") as fh:
                raw = fh.read()
            bare |= {(os.path.relpath(p, root), raw.count("\n", 0, m.start()) + 1) for m in EARLY_RETURN_RE.finditer(raw)}
    return sites, ["%s:%d" % b for b in sorted(bare)]


def check_skips(rs=None, found=None, quiet=False, owed=BARE_OWED, base=None):
    """A host test that returns early on an option the suites' configuration `base` has off (host_needs!, tests/host/host_skip.rs)
    has a row of its suite that sets every line it needs and names it; a bare early return passes untold."""
    rs = rs if rs is not None else rows()
    sites, bare = found if found is not None else host_skip_sites()
    said = ["%s returns early on an option without host_needs! (tests/host/host_skip.rs)" % p
            for p in bare if p.rsplit(":", 1)[0] not in owed]
    said += ["%s has no bare early return left: drop it from BARE_OWED (%s)" % (f, who)
             for f, who in sorted(owed.items()) if not any(p.rsplit(":", 1)[0] == f for p in bare)]
    runs = [x for x in (host_skips.row_runs(r["fn"], r["args"]) for r in rs) if x]
    said += ["%s %s::%s needs %s: no row of the suite sets it and names the test (tools/test/host_skips.py ROWS)"
             % (suite, path, fn, "+".join(sorted(need)))
             for suite, path, fn, need in host_skips.unrun(sites, runs, base or host_skips.cell())]
    for line in said if not quiet else ():
        print("gate_rows: " + line)
    return 1 if said else 0


def read_needs():
    """tools/gate/gate_needs.tsv: row key -> the keys it needs, in file order."""
    out = {}
    if os.path.exists(NEEDS):
        for line in open(NEEDS):
            if line.startswith("#") or not line.strip():
                continue
            key, _, rest = line.rstrip("\n").partition("\t")
            out.setdefault(key, []).extend(k.strip() for k in rest.split(";") if k.strip())
    return out


def needs_closure(keys):
    needs, out, seen = read_needs(), [], set()
    todo = list(keys)
    while todo:
        k = todo.pop(0)
        if k in seen:
            continue
        seen.add(k)
        out.append(k)
        todo.extend(needs.get(k, []))
    return out


def check_needs(text=None):
    """Every key gate_needs.tsv names is a label the gate prints or keys."""
    text = text if text is not None else azos_tools.gate_text()
    bad = 0
    known = {r["key"] for r in rows(text)}
    for key, deps in read_needs().items():
        for k in [key] + deps:
            if k not in known and ('"%s' % k) not in text:
                print("gate_rows: gate_needs.tsv names '%s', which tools/gate/ci_check.sh never prints" % k)
                bad = 1
    return bad


def check_linux_native(text=None, path=LINUX_NATIVE):
    """Every linux row names the native row it shadows (native), why it has none (abi) or the
    mechanism only it tests (gap); no stale, duplicate or empty line."""
    text = text if text is not None else azos_tools.gate_text()
    known = {r["key"] for r in rows(text)}
    linux = {k for k in known if LINUX_ROW_RE.search(k)}
    seen, counts, bad = set(), dict.fromkeys(LINUX_NATIVE_KINDS, 0), 0

    def red(msg):
        print("gate_rows: linux_native.tsv: " + msg)
        return 1
    for n, line in enumerate(Path(path).read_text().splitlines() if os.path.exists(path) else [], 1):
        if line.startswith("#") or not line.strip():
            continue
        key, kind, value = (line.rstrip("\n").split("\t") + ["", ""])[:3]
        value = value.strip()
        if key in seen:
            bad |= red("line %d: duplicate key '%s'" % (n, key))
        seen.add(key)
        if key not in linux:
            bad |= red("line %d: '%s' is not a linux row of the gate" % (n, key))
        if kind not in LINUX_NATIVE_KINDS:
            bad |= red("line %d: kind '%s' is not native, abi or gap" % (n, kind))
            continue
        counts[kind] += 1
        if not value or (kind == "abi" and len(value) < 20):
            bad |= red("line %d: '%s' needs a value (abi: 20 characters or more)" % (n, key))
        elif kind == "native" and (value not in known or LINUX_ROW_RE.search(value)):
            bad |= red("line %d: native '%s' is not a gate row outside the linux rows" % (n, value))
    for key in sorted(linux - seen):
        bad |= red("linux row '%s' has no line" % key)
    print("gate_rows: linux rows: %d, native %d, abi %d, gap %d" % (len(linux), counts["native"], counts["abi"], counts["gap"]))
    return bad


def selfbuild(isa):
    pat = r"\b(kbuild|kq)\b" if isa == "rv" else r"\ba64_kbuild(_out)?\b"
    out = []
    for r in rows():
        if (isa == "rv" and r["fn"] == "kq") or re.search(pat, r["body"] or ""):
            if r["key"] not in out:
                out.append(r["key"])
    return out


def isa_lines(keys, text=None):
    """`<isa>\t<key>` per key: rv, arm or x86 for a QEMU row, host for a host
    job, any for a key no `par` call names (a build row, a lint) or that two
    calls name with different ISAs."""
    by = {}
    for r in rows(text):
        by.setdefault(r["key"], set()).add("host" if "-h" in r["flags"] else isa_of(r))
    return ["%s\t%s" % (min(by[k]) if len(by.get(k, ())) == 1 else "any", k) for k in keys]


def tables(keys, text=None):
    text = text if text is not None else azos_tools.gate_text()
    import row_kernels
    return sorted(row_kernels.tables(keys, rows(text), row_kernels.functions(text, functions(text)), isa_of))


def check_kernels(text=None):
    """Every QEMU row builds the kernel of the ISA it declares and no other."""
    text = text if text is not None else azos_tools.gate_text()
    import row_kernels
    bad = row_kernels.undeclared(rows(text), row_kernels.functions(text, functions(text)), isa_of)
    for key, own, other in bad:
        print("gate_rows: row '%s' builds a %s kernel, but isa_of declares %s: a run of it alone lacks its image table"
              % (key, other, own))
    return 1 if bad else 0


def groups():
    table = {}
    total = 0
    for r in rows():
        if any(f == "-h" for f in r["flags"]):
            continue
        total += 1
        hz = hazards(r)
        if hz:
            continue
        g = (isa_of(r), ",".join(features_of(r)), (qemu_opts(r) or "-") + " " + disks_of(r))
        table.setdefault(g, []).append(r["key"])
    shared = {g: ks for g, ks in table.items() if len(ks) > 1}
    saved = sum(len(ks) - 1 for ks in shared.values())
    alone = sum(len(ks) for ks in table.values())
    print("# boot groups: rows with no hazard, same (isa, features, qemu options)")
    print("# QEMU rows %d, hazard-free %d, in groups of 2+ %d, boots saved %d (%d -> %d)"
          % (total, alone, sum(len(k) for k in shared.values()), saved, total, total - saved))
    for g, ks in sorted(shared.items(), key=lambda x: -len(x[1])):
        print("%s\t%s\t%s\t%d\t%s" % (g[0], g[1], g[2] or "-", len(ks), " | ".join(ks)))


def icount_rows():
    for r in rows():
        s = " ".join(r["args"]) + r["body"]
        if "icount" in s:
            print("%s\t%s" % (r["key"], ",".join(hazards(r)) or "-"))


# ── KTAP result protocol ─────────────────────────────────────────────────────
#
# A row line of the gate's log: two spaces, the label, `...`, the verdict. The
# label is padded to 26 columns, so a longer one runs into the verdict. A
# failed row's detail lines are indented further (6 spaces).
VERDICT_RE = re.compile(r"^  (\S.*?)\.\.\.\s*(ok|FAIL|(?:skipped|SKIP)\b.*)$")
RESULTS_RE = re.compile(r"\[4/4\] Results: (\d+) passed, (\d+) failed(?:, (\d+) skipped)?")


def parse_gate_log(text):
    """[(status, name, reason)] in log order; status is ok, fail or skip.
    Also returns the gate's own (passed, failed, skipped) or None."""
    res, last, gate = [], None, None
    for line in text.splitlines():
        m = VERDICT_RE.match(line)
        if m:
            name, v = m.group(1), m.group(2)
            if v == "ok":
                last = ["ok", name, ""]
            elif v == "FAIL":
                last = ["fail", name, ""]
            else:
                why = v.split(None, 1)[1] if " " in v else ""
                last = ["skip", name, why.strip("()")]
            res.append(last)
            continue
        g = RESULTS_RE.search(line)
        if g:
            gate = (int(g.group(1)), int(g.group(2)), int(g.group(3) or 0))
        elif last and last[0] == "fail" and not last[2] and line.startswith("    ") and line.strip():
            last[2] = line.strip()
    return [tuple(r) for r in res], gate


def _one_line(s):
    return " ".join(s.split())


def ktap_lines(results, extra=()):
    """KTAP for [(status, name, reason)]; `extra` are diagnostic lines."""
    out = ["KTAP version 1", "1..%d" % len(results)]
    counts = {"ok": 0, "fail": 0, "skip": 0}
    for i, (st, name, why) in enumerate(results, 1):
        counts[st] += 1
        name, why = _one_line(name).replace("#", "\\#"), _one_line(why)
        if st == "ok":
            out.append("ok %d - %s" % (i, name))
        elif st == "fail":
            out.append("not ok %d - %s # %s" % (i, name, why or "no detail printed"))
        else:
            out.append("ok %d - %s # SKIP %s" % (i, name, why))
    out += list(extra)
    out.append("# Totals: pass:%d fail:%d skip:%d" % (counts["ok"], counts["fail"], counts["skip"]))
    return out


def ktap_check(lines):
    """Validate a KTAP stream: [] when well formed, else the problems."""
    bad = []
    if not lines or lines[0] != "KTAP version 1":
        bad.append("no 'KTAP version 1' header")
    plan = [l for l in lines if re.fullmatch(r"1\.\.\d+", l)]
    res = [l for l in lines if re.match(r"(not )?ok \d+ - ", l)]
    if len(plan) != 1:
        bad.append("%d plan lines" % len(plan))
    elif int(plan[0][3:]) != len(res):
        bad.append("plan %s but %d results" % (plan[0], len(res)))
    for i, l in enumerate(res, 1):
        if int(l.split()[2 if l.startswith("not") else 1]) != i:
            bad.append("result %d is numbered wrongly: %s" % (i, l))
            break
    tot = [l for l in lines if l.startswith("# Totals:")]
    if len(tot) != 1:
        bad.append("%d totals lines" % len(tot))
    else:
        nf = sum(l.startswith("not ok") for l in res)
        ns = sum("# SKIP" in l for l in res if l.startswith("ok"))
        if tot[0] != "# Totals: pass:%d fail:%d skip:%d" % (len(res) - nf - ns, nf, ns):
            bad.append("totals line disagrees with the results: %s" % tot[0])
    return bad


def ktap_from_log(text):
    results, gate = parse_gate_log(text)
    extra = []
    if gate:
        mine = (sum(r[0] == "ok" for r in results), sum(r[0] == "fail" for r in results),
                sum(r[0] == "skip" for r in results))
        note = "" if mine == gate else " (log rows: %d/%d/%d)" % mine
        extra.append("# gate says passed:%d failed:%d skipped:%d%s" % (gate + (note,)))
    return results, ktap_lines(results, extra)


def is_qemu_row(r):
    return r["fn"] in GENERIC or r["fn"] == "preset_boot_row" or bool(QEMU_RE.search((r["body"] or "") + (r["boots"] or ""))) and "-h" not in r["flags"]


def dry_run(tier=None, match=None):
    """KTAP plan of the rows the gate would run: one result per distinct key
    (a skip: nothing runs), the reason naming the row's tier, ISA and kind."""
    man, seen, res, qemu = read_manifest(), set(), [], 0
    for r in rows():
        k = r["key"]
        if k in seen or (match and not re.search(match, k)):
            continue
        t = man.get(k, ("n2", ""))[0]
        if tier and t != tier:
            continue
        seen.add(k)
        q = is_qemu_row(r)
        qemu += q
        res.append(("skip", k, "dry-run: %s %s %s" % (t, isa_of(r), "qemu" if q else "host")))
    return res, ktap_lines(res, ["# would boot QEMU in %d of %d rows (this run boots none)" % (qemu, len(res))])


def tier_lints_check(text=None):
    """tools/gate/gate_tier.sh's lints (`make check0`, and so the full gate's "n0
    lints" row) run this tool's --check after its --self-test."""
    text = _read("tools/gate/gate_tier.sh") if text is None else text
    units = re.findall(r'^lint "[^"]*" &&.*$|^if lint "[^"]*"; then\n(?:.*\n)*?fi$', text, re.M)
    return any(re.search(r"gate_rows\.py --self-test.*gate_rows\.py --check\b", u, re.S) for u in units)


def self_test():
    bad = []

    def expect(what, ok):
        if not ok:
            bad.append(what)

    log = "\n".join([
        "  plain row...              ok",
        "  a label longer than twenty-six cols (x)...ok",
        "  broken: row...            FAIL",
        "      expected X, saw Y",
        "      second detail",
        "  tier row...               skipped (CI_TIER=rows)",
        "  no farm...                SKIP (cargo kani not installed: nothing was verified)",
        "  hash # in name...         ok",
        "[4/4] Results: 3 passed, 1 failed, 2 skipped (CI_TIER=rows; each is marked above)",
    ])
    res, lines = ktap_from_log(log)
    want = ["KTAP version 1", "1..6",
            "ok 1 - plain row",
            "ok 2 - a label longer than twenty-six cols (x)",
            "not ok 3 - broken: row # expected X, saw Y",
            "ok 4 - tier row # SKIP CI_TIER=rows",
            "ok 5 - no farm # SKIP cargo kani not installed: nothing was verified",
            "ok 6 - hash \\# in name",
            "# gate says passed:3 failed:1 skipped:2",
            "# Totals: pass:3 fail:1 skip:2"]
    expect("log -> KTAP lines: %r" % lines, lines == want)
    expect("well-formed stream rejected: %r" % ktap_check(lines), ktap_check(lines) == [])
    # Canaries: the validator and the parser must discriminate.
    expect("canary: truncated stream accepted", ktap_check(lines[:5]) != [])
    expect("canary: wrong plan accepted", ktap_check([lines[0], "1..9"] + lines[2:]) != [])

    twice = duplicate_functions({"ci_check.sh": "a() { :; }\nhyp() {\n}\n", "rows/x.sh": "g() {\nhyp() { :; }\n}\n  hyp() { :; }\n"})
    expect("canary: a function defined in two files not found: %r" % twice, twice == {"hyp": [("ci_check.sh", 2), ("rows/x.sh", 2)]})
    unique = duplicate_functions({"a.sh": "f() { :; }\n  f() { :; }\ng() { :; }\n"})
    expect("a function defined once, or indented, is reported: %r" % unique, not unique)
    expect("the gate's own sources define a function twice", check_functions() == 0)
    for wrong in row_args.self_test():
        expect(wrong, False)
    expect("canary: renumbered result accepted",
           ktap_check([l.replace("ok 2 -", "ok 7 -") for l in lines]) != [])
    expect("canary: a FAIL parsed as ok", sum(r[0] == "fail" for r in res) == 1)
    expect("canary: empty log has rows", parse_gate_log("nothing here\n")[0] == [])

    # Every real label survives log -> KTAP, the Linux-personality ones included.
    keys = [r["key"] for r in rows()]
    uniq = list(dict.fromkeys(keys))
    lx = [k for k in uniq if re.search(r"\blx\b|lx:|linux", k)]
    expect("no lx/linux rows found", len(lx) > 0)
    synth = "\n".join("  %-26s%s" % (k + "...", "ok") for k in uniq)
    got = [r[1] for r in parse_gate_log(synth)[0]]
    expect("labels lost or mangled in the round trip: %r" % [k for k in uniq if k not in got][:5],
           got == [_one_line(k) for k in uniq])
    expect("lx rows not all parsed", all(k in got for k in lx))

    # The dry run lists every distinct key once and is a valid stream.
    res, lines = dry_run()
    expect("dry-run stream invalid: %r" % ktap_check(lines), ktap_check(lines) == [])
    expect("dry-run row count %d != distinct keys %d" % (len(res), len(uniq)), len(res) == len(uniq))
    expect("dry-run misses an lx row", all(any(k == r[1] for r in res) for k in lx))
    expect("canary: dry-run starts no row", all(r[0] == "skip" for r in res))
    t1, _ = dry_run(tier="n1")
    t2, _ = dry_run(tier="n2")
    expect("tier filters do not partition the rows", len(t1) + len(t2) == len(res) and len(t1) > 0 and len(t2) > 0)
    expect("canary: --match filters nothing", len(dry_run(match=r"\blx\b|lx:")[0]) < len(res))
    # Robot rows: the closure follows features through features, and the
    # invariant flags a robot-domain row whose kernel would be generic.
    toy = {"use-robot": [], "a": ["use-robot"], "b": ["a"], "c": ["azos_x/use-robot"], "d": []}
    expect("robot closure %r" % robot_features(toy), robot_features(toy) == ["a", "b", "use-robot"])
    row = dict(key="r", fn="f", args=[], body='kbuild "qemu,d"', prior=None, flags=[], boots="qemu-system-riscv64")
    lxt = {"personality-linux": [], "w": ["personality-linux"], "t": ["azos_topology/linux-abi-test"], "u": ["t"],
           "personality-foreign": ["azos_sched/personality-foreign"], "other-hello-test": ["azos_topology/other-hello-test"], "d": []}
    expect("linux closure", linux_features(lxt) == ["personality-linux", "t", "u", "w"])
    expect("canary: the foreign family is not Linux", "personality-foreign" not in linux_features(lxt))
    man = {"r": ("n2", "crates/domains/robot/**")}
    import contextlib, io
    with contextlib.redirect_stdout(io.StringIO()):
        expect("canary: a robot-domain row with a generic kernel passes",
               check_robot_rows([row], man, ["a", "use-robot"]) == 1)
        expect("a robot-domain row with a robot kernel fails",
               check_robot_rows([dict(row, body='kbuild "qemu,a"')], man, ["a", "use-robot"]) == 0)
        for lay, sym, drv in (("beside its code", "crates/domains/robot/Kconfig.robot", "crates/domains/robot/Kconfig.sensors"),
                              ("under config/", "config/subsys/Kconfig.robot", "config/subsys/Kconfig.estop")):
            expect("a driver row reading a robot Kconfig file is no robot row (%s)" % lay,
                   check_robot_rows([row], {"r": ("n2", drv + " crates/drivers/**")}, ["a", "use-robot"]) == 0)
            expect("canary: the robot symbols file makes a row a robot row (%s)" % lay,
                   check_robot_rows([row], {"r": ("n2", sym)}, ["a", "use-robot"]) == 1)
    saved_root = ROOT
    with tempfile.TemporaryDirectory() as tree:
        globals()["ROOT"] = tree
        try:
            places = ("kernel/src/boot/Kconfig.k", "config/subsys/Kconfig.k")
            expect("a Kconfig file in neither place is named at the first", kconfig_at(*places) == places[0])
            for want in reversed(places):
                os.makedirs(os.path.join(tree, os.path.dirname(want)), exist_ok=True)
                open(os.path.join(tree, want), "w").close()
                expect("the Kconfig file is named where the tree has it (%s)" % want, kconfig_at(*places) == want)
                os.remove(os.path.join(tree, want))
        finally:
            globals()["ROOT"] = saved_root
    # Labels: a function that prints a label built from its isa alone is run by
    # two keys with one isa; that is the defect, and `${label}` is the cure.
    lab = dict(key="a", fn="f_row", args=["rv", "qemu,x"], prior=None, flags=[], boots="",
               body='local isa="$1" feats="${2:-q}"\nprintf "  %-26s" "t (${isa})..."')
    with contextlib.redirect_stdout(io.StringIO()):
        expect("canary: two keys printing one label pass", check_labels([lab, dict(lab, key="b")]) == 1)
        expect("a key whose label differs by isa fails", check_labels([lab, dict(lab, key="b", args=["arm"])]) == 0)
        keyed = dict(lab, body='local label="$1"\nprintf "  %-26s" "${label}..."')
        expect("a label that is the key fails",
               check_labels([dict(keyed, args=["a"]), dict(keyed, key="b", args=["b"])]) == 0)
        expect("the defaulted arg is read", printed_label(dict(lab, args=["rv"])) == "t (rv)")
    # Required deps: one synthetic row per rule. A row whose manifest line
    # misses what it reads fails the check; with the globs written, it passes.
    syn = dict(key="syn", fn="syn_row", args=["syn"], body="", prior=None, flags=[], boots="", call="")
    fixture = "tests/host/dtb-tests/fixtures/qemu-raspi3b.dtb"
    cases = [
        ("fixture", dict(syn, body='dtb="${REPO_ROOT}/%s"' % fixture), fixture),
        ("script", dict(syn, body="python3 tools/gate/fake_companion.py --serve"), "tools/gate/fake_companion.py"),
        ("suite", dict(syn, fn="host_canary_row", args=["syn", "tls-tests", "canary-no-pin", "t"]),
         "tests/host/tls-tests/**"),
        ("suite closure", dict(syn, fn="host_canary_row", args=["syn", "tls-tests", "canary-no-pin", "t"]),
         "userspace/lib/tls/**"),
        ("image", dict(syn, body="fresh_disk $AZOS_OUT/build/disk-uhello.img"), "userspace/tests/uhello/**"),
        ("feature dep", dict(syn, body='kbuild "qemu,use-robot"'), "crates/lib/bench/**"),
        ("feature dep closure", dict(syn, body='kbuild "qemu,use-robot"'), "crates/core/ipc/**"),
        ("feature list in an argument", dict(syn, args=["syn", "rv", "$uas_feat,usb-unplug-canary"]), "crates/drivers/usb/**"),
        ("marker", dict(syn, call='par_row qemu_run "syn" "run_all done emitted=49" 180'),
         "crates/lib/bench/src/lib.rs"),
    ]
    with contextlib.redirect_stdout(io.StringIO()):
        for what, r, want in cases:
            req = required_deps(r)
            expect("%s rule: %s not required (got %r)" % (what, want, sorted(req)[:6]), want in req)
            expect("canary: a %s row missing %s passes the check" % (what, want),
                   check_deps([r], {"syn": ("n1", " ".join(g for g in req if g != want))}) == 1)
            expect("a %s row with its deps fails the check" % what,
                   check_deps([r], {"syn": ("n1", " ".join(req))}) == 0)
        expect("a dir glob above the required ones does not cover them",
               check_deps([cases[2][1]], {"syn": ("n1", "tests/** crates/** userspace/**")}) == 0)
        prefix = dict(syn, body='cp "${REPO_ROOT}/config/defconfigs/$cell.config" x; d=tests/host/${suite}')
        expect("canary: the prefix of a shell expansion is a dep: %r" % sorted(required_deps(prefix)),
               not required_deps(prefix))
        expect("canary: a commented path is a dep",
               not required_deps(dict(syn, body="  # python3 tools/gate/fake_companion.py\n  true # tools/gate/fake_companion.py")))
    pulls = '#[path = "../../x/a.rs"]\nmod a;\ninclude_str!("b.txt");\n// #[path = "../../x/ghost.rs"]\n/* include!("c.rs") */\n'
    got = pulled_files("crates/d/src/lib.rs", pulls,
                       {"crates/x/a.rs", "crates/d/src/b.txt", "crates/x/ghost.rs", "crates/d/src/c.rs"})
    expect("#[path] and include_str! files are pulled in: %r" % sorted(got), got == {"crates/x/a.rs", "crates/d/src/b.txt"})
    expect("canary: a commented #[path] or include! is no dependency", not got & {"crates/x/ghost.rs", "crates/d/src/c.rs"})
    seed = [deps_of(dict(syn, args=["syn", "rv", a])) for a in (",CONFIG_RV_V_PROBE=y", ",config-tamper-smoke")]
    expect("canary: a Kconfig line makes a row a signed-config row", "crates/core/config/**" not in seed[0])
    expect("a row that names the signed config is seeded with it", "crates/core/config/**" in seed[1])
    qrow = dict(syn, body='"$QEMU_A64" -M virt -kernel k')
    expect("canary: a row booting through $QEMU_A64 is a QEMU row", is_qemu_row(qrow))
    expect("canary: two $QEMU_A64 boots are a multiboot hazard",
           "multiboot" in hazards(dict(qrow, body=qrow["body"] + '\n' + qrow["body"], flags=[], args=[], env="")))
    expect("canary: reserved/preserve/server are not the peer hazard",
           "peer" not in hazards(dict(qrow, body='reserved preserve server observe', args=[], env="")))
    expect("canary: a --serve flag is the peer hazard",
           "peer" in hazards(dict(qrow, body="fake_companion.py --serve", args=[], env="")))
    with contextlib.redirect_stdout(io.StringIO()):
        cfg = dict(qrow, key="a", body='"$QEMU_A64" x; cat "$ROBOT_AARCH64_CONFIG"; a64_kbuild "qemu"')
        expect("canary: a robot-config arm row without use-robot passes the robot check",
               check_robot_rows([cfg], {"a": ("n1", "crates/domains/robot/**")}, ["use-robot"]) == 0)
        expect("an arm row on a generic config fails the robot check",
               check_robot_rows([dict(cfg, body='"$QEMU_A64" x; a64_kbuild "qemu"')],
                                {"a": ("n1", "crates/domains/robot/**")}, ["use-robot"]) == 1)
    expect("canary: an escaped bracket stays in the marker's literal run",
           max(_literal_runs(r'grep "\[TAG\] gave up after [0-9]+"'), key=len) == "[TAG] gave up after ")
    from unittest.mock import patch
    sources = {
        "kernel/marker.rs": (
            '/// "doc comment marker"\n'
            '/* /* nested */ "nested comment marker" */\n'
            r"""fn emit<'a>(_: &'a str) { let quote = '"'; log!("\"literal // marker {}\"", quote); }"""
            '\nlog!(r##"raw /* "# inside raw marker"##); // "line comment marker"\n'
            "ktest_late! { fn identifier_marker_name() {} } // fn comment_identifier_name\n"
        ),
        "kernel/marker.S": '.asciz "assembly marker" // "assembly comment marker"\n',
        "kernel/marker.ld": 'ASSERT(0, "linker marker") /* "linker comment marker" */\n',
        "kernel/marker.sh": "printf '%s\\n' 'shell # marker' # \"shell comment marker\"\n",
    }
    with patch.dict(_REPO), patch(__name__ + "._read", side_effect=sources.__getitem__):
        _REPO.pop((ROOT, "src"), None)
        _REPO[ROOT, "files"] = (list(sources), set(sources), set(), set())
        for marker, path in [
            ("doc comment marker", None),
            ("nested comment marker", None),
            ("line comment marker", None),
            ("assembly comment marker", None),
            ("linker comment marker", None),
            ("shell comment marker", None),
            ("comment_identifier_name", None),
            ("identifier_marker_name", "kernel/marker.rs"),
            ("literal // marker", "kernel/marker.rs"),
            ("inside raw marker", "kernel/marker.rs"),
            ("assembly marker", "kernel/marker.S"),
            ("linker marker", "kernel/marker.ld"),
            ("shell # marker", "kernel/marker.sh"),
        ]:
            deps = required_deps(dict(syn, call='par_row qemu_run "syn" "%s" 180' % marker))
            expect("marker %r resolved to %r" % (marker, sorted(deps)),
                   set(deps) == ({path} if path else set()))
    x86 = dict(syn, key="soak (x86)", fn="soak_row", args=[], flags="", body="", call="")
    expect("an x86 row does not need arch/x86_64", "arch/x86_64/**" in required_deps(x86))
    expect("canary: a riscv64 row needs arch/x86_64",
           "arch/x86_64/**" not in required_deps(dict(x86, key="soak (rv)")))
    # A host job (`-a`) is arch-independent unless it builds its ISA's kernel.
    host_x86 = dict(x86, key="lo (x86)", flags=["-a", "-h"])
    build = dict(host_x86, body='make x86_64 X86_64_IMG="$elf" >/dev/null')
    expect("an x86 host job that builds the x86 kernel needs arch/x86_64", "arch/x86_64/**" in required_deps(build))
    expect("canary: an x86 host job that builds no kernel needs arch/x86_64",
           "arch/x86_64/**" not in required_deps(host_x86))
    expect("a host job that builds the aarch64 kernel needs arch/aarch64",
           "arch/aarch64/**" in required_deps(dict(build, key="lo (arm)", body="cargo build --target aarch64-unknown-none-softfloat -p azos_kernel")))
    held = 'r() {\n    take "%s/boot.img"\n}\npar "k" r\n'
    expect("a file of the row's own directory is a shared artifact",
           not shared_row_paths(held % "$ROW_DIR") and not shared_row_paths(held % "${ROW_DIR:?}"))
    expect("canary: a file of the logs' directory is the row's own", shared_row_paths(held % "${CI_LOG_DIR:?}"))
    # The lints tier runs --check: without it `make check0` passed a manifest
    # whose deps miss what a row reads.
    tier = _read("tools/gate/gate_tier.sh")
    expect("tools/gate/gate_tier.sh lints does not run gate_rows.py --check", tier_lints_check(tier))
    expect("canary: a lints tier without the gate rows line passes",
           not tier_lints_check("\n".join(l for l in tier.splitlines() if "gate_rows.py --check" not in l)))
    expect("canary: --check under the n0 tier alone counts as a lint",
           not tier_lints_check('if [ "$tier" = n0 ]; then\n  python3 tools/gate/gate_rows.py --self-test'
                                ' && python3 tools/gate/gate_rows.py --check\nfi'))
    expect("an if-block lint is not read",
           tier_lints_check('if lint "gate rows manifest"; then\n  python3 tools/gate/gate_rows.py --self-test\n'
                            '  python3 tools/gate/gate_rows.py --check\nfi'))
    frow = dict(syn, fn="host_canary_row", args=["syn", "ipc-tests", "f", "ports_share_no_lock"])
    expect("a filter naming a test fn of its suite passes the check", check_filters([frow]) == 0)
    for what, filt in (("a typo", "ports_share_no_lockk"), ("a prefix", "ports_share"), ("a missing fn", "no_such_test")):
        expect("canary: a filter that is %s passes the check" % what,
               check_filters([dict(frow, args=["syn", "ipc-tests", "f", filt])], quiet=True) == 1)
    expect("a path-qualified macro-made test is a test fn", check_filters(
        [dict(frow, args=["syn", "usb-hid-tests", "f", "ring3::unadmitted_not_bound"])]) == 0)
    expect("canary: a commented-out fn is a test fn",
           check_filters([frow], lambda s: "    // fn ports_share_no_lock()", True) == 1)
    with tempfile.TemporaryDirectory() as td:
        os.makedirs(os.path.join(td, "tests/host/s/src"))
        os.makedirs(os.path.join(td, "crates/d/src/v/snd/tests"))
        for rel, body in (("tests/host/s/src/lib.rs", '#[path = "../../../../crates/d/src/v/mod.rs"]\npub mod v;\n'),
                          ("crates/d/src/v/mod.rs", 'pub mod snd;\n// mod ghost;\nmod t {\n    include!("inc.rs");\n}\n'),
                          ("crates/d/src/v/inc.rs", "fn included_test() {}\n"),
                          ("crates/d/src/v/snd.rs", "fn child_test() {}\nmod tests {\n    mod fault;\n}\n"),
                          ("crates/d/src/v/snd/tests/fault.rs", "fn grandchild_test() {}\n"),
                          ("crates/d/src/v/ghost.rs", "fn ghost_test() {}\n")):
            with open(os.path.join(td, rel), "w") as f:
                f.write(body)
        got = suite_sources("s", td)
        expect("a `mod x;` below a #[path] file is a source of the suite", "child_test" in got)
        expect("canary: a commented-out `mod x;` is not a source", "ghost_test" not in got)
        expect("a file `include!`d into the suite's sources is a source", "included_test" in got)
        expect("a `mod x;` inside an inline module of a non-mod.rs file is a source", "grandchild_test" in got)
    orow = dict(syn, fn="opt_host_row", args=["syn", "s", "CONFIG_A=y+CONFIG_B=n", "m::"])
    site = ("s", "m", "t", frozenset(["CONFIG_A=y", "CONFIG_B=n"]))
    skips = functools.partial(check_skips, base=host_skips.Cell(["CONFIG_B=y"]))
    expect("an option row that sets the lines and names the test runs the skip",
           skips([orow], ([site], []), owed={}) == 0)
    for what, r in (("lacks a line", dict(orow, args=["syn", "s", "CONFIG_A=y", "m::"])),
                    ("names another test", dict(orow, args=["syn", "s", "CONFIG_A=y+CONFIG_B=n", "other::"])),
                    ("is of another suite", dict(orow, args=["syn", "u", "CONFIG_A=y+CONFIG_B=n", "m::"])),
                    ("is a plain host row", dict(orow, fn="host_feature_row"))):
        expect("canary: a row that %s runs the skip" % what, skips([r], ([site], []), True, {}) == 1)
    expect("a skip the suites' configuration gives needs no row",
           check_skips([], ([site], []), owed={}, base=host_skips.Cell(["CONFIG_A=y"])) == 0)
    prow = dict(syn, fn="preset_host_row", args=["syn", "s", "cell", "# CONFIG_B is not set", "t", "CONFIG_A=y"])
    expect("a preset row's lines are the lines it says", skips([prow], ([site], []), owed={}) == 0)
    expect("canary: a bare early return on an option passes", skips([orow], ([site], ["x.rs:1"]), True, {}) == 1)
    expect("an owed file's bare early return is another block's", skips([orow], ([site], ["x.rs:1"]), owed={"x.rs": "b"}) == 0)
    expect("canary: an owed file with no bare early return left passes",
           skips([orow], ([site], []), True, {"x.rs": "b"}) == 1)
    with tempfile.TemporaryDirectory() as td:
        os.makedirs(os.path.join(td, "tests/host/s/src"))
        with open(os.path.join(td, "tests/host/s/src/m.rs"), "w") as f:
            f.write('#[test]\nfn t() {\n    host_needs!(azos_limits::A && !azos_limits::B, "CONFIG_A=y+CONFIG_B=n");\n}\n'
                    '// fn ghost() {}\nfn u() {\n    if !azos_limits::A { return; }\n}\n')
        got = host_skip_sites(td)
        expect("host_skip_sites: %r" % (got,), got == ([site], ["tests/host/s/src/m.rs:7"]))
    gate_line = next(l for l in tier.splitlines() if 'lint "gate rows manifest"' in l)
    expect("the gate rows manifest lint prints every failure line", "sed -n 1," not in gate_line)
    gate_sh = _read("tools/gate/rows/gate.sh")
    manifest_row = gate_sh[gate_sh.index('ci_row_begin "gate rows manifest"'):].split("ci_row_end", 1)[0]
    expect("the gate rows manifest row prints every failure line", "sed -n 1," not in manifest_row)
    isa_text = ('for i in rv arm; do\n    par "boot ($i)" boot_row "$i"\ndone\n'
                'par "two" boot_row rv\npar "two" boot_row arm\nhost_job host_row "unit" suite\n')
    got = isa_lines(["boot (rv)", "boot (arm)", "two", "unit", "a lint"], isa_text)
    expect("--isa: %r" % got, got == ["rv\tboot (rv)", "arm\tboot (arm)", "any\ttwo", "host\tunit", "any\ta lint"])
    trim = 'for model in Haswell-v1 Nehalem-v1,+smep; do\n    par "boots (${model%%-*})" boot_row "$model"\ndone\n'
    got = sorted(r["key"] for r in rows(trim))
    expect("a ${v%%pat} label expands: %r" % got, got == ["boots (Haswell)", "boots (Nehalem)"])
    expect("${v#pat}, ${v##pat}, ${v%pat}", [_trim("a:b:c", op, p) for op, p in
                                              (("#", "*:"), ("##", "*:"), ("%", ":*"))] == ["b:c", "c", "a:b"])
    runtime = 'for w in $(list); do\n    host_job w_row "w: ${w#*:}" "$w"\ndone\n'
    with contextlib.redirect_stdout(io.StringIO()) as said:
        lost = check_lost_labels(runtime, {})
    expect("a label the tables cannot expand is refused by name",
           lost == 1 and "row 'w: ${w#*:}' (line 2)" in said.getvalue())
    with contextlib.redirect_stdout(io.StringIO()):
        expect("a runtime label counted elsewhere passes", check_lost_labels(runtime, {"w: ${w#*:}": "x"}) == 0)
        expect("canary: a stale runtime label passes", check_lost_labels(trim, {"w: ${w#*:}": "x"}) == 1)
        expect("a verb's own definition is no row",
               check_lost_labels('par_row() {\n    local mode=""\n    par $mode "$2" "$@"\n}\n', {}) == 0)
    expect("canary: an unexpanded label still yields a row", "w: ${w#*:}" not in {r["key"] for r in rows(runtime)})
    for b in bad:
        print("gate_rows self-test: FAIL " + b)
    if not bad:
        print("gate_rows self-test: ok (log parser, KTAP validator, %d rows dry-run, %d lx rows)" % (len(res), len(lx)))
    return 1 if bad else 0


def main(argv):
    if "--self-test" in argv:
        import subprocess
        return self_test() or max(subprocess.call([sys.executable, os.path.join(ROOT, "tests/host/gate-tools-tests", t)])
                                  for t in ("test_split_rows.py", "test_rows_dropin.py", "test_linux_native.py"))
    if "--ktap" in argv:
        i = argv.index("--ktap")
        src = argv[i + 1] if i + 1 < len(argv) and not argv[i + 1].startswith("--") else None
        results, lines = ktap_from_log(open(src, errors="replace").read() if src else sys.stdin.read())
        print("\n".join(lines))
        return 1 if not results or any(r[0] == "fail" for r in results) else 0
    if "--dry-run" in argv:
        opt = lambda f: argv[argv.index(f) + 1] if f in argv and argv.index(f) + 1 < len(argv) else None
        tier = opt("--tier")
        if tier not in (None, "n1", "n2"):
            print("gate_rows: --tier takes n1 or n2")
            return 2
        print("\n".join(dry_run(tier, opt("--match"))[1]))
        return 0
    if "--layer-audit" in argv:
        import skip_allow
        return skip_allow.layer_audit(argv[argv.index("--layer-audit") + 1], [r["key"] for r in rows()])
    if "--write" in argv:
        if check_lost_labels():
            print("gate_rows: tables not written: a row would drop out of them")
            return 1
        print("gate_rows: %d rows written to %s" % (write_manifest(), MANIFEST))
        return 0
    if "--write-row-paths" in argv:
        write_row_paths()
        return 0
    if "--check-deps" in argv:
        return check_deps()
    if "--check-areas" in argv:
        return check_areas()
    if "--check-functions" in argv:
        return check_functions() | row_args.check()
    if "--check-filters" in argv:
        return check_filters()
    if "--check-row-paths" in argv:
        return check_row_paths()
    if "--check-skips" in argv:
        return check_skips()
    if "--check-linux-native" in argv:
        return check_linux_native()
    if "--check" in argv:
        return (check_lost_labels() | check_manifest() | check_areas() | check_functions() | row_args.check() | check_needs() | check_linux_native() | check_robot_rows() | check_labels() | check_deps() | check_kernels()
                | check_filters() | check_row_paths() | check_skips())
    if "--robot-features" in argv:
        print("\n".join(robot_features()))
        return 0
    if "--linux-features" in argv:
        print("\n".join(linux_features()))
        return 0
    if "--selfbuild" in argv:
        for k in selfbuild(argv[argv.index("--selfbuild") + 1]):
            print(k)
        return 0
    if "--tables" in argv:
        print(" ".join(tables([l.rstrip("\n") for l in sys.stdin if l.strip()])))
        return 0
    if "--isa" in argv:
        print("\n".join(isa_lines([l.rstrip("\n") for l in sys.stdin if l.strip()])))
        return 0
    if "--needs" in argv:
        keys = [l.rstrip("\n") for l in sys.stdin if l.strip()]
        for k in needs_closure(keys):
            print(k)
        return 0
    if "--groups" in argv:
        groups()
        return 0
    if "--icount" in argv:
        icount_rows()
        return 0
    for r in rows():
        print("%d\t%s\t%s\t%s\t%s" % (r["line"], r["key"], " ".join(r["flags"]) or "-",
                                      r["fn"], ",".join(hazards(r)) or "-"))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, ValueError) as error:
        sys.exit(f"gate_rows: {error}")
