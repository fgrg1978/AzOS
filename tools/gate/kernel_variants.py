#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Every kernel the gate's rows build, and a type check of each one without a boot.

  kernel_variants.py plan             print them: ISA, the configuration they start from, selection, a row that builds it
  kernel_variants.py check [ISA...]   type-check them; `make check-variants` prepares the image tables and calls it

A row names its kernel in shell: a literal, an argument, a local that a branch extends. So the plan runs each row's
own function under bash with tools/gate/row_builds.sh in front, where every command is a stub and a build call writes
down what it was asked for. A build call that no row reaches and that is not a plain literal is an error, and so is a
selection that the row's own configuration refuses: the plan is every kernel, or it says which one it is not.

Two builds with the same configuration and test hooks are one variant. Lanes with a target directory each take the
variants in runs of one configuration, so the crates below the kernel are checked again only where they changed.
VARIANTS_LANES sets the lanes (default: the CPUs less two, at most 8). Exit 0: every variant passed. 1: one did not.
"""
import collections
import concurrent.futures
import os
import re
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
sys.path.insert(0, os.path.join(azos_tools.ROOT, "tools/build"))
sys.path.insert(0, os.path.join(azos_tools.ROOT, "tools/lint"))
import gate_rows  # noqa: E402
import gate_select_lint as cells  # noqa: E402
import kconfig_to_cargo as k2c  # noqa: E402
import limits_split  # noqa: E402
import row_kernels  # noqa: E402

ROOT = azos_tools.ROOT
STUBS = os.path.join(ROOT, "tools/gate/row_builds.sh")
DEFCONFIGS = os.path.join(ROOT, "config/defconfigs")
SHARES = 8
ISAS = ("riscv64", "aarch64", "x86_64")
ISA_OF = {"kbuild": "riscv64", "a64_kbuild": "aarch64", "a64_kbuild_out": "aarch64", "x86_kbuild": "x86_64"}
# Functions the stubs stand for; the gate's own definitions of them stay out.
STUBBED = frozenset(re.findall(r"^([\w[]+)\(\)", open(STUBS, encoding="utf-8").read(), re.M))
BUILTINS = frozenset("alias bg break builtin case cd command continue declare do done echo elif else esac eval exec exit "
                     "export false fi for function getopts if in jobs let local printf pwd read readonly return select set "
                     "shift source test then time times trap true type typeset ulimit umask unset until while".split())
KBUILD = re.compile(r'(?<![\w"$./-])(kbuild|a64_kbuild|a64_kbuild_out|x86_kbuild)\s+("[^"]*"|[^\s;|&)"]+)')
CARGO = re.compile(r'\$\{?CARGO\}?"?\s+(?:build|check)\b(?!.*(?:-p (?!azos_kernel)|--manifest-path|"\$@"))(?:.*?--select\s+("[^"]*"|[^\s;|&)]+))?')
# The build phase's `build <label> --release --select <selection>` (ci/area/gate-core.sh), for the primary cell.
PHASE = re.compile(r'^\s*build\s+(?:"[^"]*"|\S+)\s+--release(?:.*?--select\s+("[^"]*"|\S+))?')
MAKE = re.compile(r'(?:^|[\s;(!{])make\s(?=.*\b(?:x86_64|check)\b).*?\b(?:X86_64|CHECK)_SELECT=("[^"]*"|[^\s;|&)]*)')
CALLED = re.compile(r'(?<![\w"$./-])([A-Za-z_]\w+)((?:\s+(?:"[^"\n]*"|[^\s;|&()"]+))*)(?!\()')
GLOBAL = re.compile(r"^([A-Za-z_]\w*)=(?!.*(?:\$\(|`))(\"[^\"]*\"|'[^']*'|[^\s;|&()]*)\s*(?:#.*)?$", re.M)
Build = collections.namedtuple("Build", "isa tokens base lines")


def tokens(text):
    return tuple(sorted({t for t in text.split(",") if t and t != "qemu"}))


def call_sites(body):
    """(line of the body, ISA, selection as written) of each build call; `body` has its continued lines joined."""
    for i, line in enumerate(body.split("\n")):
        code = re.sub(r'(?<![\w$-])(?:echo|bad)\s+"[^"]*"', "", gate_rows._strip_comment(line))
        for m in KBUILD.finditer(code):
            yield i, ISA_OF[m.group(1)], m.group(2).strip('"')
        for m in list(CARGO.finditer(code)) + list(MAKE.finditer(code)):
            named = re.search(r"ARCH=(\w+)|\b(x86_64|aarch64)\b", code)
            yield i, (named.group(1) or named.group(2)) if named else "riscv64", (m.group(1) or "").strip('"')


def script(rows, fns, text):
    """The bash script that runs every row's function under the stubs, and {its line: (function, line in the body)}."""
    words = {m.group(1) for _, _, body in fns.values() for m in gate_rows.SHELL_COMMAND.finditer(body)}
    # The stubs come first, so nothing in the gate's text can start a program, and last, over the gate's own settings.
    lines = ['. "$STUBS"'] + [f"{w}() {{ :; }}" for w in sorted(words - BUILTINS - STUBBED - set(fns))]
    for m in GLOBAL.finditer(text):
        lines += m.group(0).split("\n")
    at = {}
    for name, (_, _, body) in fns.items():
        if name in STUBBED:
            continue
        body = re.sub(r"(?<![\w}])/(?:usr/)?bin/(?=[a-z])", "", body)
        if not body.lstrip().startswith(name + "()"):
            body = name + "() {" + body + "\n}"
        for i, line in enumerate(body.split("\n")):
            lines.append(line)
            at[len(lines)] = (name, i)
    lines.append('. "$STUBS"')
    for i, r in enumerate(rows):
        args = " ".join('"%s"' % re.sub(r'([\\"`])', r"\\\1", a) for a in r["args"])
        lines.append(f"{r['env']} row_builds {i} {r['fn']} {args}".strip())
    return "\n".join(lines) + "\n", at


def read_rows(text):
    """(builds, the build calls of row functions that nothing read, {row key: its builds})."""
    text = text.replace("\\\n", " ")
    fns = gate_rows.functions(text)
    fns.update({n: f for n, f in row_kernels.functions(text, {}).items()})
    building = {n for n, (_, _, body) in fns.items() if any(True for _ in call_sites(body))} - STUBBED
    reach = set(building)
    while more := {n for n, (_, _, body) in fns.items()
                   if n not in reach and n not in STUBBED and reach & set(re.findall(r"[A-Za-z_]\w+", body))}:
        reach |= more
    rows = [r for r in gate_rows.rows(text) if r["fn"] in reach]
    # A row the driver runs outside `par`: a plain call of the function.
    inside = {n for a, b, _ in gate_rows.functions(text).values() for n in range(a, b + 1)}
    inside |= {n for n, line in enumerate(text.split("\n"), 1) if re.match(r"\s*\w+\(\)\s*\{", line)}
    loops = {}
    for no, line in enumerate(text.split("\n"), 1):
        if no in inside or gate_rows.PAR_RE.match(line):
            continue
        loop = gate_rows.FOR_RE.match(line)
        if loop:
            loops[loop.group(2)] = [w.strip("\"'") for w in loop.group(3).split()]
        for m in CALLED.finditer(gate_rows._strip_comment(line)):
            if m.group(1) not in reach:
                continue
            args = gate_rows.split_tolerant(m.group(2))
            var = next((v for v in loops if any(f"${v}" in a or f"${{{v}}}" in a for a in args)), None)
            for value in loops.get(var, [""]):
                rows.append({"key": f"line {no}", "fn": m.group(1), "env": f'{var}="{value}"' if var else "", "args": args})
    src, at = script(rows, fns, text)
    feats = k2c.cargo_features(k2c.KERNEL_CARGO_TOML)
    robot, lx = ("," + ",".join(names) + "," for names in ([f for f in feats if cells.robot(f, feats)], gate_rows.linux_features(feats)))
    builds, reached, of_row, row = set(), set(), collections.defaultdict(set), None
    with tempfile.TemporaryDirectory(prefix="row-builds-") as work:
        path = os.path.join(work, "rows.sh")
        with open(path, "w", encoding="utf-8") as f:
            f.write(src)

        def share(k):
            here = os.path.join(work, str(k))
            os.makedirs(os.path.join(here, "config/defconfigs"))
            for name in os.listdir(DEFCONFIGS):
                with open(os.path.join(here, "config/defconfigs", name), "w", encoding="utf-8") as f:
                    f.write(f"# base defconfig:{name.removesuffix('.config')}\n")
            with open(os.path.join(work, f"records.{k}"), "w+", encoding="utf-8") as out:
                run = subprocess.run(["/bin/bash", "-c", 'exec 9>&1 1>/dev/null; . "$0"', path], cwd=here, stdout=out,
                                     stdin=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, timeout=600,
                                     env={"T": here, "STUBS": STUBS, "SHARE": str(k), "SHARES": str(SHARES), "LC_ALL": "C", "CI_ROBOT_FEATS": robot, "CI_LX_FEATS": lx})
                out.seek(0)
                return out.read().splitlines(), run.stderr[-600:]
        with concurrent.futures.ThreadPoolExecutor(SHARES) as pool:
            shares = list(pool.map(share, range(SHARES)))
    records = [r for got, _ in shares for r in got]
    if sum(1 for r in records if r.startswith("= ")) != len(rows):
        raise SystemExit("kernel_variants: the rows' script stopped early: " + " ".join(err for _, err in shares))
    for line in records:
        if line.startswith("= "):
            row = rows[int(line[2:])]["key"]
            continue
        no, isa, sel, base, own = line.split("\t")
        b = Build(isa, tokens(sel), base, tuple(own.split()))
        builds.add(b)
        of_row[row].add(b)
        reached.add(at.get(int(no)))
    unread = []
    row_fns = {name for name in fns if name not in STUBBED and name not in row_kernels.DRIVER}
    for name in sorted(row_fns):
        for i, isa, sel in call_sites(fns[name][2]):
            if (name, i) in reached:
                continue
            if "$" in sel:
                unread.append(f"{name}: {sel}")
            else:
                builds.add(Build(isa, tokens(sel), "", ()))
    # The driver's own builds, between the rows: a literal, or a variable with literal values.
    outer = "\n".join("" if no in inside else line for no, line in enumerate(text.split("\n"), 1))
    values = {k: list(v) for k, v in gate_rows.named_lists(outer).items()}
    for m in GLOBAL.finditer(outer):
        values.setdefault(m.group(1), []).append(m.group(2).strip("\"'"))
    for loop in map(gate_rows.FOR_RE.match, outer.split("\n")):
        if loop:
            values.setdefault(loop.group(2), []).extend(loop.group(3).split())
    phase = [("", "riscv64", (m.group(1) or "").strip('"')) for m in map(PHASE.match, outer.split("\n")) if m]
    for _, isa, sel in [*call_sites(outer), *phase]:
        found = [sel]
        for var in gate_rows._vars_in(sel):
            found = [gate_rows._subst(f, {var: v}) for f in found for v in values.get(var, ())]
        unread += [] if found else [f"the driver: {sel}"]
        builds |= {Build(isa, tokens(f), "", ()) for f in found}
    return builds, unread, of_row


def cell_of(b, feats, linux):
    """The gate's cell a build takes when its row names no other (gate_defc, ci/area/gate-core.sh)."""
    preset = "robot" if cells.robot(",".join(b.tokens), feats) else "generic"
    return f"cell:{preset}-sbc-{b.isa}-dev+qemu+{'linux' if linux & set(b.tokens) else 'native'}+gui"


def expand(base, lines, extra, out):
    """The configuration `base` names, with the row's lines, expanded into `out`."""
    kind, _, name = base.partition(":")
    if kind == "preset":
        text = subprocess.run([sys.executable, os.path.join(ROOT, "tools/build/gen_defconfigs.py"), "--print", name], cwd=ROOT,
                              capture_output=True, text=True, check=True).stdout
    else:
        with open(os.path.join(DEFCONFIGS, name + ".config"), encoding="utf-8") as f:
            text = f.read()
    with open(out, "w", encoding="utf-8") as f:
        f.write("\n".join([text] + (extra if kind == "cell" else [])
                          + [f"# {w[:-2]} is not set" if w.endswith("=n") else w for w in lines]) + "\n")
    subprocess.run([sys.executable, "-m", "olddefconfig"], cwd=ROOT, check=True, capture_output=True,
                   env=dict(os.environ, KCONFIG_CONFIG=out))


def variants(builds, work, extra, feats):
    """({(ISA, configuration, hooks): [its builds]}, [(a build its configuration refuses, why)])."""
    linux = set(gate_rows.linux_features(feats))
    home = {cell_of(Build(i, (), "", ()), feats, linux) for i in ISAS}
    order = sorted(builds)
    base_of = {b: (cell_of(b, feats, linux) if b.base in home | {""} else b.base, b.lines) for b in order}
    bases = {k: os.path.join(work, f"base-{n}.config") for n, k in enumerate(sorted(set(base_of.values())))}

    def one(at):
        b, out = order[at], os.path.join(work, f"sel-{at}.config")
        try:
            hooks = k2c.select(bases[base_of[b]], list(b.tokens), out)
        except k2c.SelectError as e:
            return b, None, str(e).replace(work + os.sep, "")
        with open(out, encoding="utf-8") as f:
            config = f.read()
        cfg = k2c.read_dot_config(out)
        why = k2c.image_trust_violation(cfg) or " ".join(k2c.placement_violations(cfg))
        return b, None if why else (b.isa, config, tuple(sorted(hooks))), why
    found, refused = {}, []
    with concurrent.futures.ThreadPoolExecutor(SHARES) as pool:
        list(pool.map(lambda k: expand(*k, extra, bases[k]), bases))
        for b, key, why in pool.map(one, range(len(order))):
            if key is None:
                refused.append((b, why))
            else:
                found.setdefault(key, []).append(b)
    return found, refused


def plan():
    """(variants, refused, unread, {build: [row key]}) of the tree's gate."""
    text = azos_tools.gate_text()
    builds, unread, of_row = read_rows(text)
    rows = collections.defaultdict(list)
    for key, made in of_row.items():
        for b in made:
            rows[b].append(key)
    with tempfile.TemporaryDirectory(prefix="kernel-variants-") as work:
        found, refused = variants(builds, work, cells.gate_extra(text), k2c.cargo_features(k2c.KERNEL_CARGO_TOML))
    return found, refused, unread, rows


def name(b, rows):
    row = f" ({rows[b][0]})" if rows.get(b) else ""
    return f"{b.isa} {b.base.partition(':')[2] or 'gate cell'} {','.join((*b.tokens, *b.lines)) or '-'}{row}"


def noise():
    """The warnings the gate's own kernel checks let pass (gate_tier.sh)."""
    with open(os.path.join(ROOT, "tools/gate/ci/gate_tier.sh.in"), encoding="utf-8") as f:
        return re.compile(re.search(r"^noise='(.*)'$", f.read(), re.M).group(1))


def verdict(isa, code, out, quiet):
    """The lines that make a check red, none for a pass: its errors, or a warning (not on x86_64, as in gate_tier.sh)."""
    lines = out.splitlines()
    if code:
        at = [i for i, line in enumerate(lines) if line.startswith("error")]
    else:
        at = [i for i, line in enumerate(lines) if isa != "x86_64" and line.startswith("warning:") and not quiet.search(line)]
    red = [text for i in at[:4] for text in lines[i:i + 2]]
    return red or ([f"cargo exited {code}: " + " ".join(lines[-3:])] if code else [])


def write(path, text):
    """Leave a file with the same text alone: cargo runs a build script again for a new time."""
    if not os.path.exists(path) or open(path, encoding="utf-8").read() != text:
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)


def type_check(variant, lane, env):
    """(exit code, output) of `cargo check` of a variant in the lane's directory."""
    isa, config, hooks = variant
    path = os.path.join(lane, "kernel.config")
    write(path, config)
    limits_split.write(ROOT, path)
    cfg = k2c.read_dot_config(path)
    feats = k2c.enabled_features(cfg)
    feats += [h for h in hooks if h not in feats]
    env = dict(env, KCONFIG_CONFIG=path, CARGO_TARGET_DIR=os.path.join(lane, "cargo"))
    flags = k2c.baseline_rustflags(cfg)
    if flags:
        env["RUSTFLAGS"] = flags
    p = subprocess.run([env.get("CARGO", "cargo"), "check", "--profile", "validate", "-p", "azos_kernel", *k2c.target_args(cfg).split(),
                        "--features", ",".join(feats)], cwd=ROOT, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, text=True, errors="replace")
    return p.returncode, p.stdout


def check(isas, out_root, run=type_check, planned=None):
    found, refused, unread, rows = planned or plan()
    order = sorted(k for k in found if k[0] in isas)
    refused = [r for r in refused if r[0].isa in isas]
    lanes = min(int(os.environ.get("VARIANTS_LANES") or min(8, max(1, (os.cpu_count() or 4) - 2))), len(order) or 1)
    top = os.path.join(out_root, "target", "variants")
    os.makedirs(top, exist_ok=True)
    env = {k: v for k, v in os.environ.items() if k not in ("RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS", "MAKEFLAGS", "MAKELEVEL")}
    # No object code comes out of a check, so no key goes into an image: any bytes do where the caller names no key.
    for i, key in enumerate(("TOPOLOGY_PUBKEY_PATH", "PROD_PUBKEY_PATH", "ROOT_PUBKEY_PATH"), 1):
        write(os.path.join(top, f"key-{i}"), chr(64 + i) * 32)
        env.setdefault(key, os.path.join(top, f"key-{i}"))
    env.setdefault("MODULE_PUBKEY_PATH", "none")
    env.update(AZOS_TYPECHECK="1", CARGO_INCREMENTAL="0", CARGO_TERM_COLOR="never", CARGO_BUILD_JOBS=str(max(2, (os.cpu_count() or 4) // lanes)))
    runs = [order[i:i + 8] for i in range(0, len(order), 8)]
    took, red, said, lock, quiet = {}, [], set(), threading.Lock(), noise()

    def lane(n):
        here = os.path.join(top, f"lane-{n}")
        os.makedirs(here, exist_ok=True)
        while True:
            with lock:
                if not runs:
                    return
                todo = runs.pop(0)
            for v in todo:
                start = time.monotonic()
                why = verdict(v[0], *run(v, here, env), quiet)
                with lock:
                    took[v] = time.monotonic() - start
                    if why:
                        red.append(v)
                        print(f"RED {name(found[v][0], rows)}" + (f" and {len(found[v]) - 1} more" if len(found[v]) > 1 else ""), flush=True)
                        # Many variants fail on one line of code: it is printed once.
                        if tuple(why) not in said:
                            said.add(tuple(why))
                            print("".join(f"    {line}\n" for line in why), end="", flush=True)
                    if len(took) % 100 == 0:
                        print(f"  {len(took)} of {len(order)} checked, {len(red)} red", flush=True)
    start = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(lanes) as pool:
        for done in [pool.submit(lane, n) for n in range(lanes)]:
            done.result()
    for b, why in refused:
        print(f"REFUSED {name(b, rows)}: {why[:300]}")
    for what in unread:
        print(f"UNREAD {what}: the plan does not know this kernel")
    slow = max(took, key=took.get, default=None)
    print(f"kernel_variants: {len(took)} of {len(order)} variants checked ({' '.join(isas)}), {len(red)} red, {len(refused)} refused, "
          f"{len(unread)} unread, {lanes} lanes, {time.monotonic() - start:.0f} s"
          + (f", longest {took[slow]:.0f} s: {name(found[slow][0], rows)}" if slow else ""))
    return int(bool(red or refused or unread or len(took) != len(order) or not order))


def main(argv):
    if argv[:1] == ["plan"] and len(argv) == 1:
        found, refused, unread, rows = plan()
        for key in sorted(found):
            print(name(found[key][0], rows))
        for b, why in refused:
            print(f"REFUSED {name(b, rows)}: {why[:300]}")
        for what in unread:
            print(f"UNREAD {what}: the plan does not know this kernel")
        print(f"kernel_variants: {len(found)} variants, {len(refused)} refused, {len(unread)} unread")
        return int(bool(refused or unread or not found))
    if argv[:1] == ["check"] and set(argv[1:]) <= set(ISAS):
        if not os.environ.get("AZOS_OUT"):
            print("kernel_variants: AZOS_OUT is not set: `make check-variants` prepares the image tables and runs this check")
            return 2
        return check(argv[1:] or list(ISAS), os.environ["AZOS_OUT"])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
