#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Every build selection the gate names is one `--select` accepts.

A selection is a quoted comma list of kernel cargo features and `CONFIG_<SYM>=<v>`
lines in tools/gate/ci_check.sh, gate_tier.sh and check_fast.sh (what `kbuild`,
`a64_kbuild`, `x86_kbuild` and the rows hand to `--select`, tools/gate/ci_cargo.py). Each one found (a `$var`
part is dropped) is applied with tools/build/kconfig_to_cargo.py `select` to
the gate's base configuration of each ISA, as `primary_config` builds it: the
generic gate defconfig (the robot one for a selection that closes over
`use-robot`, as `gate_defc` picks) plus GATE_KCONFIG_EXTRA. It must be
accepted on at least one ISA: a selection refused everywhere is a row that
cannot build, which a canary row would otherwise read as its canary biting.

  gate_select_lint.py              check; list every refused selection
  gate_select_lint.py --list       also print what each selection sets
  gate_select_lint.py --smoke-plan list the ISA and selection pairs for row smokes
  gate_select_lint.py --compile-smokes type-check those pairs through make check
  gate_select_lint.py --self-test  the canaries (a refused and an accepted one, and the
                                   failure-output cut of gate_tier.sh)
"""

import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import kconfig_to_cargo as k2c  # noqa: E402
sys.path.insert(0, os.path.join(azos_tools.ROOT, "tools/gate"))
import gate_rows  # noqa: E402

ROOT = azos_tools.ROOT
# The other gate scripts whose builds name a selection.
OTHERS = [os.path.join(ROOT, f) for f in ("tools/gate/gate_tier.sh", "tools/gate/check_fast.sh")]
ARCHES = ("riscv64", "aarch64", "x86_64")
_QUOTED = re.compile(r'"([^"\n]*)"')
_VAR = re.compile(r"\$(\{[^}]*\}|[A-Za-z_][A-Za-z0-9_]*|[0-9@])")
_TOKEN = re.compile(r"^(CONFIG_[A-Z0-9_]+=\S+|[a-z0-9][a-z0-9_-]*(/[a-z0-9_-]+)?)$")


_ARG = re.compile(r'(?:\bkbuild|\ba64_kbuild|\ba64_kbuild_out|\bx86_kbuild|--select)\s+("[^"\n]*"|[^\s"]+)')


def selections(text, feats):
    """The selection strings of the gate's text: every quoted comma list, and
    every argument of a build helper or `--select`, whose tokens are all kernel
    features or Kconfig lines, one of them a feature (a single quoted word
    counts only when it is a test hook: otherwise it is a row's label as often
    as a selection)."""
    out = set()
    raws = [r for r in _QUOTED.findall(text) if "," in r or (r in feats and k2c.TEST_HOOK_RE.search(r))]
    raws += [a.strip('"') for a in _ARG.findall(text)]
    for raw in raws:
        s = ",".join(t for t in _VAR.sub("", raw).split(",") if t)
        toks = s.split(",") if s else []
        if not toks or not all(_TOKEN.match(t) for t in toks):
            continue
        if not any(t in feats or ("/" in t and k2c.TEST_HOOK_RE.search(t)) for t in toks):
            continue
        if all(t.startswith("CONFIG_") or t in feats or "/" in t for t in toks):
            out.add(s)
    return sorted(out)


def gate_extra(text):
    """GATE_KCONFIG_EXTRA: its CONFIG_ lines and the all-on userspace lines."""
    m = re.search(r'^GATE_KCONFIG_EXTRA="(.*?)"$', text, re.M | re.S)
    lines = [l for l in (m.group(1).splitlines() if m else []) if l.startswith("CONFIG_")]
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools/build/gen_userspace_kconfig.py"), "--all-on"],
                       cwd=ROOT, capture_output=True, text=True, check=True)
    return lines + r.stdout.splitlines()


def base(work, preset, arch, extra, personality="linux"):
    path = os.path.join(work, f"{preset}-{arch}-{personality}.config")
    if not os.path.exists(path):
        src = os.path.join(ROOT, "config", "defconfigs", f"{preset}-sbc-{arch}-dev+qemu+{personality}+gui.config")
        with open(src, encoding="utf-8") as fh:
            text = fh.read()
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text + "\n".join(extra) + "\n")
        subprocess.run([sys.executable, "-m", "olddefconfig"], cwd=ROOT, check=True, capture_output=True,
                       env=dict(os.environ, KCONFIG_CONFIG=path))
    return path


def robot(sel, feats):
    seen, todo = set(), [t for t in sel.split(",") if t in feats]
    while todo:
        f = todo.pop()
        if f == "use-robot":
            return True
        for e in feats.get(f, []):
            if not e.startswith("dep:") and "/" not in e and e not in seen:
                seen.add(e)
                todo.append(e)
    return False


def judge(sels, work, extra, feats, show=False):
    """[(selection, why)] for the selections refused on every ISA."""
    bad = []
    for s in sels:
        preset = "robot" if robot(s, feats) else "generic"
        whys = []
        for arch in ARCHES:
            out = os.path.join(work, "sel.config")
            try:
                k2c.select(base(work, preset, arch, extra), s.split(","), out)
            except k2c.SelectError as e:
                whys.append(f"{arch}: {e}")
                continue
            if show:
                got = k2c.read_dot_config(out) or {}
                was = k2c.read_dot_config(base(work, preset, arch, extra)) or {}
                moved = sorted(f"{k}={v}" for k, v in got.items() if was.get(k, "n") != v)
                print(f"{s} [{preset} {arch}]: {' '.join(moved) or '(nothing)'}")
            break
        else:
            bad.append((s, "; ".join(whys)))
    return bad



def smoke_selection(sel, feats):
    """Include canaries that pull in a smoke through the cargo feature graph."""
    seen, todo = set(), sel.split(",")
    while todo:
        feature = todo.pop()
        if feature in seen:
            continue
        seen.add(feature)
        if feature.endswith("-smoke"):
            return True
        todo.extend(feats.get(feature, ()))
    return False


def smoke_plan(text, feats):
    """Distinct ISA/selection pairs from the gate's row bodies and calls.

    The row inventory expands literal ISA loops. A few build helpers append
    a comma-prefixed canary argument or take an optional smoke selection:
    resolve those arguments before handing the result to the selector.
    """
    pairs = set()
    arch_of = dict(rv="riscv64", arm="aarch64", x86="x86_64")
    suffixes = {"rt_watchdog_record_row": ("qemu,rtwd-window-smoke", 2),
                "supall_row": ("qemu,supall-smoke", 2),
                "x86_mce_row": ("use-robot,mce-smoke", 1)}
    for row in gate_rows.rows(text):
        if "-h" in row["flags"]:
            continue
        arch = arch_of[gate_rows.isa_of(row)]
        args = row["args"]
        # Keep each selection together, including selections in unquoted row arguments.
        body = re.sub(r'\$\{[0-9]+:-([^}]+)\}', r'\1', row["body"])
        # A make-built row names its selection as X86_64_SELECT=..., not --select.
        body += "\n" + "\n".join(f'--select {value}' for value in re.findall(
            r'\b(?:X86_64|AARCH64|RISCV64)_SELECT=([^\s"]+)', body))
        sels = selections(body + "\n" + " ".join(f'"{arg}"' for arg in args), feats)
        if row["prior"]:
            sels += selections(f'kbuild "{row["prior"]}"', feats)
        if row["fn"] in suffixes:
            prefix, index = suffixes[row["fn"]]
            sels.append(prefix + args[index])
        # These helpers start with a literal smoke selection and append an
        # optional canary to the same shell variable.
        prefixes = re.findall(r'\bfeats="([a-z0-9_,/-]+)"', body)
        appends = re.findall(r'\bfeats="\$feats,([a-z0-9_,/-]+)"', body)
        sels.extend(prefix + "," + suffix for prefix in prefixes for suffix in appends)
        # These rows select additional config lines outside their feature list.
        # Keep the compile check on that same configuration.
        if row["fn"] == "ush_safe_mode_row":
            mode = args[1] if len(args) > 1 else "ok"
            sel = "qemu,safe-mode-smoke"
            if mode == "canary":
                sel += ",safe-mode-launch-canary"
            if mode in ("set", "set-canary"):
                sel += ",CONFIG_SAFE_MODE_SET_SIGNED_MINIMAL=y"
            if mode == "set-canary":
                sel += ",safe-set-canary"
            sels = [sel]
        if row["fn"].startswith(("iommu_pool_row_", "iommu_boot_row_")):
            sel = "qemu,pci,dhcp-smoke,CONFIG_DEVICE_FAIL_CLOSED=y"
            if row["fn"].startswith("iommu_pool_row_"):
                sel += ",CONFIG_IOMMU_DOMAINS=1"
            elif args[1] == "CANARY" and len(args) == 2:
                sel += ",azos_iommu/translate-starts-open-canary"
            sels = [sel]
        if row["fn"] in ("x86_iommu_row", "x86_master_row"):
            sel = "use-robot,personality-linux,pci,iommu-vtd,iommu-amdvi,dhcp-smoke"
            if row["fn"] == "x86_master_row":
                sel += ",CONFIG_DEVICE_FAIL_CLOSED=y"
                if len(args) > 3 and args[3]:
                    sel += "," + args[3]
            else:
                mode = args[4] if len(args) > 4 else ""
                if mode in ("pool", "boot"):
                    sel += ",CONFIG_DEVICE_FAIL_CLOSED=y"
                if mode == "pool":
                    sel += ",CONFIG_IOMMU_DOMAINS=1"
                elif mode == "boot" and args[3] == "CANARY":
                    sel += ",azos_iommu/translate-starts-open-canary"
                elif not mode and args[3] == "CANARY":
                    sel += ",iommu-tx-canary"
            sels = [sel]
        if row["fn"] in ("hung_row", "x86_hung_row"):
            action = args[2] if row["fn"] == "hung_row" else args[1]
            sel = f"hung-smoke,CONFIG_HUNG_ACTION_{action}=y,CONFIG_HUNG_TASK_TIMEOUT_MS=1000"
            if row["fn"] == "x86_hung_row":
                sel += ",use-robot,personality-linux,pci,iommu-vtd,iommu-amdvi"
            sels = [sel]
        if row["fn"] == "asym_x86_row" and len(args) > 5 and args[5] == "energy-smoke":
            sels = ["use-robot,ktest,chaos,decisions,energy-smoke,CONFIG_SCHED_ASYM_CPUS=y"]
        for sel in sels:
            if smoke_selection(sel, feats):
                pairs.add((arch, sel))
    # Standalone builds (the build phase) and top-level selections are not par
    # calls. A literal found nowhere in a row is built on the primary ISA.
    for line in text.splitlines():
        if re.match(r'^\s*build\s+', line):
            for sel in selections(line, feats):
                if smoke_selection(sel, feats):
                    pairs.add(("riscv64", sel))
    covered = [set(sel.split(",")) - {"qemu"} for _, sel in pairs]
    for sel in selections(text, feats):
        if smoke_selection(sel, feats) and not any(set(sel.split(",")) - {"qemu"} <= have for have in covered):
            pairs.add(("riscv64", sel))

    # QEMU is the implicit board of the rv/arm cells. x86 builds go through
    # x86_kbuild, which takes the same selections without the rv/arm board.
    return sorted({(arch, ",".join(sorted(set(sel.split(",")) - {"qemu"})))
                   for arch, sel in pairs})


def smoke_cells(plan, work, extra, feats):
    """Group checks with identical resolved configs so limits build scripts can be reused."""
    cells, bad = [], []
    linux = set(gate_rows.linux_features(feats))
    selected = os.path.join(work, "smoke-sel.config")
    for arch, sel in plan:
        preset = "robot" if robot(sel, feats) else "generic"
        personality = "linux" if linux.intersection(sel.split(",")) else "native"
        cfg = base(work, preset, arch, extra, personality)
        try:
            k2c.select(cfg, sel.split(","), selected)
        except k2c.SelectError as exc:
            print(f"FAIL smoke selection {arch}: {sel}: {exc}")
            bad.append((arch, sel))
            continue
        with open(selected, "rb") as f:
            cells.append((arch, preset, f.read(), sel, cfg))
    return sorted(cells), bad


def compile_smokes(plan, work, extra, feats):
    cells, bad = smoke_cells(plan, work, extra, feats)
    for arch, preset, _, sel, cfg in cells:
        print(f"check smoke {arch}: {sel}", flush=True)
        cmd = ["make", "BUILDQ=0", f"ARCH={arch}", f"CHECK_PRESET={preset}",
               f"KCONFIG_CONFIG={cfg}", f"CHECK_DEFCONFIG_{arch}={cfg}",
               f"CHECK_SELECT={sel}", "CHECK_PROFILE=validate", "check"]
        run = subprocess.run(cmd, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if run.returncode:
            print(run.stdout, end="")
            bad.append((arch, sel))
        else:
            print("  ok", flush=True)
    for arch, sel in bad:
        print(f"FAIL smoke check {arch}: {sel}")
    return int(bool(bad))


_RED_HEAD = re.compile(r"^red_head\(\) \{.*\}$", re.M)


def red_head_test():
    src = open(OTHERS[0], encoding="utf-8").read()
    fn = _RED_HEAD.search(src)
    if not fn:
        print("gate_select_lint self-test FAILED: gate_tier.sh has no red_head")
        return 1
    if re.search(r"sed -n 1,5p \| sed ", src.replace(fn.group(0), "")):
        print("gate_select_lint self-test FAILED: a gate_tier.sh row cuts its output without red_head")
        return 1
    lines = [f"x{i} self-test: ok" for i in range(5)] + [f"red{i}" for i in range(3)]
    got = subprocess.run(["bash", "-c", fn.group(0) + "\nred_head"], input="\n".join(lines) + "\n",
                         capture_output=True, text=True, check=False).stdout.split()
    if got != ["red0", "red1", "red2"]:
        print(f"gate_select_lint self-test FAILED: red_head gave {got}, want all 3 failure lines")
        return 1
    return 0


def self_test(work, extra, feats):
    if red_head_test():
        return 1
    found = selections('kbuild "qemu,CONFIG_AZ_MODULES=n,module-wx-canary" x\npar_row r "qemu,CONFIG_AZ_MODULES=y,module-wx-canary$x"\n'
                       'echo "not a, selection"\nbuild "rvv" --select CONFIG_RV_V_PROBE=y\n', feats)
    want = ["qemu,CONFIG_AZ_MODULES=n,module-wx-canary", "qemu,CONFIG_AZ_MODULES=y,module-wx-canary"]
    if found != want:
        print(f"gate_select_lint self-test FAILED: found {found}, want {want}")
        return 1
    bad = [s for s, _ in judge(found, work, extra, feats)]
    if bad != ["qemu,CONFIG_AZ_MODULES=n,module-wx-canary"]:
        print(f"gate_select_lint self-test FAILED: refused {bad}, want only the selection that turns AZ_MODULES off")
        return 1
    smoke = smoke_plan(azos_tools.gate_text(), feats)
    for arch in ("riscv64", "aarch64"):
        if (arch, "fan,fan-tach,thermal-smoke") not in smoke:
            print(f"gate_select_lint self-test FAILED: missing {arch} thermal fan smoke")
            return 1
    # A new row's complete selection must reach the plan, not just its individual features.
    planted = 'par_row thermal_row "thermal: aarch64 planted" arm "qemu,thermal-smoke,fan" PASS\n'
    if ("aarch64", "fan,thermal-smoke") not in smoke_plan(planted, feats):
        print("gate_select_lint self-test FAILED: missed planted feature combination")
        return 1
    if ("x86_64", "mce-cr4-canary,mce-smoke,use-robot") not in smoke:
        print("gate_select_lint self-test FAILED: missing x86 machine-check canary selection")
        return 1
    if ("riscv64", "blk-discard-smoke,blk-discard-unmap-canary") not in smoke:
        print("gate_select_lint self-test FAILED: missing appended canary selection")
        return 1
    if not any(arch == "x86_64" and "hung-smoke" in sel.split(",") for arch, sel in smoke):
        print("gate_select_lint self-test FAILED: missing make-built x86 smoke")
        return 1
    print("gate_select_lint self-test ok")
    return 0


def main(argv):
    feats = k2c.cargo_features(k2c.KERNEL_CARGO_TOML)
    text = azos_tools.gate_text()
    extra = gate_extra(text)
    out_root = os.environ.get("AZOS_OUT") or tempfile.gettempdir()
    os.makedirs(out_root, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="gate-select-", dir=out_root) as work:
        if "--self-test" in argv:
            return self_test(work, extra, feats)
        if "--smoke-plan" in argv or "--compile-smokes" in argv:
            plan = smoke_plan(text, feats)
            if "--smoke-plan" in argv:
                for arch, sel in plan:
                    print(arch, sel)
                return 0
            return compile_smokes(plan, work, extra, feats)
        others = "".join(open(f, encoding="utf-8").read() for f in OTHERS if os.path.exists(f))
        sels = selections(text + others, feats)
        bad = judge(sels, work, extra, feats, show="--list" in argv)
    for s, why in bad:
        print(f"gate_select_lint: `{s}` is refused on every ISA: {why[:400]}")
    if not bad:
        print(f"gate_select_lint: ok ({len(sels)} selections)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
