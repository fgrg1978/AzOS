#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""reclaim_row.py — the gate's `reclaim:` rows: real pressure on a real kernel.

    reclaim_row.py <riscv64|aarch64|x86_64> <scenario>   (AZOS_OUT set; CI_LOG_DIR optional)
    reclaim_row.py --self-test                           the judge on made-up consoles

What the owner types, in the gate's output directory: `make
defconfig-generic-sbc-<isa>-dev+qemu+reclaim`, `make build`, `make qemu`. The
overlay (config/fragments/overlays/reclaim.frag) turns on compression and swap
to a file, starts MEMPRESS.ELF (userspace/tests/mempress) and prints the decision
ring. This script reads that console and the swap file left on the volume the
boot wrote, and holds both to the properties in CHECKS.

A scenario is a kernel selection, a command line and the checks that must go
red with them; `pass` is the row with none. A canary row passes only when its
checks are red and the program got as far as they matter, so a boot that died
early does not read as a canary doing its job.

The x86_64 RAM-floor canary sets the guest's RAM to the configured minimum
before firmware reservations. It passes only if the boot is stopped on the
resulting refusal during console polling.
"""
import math
import os
import re
import signal
import subprocess
import sys
import time

CHECKS = ("attach", "past-ram", "contents", "verdicts", "swap-out", "purge", "pressure", "limit", "at-rest", "compacted")

# name: (kernel selection, command line, checks that must be red)
SCENARIOS = {
    "pass": ("", "", ()),
    "ram-floor-canary": ("", "", ()),
    # Superpage reservations and a compaction budget: the program leaves one page in every free block, the
    # compactor makes a block whole, and the pages read back whole.
    "compact": ("CONFIG_MM_THP_RESV=y,CONFIG_MM_COMPACT_BUDGET_PAGES=512", "", ()),
    "compact-canary": ("CONFIG_MM_THP_RESV=y,CONFIG_MM_COMPACT_BUDGET_PAGES=0", "", ("compacted",)),
    # The content check: a restored page has one bit changed.
    "content-canary": ("restore-flip-canary", "", ("contents",)),
    # The at-rest check: segments leave the kernel unencrypted.
    "at-rest-canary": ("swap-plain-canary", "", ("at-rest",)),
    # The medium changed behind the kernel's back: the tag refuses it, the task dies.
    "medium-canary": ("", "canary=swap-read-flip", ("contents",)),
    "pressure-canary": ("", "canary=reclaim-pressure-skip", ("pressure",)),
    "purge-canary": ("", "canary=reclaim-purge-skip", ("purge",)),
    "verdicts-canary": ("", "canary=decision-skip", ("verdicts",)),
    "break-canary": ("mmap-break-only-canary", "", ("past-ram",)),
    # A table the first touch of a reserved page needs is refusable like any other:
    # the touch at the limit kills the task.
    "limit-canary": ("table-refusable-canary", "", ("limit",)),
    # The one memory kill a budgeted Domain can reach: restores with no back-off
    # outrun the storms and empty the allocator. Its pressure was told first.
    "kill-order": ("", "canary=reclaim-restore-no-wait", ()),
    "kill-order-canary": ("", "canary=reclaim-restore-no-wait,reclaim-pressure-skip", ("kill-order",)),
    # The pinned rows: every Domain counts as a `mem = "locked"` one, to the storm
    # or to swap. What must hold is the refusal (pinned-*), and their own canaries
    # take the gate away, so the refusal's check goes red.
    "pinned-storm": ("", "canary=reclaim-pin-storm", ()),
    "pinned-storm-canary": ("storm-ignore-locked-canary", "canary=reclaim-pin-storm", ("pinned-storm",)),
    "pinned-swap": ("", "canary=reclaim-pin-swap", ()),
    "pinned-swap-canary": ("swap-pinned-canary", "canary=reclaim-pin-swap", ("pinned-swap",)),
    # Swap on the fixed extents of an azvol volume, a partition of the boot disk that the signed topology names. Its
    # canary changes what the medium gives back: the tag refuses it.
    "swap-volume": ("CONFIG_MM_SWAP_BACKEND_EXTENTS=y", "", ()),
    "swap-volume-canary": ("CONFIG_MM_SWAP_BACKEND_EXTENTS=y", "canary=swap-read-flip", ("contents",)),
    "last-resort": ("", "", ()),
    "last-resort-canary": ("", "canary=last-resort-skip", ("last-resort",)),
}

SWAP_VOLUME_GUID = "7c1e6a52-0d1b-4e55-9b0f-3a4c8d2e6f90"
SWAP_VOLUME_MIB = 32
# Rows appended to the volume's signed topology, by scenario.
TOPOLOGY_ROWS = {
    "swap-volume": '\n[volume.swapvol]\npartition = "gpt:%s"\nmount = "/swap"\n\n[swap.swap1]\nvolume = "swapvol"\n' % SWAP_VOLUME_GUID,
    "last-resort": (
        '\n[task.PRESSD.ELF]\nclass = "soft_rt"\npriority = 16\nperiod_us = 100000\nruntime_us = 2000\nmem_pages = 64\n'
        'mem = "locked"\nstart = true\nrestart = "no"\ncaps = [\n    { kind = "domain", target = "victim.MEMPRESS.ELF", perm = "rw" },\n]\n'
        '\n[pressure_service]\ntask = "PRESSD.ELF"\ntrim_wait_ms = 500\nterminates = ["MEMPRESS.ELF"]\n'
    ),
}

SEGMENT = 16 * 4096
PROGRAM_ENDED = re.compile(r"\[compmgr\] exit MEMPRESS\.ELF")
BOOT_REFUSED = re.compile(r"\[MM\] boot refused: [^\r\n]+(?=\r?\n)")
RAM_BELOW_MIN = re.compile(r"\[MM\] boot refused: (\d+) MiB RAM below minimum (\d+) MiB \(BOOT_MIN_RAM_MIB\)")
LAST_RESORT = re.compile(r"\[RECLAIM\] pressure service silent for \d+ ms while its list stayed critical: ended (\S+) \((\d+) tasks")
PRESSD_PARKED = "[pressd] parked for last-resort test"
PRESSURE_HELD = "[MEMPRESS] holding critical pressure"
PRESSURE_SURVIVED = "[MEMPRESS] survived critical pressure"
SHELL_REPLY = "last-resort shell alive"
LAST_RESORT_ENDED = re.compile(LAST_RESORT.pattern + r"|" + re.escape(PRESSURE_SURVIVED))
BOOT_FAILURE = re.compile(r"KERNEL PANIC|\[FATAL\]|AARCH64-TRAP\] unhandled")


def lines_of(console):
    return console.replace("\r", "").replace("\0", "").splitlines()


def decisions(lines):
    """(rule, verdict, subject, n) of every `[DECISION]` line, in order."""
    out = []
    for line in lines:
        m = re.search(r"\[DECISION\] (\S+) (\S+) subject=(\d+) n=(\d+),(\d+),(\d+)", line)
        if m:
            out.append((m.group(1), m.group(2), int(m.group(3)), tuple(int(m.group(i)) for i in (4, 5, 6))))
    return out


def has(lines, text):
    return any(text in line for line in lines)


def first(lines, text):
    return next((i for i, line in enumerate(lines) if text in line), None)


def first_kill(lines):
    """The first program killed, by a fault or for the machine's memory."""
    found = [i for i in (first(lines, "Killing user task"), first(lines, "[RECLAIM] OUT OF MEMORY"), first(lines, "[PAGE FAULT] OUT OF MEMORY"),
                         first(lines, "[PAGE FAULT] OVER ITS LIMIT")) if i is not None]
    return min(found, default=None)


def number(lines, text, key):
    for line in lines:
        if text in line:
            m = re.search(r"\b%s=(\d+)" % key, line)
            if m:
                return int(m.group(1))
    return None


def at_rest(data, swapped):
    """Why the swap file does not look encrypted, or None. Every segment that holds
    anything must be indistinguishable from random: a segment's tail is zeros and
    its headers are plain until the swap layer seals it. Blobs are ciphertext under
    the pool's key already, so looking for the program's bytes could not tell."""
    written = [data[i:i + SEGMENT] for i in range(0, len(data), SEGMENT) if any(data[i:i + SEGMENT])]
    if swapped and not written:
        return "%d swap-outs and no segment on the medium" % swapped
    for k, seg in enumerate(written):
        counts = [0] * 256
        for b in seg:
            counts[b] += 1
        bits = -sum(c / len(seg) * math.log2(c / len(seg)) for c in counts if c)
        if bits < 7.9 or b"\0" * 16 in seg:
            return "segment %d of %d: %.3f bits a byte, zero run: %s" % (k, len(written), bits, b"\0" * 16 in seg)
    return None


def judge(console, ram_mib, swap_file):
    """{check: why} for what the console and the medium do not show."""
    ls = lines_of(console)
    recs = decisions(ls)
    red = {}
    if not has(ls, "[SWAP] file ") and not any(re.search(r"\[SWAP\] volume \S+: [1-9]\d* segment slots in fixed extents", line) for line in ls):
        red["attach"] = "swap never attached (no `[SWAP] file` or `[SWAP] volume ... fixed extents` line)"
    page = number(ls, "[MEMPRESS] start", "page") or 4096
    past = number(ls, "past RAM PASS", "pages")
    if past is None or past * page <= ram_mib * 1024 * 1024:
        red["past-ram"] = "no fill past %d MiB: %s pages" % (ram_mib, past)
    elif number(ls, "[MEMPRESS] filled", "untold") != 0:
        red["past-ram"] = "a program holding back was left waiting: %s" % number(ls, "[MEMPRESS] filled", "untold")
    if not has(ls, "[MEMPRESS] contents PASS") or has(ls, "contents FAIL"):
        red["contents"] = "no `contents PASS`" + (" (contents FAIL)" if has(ls, "contents FAIL") else "")
    stored = sum(n[0] for r, v, _, n in recs if r == "compress" and v == "admit")
    refused = sum(1 for r, v, _, _ in recs if r == "compress" and v == "refuse")
    if stored == 0 or refused == 0:
        red["verdicts"] = "Rule::Compress: %d pages admitted, %d refusals" % (stored, refused)
    out = [n for r, v, _, n in recs if r == "swap-out" and v == "admit"]
    if not out or sum(n[2] for n in out) == 0:
        red["swap-out"] = "no Rule::SwapOut admit with bytes written"
    if not has(ls, "[MEMPRESS] purge control PASS") or not has(ls, "[MEMPRESS] purge PASS") or not any(
        r == "purge" and v == "admit" and s != 0 for r, v, s, _ in recs
    ):
        red["purge"] = "no purge round trip, or no Rule::Purge of the program's object"
    told, kill = first(ls, "[MEMPRESS] event level=1"), first_kill(ls)
    if told is None or not has(ls, "pressure told at the limit") or not any(r == "mem-pressure" for r, *_ in recs):
        red["pressure"] = "the program was not told its pressure"
    # The range the program was charged for is its own at the limit: touching it
    # kills nobody, whatever page tables that takes.
    if kill is not None:
        red["limit"] = "a task was killed at line %d" % kill
    elif not has(ls, "[MEMPRESS] limit PASS"):
        red["limit"] = "no `limit PASS`"
    if swap_file is None:
        red["at-rest"] = "no swap file on the volume"
    else:
        why = at_rest(swap_file, len(out))
        if why:
            red["at-rest"] = why
    return red


def judge_pinned(which, console):
    """Why the pinned rows' refusal did not hold, or None. No page of a pinned Domain
    is compressed, or no segment with one written, and a record says it was refused."""
    ls = lines_of(console)
    recs = decisions(ls)
    stored = sum(n[0] for r, v, _, n in recs if r == "compress" and v == "admit")
    refused = sum(1 for r, v, _, _ in recs if r == "compress" and v == "refuse")
    out = sum(n[0] for r, v, _, n in recs if r == "swap-out" and v == "admit")
    swap_refused = sum(1 for r, v, _, _ in recs if r == "swap-out" and v == "refuse")
    if which == "pinned-storm":
        if stored or not refused:
            return "%d pages compressed, %d refusals" % (stored, refused)
    elif not stored or out or not swap_refused:
        return "%d pages compressed, %d segments out, %d refusals" % (stored, out, swap_refused)
    if not has(ls, "contents of the partial fill PASS"):
        return "the program did not end with its pages intact"
    return None


def judge_kill_order(console):
    """Why the first memory kill was not preceded by its pressure, or None."""
    ls = lines_of(console)
    told, kill = first(ls, "[MEMPRESS] event level=1"), first_kill(ls)
    if kill is None:
        return "no kill: the restores did not outrun the storms"
    if told is None or told > kill:
        return "killed at line %d, told at line %s" % (kill, told)
    return None


def judge_last_resort(console, canary=False):
    """Require the same pressure and a live shell in the normal and mutated boots."""
    ls = lines_of(console)
    if BOOT_FAILURE.search(console) or first_kill(ls) is not None:
        return "unexpected fault or memory kill"
    if not has(ls, "[TOPO] source: signed /fat/CAPS.TOM"):
        return "the signed pressure-service row was not installed"
    parked, held = first(ls, PRESSD_PARKED), first(ls, PRESSURE_HELD)
    critical = first(ls, "[MEMPRESS] event level=2")
    if parked is None or held is None or critical is None or max(parked, critical) >= held:
        return "PRESSD did not park or MEMPRESS did not hold critical pressure"
    if any(re.match(r"\[compmgr\] (exit|stopped|restart) (PRESSD|SH)\.ELF ", line) for line in ls):
        return "the pressure service or shell left its original instance"
    ends = [(i, m.group(1), int(m.group(2))) for i, line in enumerate(ls) if (m := LAST_RESORT.search(line))]
    records = [(v, n) for r, v, _, n in decisions(ls) if r == "last-resort"]
    survived = first(ls, PRESSURE_SURVIVED)
    if canary:
        if ends or records or survived is None or survived <= held:
            return "the canary did not keep MEMPRESS alive through the hold"
        outcome = survived
    else:
        if len(ends) != 1 or ends[0][1:] != ("MEMPRESS.ELF", 1) or survived is not None:
            return "the kernel did not end exactly the single listed task"
        if len(records) != 1 or records[0][0] != "deny" or records[0][1][1:] != (0, 1):
            return "no matching last-resort decision"
        outcome = ends[0][0]
        if outcome <= held:
            return "the kernel stopped MEMPRESS before the pressure hold"
    if not any(line.strip() == SHELL_REPLY for line in ls[outcome + 1:]):
        return "the shell did not answer after the pressure test"
    return None


def topology_volume(repo, env, selection, isa, cfg, scenario, log):
    """The boot medium of a topology scenario, as `make qemu QEMU_KEEP_VOLUME=1` boots it: the built system volume with the
    rows of TOPOLOGY_ROWS in its signed topology, inside a GPT disk with the azvol volume the rows name. Why not, or None."""
    rows = TOPOLOGY_ROWS[scenario.replace("-canary", "")]

    def var(name):
        r = subprocess.run(["make", "-s", "--no-print-directory", "-C", repo, "print-" + name, selection], env=env,
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        return r.stdout.strip() if r.returncode == 0 else ""

    medium, volume = var("QEMU_MEDIUM"), var("QEMU_VOLUME")
    if not medium or not volume or not os.path.isfile(medium):
        return "make names no system volume to start from (QEMU_MEDIUM=%r)" % medium
    work = log + ".topo"
    os.makedirs(work, exist_ok=True)
    fat = os.path.join(work, "system.img")
    subprocess.run(["cp", medium, fat], check=True)
    isa_var = {"riscv64": "RISCV64", "aarch64": "AARCH64", "x86_64": "X86_64"}[isa]
    bind = ["make", "-C", repo, "topo-volume", "TOPO_IMAGE=" + fat, "TOPO_ISA=" + isa, "TOPO_KCONFIG_%s=%s" % (isa_var, cfg),
            "TOPO_SELECT=" + selection.split("=", 1)[1]]
    with open(log + ".topo.make", "wb") as out:
        if subprocess.run(bind, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT).returncode:
            return "make topo-volume failed; log kept: %s.topo.make" % log
    tom = os.path.join(work, "CAPS.TOM")
    sig = os.path.join(work, "CAPS.SIG")
    if subprocess.run(["mcopy", "-n", "-o", "-i", fat, "::CAPS.TOM", tom]).returncode:
        return "the volume holds no CAPS.TOM after make topo-volume"
    # The signature binds CAPS.TOM to its SCHED.TOM, read beside it.
    if subprocess.run(["mcopy", "-n", "-o", "-i", fat, "::SCHED.TOM", os.path.join(work, "SCHED.TOM")]).returncode:
        return "the volume holds no SCHED.TOM after make topo-volume"
    with open(tom, "a") as f:
        f.write(rows)
    kconfig = os.path.join(env["AZOS_OUT"], "build", "topo", "vol-%s.kconfig" % isa)
    sign = ["python3", os.path.join(repo, "tools/sign/gen_config_sig.py"), tom, "--kconfig", kconfig,
            "--priv", os.path.join(repo, "tools/keys/test_priv.bin"), "--out", sig]
    if subprocess.run(sign, stdout=subprocess.DEVNULL).returncode:
        return "the topology with the scenario's rows could not be signed"
    for name in (tom, sig):
        if subprocess.run(["mcopy", "-o", "-i", fat, name, "::" + os.path.basename(name)]).returncode:
            return "%s could not be put back on the volume" % os.path.basename(name)
    if "[volume." not in rows:
        subprocess.run(["cp", fat, volume], check=True)
        return None
    vol, empty = os.path.join(work, "swap.azvol"), os.path.join(work, "empty")
    os.makedirs(empty, exist_ok=True)
    make_vol = ["python3", os.path.join(repo, "tools/image/mkazvol.py"), "create", vol, "--size", "%dM" % SWAP_VOLUME_MIB, "--root", empty]
    disk = ["python3", os.path.join(repo, "tools/image/make_parted_disk.py"), "--gpt", "--packages", SWAP_VOLUME_GUID, vol, fat, volume]
    for step in (make_vol, disk):
        if subprocess.run(step, stdout=subprocess.DEVNULL).returncode:
            return "%s failed" % os.path.basename(step[1])
    return None


def compacted(console):
    """Did a pass of the compactor move pages and leave a whole block free, with the program's pages intact?"""
    if not has(lines_of(console), "[MEMPRESS] compaction PASS"):
        return False
    m = re.search(r"\[RECLAIM\] compaction cleared (\d+) block\(s\), (\d+) page\(s\) moved", console)
    return bool(m and int(m[1]) and int(m[2]))


def boot(repo, env, selection, cmdline, accel, log, limit, ended=PROGRAM_ENDED, keep=False, ram_mib=None, shell_probe=False):
    """Return the console and any boot refusal that stopped polling. `keep` reuses the guest's volume."""
    # `qemu` builds first: the same selection, or it boots another kernel.
    args = ["make", "-C", repo, "qemu", selection, "QEMU_ACCEL=%s" % accel] + (["QEMU_KEEP_VOLUME=1"] if keep else [])
    if cmdline:
        args.append("QEMU_CMDLINE=%s" % cmdline)
    if ram_mib is not None:
        args.append(f"QEMU_RAM={ram_mib}M")
    with open(log, "wb") as out:
        p = subprocess.Popen(args, env=env, stdin=subprocess.PIPE if shell_probe else subprocess.DEVNULL,
                             stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
    marker = os.path.join(os.environ.get("GATE_PGROUP_DIR", ""), str(p.pid)) if os.environ.get("GATE_PGROUP_DIR") else None
    if marker:
        open(marker, "w").close()
    end = time.monotonic() + limit
    refusal = None
    sent = False
    try:
        while time.monotonic() < end and p.poll() is None:
            with open(log, "rb") as f:
                text = f.read().decode("utf-8", "replace")
            denied = BOOT_REFUSED.search(text)
            if denied:
                refusal = denied[0]
                break
            if shell_probe:
                if BOOT_FAILURE.search(text):
                    break
                if not sent and ended.search(text) and "azos$ " in text:
                    try:
                        p.stdin.write(("echo " + SHELL_REPLY + "\r").encode())
                        p.stdin.flush()
                    except BrokenPipeError:
                        break
                    sent = True
                if not sent or SHELL_REPLY not in (line.strip() for line in lines_of(text)):
                    time.sleep(0.5)
                    continue
            if ended.search(text):
                # The console task prints the ring every 50 ms: its last records.
                time.sleep(1)
                break
            time.sleep(0.5)
    finally:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        p.wait()
        if p.stdin is not None:
            p.stdin.close()
        if marker:
            os.unlink(marker)
    with open(log, "rb") as f:
        return f.read().decode("utf-8", "replace"), refusal


def run(isa, scenario, needs=None):
    ram_canary = scenario == "ram-floor-canary"
    if ram_canary and isa != "x86_64":
        print("The RAM-floor canary requires x86_64")
        return 2
    select, cmdline, want_red = SCENARIOS[scenario]
    repo = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))
    out_root = os.environ["AZOS_OUT"]
    logs = os.environ.get("CI_LOG_DIR") or os.path.join(out_root, "build")
    os.makedirs(os.path.join(out_root, "build"), exist_ok=True)
    os.makedirs(logs, exist_ok=True)
    cfg = os.path.join(out_root, "build", "reclaim-%s.config" % isa)
    log = os.path.join(logs, "reclaim-%s-%s.log" % (isa, scenario))
    env = dict(os.environ, AZOS_OUT=out_root, KCONFIG_CONFIG=cfg)
    defconfig = "generic-sbc-%s-dev+qemu+reclaim" % isa
    sel = {"riscv64": "RISCV64_SELECT", "aarch64": "AARCH64_SELECT", "x86_64": "X86_64_SELECT"}[isa]
    selection = "%s=%s" % (sel, select)
    last_resort = scenario.startswith("last-resort")

    def build(*goal):
        with open(log + ".make", "ab") as out:
            r = subprocess.run(["make", "-C", repo, *goal], env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT)
        if r.returncode:
            print("make %s failed; log kept: %s.make" % (goal[0], log))
        return r.returncode == 0

    with open(log + ".make", "w"):
        pass
    if not build("defconfig-" + defconfig):
        return 1
    if last_resort:
        with open(cfg, "r+") as f:
            config = f.read()
            config = re.sub(r"^CONFIG_TOPOLOGY_SOURCE_.*\n", "", config, flags=re.M)
            for symbol in ("USERSPACE_PRESSD", "PRESSURE_FREEZE_TEST", "TOPOLOGY_SOURCE_SIGNED_OR_BUILTIN"):
                config = re.sub(rf"^(?:CONFIG_{symbol}=.*|# CONFIG_{symbol} is not set)\n", "", config, flags=re.M)
                config += "CONFIG_%s=y\n" % symbol
            f.seek(0)
            f.write(config)
            f.truncate()
        if not build("olddefconfig"):
            return 1
        with open(cfg) as f:
            required = {"CONFIG_PRESSURE_FREEZE_TEST=y", "CONFIG_CONSOLE_PROGRAM_SH=y",
                        "CONFIG_TOPOLOGY_SOURCE_SIGNED_OR_BUILTIN=y", "CONFIG_CANARY_RUNTIME=y"}
            if not required.issubset(f.read().splitlines()):
                print("the reclaim cell lost the freeze, shell, signed topology or runtime canaries")
                return 1
    if not build("build", selection):
        return 1
    with open(cfg) as f:
        config = f.read()
    if needs and needs not in config.splitlines():
        print("the reclaim cell does not hold %s" % needs)
        return 1
    ram = int(re.search(r"^CONFIG_RAM_SIZE=(\d+)$", config, re.M).group(1))
    floor = None
    if ram_canary:
        value = re.search(r"^CONFIG_BOOT_MIN_RAM_MIB=([1-9]\d*)$", config, re.M)
        if not value:
            print("The RAM-floor canary requires a positive BOOT_MIN_RAM_MIB")
            return 1
        floor = int(value[1])
    accel = "tcg"
    if isa == "aarch64" and subprocess.run([os.path.join(repo, "tools/dev/qemu_hvf.sh")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
        accel = "hvf"
    topo = scenario.replace("-canary", "") in TOPOLOGY_ROWS
    if topo:
        why = topology_volume(repo, env, selection, isa, cfg, scenario, log)
        subprocess.run(["rm", "-rf", log + ".topo"])
        if why:
            print("%s; log kept: %s" % (why, log))
            return 1
    ended = LAST_RESORT_ENDED if last_resort else PROGRAM_ENDED
    console, refusal = boot(repo, env, selection, cmdline, accel, log,
                            int(os.environ.get("RECLAIM_ROW_LIMIT", "900" if accel != "tcg" or isa != "x86_64" else "1800")),
                            ended, topo, ram_mib=floor, shell_probe=last_resort)
    if ram_canary:
        match = RAM_BELOW_MIN.fullmatch(refusal or "")
        if match and int(match[1]) < int(match[2]) == floor:
            print(f"ok: stopped on {refusal}")
            return 0
        print(f"Expected a prompt BOOT_MIN_RAM_MIB refusal; log kept: {log}")
        return 1
    denied = BOOT_REFUSED.search(console)
    if denied:
        print(f"{denied[0]}; log kept: {log}")
        return 1
    if last_resort:
        why = judge_last_resort(console, canary=bool(want_red))
        if why:
            print("%s; log kept: %s" % (why, log))
            return 1
        print("ok: " + ("canary left MEMPRESS alive" if want_red else "kernel ended only the listed Domain"))
        return 0
    if scenario.startswith(("pinned-", "kill-order")):
        which = scenario.replace("-canary", "")
        why = judge_kill_order(console) if which == "kill-order" else judge_pinned(which, console)
        if (why is None) == (not want_red):
            print("ok: %s" % (why or "refused, and the pages intact"))
            return 0
        print("%s; log kept: %s" % (why or "a canary that should have gone red did not", log))
        return 1
    volume = os.path.join(out_root, "build", "qemu-%s.img" % isa)
    swap_out = log + ".swap"
    got = subprocess.run(["mcopy", "-n", "-i", volume, "::SWAP.AZS", swap_out], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    data = None
    if got.returncode == 0:
        with open(swap_out, "rb") as f:
            data = f.read()
        os.unlink(swap_out)
    red = judge(console, ram, data)
    if scenario.startswith("swap-volume"):
        # The extents are inside the azvol volume, among its own blocks: there is no file of segments to measure.
        red.pop("at-rest", None)
    if scenario.startswith("compact") and not compacted(console):
        red["compacted"] = "no block cleared, or the pages scattered over the blocks did not read back"
    missing = [c for c in want_red if c not in red]
    extra = [c for c in red if c not in want_red and not (want_red and c in ("limit", "purge", "pressure", "contents", "verdicts", "swap-out", "past-ram"))]
    for c in sorted(red):
        print("%s: %s" % (c, red[c]))
    if missing or extra:
        print("expected red: %s; missing: %s; unexpected: %s; log kept: %s" % (list(want_red), missing, extra, log))
        return 1
    print("ok: pages=%s swap-outs=%d" % (number(lines_of(console), "past RAM PASS", "pages"),
                                         sum(1 for r, v, *_ in decisions(lines_of(console)) if r == "swap-out" and v == "admit")))
    return 0


GOOD = """[SWAP] file /fat/SWAP.AZS: 8 segment slots to start
[MEMPRESS] start free=100 target=200 chunk=8 page=4096
[MEMPRESS] purge control PASS
[MEMPRESS] event level=1 told=1
[DECISION] mem-pressure admit subject=5 n=1,10,1
[DECISION] purge admit subject=5 n=2,4096,0
[DECISION] compress admit subject=5 n=9,36864,1000
[DECISION] compress refuse subject=5 n=0,0,0
[DECISION] swap-out admit subject=0 n=1,65360,65360
[MEMPRESS] filled pages=70000 target=70000 refused=0 untold=0
[MEMPRESS] past RAM PASS pages=70000 free_at_start=100
[MEMPRESS] contents PASS pages=70000 free_now=9
[MEMPRESS] purge PASS rc=219 waited_ms=0
[MEMPRESS] pressure told at the limit told=4
[MEMPRESS] limit PASS refused=4
"""


def self_test():
    rnd = bytearray()
    x = 88172645463325252
    while len(rnd) < SEGMENT:
        x ^= (x << 13) & (2**64 - 1)
        x ^= x >> 7
        x ^= (x << 17) & (2**64 - 1)
        rnd += x.to_bytes(8, "little")
    rnd = bytes(rnd[:SEGMENT])
    fails = []

    def expect(name, red, console, swap=rnd, ram=128):
        got = set(judge(console, ram, swap))
        if got != set(red):
            fails.append("%s: red %s, expected %s" % (name, sorted(got), sorted(red)))

    expect("a good boot", [], GOOD)
    expect("a tiny fill", ["past-ram"], GOOD, ram=1024)
    expect("a client left waiting", ["past-ram"], GOOD.replace("untold=0", "untold=3"))
    expect("a wrong page", ["contents"], GOOD.replace("contents PASS", "contents FAIL"))
    expect("no refuse verdict", ["verdicts"], GOOD.replace("compress refuse", "compress admit"))
    expect("no swap", ["swap-out"], GOOD.replace("swap-out admit", "swap-out refuse"))
    expect("no purge of the program's", ["purge"], GOOD.replace("purge admit subject=5", "purge admit subject=0"))
    expect("no events", ["pressure"], GOOD.replace("pressure told at the limit", "x"))
    expect("a kill at the limit", ["limit"], GOOD.replace("[MEMPRESS] limit PASS refused=4\n", "") + "[PAGE FAULT] Killing user task\n")
    expect("a kill before the limit", ["limit"], GOOD.replace("[MEMPRESS] pressure told", "[PAGE FAULT] Killing user task\n[MEMPRESS] pressure told"))
    expect("its own limit ends it", ["limit"], GOOD + "[PAGE FAULT] OVER ITS LIMIT at 0x1000: no room\n")
    expect("no limit", ["limit"], GOOD.replace("limit PASS", "x"))
    if judge_kill_order(GOOD + "[PAGE FAULT] Killing user task\n"):
        fails.append("a kill after the pressure did not pass")
    if not judge_kill_order("[PAGE FAULT] Killing user task\n" + GOOD):
        fails.append("a kill before the pressure passed")
    if judge_kill_order(GOOD + "[RECLAIM] OUT OF MEMORY: ended tid 9 (1 tasks), 70 pages past its base of 9; largest holder tid 9 with 99 pages\n"):
        fails.append("the Domain ended for the machine's memory is no kill")
    if not judge_kill_order(GOOD):
        fails.append("no kill passed")
    expect("no file", ["at-rest"], GOOD, None)
    expect("plain tail", ["at-rest"], GOOD, rnd[:-64] + bytes(64))
    expect("low entropy", ["at-rest"], GOOD, bytes(range(1, 129)) * 512)
    expect("segments and nothing on the medium", ["at-rest"], GOOD, bytes(SEGMENT))
    expect("every segment is looked at", ["at-rest"], GOOD, rnd + rnd[:-64] + bytes(64))
    expect("zero slots are not segments", [], GOOD, rnd + bytes(SEGMENT))
    kept, moved = "[MEMPRESS] compaction PASS held=9\n", "[RECLAIM] compaction cleared 1 block(s), 9 page(s) moved\n"
    if not compacted(moved + kept) or compacted(moved.replace("cleared 1", "cleared 0") + kept) or compacted(moved) or compacted(kept) or compacted(GOOD):
        fails.append("the compaction line is not read")
    on_volume = GOOD.replace("[SWAP] file /fat/SWAP.AZS: 8 segment slots to start", "[SWAP] volume swapvol: 192 segment slots in fixed extents, encrypted")
    expect("swap on a volume", [], on_volume)
    expect("a volume with no slots", ["attach"], on_volume.replace("192 segment", "0 segment"))
    pressure = ("[TOPO] source: signed /fat/CAPS.TOM\n" + PRESSD_PARKED + "\n"
                + "[MEMPRESS] event level=2 told=4\n" + PRESSURE_HELD + "\n")
    ended = "[RECLAIM] pressure service silent for 2000 ms while its list stayed critical: ended MEMPRESS.ELF (1 tasks, stall 900 per mille)\n"
    rec = "[DECISION] last-resort deny subject=7 n=900,0,1\n"
    reply = SHELL_REPLY + "\n"
    normal = pressure + ended + rec + reply
    canary = pressure + PRESSURE_SURVIVED + "\n" + reply
    if judge_last_resort(normal) or judge_last_resort(canary, canary=True):
        fails.append("the two valid pressure outcomes did not pass")
    for marker in (PRESSD_PARKED, "level=2", PRESSURE_HELD, ended, rec, reply, "source: signed"):
        if not judge_last_resort(normal.replace(marker, "")):
            fails.append("accepted a boot missing " + marker.strip())
    if not judge_last_resort(normal.replace("MEMPRESS.ELF", "COMPMGR.ELF")):
        fails.append("accepted a kill off the pressure list")
    if not judge_last_resort(normal + ended):
        fails.append("accepted a second kill")
    if not judge_last_resort(normal + "[compmgr] exit PRESSD.ELF tid=9 code=1 attempt=1\n"):
        fails.append("accepted a dead pressure service")
    if not judge_last_resort(normal, canary=True) or not judge_last_resort(pressure + reply, canary=True):
        fails.append("accepted a canary without a surviving victim")
    if not judge_last_resort(normal.replace(reply, "azos$ echo " + reply)):
        fails.append("accepted the shell's input echo")
    pin = "[MEMPRESS] contents of the partial fill PASS pages=9\n"
    if judge_pinned("pinned-storm", pin + "[DECISION] compress refuse subject=5 n=0,0,0\n"):
        fails.append("a refused storm did not pass")
    if not judge_pinned("pinned-storm", pin + "[DECISION] compress admit subject=5 n=9,9,9\n[DECISION] compress refuse subject=5 n=0,0,0\n"):
        fails.append("a compressed pinned page passed")
    if judge_pinned("pinned-swap", pin + "[DECISION] compress admit subject=5 n=9,9,9\n[DECISION] swap-out refuse subject=0 n=0,0,0\n"):
        fails.append("a refused swap-out did not pass")
    if not judge_pinned("pinned-swap", pin + "[DECISION] compress admit subject=5 n=9,9,9\n[DECISION] swap-out admit subject=0 n=1,9,9\n"):
        fails.append("a swapped pinned page passed")
    if not judge_pinned("pinned-swap", "[DECISION] compress admit subject=5 n=9,9,9\n[DECISION] swap-out refuse subject=0 n=0,0,0\n"):
        fails.append("a program that did not finish passed")
    for f in fails:
        print("FAIL: " + f)
    print("reclaim_row self-test: %s" % ("FAILED" if fails else "ok"))
    return 1 if fails else 0


def main():
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    if len(sys.argv) not in (3, 4) or sys.argv[1] not in ("riscv64", "aarch64", "x86_64") or sys.argv[2] not in SCENARIOS:
        print(__doc__)
        return 2
    return run(*sys.argv[1:])


if __name__ == "__main__":
    sys.exit(main())
