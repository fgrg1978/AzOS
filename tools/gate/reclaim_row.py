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
    # The pressure service of the topology never starts (its image is deferred to a package), so the kernel ends the
    # listed Domain itself once it stays critical past the deadline, and nothing else.
    "last-resort": ("", "", ()),
    "last-resort-canary": ("", "canary=last-resort-skip", ("last-resort",)),
}

SWAP_VOLUME_GUID = "7c1e6a52-0d1b-4e55-9b0f-3a4c8d2e6f90"
SWAP_VOLUME_MIB = 32
# Rows appended to the volume's signed topology, by scenario.
TOPOLOGY_ROWS = {
    "swap-volume": '\n[volume.swapvol]\npartition = "gpt:%s"\nmount = "/swap"\n\n[swap.swap1]\nvolume = "swapvol"\n' % SWAP_VOLUME_GUID,
    "last-resort": (
        '\n[task.PRESSD.ELF]\nclass = "soft_rt"\npriority = 10\nperiod_us = 100000\nruntime_us = 2000\nmem_pages = 64\n'
        'mem = "locked"\ninstall = "deferred"\ncaps = [\n    { kind = "domain", target = "victim.MEMPRESS.ELF", perm = "rw" },\n]\n'
        '\n[pressure_service]\ntask = "PRESSD.ELF"\ntrim_wait_ms = 500\nterminates = ["MEMPRESS.ELF"]\n'
    ),
}

SEGMENT = 16 * 4096
PROGRAM_ENDED = re.compile(r"\[compmgr\] exit MEMPRESS\.ELF")
LAST_RESORT = re.compile(r"\[RECLAIM\] pressure service silent for \d+ ms while its list stayed critical: ended (\S+) \((\d+) tasks")
LAST_RESORT_ENDED = re.compile(LAST_RESORT.pattern + r"|" + PROGRAM_ENDED.pattern)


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


def told(console):
    """Did the program hear its pressure: the boot got as far as the last resort's rule."""
    return any(line.startswith("[MEMPRESS] event level=") for line in lines_of(console))


def judge_last_resort(console):
    """Why the kernel's last resort did not end the listed Domain, and it alone, or None."""
    ls = lines_of(console)
    if not told(console):
        return "the program was never told its pressure: the boot did not get as far as the rule"
    ended = [m.group(1) for m in (LAST_RESORT.search(line) for line in ls) if m]
    if not ended:
        return "no `[RECLAIM] pressure service silent ... ended` line"
    if any(name != "MEMPRESS.ELF" for name in ended):
        return "the last resort ended a Domain off the list: %s" % ", ".join(ended)
    if not any(r == "last-resort" for r, *_ in decisions(ls)):
        return "no `last-resort` decision record"
    if has(ls, "[RECLAIM] OUT OF MEMORY"):
        return "a Domain was ended for the machine's memory as well: %s" % next(line for line in ls if "[RECLAIM] OUT OF MEMORY" in line)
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


def boot(repo, env, selection, cmdline, accel, log, limit, ended=PROGRAM_ENDED, keep=False):
    """`make qemu` until the console says `ended`, in a process group of its own. Its console. `keep`: boot the volume
    already at QEMU_VOLUME instead of a fresh copy of the built one."""
    # `qemu` builds first: the same selection, or it boots another kernel.
    args = ["make", "-C", repo, "qemu", selection, "QEMU_ACCEL=%s" % accel] + (["QEMU_KEEP_VOLUME=1"] if keep else [])
    if cmdline:
        args.append("QEMU_CMDLINE=%s" % cmdline)
    with open(log, "wb") as out:
        p = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
    marker = os.path.join(os.environ.get("GATE_PGROUP_DIR", ""), str(p.pid)) if os.environ.get("GATE_PGROUP_DIR") else None
    if marker:
        open(marker, "w").close()
    end = time.monotonic() + limit
    try:
        while time.monotonic() < end and p.poll() is None:
            with open(log, "rb") as f:
                text = f.read().decode("utf-8", "replace")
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
        if marker:
            os.unlink(marker)
    with open(log, "rb") as f:
        return f.read().decode("utf-8", "replace")


def run(isa, scenario):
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
    for goal in (["defconfig-" + defconfig], ["build", selection]):
        with open(log + ".make", "wb") as out:
            r = subprocess.run(["make", "-C", repo] + goal, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT)
        if r.returncode:
            print("make %s failed; log kept: %s.make" % (goal[0], log))
            return 1
    with open(cfg) as f:
        ram = int(re.search(r"^CONFIG_RAM_SIZE=(\d+)$", f.read(), re.M).group(1))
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
    ended = LAST_RESORT_ENDED if scenario.startswith("last-resort") else PROGRAM_ENDED
    console = boot(repo, env, selection, cmdline, accel, log, int(os.environ.get("RECLAIM_ROW_LIMIT", "900" if accel != "tcg" or isa != "x86_64" else "1800")),
                   ended, topo)
    if scenario.startswith("last-resort"):
        why = judge_last_resort(console)
        if want_red and not told(console):
            print("%s; log kept: %s" % (why, log))
            return 1
        if (why is None) == (not want_red):
            print("ok: %s" % (why or "the listed Domain ended by the kernel, and no other"))
            return 0
        print("%s; log kept: %s" % (why or "a canary that should have gone red did not", log))
        return 1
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
    ended = "[RECLAIM] pressure service silent for 3000 ms while its list stayed critical: ended MEMPRESS.ELF (1 tasks, stall 900 per mille)\n"
    rec = "[DECISION] last-resort deny subject=7 n=900,0,1\n"
    if judge_last_resort(GOOD + ended + rec):
        fails.append("the listed Domain ended by the last resort did not pass")
    if not judge_last_resort(GOOD + rec):
        fails.append("no end line passed")
    if not judge_last_resort(GOOD + ended):
        fails.append("no last-resort record passed")
    if not judge_last_resort(GOOD + ended.replace("MEMPRESS.ELF", "COMPMGR.ELF") + rec):
        fails.append("a Domain off the list ended passed")
    if not judge_last_resort(ended + rec):
        fails.append("a boot that never told the program passed")
    if not judge_last_resort(GOOD + ended + rec + "[RECLAIM] OUT OF MEMORY: ended tid 9 (1 tasks)\n"):
        fails.append("a second end for the machine's memory passed")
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
    if len(sys.argv) != 3 or sys.argv[1] not in ("riscv64", "aarch64", "x86_64") or sys.argv[2] not in SCENARIOS:
        print(__doc__)
        return 2
    return run(sys.argv[1], sys.argv[2])


if __name__ == "__main__":
    sys.exit(main())
