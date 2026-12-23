# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""azos_core.py: the kernel structures of a stopped AzOS, read as bytes.

The debugger front ends (azos.py for gdb, azos_lldb.py for lldb) give a
`Target`: `read(addr, n)`, `static(path)` and `layout(name, needs)`. Every
command here is a function from a Target to lines of text, so the parsing runs
the same under both debuggers and in the host test (test_azos.py) over a
captured image.

Nothing here calls into the kernel or writes to it: tables are walked from
their symbols, member offsets come from the kernel's DWARF (`stall_attach`'s
`Elf` and `struct_layouts`, the one reader of both), never from numbers in
this file. What the kernel does not expose by symbol is said, not guessed:

* the Kconfig is not embedded in the image (`az-config` reads the file the
  build was made with);
* the capability handle of a slot is its index here; the slot's warrant
  (parent, expiry, caveats) and badge words are not decoded.
"""
import glob
import os
import struct
import types

STATE_MASK = 7
STATES = {0: "Ready", 1: "Running", 2: "Blocked", 3: "Zombie", 4: "Invalid"}
WAITS = {0: "None", 1: "Ring", 2: "Timer", 3: "Port", 4: "WaitQueue", 5: "FastIpcServer", 6: "FastIpcClient"}
CLASSES = {0: "SafetyCritical", 1: "HardRT", 2: "SoftRT", 3: "BestEffort", 4: "Idle", 5: "Interactive"}
KINDS = {0: "Null", 1: "Endpoint", 2: "MemObj", 3: "Queue", 4: "Port", 5: "Domain", 6: "Node", 7: "Device", 8: "Log", 9: "Thread"}
PERMS = ((0x01, "READ"), (0x02, "WRITE"), (0x04, "EXEC"), (0x08, "DUP"), (0x10, "TRANSFER"), (0x20, "MAP"))
LEVELS = {3: "err", 4: "warn", 6: "info", 7: "debug"}
WEAK = 1 << 15
EXPIRES = 1 << 14
NO_CPU = (1 << 64) - 1
SOURCE_KLOG = 1
REC_MAGIC = b"REC1"
REC_MAJOR = 2
REC_HDR = 192
REC_RING_HDR = 64
REC_TABLE = 64
FLAG_PARTIAL = 1
FLAG_TRUNC = 2

SYM_TASKS = "azos_sched::scheduler::TASKS"
SYM_TASK_VALID = "azos_sched::scheduler::TASK_VALID"
SYM_PER_CPU = "azos_sched::scheduler::PER_CPU"
SYM_ONLINE = "azos_sched::smp::NUM_ONLINE_CPUS"
SYM_CAP_TABLES = "azos_caps::cap_store::CAP_TABLES"
SYM_REC_CURRENT = "azos_records::CURRENT"
SYM_REC_EARLY = "azos_records::EARLY"

TASK_NEEDS = ("tid", "state_word", "priority", "base_priority", "cpu_affinity", "name", "domain", "sched_class_raw", "wait_reason")


class AzError(Exception):
    """A structure the target cannot give: the message says which and why."""


def u(b, off, size):
    return int.from_bytes(b[off:off + size], "little")


class Target:
    """What a command needs of the debugger. `static` returns (address, size) as the running image has it
    (slide applied) or None; `layout` returns {"size", "members": {name: offset}} or None."""

    def __init__(self, read, static, layout):
        self._read, self._static, self._layout = read, static, layout
        self._cache = {}

    def read(self, addr, n):
        try:
            data = self._read(addr, n)
        except Exception as e:
            raise AzError("cannot read %d bytes at %#x: %s" % (n, addr, e))
        if data is None or len(data) != n:
            raise AzError("cannot read %d bytes at %#x" % (n, addr))
        return bytes(data)

    def static(self, path):
        s = self._static(path)
        if s is None:
            raise AzError("no symbol %s in the kernel image (built without it, or renamed)" % path)
        return s

    def maybe_static(self, path):
        return self._static(path)

    def layout(self, name, needs):
        key = (name, needs)
        if key not in self._cache:
            lay = self._layout(name, needs)
            if lay is None:
                raise AzError("no DWARF layout of %s with %s (the kernel was built without debug info?)" % (name, ", ".join(needs)))
            self._cache[key] = lay
        return self._cache[key]


def cstr(b):
    return b.split(b"\0")[0].decode("ascii", "replace")


# ---- tasks ------------------------------------------------------------------------------------

def task_slots(t):
    """[(slot index, pointer)] of the occupied slots of TASKS, gated by TASK_VALID, and the Task layout."""
    taddr, tsize = t.static(SYM_TASKS)
    vaddr, vsize = t.static(SYM_TASK_VALID)
    n = min(tsize // 8, vsize)
    ptrs = t.read(taddr, n * 8)
    valid = t.read(vaddr, n)
    out = [(i, u(ptrs, i * 8, 8)) for i in range(n) if valid[i] and u(ptrs, i * 8, 8)]
    return out, t.layout("Task", TASK_NEEDS)


def decode_task(raw, lay):
    m = lay["members"]
    wait = m["wait_reason"]
    word = u(raw, m["state_word"], 4)
    aff = int.from_bytes(raw[m["cpu_affinity"]:m["cpu_affinity"] + 1], "little", signed=True)
    return {
        "tid": u(raw, m["tid"], 4), "name": cstr(raw[m["name"]:m["name"] + 32]), "state": word & STATE_MASK,
        "stamp": bool(word & 8), "prio": u(raw, m["priority"], 4), "base": u(raw, m["base_priority"], 4),
        "aff": aff, "domain": u(raw, m["domain"], 4), "cls": raw[m["sched_class_raw"]],
        "wait": u(raw, wait, 4), "wait_val": u(raw, wait + 8, 8),
    }


def running_on(t):
    """{slot index: cpu} from PER_CPU.current_idx, for the CPUs online (all of them when NUM_ONLINE_CPUS is absent)."""
    paddr, psize = t.static(SYM_PER_CPU)
    lay = t.layout("PerCpuSched", ("current_idx",))
    n = psize // lay["size"]
    online = t.maybe_static(SYM_ONLINE)
    if online:
        n = min(n, max(1, u(t.read(online[0], 8), 0, 8)))
    raw = t.read(paddr, n * lay["size"])
    off = lay["members"]["current_idx"]
    cur = {}
    for cpu in range(n):
        idx = u(raw, cpu * lay["size"] + off, 8)
        cur[cpu] = None if idx == NO_CPU else idx
    return cur


def az_tasks(t):
    slots, lay = task_slots(t)
    cur = running_on(t)
    on = {idx: cpu for cpu, idx in cur.items() if idx is not None}
    lines = ["%4s %6s %-24s %-9s %5s %5s %-14s %-4s %-6s %s" % ("SLOT", "TID", "NAME", "STATE", "PRIO", "BASE", "CLASS", "CPU", "AFF", "WAITING ON")]
    for idx, ptr in slots:
        d = decode_task(t.read(ptr, lay["size"]), lay)
        state = STATES.get(d["state"], "state?%d" % d["state"]) + ("+wake" if d["stamp"] else "")
        wait = ""
        if d["state"] == 2:
            wait = "%s(%#x)" % (WAITS.get(d["wait"], "tag?%d" % d["wait"]), d["wait_val"])
        lines.append("%4d %6d %-24s %-9s %5d %5d %-14s %-4s %-6s %s" % (
            idx, d["tid"], d["name"], state, d["prio"], d["base"], CLASSES.get(d["cls"], str(d["cls"])),
            ("cpu%d" % on[idx]) if idx in on else "-", "any" if d["aff"] < 0 else "cpu%d" % d["aff"], wait))
    if not slots:
        lines.append("no valid task: the kernel has not created its tasks yet, or the symbols are not slid (azos-slide 0x<base>)")
    lines.append("%d tasks. CPU: the hart whose current_idx names the slot; a task that is not running has no last-CPU field, only its affinity." % len(slots))
    return lines


def az_cpus(t):
    slots, lay = task_slots(t)
    by_slot = {i: p for i, p in slots}
    lines = []
    for cpu, idx in running_on(t).items():
        if idx is None:
            lines.append("cpu%-2d no current task" % cpu)
        elif idx in by_slot:
            d = decode_task(t.read(by_slot[idx], lay["size"]), lay)
            lines.append("cpu%-2d slot %-3d tid %-5d %-24s %s" % (cpu, idx, d["tid"], d["name"], STATES.get(d["state"], "?")))
        else:
            lines.append("cpu%-2d slot %-3d (not a valid task slot)" % (cpu, idx))
    return lines


# ---- capabilities -----------------------------------------------------------------------------

def decode_cap_word(w):
    ty = w & 0xFF
    kind, cls = ty & 0xF, ty >> 4
    perms = [n for bit, n in PERMS if (w >> 8) & bit]
    return {"ty": ty, "kind": KINDS.get(kind, "kind?%d" % kind), "class": cls, "perms": perms,
            "gen": (w >> 16) & 0xFFFF, "resource": w >> 32, "weak": bool(w & WEAK), "expires": bool(w & EXPIRES)}


def az_caps(t, tid):
    slots, lay = task_slots(t)
    found = None
    for idx, ptr in slots:
        d = decode_task(t.read(ptr, lay["size"]), lay)
        if d["tid"] == tid:
            found = (idx, d)
            break
    if found is None:
        raise AzError("no task with tid %d (az-tasks lists them)" % tid)
    idx, d = found
    key = d["domain"]
    if key == 0:
        raise AzError("tid %d has left its domain: no capability table" % tid)
    table = key & 0xFFFF
    caddr, csize = t.static(SYM_CAP_TABLES)
    if table >= csize // 8:
        raise AzError("domain key %#x names table %d, past the %d tables" % (key, table, csize // 8))
    cell = u(t.read(caddr + table * 8, 8), 0, 8)
    if cell == 0:
        raise AzError("table %d was never made" % table)
    cell_lay = t.layout("TableCell", ("table",))
    tab_lay = t.layout("CapTable", ("slots", "used", "owner"))
    base = cell + cell_lay["members"]["table"]
    used = u(t.read(base + tab_lay["members"]["used"], 2), 0, 2)
    owner = u(t.read(base + tab_lay["members"]["owner"], 4), 0, 4)
    raw = t.read(base + tab_lay["members"]["slots"], used * 8) if used else b""
    out = []
    for i in range(used):
        w = u(raw, i * 8, 8)
        if not w & 0xFF:
            continue
        c = decode_cap_word(w)
        flags = (" weak" if c["weak"] else "") + (" expires" if c["expires"] else "")
        out.append("  slot %-3d %-9s class %d  resource %#-10x gen %-5d %s%s" % (
            i, c["kind"], c["class"], c["resource"], c["gen"], "|".join(c["perms"]) or "none", flags))
    lines = ["tid %d (%s): domain key %#x, table %d at %#x, %d capabilities in the %d slots below `used`" % (
        tid, d["name"], key, table, base, len(out), used)]
    if owner != key:
        lines.append("  warning: the table's owner key is %#x, not %#x: the slot was reused, what follows is the new owner's" % (owner, key))
    return lines + out


# ---- the record rings (kernel log) --------------------------------------------------------------

def parse_region(read, base):
    """The record region at `base`: (ts_hz, [ring dict]) from its header's ring table."""
    hdr = read(base, REC_HDR)
    if hdr[:4] != REC_MAGIC:
        raise AzError("no record region at %#x (magic %r)" % (base, bytes(hdr[:4])))
    if u(hdr, 4, 2) != REC_MAJOR:
        raise AzError("record region of major %d, this reader knows %d" % (u(hdr, 4, 2), REC_MAJOR))
    count = u(hdr, 8, 4)
    rings = []
    for i in range(min(count, 8)):
        off, slot, entries, source, fmt = struct.unpack_from("<IIIBB", hdr, REC_TABLE + 16 * i)
        rings.append({"base": base + off, "slot": slot, "entries": entries, "source": source, "format": fmt})
    return u(hdr, 16, 8), rings


def read_ring(read, ring):
    """(head, oldest, lapped, [record]) of a ring: a slot counts when its stamp says record `c` is whole."""
    h = read(ring["base"], 24)
    head, first, lapped = u(h, 0, 8), u(h, 8, 8), u(h, 16, 8)
    oldest = max(max(head - ring["entries"], 0), first)
    recs = []
    for c in range(oldest, head):
        at = ring["base"] + REC_RING_HDR + (c & (ring["entries"] - 1)) * ring["slot"]
        s = read(at, ring["slot"])
        if u(s, 0, 8) != 2 * c + 2 or u(s, 8, 8) != c:
            continue
        _clock, flags, kind, length, cpu = struct.unpack_from("<BBHHH", s, 24)
        recs.append({"seq": c, "ts": u(s, 16, 8), "kind": kind, "len": length, "cpu": cpu, "flags": flags, "payload": bytes(s[32:])})
    return head, oldest, lapped, recs


def klog_text(rec):
    p, n = rec["payload"], rec["len"]
    mlen = p[0]
    module = p[1:1 + mlen].decode("ascii", "replace")
    return module, p[32:n].decode("utf-8", "replace")


def format_klog(recs, ts_hz):
    """Console-style lines; a record flagged partial continues on the next one's line."""
    lines, cur = [], ""
    for r in recs:
        module, msg = klog_text(r)
        if not cur:
            ts = "%d.%06d" % divmod(r["ts"] * 1000000 // ts_hz, 1000000) if ts_hz else "t%d" % r["ts"]
            cur = "[%12s] cpu%-2d %-5s %s: " % (ts, r["cpu"], LEVELS.get(r["kind"], str(r["kind"])), module)
        cur += msg
        if r["flags"] & FLAG_TRUNC:
            cur += " [truncated]"
        if not r["flags"] & FLAG_PARTIAL:
            lines.append(cur)
            cur = ""
    if cur:
        lines.append(cur)
    return lines


def record_region(t):
    cur = u(t.read(t.static(SYM_REC_CURRENT)[0], 8), 0, 8)
    if cur:
        return cur, "shared region"
    early = t.maybe_static(SYM_REC_EARLY)
    if early is None:
        raise AzError("the build keeps no kernel log (Kconfig KLOG is off): no %s" % SYM_REC_EARLY)
    return early[0], "early region (the shared one is not attached yet: the kernel has not got that far)"


def az_dmesg(t, last=0):
    base, which = record_region(t)
    ts_hz, rings = parse_region(lambda a, n: t.read(a, n), base)
    ring = next((r for r in rings if r["source"] == SOURCE_KLOG), None)
    if ring is None:
        raise AzError("the record region at %#x has no kernel log ring" % base)
    head, oldest, lapped, recs = read_ring(lambda a, n: t.read(a, n), ring)
    if last:
        recs = recs[-last:]
    lines = ["kernel log, %s at %#x: %d records claimed, oldest kept %d, %d dropped or lapped mid-store" % (which, base, head, oldest, lapped)]
    return lines + format_klog(recs, ts_hz)


# ---- config -----------------------------------------------------------------------------------

def az_config(path, pattern=""):
    if not path or not os.path.isfile(path):
        raise AzError("the kernel image does not embed its Kconfig; set $azos_kconfig to the .config the build used "
                      "(`make debug` does) or pass the path: az-config [pattern] [path]")
    with open(path) as f:
        rows = [ln.rstrip("\n") for ln in f if ln.startswith(("CONFIG_", "# CONFIG_"))]
    rows = [r for r in rows if pattern in r]
    return ["not embedded in the kernel: this is %s, the file the build was made with" % path] + rows


# ---- the ELF-backed target ----------------------------------------------------------------------

def elf_target(elf_path, runtime_text_start, read):
    """A Target over the kernel ELF: statics by `nm`, layouts by DWARF, both through stall_attach. The slide is
    the runtime address of `_text_start` less the ELF's."""
    import stall_attach

    elf = stall_attach.Elf(elf_path)
    slide = runtime_text_start - elf.text_start if runtime_text_start else 0
    deps = os.path.join(os.path.dirname(elf_path), "deps")

    def static(path):
        v = elf.data.get(path) or elf.data.get(path + " (.0)")
        if v is None:
            return None
        return v[0] + slide, v[1]

    def layout(name, needs):
        crate = {"Task": "azos_sched", "PerCpuSched": "azos_sched", "TableCell": "azos_caps", "CapTable": "azos_caps"}.get(name)
        rlibs = sorted(glob.glob(os.path.join(deps, "lib%s-*.rlib" % crate)), key=os.path.getmtime, reverse=True) if crate else []
        for src in [elf_path] + rlibs:
            lay = stall_attach.layout(types.SimpleNamespace(path=src), name, needs)
            if lay:
                return lay
        return None

    return Target(read, static, layout)
