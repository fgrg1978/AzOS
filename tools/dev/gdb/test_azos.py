#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""test_azos.py: host tests of the az-* command parsing (azos_core.py) over a memory image.

The member offsets are the ones DWARF gave for an aarch64 kernel ELF (Task,
PerCpuSched, TableCell, CapTable); the image is built from them with struct
packing, so each command runs its real decoding against bytes laid out the way
the kernel lays them out. No debugger, no QEMU.

    python3 tools/dev/gdb/test_azos.py
"""
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../lib"))
import azos_tools  # noqa: E402,F401

import azos_core as core  # noqa: E402

TASK = {"size": 1664, "members": {"tid": 120, "state_word": 124, "priority": 128, "base_priority": 132, "cpu_affinity": 136,
                                  "name": 140, "wait_reason": 208, "domain": 648, "sched_class_raw": 652}}
PERCPU = {"size": 32, "members": {"current_idx": 0, "ready_bitmap": 16, "current_filter": 8}}
CELL = {"size": 11864, "members": {"table": 0, "lock": 11856}}
CAPTAB = {"size": 11856, "members": {"slots": 0, "used": 11840, "owner": 11824}}
LAYOUTS = {"Task": TASK, "PerCpuSched": PERCPU, "TableCell": CELL, "CapTable": CAPTAB}

TASKS, VALID, PER_CPU, ONLINE, CAP_TABLES = 0x1000, 0x1400, 0x1800, 0x2000, 0x2400
POOL, CELLS, RECORDS, CURRENT = 0x10000, 0x40000, 0x80000, 0x2800
MAX_TASKS = 8
ENTRIES = 4


class Memory:
    def __init__(self):
        self.regions = []

    def put(self, addr, data):
        self.regions.append((addr, bytearray(data)))
        return self.regions[-1][1]

    def read(self, addr, n):
        for base, data in reversed(self.regions):
            if base <= addr and addr + n <= base + len(data):
                return bytes(data[addr - base:addr - base + n])
        raise ValueError("unmapped")


def task_image(tid, name, state, domain, prio=10, aff=-1, wait=0, wait_val=0, cls=3):
    b = bytearray(TASK["size"])
    m = TASK["members"]
    struct.pack_into("<I", b, m["tid"], tid)
    struct.pack_into("<I", b, m["state_word"], state)
    struct.pack_into("<I", b, m["priority"], prio)
    struct.pack_into("<I", b, m["base_priority"], prio)
    struct.pack_into("<b", b, m["cpu_affinity"], aff)
    b[m["name"]:m["name"] + len(name)] = name
    struct.pack_into("<I", b, m["wait_reason"], wait)
    struct.pack_into("<Q", b, m["wait_reason"] + 8, wait_val)
    struct.pack_into("<I", b, m["domain"], domain)
    b[m["sched_class_raw"]] = cls
    return b


def cap_word(ty, perms, gen, resource, flags=0):
    return ty | (perms << 8) | flags | (gen << 16) | (resource << 32)


def klog_slot_wide(seq, ts, level, cpu, module, msg, flags=0, stamp=None):
    """A slot with the real payload layout: module length at payload 0, module at 1, message at 32."""
    s = bytearray(32 + 32 + 64)
    struct.pack_into("<QQQ", s, 0, 2 * seq + 2 if stamp is None else stamp, seq, ts)
    struct.pack_into("<BBHHBB", s, 24, 0, core.SOURCE_KLOG, level, 32 + len(msg), cpu, flags)
    s[32] = len(module)
    s[33:33 + len(module)] = module
    s[64:64 + len(msg)] = msg
    return s


SLOT_BYTES = 128


def machine(owner=0x10002, stamp_of=None):
    """Four tasks: idle on cpu0 (slot 0), a blocked server, a blocked client and one slot with no valid flag."""
    mem = Memory()
    ptrs = bytearray(MAX_TASKS * 8)
    for i in range(3):
        struct.pack_into("<Q", ptrs, i * 8, POOL + i * TASK["size"])
    struct.pack_into("<Q", ptrs, 3 * 8, POOL + 3 * TASK["size"])
    mem.put(TASKS, ptrs)
    mem.put(VALID, bytes([1, 1, 1, 0, 0, 0, 0, 0]))
    mem.put(POOL, task_image(1, b"idle", 1, 0x10001, aff=0))
    mem.put(POOL + TASK["size"], task_image(2, b"server", 2 | 8, 0x10002, prio=24, wait=5, wait_val=0xf))
    mem.put(POOL + 2 * TASK["size"], task_image(3, b"client", 2, 0x10002, prio=26, wait=2, wait_val=0x99))
    mem.put(POOL + 3 * TASK["size"], task_image(9, b"ghost", 0, 0x10003))
    percpu = bytearray(4 * PERCPU["size"])
    struct.pack_into("<Q", percpu, 0, 0)
    struct.pack_into("<Q", percpu, PERCPU["size"], core.NO_CPU)
    mem.put(PER_CPU, percpu)
    mem.put(ONLINE, struct.pack("<Q", 2))
    tables = bytearray(MAX_TASKS * 8)
    struct.pack_into("<Q", tables, 2 * 8, CELLS)
    mem.put(CAP_TABLES, tables)
    cell = bytearray(CELL["size"])
    m = CAPTAB["members"]
    words = [cap_word(0x01, 0x01, 1, 0x105), 0, cap_word(0x02, 0x23, 4, 0x104, core.WEAK), cap_word(0x18, 0x03, 1, 0)]
    for i, w in enumerate(words):
        struct.pack_into("<Q", cell, m["slots"] + i * 8, w)
    struct.pack_into("<H", cell, m["used"], len(words))
    struct.pack_into("<I", cell, m["owner"], owner)
    mem.put(CELLS, cell)
    mem.put(CURRENT, struct.pack("<Q", RECORDS))
    mem.put(RECORDS, region(stamp_of))
    return mem


def region(stamp_of=None):
    """A REC1 region with one ring of the kernel log: 4 slots, 6 records claimed, the last a fragment pair."""
    hdr = bytearray(core.REC_HDR)
    hdr[:4] = core.REC_MAGIC
    struct.pack_into("<II", hdr, 4, 1, 1)
    struct.pack_into("<Q", hdr, 16, 1000)
    struct.pack_into("<IIIBB", hdr, core.REC_TABLE, core.REC_HDR, SLOT_BYTES, ENTRIES, core.SOURCE_KLOG, 1)
    ring = bytearray(core.REC_RING_HDR + ENTRIES * SLOT_BYTES)
    struct.pack_into("<QQQ", ring, 0, 6, 0, 1)
    recs = {2: (500, 6, 0, b"sched", b"boot", 0), 3: (1500, 4, 1, b"wdt", b"slow", 0),
            4: (2500, 6, 0, b"net", b"link ", core.FLAG_PARTIAL), 5: (2600, 6, 0, b"net", b"up", 0)}
    for seq, (ts, level, cpu, module, msg, flags) in recs.items():
        stamp = stamp_of(seq) if stamp_of else None
        slot = klog_slot_wide(seq, ts, level, cpu, module, msg, flags, stamp)
        at = core.REC_RING_HDR + (seq & (ENTRIES - 1)) * SLOT_BYTES
        ring[at:at + SLOT_BYTES] = slot.ljust(SLOT_BYTES, b"\0")
    return hdr + ring


def target(mem, missing=()):
    statics = {core.SYM_TASKS: (TASKS, MAX_TASKS * 8), core.SYM_TASK_VALID: (VALID, MAX_TASKS),
               core.SYM_PER_CPU: (PER_CPU, 4 * PERCPU["size"]), core.SYM_ONLINE: (ONLINE, 8),
               core.SYM_CAP_TABLES: (CAP_TABLES, MAX_TASKS * 8), core.SYM_REC_CURRENT: (CURRENT, 8)}
    for m in missing:
        statics.pop(m, None)
    return core.Target(mem.read, statics.get, lambda name, needs: LAYOUTS[name] if all(n in LAYOUTS[name]["members"] for n in needs) else None)


class Tasks(unittest.TestCase):
    def test_table_follows_pointers(self):
        out = "\n".join(core.az_tasks(target(machine())))
        self.assertIn("3 tasks.", out)
        self.assertRegex(out, r"\s0\s+1 idle\s+Running\s+10\s+10 BestEffort\s+cpu0 cpu0")
        self.assertRegex(out, r"\s1\s+2 server\s+Blocked\+wake\s+24\s+24 .*FastIpcServer\(0xf\)")
        self.assertRegex(out, r"\s2\s+3 client\s+Blocked\s+26.*Timer\(0x99\)")

    def test_invalid_slot_is_skipped(self):
        self.assertNotIn("ghost", "\n".join(core.az_tasks(target(machine()))))

    def test_unbooted_says_so(self):
        mem = machine()
        mem.put(VALID, bytes(MAX_TASKS))
        out = "\n".join(core.az_tasks(target(mem)))
        self.assertIn("no valid task", out)

    def test_missing_symbol_is_named(self):
        with self.assertRaises(core.AzError) as e:
            core.az_tasks(target(machine(), missing=(core.SYM_TASKS,)))
        self.assertIn(core.SYM_TASKS, str(e.exception))

    def test_missing_layout_is_named(self):
        t = core.Target(machine().read, target(machine())._static, lambda n, needs: None)
        with self.assertRaises(core.AzError) as e:
            core.az_tasks(t)
        self.assertIn("DWARF layout of Task", str(e.exception))


class Cpus(unittest.TestCase):
    def test_current_and_idle(self):
        out = core.az_cpus(target(machine()))
        self.assertEqual(len(out), 2)
        self.assertRegex(out[0], r"cpu0\s+slot 0\s+tid 1\s+idle\s+Running")
        self.assertIn("no current task", out[1])

    def test_online_bounds_the_scan(self):
        mem = machine()
        mem.put(ONLINE, struct.pack("<Q", 1))
        self.assertEqual(len(core.az_cpus(target(mem))), 1)


class Caps(unittest.TestCase):
    def test_slots_decode(self):
        out = core.az_caps(target(machine()), 2)
        self.assertIn("domain key 0x10002, table 2", out[0])
        self.assertIn("3 capabilities", out[0])
        self.assertRegex(out[1], r"slot 0\s+Endpoint\s+class 0\s+resource 0x105\s+gen 1\s+READ$")
        self.assertRegex(out[2], r"slot 2\s+MemObj\s+class 0\s+resource 0x104\s+gen 4\s+READ\|WRITE\|MAP weak$")
        self.assertRegex(out[3], r"slot 3\s+Log\s+class 1\s+resource 0x0\s+gen 1\s+READ\|WRITE$")

    def test_free_slot_is_not_listed(self):
        self.assertFalse(any("slot 1 " in line for line in core.az_caps(target(machine()), 2)))

    def test_reused_table_warns(self):
        out = core.az_caps(target(machine(owner=0x20002)), 2)
        self.assertTrue(any("warning" in line and "0x20002" in line for line in out))

    def test_unknown_tid_refused(self):
        with self.assertRaises(core.AzError):
            core.az_caps(target(machine()), 77)

    def test_unmade_table_refused(self):
        with self.assertRaises(core.AzError) as e:
            core.az_caps(target(machine()), 1)
        self.assertIn("never made", str(e.exception))


class Dmesg(unittest.TestCase):
    def test_records_in_order_with_partial_joined(self):
        out = core.az_dmesg(target(machine()))
        self.assertIn("6 records claimed, oldest kept 2, 1 torn", out[0])
        self.assertEqual(len(out), 4)
        self.assertRegex(out[1], r"\[\s*0\.500000\] cpu0\s+info\s+sched: boot$")
        self.assertRegex(out[2], r"\[\s*1\.500000\] cpu1\s+warn\s+wdt: slow$")
        self.assertRegex(out[3], r"net: link up$")

    def test_last_n(self):
        self.assertEqual(len(core.az_dmesg(target(machine()), last=1)), 2)

    def test_stale_stamp_is_dropped(self):
        out = core.az_dmesg(target(machine(stamp_of=lambda seq: 2 * seq + 1 if seq == 3 else None)))
        self.assertNotIn("slow", "\n".join(out))

    def test_overwritten_slot_is_dropped(self):
        out = core.az_dmesg(target(machine(stamp_of=lambda seq: 2 * (seq + ENTRIES) + 2 if seq == 2 else None)))
        self.assertNotIn("boot", "\n".join(out))

    def test_not_a_region_refused(self):
        mem = machine()
        mem.put(CURRENT, struct.pack("<Q", POOL))
        with self.assertRaises(core.AzError):
            core.az_dmesg(target(mem))


class Config(unittest.TestCase):
    def test_reads_the_build_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".config") as f:
            f.write("CONFIG_KLOG=y\n# CONFIG_SMP is not set\nOTHER=1\n")
            f.flush()
            out = core.az_config(f.name, "KLOG")
        self.assertIn("not embedded", out[0])
        self.assertEqual(out[1:], ["CONFIG_KLOG=y"])

    def test_no_file_says_not_embedded(self):
        with self.assertRaises(core.AzError) as e:
            core.az_config("", "")
        self.assertIn("does not embed", str(e.exception))


if __name__ == "__main__":
    unittest.main()
