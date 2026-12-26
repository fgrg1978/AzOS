#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Export the flight recorder, the decision records and a kernel trace as one
Perfetto / Chrome trace-event JSON, so "what did the machine decide, and what
was it doing at that moment" is one timeline.

usage: perfetto_export.py [--recorder LOGNNNNN.BIN ...] [--decisions FILE ...]
                          [--telemetry KLOGN.TXT ...] [--trace FILE ...] [--hz TICKS_PER_SECOND] -o out.json
       perfetto_export.py --self-test

Inputs (any mix; every one optional, at least one needed):

  --recorder FILE   a flight-recorder file from the volume (`/LOG/LOGnnnnn.BIN`):
                    a 16-byte header (`RBL1`, version) and 32-byte records
                    `[ts u64][kind u8][flags u8][pad u16][payload 20]`
                    (crates/core/actuation/src/logger.rs). `ts` is raw timebase
                    ticks, so `--hz` is needed to place them (default
                    10 000 000, QEMU virt riscv64). A safety record is named by
                    its violation code; a durable decision receipt (codes 0x1B
                    head, 0x1C parts; layout version 2) is decoded to its
                    rule, verdict, subject, numbers, receipt id, boot, clock,
                    row and image.
  --decisions FILE  the decisions the kernel holds, either `why list` saved as
                    text or the records raw (152-byte `ProvenanceRecord`
                    records back to back: the ring or the journal of durable
                    decisions, as the admin introspection region's
                    `decisions/records/<n>` holds them and `inspect decisions`
                    prints them in hex; the file name ends in `.bin`). Placed by the record's `clock` (nanoseconds); a
                    text line without one (an older kernel) is spaced one
                    microsecond per id and marked `clock: none`.
  --telemetry FILE  the actuation telemetry `logd` wrote (`KLOGn.TXT` of the volume):
                    the lines of module `@telemetry`, `SEQ TS_US CPU L @telemetry
                    kind=K flags=F payload=HEX`, kind as in logger.rs `LOG_EVT_*`.
                    Other lines are skipped. `TS_US` is microseconds on the
                    kernel's timebase since boot.
  --trace FILE      `tracectl stream` text output (`[cpuN] SEC.NANOS event
                    key=value ...`), placed by its own clock.

Time: the trace and the decisions are nanoseconds on the kernel's timebase
since boot; the recorder is converted with `--hz`. Output timestamps are
microseconds (the trace-event unit), kept fractional.

Tracks: process 1 "kernel trace" (one thread per CPU), process 2 "decisions"
(one thread per rule), process 3 "flight recorder" (one thread per record
kind), process 4 "telemetry" (one thread per event kind). Every record is an instant event; its arguments are the fields.

The tables below (rules, verdicts, safety codes) are the kernel's. `--self-test`
checks them against crates/core/decision/src/lib.rs and
crates/core/actuation/src/logger.rs when run from a checkout, and exercises
every decoder on records built here (the gate's `perfetto_export` row runs it).
"""
import json
import os
import re
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

# ── the kernel's tables ──────────────────────────────────────────────────────

# `azos_decision::RULES`, read from the source so that a new rule needs no edit here:
# the names in table order, and each rule's three field names as `RuleInfo::fields`
# fixes them: a boot form and, after a `|`, a run-time form (a reason in the third
# number's high half takes the second name; `reason<<32+x` names the low half `x`);
# a leading `?` marks a number left out when zero. A pipe in only some of the names
# (`kind<<32|culprit`) is a packed number, not a pair of forms.
def _decision_rules():
    root = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))
    with open(os.path.join(root, "crates/core/decision/src/lib.rs"), encoding="utf-8") as fh:
        dec = fh.read()
    i = dec.index("pub const RULES")
    body = dec[i:dec.index("\n];", i)]
    names, fields = [], {}
    for name, raw in re.findall(r'name: "([a-z-]+)",.*?fields: \[([^\]]*)\]', body, re.S):
        got = [f.strip().strip('"') for f in raw.split(",")]
        pair = all("|" in g for g in got)
        boot = [(g.split("|")[0] if pair else g).lstrip("?") for g in got]
        run = [g.split("|")[1].split("+")[-1] for g in got] if pair else None
        names.append(name)
        fields[name] = (boot, run)
    return names, fields


RULES, FIELDS = _decision_rules()
# `azos_decision::VERDICTS`.
VERDICTS = ["admit", "refuse", "place", "deny"]
# `azos_decision::REFUSAL_REASONS`.
REASONS = ["none", "malformed", "no-room", "band-cap", "busy", "levels", "class-off", "envelope", "core-class", "unschedulable",
           "run-ahead"]
# logger.rs: `LOG_EVT_*` kinds and the `SAFETY_*` violation codes.
EVENTS = {1: "sensor_snapshot", 2: "actuator_cmd", 3: "safety_violation", 4: "mode_change",
          5: "skill_start", 6: "skill_end", 7: "waypoint", 8: "error"}
SAFETY = {0x01: "envelope_refused", 0x02: "estop", 0x03: "degrade", 0x04: "cap_denied",
          0x05: "log_wrapped", 0x06: "semantic_level", 0x07: "semantic_malformed",
          0x08: "unknown_pkt", 0x09: "estop_pin_invalid", 0x0A: "cap_denied_typed",
          0x0B: "cap_denied_suppressed", 0x0C: "seccomp_audit", 0x0D: "exec_refused",
          0x0E: "cap_seed_refused", 0x0F: "cow_oom", 0x10: "actuation_gate_absent",
          0x11: "release_nonce", 0x12: "sensor_incoherent", 0x13: "payload_refused",
          0x14: "entropy_unseeded_refused", 0x16: "topo_class_refused",
          0x17: "driver_supervisor", 0x18: "ml_absent", 0x19: "rt_watchdog", 0x1A: "topo_source",
          0x1B: "decision_refused", 0x1C: "decision_provenance", 0x1F: "mm_quota_fault", 0x20: "landing", 0x21: "log_handle_ended", 0x22: "log_name_refused", 0x23: "log_open_failed", 0x24: "log_open_recovered",
          0x25: "loop_stall", 0x26: "key_change"}
DECISION_BASE, DECISION_EXT = 0x1B, 0x1C
# logger.rs `LOG_FLAG_EFFECT`: an `actuator_cmd` record that is a write-ahead
# effect record (effect_gate.rs): payload `[kind u8][class u8][subject u16]
# [tid u32][a0 u32][a1 u32][permit u32]`, not `log_actuator_cmd`'s channel values.
# A record with a permit id is not decoded as an effect: no id is served yet.
EFFECT_PERMIT = slice(16, 20)
FLAG_EFFECT = 0x01
EFFECT_KINDS = {1: "motor"}
EFFECT_CLASSES = {0: "safe", 1: "reversible", 2: "irreversible"}

LOG_HEADER = 16
LOG_RECORD = 32
PROV_SIZE = 160
PROV_VERSION = 0x11
# rule u8, verdict u8, version u8, slack_unit u8, subject u32, seq u64, clock_ns u64,
# n 3xu64, slack u64, warrant u64, parent u64, image_hash u64, session u64,
# topology_row u32, node u32, signer u16, present u16, cite_count u8, site u8,
# reserved u16, then two cites: stream u16, pad u16, gen u32, seq u32, pad u32, ts_ns u64; launch u64.
CITE = struct.Struct("<HxxIIxxxxQ")
PROV = struct.Struct("<BBBBIQQ3QQQQQQIIHHBBH")
LAUNCH = struct.Struct("<Q")
assert PROV.size + 2 * CITE.size + LAUNCH.size == PROV_SIZE

PID_TRACE, PID_DECISIONS, PID_RECORDER, PID_TELEMETRY = 1, 2, 3, 4


class ExportError(Exception):
    pass


# ── decoders ─────────────────────────────────────────────────────────────────

def rule_name(i):
    return RULES[i] if i < len(RULES) else f"rule{i}"


def verdict_name(i):
    return VERDICTS[i] if i < len(VERDICTS) else f"verdict{i}"


def numbers(rule, verdict, n):
    """The three numbers of a decision by name, as `RuleInfo::fields` names them."""
    name = rule_name(rule)
    boot, run = FIELDS.get(name, (["n0", "n1", "n2"], None))
    args = {}
    if run is not None and verdict == 1 and (n[2] >> 32) != 0:
        # A run-time reservation's refusal packs the reason above bit 32.
        reason = n[2] >> 32
        args.update({run[0]: n[0], run[1]: n[1], run[2]: n[2] & 0xFFFFFFFF,
                     "reason": REASONS[reason] if reason < len(REASONS) else reason})
        return args
    for k, v in zip(boot, n):
        if k == "-" or (k in ("dropped", "row+1") and v == 0):
            continue
        args[k] = v
    return args


def decode_provenance(buf):
    """The `ProvenanceRecord`s of a raw dump (160-byte records back to back)."""
    out = []
    for off in range(0, len(buf) - PROV_SIZE + 1, PROV_SIZE):
        (rule, verdict, version, slack_unit, subject, seq, clock, n0, n1, n2, slack,
         warrant, parent, image, session, row, node, signer, present, cite_count,
         site, reserved) = PROV.unpack_from(buf, off)
        if seq == 0:
            continue
        if version != PROV_VERSION or reserved != 0:
            raise ExportError(f"record at byte {off}: version {version}, reserved {reserved}: "
                              f"this tool reads version {PROV_VERSION}")
        out.append({"seq": seq, "rule": rule, "verdict": verdict, "subject": subject,
                    "n": (n0, n1, n2), "clock_ns": clock, "warrant": warrant,
                    "parent": parent, "topology_row": row, "node": node,
                    "image_hash_prefix": image, "session": session, "signer": signer,
                    "present": present, "site": site, "slack": slack,
                    "slack_unit": slack_unit, "cite_count": cite_count,
                    "launch": LAUNCH.unpack_from(buf, off + PROV_SIZE - LAUNCH.size)[0]})
    return out


TEXT_LINE = re.compile(r'^(\d+) ([a-z-]+) (admit|refuse|place|deny) (\S+?)=(\d+)(.*?)( rejected="(.*)")?$')
KV = re.compile(r'(\w+)=(\S+)')


def decode_text(text):
    """The decisions in `why list` text (lines `SEQ RULE VERDICT SUBJECT=V k=v ...`)."""
    out = []
    for line in text.splitlines():
        m = TEXT_LINE.match(line.strip())
        if not m:
            continue
        seq, rule, verdict, sname, subject, rest, _, rejected = m.groups()
        kv = {k: v for k, v in KV.findall(rest)}
        clock = int(kv.pop("clock", 0))
        out.append({"seq": int(seq), "rule": RULES.index(rule) if rule in RULES else 255,
                    "verdict": VERDICTS.index(verdict), "subject": int(subject),
                    "subject_name": sname, "fields": kv, "clock_ns": clock,
                    "rejected": rejected or ""})
    out.sort(key=lambda d: d["seq"])
    return out


def decode_recorder(buf):
    """`(ts_ticks, kind, flags, payload)` of each record of a recorder file."""
    if len(buf) < LOG_HEADER or buf[:4] != b"RBL1":
        raise ExportError("not a flight-recorder file (no RBL1 header)")
    out = []
    for off in range(LOG_HEADER, len(buf) - LOG_RECORD + 1, LOG_RECORD):
        ts, kind, flags = struct.unpack_from("<QBB", buf, off)
        out.append((ts, kind, flags, bytes(buf[off + 12: off + 32])))
    return out


COMPACT_VERSION = 5


def decode_part(payload):
    """One payload of a compact receipt (`ProvenanceRecord::to_compact`):
    `((rule, verdict, receipt id low half), part, fields)`, or None when it is
    not of this layout version."""
    if payload[3] >> 4 != COMPACT_VERSION:
        return None
    part = payload[3] & 0xF
    key = (payload[1], payload[2], struct.unpack_from("<I", payload, 4)[0])
    if part == 0:
        subject, n0 = struct.unpack_from("<IQ", payload, 8)
        return key, part, {"subject": subject, "n0": n0}
    lo, hi = struct.unpack_from("<QI", payload, 8)
    return key, part, {1: {"n1": lo, "boot": hi}, 2: {"n2": lo, "row": hi},
                       3: {"clock_ns": lo, "seq_hi": hi}, 4: {"image": lo}, 5: {"launch": lo}}.get(part, {})


def assemble_receipts(parts):
    """Group the parts by key: a list of `(key, fields or None)`; None is a
    receipt cut by a reset (a required part is missing)."""
    groups, order = {}, []
    for key, part, f in parts:
        if key not in groups:
            groups[key] = {}
            order.append(key)
        groups[key][part] = f
    out = []
    for key in order:
        g = groups[key]
        if all(k in g for k in (0, 1, 2, 3)):
            f = {}
            for d in g.values():
                f.update(d)
            f["seq"] = f.pop("seq_hi") << 32 | key[2]
            out.append((key, f))
        else:
            out.append((key, None))
    return out


def decode_trace(text):
    """`tracectl stream` lines: `(ns, cpu, event, args)`."""
    out = []
    pat = re.compile(r'^\[cpu(\d+)\]\s+(\d+)(?:\.(\d{1,9}))?\s+(\S+)(.*)$')
    for line in text.splitlines():
        m = pat.match(line.strip())
        if not m:
            continue
        cpu, sec, frac, ev, rest = m.groups()
        ns = int(sec) * 1_000_000_000 + (int((frac or "0").ljust(9, "0")) if frac is not None else 0)
        if frac is None:
            ns = int(sec)  # a raw tick count: tracectl printed no clock rate
        out.append((ns, int(cpu), ev, {k: v for k, v in KV.findall(rest)}))
    return out


# ── the trace-event JSON ─────────────────────────────────────────────────────

def meta(pid, tid, kind, name):
    return {"ph": "M", "pid": pid, "tid": tid, "name": kind, "args": {"name": name}}


def instant(name, cat, ts_us, pid, tid, args):
    return {"name": name, "cat": cat, "ph": "i", "s": "t", "ts": ts_us, "pid": pid, "tid": tid, "args": args}


TELEMETRY_LINE = re.compile(r"^(\d+) (\d+) (\d+) \S+ @telemetry kind=(\d+) flags=(\d+) payload=([0-9a-f]*)$")


def decode_telemetry(text):
    """The telemetry lines of a `logd` file: (seq, ts_us, cpu, kind, flags, payload)."""
    out = []
    for line in text.splitlines():
        m = TELEMETRY_LINE.match(line.rstrip("\r"))
        if m:
            seq, ts, cpu, kind, flags, hexp = m.groups()
            out.append((int(seq), int(ts), int(cpu), int(kind), int(flags), bytes.fromhex(hexp)))
    return out


def export(recorders=(), decisions=(), traces=(), hz=10_000_000, telemetry=()):
    """The trace-event dict for the given file contents: recorders (bytes),
    decisions (`(name, bytes)`), traces (text)."""
    ev = []
    if recorders:
        ev.append(meta(PID_RECORDER, 0, "process_name", "flight recorder"))
        seen = set()
    for buf in recorders:
        receipts = []
        for ts, kind, flags, payload in decode_recorder(buf):
            us = ts * 1_000_000 / hz
            if kind == 3 and payload[0] in (DECISION_BASE, DECISION_EXT):
                # The parts of a receipt are collected; the event is emitted
                # below, at the head's place, once every part of it is known.
                d = decode_part(payload)
                if d is not None:
                    receipts.append((us, d))
                continue
            elif kind == 3:
                code = payload[0]
                name = f"safety {SAFETY.get(code, hex(code))}"
                args = {"code": code, "action": payload[1], "detail": struct.unpack_from("<I", payload, 4)[0]}
                if code == 0x0D and payload[1] == 10:
                    args["count"] = struct.unpack_from("<I", payload, 8)[0]
                tid, cat = 100 + kind, "safety"
            elif kind == 2 and flags & FLAG_EFFECT and not any(payload[EFFECT_PERMIT]):
                ekind, eclass, subject, tid_asked, a0, a1 = struct.unpack_from("<BBHIII", payload, 0)
                kname = EFFECT_KINDS.get(ekind, f"kind{ekind}")
                name = f"effect {kname} {EFFECT_CLASSES.get(eclass, f'class{eclass}')}"
                args = {"kind": kname, "class": EFFECT_CLASSES.get(eclass, eclass), "subject": subject,
                        "tid": tid_asked, "a0": a0, "a1": a1}
                tid, cat = 100 + kind, "effect"
            else:
                name = EVENTS.get(kind, f"event{kind}")
                args = {"payload": payload.hex()}
                tid, cat = 100 + kind, "recorder"
            if tid not in seen:
                seen.add(tid)
                ev.append(meta(PID_RECORDER, tid, "thread_name", EVENTS.get(kind, f"event{kind}")))
            args["flags"] = flags
            ev.append(instant(name, cat, us, PID_RECORDER, tid, args))
        heads = {}
        for us, (key, part, _) in receipts:
            if part == 0:
                heads.setdefault(key, us)
        done = {k: f for k, f in assemble_receipts([d for _, d in receipts])}
        if receipts and 100 + 3 not in seen:
            seen.add(103)
            ev.append(meta(PID_RECORDER, 103, "thread_name", "safety_violation"))
        for key, f in done.items():
            rule, verdict = key[0], key[1]
            us = heads.get(key, receipts[0][0])
            if f is None:
                ev.append(instant(f"decision {rule_name(rule)} {verdict_name(verdict)} (incomplete)",
                                  "decision-receipt", us, PID_RECORDER, 103,
                                  {"rule": rule_name(rule), "verdict": verdict_name(verdict), "receipt_id_low": key[2]}))
                continue
            args = {"rule": rule_name(rule), "verdict": verdict_name(verdict), "subject": f["subject"],
                    "receipt_id": f["seq"], "boot": f["boot"], "clock_ns": f["clock_ns"], "topology_row": f["row"],
                    **numbers(rule, verdict, (f["n0"], f["n1"], f["n2"]))}
            if "image" in f:
                args["image_hash_prefix"] = f"{f['image']:016x}"
            if "launch" in f:
                args["launch"] = f"{f['launch']:016x}"
            ev.append(instant(f"decision {rule_name(rule)} {verdict_name(verdict)}", "decision-receipt", us,
                              PID_RECORDER, 103, args))
    if decisions:
        ev.append(meta(PID_DECISIONS, 0, "process_name", "decisions"))
        for r in range(len(RULES)):
            ev.append(meta(PID_DECISIONS, r + 1, "thread_name", rule_name(r)))
    for name, buf in decisions:
        recs = decode_provenance(buf) if name.endswith(".bin") else decode_text(buf.decode("utf-8", "replace"))
        for d in recs:
            args = {"id": d["seq"], "verdict": verdict_name(d["verdict"]), "subject": d["subject"]}
            if "n" in d:
                args.update(numbers(d["rule"], d["verdict"], d["n"]))
                for k in ("warrant", "parent", "launch"):
                    if d[k]:
                        args[k] = f"{d[k]:016x}"
                for k in ("topology_row", "node", "session", "signer", "site"):
                    if d[k]:
                        args[k] = d[k]
                if d["image_hash_prefix"]:
                    args["image_hash_prefix"] = f"{d['image_hash_prefix']:016x}"
            else:
                args.update(d["fields"])
                if d["rejected"]:
                    args["rejected"] = d["rejected"]
            if d["clock_ns"]:
                us = d["clock_ns"] / 1000
            else:
                us = d["seq"]  # no clock: one microsecond per id
                args["clock"] = "none"
            tid = d["rule"] + 1 if d["rule"] < len(RULES) else len(RULES) + 1
            ev.append(instant(f"{rule_name(d['rule'])} {verdict_name(d['verdict'])}", "decision", us,
                              PID_DECISIONS, tid, args))
    if telemetry:
        ev.append(meta(PID_TELEMETRY, 0, "process_name", "telemetry"))
    seen_kinds = set()
    for text in telemetry:
        for seq, us, cpu, kind, flags, payload in decode_telemetry(text):
            if kind not in seen_kinds:
                seen_kinds.add(kind)
                ev.append(meta(PID_TELEMETRY, kind, "thread_name", EVENTS.get(kind, f"event{kind}")))
            ev.append(instant(EVENTS.get(kind, f"event{kind}"), "telemetry", us, PID_TELEMETRY, kind,
                              {"seq": seq, "cpu": cpu, "flags": flags, "payload": payload.hex()}))
    if traces:
        ev.append(meta(PID_TRACE, 0, "process_name", "kernel trace"))
        cpus = set()
    for text in traces:
        for ns, cpu, event, args in decode_trace(text):
            if cpu not in cpus:
                cpus.add(cpu)
                ev.append(meta(PID_TRACE, cpu + 1, "thread_name", f"cpu{cpu}"))
            ev.append(instant(event, "trace", ns / 1000, PID_TRACE, cpu + 1, args))
    if not ev:
        raise ExportError("nothing to export: give --recorder, --decisions, --telemetry or --trace")
    # Metadata first, then by time (stable for equal stamps).
    ev.sort(key=lambda e: (e["ph"] != "M", e.get("ts", 0)))
    return {"traceEvents": ev, "displayTimeUnit": "ns"}


# ── self-test ────────────────────────────────────────────────────────────────

def _rust_list(src, anchor, pat):
    i = src.index(anchor)
    return re.findall(pat, src[i:src.index("\n];", i)])


def check_tables(root):
    """The tables above (the rules' are read from the source) against the kernel's sources (a checkout's)."""
    dec = open(os.path.join(root, "crates/core/decision/src/lib.rs")).read()
    vs = re.search(r'pub const VERDICTS: \[&str; \d+\] = (\[[^\]]*\])', dec).group(1)
    assert json.loads(vs) == VERDICTS, f"verdicts differ: {vs}"
    rr = re.search(r'pub const REFUSAL_REASONS: \[&str; \d+\] =\s*(\[[^\]]*\])', dec).group(1)
    assert json.loads(rr) == REASONS, f"refusal reasons differ: {rr}"
    log = open(os.path.join(root, "crates/core/actuation/src/logger.rs")).read()
    codes = {int(v, 16): k.lower()[len("safety_"):] for k, v in
             re.findall(r'pub const (SAFETY_[A-Z0-9_]+): u8 = (0x[0-9A-Fa-f]+);', log)}
    for c, n in SAFETY.items():
        assert codes.get(c) == n, f"safety code {c:#x}: tool {n!r}, logger.rs {codes.get(c)!r}"
    kinds = {int(v, 16): k.lower()[len("log_evt_"):] for k, v in
             re.findall(r'pub const (LOG_EVT_[A-Z_]+): u8 = (0x[0-9A-Fa-f]+);', log)}
    for k, n in EVENTS.items():
        assert kinds.get(k) == n, f"event {k}: tool {n!r}, logger.rs {kinds.get(k)!r}"
    flag = re.search(r'pub const LOG_FLAG_EFFECT: u8 = (0x[0-9A-Fa-f]+);', log).group(1)
    assert int(flag, 16) == FLAG_EFFECT, f"effect flag: tool {FLAG_EFFECT:#x}, logger.rs {flag}"
    prov = open(os.path.join(root, "crates/core/decision/src/prov.rs")).read()
    assert f"pub const SIZE: usize = {PROV_SIZE};" in prov, "ProvenanceRecord size differs"
    major = {k: int(v) for k, v in re.findall(r"pub const (FULL|COMPACT)_MAJOR: u8 = (\d+);", prov)}
    minor = {k: int(v) for k, v in re.findall(r"pub const (FULL|COMPACT)_MINOR: u8 = (\d+);", prov)}
    assert minor["FULL"] << 4 | major["FULL"] == PROV_VERSION, "full-form version differs"
    assert minor["COMPACT"] << 2 | major["COMPACT"] == COMPACT_VERSION, "compact version differs"


def prov_bytes(rule, verdict, subject, seq, n, clock, **kw):
    version = kw.get("version", PROV_VERSION)
    head = PROV.pack(rule, verdict, version, 0, subject, seq, clock, *n, 0, kw.get("cap", 0),
                     kw.get("parent", 0), kw.get("image", 0), 0, kw.get("row", 0), 0, 0, 0, 0, 0, 0)
    return head + bytes(2 * CITE.size) + LAUNCH.pack(kw.get("launch", 0))


def receipt(rule, verdict, subject, n, seq=1, boot=0, clock=0, row=0, image=0, launch=0):
    """`ProvenanceRecord::to_compact`: the payloads, head first."""
    def hdr(code, part):
        return bytes([code, rule, verdict, COMPACT_VERSION << 4 | part]) + struct.pack("<I", seq & 0xFFFFFFFF)
    out = [hdr(DECISION_BASE, 0) + struct.pack("<IQ", subject, n[0]),
           hdr(DECISION_EXT, 1) + struct.pack("<QI", n[1], boot),
           hdr(DECISION_EXT, 2) + struct.pack("<QI", n[2], row),
           hdr(DECISION_EXT, 3) + struct.pack("<QI", clock, seq >> 32)]
    if image:
        out.append(hdr(DECISION_EXT, 4) + struct.pack("<QI", image, 0))
    if launch:
        out.append(hdr(DECISION_EXT, 5) + struct.pack("<QI", launch, 0))
    return out


def log_record(ts, kind, payload, flags=0):
    return struct.pack("<QBBH", ts, kind, flags, 0) + payload.ljust(20, b"\0")


def self_test(root=None):
    if root:
        check_tables(root)
    # A refused reservation, as the kernel exports it, becomes one instant with
    # its numbers by name and the reason named.
    b = prov_bytes(0, 1, 7, 12, (500, 1000, 2 << 32 | 40), 3_000_000_000, launch=0xA5)
    t = export(decisions=[("decisions.bin", b)])
    d = [e for e in t["traceEvents"] if e["ph"] == "i"]
    assert len(d) == 1 and d[0]["ts"] == 3_000_000.0, d
    a = d[0]["args"]
    assert (a["id"], a["runtime_us"], a["period_us"], a["available_us"], a["reason"]) == (12, 500, 1000, 40, "no-room"), a
    assert a["launch"] == "00000000000000a5", a
    # A layout this tool does not know is refused, not decoded as the one it knows.
    try:
        decode_provenance(prov_bytes(0, 1, 7, 12, (1, 2, 3), 5, version=2))
        raise AssertionError("a version 2 record was decoded")
    except ExportError:
        pass
    # A boot admission keeps its own names.
    t = export(decisions=[("d.bin", prov_bytes(0, 0, 4, 1, (2, 5, 0), 10_000))])
    a = [e for e in t["traceEvents"] if e["ph"] == "i"][0]["args"]
    assert (a["placed"], a["rows"]) == (2, 5) and "runtime_us" not in a and "row+1" not in a, a
    # A boot refusal names its first refused row, plus one.
    t = export(decisions=[("d.bin", prov_bytes(0, 1, 4, 1, (0, 5, 4), 10_000))])
    a = [e for e in t["traceEvents"] if e["ph"] == "i"][0]["args"]
    assert (a["placed"], a["rows"], a["row+1"]) == (0, 5, 4) and "runtime_us" not in a, a
    # A reserved rule keeps the names `RuleInfo::fields` fixes, not n0/n1/n2.
    t = export(decisions=[("r.bin", prov_bytes(RULES.index("clock-step"), 3, 1, 2, (7, 8, 9), 10_000))])
    a = [e for e in t["traceEvents"] if e["ph"] == "i"][0]["args"]
    assert (a["clock"], a["delta_ns"], a["limit_ns"]) == (7, 8, 9) and "n0" not in a, a
    # The text form, with and without a clock.
    txt = ("# 2 decisions since boot, ring 64, newest first\n"
           '2 cap-denial deny tid=9 kind=1 reason=2 clock=5000 rejected="grant: the handle is stale"\n'
           '1 deadline-admission refuse tid=7 runtime_us=500 period_us=1000 reason<<32+available_us=8589934592 rejected="run the rows"\n')
    t = export(decisions=[("decisions.txt", txt.encode())])
    d = sorted((e for e in t["traceEvents"] if e["ph"] == "i"), key=lambda e: e["args"]["id"])
    assert [e["args"]["id"] for e in d] == [1, 2] and d[1]["ts"] == 5.0 and d[0]["args"]["clock"] == "none", d
    assert d[1]["args"]["kind"] == "1" and d[1]["args"]["rejected"].startswith("grant"), d[1]
    # The recorder: a header, a safety record and a durable receipt with its extension.
    parts = receipt(0, 1, 7, (500, 1000, 2 << 32 | 40), seq=5, boot=3, clock=7_000_000_000, row=3, image=0xFEED, launch=0xA5)
    f = b"RBL1" + bytes(12) + log_record(20_000_000, 3, bytes([0x02, 1, 0, 0, 9, 0, 0, 0])) \
        + b"".join(log_record(30_000_000 + i, 3, p) for i, p in enumerate(parts))
    t = export(recorders=[f], hz=10_000_000)
    r = [e for e in t["traceEvents"] if e["ph"] == "i"]
    assert [e["name"] for e in r] == ["safety estop", "decision deadline-admission refuse"], r
    assert r[0]["ts"] == 2_000_000.0 and r[1]["args"]["runtime_us"] == 500, r
    a = r[1]["args"]
    assert (a["receipt_id"], a["boot"], a["clock_ns"], a["topology_row"], a["image_hash_prefix"], a["launch"]) == \
        (5, 3, 7_000_000_000, 3, "000000000000feed", "00000000000000a5"), a
    payload = struct.pack("<BB2xII", 0x0D, 10, 0x12345678, 20)
    f = b"RBL1" + bytes(12) + log_record(1, 3, payload)
    a = next(e["args"] for e in export(recorders=[f])["traceEvents"] if e["ph"] == "i")
    assert (a["code"], a["action"], a["detail"], a["count"]) == (0x0D, 10, 0x12345678, 20), a
    # A time past 32 bits survives; a receipt cut by a reset is reported as such.
    day = 86_400_000_000_000
    parts = receipt(RULES.index("deadline-expired"), 1, 9, (day, day + 5, 2), seq=6)
    f = b"RBL1" + bytes(12) + b"".join(log_record(1 + i, 3, p) for i, p in enumerate(parts))
    a = [e for e in export(recorders=[f])["traceEvents"] if e["ph"] == "i"][0]["args"]
    assert (a["deadline_ns"], a["now_ns"]) == (day, day + 5), a
    f = b"RBL1" + bytes(12) + b"".join(log_record(1 + i, 3, p) for i, p in enumerate(parts[:2]))
    r = [e for e in export(recorders=[f])["traceEvents"] if e["ph"] == "i"]
    assert r[0]["name"].endswith("(incomplete)"), r
    # A write-ahead effect record is decoded as an effect, not as channel values.
    eff = struct.pack("<BBHIII", 1, 1, 1, 7, 3, 50)
    f = b"RBL1" + bytes(12) + log_record(40_000_000, 2, eff, FLAG_EFFECT)
    r = [e for e in export(recorders=[f], hz=10_000_000)["traceEvents"] if e["ph"] == "i"]
    assert [e["name"] for e in r] == ["effect motor reversible"], r
    a = r[0]["args"]
    assert (a["subject"], a["tid"], a["a0"], a["a1"]) == (1, 7, 3, 50) and "payload" not in a, a
    # A permit id is not read as an effect.
    f = b"RBL1" + bytes(12) + log_record(40_000_000, 2, eff + struct.pack("<I", 9), FLAG_EFFECT)
    r = [e for e in export(recorders=[f], hz=10_000_000)["traceEvents"] if e["ph"] == "i"]
    assert [e["name"] for e in r] == ["actuator_cmd"] and "payload" in r[0]["args"], r
    # The trace.
    tr = "[cpu1] 0.000001500 sched_switch prev=3 next=4 reason=preempted\nnoise\n[cpu0] 2.000000000 irq_entry irq=5\n"
    t = export(traces=[tr])
    i = [e for e in t["traceEvents"] if e["ph"] == "i"]
    assert [(e["tid"], e["ts"]) for e in i] == [(2, 1.5), (1, 2_000_000.0)], i
    # The telemetry lines of a logd file; the other lines are skipped.
    kl = ("0 5 0 I logd file 3\n7 2500000 1 I @telemetry kind=4 flags=0 payload=0001\n"
          "8 2500100 0 I @decision id=3 rule=1 verdict=1 subject=0 n=0,0,0\n9 2600000 0 I @telemetry kind=2 flags=0 payload=03\n")
    t = export(telemetry=[kl])
    i = [e for e in t["traceEvents"] if e["ph"] == "i"]
    assert [(e["name"], e["ts"], e["args"]["seq"]) for e in i] == [("mode_change", 2500000, 7), ("actuator_cmd", 2600000, 9)], i
    assert i[0]["args"]["payload"] == "0001" and i[0]["args"]["cpu"] == 1, i[0]
    # A damaged recorder file and an empty request are refused, not guessed at.
    for bad in (lambda: export(recorders=[b"XXXX" + bytes(40)]), lambda: export()):
        try:
            bad()
        except ExportError:
            pass
        else:
            raise AssertionError("accepted what it should refuse")
    json.dumps(t)
    print("perfetto_export: self-test ok")


def main(argv):
    if argv[1:] == ["--self-test"]:
        self_test(azos_tools.ROOT)
        return 0
    recorders, decisions, traces, telemetry, out, hz = [], [], [], [], None, 10_000_000
    it = iter(argv[1:])
    try:
        for a in it:
            if a == "--recorder":
                recorders.append(open(next(it), "rb").read())
            elif a == "--decisions":
                p = next(it)
                decisions.append((p, open(p, "rb").read()))
            elif a == "--trace":
                traces.append(open(next(it), encoding="utf-8", errors="replace").read())
            elif a == "--telemetry":
                telemetry.append(open(next(it), encoding="utf-8", errors="replace").read())
            elif a == "--hz":
                hz = int(next(it))
            elif a == "-o":
                out = next(it)
            else:
                raise ExportError(f"unknown argument {a}")
        if out is None:
            raise ExportError("-o out.json is required")
        doc = export(recorders, decisions, traces, hz, telemetry)
    except (ExportError, StopIteration, OSError, ValueError) as e:
        print(f"perfetto_export: {e if str(e) else 'missing value'}", file=sys.stderr)
        print(__doc__.split("\n\n")[0], file=sys.stderr)
        return 2
    with open(out, "w") as f:
        json.dump(doc, f)
    n = sum(1 for e in doc["traceEvents"] if e["ph"] == "i")
    print(f"perfetto_export: {n} events -> {out} (open it at ui.perfetto.dev)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
