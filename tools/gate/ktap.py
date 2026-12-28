# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The KTAP result protocol: the gate's log as a KTAP stream (gate_rows.py --ktap, --dry-run)."""
import re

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
