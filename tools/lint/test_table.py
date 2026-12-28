#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Everything a user, a program or a kernel mechanism can do has its test (and, where it is hot, its measure).

The three lists are read from the code (tools/lib/covitems.py) and the checks that cover them from
the tests and the gate rows (tools/lib/covchecks.py); nobody fills this table by hand. A cell is one
case of one item:

    good@ISA  it works, seen from ring 3 on that ISA        good     the same, on any ISA
    err:X     it answers X, a status its contract names      right    a handle of the wrong kind, right or age
    exhaust   nothing is left of what it takes               refused  the server says no
    race      two CPUs or tasks at once                      death    the other side ends in the middle
    bad       a wrong argument is told to the user           red      a broken kernel turns its check red
    test boot any test / a booted one                        held missing   with and without the right
    measure   a lane times it                                limit    and a row is red when it is slower

For a user action or a native call only ring 3 and a boot count; what a host test or an in-kernel
test shows is printed apart. A kernel mechanism counts at any level.

    test_table.py                 the lint: an empty cell must be in tools/lint/test_table.tsv
    test_table.py --write         delete from that file what is covered now (it never adds)
    test_table.py --summary       counts per list, level and case
    test_table.py --show ITEM     the cells of an item and the checks behind them
    test_table.py --csv           every cell: list,item,case,state,levels,check
    test_table.py --self-test

A new call needs its checks, and most link themselves: compare the call's result with the status in
the check, or type the command in a shell row. For the rest write one line above the check, its
function or the row: `covers: ITEM CASE...`. What a later card rewrites is in test_table_later.tsv.
"""
import argparse
import collections
import contextlib
import fnmatch
import io
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import covchecks  # noqa: E402
import covitems  # noqa: E402
import gate_rows  # noqa: E402

BASELINE = "tools/lint/test_table.tsv"
LATER = "tools/lint/test_table_later.tsv"
LISTS = ("user", "native", "kernel")
SEEN = {"user": ("ring3", "boot"), "native": ("ring3", "boot"), "kernel": ("host", "ktest", "ring3", "boot")}
MUST_SCAN = ("ring-3 checks", "host tests", "ktest tests", "gate rows", "mutants", "bench functions")
SHOWN = 12


def covering(item, case, hits):
    """The hits that fill a cell."""
    base, _, isa = case.partition("@")
    out = [h for h in hits if h.case == base and h.level in SEEN[item.list] and (not isa or h.isa == isa)]
    if case == "boot":
        out = [h for h in hits if h.case in ("boot", "test") and h.level in ("ring3", "boot")]
    return out


def collect(root):
    syms, tags = covitems.kconfig(root)
    items = covitems.user(root, syms) + covitems.native(root, syms) + covitems.kernel(root, syms)
    later = covitems.later_rows(root, LATER)
    used = set()
    for i in items:
        for glob, card, _ in later:
            if fnmatch.fnmatchcase(i.id, glob):
                i.later = card
                used.add(glob)
    text = azos_tools.gate_text(root)
    ev = covchecks.Evidence(root, items, tags, gate_rows.rows(text), gate_rows.isa_of, text.splitlines())
    hits = ev.collect()
    findings = ev.findings + [f"{LATER}: `{g}` names no item (delete the row)" for g, _, _ in later if g not in used]
    findings += [f"no {what} were read: a table that reads nothing proves nothing" for what in MUST_SCAN if not ev.scanned[what]]
    findings += [f"the {l} list is empty" for l in LISTS if not any(i.list == l for i in items)]
    return items, hits, findings


def empties(items, hits):
    """{(list, item): [the needed cases nothing covers]}, what a later card rewrites left out."""
    out = {}
    for i in items:
        if not i.later:
            gone = [c for c in i.needs if not covering(i, c, hits.get(i.key, ()))]
            if gone:
                out[i.key] = gone
    return out


def parse(text, where=BASELINE):
    out = {}
    for no, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        f = line.split("\t")
        if len(f) != 3 or f[0] not in LISTS or not f[2].split() or (f[0], f[1]) in out:
            raise ValueError(f"{where}:{no}: a row is `list<TAB>item<TAB>cases`, once per item: {line!r}")
        out[f[0], f[1]] = f[2].split()
    return out


def render(cells):
    head = ("# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only\n"
            "# SPDX-FileCopyrightText: 2026 Fernando Rodriguez\n"
            "# Cells of the test table with no check (tools/lint/test_table.py): list, item, cases.\n"
            "# Cases only leave this file: `test_table.py --write` deletes the covered ones and adds none.\n")
    return head + "".join(f"{l}\t{i}\t{' '.join(cells[l, i])}\n" for l, i in sorted(cells))


def compare(now, base, known):
    """What the lint says about the empty cells `now` against the baseline."""
    out = []
    for key in sorted(now):
        new = [c for c in now[key] if c not in base.get(key, ())]
        if new:
            what = "has no test" if key not in base else "has no test for"
            out.append(f"{key[0]} {key[1]} {what}: {' '.join(new)}")
    for key in sorted(base):
        if key not in known:
            out.append(f"{BASELINE}: {key[1]} is no item any more (--write)")
        else:
            done = [c for c in base[key] if c not in now.get(key, ())]
            if done:
                out.append(f"{BASELINE}: {key[1]} is covered for {' '.join(done)} (--write)")
    return out


def grown(root, base, rev=None):
    """Cells the baseline has and the one of the branch point had not, for an item that was there."""
    import test_names
    at = test_names.diff_base(root, rev)
    if not at:
        return []
    r = subprocess.run(["git", "-C", root, "show", f"{at}:{BASELINE}"], capture_output=True, text=True)
    if r.returncode:
        return []
    was = parse(r.stdout, "the base's " + BASELINE)
    return [f"{BASELINE}: {k[1]} takes on {' '.join(new)}: the file only shrinks, write the test"
            for k in sorted(base) if (new := [c for c in base[k] if c not in was.get(k, ())])]


def summary(items, hits, empty):
    out = []
    for l in LISTS:
        mine = [i for i in items if i.list == l and not i.later]
        cells = [(i, c) for i in mine for c in i.needs]
        gone = [(i, c) for i, c in cells if c in empty.get(i.key, ())]
        levels = collections.Counter(h for i, c in cells for h in {h.level for h in covering(i, c, hits.get(i.key, ()))})
        inner = sum(1 for i, c in gone if any(h.case == c.split("@")[0] for h in hits.get(i.key, ())))
        out.append(f"{l}: {len(mine)} items ({sum(i.list == l for i in items) - len(mine)} left to a later card), "
                   f"{len(cells)} cells, {len(gone)} empty"
                   + (f" ({inner} of them shown only by a host or in-kernel test)" if l != "kernel" else ""))
        out.append("    covered at: " + (", ".join(f"{k} {n}" for k, n in sorted(levels.items())) or "-"))
        by_case = collections.Counter(c.split(":")[0] for _, c in gone)
        out.append("    empty: " + ", ".join(f"{k} {n}" for k, n in by_case.most_common()))
    return out


def show(items, hits, ident):
    for i in items:
        if i.id == ident:
            print(f"{i.list} {i.id} ({i.src}{', of ' + i.note if i.note else ''}){' later: ' + i.later if i.later else ''}")
            for c in i.needs:
                got = covering(i, c, hits.get(i.key, ()))
                rest = {h for h in hits.get(i.key, ()) if h.case == c.split("@")[0]} - set(got)
                print(f"  {c:16} {'covered' if got else 'EMPTY'}")
                for h in sorted(got)[:4] + sorted(rest)[:2]:
                    print(f"      {h.level}{'@' + h.isa if h.isa else ''}: {h.check}")


def csv(items, hits, empty):
    for i in items:
        for c in i.needs:
            got = covering(i, c, hits.get(i.key, ()))
            state = "later:" + i.later if i.later else "empty" if c in empty.get(i.key, ()) else "covered"
            levels = "+".join(sorted({h.level for h in hits.get(i.key, ()) if h.case == c.split("@")[0]}))
            check = min((h.check for h in got), default="").replace('"', "'")
            print(f'{i.list},{i.id},{c},{state},{levels},"{check}"')


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", default=azos_tools.ROOT)
    ap.add_argument("--base", help="the commit the baseline may not have grown since (default: the branch point)")
    for flag in ("write", "summary", "csv", "self-test"):
        ap.add_argument("--" + flag, action="store_true")
    ap.add_argument("--show", metavar="ITEM")
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    items, hits, findings = collect(a.root)
    empty = empties(items, hits)
    if a.show:
        return show(items, hits, a.show)
    if a.csv:
        return csv(items, hits, empty)
    if a.summary:
        print("\n".join(summary(items, hits, empty)))
        return 0
    path = os.path.join(a.root, BASELINE)
    try:
        base = parse(covitems.read(a.root, BASELINE))
        if a.write:
            # The first table is the only one that adds.
            keep = {k: left for k, c in base.items() if (left := [x for x in c if x in empty.get(k, ())])} if os.path.exists(path) else empty
            with open(path, "w", encoding="utf-8") as f:
                f.write(render(keep))
            base = keep
        findings += compare(empty, base, {i.key for i in items}) + grown(a.root, base, a.base)
    except ValueError as e:
        findings.append(str(e))
    for f in findings[:SHOWN * 4]:
        print("test_table: " + f)
    if len(findings) > SHOWN * 4:
        print(f"test_table: and {len(findings) - SHOWN * 4} more")
    if any("has no test" in f for f in findings):
        print("test_table: write the check (--show ITEM lists the cells; a mark `covers: ITEM CASE` links what cannot link itself)")
    print(f"test_table: {len(items)} items, {sum(len(i.needs) for i in items)} cells, "
          f"{sum(map(len, empty.values()))} empty, {len(findings)} findings")
    return 1 if findings else 0


# ── Self-test: a small tree, then one planted change per rule ─────────────

SNAP = "\n".join([
    "errors\tvariant Status::Invalid\t=2", "errors\tvariant Status::CapPerms\t=17", "errors\tvariant Status::PeerDied\t=38",
    "syscall\tconst SYS_ASK\tu64=1", "syscall\tconst SYS_CAP_TAKE\tu64=2", "syscall\tconst CAP_TYPED_SYSCALLS\t&[SYS_ASK]",
    "syscall\tconst SYSCALL_CASE\tt[SYS_ASK as usize]=CASE_BLOCK_WAKE;",
    "invoke\tconst NODE_READ\tu16=op(CapKind::Node,CLASS_READ,1)", "idl\tmethod Aml.eval\tx",
]) + "\n"
TREE = {
    "tools/lint/abi_snapshot.tsv": SNAP,
    "crates/core/abi/src/syscall_nr.rs": "/// Asks. `Invalid`, `CapPerms`.\npub const SYS_ASK: u64 = 1;\n/// Takes.\npub const SYS_CAP_TAKE: u64 = 2;\n",
    "crates/core/abi/src/invoke.rs": "/// Reads.\npub const NODE_READ: u16 = op();\n",
    "crates/core/libsys/src/ask.rs": "pub fn ask(x: [u8; 2]) -> R { word(SYS_ASK) }\npub fn take() -> R { word(SYS_CAP_TAKE) }\n",
    "userspace/tests/ntest/src/main.rs": """
fn run(t: &mut Tap) {
    let rc = sys::ask::ask([0; 2]);
    t.check(b"an ask is answered", rc.is_ok(), 0);
    let no = sys::ask::ask([9; 2]);
    t.check(b"a wrong ask is Invalid", no == Err(Status::Invalid), 0);
}
// covers: SYS_ASK race
fn racing(t: &mut Tap) {
    thread_create(peer);
    sys::ask::ask([0; 2]);
}
""",
}


def fake_row(key, line, fn="qemu_run", *args):
    return {"key": key, "line": line, "fn": fn, "args": [key, *args], "env": "", "body": "", "flags": []}


GATE = ['row "ntest: all (rv)"', 'row "ntest: all (arm)"', 'row "ntest: all (x86)"', 'row "ntest: ask canary (arm)"',
        'ushell_row "sh: tools (arm)" arm qemu PASS "cp a b; mv; cp none c', 'cat b" 30 "cp: no such file" "mv: usage"', "# covers: svc:logd death", "row logd"]
ROWS = [fake_row("ntest: all (rv)", 1), fake_row("ntest: all (arm)", 2), fake_row("ntest: all (x86)", 3),
        fake_row("ntest: ask canary (arm)", 4, "aarch64_ntest_row", "main: a wrong ask is Invalid"),
        fake_row("sh: tools (arm)", 5, "ushell_row", "arm", "qemu"), fake_row("LOGD.ELF killed and back (arm)", 8)]


def planted(tree=None, gate=None, rows=None):
    """(empty cells, marks refused) of the small tree with some files changed."""
    with tempfile.TemporaryDirectory() as tmp:
        for rel, text in {**TREE, **(tree or {})}.items():
            os.makedirs(os.path.dirname(os.path.join(tmp, rel)), exist_ok=True)
            with open(os.path.join(tmp, rel), "w", encoding="utf-8") as f:
                f.write(text)
        items = covitems.native(tmp)
        items += [covitems.Item("user", "cmd:cp", ["good@arm", "good@x86", "bad"], "-"),
                  covitems.Item("user", "cmd:mv", ["good@arm", "bad"], "-"),
                  covitems.Item("user", "svc:logd", ["good@arm", "death"], "-", "LOGD.ELF"),
                  covitems.Item("kernel", "CONFIG_LATE_SEED", ["test", "red"], "-"),
                  covitems.Item("user", "CONFIG_LATE_SEED", ["boot", "red"], "-")]
        ev = covchecks.Evidence(tmp, items, {}, rows or ROWS, gate_rows.isa_of, gate or GATE)
        ev.ring3()
        ev.kernel_tests()
        ev.gate_rows()
        return empties(items, ev.hits), ev.findings, items, ev.hits


def self_test():
    src = "userspace/tests/ntest/src/main.rs"
    ask = ("native", "SYS_ASK")
    fails = []

    def expect(what, ok):
        if not ok:
            fails.append(what)

    expect("an ISA whose call is documented Unsupported owes no good answer", covitems.unsupported_on(
        "/// `Unsupported` on riscv64 and\n/// aarch64, whose ring 3 does it.\npub const X: u16 = 1;") == {"X": {"rv", "arm"}})
    aml = ("native", "Aml.eval")
    empty, bad, items, hits = planted()
    expect("an item with no check at all is empty in every case",
           empty.get(("native", "NODE_READ")) == ["good@rv", "good@arm", "good@x86", "right", "red", "measure", "limit"])
    expect("the good path, its error, the marked race and the canary are found", empty.get(ask) == ["right", "measure", "limit"])
    expect("no mark is refused", bad == [])
    expect("a typed command counts on the row's ISA only, its message as `bad`", empty.get(("user", "cmd:cp")) == ["good@x86"])
    expect("a command answered with its complaint alone is not shown to work", empty.get(("user", "cmd:mv")) == ["good@arm"])

    def shell(script, answer):
        return planted(gate=GATE[:4] + ['ushell_row "sh: tools (arm)" arm qemu PASS "%s" 30 "%s"' % (script, answer), ""] + GATE[6:])[0]

    for script, answer in (("mv gone b", "sh: gone: no such file"), ("mv gone b", "sh: /fat/gone: no such file"),
                           ("mv a >/ro/b", "sh: /ro/b: cannot open for writing")):
        cell = shell(script, answer).get(("user", "cmd:mv"), [])
        expect(f"a command answered with the shell's complaint about its file is not shown to work: {answer}",
               "good@arm" in cell and "bad" not in cell)
    expect("the shell's complaint about another command's file leaves a use good",
           "good@arm" not in shell("mv a b; cp gone c", "sh: gone: no such file").get(("user", "cmd:mv"), []))
    # What rows share stands outside their functions, in a row file: the script, and the answers in a list over two lines.
    shared = 'say="cp a b\nmv"\nsays=("done: (b)"\n    "mv: usage")\n'
    by_name = GATE[:4] + ['ushell_row "sh: tools (arm)" arm qemu PASS "$say" 30 "${says[@]}"', ""] + GATE[6:]
    cells = planted({"tools/gate/rows/a.sh": shared}, by_name)[0]
    expect("a script and answers named by variables are read", cells.get(("user", "cmd:cp")) == ["good@x86", "bad"]
           and cells.get(("user", "cmd:mv")) == ["good@arm"])
    mixed = GATE[:4] + ['ushell_row "sh: tools (arm)" arm qemu PASS "$say', 'mv z" 30 "${says[@]}"'] + GATE[6:]
    cells = planted({"tools/gate/rows/a.sh": shared}, mixed)[0]
    expect("a script part variable, part typed is read", cells.get(("user", "cmd:cp")) == ["good@x86", "bad"]
           and ("user", "cmd:mv") not in cells)
    marked = GATE[:3] + ["# covers: SYS_ASK right"] + by_name[4:]
    says = {"tools/gate/rows/a.sh": shared.replace("mv: usage", "SYS_ASK refused")}
    expect("a mark reads the answers its shell row asks for", not planted(says, marked)[1])
    expect("a mark whose item no answer names is refused", planted({"tools/gate/rows/a.sh": shared}, marked)[1])
    twice = planted({"tools/gate/rows/a.sh": shared, "tools/gate/rows/b.sh": 'say="cp"\n'}, by_name)[0]
    expect("a script two files name alike is nobody's", "good@arm" in twice.get(("user", "cmd:cp"), []))
    expect("a row's mark covers a service", ("user", "svc:logd") not in empty)

    def without(old, new=""):
        assert old in TREE[src], old
        return planted({src: TREE[src].replace(old, new)})

    expect("a check deleted empties its cell", "err:Invalid" in without('t.check(b"a wrong ask is Invalid"', "drop((")[0][ask])
    expect("a check of another status does not cover", "err:Invalid" in without("Err(Status::Invalid)", "Err(Status::PeerDied)")[0][ask])
    expect("a check that wants the status not to be answered does not cover",
           "err:Invalid" in without("no == Err(Status::Invalid)", "no != Err(Status::Invalid)")[0][ask])
    expect("a check in a comment does not count", "err:Invalid" in without('    t.check(b"a wrong', '    // t.check(b"a wrong')[0][ask])
    expect("a mark over code that never makes the call is refused",
           without("    thread_create(peer);\n    sys::ask::ask([0; 2]);", "    thread_create(peer);")[1])
    expect("a race mark over code that starts nothing is refused", without("    thread_create(peer);\n")[1])
    expect("a mark for an unknown item is refused", without("covers: SYS_ASK", "covers: SYS_ASKED")[1])
    expect("a mark for a case the item does not need is refused", without("SYS_ASK race", "SYS_ASK thunder")[1])
    expect("a check cannot mark its own canary", without("SYS_ASK race", "SYS_ASK red")[1])
    expect("a row's mark on a row that does not name the item is refused",
           planted(gate=GATE[:-1] + ["row other"], rows=ROWS[:-1] + [fake_row("something else (arm)", 8)])[1])
    expect("a canary row alone does not boot the program", "good@arm" in planted(rows=ROWS[3:])[0][ask])
    expect("a canary that names no check proves nothing",
           "red" in planted(rows=ROWS[:3] + [fake_row("ntest: ask canary (arm)", 4, "aarch64_ntest_row", "1")] + ROWS[4:])[0][ask])
    far = "// covers: CONFIG_LATE_SEED test\n" + "// covers: CONFIG_LATE_SEED test\n" * 6 + "#[test]\nfn all_answers() {}\n"
    expect("each of many marks above one test is read", not planted({"tests/host/a/src/lib.rs": far})[1])
    expect("a host test alone does not cover a native call", not covering(
        items[0], "good@arm", [covchecks.Hit(ask, "good", "host", "arm", "x")]))

    by_closure = TREE[src].replace("    let no = ", """    let aml = || AmlClient::new(e);
    t.check(b"a method is run", aml().eval(1).is_ok(), 0);
    let no = """)
    expect("a call through a closure that makes the client is followed", empty[aml][:3] == ["good@rv", "good@arm", "good@x86"]
           and planted({src: by_closure})[0][aml] == ["refused", "red"])
    here = {"userspace/services/acpid/Cargo.toml": '[package]\nname = "acpid"\n[package.metadata.azos]\nimages = ["ACPID.ELF"]\n',
            "userspace/services/acpid/src/main.rs": "fn serve() { AmlIdl::dispatch(s, q, r); }\n"}
    expect("an interface of a program one ISA can have is asked there alone", good_isas(here) == ["good@x86"])
    expect("an interface the kernel serves too is asked everywhere",
           good_isas({**here, "kernel/src/a.rs": "hosted!(AmlIdl);\n"}) == ["good@rv", "good@arm", "good@x86"])

    late, builds = ("kernel", "CONFIG_LATE_SEED"), {"body": 'try_build "CONFIG_LATE_$2=y"\n'}
    expect("an option nothing selects is empty", empty[late] == ["test", "red"])
    slow = {**fake_row("a slow source (arm)", 9, "wait_row", "SEED"), **builds}
    expect("an option a row's function builds with is no test of it by itself", planted(rows=ROWS + [slow])[0][late] == ["test", "red"])
    marked = GATE + ["# covers: CONFIG_LATE_SEED test", "row slow"]
    expect("a mark may name what the row builds with", planted(gate=marked, rows=ROWS + [{**slow, "line": 10}])[0][late] == ["red"])
    expect("a mark may not name what it does not", planted(gate=marked, rows=ROWS + [{**slow, "line": 10, "body": ""}])[1])
    for body, taken in (('# CONFIG_LATE_SEED=y is what this waits for\n', False), ('boot "$1" # with LATE_SEED\n', False),
                        ("echo CONFIG_LATE_SEED_MS=4\n", False), ('grep -qx CONFIG_LATE_SEED=y "$cfg"\n', True)):
        refused = planted(gate=marked, rows=ROWS + [{**slow, "line": 10, "body": body}])[1]
        expect(f"an option is named by the row's code and not by a comment or a longer name: {body.strip()}", bool(refused) != taken)
    unseeded = {**fake_row("a slow source, late canary (arm)", len(GATE) + 2, "wait_row", "SEED"), **builds}
    bitten = planted(gate=GATE + ["# covers: CONFIG_LATE_SEED red", "row slow"], rows=ROWS + [unseeded])[0]
    expect("a canary row marked for an option counts in both its lists",
           (bitten[late], bitten["user", "CONFIG_LATE_SEED"]) == (["test"], ["boot"]))
    ktest = {"kernel/src/smokes/a.rs": 'azos_ktest::ktest! {\n    fn source_waits() { on(cfg!(feature = "x"), "CONFIG_LATE_SEED"); }\n}\n'}
    expect("a canary that names several in-kernel tests turns the option of each red",
           late not in planted(ktest, rows=ROWS + [fake_row("ktest wait canary (arm)", 9, "ktest_row", "arm", "", "+other source_waits")])[0])

    known = {i.key for i in items}
    expect("the baseline of today is clean", compare(empty, empty, known) == [])
    fresh, _, more, _ = planted({"tools/lint/abi_snapshot.tsv": SNAP + "syscall\tconst SYS_NEW\tu64=3\n"})
    expect("a new call with no test is refused", any("SYS_NEW has no test" in l for l in compare(fresh, empty, {i.key for i in more})))
    doc = TREE["crates/core/abi/src/syscall_nr.rs"].replace("`Invalid`,", "`Invalid`, `PeerDied`,")
    grew = planted({"crates/core/abi/src/syscall_nr.rs": doc})[0]
    expect("a new documented answer with no test is refused", any("err:PeerDied" in l for l in compare(grew, empty, known)))
    expect("a covered cell must leave the baseline", compare({}, {ask: ["race"]}, known) != [])
    expect("a row for an item that is gone must leave it", any("no item any more" in l for l in compare({}, {("native", "SYS_OLD"): ["race"]}, known)))
    expect("the baseline reads back", parse(render(empty)) == empty)
    for text in ("native\tSYS_ASK\n", "native\tSYS_ASK\trace\nnative\tSYS_ASK\tright\n", "other\tSYS_ASK\trace\n"):
        try:
            parse(text)
            fails.append(f"a malformed baseline is refused: {text!r}")
        except ValueError:
            pass
    with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
        expect("a tree with nothing in it is red", reads_nothing(tmp))
    expect("the baseline may not grow", growth_refused())
    for f in fails:
        print("test_table self-test: NOT SO: " + f)
    print("test_table self-test: " + ("ok" if not fails else f"{len(fails)} failed"))
    return 1 if fails else 0


def good_isas(tree):
    """The ISAs `Aml.eval` is asked on, in the small tree with some files added and ACPID.ELF an x86_64 image."""
    with tempfile.TemporaryDirectory() as tmp:
        for rel, text in {**TREE, **tree}.items():
            os.makedirs(os.path.dirname(os.path.join(tmp, rel)), exist_ok=True)
            with open(os.path.join(tmp, rel), "w", encoding="utf-8") as f:
                f.write(text)
        items = covitems.native(tmp, {"USERSPACE_ACPID": ("Kconfig", set(), {"x86"})})
        return [n for i in items if i.id == "Aml.eval" for n in i.needs if n.startswith("good")]


def reads_nothing(tmp):
    """A tree with none of the sources: every list empty, nothing scanned."""
    ev = covchecks.Evidence(tmp, covitems.native(tmp), {}, [], gate_rows.isa_of, [])
    ev.ring3()
    return not covitems.native(tmp) and not any(ev.scanned[w] for w in MUST_SCAN)


def growth_refused():
    import test_names
    with tempfile.TemporaryDirectory() as tmp, test_names.isolated_git():
        def commit(text):
            path = os.path.join(tmp, BASELINE)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
            subprocess.run(["git", "-C", tmp, "add", "-A"], check=True)
            subprocess.run(["git", "-C", tmp, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "x"], check=True)
            return subprocess.run(["git", "-C", tmp, "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()

        subprocess.run(["git", "-C", tmp, "init", "-q"], check=True)
        first = commit("native\tSYS_ASK\trace\n")
        commit("native\tSYS_ASK\trace death\n")
        more = grown(tmp, parse("native\tSYS_ASK\trace death\n"), first)
        same = grown(tmp, parse("native\tSYS_ASK\trace\n"), first)
    return bool(more) and not same


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
