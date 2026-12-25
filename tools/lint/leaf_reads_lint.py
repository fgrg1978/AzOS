#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Lint: a leaf table of a running space is read only where nothing can free it meanwhile.

A promotion or a fork takes a leaf table out of a space that runs and frees it once every read section has ended (`uaccess::wait_readers`).
A walk outside one may read a table somebody else has by then. So a raw walk (the names in RAW, or an `l0` table reached by hand) is
accepted inside the argument of `uaccess::walking(..)`, and anywhere else only in a function with a row in tools/lint/areas/*/leaf_reads.tsv:

  path, TAB, function, TAB, raw walks in it, TAB, why nothing frees the table: one of WHY, TAB, one line

The count is exact: one more walk in a listed function fails until somebody has looked at it. An entry kept from a walk until a lock is taken
is looked up again with `vmm::leaf0_again`.

A second rule: no device and no kernel object keeps a frame of a private mapping. A fork makes such a frame read-only in both spaces and the
next store moves the page to a new one, so whoever kept the old address would go on with a frame the program no longer sees. What a device or
a ring holds is a memory object, which a fork shares and never copies. So every function that turns a program's address into a frame, takes a
reference on a frame or pins one (the names in FRAME) has a row in tools/lint/areas/*/frame_holds.tsv, of the same five fields, with one of HOLD.

A third rule: the kernel stores in no page it asked for only to read. Its map of RAM is writable, so a store through a read translation goes
round copy-on-write, the program's own rights and the dirty mark. So a translation that does not ask for write (the names in READ, or one of
RIGHT whose `write` argument is anything but the word `true`) has a row in tools/lint/areas/*/user_reads.tsv, of the same five fields, with
one of READER; and the listed function holds no form of a store (STORE) unless the reason is one of STORES. Not seen: an address the
function hands to another one that stores through it, and a store by a name STORE does not hold. A reader looks at both when a row is made.

  python3 tools/lint/leaf_reads_lint.py               check
  python3 tools/lint/leaf_reads_lint.py --list        every site of the three rules, as rows
  python3 tools/lint/leaf_reads_lint.py --self-test   the lint's own canaries
"""
import glob
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
from arch_cfg_lint import strip_rust  # noqa: E402

ROOT = azos_tools.ROOT
TABLES = "tools/lint/areas/*/leaf_reads.tsv"
HOLDS = "tools/lint/areas/*/frame_holds.tsv"
READS = "tools/lint/areas/*/user_reads.tsv"
MM = "crates/core/mm/src/"
WHY = {
    "lock": "the caller holds the space's lock, which every promotion takes",
    "section": "runs in its caller's read section",
    "hold": "the space is held for a fork or a permission change, and a held space promotes nothing",
    "record": "no anonymous mapping covers the block while this runs, so it cannot be promoted",
    "private": "no CPU runs on the root and no pass of the reclaim task knows it",
    "kernel": "the kernel's own table, whose leaf tables are never freed under a walk",
    "upper": "reads the tables above a leaf table only, which a running space keeps until its teardown",
    "caller": "walks for its callers and answers an entry or a word: each of them has its own row or section",
}
HOLD = {
    "copy": "the frame is read or written before the call ends, and nothing keeps its address",
    "ask": "answers whether or where the page is mapped, for a caller that keeps no address or has its own row",
    "share": "a count of the copy-on-write kind: a store by any holder leaves the frame to the others",
    "private": "no CPU runs on the root yet",
    "kernel": "the frame is the kernel's or a locked row's, which a fork leaves out of the child",
}
READER = {
    "bytes": "reads the bytes, or cleans their cache lines, before the call ends",
    "ask": "answers whether or where the page is mapped, and goes through no address",
    "right": "passes on the right its caller asked for: each caller that reads has its own row",
    "image": "fills an image no CPU runs yet, whose pages are not writable to the program",
    "canary": "reads; the one store is a gate canary's",
}
STORES = {"right", "image", "canary"}
NAMES = "walk|walk_level|walk_charged|leaf|leaf_level|translate|user_l0_leaf|for_each_leaf_in|look"
LOCAL = NAMES + "|l0_read|l0_peek|next_valid|next_present|table_words"
QUALIFIED = re.compile(r"\bvmm\s*::\s*(?:" + LOCAL + r")\s*\(")
BARE = re.compile(r"(?<![\w.:])(?:" + LOCAL + r")\s*\(")
ISA = re.compile(r"\.\s*(?:harvest_accessed|harvest_dirty|resolve_accessed_fault|resolve_dirty_fault)\s*\(")
BY_HAND = re.compile(r"\b(?:phys_to_virt|pt_word|pt_read|word_at)\s*\(\s*(?:\w*l0\w*\b|pt\s*[+,]|ARCH\s*\.\s*pte_phys\(\s*\w*l1\w*\s*\))")
FRAME = re.compile(r"(?<![\w.])(?:translate_user\w*|user_frame|page_addref\w*|set_frame_modifier|HeldFrame\s*::\s*\w+)\s*\(")
READ = re.compile(r"(?<![\w.])(?:translate_user_readable_nofault|translate_user_exec_nofault|user_frame)\s*\(")
# The position of the argument that says the right: a `write` flag, or a type of uaccess::Right.
RIGHT = {"translate_user": 2, "fault_in_user": 2, "with_frame": 2, "resident": 3}
WRITES = {"true", "Write"}
ASKED = re.compile(r"(?<![\w.])(" + "|".join(RIGHT) + r")\s*\(")
STORE = re.compile(r"\bas\s+\*mut\b|\bfrom_raw_parts_mut\b|\b(?:with_frame_bytes|zero_frame|copy_frame|write_bytes|write_volatile|write_unaligned)\s*\("
                   r"|\.\s*(?:write|cast_mut|copy_from|copy_from_nonoverlapping|copy_to|copy_to_nonoverlapping|replace|swap|store|fetch_\w+|compare_exchange\w*)\s*\("
                   r"|\bptr\s*::\s*(?:write\w*|copy|copy_nonoverlapping|replace|swap\w*)\s*(?:::\s*<[^()]*>\s*)?\(")
FN = re.compile(r"\bfn\s+(\w+)")
SKIP = re.compile(r"/tests?/|_tests?\.rs$|/tests\.rs$|^kernel/src/ktest|^kernel/src/smokes/|/ktests?/")


def closing(src, i, pair):
    """The offset after the bracket that closes the one at `i`."""
    depth = 0
    while i < len(src):
        depth += {pair[0]: 1, pair[1]: -1}.get(src[i], 0)
        i += 1
        if depth == 0:
            break
    return i


def functions(src):
    """(start, end, name) of every function with a body."""
    out = []
    for m in FN.finditer(src):
        depth, i = 0, m.end()
        while i < len(src) and not (depth == 0 and src[i] in "{;"):
            depth += {"(": 1, "[": 1, ")": -1, "]": -1}.get(src[i], 0)
            i += 1
        if i < len(src) and src[i] == "{":
            out.append((m.start(), closing(src, i, "{}"), m.group(1)))
    return out


def test_mods(code):
    return [(m.end() - 1, closing(code, m.end() - 1, "{}")) for m in re.finditer(r"#\[cfg\(test\)\]\s*(?:pub\s+)?mod\s+\w+\s*\{", code)]


def by_function(code, marks, skip):
    """{function: [line of each of `marks` outside the ranges `skip`]}."""
    fns = functions(code)
    out = {}
    for at in sorted(marks):
        if any(a <= at < b for a, b in skip):
            continue
        around = [f for f in fns if f[0] <= at < f[1]]
        name = max(around)[2] if around else "-"
        out.setdefault(name, []).append(code.count("\n", 0, at) + 1)
    return out


def holds_in(rel, src):
    """{function: [line of each frame taken from a program's address, counted or pinned]}."""
    code = strip_rust(src)
    marks = {m.start() for m in FRAME.finditer(code) if not re.search(r"\bfn\s+$", code[:m.start()][-12:])}
    return by_function(code, marks, test_mods(code))


def arguments(code, i):
    """The arguments of the call whose bracket opens at `i`."""
    end, depth, out, start = closing(code, i, "()") - 1, 0, [], i + 1
    for k in range(i + 1, end):
        depth += {"(": 1, "[": 1, "{": 1, ")": -1, "]": -1, "}": -1}.get(code[k], 0)
        if code[k] == "," and depth == 0:
            out.append(code[start:k].strip())
            start = k + 1
    return out + [code[start:end].strip()]


def reads_in(rel, src):
    """({function: [line of each translation that does not ask for write]}, {function of those: line of its first store})."""
    code = strip_rust(src)
    called = lambda m: not re.search(r"\bfn\s+$", code[:m.start()][-12:])
    marks = {m.start() for m in READ.finditer(code) if called(m)}
    for m in filter(called, ASKED.finditer(code)):
        args = arguments(code, m.end() - 1)
        at = RIGHT[m.group(1)]
        if len(args) <= at or args[at] not in WRITES:
            marks.add(m.start())
    skip = test_mods(code)
    sites = by_function(code, marks, skip)
    stores = by_function(code, {m.start() for m in STORE.finditer(code)}, skip)
    return sites, {fn: stores[fn][0] for fn in sites if fn in stores}


def walks_in(rel, src):
    """{function: [line of each raw walk outside a section]}."""
    code = strip_rust(src)
    in_vmm = rel.startswith(MM) and re.match(r"(?:vmm|cow)", os.path.basename(rel))
    marks = {m.start() for m in QUALIFIED.finditer(code)}
    if rel.startswith(MM):
        marks |= {m.start() for m in ISA.finditer(code)}
    if in_vmm:
        marks |= {m.start() for m in BARE.finditer(code) if not re.search(r"\bfn\s+$", code[:m.start()][-12:])}
        marks |= {m.start() for m in BY_HAND.finditer(code)}
    held = [(m.end() - 1, closing(code, m.end() - 1, "()")) for m in re.finditer(r"\b(?:walking|set_leaf_state)\s*\(", code)]
    return by_function(code, marks, held + test_mods(code))


def sources():
    for root in ("crates", "kernel/src"):
        for path in glob.glob(os.path.join(ROOT, root, "**/*.rs"), recursive=True):
            rel = os.path.relpath(path, ROOT)
            if not SKIP.search(rel):
                with open(path, encoding="utf-8") as f:
                    yield rel, f.read()


def rows(paths, why):
    """({(path, function): (count, reason)}, errors)."""
    out, errs = {}, []
    for path in paths:
        with open(path, encoding="utf-8") as f:
            for n, line in enumerate(f, 1):
                if not line.strip() or line.startswith("#"):
                    continue
                c = line.rstrip("\n").split("\t")
                if len(c) != 5 or not c[2].isdigit() or c[3] not in why or not c[4].strip():
                    errs.append(f"{os.path.relpath(path, ROOT)}:{n}: want path, function, count, one of {', '.join(why)}, a line of why")
                elif (c[0], c[1]) in out:
                    errs.append(f"{os.path.relpath(path, ROOT)}:{n}: {c[0]} {c[1]} has two rows")
                else:
                    out[(c[0], c[1])] = (int(c[2]), c[3])
    return out, errs


WALKS = ("walks a leaf table outside a read section", "use uaccess::walking with vmm::look, vmm::user_leaf or vmm::leaf0_again, or say in "
         f"{TABLES} why nothing frees the table")
FRAMES = ("takes, counts or pins a program's frame", "a device or a ring holds a memory object (memobj_dma_pin, memobj_buffer_pin), because a fork "
          f"moves a private page; if nothing keeps the frame, say so in {HOLDS}")
READERS = ("asks for a program's page without write", "a page the kernel stores in is asked for with write (uaccess::copy_out, vmm::fault_in_user "
           f"with `true`, vmm::translate_user_writable_nofault); if this only reads, say so in {READS}")


def compare(found, table, rule=WALKS):
    does, instead = rule
    errs = []
    for (rel, fn), lines in sorted(found.items()):
        want = table.get((rel, fn), 0)
        if len(lines) != want:
            errs.append(f"{rel}:{lines[-1]}: {fn} {does} {len(lines)} time(s), its row says {want}: {instead}")
    errs += [f"{rel}: {fn} has a row and no longer {does}: drop it" for rel, fn in sorted(table) if (rel, fn) not in found]
    return errs


def stored(stores, reasons):
    """A listed reader that also stores."""
    return [f"{rel}:{line}: {fn} asks for a program's page only to read, and stores: ask for write, or part the two"
            for (rel, fn), line in sorted(stores.items()) if reasons.get((rel, fn)) not in STORES]


def judge(sites, table, why, rule, stores=()):
    if len(sites) < 10:
        return [f"only {len(sites)} functions with a site: the scan is broken"]
    table, errs = rows(sorted(glob.glob(os.path.join(ROOT, table))), why)
    errs += compare(sites, {k: n for k, (n, _) in table.items()}, rule)
    return errs + (stored(stores, {k: w for k, (_, w) in table.items()}) if stores else [])


def check():
    walks, frames, reads, stores = {}, {}, {}, {}
    for rel, src in sources():
        walks.update({(rel, fn): lines for fn, lines in walks_in(rel, src).items()})
        frames.update({(rel, fn): lines for fn, lines in holds_in(rel, src).items()})
        sites, writes = reads_in(rel, src)
        reads.update({(rel, fn): lines for fn, lines in sites.items()})
        stores.update({(rel, fn): line for fn, line in writes.items()})
    errs = judge(walks, TABLES, WHY, WALKS) + judge(frames, HOLDS, HOLD, FRAMES) + judge(reads, READS, READER, READERS, stores)
    return walks, frames, reads, errs


def self_test():
    vmm, other = MM + "vmm_x.rs", "crates/core/sched/src/x.rs"
    assert walks_in(vmm, "fn a() { let p = walk(r, v, false); }\n") == {"a": [1]}, "a bare walk of vmm is found"
    assert walks_in(vmm, "pub(crate) fn walk(r: usize) -> [u8; 2] { l0_read(p) }\n") == {"walk": [1]}, "a definition is no call"
    assert walks_in(vmm, "fn a() { uaccess::walking(|| look(r, v)); }\nfn b() { look(r, v); }\n") == {"b": [2]}, "only the section's argument is held"
    assert walks_in(vmm, "fn a() { uaccess::walking(|| 1); look(r, v); }\n") == {"a": [1]}, "a walk after the section is outside it"
    assert walks_in(vmm, "fn a() { // walk(r)\n    f(\"walk(\"); s.walk(x); }\n") == {}, "a comment, a string and a method are no walk"
    assert walks_in(vmm, "fn a() { pt_word(u_l0, 3); phys_to_virt(l0_pt + 8); phys_to_virt(l1_pt); phys_to_virt(ARCH.pte_phys(l1) + 8); }\n") == {"a": [1, 1, 1]}, "a table reached by hand"
    assert walks_in(vmm, "fn a() { pt_read(pt, v); word_at(l0_pt, 1); pt_read(l1_pt, 2); pt_peek(l0_ptr); }\n") == {"a": [1, 1]}, "a word by table and index; an entry a walk answered is no new walk"
    assert walks_in(vmm, "fn a() { fn b() { walk(r); } }\n") == {"b": [1]}, "the inner function answers"
    assert walks_in(vmm, "#[cfg(test)]\nmod t { fn a() { walk(r); } }\n") == {}, "a test's own root"
    assert walks_in(other, "fn a() { walk(r); azos_mm::vmm::translate(r, v); }\n") == {"a": [1]}, "elsewhere only a vmm name is one"
    assert walks_in(MM + "pager_x.rs", "fn a() { ARCH.harvest_accessed(r, v, 1); }\n") == {"a": [1]}, "the ISA's walks"
    one = {(vmm, "a"): [4]}
    assert compare(one, {}) and compare(one, {(vmm, "a"): 2}) and not compare(one, {(vmm, "a"): 1}), "no row, a wrong count, a right one"
    assert compare({}, {(vmm, "a"): 1}), "a stale row"
    pin = "fn a() {}\nfn dma_pin_user(pt: usize, va: usize) { let pa = vmm::translate_user(pt, va, true)?; page_addref(pa); device.map(pa); }\n"
    assert holds_in(other, pin) == {"dma_pin_user": [2, 2]}, "a device given a program's private page is found"
    assert compare({(other, "dma_pin_user"): [2, 2]}, {}, FRAMES), "and refused without a row"
    assert holds_in(other, "pub fn user_frame(r: usize) {}\nfn a() { x.user_frame(1); // translate_user(\n }\n") == {}, "a definition, a method and a comment"
    assert holds_in(vmm, "fn a() { translate_user_writable_nofault(r, v); HeldFrame::any(p); }\n") == {"a": [1, 1]}, "every form of them"
    poke = "fn poke(pt: usize, va: usize) { let pa = vmm::translate_user(pt, va, false)?;\n unsafe { (phys_to_virt(pa) as *mut u8).write(1) }; }\n"
    sites, stores = reads_in(other, poke)
    assert sites == {"poke": [1]} and stores == {"poke": 2}, "a store in a page asked for only to read is found"
    assert compare({(other, "poke"): [1]}, {}, READERS), "it is refused without a row"
    assert stored({(other, "poke"): 2}, {(other, "poke"): "bytes"}), "a row that says it reads does not let it store"
    for how in ("(*(phys_to_virt(pa) as *const AtomicU32)).store(1, Relaxed)", "(*(phys_to_virt(pa) as *const AtomicU32)).fetch_or(1, Relaxed)",
                "core::ptr::write(at(pa), 1)", "ptr::copy_nonoverlapping(src, at(pa), n)"):
        assert reads_in(other, f"fn poke() {{ let pa = vmm::translate_user(pt, va, false)?;\n unsafe {{ {how} }}; }}\n")[1] == {"poke": 2}, how
    assert reads_in(other, "fn ask() { user_frame(r, v); WORD.load(Relaxed); }\n")[1] == {}, "a load is no store"
    assert not stored({(other, "poke"): 2}, {(other, "poke"): "image"}), "a loader's fill does"
    assert reads_in(other, poke.replace("false", "true")) == ({}, {}), "asked for with write, it is no reader"
    assert reads_in(vmm, "fn a() { fault_in_user(r, f(v, true), write); with_frame(p, u, Write, |x| g(x, false)); resident(&s, p, u, E::RIGHT); }\n")[0] == {"a": [1, 1]}, "the argument itself, not one like it"
    assert reads_in(vmm, "fn a() { with_frame(p, u, Read, |x| x); translate_user(r, v, true); }\n")[0] == {"a": [1]}, "a right given as a type"
    assert reads_in(vmm, "fn a() { translate_user_readable_nofault(r, v); user_frame(r, v); }\npub fn user_frame(r: usize) {}\n")[0] == {"a": [1, 1]}, "the names that never ask"
    assert SKIP.search("crates/core/mm/src/memobj/tests/kinds.rs") and not SKIP.search(vmm)
    print("self-test ok")


def main():
    if "--self-test" in sys.argv:
        self_test()
        return 0
    found, frames, reads, errs = check()
    if "--list" in sys.argv:
        for table, sites in ((TABLES, found), (HOLDS, frames), (READS, reads)):
            print(f"# {table}")
            for (rel, fn), lines in sorted(sites.items()):
                print(f"{rel}\t{fn}\t{len(lines)}\t{lines}")
        return 0
    for e in errs:
        print(e)
    if not errs:
        print(f"leaf_reads_lint: ok, {len(found)} functions walk outside a section {len(frames)} take a program's frame "
              f"and {len(reads)} ask for its page to read, each with its reason")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
