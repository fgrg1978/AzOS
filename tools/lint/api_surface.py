#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""api_surface.py: the public Rust API of each contract crate against tools/lint/areas/<area>/<crate>.tsv.

The snapshot lists every `pub` item the crate declares, read as text with no
build: functions with their signature, traits with each member (and whether a
member has a default), structs with their public fields, enums with their
variants, consts, statics, type aliases, `pub use` and `pub mod` lines, and the
trait impls of the crate's own public types. A crate's `pub const API_LEVEL`
is recorded in the snapshot header.

A signature says nothing of the bytes a function reads. The functions of FORMATS
decide a format that outlives the tree (a module's ELF note, a selector or a
target of a signed row, the badge a built program asks for), so their bodies are
rows too, `format NAME`: another body is a change, with its API_LEVEL and reason.

  api_surface.py                       the tree equals every snapshot, the source level equals
                                       the snapshot level, and, against git BASE (default HEAD), a
                                       removed or changed item, or a required trait member added to
                                       an existing trait, or a new variant of an existing enum that is not
                                       #[non_exhaustive], comes with a higher API_LEVEL and a line in
                                       the area's REASONS.tsv
  api_surface.py --update --reason R   record the tree; refuses a breaking change while the source
                                       API_LEVEL is not above the snapshot's; appends to REASONS.tsv
  api_surface.py --regen               rewrite the snapshots from the tree, no policy (rebase
                                       conflicts in the generated tables); the check still ratchets
  api_surface.py --crate NAME          only that crate (repeatable)
  api_surface.py --base REV            the git revision the ratchet compares against
  api_surface.py --self-test           the lint's own canaries

The ABI surfaces (syscalls, wire formats, struct layouts, the abi and ext-api crates,
the IDL tables and topology keywords) are tools/lint/abi_snapshot.py's, versioned by
ABI_VERSION and ext-api's API_LEVEL; this lint reads neither crate.
"""
import argparse
from pathlib import Path

import hashlib
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import area_tables  # noqa: E402

REPO = azos_tools.ROOT
DIR = "tools/lint/api"
REASONS = DIR + "/REASONS.tsv"
CRATES = {
    "arch_api": "arch/api",
    "azmod": "crates/core/azmod",
    "drv_api": "crates/drivers/api",
    "devif": "crates/core/devif",
    "drvkit": "crates/drivers/kit",
    "hwbus": "crates/drivers/hwbus",
    "hwbus_match": "crates/core/hwbus-match",
    "idl": "crates/core/idl",
    "relobj": "crates/core/relobj",
    "topology": "crates/core/topology",
    "time": "crates/core/time",
    "sched_core": "crates/core/sched-core",
}
# Functions, private ones too, whose body is a format: `module::[Type::]name`, `crate::name` at the root.
FORMATS = {
    "drvkit": ["az::Note::decode"],
    "hwbus_match": ["pattern::Pattern::parse", "pattern::hex", "pattern::hex_or_any", "pattern::dec"],
    "devif": ["crate::" + f for f in (
        "parse_target", "no_resource", "number", "index_below", "gpio_pin", "pwm_channel", "motor_wheel", "sensor_instance",
        "clock_source", "frame_camera", "block_partition", "i2c_device", "spi_device", "can_controller", "uart_port",
        "adc_channel", "display_connector", "sound_device", "volume_index", "vm_index", "vcpu_index")]
    + ["gpio::badge", "i2c::badge", "spi::badge", "volume::badge", "vm::vm_badge", "vm::vcpu_badge",
       "display::connector_badge", "sound::device_badge"],
}
LEVEL = re.compile(r"\bpub\s+const\s+API_LEVEL\s*:\s*u16\s*=\s*(\d+)\s*;")
KW = re.compile(r"(?:(?:const|unsafe|async|default)\s+|extern\s+\"[^\"]*\"\s+)*"
                r"(fn|struct|enum|union|trait|impl|mod|type|static|const|use)\b")
VIS = re.compile(r"pub\b(?:\s*\(([^)]*)\))?")
KEEP_ATTR = re.compile(r"^(cfg\b|repr\b|non_exhaustive\b|must_use\b)")


def clean(src):
    """(code, mask): the source with comments blanked; in mask string and char contents too."""
    code, mask = [], []
    i, n = 0, len(src)

    def put(c, m=None):
        code.append(c)
        mask.append(m if m is not None else c)

    while i < n:
        c = src[i]
        two = src[i:i + 2]
        if two == "//":
            while i < n and src[i] != "\n":
                put(" ")
                i += 1
        elif two == "/*":
            depth = 0
            while i < n:
                if src[i:i + 2] == "/*":
                    depth += 1
                    put(" "), put(" ")
                    i += 2
                elif src[i:i + 2] == "*/":
                    depth -= 1
                    put(" "), put(" ")
                    i += 2
                    if depth == 0:
                        break
                else:
                    put("\n" if src[i] == "\n" else " ")
                    i += 1
        elif c == "r" and re.match(r"r#*\"", src[i:i + 40]) and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            m = re.match(r"r(#*)\"", src[i:])
            close = "\"" + m.group(1)
            j = src.find(close, i + m.end())
            j = n if j < 0 else j + len(close)
            for k in range(i, j):
                put(src[k], "\n" if src[k] == "\n" else "x")
            i = j
        elif c == "\"":
            put(c)
            i += 1
            while i < n and src[i] != "\"":
                if src[i] == "\\" and i + 1 < n:
                    put(src[i], "x")
                    i += 1
                put(src[i], "\n" if src[i] == "\n" else "x")
                i += 1
            if i < n:
                put("\"")
                i += 1
        elif c == "'":
            m = re.match(r"'(?:\\.[^']*|[^\\'])'", src[i:i + 12])
            if m:
                for k in range(m.end()):
                    put(src[i + k], "x" if 0 < k < m.end() - 1 else None)
                i += m.end()
            else:
                put(c)
                i += 1
        else:
            put(c)
            i += 1
    return "".join(code), "".join(mask)


def match_close(mask, i):
    """Index just past the bracket that opens at mask[i]."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    depth = 0
    while i < len(mask):
        c = mask[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return len(mask)


def norm(s):
    s = re.sub(r"\s+", " ", s).strip()
    s = re.sub(r"\s*,\s*([)\]>}])", r"\1", s)
    s = re.sub(r"([(\[<])\s+", r"\1", s)
    s = re.sub(r"\s+([)\]>,;:])", r"\1", s)
    s = re.sub(r"\s*,\s*", ", ", s)
    s = re.sub(r"(?<!:):(?!:)\s*", ": ", s)
    return s.strip()


def short(sig):
    return sig if len(sig) <= 140 else sig[:100] + "...#" + hashlib.sha1(sig.encode()).hexdigest()[:10]


def split_top(mask, a, b):
    """Spans of a comma-separated list in mask[a:b], at bracket and angle depth 0."""
    out, depth, start, i = [], 0, a, a
    while i < b:
        c = mask[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "<":
            depth += 1
        elif c == ">" and mask[i - 1] not in "-=":
            depth -= 1
        elif c == "," and depth == 0:
            out.append((start, i))
            start = i + 1
        i += 1
    if mask[start:b].strip():
        out.append((start, b))
    return out


class Crate:
    def __init__(self, root, formats=()):
        self.root = root
        self.formats = set(formats)
        self.rows = []          # (key, sig, owner_type or None, kind, name)
        self.pubtypes = set()
        self.alltypes = set()
        self.impls = []         # (key, sig, trait_ident, self_ident)

    def file(self, rel, mpath, fdir):
        try:
            src = Path(self.root, rel).read_text(encoding="utf-8")
        except OSError:
            return
        code, mask = clean(src)
        self.items(code, mask, 0, len(mask), "mod", mpath, rel, fdir, True)

    def add(self, mpath, kind, name, sig, owner=None):
        self.rows.append((f"{mpath or 'crate'}::{kind} {name}", short(norm(sig)), owner, kind, name))

    def attrs(self, code, mask, i):
        out = []
        while True:
            while i < len(mask) and mask[i].isspace():
                i += 1
            if mask.startswith("#!", i):
                i = match_close(mask, mask.index("[", i))
                continue
            if not mask.startswith("#", i):
                return out, i
            j = mask.index("[", i)
            e = match_close(mask, j)
            out.append(norm(code[j + 1:e - 1]))
            i = e

    def skip_stmt(self, mask, i, end):
        while i < end:
            c = mask[i]
            if c in "([":
                i = match_close(mask, i)
            elif c == "{":
                i = match_close(mask, i)
                while i < end and mask[i].isspace():
                    i += 1
                if i < end and mask[i] == ";":
                    i += 1
                return i
            elif c == ";":
                return i + 1
            else:
                i += 1
        return end

    def find_end(self, mask, i, end, stop):
        """First index in mask[i:end] holding a char of `stop` at bracket depth 0."""
        depth = 0
        while i < end:
            c = mask[i]
            if c in "([":
                depth += 1
            elif c in ")]":
                depth -= 1
            elif depth == 0 and c in stop:
                return i
            elif c == "{" and "{" not in stop:
                i = match_close(mask, i)
                continue
            i += 1
        return end

    def items(self, code, mask, i, end, ctx, mpath, rel, fdir, top=False, owner=None):
        while i < end:
            attrs, i = self.attrs(code, mask, i)
            while i < end and mask[i].isspace():
                i += 1
            if i >= end:
                return
            if mask[i] == ";":
                i += 1
                continue
            test = any(re.fullmatch(r"cfg\(\s*test\s*\)", a) for a in attrs)
            keep = [a for a in attrs if KEEP_ATTR.match(a)]
            pre = "".join(f"#[{a}] " for a in keep)
            vm = VIS.match(mask, i)
            public = bool(vm) and not vm.group(1)
            if vm:
                i = vm.end()
                while i < end and mask[i].isspace():
                    i += 1
            m = re.compile(r"macro_rules\s*!\s*(\w+)").match(mask, i)
            if m:
                if "macro_export" in attrs and not test:
                    self.add(mpath, "macro", m.group(1), "")
                i = self.skip_stmt(mask, m.end(), end)
                continue
            if re.compile(r"extern\s+crate\b|extern\s*(\"[^\"]*\")?\s*\{").match(mask, i):
                i = self.skip_stmt(mask, i, end)
                continue
            m = KW.match(mask, i)
            if not m:
                i = self.skip_stmt(mask, i, end)
                continue
            kw = m.group(1)
            visible = public or ctx == "trait"
            if kw == "mod":
                nm = re.compile(r"mod\s+(\w+)").match(mask, m.start(1))
                name = nm.group(1)
                j = self.find_end(mask, nm.end(), end, ";{")
                if mask[j:j + 1] == "{":
                    e = match_close(mask, j)
                    if not test:
                        if public:
                            self.add(mpath, "mod", name, pre)
                        self.items(code, mask, j + 1, e - 1, "mod", (mpath + "::" if mpath else "") + (name if public else "~" + name),
                                   rel, os.path.join(fdir, name))
                    i = e
                else:
                    if not test:
                        if public:
                            self.add(mpath, "mod", name, pre)
                        self.child(code, attrs, name, public, mpath, rel, fdir)
                    i = j + 1
                continue
            if kw == "impl":
                j = self.find_end(mask, m.end(), end, "{")
                head = norm(code[m.start():j])
                e = match_close(mask, j)
                if not test:
                    hm = re.match(r"(?:unsafe\s+)?impl\s*(?:<.*?>\s*)?(.*)", head)
                    rest = hm.group(1) if hm else head
                    if re.search(r"\bfor\b", rest):
                        tr, selfty = re.split(r"\s+for\s+", rest, maxsplit=1)
                        ti = re.findall(r"\w+", tr.split("<")[0])
                        si = re.findall(r"\w+", re.sub(r"^(&\s*(mut\s+)?|dyn\s+)", "", selfty.split("<")[0].strip()))
                        self.impls.append((f"{mpath or 'crate'}::impl {head}", pre.strip(),
                                           ti[-1] if ti else "", si[-1] if si else ""))
                    else:
                        si = re.findall(r"\w+", rest.split("<")[0].split(" where")[0])
                        sname = si[-1] if si else "?"
                        self.items(code, mask, j + 1, e - 1, "impl", mpath, rel, fdir, owner=(sname, norm(rest.split(" where")[0])))
                i = e
                continue
            if kw == "fn":
                j = self.find_end(mask, m.end(), end, ";{")
                head = code[m.start():j]
                fm = re.match(r"(.*?\bfn)\s+(\w+)", head, re.S)
                name = fm.group(2)
                dflt = mask[j:j + 1] == "{"
                i = match_close(mask, j) if dflt else j + 1
                full = f"{owner[0]}::{name}" if ctx == "impl" else name
                if not test and f"{mpath or 'crate'}::{full}" in self.formats:
                    self.add(mpath, "format", full, code[j:i])
                if test or not visible or (ctx == "mod" and not public and owner is None):
                    continue
                if ctx == "trait":
                    self.add(mpath, "trait", f"{owner[0]}/fn {name}", pre + head + (" @dflt" if dflt else " @req"))
                elif ctx == "impl":
                    self.add(mpath, "fn", f"{owner[0]}::{name}", pre + head, owner[0])
                else:
                    self.add(mpath, "fn", name, pre + head)
                continue
            if kw in ("const", "static", "type", "use"):
                j = self.find_end(mask, m.start(1), end, ";")
                head = code[m.start():j]
                i = j + 1
                if test or not visible:
                    continue
                if kw == "use":
                    self.add(mpath, "use", norm(head[3:]), pre)
                    continue
                nm = re.match(r"(?:.*?\b)?" + kw + r"\s+(?:mut\s+)?(\w+)", head, re.S)
                name = nm.group(1)
                if ctx == "trait":
                    self.add(mpath, "trait", f"{owner[0]}/{kw} {name}", pre + head + (" @dflt" if "=" in mask[m.start():j] else " @req"))
                elif ctx == "impl":
                    self.add(mpath, kw, f"{owner[0]}::{name}", pre + head, owner[0])
                else:
                    self.add(mpath, kw, name, pre + head)
                    if kw == "type":
                        self.pubtypes.add(name)
                continue
            # struct, enum, union, trait
            nm = re.compile(r"\s*(\w+)").match(mask, m.end())
            name = nm.group(1)
            j, angle, where = nm.end(), 0, False
            while j < end:
                c = mask[j]
                if c == "<":
                    angle += 1
                elif c == ">" and mask[j - 1] not in "-=":
                    angle -= 1
                elif angle == 0:
                    if mask.startswith("where", j) and not mask[j - 1].isalnum():
                        where = True
                    if c == "(" and not where and kw != "trait":
                        break
                    if c == "(":
                        j = match_close(mask, j)
                        continue
                    if c in "{;":
                        break
                j += 1
            head = code[m.start():j]
            if mask[j:j + 1] == "{":
                e = match_close(mask, j)
                bs, be = j + 1, e - 1
            elif mask[j:j + 1] == "(":
                e = match_close(mask, j)
                bs, be = j + 1, e - 1
                e = self.find_end(mask, e, end, ";") + 1
            else:
                bs = be = j
                e = j + 1
            i = e
            self.alltypes.add(name)
            if test or not visible:
                continue
            if kw == "trait":
                self.pubtypes.add(name)
                self.add(mpath, "trait", name, pre + head)
                self.items(code, mask, bs, be, "trait", mpath, rel, fdir, owner=(name, ""))
                continue
            self.pubtypes.add(name)
            spans = split_top(mask, bs, be) if mask[j:j + 1] in "{(" else []
            tuple_ = mask[j:j + 1] == "("
            if kw == "enum":
                self.add(mpath, "enum", name, pre + head)
                for a, b in spans:
                    at, k = self.attrs(code, mask, a)
                    if k < b and not any(re.fullmatch(r"cfg\(\s*test\s*\)", x) for x in at):
                        self.add(mpath, "enum", f"{name}/{norm(code[k:b])}", "")
                continue
            opaque = False
            fields = []
            for idx, (a, b) in enumerate(spans):
                at, k = self.attrs(code, mask, a)
                fv = VIS.match(mask, k)
                if fv and not fv.group(1):
                    text = norm(code[fv.end():b])
                    fields.append((f"{name}.{idx}" if tuple_ else f"{name}.{text.split(':')[0].strip()}",
                                   text.split(":", 1)[1].strip() if not tuple_ else text))
                elif k < b:
                    opaque = True
            self.add(mpath, kw, name, pre + head + (" @opaque" if opaque else ""))
            for fname, fty in fields:
                self.add(mpath, "field", fname, fty)

    def child(self, code, attrs, name, public, mpath, rel, fdir):
        cp = None
        for a in attrs:
            pm = re.match(r"path\s*=\s*\"([^\"]*)\"", a)
            if pm:
                cp = os.path.normpath(os.path.join(os.path.dirname(rel), pm.group(1)))
        sub = (mpath + "::" if mpath else "") + (name if public else "~" + name)
        if cp:
            self.file(cp, sub, os.path.join(os.path.dirname(cp), os.path.splitext(os.path.basename(cp))[0]))
            return
        for cand, nd in ((f"{fdir}/{name}.rs", f"{fdir}/{name}"), (f"{fdir}/{name}/mod.rs", f"{fdir}/{name}")):
            if os.path.exists(os.path.join(self.root, cand)):
                self.file(cand, sub, nd)
                return

    def finish(self):
        pub = self.pubtypes
        out = [(k, s) for k, s, owner, kind, name in self.rows if owner is None or owner in pub]
        for k, s, tr, st in self.impls:
            if st in pub or st not in self.alltypes:
                out.append((k, s))
        seen, rows = {}, {}
        for k, s in out:
            n = seen.get(k, 0) + 1
            seen[k] = n
            rows[k if n == 1 else f"{k}#{n}"] = s
        return rows


def scan(root, crate_dir, formats=()):
    """(rows, level) of the crate under root/crate_dir."""
    c = Crate(root, formats)
    c.file(f"{crate_dir}/src/lib.rs", "", f"{crate_dir}/src")
    level = None
    try:
        lm = LEVEL.search(clean(Path(root, crate_dir, "src/lib.rs").read_text(encoding="utf-8"))[0])
        level = int(lm.group(1)) if lm else None
    except OSError:
        pass
    return c.finish(), level


def tree_of(root, name):
    """scan() of a contract crate, and what is wrong with the scan itself."""
    formats = FORMATS.get(name, ())
    rows, level = scan(root, CRATES[name], formats)
    errs = []
    if level is None:
        errs.append(f"{name}: {CRATES[name]}/src/lib.rs has no `pub const API_LEVEL: u16 = N;`")
    for f in formats:
        mpath, _, fn = f.partition("::")
        if not any(k == f"{mpath}::format {fn}" or k == f"{f.rpartition('::')[0]}::format {f.rpartition('::')[2]}" for k in rows):
            errs.append(f"{name}: FORMATS names {f}, which the crate does not have")
    return rows, level, errs


def load_snap(text):
    level, rows = None, {}
    for ln in text.splitlines():
        if ln.startswith("# api_level"):
            level = int(ln.split()[2])
        elif ln and not ln.startswith("#"):
            k, _, s = ln.partition("\t")
            rows[k] = s
    return level, rows


def render(crate, level, rows):
    head = ["# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only",
            "# SPDX-FileCopyrightText: 2026 Fernando Rodriguez",
            f"# {crate}: public items, written by tools/lint/api_surface.py; change with --update --reason, never by hand",
            f"# api_level {level}"]
    return "\n".join(head + [f"{k}\t{rows[k]}" for k in sorted(rows)]) + "\n"


def diff(old, new):
    """(removed, changed, added, breaking_added): keys."""
    removed = sorted(k for k in old if k not in new)
    changed = sorted(k for k in old if k in new and old[k] != new[k])
    added = sorted(k for k in new if k not in old)
    bad = []
    for k in added:
        if "/" in k and new[k].endswith("@req"):
            if k.split("/")[0] in old:
                bad.append(k)
        elif "::enum " in k and "/" in k:
            parent = k.split("/")[0]
            if parent in old and "non_exhaustive" not in old[parent]:
                bad.append(k)
    return removed, changed, added, bad


def breaking(d):
    return bool(d[0] or d[1] or d[3])


def reasons_have(text, crate, level):
    for ln in text.splitlines():
        p = ln.split("\t")
        if len(p) >= 3 and p[0] == crate and p[1] == str(level) and p[2].strip():
            return True
    return False


def git_show(rev, path):
    r = subprocess.run(["git", "-C", REPO, "show", f"{rev}:{path}"], capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else None


def snapshot_path(root, name):
    flat = Path(root) / DIR / (name + ".tsv")
    parts = area_tables.shards(flat)
    if len(parts) > 1:
        raise ValueError(f"{name}: more than one API snapshot")
    if parts:
        return parts[0]
    if flat.exists() or not (Path(root) / area_tables.AREAS).is_dir():
        return flat
    source = f"{CRATES[name]}/src/lib.rs"
    area = area_tables.owners(root, [source])[source]
    return Path(root) / area_tables.AREAS / area / flat.name


def base_snapshot(base, name, snapshot):
    flat = f"{DIR}/{name}.tsv"
    old = git_show(base, snapshot) or git_show(base, flat)
    if old is not None:
        return old
    # The source can move to another owner between the comparison and this tree.
    paths = subprocess.run(
        ["git", "-C", REPO, "ls-tree", "-r", "--name-only", base, "--", str(area_tables.AREAS)],
        capture_output=True, text=True,
    ).stdout.splitlines()
    matches = [p for p in paths if p.endswith(f"/{name}.tsv")]
    if len(matches) > 1:
        raise ValueError(f"{base}: more than one snapshot for {name}")
    return git_show(base, matches[0]) if matches else None


def read_reasons(root):
    path = Path(root) / REASONS
    return "".join(area_tables.lines(path)) if area_tables.exists(path) else ""


def read(p):
    try:
        return Path(p).read_text(encoding="utf-8")
    except OSError:
        return None


def check(names, base, root=REPO):
    errs = []
    rtext = read_reasons(root)
    for n in names:
        tree, level, bad = tree_of(root, n)
        if bad:
            errs += bad
            continue
        text = read(snapshot_path(root, n))
        if text is None:
            errs.append(f"{n}: no snapshot; run api_surface.py --update --reason 'initial snapshot'")
            continue
        slevel, snap = load_snap(text)
        d = diff(snap, tree)
        if d[0] or d[1] or d[2]:
            for tag, ks in (("removed", d[0]), ("changed", d[1]), ("added", d[2])):
                for k in ks[:4]:
                    errs.append(f"{n}: {tag} {k}")
            errs.append(f"{n}: the tree differs from its snapshot; api_surface.py --update --reason R"
                        + (" (a breaking change needs an API_LEVEL bump first)" if breaking(d) else ""))
        if slevel != level:
            errs.append(f"{n}: API_LEVEL is {level} in the source, {slevel} in the snapshot")
        old = base_snapshot(base, n, snapshot_path(root, n).relative_to(root)) if base else None
        if old:
            olevel, orows = load_snap(old)
            od = diff(orows, snap)
            if slevel is not None and olevel is not None and slevel < olevel:
                errs.append(f"{n}: API_LEVEL went down ({olevel} -> {slevel})")
            if breaking(od):
                if slevel is None or olevel is None or slevel <= olevel:
                    errs.append(f"{n}: the snapshot loses or changes {len(od[0]) + len(od[1])} item(s) "
                                f"({(od[0] + od[1] + od[3])[0]}) without an API_LEVEL bump above {olevel}")
                elif not reasons_have(rtext, n, slevel):
                    errs.append(f"{n}: API_LEVEL {slevel} has no line in {REASONS}")
    return errs


def update(names, reason, root=REPO):
    rtext = read_reasons(root)
    lines, errs = [], []
    for n in names:
        tree, level, bad = tree_of(root, n)
        if bad:
            errs += bad
            continue
        text = read(snapshot_path(root, n))
        slevel, snap = load_snap(text) if text else (None, {})
        d = diff(snap, tree)
        if text and breaking(d) and slevel is not None and level <= slevel:
            errs.append(f"{n}: a removed, changed or required item ({(d[0] + d[1] + d[3])[0]}) needs API_LEVEL above {slevel}")
            continue
        if not (d[0] or d[1] or d[2]) and slevel == level:
            continue
        if not reason:
            errs.append(f"{n}: --reason is required")
            continue
        lines.append((n, level, f"{reason} (+{len(d[2])} -{len(d[0])} ~{len(d[1])})", render(n, level, tree)))
    if errs:
        return errs
    for n, level, why, body in lines:
        path = snapshot_path(root, n)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
        rtext += f"{n}\t{level}\t{why}\n"
    if lines:
        header = ("# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only\n"
                  "# SPDX-FileCopyrightText: 2026 Fernando Rodriguez\n"
                  "# crate<TAB>api_level<TAB>reason; appended by api_surface.py --update\n")
        rows = [line for line in rtext.splitlines(keepends=True)
                if line.strip() and not line.startswith("#")]
        flat = Path(root) / REASONS
        if flat.exists() or not (Path(root) / area_tables.AREAS).is_dir():
            flat.write_text(header + "".join(rows), encoding="utf-8")
        else:
            parts = area_tables.partition(root, flat.name, rows, crates=CRATES)
            area_tables.write_shards(root, flat.name, header, parts)
    return []


def regen(names, root=REPO):
    for n in names:
        tree, level, bad = tree_of(root, n)
        if bad:
            return bad
        path = snapshot_path(root, n)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(render(n, level, tree), encoding="utf-8")
    return []


FIXTURE = '''
//! doc
pub const API_LEVEL: u16 = 3;
pub mod a;
mod hidden { pub fn inner(x: u8) -> u8 { x } }
pub use a::Thing;
pub fn keep(x: u32, y: &str) -> Result<(), E> { let _ = "}"; Ok(()) }
pub(crate) fn crate_only() {}
fn private() {}
pub const K: u8 = 4;
pub trait Chip: Send { fn must(&self) -> u8; fn opt(&self) -> u8 { 1 } const ID: u8; }
pub struct S { pub a: u8, b: u8 }
pub struct T(pub u16, u8);
pub enum E { A, B(u8), C { x: u8 } }
impl S { pub fn new() -> Self { S { a: 0, b: 0 } } fn hid(&self) {} }
impl Chip for S { fn must(&self) -> u8 { 0 } const ID: u8 = 1; }
impl Chip for Private { fn must(&self) -> u8 { 0 } const ID: u8 = 1; }
struct Private;
#[cfg(test)]
mod tests { pub fn t() {} }
#[macro_export]
macro_rules! m { () => { pub fn nope() {} }; }
'''


def self_test():
    bad = []

    def ok(c, msg):
        if not c:
            bad.append(msg)

    with tempfile.TemporaryDirectory() as td:
        d = os.path.join(td, "c", "src")
        os.makedirs(d)
        Path(d, "lib.rs").write_text(FIXTURE)
        Path(d, "a.rs").write_text("pub struct Thing { pub v: [u8; 4] }\npub fn deep() {}\n")
        rows, level = scan(td, "c")
        ks = set(rows)
        ok(level == 3, "level read")
        for k in ("crate::fn keep", "crate::const K", "crate::trait Chip", "crate::trait Chip/fn must", "crate::trait Chip/fn opt",
                  "crate::trait Chip/const ID", "crate::struct S", "crate::field S.a", "crate::struct T", "crate::field T.0",
                  "crate::enum E", "crate::enum E/B(u8)", "crate::fn S::new", "crate::mod a", "a::struct Thing", "a::fn deep",
                  "crate::use a::Thing", "~hidden::fn inner", "crate::macro m", "crate::impl impl Chip for S"):
            ok(k in ks, f"fixture has {k}")
        for k in ("crate::fn crate_only", "crate::fn private", "crate::field S.b", "crate::fn S::hid", "crate::fn nope",
                  "crate::fn t", "crate::impl impl Chip for Private", "crate::struct Private"):
            ok(k not in ks, f"fixture hides {k}")
        ok(rows["crate::trait Chip/fn must"].endswith("@req") and rows["crate::trait Chip/fn opt"].endswith("@dflt"), "default marks")
        ok(rows["crate::struct S"].endswith("@opaque"), "private field marks the struct opaque")
        ok(rows["crate::fn keep"] == "fn keep(x: u32, y: &str) -> Result<(), E>", "signature " + rows["crate::fn keep"])
        base = dict(rows)

        def mut(f):
            Path(d, "lib.rs").write_text(f(FIXTURE))
            return scan(td, "c")[0]

        dr = diff(base, mut(lambda s: s.replace("pub fn keep(x: u32, y: &str) -> Result<(), E> { let _ = \"}\"; Ok(()) }", "")))
        ok(dr[0] == ["crate::fn keep"] and breaking(dr), "canary: a removed pub fn must be breaking")
        dr = diff(base, mut(lambda s: s.replace("keep(x: u32", "keep(x: u64")))
        ok(dr[1] == ["crate::fn keep"] and breaking(dr), "canary: a changed signature must be breaking")
        dr = diff(base, mut(lambda s: s.replace("fn opt(&self) -> u8 { 1 }", "fn opt(&self) -> u8 { 1 } fn more(&self);")))
        ok(breaking(dr) and dr[3], "canary: a required trait member added to a trait must be breaking")
        dr = diff(base, mut(lambda s: s.replace("fn opt(&self) -> u8 { 1 }", "fn opt(&self) -> u8 { 1 } fn more(&self) {}")))
        ok(not breaking(dr) and dr[2], "a defaulted trait member is additive")
        dr = diff(base, mut(lambda s: s.replace("C { x: u8 } }", "C { x: u8 }, D }")))
        ok(breaking(dr) and dr[3] == ["crate::enum E/D"], "canary: a new variant of an exhaustive enum must be breaking")
        dr = diff(base, mut(lambda s: s.replace("pub enum E {", "#[non_exhaustive] pub enum E {")))
        nx = scan(td, "c")[0]
        dr = diff(nx, mut(lambda s: s.replace("pub enum E {", "#[non_exhaustive] pub enum E { Z,")))
        ok(not breaking(dr) and dr[2] == ["crate::enum E/Z"], "a new variant of a non_exhaustive enum is additive")
        dr = diff(base, mut(lambda s: s + "pub fn extra() {}\n"))
        ok(not breaking(dr) and dr[2] == ["crate::fn extra"], "an added fn is additive")
        dr = diff(base, mut(lambda s: s.replace("fn private() {}", "fn private(a: u8) {}")))
        ok(not (dr[0] or dr[1] or dr[2]), "a private change is invisible")
        dr = diff(base, mut(lambda s: s.replace("pub a: u8", "pub a: u16")))
        ok(dr[1] == ["crate::field S.a"], "a field type change is a change")
        mut(lambda s: s)
        # a format is a body: of a private function, of a method, of a module's function
        names = ["crate::private", "crate::S::hid", "a::deep"]
        body = lambda f: (mut(f), scan(td, "c", names)[0])[1]
        fmt = body(lambda s: s)
        ok({"crate::format private", "crate::format S::hid", "a::format deep"} <= set(fmt), "format bodies are rows")
        ok(set(fmt) - set(base) == {"crate::format private", "crate::format S::hid", "a::format deep"}, "only the named bodies")
        dr = diff(fmt, body(lambda s: s.replace("fn private() {}", "fn private() { shift(4); }")))
        ok(dr[1] == ["crate::format private"] and breaking(dr), "canary: another body of a format must be breaking")
        said = body(lambda s: s.replace("fn private() {}", "fn private() { shift(4); }"))
        dr = diff(said, body(lambda s: s.replace("fn private() {}", "fn private() { // why\n shift(4); }")))
        ok(not (dr[0] or dr[1] or dr[2]), "a comment in a format's body is no change")
        CRATES["c"], FORMATS["c"] = "c", ["crate::gone"]
        ok(any("crate::gone" in e for e in tree_of(td, "c")[2]), "canary: a format no function has must be reported")
        del CRATES["c"], FORMATS["c"]
        mut(lambda s: s)
        # the policy end to end, in a scratch repo
        os.makedirs(os.path.join(td, DIR))
        CRATES["c"] = "c"
        try:
            ok(update(["c"], "initial", td) == [], "initial snapshot")
            ok(check(["c"], None, td) == [], "fresh snapshot checks clean")
            mut(lambda s: s.replace("pub const K: u8 = 4;", ""))
            ok(any("differs" in e for e in check(["c"], None, td)), "canary: a removed pub const turns the check red")
            ok(any("needs API_LEVEL" in e for e in update(["c"], "drop K", td)), "canary: --update refuses a removal without a bump")
            mut(lambda s: s.replace("pub const K: u8 = 4;", "").replace("API_LEVEL: u16 = 3", "API_LEVEL: u16 = 4"))
            ok(any("--reason" in e for e in update(["c"], "", td)), "--update wants a reason")
            ok(update(["c"], "drop K", td) == [] and check(["c"], None, td) == [], "bumped removal with a reason passes")
            ok(reasons_have(read(os.path.join(td, REASONS)), "c", 4), "reason recorded")
        finally:
            del CRATES["c"]
    # the real crates parse and carry a level
    for n in CRATES:
        rows, _, errs = tree_of(REPO, n)
        ok(len(rows) > 3 and not errs, f"the real {n} has rows, an API_LEVEL and its formats: {errs}")
    for b in bad:
        print("api_surface self-test FAIL:", b)
    if not bad:
        print("api_surface self-test ok")
    return 1 if bad else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--update", action="store_true")
    ap.add_argument("--regen", action="store_true")
    ap.add_argument("--reason", default="")
    ap.add_argument("--crate", action="append", choices=sorted(CRATES))
    ap.add_argument("--base", default=os.environ.get("API_SURFACE_BASE", "HEAD"))
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.self_test:
        return self_test()
    names = a.crate or sorted(CRATES)
    if a.regen:
        errs = regen(names)
    elif a.update:
        errs = update(names, a.reason.strip())
    else:
        errs = check(names, a.base)
        if not errs:
            print(f"api_surface: {len(names)} contract crates match their snapshots")
    for e in errs:
        print("api_surface:", e)
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
