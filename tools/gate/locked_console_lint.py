#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""A row that types at a preset's locked console types only what a person there may do.

Under CONSOLE_LOCKDOWN the shell and its tools write to /tmp alone, and most privileged commands are refused. A row that
writes to /fat or starts one of those is red for a reason it does not test, or its canary is green for one. This runs the
rows that boot a preset (`USH_PRESET`) under stubs, takes each script they would type, and refuses such a line.
What the console may do is read from the tree: the grants of crates/core/topology/src/builder/view_caps.rs and the
preset's own Kconfig. A row may type a refused command when what it looks for is that refusal (REFUSALS).

  locked_console_lint.py          exit 1 on a finding, or when a row that boots a preset could not be read
  locked_console_lint.py --list   what each row types at a locked console
"""
import collections
import os
import posixpath
import re
import shlex
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import covitems  # noqa: E402
sys.path.insert(0, os.path.join(azos_tools.ROOT, "tools/build"))
import defconfig_menu  # noqa: E402

ROOT = azos_tools.ROOT
VIEW_CAPS = "crates/core/topology/src/builder/view_caps.rs"
POWER = "userspace/services/power/src/main.rs"
ISA = {"rv": "riscv64", "arm": "aarch64", "x86": "x86_64"}
WRITABLE = "/tmp"
# The grant each TOOLBOX.ELF command needs, any one of them; none: no row of the tool ever holds it.
NEEDS = {
    "beep": {"TOOLBOX_AUDIO_CAP", "TOOLBOX_SOUND_CAP"}, "clock": {"TOOLBOX_CLOCK_STEP_CAP"}, "fsck": {"TOOLBOX_VOLUME_CAP"},
    "host": {"TOOLBOX_RESOLVE_CAP", "TOOLBOX_NET_CAP"}, "input": {"INPUT_CALL"}, "inspect": {"INSPECT_PUBLIC_CAP"},
    "log": {"ROOT_RO"}, "ntp": {"TOOLBOX_NET_CAP"}, "ps": {"TASK_VIEW_CAP"}, "sensors": {"TOOLBOX_SENSORS"},
    "swapoff": set(), "swapon": set(), "vm": {"TOOLBOX_IMPORTS"}, "window": {"COMPOSITOR_CALL"},
}
FREE = {"args", "echo", "hold", "ls", "sleep", "spin", "wc", "yes"}
# What a refused command prints, and the file that prints it.
REFUSALS = {"power": (POWER, "this console takes")}
# The operands each command writes.
WRITES = {"cp": lambda a: a[-1:], **dict.fromkeys(("kibi", "mkdir", "mv", "rm", "rmdir", "tee", "touch"), lambda a: a)}
FN = re.compile(r"^\s*([A-Za-z_]\w*)\(\)\s*\{", re.M)
TOP_FN = re.compile(r"([A-Za-z_]\w*)\(\)\s*\{")
SITE = re.compile(r"\bUSH_PRESET=")
Typed = collections.namedtuple("Typed", "fn preset label isa expect script markers")
Console = collections.namedtuple("Console", "caps option gated launches commands orders")

RUN = r"""
exec 9>&1 1>/dev/null 2>&1
. "$STUBS"
eval "$NOTHING"
for f in $SOURCES; do . "$f"; done
. "$STUBS"
rm() { :; }
par() { while :; do case "$1" in -n) shift 2 ;; -*) shift ;; *) break ;; esac; done; shift; "$@"; }
par_row() { case "$1" in -*) shift ;; esac; "$@"; }
host_job() { :; }
ci_row() { :; }
ushell_row() {
    if builtin [ -z "${USH_PRESET:-}" ]; then return 0; fi
    local script="$5" w
    builtin printf '%s\037%s\037%s\037%s\037%s\037%s' "${FUNCNAME[1]}" "$USH_PRESET" "$1" "$2" "$4" "$script" >&9
    shift 6
    for w; do builtin printf '\037%s' "$w" >&9; done
    builtin printf '\036' >&9
}
for s in $SECTIONS; do builtin printf '= %s\036' "$s" >&9; "$s"; done
builtin printf '.\036' >&9
"""


def site_functions(text):
    """The functions whose lines boot a preset; one written inside another counts as the outer one."""
    out, name = set(), None
    for line in text.splitlines():
        m = TOP_FN.match(line)
        name = m.group(1) if m else name
        if SITE.search(line) and not line.lstrip().startswith("#"):
            out.add(name)
    return out


def typed(root=ROOT):
    """([Typed], [what could not be read]) of the rows that type at a preset's console."""
    def text(rel):
        with open(os.path.join(root, rel), encoding="utf-8") as f:
            return f.read()
    pieces = {p: text(p) for p in azos_tools.gate_pieces(root)}
    helpers = set().union(*map(site_functions, pieces.values()))
    calls = re.compile("|".join([SITE.pattern] + [r"\b%s\b" % h for h in sorted(helpers)]))
    sections, sources, sites = [], list(pieces), set(helpers)
    for rel in azos_tools.gate_sources(root):
        if rel == azos_tools.GATE_MAIN or not calls.search(src := text(rel)):
            continue
        sources.append(rel)
        sites |= site_functions(src)
        for part in re.split(r"(?m)^(?=gate_rows_\w+\(\))", src)[1:]:
            if any(calls.search(line) for line in part.splitlines() if not line.lstrip().startswith("#")):
                sections.append(FN.match(part).group(1))
    nothing = "\n".join(f"{n}() {{ :; }}" for n in sorted(set(FN.findall(text(azos_tools.GATE_TEMPLATE)))))
    with tempfile.TemporaryDirectory(prefix="locked-console-") as work:
        run = subprocess.run(["/bin/bash", "-c", RUN], cwd=work, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300, env={
            "T": work, "LC_ALL": "C", "STUBS": os.path.join(ROOT, "tools/gate/row_builds.sh"), "NOTHING": nothing,
            "SOURCES": " ".join(os.path.join(root, s) for s in sources), "SECTIONS": " ".join(sections)})
    rows, errs, section, seen = [], [], None, collections.Counter()
    records = run.stdout.split("\036")
    for record in records[:-1]:
        if record.startswith("= "):
            section = record[2:]
        elif record != ".":
            fn, preset, label, isa, expect, script, *markers = record.split("\037")
            rows.append(Typed(fn, preset, label, isa, expect, script, tuple(markers)))
            seen[section] += 1
    if records[-2:] != [".", ""]:
        errs.append(f"the rows stopped early, in {section}")
    errs += [f"{s}: it boots a preset, and no script of it was read" for s in sections if not seen[s]]
    errs += [f"{f}: it boots a preset, and no row reached it" for f in sorted(sites - {r.fn for r in rows}, key=str)]
    return rows, errs


def console(root=ROOT):
    """What the grants of a locked console allow, or ValueError when this lint no longer reads them right."""
    view = covitems.read(root, VIEW_CAPS)
    tools = re.search(r"const TOOLBOX_CAPS_LOCKDOWN: &\[CapSpec\] = if azos_limits::(\w+) \{\s*&\[([^\]]*)\]\s*"
                      r"\} else \{\s*&\[([^\]]*)\]\s*\};", view)
    shell = re.search(r"const SH_CAPS_LOCKDOWN: &\[CapSpec\] = \{(.*?)^\};", view, re.M | re.S)
    if not tools or not shell or "SH_SCRATCH" not in shell[1] or "FAT" in shell[1]:
        raise ValueError(f"{VIEW_CAPS}: the locked shell's grants are not the ones this lint knows")
    more, caps = (set(re.findall(r"\w+", arm)) for arm in tools.groups()[1:])
    if not caps < more:
        raise ValueError(f"{VIEW_CAPS}: {tools[1]} does not add to the locked tools' grants")
    builder = "".join(covitems.read(root, f"crates/core/topology/src/builder/{f}")
                      for f in sorted(os.listdir(os.path.join(root, "crates/core/topology/src/builder"))) if f.endswith(".rs"))
    builder += covitems.read(root, "crates/core/topology/src/builder.rs")
    lost = sorted(c for c in set().union(*NEEDS.values()) if not re.search(r"\bconst %s\b" % c, builder))
    if lost:
        raise ValueError("NEEDS names a grant the topology does not have: " + " ".join(lost))
    commands = covitems.commands(root, covitems.programs(root))
    applets = {c for c, who in commands.items() if "toolbox" in who}
    if applets != set(NEEDS) | FREE:
        raise ValueError("TOOLBOX.ELF's commands and NEEDS with FREE differ: " + " ".join(sorted(applets ^ (set(NEEDS) | FREE))))
    for cmd, (path, said) in REFUSALS.items():
        if said not in covitems.read(root, path):
            raise ValueError(f"{path}: `{cmd}` does not print `{said}`")
    orders = re.search(r"this console takes ([^\"]*) only", covitems.read(root, POWER))
    return Console(caps, tools[1], more - caps, set(re.findall(r"launch\(TASK_(\w+)_IMAGE\)", shell[1])), commands,
                   set(re.findall(r"`power (\w+)`", orders[1])))


def lines_of(script):
    """[(the line, [(words, [paths it redirects to])])] of a script's typed lines; None for a line that does not parse."""
    for line in script.split("\n"):
        if line[:1] in ("#", "^") or not (code := line[1:] if line[:1] == "!" else line).strip():
            continue
        lex = shlex.shlex(code, posix=True, punctuation_chars="|;&<>")
        lex.whitespace_split, lex.commenters = True, ""
        try:
            tokens = list(lex)
        except ValueError:
            yield code, None
            continue
        cmds, words, to, take = [], [], [], None
        for t in tokens + [";"]:
            if set(t) <= set("|;&<>"):
                if "<" in t or ">" in t:
                    take = "" if t.endswith("&") else t
                else:
                    cmds.append((words, to))
                    words, to = [], []
            elif take is not None:
                to += [t] if ">" in take else []
                take = None
            else:
                words.append(t)
        yield code, [c for c in cmds if c[0] or c[1]]


def refused(row, may, on):
    """[(line, why)] of what a row types that this console refuses; `on(symbol)`: is the option on in the preset?"""
    out, here = [], "/"
    for line, cmds in lines_of(row.script):
        if cmds is None:
            out.append((line, "the line does not parse"))
            continue
        for words, to in cmds:
            words, base = list(words), here
            while words and re.fullmatch(r"[A-Z_]\w*=.*", words[0]):
                words.pop(0)
            if words[:2] == ["limit", "--mem"]:
                words = words[3:]
            if words[:1] == ["jail"]:
                words = words[2 if words[1:2] == ["-w"] else 1:]
                base, words = posixpath.join(here, (words or ["/"])[0]), [w.lstrip("/") if i else w for i, w in enumerate(words[1:])]
            cmd = re.sub(r"\.elf$", "", posixpath.basename(words[0]).lower()) if words else ""
            args = [w for w in words[1:] if not w.startswith("-")]
            if cmd == "cd":
                here = posixpath.normpath(posixpath.join(here, (args or ["/"])[0]))
            written = [posixpath.join(here, p) for p in to] + [posixpath.join(base, p) for p in WRITES.get(cmd, lambda a: [])(args)]
            out += [(line, f"writes to {p}, outside {WRITABLE}") for p in map(posixpath.normpath, written) if not (p + "/").startswith(WRITABLE + "/")]
            who = may.commands.get(cmd)
            if who is None:
                continue
            own = [w for w in who if w not in covitems.PROVIDERS]
            image = cmd.upper()
            started = image in may.launches and on("USERSPACE_" + image) and (image != "POWER" or on("CONSOLE_LOGIN"))
            # The option's grants go to a person who logged in: with no first user to make, a shell may open to nobody.
            caps = may.caps | (may.gated if on(may.option) and on("CONSOLE_FIRST_USER") else set())
            holds = cmd in FREE or bool(NEEDS.get(cmd, set()) & caps)
            if own and len(own) == len(who) and not started:
                why = f"{image}.ELF is not started from there"
            elif who == ["toolbox"] and not holds:
                why = f"the tool holds no right for `{cmd}` there"
            elif cmd == "power" and (args[:1] or [""])[0] not in may.orders:
                why = "`power` takes only " + " and ".join(sorted(may.orders)) + " there"
            else:
                continue
            said = REFUSALS.get(cmd, ("", None))[1]
            if said is None or not any(said in m for m in row.markers):
                out.append((line, why))
    return out


def options(cells):
    """{(preset, ISA): its loaded option reader} for each cell, as `make defconfig ARCH= PRESET=` expands it."""
    import kconfiglib
    old, out = os.getcwd(), {}
    os.chdir(ROOT)
    try:
        tree = kconfiglib.Kconfig("Kconfig", warn=False, warn_to_stderr=False)
        for preset, isa in sorted(cells):
            name = defconfig_menu.defconfig_name(preset, isa, defconfig_menu.preset_hwclass(preset))
            text = subprocess.run([sys.executable, "tools/build/gen_defconfigs.py", "--print", name], check=True, capture_output=True, text=True).stdout
            with tempfile.NamedTemporaryFile("w", suffix=".config") as f:
                f.write(text)
                f.flush()
                tree.load_config(f.name)
            out[preset, isa] = {s.name for s in tree.unique_defined_syms if s.str_value == "y"}.__contains__
    finally:
        os.chdir(old)
    return out


def main(argv):
    if argv not in ([], ["--list"]):
        print(__doc__)
        return 2
    rows, errs = typed()
    try:
        may = console()
    except ValueError as e:
        print(f"locked console: {e}")
        return 1
    of = options({(r.preset, ISA[r.isa]) for r in rows})
    locked = [r for r in rows if of[r.preset, ISA[r.isa]]("CONSOLE_LOCKDOWN")]
    if not locked:
        errs.append("no row types at a locked console: this lint read nothing")
    for r in locked:
        if argv:
            print(f"{r.label} ({r.preset} {ISA[r.isa]}, {r.expect})")
            print("".join(f"    {line}\n" for line in r.script.split("\n")), end="")
        errs += [f"{r.label}: types `{line}` at the locked console of {r.preset} {ISA[r.isa]}: {why}"
                 for line, why in refused(r, may, of[r.preset, ISA[r.isa]])]
    print("\n".join(f"locked console: {e}" for e in errs) if errs else f"locked console: {len(locked)} scripts, ok")
    return int(bool(errs))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
