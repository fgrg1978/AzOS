#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""A SECURITY level changed by hand moves every option that follows it, and leaves what a person set.

An expanded `.config` holds a line for every option, and kconfiglib takes each line as a value set by hand: a level
changed in it would move nothing. Here an option counts as set by hand when its value is not the default the rest of
the configuration gives it; the others are defaults, and follow. A value set by hand to what was already the default
cannot be told from one, and follows too.

    python3 tools/build/kconfig_level.py CONFIG   # CONFIG whose level was edited: move the options, or say what is refused
    python3 tools/build/kconfig_level.py --check CONFIG   # exit 1 when the level was edited and nothing moved yet (a build)
    python3 tools/build/kconfig_level.py --gaps CONFIG    # print what the level asks for and this configuration does not have
    python3 tools/build/kconfig_level.py --menu   # menuconfig, where a changed level moves the options at once

SECURITY_LEVEL_SAVED (config/axes/Kconfig.security) is the level the lines of a `.config` were written under. A full
`.config` without it is from an older tree: where its options are those of another level than the one it asks for, the
tool stops and says so. A defconfig or a list of asks has neither, has only what it asks for, and is left alone.
"""
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "."))
import azos_tools  # noqa: E402
import kconfig_dropped  # noqa: E402

LEVELS = ("GENERAL", "HARDENED", "SEPARATION_STATIC", "CONFIDENTIAL")
WEAKER = "SECURITY_WEAKER_"
MISSING = "MISSING AT THIS LEVEL: "
SAVED_RE = re.compile(r'^CONFIG_SECURITY_LEVEL_SAVED="(\w+)"$', re.M)
# An option with no prompt: only a full .config has its line.
FULL_RE = re.compile(r"^CONFIG_PAGE_SHIFT=", re.M)
LEVEL_RE = re.compile(r"^CONFIG_SECURITY_(%s)=y$" % "|".join(LEVELS), re.M)


def levels(text):
    """(the level the lines of a configuration were written under, the level it asks for); None for one it does not say."""
    saved, asked = SAVED_RE.findall(text), LEVEL_RE.findall(text)
    return (saved[-1] if saved else None, asked[-1] if asked else None)


def values(kconf):
    return {s.name: s.str_value for s in kconf.unique_defined_syms}


def _load(kconf, text):
    fd, path = tempfile.mkstemp(suffix=".config")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        kconf.load_config(path)
    finally:
        os.unlink(path)


def by_hand(kconf):
    """The loaded configuration as the lines that are not its defaults."""
    fd, path = tempfile.mkstemp(suffix=".config")
    os.close(fd)
    try:
        kconf.write_min_config(path, header="")
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    finally:
        os.unlink(path)


def let_defaults_follow(kconf):
    """Take back from the loaded configuration every value that is its default; no value changes."""
    before, lines = values(kconf), by_hand(kconf)
    _load(kconf, lines)
    if values(kconf) != before:
        _load(kconf, "".join(f'CONFIG_{n}="{v}"\n' if kconf.syms[n].orig_type == _string() else f"CONFIG_{n}={v}\n"
                             for n, v in before.items() if v))


def _string():
    from kconfiglib import STRING

    return STRING


def follow(kconf, text):
    """Load `text`, whose level was edited, with the options that follow the old level moved to the new one.
    Returns {name: (old value, new value)} of what moved, or None when the level is the one the file was written under."""
    if not edited(text):
        return None
    old, new = levels(text)
    _load(kconf, f"{text}\nCONFIG_SECURITY_{old}=y\n")
    before = values(kconf)
    _load(kconf, f"{by_hand(kconf)}CONFIG_SECURITY_{new}=y\n")
    return {n: (before[n], v) for n, v in values(kconf).items() if v != before[n]}


def gaps(kconf):
    """The `comment` lines of the tree that say what the loaded level asks for and the configuration does not have."""
    from kconfiglib import COMMENT, expr_value

    return [n.prompt[0][len(MISSING):] for n in kconf.node_iter()
            if n.item == COMMENT and n.prompt[0].startswith(MISSING) and expr_value(n.prompt[1])]


def edited(text):
    old, new = levels(text)
    return old is not None and new is not None and old != new


def unmarked(text):
    """A full .config that does not say the level its lines were written under."""
    saved, asked = levels(text)
    return saved is None and asked is not None and FULL_RE.search(text) is not None


def written_under(kconf, text):
    """The level of an unmarked .config by its options: the one under which the fewest of them are not defaults."""
    asked, by_level = levels(text)[1], {}
    for level in LEVELS:
        _load(kconf, f"{text}\nCONFIG_SECURITY_{level}=y\n")
        if kconf.syms[f"SECURITY_{level}"].str_value == "y":
            by_level[level] = by_hand(kconf).count("\n")
    return min(by_level, key=lambda level: (by_level[level], level != asked), default=asked)


def tree():
    from kconfiglib import Kconfig

    os.chdir(azos_tools.ROOT)
    return Kconfig("Kconfig", warn_to_stderr=False)


def run(path, check=False):
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    where = os.path.abspath(path)
    if unmarked(text):
        asked = levels(text)[1]
        under = written_under(tree(), text)
        if under == asked:
            return 0
        print(f"kconfig: {path}: it asks for the SECURITY level {asked} and its options are those of {under}. Add the line\n"
              f'  CONFIG_SECURITY_LEVEL_SAVED="{under}"   and run make olddefconfig: they follow the level\n'
              f'  CONFIG_SECURITY_LEVEL_SAVED="{asked}"   to keep them as they are: the boot names what is weaker than the level\n'
              "or start again from make defconfig", file=sys.stderr)
        return 1
    if not edited(text):
        return 0
    old, new = levels(text)
    if check:
        print(f"kconfig: {path}: the SECURITY level was changed from {old} to {new} and its options have not followed: "
              "run make olddefconfig", file=sys.stderr)
        return 1
    kconf = tree()
    moved = follow(kconf, text)
    refused = [f"CONFIG_{n}=y is refused under {new} (depends on {dep})" for n, dep in kconfig_dropped.dropped(kconf)]
    refused += [f"CONFIG_{n}=n is refused under {new} (n needs {cond})" for n, cond in kconfig_dropped.forced(kconf)]
    if refused:
        print("\n".join(f"kconfig: {path}: {r}: set by hand, take the line out" for r in refused), file=sys.stderr)
        return 1
    kconf.write_config(where)
    shown = [n for n in moved if not n.startswith("SECURITY_") and kconf.syms[n].choice is None]
    weaker = sorted(s.name[len(WEAKER):] for s in kconf.unique_defined_syms if s.name.startswith(WEAKER) and s.str_value == "y")
    print(f"[CONFIG] SECURITY {old} -> {new}: {len(shown)} options and their choices follow it")
    if weaker:
        print(f"[CONFIG] weaker than the level, kept as set by hand: {', '.join(weaker)}")
    return 0


def menu():
    config = os.environ.get("KCONFIG_CONFIG", ".config")
    if os.path.exists(config) and run(config):
        return 1
    import kconfiglib
    import menuconfig

    needs_save = menuconfig._needs_save

    def loaded():
        """menuconfig asks this once after every file it loads."""
        changed = needs_save()
        let_defaults_follow(menuconfig._kconf)
        return changed

    menuconfig._needs_save = loaded
    menuconfig.menuconfig(kconfiglib.standard_kconfig(menuconfig.__doc__))
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--menu"]:
        del sys.argv[1:]
        sys.exit(menu())
    elif len(sys.argv) == 3 and sys.argv[1] == "--gaps":
        config = os.path.abspath(sys.argv[2])
        kconf = tree()
        kconf.load_config(config)
        for gap in gaps(kconf):
            print(f"[CONFIG] missing at this SECURITY level: {gap}")
    elif len(sys.argv) == 3 and sys.argv[1] == "--check":
        sys.exit(run(sys.argv[2], check=True))
    elif len(sys.argv) == 2 and not sys.argv[1].startswith("-"):
        sys.exit(run(sys.argv[1]))
    else:
        print(__doc__)
        sys.exit(2)
