# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""What the host tools share: where the checkout is, and how one tool reaches another.

A tool that needs the checkout root, or another tool's module, starts with

    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
    import azos_tools  # noqa: E402

The quoted part is the way from the tool's own directory to tools/lib/;
tools/lint/tools_layout.py rewrites it when a tool moves. Importing this module
puts every directory of tools/ that holds Python modules on sys.path, ahead of
the installed packages, so a tool imports another by its file name wherever the
two live (file names are unique across tools/; the layout lint checks it).

It also puts the vendored kconfiglib ahead of an installed one, for this process and
for the `python3 -m olddefconfig` it starts.

    ROOT        the checkout (absolute, not resolved through symlinks)
    TOOLS       ROOT/tools
    KCONFIGLIB  ROOT/third_party/kconfiglib
"""

import os
import sys

TOOLS = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
ROOT = os.path.dirname(TOOLS)
KCONFIGLIB = os.path.join(ROOT, "third_party", "kconfiglib")

# tools/keys/ holds key files only; __pycache__ is Python's own.
_SKIP = {"keys", "__pycache__"}


def module_dirs():
    """The directories under tools/ that hold a Python module, sorted."""
    dirs = []
    for d, subdirs, names in os.walk(TOOLS):
        subdirs[:] = sorted(s for s in subdirs if s not in _SKIP and not s.startswith("."))
        if any(n.endswith(".py") for n in names):
            dirs.append(d)
    return sorted(dirs)


for _d in reversed(module_dirs()):
    if _d not in sys.path:
        sys.path.insert(0, _d)

if os.path.isdir(KCONFIGLIB):
    sys.path.insert(0, KCONFIGLIB)
    _inherited = [p for p in os.environ.get("PYTHONPATH", "").split(os.pathsep) if p and p != KCONFIGLIB]
    os.environ["PYTHONPATH"] = os.pathsep.join([KCONFIGLIB] + _inherited)


# Physical sources for file lints. gate_text() follows the dispatch order.
GATE_MAIN = "tools/gate/ci_check.sh"
GATE_TEMPLATE = "tools/gate/ci/ci_check.sh.in"
GATE_PARTS_DIR = "tools/gate/rows/"
GATE_PARTS_GLOBS = (GATE_PARTS_DIR + "*.sh", GATE_PARTS_DIR + "*.d/*.sh")
GATE_PIECES_GLOB = "tools/gate/ci/area/*.sh"


def gate_sources(root=None):
    """The gate's source files as paths relative to the checkout: the main script, then
    its sourced parts (rows/*.sh and the drop-ins rows/<area>.d/*.sh) in path order."""
    import glob
    root = root or ROOT
    parts = {os.path.relpath(p, root) for g in GATE_PARTS_GLOBS for p in glob.glob(os.path.join(root, g))}
    return [GATE_MAIN] + sorted(parts)


def gate_pieces(root=None):
    """The helper definitions the template's `#@fn` lines stand for: tools/gate/ci/area/*.sh."""
    import glob
    root = root or ROOT
    return sorted(os.path.relpath(p, root) for p in glob.glob(os.path.join(root, GATE_PIECES_GLOB)))


def is_gate_source(path, root=None):
    return path in gate_sources(root)


def gate_sections(root=None):
    import row_layout
    root = root or ROOT
    return row_layout.sections(root, gate_sources(root))


def gate_text(root=None):
    """The shell seen by the inventory, including row calls in execution order."""
    return "".join(line for _, _, lines in gate_sections(root) for line in lines)


def gate_line_map(root=None):
    """(path, virtual first, virtual last, physical first) per source span."""
    at = 1
    for rel, first, lines in gate_sections(root):
        yield rel, at, at + len(lines) - 1, first
        at += len(lines)


def gate_locate(line, root=None, spans=None):
    """`spans`: the list of gate_line_map, for a caller that asks for many lines."""
    for rel, a, b, first in spans or gate_line_map(root):
        if a <= line <= b:
            return rel, first + line - a
    return None


# The companion repo (a sibling checkout, `AzOSRobotBrain`) is an optional client of
# the OS: nothing here builds, runs or gates on it unless it is asked for.
COMPANION_REPO_NAME = "AzOSRobotBrain"


def _git_common_sibling():
    """The sibling of the MAIN checkout, for a worktree that has none of its own."""
    import subprocess
    try:
        common = subprocess.run(
            ["git", "-C", ROOT, "rev-parse", "--path-format=absolute", "--git-common-dir"],
            capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None
    return os.path.join(os.path.dirname(os.path.dirname(common)), COMPANION_REPO_NAME) if common else None


def companion_state():
    """(state, path): where the companion repo is and whether the run uses it.

    AZOS_COMPANION_DIR (or COMPANION_DIR) is taken verbatim, even when it names nothing,
    so a run can hide the repo. Unset, the sibling of the checkout, then of the
    main checkout. COMPANION=0 turns the companion off, COMPANION=1 requires it.

        "off"       COMPANION=0
        "found"     the repo is there and COMPANION is not 0
        "absent"    not there, COMPANION unset: the companion rows skip
        "required"  not there but COMPANION=1: the run fails
    """
    want = os.environ.get("COMPANION", "")
    explicit = os.environ.get("AZOS_COMPANION_DIR") or os.environ.get("COMPANION_DIR")
    cands = [explicit] if explicit else [os.path.join(os.path.dirname(ROOT), COMPANION_REPO_NAME), _git_common_sibling()]
    path = next((os.path.realpath(c) for c in cands if c and os.path.isdir(c)), None)
    if want == "0":
        return "off", path
    if path:
        return "found", path
    return ("required" if want == "1" else "absent"), (os.path.realpath(explicit) if explicit else None)


def companion_dir():
    """The companion repo's path when the run uses it, else None."""
    state, path = companion_state()
    return path if state == "found" else None


if __name__ == "__main__":
    # `python3 tools/lib/azos_tools.py companion` prints "<state> <path>".
    if sys.argv[1:] == ["gate-sources"]:
        print("\n".join(gate_sources()))
    elif sys.argv[1:] == ["companion"]:
        _s, _p = companion_state()
        print(_s, _p or "")
    else:
        sys.exit("usage: azos_tools.py companion")
