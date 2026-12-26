#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Whose programs an image table lists, and no kernel of the gate built with another cell's.

  table_cell.py note <table> <configuration>   <table>.of: the SHA-256 of the configuration, and its path

The kernel starts a program only when the table compiled into it lists the program's digest, and says nothing of one it
leaves out. A row's volume carries the programs of the gate's cell, or of a configuration of the row's own. A preset
built in the same output directory leaves its table behind.

mk/images.mk notes the configuration of each table it makes. tools/gate/ci_cargo.py, which every kernel build of the
gate that is not a make goal passes through, calls `ensure`: a table of the build's own configuration or of the gate's
cell stands, and costs the reading of a few files. Any other is made again from the gate's cell, and when that fails
the kernel is not built. A make goal has its table among its prerequisites.

CI_TABLE_CELLS, "<table>=<configuration>[,<configuration>];...", names the gate's cells, the one to make from first. A
table it does not name (another output directory, a board's, another page size) is left to the row that made it."""
import hashlib
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
# What a row sets for its own kernel and the programs of the gate's volumes were not built with.
ROWS_OWN = ("PROD_PUBKEY_PATH", "ROOT_PUBKEY_PATH", "TOPOLOGY_PUBKEY_PATH", "CARGO_TARGET_DIR", "RUSTFLAGS",
            "CARGO_BUILD_RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "MAKEFLAGS", "MAKELEVEL")


def digest(path):
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return None


def note(table, config):
    tmp = "%s.of.%d.tmp" % (table, os.getpid())
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("%s %s\n" % (digest(config) or "-", os.path.abspath(config)))
    os.replace(tmp, table + ".of")


def noted(table):
    """(digest, path) of the configuration the table was made from."""
    try:
        with open(table + ".of", encoding="utf-8") as f:
            was, _, path = f.read().strip().partition(" ")
    except OSError:
        was, path = "", ""
    return was, path or "a make that noted no configuration"


def of_kernel(argv, build):
    """The table the kernel of this cargo call includes (crates/core/caps/src/seccomp.rs), or None."""
    triple, feats = "riscv64", set()
    for at, word in enumerate(argv):
        key, _, value = word.partition("=")
        value = value or (argv[at + 1] if at + 1 < len(argv) else "")
        if key == "--target":
            triple = value
        elif key == "--features":
            feats |= set(value.split(","))
    if triple.startswith("riscv64"):
        return None if "board-image" in feats else os.path.join(build, "image_hashes.rs")
    if triple.startswith("aarch64"):
        return None if feats & {"page-16k", "page-64k"} else os.path.join(build, "image_hashes_aarch64.rs")
    return None


def ensure(table, own, make_words=()):
    """`own`: the configurations a row may have made the table of this build from. Returns what to say, or None."""
    cells = dict(c.split("=", 1) for c in os.environ.get("CI_TABLE_CELLS", "").split(";") if "=" in c)
    # A fast repeat's kernel starts a program by its name (tools/gate/ci/fast.sh). A rows run removes the table of an
    # ISA it builds no kernel of, and a build that needs it is to fail.
    if table not in cells or os.environ.get("CI_FAST") == "1" or not os.path.exists(table):
        return None
    gates = cells[table].split(",")
    was, whose = noted(table)
    if was and was in {digest(c) for c in [*gates, *own] if c}:
        return None
    env = {k: v for k, v in os.environ.items() if k not in ROWS_OWN}
    env["KCONFIG_CONFIG"] = gates[0]
    env["TOPOLOGY_PUBKEY_PATH"] = os.path.realpath(os.path.join(HERE, "../keys/test_pub.bin"))
    run = subprocess.run([sys.executable, os.path.join(HERE, "gate_out.py"), "make", table, *make_words],
                         env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    name = os.path.basename(table)
    if run.returncode:
        print(run.stdout[-4000:], file=sys.stderr)
        print("error: %s lists the programs of %s, and making it again from %s failed: a kernel built with it would start "
              "none of the volume's programs, so none is built" % (name, whose, gates[0]), file=sys.stderr)
        sys.exit(2)
    note(table, gates[0])
    return "%s listed the programs of %s: made again from %s" % (name, whose, gates[0])


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] != "note":
        sys.exit(__doc__)
    note(*sys.argv[2:])
