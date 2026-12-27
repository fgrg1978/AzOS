#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The one place the output root is computed (`AZOS_OUT`).

Every build output and every image QEMU loads lives under the root, never in
the checkout (the checkout may sit in a synced folder):

    $AZOS_OUT/build/    generated configs, hash tables, ELFs, disk images, kernels
    $AZOS_OUT/target/   the root cargo workspace's target dir
    $AZOS_OUT/tgt/<d>/  the target dir of the standalone crate at <d>
    $AZOS_OUT/tgt/user-<isa>/  the one target dir of the ring-3 images of an ISA (mk/vars.mk UTGT_*)

The default is `$HOME/azos-out/<checkout dir name>-<8 hex of its realpath>`: one
root per checkout, so two worktrees never share outputs, whatever they are named
or reached through. `AZOS_OUT` in the environment overrides it.

The one cargo target dir that checkouts share is `$HOME/azos-out/shared-target`
(`shared_target`): only the validation type-checks use it (mk/lints.mk), because
their own crates are tagged per checkout. `AZOS_SHARED_TARGET=<dir>` moves it,
`AZOS_SHARED_TARGET=0` (or `off`) turns the sharing off. A dir this process cannot
write (a sandboxed run, a read-only home) counts as off.

    python3 tools/lib/out_dir.py                 print the root
    python3 tools/lib/out_dir.py --shared-target print the shared target dir ("" when off)
    python3 tools/lib/out_dir.py --self-test     check the two answers above and the make wiring
    from out_dir import out_root        use it from another tool
Makefile and the shell tools call the script; nothing else spells the default.
"""

import hashlib
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "."))
import azos_tools  # noqa: E402


def repo_root():
    return os.path.realpath(azos_tools.ROOT)


def default_root(root=None):
    root = os.path.realpath(root or repo_root())
    key = "%s-%s" % (os.path.basename(root), hashlib.sha256(root.encode()).hexdigest()[:8])
    return os.path.join(os.path.expanduser("~"), "azos-out", key.replace(" ", "_"))


def out_root(root=None):
    return os.environ.get("AZOS_OUT") or default_root(root)


def shared_target(env=None):
    """The target dir the validation type-checks of every checkout share; "" when sharing is off."""
    v = (os.environ if env is None else env).get("AZOS_SHARED_TARGET", "")
    if v in ("0", "off"):
        return ""
    return v or os.path.join(os.path.expanduser("~"), "azos-out", "shared-target")


def writable(path):
    """True when a file can be created in `path` (made if missing)."""
    try:
        os.makedirs(path, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=path, prefix=".probe-")
    except OSError:
        return False
    os.close(fd)
    os.unlink(tmp)
    return True


def usable_shared_target(env=None):
    d = shared_target(env)
    return d if d and writable(d) else ""


def target_dir(cwd=None, root=None):
    """The cargo target dir for a cargo run in `cwd`: the root workspace's, or the standalone crate's.

    Same scheme as the Makefile's OUT_TARGET / OUT_TGT: `$AZOS_OUT/target`
    for the repository root, `$AZOS_OUT/tgt/<repo-relative dir>` below it.
    None when `cwd` is outside the checkout.
    """
    root = os.path.realpath(root or repo_root())
    rel = os.path.relpath(os.path.realpath(cwd or os.getcwd()), root)
    if rel == ".":
        return os.path.join(out_root(root), "target")
    if rel.startswith(".."):
        return None
    return os.path.join(out_root(root), "tgt", rel)


def self_test():
    home = os.path.join(os.path.expanduser("~"), "azos-out", "shared-target")
    cases = [({}, home), ({"AZOS_SHARED_TARGET": ""}, home), ({"AZOS_SHARED_TARGET": "/x/y"}, "/x/y"),
             ({"AZOS_SHARED_TARGET": "0"}, ""), ({"AZOS_SHARED_TARGET": "off"}, "")]
    bad = ["shared_target(%r) = %r, want %r" % (e, shared_target(e), want) for e, want in cases if shared_target(e) != want]
    root = repo_root()
    with tempfile.TemporaryDirectory() as td:
        home = os.path.join(td, "shared")
        blocked = os.path.join(td, "blocked")
        open(blocked, "w").close()
        for e, want in (({"AZOS_SHARED_TARGET": home}, home), ({"AZOS_SHARED_TARGET": os.path.join(blocked, "x")}, ""),
                        ({"AZOS_SHARED_TARGET": "0"}, "")):
            if usable_shared_target(e) != want:
                bad.append("usable_shared_target(%r) = %r, want %r" % (e, usable_shared_target(e), want))
        bad += self_test_make(root, home)
    return bad


def self_test_make(root, home):
    bad = []
    for flags, tagged in ((["CHECK_PROFILE=validate"], True), (["CHECK_PROFILE=release"], False),
                          (["CHECK_PROFILE=validate", "AZOS_SHARED_TARGET=0"], False)):
        env = dict(os.environ, AZOS_OUT=os.path.join(os.sep, "nonexistent", "wt"), AZOS_SHARED_TARGET=home)
        out = subprocess.run(["make", "-n", "-C", root, "check", "ARCH=riscv64"] + flags, env=env,
                             capture_output=True, text=True).stdout
        shared = home in out
        if shared != tagged or ("azos_wt=" in out) != tagged or ("-Zchecksum-freshness" in out) != tagged:
            bad.append("make -n check %s: shared dir %s, wt tag %s, checksum freshness %s, want %s"
                       % (" ".join(flags), shared, "azos_wt=" in out, "-Zchecksum-freshness" in out, tagged))
    return bad


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        failures = self_test()
        for f in failures:
            print("out_dir --self-test:", f)
        print("out_dir --self-test: " + ("FAIL" if failures else "ok"))
        sys.exit(1 if failures else 0)
    sys.stdout.write((usable_shared_target() if "--shared-target" in sys.argv else out_root()) + "\n")
