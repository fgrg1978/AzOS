#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""test_sign_topology_size.py: what gen_config_sig.py must not sign for the image of a .config.

    python3 tools/sign/test_sign_topology_size.py [--canary]      (exit 0 = all pass)

`gen_config_sig.py --kconfig <the image's .config>` refuses a CAPS.TOM over
TOPOLOGY_CAPS_MAX_KB or a SCHED.TOM over TOPOLOGY_SCHED_MAX_KB of that
configuration and writes no sidecar; the boot side of the same limit is
SignedRefusal::TooLarge (crates/core/topology/src/signed.rs). A .config in the
tree is never read for it: without --kconfig the size is not checked and a
warning says so.

A CAPS.TOM is signed for a .config only after the loader's parser read it with
its SCHED.TOM. The parser of the cases is a stand-in for `parse_pair` of
tools/lint/check_neverallow.py, whose own canary runs the real one.

The TEST key signs for a QEMU board alone: a CAPS.TOM or a CONFIG.INI of
another board's .config is refused, whatever path names the key. The TEST key
of the cases is a throwaway one in the copy's own tree.

--canary runs the cases on copies of the tool, each without one refusal: a case
that wants it must then fail (exit 0 means every canary was caught).
"""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = Path(azos_tools.ROOT)
REFUSALS = {"size": "    if size > limit:\n", "test key": "    if not emulated:\n", "parse": "    if code != 0:\n"}
HEXED = b"[task.A.ELF]\nmem_pages = 0x4000\n"
PARSER = """def parse_pair(kconfig, caps, sched):
    text = open(caps, "rb").read()
    if b"unbuilt" in text:
        raise RuntimeError("no parser")
    open(sched, "rb").close()
    return (2, "row [task.A.ELF], key mem_pages") if b"0x4000" in text else (0, "parsed")
"""


def tool_copy(td, without):
    for rel in ("tools/sign/gen_config_sig.py", "tools/sign/sigalg.py", "tools/lib/azos_tools.py"):
        dst = Path(td) / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, dst)
    parser = Path(td) / "tools/lint/check_neverallow.py"
    parser.parent.mkdir(parents=True)
    parser.write_text(PARSER)
    tool = Path(td) / "tools/sign/gen_config_sig.py"
    if without is not None:
        text = tool.read_text()
        assert text.count(REFUSALS[without]) == 1
        tool.write_text(text.replace(REFUSALS[without], "    if False:\n"))
    keys = Path(td) / "tools/keys"
    keys.mkdir()
    test, fleet = os.urandom(32), os.urandom(32)
    for name, seed in (("test_priv.bin", test), ("renamed.bin", test), ("fleet.bin", fleet)):
        (keys / name).write_bytes(seed)
    # A .config in the copy's tree with a huge limit: it must never be the one read.
    (Path(td) / ".config").write_text("CONFIG_TOPOLOGY_CAPS_MAX_KB=4096\nCONFIG_TOPOLOGY_SCHED_MAX_KB=1024\n")
    return tool


def sign(tool, td, name, text, kconfig_lines, extra=(), key="test_priv.bin", sched=True):
    """One run over `text` (a size: that many bytes of comment), with a SCHED.TOM beside it unless not `sched`."""
    d = Path(tempfile.mkdtemp(prefix="case-", dir=td))
    f = d / name
    if sched:
        (d / "SCHED.TOM").write_bytes(b"")
    f.write_bytes(b"#" * text if isinstance(text, int) else text)
    args = [sys.executable, str(tool), str(f), "--priv", str(Path(td) / "tools/keys" / key), "--out", str(d / "out.sig")]
    if kconfig_lines is not None:
        (d / "image.config").write_text("".join(f"{ln}\n" for ln in kconfig_lines))
        args += ["--kconfig", str(d / "image.config")]
    r = subprocess.run(args + list(extra), capture_output=True, text=True, env={**os.environ, "KCONFIG_CONFIG": str(Path(td) / ".config")})
    return r, (d / "out.sig").exists()


def run_cases(without=None):
    """The cases that did not come out as they must, on a copy of the tool (without the refusal `without`)."""
    limits = ["CONFIG_TOPOLOGY_CAPS_MAX_KB=16", "CONFIG_TOPOLOGY_SCHED_MAX_KB=4", "CONFIG_BOOT_INI_MAX_KB=4"]
    cfg = ["CONFIG_BOARD_QEMU=y", *limits]
    board = ["CONFIG_BOARD_GENERIC=y", "# CONFIG_BOARD_QEMU is not set", *limits]
    ini = ("--config-sidecar", "--counter", "1", "--device-id", "11" * 16)
    caps, sched = 16 * 1024, 4 * 1024
    failures = []
    with tempfile.TemporaryDirectory() as td:
        tool = tool_copy(td, without)
        # (what, name, size, kconfig lines, extra args, signs, stderr must hold)
        cases = [
            (f"CAPS.TOM of {caps} bytes against a {caps}-byte limit signs", "CAPS.TOM", caps, cfg, (), True, ""),
            (f"CAPS.TOM of {caps + 51} bytes is refused, no sidecar", "CAPS.TOM", caps + 51, cfg, (), False, "TOPOLOGY_CAPS_MAX_KB"),
            (f"SCHED.TOM of {sched + 1} bytes is refused", "SCHED.TOM", sched + 1, cfg, (), False, "TOPOLOGY_SCHED_MAX_KB"),
            ("a CAPS.TOM under another name with --topology caps is refused", "caps.new", caps + 1, cfg,
             ("--topology", "caps"), False, "TOPOLOGY_CAPS_MAX_KB"),
            ("a .config naming no limit: refused, the limit is not guessed", "CAPS.TOM", 10, ["CONFIG_BOARD_QEMU=y"], (), False,
             "names no CONFIG_TOPOLOGY_CAPS_MAX_KB"),
            ("no --kconfig: signed with a warning, the tree's .config is not read", "CAPS.TOM", caps + 51, None, (), True,
             "size not checked"),
        ]
        only = "emulated board alone"
        # The same, and the key that signs.
        keyed = [
            ("a board's CAPS.TOM under the TEST key is refused", "CAPS.TOM", 10, board, (), False, only, "test_priv.bin"),
            ("a copy of the TEST key under another path is refused", "CAPS.TOM", 10, board, (), False, only, "renamed.bin"),
            ("a board's CAPS.TOM under its own key signs", "CAPS.TOM", 10, board, (), True, "", "fleet.bin"),
            ("a board's development image says --allow-test", "CAPS.TOM", 10, board, ("--allow-test",), True, "", "test_priv.bin"),
            ("a QEMU board's CONFIG.INI under the TEST key signs", "CONFIG.INI", 10, cfg, ini, True, "", "test_priv.bin"),
            ("a board's CONFIG.INI under the TEST key is refused", "CONFIG.INI", 10, board, ini, False, only, "test_priv.bin"),
            ("a board's CONFIG.INI under its own key signs", "CONFIG.INI", 10, board, ini, True, "", "fleet.bin"),
        ]
        # What the parser of the loader refuses, or cannot be asked about.
        parsed = [
            ("a CAPS.TOM the loader refuses is not signed", "CAPS.TOM", HEXED, cfg, (), False, "key mem_pages", "test_priv.bin"),
            ("nor under another name with --topology caps", "caps.new", HEXED, cfg, ("--topology", "caps"), False, "key mem_pages",
             "test_priv.bin"),
            ("nor when the parser cannot be built", "CAPS.TOM", b"# unbuilt", cfg, (), False, "could not be run", "test_priv.bin"),
            ("nor with a --sched that is not there", "CAPS.TOM", 10, cfg, ("--sched", "/nonexistent/SCHED.TOM"), False, "--sched",
             "test_priv.bin"),
            ("no --kconfig: signed with a warning", "CAPS.TOM", HEXED, None, (), True, "text not parsed", "test_priv.bin"),
        ]
        alone, written = sign(tool, td, "CAPS.TOM", 10, cfg, sched=False)
        if alone.returncode != 1 or written or "--sched" not in alone.stderr:
            failures.append(f"a CAPS.TOM with no SCHED.TOM beside it: rc={alone.returncode}, written={written}")
        for what, name, size, lines, extra, signs, needle, key in [(*c, "test_priv.bin") for c in cases] + keyed + parsed:
            r, written = sign(tool, td, name, size, lines, extra, key)
            ok = (r.returncode == 0 and written) if signs else (r.returncode == 1 and not written)
            ok = ok and needle in r.stderr
            if not ok:
                failures.append(f"{what}: rc={r.returncode}, written={written}, {r.stderr.strip()[:120]}")
    return failures


def main(argv):
    if "--canary" in argv:
        missed = 0
        for without in REFUSALS:
            caught = run_cases(without)
            for f in caught:
                print(f"    canary caught ({without}): {f}")
            if not caught:
                print(f"FAIL no case misses the {without} refusal")
                missed = 1
        return missed
    failures = run_cases()
    for f in failures:
        print(f"    FAIL {f}")
    if not failures:
        print("test_sign_topology_size: ok")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
