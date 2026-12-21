#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Host test of the per-volume notice of the statically linked C runtimes:

  1. spdx_headers.py --c-runtime-notice names musl and compiler-rt, their
     copyright lines and the MIT permission text, and not the other holder's
     copyright line that LICENSES/MIT.txt starts with;
  2. every recipe of mk/images.mk that copies BUSYBOX.ELF or LXTHR.ELF onto a
     volume also puts CRUNTIME.TXT on it (`$(volume_c_runtime)`).
  3. tools/gate/netboot/stage_x86.sh, which builds the netboot TFTP root and
     its HTTP Boot image, puts Limine's licence on both as LIMINE.TXT.

Canary: C_RUNTIME_NOTICE_CANARY=1 drops the volume_c_runtime calls from the
makefile text and LIMINE.TXT from the staging script, so checks 2 and 3 fail.

    python3 tools/lint/test_c_runtime_notice.py      (exit 0 = all pass)
"""
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = azos_tools.ROOT
CARRIES = re.compile(r"::(BUSYBOX|LXTHR)\.ELF")
CALL = "$(volume_c_runtime)"


def notice():
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "CRUNTIME.TXT")
        subprocess.check_call([sys.executable, os.path.join(ROOT, "tools/lint/spdx_headers.py"), "--c-runtime-notice", out], cwd=ROOT)
        with open(out, encoding="utf-8") as f:
            return f.read()


def volume_recipes(text):
    """Recipe and define bodies, split at the lines that start a rule or a define."""
    blocks, cur = [], []
    for line in text.splitlines():
        if line and not line.startswith(("\t", " ", "#")) and not line.startswith("endef"):
            blocks.append(cur)
            cur = []
        cur.append(line)
    blocks.append(cur)
    return ["\n".join(b) for b in blocks]


def main():
    failures = []
    text = notice()
    for need in ("musl libc", "Rich Felker", "compiler-rt", "Zig contributors", "Permission is hereby granted"):
        if need not in text:
            failures.append(f"notice lacks {need!r}")
    if "Redox" in text:
        failures.append("notice carries the Redox copyright line")

    with open(os.path.join(ROOT, "mk/images.mk"), encoding="utf-8") as f:
        mk = f.read()
    if os.environ.get("C_RUNTIME_NOTICE_CANARY") == "1":
        mk = mk.replace(CALL, "")
    carriers = [b for b in volume_recipes(mk) if CARRIES.search(b)]
    if not carriers:
        failures.append("no recipe copies BUSYBOX.ELF or LXTHR.ELF: the check scans nothing")
    for b in carriers:
        if CALL not in b:
            failures.append("a volume with " + CARRIES.search(b).group(0) + " has no CRUNTIME.TXT: " + b.splitlines()[0][:80])

    with open(os.path.join(ROOT, "tools/gate/netboot/stage_x86.sh"), encoding="utf-8") as f:
        stage = "".join(l for l in f if not l.lstrip().startswith("#"))
    if os.environ.get("C_RUNTIME_NOTICE_CANARY") == "1":
        stage = stage.replace("LIMINE.TXT", "")
    if not re.search(r'cp\s+"\$limine_dir/LICENSE"\s+"\$out/LIMINE\.TXT"', stage):
        failures.append("netboot: the TFTP root does not get LIMINE.TXT")
    if not re.search(r'mcopy\s.*"\$out/LIMINE\.TXT"\s+::LIMINE\.TXT', stage):
        failures.append("netboot: the HTTP Boot image does not get LIMINE.TXT")

    for m in failures:
        print("FAIL", m)
    print(f"{len(failures)} failure(s), {len(carriers)} carrying recipe(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
