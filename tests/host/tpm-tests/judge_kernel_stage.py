#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Judge the console logs of one KASLR kernel booted several times over fresh swtpm state.

usage: judge_kernel_stage.py <image id of the ELF, 64 hex digits> <log> [<log> ...]
       judge_kernel_stage.py --self <log>

Per boot, the kernel's measurement line equals the image id, the PCR read-back it printed
after the extend is SHA-256(0^32 || id) of that same PCR, and the kernel slid; across the
boots, no two slides are equal. --self: one boot of any kernel, slid or not; the read-back
is SHA-256(0^32 || what the kernel said it measured). The reason of the first failure goes to stdout, exit 1.
"""

import hashlib
import re
import sys


def judge(ident, texts):
    slides = []
    for n, text in enumerate(texts, 1):
        text = text.replace("\r", "")
        kernel = re.search(r"\[TPM\] PCR(\d+) <- kernel ([0-9a-f]{64})", text)
        if not kernel:
            return f"boot {n}: no kernel measurement line"
        if ident is not None and kernel[2] != ident:
            return f"boot {n}: the kernel measured {kernel[2]}, image_id.py of the ELF says {ident}"
        want = hashlib.sha256(bytes(32) + bytes.fromhex(kernel[2])).hexdigest()
        back = re.search(r"\[TPM\] PCR(\d+) read-back ([0-9a-f]{64})", text)
        if not back or back[1] != kernel[1] or back[2] != want:
            return f"boot {n}: PCR read-back {back and back[2]} is not SHA-256(0^32 || id) {want}"
        if ident is None:
            continue
        slide = re.search(r"^\[KASLR\] image slid to (0x[0-9a-f]+)", text, re.M)
        if not slide:
            return f"boot {n}: no slide: the row proves nothing about slide independence"
        slides.append(slide[1])
    if len(set(slides)) != len(slides):
        return f"two boots slid to the same base: {' '.join(slides)}"
    return None


def main():
    if sys.argv[1:2] == ["--self"] and len(sys.argv) == 3:
        ident = None
    elif len(sys.argv) >= 3 and re.fullmatch(r"[0-9a-f]{64}", sys.argv[1]):
        ident = sys.argv[1]
    else:
        sys.exit(__doc__)
    reason = judge(ident, [open(path, errors="replace").read() for path in sys.argv[2:]])
    if reason:
        print(reason)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
