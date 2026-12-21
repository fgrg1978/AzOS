#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Require the random-byte comparisons in the x86_64 nightly logs."""

import re
import sys
from pathlib import Path


def missing(azos, linux):
    return [
        f"{side} {lane}"
        for side, log, lanes in (
            ("azos", azos, ("getrandom-16", "getrandom-4k")),
            ("linux", linux, ("getrandom-16", "getrandom-4k", "vgetrandom-16", "vgetrandom-4k")),
        )
        for lane in lanes
        if not re.search(rf"\[VSBENCH\] {side} {lane} = [1-9][0-9]* ns/op\b", log)
    ]


def self_test():
    azos = [f"[VSBENCH] azos getrandom-{size} = 42 ns/op" for size in ("16", "4k")]
    linux = [line.replace("azos", "linux") for line in azos]
    linux += [line.replace("getrandom", "vgetrandom") for line in linux]
    assert not missing("\n".join(azos), "\r\n".join(linux))
    for row in linux:
        remaining = "\n".join(line for line in linux if line != row)
        assert missing("\n".join(azos), remaining) == [row.split(" = ")[0].removeprefix("[VSBENCH] ")]
    assert len(missing("", "\n".join(linux))) == 2
    assert len(missing("\n".join(azos), "\n".join(linux).replace("42", "0"))) == 4
    print("vsbench random judge: ok")


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        self_test()
    else:
        gaps = missing(*(Path(p).read_text(errors="replace") for p in sys.argv[1:]))
        for gap in gaps:
            print(f"vsbench: missing random lane: {gap}", file=sys.stderr)
        sys.exit(bool(gaps))
