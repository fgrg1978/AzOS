#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""What a person reads on the machine's screen, from QEMU's `screendump` (a PPM file).

    screen_text.py FILE.ppm      the lines of the trusted plane, or `no plane`; then the text console's

The letters are the kernel's own (crates/drivers/fb/src/font.rs), so a picture is read exactly or not at all. The trusted
plane (crates/drivers/fb/src/plane.rs) is found by its colour, and its size gives the scale of its text.
"""
import functools
import os
import re
import sys

FONT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../crates/drivers/fb/src/font.rs")
CELL_W, CELL_H = 8, 16
COLS, LINES = 40, 5
PAPER, INK = bytes((0x10, 0x30, 0x80)), bytes((0xFF, 0xFF, 0xFF))


class Picture:
    def __init__(self, w, h, rgb):
        if len(rgb) != 3 * w * h:
            raise ValueError("%d bytes of picture for %dx%d" % (len(rgb), w, h))
        self.w, self.h, self.rgb = w, h, rgb

    def pixel(self, x, y):
        at = 3 * (y * self.w + x)
        return self.rgb[at:at + 3]

    def row(self, y):
        return self.rgb[3 * y * self.w:3 * (y + 1) * self.w]


def read_ppm(data):
    head = re.match(rb"P6\s+(\d+)\s+(\d+)\s+255\s", data)
    if not head:
        raise ValueError("not a P6 picture")
    return Picture(int(head[1]), int(head[2]), data[head.end():])


@functools.lru_cache(None)
def glyphs():
    """{the 16 rows of a cell: its character}."""
    with open(FONT, encoding="utf-8") as f:
        table = re.search(r"const COLS: \[\[u8; 5\]; COUNT\] = \[(.*?)\n\];", f.read(), re.S)
    letters = [[int(b, 16) for b in g.split(",")] for g in re.findall(r"\[((?:0x[0-9A-F]{2}(?:, )?){5})\]", table[1] if table else "")]
    if len(letters) != 95:
        raise ValueError("%d letters read from the kernel's font" % len(letters))
    out = {}
    for i, columns in enumerate(letters):
        rows = [sum(0x80 >> (x + 1) for x, c in enumerate(columns) if c >> r & 1) for r in range(7)]
        out[bytes([0] + [bits for bits in rows for _ in "12"] + [0])] = chr(0x20 + i)
    if len(out) != 95:
        raise ValueError("two letters of the kernel's font look alike")
    return out


def cell(picture, x, y, scale, inked):
    """The character whose cell begins at `x`, `y`; `None` for no letter of the font."""
    rows = bytes(sum(0x80 >> gx for gx in range(CELL_W) if inked(picture.pixel(x + gx * scale, y + gy * scale))) for gy in range(CELL_H))
    return glyphs().get(rows)


def plane(picture):
    """The lines of the trusted plane, or `None`: there is none, or it is half drawn."""
    rows = [y for y in range(picture.h) if PAPER * 8 in picture.row(y)]
    if not rows:
        return None
    line = picture.row(rows[0])
    left = next(x for x in range(picture.w) if line[3 * x:3 * x + 3] == PAPER)
    right = next(x for x in reversed(range(picture.w)) if line[3 * x:3 * x + 3] == PAPER)
    w, h, top = right - left + 1, rows[-1] - rows[0] + 1, rows[0]
    scale = w // ((COLS + 2) * CELL_W)
    if scale == 0 or (w, h) != ((COLS + 2) * CELL_W * scale, (LINES + 1) * CELL_H * scale):
        return None
    out = []
    for n in range(LINES):
        text = [cell(picture, left + (c + 1) * CELL_W * scale, top + (n * CELL_H + CELL_H // 2) * scale, scale, INK.__eq__) for c in range(COLS)]
        if None in text:
            return None
        out.append("".join(text).strip())
    return out


def console(picture):
    """The lines of the text console, which fills the screen. A cell that is no letter is a `?`."""
    paper = picture.pixel(0, 0)
    return ["".join(cell(picture, x, y, 1, lambda p: p != paper) or "?" for x in range(0, picture.w - CELL_W + 1, CELL_W)).rstrip()
            for y in range(0, picture.h - CELL_H + 1, CELL_H)]


def main(argv):
    if len(argv) != 1:
        sys.exit(__doc__)
    with open(argv[0], "rb") as f:
        picture = read_ppm(f.read())
    print("\n".join(plane(picture) or ["no plane"]))
    print("\n".join(console(picture)))


if __name__ == "__main__":
    main(sys.argv[1:])
