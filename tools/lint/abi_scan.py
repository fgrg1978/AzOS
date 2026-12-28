# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The small Rust scanner of abi_snapshot.py: comments out, string interiors masked, brackets matched on the mask."""
import re


def scan(src):
    """(code, mask): comments blanked in both (newlines kept); in `mask` the
    inside of every string and char literal is blanked too, so brackets can be
    counted on it. Both have the length of `src`."""
    code, mask, i, n = list(src), list(src), 0, len(src)

    def blank(a, b, both):
        for k in range(a, b):
            if src[k] != "\n":
                mask[k] = " "
                if both:
                    code[k] = " "

    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            blank(i, j, True)
            i = j
        elif src.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif src.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            blank(i, j, True)
            i = j
        elif c == '"' or (c in "br" and re.match(r'(?:b?r#*"|b")', src[i:i + 8])
                          and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_"))):
            m = re.match(r'(b?)(r)(#*)"', src[i:i + 8])
            if m:
                close = '"' + m.group(3)
                start = i + len(m.group(0))
                j = src.find(close, start)
                j = n if j < 0 else j
                blank(start, j, False)
                i = j + len(close)
            else:
                start = i + (2 if c == "b" else 1)
                j = start
                while j < n and src[j] != '"':
                    j += 2 if src[j] == "\\" else 1
                blank(start, j, False)
                i = j + 1
        elif c == "'":
            m = re.match(r"'(?:\\u\{[0-9a-fA-F]+\}|\\x[0-9a-fA-F]{2}|\\.|[^\\'\n])'", src[i:i + 12])
            if m:
                blank(i + 1, i + len(m.group(0)) - 1, False)
                i += len(m.group(0))
            else:
                i += 1
        else:
            i += 1
    return "".join(code), "".join(mask)


OPEN, CLOSE = "([{", ")]}"


def match_close(mask, i):
    """Index just past the bracket that closes the one at `i`."""
    depth, n = 0, len(mask)
    while i < n:
        c = mask[i]
        if c in OPEN:
            depth += 1
        elif c in CLOSE:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def split_top(code, mask, a, b, sep=","):
    """Pieces of code[a:b] split at `sep` outside any bracket or angle pair."""
    out, depth, angle, start = [], 0, 0, a
    for k in range(a, b):
        c = mask[k]
        if c in OPEN:
            depth += 1
        elif c in CLOSE:
            depth -= 1
        elif c == "<" and depth == 0:
            angle += 1
        elif c == ">" and depth == 0 and angle and mask[k - 1] != "-":
            angle -= 1
        elif c == sep and depth == 0 and angle == 0:
            out.append(code[start:k])
            start = k + 1
    out.append(code[start:b])
    return [p for p in out if p.strip()]


def norm(s):
    s = re.sub(r"\s+", " ", s).strip()
    return re.sub(r" ?([^\w\s\"']) ?", r"\1", s)
