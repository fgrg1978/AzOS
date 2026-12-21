# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Source text with its comments removed, line numbers kept (blank lines where comments were).

strip(path, src) by file kind: Rust and C-like with // and nested /* */, shell, Python,
Make, Kconfig and TSV with `#` (strings and #include-style directives kept), assembly per ISA.
Comment lines are recognised by shape, so a `#` line inside a Python docstring or a shell
heredoc is dropped too. Used by tools/lint/file_size_lint.py and by the review tooling.
"""
import os
import re

CPP = re.compile(r"#\s*(define|undef|include|if|ifdef|ifndef|elif|else|endif|error|warning|pragma|line)\b")
HASH = (".sh", ".py", ".toml", ".mk", ".tsv", ".cfg", ".yml", ".yaml")


def kind(path):
    base = os.path.basename(path)
    if base in ("Makefile", "Kconfig") or base.startswith("Kconfig.") or base.endswith(HASH):
        return "hash"
    if base.endswith((".S", ".s")):
        return "asm-hash" if re.search(r"riscv|x86", path) else "asm"
    if base.endswith(".ld"):
        return "ld"
    if base.endswith((".rs", ".c", ".h")):
        return "c"
    return None


LINE_ONLY = re.compile(r'("(?:\\.|[^"\\])*"|\'(?:\\.[^\']*|[^\'\\\n])\')|//[^\n]*', re.S)
RAW_OPEN = re.compile(r'(?<!\w)[bc]?r(#*)"')


def strip_c(src, rust=True):
    """Remove // and nested /* */ comments; strings, chars and raw strings are kept.
    Text with no block comment and no raw string takes the one-regex path (several times faster)."""
    if "/*" not in src and not (rust and RAW_OPEN.search(src)):
        return LINE_ONLY.sub(lambda m: m.group(1) or "", src)
    out, i, n, depth = [], 0, len(src), 0
    while i < n:
        c = src[i]
        if depth:
            if src.startswith("/*", i):
                depth += 1
                i += 2
            elif src.startswith("*/", i):
                depth -= 1
                i += 2
            else:
                out.append("\n" if c == "\n" else "")
                i += 1
            continue
        if src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
            continue
        if src.startswith("/*", i):
            depth = 1
            i += 2
            continue
        m = RAW_OPEN.match(src, i) if rust and c in "bcr" else None
        if m:
            end = src.find('"' + m.group(1), m.end())
            end = n if end < 0 else end + 1 + len(m.group(1))
            out.append(src[i:end])
            i = end
            continue
        if c == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            out.append(src[i:j + 1])
            i = j + 1
            continue
        if c == "'":
            m = re.match(r"'(\\.[^']*|[^'\\\n])'", src[i:])
            if m:
                out.append(m.group(0))
                i += m.end()
                continue
        out.append(c)
        i += 1
    return "".join(out)


def strip_hash_line(line, asm_mid):
    s = line.lstrip()
    if s.startswith("#!") or CPP.match(s):
        return line
    if s.startswith("#"):
        return ""
    if not asm_mid:
        q, i = None, 0
        while i < len(line):
            ch = line[i]
            if q:
                if ch == "\\":
                    i += 1
                elif ch == q:
                    q = None
            elif ch in "\"'":
                q = ch
            elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
                return line[:i].rstrip()
            i += 1
        return line
    i = line.find("#")
    return line if i < 0 else line[:i].rstrip()


def strip(path, src):
    k = kind(path)
    if k == "c":
        return strip_c(src, path.endswith(".rs"))
    if k == "ld":
        return strip_c(src, False)
    if k in ("asm", "asm-hash"):
        src = strip_c(src, False)
        if k == "asm":
            return "\n".join(l if not l.lstrip().startswith("#") or CPP.match(l.lstrip()) else "" for l in src.split("\n"))
        return "\n".join(strip_hash_line(l, True) for l in src.split("\n"))
    if k == "hash":
        return "\n".join(strip_hash_line(l, False) for l in src.split("\n"))
    return src
