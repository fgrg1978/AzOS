#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Add SPDX license headers to every tracked source file that lacks one, and
write the REUSE.toml block that labels each third-party package.

Usage: python3 tools/lint/spdx_headers.py [--check] [--root DIR]
       python3 tools/lint/spdx_headers.py --notices OUT [--root DIR]
       python3 tools/lint/spdx_headers.py --image-notices NOTICE_OUT CRATES_OUT NAME.ELF... [--root DIR]

--check    list the files that would change and exit 1 if any; write nothing.
           Also fails when the third-party block of REUSE.toml is stale or a
           licence it names has no text in LICENSES/.
--notices  write the copyright and licence notices of every third-party crate an AzOS
           program can link (image_crates.py).
--image-notices
           write the two notice files of a volume that carries the kernel's programs
           NAME.ELF...: NOTICE with the entries whose "Images:" line names one of them,
           and the notices of the crates of these and the kernel.
--c-runtime-notice OUT
           write the notice of the C runtimes statically linked into LXTHR.ELF
           and LXTHR.ELF (musl, compiler-rt) to OUT; a volume carrying either
           binary carries that file (CRUNTIME.TXT).

Idempotent: a file whose first lines already carry an SPDX-License-Identifier
is left alone. Files that cannot take a comment (docs, data, images, keys,
lock files) are covered by REUSE.toml instead.
"""
import fnmatch
import glob
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "../build"))
sys.path.insert(0, HERE)

LICENSE = "Apache-2.0 OR GPL-2.0-only"
HOLDER = "2026 Fernando Rodriguez"

REUSE = "REUSE.toml"
BLOCK_BEGIN = "# BEGIN third-party packages (tools/lint/spdx_headers.py writes this block)\n"
BLOCK_END = "# END third-party packages\n"
# Upstream packages kept in the tree; ports and patches also carry our changes.
VENDOR = "third_party/vendor"
MODIFIED = ("third_party/ports", "third_party/patches")
PORT_CHANGES = f"{HOLDER} (AzOS changes)"

# Comment style by file kind. Assembly that goes through the C preprocessor
# (.S) and linker scripts take block comments: a '#' line would be read as a
# preprocessor directive.
LINE_SLASH = ("// ", "")
LINE_HASH = ("# ", "")
BLOCK = ("/* ", " */")

BY_SUFFIX = {
    ".rs": LINE_SLASH,
    ".S": BLOCK,
    ".ld": BLOCK,
    ".py": LINE_HASH,
    ".sh": LINE_HASH,
    ".mk": LINE_HASH,
}
BY_NAME = {"Makefile": LINE_HASH}

# Trees that carry their own license (Linux sources, and our glue that includes
# Linux headers, which is GPL-2.0-only): never stamped with the project header.
# The rest of crates/drivers/lx/ (crates/drivers/lx/emul, our own Rust) takes the project header.
SKIP_PREFIXES = ("third_party/", "crates/drivers/lx/glue/")

C_RUNTIMES = (
    ("musl libc", "Copyright (c) 2005-2020 Rich Felker, et al."),
    ("compiler-rt, as bundled by zig cc", "Copyright (c) Zig contributors"),
)


def c_runtime_notice(root):
    """Both runtimes are MIT: the permission text is LICENSES/MIT.txt's, which
    starts with a title and the copyright line of another holder."""
    with open(os.path.join(root, "LICENSES/MIT.txt"), encoding="utf-8") as f:
        paragraphs = f.read().strip().split("\n\n")
    permission = "\n\n".join(paragraphs[2:])
    out = ["Statically linked C runtimes (SPDX: MIT)", ""]
    out += [f"- {name}: {holder}" for name, holder in C_RUNTIMES]
    return "\n".join(out) + "\n\n" + permission + "\n"


def asm_style(text):
    """Assembly takes the comment syntax the file already uses: LLVM's
    AArch64 parser rejected a block comment at the start of the second
    `global_asm!` file, and `#` is a comment only on RISC-V."""
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("//"):
            return LINE_SLASH
        if s.startswith("#") and not s.startswith("#include") and not s.startswith("#define"):
            return LINE_HASH
        if s:
            break
    return BLOCK


def style_for(path):
    name = os.path.basename(path)
    if name in BY_NAME:
        return BY_NAME[name]
    if name.startswith("Kconfig"):
        return LINE_HASH
    if name.endswith(".mk"):
        return LINE_HASH
    return BY_SUFFIX.get(os.path.splitext(name)[1])


def header(style):
    pre, post = style
    return (
        f"{pre}SPDX-License-Identifier: {LICENSE}{post}\n"
        f"{pre}SPDX-FileCopyrightText: {HOLDER}{post}\n"
    )


def has_header(text):
    return "SPDX-License-Identifier" in "\n".join(text.splitlines()[:6])


def with_header(text, style):
    lines = text.splitlines(keepends=True)
    keep = 0
    # A shebang must stay on line 1; a Python encoding cookie on line 1 or 2.
    # (Rust's `#![attr]` is not a shebang.)
    if lines and lines[0].startswith("#!") and not lines[0].startswith("#!["):
        keep = 1
    if style is LINE_HASH and len(lines) > keep and "coding" in lines[keep] and lines[keep].startswith("#"):
        keep += 1
    return "".join(lines[:keep]) + header(style) + "".join(lines[keep:])


def read(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def package_meta(manifest):
    pkg = re.search(r"^\[package\]\n(.*?)(?=^\[|\Z)", read(manifest), re.M | re.S).group(1)

    def field(key):
        m = re.search(rf'^{key} = ("(?:[^"\\]|\\.)*"|\[.*?\])', pkg, re.M | re.S)
        return re.findall(r'"((?:[^"\\]|\\.)*)"', m.group(1)) if m else []

    name = field("name")[0]
    authors = [re.sub(r"\s*<[^>]*>", "", a).strip() for a in field("authors")]
    return name, field("version")[0], field("license")[0].replace("/", " OR "), authors or [f"The {name} authors"]


def packages(files):
    pat = re.compile(rf"^((?:{VENDOR}|{'|'.join(MODIFIED)})/[^/]+)/Cargo\.toml$")
    return sorted({m.group(1) for m in map(pat.match, files) if m})


def toml_str(s):
    return json.dumps(s, ensure_ascii=False)


def reuse_block(root, pkgs):
    out = [BLOCK_BEGIN]
    for d in pkgs:
        _, _, lic, holders = package_meta(os.path.join(root, d, "Cargo.toml"))
        if d.startswith(MODIFIED):
            holders = holders + [PORT_CHANGES]
        out.append(
            f"\n[[annotations]]\npath = {toml_str(d + '/**')}\nprecedence = \"closest\"\n"
            f"SPDX-FileCopyrightText = [{', '.join(map(toml_str, holders))}]\n"
            f"SPDX-License-Identifier = {toml_str(lic)}\n"
        )
    return "".join(out) + BLOCK_END


def with_block(text, block):
    head, sep, rest = text.partition(BLOCK_BEGIN)
    if not sep or BLOCK_END not in rest:
        raise SystemExit(f"{REUSE}: no '{BLOCK_BEGIN.strip()}' ... '{BLOCK_END.strip()}' block")
    return head + block + rest.partition(BLOCK_END)[2]


def missing_texts(root, text):
    ids = set()
    for expr in re.findall(r'^SPDX-License-Identifier = "([^"]*)"', text, re.M):
        ids |= set(re.findall(r"[A-Za-z0-9.+-]+", expr)) - {"AND", "OR", "WITH"}
    return sorted(i for i in ids if not os.path.isfile(os.path.join(root, "LICENSES", f"{i}.txt")))


COPYRIGHT_LINE = re.compile(r"^\s*(Copyright\b.*(?:\d{4}|\(c\)|©).*?)\s*$", re.I | re.M)
PLACEHOLDER = re.compile(r"\[yyyy\]|\{yyyy\}|<year>", re.I)


def linked_crates(root, files, images=None):
    """The third-party package directories some AzOS image carries, or a volume with `images`."""
    # Here, not above: image_crates needs tomllib, which the header check does without.
    import gen_userspace_kconfig
    import image_crates
    import sdk_std
    tree = image_crates.Tree(root, files, sdk_std.sysroot_src()[0])
    if images is None:
        return sorted(tree.for_any())
    dirs = {i: f"userspace/{c}/{d}" for c, d, names, _, _ in gen_userspace_kconfig.scan(root) for i in names}
    return sorted(tree.for_images(images, dirs))


IMAGES_LINE = re.compile(r"^  Images: (.*)\.$", re.M)


def image_notice(text, images):
    """NOTICE without the entries of components a volume with `images` does not carry, and without
    a section that listed only such entries."""
    out = []
    for section in re.split(r"(?m)^(?=[^\n]+\n(?:-{3,}|={3,})\n)", text):
        entries = re.split(r"(?m)^(?=- )", section)
        kept, dropped = entries[:1], 0
        for e in entries[1:]:
            m = IMAGES_LINE.search(e)
            tail = e[m.end():].lstrip("\n") if m else ""
            if m and not any(fnmatch.fnmatchcase(i, p) for i in images for p in m.group(1).split(", ")):
                dropped += 1
                kept.append(tail)
            else:
                kept.append(e)
        if not dropped or any(k.startswith("- ") for k in kept):
            out.append("".join(kept).rstrip("\n") + "\n\n")
    return "".join(out).rstrip("\n") + "\n"


def notices(root, pkgs, of):
    out = [f"Third-party Rust crates {of}.\nLicence texts: LICENSES/.\n"]
    for d in pkgs:
        name, version, lic, authors = package_meta(os.path.join(root, d, "Cargo.toml"))
        lines, extra = [], []
        for path in sorted(glob.glob(os.path.join(root, d, "*"))):
            base = os.path.basename(path).upper()
            if not os.path.isfile(path):
                continue
            if base.startswith(("LICEN", "COPYING", "COPYRIGHT", "UNLICENSE")):
                lines += [c for c in COPYRIGHT_LINE.findall(read(path)) if not PLACEHOLDER.search(c) and c not in lines]
            elif base.startswith("NOTICE"):
                extra.append(read(path).rstrip() + "\n")
        out.append(f"\n{name} {version}\nLicense: {lic}\n")
        out.append("".join(f"{c}\n" for c in lines) or f"Authors: {', '.join(authors)}\n")
        out += extra
    return "".join(out)


def third_party(root, files, check):
    pkgs = packages(files)
    path = os.path.join(root, REUSE)
    text = read(path)
    new = with_block(text, reuse_block(root, pkgs))
    bad = 0
    if new != text:
        if check:
            print(f"{REUSE}: third-party block is stale (run python3 tools/lint/spdx_headers.py)")
            bad = 1
        else:
            with open(path, "w", encoding="utf-8") as f:
                f.write(new)
    for lic in missing_texts(root, new):
        print(f"{REUSE}: no LICENSES/{lic}.txt")
        bad = 1
    return bad


def main():
    check = "--check" in sys.argv
    root = "."
    if "--root" in sys.argv:
        root = sys.argv[sys.argv.index("--root") + 1]
    if "--c-runtime-notice" in sys.argv:
        with open(sys.argv[sys.argv.index("--c-runtime-notice") + 1], "w", encoding="utf-8") as f:
            f.write(c_runtime_notice(root))
        return 0
    files = subprocess.check_output(["git", "-C", root, "ls-files", "-z"]).decode().split("\0")
    if "--notices" in sys.argv:
        with open(sys.argv[sys.argv.index("--notices") + 1], "w", encoding="utf-8") as f:
            f.write(notices(root, linked_crates(root, files), "that AzOS programs can link"))
        return 0
    if "--image-notices" in sys.argv:
        at = sys.argv.index("--image-notices") + 1
        images = [a for a in sys.argv[at + 2:] if a.endswith(".ELF")]
        with open(sys.argv[at], "w", encoding="utf-8") as f:
            f.write(image_notice(read(os.path.join(root, "NOTICE")), images))
        with open(sys.argv[at + 1], "w", encoding="utf-8") as f:
            f.write(notices(root, linked_crates(root, files, images), "of the kernel and of the programs on this volume"))
        return 0
    bad = third_party(root, files, check)
    changed = []
    for rel in files:
        if not rel:
            continue
        style = style_for(rel)
        if style is None or rel.startswith(SKIP_PREFIXES) or "/lx/glue/" in rel:
            continue
        path = os.path.join(root, rel)
        if os.path.islink(path) or not os.path.isfile(path):
            continue
        with open(path, encoding="utf-8") as f:
            text = f.read()
        if has_header(text):
            continue
        if rel.endswith(".S"):
            style = asm_style(text)
        changed.append(rel)
        if not check:
            with open(path, "w", encoding="utf-8") as f:
                f.write(with_header(text, style))
    for rel in changed:
        print(rel)
    print(f"{len(changed)} file(s) {'need a header' if check else 'given a header'}", file=sys.stderr)
    return 1 if (check and changed) or bad else 0


if __name__ == "__main__":
    sys.exit(main())
