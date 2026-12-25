#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Licence and pin lint of the third-party trees and of our own files beside them.

The project is "Apache-2.0 OR GPL-2.0-only". The rule this keeps: no source of
another licence outside `third_party/` (and the relibc patch), so nothing
GPL-only reaches the kernel or an image by accident.

    python3 tools/lint/third_party_lint.py              # the tracked tree
    python3 tools/lint/third_party_lint.py --pin        # every third_party/ gitlink == its checkout
    python3 tools/lint/third_party_lint.py --self-test  # canary: every rule bites

Tree rules (over `git ls-files`, so build output and untracked files are not
judged):

  T2  outside third_party/, every SPDX expression offers Apache-2.0 (a GPL-only
      file there would make its crate GPL-only);
  T3  outside third_party/, no C or assembly source includes a Linux kernel
      header (`<linux/...>`, `<asm/...>`, `<asm-generic/...>`): a file compiled
      against Linux headers is GPL-2.0-only, bar a user
      program's uapi `<linux/futex.h>`;
  T5  `third_party/linux` is named only by the files allowed to (T5_ALLOWED),
      none of which compiles it into an image;
  T6  MIT is accepted in exactly one place: userspace/lib/relibc-azos/patches/,
      the patch against relibc (Redox's libc, MIT, pinned as
      third_party/relibc). A patch file carries lines of the MIT tree it
      patches, so it is MIT (every SPDX line there says exactly `MIT`, and
      every file has one); an MIT line anywhere else fails T2. The overlay
      beside it (our own platform code) stays Apache-2.0 OR GPL-2.0-only.

Pin rules (`--pin`), over every third-party tree (.gitmodules; the gitlink in
the index is the pin, tools/build/third_party_fetch.sh checks it out):
  P0  each entry lives under third_party/ at its own name, has a url, and is
      `shallow = true` and `update = none`; the Linux tree has a `tag`;
  P1  each entry has a gitlink in the index, and each gitlink an entry;
  P2  a checked-out tree's HEAD is its gitlink (an absent checkout is a note,
      or a failure with `--require-checkout`);
  P3  a checked-out tree has no local change (zero patches);
  P5  a checked-out tree with a `tag` has that tag, and it peels to the gitlink.
(No P4: the Linux tag is recorded in .gitmodules alone, with no Kconfig copy.)
relibc (MIT): its checkout's LICENSE is the MIT text (R2),
LICENSES/MIT.txt exists (R3) and NOTICE names relibc (R4). lvgl (MIT): its
checkout's LICENCE.txt is the MIT text (R5).
"""

import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
ROOT = azos_tools.ROOT

MIT_DIRS = ("userspace/lib/relibc-azos/patches/",)
C_EXT = (".c", ".h", ".S", ".s", ".cc", ".cpp")
# A header line: a comment leader, then the tag. Only the first lines of a
# file are a header (REUSE convention); a later match is text ABOUT a tag
# (this file's own self-test fixtures), not the file's licence.
SPDX_RE = re.compile(r"^\s*(?://!?|#|/\*|\*|--|;|<!--)\s*SPDX-License-Identifier:\s*([^\n*]*?)\s*(?:\*/|-->)?\s*$", re.M)
HEADER_LINES = 12
# linux/futex.h is a uapi header: its Linux-syscall-note leaves the licence of a user program that includes it alone.
LINUX_INC_RE = re.compile(r'^\s*#\s*include\s*[<"](?!linux/futex\.h[>"])(linux|asm|asm-generic|uapi)/', re.M)
T5_ALLOWED = {
    ".gitmodules",
    "MAINTAINERS.tsv",
    "MAINTAINERS.d/bench.tsv",
    "tools/bench/vsbench_linux.conf",
    "tools/build/fetch.py",
    "tools/build/lx_kbuild/run.sh",
    "tools/gate/skip_allow.tsv",
    "tools/lint/native_lx_free_lint.py",
    "tools/lint/third_party_lint.py",
}


def tracked(root):
    out = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True, check=True).stdout
    return [p for p in out.decode().split("\0") if p]


def read(root, rel):
    try:
        with open(os.path.join(root, rel), "rb") as f:
            return f.read()
    except OSError:
        return b""


def check_tree(root, files):
    errs = []
    for rel in files:
        if rel.startswith("third_party/"):
            continue  # another project's files; their licence is their own
        if rel.startswith("LICENSES/") or rel in ("LICENSE", "NOTICE", "REUSE.toml"):
            continue  # licence texts and the REUSE map name every licence
        data = read(root, rel)
        if b"\0" in data[:4096]:
            continue  # binary
        text = data.decode("utf-8", "replace")
        head = "\n".join(text.splitlines()[:HEADER_LINES])
        ids = [m.group(1).strip().strip('"') for m in SPDX_RE.finditer(head)]
        # The SPDX tool's own template line is not an identifier.
        ids = [i for i in ids if "{" not in i]
        if rel.startswith(MIT_DIRS):
            if not ids:
                errs.append(f"T6 {rel}: no SPDX line (the relibc patch is MIT)")
            for i in ids:
                if i != "MIT":
                    errs.append(f"T6 {rel}: SPDX '{i}' in the relibc patch (must be MIT)")
            continue
        for i in ids:
            if "Apache-2.0" not in re.split(r"[\s()]+", i):
                errs.append(f"T2 {rel}: SPDX '{i}' outside third_party/ offers no Apache-2.0")
        if rel.endswith(C_EXT) and LINUX_INC_RE.search(text):
            errs.append(f"T3 {rel}: includes a Linux kernel header outside third_party/")
        if "third_party/linux" in text and rel not in T5_ALLOWED and not rel.endswith(".md"):
            errs.append(f"T5 {rel}: names third_party/linux (not an allowed user)")
    return errs


def submodules(root):
    """The .gitmodules entries, {name: {key: value}} (keys as git reads them)."""
    out = subprocess.run(["git", "config", "-f", os.path.join(root, ".gitmodules"), "--get-regexp", r"^submodule\."],
                         capture_output=True, text=True).stdout
    mods = {}
    for line in out.splitlines():
        k, _, v = line.partition(" ")
        name, _, key = k[len("submodule."):].rpartition(".")
        mods.setdefault(name, {})[key] = v
    return mods


def gitlinks(root):
    """The gitlinks of the index, {path: commit}."""
    out = subprocess.run(["git", "-C", root, "ls-files", "-s"], capture_output=True, text=True).stdout
    return {f[3]: f[1] for f in (line.split(None, 3) for line in out.splitlines()) if len(f) == 4 and f[0] == "160000"}


def git_out(path, *args):
    r = subprocess.run(["git", "-C", path, *args], capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else None


def check_pin(root, require_checkout=False):
    """P and R rules (module docstring) over every third-party tree."""
    errs, notes = [], []
    mods, links = submodules(root), gitlinks(root)
    if not mods:
        return ["P0 .gitmodules lists no third-party tree"], notes
    for name, m in sorted(mods.items()):
        if m.get("path") != name or not name.startswith("third_party/") or not m.get("url"):
            errs.append(f"P0 {name}: path {m.get('path')!r} (must be its name, under third_party/) or no url")
        if m.get("shallow") != "true" or m.get("update") != "none":
            errs.append(f"P0 {name}: needs shallow = true and update = none")
        link = links.get(name)
        if not link:
            errs.append(f"P1 {name} has no gitlink in the index")
            continue
        sub = os.path.join(root, name)
        head = git_out(sub, "rev-parse", "HEAD") if os.path.exists(os.path.join(sub, ".git")) else None
        if head is None:
            # `update = none`, and the fetch script refuses iCloud checkouts:
            # absence is the normal state until a build consumes the tree.
            if require_checkout:
                errs.append(f"P2 {name} is not checked out: run tools/build/third_party_fetch.sh {name[len('third_party/'):]}")
            else:
                notes.append(name)
            continue
        if head != link:
            errs.append(f"P2 {name}: checkout HEAD {head} != gitlink {link}")
        st = git_out(sub, "status", "--porcelain", "--untracked-files=no")
        if st:
            errs.append(f"P3 {name} has local changes (a tree carries zero patches): {st.splitlines()[0]}")
        tag = m.get("tag")
        if tag:
            peeled = git_out(sub, "rev-parse", "-q", "--verify", f"refs/tags/{tag}^{{commit}}")
            if peeled != link:
                errs.append(f"P5 {name}: tag {tag} is {peeled or 'absent'} in the checkout, gitlink {link}"
                            f" (run tools/build/third_party_fetch.sh {name[len('third_party/'):]})")
        if name == "third_party/relibc" and not read(sub, "LICENSE").lstrip().startswith(b"MIT License"):
            errs.append("R2 the relibc checkout's LICENSE is not the MIT text")
        if name == "third_party/lvgl" and not read(sub, "LICENCE.txt").lstrip().startswith(b"MIT licence"):
            errs.append("R5 the lvgl checkout's LICENCE.txt is not the MIT text")
    for path in sorted(set(links) - set(mods)):
        errs.append(f"P1 gitlink {path} has no .gitmodules entry")
    if "third_party/linux" in mods:
        tag = mods["third_party/linux"].get("tag")
        if not tag:
            errs.append("P0 third_party/linux has no tag (the pinned release)")
    if "third_party/relibc" in mods:
        if not os.path.isfile(os.path.join(root, "LICENSES", "MIT.txt")):
            errs.append("R3 LICENSES/MIT.txt is missing (the REUSE licence text for relibc)")
        if b"relibc" not in read(root, "NOTICE"):
            errs.append("R4 NOTICE does not name relibc (MIT asks for the notice to travel with the library)")
    return errs, notes


def self_test():
    """Canary: build a throwaway tree that breaks each rule once, and require
    each rule to report it; then require the clean variant to pass."""
    failures = []
    with tempfile.TemporaryDirectory() as td:
        def w(rel, text):
            p = os.path.join(td, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                f.write(text)
        ok_hdr = "// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only\n"
        w("userspace/lib/relibc-azos/patches/0001.patch", "# SPDX-License-Identifier: MIT\n")
        w("userspace/lib/relibc-azos/src/lib.rs", ok_hdr)
        w("crates/x/src/lib.rs", ok_hdr)
        clean = ["crates/x/src/lib.rs", "userspace/lib/relibc-azos/patches/0001.patch",
                 "userspace/lib/relibc-azos/src/lib.rs"]
        if check_tree(td, clean):
            failures.append(f"clean tree flagged: {check_tree(td, clean)}")
        for rule, rel, text in (
            ("T2", "crates/x/src/gpl.rs", "// SPDX-License-Identifier: GPL-2.0-only\n"),
            # MIT is accepted in the relibc patch and nowhere else.
            ("T2", "crates/x/src/mit.rs", "// SPDX-License-Identifier: MIT\n"),
            ("T2", "userspace/lib/relibc-azos/src/mit.rs", "// SPDX-License-Identifier: MIT\n"),
            ("T3", "userspace/tests/x/a.c", ok_hdr + "#include <linux/module.h>\n"),
            ("T5", "Makefile.x", "CFLAGS += -Ithird_party/linux/include\n"),
            ("T6", "userspace/lib/relibc-azos/patches/0002.patch", "# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only\n"),
            ("T6", "userspace/lib/relibc-azos/patches/0003.patch", "no header\n"),
        ):
            w(rel, text)
            errs = check_tree(td, clean + [rel])
            if not any(e.startswith(rule + " ") for e in errs):
                failures.append(f"rule {rule} did not bite on {rel}: {errs}")
    return failures + pin_self_test()


def pin_self_test():
    """Canary for the P and R rules: a throwaway superproject with a Linux and
    a relibc gitlink, both checked out, passes; each mutation (one per rule)
    must be reported, and the clean tree must pass again after it."""
    failures = []
    with tempfile.TemporaryDirectory() as td:
        def w(rel, text):
            p = os.path.join(td, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                f.write(text)
        def git(path, *a):
            return subprocess.run(["git", "-C", path, "-c", "user.name=t", "-c", "user.email=t@t", *a],
                                  capture_output=True, text=True, check=True).stdout.strip()
        heads = {}
        for name, lic in (("linux", "GPL-2.0\n"), ("relibc", "MIT License\n"), ("lvgl", "MIT licence\n")):
            sub = os.path.join(td, "third_party", name)
            os.makedirs(sub)
            git(sub, "init", "-q")
            lf = "LICENCE.txt" if name == "lvgl" else "LICENSE"
            w(f"third_party/{name}/{lf}", lic)
            git(sub, "add", lf)
            git(sub, "commit", "-q", "-m", "x")
            heads[name] = git(sub, "rev-parse", "HEAD")
        git(os.path.join(td, "third_party", "linux"), "tag", "v1.0")
        git(td, "init", "-q")
        def gitmodules(linux_extra="\ttag = v1.0\n", relibc_update="none"):
            w(".gitmodules",
              '[submodule "third_party/linux"]\n\tpath = third_party/linux\n\turl = https://x/linux\n'
              f'\tshallow = true\n\tupdate = none\n{linux_extra}'
              '[submodule "third_party/relibc"]\n\tpath = third_party/relibc\n\turl = https://x/relibc\n'
              f'\tshallow = true\n\tupdate = {relibc_update}\n'
              '[submodule "third_party/lvgl"]\n\tpath = third_party/lvgl\n\turl = https://x/lvgl\n'
              '\tshallow = true\n\tupdate = none\n')
        def links(linux=None):
            for name in ("linux", "relibc", "lvgl"):
                git(td, "update-index", "--add", "--cacheinfo",
                    f"160000,{(linux if name == 'linux' and linux else heads[name])},third_party/{name}")
        def reset():
            gitmodules(); links()
            w("LICENSES/MIT.txt", "MIT License\n"); w("NOTICE", "relibc is MIT\n")
            w("third_party/relibc/LICENSE", "MIT License\n"); w("third_party/linux/LICENSE", "GPL-2.0\n")
            w("third_party/lvgl/LICENCE.txt", "MIT licence\n")
            git(td, "update-index", "--force-remove", "third_party/extra")
        reset()
        errs, notes = check_pin(td)
        if errs or notes:
            failures.append(f"clean pin tree flagged: {errs} {notes}")
        other = "b" * 40
        for rule, mutate in (
            ("P0", lambda: gitmodules(relibc_update="checkout")),
            ("P0", lambda: gitmodules(linux_extra="")),
            ("P1", lambda: git(td, "update-index", "--force-remove", "third_party/relibc")),
            ("P1", lambda: git(td, "update-index", "--add", "--cacheinfo", f"160000,{other},third_party/extra")),
            ("P2", lambda: links(linux=other)),
            ("P3", lambda: w("third_party/linux/LICENSE", "patched\n")),
            ("P5", lambda: gitmodules(linux_extra="\ttag = v9.9\n")),
            ("R2", lambda: w("third_party/relibc/LICENSE", "GNU GENERAL PUBLIC LICENSE\n")),
            ("R3", lambda: os.remove(os.path.join(td, "LICENSES/MIT.txt"))),
            ("R4", lambda: w("NOTICE", "nothing here\n")),
            ("R5", lambda: w("third_party/lvgl/LICENCE.txt", "GNU GENERAL PUBLIC LICENSE\n")),
        ):
            reset()
            mutate()
            if not any(e.startswith(rule + " ") for e in check_pin(td)[0]):
                failures.append(f"rule {rule} did not bite: {check_pin(td)[0]}")
        # An absent checkout is a note, and a failure when one is required.
        reset()
        git(os.path.join(td, "third_party", "linux"), "tag", "-d", "v1.0")
        import shutil
        shutil.rmtree(os.path.join(td, "third_party", "linux", ".git"))
        if check_pin(td)[0] or check_pin(td)[1] != ["third_party/linux"]:
            failures.append(f"an absent checkout is not a note: {check_pin(td)}")
        if not any(e.startswith("P2 ") for e in check_pin(td, require_checkout=True)[0]):
            failures.append("rule P2 (--require-checkout) did not bite")
    return failures


def main(argv):
    if "--self-test" in argv:
        f = self_test()
        for x in f:
            print("third_party_lint self-test:", x)
        print("third_party_lint self-test:", "FAIL" if f else "every rule bites (T2, T3, T5, T6, P0-P3, P5, R2-R5)")
        return 1 if f else 0
    if "--pin" in argv:
        errs, notes = check_pin(ROOT, "--require-checkout" in argv)
        for e in errs:
            print("third_party_lint:", e)
        if notes:
            print("third_party_lint: note: not checked out (gitlink and .gitmodules checked only):", " ".join(notes))
        if not errs:
            links = gitlinks(ROOT)
            print("third_party_lint: third_party clean:", ", ".join(
                f"{n[len('third_party/'):]} {m.get('tag') or links.get(n, '?')[:12]}" for n, m in sorted(submodules(ROOT).items())))
        return 1 if errs else 0
    errs = check_tree(ROOT, tracked(ROOT))
    for e in errs:
        print("third_party_lint:", e)
    if not errs:
        print("third_party_lint: tree clean")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
