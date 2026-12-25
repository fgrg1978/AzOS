#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""lx_licences.py -- the licence manifest of a volume that carries Linux modules.

    python3 tools/build/lx_licences.py --write IMG    add LXLICENS.TXT to the FAT volume IMG
    python3 tools/build/lx_licences.py --check IMG    IMG's LXLICENS.TXT is what its files give
    python3 tools/build/lx_licences.py --dir DIR      print the manifest of a directory volume
    python3 tools/build/lx_licences.py --self-test [--from-tree]   (--from-tree must fail)

A volume with a `.KO` in its root is distributed as GPL-2.0-only as a whole
(crates/core/personality/src/driver_env.rs, `Licence::Gpl2Only`), so it carries
the GPL text and a written source offer for the Linux tree its modules were
built from. The manifest is made from the files on the volume, never from the
build tree: a module built but not shipped is not in it, and every shipped
module is. It lists each module with its `.modinfo` licence tag, vermagic and
SHA-256, the licence text on the volume, and the offer naming the pinned
third_party/linux (tag, commit, url). Crate notices are THIRDPTY.TXT, which
every volume carries. A volume with no module gets no manifest.

Refused (exit 1): a module whose licence tag the Linux loader would refuse
(the same list as crates/drivers/lx/loader `admit`), a volume with modules
and no LICENSES/GPL-2.0-only.txt, no pin for third_party/linux, and on
`--check` a manifest that differs from what the volume gives, or one on a
volume without modules.
"""

import hashlib
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lint"))
import lx_license_lint  # noqa: E402

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
MANIFEST = "LXLICENS.TXT"
FORMAT = "azos-lx-licences 1"
GPL_TEXT = "GPL-2.0-only.txt"
LINUX = "third_party/linux"


class LicenceError(Exception):
    pass


def linux_pin(root=REPO):
    """(tag, commit, url) of the pinned Linux tree, from .gitmodules and the index."""
    m = lx_license_lint.submodules(root).get(LINUX, {})
    commit = lx_license_lint.gitlinks(root).get(LINUX)
    if not (m.get("tag") and m.get("url") and commit):
        raise LicenceError(f"no pin for {LINUX} (.gitmodules tag/url and the gitlink)")
    return m["tag"], commit, m["url"]


def manifest(files, pin):
    """The manifest text for a volume whose root files are `files`
    ({name: bytes}, names as on the volume, LICENSES/<x> for the texts), or
    None when it carries no module."""
    mods = sorted(n for n in files if "/" not in n and n.upper().endswith(".KO"))
    if not mods:
        return None
    lines = [FORMAT, "volume-licence GPL-2.0-only"]
    for name in mods:
        data = files[name]
        tag = lx_license_lint.modinfo(data, b"license")
        if tag not in lx_license_lint.GPL_COMPATIBLE:
            raise LicenceError(f"{name}: licence tag {tag!r} is not GPL-compatible: the loader refuses it")
        vermagic = (lx_license_lint.modinfo(data, b"vermagic") or b"").decode(errors="replace")
        lines.append(f"module {name} sha256={hashlib.sha256(data).hexdigest()} "
                     f"license={tag.decode()} vermagic={vermagic.strip()}")
    if f"LICENSES/{GPL_TEXT}" not in files:
        raise LicenceError(f"modules on the volume and no LICENSES/{GPL_TEXT}")
    tag, commit, url = pin
    lines += [f"licence-text LICENSES/{GPL_TEXT}",
              f"source-offer {LINUX} tag={tag} commit={commit} url={url}",
              "source-offer-text Written offer under GPL-2.0-only section 3(b), valid for at least three "
              "years: any third party may obtain the complete corresponding source of every module above "
              "(the Linux tree on the line before and this project's crates/drivers/lx/glue)."]
    return "\n".join(lines) + "\n"


def dir_files(path):
    out = {}
    for name in sorted(os.listdir(path)):
        p = os.path.join(path, name)
        if os.path.isfile(p) and name != MANIFEST:
            with open(p, "rb") as f:
                out[name] = f.read()
    lic = os.path.join(path, "LICENSES")
    if os.path.isdir(lic):
        out.update({f"LICENSES/{n}": b"" for n in os.listdir(lic)})
    return out


def mtools(*args):
    r = subprocess.run(list(args), capture_output=True)
    if r.returncode != 0:
        raise LicenceError(f"{args[0]}: {r.stderr.decode(errors='replace').strip()}")
    return r.stdout


def image_files(img):
    """The root files of a FAT volume (modules read whole, the rest by name) and
    the LICENSES/ names, through mtools."""
    out, existing = {}, None
    for line in mtools("mdir", "-b", "-i", img, "::/").decode().splitlines():
        name = line.strip().rstrip("/").rsplit("/", 1)[-1]
        if not name or line.strip().endswith("/"):
            continue
        if name.upper() == MANIFEST:
            existing = mtools("mcopy", "-n", "-i", img, f"::/{name}", "-").decode()
        elif name.upper().endswith(".KO"):
            out[name] = mtools("mcopy", "-n", "-i", img, f"::/{name}", "-")
        else:
            out[name] = b""
    try:
        listing = mtools("mdir", "-b", "-i", img, "::/LICENSES").decode()
    except LicenceError:
        listing = ""
    for line in listing.splitlines():
        name = line.strip().rsplit("/", 1)[-1]
        if name:
            out[f"LICENSES/{name}"] = b""
    return out, existing


def write_image(img, pin):
    files, _ = image_files(img)
    text = manifest(files, pin)
    if text is None:
        return f"lx_licences: {img}: no module, no manifest"
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, MANIFEST)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
        mtools("mcopy", "-o", "-i", img, p, f"::/{MANIFEST}")
    return f"lx_licences: {img}: {MANIFEST}, {text.count(chr(10) + 'module ')} module(s)"


def check(files, existing, pin):
    want = manifest(files, pin)
    if want is None and existing is not None:
        raise LicenceError(f"{MANIFEST} on a volume that carries no module")
    if want is not None and existing != want:
        raise LicenceError(f"{MANIFEST} differs from the modules on the volume" if existing
                           else f"modules on the volume and no {MANIFEST}")


def _ko(tag, extra=b""):
    return b"\x7fELF" + bytes(12) + b"license=" + tag + b"\0vermagic=6.12.0 SMP preempt riscv\0" + extra


def self_test(from_tree=False):
    """`from_tree` is the canary: a generator that reads the build tree, not the volume."""
    pin = ("v6.12", "0123456789abcdef0123456789abcdef01234567", "https://example.invalid/linux.git")

    def refused(what, f):
        try:
            f()
        except LicenceError:
            return
        raise AssertionError(f"{what} was accepted")

    with tempfile.TemporaryDirectory() as d:
        tree, vol = os.path.join(d, "tree"), os.path.join(d, "vol")
        for p in (tree, vol, os.path.join(vol, "LICENSES")):
            os.makedirs(p)
        built = {"LXBASE.KO": _ko(b"GPL"), "XZ_DEC.KO": _ko(b"Dual BSD/GPL"),
                 "UNSHIPD.KO": _ko(b"GPL", b"x"), "LXTEST.KO": _ko(lx_license_lint.OUR_MODULE_TAG)}
        for n, data in built.items():
            with open(os.path.join(tree, n), "wb") as f:
                f.write(data)
        for n in ("LXBASE.KO", "XZ_DEC.KO", "LXTEST.KO", "LXSRV.ELF", "NOTICE.TXT", f"LICENSES/{GPL_TEXT}"):
            with open(os.path.join(vol, n), "wb") as f:
                f.write(built.get(n, b"elf"))
        text = manifest({**dir_files(tree), f"LICENSES/{GPL_TEXT}": b""} if from_tree else dir_files(vol), pin)
        assert text.startswith(FORMAT + "\n"), text
        assert "module UNSHIPD.KO" not in text, "a module built but not on the volume is in its manifest"
        for n in ("LXBASE.KO", "XZ_DEC.KO", "LXTEST.KO"):
            assert f"module {n} sha256={hashlib.sha256(built[n]).hexdigest()}" in text, n
        assert "license=Dual BSD/GPL" in text and f"commit={pin[1]}" in text and "tag=v6.12" in text
        assert "source-offer " in text and "LXSRV.ELF" not in text
        check(dir_files(vol), text, pin)
        refused("a manifest that names a module the volume lacks",
                lambda: check(dir_files(vol), text.replace("module LXTEST.KO", "module LXTSX.KO"), pin))
        refused("a volume with modules and no manifest", lambda: check(dir_files(vol), None, pin))

        bare = os.path.join(d, "bare")
        os.makedirs(os.path.join(bare, "LICENSES"))
        with open(os.path.join(bare, "HELLO.ELF"), "wb") as f:
            f.write(b"elf")
        assert manifest(dir_files(bare), pin) is None, "a volume without modules got a manifest"
        check(dir_files(bare), None, pin)
        refused("a manifest on a volume without modules", lambda: check(dir_files(bare), text, pin))

        refused("a module with a licence the loader refuses",
                lambda: manifest({"BAD.KO": _ko(b"Proprietary"), f"LICENSES/{GPL_TEXT}": b""}, pin))
        refused("a module with no licence tag",
                lambda: manifest({"BAD.KO": b"\x7fELF", f"LICENSES/{GPL_TEXT}": b""}, pin))
        refused("modules without the GPL text", lambda: manifest({"LXBASE.KO": built["LXBASE.KO"]}, pin))
    print("lx_licences: self-test ok (shipped modules only, offer with the pin, refusals)")


def main(argv):
    try:
        if "--self-test" in argv:
            self_test(from_tree="--from-tree" in argv)
            return 0
        if len(argv) == 3 and argv[1] == "--dir":
            text = manifest(dir_files(argv[2]), linux_pin())
            sys.stdout.write(text or "")
            return 0
        if len(argv) == 3 and argv[1] == "--write":
            print(write_image(argv[2], linux_pin()))
            return 0
        if len(argv) == 3 and argv[1] == "--check":
            files, existing = image_files(argv[2])
            check(files, existing, linux_pin())
            print(f"lx_licences: {argv[2]}: manifest matches the volume")
            return 0
    except (LicenceError, AssertionError, OSError) as e:
        print(f"lx_licences: {e}", file=sys.stderr)
        return 1
    print(__doc__.split("\n\n")[1], file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
