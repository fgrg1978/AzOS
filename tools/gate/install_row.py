#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""install_row.py — the gate's `install:` rows: a system puts itself on an empty disk, and that disk boots alone.

    install_row.py <riscv64|aarch64|x86_64>   (AZOS_OUT set; CI_LOG_DIR optional)
    install_row.py <riscv64|aarch64> lost     the canary: what programs write is lost, and `install` must say nothing
    install_row.py --self-test                the judge on made-up disks

What a person does: `make defconfig-<cell>+install`, `make build`, boot the medium in a
machine with one more disk, `install` at the shell, `install N`, the code the kernel shows
typed on the machine's keyboard with Ctrl and Alt held; then the medium out, and again.
On x86_64 the whole of it, under the UEFI firmware. The riscv64 and aarch64 cells have no
firmware that reads a disk: QEMU loads the kernel, and the second boot shows that the
installed disk has all the rest of the system.

The new disk is judged on the host too: it holds the image of the medium byte for byte,
records with nothing in them but the mark of a machine that has no identity, and GUIDs that
are not the medium's. Its first boot makes the seed and the device id, and takes over the medium's signed settings; the second keeps them all.
"""
import hashlib
import mmap
import os
import re
import shlex
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from debug_row import free_port  # noqa: E402

REPO = os.path.normpath(os.path.join(HERE, "../.."))
SECTOR = 512
SERIAL = "AZINST0001"
# <cell>: the defconfig the medium is built from.
CELLS = {
    "riscv64": "generic-sbc-riscv64-dev+qemu+pci+install",
    "aarch64": "generic-sbc-aarch64-dev+qemu+pci+install",
    "x86_64": "server-server-x86_64-dev+qemu+efi+pci+install",
}
RECORDS_TYPE = bytes.fromhex("aad73e65ca51d8439af754775962c612")
SHELL = "azos$ "
LOST = "console-answer-lost"
USAGE = "usage: install [N]"
EMPTY_DISK = re.compile(r"^  (\d+)  [^\n]*serial %s[^\n]*, empty$" % SERIAL, re.M)
DEAD = re.compile(r"KERNEL PANIC|\[FATAL\]|\[X86-TRAP\]|AARCH64-TRAP\] unhandled")
CODE = re.compile(r"\[TRUSTED\] ([^\n]*) the disk [^\n]*serial %s[^\n]* type (\d{6}) on " % SERIAL)


class Red(Exception):
    pass


def partitions(disk):
    """`(disk GUID, [(type, GUID, first sector, sectors)])` of a GPT disk of 512-byte blocks."""
    if disk[510:512] != b"\x55\xaa" or disk[SECTOR:SECTOR + 8] != b"EFI PART":
        raise Red("the new disk has no partition table")
    out = []
    for i in range(128):
        e = disk[2 * SECTOR + 128 * i:][:128]
        first, last = struct.unpack_from("<QQ", e, 32)
        if any(e[:16]):
            out.append((e[:16], e[16:32], first, last - first + 1))
    return disk[SECTOR + 56:SECTOR + 72], out


# The seed's record (crates/core/crypto/src/secure_channel.rs) before a machine has one, and the device record's sector.
WAITING = b"KLNK" + bytes(33)
WAITING += hashlib.sha256(WAITING).digest()[:4]
MADE_HERE, DEVICE = b"KLNK\x02", 2
CONFIG = "CONFIG.SIG v2 verified"
MADE = "[IDENTITY] first boot of this disk: the machine made its own keys and device id"


def records_of(disk):
    """The new disk's records partition."""
    found = [p for p in partitions(disk)[1] if p[0] == RECORDS_TYPE]
    if len(found) != 1:
        raise Red("%d records partitions on the new disk" % len(found))
    return bytes(disk[found[0][2] * SECTOR:(found[0][2] + found[0][3]) * SECTOR])


def judge_identity(first, first_text, second, second_text):
    """What the first two boots of the new disk left in its records, and said."""
    if MADE not in first_text:
        raise Red("the first boot made no identity")
    if not first.startswith(MADE_HERE) or first[DEVICE * SECTOR:][:4] != b"KDEV":
        raise Red("no seed or no device id in the new disk's records")
    if CONFIG not in first_text or CONFIG not in second_text:
        raise Red("the installed machine did not keep the medium's signed settings")
    if MADE in second_text:
        raise Red("the second boot made another identity")
    if second[:SECTOR] != first[:SECTOR] or second[DEVICE * SECTOR:][:21] != first[DEVICE * SECTOR:][:21]:
        raise Red("the second boot changed the machine's identity")


def judge(medium, new):
    """The new disk against the medium's second partition."""
    medium_id, theirs = partitions(medium)
    disk_id, ours = partitions(new)
    _, _, at, n = theirs[1]
    _, _, start, room = ours[0]
    if room < n or new[start * SECTOR:(start + n) * SECTOR] != medium[at * SECTOR:(at + n) * SECTOR]:
        raise Red("the installed system is not the image of the medium")
    held = records_of(new)
    if not held.startswith(WAITING) or any(held[len(WAITING):]):
        raise Red("the new machine's records are not empty")
    records = [p for p in ours if p[0] == RECORDS_TYPE]
    if {disk_id, ours[0][1], records[0][1]} & ({medium_id} | {p[1] for p in theirs}):
        raise Red("the new disk has a name of the medium's")


class Machine:
    """A QEMU with its console, in a process of its own."""

    def __init__(self, argv, log, limit):
        self.path, self.end = log, time.monotonic() + limit
        self.out = open(log, "wb")
        self.p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=self.out, stderr=subprocess.STDOUT)
        self.mark = os.path.join(os.environ["GATE_PGROUP_DIR"], str(self.p.pid)) if os.environ.get("GATE_PGROUP_DIR") else None
        if self.mark:
            open(self.mark, "w").close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.p.kill()
        self.p.wait()
        self.out.close()
        if self.mark:
            os.unlink(self.mark)

    def text(self):
        with open(self.path, "rb") as f:
            return f.read().decode("utf-8", "replace").replace("\r", "")

    def until(self, what, found, each=lambda text: None):
        """The console once `found(console)` is true. `each` sees it on every look."""
        while True:
            text = self.text()
            if DEAD.search(text):
                raise Red("the kernel died before %s" % what)
            got = found(text)
            if got:
                return got
            each(text)
            if self.p.poll() is not None:
                raise Red("QEMU ended before %s" % what)
            if time.monotonic() > self.end:
                raise Red("no %s in time" % what)
            time.sleep(0.5)

    def type(self, line):
        for c in line + "\r":
            self.p.stdin.write(c.encode())
            self.p.stdin.flush()
            time.sleep(0.03)


def install(argv, log, sock, limit):
    """Boot the medium and install, as a person does."""
    said = []

    def answer(text):
        # The kernel shows one code a question. Each is typed once.
        for ask, code in CODE.findall(text):
            if code not in said:
                said.append(code)
                keys = ["ctrl-alt-%s" % d for d in code]
                if subprocess.run([sys.executable, os.path.join(HERE, "qemu_sendkeys.py"), "--raw", sock] + keys).returncode:
                    raise Red("the code of `%s` could not be typed" % ask)

    with Machine(argv, log, limit) as m:
        m.until("the shell", lambda t: SHELL in t)
        m.type("install x")
        m.until("the usage of `install`", lambda t: USAGE in t)
        m.type("install")
        n = m.until("the new disk in the installer's list", EMPTY_DISK.search).group(1)
        m.type("install " + n)
        end = m.until("the end of the installation", re.compile(r"install: (done\.|NOT INSTALLED: [^\n]*)").search, answer)
        if not end.group(1).startswith("done"):
            raise Red(end.group(0))
        if len(said) != 1:
            raise Red("%d questions about an empty disk" % len(said))


def silent(text):
    """The canary's console: the kernel says the fault is armed, and `install` answered nothing."""
    if "[CANARY] armed: " + LOST not in text:
        raise Red("the kernel armed no canary")
    if USAGE in text or EMPTY_DISK.search(text):
        raise Red("`install` answered on a console that loses every answer")


def lost(argv, log, limit):
    """What `install` prints is lost: the good row's two looks must find nothing."""
    with Machine(argv, log, limit) as m:
        m.until("the shell", lambda t: SHELL in t)
        for line in ("install x", "install"):
            m.type(line)
            time.sleep(30)
        if DEAD.search(m.text()):
            raise Red("the kernel died")
        silent(m.text())
    print("ok: the row's looks find nothing when the answers are lost")
    return 0


def make(env, *goal):
    r = subprocess.run(["make", "-C", REPO, "--no-print-directory", *goal], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, text=True)
    if r.returncode:
        raise Red("make %s failed:\n%s" % (" ".join(goal), "\n".join(r.stdout.splitlines()[-15:])))
    return r.stdout.strip()


def qemu(env, isa, volume, extra):
    """The command line of `make qemu` with `volume` for its disk."""
    args = ["-s", "print-QEMU_SYSTEM_" + isa, "QEMU_SSH_PORT=%d" % free_port(), "QEMU_VOLUME=" + volume, "QEMU_ACCEL=tcg"]
    if isa == "x86_64":
        vars_fd = volume + ".vars.fd"
        with open(make(env, "-s", "print-OVMF_VARS"), "rb") as src, open(vars_fd, "wb") as dst:
            dst.write(src.read())
        args.append("X86_EFI_VARS=" + vars_fd)
    return shlex.split(make(env, *args)) + extra


def swap(argv, old, new):
    """`argv` with one argument replaced."""
    if argv.count(old) != 1:
        raise Red("no single %r in the QEMU command line" % old)
    return [new if a == old else a for a in argv]


def run(isa, mode=""):
    out_root = os.environ["AZOS_OUT"]
    logs = os.environ.get("CI_LOG_DIR") or os.path.join(out_root, "build")
    work = os.path.join(logs, "-".join(filter(None, ("install", isa, mode))))
    os.makedirs(work, exist_ok=True)
    at = lambda name: os.path.join(work, name)
    env = dict(os.environ, KCONFIG_CONFIG=at("config"))
    limit = int(os.environ.get("INSTALL_ROW_LIMIT", "900"))
    make(env, "defconfig-" + CELLS[isa])
    make(env, "build")
    medium, new, sock = at("medium.img"), at("new.img"), at("monitor")
    source = make(env, "-s", "print-QEMU_MEDIUM" if isa == "x86_64" else "print-SYSTEM_VOLUME")
    if isa == "x86_64":
        with open(source, "rb") as src, open(medium, "wb") as dst:
            dst.write(src.read())
    else:
        subprocess.run([sys.executable, os.path.join(REPO, "tools/image/make_parted_disk.py"), "--gpt", "--id", "install", "--vol", source, source, medium],
                       check=True, stdout=subprocess.DEVNULL)
    with open(medium, "rb") as f:
        made = f.read()
    with open(new, "wb") as f:
        f.truncate(4 << 30)
    if os.path.exists(sock):
        os.unlink(sock)
    drive = ["-drive", "file=%s,if=none,format=raw,id=new" % new]
    monitor = ["-chardev", "socket,id=mon0,path=%s,server=on,wait=off" % sock, "-mon", "chardev=mon0,mode=readline"]
    if isa == "x86_64":
        argv = qemu(env, isa, medium, drive + ["-device", "nvme,serial=%s,drive=new" % SERIAL] + monitor)
        alone = qemu(env, isa, new, [])
    else:
        # The medium is the NVMe disk, so that which one the kernel starts from is not the order of two disks of one kind.
        argv = qemu(env, isa, medium, drive + ["-device", "virtio-blk-device,drive=new,serial=" + SERIAL, "-device", "virtio-keyboard-device"] + monitor)
        argv = swap(argv, "virtio-blk-device,drive=hd0", "nvme,serial=medium,drive=hd0")
        if isa == "riscv64":
            argv = swap(argv, "virt", "virt,aia=aplic-imsic")
        alone = qemu(env, isa, new, [])
    if mode:
        return lost(argv + ["-append", "canary=" + LOST], at("lost.log"), limit)
    install(argv, at("install.log"), sock, limit)
    # Mapped: most of it is a hole.
    with open(new, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as disk:
        judge(made, disk)
    with Machine(alone, at("alone.log"), limit) as m:
        m.until("the shell of the installed system", lambda t: SHELL in t)
        text = m.text()
    with open(new, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as disk:
        first = records_of(disk)
    with Machine(alone, at("again.log"), limit) as m:
        m.until("the shell at the second boot", lambda t: SHELL in t)
        again = m.text()
    with open(new, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as disk:
        judge_identity(first, text, records_of(disk), again)
    if "[FS] FAT32 mounted at /fat" not in text:
        raise Red("the installed disk is not what the system runs from")
    if isa == "x86_64" and ": named by the loader" not in text:
        raise Red("the firmware did not start the installed disk")
    for name in (medium, new):
        os.unlink(name)
    print("ok: installed, and booted from the new disk alone")
    return 0


def self_test():
    def disk(ids, image, records, mark=b"\x55\xaa"):
        d = bytearray(64 * SECTOR)
        d[510:512] = mark
        d[SECTOR:SECTOR + 8] = b"EFI PART"
        d[SECTOR + 56:SECTOR + 72] = bytes([ids]) * 16
        for i, (kind, first, body) in enumerate([(b"\x01" * 16, 40, image), (b"\x01" * 16, 44, image), (RECORDS_TYPE, 48, records)]):
            struct.pack_into("<16s16sQQ", d, 2 * SECTOR + 128 * i, kind, bytes([ids + 1 + i]) * 16, first, first)
            d[first * SECTOR:(first + 1) * SECTOR] = body
        return bytes(d)

    image, empty = b"\x77" * SECTOR, WAITING + bytes(SECTOR - len(WAITING))
    medium = disk(0x10, image, b"\x99" * SECTOR)
    bad = 0
    for name, new, red in [
        ("good", disk(0x20, image, empty), None),
        ("no table", disk(0x20, image, empty, b"\0\0"), "no partition table"),
        ("another image", disk(0x20, b"\x78" * SECTOR, empty), "not the image"),
        ("no mark", disk(0x20, image, bytes(SECTOR)), "records are not empty"),
        ("copied records", disk(0x20, image, b"\x99" * SECTOR), "records are not empty"),
        ("copied names", disk(0x10, image, empty), "a name of the medium's"),
    ]:
        try:
            judge(medium, new)
            got = None
        except Red as e:
            got = str(e)
        if (got is None) != (red is None) or red and red not in got:
            bad = 1
            print("FAIL %s: %s, wanted %s" % (name, got, red))
    def held(seed, device):
        return (MADE_HERE + seed * 32).ljust(DEVICE * SECTOR, b"\0") + (b"KDEV\x01" + device * 16).ljust(SECTOR, b"\0")

    ours = held(b"a", b"i")
    for name, args, red in [
        ("identity", (ours, MADE + CONFIG, ours, CONFIG), None),
        ("settings lost at once", (ours, MADE, ours, CONFIG), "signed settings"),
        ("settings lost later", (ours, MADE + CONFIG, ours, ""), "signed settings"),
        ("no identity", (ours, CONFIG, ours, CONFIG), "made no identity"),
        ("still waiting", (empty + bytes(2 * SECTOR), MADE + CONFIG, ours, CONFIG), "no seed"),
        ("made twice", (ours, MADE + CONFIG, ours, MADE + CONFIG), "made another"),
        ("another seed", (ours, MADE + CONFIG, held(b"b", b"i"), CONFIG), "changed"),
        ("another device", (ours, MADE + CONFIG, held(b"a", b"j"), CONFIG), "changed"),
    ]:
        try:
            judge_identity(*args)
            got = None
        except Red as e:
            got = str(e)
        if (got is None) != (red is None) or red and red not in got:
            bad = 1
            print("FAIL %s: %s, wanted %s" % (name, got, red))
    found = CODE.findall("[TRUSTED] Install the system on the disk mmio 0x10008000, serial %s, 4096 MB, which is blank? To say yes, type 123456 on an accepted keyboard" % SERIAL)
    if [c for _, c in found] != ["123456"]:
        bad = 1
        print("FAIL the kernel's question was not read: %s" % found)
    armed = "[CANARY] armed: %s (this boot breaks its property on purpose)\n%s\n" % (LOST, SHELL)
    for name, text, red in [
        ("answers lost", armed, None),
        ("no canary", "Kernel command line: canary=%s\n%s" % (LOST, SHELL), "armed no canary"),
        ("usage said", armed + USAGE, "answered"),
        ("disk listed", armed + "  1  mmio 0x10008000, serial %s, 4096 MB, empty\n" % SERIAL, "answered"),
    ]:
        try:
            silent(text)
            got = None
        except Red as e:
            got = str(e)
        if (got is None) != (red is None) or red and red not in got:
            bad = 1
            print("FAIL %s: %s, wanted %s" % (name, got, red))
    if not bad:
        print("install_row: judge ok")
    return bad


def main():
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    # The x86_64 kernel is started by its firmware's loader, which passes no command line of QEMU's.
    lost_on = [[isa, "lost"] for isa in CELLS if isa != "x86_64"]
    if sys.argv[1:] not in [[isa] for isa in CELLS] + lost_on:
        print(__doc__)
        return 2
    try:
        return run(*sys.argv[1:])
    except Red as e:
        print("%s\nlogs kept beside install-%s/" % (e, sys.argv[1]))
        return 1


if __name__ == "__main__":
    sys.exit(main())
