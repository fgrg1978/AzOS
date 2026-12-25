#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Who may write $AZOS_OUT during a gate run, and the disk images its rows share.

  gate_out.py hold <pid> [shared]      one gate per output directory: takes build/.gate.lock for as long as that
                                       process (or a job a killed gate left) runs; status 3 when another has it.
                                       CI_GATE_WAIT=<seconds> waits for it first. `shared`: a make by hand
                                       (mk/lock.mk) or the lints tier, which run together and never beside a gate.
                                       A caller below the one that holds it, as AZOS_OUT_HELD=<how>:<pid>:<directory>
                                       says, takes nothing.
  gate_out.py make <target or VAR=value>...   makes the images and keeps each one as built (<image>.pristine)
  gate_out.py take <image> <own copy> [VAR=value]...   the caller's own copy of the image as built
  gate_out.py fresh <image>            the shared image itself back to how it was built
  gate_out.py ours <image> [<own copy>]   the shared image (or a copy) with what this configuration's boots left on
                                       it; made when there is none, or one of another configuration

Every command but hold keeps build/.make_disk.lock from its first look to its last copy. An image asked for and the
images it is made from (mk/images.mk) are put back as built before make runs, so nobody has to delete one a boot
wrote to; one made under another configuration (KCONFIG_CONFIG and the VAR=value words) or left by a make that died is
made again.
CI_DISK_LOCK_WAIT=<seconds> bounds the wait for the lock (default 3600, then status 124). CI_DISK_LOCK_CANARY=1
takes no lock (tools/gate/disk_lock_selftest.sh)."""
import fcntl
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time

VAR = re.compile(r"[A-Z][A-Z0-9_]*=")
RULES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../mk/images.mk")


def build_dir():
    return os.path.join(os.environ["AZOS_OUT"], "build")


def lock(path, wait, who, how=fcntl.LOCK_EX):
    """The open file that holds the lock, or None after `wait` seconds."""
    f = open(path, "a+")
    end, said = time.monotonic() + wait, False
    while True:
        try:
            fcntl.flock(f, how | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            f.seek(0)
            holder = f.read().strip() or "?"
            if time.monotonic() >= end:
                print("gate_out: %s is held by %s" % (path, holder), flush=True)
                return None
            if not said:
                print("gate_out: waiting for %s (held by %s)" % (path, holder), flush=True)
                said = True
            time.sleep(0.2)
    f.seek(0)
    f.truncate()
    f.write(who + "\n")
    f.flush()
    return f


# ── One gate per output directory ───────────────────────────────────────────

def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        pass
    return True


def gate_running(pid, source):
    """The gate removes the copy of itself it runs from as it exits. A killed one leaves it, and maybe its jobs. What
    runs from no copy (a make, a short tier) is its process alone."""
    if not source:
        return alive(pid)
    if not os.path.isdir(source):
        return False
    return alive(pid) or subprocess.run(["pgrep", "-f", os.path.basename(source)],
                                        stdout=subprocess.DEVNULL).returncode == 0


def held_above(shared):
    """Does the process that started this one hold the directory? A make's shared hold is not enough for a gate."""
    how, pid, where = (os.environ.get("AZOS_OUT_HELD", "").split(":", 2) + ["", ""])[:3]
    return where == os.environ["AZOS_OUT"] and pid.isdigit() and alive(int(pid)) and (shared or how == "gate")


# A holder is seen to have ended within half a second: a command that follows another one is not refused for it.
GRACE = 2.0


def hold(pid, shared=False):
    if held_above(shared):
        return 0
    os.makedirs(build_dir(), exist_ok=True)
    who = "pid %d (%s), since %s, from %s" % (pid, "a make or the lints" if shared else "a gate", time.strftime("%Y-%m-%d %H:%M:%S"), os.getcwd())
    f = lock(os.path.join(build_dir(), ".gate.lock"), max(GRACE, float(os.environ.get("CI_GATE_WAIT") or 0)), who,
             fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
    if f is None:
        print("gate_out: %s is in use: a gate and another gate or make there make and delete each other's kernels, images "
              "and logs.\n  Wait for it (CI_GATE_WAIT=<seconds>) or give this one an AZOS_OUT of its own." % os.environ["AZOS_OUT"])
        return 3
    if os.fork():
        return 0
    os.setsid()
    null = os.open(os.devnull, os.O_RDWR)
    for fd in range(3):
        os.dup2(null, fd)
    for fd in range(3, 256):
        if fd != f.fileno():
            try:
                os.close(fd)
            except OSError:
                pass
    source = "" if shared else os.environ.get("CI_GATE_SRC", "")
    while gate_running(pid, source):
        time.sleep(0.5)
    os._exit(0)


# ── The shared images ───────────────────────────────────────────────────────

def signature(path):
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return None
    return [st.st_mtime_ns, st.st_size]


def remove(*paths):
    for path in paths:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass


def clone(src, dst):
    """A copy that appears whole: copy-on-write where the filesystem has it, times kept (make reads them)."""
    tmp = "%s.%d.tmp" % (dst, os.getpid())
    if subprocess.run(["cp", "-c", "-p", src, tmp], stderr=subprocess.DEVNULL).returncode:
        shutil.copy2(src, tmp)
    os.replace(tmp, dst)


def configuration(variables):
    """What the images depend on and make does not see: the bytes of the configuration, and the command's variables."""
    words = sorted(w for w in variables if w.split("=", 1)[1])
    h = hashlib.sha256("\0".join(words).encode())
    sources = [w.split("=", 1)[1] for w in words if w.split("=", 1)[0].endswith("DEFCONFIG")]
    for path in sources + [os.environ.get("KCONFIG_CONFIG", ".config")]:
        if os.path.isfile(path):
            with open(path, "rb") as f:
                h.update(f.read())
    return h.hexdigest()


def volume_rules(text):
    """[(target, [the volumes it is made from])] of mk/images.mk, `%` kept, the page-size suffix (empty here) dropped."""
    out = []
    for line in re.sub(r"\\\n", " ", text).replace("$(AARCH64_PG_SUFFIX)", "").splitlines():
        rule = re.match(r"((?:\$\(OUT_BUILD\)/\S+\.img\s*)+):(?![=:])([^=]*)$", line)
        if rule:
            bases = re.findall(r"\$\(OUT_BUILD\)/([^\s)]+\.img)", rule[2])
            out += [(target, bases) for target in re.findall(r"\$\(OUT_BUILD\)/(\S+\.img)", rule[1]) if bases]
    return out


def with_bases(images):
    """The images and every volume they are made from."""
    with open(RULES, encoding="utf-8") as f:
        rules = volume_rules(f.read())
    out, todo = [], list(images)
    while todo:
        image = todo.pop()
        if image in out:
            continue
        out.append(image)
        where, name = os.path.split(image)
        exact = [bases for target, bases in rules if target == name]
        for target, bases in rules if not exact else []:
            stem = re.fullmatch(re.escape(target).replace("%", "(.+)"), name) if "%" in target else None
            if stem:
                exact.append([b.replace("%", stem[1]) for b in bases])
        todo += [os.path.join(where, b) for bases in exact for b in bases]
    return out


class Images:
    """build/.disks.json: every image a make here wrote, as it was then."""

    def __init__(self, variables):
        self.path = os.path.join(build_dir(), ".disks.json")
        self.variables = variables
        self.key = configuration(variables)
        self.run = os.environ.get("CI_GATE_SRC", "")
        try:
            with open(self.path) as f:
                state = json.load(f)
        except (FileNotFoundError, ValueError):
            state = {}
            for image in glob.glob(os.path.join(build_dir(), "disk*.img")):
                if not os.path.basename(image).startswith("disk-board"):
                    remove(image, image + ".pristine")
        self.images = state.get("images", {})

    def save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"images": self.images}, f)
        os.replace(tmp, self.path)

    @staticmethod
    def programs(image):
        """The newest ring-3 image of the ISA: a volume older than one may carry other bytes than the digest table."""
        isa = re.match(r"disk-(aarch64(?:-\d+k)?|x86_64)", os.path.basename(image))
        where = os.path.join(build_dir(), isa[1]) if isa else build_dir()
        return max((os.stat(p).st_mtime_ns for p in glob.glob(os.path.join(where, "*.elf"))), default=0)

    def as_built(self, image):
        """Made by this run, with the programs of now."""
        was = self.images.get(image)
        return bool(was and was["run"] == self.run and was["key"] == self.key and was["programs"] == self.programs(image)
                    and signature(image + ".pristine") == was["is"])

    def restore(self, image):
        """Back to how this configuration's make left it, or gone: make then makes it."""
        was = self.images.get(image)
        if was and was["key"] == self.key and signature(image + ".pristine") == was["is"]:
            if signature(image) != was["is"]:
                clone(image + ".pristine", image)
            return
        remove(image, image + ".pristine")
        self.images.pop(image, None)

    def make(self, targets):
        wanted = [t for t in targets if t.endswith(".img")]
        for image in with_bases(wanted):
            self.restore(image)
        self.save()
        start = os.stat(self.path).st_mtime_ns
        status = subprocess.call(["make"] + self.variables + targets)
        made = [p for p in glob.glob(os.path.join(build_dir(), "disk*.img")) if os.stat(p).st_mtime_ns >= start]
        if status:
            for image in made:
                remove(image, image + ".pristine")
                self.images.pop(image, None)
            self.save()
            return status
        for image in set(made) | set(wanted):
            if signature(image) is None:
                print("gate_out: make succeeded and there is no %s" % image, flush=True)
                self.save()
                return 1
            if signature(image + ".pristine") != signature(image):
                clone(image, image + ".pristine")
            self.images[image] = {"is": signature(image), "key": self.key, "run": self.run,
                                  "programs": self.programs(image)}
        self.save()
        return 0


def shared(command, words):
    variables = [w for w in words if VAR.match(w)]
    paths = [w for w in words if not VAR.match(w)]
    os.makedirs(build_dir(), exist_ok=True)
    held = None
    if os.environ.get("CI_DISK_LOCK_CANARY") != "1":
        held = lock(os.path.join(build_dir(), ".make_disk.lock"), float(os.environ.get("CI_DISK_LOCK_WAIT") or 3600),
                    "pid %d" % os.getpid())
        if held is None:
            return 124
    images = Images(variables)
    if command == "make":
        return images.make(paths)
    if command == "take":
        remove(paths[1])
    if command == "ours":
        was = images.images.get(paths[0])
        ready = os.path.exists(paths[0]) and (was is None or was["key"] == images.key)
        status = 0 if ready else images.make([paths[0]])
        if status == 0 and len(paths) == 2:
            clone(*paths)
        return status
    image = paths[0]
    status = 0 if images.as_built(image) else images.make([image])
    if status == 0 and command == "take":
        clone(image + ".pristine", paths[1])
    elif status == 0:
        images.restore(image)
        images.save()
    return status


def main(argv):
    if argv[:1] == ["hold"] and len(argv) in (2, 3) and argv[2:] in ([], ["shared"]):
        return hold(int(argv[1]), len(argv) == 3)
    count = len([w for w in argv[1:] if not VAR.match(w)])
    if argv and (argv[0] == "make" and count or argv[0] == "take" and count == 2 or argv[0] == "fresh" and count == 1
                 or argv[0] == "ours" and count in (1, 2)):
        return shared(argv[0], argv[1:])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
