#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The host's one build scheduler: a heavy build runs only while it holds one of a few slots.

    build_slot.sh land|agent|l1 CMD...   wait for a slot, run CMD in it, release the slot
    build_slot.sh --status               who holds the slots and who waits
    from build_slot import hold          `with hold("land", "compile x"):` for a Python caller

A slot is an flock on $BUILD_SLOT_DIR/slot.<n> (default $HOME/azos-out/build-slots, BUILD_SLOT_SLOTS = 3): the kernel drops
it when the holder dies, whatever the signal. The classes, highest first: `land` (the landing pipeline), `agent` (any other
build or test, the default), `l1` (work that runs only when nobody else wants a slot).
- land tries slots from 1 up and ignores the load. One that finds none waits holding an flock on wait-land.<pid>.
- agent tries slots from the top down. While a landing job waits it takes no slot numbered BUILD_SLOT_LAND_RESERVE (default 2)
  or lower. One that finds none waits holding wait-agent.<pid>.
- l1 tries slots from the top down, only while no landing or agent job waits, and never registers as a waiter.
- agent and l1 take no slot while the 1-minute load is above BUILD_SLOT_LOAD_MAX_AGENT (20) / BUILD_SLOT_LOAD_MAX_L1 (12).
A slot is never taken back from a running job. Inside a slot CARGO_BUILD_JOBS is the cores divided by the slots
(BUILD_SLOT_JOBS overrides) and BUILD_SLOT_HELD (and the older BUILDQ_HELD) is set, so a nested call runs directly instead of
taking a second slot. An agent job runs at nice BUILD_SLOT_NICE (default 10), an l1 job at nice 19. A directory that cannot be
written (a sandbox) runs the command with no slot.
Every grant is logged to $BUILD_SLOT_DIR/waits.tsv: time, class, slot, seconds waited, command.
"""
import contextlib
import fcntl
import glob
import json
import os
import random
import signal
import subprocess
import sys
import threading
import time

CLASSES = ("land", "agent", "l1")
WAITERS = ("land", "agent")
NICE_L1 = 19
NICE_MAX = 19
STALE_S = 10


def env_int(name, default, low=1):
    try:
        return max(low, int(os.environ.get(name) or default))
    except ValueError:
        return default


def slot_dir():
    return os.environ.get("BUILD_SLOT_DIR") or os.path.join(os.path.expanduser("~"), "azos-out", "build-slots")


def nslots():
    return env_int("BUILD_SLOT_SLOTS", 3)


def jobs():
    return env_int("BUILD_SLOT_JOBS", max(1, env_int("BUILD_SLOT_CORES", os.cpu_count() or 2) // nslots()))


def held():
    return bool(os.environ.get("BUILD_SLOT_HELD") or os.environ.get("BUILDQ_HELD"))


def try_lock(path, create=True):
    """An fd holding the exclusive lock of path, or None when another process holds it (or the file is gone)."""
    try:
        fd = os.open(path, os.O_RDWR | (os.O_CREAT if create else 0), 0o644)
    except OSError:
        return None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except OSError:
        os.close(fd)
        return None


def waiting(d, cls):
    """Whether a job of cls waits now: a wait-<cls> file whose lock is held. A file nobody holds is dropped once old enough that
    its waiter cannot be between creating it and locking it."""
    for p in glob.glob(os.path.join(d, "wait-%s.*" % cls)):
        fd = try_lock(p, create=False)
        if fd is None:
            if os.path.exists(p):
                return True
            continue
        try:
            if time.time() - os.fstat(fd).st_mtime < STALE_S:
                return True
            os.unlink(p)
        except OSError:
            pass
        finally:
            os.close(fd)
    return False


def over_load(cls):
    """The 1-minute load when it is above the cap of cls, else None (land has no cap; an unreadable load is no cap)."""
    if cls == "land":
        return None
    name, default = ("BUILD_SLOT_LOAD_MAX_AGENT", 20.0) if cls == "agent" else ("BUILD_SLOT_LOAD_MAX_L1", 12.0)
    try:
        cap = float(os.environ.get(name) or default)
    except ValueError:
        cap = default
    try:
        load = os.getloadavg()[0]
    except OSError:
        return None
    return load if load > cap else None


def candidates(d, cls):
    """The slot numbers cls may try now, in order."""
    n = nslots()
    if over_load(cls) is not None:
        return ()
    if cls == "land":
        return range(1, n + 1)
    if cls == "l1" and any(waiting(d, w) for w in WAITERS):
        return ()
    low = env_int("BUILD_SLOT_LAND_RESERVE", 2, low=0) if waiting(d, "land") else 0
    return range(n, low, -1)


def take(d, cls, what):
    """(fd, slot number) of a free slot cls may take now, with the holder's note written in it; None when there is none."""
    for n in candidates(d, cls):
        fd = try_lock(os.path.join(d, "slot.%d" % n))
        if fd is not None:
            os.ftruncate(fd, 0)
            os.write(fd, (json.dumps({"pid": os.getpid(), "class": cls, "what": what[:200],
                                      "since": time.strftime("%Y-%m-%dT%H:%M:%S")}) + "\n").encode())
            return fd, n
    return None


def log_grant(d, cls, n, waited, what):
    path = os.path.join(d, "waits.tsv")
    try:
        if os.path.exists(path) and os.path.getsize(path) > 4 << 20:
            with open(path, "rb") as f:
                f.seek(-(1 << 20), 2)
                keep = f.read().split(b"\n", 1)[-1]
            with open(path, "wb") as f:
                f.write(keep)
        with open(path, "a", encoding="utf-8") as f:
            f.write("%s\t%s\tslot.%d\t%d\t%s\n" % (time.strftime("%Y-%m-%dT%H:%M:%S"), cls, n, waited, what[:200].replace("\t", " ")))
    except OSError:
        pass


def acquire(d, cls, what):
    """(fd, slot number) once a slot is ours; waits (BUILD_SLOT_WAIT_S, default 10800, then exits 75)."""
    t0 = time.time()
    limit = float(os.environ.get("BUILD_SLOT_WAIT_S") or 10800)
    poll = float(os.environ.get("BUILD_SLOT_POLL_S") or 0.4)
    wait = None
    said = False
    try:
        while True:
            got = take(d, cls, what)
            if got:
                log_grant(d, cls, got[1], int(time.time() - t0), what)
                return got
            if cls in WAITERS and wait is None:
                wait = try_lock(os.path.join(d, "wait-%s.%d" % (cls, os.getpid())))
            if not said and not os.environ.get("BUILD_SLOT_QUIET"):
                load = over_load(cls)
                why = "load %.1f" % load if load is not None else "every slot is taken or a job of a higher class waits"
                sys.stderr.write("build_slot: %s, %s waits\n" % (why, cls))
                said = True
            if time.time() - t0 > limit:
                sys.stderr.write("build_slot: no slot after %d s\n" % limit)
                sys.exit(75)
            time.sleep(poll * (1 + random.random()))
    finally:
        if wait is not None:
            try:
                os.unlink(os.path.join(d, "wait-%s.%d" % (cls, os.getpid())))
            except OSError:
                pass
            os.close(wait)


def slot_env():
    return {"BUILD_SLOT_HELD": "1", "BUILDQ_HELD": "1", "CARGO_BUILD_JOBS": str(jobs())}


def usable(d):
    try:
        os.makedirs(d, exist_ok=True)
    except OSError:
        return False
    return os.access(d, os.W_OK)


_mutex = threading.Lock()
_in = {"depth": 0, "fd": None, "saved": None}


@contextlib.contextmanager
def hold(cls, what=""):
    """A slot of class cls for the body of the with, which runs at once with no slot when a parent already holds one or the
    directory cannot be written. Threads of one process share the slot: it is taken by the first and dropped by the last, and the
    environment carries the slot's variables meanwhile."""
    d = slot_dir()
    with _mutex:
        if _in["depth"] == 0:
            if held() or not usable(d):
                yield_now = True
            else:
                yield_now = False
                _in["fd"], _ = acquire(d, cls, what)
                _in["saved"] = {k: os.environ.get(k) for k in slot_env()}
                os.environ.update(slot_env())
        else:
            yield_now = False
        if not yield_now:
            _in["depth"] += 1
    if yield_now:
        yield
        return
    try:
        yield
    finally:
        with _mutex:
            _in["depth"] -= 1
            if _in["depth"] == 0:
                for k, v in _in["saved"].items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v
                os.close(_in["fd"])


def status():
    d = slot_dir()
    for n in range(1, nslots() + 1):
        p = os.path.join(d, "slot.%d" % n)
        fd = try_lock(p)
        if fd is not None:
            os.close(fd)
            print("slot.%d free" % n)
        else:
            print("slot.%d %s" % (n, open(p, encoding="utf-8").read().strip()))
    for cls in WAITERS:
        print("%s jobs waiting: %s" % (cls, "yes" if waiting(d, cls) else "no"))


def lower_priority(by):
    """Nice up by `by`, capped at NICE_MAX, never below what this process has: os.nice() writes the capped value, which the
    kernel refuses (EPERM) for a process the host already put at nice 20."""
    here = os.getpriority(os.PRIO_PROCESS, 0)
    os.setpriority(os.PRIO_PROCESS, 0, max(here, min(NICE_MAX, here + by)))


def run(cls, cmd):
    d = slot_dir()
    if held() or not usable(d):
        os.execvp(cmd[0], cmd)
    fd, n = acquire(d, cls, " ".join(cmd))
    if not os.environ.get("BUILD_SLOT_QUIET"):
        sys.stderr.write("build_slot: slot.%d, CARGO_BUILD_JOBS=%d\n" % (n, jobs()))
    nice = {"agent": env_int("BUILD_SLOT_NICE", 10, low=0), "l1": NICE_L1}.get(cls, 0)
    child = subprocess.Popen(cmd, env=dict(os.environ, **slot_env()), start_new_session=True,
                             preexec_fn=(lambda: lower_priority(nice)) if nice else None)

    def forward(sig, _frame):
        try:
            os.killpg(child.pid, sig)
        except OSError:
            pass

    for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(s, forward)
    rc = child.wait()
    os.close(fd)
    return 128 - rc if rc < 0 else rc


def main(argv):
    if argv[:1] == ["--status"]:
        status()
        return 0
    if len(argv) < 2 or argv[0] not in CLASSES:
        sys.stderr.write("usage: build_slot.sh land|agent|l1 CMD... | --status | --self-test\n")
        return 2
    return run(argv[0], argv[1:])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
