#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""accel_row.py — the gate's `accel:` rows: the accelerator contract on a real kernel.

    accel_row.py <riscv64|aarch64|x86_64> <scenario>   (AZOS_OUT set; CI_LOG_DIR optional)
    accel_row.py --self-test                           the judge on made-up consoles

What the owner types, in the gate's output directory: `make
defconfig-generic-sbc-<isa>-dev+qemu+accel`, `make build`, `make qemu`. The overlay
(config/fragments/overlays/accel.frag) starts ACCEL.ELF (userspace/tests/accel),
which reserves memory and time on the software backend, runs a matrix multiply and
a convolution over the shared rings, sleeps on the completion doorbell, and meets
the refusal of a reservation over its Domain's cap and of a job over its time
share. This script reads that console and holds it to CHECKS.

A scenario is a build of the program and the checks that must go red with it; `pass`
is the row with none. A canary row passes only when its checks are red and the
program got as far as they matter.
"""
import os
import re
import signal
import subprocess
import sys
import time

CHECKS = ("backend", "cap-refusal", "attach", "detach-refusal", "matmul", "conv1d", "share-refusal", "latency", "done")

# name: (ACCEL_FEATURES of the program, checks that must be red)
SCENARIOS = {
    "pass": ("", ()),
    # The driver's and the client's doorbell wakes are never issued: a sleeper stays asleep.
    "no-wake-canary": ("no-wake-canary", ("done",)),
    # The example never asks for more than the Domain's cap.
    "no-refusal-canary": ("no-refusal-canary", ("cap-refusal",)),
}

ENDED = re.compile(r"^\[ACCEL\] (done|FAIL)", re.M)


def lines_of(console):
    return [l.strip() for l in console.splitlines() if l.startswith("[ACCEL]")]


def number(lines, text, key):
    for l in lines:
        if text in l:
            m = re.search(r"\b%s=(\d+)" % key, l)
            if m:
                return int(m.group(1))
    return None


def has(lines, text):
    return any(text in l for l in lines)


def judge(console):
    """`{check: why}` for each check that is red."""
    L = lines_of(console)
    red = {}

    def need(check, ok, why):
        if not ok:
            red[check] = why

    need("backend", has(L, "backend soft"), "no `backend soft` line")
    need("cap-refusal", number(L, "refused over the Domain cap", "reason") == 7 and number(L, "refused over the Domain cap", "record_reason") == 7,
         "no refusal of an attach over the Domain's cap, or its record does not carry the reason")
    need("attach", has(L, "attached"), "no `attached` line")
    need("detach-refusal", has(L, "detach refusal counted"), "no count of a refusal with a full completion ring")
    need("matmul", has(L, "matmul ok") and number(L, "matmul ok", "code") == 0, "the matrix multiply did not complete right")
    need("conv1d", has(L, "conv1d ok") and number(L, "conv1d ok", "code") == 0, "the convolution did not complete right")
    need("share-refusal", number(L, "refused over the time share", "code") == 8, "a job over the time share was not refused")
    need("latency", number(L, "submit to complete", "jobs") == 64 and (number(L, "submit to complete", "mean_ns") or 0) > 0,
         "no submit-to-complete measurement")
    need("done", has(L, "] done") and not has(L, "] FAIL"), "the program did not end `done`")
    return red


def boot(repo, env, features, accel, log, limit):
    """`make qemu` until the program ended, in a process group of its own. Its console."""
    # `qemu` builds first: with another selection it boots another program.
    with open(log, "wb") as out:
        p = subprocess.Popen(["make", "-C", repo, "qemu", "QEMU_ACCEL=%s" % accel, "ACCEL_FEATURES=%s" % features], env=env, stdin=subprocess.DEVNULL,
                             stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
    marker = os.path.join(os.environ["GATE_PGROUP_DIR"], str(p.pid)) if os.environ.get("GATE_PGROUP_DIR") else None
    if marker:
        open(marker, "w").close()
    end = time.monotonic() + limit
    try:
        while time.monotonic() < end and p.poll() is None:
            with open(log, "rb") as f:
                if ENDED.search(f.read().decode("utf-8", "replace")):
                    time.sleep(1)
                    break
            time.sleep(0.5)
    finally:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        p.wait()
        if marker:
            os.unlink(marker)
    with open(log, "rb") as f:
        return f.read().decode("utf-8", "replace")


def run(isa, scenario):
    features, want_red = SCENARIOS[scenario]
    repo = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))
    out_root = os.environ["AZOS_OUT"]
    logs = os.environ.get("CI_LOG_DIR") or os.path.join(out_root, "build")
    os.makedirs(os.path.join(out_root, "build"), exist_ok=True)
    os.makedirs(logs, exist_ok=True)
    cfg = os.path.join(out_root, "build", "accel-%s.config" % isa)
    log = os.path.join(logs, "accel-%s-%s.log" % (isa, scenario))
    env = dict(os.environ, AZOS_OUT=out_root, KCONFIG_CONFIG=cfg)
    for goal in (["defconfig-generic-sbc-%s-dev+qemu+accel" % isa], ["build", "ACCEL_FEATURES=%s" % features]):
        with open(log + ".make", "wb") as out:
            r = subprocess.run(["make", "-C", repo] + goal, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT)
        if r.returncode:
            print("make %s failed; log kept: %s.make" % (goal[0], log))
            return 1
    accel = "tcg"
    if isa == "aarch64" and subprocess.run([os.path.join(repo, "tools/dev/qemu_hvf.sh")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
        accel = "hvf"
    console = boot(repo, env, features, accel, log, int(os.environ.get("ACCEL_ROW_LIMIT", "300")))
    red = judge(console)
    missing = [c for c in want_red if c not in red]
    extra = [c for c in red if c not in want_red and not (want_red and c != "backend")]
    for c in sorted(red):
        print("%s: %s" % (c, red[c]))
    if missing or extra:
        print("expected red: %s; missing: %s; unexpected: %s; log kept: %s" % (list(want_red), missing, extra, log))
        return 1
    if not want_red:
        L = lines_of(console)
        print("ok: mean_ns=%s doorbell_sleeps=%s" % (number(L, "submit to complete", "mean_ns"), number(L, "submit to complete", "doorbell_sleeps")))
    else:
        print("ok: red as expected: %s" % ", ".join(want_red))
    return 0


GOOD = """[ACCEL] backend soft id=1 device_kib=4096
[ACCEL] refused over the Domain cap reason=7 need=1049600 free=1048576 record_reason=7
[ACCEL] attached mem=8192 slice_us=4000
[ACCEL] detach refusal counted
[ACCEL] matmul ok code=0 latency_us=40
[ACCEL] conv1d ok code=0
[ACCEL] refused over the time share code=8
[ACCEL] submit to complete jobs=64 mean_ns=9000 doorbell_sleeps=60
[ACCEL] done
"""


def self_test():
    bad = 0

    def expect(name, console, red):
        nonlocal bad
        got = set(judge(console))
        if got != set(red):
            bad += 1
            print("FAIL %s: red %s, wanted %s" % (name, sorted(got), sorted(red)))

    expect("good", GOOD, ())
    expect("no refusal", GOOD.replace("refused over the Domain cap", "x"), ("cap-refusal",))
    expect("wrong record reason", GOOD.replace("record_reason=7", "record_reason=2"), ("cap-refusal",))
    expect("lost detach refusal", GOOD.replace("detach refusal counted", "x"), ("detach-refusal",))
    expect("wrong answer", GOOD.replace("matmul ok", "matmul FAIL"), ("matmul",))
    expect("share not refused", GOOD.replace("code=8", "code=0"), ("share-refusal",))
    expect("no measurement", GOOD.replace("jobs=64", "jobs=0"), ("latency",))
    expect("failed", GOOD.replace("] done", "] FAIL"), ("done",))
    expect("nothing", "", CHECKS)
    if bad:
        return 1
    print("accel_row: judge ok")
    return 0


def main():
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    if len(sys.argv) != 3 or sys.argv[1] not in ("riscv64", "aarch64", "x86_64") or sys.argv[2] not in SCENARIOS:
        print(__doc__)
        return 2
    return run(sys.argv[1], sys.argv[2])


if __name__ == "__main__":
    sys.exit(main())
