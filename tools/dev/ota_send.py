#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""
AzOS — OTA firmware sender.

Reads a kernel binary, or a signed system set with `--set`, wraps it in an OTA
header (24 bytes), and sends it to the robot over TCP.

Usage:
    python3 tools/dev/ota_send.py <kernel.bin> <robot-ip> [--port 8080] [--platform qemu] [--version 1]
    python3 tools/dev/ota_send.py --set <new.bundle> <robot-ip> [--port 8080]
    python3 tools/dev/ota_send.py <kernel.bin> --inventory fleet.csv [--canary 1] [--batch 5] \
        [--parallel 5] [--group G] [--health-port 9100] [--health-wait 30] [--seed 0]
    python3 tools/dev/ota_send.py <new.bundle> --delta-from <running.bundle> --out <new.azd>
    python3 tools/dev/ota_send.py --self-test

The robot must be running `ota recv <port>` in the shell.

`--inventory` sends the same image to a fleet, one CSV line per robot
(`robot_id,ip,port,group`), in stages: `--canary` robots picked at random
(`--seed`), then `--batch` at a time, `--parallel` connections at once. After
each stage it waits `--health-wait` seconds and asks every robot of the stage
`GET http://<ip>:<health-port>/healthz` (plain HTTP, no auth: a private
control-plane network); one that does not answer 200 stops the rollout (exit
2) and the robots not yet sent keep their slot. A failed send stops it too
(exit 1). `--group` keeps only the robots of that group column.

Without `--set` this installs a KERNEL on its own. A device is a kernel plus the
userspace images, the topology and the configuration that go with it; to update
those together, atomically and under one anti-rollback epoch, build a bundle
with `tools/sign/sign_ota.py bundle` and stage it with `azpkg update` (see
`crates/core/ota/src/update.rs`). `--set` sends that bundle to `ota recv`, for a
device whose installer does not run: it is checked and installed as the update
is. A device that enforces signatures and holds an epoch floor takes no kernel
on its own, so this is what reaches it. Platform and version are the bundle's.

`--delta-from` is the second form of that update: instead of the whole new
bundle, a patch against the bundle the device is running (the one it was staged
from), made by `tools/image/ota_delta.py`. The device applies it by reading the running
slot's set (`SetBase` and `DeltaSource`, `crates/core/ota/src/pure.rs`) and
staging the result through the same atomic path. The installer recognises a patch
by its magic, so the file is given to `azpkg update` like a whole bundle
(`userspace/lib/packages/src/service.rs`); the `ota recv` socket takes no patch,
so this mode writes it to a file and does not connect.
"""

import argparse
import csv
import os
import random
import socket
import struct
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.error import URLError
from urllib.request import urlopen

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import ota_delta  # noqa: E402
from sign_ota import UPDATE_MAGIC  # noqa: E402

# Must match crates/core/ota/src/lib.rs
OTA_MAGIC = b"ROTA"
OTA_HEADER_VERSION = 1
OTA_HEADER_SIZE = 24
# The head of a set's manifest (crates/core/ota/src/update.rs HEAD_LEN).
UPDATE_HEAD = 32


def _read_ota_max_image_size() -> int:
    """OTA_MAX_IMAGE_SIZE_MB from Kconfig, so this sender's ceiling cannot
    drift from the receiver's (`crates/core/ota/src/lib.rs::OTA_MAX_IMAGE_SIZE`,
    which reads the identical symbol via `azos_limits`).

    This used to hardcode `2 * 1024 * 1024` —
    `secure_boot.rs`'s OLD, separate `.bss`-buffer ceiling — while Kconfig's
    range was 1-64 MiB, default 8. That second ceiling is gone (OTA verification streams the hash instead of buffering a whole
    image), so `OTA_MAX_IMAGE_SIZE_MB` is now the ONLY size limit in the OTA
    path and this must track it, not the number that used to live beside it.

    Reads `$KCONFIG_CONFIG` if set (matches what a `make defconfig-<x>` or
    the CI gate expanded), else the workspace `.config`, else falls back to
    the Kconfig default (64 MiB) — never to the removed 2 MiB figure.
    """
    cfg_path = os.environ.get(
        "KCONFIG_CONFIG",
        os.path.join(azos_tools.ROOT, ".config"),
    )
    try:
        with open(cfg_path) as f:
            for line in f:
                if line.startswith("CONFIG_OTA_MAX_IMAGE_SIZE_MB="):
                    return int(line.strip().split("=", 1)[1]) * 1024 * 1024
    except (OSError, ValueError):
        pass
    return 64 * 1024 * 1024  # Kconfig default (crates/core/ota/Kconfig.ota: OTA_MAX_IMAGE_SIZE_MB default 64)


OTA_MAX_IMAGE_SIZE = _read_ota_max_image_size()

PLATFORMS = {
    "qemu":    0,
    "vf2":     1,
    "k1":      2,
}


def crc32(data: bytes) -> int:
    """IEEE 802.3 CRC-32 (same as zlib.crc32 but we compute manually for clarity)."""
    import zlib
    return zlib.crc32(data) & 0xFFFFFFFF


# Header flag SIGNED (pure.rs OTA_FLAG_SIGNED): the image is followed on the wire by its
# RSIG file, OTA_SIDECAR_LEN bytes (azos_crypto::sig::RSIG_FILE_MAX). The header's size and CRC
# are the image's alone. A build that requires a signature takes no stream without it.
OTA_FLAG_SIGNED = 0x02
OTA_SIDECAR_LEN = 48 + 64
# Header flag SET (pure.rs OTA_FLAG_SET), alone: the payload is a signed system set, not a kernel.
OTA_FLAG_SET = 0x08


def build_header(image_size: int, image_crc32: int, fw_version: int,
                 platform_id: int, flags: int = 0) -> bytes:
    """Build a 24-byte OTA header."""
    return struct.pack(
        "<4sIIIIBBH",
        OTA_MAGIC,
        OTA_HEADER_VERSION,
        image_size,
        image_crc32,
        fw_version,
        platform_id,
        flags,
        0,  # reserved
    )


def load_set(bundle: bytes):
    """-> (header, bundle, crc) of a signed system set. Its manifest's head names the version and the platform."""
    if bundle[:4] != UPDATE_MAGIC or len(bundle) < UPDATE_HEAD:
        print("ERROR: not a signed system set (tools/sign/sign_ota.py bundle)")
        sys.exit(1)
    version, platform = struct.unpack_from("<IB", bundle, 12)
    crc = crc32(bundle)
    return build_header(len(bundle), crc, version, platform, OTA_FLAG_SET), bundle, crc


def load_image(args):
    """-> (header, wire bytes after the header, crc) of one OTA image; exits on an
    image the receiver would refuse for its size. With `args.sig` (the image's
    KERN_x.SIG from tools/sign/sign_ota.py) the signature file follows the image."""
    version, platform, sig_path = args.version, args.platform, getattr(args, "sig", None)
    with open(args.kernel, "rb") as f:
        payload = f.read()
    if getattr(args, "set", False):
        return load_set(payload)
    if len(payload) > OTA_MAX_IMAGE_SIZE:
        print(f"ERROR: Kernel too large ({len(payload)} > {OTA_MAX_IMAGE_SIZE})")
        sys.exit(1)
    crc = crc32(payload)
    flags = 0
    wire = payload
    if sig_path:
        with open(sig_path, "rb") as f:
            sig = f.read()
        if len(sig) != OTA_SIDECAR_LEN or sig[:4] != b"RSIG":
            print(f"ERROR: {sig_path} is not a signature file of this device's algorithm "
                  f"({len(sig)} bytes, want {OTA_SIDECAR_LEN})")
            sys.exit(1)
        flags = OTA_FLAG_SIGNED
        wire = payload + sig
    header = build_header(len(payload), crc, version, PLATFORMS[platform], flags)
    assert len(header) == OTA_HEADER_SIZE
    return header, wire, crc


class TcpTransport:
    """The wire of a real rollout: one TCP transfer per robot and the plain-HTTP
    health probe. `--self-test` swaps it for an in-memory one, so the test needs
    no socket."""

    def send(self, host: str, port: int, header: bytes, payload: bytes, timeout_s: int = 120, connected=None):
        """One transfer: header, payload, then a half-close and a drain. Raises on
        a connect or send error; `connected()` runs once the connection is up.

        Half-close: signal end-of-stream to the kernel without dropping the
        connection. The kernel keeps draining its rx buffer until the OTA task
        reads everything; only then is it safe for us to close. Without SHUT_WR +
        a final read, the kernel hits FIN with data still in flight and reports
        INCOMPLETE."""
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout_s)
            sock.connect((host, port))
            if connected:
                connected()
            sock.sendall(header)
            sock.sendall(payload)
            try:
                sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            # Drain any final bytes the kernel might send back (it doesn't, but
            # this also blocks until the kernel closes its side gracefully).
            sock.settimeout(60)
            try:
                while sock.recv(4096):
                    pass
            except (OSError, socket.timeout):
                pass

    def healthy(self, ip: str, port: int, timeout: int = 5) -> bool:
        try:
            with urlopen(f"http://{ip}:{port}/healthz", timeout=timeout) as r:
                return r.status == 200
        except (URLError, OSError):
            return False


TCP = TcpTransport()


def send_one(args, transport=TCP):
    header, payload, image_crc = load_image(args)
    print(f"[OTA] Image:  {args.kernel}")
    print(f"[OTA] Size:   {len(payload)} bytes")
    print(f"[OTA] CRC-32: {image_crc:#010x}")
    version, platform = struct.unpack_from("<IB", header, 16)
    print(f"[OTA] FW ver: {version}")
    print(f"[OTA] Target: platform {platform}")
    print(f"[OTA] Connecting to {args.host}:{args.port}...")
    try:
        transport.send(args.host, args.port, header, payload,
                       connected=lambda: print("[OTA] Connected — sending header + payload..."))
        print(f"[OTA] Sent {OTA_HEADER_SIZE + len(payload)} bytes total")
        print("[OTA] Done. Run 'ota status' on the robot to verify.")
    except Exception as e:
        print(f"[OTA] ERROR: {e}")
        sys.exit(1)


# ── Fleet rollout (--inventory) ──────────────────────────────────────────────

def parse_inventory(path: str):
    """-> [(robot_id, ip, port, group)] from a `robot_id,ip,port,group` CSV."""
    with open(path, newline="") as f:
        return [(r["robot_id"], r["ip"], int(r["port"]), r.get("group") or "prod")
                for r in csv.DictReader(f)]


def deploy(args, transport=TCP) -> int:
    header, payload, crc = load_image(args)
    inventory = parse_inventory(args.inventory)
    if args.group:
        inventory = [r for r in inventory if r[3] == args.group]
    if not inventory:
        print("Empty inventory after filter — nothing to do.")
        return 0
    version, platform = struct.unpack_from("<IB", header, 16)
    print(f"Deploying {len(payload)} bytes (crc={crc:#010x}, "
          f"v{version}, platform {platform}) to {len(inventory)} robots")
    random.seed(args.seed)
    random.shuffle(inventory)
    canary, rest = inventory[:args.canary], inventory[args.canary:]
    stages = [("canary", canary)] + [(f"batch-{i // args.batch + 1}", rest[i:i + args.batch])
                                     for i in range(0, len(rest), args.batch)]

    def send(robot):
        try:
            transport.send(robot[1], robot[2], header, payload)
            return robot, True, "sent"
        except Exception as e:
            return robot, False, repr(e)

    sent_total = 0
    for stage, robots in stages:
        if not robots:
            continue
        print(f"\n=== Stage {stage}: {len(robots)} robots ===")
        results = []
        with ThreadPoolExecutor(max_workers=min(args.parallel, len(robots))) as ex:
            for fut in as_completed([ex.submit(send, r) for r in robots]):
                results.append(fut.result())
                r, ok, msg = results[-1]
                print(f"  {'✓' if ok else '✗'} {r[0]}@{r[1]}:{r[2]}: {msg}")
        failed = [r for r, ok, _ in results if not ok]
        if failed:
            print(f"!! {len(failed)} send failures — aborting deploy.")
            return 1
        sent_total += len(robots)
        print(f"Waiting {args.health_wait}s for health-check window…")
        time.sleep(args.health_wait)
        unhealthy = [r for r in robots if not transport.healthy(r[1], args.health_port)]
        if unhealthy:
            print(f"!! {len(unhealthy)} unhealthy after {stage}: " + ", ".join(r[0] for r in unhealthy))
            print("ABORT — fleet kept on previous slot via boot-loop rollback.")
            return 2
        print(f"  ✓ all {len(robots)} healthy")
    print(f"\n=== DEPLOY OK: {sent_total} robots updated ===")
    return 0


# ── --self-test: in-memory transport, no socket ──────────────────────────────

class LoopbackTransport:
    """Stands in for TcpTransport: every send is kept per (host, port) and the
    health answer of a robot is a status code the test sets."""

    def __init__(self, health=200):
        self.got = {}
        self.health = health

    def send(self, host, port, header, payload, timeout_s=120, connected=None):
        if connected:
            connected()
        self.got.setdefault((host, port), []).append(header + payload)

    def healthy(self, ip, port, timeout=5):
        return self.health == 200

    def sent(self):
        return [d for ds in self.got.values() for d in ds]


def self_test() -> int:
    fails = []

    def quiet(fn, *a):
        old, sys.stdout = sys.stdout, open(os.devnull, "w")
        try:
            return fn(*a)
        finally:
            sys.stdout.close()
            sys.stdout = old

    payload = bytes(range(256)) * 9
    want = build_header(len(payload), crc32(payload), 7, PLATFORMS["vf2"]) + payload
    if want[:4] != OTA_MAGIC or len(want) != OTA_HEADER_SIZE + len(payload):
        fails.append("header: wrong magic or size")
    if struct.unpack_from("<IIII", want, 4) != (OTA_HEADER_VERSION, len(payload), crc32(payload), 7):
        fails.append("header: version, size, crc or fw version out of place")
    with tempfile.TemporaryDirectory() as d:
        img = os.path.join(d, "k.bin")
        with open(img, "wb") as f:
            f.write(payload)
        ns = argparse.Namespace(kernel=img, version=7, platform="vf2", group="", canary=1, batch=1,
                                parallel=2, health_wait=0, seed=0, health_port=9100)

        # One robot: what arrives is the header and the image, byte for byte.
        tr = LoopbackTransport()
        quiet(send_one, argparse.Namespace(**vars(ns), host="127.0.0.1", port=1), tr)
        if tr.sent() != [want]:
            fails.append("single send: the receiver did not get header + image")

        # A signed image: the flag is set, the header's size and CRC stay the image's,
        # and the signature file follows the image.
        sig = os.path.join(d, "k.sig")
        with open(sig, "wb") as f:
            f.write(b"RSIG" + bytes(OTA_SIDECAR_LEN - 4))
        tr = LoopbackTransport()
        quiet(send_one, argparse.Namespace(**vars(ns), host="127.0.0.1", port=1, sig=sig), tr)
        want_signed = build_header(len(payload), crc32(payload), 7, PLATFORMS["vf2"], OTA_FLAG_SIGNED) + payload + b"RSIG" + bytes(OTA_SIDECAR_LEN - 4)
        if tr.sent() != [want_signed]:
            fails.append("signed send: the receiver did not get header (flag SIGNED) + image + signature")

        # A set, larger than any kernel may be: only the flag SET, version and platform from its head.
        bundle = struct.pack("<4sHHIIB3x", UPDATE_MAGIC, 1, 1, 5, 9, PLATFORMS["k1"]) + bytes(OTA_MAX_IMAGE_SIZE)
        new = os.path.join(d, "new.bundle")
        with open(new, "wb") as f:
            f.write(bundle)
        tr = LoopbackTransport()
        quiet(send_one, argparse.Namespace(**{**vars(ns), "kernel": new}, host="127.0.0.1", port=1, set=True), tr)
        if tr.sent() != [build_header(len(bundle), crc32(bundle), 9, PLATFORMS["k1"], OTA_FLAG_SET) + bundle]:
            fails.append("set: the receiver did not get header (flag SET) + bundle")
        try:
            quiet(send_one, argparse.Namespace(**vars(ns), host="127.0.0.1", port=1, set=True), LoopbackTransport())
            fails.append("set: a kernel was sent as a set")
        except SystemExit:
            pass

        inv = os.path.join(d, "fleet.csv")
        with open(inv, "w") as f:
            f.write("robot_id,ip,port,group\n" + "".join(f"r{i},10.0.0.{i},9000,prod\n" for i in range(3)))
        dargs = argparse.Namespace(**vars(ns), inventory=inv)

        # A fleet of three, healthy: canary then two batches, every robot served.
        tr = LoopbackTransport(200)
        rc = quiet(deploy, dargs, tr)
        if rc != 0 or sorted(tr.got) != [(f"10.0.0.{i}", 9000) for i in range(3)] or tr.sent() != [want] * 3:
            fails.append(f"fleet, healthy: rc {rc}, {len(tr.sent())} of 3 robots got the image")

        # CANARY: an unhealthy canary stops the rollout before the batches.
        tr = LoopbackTransport(503)
        rc = quiet(deploy, dargs, tr)
        if rc != 2 or len(tr.sent()) != 1:
            fails.append(f"fleet, sick canary: rc {rc} (want 2), {len(tr.sent())} robots sent (want 1)")
    if fails:
        print("ota_send self-test FAILED:\n  " + "\n  ".join(fails))
        return 1
    print("ota_send self-test ok")
    return 0


def main():
    if sys.argv[1:] == ["--self-test"]:
        sys.exit(self_test())
    parser = argparse.ArgumentParser(description="AzOS OTA firmware sender")
    parser.add_argument("kernel", help="Path to kernel binary (with --set or --delta-from: the new bundle)")
    parser.add_argument("--set", action="store_true", help="send a signed system set (tools/sign/sign_ota.py bundle), not a kernel")
    parser.add_argument("host", nargs="?", help="Robot IP address (not with --delta-from or --inventory)")
    parser.add_argument("--port", type=int, default=8080, help="TCP port (default: 8080)")
    parser.add_argument("--platform", default="qemu",
                        choices=PLATFORMS.keys(), help="Target platform")
    parser.add_argument("--version", type=int, default=1,
                        help="Firmware version number (default: 1)")
    parser.add_argument("--sig", metavar="KERN_x.SIG",
                        help="the image's signature file (tools/sign/sign_ota.py): sent after the image, "
                             "verified against it by the device and installed with it")
    parser.add_argument("--delta-from", metavar="RUNNING_BUNDLE",
                        help="send the new bundle as a patch against the bundle the device runs")
    parser.add_argument("--out", help="with --delta-from: where to write the patch")
    fleet = parser.add_argument_group("fleet rollout (--inventory)")
    fleet.add_argument("--inventory", metavar="CSV", help="robot_id,ip,port,group: send to every robot")
    fleet.add_argument("--group", default="", help="only the robots of this group column")
    fleet.add_argument("--canary", type=int, default=1)
    fleet.add_argument("--batch", type=int, default=5)
    fleet.add_argument("--parallel", type=int, default=5)
    fleet.add_argument("--health-port", type=int, default=9100)
    fleet.add_argument("--health-wait", type=int, default=30)
    fleet.add_argument("--seed", type=int, default=0)
    args = parser.parse_args()

    if args.set and (args.sig or args.delta_from):
        parser.error("a set carries its own signatures and goes whole: give no --sig and no --delta-from")
    if args.delta_from:
        if args.host or args.inventory or not args.out:
            parser.error("--delta-from writes a patch file: give --out and no robot-ip")
        with open(args.delta_from, "rb") as f:
            old = f.read()
        with open(args.kernel, "rb") as f:
            new = f.read()
        try:
            delta = ota_delta.make(old, new)
        except (ValueError, AssertionError) as e:
            print(f"[OTA] ERROR: {e}")
            sys.exit(1)
        with open(args.out, "wb") as f:
            f.write(delta)
        print(f"[OTA] Delta: {args.out} ({len(delta)} bytes for a {len(new)}-byte bundle, "
              f"{100 * len(delta) / len(new):.1f}%)")
        return
    if args.inventory:
        if args.host:
            parser.error("--inventory takes the robots from the CSV: give no robot-ip")
        sys.exit(deploy(args))
    if not args.host:
        parser.error("robot-ip is required")
    send_one(args)


if __name__ == "__main__":
    main()
