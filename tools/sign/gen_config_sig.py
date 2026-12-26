#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""gen_config_sig.py — W2-B5: sign CONFIG.INI (or any topology-format file)
with the shared topology/config key.

# Why this exists

CONFIG.INI lives on the USB-exposed FAT
volume and, unsigned, decides whether the kill switch is armed
(`estop_gpio_pin`),
whether an OTA listener spawns at boot (`ota_auto_recv_port`), whether the
board halts into a synthetic-bench loop instead of booting (`bench_boot`),
and which ELF `autorun=` hands the drivetrain to. `crates/core/topology/src/verify.rs`
already has real signature verification for `CAPS.TOML`/`SCHED.TOML` — one
signature over the file's exact bytes, checked against
`crates/core/topology`'s embedded `TRUSTED_PUBKEY` — but nothing signed CONFIG.INI
with that same mechanism until now. `crates/core/config/src/signed.rs`
(`cfg_load_verified`) is the kernel-side half: it never calls `cfg_load` on
untrusted bytes, only on bytes whose `.SIG` sidecar verified.

# The signature format — deliberately NOT `tools/sign/sign_ota.py`'s RSIG format

`sign_ota.py` writes an `RSIG` (magic + algorithm + signer id + payload size +
version + signature) because a firmware image's `.SIG` travels with no other
context. Topology's `.SIG` sidecars are `DSIG` files
(`crates/core/crypto/src/sig.rs`, `tools/sign/sigalg.py`): the magic "DSIG", the
algorithm id (u16 LE), the signature's length (u16 LE) and the signature, 72
bytes for Ed25519. The algorithm is Ed25519 (`SigAlg::CONFIGURED`); a
sidecar of another algorithm is refused by the device. Do not point
`tools/sign/corrupt_sig.py` at a file this script produced — its byte offsets are
for the OTA RSIG header.

# Key

Reuses `tools/keys/test_priv.bin` (default) — the same on-demand-generated
key pair `tools/sign/gen_test_key.py` produces for the secure-boot CI gate,
and the same one `crates/core/topology/build.rs` embeds as `TRUSTED_PUBKEY` by
default (its public half, `tools/keys/test_pub.bin`). Run
`tools/sign/gen_test_key.py` first if `test_priv.bin` does not exist yet.

Usage:
    python3 tools/sign/gen_config_sig.py <file> [--priv tools/keys/test_priv.bin] [--out <file>.SIG]
        [--kconfig <the image's .config>] [--topology caps|sched] [--allow-test]
    python3 tools/sign/gen_config_sig.py CONFIG.INI --config-sidecar --counter N \
        (--device-id <32 hex> | --image <disk image>) --out CONFIG.SIG

# CONFIG.SIG is the sidecar format 1.0

A bare signature over the file's bytes can be replayed: an older, validly
signed CONFIG.INI (one with an OTA listener port set, say) copied onto the same
device, or onto any device sharing the key, verifies. `--config-sidecar` binds the
signature to one device and to a counter the kernel never lets go backwards
(the device record in reserved tail sector 2, `tools/sign/device_provision.py`):

    0   4   magic "KCFG"
    4   1   version 1
    5   1   zero
    6   2   algorithm id (u16 LE)
    8  16   device id
    24  8   counter, u64 little-endian, >= 1
    32  n   signature (n = the algorithm's) over
            "AZOS-CFG-SIG-v02" || device id || counter (LE) || SHA-256(file)

The kernel refuses a bare CONFIG.SIG signature, a counter below the floor
it recorded, and a device id that is not its own. The policy sidecar
(POLICY.SIG) is a `DSIG` file, like CAPS.SIG: this flag is for
CONFIG.INI only. `--image` reads the device id from a provisioned image.

A CAPS.TOM or SCHED.TOM (by name, or `--topology`) larger than the image
built from `--kconfig` reads (`TOPOLOGY_CAPS_MAX_KB`, `TOPOLOGY_SCHED_MAX_KB`)
is not signed: that boot refuses it unread and falls back to its built-in
topology. Nor is a CAPS.TOM that boot would not read: with `--kconfig` the
loader's own parser, built for that image (tools/lint/check_neverallow.py,
`parse_pair`), reads it with the SCHED.TOM it binds (the one beside it, or
`--sched`) first, and a refusal names the row and the key. Without `--kconfig`
the limits are unknown: a warning says neither was checked.

A key of the CONFIG.INI that nothing reads (the list of
crates/core/config/src/known.rs) gets a warning with its line and the known key
closest to it, never its value, and the file is signed: the image it is for may
be newer than this tree.

The TEST key signs for an emulated board alone: with `--kconfig` naming a
.config that has no `CONFIG_BOARD_QEMU=y`, the bytes of tools/keys/test_priv.bin
are refused under any path. `--allow-test` is the development image of a real
board (`make vf2 BUILD_TYPE=DEV`), as in check_board_keys.py.

Signs <file>'s exact current bytes and writes the `DSIG` sidecar to
<file>.SIG (or --out). Exits 1 with a message on stderr if the private key
is missing or the wrong size — never silently signs with a placeholder.

# If the output ever lands on a FAT32 volume: mind 8.3

The default `<file>.SIG` naming is fine for a host-side build artifact, but
if the SIGNED file's own name already has a dot (`CONFIG.INI`, `CAPS.TOML`),
appending `.SIG` produces a name with TWO dots — not a valid FAT 8.3 short
name (one dot; base <=8 chars; extension <=3 chars). `crates/fs/src/fat32.rs`
has no VFAT/long-filename support, so `azos_fs::vfs_open` can only ever
find a file by its exact 8.3 short name; `mkfs.fat`/`mcopy` silently mangle
a two-dot name into an auto-generated short name instead (verified: writing
"CONFIG.INI.SIG" lands as "CONFIG~1.SIG" on disk, not the literal string).
For anything this script signs that will be `mcopy`'d onto a board/QEMU disk
image, always pass `--out` with a real 8.3 name that shares the signed
file's BASE name under a different extension — e.g. `--out CONFIG.SIG` for
`CONFIG.INI` (mirrors the existing `KERN_A.BIN`/`KERN_A.SIG` pair) — rather
than relying on the `<file>.SIG` default.
"""

import argparse
import hashlib
import os
import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import sigalg  # noqa: E402

DEVICE_ID_LEN = 16
CONFIG_SIG_MAGIC = b"KCFG"
CONFIG_SIG_DOMAIN = b"AZOS-CFG-SIG-v02"


TOPOLOGY_LIMITS = {"caps": "TOPOLOGY_CAPS_MAX_KB", "sched": "TOPOLOGY_SCHED_MAX_KB"}
TOPOLOGY_NAMES = {"CAPS.TOM": "caps", "SCHED.TOM": "sched"}


def kconfig_kb(cfg: Path, symbol: str):
    """`CONFIG_<symbol>` of the .config `cfg`, in bytes; None when the file
    does not name it."""
    for line in cfg.read_text().splitlines():
        if line.startswith(f"CONFIG_{symbol}="):
            return int(line.split("=", 1)[1]) * 1024
    return None


def boot_ini_max_bytes(kconfig=None) -> int:
    """Kconfig `BOOT_INI_MAX_KB`: the largest CONFIG.INI the kernel reads
    (`kernel/src/boot/config_auth.rs`, through `azos_limits`). A larger file
    is refused unread on the device, so signing one would only make a sidecar
    no boot can use. Read from `kconfig`, else `$KCONFIG_CONFIG`, else the
    workspace `.config`, else the Kconfig tree's own default for an expanded
    empty config (kconfiglib), so the number is never written down twice."""
    root = Path(azos_tools.ROOT).resolve()
    if kconfig is not None:
        limit = kconfig_kb(kconfig, "BOOT_INI_MAX_KB")
        if limit is None:
            raise ValueError(f"{kconfig} names no CONFIG_BOOT_INI_MAX_KB")
        return limit
    cfg = Path(os.environ.get("KCONFIG_CONFIG", root / ".config"))
    try:
        limit = kconfig_kb(cfg, "BOOT_INI_MAX_KB")
        if limit is not None:
            return limit
    except (OSError, ValueError):
        pass
    from kconfiglib import Kconfig
    here = os.getcwd()
    try:
        os.chdir(root)
        kconf = Kconfig("Kconfig", warn_to_stderr=False)
    finally:
        os.chdir(here)
    return int(kconf.syms["BOOT_INI_MAX_KB"].str_value) * 1024


def topology_size_refusal(path: Path, size: int, kind, kconfig):
    """Why `path` (`size` bytes) must not be signed for the image built from
    `kconfig`, or None. A topology file over its buffer is refused unread by
    that boot, which then runs the built-in topology instead: the limit is the
    image's own, never a .config that happens to lie in the tree. Without
    `kconfig` the size is not checked and a warning says so."""
    if kind is None:
        if kconfig is not None:
            return f"{path}: --kconfig given but the file is neither CAPS.TOM nor SCHED.TOM (say --topology caps|sched)"
        return None
    symbol = TOPOLOGY_LIMITS[kind]
    if kconfig is None:
        print(f"warning: {path}: size not checked, text not parsed: the image's limits ({symbol}) are unknown without --kconfig",
              file=sys.stderr)
        return None
    try:
        limit = kconfig_kb(kconfig, symbol)
    except (OSError, ValueError) as e:
        return f"{kconfig}: cannot read {symbol}: {e}"
    if limit is None:
        return f"{kconfig} names no CONFIG_{symbol}: the image's limit is unknown"
    if size > limit:
        return (f"{path} is {size} bytes; the image built from {kconfig} reads at most {limit} "
                f"(Kconfig {symbol}), refuses a larger file unread and boots its built-in topology")
    return None


def topology_parse_refusal(caps: Path, sched: Path, kconfig: Path):
    """Why the image built from `kconfig` would not read `caps` with `sched`, or None."""
    if not sched.is_file():
        return f"{caps}: no {sched} to read it with (name the SCHED.TOM it binds: --sched)"
    try:
        import check_neverallow
        code, out = check_neverallow.parse_pair(str(kconfig), str(caps), str(sched))
    except (OSError, RuntimeError, ValueError, ImportError) as e:
        return f"{caps}: the loader's parser could not be run for {kconfig}: {e}"
    if code != 0:
        return f"{caps}: the loader of the image built from {kconfig} refuses it: {out[-600:]}"
    return None


def test_key_refusal(priv: Path, kconfig):
    """Why the key at `priv` must not sign for the image built from `kconfig`, or None."""
    test = Path(azos_tools.ROOT) / "tools/keys/test_priv.bin"
    if kconfig is None or not test.is_file() or not priv.is_file() or priv.read_bytes() != test.read_bytes():
        return None
    emulated = "CONFIG_BOARD_QEMU=y" in kconfig.read_text().splitlines()
    if not emulated:
        return (f"{kconfig} is not a QEMU board's: the TEST key signs for an emulated board alone "
                "(name the machine's own key: TOPOLOGY_PRIVKEY_PATH in make, --priv here)")
    return None


# Longest key that is named or compared (`NAME_MAX` of known.rs).
KEY_NAME_MAX = 32


def known_config_keys():
    """`(protections, the other keys)`, read from the kernel's own lists so that there is one."""
    src = Path(azos_tools.ROOT) / "crates/core/config/src"
    block = re.search(r"const KEYS: \[&str; (\d+)\] = \[(.*?)\n\];", (src / "known.rs").read_text(encoding="utf-8"), re.S)
    keys = re.findall(r'^ *"(\w+)",$', block.group(2), re.M) if block else []
    protections = re.findall(r'Protection \{ key: "(\w+)"', (src / "lib.rs").read_text(encoding="utf-8"))
    if not keys or len(keys) != int(block.group(1)) or not protections:
        raise ValueError(f"{src}: the lists of keys do not read as expected")
    return [k.encode() for k in protections], [k.encode() for k in keys]


def key_edits(a: bytes, b: bytes) -> int:
    """Letters to add, drop or change to turn `a` into `b`, in either case of letter."""
    a, b = a.lower(), b.lower()
    row = list(range(len(a) + 1))
    for j, y in enumerate(b):
        diagonal, row[0] = row[0], j + 1
        for i, x in enumerate(a):
            changed = diagonal + (x != y)
            diagonal = row[i + 1]
            row[i + 1] = min(changed, diagonal + 1, row[i] + 1)
    return row[-1]


def unknown_config_keys(payload: bytes, protections, keys):
    """What `cfg_unknown_keys` tells of the file: `(line, name or None, closest or None)` of each key nothing reads."""
    found = []
    for number, line in enumerate(payload.removeprefix(b"\xef\xbb\xbf").split(b"\n"), 1):
        line = line.lstrip(b"\r \t")
        named, equals, _ = line.partition(b"=")
        named = named.rstrip(b" \t")
        # A protection with something odd after its name is refused as one, not a stranger.
        if line.startswith(b"#") or re.match(rb"[0-9A-Za-z_]*", named).group() in protections:
            continue
        if not equals or not named or named in keys:
            continue
        name = named.decode() if re.fullmatch(rb"[a-z0-9_]{1,%d}" % KEY_NAME_MAX, named) else None
        closest = None
        if len(named) <= KEY_NAME_MAX:
            edits, nearest = min(((key_edits(named, k), k) for k in protections + keys), key=lambda e: e[0])
            if edits <= len(named) // 3 + 1:
                closest = nearest.decode()
        found.append((number, name, closest))
    return found


def warn_unknown_config_keys(path: Path, payload: bytes):
    try:
        lists = known_config_keys()
    except (OSError, ValueError) as e:
        print(f"warning: {path}: keys not checked: {e}", file=sys.stderr)
        return
    for number, name, closest in unknown_config_keys(payload, *lists):
        shown = name or "(not shown: not letters, digits and _ in lower case)"
        hint = f"; the closest one is {closest}" if closest else ""
        print(f"warning: {path}: line {number}: nothing reads the key {shown}{hint}", file=sys.stderr)


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("file", type=Path, help="File to sign (e.g. CONFIG.INI)")
    p.add_argument(
        "--priv",
        type=Path,
        default=Path(azos_tools.ROOT) / "tools/keys/test_priv.bin",
        help="private key of the configured algorithm (Ed25519: a raw 32-byte seed). "
             "Default: tools/keys/test_priv.bin",
    )
    p.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Output .SIG path. Default: <file>.SIG",
    )
    p.add_argument("--config-sidecar", action="store_true",
                   help="write a CONFIG.SIG sidecar (device id + counter)")
    p.add_argument("--counter", type=int, default=None, help="sidecar: counter (>= 1)")
    p.add_argument("--device-id", default=None, help="sidecar: device id, 32 hex digits")
    p.add_argument("--image", type=Path, default=None,
                   help="sidecar: read the device id from this provisioned disk image")
    p.add_argument("--kconfig", type=Path, default=None,
                   help="the .config of the image the file is for: its size limits and its board are checked")
    p.add_argument("--allow-test", action="store_true",
                   help="the development image of a real board: the TEST key may sign it")
    p.add_argument("--topology", choices=sorted(TOPOLOGY_LIMITS), default=None,
                   help="the file is a CAPS.TOM or SCHED.TOM whatever its name")
    p.add_argument("--sched", type=Path, default=None,
                   help="the SCHED.TOM a CAPS.TOM binds. Default: SCHED.TOM beside it")
    args = p.parse_args()

    if not args.file.is_file():
        print(f"error: {args.file} is not a file", file=sys.stderr)
        return 1
    if args.kconfig is not None and not args.kconfig.is_file():
        print(f"error: --kconfig {args.kconfig} is not a file", file=sys.stderr)
        return 1
    if args.config_sidecar and args.topology is not None:
        print("error: --config-sidecar signs a CONFIG.INI, not a topology file", file=sys.stderr)
        return 1

    payload = args.file.read_bytes()
    kind = None if args.config_sidecar else args.topology or TOPOLOGY_NAMES.get(args.file.name.upper())
    if not args.config_sidecar:
        why = topology_size_refusal(args.file, len(payload), kind, args.kconfig)
        if why is not None:
            print(f"error: {why}", file=sys.stderr)
            return 1

    why = None if args.allow_test else test_key_refusal(args.priv, args.kconfig)
    if why is not None:
        print(f"error: {why}", file=sys.stderr)
        return 1
    if kind == "caps" and args.kconfig is not None:
        why = topology_parse_refusal(args.file, args.sched or args.file.with_name("SCHED.TOM"), args.kconfig)
        if why is not None:
            print(f"error: {why}", file=sys.stderr)
            return 1
    priv = sigalg.signer(args.priv)

    if args.config_sidecar:
        try:
            limit = boot_ini_max_bytes(args.kconfig)
        except (OSError, ValueError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        if len(payload) > limit:
            print(f"error: {args.file} is {len(payload)} bytes; the boot reads at most {limit} "
                  "(Kconfig BOOT_INI_MAX_KB) and refuses a larger CONFIG.INI unread", file=sys.stderr)
            return 1
        if args.counter is None or args.counter < 1 or args.counter >= 1 << 64:
            print("error: --config-sidecar needs --counter N with 1 <= N < 2^64", file=sys.stderr)
            return 1
        if (args.device_id is None) == (args.image is None):
            print("error: --config-sidecar needs exactly one of --device-id, --image", file=sys.stderr)
            return 1
        if args.image is not None:
            import device_provision
            rec = device_provision.read_record(str(args.image))
            if rec is None:
                print(f"error: {args.image} carries no device record "
                      "(tools/sign/device_provision.py first)", file=sys.stderr)
                return 1
            device_id = rec[0]
        else:
            try:
                device_id = bytes.fromhex(args.device_id)
            except ValueError:
                device_id = b""
        if len(device_id) != DEVICE_ID_LEN:
            print(f"error: the device id must be {DEVICE_ID_LEN} bytes", file=sys.stderr)
            return 1
        warn_unknown_config_keys(args.file, payload)
        counter = struct.pack("<Q", args.counter)
        message = CONFIG_SIG_DOMAIN + device_id + counter + hashlib.sha256(payload).digest()
        signature = priv.sign(message)
        alg_id, _, sig_len = sigalg.info(priv.alg)
        assert len(signature) == sig_len
        sidecar = CONFIG_SIG_MAGIC + bytes([1, 0]) + struct.pack("<H", alg_id) + device_id + counter + signature
        assert len(sidecar) == 32 + sig_len
        out_path = args.out or args.file.with_name(args.file.name + ".SIG")
        out_path.write_bytes(sidecar)
        print(
            f"[SIGN] {args.file} ({len(payload)} bytes) -> {out_path} "
            f"(CONFIG.SIG sidecar, device {device_id.hex()}, counter {args.counter}, key {args.priv})"
        )
        return 0

    sidecar = sigalg.dsig(priv, priv.sign(payload))

    out_path = args.out or args.file.with_name(args.file.name + ".SIG")
    out_path.write_bytes(sidecar)

    print(
        f"[SIGN] {args.file} ({len(payload)} bytes) -> {out_path} "
        f"(DSIG, {len(sidecar)} bytes, {priv.alg}, key {args.priv})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
