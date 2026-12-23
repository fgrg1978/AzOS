#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Generate the Ed25519 **TEST** key pair used by the secure-boot CI gate.

Writes:
  tools/keys/test_priv.bin   (32-byte raw seed — gitignored, NEVER committed)
  tools/keys/test_pub.bin    (32-byte raw public key — also gitignored)
  tools/keys/test_root_priv.bin, test_root_pub.bin   (the test root key of the key set)
  tools/keys/test_module_priv.bin, test_module_pub.bin   (the test module key: native .az modules)

# Why this exists at all, and why it generates instead of shipping a key

`crates/core/ota/build.rs` embeds `tools/keys/prod_pub.bin` into the kernel if that
file exists, and silently falls back to an all-zero key if it does not. A zero
key makes `secure_boot_verify_slot_detailed()` return `NoTrustedKey` on its
very first line — before `read_sig_file`, before `Rsig::parse`, before
the signature check. The CI gate that asserted "enforced secure boot refuses to boot"
was therefore passing without the Ed25519 code ever running, and passing for a
*different reason* depending on whether the developer happened to have a
production key sitting in `tools/keys/`. Machine-dependent green is worse than
red: it cannot be reproduced, so it cannot be debugged.

The gate now pins `PROD_PUBKEY_PATH` at this test key, so the outcome is the
same on a fresh clone as on a machine with a real production key installed.

# Why the key pair is generated, not committed

Committing the public half is safe in itself (that is what the note in
`tools/keys/.gitignore` means), but committing *both* halves of a working test
pair is not: any kernel accidentally built against a committed `test_pub.bin`
would trust firmware signed with the matching well-known private key, and the
whole point of secure boot is that no such key exists. Generating a random pair
on demand keeps the secret genuinely secret while still being reproducible in
the only sense that matters for CI — every clone gets a pair whose public half
is embedded in the kernel and whose private half signs the fixture, so every
clone reaches the same verdict.

This script deliberately does NOT touch `prod_pub.bin`: writing there would
silently change the key embedded in every other build on the machine.

# Self-healing

`tools/sign/gen_dev_key.py` refuses to overwrite an existing private key, which is
right for a key a human might care about. This one is different: it keeps an
existing `test_priv.bin` (so the kernel does not need rebuilding on every CI
run) but ALWAYS re-derives `test_pub.bin` from it. A stale or hand-deleted
public half would otherwise surface as `PubkeyMismatch` at boot with no
indication of where the mismatch came from.

Requires the `cryptography` Python package: pip install --require-hashes -r tools/build/requirements-build.txt
"""

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
except ImportError:
    print("error: install the 'cryptography' package: pip install --require-hashes -r tools/build/requirements-build.txt",
          file=sys.stderr)
    sys.exit(1)

SEED_LEN = 32

KEY_DIR = Path(azos_tools.ROOT) / "tools/keys"


def make(stem: str, tag: str, key_dir: Path = KEY_DIR) -> None:
    """Reuse an intact seed (rewriting it would change the embedded public key and
    rebuild the ota crate and the kernel on every run); always re-derive the public half."""
    key_dir.mkdir(exist_ok=True, parents=True)
    priv_path = key_dir / f"{stem}_priv.bin"
    pub_path = key_dir / f"{stem}_pub.bin"
    if priv_path.exists() and priv_path.stat().st_size == SEED_LEN:
        priv = Ed25519PrivateKey.from_private_bytes(priv_path.read_bytes())
        reused = True
    else:
        priv = Ed25519PrivateKey.generate()
        priv_path.write_bytes(priv.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        ))
        os.chmod(priv_path, 0o600)
        reused = False
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    if not (pub_path.exists() and pub_path.read_bytes() == pub_raw):
        pub_path.write_bytes(pub_raw)
    print(f"[{tag}] private: {priv_path} ({'reused' if reused else 'generated'}, mode 0600)")
    print(f"[{tag}] public : {pub_path} ({pub_raw[:4].hex()}...)")


def main() -> None:
    ap = argparse.ArgumentParser(description="Generate the TEST key pairs (tools/keys/test_*, test_root_*).")
    ap.add_argument("--dir", type=Path, help="write one extra pair, <stem>_priv.bin and <stem>_pub.bin, here instead")
    ap.add_argument("--stem", default="extra", help="the extra pair's file stem (with --dir)")
    args = ap.parse_args()
    if args.dir is not None:
        make(args.stem, "TESTKEY", args.dir)
        return
    make("test", "TESTKEY")
    # The TEST root key of the update key set (Kconfig KEY_ROTATION): the one a test or
    # development build embeds (ROOT_PUBKEY_PATH=tools/keys/test_root_pub.bin) and
    # tools/sign/keyset_record.py signs records with. Separate from the update key above.
    # A production root is never made here: its public half goes to tools/keys/root_pub.bin
    # (or ROOT_PUBKEY_PATH) and its private half stays with the fleet's owner, offline.
    make("test_root", "TESTROOT")
    # The TEST module key: it signs native driver modules (tools/build/az_module.py) and a QEMU
    # kernel embeds its public half (azos_ota feature dev-module-key). A key of its own, so a
    # module signed with the topology or the update key is refused.
    make("test_module", "TESTMOD")


if __name__ == "__main__":
    main()
