#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""F18 — Generate an Ed25519 key pair for development use.

Writes:
  tools/keys/dev_priv.bin   (32 bytes raw seed — KEEP SECRET)
  tools/keys/dev_pub.bin    (32 bytes raw public key)

Requires the `cryptography` Python package. Install with:
    pip install --require-hashes -r tools/build/requirements-build.txt
"""

import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
except ImportError:
    print("error: install the 'cryptography' package: pip install --require-hashes -r tools/build/requirements-build.txt", file=sys.stderr)
    sys.exit(1)

KEY_DIR = Path(azos_tools.ROOT) / "tools/keys"
PRIV_PATH = KEY_DIR / "dev_priv.bin"
PUB_PATH = KEY_DIR / "dev_pub.bin"

KEY_DIR.mkdir(exist_ok=True, parents=True)

if PRIV_PATH.exists():
    print(f"[DEVKEY] private: {PRIV_PATH} (kept)")
    sys.exit(0)

priv = Ed25519PrivateKey.generate()
priv_raw = priv.private_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PrivateFormat.Raw,
    encryption_algorithm=serialization.NoEncryption(),
)
pub = priv.public_key()
pub_raw = pub.public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw,
)

PRIV_PATH.write_bytes(priv_raw)
os.chmod(PRIV_PATH, 0o600)
PUB_PATH.write_bytes(pub_raw)

print(f"✓ private: {PRIV_PATH} (mode 0600)")
print(f"✓ public : {PUB_PATH}")
print("\nTo build a kernel that takes updates signed with it: PROD_PUBKEY_PATH=tools/keys/dev_pub.bin make build")
