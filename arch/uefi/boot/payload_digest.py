#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""payload_digest.py <Image>: writes <Image>.sha256, the 32 bytes the UEFI application hands the kernel in
/chosen/azos,image-sha256 so that it finds the slot that holds the same image."""
import hashlib
import sys
from pathlib import Path

if len(sys.argv) != 2:
    sys.exit(__doc__)
Path(f"{sys.argv[1]}.sha256").write_bytes(hashlib.sha256(Path(sys.argv[1]).read_bytes()).digest())
