#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# The seclog format test's vectors, computed apart from the crate with hashlib
# (genesis, fold, seal data, extend), from the formulas of chain.rs. With
# version 6 it reproduces the old vectors byte for byte; with 1 it gives v1's.
import hashlib, sys
H=lambda *p: hashlib.sha256(b''.join(p)).hexdigest()
ver=int(sys.argv[1]) if len(sys.argv)>1 else 1
canon=bytes([ver])+bytes.fromhex("0400000000000000e80300000000000000010002013c000807060504030201443322113b010101010000000000000002000000000000000300000000000000efcdab0000000000070000005500000009000300")
ba=b'\xdd'*32; nonce=(0x99).to_bytes(8,'little')
g=H(b"azos/seclog/v%d"%ver, ba, nonce)
head=H(b'\x01', bytes.fromhex(g), canon)
data=H(b'\x02', ba, nonce, (1).to_bytes(4,'little'), (8).to_bytes(8,'little'), (5).to_bytes(8,'little'), bytes(8), bytes(8), bytes(32), bytes.fromhex(head))
print("canon", canon.hex()); print("genesis", g); print("fold", head); print("seal_data", data); print("extend", H(ba, bytes.fromhex(data)))
