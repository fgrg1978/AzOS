// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A block entry in a registered buffer.

use azos_abi::io_ring::{sqe_fields, SqEntry, FIXED_BLOCK_SECTORS, OP_BLOCK_READ, OP_BLOCK_WRITE, SQE_F_FIXED, SQE_REG};

/// **Canary.** Read a fixed block entry's sector as a data-buffer one: the slot becomes bits 16..32 of the sector.
#[test]
fn a_fixed_block_entry_gives_reg_to_the_slot() {
    let e = SqEntry { flags: SQE_F_FIXED, addr: 0x2222, reg: 3, param3: 0xCAFE_0007, ..SqEntry::default() };
    assert_eq!(e.block_sector(), 0xCAFE_0007_2222);
    let top = SqEntry { flags: SQE_F_FIXED, addr: 0xFFFF, reg: 0, param3: u32::MAX, ..SqEntry::default() };
    assert_eq!(top.block_sector(), FIXED_BLOCK_SECTORS - 1);
    for op in [OP_BLOCK_READ, OP_BLOCK_WRITE] {
        assert_eq!(sqe_fields(op, true), sqe_fields(op, false), "{op}");
        assert_ne!(sqe_fields(op, true) & SQE_REG, 0, "{op}");
    }
}
