// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The vDSO base is one per process, so the test that moves it has a process of its own.

use azos_abi::ushell::{layout_startup, STARTUP_BLOCK_SIZE};
use azos_abi::vdso::{adopt_base, syscall_entry, user_base, VDSO_CODE_OFFSET, VDSO_SYSCALL_STRIDE, VDSO_USER_BASE};

/// A program finds the vDSO where its startup block says: the data page and every
/// system-call entry follow the block's base. With no block, or bytes that are none,
/// the base stays the default.
#[test]
fn calls_follow_the_startup_block() {
    const MOVED: usize = 0x3f_4020_0000;
    assert_eq!(user_base(), VDSO_USER_BASE, "before the entry");
    adopt_base(&[]);
    adopt_base(&[0xA5; STARTUP_BLOCK_SIZE]);
    assert_eq!(user_base(), VDSO_USER_BASE, "neither is a block");

    let mut block = [0u8; STARTUP_BLOCK_SIZE];
    layout_startup(&mut block, 0x1000, b"", 0, b"", 0, &[], MOVED as u64, 32).expect("a block with no tail");
    let mut other_magic = block;
    other_magic[8] ^= 1;
    adopt_base(&other_magic);
    assert_eq!(user_base(), VDSO_USER_BASE, "another magic");
    adopt_base(&block);
    assert_eq!(user_base(), MOVED);
    for nr in [0u64, 3, 63] {
        assert_eq!(syscall_entry(nr), MOVED + VDSO_CODE_OFFSET + nr as usize * VDSO_SYSCALL_STRIDE, "nr {nr}");
    }
}
