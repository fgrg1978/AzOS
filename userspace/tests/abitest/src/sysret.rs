// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What x86_64's `sysret` leaves in the two registers a call clobbers (`tests/host/libsys-tests`, `verdict_tests`).

/// Bytes of the `syscall` instruction, the first of a vDSO entry.
const SYSCALL_BYTES: u64 = 2;
/// RFLAGS of ring 3 outside a debugger: bit 1 reads as one, IF is set.
const RFLAGS_RING3: u64 = 1 << 1 | 1 << 9;
/// The RFLAGS bits a program sets by what it computes: CF, PF, AF, ZF, SF, DF, OF, AC, ID.
const RFLAGS_PROGRAM: u64 = 1 | 1 << 2 | 1 << 4 | 1 << 6 | 1 << 7 | 1 << 10 | 1 << 11 | 1 << 18 | 1 << 21;

/// Whether `rcx` and `r11` after a call through the vDSO entry at `entry` are the address after the `syscall` and ring
/// 3's flags. Any other value is one the kernel left.
pub fn sysret_pair(rcx: u64, r11: u64, entry: u64) -> bool {
    rcx == entry.wrapping_add(SYSCALL_BYTES) && r11 & !RFLAGS_PROGRAM == RFLAGS_RING3
}
