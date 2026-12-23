// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A 64-bit value on a 32-bit ISA: two consecutive registers, low half first.

use azos_abi::invoke::{join_words, split_words};
use azos_abi::syscall_nr::{sleep_args, sleep_words, unused_args_zero, SLEEP_RELATIVE, SYS_SLEEP_UNTIL};

/// Canary `pair-high-first-canary`: the high half goes first.
#[test]
fn pair_is_low_half_first() {
    assert_eq!(split_words(0x1_2345_6789, 32), (0x2345_6789, 1));
    for v in [0u64, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFFF, 0x1_0000_0000, u64::MAX] {
        let (lo, hi) = split_words(v, 32);
        assert!(lo <= u32::MAX as u64 && hi <= u32::MAX as u64);
        assert_eq!(join_words(lo, hi, 32), v);
        assert_eq!((split_words(v, 64), join_words(v, 0, 64)), ((v, 0), v), "one register has room");
    }
}

/// A deadline past 4.29 s crosses whole, and the flags sit after it.
#[test]
fn sleep_carries_a_long_deadline() {
    let ns = 10_000_000_000;
    for (bits, regs) in [(32, [0x540B_E400, 2, SLEEP_RELATIVE]), (64, [ns, SLEEP_RELATIVE, 0])] {
        let a = sleep_args(ns, SLEEP_RELATIVE, bits);
        assert_eq!(a, regs, "{bits} bits");
        let a = [a[0], a[1], a[2], 0, 0, 0];
        assert!(unused_args_zero(SYS_SLEEP_UNTIL, &a, bits));
        assert_eq!(sleep_words(&a, bits), (ns, SLEEP_RELATIVE));
    }
}
