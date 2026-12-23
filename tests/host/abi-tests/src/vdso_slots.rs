// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where a moved vDSO may sit (`azos_abi::vdso::VdsoSlots`) and the trap check against a moved base.

use azos_abi::vdso::{
    is_syscall_entry_trap, is_vdso_base, syscall_entry_at, window_slot_base, window_slots_of, VdsoSlots,
    VDSO_CODE_OFFSET, VDSO_USER_BASE, VDSO_WINDOW_BASE, VDSO_WINDOW_SLOTS,
};

const SLOT: usize = 1 << 21;
const ISAS: [(&str, u64); 3] = [("riscv64", 0), ("aarch64", 4), ("x86_64", 2)];

/// Two spawns with different draws get different slots, and both are bases
/// the kernel accepts; the code page stays in the slot.
///
/// **Canary** `vdso-fixed-canary`: every draw takes the fixed slot.
#[test]
fn processes_get_different_vdso_bases() {
    let s = VdsoSlots::new();
    let a = s.pick(0x1111_0000_0000_0000).expect("a slot");
    let b = s.pick(0xEEEE_0000_0000_0000).expect("a slot");
    assert_ne!(window_slot_base(a), window_slot_base(b));
    for i in [a, b] {
        let base = window_slot_base(i);
        assert!(is_vdso_base(base));
        assert_eq!((base + VDSO_CODE_OFFSET) >> 21, base >> 21);
    }
}

/// The draw covers the whole free set: the lowest and the highest word reach
/// the first and the last free slot, and a slot a device took is never drawn.
#[test]
fn draw_skips_taken_slots() {
    let mut s = VdsoSlots::new();
    assert_eq!(s.pick(0), Some(0));
    assert_eq!(s.pick(u64::MAX), Some(VDSO_WINDOW_SLOTS - 1));
    assert!(s.claim_device(window_slot_base(0) + 0x1000, 0x1000));
    s.refuse(VDSO_WINDOW_SLOTS - 1);
    assert_eq!(s.pick(0), Some(1));
    assert_eq!(s.pick(u64::MAX), Some(VDSO_WINDOW_SLOTS - 2));
    for w in (0..64u64).map(|k| k.wrapping_mul(0x9E37_79B9_7F4A_7C15)) {
        let i = s.pick(w).expect("a slot");
        assert!(i != 0 && i != VDSO_WINDOW_SLOTS - 1, "drew a taken slot {i}");
    }
    s.taken = u128::MAX;
    assert_eq!(s.pick(7), None);
}

/// Once a vDSO sits in a slot, a device window touching it is refused and
/// nothing is taken; a window elsewhere still maps.
///
/// **Canary** `vdso-slot-claim-canary`: the device window is taken over the vDSO.
#[test]
fn used_slot_refuses_device() {
    let mut s = VdsoSlots::new();
    s.place(5);
    let before = s;
    assert!(!s.claim_device(window_slot_base(4) + SLOT - 0x1000, 0x2000), "a window straddling into slot 5");
    assert_eq!(s, before);
    assert!(s.claim_device(window_slot_base(6), 0x1000));
    assert_eq!(s.taken, 1 << 6);
}

/// The slots a range touches, at 2 MiB granularity, clipped to the window;
/// an empty or wrapping range touches all of them.
#[test]
fn window_slots_of_a_range() {
    assert_eq!(window_slots_of(VDSO_WINDOW_BASE - 0x1000, 0x1000), 0);
    assert_eq!(window_slots_of(VDSO_WINDOW_BASE - 0x1000, 0x2000), 1);
    assert_eq!(window_slots_of(VDSO_WINDOW_BASE + SLOT - 1, 2), 0b11);
    assert_eq!(window_slots_of(VDSO_USER_BASE, 0x1000), 1 << (VDSO_WINDOW_SLOTS - 1));
    assert_eq!(window_slots_of(VDSO_USER_BASE + SLOT, 0x1000), 0);
    assert_eq!(window_slots_of(0, usize::MAX), u128::MAX);
    assert_eq!(window_slots_of(0x1234, 0), u128::MAX);
    assert_eq!(window_slots_of(usize::MAX, 2), u128::MAX);
}

/// Only the fixed base and a window slot's base are vDSO bases.
#[test]
fn vdso_bases_are_slot_starts() {
    assert!(is_vdso_base(VDSO_USER_BASE));
    assert!(is_vdso_base(VDSO_WINDOW_BASE));
    assert!(!is_vdso_base(VDSO_WINDOW_BASE + 0x1000));
    assert!(!is_vdso_base(VDSO_WINDOW_BASE - SLOT));
    assert!(!is_vdso_base(VDSO_USER_BASE + SLOT));
    assert_eq!(window_slot_base(VDSO_WINDOW_SLOTS), VDSO_USER_BASE);
}

/// A process whose vDSO moved traps from its own entries only.
///
/// **Mutation.** Compare against `VDSO_CODE_VA` instead of the base: its own entry fails.
#[test]
fn moved_vdso_binds_the_trap() {
    let moved = window_slot_base(3) as u64;
    let fixed = VDSO_USER_BASE as u64;
    for (isa, t) in ISAS {
        let at = |base: u64, nr: u64| syscall_entry_at(base as usize, nr) as u64 + t;
        assert!(is_syscall_entry_trap(moved, at(moved, 5), 5, t), "{isa}: its own entry");
        assert!(!is_syscall_entry_trap(moved, at(fixed, 5), 5, t), "{isa}: the fixed entry");
        assert!(!is_syscall_entry_trap(fixed, at(moved, 5), 5, t), "{isa}: another process's entry");
    }
}
