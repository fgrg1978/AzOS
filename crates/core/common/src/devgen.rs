// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A device generation, separate from the endpoint's. 16 bits, and 0 is skipped on wrap so an empty slot stays distinguishable.
//! A full table makes [`bump`] return `None`. Accepting the re-init would leave the old capabilities valid.
#![cfg(target_has_atomic = "64")]

use core::sync::atomic::{AtomicU64, Ordering};

/// The host key of the Motor interface (`azos_devif::key::MOTOR`).
pub const KEY_MOTOR: u16 = 11;

/// The host key of the Block interface (`azos_devif::key::BLOCK`): a disk taken out ends the capabilities of its partitions.
pub const KEY_BLOCK: u16 = 14;

/// Any other key never looks at the table.
#[inline(always)]
pub const fn tracked(key: u16) -> bool {
    key == KEY_MOTOR || key == KEY_BLOCK
}

pub const SLOTS: usize = 64;

/// key 48..64, badge 16..48, generation 0..16. 0 is empty.
static TABLE: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];

#[inline]
const fn start(key: u16, badge: u32) -> usize {
    ((key as u32).wrapping_mul(0x9E37) ^ badge.wrapping_mul(0x85EB_CA6B)) as usize % SLOTS
}

#[inline]
const fn tag(key: u16, badge: u32) -> u64 {
    (key as u64) << 48 | (badge as u64) << 16
}

/// 0 if [`bump`] has never seen it. An empty slot ends the probe.
#[inline]
pub fn current(key: u16, badge: u32) -> u16 {
    let want = tag(key, badge);
    let mut i = start(key, badge);
    for _ in 0..SLOTS {
        let e = TABLE[i].load(Ordering::Acquire);
        if e == 0 {
            return 0;
        }
        if e & !0xffff == want {
            return e as u16;
        }
        i = (i + 1) % SLOTS;
    }
    0
}

pub fn bump(key: u16, badge: u32) -> Option<u16> {
    debug_assert!(key != 0);
    let want = tag(key, badge);
    let mut i = start(key, badge);
    for _ in 0..SLOTS {
        let e = TABLE[i].load(Ordering::Acquire);
        if e == 0 {
            match TABLE[i].compare_exchange(0, want | 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(1),
                Err(_) => continue,
            }
        }
        if e & !0xffff == want {
            // Canary `devgen-wrap-zero-canary`: the generation wraps to 0.
            let next = match (e as u16).wrapping_add(1) { 0 if !cfg!(feature = "devgen-wrap-zero-canary") => 1, g => g };
            match TABLE[i].compare_exchange(e, want | next as u64, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(next),
                Err(_) => continue,
            }
        }
        i = (i + 1) % SLOTS;
    }
    None
}
