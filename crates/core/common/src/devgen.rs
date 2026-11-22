// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Generation of a device a capability names.
//!
//! A capability to a device the kernel hosts (a wheel) is an endpoint
//! capability whose badge names the device. The endpoint's own generation says
//! the interface is still the one that was granted. It says nothing about the
//! device behind the badge, so initialising a wheel again would leave every
//! old capability pointed at the new wiring.
//!
//! This table is that other half. A device is `(key, badge)`: the host key of
//! its interface (`azos_devif::key`) and the badge that names it. The
//! generation starts at 0, the same value an entry that was never bumped reads
//! as, and whoever re-initialises or rebinds the device calls [`bump`]. The
//! kernel stamps the current generation into `azos_caps::cap::CapExt::gen` on
//! every device capability it grants. Copies and derives keep the stamp.
//! `azos_syscall::khost::admit` refuses a call whose stamp is not current
//! (`ECAPSTALE`, with a decision record), except the ops that can be a stop.
//!
//! Only the interfaces [`tracked`] names have a generation, and the wheel's
//! `motor_init` is the one producer that bumps. GPIO and PWM rebinding are
//! not hooked up. A capability the topology granted cannot be granted again,
//! and what a hot-plugged expander's old capabilities should do is undecided.
//!
//! The generation is 16 bits and skips 0 on wrap, so a capability from 65,535
//! re-initialisations ago of the same device would match again. A domain key
//! has the same bound. The table holds [`SLOTS`] devices that were ever
//! bumped. A full table makes [`bump`] return `None`. The caller then refuses
//! the re-initialisation. Accepting it would leave the old capabilities valid.
#![cfg(target_has_atomic = "64")]

use core::sync::atomic::{AtomicU64, Ordering};

/// The host key of the Motor interface (`azos_devif::key::MOTOR`).
pub const KEY_MOTOR: u16 = 11;

/// Is `key` an interface whose devices have a generation? A call through any
/// other key never looks at the table.
#[inline(always)]
pub const fn tracked(key: u16) -> bool {
    key == KEY_MOTOR
}

/// Devices the table can hold.
pub const SLOTS: usize = 64;

/// An entry: key 48..64, badge 16..48, generation 0..16. 0 is empty (no host
/// key is 0).
static TABLE: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];

#[inline]
const fn start(key: u16, badge: u32) -> usize {
    ((key as u32).wrapping_mul(0x9E37) ^ badge.wrapping_mul(0x85EB_CA6B)) as usize % SLOTS
}

#[inline]
const fn tag(key: u16, badge: u32) -> u64 {
    (key as u64) << 48 | (badge as u64) << 16
}

/// Generation currently stamped for `(key, badge)`, or 0 if [`bump`] has never
/// seen it. An empty slot ends the probe, so a missing device is one load.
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

/// Advance the generation of `(key, badge)`. Capabilities stamped earlier are
/// stale. The new generation, or `None` when the table is full, in which case
/// the caller refuses the re-initialisation.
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
