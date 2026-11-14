// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The generation of a device a capability names.
//!
//! A capability to a device the kernel hosts (a wheel) is an endpoint
//! capability whose badge names the device. The endpoint's own generation says
//! the interface is still the one that was granted; it says nothing of the
//! device behind the badge. A wheel that is initialised again would leave every
//! old capability pointing at the new wiring.
//!
//! This table is that missing half. A device is `(key, badge)`: the host key of
//! its interface (`azos_devif::key`) and the badge that names it. Its
//! generation starts at 0, which is what an entry that was never bumped reads
//! as, and is bumped (`bump`) by whoever re-initialises or rebinds the device.
//! The kernel stamps the current generation into the extension word of every
//! device capability it grants (`azos_caps::cap::CapExt::gen`), copies and
//! derives keep it, and `azos_syscall::khost::admit` refuses a call whose stamp
//! is not the current generation (`ECAPSTALE`, with a decision record), except
//! the ops that can be a stop.
//!
//! Only the interfaces [`tracked`] names have devices with a generation, and
//! the wheel's `motor_init` is the one producer that bumps. A GPIO controller
//! or a PWM channel rebinding is not hooked up: a capability the topology
//! granted cannot be granted again, so what a hot-plugged expander's old
//! capabilities should do is not decided.
//!
//! The generation is 16 bits and skips 0 when it wraps: a capability from
//! 65,535 re-initialisations ago of the same device would match again, the
//! same bound a domain key has. The table is fixed (`SLOTS` devices that were
//! ever bumped); a bump that finds it full returns `None` and the caller must
//! refuse the re-initialisation rather than leave the old capabilities valid.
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

/// The generation of the device badge `badge` of interface `key` names now: 0
/// if it was never bumped. One load for a device that never was.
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

/// Bump the generation of the device `badge` names: every capability stamped
/// before it is stale from here on. The new generation, or `None` when the
/// table is full (the caller refuses the re-initialisation).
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
