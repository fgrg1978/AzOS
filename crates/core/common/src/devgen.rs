// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The generation of a device a capability names.
//!
//! A capability to a device the kernel hosts (a wheel, a GPIO controller's
//! pins, a PWM channel) is an endpoint capability whose badge names the device.
//! The endpoint's own generation says the interface is still the one that was
//! granted; it says nothing of the device behind the badge. A wheel that is
//! initialised again, or a controller that is withdrawn and registered anew,
//! would leave every old capability pointing at the new device.
//!
//! This table is that missing half. A device is `(key, unit)`: the host key of
//! its interface (`azos_devif::key`) and the unit of the badge that is one
//! device (the wheel; the controller of a GPIO pin). Its generation starts at
//! 0, which is what an entry that was never bumped reads as, and is bumped
//! (`bump`) by whoever re-initialises or rebinds the device. The kernel stamps
//! the current generation into the extension word of every device capability
//! it grants (`azos_ipc::cap::CapExt::gen`), copies and derives keep it, and
//! `azos_syscall::khost::admit` refuses a call whose stamp is not the current
//! generation (`ECAPSTALE`, with a decision record).
//!
//! The generation is 16 bits and skips 0 when it wraps: a capability from
//! 65,535 re-initialisations ago of the same device would match again, the
//! same bound a domain key has. The table is fixed (`SLOTS` devices that were
//! ever bumped); a bump that finds it full returns `false` and the caller must
//! refuse the re-initialisation rather than leave the old capabilities valid.
#![cfg(target_has_atomic = "64")]

use core::sync::atomic::{AtomicU64, Ordering};

/// The host key of the GPIO interface (`azos_devif::key::GPIO`; a const
/// assertion in `azos_syscall::khost` holds the two equal).
pub const KEY_GPIO: u16 = 8;
/// The host key of the PWM interface (`azos_devif::key::PWM`).
pub const KEY_PWM: u16 = 10;
/// The host key of the Motor interface (`azos_devif::key::MOTOR`).
pub const KEY_MOTOR: u16 = 11;

/// Is `key` an interface whose devices have a generation? A call through any
/// other key never looks at the table.
#[inline(always)]
pub const fn tracked(key: u16) -> bool {
    matches!(key, KEY_GPIO | KEY_PWM | KEY_MOTOR)
}

/// Devices the table can hold.
pub const SLOTS: usize = 64;

/// An entry: key 48..64, unit 16..48, generation 0..16. 0 is empty (no host
/// key is 0).
static TABLE: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];

/// The unit of `badge` on interface `key`: what one generation covers. A GPIO
/// badge is `controller << 8 | pin`, and a controller leaves or arrives as a
/// whole; every other badge is a device of its own.
#[inline]
pub const fn unit(key: u16, badge: u32) -> u32 {
    if key == KEY_GPIO { badge >> 8 } else { badge }
}

#[inline]
const fn start(key: u16, unit: u32) -> usize {
    ((key as u32).wrapping_mul(0x9E37) ^ unit.wrapping_mul(0x85EB_CA6B)) as usize % SLOTS
}

#[inline]
const fn tag(key: u16, unit: u32) -> u64 {
    (key as u64) << 48 | (unit as u64) << 16
}

/// The generation of the device badge `badge` of interface `key` names now: 0
/// if it was never bumped. One load for a device that never was.
#[inline]
pub fn current(key: u16, badge: u32) -> u16 {
    let u = unit(key, badge);
    let want = tag(key, u);
    let mut i = start(key, u);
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
    let u = unit(key, badge);
    let want = tag(key, u);
    let mut i = start(key, u);
    for _ in 0..SLOTS {
        let e = TABLE[i].load(Ordering::Acquire);
        if e == 0 {
            match TABLE[i].compare_exchange(0, want | 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(1),
                Err(_) => continue,
            }
        }
        if e & !0xffff == want {
            let next = match (e as u16).wrapping_add(1) { 0 => 1, g => g };
            match TABLE[i].compare_exchange(e, want | next as u64, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(next),
                Err(_) => continue,
            }
        }
        i = (i + 1) % SLOTS;
    }
    None
}
