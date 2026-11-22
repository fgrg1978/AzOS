// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Pins the kernel stop holds. Every GPIO backend shares this record.
//!
//! `gpio_write_panic` (the panic handler, and the motor layer's safe-state
//! drive) writes a pin with no lock. It cannot wait on a stalled writer. A
//! writer that already passed its checks can still store afterwards and
//! re-drive the actuator. The stop therefore holds the pin at its level.
//! Until [`PinHold::release`] (the operator's signed release,
//! `azos_actuation::safe_state::release`) a command that would change the pin
//! is refused. Writing the held level is not a change, so a later stop still
//! goes through.
//!
//! The writer checks the hold, stores, then checks again
//! ([`PinHold::after_write`]). The stop publishes the hold, then stores
//! ([`PinHold::hold`]). Each side puts a sequentially consistent fence between
//! its two steps. In every interleaving the pin ends at the stop's level.
//! The writer sees the hold and refuses, or the stop's store lands last, or
//! the writer's second check sees the hold and writes that level back.

use core::sync::atomic::{fence, AtomicU64, Ordering};

use crate::gpio::GPIO_MAX_PINS;

// One bit per pin.
const _: () = assert!(GPIO_MAX_PINS <= 64, "the hold masks are one u64 per controller");

/// Held pins in one mask, the stop's level for each in the other.
pub struct PinHold {
    held: AtomicU64,
    level: AtomicU64,
}

impl PinHold {
    pub const fn new() -> PinHold {
        PinHold { held: AtomicU64::new(0), level: AtomicU64::new(0) }
    }

    /// Publish `pin` held at `val` (the low bit). Level, then the hold bit,
    /// then the fence. The caller writes the pin after this returns.
    pub fn hold(&self, pin: u32, val: u32) {
        let bit = 1u64 << pin;
        if val & 1 != 0 {
            self.level.fetch_or(bit, Ordering::SeqCst);
        } else {
            self.level.fetch_and(!bit, Ordering::SeqCst);
        }
        self.held.fetch_or(bit, Ordering::SeqCst);
        fence(Ordering::SeqCst);
    }

    /// Drop the hold. The pin stays where it is until a later command.
    pub fn release(&self, pin: u32) {
        self.held.fetch_and(!(1u64 << pin), Ordering::SeqCst);
    }

    /// Level the stop is holding `pin` at. `None` if it is not holding it.
    pub fn held(&self, pin: u32) -> Option<u32> {
        let bit = 1u64 << pin;
        if self.held.load(Ordering::SeqCst) & bit == 0 {
            return None;
        }
        Some((self.level.load(Ordering::SeqCst) & bit != 0) as u32)
    }

    /// `true` when `val` would move a held `pin` off the stop's level.
    pub fn refuses(&self, pin: u32, val: u32) -> bool {
        matches!(self.held(pin), Some(h) if h != val & 1)
    }

    /// Fence, then the level a stop grabbed while the caller was mid-update.
    /// `Some` means that update has to be undone.
    pub fn held_after(&self, pin: u32) -> Option<u32> {
        fence(Ordering::SeqCst);
        self.held(pin)
    }

    /// After `val` was stored to `pin`. If a hold showed up, `put` writes the
    /// held level again. `true` when `val` is what remains.
    pub fn after_write(&self, pin: u32, val: u32, put: impl FnOnce(u32, u32)) -> bool {
        match self.held_after(pin) {
            Some(h) => {
                put(pin, h);
                h == val & 1
            }
            None => true,
        }
    }

    /// After a read-modify-write of a word several pins share. Fence, then
    /// write every held pin back through `put`, lowest pin first.
    pub fn reassert_all(&self, mut put: impl FnMut(u32, u32)) {
        fence(Ordering::SeqCst);
        let mut pend = self.held.load(Ordering::SeqCst);
        let level = self.level.load(Ordering::SeqCst);
        while pend != 0 {
            let pin = pend.trailing_zeros();
            pend &= pend - 1;
            put(pin, ((level >> pin) & 1) as u32);
        }
    }
}
