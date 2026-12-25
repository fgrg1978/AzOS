// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring-3 drivers take their devices down before the freeze, while they can still run, and bring them back after the thaw.
//! The kernel asks them itself, so no caller of a system suspend can leave them out.

use core::sync::atomic::{AtomicBool, Ordering};

/// What a driver answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Down,
    /// Nothing to bring back: nobody serves it, or its device was suspended before.
    Idle,
    /// The device stays up: a live wakelock, a failed callback, no answer in time.
    Up,
}

/// The ring-3 drivers that serve the power state of a device, by slot.
pub trait Drivers {
    fn suspend(&self, slot: usize) -> Answer;
    /// `true` when the device is active again.
    fn resume(&self, slot: usize) -> bool;
}

/// The drivers one suspend took down, of up to `N`. One suspend runs at a time.
pub struct Notified<const N: usize>([AtomicBool; N]);

impl<const N: usize> Notified<N> {
    pub const fn new() -> Self {
        Notified([const { AtomicBool::new(false) }; N])
    }

    /// Suspend each device in slot order. All or nothing: `Err(1)` for the first that stays up, with the others back.
    pub fn down(&self, drivers: &impl Drivers) -> Result<(), u32> {
        for (slot, undo) in self.0.iter().enumerate() {
            let answer = drivers.suspend(slot);
            // One that gave no answer in time may still go down late, so it is resumed too.
            undo.store(answer != Answer::Idle, Ordering::Relaxed);
            if answer == Answer::Up {
                self.up(drivers);
                return Err(1);
            }
        }
        Ok(())
    }

    /// Resume in reverse order what [`Self::down`] took down, once. How many did not come back.
    pub fn up(&self, drivers: &impl Drivers) -> u32 {
        let taken = self.0.iter().enumerate().rev().filter(|(_, undo)| undo.swap(false, Ordering::Relaxed));
        taken.map(|(slot, _)| u32::from(!drivers.resume(slot))).sum()
    }
}
