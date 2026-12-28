// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a hart's hand-offs beside a reservation say of the direct switch. No kernel state: the host suite includes this file.

/// Prefer an idle hart for the exchange, and a secondary hart when equally busy.
pub fn exchange_cpu(online: impl Iterator<Item = (usize, bool)>) -> usize {
    online.min_by_key(|&(cpu, idle)| (!idle, cpu == 0)).map_or(0, |(cpu, _)| cpu)
}

/// Hand-offs of one hart, by what the scheduler did with them.
#[derive(Clone, Copy, Debug)]
pub struct HandOffs {
    pub switched: u32,
    /// Refused for a reservation.
    pub reserved: u32,
    /// Refused because another task waited for the hart, as it does on a busy machine.
    pub queued: u32,
}

impl HandOffs {
    /// The verdict on an exchange of at least `least` hand-offs. `None`: each found another task waiting, which says nothing
    /// of the reservation.
    pub fn verdict(self, least: u32) -> Option<Result<(), &'static str>> {
        if self.reserved != 0 {
            return Some(Err("the hand-off was refused beside a reservation it does not touch"));
        }
        if self.switched.saturating_add(self.queued) < least {
            return Some(Err("the round trips fell back to the scheduler, and no other task waited"));
        }
        (self.switched != 0).then_some(Ok(()))
    }
}
