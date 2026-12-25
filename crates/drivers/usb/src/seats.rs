// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which controllers are driven. A controller's index and generation go into every [`Claim`](crate::Claim) on it.

use crate::HC_MAX;

pub struct Seats {
    taken: [bool; HC_MAX],
    /// How many controllers each index has had.
    generation: [u8; HC_MAX],
}

impl Seats {
    pub const fn new() -> Seats {
        Seats { taken: [false; HC_MAX], generation: [0; HC_MAX] }
    }

    /// The first free index, and the generation of the controller that takes it: 1 or more.
    /// An index whose generation would wrap stays empty until reboot, or an old claim would fit again.
    pub fn take(&mut self) -> Option<(u8, u8)> {
        let i = (0..HC_MAX).find(|&i| !self.taken[i] && self.generation[i] != u8::MAX)?;
        self.taken[i] = true;
        self.generation[i] += 1;
        Some((i as u8, self.generation[i]))
    }

    /// The controller at `index` did not start, or is gone.
    pub fn leave(&mut self, index: u8) {
        if let Some(t) = self.taken.get_mut(index as usize) {
            *t = false;
        }
    }
}

impl Default for Seats {
    fn default() -> Self {
        Seats::new()
    }
}
