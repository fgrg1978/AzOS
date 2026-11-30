// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The reader hands out nothing while a ring has an unfinished record at its cursor, so every other ring waits and the kernel log can lap it.
//! A producer the ring has moved half a lap past is gone (a finished one has had that many claims' time to store). The reader also does not wait when another ring is more than half a lap behind (a quiet ring's stalled record while a busy ring is about to lap it). Otherwise it waits [`STUCK_POLLS`] polls.

pub const STUCK_POLLS: u32 = 5;

pub struct Stall {
    ring: usize,
    cursor: u64,
    polls: u32,
}

impl Stall {
    pub const fn new() -> Stall {
        Stall { ring: 0, cursor: 0, polls: 0 }
    }

    pub fn clear(&mut self) {
        *self = Stall::new();
    }

    pub fn give_up(&mut self, ring: usize, cursor: u64, ahead: u64, entries: u64, other_late: bool) -> bool {
        self.polls = if (self.ring, self.cursor) == (ring, cursor) { self.polls + 1 } else { 1 };
        (self.ring, self.cursor) = (ring, cursor);
        // Canary: only the polls count.
        #[cfg(feature = "canary-logd-stall-polls-only")]
        let far = false;
        #[cfg(not(feature = "canary-logd-stall-polls-only"))]
        let far = ahead > entries / 2 || other_late;
        let gone = self.polls >= STUCK_POLLS || far;
        if gone {
            self.clear();
        }
        gone
    }
}
