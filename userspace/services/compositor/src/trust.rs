// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! When the trusted-path banner goes up, and when focus is handed on.
//!
//! On the Secure Attention Key, `inputd` (`focus.rs`) closes its gate. Until
//! the compositor takes focus, every other caller is refused. A bump in the
//! trusted-page count is a chord ([`Trust::observe`]); the banner is drawn
//! at once. [`Trust::due`] is `banner_ms` after the latest chord. Focus is
//! taken and given straight back, which opens the gate. Another chord inside
//! that interval extends it. No application can ask for the keyboard in the
//! gap, so none can show a look-alike prompt and read the keys before the
//! real banner is up.
//!
//! The caller reads the page and the clock. This only decides.

/// The trusted path's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trust {
    /// Chord count last read off the page.
    seen: u32,
    /// When the gate opens. `None` while no chord is in progress.
    deadline_ns: Option<u64>,
    banner_ns: u64,
}

impl Trust {
    /// `seen` is the page's count at startup. Each chord holds the gate for
    /// `banner_ms`.
    pub const fn new(seen: u32, banner_ms: u32) -> Trust {
        Trust { seen, deadline_ns: None, banner_ns: banner_ms as u64 * 1_000_000 }
    }

    /// `count` was read at `now_ns`. `true` when it moved: show the banner again.
    pub fn observe(&mut self, count: u32, now_ns: u64) -> bool {
        if count == self.seen {
            return false;
        }
        self.seen = count;
        self.deadline_ns = Some(now_ns.saturating_add(self.banner_ns));
        true
    }

    /// The count of chords seen.
    pub fn chords(&self) -> u32 {
        self.seen
    }

    /// A chord is in progress: the banner is up and the gate is closed.
    pub fn active(&self) -> bool {
        self.deadline_ns.is_some()
    }

    /// The banner interval has elapsed. Time to take focus and give it back.
    pub fn due(&self, now_ns: u64) -> bool {
        self.deadline_ns.is_some_and(|d| now_ns >= d)
    }

    /// Focus was handed on. The banner comes down.
    pub fn handed_on(&mut self) {
        self.deadline_ns = None;
    }
}
