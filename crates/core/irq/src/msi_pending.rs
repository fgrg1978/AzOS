// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! IMSIC enable bits are reachable only from the owning hart (`siselect`/`sireg`).
//! A request waits for that hart's bring-up and is applied again after hotplug.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub const IDS: u32 = 256;
const WORDS: usize = (IDS / 64) as usize;

pub struct MsiPending<const HARTS: usize> {
    ids: [[AtomicU64; WORDS]; HARTS],
    up: [AtomicBool; HARTS],
}

impl<const HARTS: usize> MsiPending<HARTS> {
    pub const fn new() -> Self {
        MsiPending {
            ids: [const { [const { AtomicU64::new(0) }; WORDS] }; HARTS],
            up: [const { AtomicBool::new(false) }; HARTS],
        }
    }

    /// `false` if `hart` or `id` is unknown, or the hart is already up and nothing will enable it.
    pub fn request(&self, hart: u32, id: u32) -> bool {
        let Some(words) = self.ids.get(hart as usize) else { return false };
        if id == 0 || id >= IDS {
            return false;
        }
        words[(id / 64) as usize].fetch_or(1 << (id % 64), Ordering::AcqRel);
        // Written before the `up` load, so a later bring-up still sees the bit.
        !self.up[hart as usize].load(Ordering::Acquire)
    }

    /// A hart already up keeps the identity it enabled.
    pub fn cancel(&self, hart: u32, id: u32) {
        if let Some(words) = self.ids.get(hart as usize) {
            if id != 0 && id < IDS {
                words[(id / 64) as usize].fetch_and(!(1 << (id % 64)), Ordering::AcqRel);
            }
        }
    }

    /// Runs on `hart`. Later requests are refused.
    pub fn hart_init(&self, hart: u32, mut enable: impl FnMut(u32)) {
        let Some(words) = self.ids.get(hart as usize) else { return };
        // `up` first, so a request after the sweep returns false. A race may return false and still be enabled, never the reverse.
        self.up[hart as usize].store(true, Ordering::Release);
        for (w, word) in words.iter().enumerate() {
            let mut bits = word.load(Ordering::Acquire);
            while bits != 0 {
                let b = bits.trailing_zeros();
                enable(w as u32 * 64 + b);
                bits &= bits - 1;
            }
        }
    }
}
