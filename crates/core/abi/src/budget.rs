// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `Memory` is 4 KiB pages. `Kmem` is bytes. 3..=7 are reserved and [`ResourceKind::from_raw`] returns `None`.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum ResourceKind {
    Memory = 1,
    Kmem = 2,
}

pub const CPU: u8 = 3;
pub const ENERGY: u8 = 4;
pub const ACCEL_TIME: u8 = 5;
pub const RECOMPUTABLE_MEMORY: u8 = 6;
pub const COUNTED_EFFECTS: u8 = 7;

pub const NEXT_FREE: u8 = 8;

impl ResourceKind {
    /// Canary `budget-kind-reserved-live-canary`: a reserved number is a kind.
    #[inline]
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Memory),
            2 => Some(Self::Kmem),
            CPU..=COUNTED_EFFECTS if cfg!(feature = "budget-kind-reserved-live-canary") => Some(Self::Kmem),
            _ => None,
        }
    }
}
