// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kinds of resource a Domain's budget counts.
//!
//! Two are served: user memory in pages (the Domain's page budget) and kernel
//! memory (its kernel-memory ledger). The rest are reserved numbers:
//! [`ResourceKind::from_raw`] answers `None` for them, and for 0, so a call
//! that names one is refused until a budget counts it. No call carries a kind
//! yet; `Memory` has the number of `LimitKind::Pages`, which names the same
//! resource in an exit note.

/// A resource a Domain's budget counts.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum ResourceKind {
    /// User memory, in 4 KiB pages.
    Memory = 1,
    /// Kernel memory charged to the Domain, in bytes.
    Kmem = 2,
}

/// Reserved: CPU time.
pub const CPU: u8 = 3;
/// Reserved: energy.
pub const ENERGY: u8 = 4;
/// Reserved: accelerator time.
pub const ACCEL_TIME: u8 = 5;
/// Reserved: memory that can be recomputed instead of kept.
pub const RECOMPUTABLE_MEMORY: u8 = 6;
/// Reserved: counted effects (an irreversible effect the Domain may still cause).
pub const COUNTED_EFFECTS: u8 = 7;

/// The first number no kind or reservation of this module has; [`crate::reserved`] keeps the two from here.
pub const NEXT_FREE: u8 = 8;

impl ResourceKind {
    /// The kind numbered `raw`; `None` for a reserved or unknown number.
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
