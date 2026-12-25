// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The mobility class of an object a call creates: where the creation word of
//! the call keeps it, and the one class served.
//!
//! Class [`PINNED`] (0) is an object that stays on its node for ever, and it
//! is every object there is today. It speaks of the object, not of its bytes: a
//! message to another node may carry a copy of them. What says that the data stays
//! is a label (`reserved::LABEL_WIDE_STAYS`). Any other value is reserved: a creation
//! call that carries one answers `Invalid` and creates nothing, so a later
//! version can give a class a meaning without an older program having sent it
//! by accident. The calls that carry the word:
//!
//! | call | where |
//! |------|-------|
//! | `SYS_MO_CREATE` | creation word `a1`, bits [`MO_CREATE_SHIFT`]`+3:`[`MO_CREATE_SHIFT`] |
//! | `SYS_RING_SETUP` | `a1` |
//! | `DOMAIN_CREATE_PORT`, `DOMAIN_CREATE_ENDPOINT` | `w0` |
//!
//! Names reserved for the Kconfig symbols of the lines that read these words
//! (none exists while nothing reads them): `AGENT`, `AGENT_OS_CONTROL`,
//! `MOBILITY`, `PROVENANCE`, `REPLAY`, `PROJECTION`.

/// The class of an object that never leaves its node.
pub const PINNED: u64 = 0;

/// `SYS_MO_CREATE`: shift of the four-bit class field of the creation word.
pub const MO_CREATE_SHIFT: u32 = 28;
/// `SYS_MO_CREATE`: the class field of the creation word.
pub const MO_CREATE_MASK: u64 = 0xF << MO_CREATE_SHIFT;

/// Is `class` one this kernel serves? Only [`PINNED`]. Canary
/// `mobility-class-served-canary`: any class is.
#[inline(always)]
pub const fn served(class: u64) -> bool {
    class == PINNED || cfg!(feature = "mobility-class-served-canary")
}

/// The class a `SYS_MO_CREATE` creation word carries.
#[inline(always)]
pub const fn mo_create_class(word: u64) -> u64 {
    (word & MO_CREATE_MASK) >> MO_CREATE_SHIFT
}
