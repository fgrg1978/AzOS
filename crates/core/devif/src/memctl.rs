// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `set_volatile` lets reclaim drop a `SHM_ATTR_VOLATILE` object's frames without writing them anywhere; `set_nonvolatile` reports whether they are gone. Purged is final (`SYS_MO_MAP` and a clone answer `Purged`). Stop using the object before `set_volatile`. Without `MM_RECLAIM_COMPRESS` nothing is purged, and `set_nonvolatile` stays false.
//! `DENIED` without endpoint `WRITE`, or if the caller is not the owner (the one who created the object, or who received its owning reference by a MOVE). A share must not make it droppable. `BAD_ARGUMENT` unless the handle is a memory object held with `READ` and created volatile.

use crate::outcome::Out;
use azos_idl::{azos_interface, Cap};

/// Interface id (ASCII "MCTL").
pub const MEMCTL_ID: u32 = 0x4D43_544C;

/// A memory object the caller owns, created with `SHM_ATTR_VOLATILE`.
pub struct VolatileMem;

#[azos_interface(id = 0x4D43_544C, level = 1)]
pub trait MemCtl {
    /// Reclaim may drop `mem`'s frames. `true` if it was already purged (the call changes nothing). Needs `WRITE`.
    #[idempotent]
    fn set_volatile(&mut self, mem: Cap<VolatileMem>) -> Out<bool>;
    /// Reclaim leaves `mem` alone. `true` if it was purged while volatile: the contents are gone, and so is the object's use. Needs `WRITE`.
    #[idempotent]
    fn set_nonvolatile(&mut self, mem: Cap<VolatileMem>) -> Out<bool>;
}
