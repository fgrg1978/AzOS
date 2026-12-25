// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Nested walk treats every guest access as user, so U/S is set at every level. G is never set.

use azos_arch_api::{MemType, PagePerms};

use crate::mmu::{self, TableMem, WalkError};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct GuestAccess {
    pub write: bool,
    pub exec: bool,
}

impl GuestAccess {
    pub const RW: Self = Self { write: true, exec: false };
    pub const RX: Self = Self { write: false, exec: true };
}

/// User, accessed and dirty: the monitor does not track guest page use.
pub const fn leaf_perms(a: GuestAccess) -> PagePerms {
    PagePerms { read: true, write: a.write, exec: a.exec, user: true, mem: MemType::WB, accessed: true, dirty: true, guarded: false }
}

/// Caller invalidates the guest TLB (`TLB_CTL`) before the next `VMRUN` when this replaced a mapping.
#[allow(clippy::too_many_arguments, reason = "one parameter per walk input, as in the host map it forwards to")]
pub fn map<M: TableMem>(mem: &mut M, root: usize, levels: usize, gpa: usize, hpa: usize,
                        leaf_level: usize, a: GuestAccess, gb: bool) -> Result<(), WalkError> {
    mmu::map(mem, root, levels, gpa, hpa, leaf_level, leaf_perms(a), gb)
}
