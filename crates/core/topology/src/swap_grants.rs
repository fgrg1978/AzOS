// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The admission of a `swap.NAME` grant: its row must exist and name a volume.

use azos_abi::cap::{swap_name, CapKind};

use crate::types::Topology;

impl<'a> Topology<'a> {
    /// Does a task hold a `swap.NAME` grant on a row that is not a `[swap.NAME]` on a volume? Only a row that names a volume has an area the right can swap. Canary `swap-grant-any-row-canary`: none does.
    pub(crate) fn swap_grant_unbacked(&self) -> bool {
        let backed = |n: &str| self.swaps().iter().any(|s| s.name.as_str() == n && self.swap_volume(s).is_some());
        !cfg!(feature = "swap-grant-any-row-canary")
            && self.tasks().iter().flat_map(|t| self.caps_of(t)).any(|c| {
                c.kind == CapKind::Node && swap_name::of_target(c.target.as_str()).is_some_and(|n| !backed(n))
            })
    }
}
