// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_iommu::IntrMsi;

#[derive(Clone, Copy)]
pub(super) struct Route {
    pub(super) rid: u32,
    pub(super) vector: u8,
    pub(super) dest: u32,
    pub(super) msi: IntrMsi,
}

/// Kernel-owned vectors are global. Ring-3 callers always supply their requester.
pub(super) fn find(routes: &[Option<Route>], rid: Option<u32>, vector: u8) -> Option<usize> {
    routes.iter().position(|slot| slot.is_some_and(|r| r.vector == vector && rid.is_none_or(|id| id == r.rid)))
}
