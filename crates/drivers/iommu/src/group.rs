// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the kernel decides before it gives ring 3 the one domain of an isolation group.

/// A group of `n` members (`members` holds the first `members.len()` of them) can have one domain: it is not empty, it fits,
/// and the unit confines every member.
pub fn group_usable(n: usize, members: &[u32], confinable: impl Fn(u32) -> bool) -> bool {
    n != 0 && n <= members.len() && members[..n].iter().all(|&m| confinable(m))
}

/// A domain serves exactly the members `members` (in any order).
pub fn same_members(domain: &[u32], members: &[u32]) -> bool {
    domain.len() == members.len() && members.iter().all(|m| domain.contains(m))
}

/// May the group's existing domain be handed out again: it serves this group, is enabled, and is empty or already holds ring-3
/// bindings (`live` for this device, `held` for a peer, `ring3` that the domain was made for ring 3). `empty` is read after the
/// domain was made strict.
pub fn reuse_group(served: bool, enabled: bool, empty: bool, live: bool, held: bool, ring3: bool) -> bool {
    azos_dma::bind::reuse_for_ring3(served && enabled, served && empty, served && (live || held) && ring3)
}
