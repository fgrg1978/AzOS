// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the kernel decides before it hands ring 3 the one domain of an isolation group.

use azos_iommu::group::{group_usable, reuse_group, same_members};

/// **Mutation.** `group_usable` without the size test accepts a group the member array cannot hold.
#[test]
fn group_usable_checks_all() {
    let all = |_: u32| true;
    assert!(group_usable(2, &[1, 2, 0, 0], all));
    assert!(!group_usable(0, &[1, 2], all), "no member");
    assert!(!group_usable(3, &[1, 2], all), "more than fit");
    assert!(!group_usable(2, &[1, 2], |m| m != 2), "one the unit does not confine");
}

/// **Mutation.** Comparing only the lengths accepts a domain made for other functions.
#[test]
fn same_members_ignores_order() {
    assert!(same_members(&[1, 2, 3], &[3, 1, 2]));
    assert!(!same_members(&[1, 2, 3], &[1, 2, 4]));
    assert!(!same_members(&[1, 2], &[1, 2, 3]));
}

/// **Mutation.** Dropping `served` reuses a domain of another group; ignoring `held` refuses the owner's second member.
#[test]
fn reuse_group_needs_service() {
    assert!(!reuse_group(false, true, true, true, true, true), "other functions' domain");
    assert!(reuse_group(true, true, true, false, false, false), "enabled and empty");
    assert!(!reuse_group(true, false, true, true, true, true), "not enabled");
    assert!(!reuse_group(true, true, false, false, false, true), "bindings of nobody live");
    assert!(reuse_group(true, true, false, false, true, true), "a peer's binding is live");
    assert!(!reuse_group(true, true, false, false, true, false), "a domain not made for ring 3");
}
