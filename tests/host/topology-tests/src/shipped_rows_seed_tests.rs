// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The built-in topology, seeded row by row as a spawn does: which rows would not start for want of room.
//!
//! The Kconfig limits and the features the suite is built with pick the rows and size the tables, so
//! `tools/gate/topology_preset_walk.py` builds it once under each defconfig. A row the pinned list does
//! not name fails the test.

use azos_topology::Topology;
use std::collections::BTreeSet;

use crate::cap_seed::{is_packages_call, row_badge, seed_names_import, seed_packages_call, seed_row_cap_ops, seed_with_room_check, Seeding};

/// Far above every other suite's TIDs.
const ROW_TIDS: u32 = 40_000;
/// Above every slot `fresh_tid` can reach before the suite ends.
const ROWS_FLOOR: usize = 128;

/// Rows known to run out of room, as `row|kind|target`, each with the reason it is accepted.
const KNOWN: &[&str] = &[];

/// The rows of `topo` a spawn would refuse for want of room, as `row|kind|target`: seeded in topology order, each into a
/// fresh task that `prepare` saw first, in one endpoint pool, as a boot does. The tasks take the pool slots from `top` down.
fn rows_without_room(topo: &Topology<'_>, top: usize, prepare: impl Fn(u32)) -> BTreeSet<String> {
    crate::endpoint::__endpoint_reset_for_tests();
    let logins = topo.logins().len();
    let mut found = BTreeSet::new();
    for (row, task) in topo.tasks().iter().enumerate() {
        let name = task.name.as_str();
        let slot = top - row;
        let tid = ROW_TIDS + slot as u32;
        assert!(slot >= ROWS_FLOOR, "the suite's task pool is too small for {} rows", topo.tasks_len());
        azos_sched::shim_bind(tid, slot);
        prepare(tid);
        for cap in topo.caps_of(task) {
            if azos_topology::builder::login_call_withheld(cap, logins) || azos_topology::signed::launch_grant_withheld(topo, cap) {
                continue;
            }
            let target = cap.target.as_str();
            let seeded = seed_with_room_check(tid, || {
                if is_packages_call(cap.kind, target, cap.perms) {
                    seed_packages_call(tid, cap.grant_perms(), azos_common::envelope::ota_badge(0))
                } else {
                    seed_row_cap_ops(tid, row, cap.kind, cap.grant_perms(), target, cap.ops)
                }
            });
            if matches!(seeded, Seeding::NoRoom) {
                found.insert(format!("{name}|{:?}|{target}", cap.kind));
            }
        }
        if !topo.imports_of(task).is_empty() && matches!(seed_with_room_check(tid, || seed_names_import(tid, row_badge(row))), Seeding::NoRoom) {
            found.insert(format!("{name}|Endpoint|endpoint.names"));
        }
    }
    found
}

#[test]
fn built_in_rows_have_room() {
    let _guard = crate::harness::serial();
    let found = rows_without_room(&azos_topology::builder::default_minimal(), azos_sched::task::MAX_TASKS - 1, |_| {});
    let pinned: BTreeSet<String> = KNOWN.iter().map(|s| s.to_string()).collect();
    let new: Vec<_> = found.difference(&pinned).collect();
    assert!(new.is_empty(), "rows this configuration has no room for, not pinned: {new:#?}");
}

/// The walk sees a task whose table is full. Canary `seed-room-ignored-canary`: it does not, and lists nothing.
#[test]
fn full_table_row_is_listed() {
    let _guard = crate::harness::serial();
    let mut topo = Topology::empty();
    azos_topology::parse_caps(
        b"format = 1\n[task.FULL.ELF]\ncaps = [ { kind = \"endpoint\", target = \"endpoint.full\", perm = \"w\" } ]\n",
        &mut topo,
    )
    .expect("one row parses");
    let fill = |tid| while crate::cap_store::grant::<crate::cap::targets::Port>(tid, crate::cap::CapPerms::READ, 0).is_some() {};
    assert_eq!(rows_without_room(&topo, ROWS_FLOOR, fill).into_iter().collect::<Vec<_>>(), ["FULL.ELF|Endpoint|endpoint.full"]);
}
