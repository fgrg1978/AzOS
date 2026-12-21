// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::cap::CapPerms;
use crate::cap_seed::{seed_one_cap_outcome, SeedOutcome};
use crate::cap_store;
use azos_abi::cap::CapKind;
use azos_drv_block::partition::{self, Partition, Scheme, Table, MAX_PARTS};
use azos_topology::{parse_caps, Topology};

use super::cap_seed_bridge_tests::fresh_tid;

fn holds(tid: u32, badge: u32, need: CapPerms) -> bool {
    cap_store::with_table(tid, |t| {
        crate::endpoint::table_holds_host_badge_right(t, azos_devif::key::BLOCK, badge, need)
    })
    .unwrap_or(false)
}

/// **Canary.** Remove the `block_grantable` arm from the endpoint seed: the
/// unpublished-table line reads `Minted`. Drop its permission test: the
/// `exec` line reads `Minted`.
#[test]
fn a_block_part_row_parses_and_mints_only_a_published_partition() {
    let _g = crate::harness::serial();
    crate::endpoint::__endpoint_reset_for_tests();
    let mut topo = Topology::empty();
    let caps = b"[task.autorun]\ncaps = [ { kind = \"endpoint\", target = \"block.part.0\", perm = \"rw\" } ]\n";
    assert!(parse_caps(caps, &mut topo).is_ok(), "the block endpoint must parse");
    let spec = topo.caps_of(&topo.tasks()[0])[0];
    assert_eq!((spec.kind, spec.target.as_str()), (CapKind::Endpoint, "block.part.0"));

    partition::reset_for_tests();
    let tid = fresh_tid();
    assert_eq!(
        seed_one_cap_outcome(tid, CapKind::Endpoint, CapPerms::RW, "block.part.0"),
        SeedOutcome::Refused,
        "no table published: nothing to scope the capability by",
    );
    let none = Partition { start: 0, sectors: 0, mbr_type: 0 };
    let mut parts = [none; MAX_PARTS];
    parts[0] = Partition { start: 2048, sectors: 4096, mbr_type: 0x83 };
    assert!(partition::publish(&Table { scheme: Scheme::Mbr, parts, count: 1 }));

    match crate::cap_seed::seed_one_cap_ops(tid, spec.kind, spec.grant_perms(), spec.target.as_str(), spec.ops) {
        SeedOutcome::Minted(_) => {}
        o => panic!("block.part.0 did not mint: {o:?}"),
    }
    assert!(holds(tid, 1, CapPerms::RW), "partition 0 is badge 1; badge 0 is the whole medium");
    assert!(!holds(tid, 0, CapPerms::READ), "nothing names the whole medium");
    for bad in ["block.part.1", "block.part", "block.0", "block", "part.0", "block.part.-1"] {
        assert_eq!(seed_one_cap_outcome(tid, CapKind::Endpoint, CapPerms::RW, bad),
                   SeedOutcome::Refused, "{bad}");
    }
    // Read and/or write, nothing else.
    assert_eq!(seed_one_cap_outcome(tid, CapKind::Endpoint, CapPerms::EXEC, "block.part.0"),
               SeedOutcome::Refused, "exec");
    assert_eq!(seed_one_cap_outcome(tid, CapKind::Endpoint, CapPerms::NONE, "block.part.0"),
               SeedOutcome::Refused, "no rights");
    partition::reset_for_tests();
}
