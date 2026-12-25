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

const GUID: &str = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";

/// `block.install_target` is a right to ask: both rights or none, no disk has to be there, and only in a build that has it.
/// Mutation: drop `install::ON` from `block_grantable` (every build mints it).
#[test]
fn install_right_has_own_word() {
    let _g = crate::harness::serial();
    crate::endpoint::__endpoint_reset_for_tests();
    let word = "block.install_target";
    let on = cfg!(feature = "disk-install-row");
    let tid = fresh_tid();
    for half in [CapPerms::READ, CapPerms::WRITE, CapPerms::NONE, CapPerms::EXEC] {
        assert_eq!(seed_one_cap_outcome(tid, CapKind::Endpoint, half, word), SeedOutcome::Refused, "{half:?}");
    }
    assert_eq!(matches!(seed_one_cap_outcome(tid, CapKind::Endpoint, CapPerms::RW, word), SeedOutcome::Minted(_)), on);
    assert_eq!(holds(tid, azos_devif::block::INSTALL_TARGET, CapPerms::RW), on);
}

/// The boot disk's partitions are named the same way, and a volume row finds the one a grant would. What the kernel keeps
/// for itself, swap and the records, is found by neither.
/// The kernel takes swap once, on whichever disk, and only a partition of that type.
/// Canary `swap-any-type-canary` (a data partition is taken, and lost). Mutation: drop `kept` from `registry::Name::extent` (the claimed swap partition is granted, and taken twice).
#[test]
fn boot_partition_found_by_guid() {
    use azos_drv_block::partition::MBR_SWAP;
    use azos_drv_block::registry::{self, claim_swap, Disk, Unclaimed};
    let _g = crate::harness::serial();
    crate::endpoint::__endpoint_reset_for_tests();
    partition::reset_for_tests();
    registry::reset_for_tests();
    let swap = "00000001-0000-0000-0000-000000000002";
    let mut t = disk_of(&[GUID, swap]);
    t.parts[1].mbr_type = MBR_SWAP;
    assert!(partition::publish(&t));
    assert_eq!(registry::publish(Disk::Boot, &t), 2);
    let bytes = |g: &str| azos_devif::block::guid_from_text(g.as_bytes()).unwrap();
    let grant = |g: &str| seed_one_cap_outcome(fresh_tid(), CapKind::Endpoint, CapPerms::READ, &format!("block.gpt.{g}"));

    assert_eq!(registry::find(&bytes(GUID)), Some((Disk::Boot, 2048, 100)));
    assert!(matches!(grant(GUID), SeedOutcome::Minted(_)));
    assert_eq!(claim_swap(&bytes(GUID)), Err(Unclaimed::NotSwap), "a data partition");
    assert_eq!(claim_swap(&[9; 16]), Err(Unclaimed::Absent));
    assert_eq!(claim_swap(&bytes(swap)), Ok((Disk::Boot, 2148, 100)));
    assert_eq!(claim_swap(&bytes(swap)), Err(Unclaimed::Absent), "taken once");
    assert_eq!(registry::find(&bytes(swap)), None);
    assert_eq!(grant(swap), SeedOutcome::Refused, "swap");

    registry::publish(Disk::Data(0), &disk_of(&[GUID]));
    assert_eq!(registry::find(&bytes(GUID)), Some((Disk::Boot, 2048, 100)), "a copy beside the boot disk takes no name from it");

    // On a data disk, and with a copy of the disk beside it.
    let other = "00000003-0000-0000-0000-000000000004";
    let mut data = disk_of(&[other]);
    data.parts[0].mbr_type = MBR_SWAP;
    registry::publish(Disk::Data(1), &data);
    registry::publish(Disk::Data(2), &data);
    assert_eq!(claim_swap(&bytes(other)), Err(Unclaimed::Absent), "on two disks");
    registry::withdraw(Disk::Data(2));
    assert_eq!(claim_swap(&bytes(other)), Ok((Disk::Data(1), 2048, 100)));
    registry::reset_for_tests();
    partition::reset_for_tests();
}

/// A data disk with the partitions `guids`, 100 sectors each.
fn disk_of(guids: &[&str]) -> Table {
    let mut t = Table { scheme: Scheme::Gpt, parts: [Partition { start: 0, sectors: 0, mbr_type: 0 }; MAX_PARTS], guids: [[0; 16]; MAX_PARTS], disk: [7; 16], count: guids.len() };
    for (i, g) in guids.iter().enumerate() {
        t.parts[i] = Partition { start: 2048 + 100 * i as u64, sectors: 100, mbr_type: 0 };
        t.guids[i] = azos_devif::block::guid_from_text(g.as_bytes()).expect("a GUID");
    }
    t
}

/// `block.gpt.<GUID>` of a signed row reaches that partition on whatever disk it is, and nothing else does. Taking the disk
/// out ends the capability for good: the same disk back needs a new grant.
/// Canaries: `registry-twin-first-canary` (a GUID on two disks is granted), `registry-handles-outlive-disk-canary` and
/// `endpoint-block-gen-unchecked-canary` (the capability is alive again with the disk).
/// Mutations: remove the `block_grantable` arm from the endpoint seed (a disk that is not there reads `Minted`); drop its
/// permission test (the `exec` line reads `Minted`).
#[test]
fn a_partition_is_granted_by_its_guid_until_its_disk_is_taken_out() {
    use azos_drv_block::registry::{self, Disk, Miss};
    let _g = crate::harness::serial();
    crate::endpoint::__endpoint_reset_for_tests();
    partition::reset_for_tests();
    registry::reset_for_tests();
    let target = format!("block.gpt.{GUID}");
    let mut topo = Topology::empty();
    let caps: &'static str = Box::leak(format!("[task.autorun]\ncaps = [ {{ kind = \"endpoint\", target = \"{target}\", perm = \"rw\" }} ]\n").into_boxed_str());
    assert!(parse_caps(caps.as_bytes(), &mut topo).is_ok(), "the row must parse");
    let spec = topo.caps_of(&topo.tasks()[0])[0];
    let mint = |tid| crate::cap_seed::seed_one_cap_ops(tid, spec.kind, spec.grant_perms(), spec.target.as_str(), spec.ops);
    let badge = azos_devif::block::badge_of_guid(&azos_devif::block::guid_from_text(GUID.as_bytes()).unwrap());

    let tid = fresh_tid();
    assert_eq!(mint(tid), SeedOutcome::Refused, "the disk is not there");
    let other = "00000001-0000-0000-0000-000000000002";
    assert_eq!(registry::publish(Disk::Data(1), &disk_of(&[other, GUID])), 2);
    assert!(matches!(mint(tid), SeedOutcome::Minted(_)));
    assert!(holds(tid, badge, CapPerms::RW));
    assert_eq!(registry::resolve(badge, 5, 2), Ok((Disk::Data(1), 2148 + 5)));
    assert_eq!(registry::resolve(badge, 99, 2), Err(Miss::Range));
    assert_eq!(seed_one_cap_outcome(tid, CapKind::Endpoint, CapPerms::EXEC, &target), SeedOutcome::Refused, "exec");
    assert_eq!(seed_one_cap_outcome(tid, CapKind::Endpoint, CapPerms::NONE, &target), SeedOutcome::Refused, "no rights");
    assert!(!holds(tid, 0, CapPerms::READ) && !holds(tid, 1, CapPerms::READ), "a number names a partition");
    for bad in ["block.part.0", "block.part.1", "block.0", "block", "block.gpt.", "block.gpt.x", "block.gpt.00000000-0000-0000-0000-000000000000", &format!("block.gpt.{GUID}.0")] {
        assert_eq!(seed_one_cap_outcome(tid, CapKind::Endpoint, CapPerms::RW, bad), SeedOutcome::Refused, "{bad}");
    }

    // A second disk with the same GUID: nobody else gets either, and who had the first keeps it.
    registry::publish(Disk::Data(0), &disk_of(&[GUID]));
    let late = fresh_tid();
    assert_eq!(mint(late), SeedOutcome::Refused, "two partitions have the GUID");
    assert_eq!(registry::resolve(badge, 5, 2), Ok((Disk::Data(1), 2148 + 5)));
    registry::withdraw(Disk::Data(0));
    assert!(holds(tid, badge, CapPerms::RW), "taking a copy out does not close the partition it copied");

    // The disk itself goes and comes back.
    registry::withdraw(Disk::Data(1));
    assert_eq!(registry::resolve(badge, 0, 1), Err(Miss::Gone));
    registry::publish(Disk::Data(1), &disk_of(&[other, GUID]));
    assert!(!holds(tid, badge, CapPerms::READ), "an old capability came back with the disk");
    assert!(matches!(mint(late), SeedOutcome::Minted(_)), "a new grant");
    assert!(holds(late, badge, CapPerms::RW));
    registry::reset_for_tests();
}

/// Ten machines made from one disk carry the same GUIDs, and each finds its own: the boot disk's names stand beside a copy, whichever came
/// first, for a volume row and for a capability alike. Two copies beside a boot disk without the name are nobody's.
#[test]
fn boot_disk_wins_over_its_copy() {
    use azos_drv_block::registry::{self, Disk};
    let _g = crate::harness::serial();
    let guid = |g: &str| azos_devif::block::guid_from_text(g.as_bytes()).unwrap();
    let other = "00000005-0000-0000-0000-000000000006";
    let badge = azos_devif::block::badge_of_guid(&guid(GUID));
    for boot_first in [true, false] {
        partition::reset_for_tests();
        registry::reset_for_tests();
        // The copy has it in another place, so an answer from the wrong disk shows.
        let (boot, copy) = (disk_of(&[GUID]), disk_of(&[other, GUID]));
        partition::publish(&boot);
        if boot_first {
            registry::publish(Disk::Boot, &boot);
        }
        registry::publish(Disk::Data(0), &copy);
        if !boot_first {
            assert_eq!(registry::find(&guid(GUID)), Some((Disk::Data(0), 2148, 100)), "alone, it is the one");
            registry::publish(Disk::Boot, &boot);
        }
        assert_eq!(registry::find(&guid(GUID)), Some((Disk::Boot, 2048, 100)), "boot first: {boot_first}");
        assert!(registry::grantable(&guid(GUID)));
        assert_eq!(registry::resolve(badge, 5, 2), Ok((Disk::Boot, 2048 + 5)), "a capability reaches the same one");
        assert_eq!(registry::find(&guid(other)), Some((Disk::Data(0), 2048, 100)), "what only the copy has is still its own");
        registry::publish(Disk::Data(1), &disk_of(&[other]));
        assert_eq!(registry::find(&guid(other)), None, "two, and none on the boot disk");
    }
    // One table that says it twice names neither.
    registry::reset_for_tests();
    registry::publish(Disk::Boot, &disk_of(&[GUID, GUID]));
    assert_eq!(registry::find(&guid(GUID)), None);
    registry::reset_for_tests();
    partition::reset_for_tests();
}
