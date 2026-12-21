// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::cap::{targets, Cap, CapPerms};
use crate::cap_seed::{seed_one_cap_outcome, SeedOutcome};
use crate::cap_store;
use azos_abi::cap::CapKind;
use azos_topology::{parse_caps, Topology};

use super::cap_seed_bridge_tests::fresh_tid;

/// **Canary.** Remove the `CapKind::Node` arm from
/// `seed_one_cap_outcome`: the seed reads `NoMinter` instead of
/// `Minted`/`Refused`.
#[test]
fn a_file_tree_row_parses_and_mints_only_a_plain_absolute_root() {
    let mut topo = Topology::empty();
    let caps = b"[task.autorun]\ncaps = [ { kind = \"node\", target = \"/fat\", perm = \"rw\" } ]\n";
    assert!(parse_caps(caps, &mut topo).is_ok(), "the file word must parse");
    let tid = fresh_tid();
    let spec = topo.caps_of(&topo.tasks()[0])[0];
    let h = match crate::cap_seed::seed_one_cap_ops(tid, spec.kind, spec.grant_perms(), spec.target.as_str(), spec.ops) {
        SeedOutcome::Minted(h) => h,
        o => panic!("a plain absolute tree root was not minted: {o:?}"),
    };
    let r = cap_store::get(tid, Cap::<targets::File>::from_raw(h), CapPerms::RW)
        .expect("the tree grant resolves with READ and WRITE");
    let mut path = [0; crate::file_cap::TREE_PATH_MAX];
    let len = crate::file_cap::tree_path(r, &mut path).expect("a tree grant");
    assert_eq!(&path[..len], b"/fat");
    for bad in ["fat", "/fat/../etc", "/fat/./x", ""] {
        assert_eq!(seed_one_cap_outcome(tid, CapKind::Node, CapPerms::RW, bad),
                   SeedOutcome::Refused, "{bad:?}");
    }
    assert_eq!(seed_one_cap_outcome(tid, CapKind::Node, CapPerms::RW_DELEGATE, "/fat"),
               SeedOutcome::Refused, "a tree grant cannot carry DUP");
}
