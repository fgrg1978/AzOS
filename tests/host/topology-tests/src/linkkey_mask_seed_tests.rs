// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::cap::CapPerms;
use crate::cap_seed::{seed_one_cap_ops, SeedOutcome};
use crate::cap_store;
use azos_abi::cap::CapKind;

use super::cap_seed_bridge_tests::fresh_tid;

/// The ops of `linkkey` each holder's row may call, by name in the op table:
/// the companion link (`autorun`) its three, the services what their protocol needs.
pub(super) fn linkkey_ops(row: &[u8]) -> u64 {
    let bit = |name| 1u64 << azos_devif::LinkKeyIdl::OPS.iter().find(|o| o.name == name).unwrap().op;
    match row {
        b"autorun" => bit("companion_pk") | bit("link_dh"),
        b"MCPD.ELF" | b"ZENOHD.ELF" => bit("peer_pk") | bit("node_dh"),
        b"RPCSRV.ELF" => bit("node_dh"),
        _ => panic!("unexpected linkkey holder"),
    }
}

/// The op mask of the `linkkey` capability `tid` holds.
fn linkkey_mask(tid: u32) -> Option<u64> {
    cap_store::with_table(tid, |t| {
        let h = t.lookup_where(azos_abi::cap::ty::ENDPOINT, |r, _, _| {
            crate::endpoint::host_key_of_ref(r) == Some(azos_devif::key::LINK_KEY)
        })?;
        Some(t.hosted_op_mask(h))
    })
    .flatten()
}

/// **Seeded from the built-in topology, every row that holds `linkkey` holds
/// it masked to its [`linkkey_ops`].** The
/// `ops` of each row's grant reaches the capability the kernel mints
/// (`seed_one_cap_ops`, what the loader and the spawn path call).
///
/// **Canary.** Seed with `ops` 0 (the loader forgetting `cap.ops`): the
/// identity rows read all ops.
#[test]
fn identity_rows_seed_node_dh() {
    let _g = crate::harness::serial();
    crate::endpoint::__endpoint_reset_for_tests();
    let topo = azos_topology::default_minimal();
    let mut seen = 0;
    // Only the rows that hold the grant: a task id is a scarce slot here.
    for row in topo.tasks().iter().filter(|r| topo.caps_of(r).iter().any(|c| c.target.as_bytes() == b"linkkey")) {
        let tid = fresh_tid();
        // Only the grant under test: seeding a whole row would leave its
        // devices and endpoints behind for the suites that count them.
        for cap in topo.caps_of(row).iter().filter(|c| c.target.as_bytes() == b"linkkey") {
            let _ = seed_one_cap_ops(tid, cap.kind, cap.grant_perms(), cap.target.as_str(), cap.ops);
        }
        if let Some(m) = linkkey_mask(tid) {
            seen += 1;
            assert_eq!(m, linkkey_ops(row.name.as_bytes()), "{:?}", row.name.as_bytes());
        }
    }
    let want = 1 // the link task
        + usize::from(azos_limits::USERSPACE_RPCSRV)
        + usize::from(azos_topology::builder::MCP_BRIDGE_ROW) + usize::from(azos_topology::builder::ZENOH_GW_ROW);
    assert_eq!(seen, want);
}

/// **The SSH server's `keys` grant reaches the capability the kernel mints
/// with its mask**: `generate`, `public` and `sign`, and the rights `READ` and
/// `WRITE`, so `import`, `derive`, `wrap` and `destroy` are refused before the
/// keystore runs.
///
/// **Canary.** Seed with `ops` 0 (the loader forgetting `cap.ops`): the mask
/// reads every op.
#[test]
fn the_ssh_row_is_seeded_with_the_signer_mask() {
    let _g = crate::harness::serial();
    crate::endpoint::__endpoint_reset_for_tests();
    let topo = azos_topology::default_minimal();
    let row = topo.tasks().iter().find(|r| r.name.as_bytes() == azos_topology::builder::TASK_SSHD_IMAGE);
    assert_eq!(row.is_some(), azos_topology::builder::SSHD_ROW);
    host_needs!(azos_topology::builder::SSHD_ROW, "CONFIG_SSHD=y");
    let row = row.expect("the row the option adds");
    let tid = fresh_tid();
    let mut minted = 0;
    for cap in topo.caps_of(row).iter().filter(|c| c.target.as_bytes() == b"keys") {
        assert!(matches!(
            seed_one_cap_ops(tid, cap.kind, cap.grant_perms(), cap.target.as_str(), cap.ops),
            SeedOutcome::Minted(_)
        ));
        minted += 1;
    }
    assert_eq!(minted, 1);
    let mask = cap_store::with_table(tid, |t| {
        let h = t.lookup_where(azos_abi::cap::ty::ENDPOINT, |r, _, _| {
            crate::endpoint::host_key_of_ref(r) == Some(azos_devif::key::KEYS)
        })?;
        Some(t.hosted_op_mask(h))
    })
    .flatten();
    assert_eq!(mask, Some(azos_topology::builder::KEYS_SSH_OPS));
}

/// An `ops` mask names ops of a kernel-hosted interface, or op classes of a
/// device (`ops_class_tests`), and nothing else: on a task's endpoint, a
/// directory or a queue it is refused (an `OP_MASK` of another kind would be
/// read as op classes), as is a mask on a target that names no interface. The same grants without the mask mint.
///
/// **Canary.** Drop the check in `seed_one_cap_ops`: the task's endpoint
/// mints a capability no call can ever use.
#[test]
fn a_mask_is_refused_where_it_means_nothing() {
    let _g = crate::harness::serial();
    crate::endpoint::__endpoint_reset_for_tests();
    let tid = fresh_tid();
    let grants = [
        (CapKind::Endpoint, CapPerms::READ, "endpoint.svc"),
        (CapKind::Endpoint, CapPerms::READ, "nothing.0"),
        (CapKind::Node, CapPerms::RW, "/fat"),
        (CapKind::Queue, CapPerms::RW, "nicq.0"),
    ];
    for (kind, perms, target) in grants {
        assert_eq!(seed_one_cap_ops(tid, kind, perms, target, 4), SeedOutcome::Refused, "{target}");
    }
    assert!(matches!(seed_one_cap_ops(tid, CapKind::Endpoint, CapPerms::READ, "linkkey", 4), SeedOutcome::Minted(_)));
    assert!(matches!(seed_one_cap_ops(tid, CapKind::Endpoint, CapPerms::READ, "endpoint.svc", 0), SeedOutcome::Minted(_)));
}
