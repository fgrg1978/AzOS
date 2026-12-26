// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_abi::cap::{CapKind, CapPerms};
use azos_topology::default_minimal;

/// **The row is the whole of the gateway's authority**: the lend right on
/// `decisions` (`WRITE` + `transfer`, no `READ`: the receipts and the
/// topics, and the source of the per-query warrants of an export under that
/// name) and `READ` on `entropy` (its ZenohID and the allocator's seed).
/// The row exists, and starts, only with Kconfig `ZENOH_GW`; the built-in
/// topology exports nothing to Zenoh, and the gateway is not the RPC server,
/// so it carries no export at all.
///
/// **Canary.** Give the row `READ` on `endpoint.decisions`: the lend
/// assertion goes red (it would be the server of that name, not a caller).
/// Give it a directory grant (the read-only root): the no-directory
/// assertion goes red.
/// With `ZENOH_GW` off the test checks only that no row exists.
#[test]
fn the_gateway_row_calls_decisions_and_reads_entropy() {
    let t = default_minimal();
    assert_eq!(t.admission_check(), Ok(()));
    let row = t.tasks().iter().find(|r| r.name.as_bytes() == azos_topology::builder::TASK_ZENOHD_IMAGE);
    assert_eq!(row.is_some(), azos_topology::builder::ZENOH_GW_ROW, "a row exactly when Kconfig ZENOH_GW");
    host_needs!(azos_topology::builder::ZENOH_GW_ROW, "CONFIG_ZENOH_GW=y");
    let row = row.expect("the row the option adds");
    let caps = t.caps_of(row);
    assert_eq!(caps.len(), 4);
    assert!(caps[..3].iter().all(|c| c.kind == CapKind::Endpoint), "no directory: the gateway opens no file (its configuration is Kconfig)");
    assert!(t.row_lends(row, b"decisions"), "the lend right on decisions");
    assert_eq!((caps[2].kind, caps[2].perms, caps[2].transfer), (CapKind::Endpoint, CapPerms::READ, false));
    assert_eq!(caps[2].target.as_bytes(), b"entropy");
    assert!(row.start, "the kernel starts it with the row");
    assert!(t.exports_of(row).is_empty(), "exports with a key belong to a signed topology's RPC row");
}

/// The relay of the QUIC link (`userspace/lib/quic`, Kconfig `RPC_QUIC`): its
/// row is its whole authority, `READ` on `entropy` and its UDP ports. No lend right, no export, no endpoint
/// it serves: the QUIC stack and its TLS hold nothing the RPC server's
/// lend rights are. It starts with the row and is restarted on failure.
/// The row exists exactly with `RPC_QUIC`.
///
/// **Canary.** Give the row a `WRITE` on `decisions`: the capability count
/// goes red. With `RPC_QUIC` off the test checks only that no row exists.
#[test]
fn the_relay_row_reads_entropy_and_holds_nothing_else() {
    let t = default_minimal();
    assert_eq!(t.admission_check(), Ok(()));
    let row = t.tasks().iter().find(|r| r.name.as_bytes() == azos_topology::builder::TASK_RPCQUIC_IMAGE);
    assert_eq!(row.is_some(), azos_topology::builder::RPCQUIC_ROW, "a row exactly when Kconfig RPC_QUIC");
    host_needs!(azos_topology::builder::RPCQUIC_ROW, "CONFIG_RPC_QUIC=y");
    let row = row.expect("the row the option adds");
    let caps = t.caps_of(row);
    assert_eq!(caps.len(), 2, "entropy and the network");
    assert_eq!((caps[0].kind, caps[0].perms, caps[0].transfer), (CapKind::Endpoint, CapPerms::READ, false));
    assert_eq!(caps[0].target.as_bytes(), b"entropy");
    assert!(row.start, "the kernel starts it with the row");
    assert!(t.exports_of(row).is_empty(), "the relay exports nothing: the RPC server does");
    assert!(!t.row_lends(row, b"decisions"));
}
