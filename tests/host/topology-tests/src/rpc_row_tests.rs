// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_abi::cap::{CapKind, CapPerms};
use azos_topology::{default_minimal, PROXY_PREFIX, RPC_IMAGE};

/// **The row is the whole of the server's authority**: it serves the proxy
/// of `decisions` (and only a proxy: `neverallow` pins that), holds the lend
/// right on `decisions` (`WRITE` + `transfer`, no `READ`), and exports it
/// to the class `fleet` exactly when Kconfig `RPC_PEER_NODE` names a
/// peer; only then does it start. `WHY.ELF` calls both endpoints, the
/// local one first (the tool takes the second as the remote one).
///
/// **Canaries.** Give the row `READ` on `endpoint.decisions`: admission
/// refuses the export (it would be the server of that name). Swap the
/// order of `WHY_CAPS`: the order assertion goes red.
#[test]
fn the_rpc_server_row_serves_a_proxy_and_lends_decisions() {
    let t = default_minimal();
    assert_eq!(t.admission_check(), Ok(()));
    host_needs!(crate::optional_row(&t, RPC_IMAGE, azos_limits::USERSPACE_RPCSRV).is_some(), "CONFIG_USERSPACE_RPCSRV=y");
    let ri = t.tasks().iter().position(|r| r.name.as_bytes() == RPC_IMAGE).expect("an RPCSRV.ELF row");
    let row = &t.tasks()[ri];
    let caps = t.caps_of(row);
    assert_eq!(caps.len(), 7, "the proxy, the lend right, the two secrets, the topology view, the device view, the network");
    let proxy = &caps[0];
    assert_eq!((proxy.kind, proxy.perms, proxy.transfer), (CapKind::Endpoint, CapPerms::READ, false));
    assert!(azos_topology::types::endpoint_target(proxy).unwrap().starts_with(PROXY_PREFIX), "the proxy is named as a proxy");
    assert!(t.row_lends(row, b"decisions"), "the lend right on decisions");
    // The handshake's two secrets: the entropy pool and the node key (`READ`
    // on `linkkey` masked to `node_dh`: its own identity, not the board
    // seed the unmasked `READ` returns).
    assert_eq!((caps[2].kind, caps[2].perms, caps[2].target.as_bytes(), caps[2].transfer), (CapKind::Endpoint, CapPerms::READ, &b"entropy"[..], false));
    assert_eq!(caps[2].ops, 0);
    assert_eq!(
        (caps[3].kind, caps[3].perms, caps[3].target.as_bytes(), caps[3].transfer, caps[3].ops),
        (CapKind::Endpoint, CapPerms::READ, &b"linkkey"[..], false, crate::linkkey_mask_seed_tests::linkkey_ops(RPC_IMAGE)),
    );
    // Its view of the topology: the peers, the exports of what it holds.
    assert_eq!(
        (caps[4].kind, caps[4].perms, caps[4].target.as_bytes()),
        (CapKind::MemObj, CapPerms::READ.union(CapPerms::MAP), &b"inspect.rpc"[..])
    );
    assert_eq!(
        (caps[5].kind, caps[5].perms, caps[5].target.as_bytes()),
        (CapKind::MemObj, CapPerms::READ.union(CapPerms::MAP), &b"inspect.device"[..]),
        "this boot's number, the epoch the peers order Hellos by"
    );
    assert_eq!(row.start, azos_limits::RPC_PEER_NODE != 0);
    match azos_limits::RPC_PEER_NODE {
        0 => {
            assert!(t.exports_of(row).is_empty() && t.peers().is_empty(), "no peer, nothing leaves");
        }
        n => {
            let e = t.exports_of(row);
            assert_eq!((e.len(), e[0].endpoint.as_bytes(), e[0].peer.as_bytes()), (1, &b"decisions"[..], &b"fleet"[..]));
            assert_eq!(t.find_peer(b"fleet").unwrap().nodes(), [n as u32]);
        }
    }
    // The caller: the local endpoint, then the proxy, then the kernel's
    // entropy endpoint (READ) that keys the allocator `std` brings.
    let why = t.tasks().iter().find(|r| r.name.as_bytes() == b"WHY.ELF").unwrap();
    let w = t.caps_of(why);
    // `why woke` adds the public introspection region (Kconfig INSPECT).
    let region = azos_limits::INSPECT && !azos_limits::CONSOLE_LOCKDOWN;
    assert_eq!(w.len(), 4 + usize::from(region));
    assert_eq!(azos_topology::types::endpoint_target(&w[0]), Some(&b"decisions"[..]));
    assert_eq!(azos_topology::types::endpoint_target(&w[1]), Some(&b"rpc-decisions"[..]));
    assert!(w[..2].iter().all(|c| c.perms == CapPerms::WRITE && !c.transfer));
    assert_eq!((w[2].kind, w[2].perms), (CapKind::Endpoint, CapPerms::READ));
    // `why crash` reads the dumps beneath `/fat`, read-only, no write tree.
    assert_eq!((w[3].kind, w[3].perms, w[3].target.as_bytes()), (CapKind::Node, CapPerms::READ, &b"/fat"[..]));
    if region {
        assert_eq!(
            (w[4].kind, w[4].perms, w[4].target.as_bytes()),
            (CapKind::MemObj, CapPerms::READ.union(CapPerms::MAP), &b"inspect.public"[..])
        );
    }
    // The server's row comes after the tool's: the proxy is declared by the tool's
    // row first, the local endpoint by the decision server's before both.
    let di = t.tasks().iter().position(|r| r.name.as_bytes() == b"DECISD.ELF").unwrap();
    let wi = t.tasks().iter().position(|r| r.name.as_bytes() == b"WHY.ELF").unwrap();
    assert!(di < wi, "the local endpoint is named first");
}
