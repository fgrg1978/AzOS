// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A row that logs people in by key has no port while nobody has a key (`login_proof::port_shut`).

use super::first_user::{give, key_of, with_alice};
use super::super::net_caps::caller;
use super::*;
use azos_abi::error::Status;
use azos_abi::invoke::{NET_LISTEN, NODE_BIND, NODE_LISTEN};
use azos_abi::net::SocketKind;
use azos_sched::seed_row::{shim_bind_row, shim_unbind_row};

const SERVICE: u32 = 6950;

/// What a task of `row` gets for a listener by the row's network, and for one made of a socket.
fn asks(row: &[u8]) -> (i64, i64) {
    let s = caller(SERVICE);
    shim_bind_row(SERVICE, crate::seed_row::row_index(row).expect("a row of the test topology"));
    let by_row = s.at(s.authority("listen"), NET_LISTEN, [0; 4], 7640, 0);
    let socket = crate::handlers::sys_socket_typed(SocketKind::TCP4.word(), 0, 0) as u64;
    assert_eq!(s.at(socket, NODE_BIND, [0; 4], 7641, 0), 0);
    let by_socket = s.call(socket, NODE_LISTEN, [0; 3]);
    shim_unbind_row(SERVICE);
    (by_row.min(1), by_socket)
}

/// **A service that asks for its port before anybody has a key gets none, by either way, and gets it with the first key.** It is
/// shut again once the key is removed. A row that logs nobody in is not asked.
///
/// Mutants `login-port-by-row-open`, `login-port-by-socket-open`, `login-port-first-key-unseen`.
#[test]
fn port_waits_for_a_key() {
    const SHUT: (i64, i64) = (Status::CapPerms.to_syscall_ret(), Status::CapPerms.to_syscall_ret());
    const OPEN: (i64, i64) = (1, 0);
    let _g = serial();
    let h = with_alice();
    assert_eq!(asks(b"KEYIN.ELF"), SHUT);
    assert_eq!(asks(b"JOBS.ELF"), OPEN);
    assert_eq!(give(&h, &key_of(1)), Out::ok(()));
    assert_eq!(asks(b"KEYIN.ELF"), OPEN);
    assert_eq!(give(&h, &[0; 32]), Out::ok(()));
    assert_eq!(asks(b"KEYIN.ELF"), SHUT);
    drop(h);
    at_second(0);
    tidy();
}

/// **A listener made while somebody had a key takes nobody in once the last one is gone.** One of another row still does.
///
/// Mutant `login-port-listener-kept`.
#[test]
fn open_listener_follows_the_key() {
    let _g = serial();
    let h = with_alice();
    let s = caller(SERVICE);
    let of = super::super::harness::table_handle(SERVICE, s.authority("listen"));
    let net = azos_caps::cap::Cap::<azos_caps::cap::targets::Net>::from_raw(of);
    let under = azos_caps::cap_store::get_op_scoped(SERVICE, net, CapPerms::WRITE, NET_LISTEN).expect("a table").expect("held").1;
    let conn = azos_net::socket_create_owned(SocketKind::TCP4, SERVICE);
    let takes = |row: &[u8]| {
        shim_bind_row(SERVICE, crate::seed_row::row_index(row).expect("a row of the test topology"));
        let takes = crate::net_cap::accepts(SERVICE, conn, &under);
        shim_unbind_row(SERVICE);
        takes
    };
    assert_eq!(give(&h, &key_of(1)), Out::ok(()));
    assert!(takes(b"KEYIN.ELF"));
    assert_eq!(give(&h, &[0; 32]), Out::ok(()));
    assert!(!takes(b"KEYIN.ELF"));
    assert!(takes(b"JOBS.ELF"));
    azos_net::socket_close(conn);
    drop(h);
    at_second(0);
    tidy();
}

/// A key the signed topology lists opens it too, and it is the row's right to log people in that is asked about, by whatever name.
///
/// Mutants `login-port-signed-key-unseen`, `login-port-every-signer`, `login-port-no-mask-free`.
#[test]
fn port_follows_the_rows_right() {
    let _g = serial();
    reset();
    let shut = |ops: &str, login: &str| {
        let minor = azos_topology::parser::CAPS_FORMAT_MINOR;
        let grant = format!("{{ kind = \"endpoint\", target = \"keys\", perm = \"rw\"{ops} }}");
        let caps = format!("format = \"1.{minor}\"\n[task.ANY.ELF]\ncaps = [\n  {grant},\n]\n{login}");
        let mut topo = Box::new(azos_topology::Topology::empty());
        azos_topology::parse_caps(caps.as_bytes(), &mut topo).expect("CAPS");
        shim_bind_row(SERVICE, 0);
        let shut = crate::login_proof::shut_in(&topo, SERVICE, || false);
        assert!(!crate::login_proof::shut_in(&topo, SERVICE, || true), "the device's own user has a key");
        shim_unbind_row(SERVICE);
        shut
    };
    let alice = format!("[login.alice]\nid = 1\nssh_key = [\"{}\"]\n", "11".repeat(32));
    assert!(shut(", ops = 32768", ""));
    assert!(!shut(", ops = 32768", &alice));
    assert!(shut("", ""), "no mask is every op");
    assert!(!shut(&format!(", ops = {SIGNER_OPS}"), ""), "it signs and lets nobody in");
    tidy();
}
