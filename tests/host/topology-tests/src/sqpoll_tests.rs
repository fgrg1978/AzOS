// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_topology::{default_minimal, parse_caps, MaybeStr, ParseError, Topology};

/// **`sqpoll_idle_ms` reaches the row it is declared on, and only that
/// row**: a task that does not declare it gets 0 (no SQ poller), and a
/// value past `u32` is refused, not truncated.
///
/// **Canaries.** Drop the reset to 0 when a new `[task.*]` section starts:
/// `b` inherits `a`'s 20. Drop `set_last_task_sqpoll_idle_ms` from the
/// final commit: `c` reads 0 while it declares 7.
#[test]
fn sqpoll_idle_ms_is_per_row_and_off_by_default() {
    let mut topo = Topology::empty();
    let caps = b"[task.a]\nsqpoll_idle_ms = 20\ncaps = []\n[task.b]\ncaps = []\n";
    parse_caps(caps, &mut topo).unwrap();
    assert_eq!(topo.tasks()[0].sqpoll_idle_ms, 20);
    assert_eq!(topo.tasks()[1].sqpoll_idle_ms, 0, "b inherited a's poller");

    let mut topo = Topology::empty();
    parse_caps(b"[task.c]\ncaps = []\nsqpoll_idle_ms = 7\n", &mut topo).unwrap();
    assert_eq!(topo.tasks()[0].sqpoll_idle_ms, 7, "the last row's value was dropped");

    let mut topo = Topology::empty();
    assert_eq!(
        parse_caps(b"[task.d]\nsqpoll_idle_ms = 4294967296\n", &mut topo),
        Err(ParseError::BadValue)
    );
}

/// The built-in topology permits no SQ poller unless `sqpoll-bench` is on.
#[test]
fn the_default_topology_permits_no_sq_poller() {
    let topo = default_minimal();
    let autorun = topo.find_task(&MaybeStr::from_bytes(b"autorun")).expect("autorun");
    #[cfg(not(feature = "sqpoll-bench"))]
    assert_eq!(autorun.sqpoll_idle_ms, 0);
    #[cfg(feature = "sqpoll-bench")]
    assert_eq!(autorun.sqpoll_idle_ms, 20);
    for row in topo.tasks().iter().filter(|t| t.name != autorun.name) {
        let child = cfg!(all(feature = "sqpoll-bench", feature = "ipc-endpoint-canary")) && row.name.as_bytes() == b"ABICHILD.ELF";
        assert_eq!(row.sqpoll_idle_ms, if child { 7 } else { 0 });
    }
}
