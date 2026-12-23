// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What an asynchronous publisher may lend: priority only, held at the port's ceiling, never inside the real-time band for a server
//! with no declared band, nothing for a server inside it. The graph side is `sync-tests` (`async_lend`).

use azos_sched_core::pi_attr::{async_level, lend_bound_ns, port_attr, port_urge, PiAttr};
use azos_sched_core::sc::Class;

const FLOOR: u32 = 8;
const BASE: u32 = 20;
const RT: fn(u8) -> PiAttr = |p| PiAttr::Rt { prio: p };

fn lend(p: PiAttr, ceiling: u32) -> Option<u32> {
    async_level(p, ceiling, BASE, false, FLOOR)
}

#[test]
fn lend_stops_at_the_ceiling() {
    assert_eq!(lend(RT(9), 12), Some(12), "the port's ceiling did not hold the lend back");
    assert_eq!(lend(PiAttr::Stop, 12), Some(12));
    assert_eq!(lend(PiAttr::Dl { deadline_ns: 5 }, 14), Some(14));
}

#[test]
fn lend_never_passes_the_publisher() {
    assert_eq!(lend(RT(14), 0), Some(14), "the lend is more urgent than its publisher");
    assert_eq!(lend(RT(14), 10), Some(14));
}

#[test]
fn fair_publisher_lends_nothing() {
    assert_eq!(lend(PiAttr::Fair { prio: 0 }, 0), None);
    assert_eq!(lend(PiAttr::Idle, 0), None);
}

#[test]
fn undeclared_server_stays_outside_band() {
    for urgency in 0..FLOOR as u8 {
        assert_eq!(lend(RT(urgency), 0), Some(FLOOR), "a lend of {urgency} entered the band of a server with none declared");
    }
}

#[test]
fn declared_server_is_lent_nothing() {
    for p in [RT(0), RT(3), PiAttr::Stop, PiAttr::Dl { deadline_ns: 1 }] {
        assert_eq!(async_level(p, 0, 6, true, FLOOR), None, "a server admitted at its own level was lent above it");
    }
}

#[test]
fn no_gain_lends_nothing() {
    assert_eq!(lend(RT(25), 0), None, "a lend less urgent than the server's own level was made");
    assert_eq!(lend(RT(20), 0), None);
}

#[test]
fn publisher_urge_follows_class() {
    assert_eq!(port_urge(Class::Stop, 40), 1);
    assert_eq!(port_urge(Class::Dl, 40), 1);
    assert_eq!(port_urge(Class::Rt, 50), 51);
    assert_eq!(port_urge(Class::Rt, 0), 1);
    assert_eq!(port_urge(Class::Rt, 1000), 256, "an urgency past the u8 range was not clamped");
    assert_eq!(port_urge(Class::Fair, 0), 0, "a fair publisher lent");
    assert_eq!(port_urge(Class::Idle, 0), 0);
}

#[test]
fn port_lend_holds_at_floor() {
    let rt50 = port_attr(51).expect("urgency 51 lends");
    assert_eq!(rt50, RT(50));
    assert_eq!(async_level(rt50, 0, 200, false, FLOOR), Some(50));
    for urge in 1..=FLOOR as u16 {
        let attr = port_attr(urge).expect("a nonzero urgency lends");
        assert_eq!(async_level(attr, 0, BASE, false, FLOOR), Some(FLOOR), "urgency {urge} passed the server's floor");
    }
}

#[test]
fn dl_publisher_lends_priority_only() {
    let urge = port_urge(Class::Dl, 3);
    assert_eq!(port_attr(urge), Some(RT(0)), "a deadline publisher lent other than priority 0");
    for u in 0..=u16::MAX {
        assert!(
            !matches!(port_attr(u), Some(PiAttr::Dl { .. } | PiAttr::Stop)),
            "urgency {u} lent a deadline or the stop level"
        );
    }
    assert_eq!(
        async_level(port_attr(urge).unwrap(), 0, BASE, false, FLOOR),
        async_level(PiAttr::Dl { deadline_ns: 5 }, 0, BASE, false, FLOOR)
    );
}

#[test]
fn fair_publisher_port_lends_nothing() {
    assert_eq!(port_attr(port_urge(Class::Fair, 0)), None);
    assert_eq!(port_attr(port_urge(Class::Idle, 255)), None);
}

#[test]
fn lend_bound_caps_one_slice() {
    const SLICE: u64 = 3_000_000;
    assert_eq!(lend_bound_ns(u64::MAX, SLICE), SLICE, "an unbounded lend outlived one fair slice");
    assert_eq!(lend_bound_ns(SLICE + 1, SLICE), SLICE);
    assert_eq!(lend_bound_ns(0, SLICE), SLICE);
    assert_eq!(lend_bound_ns(SLICE, SLICE), SLICE);
    assert_eq!(lend_bound_ns(1_000, SLICE), 1_000);
}

#[test]
fn the_tick_ends_the_lends() {
    let wait = include_str!("../../../../crates/core/sched/src/wait.rs");
    let at = wait.find("pub fn wake_expired_timers(").expect("the tick's timer pass");
    let body = &wait[at..at + wait[at..].find("\n}\n").unwrap()];
    assert!(body.contains("scheduler::async_expire(now_ticks)"), "the tick no longer ends the lends past their bound");
}
