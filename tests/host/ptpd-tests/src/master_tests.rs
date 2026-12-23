// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which grandmasters the port follows and which it offers as trusted.

use crate::masters::{self, Masters};
use crate::port::{Config, Event, Port};
use crate::wire::{self, flag, mt, Announce, MSG_MAX, PortId, TS_1588};

const SLAVE: [u8; 8] = [0x5A; 8];
const GM_A: [u8; 8] = [0xA1; 8];
const GM_B: [u8; 8] = [0xB2; 8];
const SEC: u64 = 1_000_000_000;

struct Quiet {
    events: Vec<Event>,
}

impl crate::port::Host for Quiet {
    fn send(&mut self, _: &[u8]) -> Option<i128> {
        Some(0)
    }
    fn sample(&mut self, _: i64, _: u64, _: bool) -> crate::port::Sampled {
        crate::port::Sampled::Slewed
    }
    fn event(&mut self, e: Event) {
        self.events.push(e);
    }
}

fn announce(gm: [u8; 8], seq: u16) -> Vec<u8> {
    let a = Announce {
        utc_offset: 37,
        priority1: 128,
        class: 6,
        accuracy: 0x21,
        variance: 0x4E5D,
        priority2: 128,
        identity: gm,
        steps_removed: 0,
        time_source: 0x20,
    };
    let mut h = wire::Header::new(TS_1588, mt::ANNOUNCE, 0, PortId { clock: gm, port: 1 }, seq);
    h.flags = flag::PTP_TIMESCALE | flag::UTC_OFFSET_VALID;
    h.log_interval = 0;
    let mut out = [0u8; MSG_MAX];
    let n = wire::encode_announce(&mut out, &h, &a);
    out[..n].to_vec()
}

fn port(m: Masters) -> Port {
    Port::new(Config { domain: 0, identity: SLAVE, masters: m })
}

/// Two Announces so a master qualifies.
fn hear(p: &mut Port, q: &mut Quiet, gm: [u8; 8]) {
    for (i, now) in [SEC, 2 * SEC].into_iter().enumerate() {
        p.rx(q, now, 0, &announce(gm, i as u16));
    }
}

fn followed(q: &Quiet) -> Vec<[u8; 8]> {
    q.events.iter().filter_map(|e| if let Event::Master(id) = e { Some(*id) } else { None }).collect()
}

/// An Announce from a grandmaster the row leaves out selects nothing and is said once; a listed one is followed.
/// **Canary:** `ptp-master-any-canary` follows any grandmaster.
#[test]
fn unlisted_master_is_ignored() {
    let mut q = Quiet { events: Vec::new() };
    let mut p = port(Masters::new(&[GM_A], &[]));
    hear(&mut p, &mut q, GM_B);
    assert!(followed(&q).is_empty(), "not listed: never selected");
    assert_eq!(q.events, vec![Event::Ignored(GM_B)], "said once, not once per Announce");
    hear(&mut p, &mut q, GM_A);
    assert_eq!(followed(&q), vec![GM_A]);
}

/// No list follows any grandmaster, and the zero identity none.
#[test]
fn no_list_follows_any_master() {
    let mut q = Quiet { events: Vec::new() };
    let mut p = port(Masters::ANY);
    hear(&mut p, &mut q, GM_B);
    assert_eq!(followed(&q), vec![GM_B]);
    assert!(!Masters::ANY.follows(&[0; 8]) && !Masters::NONE.follows(&GM_A) && !Masters::NONE.follows(&[0; 8]));
}

/// The list parses as the kernel publishes it, and a bad entry ends it.
#[test]
fn view_list_parses_strictly() {
    let mut out = [[0u8; 8]; masters::MAX];
    assert_eq!(masters::parse_list(b"a1a1a1a1a1a1a1a1,B2b2B2b2b2b2b2b2", &mut out), 2);
    assert_eq!((out[0], out[1]), (GM_A, GM_B));
    assert_eq!(masters::parse_list(b"a1a1a1a1a1a1a1a1,zz", &mut out), 1);
    assert_eq!(masters::parse_list(b"a1a1a1a1a1a1a1a", &mut out), 0, "15 digits");
    assert_eq!(masters::parse_list(b"", &mut out), 0);
    let many = vec!["a1a1a1a1a1a1a1a1"; masters::MAX + 3].join(",");
    assert_eq!(masters::parse_list(many.as_bytes(), &mut out), masters::MAX);
    assert_eq!(masters::MAX, azos_topology::CLOCK_IDENTITIES, "the view carries what the row can list");
}

/// Only the master the row names as trusted is offered under the pinned label.
#[test]
fn only_pinned_master_trusted() {
    let m = Masters::new(&[GM_A, GM_B], &[GM_A]);
    assert!(m.trusts(&GM_A) && !m.trusts(&GM_B) && !m.trusts(&[0; 8]));
    assert!(!Masters::ANY.trusts(&GM_A));
}
