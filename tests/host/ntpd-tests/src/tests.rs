// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::pace::Pace;
use crate::select::{select, Candidate, MAX};
use crate::servers::{parse_list, Heard, Servers};
use crate::wire::{self, Refused, Reply};

const S: i128 = 1_000_000_000;
const MS: i128 = 1_000_000;
const EPOCH: i128 = 2_208_988_800;
/// The wall clock when the request left.
const NOW: i128 = 1_800_000_000 * S;
const ORIGIN: u64 = 0x1122_3344_5566_7788;
const OTHER: u64 = 0x8877_6655_4433_2211;
const ONE: [u8; 4] = [10, 0, 0, 1];
const TWO: [u8; 4] = [10, 0, 0, 2];

/// An NTP stamp (32.32, seconds since 1900 modulo 2^32) of a Unix time.
fn stamp(unix_ns: i128) -> u64 {
    let secs = unix_ns.div_euclid(S) + EPOCH;
    let frac = (unix_ns.rem_euclid(S) << 32) / S;
    (((secs as u64) & 0xffff_ffff) << 32) | frac as u64
}

/// A server reply to the request whose transmit stamp was `origin`: NTPv4, mode 4, stratum 2.
fn reply(origin: u64, t2: i128, t3: i128) -> [u8; 48] {
    let mut p = [0u8; 48];
    p[0] = (4 << 3) | 4;
    p[1] = 2;
    p[24..32].copy_from_slice(&origin.to_be_bytes());
    p[32..40].copy_from_slice(&stamp(t2).to_be_bytes());
    p[40..48].copy_from_slice(&stamp(t3).to_be_bytes());
    p
}

fn good(origin: u64) -> [u8; 48] {
    reply(origin, NOW + 5 * S + 10 * MS, NOW + 5 * S + 11 * MS)
}

fn kiss(origin: u64, code: &[u8; 4]) -> [u8; 48] {
    let mut p = good(origin);
    p[1] = 0;
    p[12..16].copy_from_slice(code);
    p
}

fn cand(id: u8, offset_ms: i64, dist_ms: u64, configured: bool) -> Candidate {
    Candidate { id, offset_ns: offset_ms * 1_000_000, delay_ns: dist_ms * 2_000_000, root_dist_ns: dist_ms * 1_000_000, configured }
}

const HOUR_MS: i64 = 3_600_000;

fn asked(s: &mut Servers, i: usize, origin: u64) {
    s.sent(i, origin, NOW, 1_000_000_000);
}

fn hear(s: &mut Servers, from: [u8; 4], buf: &[u8]) -> Heard {
    s.hear(from, 123, buf, NOW + 21 * MS, 1_000_000_000 + 21_000_000)
}

#[test]
fn request_is_client_mode() {
    let p = wire::request(ORIGIN);
    assert_eq!(p.len(), 48);
    assert_eq!(p[0], (4 << 3) | 3, "version 4, mode client, no leap warning");
    assert_eq!(&p[40..48], &ORIGIN.to_be_bytes(), "the transmit stamp is the nonce a reply must echo");
    assert_eq!(&p[1..40], &[0; 39], "all fields between the header byte and transmit stamp");
}

#[test]
fn reply_matching_origin_is_measured() {
    let mut p = good(ORIGIN);
    p[4..8].copy_from_slice(&0x8000u32.to_be_bytes());
    p[8..12].copy_from_slice(&0x1_0000u32.to_be_bytes());
    let r = wire::parse(&p, ORIGIN, NOW).expect("the reply answers the request");
    assert!((r.t2_ns - (NOW + 5 * S + 10 * MS)).abs() <= 1);
    assert!((r.t3_ns - (NOW + 5 * S + 11 * MS)).abs() <= 1);
    assert_eq!((r.root_delay_ns, r.root_disp_ns), (500_000_000, 1_000_000_000), "16.16 seconds");
}

/// **Canary.** `ntp-origin-ts-skip-canary` accepts a reply of any origin.
#[test]
fn forged_origin_is_refused() {
    assert_eq!(wire::parse(&good(OTHER), ORIGIN, NOW), Err(Refused::Origin));
}

#[test]
fn kiss_needs_the_origin() {
    assert_eq!(wire::parse(&kiss(OTHER, b"DENY"), ORIGIN, NOW), Err(Refused::Origin), "an off-path kiss is a forged packet");
    assert_eq!(wire::parse(&kiss(ORIGIN, b"RATE"), ORIGIN, NOW), Err(Refused::Kiss(*b"RATE")));
}

#[test]
fn alarm_and_stratum_are_refused() {
    let p = good(ORIGIN);
    let check = |edit: &dyn Fn(&mut [u8; 48]), want: Refused| {
        let mut q = p;
        edit(&mut q);
        assert_eq!(wire::parse(&q, ORIGIN, NOW), Err(want));
    };
    check(&|q| q[0] = (3 << 6) | (4 << 3) | 4, Refused::Unsynchronised);
    check(&|q| q[1] = 16, Refused::Stratum);
    check(&|q| q[0] = (4 << 3) | 3, Refused::NotServerMode);
    check(&|q| q[0] = (2 << 3) | 4, Refused::Version);
    check(&|q| q[40..48].fill(0), Refused::ZeroStamp);
    check(&|q| q[32..40].fill(0), Refused::ZeroStamp);
    assert_eq!(wire::parse(&p[..47], ORIGIN, NOW), Err(Refused::Short));
    let old = reply(ORIGIN, 1_500_000_000 * S, 1_500_000_000 * S);
    assert_eq!(wire::parse(&old, ORIGIN, NOW), Err(Refused::Implausible), "before 2020");
    let held = reply(ORIGIN, NOW + MS, NOW);
    assert_eq!(wire::parse(&held, ORIGIN, NOW), Err(Refused::Hold), "sent before it was received");
}

#[test]
fn era_follows_the_wall_clock() {
    let t = 2_300_000_000 * S;
    for pivot in [t - 1_000 * S, NOW] {
        assert!((wire::to_unix_ns(stamp(t), pivot) - t).abs() <= 1, "a stamp past 2036 wraps; the nearest era to the clock is read");
    }
    assert!((wire::to_unix_ns(stamp(NOW), NOW) - NOW).abs() <= 1);
}

#[test]
fn measure_gives_offset_and_delay() {
    let t2 = NOW + 5 * S + 10 * MS;
    let r = Reply { root_delay_ns: 0, root_disp_ns: 0, t2_ns: t2, t3_ns: t2 + MS };
    let (offset, delay) = wire::measure(NOW, (21 * MS) as u64, &r);
    assert_eq!((offset as i128, delay as i128), (5 * S, 20 * MS), "server 5 s ahead over a 20 ms path");
}

/// **Canary.** `ntpd-no-intersection-canary` takes every server as agreeing.
#[test]
fn liar_is_outvoted() {
    let c = [cand(0, 0, 50, true), cand(1, 1, 50, true), cand(2, -2, 50, true), cand(3, HOUR_MS, 50, true)];
    let got = select(&c, 1).expect("three of four agree");
    assert_eq!(got.survivors, 3, "the server an hour off is a falseticker");
    assert!(got.offset_ns.abs() < 10_000_000, "the offset is one of the three honest ones");
}

#[test]
fn no_majority_gives_nothing() {
    assert_eq!(select(&[cand(0, 0, 50, true), cand(1, HOUR_MS, 50, true)], 1), None, "two that disagree: neither is believed");
}

#[test]
fn one_server_is_enough() {
    let got = select(&[cand(0, 10, 50, true)], 1).expect("a single server");
    assert_eq!((got.id, got.offset_ns, got.survivors), (0, 10_000_000, 1));
}

/// **Canary.** `ntpd-min-sources-ignored-canary` takes one server for any floor.
#[test]
fn min_sources_is_honoured() {
    assert_eq!(select(&[cand(0, 10, 50, true)], 2), None, "one server is fewer than the two asked for");
    assert!(select(&[cand(0, 10, 50, true), cand(1, 12, 50, true)], 2).is_some());
}

#[test]
fn far_server_is_not_fit() {
    assert_eq!(select(&[cand(0, 10, 2_000, true)], 1), None, "its distance to the reference is above 1 s");
    assert_eq!(select(&[], 1), None);
}

#[test]
fn closest_root_distance_is_chosen() {
    let got = select(&[cand(0, 10, 80, true), cand(1, 12, 20, true)], 1).expect("they agree");
    assert_eq!((got.id, got.offset_ns), (1, 12_000_000));
}

/// **Canary.** `ntp-dhcp-majority-canary` counts the servers a lease names as configured ones.
#[test]
fn lease_cannot_carry_the_vote() {
    let c = [cand(0, HOUR_MS, 50, true), cand(1, HOUR_MS + 1, 50, false), cand(2, HOUR_MS - 1, 50, false), cand(3, 0, 50, true)];
    assert_eq!(select(&c, 1), None, "two leased servers and one configured one agree on an hour off: not believed");
}

#[test]
fn leased_server_follows_the_vote() {
    let honest = [cand(0, 0, 50, true), cand(1, 1, 50, true), cand(2, 2, 50, false)];
    assert_eq!(select(&honest, 1).map(|g| g.survivors), Some(3));
    let liar = [cand(0, 0, 50, true), cand(1, 1, 50, true), cand(2, HOUR_MS, 50, false)];
    let got = select(&liar, 1).expect("the configured ones agree");
    assert_eq!((got.survivors, got.id), (2, 0), "a leased liar is outvoted");
}

#[test]
fn parse_list_accepts_quads() {
    let (list, n) = parse_list(b"10.0.0.1, 192.168.1.2").expect("two addresses");
    assert_eq!((n, list[0], list[1]), (2, ONE, [192, 168, 1, 2]));
    assert_eq!(parse_list(b"").map(|l| l.1), Some(0));
    assert_eq!(parse_list(b"  ").map(|l| l.1), Some(0));
    for bad in [&b"time.example.org"[..], b"1.2.3.256", b"1.2.3", b"0.0.0.0", b"10.0.0.1,10.0.0.1", b"10.0.0.1,", b"1.2.3.4.5", b"01.2.3.4x"] {
        assert!(parse_list(bad).is_none(), "{:?}", core::str::from_utf8(bad));
    }
    let nine = b"1.1.1.1,1.1.1.2,1.1.1.3,1.1.1.4,1.1.1.5,1.1.1.6,1.1.1.7,1.1.1.8,1.1.1.9";
    assert!(parse_list(nine).is_none(), "at most {MAX}");
    assert_eq!(parse_list(&nine[..nine.len() - 8]).map(|l| l.1), Some(MAX));
}

#[test]
fn reply_from_stranger_is_ignored() {
    let mut s = Servers::new(&[ONE, TWO]);
    asked(&mut s, 0, ORIGIN);
    assert_eq!(hear(&mut s, [10, 0, 0, 9], &good(ORIGIN)), Heard::Stray, "not a server we asked");
    assert_eq!(s.hear(ONE, 124, &good(ORIGIN), NOW, 2_000_000_000), Heard::Stray, "not from port 123");
    assert_eq!(hear(&mut s, TWO, &good(ORIGIN)), Heard::Stray, "nothing is in flight to the second server");
    match hear(&mut s, ONE, &good(ORIGIN)) {
        Heard::Measured { id: 0, offset_ns, delay_ns } => {
            assert!((offset_ns as i128 - 5 * S).abs() <= 2, "{offset_ns}");
            assert!((delay_ns as i128 - 20 * MS).abs() <= 2, "{delay_ns}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(hear(&mut s, ONE, &good(ORIGIN)), Heard::Stray, "a replayed reply finds no request in flight");
}

#[test]
fn kiss_stops_only_its_server() {
    let mut s = Servers::new(&[ONE, TWO]);
    asked(&mut s, 0, ORIGIN);
    asked(&mut s, 1, OTHER);
    assert_eq!(hear(&mut s, ONE, &kiss(ORIGIN, b"DENY")), Heard::Dropped(0));
    assert!(matches!(hear(&mut s, TWO, &good(OTHER)), Heard::Measured { id: 1, .. }));
    s.begin();
    assert!(!s.due(0) && s.due(1), "the server that refused us is not asked again");
}

#[test]
fn forged_kiss_changes_nothing() {
    let mut s = Servers::new(&[ONE]);
    asked(&mut s, 0, ORIGIN);
    assert_eq!(hear(&mut s, ONE, &kiss(OTHER, b"DENY")), Heard::Refused(Refused::Origin));
    assert!(s.waiting(), "the request is still in flight");
    assert!(matches!(hear(&mut s, ONE, &good(ORIGIN)), Heard::Measured { .. }), "the real answer still counts");
    s.begin();
    assert!(s.due(0));
}

#[test]
fn rate_kiss_slows_with_doubling() {
    let mut s = Servers::new(&[ONE]);
    asked(&mut s, 0, ORIGIN);
    assert_eq!(hear(&mut s, ONE, &kiss(ORIGIN, b"RATE")), Heard::Slowed(0));
    s.begin();
    assert!(!s.due(0), "one round is skipped");
    s.begin();
    assert!(s.due(0));
    asked(&mut s, 0, ORIGIN);
    assert_eq!(hear(&mut s, ONE, &kiss(ORIGIN, b"RATE")), Heard::Slowed(0));
    for _ in 0..2 {
        s.begin();
        assert!(!s.due(0), "the second RATE skips two rounds");
    }
    s.begin();
    assert!(s.due(0));
}

#[test]
fn unanswered_request_is_waiting() {
    let mut s = Servers::new(&[ONE, TWO]);
    assert!(!s.waiting());
    asked(&mut s, 0, ORIGIN);
    assert!(s.waiting());
    hear(&mut s, ONE, &good(ORIGIN));
    assert!(!s.waiting());
    s.begin();
    assert!(!s.waiting());
}

#[test]
fn candidates_hold_one_per_server() {
    let mut s = Servers::new(&[ONE, TWO]);
    asked(&mut s, 0, ORIGIN);
    asked(&mut s, 1, OTHER);
    hear(&mut s, ONE, &good(ORIGIN));
    hear(&mut s, TWO, &good(OTHER));
    let mut out = [cand(9, 0, 0, false); MAX];
    assert_eq!(s.candidates(&mut out), 2);
    assert_eq!((out[0].id, out[1].id), (0, 1));
    assert!(out[0].configured && out[1].configured);
    s.begin();
    assert_eq!(s.candidates(&mut out), 0, "a new round forgets the last one's answers");
}

#[test]
fn retry_doubles_to_the_interval() {
    let mut p = Pace::new();
    let waits: Vec<u64> = (0..8).map(|_| p.after(false, 1024)).collect();
    assert_eq!(waits, [16, 32, 64, 128, 256, 512, 1024, 1024]);
    assert_eq!(p.after(true, 1024), 1024);
    assert_eq!(p.after(false, 1024), 16, "a measurement starts the retries over");
    let mut short = Pace::new();
    assert_eq!((short.after(false, 64), short.after(false, 64), short.after(false, 64)), (16, 32, 64));
}
