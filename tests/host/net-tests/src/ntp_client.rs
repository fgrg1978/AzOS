// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The NTP client over the recording wire.

use super::NET_SERIAL as SERIAL;
use super::{arp, inbound, ip, ntp, raw, wire};

const OUR_IP: [u8; 4] = [10, 0, 0, 2];
const SERVER_IP: [u8; 4] = [10, 0, 0, 123];
const SERVER_MAC: [u8; 6] = [0x02, 0x12, 0x33, 0x44, 0x55, 0x66];
const ATTACKER_IP: [u8; 4] = [10, 0, 0, 66];

const PROTO_UDP: u8 = 17;
const NTP_PORT: u16 = 123;
const NTP_CLIENT_PORT: u16 = 1123;
const NTP_PKT: usize = 48;
const ORIGINATE: usize = 24;
const TRANSMIT: usize = 40;

/// 2020-01-01 in the NTP epoch, comfortably above the plausibility floor.
const PLAUSIBLE_NTP_SEC: u32 = 3_786_825_600;

#[test]
fn ntp_timeout_follows_tick_rate() {
    for freq in [4_000_000u64, 10_000_000, 54_000_000, 1_000_000_000] {
        assert_eq!(ntp::poll_timeout_ticks(freq, 0), 2 * freq, "first poll lasts 2 s at {freq} Hz");
        assert_eq!(ntp::poll_timeout_ticks(freq, 2), 4 * freq, "each retry adds 1 s at {freq} Hz");
    }
}

fn begin() -> std::sync::MutexGuard<'static, ()> {
    let g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    inbound::reset();
    raw::reset();
    // NTP state an earlier test left (a leased server beats the configured one) must not answer here.
    ntp::reset_for_tests();
    azos_drv_irqchip::clint::set_test_time(500_000);
    arp::insert(SERVER_IP, SERVER_MAC);
    arp::insert(ATTACKER_IP, SERVER_MAC);
    ntp::set_ntp_server(SERVER_IP);
    g
}

/// The nonce our request carried, read off the wire the way the server
/// reads it.
fn nonce_from_the_wire() -> Option<[u8; 8]> {
    wire::sent().iter().find_map(|s| {
        if s.proto != PROTO_UDP || s.payload.len() < 8 + NTP_PKT { return None; }
        if u16::from_be_bytes([s.payload[2], s.payload[3]]) != NTP_PORT { return None; }
        let pkt = &s.payload[8..];
        let mut n = [0u8; 8];
        n.copy_from_slice(&pkt[TRANSMIT..TRANSMIT + 8]);
        Some(n)
    })
}

/// How the far end should answer. Data, not a closure, so it lives in a
/// static — same shape as the DNS harness.
#[derive(Clone, Copy)]
struct Reply {
    src_ip: [u8; 4],
    src_port: u16,
    li_vn_mode: u8,
    stratum: u8,
    /// `None` echoes our real nonce; `Some` forges one.
    nonce: Option<[u8; 8]>,
    transmit_sec: u32,
}

static PLAN: std::sync::Mutex<Vec<Reply>> = std::sync::Mutex::new(Vec::new());

fn plan(rs: &[Reply]) {
    *PLAN.lock().unwrap() = rs.iter().rev().copied().collect();
    inbound::on_poll(answer_from_plan);
}

fn answer_from_plan() {
    let ours = match nonce_from_the_wire() {
        Some(n) => n,
        None => return,
    };
    let replies: Vec<Reply> = {
        let mut g = PLAN.lock().unwrap();
        let mut v: Vec<Reply> = g.drain(..).collect();
        v.reverse();
        v
    };
    for r in replies {
        let mut pkt = [0u8; NTP_PKT];
        pkt[0] = r.li_vn_mode;
        pkt[1] = r.stratum;
        pkt[ORIGINATE..ORIGINATE + 8].copy_from_slice(&r.nonce.unwrap_or(ours));
        pkt[TRANSMIT..TRANSMIT + 4].copy_from_slice(&r.transmit_sec.to_be_bytes());

        let mut u = Vec::new();
        u.extend_from_slice(&r.src_port.to_be_bytes());
        u.extend_from_slice(&NTP_CLIENT_PORT.to_be_bytes());
        u.extend_from_slice(&((8 + NTP_PKT) as u16).to_be_bytes());
        u.extend_from_slice(&[0, 0]); // RFC 768: no checksum on IPv4
        u.extend_from_slice(&pkt);

        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&((20 + u.len()) as u16).to_be_bytes());
        p[8] = 64;
        p[9] = PROTO_UDP;
        p[12..16].copy_from_slice(&r.src_ip);
        p[16..20].copy_from_slice(&OUR_IP);
        let ck = ip::checksum(&p[..20]);
        p[10..12].copy_from_slice(&ck.to_be_bytes());
        p.extend_from_slice(&u);
        inbound::push_ipv4(&p);
    }
}

fn good() -> Reply {
    Reply {
        src_ip: SERVER_IP,
        src_port: NTP_PORT,
        li_vn_mode: 0x24, // LI=0, VN=4, mode=4 (server)
        stratum: 2,
        nonce: None,
        transmit_sec: PLAUSIBLE_NTP_SEC,
    }
}

// ── header_acceptable: a pure function, tested directly ──────────────────

fn header(li_vn_mode: u8, stratum: u8) -> [u8; NTP_PKT] {
    let mut p = [0u8; NTP_PKT];
    p[0] = li_vn_mode;
    p[1] = stratum;
    p
}

/// RFC 5905 §7.3. Rejects, in order: anything shorter than a packet; a
/// mode that is not 4 (server reply); LI = 3, the server declaring itself
/// unsynchronised; stratum 0, a kiss-o'-death whose timestamp fields carry
/// an ASCII code rather than a time; and stratum > 15, unsynchronised.
#[test]
fn the_header_filter_matches_rfc_5905() {
    assert!(ntp::header_acceptable(&header(0x24, 2)), "LI=0 VN=4 mode=4 stratum=2 is a server reply");

    for n in 0..NTP_PKT {
        assert!(!ntp::header_acceptable(&header(0x24, 2)[..n]), "{n} bytes is short of a packet");
    }
    for mode in [0u8, 1, 2, 3, 5, 6, 7] {
        assert!(
            !ntp::header_acceptable(&header(0x20 | mode, 2)),
            "mode {mode} is not a server reply",
        );
    }
    assert!(
        !ntp::header_acceptable(&header(0xE4, 2)),
        "LI=3 is the server saying it is unsynchronised",
    );
    assert!(
        !ntp::header_acceptable(&header(0x24, 0)),
        "stratum 0 is a kiss-o'-death: its timestamp fields carry ASCII, not a time",
    );
    for s in [16u8, 17, 200, 255] {
        assert!(!ntp::header_acceptable(&header(0x24, s)), "stratum {s} is unsynchronised");
    }
}

// ── the full exchange ────────────────────────────────────────────────────

/// The honest path. Without it every rejection below would pass on a
/// client that never accepts anything.
#[test]
fn a_genuine_reply_from_the_server_we_asked_sets_the_clock() {
    let _g = begin();
    plan(&[good()]);
    let t = ntp::ntp_sync_with_yield(core::hint::spin_loop);
    assert_eq!(
        t, PLAUSIBLE_NTP_SEC - 2_208_988_800,
        "the Unix time from a well-formed reply must be adopted",
    );
    assert!(ntp::status().synced);
}

/// **The one anti-spoofing mechanism SNTP has.** A reply that does not
/// echo our nonce did not come from a host that saw the request.
#[test]
fn a_reply_that_does_not_echo_our_nonce_is_refused() {
    let _g = begin();
    plan(&[Reply { nonce: Some([0; 8]), ..good() }]);
    assert_eq!(
        ntp::ntp_sync_with_yield(core::hint::spin_loop), 0,
        "an all-zero originate field is exactly what the old code sent, \
         and it must not be accepted as an echo",
    );

    raw::reset();
    inbound::reset();
    plan(&[Reply { nonce: Some([0xAA; 8]), ..good() }]);
    assert_eq!(ntp::ntp_sync_with_yield(core::hint::spin_loop), 0, "nor any other value we did not send");
}

/// The source endpoint is checked against the server we asked.
#[test]
fn a_reply_from_the_wrong_source_is_refused() {
    let _g = begin();
    plan(&[Reply { src_ip: ATTACKER_IP, ..good() }]);
    assert_eq!(ntp::ntp_sync_with_yield(core::hint::spin_loop), 0, "a reply from a host we never asked");

    raw::reset();
    inbound::reset();
    plan(&[Reply { src_port: 124, ..good() }]);
    assert_eq!(ntp::ntp_sync_with_yield(core::hint::spin_loop), 0, "right host, wrong port, still not ours");
}

/// A timestamp before the plausibility floor is a broken server or a stale
/// replay, and the clock is LEFT ALONE. The module records that the
/// comment here once claimed a post-2020 check while the code only
/// rejected pre-1970 — so the value could be set to any instant in the
/// 20th century.
///
/// **"Left alone" is asserted literally: an existing sync must survive.**
/// The first version asserted `!status().synced` after a rejected reply,
/// which is the opposite of the property — and it passed alone while
/// failing in the suite, because an earlier test had legitimately synced.
/// Rejecting a reply must not clear a good clock any more than it may set
/// a bad one.
#[test]
fn an_implausible_timestamp_leaves_the_clock_alone() {
    let _g = begin();

    // Establish a known-good sync first, so there is something to protect.
    plan(&[good()]);
    let good_unix = ntp::ntp_sync_with_yield(core::hint::spin_loop);
    assert_eq!(good_unix, PLAUSIBLE_NTP_SEC - 2_208_988_800);
    assert!(ntp::status().synced);

    for sec in [0u32, 0x8000_0000, 2_208_988_800, 3_000_000_000] {
        raw::reset();
        inbound::reset();
        plan(&[Reply { transmit_sec: sec, ..good() }]);
        assert_eq!(
            ntp::ntp_sync_with_yield(core::hint::spin_loop), 0,
            "NTP second {sec} is an all-zero timestamp or an era-0 second before \
             the plausibility floor, and must be refused",
        );
        assert!(
            ntp::status().synced,
            "refusing a bad reply must not throw away the good clock we had",
        );
        // And the sync point itself must not have moved backwards.
        assert!(
            ntp::status().last_unix_sec >= good_unix,
            "NTP second {sec} moved the clock; it must have been ignored entirely",
        );
    }
}

/// A header the RFC filter rejects must not reach the rest of the client,
/// however well the nonce and source match.
#[test]
fn a_reply_with_an_unacceptable_header_is_refused() {
    let _g = begin();
    for (li_vn_mode, stratum, why) in [
        (0x23u8, 2u8, "mode 3 is a client packet"),
        (0xE4, 2, "LI=3 is unsynchronised"),
        (0x24, 0, "stratum 0 is a kiss-o'-death"),
        (0x24, 16, "stratum 16 is unsynchronised"),
    ] {
        raw::reset();
        inbound::reset();
        plan(&[Reply { li_vn_mode, stratum, ..good() }]);
        assert_eq!(ntp::ntp_sync_with_yield(core::hint::spin_loop), 0, "{why}");
    }
}

/// First valid reply wins: a second one arriving in the same round must
/// not overwrite the first in the window before `ntp_sync_with_yield` reads it.
#[test]
fn the_first_valid_reply_wins_the_race() {
    let _g = begin();
    plan(&[
        good(),
        Reply { transmit_sec: PLAUSIBLE_NTP_SEC + 86_400, ..good() },
    ]);
    assert_eq!(
        ntp::ntp_sync_with_yield(core::hint::spin_loop), PLAUSIBLE_NTP_SEC - 2_208_988_800,
        "the second reply must not displace the first",
    );
}

/// the sync waits `NTP_MAX_RETRIES * (2 + retry)` seconds
/// for a reply, and a caller that spun for that long would pin its hart.
/// `ntp_sync_with_yield` lets the caller (the NTP client task) cooperate
/// with the scheduler instead; this pins that it actually calls
/// `yield_fn`, not just that it compiles. Nobody answers, so every retry
/// must run to its own timeout and therefore call it at least once.
#[test]
fn ntp_sync_with_yield_calls_the_yield_function_while_it_waits() {
    static CALLS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    fn count() {
        CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    let _g = begin();
    CALLS.store(0, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(
        ntp::ntp_sync_with_yield(count), 0,
        "precondition: nobody answers, so every retry must time out",
    );
    assert!(
        CALLS.load(std::sync::atomic::Ordering::Relaxed) > 0,
        "every retry timing out with nobody answering must call yield_fn \
         at least once -- a hart with nothing else to run must still be \
         able to hand off instead of spinning",
    );
}
