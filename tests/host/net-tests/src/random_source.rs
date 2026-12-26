// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An off-path forger has to guess the DHCP xid, the DNS id and source port, the NTP nonce and the TCP ISN secret.
//! The source always fills, with no clock or counter fallback. DNS and NTP send nothing until it reports seeded.

use super::NET_SERIAL as SERIAL;
use super::{arp, dhcp, dns, inbound, ntp, random, raw, tcp, wire};
use std::sync::atomic::{AtomicU64, Ordering};

static SEED: AtomicU64 = AtomicU64::new(0);

pub(super) fn seeded_source(buf: &mut [u8]) -> bool {
    let s = SEED.load(Ordering::Relaxed).to_le_bytes();
    for (i, b) in buf.iter_mut().enumerate() {
        *b = s[i % 8];
    }
    true
}

pub(super) fn unseeded_source(buf: &mut [u8]) -> bool {
    seeded_source(buf);
    false
}

/// Clears the installed source on drop so a later test does not inherit it.
pub(super) struct Installed;

impl Drop for Installed {
    fn drop(&mut self) {
        *random::SOURCE.lock().unwrap() = None;
    }
}

pub(super) fn install(f: fn(&mut [u8]) -> bool, seed: u64) -> Installed {
    SEED.store(seed, Ordering::Relaxed);
    *random::SOURCE.lock().unwrap() = Some(f);
    Installed
}

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

const SEED_A: u64 = 0x0123_4567_89AB_CDEF;
const SEED_B: u64 = 0xFEDC_BA98_7654_3210;

fn xid_from_the_wire() -> u32 {
    let frames = raw::all();
    let f = frames.last().expect("a DISCOVER must have been transmitted");
    // Ethernet(14) + IP(20) + UDP(8) = 42 bytes before the BOOTP header; xid at 4.
    u32::from_be_bytes([f[46], f[47], f[48], f[49]])
}

fn discover_xid() -> u32 {
    for idx in 0..azos_limits::TCP_MAX_CONNS {
        tcp::close(idx);
        tcp::close(idx);
    }
    raw::reset();
    azos_drv_irqchip::clint::set_test_time(300_000);
    tcp::init([0x02, 0, 0, 0, 0, 0x02], [0, 0, 0, 0]);
    dhcp::dhcp_discover();
    xid_from_the_wire()
}

#[test]
fn the_installed_source_supplies_the_dhcp_xid() {
    let _g = serial();
    {
        let _s = install(seeded_source, SEED_A);
        assert_eq!(discover_xid(), SEED_A as u32, "the xid did not come from the source");
    }
    {
        let _s = install(seeded_source, SEED_B);
        assert_eq!(discover_xid(), SEED_B as u32);
    }
    let _s = install(unseeded_source, SEED_A);
    assert_eq!(discover_xid(), SEED_A as u32);
    SEED.store(SEED_B, Ordering::Relaxed);
    assert_eq!(discover_xid(), SEED_B as u32, "fresh unseeded draw at the same instant");
}

const DNS_SERVER_IP: [u8; 4] = [10, 0, 0, 53];
const DNS_SERVER_MAC: [u8; 6] = [0x02, 0x53, 0x53, 0x53, 0x53, 0x53];

fn query_on_wire() -> Option<(u16, u16)> {
    inbound::reset();
    raw::reset();
    wire::reset();
    azos_drv_irqchip::clint::set_test_time(200_000);
    arp::insert(DNS_SERVER_IP, DNS_SERVER_MAC);
    dns::set_dns_server(DNS_SERVER_IP);
    assert_eq!(dns::resolve_with_yield("pool.test", core::hint::spin_loop), None, "nobody answers");
    wire::sent()
        .iter()
        .find_map(|s| {
            if s.proto != 17 || s.payload.len() < 8 + 12 { return None; }
            if u16::from_be_bytes([s.payload[2], s.payload[3]]) != 53 { return None; }
            Some((u16::from_be_bytes([s.payload[8], s.payload[9]]),
                  u16::from_be_bytes([s.payload[0], s.payload[1]])))
        })
}

#[test]
fn dns_query_waits_for_seed() {
    let _g = serial();
    {
        let _s = install(unseeded_source, SEED_A);
        assert_eq!(query_on_wire(), None, "an unseeded id and port went on the wire");
    }
    let want_port = dns::source_port_at(((SEED_A as u32) as u64 * dns::DNS_SOURCE_PORT_SPAN) >> 32);
    let _s = install(seeded_source, SEED_A);
    assert_eq!(query_on_wire(), Some((SEED_A as u16, want_port)), "the id and port did not come from the source");
}

const NTP_SERVER_IP: [u8; 4] = [10, 0, 0, 123];
const NTP_SERVER_MAC: [u8; 6] = [0x02, 0x12, 0x33, 0x44, 0x55, 0x66];

fn request_on_wire() -> Option<[u8; 8]> {
    inbound::reset();
    raw::reset();
    wire::reset();
    ntp::reset_for_tests();
    azos_drv_irqchip::clint::set_test_time(500_000);
    arp::insert(NTP_SERVER_IP, NTP_SERVER_MAC);
    ntp::set_ntp_server(NTP_SERVER_IP);
    assert_eq!(ntp::ntp_sync_with_yield(core::hint::spin_loop), 0, "nobody answers");
    wire::sent()
        .iter()
        .find_map(|s| {
            if s.proto != 17 || s.payload.len() < 8 + 48 { return None; }
            if u16::from_be_bytes([s.payload[2], s.payload[3]]) != 123 { return None; }
            let mut n = [0u8; 8];
            n.copy_from_slice(&s.payload[8 + 40..8 + 48]);
            Some(n)
        })
}

#[test]
fn ntp_request_waits_for_seed() {
    let _g = serial();
    {
        let _s = install(unseeded_source, SEED_A);
        assert_eq!(request_on_wire(), None, "an unseeded nonce went on the wire");
        assert_eq!(ntp::status().failures, 0, "waiting for the seed is not a server failure");
    }
    let _s = install(seeded_source, SEED_A);
    assert_eq!(request_on_wire(), Some(SEED_A.to_le_bytes()), "the nonce did not come from the source");
}

const OUR_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
const OUR_IP: [u8; 4] = [10, 0, 0, 2];
const PEER_IP: [u8; 4] = [10, 0, 0, 77];
const PEER_MAC: [u8; 6] = [0x02, 0x77, 0x77, 0x77, 0x77, 0x77];

/// SYN sequence number from a fresh table for one fixed 4-tuple at the current instant.
fn dial_isn() -> u32 {
    for idx in 0..azos_limits::TCP_MAX_CONNS {
        tcp::close(idx);
        tcp::close(idx);
    }
    raw::reset();
    arp::insert(PEER_IP, PEER_MAC);
    assert!(tcp::connect(PEER_IP, 7700, 47700) >= 0, "no slot to dial from");
    wire::sent()
        .iter()
        .find_map(|s| {
            let p = &s.payload;
            if s.proto != 6 || p.len() < 20 || p[13] & 0x02 == 0 { return None; }
            Some(u32::from_be_bytes([p[4], p[5], p[6], p[7]]))
        })
        .expect("connect must put a SYN on the wire")
}

/// SYN sequence number for one fixed 4-tuple at one fixed instant, with `f` installed.
fn isn_with(f: fn(&mut [u8]) -> bool, seed: u64) -> u32 {
    let _s = install(f, seed);
    azos_drv_irqchip::clint::set_test_time(700_000);
    tcp::init(OUR_MAC, OUR_IP);
    dial_isn()
}

#[test]
fn the_installed_source_supplies_the_tcp_isn_secret() {
    let _g = serial();
    let a = isn_with(seeded_source, SEED_A);
    let b = isn_with(seeded_source, SEED_B);
    let a_again = isn_with(seeded_source, SEED_A);
    assert_ne!(a, b, "the ISN did not change with the source");
    assert_eq!(a, a_again, "the ISN is not a function of the source's bytes");
    assert_eq!(isn_with(unseeded_source, SEED_B), a, "an unseeded draw replaced a seeded key");
    tcp::reset_isn_secret();
    assert_eq!(isn_with(unseeded_source, SEED_B), b, "with no seeded key, the unseeded draw is the key");
    assert_eq!(isn_with(unseeded_source, SEED_A), b, "a second unseeded draw replaced the first");
}

#[test]
fn isn_probes_then_rekeys_once() {
    let _g = serial();
    static DRAWS: std::sync::Mutex<Vec<usize>> = std::sync::Mutex::new(Vec::new());
    let _s = install(|buf| {
        DRAWS.lock().unwrap().push(buf.len());
        seeded_source(buf);
        SEED.load(Ordering::Relaxed) == SEED_B
    }, SEED_A);
    let draws = || core::mem::take(&mut *DRAWS.lock().unwrap());

    tcp::reset_isn_secret();
    azos_drv_irqchip::clint::set_test_time(700_000);
    tcp::init(OUR_MAC, OUR_IP);
    assert_eq!(draws(), [32, 4], "ISN key and ephemeral port base");
    let weak = dial_isn();
    assert_eq!(dial_isn(), weak);
    assert_eq!(draws(), [0, 0], "only readiness probes before seeding");

    SEED.store(SEED_B, Ordering::Relaxed);
    let strong = dial_isn();
    assert_ne!(strong, weak);
    assert_eq!(draws(), [0, 32], "one probe and one rekey");
    assert_eq!(dial_isn(), strong);
    assert!(draws().is_empty(), "a seeded key needs no probe");
}

/// The tag of a network is made under the boot secret, and one that can be guessed does not hide the address. Mutants `net-tag-unseeded`,
/// `net-tag-for-nobody`.
#[test]
fn network_tag_needs_a_seed() {
    use super::socket::{network_tag, SockAddr, WireAddr};
    let _g = serial();
    let tag = |program| network_tag(program, &WireAddr::V4(SockAddr::v4(PEER_IP, 22)));
    tcp::reset_isn_secret();
    {
        let _s = install(unseeded_source, SEED_A);
        assert_eq!(tag(1), 0);
    }
    let _s = install(seeded_source, SEED_B);
    assert_ne!(tag(1), 0);
    assert_eq!(tag(0), 0, "a tag for nobody could be shared by two");
}
