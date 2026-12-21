// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Queries are checked from offset 2 against RFC 1035 §4.1.1, §4.1.2, and §3.1; the ID is runtime entropy.
//! Responses are hand-built, including a CNAME, compression pointers, truncation, and pointer loops.

use crate::NET_SERIAL as SERIAL;
use crate::{arp, dns, inbound, raw, wire};

const SERVER_IP: [u8; 4] = [10, 0, 0, 53];
const SERVER_MAC: [u8; 6] = [0x02, 0x35, 0x35, 0x35, 0x35, 0x35];

fn begin() -> std::sync::MutexGuard<'static, ()> {
    let g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    inbound::reset();
    raw::reset();
    azos_drv_irqchip::clint::set_test_time(900_000);
    arp::insert(SERVER_IP, SERVER_MAC);
    dns::set_dns_server(SERVER_IP);
    g
}

/// Every datagram sent to port 53, split into its UDP header and DNS message.
fn queries_on_wire() -> Vec<(Vec<u8>, Vec<u8>)> {
    wire::sent()
        .into_iter()
        .filter(|s| s.proto == 17 && s.dst_ip == SERVER_IP && s.payload.len() >= 8)
        .filter(|s| s.payload[2..4] == [0x00, 0x35])
        .map(|s| (s.payload[..8].to_vec(), s.payload[8..].to_vec()))
        .collect()
}

/// A query for `www.example.com` A IN from offset 2; the ID precedes it (RFC 1035 §4.1.1, §3.1).
/// ```text
/// 2 flags 0100 (QR=0 Opcode=0 AA=0 TC=0 RD=1, RA=0 Z=0 RCODE=0) | 4 QD 0001 AN 0000 NS 0000 AR 0000
/// 12 QNAME 03 "www" 07 "example" 03 "com" 00 (root, §3.1) | 29 QTYPE 0001 A (§3.2.2) | 31 QCLASS 0001 IN (§3.2.4)
/// length 33
/// ```
const QUERY_WWW_EXAMPLE_COM_FROM_2: [u8; 31] = [
    0x01, 0x00,
    0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x03, 0x77, 0x77, 0x77,
    0x07, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65,
    0x03, 0x63, 0x6F, 0x6D,
    0x00,
    0x00, 0x01,
    0x00, 0x01,
];

/// A recursive A query is carried in UDP of length 8 + 33 = 41 (`00 29`).
#[test]
fn a_query_is_byte_exact_rfc_1035() {
    let _g = begin();
    assert_eq!(dns::resolve_with_yield("www.example.com", core::hint::spin_loop), None, "nobody answers");

    let q = queries_on_wire();
    assert_eq!(q.len(), 1, "one query per resolve");
    let (udp, msg) = &q[0];
    assert_eq!(&udp[4..6], &[0x00, 0x29], "UDP length 41");
    assert_eq!(msg.len(), 33);
    assert_eq!(&msg[2..], &QUERY_WWW_EXAMPLE_COM_FROM_2[..]);
}

/// `a..b` has an empty label. RFC 1035 §3.1 allows only the root's null, and that ends the name, so nothing is sent.
#[test]
fn a_single_label_encodes_exactly_and_an_empty_label_sends_nothing() {
    let _g = begin();
    assert_eq!(dns::resolve_with_yield("robot", core::hint::spin_loop), None);
    let q = queries_on_wire();
    assert_eq!(q.len(), 1);
    assert_eq!(
        &q[0].1[12..],
        &[0x05, 0x72, 0x6F, 0x62, 0x6F, 0x74, 0x00, 0x00, 0x01, 0x00, 0x01],
    );

    raw::reset();
    assert_eq!(dns::resolve_with_yield("a..b", core::hint::spin_loop), None);
    assert!(queries_on_wire().is_empty(), "an empty label has no wire form");
}

/// Response to ID 0xBEEF for `www.example.com` with one A record (RFC 1035 §4.1.4).
/// ```text
/// 0 ID BEEF | 2 flags 8180 (QR=1 Opcode=0 AA=0 TC=0 RD=1, RA=1 Z=0 RCODE=0) | 4 QD 0001 AN 0001 NS 0000 AR 0000
/// 12 question as sent | 33 NAME C00C (pointer to 12) | 35 TYPE 0001 A | 37 CLASS 0001 IN
/// 39 TTL 00000E10 (3600 s) | 43 RDLEN 0004 | 45 RDATA 5DB8D822 (93.184.216.34) | length 49
/// ```
const RESPONSE_A: [u8; 49] = [
    0xBE, 0xEF, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x03, 0x77, 0x77, 0x77, 0x07, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65,
    0x03, 0x63, 0x6F, 0x6D, 0x00, 0x00, 0x01, 0x00, 0x01,
    0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0E, 0x10, 0x00, 0x04,
    0x5D, 0xB8, 0xD8, 0x22,
];

/// The canonical A response yields the address in its RDATA.
#[test]
fn a_hand_built_a_response_yields_the_address() {
    assert_eq!(dns::parse_response(&RESPONSE_A, 0xBEEF), Some([93, 184, 216, 34]));
    assert_eq!(dns::parse_response(&RESPONSE_A, 0xBEEE), None, "a different ID is not ours");
}

/// A CNAME before the A record is skipped by its RDLENGTH, with no assumed size.
/// ```text
/// BEEF 8180 | QD 0001 AN 0002 | question as RESPONSE_A (12..33)
/// 33 C00C | 0005 CNAME | 0001 | TTL 00000E10 | RDLEN 0002 | C010 (alias of the name at 16, example.com)
/// 47 C010 | 0001 A | 0001 | TTL 00000E10 | RDLEN 0004 | 5DB8D822 (93.184.216.34) | length 63
/// ```
#[test]
fn a_cname_before_the_a_record_is_stepped_over_by_its_rdlength() {
    let resp: [u8; 63] = [
        0xBE, 0xEF, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        0x03, 0x77, 0x77, 0x77, 0x07, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65,
        0x03, 0x63, 0x6F, 0x6D, 0x00, 0x00, 0x01, 0x00, 0x01,
        0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x0E, 0x10, 0x00, 0x02,
        0xC0, 0x10,
        0xC0, 0x10, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0E, 0x10, 0x00, 0x04,
        0x5D, 0xB8, 0xD8, 0x22,
    ];
    assert_eq!(dns::parse_response(&resp, 0xBEEF), Some([93, 184, 216, 34]));
}

/// RCODE 2 (§4.1.1) refuses the response even when an A record is attached (flags `81 82`).
/// Only all 49 octets hold the RDATA. A pointer to itself (`C0 21` at 33) or past the end (`C0 FF`) is refused.
/// Either fault must stop, with no loop and no read past the message.
#[test]
fn error_truncated_and_looping_responses_are_refused() {
    let mut servfail = RESPONSE_A;
    servfail[3] = 0x82;
    assert_eq!(dns::parse_response(&servfail, 0xBEEF), None, "RCODE 2");

    for n in 0..RESPONSE_A.len() {
        assert_eq!(
            dns::parse_response(&RESPONSE_A[..n], 0xBEEF), None,
            "{n} octets is a truncated response",
        );
    }

    let mut self_loop = RESPONSE_A;
    self_loop[33..35].copy_from_slice(&[0xC0, 0x21]);
    assert_eq!(dns::parse_response(&self_loop, 0xBEEF), None, "a pointer to itself");

    let mut past_end = RESPONSE_A;
    past_end[33..35].copy_from_slice(&[0xC0, 0xFF]);
    assert_eq!(dns::parse_response(&past_end, 0xBEEF), None, "a pointer past the message");
}
