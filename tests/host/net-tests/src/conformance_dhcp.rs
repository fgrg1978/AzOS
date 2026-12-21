// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! DISCOVER and the SELECTING REQUEST match RFC 2131 §2, RFC 2132, and RFC 1542's 300-octet minimum.
//! The xid is runtime entropy and the REQUEST reuses it (Table 5). Option 55 asks for 42 so the server sends NTP.

use crate::NET_SERIAL as SERIAL;
use crate::{dhcp, dns, netcfg, raw, tcp};

pub(crate) const OUR_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
pub(crate) const SERVER_ID: [u8; 4] = [10, 0, 0, 1];
pub(crate) const OFFERED: [u8; 4] = [10, 0, 0, 42];

/// BOOTP starts after Ethernet (14), IPv4 without options (20), and UDP (8).
pub(crate) const BOOTP_AT: usize = 42;
/// RFC 1542 §2.1 requires "the minimal BOOTP header of 300 octets".
const BOOTP_LEN: usize = 300;

/// This is RFC 1071 §4.1, written independently of `ip::checksum`.
fn rfc1071(bytes: &[u8]) -> u16 {
    let mut acc: u64 = 0;
    for pair in bytes.chunks(2) {
        let hi = u64::from(pair[0]) << 8;
        let lo = if pair.len() == 2 { u64::from(pair[1]) } else { 0 };
        acc += hi | lo;
    }
    while acc > 0xFFFF {
        acc = (acc & 0xFFFF) + (acc >> 16);
    }
    !(acc as u16)
}

pub(crate) fn begin() -> std::sync::MutexGuard<'static, ()> {
    let g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    raw::reset();
    netcfg::reset();
    // DNS is process-wide; clear it so only option 6 can move it.
    dns::set_dns_server([0, 0, 0, 0]);
    azos_drv_irqchip::clint::set_test_time(800_000);
    tcp::init(OUR_MAC, [0, 0, 0, 0]);
    g
}

pub(crate) fn last_frame() -> Vec<u8> {
    raw::all().last().cloned().expect("a DHCP frame must have been transmitted")
}

/// A client BOOTREQUEST (RFC 2131 §2 Figure 1, Table 5): options follow the cookie, then zero padding to 300.
/// ```text
/// 0 op 01 | 1 htype 01 Ethernet | 2 hlen 06 | 3 hops 00 | 4 xid (runtime)
/// 8 secs 0000 | 10 flags 8000 broadcast (Figure 2: no address yet)
/// 12 ciaddr 0 | 16 yiaddr 0 | 20 siaddr 0 | 24 giaddr 0 (Table 5)
/// 28 chaddr 16 octets | 44 sname 64 | 108 file 128 | 236 cookie 63 82 53 63 (§3) | 240 options
/// ```
fn expected_request(xid: [u8; 4], options: &[u8]) -> Vec<u8> {
    let mut e = Vec::with_capacity(BOOTP_LEN);
    e.extend_from_slice(&[0x01, 0x01, 0x06, 0x00]);
    e.extend_from_slice(&xid);
    e.extend_from_slice(&[0x00, 0x00, 0x80, 0x00]);
    e.extend_from_slice(&[0x00; 16]);
    assert_eq!(e.len(), 28, "derivation: chaddr starts at 28");
    e.extend_from_slice(&OUR_MAC);
    e.extend_from_slice(&[0x00; 10]);
    e.extend_from_slice(&[0x00; 64]);
    e.extend_from_slice(&[0x00; 128]);
    assert_eq!(e.len(), 236, "derivation: the cookie starts at 236");
    e.extend_from_slice(&[0x63, 0x82, 0x53, 0x63]);
    e.extend_from_slice(options);
    assert!(e.len() <= BOOTP_LEN, "derivation: options fit in 300 octets");
    e.resize(BOOTP_LEN, 0x00);
    e
}

/// Ethernet, IPv4, and UDP headers of a client broadcast (RFC 791, RFC 2131 §4.1, RFC 768).
/// ```text
/// eth dst FFFFFF | src our MAC | type 0800
/// IPv4 45 | len 0148 (328 = 20+8+300) | flags 0000 | proto 11 | src 0.0.0.0 (no address yet)
/// dst 255.255.255.255 | UDP src 0044 dst 0043 len 0134 csum 0000 (none, allowed on IPv4)
/// ```
fn assert_broadcast_envelope(f: &[u8]) {
    assert_eq!(f.len(), BOOTP_AT + BOOTP_LEN, "342 octets: no more, no less");
    assert_eq!(&f[0..6], &[0xFF; 6], "Ethernet broadcast");
    assert_eq!(&f[6..12], &OUR_MAC);
    assert_eq!(&f[12..14], &[0x08, 0x00]);

    let ip = &f[14..34];
    assert_eq!(ip[0], 0x45);
    assert_eq!(&ip[2..4], &[0x01, 0x48], "IPv4 Total Length 328");
    assert_eq!(&ip[6..8], &[0x00, 0x00]);
    assert_eq!(ip[9], 0x11, "UDP");
    assert_eq!(&ip[12..16], &[0, 0, 0, 0], "RFC 2131 §4.1: source 0.0.0.0");
    assert_eq!(&ip[16..20], &[255, 255, 255, 255]);
    assert_eq!(rfc1071(ip), 0, "the IPv4 header checksum must verify");

    let udp = &f[34..42];
    assert_eq!(udp, &[0x00, 0x44, 0x00, 0x43, 0x01, 0x34, 0x00, 0x00]);
}

/// DHCPDISCOVER options are 53, 55, and End (RFC 2132 §9.6, §9.8, §3.2).
/// ```text
/// 240 35 01 01 (53 DISCOVER) | 243 37 04 01 03 06 2A (55: 1, 3, 6, 42) | 249 FF | pad to 300
/// ```
#[test]
fn a_discover_is_byte_exact() {
    let _g = begin();
    dhcp::dhcp_discover();
    let f = last_frame();
    assert_broadcast_envelope(&f);

    let body = &f[BOOTP_AT..];
    let xid: [u8; 4] = body[4..8].try_into().unwrap();
    let expected = expected_request(xid, &[0x35, 0x01, 0x01, 0x37, 0x04, 0x01, 0x03, 0x06, 0x2A, 0xFF]);
    assert_eq!(body, &expected[..]);
}

/// A SELECTING REQUEST requires options 50 and 54, and its xid is the DISCOVER's (RFC 2131 Table 5).
/// ```text
/// 240 35 01 03 (53 REQUEST) | 243 32 04 0A00002A (50: 10.0.0.42, required in SELECTING)
/// 249 36 04 0A000001 (54: 10.0.0.1, required) | 255 37 04 01 03 06 2A (55) | 261 FF | pad to 300
/// ```
#[test]
fn a_selecting_request_is_byte_exact_and_reuses_the_discover_xid() {
    let _g = begin();
    dhcp::dhcp_discover();
    let discover_xid: [u8; 4] = last_frame()[BOOTP_AT + 4..BOOTP_AT + 8].try_into().unwrap();

    assert!(dhcp::dhcp_handle_offer(&offer(discover_xid)).is_some());
    raw::reset();
    dhcp::dhcp_request(OFFERED, SERVER_ID);

    let f = last_frame();
    assert_broadcast_envelope(&f);
    let expected = expected_request(
        discover_xid,
        &[
            0x35, 0x01, 0x03,
            0x32, 0x04, 0x0A, 0x00, 0x00, 0x2A,
            0x36, 0x04, 0x0A, 0x00, 0x00, 0x01,
            0x37, 0x04, 0x01, 0x03, 0x06, 0x2A,
            0xFF,
        ],
    );
    assert_eq!(&f[BOOTP_AT..], &expected[..]);
}

/// A server BOOTREPLY follows RFC 2131 Table 3.
/// ```text
/// 0 op 02 | 1 htype 01 | 2 hlen 06 | 3 hops 00 | 4 xid (the client's) | 8 secs 0000
/// 10 flags 8000 (from the client) | 12 ciaddr 0 | 16 yiaddr 0A00002A | 20 siaddr 0 | 24 giaddr 0
/// 28 chaddr | 44 sname 64 | 108 file 128 | 236 cookie 63 82 53 63 | 240 options, pad to 300
/// ```
pub(crate) fn server_reply(xid: [u8; 4], options: &[u8]) -> Vec<u8> {
    let mut d = Vec::with_capacity(BOOTP_LEN);
    d.extend_from_slice(&[0x02, 0x01, 0x06, 0x00]);
    d.extend_from_slice(&xid);
    d.extend_from_slice(&[0x00, 0x00, 0x80, 0x00]);
    d.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    d.extend_from_slice(&[0x0A, 0x00, 0x00, 0x2A]);
    d.extend_from_slice(&[0x00; 8]);
    d.extend_from_slice(&OUR_MAC);
    d.extend_from_slice(&[0x00; 10]);
    d.extend_from_slice(&[0x00; 64]);
    d.extend_from_slice(&[0x00; 128]);
    assert_eq!(d.len(), 236, "derivation: the cookie starts at 236");
    d.extend_from_slice(&[0x63, 0x82, 0x53, 0x63]);
    d.extend_from_slice(options);
    if d.len() < BOOTP_LEN {
        d.resize(BOOTP_LEN, 0x00);
    }
    d
}

/// OFFER options; RFC 2131 Table 3 requires 51 and 54.
/// ```text
/// 240 35 01 02 (53 OFFER) | 243 36 04 0A000001 (54) | 249 33 04 00000E10 (51: 3600 s, §9.2)
/// 255 01 04 FFFFFF00 (mask, §3.3) | 261 03 04 0A000001 (router, §3.5) | 267 06 08 two DNS (§3.8) | 277 FF
/// ```
const OFFER_OPTIONS: [u8; 38] = [
    0x35, 0x01, 0x02,
    0x36, 0x04, 0x0A, 0x00, 0x00, 0x01,
    0x33, 0x04, 0x00, 0x00, 0x0E, 0x10,
    0x01, 0x04, 0xFF, 0xFF, 0xFF, 0x00,
    0x03, 0x04, 0x0A, 0x00, 0x00, 0x01,
    0x06, 0x08, 0x0A, 0x00, 0x00, 0x35, 0x0A, 0x00, 0x00, 0x36,
    0xFF,
];

/// Option 54 in `OFFER_OPTIONS` ends at 240 + 3 + 6.
const OFFER_SERVER_ID_END: usize = 249;

pub(crate) fn offer(xid: [u8; 4]) -> Vec<u8> {
    server_reply(xid, &OFFER_OPTIONS)
}

/// An OFFER's `yiaddr` at offset 16 is the address, and option 54 is the server the exchange binds to.
#[test]
fn a_hand_built_offer_yields_yiaddr_and_the_server_identifier() {
    let _g = begin();
    dhcp::dhcp_discover();
    let xid: [u8; 4] = last_frame()[BOOTP_AT + 4..BOOTP_AT + 8].try_into().unwrap();

    assert_eq!(dhcp::dhcp_handle_offer(&offer(xid)), Some((OFFERED, SERVER_ID)));
}

/// ACK fields differ from the parser defaults (a /23, where `DhcpInfo::new` starts at /24).
/// A field the parser failed to read cannot pass by luck.
/// One Pad octet (RFC 2132 §3.1): an even run would hide a parser that skips Pad as if it had a length.
/// ```text
/// 240 35 01 05 (53 ACK) | 243 00 (Pad) | 244 36 04 server | 250 33 04 lease 3600
/// 256 01 04 FFFFFE00 (/23) | 262 03 04 0A0000FE (router) | 268 06 08 two DNS | 278 FF
/// ```
#[test]
fn a_hand_built_ack_configures_address_mask_router_and_resolver() {
    let _g = begin();
    dhcp::dhcp_discover();
    let xid: [u8; 4] = last_frame()[BOOTP_AT + 4..BOOTP_AT + 8].try_into().unwrap();
    assert!(dhcp::dhcp_handle_offer(&offer(xid)).is_some());
    dhcp::dhcp_request(OFFERED, SERVER_ID);
    netcfg::reset();

    let ack = server_reply(
        xid,
        &[
            0x35, 0x01, 0x05,
            0x00,
            0x36, 0x04, 0x0A, 0x00, 0x00, 0x01,
            0x33, 0x04, 0x00, 0x00, 0x0E, 0x10,
            0x01, 0x04, 0xFF, 0xFF, 0xFE, 0x00,
            0x03, 0x04, 0x0A, 0x00, 0x00, 0xFE,
            0x06, 0x08, 0x0A, 0x00, 0x00, 0x4D, 0x0A, 0x00, 0x00, 0x4E,
            0xFF,
        ],
    );
    assert_eq!(dns::get_dns_server(), [0, 0, 0, 0], "precondition");
    assert!(dhcp::dhcp_handle_ack(&ack), "a well-formed ACK from the bound server");
    assert_eq!(
        netcfg::last(),
        Some((OFFERED, [255, 255, 254, 0], [10, 0, 0, 254])),
        "yiaddr, option 1 and option 3",
    );
    assert_eq!(dns::get_dns_server(), [10, 0, 0, 77], "the first address of option 6");
}

/// An OFFER is accepted once option 54 is whole (`OFFER_SERVER_ID_END`); a shorter cut must be refused.
/// A cut option must not be read past the datagram.
/// End and padding are optional: RFC 1542 §2.1 trusts the UDP length, so a datagram may end on a whole option.
#[test]
fn every_truncation_of_an_offer_short_of_option_54_is_refused() {
    let _g = begin();
    dhcp::dhcp_discover();
    let xid: [u8; 4] = last_frame()[BOOTP_AT + 4..BOOTP_AT + 8].try_into().unwrap();
    let full = offer(xid);

    for n in 0..=full.len() {
        let got = dhcp::dhcp_handle_offer(&full[..n]);
        if n < OFFER_SERVER_ID_END {
            assert_eq!(got, None, "{n} octets: option 54 is not whole");
        } else {
            assert_eq!(got, Some((OFFERED, SERVER_ID)), "{n} octets: option 54 is whole");
        }
    }
}

/// This ACKs the exchange `begin` started, appends `extra` options, and reports whether the lease was taken.
fn ack_with(extra: &[u8]) -> bool {
    dhcp::dhcp_discover();
    let xid: [u8; 4] = last_frame()[BOOTP_AT + 4..BOOTP_AT + 8].try_into().unwrap();
    assert!(dhcp::dhcp_handle_offer(&offer(xid)).is_some());
    dhcp::dhcp_request(OFFERED, SERVER_ID);
    netcfg::reset();
    let mut opts = vec![
        0x35, 0x01, 0x05,
        0x36, 0x04, 0x0A, 0x00, 0x00, 0x01,
        0x01, 0x04, 0xFF, 0xFF, 0xFF, 0x00,
    ];
    opts.extend_from_slice(extra);
    opts.push(0xFF);
    dhcp::dhcp_handle_ack(&server_reply(xid, &opts))
}

/// The first NTP address in option 42 becomes the client's server; later ones are unused.
/// Canary. Drop the `OPT_NTP` arm in `parse_response` and the address stays where the precondition put it.
#[test]
fn option_42_sets_the_ntp_server_to_the_first_of_the_list() {
    let _g = begin();
    crate::ntp::reset_for_tests();
    assert!(ack_with(&[0x2A, 0x04, 0x0A, 0x00, 0x00, 0x7B]));
    assert_eq!(crate::ntp::get_ntp_server(), Some([10, 0, 0, 123]));
    assert!(ack_with(&[0x2A, 0x08, 0x0A, 0x00, 0x00, 0x7C, 0x0A, 0x00, 0x00, 0x7D]));
    assert_eq!(crate::ntp::get_ntp_server(), Some([10, 0, 0, 124]), "the first of two");
}

/// While a lease names an NTP server it wins; a lease that names none restores the configured one.
#[test]
fn the_leased_server_wins_over_the_configured_one_while_the_lease_names_it() {
    let _g = begin();
    crate::ntp::reset_for_tests();
    crate::ntp::set_ntp_server([1, 2, 3, 4]);
    assert!(ack_with(&[]));
    assert_eq!(crate::ntp::get_ntp_server(), Some([1, 2, 3, 4]), "no option 42: the configured one");
    assert!(ack_with(&[0x2A, 0x04, 0x0A, 0x00, 0x00, 0x7B]));
    assert_eq!(crate::ntp::get_ntp_server(), Some([10, 0, 0, 123]), "the lease's");
    crate::ntp::set_ntp_server([5, 6, 7, 8]);
    assert_eq!(crate::ntp::get_ntp_server(), Some([10, 0, 0, 123]), "configuring does not displace it");
    assert!(ack_with(&[]));
    assert_eq!(crate::ntp::get_ntp_server(), Some([5, 6, 7, 8]), "a lease with none takes it back");
}

/// Option 42 is a list of addresses, like option 6 (RFC 2132 §8.3).
/// A bad length, an empty list, a second copy, or an unreachable address refuses the lease and changes nothing.
#[test]
fn a_malformed_option_42_refuses_the_lease_and_changes_nothing() {
    let _g = begin();
    crate::ntp::reset_for_tests();
    crate::ntp::set_ntp_server([1, 2, 3, 4]);
    for (what, bad) in [
        ("length 6", &[0x2A, 0x06, 0x0A, 0x00, 0x00, 0x7B, 0x0A, 0x00][..]),
        ("length 3", &[0x2A, 0x03, 0x0A, 0x00, 0x00][..]),
        ("length 0", &[0x2A, 0x00][..]),
        ("twice", &[0x2A, 0x04, 0x0A, 0x00, 0x00, 0x7B, 0x2A, 0x04, 0x0A, 0x00, 0x00, 0x7C][..]),
        ("loopback", &[0x2A, 0x04, 0x7F, 0x00, 0x00, 0x01][..]),
        ("multicast", &[0x2A, 0x04, 0xE0, 0x00, 0x00, 0x01][..]),
        ("broadcast", &[0x2A, 0x04, 0xFF, 0xFF, 0xFF, 0xFF][..]),
    ] {
        assert!(!ack_with(bad), "{what}");
        assert_eq!(crate::ntp::get_ntp_server(), Some([1, 2, 3, 4]), "{what}");
    }
}
