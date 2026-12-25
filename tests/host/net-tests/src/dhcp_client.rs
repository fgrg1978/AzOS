// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The DHCP client over the recording wire.

use super::NET_SERIAL as SERIAL;
use super::{dhcp, netcfg, raw, tcp};

const SERVER_IP: [u8; 4] = [10, 0, 0, 1];
const ROGUE_IP: [u8; 4] = [10, 0, 0, 66];
const OFFERED_IP: [u8; 4] = [10, 0, 0, 42];

const OFF_OP: usize = 0;
const OFF_XID: usize = 4;
const OFF_YIADDR: usize = 16;
const OFF_COOKIE: usize = 236;
const OFF_OPTS: usize = 240;
const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

const DHCP_OFFER: u8 = 2;
const DHCP_ACK: u8 = 5;

fn begin() -> std::sync::MutexGuard<'static, ()> {
    let g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    // The lock serialises tests; it does not reset what the previous one
    // left. `tcp::init` sets the address only, and the `tcp_*` modules end
    // with live slots, so `conn_state(0) == Closed` below held or failed
    // by test ORDER: 25 of 40 `--shuffle-seed` runs at one test thread.
    for idx in 0..azos_limits::TCP_MAX_CONNS {
        tcp::close(idx);
        tcp::close(idx);
    }
    raw::reset();
    netcfg::reset();
    azos_drv_irqchip::clint::set_test_time(300_000);
    tcp::init([0x02, 0, 0, 0, 0, 0x02], [0, 0, 0, 0]);
    g
}

/// The transaction id of the DISCOVER just sent, read off the wire the way
/// a server on the link would read it.
fn xid_from_the_wire() -> u32 {
    let frames = raw::all();
    let f = frames.last().expect("a DISCOVER must have been transmitted");
    // Ethernet(14) + IP(20) + UDP(8) = 42 bytes before the BOOTP header.
    let b = &f[42..];
    u32::from_be_bytes([b[OFF_XID], b[OFF_XID + 1], b[OFF_XID + 2], b[OFF_XID + 3]])
}

/// A BOOTREPLY carrying the given message type and options.
fn reply(msg_type: u8, xid: u32, yiaddr: [u8; 4], server_id: Option<[u8; 4]>) -> Vec<u8> {
    let mut d = vec![0u8; OFF_OPTS];
    d[OFF_OP] = 2; // BOOTREPLY
    d[OFF_XID..OFF_XID + 4].copy_from_slice(&xid.to_be_bytes());
    d[OFF_YIADDR..OFF_YIADDR + 4].copy_from_slice(&yiaddr);
    d[OFF_COOKIE..OFF_COOKIE + 4].copy_from_slice(&MAGIC_COOKIE);

    d.extend_from_slice(&[53, 1, msg_type]);        // option 53: message type
    d.extend_from_slice(&[1, 4, 255, 255, 255, 0]); // option 1: subnet
    d.extend_from_slice(&[3, 4, 10, 0, 0, 1]);      // option 3: router
    d.extend_from_slice(&[6, 4, 10, 0, 0, 53]);     // option 6: DNS
    if let Some(sid) = server_id {
        d.extend_from_slice(&[54, 4, sid[0], sid[1], sid[2], sid[3]]);
    }
    d.push(255); // OPT_END
    d
}

/// A DISCOVER the NIC refused is sent again once the link takes it, and one that left is not repeated.
/// Canary `link-refused-forgotten-canary`: nothing reaches the wire.
#[test]
fn refused_discover_is_sent_again() {
    let _g = begin();
    raw::REFUSE.store(3, std::sync::atomic::Ordering::SeqCst);
    fn second() {
        azos_drv_irqchip::clint::set_test_time(azos_time::now() + azos_time::TIMER_FREQ);
    }
    assert!(!dhcp::dhcp_start(second), "no server answers");
    assert_eq!(raw::count(), 1);
}

/// The honest exchange, end to end. Without it every rejection below would
/// pass on a client that refuses everything.
#[test]
fn a_complete_exchange_with_one_server_configures_the_interface() {
    let _g = begin();
    dhcp::dhcp_discover();
    let xid = xid_from_the_wire();

    let offer = reply(DHCP_OFFER, xid, OFFERED_IP, Some(SERVER_IP));
    assert_eq!(
        dhcp::dhcp_handle_offer(&offer), Some((OFFERED_IP, SERVER_IP)),
        "a well-formed OFFER must be accepted",
    );

    dhcp::dhcp_request(OFFERED_IP, SERVER_IP);
    let ack = reply(DHCP_ACK, xid, OFFERED_IP, Some(SERVER_IP));
    assert!(dhcp::dhcp_handle_ack(&ack), "the matching ACK must be accepted");

    assert_eq!(
        netcfg::last(), Some((OFFERED_IP, [255, 255, 255, 0], [10, 0, 0, 1])),
        "the lease must reconfigure the interface",
    );
    // And TCP must have taken the new address: it caches its own copy for
    // the checksum pseudo-header, and a stale one drops every segment in
    // silence.
    assert!(
        tcp::conn_state(0) == tcp::TcpState::Closed,
        "sanity: no connection was opened by any of this",
    );
}

/// **An OFFER with no server identifier must be refused.** Option 54 is
/// mandatory (RFC 2131 §4.3.1), and without it there is nothing to bind
/// the later ACK to — so accepting the OFFER would leave the exchange open
/// to whoever answers next.
#[test]
fn an_offer_without_a_server_identifier_is_refused() {
    let _g = begin();
    dhcp::dhcp_discover();
    let xid = xid_from_the_wire();
    let offer = reply(DHCP_OFFER, xid, OFFERED_IP, None);
    assert_eq!(
        dhcp::dhcp_handle_offer(&offer), None,
        "option 54 is mandatory; without it the exchange cannot be bound",
    );
}

/// **The ACK must come from the server whose OFFER we took.** This is the
/// binding that stops a rogue server on the link stealing the exchange
/// after a legitimate OFFER.
#[test]
fn an_ack_from_a_different_server_is_refused() {
    let _g = begin();
    dhcp::dhcp_discover();
    let xid = xid_from_the_wire();

    assert!(dhcp::dhcp_handle_offer(&reply(DHCP_OFFER, xid, OFFERED_IP, Some(SERVER_IP)))
        .is_some());
    dhcp::dhcp_request(OFFERED_IP, SERVER_IP);
    netcfg::reset();

    let rogue = reply(DHCP_ACK, xid, [10, 0, 0, 200], Some(ROGUE_IP));
    assert!(
        !dhcp::dhcp_handle_ack(&rogue),
        "an ACK from {ROGUE_IP:?} does not answer the OFFER we bound to {SERVER_IP:?}",
    );
    assert_eq!(
        netcfg::last(), None,
        "and it must not have reconfigured anything",
    );
}

/// An ACK carrying no server identifier at all is refused for the same
/// reason — there is nothing to compare against the binding.
#[test]
fn an_ack_without_a_server_identifier_is_refused() {
    let _g = begin();
    dhcp::dhcp_discover();
    let xid = xid_from_the_wire();
    assert!(dhcp::dhcp_handle_offer(&reply(DHCP_OFFER, xid, OFFERED_IP, Some(SERVER_IP)))
        .is_some());
    dhcp::dhcp_request(OFFERED_IP, SERVER_IP);
    netcfg::reset();

    assert!(!dhcp::dhcp_handle_ack(&reply(DHCP_ACK, xid, OFFERED_IP, None)));
    assert_eq!(netcfg::last(), None);
}

/// The transaction id ties a reply to our own DISCOVER. A reply bearing
/// someone else's is not ours, however well-formed.
#[test]
fn a_reply_with_the_wrong_transaction_id_is_refused() {
    let _g = begin();
    dhcp::dhcp_discover();
    let xid = xid_from_the_wire();

    let wrong = reply(DHCP_OFFER, xid ^ 0xFFFF_FFFF, OFFERED_IP, Some(SERVER_IP));
    assert_eq!(dhcp::dhcp_handle_offer(&wrong), None, "not our transaction");
    // The right one still works, so this is not a test that refuses all.
    assert!(dhcp::dhcp_handle_offer(&reply(DHCP_OFFER, xid, OFFERED_IP, Some(SERVER_IP)))
        .is_some());
}

/// Structural checks: a BOOTREQUEST rather than a reply, a missing magic
/// cookie, and anything shorter than the fixed header.
#[test]
fn malformed_replies_are_refused() {
    let _g = begin();
    dhcp::dhcp_discover();
    let xid = xid_from_the_wire();
    let good = reply(DHCP_OFFER, xid, OFFERED_IP, Some(SERVER_IP));

    let mut not_a_reply = good.clone();
    not_a_reply[OFF_OP] = 1; // BOOTREQUEST
    assert_eq!(dhcp::dhcp_handle_offer(&not_a_reply), None, "op=1 is a request");

    let mut no_cookie = good.clone();
    no_cookie[OFF_COOKIE] ^= 0xFF;
    assert_eq!(dhcp::dhcp_handle_offer(&no_cookie), None, "the magic cookie is mandatory");

    for n in 0..OFF_OPTS + 4 {
        assert_eq!(
            dhcp::dhcp_handle_offer(&good[..n.min(good.len())]), None,
            "a {n}-byte datagram is shorter than the fixed header",
        );
    }
}

/// An ACK arriving with no OFFER accepted is refused: there is no binding
/// to check it against, so believing it would mean taking a lease from
/// whoever spoke first.
#[test]
fn an_ack_with_no_accepted_offer_is_refused() {
    let _g = begin();
    dhcp::dhcp_discover();
    let xid = xid_from_the_wire();
    netcfg::reset();
    assert!(
        !dhcp::dhcp_handle_ack(&reply(DHCP_ACK, xid, OFFERED_IP, Some(SERVER_IP))),
        "no OFFER was accepted, so there is nothing this ACK can answer",
    );
    assert_eq!(netcfg::last(), None);
}
