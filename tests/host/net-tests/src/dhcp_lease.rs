// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! **Canary**: `dhcp_maintain` returning at once fails every test here but the first.

use super::conformance_dhcp::{begin, last_frame, offer, server_reply, BOOTP_AT, OFFERED, SERVER_ID};
use super::live_machine::Machine;
use super::{arp, dhcp, inbound, ip, netcfg, raw};
use std::sync::Mutex;

const TICKS_PER_S: u64 = 10_000_000;
const SERVER_MAC: [u8; 6] = [0x02, 0x5E, 0x00, 0x00, 0x00, 0x01];
const OTHER_SERVER: [u8; 4] = [10, 0, 0, 9];

fn nop() {}

#[derive(Clone, Copy, PartialEq)]
enum Answer {
    Nothing,
    Ack { server: [u8; 4], secs: u32 },
    /// The same address with a mask of 16 bits.
    Moved { server: [u8; 4], secs: u32 },
    Nak { server: [u8; 4] },
}

static ANSWER: Mutex<Answer> = Mutex::new(Answer::Nothing);
/// The xid already answered, so one REQUEST draws one reply.
static ANSWERED: Mutex<Option<[u8; 4]>> = Mutex::new(None);

/// BOOTP starts after the Ethernet, IPv4 and UDP headers.
fn bootp(f: &[u8]) -> Option<&[u8]> {
    let dhcp_client = f.len() > BOOTP_AT + 240 && f[12..14] == [0x08, 0x00] && f[23] == 17
        && f[34..36] == 68u16.to_be_bytes() && f[36..38] == 67u16.to_be_bytes();
    dhcp_client.then(|| &f[BOOTP_AT..])
}

fn option(b: &[u8], code: u8) -> Option<Vec<u8>> {
    let mut o = 240;
    while o + 1 < b.len() && b[o] != 0xFF {
        if b[o] == 0 { o += 1; continue; }
        let len = b[o + 1] as usize;
        if b[o] == code { return Some(b[o + 2..o + 2 + len].to_vec()); }
        o += 2 + len;
    }
    None
}

/// REQUESTs, oldest first: Ethernet and IPv4 header (octets 0..34), then BOOTP.
fn requests() -> Vec<(Vec<u8>, Vec<u8>)> {
    raw::all()
        .iter()
        .filter_map(|f| bootp(f).filter(|b| option(b, 53) == Some(vec![3])).map(|b| (f[..34].to_vec(), b.to_vec())))
        .collect()
}

fn serve() {
    let Some((_, b)) = requests().pop() else { return };
    let xid: [u8; 4] = b[4..8].try_into().unwrap();
    if *ANSWERED.lock().unwrap() == Some(xid) { return; }
    let (server, opts) = match *ANSWER.lock().unwrap() {
        Answer::Nothing => return,
        a @ (Answer::Ack { server, secs } | Answer::Moved { server, secs }) => {
            let mut o = vec![0x35, 1, 5, 0x36, 4];
            o.extend_from_slice(&server);
            o.extend_from_slice(&[0x33, 4]);
            o.extend_from_slice(&secs.to_be_bytes());
            let third = if matches!(a, Answer::Moved { .. }) { 0 } else { 255 };
            o.extend_from_slice(&[0x01, 4, 255, 255, third, 0, 0xFF]);
            (server, o)
        }
        Answer::Nak { server } => {
            let mut o = vec![0x35, 1, 6, 0x36, 4];
            o.extend_from_slice(&server);
            o.push(0xFF);
            (server, o)
        }
    };
    *ANSWERED.lock().unwrap() = Some(xid);
    let body = server_reply(xid, &opts);
    let mut udp = Vec::new();
    udp.extend_from_slice(&67u16.to_be_bytes());
    udp.extend_from_slice(&68u16.to_be_bytes());
    udp.extend_from_slice(&((8 + body.len()) as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(&body);
    let mut h = [0u8; 20];
    super::ip::build_header(&mut h, super::ip::IP_PROTO_UDP, &server, &[255; 4], udp.len() as u16);
    let mut d = h.to_vec();
    d.extend_from_slice(&udp);
    inbound::push_ipv4(&d);
}

/// Bound through the real exchange. `extra` is options 51, 58 and 59. Returns the clock at the ACK.
fn bind(extra: &[u8]) -> u64 {
    dhcp::dhcp_discover();
    let xid: [u8; 4] = last_frame()[BOOTP_AT + 4..BOOTP_AT + 8].try_into().unwrap();
    assert!(dhcp::dhcp_handle_offer(&offer(xid)).is_some());
    dhcp::dhcp_request(OFFERED, SERVER_ID);
    let mut opts = vec![0x35, 1, 5, 0x36, 4, 10, 0, 0, 1, 0x01, 4, 255, 255, 255, 0];
    opts.extend_from_slice(extra);
    opts.push(0xFF);
    assert!(dhcp::dhcp_handle_ack(&server_reply(xid, &opts)), "precondition: bound");
    azos_time::now()
}

fn secs(code: u8, s: u32) -> Vec<u8> {
    let mut o = vec![code, 4];
    o.extend_from_slice(&s.to_be_bytes());
    o
}

fn serve_with(a: Answer) {
    *ANSWER.lock().unwrap() = a;
    *ANSWERED.lock().unwrap() = None;
    arp::insert(SERVER_ID, SERVER_MAC);
    arp::insert(OTHER_SERVER, SERVER_MAC);
    inbound::on_poll(serve);
}

fn at(t: u64) {
    azos_drv_irqchip::clint::set_test_time(t);
}

#[test]
fn t1_and_t2_follow_options_58_and_59_or_the_rfc_defaults() {
    let _g = begin();
    let t = bind(&secs(51, 1000));
    assert_eq!(dhcp::lease_deadline(), Some(t + 500 * TICKS_PER_S), "T1 = lease / 2");
    let t = bind(&[secs(51, 1000), secs(58, 100), secs(59, 800)].concat());
    assert_eq!(dhcp::lease_deadline(), Some(t + 100 * TICKS_PER_S), "option 58");
    let t = bind(&[secs(51, 1000), secs(58, 900), secs(59, 800)].concat());
    assert_eq!(dhcp::lease_deadline(), Some(t + 500 * TICKS_PER_S), "T1 past T2: the defaults");
    bind(&secs(51, 0xFFFF_FFFF));
    assert_eq!(dhcp::lease_deadline(), None, "an infinite lease");
    inbound::reset();
}

#[test]
fn at_t1_the_lease_is_renewed_with_its_server_by_unicast() {
    let _g = begin();
    let t = bind(&secs(51, 100));
    serve_with(Answer::Ack { server: SERVER_ID, secs: 100 });
    dhcp::dhcp_maintain(nop);
    assert!(dhcp::dhcp_state() == dhcp::DhcpState::Bound, "nothing to do before T1");
    raw::reset();
    netcfg::reset();

    at(t + 50 * TICKS_PER_S);
    dhcp::dhcp_maintain(nop);
    let r = requests();
    assert_eq!(r.len(), 1, "one RENEWING REQUEST");
    let (hdr, b) = &r[0];
    assert_eq!(&hdr[0..6], &SERVER_MAC, "unicast to the server");
    assert_eq!(&hdr[30..34], &SERVER_ID);
    assert_eq!(&b[12..16], &OFFERED, "ciaddr: the lease's address");
    assert_eq!(&b[10..12], &[0, 0], "no BROADCAST flag");
    assert_eq!((option(b, 50), option(b, 54)), (None, None), "Table 5: neither 50 nor 54");
    assert!(dhcp::dhcp_state() == dhcp::DhcpState::Bound, "renewed");
    assert_eq!(netcfg::last().map(|c| c.0), Some(OFFERED));
    // The ACK landed inside the last poll, which then moved the clock on.
    let now = azos_time::now();
    let d = dhcp::lease_deadline().expect("a lease");
    assert!((now + 50 * TICKS_PER_S).abs_diff(d) <= inbound::TICKS_PER_POLL,
        "the new T1 counts from the renewal");
    inbound::reset();
}

#[test]
fn an_unanswered_renewal_retries_then_rebinds_by_broadcast_with_any_server() {
    let _g = begin();
    let t = bind(&secs(51, 1000));
    serve_with(Answer::Nothing);
    at(t + 500 * TICKS_PER_S);
    dhcp::dhcp_maintain(nop);
    assert!(dhcp::dhcp_state() == dhcp::DhcpState::Renewing);
    let now = azos_time::now();
    let t2 = t + 875 * TICKS_PER_S;
    assert_eq!(dhcp::lease_deadline(), Some(now + (t2 - now) / 2), "half the time left to T2");

    raw::reset();
    serve_with(Answer::Ack { server: OTHER_SERVER, secs: 1000 });
    at(t2);
    dhcp::dhcp_maintain(nop);
    let r = requests();
    assert_eq!(r.len(), 1, "one REBINDING REQUEST");
    let (hdr, b) = &r[0];
    assert_eq!(&hdr[0..6], &[0xFF; 6], "broadcast");
    assert_eq!((&hdr[26..30], &hdr[30..34]), (&OFFERED[..], &[255u8; 4][..]), "from the lease's address");
    assert_eq!(&b[12..16], &OFFERED);
    assert_eq!((option(b, 50), option(b, 54)), (None, None));
    assert!(dhcp::dhcp_state() == dhcp::DhcpState::Bound, "any server may answer a rebinding");

    raw::reset();
    serve_with(Answer::Ack { server: OTHER_SERVER, secs: 1000 });
    at(dhcp::lease_deadline().unwrap());
    dhcp::dhcp_maintain(nop);
    assert_eq!(&requests()[0].0[30..34], &OTHER_SERVER);
    inbound::reset();
}

/// With no lease, an exchange nobody answers is run again after 4 s, doubling to 60 s, until one is.
/// Canary `dhcp-no-retry-canary`: the wait never grows.
#[test]
fn unanswered_discover_is_retried() {
    let _g = begin();
    let discovers = || raw::all().iter().filter_map(|f| bootp(f)).filter(|b| option(b, 53) == Some(vec![1])).count();
    let t = bind(&secs(51, 100));
    serve_with(Answer::Nothing);
    at(t + 100 * TICKS_PER_S);
    dhcp::dhcp_maintain(nop);
    for wait in [4, 8, 16, 32, 60, 60] {
        let due = dhcp::maintain_due();
        assert_eq!(due.saturating_sub(azos_time::now()), wait * TICKS_PER_S);
        raw::reset();
        at(due - 1);
        dhcp::dhcp_maintain(nop);
        assert_eq!(discovers(), 0, "before its time");
        at(due);
        dhcp::dhcp_maintain(nop);
        assert_eq!(discovers(), 1);
    }
    let t = bind(&secs(51, 100));
    assert_eq!(dhcp::maintain_due(), t + 50 * TICKS_PER_S, "a lease ends the retries");
    inbound::reset();
}

#[test]
fn a_nak_or_the_end_of_the_lease_drops_the_address_and_starts_over() {
    let _g = begin();
    for (what, answer, when) in [
        ("NAK", Answer::Nak { server: SERVER_ID }, 50u64),
        ("end", Answer::Nothing, 100),
    ] {
        let t = bind(&secs(51, 100));
        serve_with(answer);
        raw::reset();
        netcfg::reset();
        at(t + when * TICKS_PER_S);
        dhcp::dhcp_maintain(nop);
        // Read before asserting. A guard held across a failure poisons the record for later tests.
        let first = netcfg::SET.lock().unwrap().first().map(|c| c.0);
        assert_eq!(first, Some([0; 4]), "{what}: address dropped");
        assert!(
            raw::all().iter().filter_map(|f| bootp(f)).any(|b| option(b, 53) == Some(vec![1])),
            "{what}: a DISCOVER follows",
        );
        assert_eq!(dhcp::lease_deadline(), None, "{what}: no lease is held");
    }
    inbound::reset();
}

fn discovers() -> usize {
    raw::all().iter().filter_map(|f| bootp(f)).filter(|b| option(b, 53) == Some(vec![1])).count()
}

/// The machine moves off between the OFFER and the ACK. The address it had stays, nothing is asked while it is live, and the client asks again once it has stopped.
///
/// Mutants `live-address-moves`, `refused-address-lost`, `refused-ack-taken`, `address-asked-while-live`.
#[test]
fn move_during_exchange_keeps_address() {
    const HAD: ([u8; 4], [u8; 4], [u8; 4]) = ([10, 0, 0, 77], [255, 255, 255, 0], [10, 0, 0, 1]);
    let _g = begin();
    let m = Machine::new();
    assert!(super::net_set_ip(HAD.0, HAD.1, HAD.2));
    // No lease from an earlier test.
    bind(&secs(51, 100));
    serve_with(Answer::Nothing);
    at(azos_time::now() + 100 * TICKS_PER_S);
    dhcp::dhcp_maintain(nop);
    assert_eq!(dhcp::lease_deadline(), None);
    assert!(super::net_set_ip(HAD.0, HAD.1, HAD.2));

    dhcp::dhcp_discover();
    let xid: [u8; 4] = last_frame()[BOOTP_AT + 4..BOOTP_AT + 8].try_into().unwrap();
    assert!(dhcp::dhcp_handle_offer(&offer(xid)).is_some());
    dhcp::dhcp_request(OFFERED, SERVER_ID);
    m.moves();
    let ack = server_reply(xid, &[0x35, 1, 5, 0x36, 4, 10, 0, 0, 1, 0x01, 4, 255, 255, 255, 0, 0xFF]);
    assert!(!dhcp::dhcp_handle_ack(&ack), "the address moved under a live machine");
    assert_eq!((netcfg::last(), m.refused(), dhcp::lease_deadline()), (Some(HAD), 1, None));

    raw::reset();
    dhcp::dhcp_maintain(nop);
    assert_eq!((raw::count(), netcfg::last()), (0, Some(HAD)), "asked for an address it cannot take");
    m.stops();
    dhcp::dhcp_maintain(nop);
    assert_eq!(discovers(), 1, "the refused address is never asked for again");
    at(dhcp::maintain_due());
    dhcp::dhcp_maintain(nop);
    assert_eq!(discovers(), 2, "a server that stays silent once is given up");
    bind(&secs(51, 100));
    assert_eq!(netcfg::last().map(|c| c.0), Some(OFFERED));
    inbound::reset();
}

/// A renewal of a live machine's own address is taken; one with another mask waits, and the lease in hand runs on.
///
/// Mutants `live-address-moves`, `live-same-address-refused`.
#[test]
fn live_renewal_keeps_setting() {
    let _g = begin();
    let m = Machine::new();
    let t = bind(&secs(51, 1000));
    let had = netcfg::last();
    m.moves();
    serve_with(Answer::Ack { server: SERVER_ID, secs: 1000 });
    at(t + 500 * TICKS_PER_S);
    dhcp::dhcp_maintain(nop);
    assert!(dhcp::dhcp_state() == dhcp::DhcpState::Bound, "a live machine loses its lease at T1");
    assert_eq!((netcfg::last(), m.refused()), (had, 0));

    serve_with(Answer::Moved { server: SERVER_ID, secs: 1000 });
    at(dhcp::lease_deadline().unwrap());
    dhcp::dhcp_maintain(nop);
    assert_eq!((netcfg::last(), m.refused()), (had, 1), "another mask moved under a live machine");
    let next = dhcp::lease_deadline().expect("the lease in hand is lost with the refusal");
    m.stops();
    serve_with(Answer::Moved { server: SERVER_ID, secs: 1000 });
    at(next);
    dhcp::dhcp_maintain(nop);
    assert_eq!(netcfg::last().map(|c| c.1), Some([255, 255, 0, 0]), "the refused setting is never asked for again");
    inbound::reset();
}

/// The server takes the address back, or the lease ends, while the machine is live. It keeps the address, each look is recorded, and the first look after the stop drops it and asks for another.
///
/// Mutants `live-lease-end-drops`, `kept-lease-forgotten`.
#[test]
fn live_lease_end_keeps_address() {
    let _g = begin();
    let m = Machine::new();
    for (what, answer, when) in [("NAK", Answer::Nak { server: SERVER_ID }, 50u64), ("end", Answer::Nothing, 100)] {
        let t = bind(&secs(51, 100));
        let had = netcfg::last();
        m.moves();
        serve_with(answer);
        at(t + when * TICKS_PER_S);
        dhcp::dhcp_maintain(nop);
        assert_eq!((netcfg::last(), m.refused()), (had, 1), "{what}: a live machine lost the road of the signed stop");
        let next = dhcp::lease_deadline().expect("nobody looks at the end again");
        let wait = next - (t + when * TICKS_PER_S);
        assert!((60 * TICKS_PER_S..75 * TICKS_PER_S).contains(&wait), "{what}: looked at again after {wait} ticks");
        raw::reset();
        at(next);
        dhcp::dhcp_maintain(nop);
        assert_eq!((netcfg::last(), m.refused(), discovers()), (had, 1, 0), "{what}");
        m.stops();
        at(dhcp::lease_deadline().unwrap());
        dhcp::dhcp_maintain(nop);
        assert_eq!(netcfg::last().map(|c| c.0), Some([0; 4]), "{what}: an ended lease is used for ever");
        assert_eq!((discovers(), dhcp::lease_deadline()), (1, None), "{what}");
    }
    inbound::reset();
}

/// The primary interface with a NIC, so the real table answers for it.
struct Attached;

impl Attached {
    fn new() -> Self {
        assert_eq!(ip::iface_attach(0, [0x02, 0, 0, 0, 0, 2], 1500, [0; 16]), Some(1));
        Attached
    }
}

impl Drop for Attached {
    fn drop(&mut self) {
        dhcp::forget();
        inbound::reset();
        ip::ifaces_reset_for_test();
    }
}

const BUILT_IN: ip::Ipv4Setting = ([10, 0, 2, 15], [255, 255, 255, 0], [10, 0, 2, 2]);

/// The DHCP server is down across the end of a live machine's lease and comes back. The address is asked for, so the lease lives again and the server gives it to nobody else.
///
/// Mutant `kept-lease-unasked`.
#[test]
fn kept_lease_lives_again() {
    let _g = begin();
    let m = Machine::new();
    let t = bind(&secs(51, 100));
    let had = netcfg::last();
    m.moves();
    serve_with(Answer::Nothing);
    raw::reset();
    at(t + 100 * TICKS_PER_S);
    dhcp::dhcp_maintain(nop);
    assert_eq!((netcfg::last(), m.refused(), requests().len(), discovers()), (had, 1, 1, 0), "nobody asks for the address it keeps");
    let (eth, ask) = requests().pop().unwrap();
    assert_eq!((&eth[0..6], &ask[12..16]), (&[0xFF; 6][..], &OFFERED[..]), "any server may answer, and it names the address");

    serve_with(Answer::Ack { server: OTHER_SERVER, secs: 1000 });
    at(dhcp::lease_deadline().unwrap());
    let asked = azos_time::now();
    dhcp::dhcp_maintain(nop);
    assert!(dhcp::dhcp_state() == dhcp::DhcpState::Bound, "the server answers and the lease stays ended");
    assert_eq!((netcfg::last().map(|c| c.0), m.refused()), (Some(OFFERED), 1));
    assert!(dhcp::lease_deadline().unwrap() >= asked + 500 * TICKS_PER_S, "looked at as an ended lease");
    inbound::reset();
}

/// A ground robot moves before its first DHCP answer. The built-in address, which nobody was told of, yields to that answer; the leased one is kept from then on. A setting changed at rest does not write the built-in address over the lease.
///
/// Mutants `assumed-address-held`, `assumed-address-unsaid`, `config-over-lease`.
#[test]
fn moving_machine_takes_first_lease() {
    let _g = begin();
    let _nic = Attached::new();
    let m = Machine::new();
    dhcp::forget();
    dhcp::configured_address(BUILT_IN.0, BUILT_IN.1, BUILT_IN.2, true);
    assert_eq!(ip::iface_get(1).map(|i| (i.ip, i.assumed)), Some((BUILT_IN.0, true)));
    m.moves();
    dhcp::ask();
    raw::reset();
    serve_with(Answer::Nothing);
    dhcp::dhcp_maintain(nop);
    assert_eq!((discovers(), m.refused()), (1, 0), "a moving robot stays on an address nobody knows");
    bind(&secs(51, 1000));
    assert_eq!(ip::iface_get(1).map(|i| (i.ip, i.assumed)), Some((OFFERED, false)));
    let had = netcfg::last();
    assert!(!super::net_set_ip([10, 0, 0, 88], BUILT_IN.1, [0; 4]), "the leased address moved under a live machine");

    m.stops();
    dhcp::configured_address(BUILT_IN.0, BUILT_IN.1, BUILT_IN.2, true);
    assert_eq!(netcfg::last(), had, "a setting that has nothing to do with it took the lease's address");
    dhcp::forget();
    dhcp::configured_address(BUILT_IN.0, BUILT_IN.1, BUILT_IN.2, false);
    assert_eq!(netcfg::last(), Some(BUILT_IN), "with DHCP off the static address is the one");
    m.moves();
    assert!(super::net_address_held());
}

/// The boot asks, whichever NIC the machine has, and asks until an ACK. A NIC that comes during an exchange is asked for after it.
///
/// Mutants `boot-lease-unasked`, `new-nic-ask-lost`, `new-nic-unasked`.
#[test]
fn every_nic_is_asked_for() {
    let _g = begin();
    let _nic = Attached::new();
    dhcp::forget();
    serve_with(Answer::Nothing);
    raw::reset();
    dhcp::dhcp_maintain(nop);
    assert_eq!(discovers(), 0, "nobody wants a lease");
    dhcp::ask();
    dhcp::dhcp_maintain(nop);
    at(dhcp::maintain_due());
    dhcp::dhcp_maintain(nop);
    assert_eq!(discovers(), 2, "a server that was silent once is given up");
    bind(&secs(51, 1000));
    raw::reset();
    dhcp::dhcp_maintain(nop);
    assert_eq!(raw::count(), 0, "asked for again with the lease in hand");

    dhcp::dhcp_discover();
    let xid: [u8; 4] = last_frame()[BOOTP_AT + 4..BOOTP_AT + 8].try_into().unwrap();
    dhcp::ask();
    assert!(dhcp::dhcp_handle_offer(&offer(xid)).is_some());
    dhcp::dhcp_request(OFFERED, SERVER_ID);
    let ack = server_reply(xid, &[0x35, 1, 5, 0x36, 4, 10, 0, 0, 1, 0x01, 4, 255, 255, 255, 0, 0xFF]);
    assert!(dhcp::dhcp_handle_ack(&ack));
    raw::reset();
    dhcp::dhcp_maintain(nop);
    assert_eq!(discovers(), 1, "the NIC that came during the exchange has no lease");

    let code = |s: &str| s.lines().map(|l| l.split("//").next().unwrap()).collect::<String>().split_whitespace().collect::<String>();
    let task = code(include_str!("../../../../kernel/src/tasks/net_clients.rs"));
    assert!(task.contains("ifleases()&&!canary!(\"dhcp-boot-unasked\"){azos_net::dhcp::ask();}wait_for_network();"), "the boot sends no DISCOVER");
    let wait = task.split("fnwait_for_network(){").nth(1).unwrap();
    assert!(wait.find("ifleases(){azos_net::dhcp::dhcp_maintain(").unwrap() < wait.find("return;").unwrap());
    let usb = code(include_str!("../../../../kernel/src/boot/usb.rs"));
    assert!(usb.contains("ifazos_net::net_nic_added(n)==Some(azos_net::PRIMARY_IF){#[cfg(feature=\"net\")]crate::lease_for_new_nic();}"));
    let net = code(include_str!("../../../../kernel/src/boot/net.rs"));
    assert!(net.contains("azos_net::dhcp::configured_address(ip,mask,gw,azos_config::cfg_net_ip_stands_in());"));
}

/// The lease of a robot at rest ends with nobody to renew it, and its stop comes in by UDP. The address stays, live or not, and each minute asks for it once and for another once; another offered then takes its place. A server that says no takes it away.
///
/// Mutants `silence-drops-udp-stop`, `ended-lease-undiscovered`, `rest-nak-ignored`.
#[test]
fn silence_keeps_udp_stop_address() {
    let _g = begin();
    let _nic = Attached::new();
    let t = bind(&secs(51, 100));
    let had = netcfg::last();
    serve_with(Answer::Nothing);
    at(t + 100 * TICKS_PER_S);
    for minute in 0..3 {
        raw::reset();
        dhcp::maintain(true, nop);
        assert_eq!((netcfg::last(), requests().len(), discovers()), (had, 1, 1), "minute {minute}");
        let next = dhcp::lease_deadline().expect("nobody asks again");
        assert!(next > azos_time::now(), "asked without a pause");
        raw::reset();
        dhcp::maintain(true, nop);
        assert_eq!(raw::count(), 0, "asked before its minute");
        at(next);
    }
    // The answer to such a DISCOVER, from a server that has another address for it.
    dhcp::dhcp_discover();
    let xid: [u8; 4] = last_frame()[BOOTP_AT + 4..BOOTP_AT + 8].try_into().unwrap();
    assert!(dhcp::dhcp_handle_offer(&offer(xid)).is_some());
    dhcp::dhcp_request(OFFERED, SERVER_ID);
    let ack = server_reply(xid, &[0x35, 1, 5, 0x36, 4, 10, 0, 0, 1, 0x33, 4, 0, 0, 0, 100, 0x01, 4, 255, 255, 0, 0, 0xFF]);
    assert!(dhcp::dhcp_handle_ack(&ack));
    assert_eq!(netcfg::last().map(|c| c.1), Some([255, 255, 0, 0]), "the setting in place refuses the new one");

    serve_with(Answer::Nak { server: OTHER_SERVER });
    at(azos_time::now() + 100 * TICKS_PER_S);
    dhcp::maintain(true, nop);
    assert_eq!(netcfg::last().map(|c| c.0), Some([0; 4]), "an address the server took back is used for ever");
    let dhcp = include_str!("../../../../crates/net/stack/src/dhcp.rs");
    assert!(dhcp.contains("const STOP_BY_UDP: bool = cfg!(feature = \"estop-ingress-udp\");") && dhcp.contains("maintain(STOP_BY_UDP, yield_fn)"));
}

/// A server, or any host on the link, grants a lease of no time. The client asks once in 10 s, live or at rest.
///
/// Mutant `zero-lease-spins`.
#[test]
fn zero_lease_is_paced() {
    let _g = begin();
    let m = Machine::new();
    for live in [false, true] {
        m.stops();
        bind(&secs(51, 0));
        if live { m.moves(); }
        serve_with(Answer::Ack { server: SERVER_ID, secs: 0 });
        raw::reset();
        for _ in 0..50 {
            dhcp::maintain(true, nop);
        }
        assert_eq!(raw::count(), 0, "live {live}: asked without a pause");
        let next = dhcp::lease_deadline().expect("a lease that is over is never looked at");
        assert!(next >= azos_time::now() + 9 * TICKS_PER_S, "live {live}");
        at(next);
        for _ in 0..50 {
            dhcp::maintain(true, nop);
        }
        assert_eq!(requests().len(), 1, "live {live}");
    }
    m.stops();
    inbound::reset();
}
