// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The DNS resolver over the recording wire.

use super::NET_SERIAL as SERIAL;
use super::{arp, dns, inbound, ip, raw, tcp, wire};

const OUR_IP: [u8; 4] = [10, 0, 0, 2];
const SERVER_IP: [u8; 4] = [10, 0, 0, 53];
const SERVER_MAC: [u8; 6] = [0x02, 0x53, 0x53, 0x53, 0x53, 0x53];
const ATTACKER_IP: [u8; 4] = [10, 0, 0, 66];

const PROTO_UDP: u8 = 17;
const DNS_SERVER_PORT: u16 = 53;
/// mDNS's port (RFC 6762), which every query used to leave from.
const MDNS_PORT: u16 = 5353;
/// The NTP client port `udp::dispatch` intercepts; no query may use it.
const NTP_CLIENT_PORT: u16 = 1123;

/// The TTL the far end puts on the address it answers with.
static ANSWER_TTL: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(60);

fn begin() -> std::sync::MutexGuard<'static, ()> {
    let g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    inbound::reset();
    raw::reset();
    ANSWER_TTL.store(60, std::sync::atomic::Ordering::Relaxed);
    azos_drv_irqchip::clint::set_test_time(200_000);
    arp::insert(SERVER_IP, SERVER_MAC);
    arp::insert(ATTACKER_IP, SERVER_MAC);
    dns::set_dns_server(SERVER_IP);
    let _ = tcp::conn_state(0); // keep `tcp` linked for the shared lock
    g
}

/// The query the resolver just put on the wire: (tx_id, question bytes,
/// the UDP source port it left from).
fn sent_query() -> Option<(u16, Vec<u8>, u16)> {
    wire::sent().iter().find_map(|s| {
        if s.proto != PROTO_UDP || s.payload.len() < 8 + 12 { return None; }
        let dst_port = u16::from_be_bytes([s.payload[2], s.payload[3]]);
        if dst_port != DNS_SERVER_PORT { return None; }
        let src_port = u16::from_be_bytes([s.payload[0], s.payload[1]]);
        let dns = &s.payload[8..];
        Some((u16::from_be_bytes([dns[0], dns[1]]), dns[12..].to_vec(), src_port))
    })
}

/// UDP source port of every query on the wire, oldest first.
fn query_source_ports() -> Vec<u16> {
    wire::sent()
        .iter()
        .filter(|s| s.proto == PROTO_UDP && s.payload.len() >= 8 + 12)
        .filter(|s| u16::from_be_bytes([s.payload[2], s.payload[3]]) == DNS_SERVER_PORT)
        .map(|s| u16::from_be_bytes([s.payload[0], s.payload[1]]))
        .collect()
}

/// Build a DNS answer datagram to `dst_port` and queue it for the next
/// `net_poll`.
#[expect(clippy::too_many_arguments, reason = "the datagram fields are the test's knobs")]
fn queue_answer(
    src_ip: [u8; 4], src_port: u16, dst_port: u16, tx_id: u16, flags: u16,
    qdcount: u16, question: &[u8], answer_ip: [u8; 4],
) {
    let mut d = Vec::new();
    d.extend_from_slice(&tx_id.to_be_bytes());
    d.extend_from_slice(&flags.to_be_bytes());
    d.extend_from_slice(&qdcount.to_be_bytes());
    d.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT
    d.extend_from_slice(&[0, 0, 0, 0]);       // NSCOUNT, ARCOUNT
    d.extend_from_slice(question);
    // One A record, using a compression pointer to the question name.
    d.extend_from_slice(&[0xC0, 0x0C]);
    d.extend_from_slice(&1u16.to_be_bytes());   // TYPE A
    d.extend_from_slice(&1u16.to_be_bytes());   // CLASS IN
    d.extend_from_slice(&ANSWER_TTL.load(std::sync::atomic::Ordering::Relaxed).to_be_bytes());
    d.extend_from_slice(&4u16.to_be_bytes());   // RDLENGTH
    d.extend_from_slice(&answer_ip);

    // UDP, then IPv4.
    let mut u = Vec::new();
    u.extend_from_slice(&src_port.to_be_bytes());
    u.extend_from_slice(&dst_port.to_be_bytes());
    u.extend_from_slice(&((8 + d.len()) as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]); // checksum: RFC 768 allows none on IPv4
    u.extend_from_slice(&d);

    let mut p = vec![0u8; 20];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&((20 + u.len()) as u16).to_be_bytes());
    p[8] = 64;
    p[9] = PROTO_UDP;
    p[12..16].copy_from_slice(&src_ip);
    p[16..20].copy_from_slice(&OUR_IP);
    let ck = ip::checksum(&p[..20]);
    p[10..12].copy_from_slice(&ck.to_be_bytes());
    p.extend_from_slice(&u);
    inbound::push_ipv4(&p);
}

/// Which of our ports a planned answer is addressed to.
#[derive(Clone, Copy)]
enum DstPort {
    /// The port the query left from — where a genuine answer goes.
    Query,
    /// A fixed port, whatever the query drew.
    Fixed(u16),
    /// One above the query's port: wrong by exactly one, whatever was drawn.
    NextToQuery,
}

/// How the far end should answer the query it is about to see.
///
/// Data rather than a closure so it can live in a static: `net_poll` calls
/// a plain `fn` that reads this and builds the datagram.
#[derive(Clone, Copy)]
struct AnswerPlan {
    src_ip: [u8; 4],
    src_port: u16,
    dst_port: DstPort,
    /// `None` echoes the real transaction id; `Some` forges one.
    tx_id: Option<u16>,
    /// Echo the real transaction id with every bit inverted: wrong by
    /// construction, whichever id was drawn. Ignored when `tx_id` is set.
    flip_id: bool,
    flags: u16,
    qdcount: u16,
    /// Flip a byte of the echoed question, as a forger who guessed the
    /// name wrongly would.
    corrupt_question: bool,
    answer_ip: [u8; 4],
}

/// Answers the far end will send, one per `net_poll`, in order.
static PLAN: std::sync::Mutex<Vec<AnswerPlan>> = std::sync::Mutex::new(Vec::new());

fn plan(ps: &[AnswerPlan]) {
    *PLAN.lock().unwrap() = ps.iter().rev().copied().collect();
    inbound::on_poll(answer_from_plan);
}

/// The far end: read the query off the wire and send every planned answer
/// in one round, so they all reach `handle_response` before `resolve`
/// looks at the result. That is the race the latch exists for.
fn answer_from_plan() {
    let (id, question, query_port) = match sent_query() {
        Some(v) => v,
        None => return, // nothing asked yet
    };
    // Every planned answer goes out in ONE round, so they all reach
    // `handle_response` inside a single `net_poll` drain. Delivering them
    // in separate rounds cannot exercise the latch at all: `resolve`
    // breaks out of its poll loop the moment the first answer lands, and
    // the second is never delivered — which is exactly why the first
    // version of the race test could not fail.
    let plans: Vec<AnswerPlan> = {
        let mut g = PLAN.lock().unwrap();
        let mut v: Vec<AnswerPlan> = g.drain(..).collect();
        v.reverse();
        v
    };
    for p in plans {
        let mut q = question.clone();
        if p.corrupt_question && !q.is_empty() {
            q[0] ^= 0xFF;
        }
        let dst_port = match p.dst_port {
            DstPort::Query => query_port,
            DstPort::Fixed(port) => port,
            DstPort::NextToQuery => query_port.wrapping_add(1),
        };
        let tx_id = p.tx_id.unwrap_or(if p.flip_id { !id } else { id });
        queue_answer(
            p.src_ip, p.src_port, dst_port, tx_id,
            p.flags, p.qdcount, &q, p.answer_ip,
        );
    }
}

fn base_plan() -> AnswerPlan {
    AnswerPlan {
        src_ip: SERVER_IP,
        src_port: DNS_SERVER_PORT,
        dst_port: DstPort::Query,
        tx_id: None,
        flip_id: false,
        flags: 0x8180, // QR=1, RD=1, RA=1, RCODE=0
        qdcount: 1,
        corrupt_question: false,
        answer_ip: [93, 184, 216, 34],
    }
}

/// The honest path: the server we asked answers our own question, and the
/// address comes back. Without this every rejection test below would pass
/// on a resolver that never accepts anything.
#[test]
fn a_genuine_answer_from_the_server_we_asked_is_accepted() {
    let _g = begin();
    plan(&[base_plan()]);
    assert_eq!(
        dns::resolve_with_yield("host.test", core::hint::spin_loop), Some([93, 184, 216, 34]),
        "a well-formed answer from the server we queried must resolve",
    );
}

/// A name is up to 253 characters in labels of up to 63: the whole-name
/// limit is not the label limit.
#[test]
fn long_name_resolves() {
    let _g = begin();
    let label = "a".repeat(60);
    let name = format!("{label}.{label}.{label}.{}.test", "b".repeat(50));
    assert!(name.len() > 63 && name.len() <= 253);
    plan(&[base_plan()]);
    assert_eq!(dns::resolve_with_yield(&name, core::hint::spin_loop), Some([93, 184, 216, 34]));
}

#[test]
fn name_limits_label_and_total() {
    let _g = begin();
    let too_long_label = format!("{}.test", "a".repeat(64));
    let too_long_name = format!("{0}.{0}.{0}.{0}.tt", "a".repeat(62));
    assert!(too_long_name.len() > 253);
    for name in [too_long_label, too_long_name] {
        assert_eq!(dns::resolve_with_yield(&name, core::hint::spin_loop), None);
        assert!(sent_query().is_none(), "a name no server accepts is not asked");
    }
}

/// An answer is served from the cache for its TTL, and a TTL of 0 is not
/// cached at all: the second lookup asks again.
#[test]
fn answers_cached_for_ttl() {
    let hz = azos_time::TIMER_FREQ;
    let t0 = 5_000_000;
    let _g = begin();
    ANSWER_TTL.store(10, std::sync::atomic::Ordering::Relaxed);
    plan(&[base_plan()]);
    azos_drv_irqchip::clint::set_test_time(t0);
    assert_eq!(dns::resolve_with_yield("ttl10.test", core::hint::spin_loop), Some([93, 184, 216, 34]));

    raw::reset();
    azos_drv_irqchip::clint::set_test_time(t0 + 5 * hz);
    assert_eq!(dns::resolve_with_yield("ttl10.test", core::hint::spin_loop), Some([93, 184, 216, 34]), "inside its TTL");
    assert!(sent_query().is_none(), "served from the cache");

    azos_drv_irqchip::clint::set_test_time(t0 + 11 * hz);
    assert_eq!(dns::resolve_with_yield("ttl10.test", core::hint::spin_loop), None, "nobody answers the new query");
    assert!(sent_query().is_some(), "past its TTL the server is asked again");
}

#[test]
fn zero_ttl_not_cached() {
    let _g = begin();
    ANSWER_TTL.store(0, std::sync::atomic::Ordering::Relaxed);
    plan(&[base_plan()]);
    assert_eq!(dns::resolve_with_yield("ttl0.test", core::hint::spin_loop), Some([93, 184, 216, 34]));
    raw::reset();
    assert_eq!(dns::resolve_with_yield("ttl0.test", core::hint::spin_loop), None);
    assert!(sent_query().is_some(), "TTL 0 means ask again");
}

/// A reply to a query from a NAT-translated port would match a LAN mapping
/// and be forwarded: with masquerade on, no source port falls in that
/// range; with it off, the resolver keeps the whole range.
#[test]
fn ports_avoid_the_nat_range() {
    let (lo, hi) = (azos_limits::NAT_PORT_MIN as u32, azos_limits::NAT_PORT_MAX as u32);
    for nat in [true, false] {
        let held = dns::nat_held(nat, lo, hi);
        let span = dns::source_port_span(held);
        assert_eq!(span, if nat { 64_512 - (hi - lo + 1) as u64 } else { 64_512 }, "nat {nat}");
        let mut prev = 0u32;
        for off in 0..span {
            let p = dns::port_at(off, held) as u32;
            assert!(p >= 1024 && p > prev, "nat {nat}: port {p}");
            assert!(!nat || !(lo..=hi).contains(&p), "port {p} is in the NAT range");
            prev = p;
        }
        assert_eq!(prev, 65535, "nat {nat}: the rest of the range is reachable");
    }
}

/// **A forged datagram must not consume the query slot.**
///
/// `handle_response` latches the FIRST datagram it accepts and
/// `resolve` then parses it — and `parse_response` re-checks the
/// transaction id and the question on its own terms. So a forgery that
/// slips past `handle_response` cannot POISON the answer; what it does is
/// take the one-shot latch and block the genuine reply behind it. The
/// consequence of these checks is denial of resolution, not a wrong
/// address, and that is what these tests measure: the forgery arrives
/// first, the real answer second, and the real one must still win.
///
/// (Measured this way because the obvious observable cannot see it: with
/// the check removed, `resolve` still returns `None` for a bad answer —
/// `parse_response` rejects it downstream — so a test that only asserts
/// `None` passes either way. It did, for four of these.)
#[test]
fn a_forged_transaction_id_cannot_block_the_genuine_answer() {
    let _g = begin();
    plan(&[
        AnswerPlan { tx_id: Some(0xDEAD), answer_ip: [6, 6, 6, 6], ..base_plan() },
        base_plan(),
    ]);
    assert_eq!(
        dns::resolve_with_yield("wrongid.test", core::hint::spin_loop), Some([93, 184, 216, 34]),
        "a datagram with the wrong transaction id must be discarded, not \
         latched — latching it denies the resolution",
    );
}

/// The source endpoint is checked against the server the query actually
/// went to. The destination port alone identifies nothing — it is the
/// field every off-path forgery aims at.
#[test]
fn an_answer_from_the_wrong_source_is_refused() {
    let _g = begin();
    plan(&[AnswerPlan { src_ip: ATTACKER_IP, answer_ip: [6, 6, 6, 6], ..base_plan() }]);
    assert_eq!(
        dns::resolve_with_yield("wrongsrc.test", core::hint::spin_loop), None,
        "an answer from a host we never asked must be refused",
    );

    // Right host, wrong port.
    raw::reset();
    inbound::reset();
    plan(&[AnswerPlan { src_port: 5354, answer_ip: [6, 6, 6, 6], ..base_plan() }]);
    assert_eq!(
        dns::resolve_with_yield("wrongport.test", core::hint::spin_loop), None,
        "an answer from the right host on the wrong port is still not ours",
    );
}

/// The echoed question must be byte-identical to the one we asked. A
/// forger who guessed the hostname wrongly answers a different question —
/// and must not take the latch with it.
#[test]
fn an_answer_echoing_a_different_question_cannot_block_the_genuine_one() {
    let _g = begin();
    plan(&[
        AnswerPlan { corrupt_question: true, answer_ip: [6, 6, 6, 6], ..base_plan() },
        base_plan(),
    ]);
    assert_eq!(
        dns::resolve_with_yield("otherq.test", core::hint::spin_loop), Some([93, 184, 216, 34]),
        "an answer to a question we did not ask must be discarded",
    );
}

/// A datagram with the QR bit clear is a QUERY, and QDCOUNT must be
/// exactly 1. Neither shape may take the latch.
#[test]
fn a_query_shaped_datagram_cannot_block_the_genuine_answer() {
    let _g = begin();
    plan(&[
        AnswerPlan { flags: 0x0100, answer_ip: [6, 6, 6, 6], ..base_plan() },
        base_plan(),
    ]);
    assert_eq!(
        dns::resolve_with_yield("qrclear.test", core::hint::spin_loop), Some([93, 184, 216, 34]),
        "QR=0 means it is a query, not an answer",
    );

    raw::reset();
    inbound::reset();
    plan(&[
        AnswerPlan { qdcount: 2, answer_ip: [6, 6, 6, 6], ..base_plan() },
        base_plan(),
    ]);
    assert_eq!(
        dns::resolve_with_yield("qdcount.test", core::hint::spin_loop), Some([93, 184, 216, 34]),
        "QDCOUNT must be exactly 1",
    );
}

/// **First valid answer wins.** Two datagrams that both pass every check
/// can still race, and the latch decides. Without it a forgery arriving
/// just behind a genuine reply overwrites it in the window before
/// `resolve` reads the buffer — which is a poisoning, not merely a denial.
///
/// This needs two answers that are BOTH acceptable, which is why the
/// forgery tests above cannot reach it: theirs are rejected before the
/// latch is consulted.
#[test]
fn the_first_valid_answer_wins_the_race() {
    let _g = begin();
    plan(&[
        base_plan(),
        AnswerPlan { answer_ip: [6, 6, 6, 6], ..base_plan() },
    ]);
    assert_eq!(
        dns::resolve_with_yield("race.test", core::hint::spin_loop), Some([93, 184, 216, 34]),
        "the second answer must not overwrite the first in the window \
         before `resolve` reads it",
    );
}

/// Nothing may be latched while no query is outstanding.
///
/// **This one has no canary, and the reason is worth writing down.**
/// Removing the `active` check does not change what `resolve` returns:
/// arming a query clears `response_ready` and `response_len`, so a
/// datagram latched between queries is wiped before the next one can read
/// it. The check closes the window rather than a reachable hole — defence
/// in depth. The test still pins the behaviour, but it cannot prove the
/// line is load-bearing, and it does not claim to.
#[test]
fn an_unprompted_response_cannot_pre_load_the_next_query() {
    let _g = begin();

    // Fire one resolve so a well-formed answer exists on the wire...
    plan(&[base_plan()]);
    assert_eq!(dns::resolve_with_yield("first.test", core::hint::spin_loop), Some([93, 184, 216, 34]));

    // ...then replay that exact answer while nothing is outstanding.
    let (id, question, query_port) = sent_query().expect("a query was sent");
    raw::reset();
    inbound::reset();
    queue_answer(SERVER_IP, DNS_SERVER_PORT, query_port, id, 0x8180, 1, &question, [6, 6, 6, 6]);
    super::net_poll();

    // A different name must not be answered by the replayed datagram.
    inbound::reset();
    assert_eq!(
        dns::resolve_with_yield("second.test", core::hint::spin_loop), None,
        "a response latched outside a query would answer the next question",
    );
}

// ── Query source port (RFC 5452 §9.2) ─────────────────────────────────

/// **Each query leaves from a port of its own, never 5353.**
///
/// RFC 5452 §9.2: an unpredictable source port, from 1024 and up. Every
/// query used to leave from 5353, which is mDNS's (RFC 6762). Three
/// unanswered queries: three ports, all >= 1024, none 5353 or the NTP
/// intercept port, pairwise distinct.
#[test]
fn each_query_leaves_from_its_own_source_port_never_5353() {
    let _g = begin();
    for (name, seed) in [("one.test", 0x2000_0000), ("two.test", 0x6000_0000), ("three.test", 0xa000_0000)] {
        let _source = super::random_source::install(super::random_source::seeded_source, seed);
        assert_eq!(dns::resolve_with_yield(name, core::hint::spin_loop), None, "nobody answers");
    }
    let ports = query_source_ports();
    assert_eq!(ports.len(), 3, "one query per resolve");
    for p in &ports {
        assert!(*p >= 1024, "port {p}: RFC 5452 §9.2 allows 53 or 1024 and above");
        assert_ne!(*p, MDNS_PORT, "5353 is mDNS's port");
        assert_ne!(*p, NTP_CLIENT_PORT, "1123 is intercepted for NTP");
    }
    assert!(
        ports[0] != ports[1] && ports[1] != ports[2] && ports[0] != ports[2],
        "a fixed or repeating source port: {ports:?}",
    );
}

/// **A valid answer addressed to the wrong port cannot take the query.**
///
/// Both forgeries are otherwise perfect — the server we asked, the real
/// transaction id, the real question — and carry 6.6.6.6. One goes to
/// 5353, where every answer used to be taken; one to the port next to the
/// query's. The genuine answer comes last. Nothing downstream looks at
/// the port again, so without the port match the first forgery latches
/// and 6.6.6.6 is the result: a poisoning, not a denial.
#[test]
fn a_valid_answer_to_the_wrong_port_cannot_take_the_query() {
    let _g = begin();
    plan(&[
        AnswerPlan { dst_port: DstPort::Fixed(MDNS_PORT), answer_ip: [6, 6, 6, 6], ..base_plan() },
        AnswerPlan { dst_port: DstPort::NextToQuery, answer_ip: [6, 6, 6, 6], ..base_plan() },
        base_plan(),
    ]);
    assert_eq!(
        dns::resolve_with_yield("portcheck.test", core::hint::spin_loop), Some([93, 184, 216, 34]),
        "an answer is ours only if it comes back to the port the query left from",
    );
}

/// **The right port with the wrong transaction id cannot block the
/// genuine answer.** The id is inverted from the real one, so it is wrong
/// whatever was drawn.
///
/// Forgery first, genuine second, for the reason the module records:
/// `parse_response` checks the id again, so a lone forgery comes back
/// `None` with or without the check in `handle_response`. What the check
/// prevents is the forgery taking the one-shot latch.
#[test]
fn the_right_port_with_the_wrong_id_cannot_block_the_genuine_answer() {
    let _g = begin();
    plan(&[
        AnswerPlan { flip_id: true, answer_ip: [6, 6, 6, 6], ..base_plan() },
        base_plan(),
    ]);
    assert_eq!(
        dns::resolve_with_yield("portid.test", core::hint::spin_loop), Some([93, 184, 216, 34]),
        "right port, wrong id: not an answer to our query",
    );
}

/// **The right port and the right id resolve**, and once `resolve` has
/// returned the port routes nothing to the resolver any more.
#[test]
fn the_right_port_and_the_right_id_resolve() {
    let _g = begin();
    plan(&[base_plan()]);
    assert_eq!(dns::resolve_with_yield("portok.test", core::hint::spin_loop), Some([93, 184, 216, 34]));
    let (_, _, query_port) = sent_query().expect("a query was sent");
    assert_ne!(query_port, MDNS_PORT);
    assert_eq!(
        dns::active_port(), 0,
        "no query outstanding: a reply to its port is a datagram to a port nobody holds",
    );
}

/// **An outstanding query does not take datagrams meant for a socket.**
///
/// The resolver's intercept in `udp::dispatch` sits ahead of the socket
/// table, and its port match is what keeps a query from swallowing traffic
/// addressed to a socket on another port. The far end sends a datagram to
/// a bound socket first and the genuine answer second; each must arrive
/// where it was addressed.
///
/// This is the test that pins the dispatch match. Without that match the
/// tests above stay green: the check under the lock still refuses the
/// stray, so the answer resolves — but the socket's datagram is gone.
#[test]
fn a_datagram_to_a_bound_socket_is_not_taken_by_an_outstanding_query() {
    const SOCKET_PORT: u16 = 40_404;
    let _g = begin();
    for i in 0..super::udp::UDP_MAX_SOCKETS {
        super::udp::unbind(i);
    }
    let sock = super::udp::bind(SOCKET_PORT);
    assert!(sock >= 0, "no UDP socket");

    plan(&[
        AnswerPlan { dst_port: DstPort::Fixed(SOCKET_PORT), answer_ip: [6, 6, 6, 6], ..base_plan() },
        base_plan(),
    ]);
    let resolved = dns::resolve_with_yield("socket.test", core::hint::spin_loop);

    let mut buf = [0u8; 512];
    let (mut src_ip, mut src_port) = ([0u8; 4], 0u16);
    let n = super::udp::recvfrom(sock, &mut buf, &mut src_ip, &mut src_port);
    super::udp::unbind(sock as usize);

    assert_eq!(resolved, Some([93, 184, 216, 34]), "the genuine answer still resolves");
    assert!(n > 0, "the datagram to port {SOCKET_PORT} was taken by the query, not delivered");
    assert_eq!((src_ip, src_port), (SERVER_IP, DNS_SERVER_PORT));
}

/// Set when the stale-route far end has acted, so it acts once per test.
static STALE_ROUTE_FIRED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// A DNS answer message (no UDP or IP) with one A record.
fn answer_message(tx_id: u16, question: &[u8], answer_ip: [u8; 4]) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&tx_id.to_be_bytes());
    d.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, RCODE=0
    d.extend_from_slice(&1u16.to_be_bytes());      // QDCOUNT
    d.extend_from_slice(&1u16.to_be_bytes());      // ANCOUNT
    d.extend_from_slice(&[0, 0, 0, 0]);            // NSCOUNT, ARCOUNT
    d.extend_from_slice(question);
    d.extend_from_slice(&[0xC0, 0x0C]);            // pointer to the question name
    d.extend_from_slice(&1u16.to_be_bytes());      // TYPE A
    d.extend_from_slice(&1u16.to_be_bytes());      // CLASS IN
    d.extend_from_slice(&60u32.to_be_bytes());     // TTL
    d.extend_from_slice(&4u16.to_be_bytes());      // RDLENGTH
    d.extend_from_slice(&answer_ip);
    d
}

/// The far end for the stale-route test: hands `handle_response` a valid
/// answer for 6.6.6.6 on a port that is not the query's — the hand-off a
/// racing `dispatch` would make — then sends the genuine answer by wire.
fn stale_route_then_genuine() {
    let (id, question, query_port) = match sent_query() {
        Some(v) => v,
        None => return, // nothing asked yet
    };
    if STALE_ROUTE_FIRED.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    dns::handle_response(
        &SERVER_IP, DNS_SERVER_PORT, query_port.wrapping_add(1),
        &answer_message(id, &question, [6, 6, 6, 6]),
    );
    queue_answer(SERVER_IP, DNS_SERVER_PORT, query_port, id, 0x8180, 1, &question, [93, 184, 216, 34]);
}

/// **A datagram routed on a stale port is refused under the lock.**
///
/// `udp::dispatch` reads `dns::active_port()` without `DNS_QUERY`'s lock.
/// If one query ends and the next arms on another port between that read
/// and `handle_response`, a datagram addressed to the old port reaches the
/// resolver while the new query is outstanding. A single-threaded test
/// cannot schedule that race through the wire, so the far end makes the
/// hand-off directly: `handle_response` with a port that is not the
/// query's, carrying an otherwise valid answer. The re-check under the
/// lock must refuse it, and the genuine answer must still win.
#[test]
fn a_datagram_routed_on_a_stale_port_is_refused_under_the_lock() {
    let _g = begin();
    STALE_ROUTE_FIRED.store(false, std::sync::atomic::Ordering::SeqCst);
    inbound::on_poll(stale_route_then_genuine);
    assert_eq!(
        dns::resolve_with_yield("stale.test", core::hint::spin_loop), Some([93, 184, 216, 34]),
        "a datagram for another port must not take the query's latch",
    );
}

/// a resolution waits up to `NET_DNS_TIMEOUT_MS` for the
/// answer, and a caller that spun for that long would pin its hart.
/// `resolve_with_yield` lets the caller (the `Net` interface's `resolve`,
/// the NTP client task) cooperate with the scheduler instead; this pins
/// that it actually calls `yield_fn`, not just that it compiles. Nobody
/// answers, so the loop must run to its full timeout and therefore call
/// it at least once.
#[test]
fn resolve_with_yield_calls_the_yield_function_while_it_waits() {
    static CALLS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    fn count() {
        CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    let _g = begin();
    CALLS.store(0, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(
        dns::resolve_with_yield("nobody-answers.test", count), None,
        "precondition: nobody answers, so this must time out",
    );
    assert!(
        CALLS.load(std::sync::atomic::Ordering::Relaxed) > 0,
        "a 2-second timeout with nobody answering must call yield_fn at \
         least once -- a hart with nothing else to run must still be \
         able to hand off instead of spinning",
    );
}

/// The cache answers nobody the name server is closed to.
#[test]
fn refused_asker_misses_cache() {
    let _g = begin();
    plan(&[base_plan()]);
    let ip = Some([93, 184, 216, 34]);
    assert_eq!(dns::resolve_with_yield("kept.test", core::hint::spin_loop), ip);
    assert_eq!(dns::resolve_for("kept.test", core::hint::spin_loop, &mut |_| true), Ok(ip), "from the cache");
    assert_eq!(dns::resolve_for("kept.test", core::hint::spin_loop, &mut |_| false), Err(dns::Refused));
}

/// The right to ask is looked at again when the question leaves.
#[test]
fn query_asks_again_before_leaving() {
    let _g = begin();
    let mut asked = 0;
    let mut once = |server: &[u8; 4]| {
        assert_eq!(*server, SERVER_IP);
        asked += 1;
        asked == 1
    };
    assert_eq!(dns::resolve_for("late.test", core::hint::spin_loop, &mut once), Err(dns::Refused));
    assert_eq!(asked, 2);
    assert!(sent_query().is_none(), "the question left");
}
