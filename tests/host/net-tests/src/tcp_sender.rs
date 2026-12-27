// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Congestion window, loss recovery, and the RFC 793 replies around a connection.
//! MSS is 1000 unless a test says otherwise and the peer window is 65535 unscaled, so `cwnd` alone bounds the flight. The constants below restate private values from `tcp.rs`.

use super::tcp_rx::{begin, clean, deliver, slot_in, st, OUR_IP, PEER_IP};
use super::{tcp, wire};
use azos_limits::TCP_BUF_SIZE;

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

const TICKS_PER_MS: u64 = 10_000;
/// `RTO_INITIAL_MS`: nothing has been timed on a fresh connection.
const RTO_INITIAL: u64 = 1_000 * TICKS_PER_MS;
/// `RTO_VAR_FLOOR_MS`: the least the variance term adds to SRTT.
const VAR_FLOOR: u64 = 200 * TICKS_PER_MS;
/// `INVALID_ACK_INTERVAL_MS`.
const INVALID_ACK_INTERVAL: u64 = 500 * TICKS_PER_MS;
/// `SYN_RETRY_INTERVAL_MS`: when an unanswered SYN-ACK is sent again.
const SYN_RETRY: u64 = 1_000 * TICKS_PER_MS;
/// Clock when `open` returns: one `SYN_RETRY` after `begin()`, when an unanswered SYN-ACK is resent.
const T0: u64 = 10_000 + SYN_RETRY;

/// Initial window in 1000-byte segments at an MSS of 1000: RFC 6928's min(10 * SMSS, max(2 * SMSS, 14600)) bytes.
const IW: usize = 10;

pub(crate) const SEG: usize = 1000;
pub(crate) const WIN: u16 = 65535;

/// `TCP_SND_BUF_SIZE` = `TCP_BUF_SIZE` in `tcp.rs`. It bounds the flight twice: `send_data` never lets it pass, and `grow_cwnd` never lets `cwnd` pass it.
const SEND_RING: usize = TCP_BUF_SIZE;

/// False when the ring, not `cwnd`, would bound the flight. The test then prints why and returns.
fn send_ring_holds(test: &str, needed: usize, flight: &str) -> bool {
    if SEND_RING >= needed {
        return true;
    }
    println!(
        "[skip] tcp_sender::{test}: needs a send ring of at least {needed} B ({flight}), \
         so that cwnd and not the ring bounds the flight; this build's is {SEND_RING} B",
    );
    false
}

fn seg(
    src_port: u16, dst_port: u16, seq: u32, ack: u32,
    flags: u8, window: u16, opts: &[u8], payload: &[u8],
) -> Vec<u8> {
    assert_eq!(opts.len() % 4, 0, "options must be padded to whole words");
    let mut s = Vec::with_capacity(20 + opts.len() + payload.len());
    s.extend_from_slice(&src_port.to_be_bytes());
    s.extend_from_slice(&dst_port.to_be_bytes());
    s.extend_from_slice(&seq.to_be_bytes());
    s.extend_from_slice(&ack.to_be_bytes());
    s.push((((20 + opts.len()) / 4) as u8) << 4);
    s.push(flags);
    s.extend_from_slice(&window.to_be_bytes());
    s.extend_from_slice(&[0, 0, 0, 0]);
    s.extend_from_slice(opts);
    s.extend_from_slice(payload);
    let pseudo = wire::pseudo_checksum(&PEER_IP, &OUR_IP, wire::IP_PROTO_TCP, s.len() as u16);
    let ck = tcp::tcp_checksum(pseudo, &s);
    s[16..18].copy_from_slice(&ck.to_be_bytes());
    s
}

#[derive(Debug, Clone)]
pub(crate) struct Out {
    pub(crate) seq: u32,
    ack: u32,
    flags: u8,
    pub(crate) payload: Vec<u8>,
}

fn sent() -> Vec<Out> {
    wire::sent()
        .iter()
        .filter(|s| s.proto == wire::IP_PROTO_TCP)
        .map(|s| {
            let p = &s.payload;
            let off = ((p[12] >> 4) as usize) * 4;
            Out {
                seq: u32::from_be_bytes([p[4], p[5], p[6], p[7]]),
                ack: u32::from_be_bytes([p[8], p[9], p[10], p[11]]),
                flags: p[13],
                payload: p[off..].to_vec(),
            }
        })
        .collect()
}

pub(crate) fn data_sent() -> Vec<Out> {
    sent().into_iter().filter(|o| !o.payload.is_empty()).collect()
}

fn mss(v: u16) -> [u8; 4] {
    let b = v.to_be_bytes();
    [2, 4, b[0], b[1]]
}

const SACK_PERM: [u8; 4] = [1, 1, 4, 2];

/// Byte `i` is `i % 251`, so a byte resent from the wrong place in the ring cannot pass for the right one.
pub(crate) fn pattern(off: usize, n: usize) -> Vec<u8> {
    (off..off + n).map(|i| (i % 251) as u8).collect()
}

/// Passive open. Returns (idx, our SND.NXT, the peer's next sequence), clock at `T0`, window at RFC 6928's initial window.
fn open(port: u16, peer_port: u16, peer_isn: u32, mss_v: u16, sack: bool) -> (usize, u32, u32) {
    open_inner(port, peer_port, peer_isn, mss_v, sack, false)
}

/// `open` with the first SYN-ACK lost. The window then starts at one segment (RFC 5681 §3.1).
fn open_after_lost_synack(
    port: u16, peer_port: u16, peer_isn: u32, mss_v: u16, sack: bool,
) -> (usize, u32, u32) {
    open_inner(port, peer_port, peer_isn, mss_v, sack, true)
}

fn open_inner(
    port: u16, peer_port: u16, peer_isn: u32, mss_v: u16, sack: bool, lost_synack: bool,
) -> (usize, u32, u32) {
    assert!(tcp::listen(port) >= 0, "no free connection slot for the listener");
    let mut opts = mss(mss_v).to_vec();
    if sack {
        opts.extend_from_slice(&SACK_PERM);
    }
    wire::clear_sent();
    deliver(&seg(peer_port, port, peer_isn, 0, SYN, WIN, &opts, &[]));
    let synack = sent().pop().expect("a SYN to a listening port must be answered");
    assert_eq!(synack.flags & (SYN | ACK | RST | FIN), SYN | ACK, "expected a SYN-ACK");
    let idx = slot_in(tcp::TcpState::SynRcvd).expect("the SYN must open a half-open slot");
    azos_drv_irqchip::clint::set_test_time(T0);
    if lost_synack {
        wire::clear_sent();
        tcp::tcp_tick();
        let again = sent().pop().expect("an unanswered SYN-ACK is resent");
        assert_eq!((again.flags & (SYN | ACK), again.seq), (SYN | ACK, synack.seq));
    }
    let ours = synack.seq.wrapping_add(1);
    let theirs = peer_isn.wrapping_add(1);
    deliver(&seg(peer_port, port, theirs, ours, ACK, WIN, &[], &[]));
    assert!(
        tcp::conn_state(idx) == tcp::TcpState::Established,
        "the third leg must establish it, got {}", st(tcp::conn_state(idx)),
    );
    wire::clear_sent();
    (idx, ours, theirs)
}

pub(crate) struct Stream {
    idx: usize,
    pub(crate) next: usize,
}

impl Stream {
    fn new(idx: usize) -> Self {
        Stream { idx, next: 0 }
    }

    fn fill(&mut self) -> usize {
        let mut k = 0;
        loop {
            let n = tcp::send_data(self.idx, &pattern(self.next, SEG));
            assert!(n >= 0, "send_data failed on an established connection: {n}");
            if n == 0 {
                return k;
            }
            assert_eq!(n as usize, SEG, "a whole segment, or nothing");
            self.next += SEG;
            k += 1;
            assert!(k <= 200, "the window never closed");
        }
    }
}

/// The peer's bare ACK: cumulative `ack`, `window`, and SACK `blocks` in the order given.
pub(crate) fn peer_ack(port: u16, peer_port: u16, theirs: u32, ack: u32, window: u16, blocks: &[(u32, u32)]) {
    let mut opts = Vec::new();
    if !blocks.is_empty() {
        opts.extend_from_slice(&[1, 1, 5, 2 + 8 * blocks.len() as u8]);
        for &(l, r) in blocks {
            opts.extend_from_slice(&l.to_be_bytes());
            opts.extend_from_slice(&r.to_be_bytes());
        }
    }
    deliver(&seg(peer_port, port, theirs, ack, ACK, window, &opts, &[]));
}

/// Slow start until `n` 1000-byte segments are in flight. Returns (stream, SND.UNA, the peer's next sequence). The stream offset at SND.UNA is `stream.next - n * SEG`.
pub(crate) fn in_flight(
    port: u16, peer_port: u16, peer_isn: u32, mss_v: u16, sack: bool, n: usize,
) -> (Stream, u32, u32) {
    assert!(n >= 2);
    let (idx, ours, theirs) = open_after_lost_synack(port, peer_port, peer_isn, mss_v, sack);
    let mut s = Stream::new(idx);
    assert_eq!(s.fill(), 1, "precondition: a window of one segment");
    let mut una = ours;
    for _ in 1..n {
        una = una.wrapping_add(SEG as u32);
        peer_ack(port, peer_port, theirs, una, WIN, &[]);
        assert_eq!(s.fill(), 2, "precondition: slow start");
    }
    assert_eq!(tcp::send_data(idx, &pattern(s.next, SEG)), 0, "precondition: {n} in flight");
    wire::clear_sent();
    (s, una, theirs)
}

/// Three segments in flight. Returns (idx, SND.UNA, the peer's next sequence). SND.UNA sits at stream offset 2000.
fn three_in_flight(port: u16, peer_port: u16, peer_isn: u32) -> (usize, u32, u32) {
    let (s, una, theirs) = in_flight(port, peer_port, peer_isn, SEG as u16, false, 3);
    assert_eq!(s.next - 3 * SEG, 2 * SEG);
    (s.idx, una, theirs)
}

#[test]
fn the_initial_window_is_ten_segments() {
    let _g = begin();
    let (idx, ours, _theirs) = open(7900, 46000, 0x2000_0000, SEG as u16, false);
    let mut s = Stream::new(idx);

    assert_eq!(s.fill(), IW, "cwnd 10000 admits ten 1000-byte segments before any ACK");
    let out = data_sent();
    assert_eq!(out.len(), IW, "all must be on the wire, not only counted");
    assert_eq!(out[0].seq, ours);
    assert_eq!(out[1].seq, ours.wrapping_add(SEG as u32), "the second follows the first");
    assert_eq!(out[1].payload, pattern(SEG, SEG));
    assert!(tcp::is_unacked(idx));
}

#[test]
fn the_initial_window_follows_the_mss() {
    let _g = begin();
    let (idx, _ours, _theirs) = open(7908, 46008, 0x2080_0000, 1460, false);
    assert_eq!(Stream::new(idx).fill(), 14, "14600 bytes hold fourteen 1000-byte segments");

    let (idx, _ours, _theirs) = open(7918, 46018, 0x2090_0000, 536, false);
    let mut k = 0;
    while tcp::send_data(idx, &pattern(k * 536, SEG)) > 0 {
        k += 1;
        assert!(k <= 20, "the window never closed");
    }
    assert_eq!(k, 10, "ten segments of the peer's 536-byte MSS");
}

#[test]
fn a_resent_synack_starts_the_window_at_one_segment() {
    let _g = begin();
    let (idx, _ours, _theirs) = open_after_lost_synack(7919, 46019, 0x20A0_0000, SEG as u16, false);
    assert_eq!(Stream::new(idx).fill(), 1, "one segment after a lost SYN-ACK");
}

#[test]
fn slow_start_releases_two_segments_for_each_one_acknowledged() {
    let _g = begin();
    let (idx, ours, theirs) = open_after_lost_synack(7901, 46001, 0x2100_0000, SEG as u16, false);
    let mut s = Stream::new(idx);
    assert_eq!(s.fill(), 1);
    for round in 1..=4u32 {
        peer_ack(7901, 46001, theirs, ours.wrapping_add(round * SEG as u32), WIN, &[]);
        assert_eq!(s.fill(), 2, "round {round}: one segment acknowledged, cwnd += 1000");
    }
}

#[test]
fn congestion_avoidance_grows_by_about_one_segment_per_window() {
    let _g = begin();
    let (idx, ours, theirs) = open_after_lost_synack(7902, 46002, 0x2200_0000, SEG as u16, false);
    let mut s = Stream::new(idx);
    assert_eq!(s.fill(), 1);
    peer_ack(7902, 46002, theirs, ours.wrapping_add(SEG as u32), WIN, &[]);
    assert_eq!(s.fill(), 2);

    azos_drv_irqchip::clint::set_test_time(T0 + RTO_INITIAL);
    tcp::tcp_tick();
    peer_ack(7902, 46002, theirs, ours.wrapping_add(3 * SEG as u32), WIN, &[]);
    assert_eq!(s.fill(), 2, "precondition: cwnd is back at ssthresh, 2000");

    let mut counts = Vec::new();
    for round in 4..=7u32 {
        peer_ack(7902, 46002, theirs, ours.wrapping_add(round * SEG as u32), WIN, &[]);
        counts.push(s.fill());
    }
    assert_eq!(counts, vec![1, 1, 2, 1], "above ssthresh the window must grow by SMSS*SMSS/cwnd");
}

#[test]
fn a_timeout_resends_one_segment_and_collapses_the_window() {
    let _g = begin();
    let (idx, ours, theirs) = open(7903, 46003, 0x2300_0000, SEG as u16, false);
    let mut s = Stream::new(idx);
    assert_eq!(s.fill(), IW);
    wire::clear_sent();

    azos_drv_irqchip::clint::set_test_time(T0 + RTO_INITIAL);
    tcp::tcp_tick();
    let out = data_sent();
    assert_eq!(out.len(), 1, "a timeout resends one segment, got {}", out.len());
    assert_eq!(out[0].seq, ours, "from SND.UNA");
    assert_eq!(out[0].payload, pattern(0, SEG));
    assert_eq!(tcp::send_data(idx, &pattern(IW * SEG, SEG)), 0,
        "10000 bytes in flight against a one-segment window");

    // ssthresh is max(10000 / 2, 2000) = 5000, and slow start from 1000 leaves room for three.
    peer_ack(7903, 46003, theirs, ours.wrapping_add((IW * SEG) as u32), WIN, &[]);
    assert_eq!(s.fill(), 3, "the window must regrow from one segment, not resume at ten");
}

#[test]
fn the_third_duplicate_ack_resends_the_first_unacknowledged_segment() {
    let _g = begin();
    let (_idx, una, theirs) = three_in_flight(7904, 46004, 0x2400_0000);

    peer_ack(7904, 46004, theirs, una, WIN, &[]);
    peer_ack(7904, 46004, theirs, una, WIN, &[]);
    assert!(data_sent().is_empty(), "two duplicates are not a loss");

    peer_ack(7904, 46004, theirs, una, WIN, &[]);
    let out = data_sent();
    assert_eq!(out.len(), 1, "the third duplicate must resend exactly one segment");
    assert_eq!(out[0].seq, una);
    assert_eq!(out[0].payload, pattern(2 * SEG, SEG), "the bytes at SND.UNA, from the ring");
}

#[test]
fn window_updates_are_not_duplicate_acks() {
    let _g = begin();
    let (_idx, una, theirs) = three_in_flight(7905, 46005, 0x2500_0000);

    for w in [60_000u16, 50_000, 40_000, 30_000] {
        peer_ack(7905, 46005, theirs, una, w, &[]);
    }
    assert!(data_sent().is_empty(),
        "four window updates were counted as duplicates and resent a segment nobody lost");

    for _ in 0..3 {
        peer_ack(7905, 46005, theirs, una, 30_000, &[]);
    }
    assert_eq!(data_sent().len(), 1, "three true duplicates must still resend");
}

#[test]
fn acks_carrying_data_are_not_duplicate_acks() {
    let _g = begin();
    let (_idx, una, mut theirs) = three_in_flight(7906, 46006, 0x2600_0000);

    for _ in 0..4 {
        deliver(&seg(46006, 7906, theirs, una, PSH | ACK, WIN, &[], b"telemetry"));
        theirs = theirs.wrapping_add(9);
    }
    assert!(data_sent().is_empty(),
        "four data segments acknowledging nothing new were counted as duplicates");

    for _ in 0..3 {
        peer_ack(7906, 46006, theirs, una, WIN, &[]);
    }
    assert_eq!(data_sent().len(), 1, "three bare duplicates must still resend");
}

/// RFC 6675 §2: an ACK is a duplicate only when it carries SACK information the previous one did not. MSS is 1460, so a resend that ignored the blocks would carry 460 bytes of the next segment.
#[test]
fn a_resend_skips_the_ranges_the_peer_has_sacked() {
    let _g = begin();
    let (s, una, theirs) = in_flight(7907, 46007, 0x2700_0000, 1460, true, 6);
    let idx = s.idx;
    let off = s.next - 6 * SEG;
    let at = |k: u32| una.wrapping_add(k * 1000);
    let b = (at(1), at(2));
    peer_ack(7907, 46007, theirs, una, WIN, &[b]);
    peer_ack(7907, 46007, theirs, una, WIN, &[(at(3), at(4)), b]);
    assert!(data_sent().is_empty(), "two duplicates are not a loss");

    peer_ack(7907, 46007, theirs, una, WIN, &[(at(3), at(5)), b]);
    let out = data_sent();
    assert_eq!(out.len(), 1, "the third duplicate resends");
    assert_eq!((out[0].seq, out[0].payload.len()), (at(0), 1000),
        "A only: the resend must stop where the SACKed B begins");
    assert_eq!(out[0].payload, pattern(off, 1000));

    // 3000 SACKed bytes above C prove it lost.
    peer_ack(7907, 46007, theirs, una, WIN, &[(at(3), at(6)), b]);
    let out = data_sent();
    assert_eq!(out.len(), 2, "C is lost and the window has room for it");
    assert_eq!((out[1].seq, out[1].payload.len()), (at(2), 1000), "C, stepping over B");
    assert_eq!(out[1].payload, pattern(off + 2000, 1000));

    peer_ack(7907, 46007, theirs, una, WIN, &[(at(3), at(6)), b]);
    assert_eq!(data_sent().len(), 2, "no hole is left below the highest SACKed byte");

    peer_ack(7907, 46007, theirs, at(6), WIN, &[]);
    assert!(!tcp::is_unacked(idx), "the whole flight is acknowledged");
}

/// RFC 6298 §2.2: that ACK is the first RTT sample, so RTO becomes 900 + 4 * 450 = 2700 ms. A timer restarted by it expires at T0 + 3600 ms, not T0 + 2700 ms.
#[test]
fn an_ack_of_new_data_restarts_the_retransmission_timer() {
    let _g = begin();
    let (idx, ours, theirs) = open(7909, 46009, 0x2900_0000, SEG as u16, false);
    let mut s = Stream::new(idx);
    assert_eq!(s.fill(), IW);

    let acked_at = T0 + 900 * TICKS_PER_MS;
    let rto = 2_700 * TICKS_PER_MS;
    azos_drv_irqchip::clint::set_test_time(acked_at);
    peer_ack(7909, 46009, theirs, ours.wrapping_add(SEG as u32), WIN, &[]);
    wire::clear_sent();

    azos_drv_irqchip::clint::set_test_time(T0 + rto);
    tcp::tcp_tick();
    assert!(data_sent().is_empty(), "the timer ran from the first send, not from the ACK");

    azos_drv_irqchip::clint::set_test_time(acked_at + rto);
    tcp::tcp_tick();
    let out = data_sent();
    assert_eq!(out.len(), 1, "one RTO after the ACK, the second segment must time out");
    assert_eq!(out[0].seq, ours.wrapping_add(SEG as u32));
}

/// Measuring from the first send would give an RTO of 3030 ms. The backed-off RTO stays at 2 s.
#[test]
fn an_ack_after_a_retransmission_gives_no_rtt_sample() {
    let _g = begin();
    let (idx, ours, theirs) = open(7910, 46010, 0x2A00_0000, SEG as u16, false);
    assert_eq!(tcp::send_data(idx, &pattern(0, SEG)), SEG as i32);
    azos_drv_irqchip::clint::set_test_time(T0 + RTO_INITIAL);
    tcp::tcp_tick();
    let t1 = T0 + RTO_INITIAL + 10 * TICKS_PER_MS;
    azos_drv_irqchip::clint::set_test_time(t1);
    peer_ack(7910, 46010, theirs, ours.wrapping_add(SEG as u32), WIN, &[]);
    assert!(!tcp::is_unacked(idx), "precondition: acknowledged");

    assert_eq!(tcp::send_data(idx, &pattern(SEG, SEG)), SEG as i32);
    wire::clear_sent();
    azos_drv_irqchip::clint::set_test_time(t1 + 2 * RTO_INITIAL);
    tcp::tcp_tick();
    assert_eq!(data_sent().len(), 1,
        "the RTO must still be the backed-off 2 s; a sample was taken from the retransmitted segment");
}

/// What a sample would change: whether one was taken, SRTT, RTTVAR and RTO.
fn estimate(idx: usize) -> (bool, u64, u64, u64) {
    let e = tcp::conn_rtt(idx).expect("a valid slot");
    (e.measured, e.srtt, e.rttvar, e.rto_ticks)
}

/// The sequence number just past the segment being timed, if one is.
fn timed(idx: usize) -> Option<u32> {
    tcp::conn_rtt(idx).expect("a valid slot").timed_seq
}

/// RFC 6298 §2.3: a 0-tick sample is a measurement, so the next one is averaged in. Taken as a first sample it would make the RTO 300 ms, not 212.5 ms.
#[test]
fn a_sample_of_zero_ticks_counts_and_the_next_one_is_averaged_in() {
    let _g = begin();
    let (idx, ours, theirs) = open(7976, 46516, 0x7600_0000, SEG as u16, false);
    let ms100 = 100 * TICKS_PER_MS;
    assert_eq!(estimate(idx), (false, 0, 0, RTO_INITIAL), "precondition: nothing measured");

    assert_eq!(tcp::send_data(idx, &pattern(0, SEG)), SEG as i32);
    peer_ack(7976, 46516, theirs, ours.wrapping_add(SEG as u32), WIN, &[]);
    assert_eq!(estimate(idx), (true, 0, 0, VAR_FLOOR), "a 0-tick sample is a measurement");

    assert_eq!(tcp::send_data(idx, &pattern(SEG, SEG)), SEG as i32);
    let t1 = T0 + ms100;
    azos_drv_irqchip::clint::set_test_time(t1);
    peer_ack(7976, 46516, theirs, ours.wrapping_add(2 * SEG as u32), WIN, &[]);
    let rto = ms100 / 8 + VAR_FLOOR;
    assert_eq!(estimate(idx), (true, ms100 * 1000 / 8, ms100 * 1000 / 4, rto),
        "the second sample must be averaged into the first, not replace it");

    assert_eq!(tcp::send_data(idx, &pattern(2 * SEG, SEG)), SEG as i32);
    wire::clear_sent();
    azos_drv_irqchip::clint::set_test_time(t1 + rto - TICKS_PER_MS);
    tcp::tcp_tick();
    assert!(data_sent().is_empty(), "a timeout before the RTO");
    azos_drv_irqchip::clint::set_test_time(t1 + rto);
    tcp::tcp_tick();
    assert_eq!(data_sent().len(), 1, "the RTO is 212.5 ms; a second sample taken as the first makes it 300 ms");
}

/// RFC 6298 §2.3 with G = 1 ms would leave the RTO a millisecond above SRTT once RTTVAR decays, shorter than any resend's round trip.
#[test]
fn on_a_steady_path_the_rto_stays_200_ms_above_srtt() {
    let _g = begin();
    let (idx, ours, theirs) = open(7980, 46520, 0x8000_0000, SEG as u16, false);
    let rtt = 300 * TICKS_PER_MS;
    let mut t = T0;
    for k in 0..30u32 {
        assert_eq!(tcp::send_data(idx, &pattern(k as usize * SEG, SEG)), SEG as i32);
        t += rtt;
        azos_drv_irqchip::clint::set_test_time(t);
        peer_ack(7980, 46520, theirs, ours.wrapping_add((k + 1) * SEG as u32), WIN, &[]);
    }
    let (measured, srtt, rttvar, rto) = estimate(idx);
    assert!(measured && srtt == rtt * 1000, "precondition: SRTT settled on 300 ms, got {srtt}");
    assert!(rttvar * 4 / 1000 < TICKS_PER_MS, "precondition: 4 * RTTVAR decayed under G, got {rttvar}");
    assert_eq!(rto, rtt + VAR_FLOOR, "the RTO must be SRTT + 200 ms");

    assert_eq!(tcp::send_data(idx, &pattern(30 * SEG, SEG)), SEG as i32);
    wire::clear_sent();
    azos_drv_irqchip::clint::set_test_time(t + rtt + VAR_FLOOR - TICKS_PER_MS);
    tcp::tcp_tick();
    assert!(data_sent().is_empty(), "a timeout before SRTT + 200 ms");
    azos_drv_irqchip::clint::set_test_time(t + rtt + VAR_FLOOR);
    tcp::tcp_tick();
    assert_eq!(data_sent().len(), 1, "one timeout at SRTT + 200 ms");
}

/// RFC 6298 §5.3: new SACK information is progress, so the timer restarts while the resend may still be on its way.
#[test]
fn new_sack_information_during_recovery_restarts_the_retransmission_timer() {
    let _g = begin();
    let (s, una, theirs) = in_flight(7981, 46521, 0x8100_0000, SEG as u16, true, 10);
    let at = |k: u32| una.wrapping_add(k * 1000);
    let ack = |blocks: &[(u32, u32)]| peer_ack(7981, 46521, theirs, una, WIN, blocks);
    let seqs = || data_sent().iter().map(|o| o.seq).collect::<Vec<_>>();
    for end in 2..=4 {
        ack(&[(at(1), at(end))]);
    }
    assert_eq!(seqs(), vec![at(0)], "precondition: recovery resends S0");
    assert_eq!(estimate(s.idx).3, VAR_FLOOR, "precondition: RTO 200 ms");
    wire::clear_sent();

    let sacked_at = T0 + 150 * TICKS_PER_MS;
    azos_drv_irqchip::clint::set_test_time(sacked_at);
    ack(&[(at(1), at(5))]);
    assert!(seqs().is_empty(), "precondition: no room to resend anything");

    azos_drv_irqchip::clint::set_test_time(T0 + VAR_FLOOR);
    tcp::tcp_tick();
    assert!(seqs().is_empty(), "the timer ran from the last cumulative ACK, not from the SACK at +150 ms");
    azos_drv_irqchip::clint::set_test_time(sacked_at + VAR_FLOOR - TICKS_PER_MS);
    tcp::tcp_tick();
    assert!(seqs().is_empty(), "a timeout before one RTO after the SACK");
    azos_drv_irqchip::clint::set_test_time(sacked_at + VAR_FLOOR);
    tcp::tcp_tick();
    assert_eq!(seqs(), vec![una], "one RTO after the SACK, the timeout resends from SND.UNA");
}

#[test]
fn a_repeated_sack_report_during_recovery_does_not_restart_the_timer() {
    let _g = begin();
    let (_s, una, theirs) = in_flight(7982, 46522, 0x8200_0000, SEG as u16, true, 10);
    let at = |k: u32| una.wrapping_add(k * 1000);
    let ack = |blocks: &[(u32, u32)]| peer_ack(7982, 46522, theirs, una, WIN, blocks);
    let seqs = || data_sent().iter().map(|o| o.seq).collect::<Vec<_>>();
    for end in 2..=4 {
        ack(&[(at(1), at(end))]);
    }
    assert_eq!(seqs(), vec![at(0)], "precondition: recovery resends S0");
    wire::clear_sent();

    azos_drv_irqchip::clint::set_test_time(T0 + 150 * TICKS_PER_MS);
    ack(&[(at(1), at(4))]);
    assert!(seqs().is_empty(), "precondition: nothing resent");
    azos_drv_irqchip::clint::set_test_time(T0 + VAR_FLOOR);
    tcp::tcp_tick();
    assert_eq!(seqs(), vec![una], "a repeated report restarted the timer");
}

/// A tail loss may draw only one or two duplicates, so its timeout still runs from the last cumulative ACK.
#[test]
fn a_new_sack_before_recovery_does_not_restart_the_timer() {
    let _g = begin();
    let (_s, una, theirs) = in_flight(7983, 46523, 0x8300_0000, SEG as u16, true, 10);
    let at = |k: u32| una.wrapping_add(k * 1000);
    let seqs = || data_sent().iter().map(|o| o.seq).collect::<Vec<_>>();

    azos_drv_irqchip::clint::set_test_time(T0 + 150 * TICKS_PER_MS);
    peer_ack(7983, 46523, theirs, una, WIN, &[(at(1), at(2))]);
    assert!(seqs().is_empty(), "precondition: one duplicate starts no recovery");
    azos_drv_irqchip::clint::set_test_time(T0 + VAR_FLOOR);
    tcp::tcp_tick();
    assert_eq!(seqs(), vec![una], "a SACK before recovery restarted the timer");
}

/// RFC 6298 §2.5: SRTT + 4 * RTTVAR is 210 s and stops at RTO_MAX, 60 s.
#[test]
fn a_seventy_second_sample_gives_an_rto_of_sixty_seconds() {
    let _g = begin();
    let (idx, ours, theirs) = open(7984, 46524, 0x8400_0000, SEG as u16, false);
    let s = 1_000 * TICKS_PER_MS;
    assert_eq!(tcp::send_data(idx, &pattern(0, SEG)), SEG as i32);
    let t = T0 + 70 * s;
    azos_drv_irqchip::clint::set_test_time(t);
    peer_ack(7984, 46524, theirs, ours.wrapping_add(SEG as u32), WIN, &[]);
    assert_eq!(estimate(idx), (true, 70 * s * 1000, 35 * s * 1000, 60 * s), "the RTO must stop at 60 s");

    assert_eq!(tcp::send_data(idx, &pattern(SEG, SEG)), SEG as i32);
    wire::clear_sent();
    azos_drv_irqchip::clint::set_test_time(t + 60 * s - TICKS_PER_MS);
    tcp::tcp_tick();
    assert!(data_sent().is_empty(), "a timeout before 60 s");
    azos_drv_irqchip::clint::set_test_time(t + 60 * s);
    tcp::tcp_tick();
    assert_eq!(data_sent().len(), 1, "one timeout at 60 s");
}

/// RFC 6298 §5.5: doubling stops at 60 s, so the seventh timeout is at +123 s, not +127 s. Seven attempts stay under `RETX_MAX_ATTEMPTS` (8).
#[test]
fn backoff_stops_doubling_at_sixty_seconds() {
    let _g = begin();
    let (idx, ours, _theirs) = open(7985, 46525, 0x8500_0000, SEG as u16, false);
    let s = 1_000 * TICKS_PER_MS;
    assert_eq!(tcp::send_data(idx, &pattern(0, SEG)), SEG as i32);
    wire::clear_sent();
    for at in [1u64, 3, 7, 15, 31, 63, 123] {
        azos_drv_irqchip::clint::set_test_time(T0 + at * s - TICKS_PER_MS);
        tcp::tcp_tick();
        assert!(data_sent().is_empty(), "a timeout before +{at} s");
        azos_drv_irqchip::clint::set_test_time(T0 + at * s);
        tcp::tcp_tick();
        assert_eq!(data_sent().iter().map(|o| o.seq).collect::<Vec<_>>(), vec![ours],
            "the timeout due at +{at} s");
        wire::clear_sent();
    }
    assert_eq!(estimate(idx).3, 60 * s, "the RTO after seven timeouts");
}

// Any resend ends the RTT measurement in progress. A timeout ends it itself, and what is timed after it is new data above `recover`, which that resend never reaches.
#[test]
fn a_fast_retransmission_of_the_timed_segment_ends_its_measurement() {
    let _g = begin();
    let (idx, ours, theirs) = open(7970, 46510, 0x7000_0000, SEG as u16, false);
    assert_eq!(tcp::send_data(idx, &pattern(0, SEG)), SEG as i32);
    assert_eq!(tcp::send_data(idx, &pattern(SEG, SEG)), SEG as i32);
    assert_eq!(timed(idx), Some(ours.wrapping_add(SEG as u32)), "precondition: S0 is timed");
    let before = estimate(idx);
    wire::clear_sent();

    for _ in 0..3 {
        peer_ack(7970, 46510, theirs, ours, WIN, &[]);
    }
    assert_eq!(data_sent().iter().map(|o| o.seq).collect::<Vec<_>>(), vec![ours], "precondition: S0 resent");

    azos_drv_irqchip::clint::set_test_time(T0 + 300 * TICKS_PER_MS);
    peer_ack(7970, 46510, theirs, ours.wrapping_add(2 * SEG as u32), WIN, &[]);
    assert!(!tcp::is_unacked(idx), "precondition: both acknowledged");
    assert_eq!(estimate(idx), before, "an ACK of a resent segment gave an RTT sample");
}

/// RFC 6582 §3.2 step 5: the partial ACK resends the timed segment because the fast retransmit sent nothing into a closed window.
#[test]
fn a_partial_ack_resend_of_the_timed_segment_ends_its_measurement() {
    let _g = begin();
    let (idx, ours, theirs) = open(7971, 46511, 0x7100_0000, SEG as u16, false);
    let at = |k: u32| ours.wrapping_add(k * SEG as u32);
    let ack = |a: u32, w: u16| peer_ack(7971, 46511, theirs, a, w, &[]);
    assert_eq!(tcp::send_data(idx, &pattern(0, SEG)), SEG as i32);
    assert_eq!(tcp::send_data(idx, &pattern(SEG, SEG)), SEG as i32);
    azos_drv_irqchip::clint::set_test_time(T0 + 100 * TICKS_PER_MS);
    ack(at(1), WIN);
    assert_eq!(tcp::send_data(idx, &pattern(2 * SEG, SEG)), SEG as i32);
    assert_eq!(timed(idx), Some(at(3)), "precondition: S2 is timed");
    wire::clear_sent();

    ack(at(1), 0);
    for _ in 0..3 {
        ack(at(1), 0);
    }
    assert!(data_sent().is_empty(), "precondition: the closed window holds the fast retransmit");
    assert_eq!(timed(idx), Some(at(3)), "precondition: nothing resent, S2 still timed");
    let before = estimate(idx);

    ack(at(2), WIN);
    let out = data_sent();
    assert_eq!(out.iter().map(|o| (o.seq, o.payload.len())).collect::<Vec<_>>(), vec![(at(2), SEG)],
        "precondition: the partial ACK resends S2");
    assert_eq!(out[0].payload, pattern(2 * SEG, SEG));

    azos_drv_irqchip::clint::set_test_time(T0 + 400 * TICKS_PER_MS);
    ack(at(3), WIN);
    assert!(!tcp::is_unacked(idx), "precondition: all acknowledged");
    assert_eq!(estimate(idx), before, "an ACK of a resent segment gave an RTT sample");
}

#[test]
fn the_retransmission_that_starts_sack_recovery_ends_the_measurement() {
    let _g = begin();
    let (idx, ours, theirs) = open(7972, 46512, 0x7200_0000, SEG as u16, true);
    send_small(idx, 250, 8);
    let at = |k: u32| ours.wrapping_add(k * 250);
    assert_eq!(timed(idx), Some(at(1)), "precondition: S0 is timed");
    let before = estimate(idx);

    peer_ack(7972, 46512, theirs, ours, WIN, &[(at(1), at(2))]);
    peer_ack(7972, 46512, theirs, ours, WIN, &[(at(3), at(4)), (at(1), at(2))]);
    peer_ack(7972, 46512, theirs, ours, WIN, &[(at(5), at(6)), (at(3), at(4)), (at(1), at(2))]);
    assert_eq!(data_sent().iter().map(|o| (o.seq, o.payload.len())).collect::<Vec<_>>(),
        vec![(at(0), 250)], "precondition: recovery resends S0");

    azos_drv_irqchip::clint::set_test_time(T0 + 300 * TICKS_PER_MS);
    peer_ack(7972, 46512, theirs, at(2), WIN, &[(at(5), at(6)), (at(3), at(4))]);
    assert_eq!(estimate(idx), before, "an ACK of a resent segment gave an RTT sample");
}

#[test]
fn a_sack_recovery_resend_from_an_ack_ends_the_measurement_of_new_data() {
    let _g = begin();
    let (s, una, theirs) = in_flight(7973, 46513, 0x7300_0000, SEG as u16, true, 10);
    let idx = s.idx;
    let at = |k: u32| una.wrapping_add(k * 1000);
    let ack = |a: u32, blocks: &[(u32, u32)]| peer_ack(7973, 46513, theirs, a, WIN, blocks);
    let seqs = || data_sent().iter().map(|o| (o.seq, o.payload.len())).collect::<Vec<_>>();

    for end in 2..=4 {
        ack(una, &[(at(1), at(end))]);
    }
    assert_eq!(seqs(), vec![(at(0), SEG)], "precondition: recovery resends S0");
    wire::clear_sent();
    for end in 5..=6 {
        ack(una, &[(at(1), at(end))]);
    }
    for k in 0..4u32 {
        ack(una, &[(at(1), at(7 + k))]);
        assert_eq!(tcp::send_data(idx, &pattern(s.next + k as usize * SEG, SEG)), SEG as i32,
            "precondition: room for N{k}");
    }
    assert_eq!(seqs(), (10u32..14).map(|k| (at(k), SEG)).collect::<Vec<_>>(),
        "precondition: N0..N3 and nothing else");
    assert_eq!(timed(idx), Some(at(11)), "precondition: N0 is timed");
    wire::clear_sent();
    let before = estimate(idx);

    ack(una, &[(at(11), at(14)), (at(1), at(10))]);
    assert_eq!(seqs(), vec![(at(10), SEG)], "precondition: the ACK resends N0");

    azos_drv_irqchip::clint::set_test_time(T0 + 500 * TICKS_PER_MS);
    ack(at(14), &[]);
    assert!(!tcp::is_unacked(idx), "precondition: all acknowledged");
    assert_eq!(estimate(idx), before, "an ACK of a resent segment gave an RTT sample");
}

/// A sender that re-cuts from SND.UNA may resend a held segment longer, at the same sequence. The tail must not wait for another round.
#[test]
fn a_longer_resend_of_a_held_segment_replaces_the_shorter_copy() {
    let _g = begin();
    let (idx, ours, theirs) = open(7911, 46011, 0x2B00_0000, SEG as u16, false);
    let at = |o: u32| theirs.wrapping_add(o);
    deliver(&seg(46011, 7911, at(4), ours, PSH | ACK, WIN, &[], b"4567"));
    deliver(&seg(46011, 7911, at(4), ours, PSH | ACK, WIN, &[], b"456789AB"));
    deliver(&seg(46011, 7911, at(0), ours, PSH | ACK, WIN, &[], b"0123"));
    assert_eq!(sent().last().unwrap().ack, at(12), "the longer copy's tail is contiguous too");
    let mut buf = [0u8; 32];
    let n = tcp::recv(idx, &mut buf);
    assert_eq!(&buf[..n.max(0) as usize], b"0123456789AB");
}

#[test]
fn data_in_flight_when_close_runs_is_resent_before_the_fin() {
    let _g = begin();
    let (idx, ours, theirs) = open(7908, 46008, 0x2800_0000, SEG as u16, false);
    assert_eq!(tcp::send_data(idx, &pattern(0, SEG)), SEG as i32);
    tcp::close(idx);
    assert!(tcp::conn_state(idx) == tcp::TcpState::FinWait1, "precondition");
    wire::clear_sent();

    azos_drv_irqchip::clint::set_test_time(T0 + RTO_INITIAL);
    tcp::tcp_tick();
    let out = data_sent();
    assert_eq!(out.len(), 1, "the lost data must be resent, got {:?}", sent());
    assert_eq!(out[0].seq, ours);
    assert_eq!(out[0].payload, pattern(0, SEG));

    peer_ack(7908, 46008, theirs, ours.wrapping_add(SEG as u32), WIN, &[]);
    assert!(!tcp::is_unacked(idx), "an ACK of the data must be processed in FinWait1");
    assert!(tcp::conn_state(idx) == tcp::TcpState::FinWait1, "the FIN is not yet acknowledged");

    peer_ack(7908, 46008, theirs, ours.wrapping_add(SEG as u32 + 1), WIN, &[]);
    assert!(tcp::conn_state(idx) == tcp::TcpState::FinWait2,
        "and the FIN's ACK still moves on, got {}", st(tcp::conn_state(idx)));
}

/// Restarting the timer at `close` would hand a peer that stopped answering a fresh budget of backed-off retries.
#[test]
fn close_does_not_restart_the_timer_of_data_in_flight() {
    let _g = begin();
    let (idx, ours, _theirs) = open(7912, 46012, 0x2C00_0000, SEG as u16, false);
    assert_eq!(tcp::send_data(idx, &pattern(0, SEG)), SEG as i32);

    azos_drv_irqchip::clint::set_test_time(T0 + 900 * TICKS_PER_MS);
    tcp::close(idx);
    assert!(tcp::conn_state(idx) == tcp::TcpState::FinWait1, "precondition");
    wire::clear_sent();

    azos_drv_irqchip::clint::set_test_time(T0 + RTO_INITIAL);
    tcp::tcp_tick();
    let out = data_sent();
    assert_eq!(out.len(), 1,
        "one RTO after the data left it must be resent; the close restarted its timer");
    assert_eq!(out[0].seq, ours);
}

// Each test sets its own clock so the reset budget (10 per 100 ms) starts fresh.
#[test]
fn syn_sent_answers_an_ack_of_something_else_with_a_reset() {
    let _g = begin();
    azos_drv_irqchip::clint::set_test_time(3_000_000_000);
    wire::clear_sent();
    let idx = tcp::connect(PEER_IP, 7920, 46100);
    assert!(idx >= 0);
    let idx = idx as usize;
    let iss = sent().pop().expect("SYN").seq;
    wire::clear_sent();

    deliver(&seg(7920, 46100, 0x5000_0000, iss.wrapping_add(100), SYN | ACK, WIN, &mss(1000), &[]));
    let out = sent();
    assert_eq!(out.len(), 1, "exactly one reply, got {out:?}");
    assert_eq!(out[0].flags, RST, "a reset without ACK");
    assert_eq!(out[0].seq, iss.wrapping_add(100), "at the sender's SEG.ACK");
    assert!(tcp::conn_state(idx) == tcp::TcpState::SynSent,
        "the reset must not close our own attempt, got {}", st(tcp::conn_state(idx)));

    deliver(&seg(7920, 46100, 0x5000_0000, iss.wrapping_add(1), SYN | ACK, WIN, &mss(1000), &[]));
    assert!(tcp::conn_state(idx) == tcp::TcpState::Established,
        "the genuine SYN-ACK still establishes it");
}

#[test]
fn syn_received_answers_an_ack_of_something_else_with_a_reset() {
    let _g = begin();
    azos_drv_irqchip::clint::set_test_time(3_100_000_000);
    assert!(tcp::listen(7921) >= 0);
    wire::clear_sent();
    deliver(&seg(46101, 7921, 0x5100_0000, 0, SYN, WIN, &mss(1000), &[]));
    let iss = sent().pop().expect("SYN-ACK").seq;
    let idx = slot_in(tcp::TcpState::SynRcvd).expect("half-open slot");
    wire::clear_sent();

    deliver(&seg(46101, 7921, 0x5100_0001, iss.wrapping_add(7), ACK, WIN, &[], &[]));
    let out = sent();
    assert_eq!(out.len(), 1, "exactly one reply, got {out:?}");
    assert_eq!((out[0].flags, out[0].seq), (RST, iss.wrapping_add(7)));
    assert!(tcp::conn_state(idx) == tcp::TcpState::SynRcvd);

    deliver(&seg(46101, 7921, 0x5100_0001, iss.wrapping_add(1), ACK, WIN, &[], &[]));
    assert!(tcp::conn_state(idx) == tcp::TcpState::Established);
}

#[test]
fn a_listening_port_answers_an_ack_with_a_reset_within_the_budget() {
    let _g = begin();
    let t = 3_200_000_000u64;
    azos_drv_irqchip::clint::set_test_time(t);
    assert!(tcp::listen(7922) >= 0);
    wire::clear_sent();

    deliver(&seg(46102, 7922, 5, 0x1234_5678, ACK, WIN, &[], &[]));
    let out = sent();
    assert_eq!(out.len(), 1, "exactly one reply, got {out:?}");
    assert_eq!((out[0].flags, out[0].seq), (RST, 0x1234_5678));

    azos_drv_irqchip::clint::set_test_time(t + 200 * TICKS_PER_MS);
    wire::clear_sent();
    deliver(&seg(46103, 7922, 6, 0x1111_0000, SYN | ACK, WIN, &mss(1000), &[]));
    assert_eq!(sent().iter().filter(|o| o.flags == RST).count(), 1, "a SYN-ACK is answered by a reset");
    assert!(slot_in(tcp::TcpState::SynRcvd).is_none(), "and opens nothing");
    assert!(slot_in(tcp::TcpState::Listen).is_some(), "the listener is untouched");

    azos_drv_irqchip::clint::set_test_time(t + 400 * TICKS_PER_MS);
    wire::clear_sent();
    for i in 0..1000u32 {
        deliver(&seg(46104, 7922, i, 0x2000_0000 + i, ACK, WIN, &[], &[]));
    }
    let rsts = sent().iter().filter(|o| o.flags & RST != 0).count();
    assert!((1..=10).contains(&rsts), "1000 ACKs in one instant drew {rsts} resets");
}

#[test]
fn a_segment_already_received_is_acknowledged_again_at_a_bounded_rate() {
    let _g = begin();
    let (idx, ours, theirs) = open(7930, 46200, 0x3000_0000, SEG as u16, false);
    let hello = seg(46200, 7930, theirs, ours, PSH | ACK, WIN, &[], b"hello");
    deliver(&hello);
    let mut buf = [0u8; 16];
    assert_eq!(tcp::recv(idx, &mut buf), 5);
    wire::clear_sent();

    deliver(&hello);
    let out = sent();
    assert_eq!(out.len(), 1, "the duplicate must be answered once, got {out:?}");
    assert_eq!((out[0].flags, out[0].ack, out[0].payload.len()), (ACK, theirs.wrapping_add(5), 0));

    wire::clear_sent();
    for _ in 0..20 {
        deliver(&hello);
    }
    assert_eq!(sent().len(), 0, "twenty more in the same instant must draw nothing");

    azos_drv_irqchip::clint::set_test_time(T0 + INVALID_ACK_INTERVAL);
    deliver(&hello);
    assert_eq!(sent().len(), 1, "after the interval, one more answer");
}

/// RFC 793 §3.3, last case: an overlap that also carries new bytes is acceptable, and only the new bytes are delivered.
#[test]
fn an_overlapping_retransmission_delivers_only_its_new_bytes() {
    let _g = begin();
    let (idx, ours, theirs) = open(7931, 46201, 0x3100_0000, SEG as u16, false);
    deliver(&seg(46201, 7931, theirs, ours, PSH | ACK, WIN, &[], b"hello"));
    deliver(&seg(46201, 7931, theirs.wrapping_add(2), ours, PSH | ACK, WIN, &[], b"lloworld"));
    assert_eq!(sent().last().unwrap().ack, theirs.wrapping_add(10));
    let mut buf = [0u8; 32];
    let n = tcp::recv(idx, &mut buf);
    assert_eq!(&buf[..n.max(0) as usize], b"helloworld");
}

/// A keep-alive is no data, one byte behind RCV.NXT.
#[test]
fn a_keep_alive_probe_is_answered() {
    let _g = begin();
    let (_idx, ours, theirs) = open(7932, 46202, 0x3200_0000, SEG as u16, false);
    deliver(&seg(46202, 7932, theirs.wrapping_sub(1), ours, ACK, WIN, &[], &[]));
    let out = sent();
    assert_eq!(out.len(), 1, "the probe must be answered, got {out:?}");
    assert_eq!((out[0].flags, out[0].seq, out[0].ack), (ACK, ours, theirs));
}

#[test]
fn a_connect_from_a_4_tuple_in_time_wait_establishes() {
    let _g = begin();
    let idx = tcp::connect(PEER_IP, 7940, 46300);
    assert!(idx >= 0);
    let idx = idx as usize;
    let iss = sent().pop().expect("SYN").seq;
    let ours = iss.wrapping_add(1);
    let theirs = 0x6000_0001u32;
    deliver(&seg(7940, 46300, theirs.wrapping_sub(1), ours, SYN | ACK, WIN, &mss(1000), &[]));
    tcp::close(idx);
    deliver(&seg(7940, 46300, theirs, ours.wrapping_add(1), ACK, WIN, &[], &[]));
    deliver(&seg(7940, 46300, theirs, ours.wrapping_add(1), FIN | ACK, WIN, &[], &[]));
    assert!(tcp::conn_state(idx) == tcp::TcpState::TimeWait,
        "precondition: TIME-WAIT, got {}", st(tcp::conn_state(idx)));

    wire::clear_sent();
    let again = tcp::connect(PEER_IP, 7940, 46300);
    assert!(again >= 0);
    let again = again as usize;
    let iss2 = sent().pop().expect("SYN").seq;

    deliver(&seg(7940, 46300, 0x7000_0000, iss2.wrapping_add(1), SYN | ACK, WIN, &mss(1000), &[]));
    assert!(tcp::conn_state(again) == tcp::TcpState::Established,
        "the SYN-ACK went to the old TIME-WAIT slot instead, got {}", st(tcp::conn_state(again)));
    assert!(slot_in(tcp::TcpState::TimeWait).is_none(), "the old slot is reclaimed");

    // Same 4-tuple and the same clock, so the ISN generator gives the same number as before: only the floor puts the new ISS past the old FIN.
    let past = iss2.wrapping_sub(ours.wrapping_add(1));
    assert!(past != 0 && past < 1 << 31,
        "the new ISS {iss2} must lie past the old FIN at {ours}");
}

/// Active open through to Established. Returns (idx, our SND.NXT, the peer's next sequence).
fn dial(port: u16, peer_port: u16, peer_isn: u32) -> (usize, u32, u32) {
    wire::clear_sent();
    let idx = tcp::connect(PEER_IP, peer_port, port);
    assert!(idx >= 0, "no free connection slot");
    let idx = idx as usize;
    let ours = sent().pop().expect("SYN").seq.wrapping_add(1);
    deliver(&seg(peer_port, port, peer_isn, ours, SYN | ACK, WIN, &mss(1000), &[]));
    assert!(tcp::conn_state(idx) == tcp::TcpState::Established,
        "precondition: Established, got {}", st(tcp::conn_state(idx)));
    wire::clear_sent();
    (idx, ours, peer_isn.wrapping_add(1))
}

/// Dials the 4-tuple slot `old` still holds. A second slot is a failure, and the peer's SYN-ACK shows where it landed.
fn expect_refused(old: usize, port: u16, peer_port: u16) {
    wire::clear_sent();
    let again = tcp::connect(PEER_IP, peer_port, port);
    if again < 0 {
        assert!(sent().iter().all(|o| o.flags & SYN == 0), "a refused connect sent a SYN");
        return;
    }
    let again = again as usize;
    let old_was = st(tcp::conn_state(old));
    let syn = sent().pop().expect("SYN");
    wire::clear_sent();
    deliver(&seg(peer_port, port, 0x7700_0000, syn.seq.wrapping_add(1), SYN | ACK, WIN, &mss(1000), &[]));
    panic!(
        "connect opened slot {again} beside slot {old} ({old_was}) for the same 4-tuple; \
         after the SYN-ACK for its SYN, slot {again} is {} and slot {old} is {}, and the stack sent {:?}",
        st(tcp::conn_state(again)), st(tcp::conn_state(old)), sent(),
    );
}

/// RFC 793 §2.7: a 4-tuple is one connection, so a dial is refused until TIME-WAIT, which a connect reclaims.
#[test]
fn a_connect_on_a_4_tuple_still_closing_is_refused_until_time_wait() {
    let _g = begin();
    let (idx, ours, theirs) = dial(46310, 7942, 0x6400_0000);
    tcp::close(idx);
    assert!(tcp::conn_state(idx) == tcp::TcpState::FinWait1, "precondition");
    expect_refused(idx, 46310, 7942);

    deliver(&seg(7942, 46310, theirs, ours.wrapping_add(1), ACK, WIN, &[], &[]));
    assert!(tcp::conn_state(idx) == tcp::TcpState::FinWait2,
        "the old connection keeps closing, got {}", st(tcp::conn_state(idx)));
    expect_refused(idx, 46310, 7942);

    deliver(&seg(7942, 46310, theirs, ours.wrapping_add(1), FIN | ACK, WIN, &[], &[]));
    assert!(tcp::conn_state(idx) == tcp::TcpState::TimeWait,
        "got {}", st(tcp::conn_state(idx)));
    wire::clear_sent();
    let again = tcp::connect(PEER_IP, 7942, 46310);
    assert!(again >= 0, "TIME-WAIT must not refuse the same connect");
    let again = again as usize;
    let syn = sent().pop().expect("SYN");
    deliver(&seg(7942, 46310, 0x6480_0000, syn.seq.wrapping_add(1), SYN | ACK, WIN, &mss(1000), &[]));
    assert!(tcp::conn_state(again) == tcp::TcpState::Established,
        "got {}", st(tcp::conn_state(again)));
}

#[test]
fn a_connect_on_a_4_tuple_that_is_open_or_in_last_ack_is_refused() {
    let _g = begin();
    let (idx, ours, theirs) = dial(46311, 7943, 0x6500_0000);
    expect_refused(idx, 46311, 7943);

    deliver(&seg(7943, 46311, theirs, ours, FIN | ACK, WIN, &[], &[]));
    assert!(tcp::conn_state(idx) == tcp::TcpState::CloseWait,
        "precondition: CloseWait, got {}", st(tcp::conn_state(idx)));
    expect_refused(idx, 46311, 7943);

    tcp::close(idx);
    assert!(tcp::conn_state(idx) == tcp::TcpState::LastAck, "precondition");
    expect_refused(idx, 46311, 7943);

    deliver(&seg(7943, 46311, theirs.wrapping_add(1), ours.wrapping_add(1), ACK, WIN, &[], &[]));
    assert!(tcp::conn_state(idx) == tcp::TcpState::Closed,
        "got {}", st(tcp::conn_state(idx)));
    wire::clear_sent();
    let again = tcp::connect(PEER_IP, 7943, 46311);
    assert!(again >= 0, "a closed 4-tuple must be free again");
    let again = again as usize;
    let syn = sent().pop().expect("SYN");
    deliver(&seg(7943, 46311, 0x6580_0000, syn.seq.wrapping_add(1), SYN | ACK, WIN, &mss(1000), &[]));
    assert!(tcp::conn_state(again) == tcp::TcpState::Established,
        "got {}", st(tcp::conn_state(again)));
}

/// RFC 1122 §4.2.2.13: a SYN past the old RCV.NXT opens a connection. An old duplicate SYN does not.
#[test]
fn a_new_syn_for_a_4_tuple_in_time_wait_opens_a_connection() {
    let _g = begin();
    let (idx, ours, theirs) = open(7941, 46301, 0x6100_0000, SEG as u16, false);
    tcp::close(idx);
    deliver(&seg(46301, 7941, theirs, ours.wrapping_add(1), ACK, WIN, &[], &[]));
    deliver(&seg(46301, 7941, theirs, ours.wrapping_add(1), FIN | ACK, WIN, &[], &[]));
    assert!(tcp::conn_state(idx) == tcp::TcpState::TimeWait, "precondition");
    wire::clear_sent();

    deliver(&seg(46301, 7941, 0x6100_0000, 0, SYN, WIN, &mss(1000), &[]));
    assert!(sent().iter().all(|o| o.flags & SYN == 0), "an old duplicate SYN reopened the connection");
    assert!(tcp::conn_state(idx) == tcp::TcpState::TimeWait);

    let fresh = theirs.wrapping_add(100_000);
    deliver(&seg(46301, 7941, fresh, 0, SYN, WIN, &mss(1000), &[]));
    let synack = sent().pop().expect("the new SYN must be answered");
    assert_eq!((synack.flags, synack.ack), (SYN | ACK, fresh.wrapping_add(1)));
    assert!(slot_in(tcp::TcpState::SynRcvd).is_some());
    assert!(slot_in(tcp::TcpState::TimeWait).is_none());
}

#[test]
fn a_simultaneous_open_reaches_established() {
    let _g = begin();
    wire::clear_sent();
    let idx = tcp::connect(PEER_IP, 7950, 46400);
    assert!(idx >= 0);
    let idx = idx as usize;
    let iss = sent().pop().expect("SYN").seq;
    wire::clear_sent();

    deliver(&seg(7950, 46400, 0x6300_0000, 0, SYN, WIN, &mss(1000), &[]));
    let out = sent();
    assert_eq!(out.len(), 1, "our SYN crossed theirs; it must be answered, got {out:?}");
    assert_eq!((out[0].flags, out[0].seq, out[0].ack), (SYN | ACK, iss, 0x6300_0001));
    assert!(tcp::conn_state(idx) == tcp::TcpState::SynRcvd,
        "got {}", st(tcp::conn_state(idx)));

    wire::clear_sent();
    deliver(&seg(7950, 46400, 0x6300_0000, iss.wrapping_add(1), SYN | ACK, WIN, &mss(1000), &[]));
    assert!(tcp::conn_state(idx) == tcp::TcpState::Established,
        "got {}", st(tcp::conn_state(idx)));
    let ack = sent().pop().expect("the peer's SYN-ACK must be acknowledged");
    assert_eq!((ack.flags, ack.seq, ack.ack), (ACK, iss.wrapping_add(1), 0x6300_0001));

    wire::clear_sent();
    assert_eq!(tcp::send_data(idx, b"crossed"), 7);
    assert_eq!(data_sent()[0].seq, iss.wrapping_add(1));
}

// MSS 1000, so `IsLost` needs DupThresh (3) SACKed ranges, or more than 2 * SMSS = 2000 SACKed bytes.
fn send_small(idx: usize, len: usize, n: usize) {
    for k in 0..n {
        assert_eq!(tcp::send_data(idx, &pattern(k * len, len)), len as i32, "precondition: segment {k}");
    }
    wire::clear_sent();
}

/// RFC 6675 §2: an ACK that repeats a block already reported is not a duplicate, however many times it comes.
#[test]
fn three_acks_with_new_sack_information_start_recovery_and_repeats_do_not_count() {
    let _g = begin();
    let (idx, ours, theirs) = open(7960, 46500, 0x6600_0000, SEG as u16, true);
    send_small(idx, 250, 8);
    let at = |k: u32| ours.wrapping_add(k * 250);

    peer_ack(7960, 46500, theirs, ours, WIN, &[(at(1), at(2))]);
    for _ in 0..3 {
        peer_ack(7960, 46500, theirs, ours, WIN, &[(at(1), at(2))]);
    }
    peer_ack(7960, 46500, theirs, ours, WIN, &[(at(1), at(3))]);
    assert!(data_sent().is_empty(),
        "two ACKs carried new SACK information; the three repeats must not count as duplicates");

    peer_ack(7960, 46500, theirs, ours, WIN, &[(at(1), at(4))]);
    let out = data_sent();
    assert_eq!(out.len(), 1, "the third duplicate must start recovery with one resend, got {out:?}");
    assert_eq!((out[0].seq, out[0].payload.len()), (at(0), 250),
        "the segment at SND.UNA, stopping at the SACKed range");
    assert_eq!(out[0].payload, pattern(0, 250));
}

/// RFC 6675 §5 step 2, `IsLost(HighACK + 1)`: either more than 2 * SMSS SACKed bytes, or DupThresh ranges, on the second duplicate.
#[test]
fn the_scoreboard_alone_proves_snd_una_lost_before_three_duplicates() {
    let _g = begin();
    let (s, una, theirs) = in_flight(7961, 46501, 0x6700_0000, SEG as u16, true, 5);
    let off = s.next - 5 * SEG;
    let at = |k: u32| una.wrapping_add(k * 1000);
    peer_ack(7961, 46501, theirs, una, WIN, &[(at(1), at(3))]);
    assert!(data_sent().is_empty(), "2000 SACKed bytes are not more than 2 * SMSS");
    peer_ack(7961, 46501, theirs, una, WIN, &[(at(1), at(4))]);
    let out = data_sent();
    assert_eq!(out.len(), 1, "3000 SACKed bytes prove SND.UNA lost on the second duplicate, got {out:?}");
    assert_eq!((out[0].seq, out[0].payload.len()), (at(0), 1000));
    assert_eq!(out[0].payload, pattern(off, SEG));

    let (idx, ours, theirs) = open(7962, 46502, 0x6800_0000, SEG as u16, true);
    send_small(idx, 250, 8);
    let at = |k: u32| ours.wrapping_add(k * 250);
    peer_ack(7962, 46502, theirs, ours, WIN, &[(at(3), at(4)), (at(1), at(2))]);
    assert!(data_sent().is_empty(), "two SACKed ranges are not DupThresh");
    peer_ack(7962, 46502, theirs, ours, WIN, &[(at(5), at(6)), (at(3), at(4)), (at(1), at(2))]);
    let out = data_sent();
    assert_eq!(out.len(), 1, "three SACKed ranges prove SND.UNA lost on the second duplicate, got {out:?}");
    assert_eq!((out[0].seq, out[0].payload.len()), (at(0), 250));
    assert_eq!(out[0].payload, pattern(0, 250));
}

/// RFC 6675 §5 (C): new data waits for `cwnd - pipe`. The flight stays at 10000, so a sender still counting it would send nothing.
#[test]
fn during_sack_recovery_new_data_waits_for_the_pipe_not_the_flight() {
    let _g = begin();
    let (s, una, theirs) = in_flight(7963, 46503, 0x6900_0000, SEG as u16, true, 10);
    let idx = s.idx;
    let at = |k: u32| una.wrapping_add(k * 1000);
    let fresh = pattern(s.next, SEG);

    peer_ack(7963, 46503, theirs, una, WIN, &[(at(1), at(2))]);
    peer_ack(7963, 46503, theirs, una, WIN, &[(at(1), at(3))]);
    peer_ack(7963, 46503, theirs, una, WIN, &[(at(1), at(4))]);
    let out = data_sent();
    assert_eq!(out.iter().map(|o| o.seq).collect::<Vec<_>>(), vec![at(0)], "precondition: recovery resends S0");
    wire::clear_sent();
    assert_eq!(tcp::send_data(idx, &fresh), 0, "S1..S3 SACKed: pipe 7000");

    for (end, pipe, want) in [(5u32, 6000, 0), (6, 5000, 0), (7, 4000, SEG as i32)] {
        peer_ack(7963, 46503, theirs, una, WIN, &[(at(1), at(end))]);
        assert!(data_sent().is_empty(), "nothing is lost but S0, which went already");
        assert_eq!(tcp::send_data(idx, &fresh), want,
            "S1..S{} SACKed: pipe {pipe} against cwnd 5000", end - 1);
    }
    let out = data_sent();
    assert_eq!((out.len(), out[0].seq), (1, at(10)), "the new segment is on the wire");
    assert_eq!(out[0].payload, fresh);
    assert_eq!(tcp::send_data(idx, &pattern(s.next + SEG, SEG)), 0, "and it filled the room");
}

#[test]
fn lost_ranges_are_resent_before_new_data_and_sacked_bytes_never_are() {
    let _g = begin();
    let (s, una, theirs) = in_flight(7964, 46504, 0x6A00_0000, SEG as u16, true, 10);
    let idx = s.idx;
    let off = s.next - 10 * SEG;
    let at = |k: u32| una.wrapping_add(k * 1000);
    let r = |a: u32, b: u32| (at(a), at(b));
    let ack = |blocks: &[(u32, u32)]| peer_ack(7964, 46504, theirs, una, WIN, blocks);
    let fresh = pattern(s.next, SEG);
    let mut resent = Vec::new();

    ack(&[r(1, 2)]);
    ack(&[r(3, 4), r(1, 2)]);
    ack(&[r(5, 6), r(3, 4), r(1, 2)]);
    let out = data_sent();
    assert_eq!(out.iter().map(|o| o.seq).collect::<Vec<_>>(), vec![at(0)], "recovery starts by resending S0");
    resent.extend(out);
    wire::clear_sent();
    assert_eq!(tcp::send_data(idx, &fresh), 0);

    ack(&[r(5, 7), r(3, 4), r(1, 2)]);
    assert!(data_sent().is_empty(), "pipe 5000 fills cwnd 5000");
    assert_eq!(tcp::send_data(idx, &fresh), 0);

    ack(&[r(5, 8), r(3, 4), r(1, 2)]);
    let out = data_sent();
    assert_eq!(out.iter().map(|o| (o.seq, o.payload.len())).collect::<Vec<_>>(),
        vec![(at(2), 1000), (at(4), 1000)], "S2 then S4, each stopping at the next SACKed range");
    resent.extend(out);
    wire::clear_sent();
    assert_eq!(tcp::send_data(idx, &fresh), 0, "S2 and S4 took the room; nothing new yet");

    ack(&[r(5, 9), r(3, 4), r(1, 2)]);
    assert!(data_sent().is_empty(), "no lost range is left, and no rescue is due");
    assert_eq!(tcp::send_data(idx, &fresh), SEG as i32, "now the room goes to new data");
    let out = data_sent();
    assert_eq!((out.len(), out[0].seq), (1, at(10)));

    for o in &resent {
        let k = o.seq.wrapping_sub(una) / 1000;
        assert!([0, 2, 4].contains(&k), "resent S{k}, which the peer SACKed");
        assert_eq!(o.payload, pattern(off + k as usize * SEG, SEG));
    }
}

/// One ACK releases at most `RECOVERY_RETX_BURST` (four). `send_data` resends what is still lost before it takes new data.
#[test]
fn a_send_during_sack_recovery_resends_lost_ranges_before_taking_new_data() {
    if !send_ring_holds(
        "a_send_during_sack_recovery_resends_lost_ranges_before_taking_new_data",
        21 * SEG,
        "twenty segments in flight and one new one offered",
    ) {
        return;
    }
    let _g = begin();
    let (s, una, theirs) = in_flight(7965, 46505, 0x6B00_0000, SEG as u16, true, 20);
    let idx = s.idx;
    let at = |k: u32| una.wrapping_add(k * 1000);
    let fresh = pattern(s.next, SEG);
    let seqs = || data_sent().iter().map(|o| o.seq).collect::<Vec<_>>();
    let span = |a: u32, b: u32| (a..b).map(|k| at(k)).collect::<Vec<_>>();

    peer_ack(7965, 46505, theirs, una, WIN, &[(at(16), at(20))]);
    assert_eq!(seqs(), span(0, 4), "the ACK releases four segments");
    wire::clear_sent();

    assert_eq!(tcp::send_data(idx, &fresh), 0, "lost bytes still fit: no new data");
    assert_eq!(seqs(), span(4, 8));
    wire::clear_sent();
    assert_eq!(tcp::send_data(idx, &fresh), 0);
    assert_eq!(seqs(), span(8, 10), "S8 and S9 fill cwnd");
    wire::clear_sent();
    assert_eq!(tcp::send_data(idx, &fresh), 0, "no room left");
    assert!(seqs().is_empty());
}

/// RFC 6675 §5 (A): recovery ends at the first cumulative ACK at or past RecoveryPoint, not at a partial ACK below it.
#[test]
fn sack_recovery_ends_at_the_recovery_point_and_not_before() {
    let _g = begin();
    let (mut s, una, theirs) = in_flight(7966, 46506, 0x6C00_0000, SEG as u16, true, 8);
    let at = |k: u32| una.wrapping_add(k * 1000);
    let ack = |a: u32, blocks: &[(u32, u32)]| peer_ack(7966, 46506, theirs, a, WIN, blocks);
    let seqs = || data_sent().iter().map(|o| (o.seq, o.payload.len())).collect::<Vec<_>>();

    ack(una, &[(at(1), at(4))]);
    assert_eq!(seqs(), vec![(at(0), 1000)], "precondition: recovery");
    wire::clear_sent();

    ack(at(4), &[]);
    assert!(seqs().is_empty(), "a partial ACK: pipe 4000 fills cwnd 4000");
    ack(at(4), &[(at(5), at(6))]);
    assert_eq!(seqs(), vec![(at(4), 1000)],
        "still in recovery after the partial ACK: S4 must go by rule (3)");
    wire::clear_sent();

    ack(at(8), &[]);
    assert_eq!(s.fill(), 4, "recovery over: cwnd is ssthresh, 4000, and nothing is in flight");
    wire::clear_sent();
    ack(at(8), &[(at(9), at(10))]);
    assert!(seqs().is_empty(), "out of recovery, one SACK of N1 is one duplicate and resends nothing");
    ack(at(8), &[(at(9), at(11))]);
    assert!(seqs().is_empty());
    ack(at(8), &[(at(9), at(12))]);
    assert_eq!(seqs(), vec![(at(8), 1000)], "the third duplicate starts the next recovery");
}

/// RFC 6582: cwnd starts at ssthresh + 3 segments and each further duplicate adds one. The fifth, not the fourth, is the first with room.
#[test]
fn a_peer_without_sack_still_recovers_by_newreno() {
    let _g = begin();
    let (s, una, theirs) = in_flight(7967, 46507, 0x6D00_0000, SEG as u16, false, 8);
    let idx = s.idx;
    let at = |k: u32| una.wrapping_add(k * 1000);
    let dup = || peer_ack(7967, 46507, theirs, una, WIN, &[]);
    let fresh = pattern(s.next, SEG);

    dup();
    dup();
    dup();
    assert_eq!(data_sent().iter().map(|o| o.seq).collect::<Vec<_>>(), vec![at(0)],
        "the third duplicate resends S0");
    wire::clear_sent();
    assert_eq!(tcp::send_data(idx, &fresh), 0, "cwnd 7000 against 8000 in flight");
    dup();
    assert_eq!(tcp::send_data(idx, &fresh), 0, "cwnd 8000 against 8000 in flight");
    dup();
    assert_eq!(tcp::send_data(idx, &fresh), SEG as i32, "cwnd 9000: the inflation admits one new segment");
    wire::clear_sent();

    peer_ack(7967, 46507, theirs, at(2), WIN, &[]);
    assert_eq!(data_sent().iter().map(|o| o.seq).collect::<Vec<_>>(), vec![at(2)],
        "a partial ACK resends the next hole at once");
}

/// The ACK's burst spends `RECOVERY_RETX_BURST` on older holes, so `send_data` is what resends the timed segment. A single thread cannot make the send go first.
#[test]
fn a_sack_recovery_resend_from_a_send_ends_the_measurement_of_new_data() {
    if !send_ring_holds(
        "a_sack_recovery_resend_from_a_send_ends_the_measurement_of_new_data",
        23 * SEG,
        "eighteen segments in flight, N0..N3 sent during recovery and N4 offered",
    ) {
        return;
    }
    let _g = begin();
    let (s, una, theirs) = in_flight(7974, 46514, 0x7400_0000, SEG as u16, true, 18);
    let idx = s.idx;
    let at = |k: u32| una.wrapping_add(k * 1000);
    let ack = |a: u32, blocks: &[(u32, u32)]| peer_ack(7974, 46514, theirs, a, WIN, blocks);
    let seqs = || data_sent().iter().map(|o| (o.seq, o.payload.len())).collect::<Vec<_>>();
    let span = |a: u32, b: u32| (a..b).map(|k| (at(k), SEG)).collect::<Vec<_>>();

    for end in 2..=4 {
        ack(una, &[(at(1), at(end))]);
    }
    assert_eq!(seqs(), span(0, 1), "precondition: recovery resends S0");
    wire::clear_sent();
    ack(una, &[(at(1), at(14))]);
    for k in 0..4 {
        assert_eq!(tcp::send_data(idx, &pattern(s.next + k * SEG, SEG)), SEG as i32,
            "precondition: room for N{k}");
    }
    assert_eq!(tcp::send_data(idx, &pattern(s.next + 4 * SEG, SEG)), 0, "precondition: cwnd is full");
    assert_eq!(seqs(), span(18, 22), "precondition: N0..N3 and nothing else");
    assert_eq!(timed(idx), Some(at(19)), "precondition: N0 is timed");
    wire::clear_sent();
    let before = estimate(idx);

    ack(una, &[(at(19), at(22)), (at(1), at(14))]);
    assert_eq!(seqs(), span(14, 18), "precondition: the ACK's burst resends S14..S17");
    wire::clear_sent();
    assert_eq!(tcp::send_data(idx, &pattern(s.next + 4 * SEG, SEG)), 0, "a lost range goes before new data");
    assert_eq!(seqs(), span(18, 19), "precondition: the send resends N0");

    azos_drv_irqchip::clint::set_test_time(T0 + 500 * TICKS_PER_MS);
    ack(at(22), &[]);
    assert!(!tcp::is_unacked(idx), "precondition: all acknowledged");
    assert_eq!(estimate(idx), before, "an ACK of a resent segment gave an RTT sample");
}

/// RFC 6582 §3.2 step 1: duplicates still at `recover` may answer that recovery's own resends. Three duplicates start a new one only once an ACK passes it.
#[test]
fn duplicates_at_the_recovery_point_start_nothing_until_an_ack_passes_it() {
    let _g = begin();
    let (s, una, theirs) = in_flight(7977, 46517, 0x7700_0000, SEG as u16, false, 4);
    let idx = s.idx;
    let at = |k: u32| una.wrapping_add(k * 1000);
    let ack = |a: u32| peer_ack(7977, 46517, theirs, a, WIN, &[]);

    for _ in 0..3 {
        ack(una);
    }
    assert_eq!(data_sent().iter().map(|o| o.seq).collect::<Vec<_>>(), vec![at(0)], "precondition: S0 resent");
    assert_eq!(tcp::send_data(idx, &pattern(s.next, SEG)), SEG as i32, "precondition: cwnd 5000 admits N0");
    ack(at(4));
    wire::clear_sent();

    for _ in 0..3 {
        ack(at(4));
    }
    assert!(data_sent().is_empty(), "duplicates at the recovery point started another recovery");

    assert_eq!(tcp::send_data(idx, &pattern(s.next + SEG, SEG)), SEG as i32, "precondition: room for N1");
    ack(at(5));
    wire::clear_sent();
    for _ in 0..3 {
        ack(at(5));
    }
    assert_eq!(data_sent().iter().map(|o| (o.seq, o.payload.len())).collect::<Vec<_>>(), vec![(at(5), SEG)],
        "past the recovery point, three duplicates must resend");
}

/// `recover` left at the ISN reads as ahead of SND.UNA once SND.UNA is 2^31 bytes past it, and three duplicates would then resend nothing for the next 2^31 bytes.
#[test]
fn fast_retransmit_still_works_after_2_31_bytes_without_a_recovery() {
    let _g = begin();
    let (idx, ours, theirs) = open(7978, 46518, 0x7800_0000, 1460, false);
    let chunk = [0x5Au8; 1460];
    let target = (1u64 << 31) + (1u64 << 20);
    let mut acked = 0u64;
    let mut una = ours;
    while acked < target {
        let mut n = 0u64;
        loop {
            let r = tcp::send_data(idx, &chunk);
            if r <= 0 {
                break;
            }
            n += r as u64;
        }
        assert!(n > 0, "the window never reopened after {acked} bytes");
        una = una.wrapping_add(n as u32);
        acked += n;
        peer_ack(7978, 46518, theirs, una, WIN, &[]);
        wire::clear_sent();
    }
    assert!(acked > 1u64 << 31 && acked < 1u64 << 32, "precondition: between 2^31 and 2^32 bytes, got {acked}");
    assert!(!tcp::is_unacked(idx), "precondition: everything acknowledged");

    let mut k = 0;
    while tcp::send_data(idx, &chunk) > 0 {
        k += 1;
    }
    assert!(k >= 3, "precondition: a flight to lose from, got {k} segments");
    wire::clear_sent();
    for _ in 0..3 {
        peer_ack(7978, 46518, theirs, una, WIN, &[]);
    }
    assert_eq!(data_sent().iter().map(|o| (o.seq, o.payload.len())).collect::<Vec<_>>(), vec![(una, 1460)],
        "three duplicates after 2^31 bytes without a recovery must resend SND.UNA");
}

/// RFC 6675 §5.1 and RFC 2018 §8: a timeout forgets the scoreboard and moves RecoveryPoint to HighData. A segment SACKed only before the timeout is resent.
#[test]
fn a_timeout_ends_sack_recovery_and_none_restarts_before_the_new_recovery_point() {
    let _g = begin();
    let (s, una, theirs) = in_flight(7968, 46508, 0x6E00_0000, SEG as u16, true, 8);
    let idx = s.idx;
    let off = s.next - 8 * SEG;
    let at = |k: u32| una.wrapping_add(k * 1000);
    let ack = |a: u32, blocks: &[(u32, u32)]| peer_ack(7968, 46508, theirs, a, WIN, blocks);
    let seqs = || data_sent().iter().map(|o| (o.seq, o.payload.len())).collect::<Vec<_>>();

    ack(una, &[(at(2), at(5))]);
    ack(una, &[(at(2), at(7))]);
    assert_eq!(seqs(), vec![(at(0), 1000), (at(1), 1000)], "precondition: S0 and S1 resent");
    assert_eq!(tcp::send_data(idx, &pattern(s.next, SEG)), SEG as i32, "precondition: room for N0");
    wire::clear_sent();

    azos_drv_irqchip::clint::set_test_time(T0 + RTO_INITIAL);
    tcp::tcp_tick();
    assert_eq!(seqs(), vec![(at(0), 1000)], "the timeout resends S0");
    wire::clear_sent();

    ack(una, &[(at(5), at(6))]);
    ack(una, &[(at(5), at(7))]);
    ack(una, &[(at(5), at(8))]);
    assert!(seqs().is_empty(), "SACKs after a timeout started a SACK recovery: {:?}", seqs());

    ack(at(1), &[(at(5), at(8))]);
    let out = data_sent();
    assert_eq!(out.iter().map(|o| (o.seq, o.payload.len())).collect::<Vec<_>>(),
        vec![(at(1), 1000), (at(2), 1000)],
        "S2, SACKed only before the timeout, must be resent after S1");
    assert_eq!(out[1].payload, pattern(off + 2 * SEG, SEG));
    wire::clear_sent();

    ack(at(8), &[]);
    assert_eq!(seqs(), vec![(at(8), 1000)],
        "an ACK through S7 is not past HighData at the timeout; N0 must still be resent");
}

/// NextSeg rule (4) sends the tail once. `cwnd - pipe` would admit two.
#[test]
fn the_tail_of_a_flight_is_rescued_once_before_the_timer() {
    let _g = begin();
    let (s, una, theirs) = in_flight(7969, 46509, 0x6F00_0000, SEG as u16, true, 6);
    let off = s.next - 6 * SEG;
    let at = |k: u32| una.wrapping_add(k * 1000);
    let ack = |a: u32, blocks: &[(u32, u32)]| peer_ack(7969, 46509, theirs, a, WIN, blocks);

    ack(una, &[(at(1), at(4))]);
    assert_eq!(data_sent().iter().map(|o| o.seq).collect::<Vec<_>>(), vec![at(0)], "precondition: recovery");
    wire::clear_sent();
    ack(una, &[(at(1), at(5))]);
    assert!(data_sent().is_empty(), "no NextSeg rule applies yet");

    ack(at(5), &[]);
    let out = data_sent();
    assert_eq!(out.iter().map(|o| (o.seq, o.payload.len())).collect::<Vec<_>>(), vec![(at(5), 1000)],
        "S5 must be rescued exactly once");
    assert_eq!(out[0].payload, pattern(off + 5 * SEG, SEG));
}

/// xorshift64*, so a failing seed replays.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// ISN for (`port`, `peer_port`) at clock `t`: the tuple fixes the key and the clock is added, so one probe gives the offset to any ISN.
fn isn_at(port: u16, peer_port: u16, t: u64) -> u32 {
    clean();
    assert!(tcp::listen(port) >= 0);
    azos_drv_irqchip::clint::set_test_time(t);
    wire::clear_sent();
    deliver(&seg(peer_port, port, 1, 0, SYN, WIN, &mss(SEG as u16), &[]));
    sent().pop().expect("a SYN-ACK").seq
}

/// One seeded run at ISN `iss`. Returns the first segment that leaves the written stream.
fn replay(seed: u64, iss: u32) -> Result<(usize, usize), String> {
    const PORT: u16 = 7970;
    const PEER: u16 = 46510;
    const T: u64 = 1 << 32;
    // One hold of the lock across the probe and the run: the key the probe measures must be the key the run uses.
    let _g = begin();
    // Only an unseeded pool keeps the key across `tcp::init`.
    let _weak = crate::random_source::install(azos_crypto::rng::fill_any, 0);
    let h = isn_at(PORT, PEER, 20_000).wrapping_sub(20_000);
    let t_syn = T + u64::from(iss.wrapping_sub(h));
    clean();
    assert!(tcp::listen(PORT) >= 0);
    azos_drv_irqchip::clint::set_test_time(t_syn);
    let mut opts = mss(SEG as u16).to_vec();
    opts.extend_from_slice(&SACK_PERM);
    wire::clear_sent();
    deliver(&seg(PEER, PORT, 5000, 0, SYN, WIN, &opts, &[]));
    let ours = sent().pop().expect("a SYN-ACK").seq.wrapping_add(1);
    if ours.wrapping_sub(1) != iss {
        return Err(format!("could not set the ISN: wanted {iss:#x}, got {:#x}", ours.wrapping_sub(1)));
    }
    let idx = slot_in(tcp::TcpState::SynRcvd).expect("half-open");
    let mut now = t_syn + 1_000;
    azos_drv_irqchip::clint::set_test_time(now);
    let theirs = 5001u32;
    deliver(&seg(PEER, PORT, theirs, ours, ACK, WIN, &[], &[]));
    if tcp::conn_state(idx) != tcp::TcpState::Established {
        return Err("not established".into());
    }
    wire::clear_sent();

    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let (mut written, mut una) = (0usize, 0usize);
    let (mut sent_segs, mut repeats, mut top) = (0usize, 0usize, 0usize);
    for step in 0..120 {
        match rng.below(7) {
            0 | 1 | 2 => loop {
                let n = tcp::send_data(idx, &pattern(written, SEG));
                if n <= 0 { break; }
                written += n as usize;
            },
            3 | 4 => {
                // An ACK somewhere in the flight, with SACK blocks over what lies above it.
                let at = una + rng.below((written - una) as u64 + 1) as usize;
                let mut blocks = Vec::new();
                let mut from = at + 1 + rng.below(2 * SEG as u64) as usize;
                for _ in 0..rng.below(4) {
                    let l = from + rng.below(SEG as u64) as usize;
                    let r = l + 1 + rng.below(2 * SEG as u64) as usize;
                    if r > written { break; }
                    blocks.push((ours.wrapping_add(l as u32), ours.wrapping_add(r as u32)));
                    from = r + 1;
                }
                let win = [WIN, 0, 1500, rng.below(65536) as u16][rng.below(4) as usize];
                peer_ack(PORT, PEER, theirs, ours.wrapping_add(at as u32), win, &blocks);
                una = una.max(at);
            }
            5 => {
                let win = [WIN, 0, 700][rng.below(3) as usize];
                peer_ack(PORT, PEER, theirs, ours.wrapping_add(una as u32), win, &[]);
            }
            _ => {
                now += rng.below(25_000_000);
                azos_drv_irqchip::clint::set_test_time(now);
                tcp::tcp_tick();
            }
        }
        for o in data_sent() {
            let off = o.seq.wrapping_sub(ours) as usize;
            if off > written || off + o.payload.len() > written {
                return Err(format!(
                    "step {step}: segment [{off}, {}) lies past the {written} bytes written",
                    off + o.payload.len()));
            }
            if o.payload != pattern(off, o.payload.len()) {
                return Err(format!("step {step}: segment at {off} does not carry the stream"));
            }
            sent_segs += 1;
            if off < top { repeats += 1; }
            top = top.max(off + o.payload.len());
        }
        wire::clear_sent();
        if tcp::conn_state(idx) != tcp::TcpState::Established {
            break;
        }
    }
    Ok((sent_segs, repeats))
}

#[test]
fn nothing_leaves_past_the_written_stream_at_any_isn() {
    let mut failures = Vec::new();
    for iss in [0x1234_5678u32, 0x7FFF_F000, 0x8000_0000, 0xBA8D_1D85, 0xFFFF_F000] {
        let (mut segs, mut repeats) = (0, 0);
        for seed in 0..300u64 {
            match replay(seed, iss) {
                Ok((s, r)) => { segs += s; repeats += r; }
                Err(e) => {
                    failures.push(format!("isn {iss:#010x} seed {seed}: {e}"));
                    break;
                }
            }
        }
        if !failures.is_empty() { continue; }
        println!("isn {iss:#010x}: {segs} data segments, {repeats} of them resent");
        assert!(segs > 5_000 && repeats > 500, "isn {iss:#010x}: the replay barely exercised the sender");
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
