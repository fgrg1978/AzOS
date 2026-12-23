// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The TCP demux index against a linear search of the table, and its keyed hash under a flood.
//! **Canary**: `tcp-index-stale-canary` (a reopened slot keeps its old entry) turns `index_matches_linear_search` red.

use super::tcp::index::{self, probe, Index, Key, BUCKET, PROBE_MAX};
use super::tcp::{self, IpAddr, TcpState};
use super::tcp_rx::{begin, deliver, segment, OUR_IP, PEER_IP};
use super::wire;
use azos_limits::TCP_MAX_CONNS;
use std::collections::{HashMap, HashSet};

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

const LISTEN: [u16; 3] = [7801, 7802, 7803];
const PEERS: [u16; 6] = [41001, 41002, 41003, 41004, 41005, 41006];
const DIAL: [u16; 3] = [50001, 50002, 50003];
const DESTS: [u16; 3] = [9001, 9002, 9003];

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize { (self.next() % n as u64) as usize }
}

/// (peer's next sequence, our next sequence) per (our port, peer port), from what the stack sent.
fn learn(seen: &mut HashMap<(u16, u16), (u32, u32)>) {
    for s in wire::sent() {
        let p = &s.payload;
        if s.proto != wire::IP_PROTO_TCP || p.len() < 20 { continue; }
        let ours = u16::from_be_bytes([p[0], p[1]]);
        let theirs = u16::from_be_bytes([p[2], p[3]]);
        let seq = u32::from_be_bytes([p[4], p[5], p[6], p[7]]);
        let ack = u32::from_be_bytes([p[8], p[9], p[10], p[11]]);
        let len = p.len() - ((p[12] >> 4) as usize) * 4;
        let used = len as u32 + (p[13] & SYN != 0) as u32 + (p[13] & FIN != 0) as u32;
        seen.insert((ours, theirs), (ack, seq.wrapping_add(used)));
    }
    wire::clear_sent();
}

fn v4(ip: [u8; 4]) -> IpAddr { IpAddr::V4(ip) }

#[test]
fn index_matches_linear_search() {
    let _g = begin();
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut seen = HashMap::new();
    let mut states = HashSet::new();
    let mut now = 10_000u64;
    let pairs: Vec<(u16, u16)> = LISTEN.iter().flat_map(|&l| PEERS.iter().map(move |&p| (l, p)))
        .chain(DIAL.iter().flat_map(|&d| DESTS.iter().map(move |&p| (d, p))))
        .collect();
    for step in 0..100_000u32 {
        let op = rng.below(13);
        let lp = LISTEN[rng.below(LISTEN.len())];
        let (ours, theirs) = pairs[rng.below(pairs.len())];
        let (pn, on) = seen.get(&(ours, theirs)).copied().unwrap_or((rng.next() as u32, rng.next() as u32));
        match op {
            0 => { tcp::listen(lp); }
            1 => if let Some(h) = tcp::TcpHandle::find(lp, TcpState::Listen) { h.close() },
            2 => deliver(&segment(theirs, ours, pn.wrapping_add(rng.below(3) as u32 * 100_000), 0, SYN, 4096, &[])),
            3 => deliver(&segment(theirs, ours, pn, on, ACK, 4096, &[])),
            4 => deliver(&segment(theirs, ours, pn, on, FIN | ACK, 4096, &[])),
            5 => deliver(&segment(theirs, ours, pn, on, if rng.below(2) == 0 { RST } else { RST | ACK }, 4096, &[])),
            6 => deliver(&segment(theirs, ours, pn, on, PSH | ACK, 4096, b"d")),
            7 => deliver(&segment(theirs, ours, rng.next() as u32, on, SYN | ACK, 4096, &[])),
            8 => tcp::close(rng.below(TCP_MAX_CONNS)),
            9 => tcp::abort(rng.below(TCP_MAX_CONNS)),
            10 => { tcp::TcpHandle::accept(lp); }
            11 => { tcp::connect(PEER_IP, DESTS[rng.below(DESTS.len())], DIAL[rng.below(DIAL.len())]); }
            _ => {
                now += [1_000, 3_000_000, 1_000_000_000][rng.below(3)];
                azos_drv_irqchip::clint::set_test_time(now);
                tcp::tcp_tick();
            }
        }
        learn(&mut seen);
        for &(ours, theirs) in &pairs {
            let (ix, lin) = probe::conn(v4(OUR_IP), ours, v4(PEER_IP), theirs);
            assert_eq!(ix, lin, "step {step}, op {op}: connection {ours} <- {theirs}");
        }
        for &l in &LISTEN {
            let (ix, lin) = probe::listener(l, false);
            assert_eq!(ix, lin, "step {step}, op {op}: listener {l}");
        }
        if let Err(e) = probe::check() { panic!("step {step}, op {op}: {e}"); }
        states.extend((0..TCP_MAX_CONNS).map(|i| super::tcp_rx::st(tcp::conn_state(i))));
    }
    for want in ["Listen", "SynSent", "SynRcvd", "Established", "FinWait1", "CloseWait", "TimeWait"] {
        assert!(states.contains(want), "the sequence never reached {want}: {states:?}");
    }
}

#[test]
fn full_index_refuses_the_syn() {
    let _g = begin();
    let port = 7810;
    assert!(tcp::listen(port) >= 0);
    let drops = tcp::inbound_drop_stats().1;
    let saved = probe::jam(port);
    wire::clear_sent();
    deliver(&segment(41100, port, 0x5000_0000, 0, SYN, 4096, &[]));
    let answered = wire::sent().iter()
        .any(|s| s.proto == wire::IP_PROTO_TCP && s.payload.len() >= 20 && s.payload[13] & (SYN | ACK) == SYN | ACK);
    let half_open = (0..TCP_MAX_CONNS).filter(|&i| tcp::conn_state(i) == TcpState::SynRcvd).count();
    probe::unjam(&saved);
    assert!(!answered, "a SYN whose index buckets are full drew a SYN-ACK");
    assert_eq!(half_open, 0, "a SYN whose index buckets are full kept a slot");
    assert_eq!(tcp::inbound_drop_stats().1, drops + 1, "the refusal is not counted");
    if let Err(e) = probe::check() { panic!("after the refusal: {e}"); }
}

#[test]
fn listener_lookup_touches_one_slot() {
    let _g = begin();
    let mut last = None;
    for port in 7900..7900 + TCP_MAX_CONNS as u16 {
        if tcp::listen(port) >= 0 { last = Some(port); }
    }
    let port = last.expect("a free slot for a listener");
    let before = tcp::lookup_slot_touches();
    assert!(probe::listener(port, false).0.is_some());
    assert_eq!(tcp::lookup_slot_touches() - before, 1, "the listener on {port} cost more than its own slot");
}

#[test]
fn siphash_matches_reference() {
    let k = [0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908];
    let m: Vec<u8> = (0..15).collect();
    assert_eq!(index::siphash24(&k, &[]), 0x726f_db47_dd0e_0e31);
    assert_eq!(index::siphash24(&k, &m), 0xa129_ca61_49be_45e5);
}

#[test]
fn index_key_drawn_per_boot() {
    let _g = begin();
    let (a, b) = (probe::draw().unwrap(), probe::draw().unwrap());
    assert_ne!(a, b, "two draws gave one key");
    assert!(probe::key().is_some_and(|k| k != [0, 0]), "no key, or the zero key, is installed");
}

#[test]
fn index_key_requires_seeded_pool() {
    use super::random_source::{install, seeded_source, unseeded_source};

    let _g = begin();
    let boot_key = probe::replace_key(None);
    let weak = install(unseeded_source, 0x1234);
    assert!(probe::key().is_none(), "an unseeded draw installed the index key");
    assert!(!probe::keyed(), "an unseeded draw set IX_KEYED");
    let port = 7811;
    assert_eq!(tcp::listen(port), -1, "a listener opened without a key");
    assert!(!probe::keyed());
    drop(weak);

    let seed = 0x0123_4567_89AB_CDEF;
    let strong = install(seeded_source, seed);
    assert_eq!(probe::key(), Some([seed; 2]));
    assert!(probe::keyed(), "the seeded draw did not set IX_KEYED");
    let slot = tcp::listen(port);
    assert!(slot >= 0, "a listener could not open after seeding");
    assert_eq!(probe::listener(port, false).0, Some(slot as usize));
    tcp::close(slot as usize);
    drop(strong);
    probe::replace_key(boot_key);
}

const FLOOD_LEN: usize = 2048;

fn tuple(i: u32) -> ([u8; 4], u16) { ([10, 1, (i >> 8) as u8, i as u8], 40_000 + (i >> 16) as u16) }

fn hash_of(k: &[u64; 2], i: u32) -> u64 {
    let (ip, port) = tuple(i);
    index::hash(k, Key::Conn(&v4(OUR_IP), 80, &v4(ip), port))
}

#[test]
fn known_key_flood_fails_closed() {
    let _g = begin();
    let known = [0u64; 2];
    let target = Index::<FLOOD_LEN>::buckets(0);
    let flood: Vec<u32> = (0..).filter(|&i| Index::<FLOOD_LEN>::buckets(hash_of(&known, i)) == target)
        .take(3 * BUCKET).collect();
    let mut ix = Box::new(Index::<FLOOD_LEN>::new());
    let placed: Vec<usize> = (0..flood.len()).filter(|&s| ix.insert(hash_of(&known, flood[s]), s).is_some()).collect();
    assert_eq!(placed, (0..BUCKET).collect::<Vec<_>>(), "past one bucket a flood under a known key must be refused");
    for &s in &placed {
        assert_eq!(ix.find(hash_of(&known, flood[s]), |x| x == s), Some(s));
    }

    let boot = probe::key().expect("the boot key");
    assert_ne!(boot, known);
    let still = flood.iter().filter(|&&i| Index::<FLOOD_LEN>::buckets(hash_of(&boot, i)) == target).count();
    assert!(still <= 1, "{still} of the flood still share one bucket pair under the boot key");
    let mut ix = Box::new(Index::<FLOOD_LEN>::new());
    for (s, &i) in flood.iter().enumerate() {
        assert!(ix.insert(hash_of(&boot, i), s).is_some(), "the boot key refused tuple {s} of the flood");
    }
}

#[test]
fn full_index_probes_stay_bounded() {
    let _g = begin();
    const N: usize = 16_384;
    const L: usize = index::len_for(N);
    let boot = probe::key().expect("the boot key");
    let mut ix = Box::new(Index::<L>::new());
    for s in 0..N {
        assert!(ix.insert(hash_of(&boot, s as u32), s).is_some(), "slot {s} of {N} refused at half load");
    }
    let mut longest = 0;
    for s in 0..N {
        let mut probes = 0;
        assert_eq!(ix.find(hash_of(&boot, s as u32), |x| { probes += 1; x == s }), Some(s));
        longest = longest.max(probes);
    }
    assert!(longest <= PROBE_MAX, "a lookup touched {longest} slots, bound {PROBE_MAX}");
}
