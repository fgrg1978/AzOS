// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Datagrams from anyone at a listening endpoint with the crate's own crypto: records
//! `tag, len (two bytes, big endian), datagram`; tag bits 0-1 pick one of four senders, bits 4-7
//! advance the clock by that many 50 ms. No handshake completes on bytes that hold no key.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use azos_quic::crypto::{ResetKey, TokenKey};
use azos_quic::identity::{self, Identity};
use bytes::BytesMut;
use quinn_proto::{Connection, ConnectionHandle, DatagramEvent, Endpoint, EndpointConfig, Event, ServerConfig};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub responses: usize,
    pub accepted: usize,
    pub dropped: usize,
}

fn server() -> Endpoint {
    let id = Identity::from_seed(&[7; 32]).expect("identity");
    let token = Arc::new(TokenKey::random().expect("token key"));
    let mut cfg = ServerConfig::new(identity::server_crypto(&id).expect("server crypto"), token);
    cfg.max_incoming(4).incoming_buffer_size(16 * 1024).incoming_buffer_size_total(64 * 1024);
    let reset = Arc::new(ResetKey::random().expect("reset key"));
    Endpoint::new(Arc::new(EndpointConfig::new(reset)), Some(Arc::new(cfg)), false, None)
}

fn settle(ep: &mut Endpoint, conns: &mut Vec<(ConnectionHandle, Connection)>, now: Instant, buf: &mut Vec<u8>) {
    for (ch, c) in conns.iter_mut() {
        for _ in 0..64 {
            let mut moved = false;
            if c.poll_timeout().is_some_and(|t| t <= now) {
                c.handle_timeout(now);
                moved = true;
            }
            while let Some(ev) = c.poll_endpoint_events() {
                moved = true;
                if let Some(back) = ep.handle_event(*ch, ev) {
                    c.handle_event(back);
                }
            }
            while let Some(ev) = c.poll() {
                moved = true;
                assert!(!matches!(ev, Event::Connected), "a QUIC handshake completed on bytes that hold no key");
            }
            buf.clear();
            while c.poll_transmit(now, 1, buf).is_some() {
                moved = true;
                buf.clear();
            }
            if !moved {
                break;
            }
        }
    }
    conns.retain(|(_, c)| !c.is_drained());
}

pub fn quic_datagram(data: &[u8]) -> Outcome {
    let mut out = Outcome::default();
    let mut ep = server();
    let mut conns: Vec<(ConnectionHandle, Connection)> = Vec::new();
    let start = Instant::now();
    let mut now = start;
    let mut buf = Vec::new();
    let mut rest = data;
    while let [tag, hi, lo, tail @ ..] = rest {
        let len = usize::from(u16::from_be_bytes([*hi, *lo])).min(tail.len());
        let (dgram, next) = tail.split_at(len);
        rest = next;
        now += Duration::from_millis(50 * u64::from(tag >> 4));
        let from = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1 + (tag & 3))), 4433);
        buf.clear();
        match ep.handle(now, from, None, None, BytesMut::from(dgram), &mut buf) {
            None => out.dropped += 1,
            Some(DatagramEvent::Response(_)) => out.responses += 1,
            Some(DatagramEvent::ConnectionEvent(ch, ev)) => {
                if let Some((_, c)) = conns.iter_mut().find(|(h, _)| *h == ch) {
                    c.handle_event(ev);
                }
            }
            Some(DatagramEvent::NewConnection(incoming)) => {
                buf.clear();
                if let Ok((ch, c)) = ep.accept(incoming, now, &mut buf, None) {
                    out.accepted += 1;
                    conns.push((ch, c));
                }
            }
        }
        settle(&mut ep, &mut conns, now, &mut buf);
    }
    settle(&mut ep, &mut conns, now + Duration::from_secs(30), &mut buf);
    out
}

#[cfg(test)]
mod replay {
    use super::*;

    const DIR: &str = env!("CARGO_MANIFEST_DIR");

    fn seed(n: &str) -> Vec<u8> {
        let all = azos_fuzz_replay::inputs(DIR, "quic", "quic_datagram");
        all.into_iter().find(|(p, _)| p.ends_with(n)).unwrap_or_else(|| panic!("no seed {n}")).1
    }

    #[test]
    fn quic_corpus_replays_clean() {
        let n = azos_fuzz_replay::replay(DIR, "quic", "quic_datagram", |b| {
            quic_datagram(b);
        });
        assert!(n >= 4, "{n} inputs");
    }

    #[test]
    fn quic_seeds_reach_their_names() {
        let o = |n| quic_datagram(&seed(n));
        assert_eq!(o("unknown_version").responses, 1, "a long header of an unknown version is answered with version negotiation");
        assert_eq!(o("short_initial").accepted, 0);
        assert_eq!(o("initial_bad_tag").accepted, 0);
    }

    #[test]
    fn quic_mutations_keep_invariants() {
        assert_eq!(azos_fuzz_replay::bounded(DIR, "quic", "quic_datagram", 2_000, |b| { quic_datagram(b); }), 2_000);
    }
}
