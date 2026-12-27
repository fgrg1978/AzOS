// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Fuzz entry `ptp_frame`: the PTP codec, the Ethernet framing, the master list and a slave port fed hostile frames.
//! Input: repeated `[tag, len, bytes...]`. Tag bit 0: the bytes are an Ethernet frame; bit 1: domain, sequence
//! and requesting port are set to what the port expects; bit 2: a tick follows; bit 3: the next send fails;
//! high nibble: eighths of a second before the bytes arrive.

use crate::l2;
use crate::masters::{self, Masters};
use crate::port::{Config, Event, Host, Port, Sampled};
use crate::wire::{self, mt, Body, PortId, HEADER_LEN};

pub const SLAVE: [u8; 8] = [0x5A; 8];
pub const LISTED: [u8; 8] = [0xA1; 8];
pub const DOMAIN: u8 = 0;
const SEC: i128 = 1_000_000_000;
/// The slave's UTC clock at monotonic zero; its master speaks TAI.
const WALL0: i128 = 1_790_000_000 * SEC;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub sent: usize,
    pub samples: usize,
    pub masters: usize,
}

struct Fuzzed {
    out: Outcome,
    last_sent: Option<[u8; 2]>,
    master: Option<[u8; 8]>,
    refuse: bool,
    tx_wall: i128,
}

impl Host for Fuzzed {
    fn send(&mut self, msg: &[u8]) -> Option<i128> {
        let (h, b) = wire::parse(msg).expect("what the port sends parses");
        assert_eq!((h.msg_type, h.domain, h.source), (mt::DELAY_REQ, DOMAIN, PortId { clock: SLAVE, port: 1 }));
        assert_eq!(b, Body::DelayReq);
        if self.refuse {
            return None;
        }
        self.out.sent += 1;
        self.last_sent = Some(h.seq.to_be_bytes());
        Some(self.tx_wall)
    }

    fn sample(&mut self, _offset_ns: i64, _delay_ns: u64, trusted: bool) -> Sampled {
        assert!(self.master.is_some(), "a sample with no master selected");
        assert!(!trusted, "no master is trusted");
        self.out.samples += 1;
        Sampled::Slewed
    }

    fn event(&mut self, e: Event) {
        match e {
            Event::Master(id) => {
                assert_eq!(id, LISTED, "an unlisted grandmaster was selected");
                self.master = Some(id);
                self.out.masters += 1;
            }
            Event::MasterLost => self.master = None,
            _ => {}
        }
    }
}

fn l2_message(f: &[u8]) -> Option<&[u8]> {
    let m = l2::message(f)?;
    let at = f.len() - m.len();
    assert!(at == l2::HDR || at == l2::HDR + 4, "message at {at}");
    assert_eq!(f[at - 2..at], l2::ETHERTYPE.to_be_bytes());
    Some(m)
}

/// A parsed message lies inside its buffer and its timestamps are seconds and nanoseconds as sent.
fn check_parse(b: &[u8]) {
    let Ok((h, body)) = wire::parse(b) else { return };
    let need = match body {
        Body::DelayResp { .. } => 54,
        Body::Announce(_) => 64,
        _ => 44,
    };
    assert!((need..=b.len()).contains(&usize::from(h.len)), "length {} of {}", h.len, b.len());
    assert_eq!(h.msg_type, b[0] & 0x0F);
    let ts = match body {
        Body::Sync { origin } => Some(origin),
        Body::FollowUp { precise_origin } => Some(precise_origin),
        Body::DelayResp { receive, .. } => Some(receive),
        _ => None,
    };
    if let Some(t) = ts {
        let mut s = [0u8; 8];
        s[2..].copy_from_slice(&b[34..40]);
        let nanos = u32::from_be_bytes([b[40], b[41], b[42], b[43]]);
        assert_eq!((t / SEC, t % SEC), (i128::from(u64::from_be_bytes(s)), i128::from(nanos)), "timestamp not as sent");
    }
}

fn expect(m: &mut [u8], last_sent: Option<[u8; 2]>) {
    if m.len() < HEADER_LEN {
        return;
    }
    m[4] = DOMAIN;
    if let Some(seq) = last_sent {
        m[30..32].copy_from_slice(&seq);
    }
    if m.len() >= 54 {
        m[44..52].copy_from_slice(&SLAVE);
        m[52..54].copy_from_slice(&1u16.to_be_bytes());
    }
}

pub fn ptp_frame(data: &[u8]) -> Outcome {
    let mut ids = [[0u8; 8]; masters::MAX];
    assert!(masters::parse_list(data, &mut ids) <= masters::MAX);

    let mut host = Fuzzed { out: Outcome::default(), last_sent: None, master: None, refuse: false, tx_wall: 0 };
    let mut port = Port::new(Config { domain: DOMAIN, identity: SLAVE, masters: Masters::new(&[LISTED], &[]) });
    let mut now: u64 = 1_000_000_000;
    let mut rest = data;
    while let [tag, len, tail @ ..] = rest {
        let (chunk, next) = tail.split_at(usize::from(*len).min(tail.len()));
        rest = next;
        now = now.saturating_add(u64::from(tag >> 4) * 125_000_000);
        let wall = WALL0 + i128::from(now);
        let msg = if tag & 1 != 0 { l2_message(chunk) } else { Some(chunk) };
        if let Some(m) = msg {
            let mut m = m.to_vec();
            if tag & 2 != 0 {
                expect(&mut m, host.last_sent);
            }
            check_parse(&m);
            port.rx(&mut host, now, wall, &m);
        }
        host.refuse = tag & 8 != 0;
        if tag & 4 != 0 {
            host.tx_wall = wall;
            port.tick(&mut host, now);
        }
    }
    host.out
}

#[cfg(test)]
mod replay {
    use super::*;

    const DIR: &str = env!("CARGO_MANIFEST_DIR");

    fn seed(n: &str) -> Vec<u8> {
        let all = azos_fuzz_replay::inputs(DIR, "ptpd", "ptp_frame");
        all.into_iter().find(|(p, _)| p.ends_with(n)).unwrap_or_else(|| panic!("no seed {n}")).1
    }

    /// Red under `ptp-nanos-unchecked-canary` (`nanos_past_a_second`) and `ptp-master-any-canary` (`unlisted_master`).
    #[test]
    fn the_checked_in_ptp_frames_replay_clean() {
        let n = azos_fuzz_replay::replay(DIR, "ptpd", "ptp_frame", |b| {
            ptp_frame(b);
        });
        assert!(n >= 6, "{n} inputs");
    }

    #[test]
    fn the_seeds_reach_what_their_names_say() {
        assert_eq!(ptp_frame(&seed("full_exchange")), Outcome { sent: 1, samples: 1, masters: 1 });
        assert_eq!(ptp_frame(&seed("vlan_frames")), Outcome { sent: 1, samples: 1, masters: 1 });
        assert_eq!(ptp_frame(&seed("unlisted_master")).masters, 0);
        assert_eq!(ptp_frame(&seed("nanos_past_a_second")), Outcome { sent: 0, samples: 0, masters: 1 });
        assert_eq!(ptp_frame(&seed("response_to_another_port")), Outcome { sent: 1, samples: 0, masters: 1 });
        assert_eq!(ptp_frame(&seed("lying_length")), Outcome { sent: 0, samples: 0, masters: 1 });
    }

    #[test]
    fn a_bounded_run_over_the_seeds_holds_every_invariant() {
        assert_eq!(azos_fuzz_replay::bounded(DIR, "ptpd", "ptp_frame", 20_000, |b| { ptp_frame(b); }), 20_000);
    }

    #[test]
    fn a_timestamp_with_a_second_of_nanoseconds_is_refused() {
        let mut m = seed("full_exchange");
        let sync = 2 + 64 + 2 + 64 + 2;
        assert_eq!(m[sync] & 0x0F, mt::SYNC, "the third message is the Sync");
        assert!(wire::parse(&m[sync..sync + 44]).is_ok());
        m[sync + 40..sync + 44].copy_from_slice(&999_999_999u32.to_be_bytes());
        assert!(wire::parse(&m[sync..sync + 44]).is_ok());
        m[sync + 40..sync + 44].copy_from_slice(&1_000_000_000u32.to_be_bytes());
        assert_eq!(wire::parse(&m[sync..sync + 44]), Err(wire::ParseError::Field));
    }
}
