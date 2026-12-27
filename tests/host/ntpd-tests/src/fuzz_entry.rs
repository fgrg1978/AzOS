// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The daemon's receive path on hostile bytes: the server list, then records `tag, len, body`.
//! Tag bits: 0-2 the sender (7 is an address nobody asked), 3 a source port other than 123,
//! 4 the body's origin field set to what was sent, 5 a new round of requests first, 6-7 time.

use crate::select::{self, Candidate, MAX};
use crate::servers::{self, Heard, Servers};
use crate::wire::{self, LEN};

const SEC: i128 = 1_000_000_000;
const WALL0: i128 = 1_790_000_000 * SEC;
const STRAY: [u8; 4] = [192, 0, 2, 9];
const DEFAULT: [[u8; 4]; 3] = [[10, 0, 0, 1], [10, 0, 0, 2], [10, 0, 0, 3]];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub measured: usize,
    pub refused: usize,
    pub dropped: usize,
    pub stray: usize,
    pub chosen: bool,
}

pub fn ntp_reply(data: &[u8]) -> Outcome {
    let (list, rest) = match data.iter().position(|&b| b == b'\n') {
        Some(at) => (&data[..at], &data[at + 1..]),
        None => (&[][..], data),
    };
    let parsed = servers::parse_list(list);
    if let Some((addrs, n)) = parsed {
        assert!(n <= MAX);
        assert!(addrs[..n].iter().all(|a| *a != [0; 4]), "an all-zero address was taken");
    }
    let addrs: Vec<[u8; 4]> = match parsed {
        Some((a, n)) if n > 0 => a[..n].to_vec(),
        _ => DEFAULT.to_vec(),
    };
    let mut s = Servers::new(&addrs);
    let n = s.len();
    let mut out = Outcome::default();
    let mut asked: [Option<(u64, i128)>; MAX] = [None; MAX];
    let mut dropped = [false; MAX];
    let (mut mono, mut round): (u64, u64) = (1_000_000_000, 0);
    let mut rest = rest;
    while let [tag, len, tail @ ..] = rest {
        let (chunk, next) = tail.split_at(usize::from(*len).min(tail.len()));
        rest = next;
        mono = mono.saturating_add(u64::from(tag >> 6) * 10_000_000);
        if tag & 0x20 != 0 {
            round += 1;
            s.begin();
            asked = [None; MAX];
            for i in 0..n {
                if s.due(i) {
                    let origin = (round << 8 | i as u64) + 1;
                    let wall = WALL0 + i128::from(mono);
                    s.sent(i, origin, wall, mono);
                    asked[i] = Some((origin, wall));
                }
            }
        }
        let who = usize::from(tag & 7);
        let from = if who < n { s.addr(who) } else { STRAY };
        let port = if tag & 8 != 0 { wire::PORT + 1 } else { wire::PORT };
        let mut body = chunk.to_vec();
        if tag & 0x10 != 0 && body.len() >= LEN {
            if let Some((origin, _)) = asked.get(who).copied().flatten() {
                body[24..32].copy_from_slice(&origin.to_be_bytes());
            }
        }
        let open = who < n && asked[who].is_some() && port == wire::PORT;
        match s.hear(from, port, &body, mono) {
            Heard::Stray => {
                assert!(!open, "an asked server's reply on port 123 was called stray");
                out.stray += 1;
            }
            Heard::Measured { id, .. } => {
                let id = usize::from(id);
                assert!(open && id == who, "a reply nobody asked for was measured");
                let (origin, wall) = asked[id].take().expect("asked");
                let reply = wire::parse(&body, origin, wall).expect("a measured reply parses");
                assert!(reply.t3_ns >= reply.t2_ns, "the server answered before it received");
                out.measured += 1;

            }
            Heard::Dropped(id) => {
                assert!(open && usize::from(id) == who);
                asked[who] = None;
                dropped[who] = true;
                out.dropped += 1;
            }
            Heard::Slowed(id) => {
                assert!(open && usize::from(id) == who);
                asked[who] = None;
                assert!(!s.due(who), "a server that asked to slow down is due at once");
            }
            Heard::Refused(why) => {
                assert!(open, "a reply nobody asked for was parsed");
                if matches!(why, wire::Refused::Kiss(_)) {
                    asked[who] = None;
                }
                out.refused += 1;
            }
        }
        for i in 0..n {
            assert!(!(dropped[i] && s.due(i)), "a server that said DENY is asked again");
        }
    }
    let mut c = [Candidate::NONE; MAX];
    let k = s.candidates(&mut c);
    assert!(k <= n && k <= out.measured);
    if let Some(ch) = select::select(&c[..k], 1) {
        assert!(c[..k].iter().any(|x| x.id == ch.id), "the chosen source is not a candidate");
        assert!(ch.survivors >= 1 && ch.survivors <= k);
        out.chosen = true;
    }
    out
}

#[cfg(test)]
mod replay {
    use super::*;

    const DIR: &str = env!("CARGO_MANIFEST_DIR");

    fn seed(n: &str) -> Vec<u8> {
        let all = azos_fuzz_replay::inputs(DIR, "ntpd", "ntp_reply");
        all.into_iter().find(|(p, _)| p.ends_with(n)).unwrap_or_else(|| panic!("no seed {n}")).1
    }

    #[test]
    fn ntp_corpus_replays_clean() {
        let n = azos_fuzz_replay::replay(DIR, "ntpd", "ntp_reply", |b| {
            ntp_reply(b);
        });
        assert!(n >= 5, "{n} inputs");
    }

    #[test]
    fn ntp_seeds_reach_their_names() {
        let o = |n| ntp_reply(&seed(n));
        assert_eq!(o("good_reply"), Outcome { measured: 1, chosen: true, ..Outcome::default() });
        assert_eq!(o("kiss_deny"), Outcome { dropped: 1, ..Outcome::default() });
        assert_eq!(o("wrong_origin"), Outcome { refused: 1, ..Outcome::default() });
        assert_eq!(o("stray_sender"), Outcome { stray: 1, ..Outcome::default() });
        assert_eq!(o("leap_alarm"), Outcome { refused: 1, ..Outcome::default() });
    }

    #[test]
    fn ntp_mutations_keep_invariants() {
        assert_eq!(azos_fuzz_replay::bounded(DIR, "ntpd", "ntp_reply", 20_000, |b| { ntp_reply(b); }), 20_000);
    }
}
