// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The servers and one polling round: who was asked, what each answered, and what a kiss-o'-death does. A reply counts
//! only from the address it was asked of, on port 123, while a request to it is in flight.

use crate::select::{Candidate, MAX};
use crate::wire::{self, Refused};

/// Rounds a server that said RATE is left alone, doubling with each repeat up to this.
const RATE_ROUNDS_MAX: u8 = 16;

#[derive(Clone, Copy)]
struct Sent {
    origin: u64,
    t1_wall_ns: i128,
    t1_mono_ns: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Heard {
    /// Not from a server we asked, or nothing is in flight to it.
    Stray,
    Refused(Refused),
    Measured { id: u8, offset_ns: i64, delay_ns: u64 },
    /// DENY or RSTR: the server is not asked again.
    Dropped(u8),
    /// RATE: the server is asked less often.
    Slowed(u8),
}

pub struct Servers {
    addr: [[u8; 4]; MAX],
    n: usize,
    sent: [Option<Sent>; MAX],
    got: [Option<Candidate>; MAX],
    dropped: [bool; MAX],
    rate: [u8; MAX],
    wait: [u8; MAX],
}

/// `a.b.c.d` items separated by commas; blanks around an item are ignored. `None` for anything else.
pub fn parse_list(text: &[u8]) -> Option<([[u8; 4]; MAX], usize)> {
    let mut out = [[0u8; 4]; MAX];
    let mut n = 0;
    if text.trim_ascii().is_empty() {
        return Some((out, 0));
    }
    for item in text.split(|&b| b == b',') {
        let ip = parse_v4(item.trim_ascii())?;
        if n == MAX || out[..n].contains(&ip) {
            return None;
        }
        out[n] = ip;
        n += 1;
    }
    Some((out, n))
}

fn parse_v4(item: &[u8]) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = item.split(|&b| b == b'.');
    for o in out.iter_mut() {
        let p = parts.next()?;
        if p.is_empty() || p.len() > 3 || !p.iter().all(u8::is_ascii_digit) {
            return None;
        }
        *o = u8::try_from(p.iter().fold(0u16, |a, d| a * 10 + (d - b'0') as u16)).ok()?;
    }
    (parts.next().is_none() && out != [0; 4]).then_some(out)
}

impl Servers {
    pub fn new(list: &[[u8; 4]]) -> Self {
        let mut addr = [[0u8; 4]; MAX];
        let n = list.len().min(MAX);
        addr[..n].copy_from_slice(&list[..n]);
        Servers { addr, n, sent: [None; MAX], got: [None; MAX], dropped: [false; MAX], rate: [0; MAX], wait: [0; MAX] }
    }

    pub fn len(&self) -> usize {
        self.n
    }

    pub fn addr(&self, i: usize) -> [u8; 4] {
        self.addr[i]
    }

    /// Start a round: forget the last one's answers.
    pub fn begin(&mut self) {
        self.sent = [None; MAX];
        self.got = [None; MAX];
        for w in self.wait.iter_mut() {
            *w = w.saturating_sub(1);
        }
    }

    /// Whether server `i` is asked in this round.
    pub fn due(&self, i: usize) -> bool {
        i < self.n && !self.dropped[i] && self.wait[i] == 0
    }

    pub fn sent(&mut self, i: usize, origin: u64, t1_wall_ns: i128, t1_mono_ns: u64) {
        self.sent[i] = Some(Sent { origin, t1_wall_ns, t1_mono_ns });
    }

    /// Whether any request is still unanswered.
    pub fn waiting(&self) -> bool {
        self.sent.iter().any(Option::is_some)
    }

    pub fn hear(&mut self, from: [u8; 4], port: u16, buf: &[u8], wall_ns: i128, mono_ns: u64) -> Heard {
        let Some(i) = (0..self.n).find(|&i| self.addr[i] == from) else { return Heard::Stray };
        let Some(sent) = self.sent[i] else { return Heard::Stray };
        if port != wire::PORT {
            return Heard::Stray;
        }
        match wire::parse(buf, sent.origin, sent.t1_wall_ns) {
            Ok(reply) => {
                let rtt = mono_ns.saturating_sub(sent.t1_mono_ns);
                let (offset_ns, delay_ns) = wire::measure(sent.t1_wall_ns, rtt, &reply);
                self.sent[i] = None;
                self.got[i] = Some(Candidate::new(i as u8, offset_ns, delay_ns, &reply, true));
                Heard::Measured { id: i as u8, offset_ns, delay_ns }
            }
            Err(Refused::Kiss(code)) => {
                self.sent[i] = None;
                match &code {
                    b"DENY" | b"RSTR" => {
                        self.dropped[i] = true;
                        Heard::Dropped(i as u8)
                    }
                    b"RATE" => {
                        self.rate[i] = self.rate[i].saturating_mul(2).clamp(1, RATE_ROUNDS_MAX);
                        self.wait[i] = self.rate[i] + 1;
                        Heard::Slowed(i as u8)
                    }
                    _ => Heard::Refused(Refused::Kiss(code)),
                }
            }
            Err(why) => Heard::Refused(why),
        }
    }

    /// The measurements of this round, one per server that answered.
    pub fn candidates(&self, out: &mut [Candidate; MAX]) -> usize {
        let mut n = 0;
        for c in self.got.iter().flatten() {
            out[n] = *c;
            n += 1;
        }
        n
    }
}
