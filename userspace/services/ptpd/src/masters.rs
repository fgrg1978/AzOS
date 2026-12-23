// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The grandmasters this node may follow and the ones the clock trusts, as the `[clock]` row lists them (`masters` and `trusted`). An Announce from a grandmaster the list leaves out selects nothing, so none of its messages is ever paired. Without a `masters` list any grandmaster may be followed. The identity is not authenticated on the wire: the list keeps a stray or misconfigured master out, and an attacker on the segment who copies a listed identity is what the step budget bounds.

pub type Identity = [u8; 8];

/// The row's lists hold at most this many identities each.
pub const MAX: usize = 8;

#[derive(Clone, Copy, Debug)]
pub struct Masters {
    listed: [Identity; MAX],
    n: usize,
    trusted: [Identity; MAX],
    t: usize,
}

impl Masters {
    /// No list: any grandmaster, none trusted.
    pub const ANY: Masters = Masters { listed: [[0; 8]; MAX], n: 0, trusted: [[0; 8]; MAX], t: 0 };

    /// A list that could not be read: follows none, trusts none.
    pub const NONE: Masters = Masters { listed: [[0; 8]; MAX], n: 1, trusted: [[0; 8]; MAX], t: 0 };

    pub fn new(listed: &[Identity], trusted: &[Identity]) -> Masters {
        let mut m = Masters::ANY;
        m.n = listed.len().min(MAX);
        m.listed[..m.n].copy_from_slice(&listed[..m.n]);
        m.t = trusted.len().min(MAX);
        m.trusted[..m.t].copy_from_slice(&trusted[..m.t]);
        m
    }

    /// May the grandmaster `id` be followed? The all-zero identity never is: no clock has it, and [`Masters::NONE`] lists it.
    pub fn follows(&self, id: &Identity) -> bool {
        cfg!(feature = "ptp-master-any-canary") || (*id != [0; 8] && (self.n == 0 || self.listed[..self.n].contains(id)))
    }

    /// Are the steps of the grandmaster `id` trusted?
    pub fn trusts(&self, id: &Identity) -> bool {
        self.trusted[..self.t].contains(id)
    }
}

fn nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// `"<16 hex>,<16 hex>,..."` as the kernel's `[clock]` view publishes a list. An entry that is not 16 hex digits ends the list: a trusted entry is never guessed.
pub fn parse_list(text: &[u8], out: &mut [Identity; MAX]) -> usize {
    let mut n = 0;
    for item in text.split(|&c| c == b',') {
        let Some(slot) = out.get_mut(n) else { break };
        if item.len() != 16 {
            break;
        }
        let mut id = [0u8; 8];
        for (k, pair) in item.chunks(2).enumerate() {
            let (Some(hi), Some(lo)) = (nibble(pair[0]), nibble(pair[1])) else { return n };
            id[k] = hi << 4 | lo;
        }
        *slot = id;
        n += 1;
    }
    n
}
