// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Name service and SNTP client for ring 3, on the `net` endpoint. `READ` sees the resolver cache and the client's server and count, and does not change anything a holder could not already see.
//! [`Net::resolve`] sends one query and sleeps until the answer or for `NET_DNS_TIMEOUT_MS`. The next caller waits that long again. Not a real-time call.

use crate::outcome::Out;
use azos_idl::{azos_interface, Reader, Wire, Writer};

/// The interface id (ASCII "NET ").
pub const NET_ID: u32 = 0x4E45_5420;

pub const FAMILY_V4: u32 = 4;
pub const FAMILY_V6: u32 = 6;

/// Name words in a [`Query`]. Seven follow the header, and family and length share the first.
pub const NAME_WORDS: usize = 6;
/// Longest name a query carries, in bytes: the dotted text, no trailing dot.
pub const NAME_MAX: usize = NAME_WORDS * 8;

/// Family, and a name of at most [`NAME_MAX`] bytes packed little-endian into words, the rest zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Query {
    /// [`FAMILY_V4`] or [`FAMILY_V6`] (anything else is `BAD_ARGUMENT`).
    pub family: u32,
    /// How many bytes of the name are meaningful.
    pub n: u32,
    pub w: [u64; NAME_WORDS],
}

impl Query {
    /// Query for `name` in `family`. `None` when `name` is empty or longer than [`NAME_MAX`].
    pub fn new(family: u32, name: &[u8]) -> Option<Query> {
        if name.is_empty() || name.len() > NAME_MAX {
            return None;
        }
        let mut q = Query { family, n: name.len() as u32, w: [0; NAME_WORDS] };
        for (i, b) in name.iter().enumerate() {
            q.w[i / 8] |= (*b as u64) << ((i % 8) * 8);
        }
        Some(q)
    }

    pub fn name(&self, out: &mut [u8; NAME_MAX]) -> usize {
        let n = (self.n as usize).min(NAME_MAX);
        for (i, o) in out[..n].iter_mut().enumerate() {
            *o = (self.w[i / 8] >> ((i % 8) * 8)) as u8;
        }
        n
    }
}

impl Wire for Query {
    const WORDS: usize = 1 + NAME_WORDS;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        w.word(self.n as u64 | (self.family as u64) << 32);
        self.w.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let head = r.word();
        Query { family: (head >> 32) as u32, n: head as u32, w: <[u64; NAME_WORDS]>::get(r) }
    }
}

/// Meaningful length (`n` is 4 or 16) and the bytes, in network order, eight to a word.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Address {
    pub n: u32,
    pub w: [u64; 2],
}

impl Address {
    pub fn v4(a: [u8; 4]) -> Address {
        Address::from_bytes(&a)
    }

    pub fn v6(a: [u8; 16]) -> Address {
        Address::from_bytes(&a)
    }

    fn from_bytes(a: &[u8]) -> Address {
        let mut r = Address { n: a.len() as u32, w: [0; 2] };
        for (i, b) in a.iter().enumerate() {
            r.w[i / 8] |= (*b as u64) << ((i % 8) * 8);
        }
        r
    }

    /// Bytes in network order. The count returned is how many are meaningful (0: none).
    pub fn bytes(&self, out: &mut [u8; 16]) -> usize {
        let n = (self.n as usize).min(16);
        for (i, o) in out[..n].iter_mut().enumerate() {
            *o = (self.w[i / 8] >> ((i % 8) * 8)) as u8;
        }
        n
    }
}

impl Wire for Address {
    const WORDS: usize = 3;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        self.n.put(w);
        self.w.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let n = u32::get(r);
        Address { n, w: <[u64; 2]>::get(r) }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NtpStatus {
    /// The server in use, IPv4 in network order as a number (0: none yet).
    pub server: u32,
    /// 1 once an exchange has succeeded since boot.
    pub synced: u32,
    /// Unix seconds the server reported at the last success (0: none yet).
    pub last_unix_sec: u32,
    /// Milliseconds since that success (0 while not synced).
    pub age_ms: u64,
    /// Syncs that succeeded since boot.
    pub exchanges: u32,
    /// Syncs that gave up after every attempt since boot.
    pub failures: u32,
}

impl Wire for NtpStatus {
    const WORDS: usize = 6;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        self.server.put(w);
        self.synced.put(w);
        self.last_unix_sec.put(w);
        self.age_ms.put(w);
        self.exchanges.put(w);
        self.failures.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let server = u32::get(r);
        let synced = u32::get(r);
        let last_unix_sec = u32::get(r);
        let age_ms = u64::get(r);
        let exchanges = u32::get(r);
        NtpStatus { server, synced, last_unix_sec, age_ms, exchanges, failures: u32::get(r) }
    }
}

#[azos_interface(id = 0x4E45_5420, level = 1)]
pub trait Net {
    /// Address of `query`'s name: cache, then the DHCP server. `BAD_ARGUMENT` for a family other than [`FAMILY_V4`] or [`FAMILY_V6`], or a name that is not text.
    /// `NO_RESOURCE` when that family has no address (timeout, a server error, or another name). At most eight aliases, and only records of the name asked. Needs `READ`.
    /// `DENIED` too while contained, or when the caller's egress envelope does not reach the name server.
    #[idempotent]
    fn resolve(&self, query: Query) -> Out<Address>;
    /// How the SNTP client stands. Needs `READ`.
    #[idempotent]
    fn ntp_status(&self) -> Out<NtpStatus>;
}
