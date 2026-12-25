// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Connection demux: a keyed hash of the 4-tuple, or of a listener's port and family, picks two buckets of
//! [`BUCKET`] entries. A lookup reads those two buckets and nothing else, whatever the table size.
//! A slot owns at most one entry, so the index (at least twice the slots) is never more than half full.

use super::{IpAddr, TcpConn, TcpLayer, TcpState};
use azos_crypto::ct::secure_zero;

/// Entries per bucket: one 64-byte line of `u32`.
pub(crate) const BUCKET: usize = 16;
/// Entries a lookup or an insert reads at most.
pub(crate) const PROBE_MAX: usize = 2 * BUCKET;

/// Entry: fingerprint above, slot + 1 below. Zero is a free entry.
const SLOT_BITS: u32 = 17;
const SLOT_MASK: u32 = (1 << SLOT_BITS) - 1;
const _: () = assert!(azos_limits::TCP_MAX_CONNS < SLOT_MASK as usize);

/// Index length for `n` slots: a power of two, at least `2 * n` and one bucket.
pub(crate) const fn len_for(n: usize) -> usize {
    (if 2 * n > BUCKET { 2 * n } else { BUCKET }).next_power_of_two()
}

/// What a lookup names.
pub(crate) enum Key<'a> {
    Conn(&'a IpAddr, u16, &'a IpAddr, u16),
    Listen(u16, bool),
}

/// SipHash-2-4 of `key` under the boot secret `k`: a peer that does not know `k` cannot aim tuples at one bucket.
pub(crate) fn hash(k: &[u64; 2], key: Key) -> u64 {
    let mut b = [0u8; 40];
    let mut n = 1;
    let mut put = |s: &[u8]| { b[n..n + s.len()].copy_from_slice(s); n += s.len(); };
    let tag = match key {
        Key::Conn(l, lp, r, rp) => {
            put(l.octets()); put(&lp.to_be_bytes()); put(r.octets()); put(&rp.to_be_bytes());
            0x10 | l.is_v6() as u8 | (r.is_v6() as u8) << 1
        }
        Key::Listen(port, v6) => { put(&port.to_be_bytes()); 0x20 | v6 as u8 }
    };
    b[0] = tag;
    siphash24(k, &b[..n])
}

fn le(s: &[u8]) -> u64 {
    let mut w = [0u8; 8];
    w[..s.len()].copy_from_slice(s);
    u64::from_le_bytes(w)
}

fn sipround(v: &mut [u64; 4]) {
    v[0] = v[0].wrapping_add(v[1]); v[1] = v[1].rotate_left(13) ^ v[0]; v[0] = v[0].rotate_left(32);
    v[2] = v[2].wrapping_add(v[3]); v[3] = v[3].rotate_left(16) ^ v[2];
    v[0] = v[0].wrapping_add(v[3]); v[3] = v[3].rotate_left(21) ^ v[0];
    v[2] = v[2].wrapping_add(v[1]); v[1] = v[1].rotate_left(17) ^ v[2]; v[2] = v[2].rotate_left(32);
}

pub(crate) fn siphash24(k: &[u64; 2], m: &[u8]) -> u64 {
    let mut v = [k[0] ^ 0x736f_6d65_7073_6575, k[1] ^ 0x646f_7261_6e64_6f6d,
                 k[0] ^ 0x6c79_6765_6e65_7261, k[1] ^ 0x7465_6462_7974_6573];
    let tail = m.len() & !7;
    let mut absorb = |w: u64| { v[3] ^= w; sipround(&mut v); sipround(&mut v); v[0] ^= w; };
    for c in m[..tail].chunks_exact(8) { absorb(le(c)); }
    absorb(le(&m[tail..]) | (m.len() as u64) << 56);
    v[2] ^= 0xff;
    for _ in 0..4 { sipround(&mut v); }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

/// `L` entries in `L / BUCKET` buckets. All zero is empty.
pub struct Index<const L: usize> {
    e: [u32; L],
}

impl<const L: usize> Index<L> {
    const BUCKETS: usize = {
        assert!(L.is_power_of_two() && L >= BUCKET);
        L / BUCKET
    };

    /// First entry of each of `h`'s two buckets.
    pub(crate) fn buckets(h: u64) -> [usize; 2] {
        [(h as usize & (Self::BUCKETS - 1)) * BUCKET, ((h >> 24) as usize & (Self::BUCKETS - 1)) * BUCKET]
    }

    fn fingerprint(h: u64) -> u32 { ((h >> 49) as u32) << SLOT_BITS }

    /// The slot of an entry with `h`'s fingerprint that `is` accepts.
    pub(crate) fn find(&self, h: u64, mut is: impl FnMut(usize) -> bool) -> Option<usize> {
        let fp = Self::fingerprint(h);
        let [a, b] = Self::buckets(h);
        core::iter::once(a).chain((b != a).then_some(b))
            .flat_map(|b| self.e[b..b + BUCKET].iter())
            .take(PROBE_MAX)
            .filter(|&&e| e != 0 && e & !SLOT_MASK == fp)
            .map(|&e| (e & SLOT_MASK) as usize - 1)
            .find(|&s| is(s))
    }

    /// Put `slot` in the emptier of `h`'s buckets; the entry's position. None when both are full: refuse the connection.
    pub(crate) fn insert(&mut self, h: u64, slot: usize) -> Option<usize> {
        let [a, b] = Self::buckets(h);
        let used = |s: usize| self.e[s..s + BUCKET].iter().filter(|&&e| e != 0).count();
        let start = if used(b) < used(a) { b } else { a };
        let pos = (start..start + BUCKET).find(|&p| self.e[p] == 0)?;
        self.e[pos] = Self::fingerprint(h) | (slot as u32 + 1);
        Some(pos)
    }

    /// Free the entry at `pos` if it still names `slot`.
    pub(crate) fn remove(&mut self, pos: usize, slot: usize) {
        if cfg!(feature = "tcp-index-stale-canary") { return; }
        if self.e.get(pos).is_some_and(|&e| e & SLOT_MASK == slot as u32 + 1) {
            self.e[pos] = 0;
        }
    }

    /// Every taken entry as (position, slot).
    #[cfg(test)]
    pub(crate) fn entries(&self) -> impl Iterator<Item = (usize, usize)> + '_ {
        self.e.iter().enumerate().filter(|(_, &e)| e != 0).map(|(p, &e)| (p, (e & SLOT_MASK) as usize - 1))
    }

    #[cfg(test)]
    pub(crate) const fn new() -> Self { Index { e: [0; L] } }
}

/// Slots `find_conn` and `find_listener` examined since boot.
pub(super) static LOOKUP_SLOT_TOUCHES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

fn touch() { LOOKUP_SLOT_TOUCHES.fetch_add(1, core::sync::atomic::Ordering::Relaxed); }

pub(super) static IX_KEYED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// A fresh key for the index hash, once the pool is seeded.
pub(super) fn draw_index_key() -> Option<[u64; 2]> {
    if !crate::net_random_installed() { return None; }
    let mut b = [0u8; 16];
    let seeded = crate::net_random_fill(&mut b);
    if !seeded && !cfg!(feature = "tcp-index-unseeded-canary") {
        secure_zero(&mut b);
        return None;
    }
    let k = [le64(&b[..8]), le64(&b[8..])];
    secure_zero(&mut b);
    Some(k)
}

fn le64(s: &[u8]) -> u64 { u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]) }

/// The key slot `c` is found under.
fn key_of(c: &TcpConn) -> Key<'_> {
    if c.state == TcpState::Listen { Key::Listen(c.local_port, c.local_ip.is_v6()) }
    else { Key::Conn(&c.local_ip, c.local_port, &c.remote_ip, c.remote_port) }
}

impl TcpLayer {
    /// The open connection on this 4-tuple: two index buckets, whatever the table size.
    pub(super) fn find_conn(&self, local_ip: &IpAddr, local_port: u16, remote_ip: &IpAddr, remote_port: u16) -> Option<usize> {
        let h = hash(self.ix_key.as_ref()?, Key::Conn(local_ip, local_port, remote_ip, remote_port));
        let (c, ix) = self.conns.table()?;
        ix.find(h, |s| {
            touch();
            let c = &c[s];
            c.state != TcpState::Closed
                && &c.local_ip == local_ip && c.local_port == local_port
                && &c.remote_ip == remote_ip && c.remote_port == remote_port
        })
    }

    /// Listener on `port` for this family. An IPv6 socket is IPv6-only.
    pub(super) fn find_listener(&self, port: u16, v6: bool) -> Option<usize> {
        let h = hash(self.ix_key.as_ref()?, Key::Listen(port, v6));
        let (c, ix) = self.conns.table()?;
        ix.find(h, |s| {
            touch();
            let c = &c[s];
            c.state == TcpState::Listen && c.local_port == port && c.local_ip.is_v6() == v6
        })
    }

    /// Enter slot `idx`, just opened, in the index under its present key, dropping any older entry of the slot.
    /// When its two buckets are full or no key is drawn yet, close the slot instead: false, and the caller refuses.
    pub(super) fn index(&mut self, idx: usize) -> bool {
        let Some(k) = self.ix_key else { self.conns[idx].state = TcpState::Closed; return false };
        let Some((c, ix)) = self.conns.table_mut() else { return false };
        if c[idx].ix != 0 {
            ix.remove(c[idx].ix as usize - 1, idx);
            c[idx].ix = 0;
        }
        let h = hash(&k, key_of(&c[idx]));
        match ix.insert(h, idx) {
            Some(pos) => { c[idx].ix = pos as u32 + 1; true }
            None => { c[idx].state = TcpState::Closed; false }
        }
    }
}

/// The index seen from host tests: its answers beside a linear search, and its invariant.
#[cfg(test)]
pub(crate) mod probe {
    use super::super::{IpAddr, TcpState, TCP};
    use super::{draw_index_key, hash, key_of, IX_KEYED, SLOT_MASK};
    use core::sync::atomic::Ordering;

    /// (index, linear search) for a connection.
    pub(crate) fn conn(l: IpAddr, lp: u16, r: IpAddr, rp: u16) -> (Option<usize>, Option<usize>) {
        let t = TCP.lock();
        let lin = t.conns.iter().position(|c| c.state != TcpState::Closed
            && c.local_ip == l && c.local_port == lp && c.remote_ip == r && c.remote_port == rp);
        (t.find_conn(&l, lp, &r, rp), lin)
    }

    /// Slots outside `Closed` on a 4-tuple. With two, `find_conn` would answer for either.
    pub(crate) fn holders(l: IpAddr, lp: u16, r: IpAddr, rp: u16) -> usize {
        let t = TCP.lock();
        t.conns.iter().filter(|c| c.state != TcpState::Closed
            && c.local_ip == l && c.local_port == lp && c.remote_ip == r && c.remote_port == rp).count()
    }

    /// (index, linear search) for a listener.
    pub(crate) fn listener(port: u16, v6: bool) -> (Option<usize>, Option<usize>) {
        let t = TCP.lock();
        let lin = t.conns.iter().position(|c| c.state == TcpState::Listen
            && c.local_port == port && c.local_ip.is_v6() == v6);
        (t.find_listener(port, v6), lin)
    }

    pub(crate) fn key() -> Option<[u64; 2]> { TCP.lock().ix_key }

    pub(crate) fn draw() -> Option<[u64; 2]> { draw_index_key() }

    pub(crate) fn keyed() -> bool { IX_KEYED.load(Ordering::Acquire) }

    /// Simulate a fresh boot or restore the fixture's key with every slot closed.
    pub(crate) fn replace_key(key: Option<[u64; 2]>) -> Option<[u64; 2]> {
        let mut t = TCP.0.lock();
        let (c, ix) = t.conns.table_mut().expect("the table");
        assert!(c.iter().all(|c| c.state == TcpState::Closed));
        ix.e.fill(0);
        for c in c { c.ix = 0; }
        IX_KEYED.store(key.is_some(), Ordering::Release);
        core::mem::replace(&mut t.ix_key, key)
    }

    /// Fill every entry with the IPv4 listener on `port`'s, as a flood under a known key would. The old entries, for [`unjam`].
    pub(crate) fn jam(port: u16) -> Vec<u32> {
        let mut t = TCP.lock();
        let l = t.find_listener(port, false).expect("a listener on the port");
        let (c, ix) = t.conns.table_mut().expect("the table");
        let saved = ix.e.to_vec();
        let v = ix.e[c[l].ix as usize - 1];
        ix.e.fill(v);
        saved
    }

    /// Put back what [`jam`] took, less the entries whose slot no longer points at them.
    pub(crate) fn unjam(saved: &[u32]) {
        let mut t = TCP.lock();
        let (c, ix) = t.conns.table_mut().expect("the table");
        for (pos, &e) in saved.iter().enumerate() {
            let owned = e != 0 && c[(e & SLOT_MASK) as usize - 1].ix as usize == pos + 1;
            ix.e[pos] = if owned { e } else { 0 };
        }
    }

    /// Each entry is the one entry of the slot it names, and each open slot is found under its key.
    pub(crate) fn check() -> Result<(), String> {
        let t = TCP.lock();
        let (Some((c, ix)), Some(k)) = (t.conns.table(), t.ix_key) else { return Ok(()) };
        for (pos, slot) in ix.entries() {
            if c[slot].ix as usize != pos + 1 {
                return Err(format!("entry {pos} names slot {slot}, whose entry is {}", c[slot].ix));
            }
        }
        for (i, c) in c.iter().enumerate() {
            if c.state != TcpState::Closed && ix.find(hash(&k, key_of(c)), |s| s == i).is_none() {
                return Err(format!("open slot {i} is not under its key"));
            }
        }
        Ok(())
    }
}
