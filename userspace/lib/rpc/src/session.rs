// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::chan::Channel;
use crate::cookie::COOKIE_BYTES;
use crate::policy::Name;
use crate::wire::{cav, Caveat, Token, CAVEATS_MAX, HELLO_MAX, SIG_BYTES};
use crate::{NodeId, PAID_KEPT, DEDUPE_CAP, IFACES_MAX, MINTED_CAP, QUOTAS_MAX, REPLY_KEEP, WARRANTS_MAX};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Free,
    Dialing,
    Up,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Seen<'a> {
    Fresh,
    Cached(&'a [u8]),
    Unknown,
}

#[derive(Clone, Copy)]
struct Entry {
    used: bool,
    seq: u64,
    kept: bool,
    len: u16,
    body: [u8; REPLY_KEEP],
}

pub struct Dedupe {
    entries: [Entry; DEDUPE_CAP],
    window: usize,
    floor: u64,
    next: usize,
}

impl Dedupe {
    /// A window of 0 cannot be used until [`Dedupe::reset`], so a free session stays all zeros.
    pub const fn new(window: usize) -> Dedupe {
        Dedupe {
            entries: [Entry { used: false, seq: 0, kept: false, len: 0, body: [0; REPLY_KEEP] }; DEDUPE_CAP],
            window,
            floor: 0,
            next: 0,
        }
    }

    pub fn reset(&mut self, window: usize) {
        for e in self.entries.iter_mut() {
            e.used = false;
        }
        self.window = window.clamp(1, DEDUPE_CAP);
        self.floor = 0;
        self.next = 0;
    }

    pub fn lookup(&self, seq: u64) -> Seen<'_> {
        if let Some(e) = self.entries[..self.window].iter().find(|e| e.used && e.seq == seq) {
            return if e.kept { Seen::Cached(&e.body[..e.len as usize]) } else { Seen::Unknown };
        }
        if seq <= self.floor { Seen::Unknown } else { Seen::Fresh }
    }

    pub fn record(&mut self, seq: u64, body: Option<&[u8]>) {
        let slot = match self.entries[..self.window].iter().position(|e| !e.used) {
            Some(i) => i,
            None => {
                let i = self.next;
                self.next = (self.next + 1) % self.window;
                self.floor = self.floor.max(self.entries[i].seq);
                i
            }
        };
        let e = &mut self.entries[slot];
        e.used = true;
        e.seq = seq;
        match body {
            Some(b) if b.len() <= REPLY_KEEP => {
                e.kept = true;
                e.len = b.len() as u16;
                e.body[..b.len()].copy_from_slice(b);
            }
            _ => {
                e.kept = false;
                e.len = 0;
            }
        }
    }
}

#[derive(Clone, Copy)]
pub struct Warrant {
    pub live: bool,
    pub iface: u32,
    pub caveats: [Caveat; CAVEATS_MAX],
    pub n_caveats: u8,
    pub handle: azos_abi::cap::HandleWord,
    pub expiry_ns: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Budget {
    pub lineage: [u8; SIG_BYTES],
    pub uses: u64,
}

/// The count belongs to the lineage, not to one warrant or one token. Narrower copies
/// share it. A spent entry stays, and keeps refusing, until the session ends.
#[derive(Clone, Copy)]
pub struct Quota {
    pub live: bool,
    pub lineage: [u8; SIG_BYTES],
    pub left: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Remint {
    pub iface: u32,
    pub expiry_ns: u64,
    pub budgets: [Budget; CAVEATS_MAX],
    pub n_budgets: u8,
    pub caveats: [Caveat; CAVEATS_MAX],
    pub n_caveats: u8,
}

impl Remint {
    pub fn caveat_list(&self) -> &[Caveat] {
        &self.caveats[..self.n_caveats as usize]
    }

    pub fn budget_list(&self) -> &[Budget] {
        &self.budgets[..self.n_budgets as usize]
    }

    pub fn usable(&self) -> bool {
        self.caveat_list().iter().all(|c| c.kind != cav::OP_MASK && c.kind != cav::DECLASSIFY)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    NotUp,
    NoKey,
    WrongIssuer,
    NotGranted,
    BadChain,
    WrongNode,
    Lapsed,
    Spent,
    NoOps,
    Declassify,
    ReservedKind,
    TooManyLocalCaveats,
}

#[derive(Clone, Copy)]
pub struct Minted {
    pub live: bool,
    pub handle: azos_abi::cap::HandleWord,
    pub expiry_ns: u64,
}

pub struct Session {
    pub state: State,
    pub peer: NodeId,
    pub class: Name,
    pub id: u32,
    pub peer_epoch: u32,
    pub nonce: u64,
    pub next_seq: u64,
    pub heard_ns: u64,
    pub probed_ns: u64,
    pub misses: u8,
    pub hellos: u8,
    pub offered: [u32; IFACES_MAX],
    pub n_offered: u8,
    pub granted: [u32; IFACES_MAX],
    pub n_granted: u8,
    pub dedupe: Dedupe,
    pub warrants: [Warrant; WARRANTS_MAX],
    pub quotas: [Quota; QUOTAS_MAX],
    pub paid: [Paid; PAID_KEPT],
    pub paid_at: u8,
    pub minted: [Minted; MINTED_CAP],
    pub chan: Channel,
    pub eph: [u8; 32],
    pub hello: [u8; HELLO_MAX],
    pub hello_len: u8,
    pub cookie: [u8; COOKIE_BYTES],
    pub has_cookie: bool,
    pub confirmed: bool,
}

/// Handshake answered, still waiting for a frame under the new keys.
/// A Hello never touches a session that is already up. A replay stays pending.
/// Only the confirming frame replaces the old session.
pub struct Pending {
    pub used: bool,
    pub peer: NodeId,
    pub class: Name,
    pub id: u32,
    pub peer_epoch: u32,
    pub nonce: u64,
    pub born_ns: u64,
    pub offered: [u32; IFACES_MAX],
    pub n_offered: u8,
    pub granted: [u32; IFACES_MAX],
    pub n_granted: u8,
    pub chan: Channel,
    pub ack: [u8; HELLO_MAX],
    pub ack_len: u8,
}

#[derive(Clone, Copy)]
pub struct Paid {
    pub seq: u64,
    pub first_ns: u64,
    pub repeats: u8,
}

impl Paid {
    pub const NONE: Paid = Paid { seq: 0, first_ns: 0, repeats: 0 };
}

pub const SEEN_EPOCHS: usize = 4;

/// How far a peer's authenticated Hellos have reached. Outlives the pending slot.
/// Written only after a key agreement with the pinned key.
#[derive(Clone, Copy)]
pub struct HelloFloor {
    pub used: bool,
    pub peer: NodeId,
    pub have: bool,
    pub top: (u32, u64),
    pub seen: [(u32, u64); SEEN_EPOCHS],
    pub seen_at: u8,
    pub dh_ns: u64,
}

impl HelloFloor {
    pub const NONE: HelloFloor =
        HelloFloor { used: false, peer: 0, have: false, top: (0, 0), seen: [(0, 0); SEEN_EPOCHS], seen_at: 0, dh_ns: 0 };

    /// Boot counts ([`crate::by_order`]) compare as a pair. Anything else is compared
    /// only with the highest nonce of that same epoch.
    pub fn covers(&self, epoch: u32, nonce: u64) -> bool {
        if !self.have {
            return false;
        }
        if crate::by_order(self.top.0, epoch) {
            (epoch, nonce) <= self.top
        } else if cfg!(feature = "rpc-hello-seen-canary") {
            self.top.0 == epoch && nonce <= self.top.1
        } else {
            self.seen.iter().any(|&(e, n)| e == epoch && e != 0 && nonce <= n)
        }
    }

    pub fn note(&mut self, epoch: u32, nonce: u64) {
        if !self.have || (epoch, nonce) > self.top {
            self.top = (epoch, nonce);
        }
        self.have = true;
        match self.seen.iter_mut().find(|(e, _)| *e == epoch) {
            Some(slot) => slot.1 = slot.1.max(nonce),
            None => {
                self.seen[self.seen_at as usize % SEEN_EPOCHS] = (epoch, nonce);
                self.seen_at = self.seen_at.wrapping_add(1);
            }
        }
    }
}

impl Pending {
    pub const fn free() -> Pending {
        Pending {
            used: false,
            peer: 0,
            class: Name::EMPTY,
            id: 0,
            peer_epoch: 0,
            nonce: 0,
            born_ns: 0,
            offered: [0; IFACES_MAX],
            n_offered: 0,
            granted: [0; IFACES_MAX],
            n_granted: 0,
            chan: Channel::idle(),
            ack: [0; HELLO_MAX],
            ack_len: 0,
        }
    }
}

impl Session {
    pub const fn free() -> Session {
        Session {
            state: State::Free,
            peer: 0,
            class: Name::EMPTY,
            id: 0,
            peer_epoch: 0,
            nonce: 0,
            next_seq: 0,
            heard_ns: 0,
            probed_ns: 0,
            misses: 0,
            hellos: 0,
            offered: [0; IFACES_MAX],
            n_offered: 0,
            granted: [0; IFACES_MAX],
            n_granted: 0,
            dedupe: Dedupe::new(0),
            warrants: [Warrant { live: false, iface: 0, caveats: [Caveat::new(0, 0); CAVEATS_MAX], n_caveats: 0, handle: 0, expiry_ns: 0 }; WARRANTS_MAX],
            quotas: [Quota { live: false, lineage: [0; SIG_BYTES], left: 0 }; QUOTAS_MAX],
            paid: [Paid::NONE; PAID_KEPT],
            paid_at: 0,
            minted: [Minted { live: false, handle: 0, expiry_ns: 0 }; MINTED_CAP],
            chan: Channel::idle(),
            eph: [0; 32],
            hello: [0; HELLO_MAX],
            hello_len: 0,
            cookie: [0; COOKIE_BYTES],
            has_cookie: false,
            confirmed: false,
        }
    }

    pub fn clear(&mut self) {
        self.state = State::Free;
        self.chan.clear();
        crate::chan::wipe(&mut self.eph);
    }

    pub fn reset_quotas(&mut self) {
        self.quotas.iter_mut().for_each(|q| q.live = false);
        self.paid = [Paid::NONE; PAID_KEPT];
    }

    pub fn rerun_unpaid(&mut self, seq: u64, now: u64, window_ns: u64, max_repeats: u8) -> bool {
        if seq == 0 {
            return false;
        }
        let Some(p) = self.paid.iter_mut().find(|p| p.seq == seq) else { return false };
        if now.saturating_sub(p.first_ns) > window_ns || p.repeats >= max_repeats {
            return false;
        }
        p.repeats += 1;
        true
    }

    pub fn note_paid(&mut self, seq: u64, now: u64) {
        let at = match self.paid.iter().position(|p| p.seq == seq) {
            Some(k) => k,
            None => {
                self.paid_at = self.paid_at.wrapping_add(1);
                self.paid_at as usize % PAID_KEPT
            }
        };
        self.paid[at] = Paid { seq, first_ns: now, repeats: 0 };
    }

    /// Take one use from each of `budgets`, or take none.
    /// A call that cannot be counted is refused. It is never given away with no limit.
    /// A spent row stays. Dropping it would start that lineage over.
    pub fn spend(&mut self, budgets: &[Budget]) -> bool {
        let mut fresh = 0;
        for b in budgets {
            match self.quotas.iter().find(|q| q.live && q.lineage == b.lineage) {
                Some(q) if q.left == 0 => return false,
                Some(_) => {}
                None => fresh += 1,
            }
        }
        if self.quotas.iter().filter(|q| !q.live).count() < fresh {
            return false;
        }
        for b in budgets {
            let k = match self.quotas.iter().position(|q| q.live && q.lineage == b.lineage) {
                Some(k) => k,
                None => {
                    let k = self.quotas.iter().position(|q| !q.live).unwrap_or(0);
                    self.quotas[k] = Quota { live: true, lineage: b.lineage, left: b.uses };
                    k
                }
            };
            self.quotas[k].left -= 1;
        }
        true
    }

    pub fn offers(&self, id: u32) -> bool {
        self.offered[..self.n_offered as usize].contains(&id)
    }

    pub fn grants(&self, id: u32) -> bool {
        self.granted[..self.n_granted as usize].contains(&id)
    }

    pub fn issue(&self, local: NodeId, iface: u32) -> Option<Token> {
        if self.state != State::Up || !self.offers(iface) {
            return None;
        }
        Some(Token::mint(self.chan.mac_key()?, self.id, local, iface))
    }

    pub fn remint(&self, tok: &Token, local: NodeId, now_ns: u64, ttl_ns: u64) -> Result<Remint, Refusal> {
        if self.state != State::Up {
            return Err(Refusal::NotUp);
        }
        let key = self.chan.mac_key().ok_or(Refusal::NoKey)?;
        if tok.issuer != self.peer {
            return Err(Refusal::WrongIssuer);
        }
        if !self.grants(tok.iface) {
            return Err(Refusal::NotGranted);
        }
        if !tok.verify(key, self.id) {
            return Err(Refusal::BadChain);
        }
        let mut left = if ttl_ns == 0 { u64::MAX } else { ttl_ns };
        let sigs = tok.prefix_sigs(key, self.id);
        let mut budgets = [Budget { lineage: [0; SIG_BYTES], uses: 0 }; CAVEATS_MAX];
        let mut nb = 0;
        let mut mask = u64::MAX;
        let mut kept = [Caveat::new(0, 0); CAVEATS_MAX];
        let mut m = 0;
        for (i, c) in tok.caveats().iter().enumerate() {
            match c.kind {
                cav::EXPIRY if c.arg == 0 => return Err(Refusal::Lapsed),
                cav::EXPIRY => left = left.min(c.arg),
                cav::QUOTA if c.arg == 0 => return Err(Refusal::Spent),
                cav::QUOTA => {
                    budgets[nb] = Budget { lineage: sigs[i], uses: c.arg };
                    nb += 1;
                }
                cav::NODE if c.arg != local as u64 => return Err(Refusal::WrongNode),
                cav::NODE => {}
                cav::OP_MASK => mask &= c.arg,
                // Declassification is a local user's warrant. A peer carrying one could wash a label.
                cav::DECLASSIFY => return Err(Refusal::Declassify),
                cav::RECEIPT | cav::CONFIRM => {
                    kept[m] = *c;
                    m += 1;
                }
                _ => return Err(Refusal::ReservedKind),
            }
        }
        if mask == 0 {
            return Err(Refusal::NoOps);
        }
        if m + usize::from(mask != u64::MAX) > azos_abi::cap::caveat::CAVEATS_PER_DERIVE_MAX {
            return Err(Refusal::TooManyLocalCaveats);
        }
        // The narrowing mask used up one of the token's caveats, so the ones kept plus this mask still fit.
        let mut r = Remint { iface: tok.iface, expiry_ns: 0, budgets, n_budgets: nb as u8, caveats: kept, n_caveats: m as u8 };
        if mask != u64::MAX {
            r.caveats.copy_within(0..m, 1);
            r.caveats[0] = Caveat::new(cav::OP_MASK, mask);
            r.n_caveats += 1;
        }
        r.expiry_ns = if left == u64::MAX { 0 } else { now_ns.saturating_add(left) };
        Ok(r)
    }
}
