// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One peer session: state, the dedupe window, minted warrants and re-minted objects.
//! Breaking it closes [`Session::warrants`] and [`Session::minted`].

use crate::chan::Channel;
use crate::cookie::COOKIE_BYTES;
use crate::policy::Name;
use crate::wire::{cav, Caveat, Token, CAVEATS_MAX, HELLO_MAX, SIG_BYTES};
use crate::{NodeId, PAID_KEPT, DEDUPE_CAP, IFACES_MAX, MINTED_CAP, QUOTAS_MAX, REPLY_KEEP, WARRANTS_MAX};

/// Where a session is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    /// The slot is free.
    Free,
    /// This node dialed (it has the lower node id) and waits for the answer.
    Dialing,
    /// Both sides proved who they are; calls may cross.
    Up,
}

/// What [`Dedupe::lookup`] knows of a call number.
#[derive(Debug, PartialEq, Eq)]
pub enum Seen<'a> {
    /// Never run here: run it.
    Fresh,
    /// Run, and its answer is kept: send it again, run nothing.
    Cached(&'a [u8]),
    /// Run, but the answer is gone (too large to keep, or pushed out of the
    /// window): the outcome is unknown.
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

/// Calls already run for a peer, and the answers kept. Above the window is fresh;
/// inside it is answered from the window; at or below the floor the outcome is unknown.
/// Size is Kconfig `RPC_DEDUPE_WINDOW`, at most [`DEDUPE_CAP`].
pub struct Dedupe {
    entries: [Entry; DEDUPE_CAP],
    window: usize,
    /// Every call number at or below this has left the window.
    floor: u64,
    next: usize,
}

impl Dedupe {
    /// A window of `window` entries. 0 is unusable until [`Dedupe::reset`], so a free session is all zeros.
    pub const fn new(window: usize) -> Dedupe {
        Dedupe {
            entries: [Entry { used: false, seq: 0, kept: false, len: 0, body: [0; REPLY_KEEP] }; DEDUPE_CAP],
            window,
            floor: 0,
            next: 0,
        }
    }

    /// Forget everything and resize.
    pub fn reset(&mut self, window: usize) {
        for e in self.entries.iter_mut() {
            e.used = false;
        }
        self.window = window.clamp(1, DEDUPE_CAP);
        self.floor = 0;
        self.next = 0;
    }

    /// What is known of call `seq`.
    pub fn lookup(&self, seq: u64) -> Seen<'_> {
        if let Some(e) = self.entries[..self.window].iter().find(|e| e.used && e.seq == seq) {
            return if e.kept { Seen::Cached(&e.body[..e.len as usize]) } else { Seen::Unknown };
        }
        if seq <= self.floor { Seen::Unknown } else { Seen::Fresh }
    }

    /// Call `seq` ran. `None` when the answer is too large to keep, so a duplicate finds the outcome unknown.
    /// A full window drops the oldest entry and raises the floor.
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

/// A warrant minted for the peer: a child of this node's endpoint capability, attenuated, badged with the session, lapsing at `expiry_ns`.
#[derive(Clone, Copy)]
pub struct Warrant {
    /// Whether the slot holds one.
    pub live: bool,
    /// The interface id it is for.
    pub iface: u32,
    /// Caveats it was derived with (the token's, without `QUOTA`s), `n_caveats` of them.
    /// Cached with `iface`. Another set, or a sooner lapse, does not use it.
    pub caveats: [Caveat; CAVEATS_MAX],
    pub n_caveats: u8,
    /// The handle in this task's table.
    pub handle: u32,
    /// Absolute ns on this node's clock it lapses at.
    pub expiry_ns: u64,
}

/// One `QUOTA` caveat of a verified token: uses allowed, and the lineage they count in.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Budget {
    /// Signature once this caveat was added. Shared by every narrower copy ([`Token::prefix_sigs`]).
    pub lineage: [u8; SIG_BYTES],
    /// The uses the caveat allows.
    pub uses: u64,
}

/// What a lineage has left of its [`Budget`]. The count belongs to the lineage, not to a warrant or a token:
/// every narrower copy shares it, and a spent entry stays (and keeps refusing) until the session ends.
#[derive(Clone, Copy)]
pub struct Quota {
    /// Whether the slot holds one.
    pub live: bool,
    pub lineage: [u8; SIG_BYTES],
    /// Uses left.
    pub left: u64,
}

/// What a verified token makes of the local warrant: the peer's caveats, narrowed, never wider than the token.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Remint {
    /// The interface id.
    pub iface: u32,
    /// Absolute ns on this clock the warrant lapses at. 0 never, and only when neither the TTL nor the token bounds it.
    pub expiry_ns: u64,
    /// The token's `QUOTA` caveats, in order, up to `n_budgets`. A use takes one from each ([`Session::spend`]).
    pub budgets: [Budget; CAVEATS_MAX],
    pub n_budgets: u8,
    /// Caveats for the derived capability, up to `n_caveats`: `OP_MASK` first when the token narrows the ops.
    /// `EXPIRY`, `QUOTA` and `NODE` are not here: they are `expiry_ns`, `budgets`, and a check.
    pub caveats: [Caveat; CAVEATS_MAX],
    pub n_caveats: u8,
}

impl Remint {
    /// The caveats to derive with.
    pub fn caveat_list(&self) -> &[Caveat] {
        &self.caveats[..self.n_caveats as usize]
    }

    /// The token's quotas.
    pub fn budget_list(&self) -> &[Budget] {
        &self.budgets[..self.n_budgets as usize]
    }

    /// Whether a call can pass the kernel's resolve. The call names no op, so an `OP_MASK` is never
    /// discharged and `DECLASSIFY` has no evaluator: either refuses the call before a useless derive.
    pub fn usable(&self) -> bool {
        self.caveat_list().iter().all(|c| c.kind != cav::OP_MASK && c.kind != cav::DECLASSIFY)
    }
}

/// Why a token does not become a warrant. Each refuses the call; none breaks the session.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    /// The session is not up.
    NotUp,
    /// The channel holds no keys.
    NoKey,
    /// The token was not started by the peer of this session.
    WrongIssuer,
    /// This node does not serve the interface to the peer.
    NotGranted,
    /// The chain does not hold (caveat edited, removed or reordered, another session, or a forgery).
    BadChain,
    /// A `NODE` caveat names another node.
    WrongNode,
    /// The token's `EXPIRY` has run out.
    Lapsed,
    /// The token's `QUOTA` is spent.
    Spent,
    /// The `OP_MASK` caveats leave no op.
    NoOps,
    /// The token carries `DECLASSIFY`, which only a local user session issues.
    Declassify,
}

/// An object re-minted from the peer's pages: the handle this node holds, parent of the lent copy, and when that copy lapses.
#[derive(Clone, Copy)]
pub struct Minted {
    /// Whether the slot holds one.
    pub live: bool,
    /// The handle in this task's table.
    pub handle: u32,
    /// Absolute ns on this node's clock it lapses at.
    pub expiry_ns: u64,
}

/// A session.
pub struct Session {
    pub state: State,
    pub peer: NodeId,
    /// The peer's class.
    pub class: Name,
    /// The session id (assigned by the node with the higher id, the answerer).
    pub id: u32,
    /// The peer's boot epoch when the session was made.
    pub peer_epoch: u32,
    /// Nonce of the Hello that made it, so a repeat is answered with the same session.
    pub nonce: u64,
    /// Calls this node sends are numbered from here.
    pub next_seq: u64,
    /// The last time any frame of the peer arrived (ns, this node's clock).
    pub heard_ns: u64,
    /// When this node last sent something that wants an answer (a Hello or a Ping).
    pub probed_ns: u64,
    /// Probes or calls that went unanswered in a row.
    pub misses: u8,
    /// HELLOs sent for this dial.
    pub hellos: u8,
    /// The interface ids the peer serves this node.
    pub offered: [u32; IFACES_MAX],
    pub n_offered: u8,
    /// The interface ids this node serves the peer.
    pub granted: [u32; IFACES_MAX],
    pub n_granted: u8,
    /// Non-idempotent calls from the peer that this node has already run.
    pub dedupe: Dedupe,
    pub warrants: [Warrant; WARRANTS_MAX],
    /// The budgets the peer's tokens have spent from, by lineage.
    pub quotas: [Quota; QUOTAS_MAX],
    /// Recent calls whose budgets were spent, so a resend runs again without another use.
    pub paid: [Paid; PAID_KEPT],
    pub paid_at: u8,
    pub minted: [Minted; MINTED_CAP],
    /// Session keys. Every frame after the handshake is sealed with them.
    pub chan: Channel,
    /// While dialing: the Hello's ephemeral key. The handshake is pure, so this and the Hello rebuild it.
    pub eph: [u8; 32],
    /// While dialing: the Hello as sent, for the resends.
    pub hello: [u8; HELLO_MAX],
    pub hello_len: u8,
    /// While dialing: the answerer's cookie, which mac2 is made with.
    pub cookie: [u8; COOKIE_BYTES],
    pub has_cookie: bool,
    /// A sealed frame of the peer has opened under these keys. Until the dialer's Ping comes back it is resent every `rto`.
    pub confirmed: bool,
}

/// A handshake answered, not yet confirmed by a frame under the new keys.
/// A Hello never disturbs a session that is up: a replay stays pending, and only
/// the confirming frame replaces the old session.
pub struct Pending {
    pub used: bool,
    pub peer: NodeId,
    pub class: Name,
    pub id: u32,
    pub peer_epoch: u32,
    /// The Hello's nonce (the header's `seq`).
    pub nonce: u64,
    pub born_ns: u64,
    pub offered: [u32; IFACES_MAX],
    pub n_offered: u8,
    pub granted: [u32; IFACES_MAX],
    pub n_granted: u8,
    pub chan: Channel,
    /// The answer as sent, for a Hello that is resent.
    pub ack: [u8; HELLO_MAX],
    pub ack_len: u8,
}

/// A call whose budgets were spent: when, and how many unpaid repeats followed.
#[derive(Clone, Copy)]
pub struct Paid {
    pub seq: u64,
    pub first_ns: u64,
    pub repeats: u8,
}

impl Paid {
    pub const NONE: Paid = Paid { seq: 0, first_ns: 0, repeats: 0 };
}

/// Boot epochs of one peer a floor remembers.
pub const SEEN_EPOCHS: usize = 4;

/// How far a peer's authenticated Hellos have reached. Outlives the pending slot, and is written only after a key agreement with the pinned key.
#[derive(Clone, Copy)]
pub struct HelloFloor {
    pub used: bool,
    pub peer: NodeId,
    /// The highest `(epoch, nonce)` answered (valid when `have`).
    pub have: bool,
    pub top: (u32, u64),
    /// Highest nonce answered in each of the last few unordered epochs. At or below that, in that epoch, is a replay.
    pub seen: [(u32, u64); SEEN_EPOCHS],
    pub seen_at: u8,
    /// When the last successful key agreement for `peer` began (0: none).
    pub dh_ns: u64,
}

impl HelloFloor {
    pub const NONE: HelloFloor =
        HelloFloor { used: false, peer: 0, have: false, top: (0, 0), seen: [(0, 0); SEEN_EPOCHS], seen_at: 0, dh_ns: 0 };

    /// Whether `(epoch, nonce)` is one this floor has answered or passed.
    /// Boot counts ([`crate::by_order`]) compare as a pair; anything else only against the highest nonce of that same epoch.
    /// An ordered epoch sorts above every unordered one, so `top` is a boot count once one was answered.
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

    /// Note that a Hello of `(epoch, nonce)` was answered.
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
    /// An unused slot.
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
    /// A free slot.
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

    /// Free the slot and forget its keys.
    pub fn clear(&mut self) {
        self.state = State::Free;
        self.chan.clear();
        crate::chan::wipe(&mut self.eph);
    }

    /// Forget what the peer's tokens spent. A new session has new keys, so no earlier token verifies.
    pub fn reset_quotas(&mut self) {
        self.quotas.iter_mut().for_each(|q| q.live = false);
        self.paid = [Paid::NONE; PAID_KEPT];
    }

    /// May call `seq`, already paid for, run again unpaid? Only a resend within `window_ns` of the first try, at most `max_repeats` times. Call numbers start at 1.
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

    /// Note that the budgets of call `seq` were spent at `now`.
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

    /// Take one use from each of `budgets`, all or none. False when one is spent or a new lineage will not fit.
    /// An uncounted budget is refused, not served free, and a spent one is never evicted: either would hand out a fresh count.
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

    /// Does the peer serve interface `id` to this node?
    pub fn offers(&self, id: u32) -> bool {
        self.offered[..self.n_offered as usize].contains(&id)
    }

    /// Does this node serve interface `id` to the peer?
    pub fn grants(&self, id: u32) -> bool {
        self.granted[..self.n_granted as usize].contains(&id)
    }

    /// A token for `iface`, started by `local`, with no caveat yet. `None` when the session is down, has no keys, or the peer does not serve `iface`.
    pub fn issue(&self, local: NodeId, iface: u32) -> Option<Token> {
        if self.state != State::Up || !self.offers(iface) {
            return None;
        }
        Some(Token::mint(self.chan.mac_key()?, self.id, local, iface))
    }

    /// The warrant to mint for a token that arrived on this session, or why not.
    /// The chain is verified under this session's key. The warrant lapses at the earlier of the token's
    /// `EXPIRY` and `ttl_ns` (0: no TTL), carries each `QUOTA` as a [`Budget`] and the intersection of the
    /// `OP_MASK`s, and a `NODE` other than `local` refuses it. The result is never wider than the token.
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
                // A declassification is a local user's warrant. A peer carrying one could wash a label.
                cav::DECLASSIFY => return Err(Refusal::Declassify),
                // RECEIPT and CONFIRM are carried. `get_token` and `attenuate` admit no other kind.
                _ => {
                    kept[m] = *c;
                    m += 1;
                }
            }
        }
        if mask == 0 {
            return Err(Refusal::NoOps);
        }
        // A narrowing mask consumed one of the token's caveats, so the reserved ones plus the mask still fit.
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
