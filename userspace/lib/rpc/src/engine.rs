// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Both roles of a node, in one state machine.
//!
//! A call into the real service waits no longer than the caller would have waited.
//! Only `Host::call` blocks, and for at most `rto * (retries + 1)`.
//! A dead link or a dead peer comes back as an IDL status
//! (`NoConnection`, `PeerDied`, `DeadlineExpired`, `Refused`).

use azos_abi::cap::CapPerms;
use azos_abi::error::Status;
use azos_abi::ipc_msg::{CapDesc, MsgDesc, CAP_MODE_DUP, CAP_MODE_MOVE, CAP_MODE_SAME_RIGHTS, LABEL_AGENT, LABEL_REMOTE, MSG_VERSION};
use azos_idl::{header_id, header_op, Delivery, IdlError};

use azos_crypto::ct::{ct_eq, secure_zero};

use crate::chan::{self, Channel};
use crate::cookie;
use crate::journal::Journal;
use crate::policy::{self, Name, Policy, Service};
use crate::session::{HelloFloor, Minted, Pending, Remint, Seen, Session, State, Warrant};
use crate::wire::{
    cav, data_ends, frags_for, get_data, get_desc, get_header, get_token, is_hello, put_desc, put_header, put_token, Asm, Caveat,
    Header, Kind, ACK_MAC_BYTES, FRAGS_MAX, FRAG_BODY, FRAME_MAX, HEADER_BYTES, HELLO_MAX, MAC1_BYTES, MAC2_BYTES, MSG_CAP,
};
use crate::policy::PEERS_MAX;
use crate::{Config, Host, Link, NodeId, IFACES_MAX, MAX_SESSIONS, MINTED_CAP, WARRANTS_MAX};

/// Failed key agreements allowed in one `rto` window, across every peer, before a Hello needs a cookie.
/// With `RPC_COOKIE` off, a Hello past this waits for the next window.
const DH_FAIL_BUDGET: u8 = 4;

const _: () = assert!(chan::HELLO_MIN + 1 + 4 * IFACES_MAX + MAC1_BYTES + MAC2_BYTES <= HELLO_MAX, "the largest Hello and its macs fit");
const _: () = assert!(chan::ACK_OVERHEAD + 8 + 1 + 4 * IFACES_MAX + ACK_MAC_BYTES <= HELLO_MAX, "the largest HelloAck and its mac fit");

const RW: u16 = CapPerms::RW.bits() as u16;
const WRITE: u16 = CapPerms::WRITE.bits() as u16;

/// A local call still in flight, from [`Rpc::begin`] until the [`Rpc::poll`] that finishes it.
#[derive(Clone, Copy)]
pub struct Call {
    session: u32,
    peer: NodeId,
    seq: u64,
    delivery: Delivery,
    attempts: u8,
    next_ns: u64,
    /// Absolute time on this clock, in ns. 0 means no deadline.
    deadline_ns: u64,
    /// Interface that was called. Reply objects are tagged with it.
    iface: u32,
}

/// Revocation notice sent to a peer, still waiting on the ack.
#[derive(Clone, Copy)]
struct Notice {
    used: bool,
    iface: u32,
    /// Notice number. Goes out as the frame's `seq` and comes back on the ack.
    nonce: u64,
    /// First send. The bound is measured from here.
    sent_ns: u64,
    /// Last send. Resent every `rto`.
    tx_ns: u64,
    /// Handles this node closed locally when it withdrew the export.
    closed: u32,
}

const NO_NOTICE: Notice = Notice { used: false, iface: 0, nonce: 0, sent_ns: 0, tx_ns: 0, closed: 0 };

/// What [`Rpc::begin`] did with the request.
pub enum Started {
    /// Answered immediately: refused, no session, or the deadline has already passed. The local caller's reply.
    Done(MsgDesc),
    /// On the wire. Keep polling.
    Pending(Call),
}

struct Pend {
    active: bool,
    have: bool,
    session: u32,
    seq: u64,
    len: usize,
}

pub struct Rpc<H: Host, L: Link> {
    pub host: H,
    pub link: L,
    cfg: Config,
    policy: Policy,
    /// `None`, stored as all zeros, until [`Rpc::set_catalog`].
    catalog: Option<&'static [Service]>,
    sessions: [Session; MAX_SESSIONS],
    pending: [Pending; MAX_SESSIONS],
    floors: [HelloFloor; PEERS_MAX],
    /// Start of the current `rto` window, shared by every peer.
    /// `dh_fail_n` failed inside it. `dh_n` were started.
    dh_fail_ns: u64,
    dh_fail_n: u8,
    dh_n: u8,
    /// Last time this node was under load. 0 means never.
    load_ns: u64,
    /// Root secret for this boot's cookies. `pairs` holds each peer's cookie key.
    cookie_root: [u8; 32],
    cookie_root_set: bool,
    pairs: [cookie::Pair; PEERS_MAX],
    /// Hellos refused or dropped since the last log line.
    hello_unlogged: u32,
    /// When that line was written. Meaningful once `hello_logged` is set.
    hello_log_ns: u64,
    hello_logged: bool,
    journal: Journal,
    tx: [u8; FRAME_MAX],
    /// Fragment just opened.
    plain: [u8; FRAG_BODY],
    /// Request body, kept so a resend can repeat the same bytes.
    enc: [u8; MSG_CAP],
    enc_len: usize,
    /// Reply body for the call in flight.
    rep: [u8; MSG_CAP],
    rsp: [u8; MSG_CAP],
    pend: Pend,
    next_session: u32,
    /// Revocation notices still in flight, one row per session.
    /// At most one per interface. Once withdrawn, that interface is no longer granted.
    notices: [[Notice; IFACES_MAX]; MAX_SESSIONS],
    next_notice: u64,
    /// How long a notice may sit unanswered before the session breaks. 0 means `rto * (retries + 1)`.
    revoke_bound_ns: u64,
    /// Interface each live [`Session::minted`] object arrived on.
    minted_iface: [[u32; MINTED_CAP]; MAX_SESSIONS],
}

fn status_desc(e: IdlError) -> MsgDesc {
    let mut d = MsgDesc { version: MSG_VERSION, n_words: 1, ..MsgDesc::default() };
    d.words[0] = e.status();
    d
}

fn put_status(e: IdlError, out: &mut [u8]) -> usize {
    let mut at = 0;
    // A status descriptor always fits in the buffer.
    let _ = put_desc(&status_desc(e), out, &mut at);
    at
}

/// Each fragment takes a fresh counter, so a resend is a different packet.
fn send_msg<L: Link>(link: &mut L, tx: &mut [u8; FRAME_MAX], chan: &mut Channel, peer: NodeId, h: &Header, body: &[u8]) -> bool {
    let cnt = frags_for(body.len());
    debug_assert!(cnt <= FRAGS_MAX);
    let mut ok = true;
    for i in 0..cnt {
        let lo = i * FRAG_BODY;
        let hi = (lo + FRAG_BODY).min(body.len());
        let mut hh = *h;
        hh.frag_idx = i as u16;
        hh.frag_cnt = cnt as u16;
        ok &= match chan.seal(&mut hh, &body[lo..hi], tx) {
            Some(n) => link.send(peer, &tx[..n]),
            None => false,
        };
    }
    ok
}

fn put_ids(ids: &[u32], out: &mut [u8]) -> usize {
    out[0] = ids.len() as u8;
    let mut at = 1;
    for id in ids {
        out[at..at + 4].copy_from_slice(&id.to_le_bytes());
        at += 4;
    }
    at
}

fn get_ids(b: &[u8]) -> Option<([u32; IFACES_MAX], u8)> {
    let n = *b.first()? as usize;
    if n > IFACES_MAX {
        return None;
    }
    let mut ids = [0u32; IFACES_MAX];
    for (k, id) in ids.iter_mut().take(n).enumerate() {
        let w = b.get(1 + k * 4..5 + k * 4)?;
        *id = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
    }
    Some((ids, n as u8))
}

fn u32_le(b: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(..4)?.try_into().ok()?))
}

impl<H: Host, L: Link> Rpc<H, L> {
    pub const fn new(host: H, link: L, catalog: &'static [Service]) -> Self {
        let mut rpc = Self::empty(host, link);
        rpc.catalog = Some(catalog);
        rpc
    }

    /// No interfaces until [`Rpc::set_catalog`]. Before [`Rpc::configure`] and [`Rpc::set_policy`],
    /// nothing is exported and no peer is known.
    /// Every field starts at zero, so a `static` value adds nothing to the image.
    pub const fn empty(host: H, link: L) -> Self {
        Rpc {
            host,
            link,
            cfg: Config {
                node: 0,
                epoch: 0,
                warrant_ttl_ns: 0,
                dedupe_window: 0,
                retries: 0,
                rto_ns: 0,
                ping_ns: 0,
                miss_limit: 0,
                labels: false,
                mac1: false,
                cookie: false,
                cookie_rotate_ns: 0,
                cookie_load: 0,
            },
            policy: Policy::NONE,
            catalog: None,
            sessions: [Session::free(), Session::free(), Session::free(), Session::free()],
            pending: [Pending::free(), Pending::free(), Pending::free(), Pending::free()],
            floors: [HelloFloor::NONE; PEERS_MAX],
            dh_fail_ns: 0,
            dh_fail_n: 0,
            dh_n: 0,
            load_ns: 0,
            cookie_root: [0; 32],
            cookie_root_set: false,
            pairs: [cookie::Pair::NONE; PEERS_MAX],
            hello_unlogged: 0,
            hello_log_ns: 0,
            hello_logged: false,
            journal: Journal::new(),
            tx: [0; FRAME_MAX],
            plain: [0; FRAG_BODY],
            enc: [0; MSG_CAP],
            enc_len: 0,
            rep: [0; MSG_CAP],
            rsp: [0; MSG_CAP],
            pend: Pend { active: false, have: false, session: 0, seq: 0, len: 0 },
            next_session: 0,
            notices: [[NO_NOTICE; IFACES_MAX]; MAX_SESSIONS],
            next_notice: 0,
            revoke_bound_ns: 0,
            minted_iface: [[0; MINTED_CAP]; MAX_SESSIONS],
        }
    }

    /// Interfaces this node carries. Call once, before the first frame.
    pub fn set_catalog(&mut self, catalog: &'static [Service]) {
        self.catalog = Some(catalog);
    }

    fn catalog(&self) -> &'static [Service] {
        self.catalog.unwrap_or(&[])
    }

    /// Node id and timings. Call once, before the first frame.
    pub fn configure(&mut self, cfg: Config) {
        self.cfg = cfg;
    }

    /// With mac1 or the cookie on, every pinned peer's pair key is computed here, so a Hello does not pay for it.
    pub fn set_policy(&mut self, p: Policy) {
        self.policy = p;
        for p in &mut self.pairs {
            secure_zero(&mut p.key);
        }
        self.pairs = [cookie::Pair::NONE; PEERS_MAX];
        if self.cfg.cookie || self.cfg.mac1 {
            let mut peers = [(0, [0u8; 32]); PEERS_MAX];
            let mut n = 0;
            for node in self.policy.nodes() {
                if let (Some(pk), true) = (self.policy.noise_pk(node), n < PEERS_MAX) {
                    peers[n] = (node, *pk);
                    n += 1;
                }
            }
            for (node, pk) in &peers[..n] {
                let _ = self.pair(*node, pk);
            }
        }
    }

    /// How long a revocation notice may go unanswered before the session breaks (Kconfig `RPC_REVOKE_BOUND_MS`).
    /// 0 means `rto * (retries + 1)`.
    pub fn set_revoke_bound(&mut self, ns: u64) {
        self.revoke_bound_ns = ns;
    }

    fn revoke_bound(&self) -> u64 {
        match self.revoke_bound_ns {
            0 => self.cfg.rto_ns.saturating_mul(u64::from(self.cfg.retries) + 1),
            b => b,
        }
    }

    /// Provenance this node has recorded.
    pub fn journal(&self) -> &Journal {
        &self.journal
    }

    /// Session with `peer`, when that slot is in use.
    pub fn session_with(&self, peer: NodeId) -> Option<&Session> {
        self.sessions.iter().find(|s| s.state != State::Free && s.peer == peer)
    }

    fn header(&self, kind: Kind, session: u32, seq: u64) -> Header {
        Header::new(kind, session, seq, self.cfg.node, self.cfg.epoch)
    }

    fn si_by_peer(&self, peer: NodeId) -> Option<usize> {
        self.sessions.iter().position(|s| s.state != State::Free && s.peer == peer)
    }

    fn si_up(&self, peer: NodeId, id: u32) -> Option<usize> {
        self.sessions.iter().position(|s| s.state == State::Up && s.peer == peer && s.id == id)
    }

    fn si_up_by_id(&self, id: u32) -> Option<usize> {
        self.sessions.iter().position(|s| s.state == State::Up && s.id == id)
    }

    /// Interface ids exported to `class` whose endpoint this task actually holds.
    fn grants_for(&mut self, class: &Name) -> ([u32; IFACES_MAX], u8) {
        let mut ids = [0u32; IFACES_MAX];
        let mut n = 0;
        for s in self.catalog() {
            if n == IFACES_MAX {
                break;
            }
            if let Some(e) = self.policy.export(s.name, class) {
                if self.host.endpoint(e.index).is_some() {
                    ids[n] = s.id;
                    n += 1;
                }
            }
        }
        (ids, n as u8)
    }

    /// Dial `peer` when this node has the lower id, so the two sides never open two sessions.
    /// Does nothing if a session is already open, or the topology has no key for `peer`.
    pub fn connect(&mut self, peer: NodeId) {
        if self.cfg.node >= peer || self.si_by_peer(peer).is_some() {
            return;
        }
        let Some(class) = self.policy.class_of(peer) else { return };
        let Some(pk) = self.policy.noise_pk(peer).copied() else { return };
        let Some(si) = self.sessions.iter().position(|s| s.state == State::Free) else { return };
        let Some(dh) = self.host.static_dh() else { return };
        let mut eph = [0u8; 32];
        if !self.host.entropy(&mut eph) {
            return;
        }
        let now = self.host.now_ns();
        let (granted, ng) = self.grants_for(&class);
        let nonce = now | 1;
        let mut payload = [0u8; 1 + 4 * IFACES_MAX];
        let pn = put_ids(&granted[..ng as usize], &mut payload);
        let pro = chan::prologue(self.cfg.node, peer, self.cfg.epoch, nonce);
        let mut hello = [0u8; HELLO_MAX];
        let dialed = chan::dial(dh, &pk, &pro, &eph, &payload[..pn], &mut hello);
        let Some((_, n)) = dialed else {
            chan::wipe(&mut eph);
            return;
        };
        let s = &mut self.sessions[si];
        s.state = State::Dialing;
        s.peer = peer;
        s.class = class;
        s.id = 0;
        s.nonce = nonce;
        s.hellos = 1;
        s.probed_ns = now;
        s.granted = granted;
        s.n_granted = ng;
        s.n_offered = 0;
        s.eph = eph;
        s.hello = hello;
        s.hello_len = n as u8;
        s.has_cookie = false;
        chan::wipe(&mut eph);
        self.send_hello(si);
    }

    /// Send or resend the Hello in slot `si`. mac1 and mac2 are filled in, or left zero when this Hello does not carry that mac.
    fn send_hello(&mut self, si: usize) {
        let (peer, nonce, n, has_cookie, cookie) = {
            let s = &self.sessions[si];
            (s.peer, s.nonce, s.hello_len as usize, s.has_cookie, s.cookie)
        };
        let h = Header::new(Kind::Hello, 0, nonce, self.cfg.node, self.cfg.epoch);
        put_header(&h, &mut self.tx);
        self.tx[HEADER_BYTES..HEADER_BYTES + n].copy_from_slice(&self.sessions[si].hello[..n]);
        let pair = if has_cookie || self.cfg.mac1 { self.policy.noise_pk(peer).copied().and_then(|pk| self.pair(peer, &pk)) } else { None };
        let m1 = HEADER_BYTES + n;
        let mac1 = match pair {
            Some(k) if self.cfg.mac1 => cookie::mac1(&k, &self.tx[..HEADER_BYTES], &self.tx[HEADER_BYTES..m1]),
            _ => [0; MAC1_BYTES],
        };
        self.tx[m1..m1 + MAC1_BYTES].copy_from_slice(&mac1);
        let m2 = m1 + MAC1_BYTES;
        let mac2 = match pair {
            Some(k) if has_cookie => cookie::mac2(&k, &cookie, &self.tx[..HEADER_BYTES], &self.tx[HEADER_BYTES..m2]),
            _ => [0; MAC2_BYTES],
        };
        self.tx[m2..m2 + MAC2_BYTES].copy_from_slice(&mac2);
        self.link.send(peer, &self.tx[..m2 + MAC2_BYTES]);
    }

    /// Pair key for `peer` under static `pk`. Computed once and kept, including a `pk` that yields nothing.
    fn pair(&mut self, peer: NodeId, pk: &[u8; 32]) -> Option<[u8; 32]> {
        if let Some(p) = self.pairs.iter().find(|p| p.used && p.peer == peer && p.pk == *pk) {
            return p.key_ok.then_some(p.key);
        }
        let key = cookie::pair_key(&self.host.static_dh()?, pk);
        if key.is_none() && cfg!(feature = "rpc-pair-refusal-canary") {
            return None;
        }
        let i = self
            .pairs
            .iter()
            .position(|p| p.used && p.peer == peer)
            .or_else(|| self.pairs.iter().position(|p| !p.used))
            .unwrap_or(0);
        secure_zero(&mut self.pairs[i].key);
        self.pairs[i] = cookie::Pair { used: true, key_ok: key.is_some(), peer, pk: *pk, key: key.unwrap_or([0; 32]) };
        key
    }

    fn cookie_for(&mut self, src: &[u8], node: NodeId, now: u64) -> Option<[u8; cookie::COOKIE_BYTES]> {
        if !self.cookie_root_set {
            self.cookie_root = cookie::root_key(&self.host.static_dh()?)?;
            self.cookie_root_set = true;
        }
        let period = if cfg!(feature = "rpc-cookie-rotate-canary") { 0 } else { now / self.cfg.cookie_rotate_ns.max(1) };
        Some(cookie::cookie(&self.cookie_root, self.cfg.epoch, period, src, node))
    }

    fn mac2_holds(&mut self, src: &[u8], head: &[u8], rest: &[u8], mac2: &[u8], node: NodeId, pk: &[u8; 32], now: u64) -> bool {
        if mac2.iter().all(|&b| b == 0) {
            return false;
        }
        let (Some(key), Some(c)) = (self.pair(node, pk), self.cookie_for(src, node, now)) else { return false };
        ct_eq(&cookie::mac2(&key, &c, head, rest), mac2)
    }

    fn send_cookie(&mut self, src: &[u8], h: &Header, pk: &[u8; 32], now: u64) {
        let (Some(key), Some(c)) = (self.pair(h.node, pk), self.cookie_for(src, h.node, now)) else { return };
        let rh = Header::new(Kind::CookieReply, 0, h.seq, self.cfg.node, self.cfg.epoch);
        put_header(&rh, &mut self.tx);
        let tag = cookie::reply_tag(&key, &self.tx[..HEADER_BYTES], &c);
        let at = HEADER_BYTES + cookie::COOKIE_BYTES;
        self.tx[HEADER_BYTES..at].copy_from_slice(&c);
        self.tx[at..at + cookie::TAG_BYTES].copy_from_slice(&tag);
        self.link.send(h.node, &self.tx[..at + cookie::TAG_BYTES]);
    }

    fn cookie_on(&self) -> bool {
        self.cfg.cookie || cfg!(feature = "rpc-cookie-off-canary")
    }

    fn under_load(&self, now: u64) -> bool {
        cfg!(feature = "rpc-cookie-always-canary")
            || self.dh_fail_n >= DH_FAIL_BUDGET
            || self.dh_n >= self.cfg.cookie_load
            || (self.load_ns != 0 && now.saturating_sub(self.load_ns) < self.cfg.rto_ns && !cfg!(feature = "rpc-cookie-hysteresis-canary"))
    }

    /// Answer Hello `h` from `src` when the topology pins this key to that node.
    /// The new session stays pending until the dialer proves the keys. A session already up is left alone.
    fn on_hello(&mut self, src: &[u8], frame: &[u8], h: &Header, body: &[u8]) {
        // The higher id answers. A Hello from a higher id is not for this node.
        if self.cfg.node <= h.node {
            return;
        }
        let Some(class) = self.policy.class_of(h.node) else {
            self.hello_note(b"[rpcsrv] hello from a node no peer class lists: ignored");
            return;
        };
        let Some(pk) = self.policy.noise_pk(h.node).copied() else { return };
        let Some(split) = body.len().checked_sub(MAC1_BYTES + MAC2_BYTES) else { return };
        let (noise, macs) = body.split_at(split);
        let (mac1, mac2) = macs.split_at(MAC1_BYTES);
        // mac1 uses the pair key shared only with the named node. A forgery costs one MAC.
        if (self.cfg.mac1 || cfg!(feature = "rpc-hello-mac1-off-canary")) && !cfg!(feature = "rpc-hello-mac1-canary") {
            let holds = self.pair(h.node, &pk).is_some_and(|k| ct_eq(&cookie::mac1(&k, &frame[..HEADER_BYTES], noise), mac1));
            if !holds {
                if cfg!(feature = "rpc-hello-mac1-load-canary") {
                    self.load_ns = self.host.now_ns().max(1);
                }
                self.hello_note(if mac1.iter().all(|&b| b == 0) {
                    &b"[rpcsrv] hello refused: no mac1, that node makes none (RPC_HELLO_MAC1 off there)"[..]
                } else {
                    b"[rpcsrv] hello refused: its mac1 does not hold for that node"
                });
                return;
            }
        }
        // A Hello already answered is resent as the same bytes, with no new handshake.
        // One the live session came from, or an older one, is ignored.
        if let Some(p) = self.pending.iter().find(|p| p.used && p.peer == h.node && p.peer_epoch == h.epoch && p.nonce == h.seq) {
            let rh = Header::new(Kind::HelloAck, p.id, p.nonce, self.cfg.node, self.cfg.epoch);
            let (ack, n) = (p.ack, p.ack_len as usize);
            self.send_ack(h.node, &rh, &ack[..n]);
            return;
        }
        if let Some(si) = self.si_by_peer(h.node) {
            let s = &self.sessions[si];
            let covered = if crate::by_order(s.peer_epoch, h.epoch) {
                (h.epoch, h.seq) <= (s.peer_epoch, s.nonce)
            } else {
                h.epoch == s.peer_epoch && h.seq <= s.nonce
            };
            if covered {
                return;
            }
        }
        let now = self.host.now_ns();
        let fi = self.floor_find(h.node);
        if let Some(fi) = fi {
            if self.floors[fi].covers(h.epoch, h.seq) && !cfg!(feature = "rpc-hello-floor-canary") {
                return;
            }
        }
        if split < chan::HELLO_MIN && !cfg!(feature = "rpc-hello-short-canary") {
            return;
        }
        // Not keyed off plaintext claims. One agreement per peer per `rto`, after a verified handshake.
        // Under load, a key agreement runs only for a mac2 that proves the node id. A forgery does not close that peer's window.
        // Without the cookie, every Hello past the failure budget waits out the `rto`.
        let window = self.cfg.rto_ns;
        let canary = cfg!(feature = "rpc-hello-rate-canary");
        let peer_busy = fi.is_some_and(|fi| {
            let d = self.floors[fi].dh_ns;
            d != 0 && now.saturating_sub(d) < window
        });
        if now.saturating_sub(self.dh_fail_ns) >= window {
            self.dh_fail_ns = now;
            self.dh_fail_n = 0;
            self.dh_n = 0;
        }
        // Each Hello under load stretches that window, so a run of forgeries buys no further key agreement.
        let loaded = self.cookie_on() && self.under_load(now);
        if loaded {
            self.load_ns = now.max(1);
        }
        if peer_busy && !canary {
            self.hello_note(b"[rpcsrv] hello dropped: key agreements over budget for this window");
            return;
        }
        let mut vouched = false;
        if loaded {
            if cfg!(feature = "rpc-cookie-starve-canary") || !self.mac2_holds(src, &frame[..HEADER_BYTES], &body[..split + MAC1_BYTES], mac2, h.node, &pk, now) {
                self.send_cookie(src, h, &pk, now);
                self.hello_note(b"[rpcsrv] hello answered with a cookie: key agreements over budget for this window");
                return;
            }
            vouched = true;
        } else if !self.cfg.cookie && self.dh_fail_n >= DH_FAIL_BUDGET && !canary {
            self.hello_note(b"[rpcsrv] hello dropped: key agreements over budget for this window");
            return;
        }
        if cfg!(feature = "rpc-hello-charge-early-canary") {
            let i = self.floor_slot(h.node);
            self.floors[i].dh_ns = now.max(1);
        }
        let Some(dh) = self.host.static_dh() else { return };
        let mut eph = [0u8; 32];
        if !self.host.entropy(&mut eph) {
            return;
        }
        self.dh_n = self.dh_n.saturating_add(1);
        let (granted, ng) = self.grants_for(&class);
        self.next_session = self.next_session.wrapping_add(1).max(1);
        let id = self.next_session;
        let mut reply = [0u8; 8 + 1 + 4 * IFACES_MAX];
        reply[..4].copy_from_slice(&id.to_le_bytes());
        reply[4..8].copy_from_slice(&self.cfg.epoch.to_le_bytes());
        let rn = 8 + put_ids(&granted[..ng as usize], &mut reply[8..]);
        let pro = chan::prologue(h.node, self.cfg.node, h.epoch, h.seq);
        let mut ack = [0u8; HELLO_MAX];
        let mut payload = [0u8; 64];
        let r = chan::answer(dh, &pk, &pro, noise, &eph, &reply[..rn], &mut ack, &mut payload);
        chan::wipe(&mut eph);
        let Some((channel, an, pn)) = r else {
            self.dh_fail_n = self.dh_fail_n.saturating_add(1);
            // A valid mac2 means the named peer holds the key. The failure is charged to that peer.
            if vouched && !cfg!(feature = "rpc-cookie-charge-canary") {
                let i = self.floor_slot(h.node);
                self.floors[i].dh_ns = now.max(1);
            }
            self.hello_note(b"[rpcsrv] hello refused: not the key the topology pins for that node");
            return;
        };
        let Some((offered, no)) = get_ids(&payload[..pn]) else { return };
        let fi = self.floor_slot(h.node);
        let f = &mut self.floors[fi];
        f.note(h.epoch, h.seq);
        f.dh_ns = now.max(1);
        let pi = self
            .pending
            .iter()
            .position(|p| p.used && p.peer == h.node)
            .or_else(|| self.pending.iter().position(|p| !p.used))
            .unwrap_or_else(|| (0..MAX_SESSIONS).min_by_key(|&k| self.pending[k].born_ns).unwrap_or(0));
        let p = &mut self.pending[pi];
        p.used = true;
        p.peer = h.node;
        p.class = class;
        p.id = id;
        p.peer_epoch = h.epoch;
        p.nonce = h.seq;
        p.born_ns = now;
        p.offered = offered;
        p.n_offered = no;
        p.granted = granted;
        p.n_granted = ng;
        p.chan = channel;
        p.ack = ack;
        p.ack_len = an as u8;
        let rh = Header::new(Kind::HelloAck, id, h.seq, self.cfg.node, self.cfg.epoch);
        self.send_ack(h.node, &rh, &ack[..an]);
    }

    /// Send `peer` HelloAck `rh` around Noise answer `msg`. The ack mac follows, or zeros when mac1 is off.
    fn send_ack(&mut self, peer: NodeId, rh: &Header, msg: &[u8]) {
        let pair = if self.cfg.mac1 { self.policy.noise_pk(peer).copied().and_then(|pk| self.pair(peer, &pk)) } else { None };
        put_header(rh, &mut self.tx);
        let end = HEADER_BYTES + msg.len();
        self.tx[HEADER_BYTES..end].copy_from_slice(msg);
        let mac = match pair {
            Some(k) if !cfg!(feature = "rpc-ack-mac-unsent-canary") => {
                cookie::ack_mac(&k, &self.tx[..HEADER_BYTES], &self.tx[HEADER_BYTES..end])
            }
            _ => [0; ACK_MAC_BYTES],
        };
        self.tx[end..end + ACK_MAC_BYTES].copy_from_slice(&mac);
        self.link.send(peer, &self.tx[..end + ACK_MAC_BYTES]);
    }

    fn floor_find(&self, peer: NodeId) -> Option<usize> {
        self.floors.iter().take(self.floor_slots()).position(|f| f.used && f.peer == peer)
    }

    fn floor_slots(&self) -> usize {
        if cfg!(feature = "rpc-hello-floors-small-canary") { MAX_SESSIONS } else { PEERS_MAX }
    }

    /// Floor slot for `peer`: a free one, or else the oldest agreement.
    /// The policy never names more than [`PEERS_MAX`] peers.
    fn floor_slot(&mut self, peer: NodeId) -> usize {
        if let Some(i) = self.floor_find(peer) {
            return i;
        }
        let n = self.floor_slots();
        let i = self
            .floors
            .iter()
            .take(n)
            .position(|f| !f.used)
            .unwrap_or_else(|| (0..n).min_by_key(|&k| self.floors[k].dh_ns).unwrap_or(0));
        self.floors[i] = HelloFloor { used: true, peer, ..HelloFloor::NONE };
        i
    }

    /// Log a refused Hello at most once per `ping`, and never faster than `rto`.
    /// The rest are counted into the next line.
    fn hello_note(&mut self, line: &[u8]) {
        let now = self.host.now_ns();
        let window = self.cfg.ping_ns.max(self.cfg.rto_ns);
        if self.hello_logged && now.saturating_sub(self.hello_log_ns) < window && !cfg!(feature = "rpc-hello-log-canary") {
            self.hello_unlogged = self.hello_unlogged.saturating_add(1);
            return;
        }
        let mut buf = [0u8; 128];
        let mut n = line.len().min(buf.len() - 24);
        buf[..n].copy_from_slice(&line[..n]);
        if self.hello_unlogged != 0 {
            for part in [&b" (+"[..], dec(self.hello_unlogged, &mut [0u8; 10]), &b" more)"[..]] {
                buf[n..n + part.len()].copy_from_slice(part);
                n += part.len();
            }
        }
        buf[n] = b'\n';
        self.host.log(&buf[..n + 1]);
        self.hello_unlogged = 0;
        self.hello_logged = true;
        self.hello_log_ns = now;
    }

    /// A cookie whose tag holds: resend the Hello with that mac2 at once.
    /// This send is not one of the dial's tries. A cookie already taken changes nothing.
    fn on_cookie(&mut self, frame: &[u8], h: &Header, body: &[u8]) {
        if !self.cookie_on() || body.len() != cookie::REPLY_BYTES {
            return;
        }
        let Some(si) = self.sessions.iter().position(|s| s.state == State::Dialing && s.peer == h.node && s.nonce == h.seq)
        else {
            return;
        };
        let Some(pk) = self.policy.noise_pk(h.node).copied() else { return };
        let Some(key) = self.pair(h.node, &pk) else { return };
        let (c, tag) = body.split_at(cookie::COOKIE_BYTES);
        if !ct_eq(&cookie::reply_tag(&key, &frame[..HEADER_BYTES], c), tag) && !cfg!(feature = "rpc-cookie-tag-canary") {
            return;
        }
        let s = &mut self.sessions[si];
        if s.has_cookie && s.cookie == *c {
            return;
        }
        s.cookie.copy_from_slice(c);
        s.has_cookie = true;
        self.send_hello(si);
    }

    /// Finish the handshake if the answerer holds the pinned key. An answer that fails to verify is ignored.
    /// The ack mac is checked first. A stranger's answer costs one MAC, and no key agreement.
    fn on_ack(&mut self, frame: &[u8], h: &Header, body: &[u8]) {
        let Some(si) = self.sessions.iter().position(|s| s.state == State::Dialing && s.peer == h.node && s.nonce == h.seq)
        else {
            return;
        };
        let Some(pk) = self.policy.noise_pk(h.node).copied() else { return };
        let Some(split) = body.len().checked_sub(ACK_MAC_BYTES) else { return };
        let (body, mac) = body.split_at(split);
        if (self.cfg.mac1 || cfg!(feature = "rpc-ack-mac-off-canary")) && !cfg!(feature = "rpc-ack-mac-canary") {
            let holds = self.pair(h.node, &pk).is_some_and(|k| ct_eq(&cookie::ack_mac(&k, &frame[..HEADER_BYTES], body), mac));
            if !holds {
                self.hello_note(if mac.iter().all(|&b| b == 0) {
                    &b"[rpcsrv] hello answer refused: no ack mac, that node makes none (RPC_HELLO_MAC1 off there)"[..]
                } else {
                    b"[rpcsrv] hello answer refused: its ack mac does not hold for that node"
                });
                return;
            }
        }
        let Some(dh) = self.host.static_dh() else { return };
        // The handshake is a pure function of its inputs. The same ephemeral key rebuilds the Hello's state.
        let (nonce, eph, granted, ng) = {
            let s = &self.sessions[si];
            (s.nonce, s.eph, s.granted, s.n_granted)
        };
        let mut payload = [0u8; 1 + 4 * IFACES_MAX];
        let pn = put_ids(&granted[..ng as usize], &mut payload);
        let pro = chan::prologue(self.cfg.node, h.node, self.cfg.epoch, nonce);
        let mut scratch = [0u8; HELLO_MAX];
        let dialed = chan::dial(dh, &pk, &pro, &eph, &payload[..pn], &mut scratch);
        let Some((hs, _)) = dialed else { return };
        let mut reply = [0u8; 64];
        let Some((channel, rn)) = chan::finish_dial(hs, &pk, body, &mut reply) else {
            self.host.log(b"[rpcsrv] hello answer refused: not the key the topology pins for that node\n");
            return;
        };
        let (Some(id), Some(epoch)) = (u32_le(&reply[..rn]), reply[..rn].get(4..).and_then(u32_le)) else { return };
        let Some((ids, n)) = reply[..rn].get(8..).and_then(get_ids) else { return };
        // The header may only repeat what the keys already established. The two have to agree.
        if id == 0 || id != h.session || epoch != h.epoch {
            return;
        }
        let now = self.host.now_ns();
        let window = self.cfg.dedupe_window;
        let s = &mut self.sessions[si];
        s.state = State::Up;
        s.id = id;
        s.peer_epoch = epoch;
        s.next_seq = 1;
        s.heard_ns = now;
        s.probed_ns = now;
        s.misses = 0;
        s.offered = ids;
        s.n_offered = n;
        s.dedupe.reset(window);
        s.warrants.iter_mut().for_each(|w| w.live = false);
        s.reset_quotas();
        s.minted.iter_mut().for_each(|m| m.live = false);
        s.chan = channel;
        s.confirmed = false;
        chan::wipe(&mut s.eph);
        // The first sealed frame is what lets the answerer replace the old session. Send it now.
        self.ping(si, now);
    }

    /// Confirm pending handshake `pi`. Replaces that peer's session and revokes what the old one minted.
    /// Returns the slot that is now up.
    fn promote(&mut self, pi: usize) -> Option<usize> {
        let peer = self.pending[pi].peer;
        let si = match self.si_by_peer(peer) {
            Some(si) => {
                self.break_session(si, false);
                si
            }
            None => match self.sessions.iter().position(|s| s.state == State::Free) {
                Some(si) => si,
                None => {
                    self.pending[pi].used = false;
                    self.pending[pi].chan.clear();
                    return None;
                }
            },
        };
        let now = self.host.now_ns();
        let window = self.cfg.dedupe_window;
        let p = &mut self.pending[pi];
        let s = &mut self.sessions[si];
        s.state = State::Up;
        s.peer = p.peer;
        s.class = p.class;
        s.id = p.id;
        s.peer_epoch = p.peer_epoch;
        s.nonce = p.nonce;
        s.next_seq = 1;
        s.heard_ns = now;
        s.probed_ns = now;
        s.misses = 0;
        s.offered = p.offered;
        s.n_offered = p.n_offered;
        s.granted = p.granted;
        s.n_granted = p.n_granted;
        s.dedupe.reset(window);
        s.warrants.iter_mut().for_each(|w| w.live = false);
        s.reset_quotas();
        s.minted.iter_mut().for_each(|m| m.live = false);
        s.confirmed = true;
        core::mem::swap(&mut s.chan, &mut p.chan);
        p.chan.clear();
        p.used = false;
        Some(si)
    }

    fn ping(&mut self, si: usize, now: u64) {
        let (peer, id) = (self.sessions[si].peer, self.sessions[si].id);
        self.sessions[si].probed_ns = now;
        let p = self.header(Kind::Ping, id, now);
        send_msg(&mut self.link, &mut self.tx, &mut self.sessions[si].chan, peer, &p, &[]);
    }

    /// End session `si`. Closes every warrant and re-minted object, and the copies derived from them.
    /// `notify` sends a Bye. A call still waiting is told `NoConnection`.
    pub fn break_session(&mut self, si: usize, notify: bool) {
        let now = self.host.now_ns();
        let (peer, id, was_up) = {
            let s = &self.sessions[si];
            (s.peer, s.id, s.state != State::Free)
        };
        if !was_up {
            return;
        }
        let mut closed = 0u64;
        for k in 0..WARRANTS_MAX {
            let w = self.sessions[si].warrants[k];
            if w.live {
                self.host.close(w.handle);
                self.sessions[si].warrants[k].live = false;
                closed += 1;
            }
        }
        for k in 0..MINTED_CAP {
            let m = self.sessions[si].minted[k];
            if m.live {
                self.host.close(m.handle);
                self.sessions[si].minted[k].live = false;
                closed += 1;
            }
        }
        let abandoned = u64::from(self.pend.active && self.pend.session == id);
        self.journal.revoke(now, peer, id, closed, abandoned);
        self.notices[si] = [NO_NOTICE; IFACES_MAX];
        if notify && self.sessions[si].state == State::Up {
            let h = self.header(Kind::Bye, id, 0);
            send_msg(&mut self.link, &mut self.tx, &mut self.sessions[si].chan, peer, &h, &[]);
        }
        self.sessions[si].clear();
    }

    fn track_minted(&mut self, si: usize, handle: azos_abi::cap::HandleWord, expiry_ns: u64, iface: u32) {
        let slot = match self.sessions[si].minted.iter().position(|m| !m.live) {
            Some(k) => k,
            None => {
                // Evict whichever expires soonest. 0 means never, so it sorts last.
                let k = (0..MINTED_CAP)
                    .min_by_key(|&k| match self.sessions[si].minted[k].expiry_ns {
                        0 => u64::MAX,
                        e => e,
                    })
                    .unwrap_or(0);
                self.host.close(self.sessions[si].minted[k].handle);
                k
            }
        };
        self.sessions[si].minted[slot] = Minted { live: true, handle, expiry_ns };
        self.minted_iface[si][slot] = iface;
    }

    /// Close an object [`Rpc::track_minted`] still tracks, and drop the row, so a reused handle is never closed later.
    /// An object the table already evicted is not closed a second time.
    fn release_minted(&mut self, si: usize, handle: azos_abi::cap::HandleWord) {
        if let Some(k) = self.sessions[si].minted.iter().position(|m| m.live && m.handle == handle) {
            self.sessions[si].minted[k].live = false;
            self.host.close(handle);
        }
    }

    /// Live warrant for `iface` with exactly `g`'s caveats, and which does not outlive the token.
    /// A longer-lived warrant would run past an expiry the token never granted.
    fn warrant_slot(&self, si: usize, iface: u32, g: &Remint) -> Option<usize> {
        self.sessions[si].warrants.iter().position(|w| {
            let outlives = g.expiry_ns != 0 && (w.expiry_ns == 0 || w.expiry_ns > g.expiry_ns);
            w.live && w.iface == iface && !outlives && w.caveats[..w.n_caveats as usize] == *g.caveat_list()
        })
    }

    /// Warrant for `iface` under `g`'s caveats. The live one, or a child of `ep` renewed in its last quarter.
    /// It lapses at `g.expiry_ns` (0 means never).
    /// [`Session::spend`] owns the `QUOTA` counts, so eviction and renewal do not refresh one.
    fn warrant(&mut self, si: usize, iface: u32, ep: azos_abi::cap::HandleWord, now: u64, seq: u64, g: &Remint) -> Option<azos_abi::cap::HandleWord> {
        let ttl = self.cfg.warrant_ttl_ns;
        if let Some(k) = self.warrant_slot(si, iface, g) {
            let w = self.sessions[si].warrants[k];
            if ttl == 0 || w.expiry_ns > now + ttl / 4 {
                return Some(w.handle);
            }
            self.host.close(w.handle);
            self.sessions[si].warrants[k].live = false;
        }
        let k = match self.sessions[si].warrants.iter().position(|w| !w.live) {
            Some(k) => k,
            None => {
                let k = (0..WARRANTS_MAX)
                    .min_by_key(|&k| match self.sessions[si].warrants[k].expiry_ns {
                        0 => u64::MAX,
                        e => e,
                    })
                    .unwrap_or(0);
                self.host.close(self.sessions[si].warrants[k].handle);
                k
            }
        };
        let (peer, id) = (self.sessions[si].peer, self.sessions[si].id);
        let h = match self.host.derive(ep, WRITE, id, g.expiry_ns, g.caveat_list()) {
            Ok(h) => h,
            Err(e) => {
                self.sessions[si].warrants[k].live = false;
                // The endpoint itself is gone, so the export is withdrawn. Failing this one derive is not enough.
                if e == Status::CapStale.to_syscall_ret() || e == Status::Revoked.to_syscall_ret() {
                    self.revoke_export(iface);
                }
                return None;
            }
        };
        self.sessions[si].warrants[k] =
            Warrant { live: true, iface, caveats: g.caveats, n_caveats: g.n_caveats, handle: h, expiry_ns: g.expiry_ns };
        self.journal.derive(now, peer, id, if cfg!(feature = "rpc-warrant-seq-canary") { 0 } else { seq }, id, h, ep, [iface as u64, g.n_caveats as u64, g.expiry_ns]);
        Some(h)
    }

    fn consume(&mut self, req: &MsgDesc) {
        for c in req.caps.iter().take(req.n_caps as usize) {
            self.host.close(c.handle_word().unwrap_or(0));
        }
    }

    /// [`Rpc::begin`] for a request that came through a proxy endpoint. A header that names another service than the
    /// endpoint's is `BadInterface`. `proxies` is as in [`policy::reaches`].
    pub fn begin_through(&mut self, req: &MsgDesc, subject: u32, proxies: &[u64]) -> Started {
        if !policy::reaches(self.catalog(), proxies, req.endpoint, header_id(req.words[0])) {
            self.consume(req);
            return Started::Done(status_desc(IdlError::BadInterface));
        }
        self.begin(req, subject)
    }

    /// A local caller invoked a proxy with `req`. `subject` is that caller's badge in the provenance.
    /// Every capability in the request is consumed.
    pub fn begin(&mut self, req: &MsgDesc, subject: u32) -> Started {
        let now = self.host.now_ns();
        let refuse = |this: &mut Self, e: IdlError| {
            this.consume(req);
            Started::Done(status_desc(e))
        };
        if req.n_words < 1 || req.clock_id != 0 {
            return refuse(self, IdlError::Malformed);
        }
        let (id, op) = (header_id(req.words[0]), header_op(req.words[0]));
        let Some(svc) = policy::find(self.catalog(), id) else { return refuse(self, IdlError::BadInterface) };
        let Some(info) = svc.op(op) else { return refuse(self, IdlError::BadOp) };
        let Some(delivery) = info.delivery() else {
            // An op that says nothing about delivery never crosses a link.
            self.journal.refuse(now, 0, 0, 0, subject, [id as u64, op as u64, IdlError::Refused.status()]);
            return refuse(self, IdlError::Refused);
        };
        if self.pend.active {
            return refuse(self, IdlError::Refused);
        }
        let Some(si) = self.sessions.iter().position(|s| s.state == State::Up && s.offers(id)) else {
            // Every peer is up, so the service is not exported here. A peer that is still down might be the one that serves it.
            let all_up = self.policy.nodes().all(|n| self.sessions.iter().any(|s| s.state == State::Up && s.peer == n));
            return refuse(self, if all_up { IdlError::Refused } else { IdlError::NoConnection });
        };
        if req.deadline != 0 && req.deadline <= now {
            return refuse(self, IdlError::DeadlineExpired);
        }
        // The descriptor goes across as it stands. Expiries become time remaining, then each MemObj's pages.
        // Only a MOVE is allowed on the wire.
        let mut wire = *req;
        let mut at = 0;
        for c in wire.caps.iter_mut().take(req.n_caps as usize) {
            if c.mode & !CAP_MODE_SAME_RIGHTS != CAP_MODE_MOVE {
                return refuse(self, IdlError::Refused);
            }
            c.expiry_ns = match c.expiry_ns {
                0 => 0,
                e if e > now => e - now,
                _ => return refuse(self, IdlError::DeadlineExpired),
            };
        }
        if put_desc(&wire, &mut self.enc, &mut at).is_none() {
            return refuse(self, IdlError::Refused);
        }
        // The warrant is minted here and narrowed to this peer, so a replay on a third node fails.
        // No `EXPIRY`. A resend repeats these bytes, and a time-left caveat would be anchored again on arrival.
        let peer_node = self.sessions[si].peer;
        let Some(mut tok) = self.sessions[si].issue(self.cfg.node, id) else { return refuse(self, IdlError::NoConnection) };
        if tok.attenuate(Caveat::new(cav::NODE, u64::from(peer_node))).is_err()
            || put_token(&tok, &mut self.enc, &mut at).is_none()
        {
            return refuse(self, IdlError::Malformed);
        }
        for c in req.caps.iter().take(req.n_caps as usize) {
            let Some(size) = self.host.mo_size(c.handle_word().unwrap_or(0)) else { return refuse(self, IdlError::Refused) };
            if at + 4 + size > MSG_CAP {
                return refuse(self, IdlError::Refused);
            }
            let Some(n) = self.host.mo_read(c.handle_word().unwrap_or(0), &mut self.enc[at + 4..at + 4 + size]) else {
                return refuse(self, IdlError::Refused);
            };
            self.enc[at..at + 4].copy_from_slice(&(n as u32).to_le_bytes());
            at += 4 + n;
        }
        self.enc_len = at;
        // The pages are in the message now, so the objects are consumed.
        self.consume(req);

        let s = &mut self.sessions[si];
        let (peer, session, seq) = (s.peer, s.id, s.next_seq);
        s.next_seq += 1;
        self.pend = Pend { active: true, have: false, session, seq, len: 0 };
        let call = Call {
            session,
            peer,
            seq,
            delivery,
            attempts: 1,
            next_ns: now + self.cfg.rto_ns,
            deadline_ns: req.deadline,
            iface: id,
        };
        self.journal.derive(now, peer, session, seq, subject, 0, 0, [id as u64, op as u64, req.deadline]);
        self.transmit(&call, now);
        Started::Pending(call)
    }

    fn transmit(&mut self, call: &Call, now: u64) {
        let mut h = self.header(Kind::Req, call.session, call.seq);
        if call.deadline_ns != 0 {
            h.remaining_ns = call.deadline_ns.saturating_sub(now).max(1);
        }
        if let Some(si) = self.si_up_by_id(call.session) {
            send_msg(&mut self.link, &mut self.tx, &mut self.sessions[si].chan, call.peer, &h, &self.enc[..self.enc_len]);
        }
    }

    /// Move `call` forward. `Some(reply)` once it has finished. `None` while it is still waiting.
    pub fn poll(&mut self, call: &mut Call) -> Option<MsgDesc> {
        let now = self.host.now_ns();
        let live = self.si_up_by_id(call.session);
        if self.pend.active && self.pend.have && self.pend.session == call.session && self.pend.seq == call.seq {
            self.pend.active = false;
            return Some(match live {
                Some(si) => self.reply_to_local(si, call, now),
                None => status_desc(IdlError::NoConnection),
            });
        }
        let Some(si) = live else {
            self.pend.active = false;
            return Some(status_desc(IdlError::NoConnection));
        };
        if call.deadline_ns != 0 && now >= call.deadline_ns {
            self.pend.active = false;
            return Some(status_desc(IdlError::DeadlineExpired));
        }
        if now < call.next_ns {
            return None;
        }
        let may_resend = !matches!(call.delivery, Delivery::OnceOnly) && call.attempts <= self.cfg.retries;
        if may_resend {
            call.attempts += 1;
            call.next_ns = now + self.cfg.rto_ns;
            let c = *call;
            self.transmit(&c, now);
            return None;
        }
        // No answer, and no tries left. The outcome is unknown. A once-only op is never sent again.
        self.pend.active = false;
        let s = &mut self.sessions[si];
        s.misses += 1;
        if s.misses >= self.cfg.miss_limit {
            self.break_session(si, true);
        }
        Some(status_desc(IdlError::NoConnection))
    }

    /// Local reply built from `self.rep`. Each MemObj is minted again and lent as a copy that lapses with the warrant TTL.
    /// The parent stays, so breaking the session revokes it.
    fn reply_to_local(&mut self, si: usize, call: &Call, now: u64) -> MsgDesc {
        let body_len = self.pend.len;
        let mut at = 0;
        let d = get_desc(&self.rep[..body_len], &mut at).filter(|d| data_ends(&self.rep[..body_len], at, d.n_caps as usize));
        let Some(mut d) = d else { return status_desc(IdlError::Malformed) };
        let ttl = self.cfg.warrant_ttl_ns;
        let expiry = if ttl == 0 { 0 } else { now + ttl };
        for k in 0..d.n_caps as usize {
            let wire = d.caps[k];
            let made = get_data(&self.rep[..body_len], &mut at)
                .ok_or(IdlError::Malformed)
                .and_then(|data| self.host.mo_create(data).map_err(|_| IdlError::Refused));
            let h = match made {
                Ok(h) => h,
                Err(e) => {
                    for c in d.caps.iter().take(k) {
                        self.release_minted(si, c.handle_word().unwrap_or(0));
                    }
                    return status_desc(e);
                }
            };
            self.track_minted(si, h, expiry, call.iface);
            let rights = if wire.rights & RW != 0 { wire.rights & RW } else { RW };
            d.caps[k] = CapDesc { handle: azos_abi::cap::CapHandle::from_wire(h as u64).map_or(h as u64, azos_abi::cap::CapHandle::to_wire), mode: CAP_MODE_DUP, _pad: 0, rights, _pad2: 0, expiry_ns: expiry };
            self.journal.derive(now, call.peer, call.session, call.seq, 0, h, 0, [0, 0, expiry]);
        }
        d.label |= LABEL_REMOTE;
        d
    }

    /// A datagram from `src`. Those bytes are an opaque address: compared, never parsed.
    /// `asm` belongs to the thread that reads the link.
    /// Hello, CookieReply, and HelloAck are the handshake. Any other frame has to open under the named session,
    /// or under a pending handshake, which that frame then confirms. Anything else is dropped.
    pub fn on_frame(&mut self, asm: &mut Asm, src: &[u8], frame: &[u8]) {
        let Some((h, rest)) = get_header(frame) else { return };
        if h.node == 0 || h.node == self.cfg.node {
            return;
        }
        if is_hello(h.kind) {
            return match h.kind {
                Kind::Hello => self.on_hello(src, frame, &h, rest),
                Kind::CookieReply => self.on_cookie(frame, &h, rest),
                _ => self.on_ack(frame, &h, rest),
            };
        }
        let opened = if let Some(si) = self.si_up(h.node, h.session) {
            self.sessions[si].chan.open(&h, frame, &mut self.plain)
        } else if let Some(pi) = self.pending.iter().position(|p| p.used && p.peer == h.node && p.id == h.session) {
            let n = self.pending[pi].chan.open(&h, frame, &mut self.plain);
            if n.is_some() && self.promote(pi).is_none() {
                return;
            }
            n
        } else {
            None
        };
        let Some(n) = opened else { return };
        let Some(slot) = asm.push(&h, &self.plain[..n]) else { return };
        let (head, body) = asm.message(slot);
        self.dispatch(&head, body);
        asm.done(slot);
    }

    fn dispatch(&mut self, h: &Header, body: &[u8]) {
        let Some(si) = self.si_up(h.node, h.session) else { return };
        let now = self.host.now_ns();
        self.sessions[si].heard_ns = now;
        self.sessions[si].misses = 0;
        self.sessions[si].confirmed = true;
        match h.kind {
            Kind::Ping | Kind::Pong | Kind::Bye if !body.is_empty() => {}
            Kind::Req => self.serve_req(si, h, body, now),
            Kind::Rep => {
                if self.pend.active && !self.pend.have && self.pend.session == h.session && self.pend.seq == h.seq {
                    self.rep[..body.len()].copy_from_slice(body);
                    self.pend.len = body.len();
                    self.pend.have = true;
                }
            }
            Kind::Ping => {
                let p = self.header(Kind::Pong, h.session, h.seq);
                send_msg(&mut self.link, &mut self.tx, &mut self.sessions[si].chan, h.node, &p, &[]);
            }
            Kind::Pong => {}
            Kind::Bye => self.break_session(si, false),
            Kind::Revoke => self.on_revoke(si, h, body),
            Kind::RevokeAck => self.on_revoke_ack(si, h, body, now),
            Kind::Hello | Kind::HelloAck | Kind::CookieReply => {}
        }
    }

    fn reply_status(&mut self, si: usize, h: &Header, e: IdlError, record: bool) {
        let n = put_status(e, &mut self.rsp);
        self.finish_rep(si, h, n, record);
    }

    /// Send `self.rsp[..n]` back as the answer to `h`. When `record` is set, keep those bytes for a repeat of the call.
    fn finish_rep(&mut self, si: usize, h: &Header, n: usize, record: bool) {
        if record {
            self.sessions[si].dedupe.record(h.seq, Some(&self.rsp[..n]));
        }
        let peer = self.sessions[si].peer;
        let r = self.header(Kind::Rep, h.session, h.seq);
        send_msg(&mut self.link, &mut self.tx, &mut self.sessions[si].chan, peer, &r, &self.rsp[..n]);
    }

    fn serve_req(&mut self, si: usize, h: &Header, body: &[u8], now: u64) {
        let (peer, session) = (self.sessions[si].peer, self.sessions[si].id);
        let mut at = 0;
        let Some(mut desc) = get_desc(body, &mut at) else { return self.reply_status(si, h, IdlError::Malformed, false) };
        if desc.n_words < 1 {
            return self.reply_status(si, h, IdlError::Malformed, false);
        }
        let Some(tok) = get_token(body, &mut at) else { return self.reply_status(si, h, IdlError::Malformed, false) };
        if !data_ends(body, at, desc.n_caps as usize) {
            return self.reply_status(si, h, IdlError::Malformed, false);
        }
        let (id, op) = (header_id(desc.words[0]), header_op(desc.words[0]));
        let refuse_n = [id as u64, op as u64, IdlError::Refused.status()];
        let svc = policy::find(self.catalog(), id).filter(|_| self.sessions[si].grants(id));
        let Some(svc) = svc else {
            self.journal.refuse(now, peer, session, h.seq, session, refuse_n);
            return self.reply_status(si, h, IdlError::Refused, false);
        };
        let Some(delivery) = svc.op(op).and_then(|o| o.delivery()) else {
            self.journal.refuse(now, peer, session, h.seq, session, refuse_n);
            return self.reply_status(si, h, IdlError::Refused, false);
        };
        if h.clock != 0 {
            return self.reply_status(si, h, IdlError::Refused, false);
        }
        // Without labels this node cannot hold an effect to an agent's envelope.
        if desc.label & LABEL_AGENT != 0 && !self.cfg.labels {
            self.journal.refuse(now, peer, session, h.seq, session, refuse_n);
            return self.reply_status(si, h, IdlError::Refused, false);
        }
        // Checked under the session key, then re-minted. A token that does not hold, or that names another interface, refuses the call.
        let ttl = self.cfg.warrant_ttl_ns;
        let grant = match self.sessions[si].remint(&tok, self.cfg.node, now, ttl) {
            Ok(r) if r.iface == id && r.usable() => Some(r),
            _ => None,
        };
        let Some(grant) = grant else {
            self.journal.refuse(now, peer, session, h.seq, session, refuse_n);
            return self.reply_status(si, h, IdlError::Refused, false);
        };
        // Not idempotent. A repeat is answered from the kept reply, or refused when the outcome is unknown.
        let dedupe = !matches!(delivery, Delivery::Idempotent);
        if dedupe {
            let r = self.header(Kind::Rep, h.session, h.seq);
            let s = &mut self.sessions[si];
            match s.dedupe.lookup(h.seq) {
                Seen::Cached(b) => {
                    send_msg(&mut self.link, &mut self.tx, &mut s.chan, peer, &r, b);
                    return;
                }
                Seen::Unknown => return self.reply_status(si, h, IdlError::NoConnection, false),
                Seen::Fresh => {}
            }
        }
        // `Host::call` blocks this thread. It waits at most as long as the caller would have,
        // `rto * (retries + 1)`, whatever deadline the frame carried.
        let abs_deadline = {
            let patience = self.cfg.rto_ns.saturating_mul(u64::from(self.cfg.retries) + 1);
            let cap = if patience == 0 { 0 } else { now.saturating_add(patience) };
            match (h.remaining_ns, cap) {
                (0, c) => c,
                (r, 0) => now.saturating_add(r),
                (r, c) => now.saturating_add(r).min(c),
            }
        };
        let class = self.sessions[si].class;
        let Some(ep) = self.policy.export(svc.name, &class).and_then(|e| self.host.endpoint(e.index)) else {
            // It was granted at the handshake, but the endpoint is gone. Withdraw it.
            self.revoke_export(id);
            return self.reply_status(si, h, IdlError::Refused, false);
        };
        let lend_until = grant.expiry_ns;

        // Pages become objects lent to the server, as copies that lapse. The parents stay with the session.
        let mut made = 0usize;
        let mut failed = None;
        for k in 0..desc.n_caps as usize {
            let wire = desc.caps[k];
            let Some(data) = get_data(body, &mut at) else {
                failed = Some(IdlError::Malformed);
                break;
            };
            if wire.mode & !CAP_MODE_SAME_RIGHTS != CAP_MODE_MOVE {
                failed = Some(IdlError::Refused);
                break;
            }
            let Ok(m) = self.host.mo_create(data) else {
                failed = Some(IdlError::Refused);
                break;
            };
            let mut until = lend_until;
            if wire.expiry_ns != 0 {
                let e = now.saturating_add(wire.expiry_ns);
                until = if until == 0 { e } else { until.min(e) };
            }
            self.track_minted(si, m, until, id);
            let rights = if wire.rights & RW != 0 { wire.rights & RW } else { RW };
            desc.caps[k] = CapDesc { handle: azos_abi::cap::CapHandle::from_wire(m as u64).map_or(m as u64, azos_abi::cap::CapHandle::to_wire), mode: CAP_MODE_DUP, _pad: 0, rights, _pad2: 0, expiry_ns: until };
            self.journal.derive(now, peer, session, h.seq, session, m, 0, [id as u64, op as u64, until]);
            made = k + 1;
        }
        if let Some(e) = failed {
            for c in desc.caps.iter().take(made) {
                self.release_minted(si, c.handle_word().unwrap_or(0));
            }
            return self.reply_status(si, h, e, false);
        }

        // Every `QUOTA` on the token, all of them or none. One spent budget refuses the call.
        // A resend of a call that already paid takes nothing more.
        let budgets = grant.budget_list();
        let rerun = self.cfg.rto_ns.saturating_mul(u64::from(self.cfg.retries) + 1);
        let paid = if cfg!(feature = "rpc-quota-resend-canary") {
            false
        } else if cfg!(feature = "rpc-quota-rerun-canary") {
            self.sessions[si].paid.iter().any(|p| p.seq == h.seq && p.seq != 0)
        } else {
            self.sessions[si].rerun_unpaid(h.seq, now, rerun, self.cfg.retries)
        };
        if !budgets.is_empty() && !paid {
            if !self.sessions[si].spend(budgets) {
                for c in desc.caps.iter().take(made) {
                    self.release_minted(si, c.handle_word().unwrap_or(0));
                }
                self.journal.refuse(now, peer, session, h.seq, session, refuse_n);
                return self.reply_status(si, h, IdlError::Refused, false);
            }
            self.sessions[si].note_paid(h.seq, now);
        }

        desc.version = MSG_VERSION;
        desc.flags = 0;
        desc.badge = 0;
        desc.deadline = abs_deadline;
        desc.clock_id = 0;
        // The peer's label only restricts, so it is taken as told. The crossing is added whatever it says.
        desc.label |= LABEL_REMOTE;
        let saved = desc;
        let mut rc = match self.warrant(si, id, ep, now, h.seq, &grant) {
            Some(w) => self.host.call(w, &mut desc),
            None => Status::Refused.to_syscall_ret(),
        };
        // The warrant lapsed during the call. Derive a fresh one. The quota was already counted.
        if rc == Status::Refused.to_syscall_ret() || rc == Status::CapStale.to_syscall_ret() {
            if let Some(k) = self.warrant_slot(si, id, &grant) {
                self.host.close(self.sessions[si].warrants[k].handle);
                self.sessions[si].warrants[k].live = false;
            }
            if let Some(w) = self.warrant(si, id, ep, now, h.seq, &grant) {
                desc = saved;
                rc = self.host.call(w, &mut desc);
            }
        }

        let n = if rc == 0 {
            self.encode_reply(&desc)
        } else {
            let e = if rc == Status::PeerDied.to_syscall_ret() || rc == Status::Revoked.to_syscall_ret() {
                IdlError::PeerDied
            } else if rc == Status::Deadline.to_syscall_ret() {
                IdlError::DeadlineExpired
            } else {
                IdlError::Refused
            };
            put_status(e, &mut self.rsp)
        };
        self.finish_rep(si, h, n, dedupe);
    }

    /// The real server's answer, packed for the caller. A capability that is not a MemObj makes the answer `Refused`.
    /// The server's copies are closed once their pages are in the message.
    fn encode_reply(&mut self, d: &MsgDesc) -> usize {
        let mut wire = *d;
        let mut at = 0;
        let fits = (0..d.n_caps as usize).all(|k| {
            let c = d.caps[k];
            matches!(c.mode & !CAP_MODE_SAME_RIGHTS, CAP_MODE_DUP | CAP_MODE_MOVE)
        });
        let mut ok = fits;
        for c in wire.caps.iter_mut().take(d.n_caps as usize) {
            // The far side mints its own object and lends it under its own TTL.
            c.mode = CAP_MODE_MOVE | c.mode & CAP_MODE_SAME_RIGHTS;
            c.expiry_ns = 0;
            ok &= self.host.mo_size(c.handle_word().unwrap_or(0)).is_some();
        }
        if ok && put_desc(&wire, &mut self.rsp, &mut at).is_some() {
            for c in d.caps.iter().take(d.n_caps as usize) {
                let Some(size) = self.host.mo_size(c.handle_word().unwrap_or(0)) else { ok = false; break };
                if at + 4 + size > MSG_CAP {
                    ok = false;
                    break;
                }
                let Some(n) = self.host.mo_read(c.handle_word().unwrap_or(0), &mut self.rsp[at + 4..at + 4 + size]) else {
                    ok = false;
                    break;
                };
                self.rsp[at..at + 4].copy_from_slice(&(n as u32).to_le_bytes());
                at += 4 + n;
            }
        } else {
            ok = false;
        }
        for c in d.caps.iter().take(d.n_caps as usize) {
            self.host.close(c.handle_word().unwrap_or(0));
        }
        if ok { at } else { put_status(IdlError::Refused, &mut self.rsp) }
    }

    /// The export endpoint for `iface` is gone. Close what this node lent over it, stop granting it, and send each peer a sealed [`Kind::Revoke`].
    /// The peer drops the interface and the objects it re-minted, then acks. Silence past [`Rpc::set_revoke_bound`] breaks that session.
    /// Both sides record `Rule::RemoteRevoke`.
    pub fn revoke_export(&mut self, iface: u32) {
        let now = self.host.now_ns();
        for si in 0..MAX_SESSIONS {
            // A dialing session named this in its Hello. The check waits until the session is up.
            if self.sessions[si].state != State::Up || !self.sessions[si].grants(iface) {
                continue;
            }
            let closed = self.close_iface(si, iface);
            let s = &mut self.sessions[si];
            if let Some(k) = s.granted[..s.n_granted as usize].iter().position(|&g| g == iface) {
                s.n_granted -= 1;
                s.granted[k] = s.granted[s.n_granted as usize];
            }
            let Some(slot) = self.notices[si].iter().position(|n| !n.used) else {
                // A notice with no slot cannot be bounded, so the session is broken.
                self.break_session(si, true);
                continue;
            };
            self.next_notice += 1;
            let nonce = self.next_notice;
            self.notices[si][slot] = Notice { used: true, iface, nonce, sent_ns: now, tx_ns: now, closed };
            self.send_notice(si, nonce, iface);
        }
    }

    fn close_iface(&mut self, si: usize, iface: u32) -> u32 {
        let mut closed = 0;
        for k in 0..WARRANTS_MAX {
            let w = self.sessions[si].warrants[k];
            if w.live && w.iface == iface {
                self.host.close(w.handle);
                self.sessions[si].warrants[k].live = false;
                closed += 1;
            }
        }
        for k in 0..MINTED_CAP {
            let m = self.sessions[si].minted[k];
            if m.live && self.minted_iface[si][k] == iface {
                self.host.close(m.handle);
                self.sessions[si].minted[k].live = false;
                closed += 1;
            }
        }
        closed
    }

    fn send_notice(&mut self, si: usize, nonce: u64, iface: u32) {
        let (peer, id) = (self.sessions[si].peer, self.sessions[si].id);
        let h = self.header(Kind::Revoke, id, nonce);
        send_msg(&mut self.link, &mut self.tx, &mut self.sessions[si].chan, peer, &h, &iface.to_le_bytes());
    }

    /// The peer withdrew the interface named in `body`. Stop offering it, close objects re-minted from its replies
    /// (the lent copies die with them), and ack.
    /// A repeat finds nothing left and is acked the same way.
    fn on_revoke(&mut self, si: usize, h: &Header, body: &[u8]) {
        let Some(iface) = u32_le(body).filter(|&i| i != 0 && body.len() == 4) else { return };
        let (peer, id, epoch) = (self.sessions[si].peer, self.sessions[si].id, self.sessions[si].peer_epoch);
        let s = &mut self.sessions[si];
        let held = s.offers(iface);
        if let Some(k) = s.offered[..s.n_offered as usize].iter().position(|&o| o == iface) {
            s.n_offered -= 1;
            s.offered[k] = s.offered[s.n_offered as usize];
        }
        let mut closed = 0u64;
        for k in 0..MINTED_CAP {
            let m = self.sessions[si].minted[k];
            if m.live && self.minted_iface[si][k] == iface {
                self.host.close(m.handle);
                self.sessions[si].minted[k].live = false;
                closed += 1;
            }
        }
        if held || closed > 0 {
            let now = self.host.now_ns();
            self.journal.remote_revoke(now, peer, id, h.seq, [iface as u64, closed, epoch as u64]);
        }
        let r = self.header(Kind::RevokeAck, id, h.seq);
        send_msg(&mut self.link, &mut self.tx, &mut self.sessions[si].chan, peer, &r, &iface.to_le_bytes());
    }

    /// The peer carried out notice `h.seq`. As of `now`, that revocation is in effect.
    fn on_revoke_ack(&mut self, si: usize, h: &Header, body: &[u8], now: u64) {
        let Some(iface) = u32_le(body).filter(|_| body.len() == 4) else { return };
        let Some(k) = self.notices[si].iter().position(|n| n.used && n.nonce == h.seq && n.iface == iface) else { return };
        let n = self.notices[si][k];
        self.notices[si][k] = NO_NOTICE;
        let (peer, id, epoch) = (self.sessions[si].peer, self.sessions[si].id, self.sessions[si].peer_epoch);
        self.journal.remote_revoke(now, peer, id, n.nonce, [iface as u64, n.closed as u64, epoch as u64]);
    }

    /// Resend the notices for session `si` that are due.
    /// `false` if the bound ran out and the session was broken.
    fn chase_notices(&mut self, si: usize, now: u64) -> bool {
        if self.sessions[si].state != State::Up {
            return false;
        }
        let bound = self.revoke_bound();
        for k in 0..IFACES_MAX {
            let n = self.notices[si][k];
            if !n.used {
                continue;
            }
            if now.saturating_sub(n.sent_ns) >= bound {
                let (peer, id, epoch) = (self.sessions[si].peer, self.sessions[si].id, self.sessions[si].peer_epoch);
                self.journal.remote_revoke_unconfirmed(now, peer, id, n.nonce, [n.iface as u64, n.closed as u64, epoch as u64]);
                self.break_session(si, true);
                return false;
            }
            if now.saturating_sub(n.tx_ns) >= self.cfg.rto_ns {
                self.notices[si][k].tx_ns = now;
                self.send_notice(si, n.nonce, n.iface);
            }
        }
        true
    }

    /// Withdraw any interface session `si` still grants whose endpoint this task no longer holds.
    /// A local server restart counts as a withdrawal. The peer is told, and learns the new endpoint only from a later handshake.
    fn check_exports(&mut self, si: usize) {
        let (ids, n, class) = {
            let s = &self.sessions[si];
            (s.granted, s.n_granted as usize, s.class)
        };
        for &id in &ids[..n] {
            let held = policy::find(self.catalog(), id)
                .and_then(|svc| self.policy.export(svc.name, &class))
                .is_some_and(|e| self.host.endpoint(e.index).is_some());
            if !held {
                self.revoke_export(id);
            }
        }
    }

    /// Housekeeping. The caller runs this about every `rto`.
    pub fn tick(&mut self) {
        let now = self.host.now_ns();
        for si in 0..MAX_SESSIONS {
            match self.sessions[si].state {
                State::Free => {}
                State::Dialing => {
                    if now.saturating_sub(self.sessions[si].probed_ns) >= self.cfg.rto_ns {
                        if self.sessions[si].hellos > self.cfg.retries {
                            self.sessions[si].clear();
                        } else {
                            self.sessions[si].hellos += 1;
                            self.sessions[si].probed_ns = now;
                            self.send_hello(si);
                        }
                    }
                }
                State::Up => {
                    self.sweep(si, now);
                    self.check_exports(si);
                    if !self.chase_notices(si, now) {
                        continue;
                    }
                    let s = &self.sessions[si];
                    // Still unconfirmed, so the Ping may have been lost. Retry on `rto`.
                    let every = if s.confirmed { self.cfg.ping_ns } else { self.cfg.rto_ns };
                    if now.saturating_sub(s.heard_ns.max(s.probed_ns)) >= every {
                        if s.probed_ns > s.heard_ns {
                            self.sessions[si].misses += 1;
                            if self.sessions[si].misses >= self.cfg.miss_limit {
                                self.break_session(si, true);
                                continue;
                            }
                        }
                        self.ping(si, now);
                    }
                }
            }
        }
        // A handshake the dialer never confirmed is dropped. A lost Ping is sent again.
        // A replayed Hello does not bring the handshake back.
        let lapse = self.cfg.ping_ns.max(self.cfg.rto_ns.saturating_mul(u64::from(self.cfg.retries) + 2));
        for p in self.pending.iter_mut().filter(|p| p.used) {
            if now.saturating_sub(p.born_ns) >= lapse {
                p.used = false;
                p.chan.clear();
            }
        }
        let nodes: [NodeId; crate::policy::PEERS_MAX] = {
            let mut a = [0; crate::policy::PEERS_MAX];
            for (i, n) in self.policy.nodes().enumerate() {
                a[i] = n;
            }
            a
        };
        for n in nodes.into_iter().filter(|&n| n != 0) {
            self.connect(n);
        }
    }

    fn sweep(&mut self, si: usize, now: u64) {
        for k in 0..WARRANTS_MAX {
            let w = self.sessions[si].warrants[k];
            if w.live && w.expiry_ns != 0 && w.expiry_ns <= now {
                self.host.close(w.handle);
                self.sessions[si].warrants[k].live = false;
            }
        }
        for k in 0..MINTED_CAP {
            let m = self.sessions[si].minted[k];
            if m.live && m.expiry_ns != 0 && m.expiry_ns <= now {
                self.host.close(m.handle);
                self.sessions[si].minted[k].live = false;
            }
        }
    }
}

/// Decimal digits of `v`, written into the tail of `out`.
fn dec(mut v: u32, out: &mut [u8; 10]) -> &[u8] {
    let mut i = out.len();
    loop {
        i -= 1;
        out[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            return &out[i..];
        }
    }
}
