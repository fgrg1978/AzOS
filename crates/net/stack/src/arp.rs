// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// ARP request/reply and a cache per interface.
///
/// The same address can be a different host on another link, and a flood on
/// one link must not evict another's gateway. `handle` uses the arrival MAC.
/// A question goes out on the route's link; only an unrouted destination falls
/// back to the caller's MAC. Eviction is least-recently inserted: `age` is an
/// insertion counter that `get` never refreshes.

use azos_sync::SpinLock;
use super::ethernet::{self, ETH_TYPE_ARP, MAC_BROADCAST};
use crate::ip::{self, IfIndex, MAX_IFS};
use wcet_macro::wcet;

/// Kconfig `ARP_CACHE_SIZE` (default 16).
pub const ARP_CACHE_SIZE: usize = azos_limits::ARP_CACHE_SIZE;

/// Number of outstanding ARP requests we remember (see `ARP_PENDING`).
/// Sized above `ARP_CACHE_SIZE / 2`: the only in-tree requesters are
/// `ip::send` on a cache miss and `tcp::connect_with_yield`, so a handful of
/// concurrent resolutions is the realistic worst case. Kconfig
/// `ARP_PENDING_SIZE` (default 8).
const ARP_PENDING_SIZE: usize = azos_limits::ARP_PENDING_SIZE;

/// How long an outstanding request stays eligible to be answered: 5 seconds,
/// derived from `TIMER_FREQ` so it stays 5 real seconds on every board (the
/// clock is 10 MHz on QEMU, 4 MHz on VF2, 24 MHz on K1, 1 GHz on aarch64 —
/// `platform.rs` — not a fixed 10 MHz).
///
/// Bounded on purpose: without expiry, one request for an address would leave
/// a permanent licence for anyone on the segment to overwrite that entry at a
/// moment of their choosing.  5 s is orders of magnitude above a LAN ARP RTT
/// (tens of µs on hardware, low ms under QEMU TCG) and still short enough that
/// the window is closed long before an attacker can react to seeing the
/// request on the wire.
const ARP_PENDING_TTL_TICKS: u64 = 5 * azos_time::TIMER_FREQ;

const ARP_HARDWARE_ETHERNET: u16 = 1;
const ARP_PROTO_IP:          u16 = 0x0800;
const ARP_HLEN_ETH:          u8  = 6;
const ARP_PLEN_IP:           u8  = 4;
const ARP_OP_REQUEST:        u16 = 1;
const ARP_OP_REPLY:          u16 = 2;

#[repr(C, packed)]
struct ArpPkt {
    htype:    [u8; 2],
    ptype:    [u8; 2],
    hlen:     u8,
    plen:     u8,
    oper:     [u8; 2],
    sha:      [u8; 6],  // sender MAC
    spa:      [u8; 4],  // sender IP
    tha:      [u8; 6],  // target MAC
    tpa:      [u8; 4],  // target IP
}

const ARP_PKT_SIZE: usize = core::mem::size_of::<ArpPkt>();

#[derive(Clone, Copy)]
pub struct ArpEntry {
    pub ip:    [u8; 4],
    pub mac:   [u8; 6],
    pub valid: bool,
    pub age:   u32,
    /// Learned from an answer to a question WE asked (or written by the
    /// kernel through [`insert`]), as opposed to picked up from somebody
    /// else's request. Eviction spends unsolicited entries first — see
    /// [`ArpCache::learn_unsolicited`].
    pub solicited: bool,
    /// CLINT ticks when this entry was last CONFIRMED solicited (a real
    /// request/reply round trip, or the kernel's own [`insert`]) — NUD-style
    /// reachable-time aging. `0` for an entry that has never been solicited
    /// (an unsolicited-only entry has no reachable-time claim to make in the
    /// first place; [`get_solicited`](ArpCache::get_solicited) already
    /// refuses those regardless of this field).
    pub verified_at: u64,
}

impl ArpEntry {
    pub const fn new() -> Self {
        ArpEntry {
            ip: [0; 4], mac: [0; 6], valid: false, age: 0, solicited: false,
            verified_at: 0,
        }
    }
}

/// How long a solicited entry stays "fresh" before a caller about to reuse
/// it fires a re-verification probe (Linux's NUD `base_reachable_time`,
/// which is 30 s ± randomization; this is the same 30 s, derived from
/// `TIMER_FREQ` like `tcp.rs`'s `KEEPALIVE_INTERVAL_TICKS` so it stays 30
/// real seconds on every board).
///
/// The entry is not thrown away at this age — a NIC does not usually change
/// mid-flow — it is used (Linux's STALE state: still reachable-looking) and
/// re-verified in the background at the same time, on the theory that most
/// robots reuse the same companion/gateway for a session far longer than this.
const ARP_REACHABLE_TICKS: u64 = 30 * azos_time::TIMER_FREQ;

/// The ARP cache as a data structure, independent of the machine's live one.
///
/// Public so a benchmark can exercise this layout on its own stack. `insert`
/// into the live table evicts real bindings, including the gateway, while
/// `net-poll` is running.
pub struct ArpCache {
    entries: [ArpEntry; ARP_CACHE_SIZE],
    tick:    u32,
}

impl ArpCache {
    /// An empty cache. `const` so the global can still be a `static`.
    pub const fn new() -> Self {
        ArpCache { entries: [ArpEntry::new(); ARP_CACHE_SIZE], tick: 0 }
    }

    /// MAC for `ip`, or `None`. What [`lookup`] does to the global one.
    pub fn get(&self, ip: &[u8; 4]) -> Option<[u8; 6]> {
        self.find(ip).map(|i| self.entries[i].mac)
    }

    /// Like [`get`], but only a SOLICITED entry counts — one we asked about
    /// and had answered through [`ArpCache::insert`] (or the kernel's own
    /// [`insert`]), never one [`learn_unsolicited`] planted from a request
    /// nobody asked. What [`lookup_solicited`] does to the global one; see
    /// its doc for why a caller would want this instead of [`get`].
    pub fn get_solicited(&self, ip: &[u8; 4]) -> Option<[u8; 6]> {
        self.find(ip).filter(|&i| self.entries[i].solicited).map(|i| self.entries[i].mac)
    }

    /// Like [`get_solicited`], but also reports whether the entry is due
    /// for NUD-style re-verification: `(mac, is_stale)`, `is_stale` true
    /// once `now - verified_at >= ARP_REACHABLE_TICKS`. What
    /// [`lookup_solicited_verified`] uses to decide whether to fire a
    /// probe alongside the (still returned) cached MAC.
    pub fn get_solicited_with_age(&self, ip: &[u8; 4], now: u64) -> Option<([u8; 6], bool)> {
        self.find(ip).filter(|&i| self.entries[i].solicited).map(|i| {
            let stale = now.saturating_sub(self.entries[i].verified_at) >= ARP_REACHABLE_TICKS;
            (self.entries[i].mac, stale)
        })
    }

    /// Drop the binding for `ip`, if any. What [`forget`] does to the
    /// global one.
    pub fn remove(&mut self, ip: &[u8; 4]) {
        if let Some(i) = self.find(ip) {
            self.entries[i] = ArpEntry::new();
        }
    }

    fn find(&self, ip: &[u8; 4]) -> Option<usize> {
        for i in 0..ARP_CACHE_SIZE {
            if self.entries[i].valid && &self.entries[i].ip == ip {
                return Some(i);
            }
        }
        None
    }

    /// Insert or update a TRUSTED binding — an answer to our own question, or
    /// the kernel itself — evicting when full.
    ///
    /// Eviction spends an unsolicited entry before a solicited one, oldest
    /// first within each class. Without that preference a peer that filled
    /// the free slots with unsolicited junk would make the NEXT legitimate
    /// resolution evict the gateway, which was inserted at boot and is
    /// therefore always the oldest entry in the table.
    pub fn insert(&mut self, ip: [u8; 4], mac: [u8; 6]) {
        // Wall clock, not `self.tick` (an insertion counter). A reset leaves 0,
        // which reads as ancient, so a fresh test cache re-verifies.
        let now = azos_time::now();
        if let Some(i) = self.find(&ip) {
            self.entries[i].mac = mac;
            self.entries[i].age = self.tick;
            self.entries[i].solicited = true;
            self.entries[i].verified_at = now;
            self.tick = self.tick.wrapping_add(1);
            return;
        }
        let idx = self.free_slot().unwrap_or_else(|| {
            (0..ARP_CACHE_SIZE)
                .filter(|&i| !self.entries[i].solicited)
                .min_by_key(|&i| self.entries[i].age)
                .or_else(|| (0..ARP_CACHE_SIZE).min_by_key(|&i| self.entries[i].age))
                .unwrap_or(0)
        });
        self.entries[idx] = ArpEntry {
            ip, mac, valid: true, age: self.tick, solicited: true, verified_at: now,
        };
        self.tick = self.tick.wrapping_add(1);
    }

    fn free_slot(&self) -> Option<usize> {
        (0..ARP_CACHE_SIZE).find(|&i| !self.entries[i].valid)
    }

    /// Learn a binding nobody asked for: the sender of a request for us.
    /// Never overwrites a different MAC, never evicts.
    ///
    /// Anyone on the segment can send a request with any `spa`. Overwrite would
    /// retarget the gateway and flush `arp_resolved`'s queue there; eviction
    /// would drop the entries in constant use, since `get` never refreshes
    /// `age`. A conflicting MAC is [`UnsolicitedLearn::Conflict`]: `handle`
    /// asks, so a real NIC change wins the pending race instead of one frame.
    pub fn learn_unsolicited(&mut self, ip: [u8; 4], mac: [u8; 6]) -> UnsolicitedLearn {
        if let Some(i) = self.find(&ip) {
            if self.entries[i].mac != mac {
                return UnsolicitedLearn::Conflict;
            }
            self.entries[i].age = self.tick;
            self.tick = self.tick.wrapping_add(1);
            return UnsolicitedLearn::Confirmed;
        }
        match self.free_slot() {
            Some(idx) => {
                self.entries[idx] = ArpEntry {
                    ip, mac, valid: true, age: self.tick, solicited: false, verified_at: 0,
                };
                self.tick = self.tick.wrapping_add(1);
                UnsolicitedLearn::Learned
            }
            None => UnsolicitedLearn::NoRoom,
        }
    }
}

/// What [`ArpCache::learn_unsolicited`] did with a binding nobody asked for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UnsolicitedLearn {
    /// New address, free slot: cached.
    Learned,
    /// Already cached with this very MAC: nothing to change.
    Confirmed,
    /// Already cached with a DIFFERENT MAC: refused, and worth verifying.
    Conflict,
    /// New address, no free slot: refused. Nothing we asked about is evicted.
    NoRoom,
}

/// One cache per interface, indexed by `ifindex - 1`.
static ARP_TABLES: [SpinLock<ArpCache>; MAX_IFS] =
    [const { SpinLock::new(ArpCache::new()) }; MAX_IFS];

/// The cache of link `ifindex`; `None` for 0 or a number past the table.
fn table(ifindex: IfIndex) -> Option<&'static SpinLock<ArpCache>> {
    ARP_TABLES.get((ifindex as usize).checked_sub(1)?)
}

/// The link a question about `ip` is asked on, with that link's MAC and
/// address: the one the route to `ip` leaves by. The caller's own MAC and
/// address stand in only when no route covers `ip`, and then only if they
/// belong to an interface. A caller that holds the primary's MAC (TCP) asking
/// about a peer on the second link would otherwise look in, and ask on, the
/// wrong link, and wait out its whole budget for an answer that arrives on the
/// right one.
fn question_link(our_mac: &[u8; 6], our_ip: &[u8; 4], ip: &[u8; 4])
    -> Option<(IfIndex, [u8; 6], [u8; 4])>
{
    match ip::route(ip) {
        Some(e) => Some((e.ifindex, e.iface.mac, e.iface.ip)),
        None => ip::iface_by_mac(our_mac).map(|n| (n, *our_mac, *our_ip)),
    }
}

/// The link that reaches `ip` (the route table's answer): how a caller that
/// holds only an address names a cache.
fn link_for(ip: &[u8; 4]) -> Option<IfIndex> {
    ip::route(ip).map(|e| e.ifindex)
}

/// One address we have asked about and not yet had answered.
#[derive(Clone, Copy)]
struct PendingArp {
    ip:    [u8; 4],
    sent:  u64,   // CLINT tick when the request went out
    valid: bool,
}

impl PendingArp {
    const fn new() -> Self {
        PendingArp { ip: [0; 4], sent: 0, valid: false }
    }
}

/// Addresses with an ARP request outstanding.
///
/// `tpa == our_ip` is true of any reply addressed to us. Without this table
/// one reply with `spa` set to the gateway rewrites that entry. A reply is
/// learned only if it answers a question we asked, recently.
static ARP_PENDING: [SpinLock<[PendingArp; ARP_PENDING_SIZE]>; MAX_IFS] =
    [const { SpinLock::new([PendingArp::new(); ARP_PENDING_SIZE]) }; MAX_IFS];

/// The outstanding-request table of link `ifindex`: a question asked on one
/// link is not answerable from another.
fn pending(ifindex: IfIndex) -> Option<&'static SpinLock<[PendingArp; ARP_PENDING_SIZE]>> {
    ARP_PENDING.get((ifindex as usize).checked_sub(1)?)
}

/// Record that we have just asked for `ip`.
///
/// Re-asking for the same address refreshes its timestamp rather than
/// consuming a second slot (`ip::send` fires a request on every cache miss,
/// so a stalled resolution would otherwise evict every other pending entry).
fn record_pending(ifindex: IfIndex, ip: &[u8; 4], now: u64) {
    let Some(p) = pending(ifindex) else { return };
    let mut p = p.lock();
    for i in 0..ARP_PENDING_SIZE {
        if p[i].valid && &p[i].ip == ip {
            p[i].sent = now;
            return;
        }
    }
    // Free slot, else the oldest — an expired or stale question is the one we
    // care least about keeping.
    let mut free = None;
    for i in 0..ARP_PENDING_SIZE {
        if !p[i].valid { free = Some(i); break; }
    }
    let idx = match free {
        Some(i) => i,
        None => {
            let mut best = 0usize;
            for i in 1..ARP_PENDING_SIZE {
                if p[i].sent < p[best].sent { best = i; }
            }
            best
        }
    };
    p[idx] = PendingArp { ip: *ip, sent: now, valid: true };
}

/// Whether a question about `ip` is outstanding and fresh.
///
/// Rate-limits the probe `handle` sends on a conflict: a peer repeating it
/// every frame would otherwise make us broadcast a request per frame.
fn pending_is_fresh(ifindex: IfIndex, ip: &[u8; 4], now: u64) -> bool {
    let Some(p) = pending(ifindex) else { return false };
    let p = p.lock();
    (0..ARP_PENDING_SIZE).any(|i| {
        p[i].valid && &p[i].ip == ip && now.saturating_sub(p[i].sent) < ARP_PENDING_TTL_TICKS
    })
}

/// Consume the outstanding question for `ip`. True only if it is still fresh.
///
/// `valid` is cleared under the lock even when the question has expired, so a
/// late reply cannot be replayed and a second hart cannot observe it twice.
/// Inbound requests are a different path (RFC 826): they do not come through here.
fn take_pending(ifindex: IfIndex, ip: &[u8; 4], now: u64) -> bool {
    let Some(p) = pending(ifindex) else { return false };
    let mut p = p.lock();
    for i in 0..ARP_PENDING_SIZE {
        if p[i].valid && &p[i].ip == ip {
            let fresh = now.saturating_sub(p[i].sent) < ARP_PENDING_TTL_TICKS;
            p[i].valid = false;
            return fresh;
        }
    }
    false
}

/// Look up a MAC address for an IP in the ARP cache.
#[wcet(10_us)]
pub fn lookup(ip: &[u8; 4]) -> Option<[u8; 6]> {
    lookup_on(link_for(ip)?, ip)
}

/// [`lookup`] in the cache of link `ifindex`: what `ip::send` asks, since it
/// has already chosen the link. (No WCET point of its own: `ip::send`'s covers
/// it, and a new point renumbers `wcet_points.json` for everyone.)
pub fn lookup_on(ifindex: IfIndex, ip: &[u8; 4]) -> Option<[u8; 6]> {
    table(ifindex)?.lock().get(ip)
}

/// [`lookup`], ignoring a binding [`learn_unsolicited`] planted.
///
/// A dial that trusted [`lookup`] would send its SYN to whoever forged a
/// request first, with no question asked. This forces a solicited request.
/// An on-link attacker who answers faster than the real host still wins:
/// RFC 826 authenticates nothing.
#[wcet(10_us)]
pub fn lookup_solicited(ip: &[u8; 4]) -> Option<[u8; 6]> {
    table(link_for(ip)?)?.lock().get_solicited(ip)
}

/// [`lookup_solicited`] for a caller about to open a connection.
///
/// A solicited entry past [`ARP_REACHABLE_TICKS`] is still returned — refusing
/// it would make every dial after a quiet stretch pay a round trip — and a
/// unicast probe goes out with it, so a MAC that changed is corrected before
/// the next dial. [`pending_is_fresh`] stops a repeat dial from probing every call.
pub fn lookup_solicited_verified(
    our_mac: &[u8; 6], our_ip: &[u8; 4], ip: &[u8; 4],
) -> Option<[u8; 6]> {
    let (ifindex, our_mac, our_ip) = question_link(our_mac, our_ip, ip)?;
    lookup_solicited_verified_on(ifindex, &our_mac, &our_ip, ip)
}

/// [`lookup_solicited_verified`] in the cache of link `ifindex`: what
/// `ip::send` asks, so a datagram never leaves for a MAC nobody was asked
/// about.
pub fn lookup_solicited_verified_on(
    ifindex: IfIndex, our_mac: &[u8; 6], our_ip: &[u8; 4], ip: &[u8; 4],
) -> Option<[u8; 6]> {
    let now = azos_time::now();
    let found = table(ifindex)?.lock().get_solicited_with_age(ip, now);
    if let Some((mac, stale)) = found {
        if stale && !pending_is_fresh(ifindex, ip, now) {
            send_request_unicast(ifindex, our_mac, our_ip, ip, &mac);
        }
        return Some(mac);
    }
    None
}

/// A unicast ARP request: the same question [`send_request`] asks, sent
/// directly to `dst_mac` at the Ethernet layer instead of to the broadcast
/// address.
///
/// This is the NUD "probe" (Linux's `neigh_probe`, sent for a REACHABLE
/// entry about to age into STALE): a targeted re-check of one already-known
/// host, not a segment-wide broadcast for a re-check that only concerns one
/// of them. `record_pending` is the SAME table `send_request` uses, so the
/// reply — which the peer can now unicast straight back, since this frame
/// carried our own MAC — is learned through the ordinary solicited-reply
/// path in `handle`, refreshing `verified_at` exactly as a fresh resolution
/// would.
fn send_request_unicast(
    ifindex: IfIndex, our_mac: &[u8; 6], our_ip: &[u8; 4], target_ip: &[u8; 4], dst_mac: &[u8; 6],
) {
    record_pending(ifindex, target_ip, azos_time::now());

    let mut arp_buf = [0u8; ARP_PKT_SIZE];
    let pkt = unsafe { &mut *(arp_buf.as_mut_ptr() as *mut ArpPkt) };
    pkt.htype = ARP_HARDWARE_ETHERNET.to_be_bytes();
    pkt.ptype = ARP_PROTO_IP.to_be_bytes();
    pkt.hlen  = ARP_HLEN_ETH;
    pkt.plen  = ARP_PLEN_IP;
    pkt.oper  = ARP_OP_REQUEST.to_be_bytes();
    pkt.sha   = *our_mac;
    pkt.spa   = *our_ip;
    pkt.tha   = *dst_mac;
    pkt.tpa   = *target_ip;

    let mut frame = [0u8; ethernet::EthHdr::SIZE + ARP_PKT_SIZE];
    ethernet::build(&mut frame, dst_mac, our_mac, ETH_TYPE_ARP, &arp_buf);
    let _ = super::net_raw_send(&frame);
}

/// Insert or update an ARP cache entry.
/// Test-only: forget every learned address and every outstanding question.
///
/// Empty every cache and pending table. A test that leaves an entry makes the
/// next test's `ip::send` resolve instead of queue, and the counts depend on order.
pub fn cache_reset_for_test() {
    for t in &ARP_TABLES { *t.lock() = ArpCache::new(); }
    for p in &ARP_PENDING {
        let mut p = p.lock();
        for i in 0..ARP_PENDING_SIZE { p[i] = PendingArp::new(); }
    }
}

/// Insert or update a binding the kernel itself vouches for, on the link that
/// reaches `ip`. A no-op for an address no route covers.
pub fn insert(ip: [u8; 4], mac: [u8; 6]) {
    if let Some(ifindex) = link_for(&ip) {
        insert_on(ifindex, ip, mac);
    }
}

/// [`insert`] in the cache of link `ifindex`.
pub fn insert_on(ifindex: IfIndex, ip: [u8; 4], mac: [u8; 6]) {
    if let Some(t) = table(ifindex) {
        t.lock().insert(ip, mac);
    }
}

/// Drop the binding for `ip` from the cache of the link that reaches it: the
/// boot's conformance probe (Kconfig BOOT_SELFTESTS) takes back the entry its
/// hand-built request planted, so a real host at that address is not sent to
/// an invented MAC until the entry ages out.
pub fn forget(ip: &[u8; 4]) {
    if let Some(t) = link_for(ip).and_then(table) {
        t.lock().remove(ip);
    }
}

/// An ARP packet after the Ethernet header.
///
/// Learn `spa → sha` only for a request about our address, or a reply to a
/// question still in [`ARP_PENDING`]. `tpa == our_ip` is true of any reply
/// addressed to us.
pub fn handle(payload: &[u8], our_mac: &[u8; 6], our_ip: &[u8; 4]) {
    // The packet arrived on the link that owns `our_mac`; every cache and
    // question below is that link's. A MAC no interface holds is not ours.
    let Some(ifindex) = ip::iface_by_mac(our_mac) else { return };
    let Some(cache) = table(ifindex) else { return };
    if payload.len() < ARP_PKT_SIZE { return; }
    let pkt = unsafe { &*(payload.as_ptr() as *const ArpPkt) };

    // Fixed-header validation (RFC 826).  These four fields define what the
    // address fields *mean*; parsing `sha`/`spa` as a MAC/IPv4 pair without
    // checking them means trusting the sender's word for the layout.  Anything
    // that is not Ethernet/IPv4 with the canonical lengths is not something
    // this cache can represent, so it is dropped rather than reinterpreted.
    if u16::from_be_bytes(pkt.htype) != ARP_HARDWARE_ETHERNET { return; }
    if u16::from_be_bytes(pkt.ptype) != ARP_PROTO_IP          { return; }
    if pkt.hlen != ARP_HLEN_ETH || pkt.plen != ARP_PLEN_IP    { return; }

    let op   = u16::from_be_bytes(pkt.oper);
    let tpa  = &pkt.tpa;
    let spa  = &pkt.spa;
    let sha  = &pkt.sha;

    // Reject obviously bogus senders: 0.0.0.0 and 255.255.255.255 must
    // never be cached, and the broadcast/multicast MAC bits must be 0
    // (an ARP source-MAC with the multicast bit is RFC-illegal).
    let zero_ip       = [0u8; 4];
    let broadcast_ip  = [0xff; 4];
    let mcast_mac_bit = sha[0] & 0x01;
    if spa[0] == 0 || *spa == broadcast_ip || mcast_mac_bit != 0 {
        return;
    }
    // Nor may the sender claim to be us, be a group or loopback address, or
    // carry an all-zero or our own MAC. A claim on OUR address would
    // otherwise be learned as an entry for our own IP (pointing at the
    // claimant) and answered like a neighbour; a group or loopback IP, or a
    // null MAC, names no neighbour at all.
    if (*our_ip != zero_ip && spa == our_ip)
        || spa[0] >= 224 || spa[0] == 127
        || *sha == [0u8; 6] || sha == our_mac
    {
        return;
    }

    // Only learn the sender if:
    //   - they're requesting OUR IP (legitimate question — we'll reply,
    //     so we want their MAC to send the reply), OR
    //   - they're answering a question we asked: the reply is addressed to us
    //     AND `spa` matches a live entry in `ARP_PENDING`.
    // Gratuitous ARPs, and replies for IPs we never queried, are ignored.
    // An unconfigured host (0.0.0.0) holds no address anyone can ask about or
    // answer to, so neither arm may match on `tpa == 0.0.0.0`.
    let configured        = *our_ip != zero_ip;
    let is_request_for_us = configured && op == ARP_OP_REQUEST && tpa == our_ip;
    let is_reply_to_us    = configured && op == ARP_OP_REPLY   && tpa == our_ip;
    // Set when this frame taught us a MAC, so the transmit queue is drained
    // OUTSIDE the cache's critical section below. Draining sends frames
    // through `net_raw_send`, which takes the driver's lock; doing that under
    // the ARP table would nest the NIC beneath the cache for the length of a
    // transmit. Same discipline as `channel_destroy` releasing the pool before
    // it orphans.
    let mut learned: Option<([u8; 4], [u8; 6])> = None;
    let mut verify = false;
    if is_request_for_us {
        // Unsolicited: may fill a free slot, may never overwrite or evict —
        // see `ArpCache::learn_unsolicited`.
        let outcome = cache.lock().learn_unsolicited(*spa, *sha);
        match outcome {
            UnsolicitedLearn::Learned  => learned = Some((*spa, *sha)),
            UnsolicitedLearn::Conflict => verify = true,
            UnsolicitedLearn::Confirmed | UnsolicitedLearn::NoRoom => {}
        }
    } else if is_reply_to_us {
        // `take_pending` also retires the request, so the same answer cannot
        // be replayed later to overwrite the entry.
        let now = azos_time::now();
        if take_pending(ifindex, spa, now) {
            cache.lock().insert(*spa, *sha);
            learned = Some((*spa, *sha));
        }
    }
    // A frame held for want of this MAC can now leave. Also on the REQUEST
    // arm, not just the reply: a peer that asks us a question has told us its
    // address just as surely as one that answers ours, and refusing to use it
    // would keep a packet queued behind an ARP round trip we no longer need.
    if let Some((ip, mac)) = learned {
        ip::arp_resolved(ifindex, &ip, &mac);
        // a task resolving this address (`tcp::resolve_peer_mac`) looks
        // again now. No lock is held here.
        crate::wait::ARP_WAITERS.notify();
    }

    // A request claimed a different MAC for an address we already hold. Ask
    // the question ourselves: the genuine owner answers through `ARP_PENDING`,
    // and only that answer may change the binding. Not re-asked while an
    // earlier question is still fresh, so repeating the conflict costs the
    // sender a frame per frame and the robot one request per TTL.
    if verify && !pending_is_fresh(ifindex, spa, azos_time::now()) {
        send_request_on(ifindex, our_mac, our_ip, spa);
    }

    if !is_request_for_us { return; }

    // Answered even when nothing was learned: the reply goes to `sha`
    // straight from the frame and does not need the cache.
    send_reply(our_mac, our_ip, sha, spa);
}

/// Send an ARP request for `target_ip`.
///
/// Also records the question in `ARP_PENDING`: `handle` will only learn a
/// reply for an address that appears there, so every requester must come
/// through this function for resolution to work.
pub fn send_request(our_mac: &[u8; 6], our_ip: &[u8; 4], target_ip: &[u8; 4]) {
    if let Some((ifindex, mac, addr)) = question_link(our_mac, our_ip, target_ip) {
        send_request_on(ifindex, &mac, &addr, target_ip);
    }
}

/// [`send_request`] on link `ifindex`, whose MAC and address are `our_mac`
/// and `our_ip`.
pub fn send_request_on(ifindex: IfIndex, our_mac: &[u8; 6], our_ip: &[u8; 4], target_ip: &[u8; 4]) {
    record_pending(ifindex, target_ip, azos_time::now());

    let mut arp_buf = [0u8; ARP_PKT_SIZE];
    let pkt = unsafe { &mut *(arp_buf.as_mut_ptr() as *mut ArpPkt) };
    pkt.htype = ARP_HARDWARE_ETHERNET.to_be_bytes();
    pkt.ptype = ARP_PROTO_IP.to_be_bytes();
    pkt.hlen  = ARP_HLEN_ETH;
    pkt.plen  = ARP_PLEN_IP;
    pkt.oper  = ARP_OP_REQUEST.to_be_bytes();
    pkt.sha   = *our_mac;
    pkt.spa   = *our_ip;
    pkt.tha   = [0u8; 6];
    pkt.tpa   = *target_ip;

    let mut frame = [0u8; ethernet::EthHdr::SIZE + ARP_PKT_SIZE];
    ethernet::build(&mut frame, &MAC_BROADCAST, our_mac, ETH_TYPE_ARP, &arp_buf);
    let _ = super::net_raw_send(&frame);
}

fn send_reply(our_mac: &[u8; 6], our_ip: &[u8; 4], dst_mac: &[u8; 6], dst_ip: &[u8; 4]) {
    let mut arp_buf = [0u8; ARP_PKT_SIZE];
    let pkt = unsafe { &mut *(arp_buf.as_mut_ptr() as *mut ArpPkt) };
    pkt.htype = ARP_HARDWARE_ETHERNET.to_be_bytes();
    pkt.ptype = ARP_PROTO_IP.to_be_bytes();
    pkt.hlen  = ARP_HLEN_ETH;
    pkt.plen  = ARP_PLEN_IP;
    pkt.oper  = ARP_OP_REPLY.to_be_bytes();
    pkt.sha   = *our_mac;
    pkt.spa   = *our_ip;
    pkt.tha   = *dst_mac;
    pkt.tpa   = *dst_ip;

    let mut frame = [0u8; ethernet::EthHdr::SIZE + ARP_PKT_SIZE];
    ethernet::build(&mut frame, dst_mac, our_mac, ETH_TYPE_ARP, &arp_buf);
    let _ = super::net_raw_send(&frame);
}

/// Print the ARP caches, one block per interface that has entries.
pub fn dump() {
    azos_records::kconsoleln!("[ARP] Cache:");
    for (n, t) in ARP_TABLES.iter().enumerate() {
        let t = t.lock();
        for i in 0..ARP_CACHE_SIZE {
            if t.entries[i].valid {
                let ip  = &t.entries[i].ip;
                let mac = &t.entries[i].mac;
                let name = ip::iface_name(n as IfIndex + 1);
                azos_records::kconsoleln!(
                    "[ARP]   {}{}  {}.{}.{}.{} -> {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                    core::str::from_utf8(&name[..3]).unwrap_or("?"), name[3] as char,
                    ip[0], ip[1], ip[2], ip[3],
                    mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
                );
            }
        }
    }
}
