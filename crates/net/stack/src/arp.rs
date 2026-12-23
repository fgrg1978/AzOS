// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// One ARP cache per interface. The same address can be a different host on another link, and a flood on one must not evict another's gateway.
/// `age` is an insertion counter that `get` never refreshes. A question goes out on the route's link. Only an unrouted destination falls back to the caller's MAC.

use core::sync::atomic::{AtomicU64, Ordering};
use azos_sync::SpinLock;
use super::ethernet::{self, ETH_TYPE_ARP, MAC_BROADCAST};
use crate::ip::{self, IfIndex, MAX_IFS};
use wcet_macro::wcet;

/// Kconfig `ARP_CACHE_SIZE` (default 16).
pub const ARP_CACHE_SIZE: usize = azos_limits::ARP_CACHE_SIZE;

/// Outstanding requests (Kconfig `ARP_PENDING_SIZE`, default 8), sized above half the cache: only a handful of resolutions run at once.
const ARP_PENDING_SIZE: usize = azos_limits::ARP_PENDING_SIZE;

/// An outstanding request stays answerable for 5 seconds (`TIMER_FREQ` ticks), so the window is 5 real seconds on every board.
/// The clock is 10 MHz on QEMU, 4 MHz on VF2, 24 MHz on K1, and 1 GHz on aarch64, not a fixed 10 MHz.
/// Without expiry, one request would leave a permanent licence for anyone on the segment to overwrite that entry whenever they choose. 5 s is far above a LAN ARP RTT (tens of µs on hardware, low ms under QEMU TCG) and still closes before someone can react to the request.
const ARP_PENDING_TTL_TICKS: u64 = 5 * azos_time::TIMER_FREQ;

const ARP_HARDWARE_ETHERNET: u16 = 1;
const ARP_PROTO_IP:          u16 = 0x0800;
const ARP_HLEN_ETH:          u8  = 6;
const ARP_PLEN_IP:           u8  = 4;
const ARP_OP_REQUEST:        u16 = 1;
const ARP_OP_REPLY:          u16 = 2;

// `sha`/`spa` are the sender MAC and IP. `tha`/`tpa` are the target.
#[repr(C, packed)]
struct ArpPkt {
    htype:    [u8; 2],
    ptype:    [u8; 2],
    hlen:     u8,
    plen:     u8,
    oper:     [u8; 2],
    sha:      [u8; 6],
    spa:      [u8; 4],
    tha:      [u8; 6],
    tpa:      [u8; 4],
}

const ARP_PKT_SIZE: usize = core::mem::size_of::<ArpPkt>();

#[derive(Clone, Copy)]
pub struct ArpEntry {
    pub ip:    [u8; 4],
    pub mac:   [u8; 6],
    pub valid: bool,
    pub age:   u32,
    /// Learned from an answer to a question we asked, or written by [`insert`]. Eviction spends the others first.
    pub solicited: bool,
    /// CLINT tick of the last solicited confirmation (a real round trip, or [`insert`]). `0` if this entry was never solicited.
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

/// How long a solicited entry stays fresh before a caller re-probes it: 30 s of `TIMER_FREQ` ticks (Linux NUD `base_reachable_time`, without the randomization).
/// Past that it is still used, like Linux's STALE state, and re-verified in the background.
const ARP_REACHABLE_TICKS: u64 = 30 * azos_time::TIMER_FREQ;

/// The cache layout on its own, so a benchmark can exercise it without evicting a live gateway out from under `net-poll`.
pub struct ArpCache {
    entries: [ArpEntry; ARP_CACHE_SIZE],
    tick:    u32,
}

impl ArpCache {
    /// Empty. `const` so the global can be a `static`.
    pub const fn new() -> Self {
        ArpCache { entries: [ArpEntry::new(); ARP_CACHE_SIZE], tick: 0 }
    }

    pub fn get(&self, ip: &[u8; 4]) -> Option<[u8; 6]> {
        self.find(ip).map(|i| self.entries[i].mac)
    }

    /// [`get`], but an entry [`learn_unsolicited`] planted does not count.
    pub fn get_solicited(&self, ip: &[u8; 4]) -> Option<[u8; 6]> {
        self.find(ip).filter(|&i| self.entries[i].solicited).map(|i| self.entries[i].mac)
    }

    /// [`get_solicited`] plus whether `now - verified_at` has reached [`ARP_REACHABLE_TICKS`].
    pub fn get_solicited_with_age(&self, ip: &[u8; 4], now: u64) -> Option<([u8; 6], bool)> {
        self.find(ip).filter(|&i| self.entries[i].solicited).map(|i| {
            let stale = now.saturating_sub(self.entries[i].verified_at) >= ARP_REACHABLE_TICKS;
            (self.entries[i].mac, stale)
        })
    }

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

    /// A trusted binding: an answer to our own question, or the kernel. Evicts an unsolicited entry before a solicited one, oldest first.
    /// Without that order, a table filled with unsolicited junk makes the next resolution drop the gateway, which was inserted first and is therefore the oldest.
    pub fn insert(&mut self, ip: [u8; 4], mac: [u8; 6]) {
        // Wall clock, not `self.tick`. A reset leaves 0, which reads as ancient, so a fresh test cache re-verifies.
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

    /// A binding nobody asked for. Never overwrites a different MAC and never evicts: anyone on the segment can set `spa`.
    /// A conflicting MAC is [`UnsolicitedLearn::Conflict`], so `handle` asks and a real NIC change wins that race instead of one frame.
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
    Learned,
    Confirmed,
    /// Already cached under a different MAC. Refused, and worth a question of our own.
    Conflict,
    /// No free slot. Refused, and nothing we asked about is evicted.
    NoRoom,
}

static ARP_TABLES: [SpinLock<ArpCache>; MAX_IFS] =
    [const { SpinLock::new(ArpCache::new()) }; MAX_IFS];

/// The cache of link `ifindex` (stored at `ifindex - 1`). `None` for 0 or past the table.
fn table(ifindex: IfIndex) -> Option<&'static SpinLock<ArpCache>> {
    ARP_TABLES.get((ifindex as usize).checked_sub(1)?)
}

/// Where a question about `ip` is asked: the route's link, or the caller's own interface when no route covers `ip`.
/// A caller holding another link's MAC would otherwise ask on the wrong link, and wait out the budget for an answer that arrives on the right one.
fn question_link(our_mac: &[u8; 6], our_ip: &[u8; 4], ip: &[u8; 4])
    -> Option<(IfIndex, [u8; 6], [u8; 4])>
{
    match ip::route(ip) {
        Some(e) => Some((e.ifindex, e.iface.mac, e.iface.ip)),
        None => ip::iface_by_mac(our_mac).map(|n| (n, *our_mac, *our_ip)),
    }
}

/// The route's interface for `ip`, for a caller that holds only an address.
fn link_for(ip: &[u8; 4]) -> Option<IfIndex> {
    ip::route(ip).map(|e| e.ifindex)
}

/// One address we have asked about and not yet had answered. `sent` is the CLINT tick when the request went out.
#[derive(Clone, Copy)]
struct PendingArp {
    ip:    [u8; 4],
    sent:  u64,
    valid: bool,
}

impl PendingArp {
    const fn new() -> Self {
        PendingArp { ip: [0; 4], sent: 0, valid: false }
    }
}

/// Questions asked and not yet answered, per link. A reply is learned only when it matches one, and only while it is fresh.
/// `tpa == our_ip` is true of every reply addressed to us, so without this table one reply can rewrite the gateway.
static ARP_PENDING: [SpinLock<[PendingArp; ARP_PENDING_SIZE]>; MAX_IFS] =
    [const { SpinLock::new([PendingArp::new(); ARP_PENDING_SIZE]) }; MAX_IFS];

/// Outstanding questions of link `ifindex`. A question asked on one link is not answerable from another.
fn pending(ifindex: IfIndex) -> Option<&'static SpinLock<[PendingArp; ARP_PENDING_SIZE]>> {
    ARP_PENDING.get((ifindex as usize).checked_sub(1)?)
}

/// Note that we just asked for `ip`. Asking again refreshes the time instead of taking a second slot, so a miss on every send cannot fill the table.
fn record_pending(ifindex: IfIndex, ip: &[u8; 4], now: u64) {
    let Some(p) = pending(ifindex) else { return };
    let mut p = p.lock();
    for i in 0..ARP_PENDING_SIZE {
        if p[i].valid && &p[i].ip == ip {
            p[i].sent = now;
            return;
        }
    }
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

/// A question about `ip` is still inside [`ARP_PENDING_TTL_TICKS`]. Limits the conflict probe to one per window.
fn pending_is_fresh(ifindex: IfIndex, ip: &[u8; 4], now: u64) -> bool {
    let Some(p) = pending(ifindex) else { return false };
    let p = p.lock();
    (0..ARP_PENDING_SIZE).any(|i| {
        p[i].valid && &p[i].ip == ip && now.saturating_sub(p[i].sent) < ARP_PENDING_TTL_TICKS
    })
}

/// Consume the question for `ip`. True only while it is still fresh.
/// `valid` is cleared even when the question has expired, so a late reply cannot be replayed and a second hart cannot observe it twice.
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

/// MAC for `ip` on the route's link, if one is cached.
#[wcet(10_us)]
pub fn lookup(ip: &[u8; 4]) -> Option<[u8; 6]> {
    lookup_on(link_for(ip)?, ip)
}

/// [`lookup`] in the cache of link `ifindex`. No WCET point of its own: `ip::send`'s covers it, and a new point renumbers `wcet_points.json`.
pub fn lookup_on(ifindex: IfIndex, ip: &[u8; 4]) -> Option<[u8; 6]> {
    table(ifindex)?.lock().get(ip)
}

/// [`lookup`], ignoring a binding [`learn_unsolicited`] planted. A dial that trusted [`lookup`] would SYN whoever forged a request first.
/// An on-link attacker who answers faster than the real host still wins: RFC 826 authenticates nothing.
#[wcet(10_us)]
pub fn lookup_solicited(ip: &[u8; 4]) -> Option<[u8; 6]> {
    table(link_for(ip)?)?.lock().get_solicited(ip)
}

/// [`lookup_solicited`] for a caller about to open a connection. A stale entry is still returned, and a unicast probe goes out with it.
/// Refusing the stale entry would make every dial after a quiet stretch pay a round trip. [`pending_is_fresh`] stops a repeat dial from probing every call.
pub fn lookup_solicited_verified(
    our_mac: &[u8; 6], our_ip: &[u8; 4], ip: &[u8; 4],
) -> Option<[u8; 6]> {
    let (ifindex, our_mac, our_ip) = question_link(our_mac, our_ip, ip)?;
    lookup_solicited_verified_on(ifindex, &our_mac, &our_ip, ip)
}

/// [`lookup_solicited_verified`] on link `ifindex`, so a datagram is not sent to a MAC nobody was asked about.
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

/// A unicast request to `dst_mac`: a re-check of one known host, not a broadcast.
/// Recorded in the same table as [`send_request`], so the reply refreshes `verified_at` through `handle`.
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

/// Test-only: clear every cache and every outstanding question. A leftover entry makes the next test's `ip::send` resolve instead of queue.
pub fn cache_reset_for_test() {
    for t in &ARP_TABLES { *t.lock() = ArpCache::new(); }
    for d in &DEFENDED_AT { d.store(0, Ordering::Relaxed); }
    for p in &ARP_PENDING {
        let mut p = p.lock();
        for i in 0..ARP_PENDING_SIZE { p[i] = PendingArp::new(); }
    }
}

/// A binding the kernel itself vouches for, on the link that reaches `ip`. No route, no change.
pub fn insert(ip: [u8; 4], mac: [u8; 6]) {
    if let Some(ifindex) = link_for(&ip) {
        insert_on(ifindex, ip, mac);
    }
}

pub fn insert_on(ifindex: IfIndex, ip: [u8; 4], mac: [u8; 6]) {
    if let Some(t) = table(ifindex) {
        t.lock().insert(ip, mac);
    }
}

/// Drop `ip` from the cache of the link that reaches it. The boot probe (Kconfig `BOOT_SELFTESTS`) takes back the entry its hand-built request planted, so a real host is not sent to an invented MAC.
pub fn forget(ip: &[u8; 4]) {
    if let Some(t) = link_for(ip).and_then(table) {
        t.lock().remove(ip);
    }
}

/// RFC 5227 §2.4: an address claimed by another is defended at most this often.
const DEFEND_TICKS: u64 = 10 * azos_time::TIMER_FREQ;

/// When each interface last answered a claim on its address. 0: never.
static DEFENDED_AT: [AtomicU64; MAX_IFS] = [const { AtomicU64::new(0) }; MAX_IFS];

/// Say on link `ifindex` that its address is at its MAC, so a peer that knows another MAC, or holds the address too, hears it (RFC 5227 §2.3).
pub fn announce(ifindex: IfIndex) {
    if let Some(i) = ip::iface_get(ifindex).filter(|i| i.attached() && i.addressed()) {
        broadcast_request(&i.mac, &i.ip, &i.ip);
    }
}

/// `claimant` says it has the address of `ifindex`. A station that believes it sends its stop there.
fn defend(ifindex: IfIndex, claimant: &[u8; 6]) {
    let Some(i) = ip::iface_get(ifindex).filter(|i| i.addressed()) else { return };
    // Two NICs of this node on one link hear each other.
    if ip::iface_by_mac(claimant).is_some() { return; }
    let Some(last) = DEFENDED_AT.get(ifindex as usize - 1) else { return };
    let now = azos_time::now();
    let before = last.load(Ordering::Relaxed);
    if before != 0 && now.saturating_sub(before) < DEFEND_TICKS { return; }
    if last.compare_exchange(before, now.max(1), Ordering::Relaxed, Ordering::Relaxed).is_err() { return; }
    azos_records::kwarn!("[ARP] {}.{}.{}.{} is ours, and {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} claims it",
        i.ip[0], i.ip[1], i.ip[2], i.ip[3],
        claimant[0], claimant[1], claimant[2], claimant[3], claimant[4], claimant[5]);
    announce(ifindex);
}

/// A host about to take the address of `ifindex` asks for it with no address of its own (RFC 5227 §2.5). It hears that the address is taken, and nothing is learned from it.
fn answer_probe(ifindex: IfIndex, prober: &[u8; 6]) {
    let Some(i) = ip::iface_get(ifindex).filter(|i| i.addressed()) else { return };
    if ip::iface_by_mac(prober).is_none() {
        send_reply(&i.mac, &i.ip, prober, &[0; 4]);
    }
}

/// An ARP packet after the Ethernet header. Learn `spa` to `sha` only for a request for our address, or a reply to a question still in [`ARP_PENDING`].
pub fn handle(payload: &[u8], our_mac: &[u8; 6], our_ip: &[u8; 4]) {
    // The packet arrived on the link that owns `our_mac`. A MAC no interface holds is not ours.
    let Some(ifindex) = ip::iface_by_mac(our_mac) else { return };
    let Some(cache) = table(ifindex) else { return };
    if payload.len() < ARP_PKT_SIZE { return; }
    let pkt = unsafe { &*(payload.as_ptr() as *const ArpPkt) };

    // RFC 826: these four fields say what the addresses mean. Anything that is not Ethernet/IPv4 at the canonical lengths is not an entry this cache can store.
    if u16::from_be_bytes(pkt.htype) != ARP_HARDWARE_ETHERNET { return; }
    if u16::from_be_bytes(pkt.ptype) != ARP_PROTO_IP          { return; }
    if pkt.hlen != ARP_HLEN_ETH || pkt.plen != ARP_PLEN_IP    { return; }

    let op   = u16::from_be_bytes(pkt.oper);
    let tpa  = &pkt.tpa;
    let spa  = &pkt.spa;
    let sha  = &pkt.sha;

    // Never cache 0.0.0.0 or 255.255.255.255, nor a source MAC with the multicast bit set.
    let zero_ip       = [0u8; 4];
    let broadcast_ip  = [0xff; 4];
    let mcast_mac_bit = sha[0] & 0x01;
    if *spa == zero_ip {
        if op == ARP_OP_REQUEST && *our_ip != zero_ip && tpa == our_ip && mcast_mac_bit == 0 && *sha != [0u8; 6] {
            answer_probe(ifindex, sha);
        }
        return;
    }
    if spa[0] == 0 || *spa == broadcast_ip || mcast_mac_bit != 0 {
        return;
    }
    // Nor a group or loopback IP, or an all-zero or our own MAC.
    if spa[0] >= 224 || spa[0] == 127 || *sha == [0u8; 6] || sha == our_mac {
        return;
    }
    // Nor our own address: it would be cached as a neighbour pointing at the claimant.
    if spa == our_ip {
        defend(ifindex, sha);
        return;
    }

    // Learn only a request for our IP, or a reply to a question we asked. An unconfigured host (0.0.0.0) matches neither, so `tpa == 0.0.0.0` is not us.
    let configured        = *our_ip != zero_ip;
    let is_request_for_us = configured && op == ARP_OP_REQUEST && tpa == our_ip;
    let is_reply_to_us    = configured && op == ARP_OP_REPLY   && tpa == our_ip;
    // Set when this frame taught us a MAC. The queue is drained below, outside this cache's lock, because transmit takes the driver lock.
    let mut learned: Option<([u8; 4], [u8; 6])> = None;
    let mut verify = false;
    if is_request_for_us {
        let outcome = cache.lock().learn_unsolicited(*spa, *sha);
        match outcome {
            UnsolicitedLearn::Learned  => learned = Some((*spa, *sha)),
            UnsolicitedLearn::Conflict => verify = true,
            UnsolicitedLearn::Confirmed | UnsolicitedLearn::NoRoom => {}
        }
    } else if is_reply_to_us {
        // Retire the question too, so the same answer cannot be replayed over the entry.
        let now = azos_time::now();
        if take_pending(ifindex, spa, now) {
            cache.lock().insert(*spa, *sha);
            learned = Some((*spa, *sha));
        }
    }
    // A request names the sender as surely as a reply. A frame waiting on that MAC can leave without another round trip.
    if let Some((ip, mac)) = learned {
        ip::arp_resolved(ifindex, &ip, &mac);
        // Wake tasks resolving this address. No lock is held here.
        crate::wait::ARP_WAITERS.notify();
    }

    // A different MAC for an address we hold: ask ourselves. Only the answer through `ARP_PENDING` may change the binding, and only once per TTL.
    if verify && !pending_is_fresh(ifindex, spa, azos_time::now()) {
        send_request_on(ifindex, our_mac, our_ip, spa);
    }

    if !is_request_for_us { return; }

    // The reply goes to `sha` straight from the frame, so it does not need a cache entry.
    send_reply(our_mac, our_ip, sha, spa);
}

/// Broadcast a request for `target_ip` and record it. `handle` learns a reply only for an address recorded here.
pub fn send_request(our_mac: &[u8; 6], our_ip: &[u8; 4], target_ip: &[u8; 4]) {
    if let Some((ifindex, mac, addr)) = question_link(our_mac, our_ip, target_ip) {
        send_request_on(ifindex, &mac, &addr, target_ip);
    }
}

pub fn send_request_on(ifindex: IfIndex, our_mac: &[u8; 6], our_ip: &[u8; 4], target_ip: &[u8; 4]) {
    record_pending(ifindex, target_ip, azos_time::now());
    broadcast_request(our_mac, our_ip, target_ip);
}

fn broadcast_request(our_mac: &[u8; 6], our_ip: &[u8; 4], target_ip: &[u8; 4]) {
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
