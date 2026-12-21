// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Packet-filter seam for the IPv4 and IPv6 paths. With nothing installed, [`active`] is one relaxed load and no view is built.
//! On egress, `Drop` makes `send` return 0 and `Reject` makes it return -1. The inbound default passes Neighbour Discovery only when the hop limit is 255 (RFC 4861 §6.1, §7.1).
use super::{ip, ipv6};
use azos_decision::{Rule, Verdict as Decided};
use azos_sync::SpinLock;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// Where in the path a packet is being judged.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Hook {
    /// Addressed to this host, before any transport sees it.
    Ingress = 0,
    /// Built by this host, before it leaves (or is looped back).
    Egress = 1,
    /// Being routed through this host (`ip::forward`; the NAT's flow state rides along).
    Forward = 2,
}

/// What a filter says about one packet. On egress, `Drop` makes `send` return 0 and `Reject` return -1.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Verdict {
    Accept = 0,
    Drop = 1,
    Reject = 2,
}

/// Where a packet stands in a connection the filter or a tracker knows of.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConnPhase {
    New,
    Established,
    /// Related to a flow (an ICMP error about it, an FTP-style data flow).
    Related,
}

/// The connection a packet belongs to, as far as whoever holds the state knows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ConnState {
    pub phase: ConnPhase,
    /// The packet travels in the direction opposite to the one that opened the flow.
    pub reply: bool,
}

/// Header fields a rule matches on, over a packet the stack already validated or built itself.
#[derive(Clone, Copy, Debug)]
pub struct PacketView<'a> {
    pub v6: bool,
    /// Network order: 16 bytes for IPv6, the first four for IPv4 (the rest zero). Same layout as the topology's `IpAddr`.
    pub src: [u8; 16],
    pub dst: [u8; 16],
    /// IPv4 protocol, or the IPv6 next header. This stack takes no extension header, so it is the transport.
    pub proto: u8,
    pub packet: &'a [u8],
    pub hdr_len: usize,
}

impl<'a> PacketView<'a> {
    pub fn parse(packet: &'a [u8]) -> Option<Self> {
        match packet.first()? >> 4 {
            4 => Self::parse_v4(packet),
            6 => Self::parse_v6(packet),
            _ => None,
        }
    }

    fn parse_v4(packet: &'a [u8]) -> Option<Self> {
        if packet.len() < ip::IP_HDR_MIN {
            return None;
        }
        let hdr_len = (packet[0] & 0x0F) as usize * 4;
        if hdr_len < ip::IP_HDR_MIN || packet.len() < hdr_len {
            return None;
        }
        let (mut src, mut dst) = ([0u8; 16], [0u8; 16]);
        src[..4].copy_from_slice(&packet[12..16]);
        dst[..4].copy_from_slice(&packet[16..20]);
        Some(PacketView { v6: false, src, dst, proto: packet[9], packet, hdr_len })
    }

    fn parse_v6(packet: &'a [u8]) -> Option<Self> {
        if packet.len() < ipv6::IPV6_HDR_SIZE {
            return None;
        }
        let (mut src, mut dst) = ([0u8; 16], [0u8; 16]);
        src.copy_from_slice(&packet[8..24]);
        dst.copy_from_slice(&packet[24..40]);
        Some(PacketView { v6: true, src, dst, proto: packet[6], packet, hdr_len: ipv6::IPV6_HDR_SIZE })
    }

    pub fn payload(&self) -> &'a [u8] {
        &self.packet[self.hdr_len..]
    }

    pub fn is_icmp(&self) -> bool {
        self.proto == if self.v6 { ipv6::NEXTHDR_ICMPV6 } else { ip::IP_PROTO_ICMP }
    }

    /// [`ND_TYPES`] with hop limit 255: a message that did not cross a router.
    pub fn is_neighbour_discovery(&self) -> bool {
        self.v6
            && self.proto == ipv6::NEXTHDR_ICMPV6
            && self.packet[7] == ipv6::ND_HOP_LIMIT
            && self.payload().first().is_some_and(|t| ND_TYPES.contains(t))
    }

    pub fn src_port(&self) -> Option<u16> {
        self.port(0)
    }

    pub fn dst_port(&self) -> Option<u16> {
        self.port(2)
    }

    /// The TCP flag byte (FIN 0x01, SYN 0x02, RST 0x04, PSH 0x08, ACK 0x10, ...).
    pub fn tcp_flags(&self) -> Option<u8> {
        if self.proto != ip::IP_PROTO_TCP {
            return None;
        }
        self.payload().get(13).copied()
    }

    fn port(&self, at: usize) -> Option<u16> {
        if self.proto != ip::IP_PROTO_TCP && self.proto != ip::IP_PROTO_UDP {
            return None;
        }
        let p = self.payload();
        if p.len() < at + 2 {
            return None;
        }
        Some(u16::from_be_bytes([p[at], p[at + 1]]))
    }
}

/// ICMPv6 Neighbour Discovery (RFC 4861 §4). The inbound default never refuses these when the hop limit is 255.
pub const ND_TYPES: core::ops::RangeInclusive<u8> = ipv6::ICMPV6_RS..=ipv6::ICMPV6_REDIRECT;

/// Asked once per packet per hook, on any hart. `check` must not block or send: the stack answers a refusal itself.
pub trait PacketFilter: Sync {
    fn check(&self, hook: Hook, pkt: &PacketView, conn: Option<&ConnState>) -> Verdict;
}

pub const RECORDS_PER_SEC: u64 = 4;
pub const RECORD_BURST: u64 = 8;
pub const REPLIES_PER_SEC: u64 = 50;
pub const REPLY_BURST: u64 = 50;

static ACTIVE: AtomicBool = AtomicBool::new(false);
static FILTER: SpinLock<Option<&'static dyn PacketFilter>> = SpinLock::new(None);

pub fn set_filter(f: &'static dyn PacketFilter) {
    *FILTER.lock() = Some(f);
    ACTIVE.store(true, Ordering::Release);
}

pub fn clear_filter() {
    ACTIVE.store(false, Ordering::Release);
    *FILTER.lock() = None;
}

/// Is a filter installed? The one branch the null filter costs.
#[inline(always)]
pub fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

struct Bucket {
    /// Credit held, in ticks; one admit costs `cost`.
    level: u64,
    last: u64,
    primed: bool,
    /// Admits refused since the last one granted.
    owed: u64,
}

impl Bucket {
    const fn new() -> Self {
        Bucket { level: 0, last: 0, primed: false, owed: 0 }
    }

    /// `Some(owed)` is the events held back since the last admit; `None` when this one is held back.
    fn admit(&mut self, now: u64, per_sec: u64, burst: u64) -> Option<u64> {
        let cost = (azos_time::TIMER_FREQ / per_sec.max(1)).max(1);
        let cap = cost.saturating_mul(burst.max(1));
        if !self.primed {
            self.primed = true;
            self.level = cap;
        } else {
            self.level = self.level.saturating_add(now.saturating_sub(self.last)).min(cap);
        }
        self.last = now;
        if self.level >= cost {
            self.level -= cost;
            Some(core::mem::take(&mut self.owed))
        } else {
            self.owed += 1;
            None
        }
    }
}

static RECORD_BUCKET: SpinLock<Bucket> = SpinLock::new(Bucket::new());
static REPLY_BUCKET: SpinLock<Bucket> = SpinLock::new(Bucket::new());

static REFUSED: AtomicU32 = AtomicU32::new(0);
static RECORDED: AtomicU32 = AtomicU32::new(0);
static RECORD_HELD: AtomicU32 = AtomicU32::new(0);
static REPLIED: AtomicU32 = AtomicU32::new(0);
static REPLY_HELD: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Stats {
    pub refused: u32,
    pub recorded: u32,
    pub record_held: u32,
    pub replied: u32,
    /// ICMP rejections the reply rate limit (or RFC 1122) held back.
    pub reply_held: u32,
}

pub fn stats() -> Stats {
    Stats {
        refused: REFUSED.load(Ordering::Relaxed),
        recorded: RECORDED.load(Ordering::Relaxed),
        record_held: RECORD_HELD.load(Ordering::Relaxed),
        replied: REPLIED.load(Ordering::Relaxed),
        reply_held: REPLY_HELD.load(Ordering::Relaxed),
    }
}

pub fn reset_for_test() {
    clear_filter();
    *RECORD_BUCKET.lock() = Bucket::new();
    *REPLY_BUCKET.lock() = Bucket::new();
    for c in [&REFUSED, &RECORDED, &RECORD_HELD, &REPLIED, &REPLY_HELD] {
        c.store(0, Ordering::Relaxed);
    }
}

#[inline(never)]
fn ask(hook: Hook, pkt: &PacketView, conn: Option<&ConnState>) -> Verdict {
    // Copied out so the filter runs without the install lock held.
    let f = *FILTER.lock();
    let v = match f {
        Some(f) => f.check(hook, pkt, conn),
        None => Verdict::Accept,
    };
    if v != Verdict::Accept {
        refused(hook, v, pkt);
    }
    v
}

fn refused(hook: Hook, v: Verdict, pkt: &PacketView) {
    refused_flow(
        hook, v, pkt.proto, pkt.v6,
        record_word(pkt, &pkt.src), record_word(pkt, &pkt.dst),
        pkt.src_port().unwrap_or(0), pkt.dst_port().unwrap_or(0),
    );
}

/// [`refused`] for a drop made below the packet view. `src` and `dst` are the 32 bits of each address the record carries.
pub fn refused_flow(hook: Hook, v: Verdict, proto: u8, v6: bool, src: u32, dst: u32, sport: u16, dport: u16) {
    REFUSED.fetch_add(1, Ordering::Relaxed);
    let now = azos_time::now();
    let owed = RECORD_BUCKET.lock().admit(now, RECORDS_PER_SEC, RECORD_BURST);
    let Some(owed) = owed else {
        RECORD_HELD.fetch_add(1, Ordering::Relaxed);
        return;
    };
    RECORDED.fetch_add(1, Ordering::Relaxed);
    // n[0]: src << 32 | dst. n[1]: hook, verdict, protocol, bit 32 for IPv6, ports. n[2]: refusals held back since the previous record.
    azos_decision::record(
        Rule::PacketRefused,
        Decided::Refuse,
        src,
        [
            (src as u64) << 32 | dst as u64,
            (hook as u64) << 56 | (v as u64) << 48 | (proto as u64) << 40 | (v6 as u64) << 32
                | (sport as u64) << 16 | dport as u64,
            owed,
        ],
    );
}

/// The 32 bits a refusal record carries: the IPv4 address, or the last four bytes of an IPv6 one.
fn record_word(pkt: &PacketView, a: &[u8; 16]) -> u32 {
    let at = if pkt.v6 { 12 } else { 0 };
    u32::from_be_bytes([a[at], a[at + 1], a[at + 2], a[at + 3]])
}

/// Judge an IPv4 packet for this host, arrived on `our_mac` / `our_ip`. `true`: let it through. A `Reject` is answered here.
#[inline(always)]
pub fn ingress(packet: &[u8], our_mac: &[u8; 6], our_ip: &[u8; 4]) -> bool {
    if !active() {
        return true;
    }
    receive(Hook::Ingress, packet, None, Some((our_mac, our_ip)))
}

/// [`ingress`] for IPv6. The answer to a `Reject` needs no interface address.
#[inline(always)]
pub fn ingress_v6(packet: &[u8]) -> bool {
    if !active() {
        return true;
    }
    receive(Hook::Ingress, packet, None, None)
}

/// Judge a packet this host would route. `conn` is the tracker's view of the flow, if there is one.
#[inline(always)]
pub fn forward(packet: &[u8], conn: Option<&ConnState>, our_mac: &[u8; 6], our_ip: &[u8; 4]) -> bool {
    if !active() {
        return true;
    }
    receive(Hook::Forward, packet, conn, Some((our_mac, our_ip)))
}

/// Count, record, and for `Reject` answer a packet the stack itself will not forward. Unlike the hooks, does not look at [`active`].
pub fn refuse(hook: Hook, v: Verdict, packet: &[u8], our_mac: &[u8; 6], our_ip: &[u8; 4]) {
    let Some(view) = PacketView::parse(packet) else { return };
    refused(hook, v, &view);
    if v == Verdict::Reject {
        answer(&view, Some((our_mac, our_ip)));
    }
}

/// Judge a packet this host built. The caller acts on the verdict (see the module doc for what `send` returns).
#[inline(always)]
pub fn egress(packet: &[u8]) -> Verdict {
    if !active() {
        return Verdict::Accept;
    }
    match PacketView::parse(packet) {
        Some(view) => ask(Hook::Egress, &view, None),
        None => Verdict::Accept,
    }
}

/// Interface an IPv4 packet came in on, used to answer a `Reject`. `None` for IPv6.
type Iface<'a> = Option<(&'a [u8; 6], &'a [u8; 4])>;

#[inline(never)]
fn receive(hook: Hook, packet: &[u8], conn: Option<&ConnState>, iface: Iface) -> bool {
    let Some(view) = PacketView::parse(packet) else { return true };
    match ask(hook, &view, conn) {
        Verdict::Accept => true,
        Verdict::Drop => false,
        Verdict::Reject => {
            answer(&view, iface);
            false
        }
    }
}

fn answer(view: &PacketView, iface: Iface) {
    match iface {
        Some((our_mac, our_ip)) if !view.v6 => reject(view, our_mac, our_ip),
        None if view.v6 => reject_v6(view),
        _ => {}
    }
}

/// ICMP Destination Unreachable, code 13 (RFC 1812 §5.2.7.1), quoting the header and the first eight payload bytes (RFC 792).
fn reject(view: &PacketView, our_mac: &[u8; 6], our_ip: &[u8; 4]) {
    if !may_answer(view) {
        REPLY_HELD.fetch_add(1, Ordering::Relaxed);
        return;
    }
    if !admit_reply() {
        return;
    }
    let quoted = (view.hdr_len + 8).min(view.packet.len());
    let mut icmp = [0u8; 8 + ip::IP_HDR_MIN + ip::IP_OPTS_MAX + 8];
    icmp[0] = ip::ICMP_DEST_UNREACHABLE;
    icmp[1] = ICMP_ADMIN_PROHIBITED;
    icmp[8..8 + quoted].copy_from_slice(&view.packet[..quoted]);
    let len = 8 + quoted;
    let cs = ip::checksum(&icmp[..len]).to_be_bytes();
    icmp[2] = cs[0];
    icmp[3] = cs[1];
    REPLIED.fetch_add(1, Ordering::Relaxed);
    let _ = ip::send(our_mac, our_ip, &v4(&view.src), ip::IP_PROTO_ICMP, &icmp[..len]);
}

const ICMP_ADMIN_PROHIBITED: u8 = 13;

fn v4(a: &[u8; 16]) -> [u8; 4] {
    [a[0], a[1], a[2], a[3]]
}

/// ICMPv6 Destination Unreachable, code 1 (RFC 4443 §3.1), to the sender of `view`, from the address it was sent to.
fn reject_v6(view: &PacketView) {
    if !may_answer_v6(view) {
        REPLY_HELD.fetch_add(1, Ordering::Relaxed);
        return;
    }
    if !admit_reply() {
        return;
    }
    REPLIED.fetch_add(1, Ordering::Relaxed);
    let _ = ipv6::icmpv6_send_error(&view.dst, &view.src, ipv6::ICMPV6_DEST_UNREACHABLE, ICMPV6_ADMIN_PROHIBITED, view.packet);
}

const ICMPV6_ADMIN_PROHIBITED: u8 = 1;

/// RFC 4443 §2.4 (e): no ICMPv6 error about an ICMPv6 message, a datagram to a group, or a source that is not a single host.
fn may_answer_v6(view: &PacketView) -> bool {
    let single_host = |a: &[u8; 16]| {
        !ipv6::is_unspecified(a) && !ipv6::is_multicast(a) && *a != ipv6::LOOPBACK
    };
    !view.is_icmp() && single_host(&view.src) && single_host(&view.dst)
}

fn admit_reply() -> bool {
    let now = azos_time::now();
    if REPLY_BUCKET.lock().admit(now, REPLIES_PER_SEC, REPLY_BURST).is_none() {
        REPLY_HELD.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    true
}

/// RFC 1122 §3.2.2: no ICMP error about an ICMP datagram, a broadcast or multicast, or a source that is not a single host.
fn may_answer(view: &PacketView) -> bool {
    if view.is_icmp() {
        return false;
    }
    let single_host = |a: &[u8; 4]| {
        *a != [0; 4] && *a != [0xff; 4] && a[0] != 127 && !super::igmp::is_multicast(a)
    };
    let (src, dst) = (v4(&view.src), v4(&view.dst));
    if !single_host(&src) || !single_host(&dst) {
        return false;
    }
    let (ip, mask) = (super::net_get_ip(), super::net_get_mask());
    let directed_broadcast = (0..4).all(|i| dst[i] == (ip[i] & mask[i]) | !mask[i]);
    !directed_broadcast
}

/// One rule per topology row (Kconfig `TOPOLOGY_MAX_FIREWALL_ROWS`).
pub const MAX_RULES: usize = azos_limits::TOPOLOGY_MAX_FIREWALL_ROWS;
const WAYS: usize = 4;
/// Kconfig `FIREWALL_CONNTRACK_MAX` rounded down to a whole number of sets.
pub const CT_SLOTS: usize = azos_limits::FIREWALL_CONNTRACK_MAX / WAYS * WAYS;
const SETS: usize = CT_SLOTS / WAYS;
const _: () = assert!(SETS > 0, "FIREWALL_CONNTRACK_MAX holds at least one set of 4");
/// Seconds a TCP flow nobody has answered, or one that has carried a FIN or an RST, is held with no further packet.
const HALF_OPEN_S: u64 = 20;

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_ACK: u8 = 0x10;

/// One compiled `[firewall.NAME]` row. All-zero matches any ingress packet and accepts, so an empty table stays in `.bss`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FwRule {
    pub hook: Hook,
    /// 0 matches any (this stack never takes IPv6 hop-by-hop, which is protocol 0). `ip::IP_PROTO_ICMP` matches ICMPv6 too: a row's `icmp` is the family's ICMP.
    pub proto: u8,
    /// Destination port range (TCP and UDP). `port_lo` 0 matches any packet.
    pub port_lo: u16,
    pub port_hi: u16,
    /// Remote prefix in network order, laid out as [`PacketView::src`]: source on ingress, destination otherwise. `net_len` 0 matches either family; otherwise the prefix is one family (`net_v6`) and matches only that.
    pub net: [u8; 16],
    pub net_len: u8,
    pub net_v6: bool,
    pub action: Verdict,
}

impl FwRule {
    const EMPTY: FwRule = FwRule {
        hook: Hook::Ingress,
        proto: 0,
        port_lo: 0,
        port_hi: 0,
        net: [0; 16],
        net_len: 0,
        net_v6: false,
        action: Verdict::Accept,
    };

    fn matches(&self, hook: Hook, pkt: &PacketView) -> bool {
        let proto_ok = match self.proto {
            0 => true,
            ip::IP_PROTO_ICMP => pkt.is_icmp(),
            p => p == pkt.proto,
        };
        if self.hook != hook || !proto_ok {
            return false;
        }
        if self.port_lo != 0 && !pkt.dst_port().is_some_and(|p| (self.port_lo..=self.port_hi).contains(&p)) {
            return false;
        }
        if self.net_len == 0 {
            return true;
        }
        if self.net_v6 != pkt.v6 {
            return false;
        }
        let remote = if hook == Hook::Ingress { &pkt.src } else { &pkt.dst };
        let bits = self.net_len.min(if self.net_v6 { 128 } else { 32 }) as usize;
        let (whole, rest) = (bits / 8, bits % 8);
        if remote[..whole] != self.net[..whole] {
            return false;
        }
        let mask = !(0xFFu8 >> rest);
        rest == 0 || remote[whole] & mask == self.net[whole] & mask
    }
}

/// TCP or UDP 5-tuple, family and TCP flags (0 for UDP). Whole addresses, so an IPv4 flow and an IPv6 flow never share an entry.
#[derive(Clone, Copy)]
struct Tuple {
    src: [u8; 16],
    dst: [u8; 16],
    sport: u16,
    dport: u16,
    proto: u8,
    v6: bool,
    flags: u8,
}

impl Tuple {
    /// `None` unless this is TCP or UDP with a whole header prefix. Anything else is judged by the rules alone.
    fn of(pkt: &PacketView) -> Option<Self> {
        let (sport, dport) = (pkt.src_port()?, pkt.dst_port()?);
        let flags = if pkt.proto == ip::IP_PROTO_TCP { pkt.tcp_flags()? } else { 0 };
        Some(Tuple { src: pkt.src, dst: pkt.dst, sport, dport, proto: pkt.proto, v6: pkt.v6, flags })
    }

    fn starts_flow(&self) -> bool {
        self.proto != ip::IP_PROTO_TCP || self.flags & (TCP_SYN | TCP_ACK) == TCP_SYN
    }
}

const ST_REPLIED: u8 = 1;
const ST_CLOSING: u8 = 2;
const ST_LOCAL: u8 = 4; // this host talking to itself (loopback)
const ST_REHASHED: u8 = 8; // set only during a rekey

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dir {
    Original,
    Reply,
}

#[derive(Clone, Copy)]
struct Flow {
    src: [u8; 16],
    dst: [u8; 16],
    sport: u16,
    dport: u16,
    proto: u8,
    v6: bool,
    state: u8,
    /// Timebase tick at which the entry stops counting; 0 for a free slot.
    expires: u64,
}

// The per-entry cost Kconfig `FIREWALL_CONNTRACK_MAX` states.
const _: () = assert!(core::mem::size_of::<Flow>() == 48);

impl Flow {
    const EMPTY: Flow = Flow { src: [0; 16], dst: [0; 16], sport: 0, dport: 0, proto: 0, v6: false, state: 0, expires: 0 };

    fn live(&self, now: u64) -> bool {
        self.expires > now
    }

    fn tuple(&self) -> Tuple {
        Tuple { src: self.src, dst: self.dst, sport: self.sport, dport: self.dport, proto: self.proto, v6: self.v6, flags: 0 }
    }

    /// Nobody has answered it, or it is ending: the first to go when a set is full.
    fn embryonic(&self) -> bool {
        self.state & ST_REPLIED == 0 || self.state & ST_CLOSING != 0
    }

    fn direction(&self, t: &Tuple) -> Option<Dir> {
        if self.proto != t.proto || self.v6 != t.v6 {
            None
        } else if (self.src, self.dst, self.sport, self.dport) == (t.src, t.dst, t.sport, t.dport) {
            Some(Dir::Original)
        } else if (self.src, self.dst, self.sport, self.dport) == (t.dst, t.src, t.dport, t.sport) {
            Some(Dir::Reply)
        } else {
            None
        }
    }

    fn lifetime_ticks(&self) -> u64 {
        let secs = if self.proto != ip::IP_PROTO_TCP {
            azos_limits::FIREWALL_UDP_TIMEOUT_S as u64
        } else if self.embryonic() {
            HALF_OPEN_S
        } else {
            azos_limits::FIREWALL_TCP_TIMEOUT_S as u64
        };
        secs.saturating_mul(azos_time::TIMER_FREQ)
    }
}

struct Inner {
    rules: [FwRule; MAX_RULES],
    nrules: usize,
    /// What a packet no rule matches gets at the ingress and forward hooks.
    inbound: Verdict,
    /// Keeps the flow table's set index out of an attacker's hands.
    seed: u64,
    /// `seed` came from a seeded pool; until then it is provisional.
    keyed: bool,
    /// Kept only when some refusal must still let its reply through.
    track: bool,
    flows: [Flow; CT_SLOTS],
}

impl Inner {
    const fn new() -> Self {
        Inner {
            rules: [FwRule::EMPTY; MAX_RULES],
            nrules: 0,
            inbound: Verdict::Accept,
            seed: 0,
            keyed: false,
            track: false,
            flows: [Flow::EMPTY; CT_SLOTS],
        }
    }

    /// First match wins. No match on egress or for Neighbour Discovery is accept; any other miss uses `inbound`.
    fn rule_verdict(&self, hook: Hook, pkt: &PacketView) -> Verdict {
        for r in &self.rules[..self.nrules] {
            if r.matches(hook, pkt) {
                return r.action;
            }
        }
        if hook == Hook::Egress || pkt.is_neighbour_discovery() { Verdict::Accept } else { self.inbound }
    }

    /// First slot of the set. Both directions hash the same, so they share it.
    fn set_of(&self, t: &Tuple) -> usize {
        let (a, b) = ((t.src, t.sport), (t.dst, t.dport));
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        let mut h = self.seed ^ t.proto as u64 ^ (t.v6 as u64) << 8;
        let mut mix = |w: u64| {
            h = (h ^ w).wrapping_mul(0x9E37_79B9_7F4A_7C15);
            h ^= h >> 29;
        };
        for (addr, port) in [lo, hi] {
            mix(u64::from_be_bytes([addr[0], addr[1], addr[2], addr[3], addr[4], addr[5], addr[6], addr[7]]));
            if t.v6 {
                mix(u64::from_be_bytes([addr[8], addr[9], addr[10], addr[11], addr[12], addr[13], addr[14], addr[15]]));
            }
            mix(port as u64);
        }
        (h >> 32) as usize % SETS * WAYS
    }

    fn find(&self, t: &Tuple, now: u64) -> Option<(usize, Dir)> {
        let base = self.set_of(t);
        (base..base + WAYS).find_map(|i| {
            let f = &self.flows[i];
            if f.live(now) { f.direction(t).map(|d| (i, d)) } else { None }
        })
    }

    /// FIN or RST starts the close. The entry stays [`HALF_OPEN_S`] so the exchange can finish: an unchecked RST must not drop the flow immediately.
    fn renew(&mut self, i: usize, flags: u8, now: u64) {
        let f = &mut self.flows[i];
        if f.proto == ip::IP_PROTO_TCP && flags & (TCP_FIN | TCP_RST) != 0 {
            f.state |= ST_CLOSING;
        }
        f.expires = now.saturating_add(f.lifetime_ticks());
    }

    /// Track a new flow. `false`: the set holds only live answered flows.
    fn insert(&mut self, t: &Tuple, local: bool, now: u64) -> bool {
        let base = self.set_of(t);
        let mut victim: Option<usize> = None;
        for i in base..base + WAYS {
            let f = &self.flows[i];
            if !f.live(now) {
                victim = Some(i);
                break;
            }
            if f.embryonic() && victim.map_or(true, |v| f.expires < self.flows[v].expires) {
                victim = Some(i);
            }
        }
        let Some(i) = victim else { return false };
        self.flows[i] = Flow {
            src: t.src,
            dst: t.dst,
            sport: t.sport,
            dport: t.dport,
            proto: t.proto,
            v6: t.v6,
            // A host talking to itself is answered by construction: the copy that comes back at ingress must pass.
            state: if local { ST_REPLIED | ST_LOCAL } else { 0 },
            expires: 0,
        };
        self.renew(i, 0, now);
        true
    }

    /// Move every live flow to its set under `seed`; a flow whose new set is full of moved flows is forgotten.
    fn rekey(&mut self, seed: u64, now: u64) {
        self.seed = seed;
        for i in 0..CT_SLOTS {
            let mut f = self.flows[i];
            if !f.live(now) || f.state & ST_REHASHED != 0 {
                continue;
            }
            self.flows[i] = Flow::EMPTY;
            loop {
                f.state |= ST_REHASHED;
                let base = self.set_of(&f.tuple());
                let set = base..base + WAYS;
                let Some(j) = set.clone().find(|&j| !self.flows[j].live(now))
                    .or_else(|| set.clone().find(|&j| self.flows[j].state & ST_REHASHED == 0)) else { break };
                f = core::mem::replace(&mut self.flows[j], f);
                if !f.live(now) {
                    break;
                }
            }
        }
        for f in &mut self.flows {
            f.state &= !ST_REHASHED;
        }
    }

    fn judge(&mut self, hook: Hook, pkt: &PacketView, now: u64) -> Verdict {
        if self.track && !self.keyed && crate::net_random_fill(&mut []) {
            let mut key = [0; 8];
            self.keyed = crate::net_random_fill(&mut key);
            self.rekey(u64::from_le_bytes(key), now);
        }
        let tuple = if self.track { Tuple::of(pkt) } else { None };
        let mut again = None;
        if let Some(t) = &tuple {
            if let Some((i, dir)) = self.find(t, now) {
                let f = &mut self.flows[i];
                // The peer's packets pass; ours pass once it has answered. A SYN in the original direction is a retransmission or a new connection: the rules look again.
                let through = f.state & ST_LOCAL != 0
                    || dir == Dir::Reply
                    || (f.state & ST_REPLIED != 0 && t.flags & (TCP_SYN | TCP_ACK) != TCP_SYN);
                if through {
                    if dir == Dir::Reply {
                        f.state |= ST_REPLIED;
                    }
                    self.renew(i, t.flags, now);
                    return Verdict::Accept;
                }
                again = Some(i);
            }
        }
        let v = self.rule_verdict(hook, pkt);
        let Some(t) = tuple else { return v };
        if v != Verdict::Accept || !t.starts_flow() {
            return v;
        }
        if let Some(i) = again {
            self.flows[i].state = 0;
            self.renew(i, t.flags, now);
        } else if !self.insert(&t, hook == Hook::Egress && t.src == t.dst, now) {
            // Fail closed: a flow that cannot be tracked would have its answers dropped, so it is not started.
            return Verdict::Drop;
        }
        v
    }
}

/// Rule table and bounded flow table behind one lock. [`Firewall::load`] compiles it; install with [`set_filter`] when [`Firewall::needed`].
pub struct Firewall {
    inner: SpinLock<Inner>,
}

impl Firewall {
    pub const fn new() -> Self {
        Firewall { inner: SpinLock::new(Inner::new()) }
    }

    /// Store `rules` in order and the inbound default, draw the flow table's hash key and forget every tracked flow. `None`: more than [`MAX_RULES`], nothing changed. An unseeded key is replaced, and the flows rehashed, on the first packet after seeding.
    pub fn load(&self, inbound: Verdict, rules: impl Iterator<Item = FwRule>) -> Option<usize> {
        let mut key = [0; 8];
        let keyed = crate::net_random_fill(&mut key);
        let mut g = self.inner.lock();
        let mut staged = [FwRule::EMPTY; MAX_RULES];
        let mut n = 0;
        for r in rules {
            *staged.get_mut(n)? = r;
            n += 1;
        }
        g.rules = staged;
        g.nrules = n;
        g.inbound = inbound;
        g.seed = u64::from_le_bytes(key);
        g.keyed = keyed;
        g.flows.fill(Flow::EMPTY);
        let refuses = |r: &FwRule| r.action != Verdict::Accept;
        g.track = inbound != Verdict::Accept || g.rules[..n].iter().any(|r| refuses(r) && r.hook != Hook::Egress);
        Some(n)
    }

    /// Would this firewall ever refuse a packet? An accepting default and no refusing rule would not, and installing it only costs time.
    pub fn needed(&self) -> bool {
        let g = self.inner.lock();
        g.inbound != Verdict::Accept || g.rules[..g.nrules].iter().any(|r| r.action != Verdict::Accept)
    }

    pub fn tracked(&self, now: u64) -> usize {
        self.inner.lock().flows.iter().filter(|f| f.live(now)).count()
    }
}

impl PacketFilter for Firewall {
    fn check(&self, hook: Hook, pkt: &PacketView, _conn: Option<&ConnState>) -> Verdict {
        self.inner.lock().judge(hook, pkt, azos_time::now())
    }
}
