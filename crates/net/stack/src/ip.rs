// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// IPv4 headers, checksum and routing.

use super::ethernet::{self, ETH_TYPE_IP};
use super::arp;
use azos_abi::nic_queue::GENERATION_SPENT;
use wcet_macro::wcet;
use core::sync::atomic::AtomicU32;
use azos_sync::SpinLock;

/// Masquerade for [`forward`], and its connection table.
#[path = "nat.rs"]
pub mod nat;

pub const IP_PROTO_ICMP: u8 = 1;
pub const IP_PROTO_TCP:  u8 = 6;
pub const IP_PROTO_UDP:  u8 = 17;

pub const ICMP_DEST_UNREACHABLE: u8 = 3;
/// Code 4, Fragmentation Needed and DF Set (RFC 792, RFC 1191 §4).
pub const ICMP_FRAG_NEEDED: u8 = 4;
/// Time Exceeded (RFC 792). A packet's TTL ran out on the way.
pub const ICMP_TIME_EXCEEDED: u8 = 11;

pub const ETH_MTU: usize = 1500;

/// Minimum header, no options.
pub const IP_HDR_MIN: usize = 20;

/// More-Fragments flag, inside the 16-bit fragment field.
pub const IP_FLAG_MF: u16 = 0x2000;
/// Don't-Fragment flag. A hint to routers, not a sign that this packet is a fragment.
pub const IP_FLAG_DF: u16 = 0x4000;
/// Low 13 bits of the fragment field. The offset, in 8-byte units.
pub const IP_FRAG_OFF_MASK: u16 = 0x1FFF;

#[repr(C, packed)]
pub struct IpHdr {
    pub version_ihl: u8,    // version (4) | IHL (in 32-bit words)
    pub dscp_ecn:    u8,
    pub total_len:   [u8; 2],
    pub id:          [u8; 2],
    pub frag_off:    [u8; 2],
    pub ttl:         u8,
    pub protocol:    u8,
    pub checksum:    [u8; 2],
    pub src:         [u8; 4],
    pub dst:         [u8; 4],
}

impl IpHdr {
    pub const MIN_SIZE: usize = 20;

    pub fn ihl_bytes(&self) -> usize {
        ((self.version_ihl & 0x0F) as usize) * 4
    }

    pub fn total_length(&self) -> u16 {
        u16::from_be_bytes(self.total_len)
    }

    pub fn version(&self) -> u8 {
        (self.version_ihl >> 4) & 0xF
    }

    pub fn frag_field(&self) -> u16 {
        u16::from_be_bytes(self.frag_off)
    }

    /// MF set, or a non-zero offset. DF is not fragmentation.
    pub fn is_fragment(&self) -> bool {
        let f = self.frag_field();
        (f & IP_FLAG_MF) != 0 || (f & IP_FRAG_OFF_MASK) != 0
    }
}

/// Internet checksum (RFC 1071).
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum = crate::checksum::sum_be16(0, data);
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

use core::sync::atomic::{AtomicU16, Ordering};

static IP_COUNTER: AtomicU16 = AtomicU16::new(0);

/// Router Alert (RFC 2113 §2.1): type 148 (copied, class 0, number 20), length 4, value 0. RFC 2236 §2 requires it on every IGMP message.
pub const IP_OPT_ROUTER_ALERT: [u8; 4] = [0x94, 0x04, 0x00, 0x00];

/// Longest options field. IHL is four bits, so at most 15 words: 60 octets, 20 of them fixed (RFC 791 §3.1).
pub const IP_OPTS_MAX: usize = 40;

pub fn build_header(
    buf:      &mut [u8; 20],
    proto:    u8,
    src:      &[u8; 4],
    dst:      &[u8; 4],
    data_len: u16,
) {
    // No options always fits in 20 octets, so the length it returns says nothing here.
    let _ = build_header_with_options(buf, proto, src, dst, &[], data_len);
}

/// Write a header carrying `options` and return its length, or 0 when nothing was written.
/// `options` must already end on a 32-bit boundary (RFC 791 §3.1). A bad length is refused, not truncated.
pub fn build_header_with_options(
    buf:      &mut [u8],
    proto:    u8,
    src:      &[u8; 4],
    dst:      &[u8; 4],
    options:  &[u8],
    data_len: u16,
) -> usize {
    build_header_flags(buf, proto, src, dst, options, data_len, 0, 0)
}

/// [`build_header_with_options`] with `IP_FLAG_DF` honoured and `ecn` in the ECN field. This stack never sends a fragment, so MF and the offset stay 0.
fn build_header_flags(
    buf:      &mut [u8],
    proto:    u8,
    src:      &[u8; 4],
    dst:      &[u8; 4],
    options:  &[u8],
    data_len: u16,
    flags:    u16,
    ecn:      u8,
) -> usize {
    if options.len() % 4 != 0 || options.len() > IP_OPTS_MAX { return 0; }
    let hlen = IpHdr::MIN_SIZE + options.len();
    if buf.len() < hlen { return 0; }
    // `hlen <= 60`, checked anyway. Release builds keep overflow checks, and a panic on the transmit path resets the board.
    let total = match (hlen as u16).checked_add(data_len) {
        Some(t) => t,
        None    => return 0,
    };
    let id    = IP_COUNTER.fetch_add(1, Ordering::Relaxed);

    buf[0]  = 0x40 | (hlen / 4) as u8;
    buf[1]  = ecn;                           // DSCP 0, ECN field (RFC 3168 §5)
    let tl  = total.to_be_bytes();
    buf[2]  = tl[0];
    buf[3]  = tl[1];
    let ib  = id.to_be_bytes();
    buf[4]  = ib[0];
    buf[5]  = ib[1];
    let fb  = (flags & IP_FLAG_DF).to_be_bytes();
    buf[6]  = fb[0];
    buf[7]  = fb[1];
    // Multicast TTL defaults to 1 (RFC 1112 §6.1). A group datagram stays link-local unless its scope is widened on purpose.
    // IGMP must use 1 (RFC 2236 §2).
    buf[8]  = if dst[0] & 0xF0 == 0xE0 { 1 } else { 64 };
    buf[9]  = proto;
    buf[10] = 0;
    buf[11] = 0;
    buf[12..16].copy_from_slice(src);
    buf[16..20].copy_from_slice(dst);
    buf[IpHdr::MIN_SIZE..hlen].copy_from_slice(options);
    // RFC 791 §3.1: the checksum covers the whole header, options included, not the fixed 20 octets.
    let cs = checksum(&buf[..hlen]);
    let cb = cs.to_be_bytes();
    buf[10] = cb[0];
    buf[11] = cb[1];
    hlen
}

/// One flag per hart. Closes the loopback recursion. See [`loopback_deliver`].
static LOOPBACK_ACTIVE: [core::sync::atomic::AtomicBool; LOOPBACK_HARTS] =
    [const { core::sync::atomic::AtomicBool::new(false) }; LOOPBACK_HARTS];

// Host builds have no preemption counter, so loopback runs on harts that are never preempted: one, or two a test picks between.
#[cfg(target_os = "none")]
const LOOPBACK_HARTS: usize = azos_sync::preempt::SLOTS;
#[cfg(target_os = "none")]
#[cfg_attr(feature = "loopback-guard-canary", expect(dead_code, reason = "the guard canary skips pinning before bare-metal loopback delivery"))]
#[inline(always)]
fn loopback_pin() -> azos_sync::PreemptGuard { azos_sync::critical_section() }
#[cfg(target_os = "none")]
#[cfg_attr(feature = "loopback-guard-canary", expect(dead_code, reason = "the guard canary skips the bare-metal hart lookup"))]
#[inline(always)]
fn loopback_hart() -> usize { azos_arch::Cpu::hart_id(&azos_arch::ARCH) }
#[cfg(all(not(target_os = "none"), not(test)))]
const LOOPBACK_HARTS: usize = 1;
#[cfg(all(not(target_os = "none"), test))]
const LOOPBACK_HARTS: usize = 2;
#[cfg(not(target_os = "none"))]
#[cfg_attr(feature = "loopback-guard-canary", expect(dead_code, reason = "the guard canary skips the host stand-in for pinning"))]
#[inline(always)]
fn loopback_pin() {}
#[cfg(all(not(target_os = "none"), not(test)))]
#[cfg_attr(feature = "loopback-guard-canary", expect(dead_code, reason = "the guard canary skips the host stand-in for the hart lookup"))]
#[inline(always)]
fn loopback_hart() -> usize { 0 }
#[cfg(all(not(target_os = "none"), test))]
static LOOPBACK_TEST_HART: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
#[cfg(all(not(target_os = "none"), test))]
#[cfg_attr(feature = "loopback-guard-canary", allow(dead_code, reason = "the guard canary skips the host test hart lookup"))]
fn loopback_hart() -> usize { LOOPBACK_TEST_HART.load(Ordering::Relaxed) }

/// Segments sent from inside a delivery, kept for the delivery in progress on the same hart to hand up when it returns. A segment taken makes TCP send one of its own, so a handshake is three deep and would not fit the one level the stack allows.
const LOOPBACK_HELD_MAX: usize = 8;

/// Deliveries one outermost call makes for what was held behind it. The rest of that hart's is dropped: a sender that needs it retransmits.
const LOOPBACK_DRAIN_MAX: usize = 4 * LOOPBACK_HELD_MAX;

const HELD_FREE: usize = usize::MAX;

struct HeldPacket {
    owner: usize,
    order: usize,
    len: usize,
    mac: [u8; 6],
    ip:  [u8; 4],
    label: u32,
    data: [u8; ETH_MTU],
}

/// Shared by every hart, each packet tagged with the hart whose delivery held it, so the memory does not scale with the hart count.
struct HeldQueue {
    slots: [HeldPacket; LOOPBACK_HELD_MAX],
}

impl HeldQueue {
    const fn new() -> Self {
        Self {
            slots: [const { HeldPacket { owner: HELD_FREE, order: 0, len: 0, mac: [0; 6], ip: [0; 4], label: 0, data: [0; ETH_MTU] } };
                LOOPBACK_HELD_MAX],
        }
    }

    /// `reserved`: free slots kept for other harts' first packet. An owner that holds nothing may take them.
    #[cfg_attr(feature = "loopback-guard-canary", allow(dead_code, reason = "the guard canary never queues a held packet"))]
    fn push(&mut self, owner: usize, packet: &[u8], mac: &[u8; 6], ip: &[u8; 4], label: u32, reserved: usize) -> bool {
        if packet.len() > ETH_MTU { return false; }
        // An owner's sequence starts over when empty and lasts at most one bounded drain.
        let order = self.slots.iter().filter(|s| s.owner == owner).map(|s| s.order)
            .max().map_or(0, |n| n + 1);
        let free = self.slots.iter().filter(|s| s.owner == HELD_FREE).count();
        #[cfg(not(feature = "loopback-hold-fair-canary"))]
        if order != 0 && free <= reserved { return false; }
        #[cfg(feature = "loopback-hold-fair-canary")]
        let _ = (free, reserved);
        let Some(slot) = self.slots.iter_mut().find(|s| s.owner == HELD_FREE) else { return false };
        slot.owner = owner;
        slot.order = order;
        slot.len = packet.len();
        slot.mac = *mac;
        slot.ip = *ip;
        slot.label = label;
        slot.data[..packet.len()].copy_from_slice(packet);
        true
    }

    /// The oldest packet `owner` held.
    fn pop(&mut self, owner: usize, out: &mut [u8; ETH_MTU]) -> Option<(usize, [u8; 6], [u8; 4], u32)> {
        let slot = self.slots.iter_mut().filter(|s| s.owner == owner).min_by_key(|s| s.order)?;
        slot.owner = HELD_FREE;
        out[..slot.len].copy_from_slice(&slot.data[..slot.len]);
        Some((slot.len, slot.mac, slot.ip, slot.label))
    }

    fn clear(&mut self, owner: usize) -> usize {
        let mut n = 0;
        self.slots.iter_mut().filter(|s| s.owner == owner).for_each(|s| { s.owner = HELD_FREE; n += 1; });
        n
    }

    #[cfg_attr(feature = "loopback-guard-canary", allow(dead_code, reason = "the guard canary never queues a held packet"))]
    fn holds(&self, owner: usize) -> bool {
        self.slots.iter().any(|s| s.owner == owner)
    }
}

/// Loopback packets that never reached the stack: refused by a full hold, or left past a drain's budget.
static LOOPBACK_DROPS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub fn loopback_drops() -> u64 { LOOPBACK_DROPS.load(Ordering::Relaxed) }

/// Other harts in a delivery that hold nothing yet: each may need one slot for the segment its delivery answers with.
#[cfg_attr(feature = "loopback-guard-canary", allow(dead_code, reason = "the guard canary never queues a held packet"))]
fn loopback_reserved(q: &HeldQueue, hart: usize) -> usize {
    LOOPBACK_ACTIVE.iter().enumerate()
        .filter(|&(h, a)| h != hart && a.load(Ordering::Acquire) && !q.holds(h))
        .count()
}

/// Hold `packet` for `hart`'s delivery in progress: 0, or [`SEND_FULL`] when it does not fit now.
#[cfg_attr(feature = "loopback-guard-canary", allow(dead_code, reason = "the guard canary never queues a held packet"))]
fn loopback_hold(hart: usize, packet: &[u8], mac: &[u8; 6], ip: &[u8; 4], label: u32) -> i32 {
    let mut q = LOOPBACK_HELD.lock();
    let reserved = loopback_reserved(&q, hart);
    if q.push(hart, packet, mac, ip, label, reserved) { return 0; }
    drop(q);
    LOOPBACK_DROPS.fetch_add(1, Ordering::Relaxed);
    SEND_FULL
}

/// Taken one packet at a time, never across a delivery: a delivery sends, and a send may take it again.
#[cfg_attr(feature = "loopback-guard-canary", allow(dead_code, reason = "the guard canary never takes the held queue"))]
static LOOPBACK_HELD: SpinLock<HeldQueue> = SpinLock::new(HeldQueue::new());

/// Hand up what the deliveries before this one on `hart` held, in the order it was sent, until nothing is left. Another hart's packets wait for that hart.
#[cfg_attr(feature = "loopback-guard-canary", allow(dead_code, reason = "the guard canary never drains the held queue"))]
fn loopback_drain(hart: usize, mut deliver: impl FnMut(&[u8], &[u8; 6], &[u8; 4], u32)) {
    let mut buf = [0u8; ETH_MTU];
    for _ in 0..LOOPBACK_DRAIN_MAX {
        let next = LOOPBACK_HELD.lock().pop(hart, &mut buf);
        let Some((len, mac, ip, label)) = next else { return };
        deliver(&buf[..len], &mac, &ip, label);
    }
    let left = LOOPBACK_HELD.lock().clear(hart);
    LOOPBACK_DROPS.fetch_add(left as u64, Ordering::Relaxed);
}

/// One level deep per call stack: a packet sent from inside a delivery is held and handed up when the delivery returns, so the stack never grows.
/// 0 once delivered or held, [`SEND_FULL`] when the hold has no room for it now, -1 on a hart the stack has no flag for.
/// `label` is what the sender's data carries ([`Ingress::Loopback`]).
/// Per hart, with preemption off. `loopback-guard-canary` restores the global flag and the drop; `loopback-preempt-probe` reschedules inside the window.
fn loopback_deliver(packet: &[u8], our_mac: &[u8; 6], our_ip: &[u8; 4], label: u32) -> i32 {
    #[cfg(all(not(target_os = "none"), test))]
    if loopback_test::lost() {
        LOOPBACK_DROPS.fetch_add(1, Ordering::Relaxed);
        return 0;
    }
    #[cfg(not(feature = "loopback-guard-canary"))]
    let _pinned = loopback_pin();
    #[cfg(not(feature = "loopback-guard-canary"))]
    let hart = loopback_hart();
    #[cfg(feature = "loopback-guard-canary")]
    let hart = 0;
    let Some(active) = LOOPBACK_ACTIVE.get(hart) else { return -1 };
    if active.swap(true, Ordering::Acquire) {
        #[cfg(feature = "loopback-guard-canary")]
        return -1;
        #[cfg(not(feature = "loopback-guard-canary"))]
        return loopback_hold(hart, packet, our_mac, our_ip, label);
    }
    deliver(packet, our_mac, our_ip, Ingress::Loopback { label });
    #[cfg(feature = "loopback-preempt-probe")]
    {
        azos_sync::preempt::set_need_resched();
        drop(azos_sync::critical_section());
    }
    #[cfg(not(feature = "loopback-guard-canary"))]
    loopback_drain(hart, |p, mac, ip, label| deliver(p, mac, ip, Ingress::Loopback { label }));
    active.store(false, Ordering::Release);
    0
}

/// Stands in for harts on the host: which one sends, and a delivery left open on one of them.
#[cfg(all(not(target_os = "none"), test))]
pub(crate) mod loopback_test {
    use super::*;

    pub(crate) const HARTS: usize = LOOPBACK_HARTS;
    pub(crate) const DRAIN_MAX: usize = LOOPBACK_DRAIN_MAX;

    pub(crate) fn on_hart(hart: usize) { LOOPBACK_TEST_HART.store(hart, Ordering::Relaxed); }

    /// What a send on `hart` sees while a delivery is in progress there.
    pub(crate) fn open_delivery(hart: usize) { LOOPBACK_ACTIVE[hart].store(true, Ordering::Release); }

    /// What that delivery does when it returns.
    pub(crate) fn close_delivery(hart: usize) {
        loopback_drain(hart, |p, mac, ip, label| deliver(p, mac, ip, Ingress::Loopback { label }));
        LOOPBACK_ACTIVE[hart].store(false, Ordering::Release);
    }

    pub(crate) fn held(hart: usize) -> usize {
        LOOPBACK_HELD.lock().slots.iter().filter(|s| s.owner == hart).count()
    }

    pub(crate) fn hold(hart: usize, packet: &[u8]) -> bool {
        loopback_hold(hart, packet, &[0; 6], &[0; 4], 0) == 0
    }

    pub(crate) fn free_slots() -> usize {
        LOOPBACK_HELD.lock().slots.iter().filter(|s| s.owner == HELD_FREE).count()
    }

    static LOSE_EVERY: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
    static SEEN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

    /// From now on every `n`-th loopback packet is lost after its send said it left, as one past a drain's budget is. 0: none.
    pub(crate) fn lose_every(n: usize) {
        SEEN.store(0, Ordering::Relaxed);
        LOSE_EVERY.store(n, Ordering::Relaxed);
    }

    pub(super) fn lost() -> bool {
        let n = LOSE_EVERY.load(Ordering::Relaxed);
        n != 0 && (SEEN.fetch_add(1, Ordering::Relaxed) + 1) % n == 0
    }

    pub(crate) fn drain(hart: usize, mut deliver: impl FnMut(&[u8], &[u8; 6], &[u8; 4])) {
        loopback_drain(hart, |p, mac, ip, _| deliver(p, mac, ip));
    }
}

/// Deliver a destination equal to our own IP up the stack. Anything else resolves through ARP and returns -1 with no MAC.
/// TCP leaves with Don't Fragment set (RFC 1191 §3). Only TCP has a size to adjust when the path is smaller than the link.
#[wcet(150_us)]
pub fn send(
    our_mac:  &[u8; 6],
    our_ip:   &[u8; 4],
    dst_ip:   &[u8; 4],
    proto:    u8,
    payload:  &[u8],
) -> i32 {
    send_ecn(our_mac, our_ip, dst_ip, proto, payload, 0)
}

/// [`send`] of a datagram whose data carries `label`. Only a delivery inside the node keeps it: a frame has no room for one.
pub(crate) fn send_datagram(our_mac: &[u8; 6], our_ip: &[u8; 4], dst_ip: &[u8; 4], payload: &[u8], label: u32) -> i32 {
    send_flags(our_mac, our_ip, dst_ip, IP_PROTO_UDP, &[], payload, 0, 0, label)
}

/// ECT(0) (RFC 3168 §5). The sender reacts to marks, so a router may mark this packet instead of dropping it.
pub const ECN_ECT0: u8 = 0b10;
/// CE. A router marked the packet (RFC 3168 §5).
pub const ECN_CE: u8 = 0b11;
/// The ECN field, the low two bits of the old TOS octet.
pub const ECN_MASK: u8 = 0b11;

/// [`send`] with `ecn` in the ECN field (RFC 3168 §5). [`ECN_ECT0`] on data of a connection that negotiated ECN, else 0 (Not-ECT). DSCP stays 0.
pub fn send_ecn(
    our_mac:  &[u8; 6],
    our_ip:   &[u8; 4],
    dst_ip:   &[u8; 4],
    proto:    u8,
    payload:  &[u8],
    ecn:      u8,
) -> i32 {
    let flags = if proto == IP_PROTO_TCP { IP_FLAG_DF } else { 0 };
    send_flags(our_mac, our_ip, dst_ip, proto, &[], payload, flags, ecn & ECN_MASK, 0)
}

/// [`send`] with options already padded to a 32-bit boundary (see [`build_header_with_options`]).
/// IGMP carries [`IP_OPT_ROUTER_ALERT`] (RFC 2236 §2). Returns -1 for options that cannot be encoded.
pub fn send_with_options(
    our_mac:  &[u8; 6],
    our_ip:   &[u8; 4],
    dst_ip:   &[u8; 4],
    proto:    u8,
    options:  &[u8],
    payload:  &[u8],
) -> i32 {
    send_flags(our_mac, our_ip, dst_ip, proto, options, payload, 0, 0, 0)
}

fn send_flags(
    our_mac:  &[u8; 6],
    our_ip:   &[u8; 4],
    dst_ip:   &[u8; 4],
    proto:    u8,
    options:  &[u8],
    payload:  &[u8],
    flags:    u16,
    ecn:      u8,
    label:    u32,
) -> i32 {
    if options.len() % 4 != 0 || options.len() > IP_OPTS_MAX { return -1; }
    let hdr_len   = IpHdr::MIN_SIZE + options.len();
    let total_len = hdr_len + payload.len();
    // Options count against the MTU like any other header octet.
    if total_len > ETH_MTU { return -1; }

    // Built in place behind the Ethernet header, so loopback and the wire share one buffer.
    // A second 1500-byte buffer on the task stack is a board reset waiting.
    const ETH_HDR: usize = ethernet::EthHdr::SIZE;
    let mut frame = [0u8; ethernet::ETH_FRAME_MAX];
    if ETH_HDR + total_len > frame.len() { return -1; }
    let ip_payload = &mut frame[ETH_HDR..];
    if build_header_flags(&mut ip_payload[..hdr_len], proto, our_ip, dst_ip,
                          options, payload.len() as u16, flags, ecn) != hdr_len {
        return -1;
    }
    ip_payload[hdr_len..total_len].copy_from_slice(payload);

    // Egress filter before loopback, ARP or the wire. A drop looks like a send. A reject is the caller's error.
    match super::filter::egress(&ip_payload[..total_len]) {
        super::filter::Verdict::Accept => {}
        super::filter::Verdict::Drop => return 0,
        super::filter::Verdict::Reject => return -1,
    }

    // An address of this node is delivered locally.
    // With several interfaces, a datagram to another interface's address is delivered as arriving there.
    if let Some((lo_mac, lo_ip)) = loopback_endpoint(our_mac, our_ip, dst_ip) {
        // A TCP ACK over loopback is sent from inside the delivery of the segment it answers: `loopback_deliver` holds it.
        return loopback_deliver(&ip_payload[..total_len], &lo_mac, &lo_ip, label);
    }

    // A joined group receives its own send (`IP_MULTICAST_LOOP` default 1). Other hosts are members too, so this still goes out.
    if super::igmp::is_multicast(dst_ip) && super::igmp::is_joined(dst_ip) {
        let _ = loopback_deliver(&ip_payload[..total_len], our_mac, our_ip, label);
    }

    // Longest prefix (RFC 1122 §3.3.1). No route is -1, not an ARP on whatever link exists.
    // Broadcast and multicast leave by the interface that owns the source, or the first one up when the source is unset.
    let is_multicast = super::igmp::is_multicast(dst_ip);
    let eg = if is_multicast || *dst_ip == [0xff; 4] {
        let ifindex = match iface_owning(our_ip).or_else(first_attached) {
            Some(n) => n,
            None => return -1,
        };
        match iface_get(ifindex) {
            Some(iface) => Egress { ifindex, next_hop: *dst_ip, iface },
            None => return -1,
        }
    } else {
        match route(dst_ip) {
            Some(e) => e,
            None => return -1,
        }
    };
    emit(&mut frame, total_len, dst_ip, &eg, is_multicast)
}

/// What a send answers when the NIC's transmit ring is full: `Again`. The frame did not leave and the ring drains, so it is worth another try.
/// `-1` is every other refusal.
pub const SEND_FULL: i32 = -(azos_abi::error::Status::Again as i32);

/// The answer of a send whose frame [`net_raw_send`](super::net_raw_send) answered `n` for: 0 once the driver took it.
pub(crate) fn sent(n: i32) -> i32 {
    match n {
        1.. => 0,
        SEND_FULL => SEND_FULL,
        _ => -1,
    }
}

fn emit(
    frame:        &mut [u8; ethernet::ETH_FRAME_MAX],
    total_len:    usize,
    dst_ip:       &[u8; 4],
    eg:           &Egress,
    is_multicast: bool,
) -> i32 {
    // The link's own MTU. The earlier check only bounds the buffer.
    if total_len > eg.iface.mtu as usize { return -1; }
    let (our_mac, our_ip) = (&eg.iface.mac, &eg.iface.ip);
    const ETH_HDR: usize = ethernet::EthHdr::SIZE;

    // Limited broadcast (RFC 919, never forwarded) and the subnet broadcast (RFC 922) use the all-ones MAC. No ARP.
    let is_broadcast = *dst_ip == [0xff; 4] || *dst_ip == eg.iface.broadcast();

    // RFC 1112 §6.4: a group maps to `01:00:5E:xx:xx:xx`. No host owns it, so ARP would fail.
    let dst_mac = if is_multicast {
        super::igmp::multicast_mac(dst_ip)
    } else if is_broadcast {
        [0xffu8; 6]
    } else {
        let known = if cfg!(feature = "arp-emit-unsolicited-canary") {
            arp::lookup_on(eg.ifindex, &eg.next_hop)
        } else {
            arp::lookup_solicited_verified_on(eg.ifindex, our_mac, our_ip, &eg.next_hop)
        };
        match known {
            Some(m) => m,
            None    => {
                // No MAC yet. The ARP goes out and the frame waits. The caller is told it was accepted.
                arp::send_request_on(eg.ifindex, our_mac, our_ip, &eg.next_hop);
                return enqueue_for_arp(eg.ifindex, our_mac, &eg.next_hop, &frame[ETH_HDR..ETH_HDR + total_len]);
            }
        }
    };

    let frame_len = ETH_HDR + total_len;
    frame[0..6].copy_from_slice(&dst_mac);
    frame[6..12].copy_from_slice(our_mac);
    frame[12..14].copy_from_slice(&ETH_TYPE_IP.to_be_bytes());

    sent(super::net_raw_send(&frame[..frame_len]))
}

// Numbers start at 1. 0 means none. Lock order: `IFACES`, then `ROUTES`. Neither is held across ARP or a send.
// Longest prefix, then lowest metric, then kind (connected, static, lease), then lowest interface.
// Connected routes come from each interface, so a DHCP move cannot leave a stale one. The lease default sits at [`LEASE_METRIC`], so a static default beats it.

/// 1-based. 0 is none.
pub type IfIndex = u8;

pub const MAX_IFS: usize = azos_limits::NET_MAX_INTERFACES;

/// The first NIC, and the one the single-address consumers read.
pub const PRIMARY_IF: IfIndex = 1;

/// No NIC attached yet. The address can be configured before the probe, and nothing can leave.
pub const NIC_NONE: u8 = u8::MAX;

/// Metric of a configured default route, above the 0 a topology row has unless it says otherwise.
pub const LEASE_METRIC: u32 = 100;

pub const MAX_STATIC_ROUTES: usize = azos_limits::TOPOLOGY_MAX_ROUTES;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Iface {
    pub mac:  [u8; 6],
    pub mtu:  u16,
    /// `0.0.0.0` until configured.
    pub ip:   [u8; 4],
    pub mask: [u8; 4],
    /// Default gateway from the address configuration. `0.0.0.0` means none.
    pub gateway: [u8; 4],
    /// RFC 7217 link-local. All zero when the interface came up before the entropy pool was seeded.
    pub ip6_link_local: [u8; 16],
    /// The driver's NIC number (`net_queue`), or [`NIC_NONE`].
    pub nic:  u8,
    /// `ip` is the built-in one, standing in until a lease: nobody was told of it.
    pub assumed: bool,
}

/// Address, mask and gateway.
pub type Ipv4Setting = ([u8; 4], [u8; 4], [u8; 4]);

impl Iface {
    pub const fn detached(ip: [u8; 4], mask: [u8; 4], gateway: [u8; 4]) -> Self {
        Iface {
            mac: [0; 6], mtu: ETH_MTU as u16, ip, mask, gateway,
            ip6_link_local: [0; 16], nic: NIC_NONE, assumed: false,
        }
    }

    pub fn attached(&self) -> bool { self.nic != NIC_NONE }

    /// It has an address, and one that was given to it.
    pub fn addressed(&self) -> bool { self.ip != [0; 4] && !self.assumed }

    /// The one hold on an address: a live machine keeps the one a signed stop comes in by. The refusal is recorded.
    pub fn held(&self) -> bool {
        use azos_common::envelope::{setting_held, StopSetting};
        self.addressed() && setting_held(StopSetting::Address)
    }

    /// Whether `new` is refused in place of what it has. The same setting again changes nothing.
    pub fn keeps(&self, new: Ipv4Setting) -> bool {
        (self.ip, self.mask, self.gateway) != new && self.held()
    }

    /// Subnet-directed broadcast, `network | ~mask` (RFC 922).
    pub fn broadcast(&self) -> [u8; 4] {
        let mut b = [0u8; 4];
        for i in 0..4 { b[i] = (self.ip[i] & self.mask[i]) | !self.mask[i]; }
        b
    }

}

pub fn iface_name(ifindex: IfIndex) -> [u8; 4] {
    [b'e', b't', b'h', b'0'.wrapping_add(ifindex.wrapping_sub(1) % 10)]
}

/// Prefix length, or `None` when the mask has a hole in it (`255.0.255.0`).
pub fn mask_prefix_len(mask: &[u8; 4]) -> Option<u8> {
    let m = u32::from_be_bytes(*mask);
    (m.leading_ones() + m.trailing_zeros() == 32).then_some(m.leading_ones() as u8)
}

fn in_prefix(addr: &[u8; 4], net: &[u8; 4], plen: u8) -> bool {
    if plen == 0 { return true; }
    let m = u32::MAX << (32 - plen as u32);
    (u32::from_be_bytes(*addr) & m) == (u32::from_be_bytes(*net) & m)
}

static IFACES: SpinLock<[Option<Iface>; MAX_IFS]> = SpinLock::new([None; MAX_IFS]);

/// On the host, a primary interface with no NIC answers as the fixed test address.
/// A test that attaches interface 1 gets the real table.
fn with_ifaces<R>(f: impl FnOnce(&[Option<Iface>; MAX_IFS]) -> R) -> R {
    let t = IFACES.lock();
    #[cfg(not(target_os = "none"))]
    if !matches!(t[0], Some(i) if i.attached()) {
        let mut seamed = *t;
        seamed[0] = Some(Iface {
            mac: super::net_get_mac(),
            mtu: ETH_MTU as u16,
            ip: super::net_get_ip(),
            mask: super::net_get_mask(),
            gateway: super::net_get_gateway(),
            ip6_link_local: [0; 16],
            nic: 0,
            assumed: false,
        });
        return f(&seamed);
    }
    f(&t)
}

/// Address, mask and gateway (`0.0.0.0` for none). The primary interface is created, with no NIC, if it does not exist yet.
/// `false` when the interface does not exist, the mask has a hole in it, or a live machine keeps the address it has ([`Iface::keeps`]).
pub fn iface_configure(ifindex: IfIndex, ip: [u8; 4], mask: [u8; 4], gateway: [u8; 4]) -> bool {
    if mask_prefix_len(&mask).is_none() { return false; }
    let Some(slot) = (ifindex as usize).checked_sub(1).filter(|&s| s < MAX_IFS) else { return false };
    // Asked without the table's lock: a refusal writes a record.
    let had = IFACES.lock()[slot];
    if let Some(i) = had.filter(|i| i.keeps((ip, mask, gateway))) {
        azos_records::kwarn!("[NET] interface {} keeps {}.{}.{}.{}: the machine is live, and a signed stop comes in by this address",
            ifindex, i.ip[0], i.ip[1], i.ip[2], i.ip[3]);
        return false;
    }
    let mut t = IFACES.lock();
    match &mut t[slot] {
        Some(i) => { *i = Iface { ip, mask, gateway, assumed: false, ..*i }; true }
        None if ifindex == PRIMARY_IF => {
            t[slot] = Some(Iface::detached(ip, mask, gateway));
            true
        }
        None => false,
    }
}

/// The address `ifindex` was just given only stands in until a lease ([`Iface::assumed`]). The next one written is its own again.
pub fn iface_assume(ifindex: IfIndex) {
    if let Some(Some(i)) = IFACES.lock().get_mut((ifindex as usize).wrapping_sub(1)) {
        i.assumed = true;
    }
}

/// Attach NIC `nic`. The primary keeps an address already configured. A NIC that left and came back keeps its slot. `None` when the table is full.
pub fn iface_attach(nic: u8, mac: [u8; 6], mtu: u16, ip6_link_local: [u8; 16]) -> Option<IfIndex> {
    let mut t = IFACES.lock();
    let slot = match t.iter().position(|i| i.is_some_and(|i| i.nic == nic)) {
        Some(s) => s,
        None => match t[0] {
            None => 0,
            Some(i) if !i.attached() => 0,
            Some(_) => (1..MAX_IFS).find(|&s| t[s].is_none())?,
        },
    };
    let base = t[slot].unwrap_or(Iface::detached([0; 4], [0; 4], [0; 4]));
    t[slot] = Some(Iface { mac, mtu, ip6_link_local, nic, ..base });
    Some(slot as IfIndex + 1)
}

/// How often the NIC of each interface was taken away (`azos_abi::nic_queue::at_generation`), by `ifindex - 1`.
static GENERATIONS: [AtomicU16; MAX_IFS] = [const { AtomicU16::new(0) }; MAX_IFS];

/// Which NIC the interface has now, or waits for: a capability for the queue of an earlier one is stale.
pub fn iface_generation(ifindex: IfIndex) -> u16 {
    let slot = (ifindex as usize).checked_sub(1).and_then(|s| GENERATIONS.get(s));
    slot.map_or(GENERATION_SPENT, |g| g.load(Ordering::Acquire))
}

/// NIC `nic` is gone: its interface keeps its number and address for the next one, not its queue's holders. The interface.
/// The count stops at `GENERATION_SPENT` instead of coming round to a generation an old holder has.
pub fn iface_left(nic: u8) -> Option<IfIndex> {
    let slot = with_ifaces(|t| t.iter().position(|i| i.is_some_and(|i| i.nic == nic)))?;
    let _ = GENERATIONS[slot].fetch_update(Ordering::AcqRel, Ordering::Acquire, |g| (g < GENERATION_SPENT).then_some(g + 1));
    Some(slot as IfIndex + 1)
}

pub fn iface_get(ifindex: IfIndex) -> Option<Iface> {
    let slot = (ifindex as usize).checked_sub(1)?;
    with_ifaces(|t| t.get(slot).copied().flatten())
}

pub fn iface_count() -> usize {
    with_ifaces(|t| t.iter().flatten().count())
}

/// The interface of the driver's NIC number `nic`.
pub fn iface_by_nic(nic: usize) -> Option<IfIndex> {
    with_ifaces(|t| t.iter().position(|i| i.is_some_and(|i| i.attached() && i.nic as usize == nic)).map(|s| s as IfIndex + 1))
}

pub fn iface_by_mac(mac: &[u8; 6]) -> Option<IfIndex> {
    with_ifaces(|t| {
        t.iter().position(|i| matches!(i, Some(i) if i.attached() && i.mac == *mac))
            .map(|s| s as IfIndex + 1)
    })
}

pub fn iface_owning(ip: &[u8; 4]) -> Option<IfIndex> {
    if *ip == [0; 4] { return None; }
    with_ifaces(|t| {
        t.iter().position(|i| matches!(i, Some(i) if i.attached() && i.ip == *ip))
            .map(|s| s as IfIndex + 1)
    })
}

/// `127.0.0.0/8` never leaves the node (RFC 1122 §3.2.1.3 (g)).
pub fn is_loopback(a: &[u8; 4]) -> bool { a[0] == 127 }

/// May a port be bound to `a`: any address, loopback, a broadcast, a group, or an address of an interface, attached or not. Another host's is refused.
pub fn may_bind(a: &[u8; 4]) -> bool {
    *a == [0; 4] || *a == [0xff; 4] || is_loopback(a) || super::igmp::is_multicast(a)
        || with_ifaces(|t| t.iter().flatten().any(|i| i.ip == *a || i.broadcast() == *a))
        || cfg!(feature = "foreign-bind-canary")
}

/// A port bound to a loopback address, and a packet from the wire: the port is not there.
#[inline]
pub(crate) fn hidden(node_only: bool, remote: bool) -> bool {
    node_only && remote && !cfg!(feature = "loopback-bind-open-canary")
}

/// Our address of a packet to `dst`: `dst` itself when it is loopback, so the reply comes back from the address that was dialled, else `primary`.
pub(crate) fn our_end(dst: &[u8; 4], primary: [u8; 4]) -> [u8; 4] {
    if is_loopback(dst) { *dst } else { primary }
}

pub(crate) fn loopback_endpoint(our_mac: &[u8; 6], our_ip: &[u8; 4], dst: &[u8; 4]) -> Option<([u8; 6], [u8; 4])> {
    if is_loopback(dst) && !cfg!(feature = "loopback-net-canary") { return Some((*our_mac, *dst)); }
    iface_owning(dst).and_then(iface_get).map(|i| (i.mac, i.ip))
        .or_else(|| (dst == our_ip && *dst != [0; 4]).then_some((*our_mac, *our_ip)))
}

pub fn iface_by_name(name: &[u8]) -> Option<IfIndex> {
    (1..=MAX_IFS as IfIndex).find(|&n| name == iface_name(n)).filter(|&n| iface_get(n).is_some())
}

fn first_attached() -> Option<IfIndex> {
    with_ifaces(|t| {
        t.iter().position(|i| matches!(i, Some(i) if i.attached())).map(|s| s as IfIndex + 1)
    })
}

/// `via` of `0.0.0.0` means the destination is on the link.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Route {
    pub dest:    [u8; 4],
    pub plen:    u8,
    pub via:     [u8; 4],
    pub ifindex: IfIndex,
    pub metric:  u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RouteError {
    BadPrefix,
    NoSuchInterface,
    /// A route to this destination at this metric is already there.
    Duplicate,
    Full,
}

static ROUTES: SpinLock<[Option<Route>; MAX_STATIC_ROUTES]> =
    SpinLock::new([None; MAX_STATIC_ROUTES]);

/// Add a static route. Host bits of `dest` beyond `plen` are cleared.
pub fn route_add(
    dest: [u8; 4], plen: u8, via: [u8; 4], ifindex: IfIndex, metric: u32,
) -> Result<(), RouteError> {
    if plen > 32 { return Err(RouteError::BadPrefix); }
    if iface_get(ifindex).is_none() { return Err(RouteError::NoSuchInterface); }
    let mut net = u32::from_be_bytes(dest);
    if plen < 32 { net &= if plen == 0 { 0 } else { u32::MAX << (32 - plen as u32) }; }
    let r = Route { dest: net.to_be_bytes(), plen, via, ifindex, metric };
    let mut t = ROUTES.lock();
    if t.iter().flatten().any(|x| x.dest == r.dest && x.plen == plen && x.metric == metric) {
        return Err(RouteError::Duplicate);
    }
    match t.iter_mut().find(|s| s.is_none()) {
        Some(s) => { *s = Some(r); Ok(()) }
        None => Err(RouteError::Full),
    }
}

/// The static routes, in the order they were added.
pub fn routes() -> [Option<Route>; MAX_STATIC_ROUTES] {
    *ROUTES.lock()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Egress {
    pub ifindex:  IfIndex,
    /// The address to resolve on that link: the gateway, or the destination when it is on-link.
    pub next_hop: [u8; 4],
    pub iface:    Iface,
}

/// Longest prefix, then lowest metric, then kind (connected, static, lease), then lowest interface.
pub fn route(dst: &[u8; 4]) -> Option<Egress> {
    best_route(dst, false)
}

/// Interface of the best default route. What [`nat`] translates behind.
pub fn uplink() -> Option<IfIndex> {
    best_route(&[0; 4], true).map(|e| e.ifindex)
}

fn best_route(dst: &[u8; 4], default_only: bool) -> Option<Egress> {
    // (plen, metric, kind, ifindex, next hop). Better means a longer prefix, then the lower of each of the rest.
    type Cand = (u8, u32, u8, IfIndex, [u8; 4]);
    fn better(a: &Cand, b: &Cand) -> bool {
        (a.0, b.1, b.2, b.3) > (b.0, a.1, a.2, a.3)
    }
    with_ifaces(|t| {
        let mut best: Option<Cand> = None;
        let mut offer = |c: Cand| {
            if default_only && c.0 != 0 { return; }
            if best.as_ref().map_or(true, |b| better(&c, b)) { best = Some(c); }
        };
        for (s, i) in t.iter().enumerate() {
            let Some(i) = i.filter(|i| i.attached()) else { continue };
            let ifx = s as IfIndex + 1;
            if i.ip != [0; 4] {
                if let Some(plen) = mask_prefix_len(&i.mask) {
                    if in_prefix(dst, &i.ip, plen) { offer((plen, 0, 0, ifx, *dst)); }
                }
                if i.gateway != [0; 4] { offer((0, LEASE_METRIC, 2, ifx, i.gateway)); }
            }
        }
        for r in ROUTES.lock().iter().flatten() {
            let attached = (r.ifindex as usize).checked_sub(1).and_then(|s| t[s]).map_or(false, |i| i.attached());
            if attached && in_prefix(dst, &r.dest, r.plen) {
                let via = if r.via == [0; 4] { *dst } else { r.via };
                offer((r.plen, r.metric, 1, r.ifindex, via));
            }
        }
        best.and_then(|(_, _, _, ifx, next_hop)| {
            t[ifx as usize - 1].map(|iface| Egress { ifindex: ifx, next_hop, iface })
        })
    })
}

/// Forget every interface and route, so the host seam answers interface 1 again.
pub fn ifaces_reset_for_test() {
    *IFACES.lock() = [None; MAX_IFS];
    for g in &GENERATIONS { g.store(0, Ordering::Release); }
    *ROUTES.lock() = [None; MAX_STATIC_ROUTES];
}

/// Whole queue, not per neighbour. `ARP_TABLE` has no per-entry state to hang a queue on, and four frames is about 6 KiB.
pub const ARP_TXQ_SIZE: usize = 4;

/// Same 5 s as `ARP_PENDING_TTL_TICKS`. A frame must not outlive the question it waits on, or a late reply would send a datagram nobody expects.
pub const ARP_TXQ_TTL_TICKS: u64 = 5 * azos_time::TIMER_FREQ;

#[derive(Clone, Copy)]
struct QueuedFrame {
    /// Ethernet frame with a zero destination MAC. That is the only field filled in later.
    frame:    [u8; ethernet::ETH_FRAME_MAX],
    len:      u16,
    /// The link it leaves by. The same next hop can be asked about on two.
    ifindex:  IfIndex,
    dst_ip:   [u8; 4],
    deadline: u64,
    valid:    bool,
}

impl QueuedFrame {
    const fn new() -> Self {
        QueuedFrame {
            frame: [0u8; ethernet::ETH_FRAME_MAX],
            len: 0,
            ifindex: 0,
            dst_ip: [0; 4],
            deadline: 0,
            valid: false,
        }
    }
}

static ARP_TXQ: SpinLock<[QueuedFrame; ARP_TXQ_SIZE]> =
    SpinLock::new([QueuedFrame::new(); ARP_TXQ_SIZE]);

static TXQ_QUEUED:      AtomicU32 = AtomicU32::new(0);
static TXQ_SENT:        AtomicU32 = AtomicU32::new(0);
static TXQ_DROPPED_FULL: AtomicU32 = AtomicU32::new(0);
static TXQ_EXPIRED:     AtomicU32 = AtomicU32::new(0);

/// `(queued, sent, dropped_full, expired)`. A rising `expired` means no ARP answer. A rising `dropped_full` means the queue is too small.
pub fn arp_txq_stats() -> (u32, u32, u32, u32) {
    (
        TXQ_QUEUED.load(Ordering::Relaxed),
        TXQ_SENT.load(Ordering::Relaxed),
        TXQ_DROPPED_FULL.load(Ordering::Relaxed),
        TXQ_EXPIRED.load(Ordering::Relaxed),
    )
}

pub fn arp_txq_reset_for_test() {
    let mut q = ARP_TXQ.lock();
    for i in 0..ARP_TXQ_SIZE { q[i] = QueuedFrame::new(); }
    TXQ_QUEUED.store(0, Ordering::Relaxed);
    TXQ_SENT.store(0, Ordering::Relaxed);
    TXQ_DROPPED_FULL.store(0, Ordering::Relaxed);
    TXQ_EXPIRED.store(0, Ordering::Relaxed);
}

/// 0 if the frame was accepted. -1 if it does not fit or every slot is taken.
fn enqueue_for_arp(ifindex: IfIndex, our_mac: &[u8; 6], dst_ip: &[u8; 4], ip_payload: &[u8]) -> i32 {
    let frame_len = ethernet::EthHdr::SIZE + ip_payload.len();
    if frame_len > ethernet::ETH_FRAME_MAX { return -1; }

    let now = azos_time::now();
    let mut q = ARP_TXQ.lock();

    // Sweep first, so a queue full of dead frames does not refuse a live one.
    for i in 0..ARP_TXQ_SIZE {
        if q[i].valid && now >= q[i].deadline {
            q[i].valid = false;
            TXQ_EXPIRED.fetch_add(1, Ordering::Relaxed);
        }
    }

    let slot = match (0..ARP_TXQ_SIZE).find(|&i| !q[i].valid) {
        Some(i) => i,
        None => { TXQ_DROPPED_FULL.fetch_add(1, Ordering::Relaxed); return -1; }
    };

    // Zero destination MAC. Everything else is final, so resolution is a 6-byte patch and a send.
    ethernet::build(&mut q[slot].frame[..frame_len], &[0u8; 6], our_mac,
                    ETH_TYPE_IP, ip_payload);
    q[slot].len      = frame_len as u16;
    q[slot].ifindex  = ifindex;
    q[slot].dst_ip   = *dst_ip;
    q[slot].deadline = now + ARP_TXQ_TTL_TICKS;
    q[slot].valid    = true;
    TXQ_QUEUED.fetch_add(1, Ordering::Relaxed);
    0
}

/// Send what was waiting on this address. Called after `arp::handle` has released `ARP_TABLE`. Nothing here runs under another net lock.
pub fn arp_resolved(ifindex: IfIndex, ip: &[u8; 4], mac: &[u8; 6]) {
    let now = azos_time::now();
    loop {
        // One frame per pass. The lock is dropped before the send, or the driver's lock would sit under this one.
        let ready = {
            let mut q = ARP_TXQ.lock();
            let mut found: Option<([u8; ethernet::ETH_FRAME_MAX], usize)> = None;
            for i in 0..ARP_TXQ_SIZE {
                if !q[i].valid { continue; }
                if now >= q[i].deadline {
                    q[i].valid = false;
                    TXQ_EXPIRED.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                if q[i].ifindex == ifindex && q[i].dst_ip == *ip {
                    let len = q[i].len as usize;
                    q[i].frame[..6].copy_from_slice(mac);
                    found = Some((q[i].frame, len));
                    q[i].valid = false;
                    break;
                }
            }
            found
        };
        match ready {
            Some((frame, len)) => {
                if super::net_raw_send(&frame[..len]) > 0 {
                    TXQ_SENT.fetch_add(1, Ordering::Relaxed);
                }
            }
            None => break,
        }
    }
}

/// Starts as Kconfig `NET_IP_FORWARD`.
static FORWARDING: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(azos_limits::NET_IP_FORWARD);

#[inline(always)]
pub fn forwarding() -> bool {
    FORWARDING.load(Ordering::Relaxed)
}

pub fn set_forwarding_for_test(on: bool) {
    FORWARDING.store(on, Ordering::Relaxed);
}

/// Sustained ICMP errors a router sends per second. The answers must not become a flood of their own (RFC 1812 §4.3.2.8).
const ICMP_ERRORS_PER_SEC: u32 = 50;
static ICMP_ERR_WINDOW: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static ICMP_ERR_SENT: AtomicU32 = AtomicU32::new(0);

/// A unicast a router may forward: not unspecified, broadcast, loopback, multicast or class E.
fn routable_unicast(a: &[u8; 4]) -> bool {
    *a != [0; 4] && *a != [0xff; 4] && a[0] != 127 && a[0] < 240 && !super::igmp::is_multicast(a)
}

/// Subnet-directed broadcast of an interface (RFC 2644: never forwarded).
fn is_directed_broadcast(a: &[u8; 4]) -> bool {
    with_ifaces(|t| t.iter().flatten().any(|i| i.attached() && i.ip != [0; 4] && i.broadcast() == *a))
}

/// ICMP error to the sender of `offender`, quoting the header and the next eight bytes (RFC 792). Not about an ICMP error, and rate-limited.
fn icmp_error(ing: &Iface, typ: u8, code: u8, rest: [u8; 4], offender: &[u8]) {
    let ihl = (offender[0] & 0x0F) as usize * 4;
    let src = [offender[12], offender[13], offender[14], offender[15]];
    if !routable_unicast(&src) {
        return;
    }
    if offender[9] == IP_PROTO_ICMP
        && matches!(offender.get(ihl), Some(3 | 4 | 5 | 11 | 12))
    {
        return;
    }
    let now = azos_time::now();
    if now.wrapping_sub(ICMP_ERR_WINDOW.load(Ordering::Relaxed)) >= azos_time::TIMER_FREQ {
        ICMP_ERR_WINDOW.store(now, Ordering::Relaxed);
        ICMP_ERR_SENT.store(0, Ordering::Relaxed);
    }
    if ICMP_ERR_SENT.fetch_add(1, Ordering::Relaxed) >= ICMP_ERRORS_PER_SEC {
        return;
    }
    let quoted = (ihl + 8).min(offender.len());
    let mut icmp = [0u8; 8 + IP_HDR_MIN + IP_OPTS_MAX + 8];
    icmp[0] = typ;
    icmp[1] = code;
    icmp[4..8].copy_from_slice(&rest);
    icmp[8..8 + quoted].copy_from_slice(&offender[..quoted]);
    let len = 8 + quoted;
    let cs = checksum(&icmp[..len]).to_be_bytes();
    icmp[2] = cs[0];
    icmp[3] = cs[1];
    let _ = send(&ing.mac, &ing.ip, &src, IP_PROTO_ICMP, &icmp[..len]);
}

/// Options a router may keep: padding and Router Alert. Not a source route, record route or timestamp.
fn forwardable_options(opts: &[u8]) -> bool {
    if cfg!(feature = "forward-ip-options-canary") {
        return true;
    }
    const EOL: u8 = 0;
    const NOP: u8 = 1;
    const ROUTER_ALERT: u8 = 0x94;
    let mut i = 0;
    while i < opts.len() {
        match opts[i] {
            EOL => return true,
            NOP => i += 1,
            ROUTER_ALERT => i += 4,
            _ => return false,
        }
    }
    true
}

fn refuse_forward(packet: &[u8], in_mac: &[u8; 6], ing: &Iface) {
    super::filter::refuse(super::filter::Hook::Forward, super::filter::Verdict::Drop, packet, in_mac, &ing.ip);
}

/// Route a packet that arrived on `in_mac`. `answer` means translate a masqueraded reply before routing.
fn forward(pkt: &[u8], in_mac: &[u8; 6], answer: bool) {
    const ETH_HDR: usize = ethernet::EthHdr::SIZE;
    let Some(in_if) = iface_by_mac(in_mac) else { return };
    let Some(ing) = iface_get(in_if) else { return };
    let ihl = (pkt[0] & 0x0F) as usize * 4;
    let total = pkt.len();
    let src = [pkt[12], pkt[13], pkt[14], pkt[15]];
    let dst = [pkt[16], pkt[17], pkt[18], pkt[19]];
    // Multicast is not forwarded. On a LAN that is routine traffic, not a refusal worth a record.
    if !answer && super::igmp::is_multicast(&dst) {
        return;
    }
    // A packet from the uplink that is not the answer to a mapping does not open a flow.
    if !answer && nat::masquerading() && uplink() == Some(in_if) {
        refuse_forward(pkt, in_mac, &ing);
        return;
    }
    if !routable_unicast(&src) || is_directed_broadcast(&dst) {
        refuse_forward(pkt, in_mac, &ing);
        return;
    }
    // Not routed: another address of ours (this stack is not a weak host), or a hairpin at the uplink address.
    if !answer && (!routable_unicast(&dst) || iface_owning(&dst).is_some()) {
        refuse_forward(pkt, in_mac, &ing);
        return;
    }
    if !forwardable_options(&pkt[IpHdr::MIN_SIZE..ihl]) {
        refuse_forward(pkt, in_mac, &ing);
        return;
    }
    if pkt[8] <= 1 {
        icmp_error(&ing, ICMP_TIME_EXCEEDED, 0, [0; 4], pkt);
        return;
    }
    let now = azos_time::now();
    let mut frame = [0u8; ethernet::ETH_FRAME_MAX];
    if ETH_HDR + total > frame.len() { return; }
    let ip = &mut frame[ETH_HDR..ETH_HDR + total];
    ip.copy_from_slice(pkt);
    let mut conn = None;
    if answer {
        conn = nat::inbound(ip, ihl, in_if, now);
        if conn.is_none() { return; }
    }
    // After the translation the destination is the LAN host.
    let dst = [ip[16], ip[17], ip[18], ip[19]];
    if !routable_unicast(&dst) || iface_owning(&dst).is_some() {
        refuse_forward(ip, in_mac, &ing);
        return;
    }
    let Some(eg) = route(&dst) else {
        icmp_error(&ing, ICMP_DEST_UNREACHABLE, 0, [0; 4], pkt);
        return;
    };
    if eg.ifindex == in_if {
        refuse_forward(ip, in_mac, &ing);
        return;
    }
    if total > eg.iface.mtu as usize {
        let mtu = eg.iface.mtu.to_be_bytes();
        icmp_error(&ing, ICMP_DEST_UNREACHABLE, ICMP_FRAG_NEEDED, [0, 0, mtu[0], mtu[1]], pkt);
        return;
    }
    ip[8] -= 1;
    ip[10] = 0;
    ip[11] = 0;
    let cs = checksum(&ip[..ihl]).to_be_bytes();
    ip[10] = cs[0];
    ip[11] = cs[1];

    let masquerade = !answer && nat::masquerading() && uplink() == Some(eg.ifindex);
    if masquerade {
        if eg.iface.ip == [0; 4] {
            refuse_forward(ip, in_mac, &ing);
            return;
        }
        conn = Some(super::filter::ConnState {
            phase: nat::phase_out(ip, ihl, eg.ifindex, now),
            reply: false,
        });
    }
    if !super::filter::forward(ip, conn.as_ref(), in_mac, &ing.ip) { return; }
    if masquerade && nat::outbound(ip, ihl, eg.ifindex, eg.iface.ip, now).is_err() {
        refuse_forward(ip, in_mac, &ing);
        return;
    }
    let _ = emit(&mut frame, total, &dst, &eg, false);
}

static MARTIAN_DROPS: AtomicU32 = AtomicU32::new(0);

/// Frames dropped for a source address that cannot be a peer, IPv4 and IPv6. Monotonic and never reset, so compare a delta.
pub fn martian_drops() -> u32 {
    MARTIAN_DROPS.load(Ordering::Relaxed)
}

pub(crate) fn note_martian_drop() {
    MARTIAN_DROPS.fetch_add(1, Ordering::Relaxed);
}

static FOREIGN_L2_DROPS: AtomicU32 = AtomicU32::new(0);

/// Packets for another host that arrived in a frame not unicast to our MAC and were not routed, and frames kept from the holder of a NIC queue. Monotonic, never reset.
pub fn foreign_l2_drops() -> u32 {
    FOREIGN_L2_DROPS.load(Ordering::Relaxed)
}

pub(crate) fn note_foreign_l2_drop() {
    FOREIGN_L2_DROPS.fetch_add(1, Ordering::Relaxed);
}

/// Only a frame unicast to our MAC is a routing request. A broadcast, multicast or flooded foreign frame is dropped and counted.
fn forward_frame(pkt: &[u8], in_mac: &[u8; 6], answer: bool, l2_ours: bool) {
    if !l2_ours && !cfg!(feature = "forward-l2-dst-canary") {
        FOREIGN_L2_DROPS.fetch_add(1, Ordering::Relaxed);
        return;
    }
    forward(pkt, in_mac, answer);
}

/// The subnet broadcast of the link `our_mac` is on. `/31` and `/32` have none (RFC 3021 §3).
fn link_broadcast(our_mac: &[u8; 6]) -> Option<[u8; 4]> {
    let i = iface_by_mac(our_mac).and_then(iface_get)?;
    (i.ip != [0; 4] && u32::from_be_bytes(i.mask).count_zeros() >= 2).then(|| i.broadcast())
}

/// RFC 1122 §3.2.1.3: a datagram whose source is invalid is silently discarded. A source is invalid when it is loopback (g), `0.0.0.0` (a), a broadcast (c, d), a multicast or class E address, or one of our own.
/// `0.0.0.0` is the source of a DHCP client's request, so UDP to port 67 passes, and of a snooping switch's proxy query (RFC 4541 §2.1.1), so IGMP passes.
fn martian_source(payload: &[u8], our_mac: &[u8; 6]) -> bool {
    if payload.len() < IpHdr::MIN_SIZE { return false; }
    let src = [payload[12], payload[13], payload[14], payload[15]];
    if src == [0; 4] {
        let ihl = (payload[0] & 0x0F) as usize * 4;
        let to_dhcp_server = payload[9] == IP_PROTO_UDP
            && payload.get(ihl + 2..ihl + 4) == Some(&[0, 67][..]);
        let snooped_query = payload[9] == super::igmp::IP_PROTO_IGMP;
        return !(to_dhcp_server || snooped_query);
    }
    src[0] == 127
        || src[0] >= 224
        || (!cfg!(feature = "martian-link-terms-canary")
            && (iface_owning(&src).is_some() || link_broadcast(our_mac) == Some(src)))
}

/// RFC 1122 §4.2.3.10: a segment to a broadcast or multicast address is discarded. TCP is unicast only.
fn non_unicast_dst(dst: &[u8; 4], our_mac: &[u8; 6]) -> bool {
    *dst == [0; 4]
        || *dst == [0xff; 4]
        || super::igmp::is_multicast(dst)
        || link_broadcast(our_mac) == Some(*dst)
}

/// The entry for a frame from the wire. Check its source, and that it is not for `127.0.0.0/8`, before the shared delivery path, since loopback uses our own address. `eth_dst` is the frame's destination MAC.
pub fn handle_wire(payload: &[u8], our_mac: &[u8; 6], our_ip: &[u8; 4], eth_dst: &[u8; 6]) {
    if payload.first().is_some_and(|b| b >> 4 == 4)
        && !cfg!(feature = "martian-source-canary")
        && (martian_source(payload, our_mac) || payload.get(16) == Some(&127))
    {
        note_martian_drop();
        return;
    }
    deliver(payload, our_mac, our_ip, Ingress::Wire { l2_ours: eth_dst == our_mac });
}

pub fn handle(payload: &[u8], our_mac: &[u8; 6], our_ip: &[u8; 4]) {
    deliver(payload, our_mac, our_ip, Ingress::Wire { l2_ours: true });
}

enum Ingress {
    /// `label`: the provenance of a datagram's data, from its sender. A TCP segment's is its sending connection's.
    Loopback { label: u32 },
    Wire { l2_ours: bool },
}

fn deliver(payload: &[u8], our_mac: &[u8; 6], our_ip: &[u8; 4], ingress: Ingress) {
    let l2_ours = !matches!(ingress, Ingress::Wire { l2_ours: false });
    let remote = matches!(ingress, Ingress::Wire { .. });
    if payload.len() < IpHdr::MIN_SIZE { return; }
    let hdr = unsafe { &*(payload.as_ptr() as *const IpHdr) };
    if hdr.version() != 4 { return; }

    let ihl = hdr.ihl_bytes();
    if ihl < IpHdr::MIN_SIZE || payload.len() < ihl { return; }

    let total = hdr.total_length() as usize;
    if total > payload.len() { return; }
    // `total_length < ihl` would make `&payload[ihl..total]` a reversed range, and that panics.
    if total < ihl { return; }

    // No reassembly. A later fragment would be parsed as a fresh L4 header, so every fragment is dropped. DF alone is not fragmentation.
    if hdr.is_fragment() && !cfg!(feature = "estop-udp-fragment-canary") { return; }

    // A well-formed header sums to 0xFFFF including its checksum, so the RFC 1071 complement is 0.
    if checksum(&payload[..ihl]) != 0 { return; }

    // On shared media the NIC hands over other hosts' traffic, and TCP can match on ports alone.
    // Accept our address, 255.255.255.255, the subnet broadcast, anything while we are 0.0.0.0 (RFC 2131 §4.1), and a joined group.
    // Membership is checked here. RFC 1112 §6.4 drops the group's 24th bit, so 32 groups share one Ethernet address.
    let dst = hdr.dst;

    // A masqueraded reply arrives addressed to the uplink, our own address. Tell it from a packet for a local socket before the test below.
    // Only the uplink's mappings match, so a LAN host aiming at the uplink is not translated (hairpin).
    if nat::masquerading() && dst == *our_ip && *our_ip != [0, 0, 0, 0] {
        if let Some(in_if) = iface_by_mac(our_mac) {
            let now = azos_time::now();
            if nat::matches_inbound(&payload[..total], ihl, in_if, now) {
                forward_frame(&payload[..total], our_mac, true, l2_ours);
                return;
            }
        }
    }

    if *our_ip != [0, 0, 0, 0] && dst != *our_ip && dst != [0xff; 4] {
        let admitted = if super::igmp::is_multicast(&dst) {
            super::igmp::is_joined(&dst)
        } else {
            // This link's subnet broadcast. An unknown link admits none.
            let bcast = iface_by_mac(our_mac).and_then(iface_get).map(|i| i.broadcast());
            bcast == Some(dst)
        };
        if !admitted {
            // Not for this host. A router sends it on. A host drops it.
            if forwarding() { forward_frame(&payload[..total], our_mac, false, l2_ours); }
            return;
        }
    }

    // Source routing, record route and timestamp options have no use in local delivery. IGMP carries Router Alert (RFC 2236 §2).
    if ihl > IpHdr::MIN_SIZE
        && hdr.protocol != super::igmp::IP_PROTO_IGMP
        && !cfg!(feature = "ip-options-local-canary")
    {
        return;
    }

    if hdr.protocol == IP_PROTO_TCP
        && !cfg!(feature = "tcp-non-unicast-dst-canary")
        && non_unicast_dst(&hdr.dst, our_mac)
    {
        return;
    }

    // After the checks above, so a filter sees only datagrams this stack would have delivered.
    if !cfg!(feature = "estop-udp-unfiltered-canary") && !super::filter::ingress(&payload[..total], our_mac, our_ip) { return; }

    let data = &payload[ihl..total];
    let proto = hdr.protocol;

    // The TCP and UDP checksums cover the pseudo-header, so they need the destination address.
    match proto {
        IP_PROTO_ICMP => handle_icmp(&hdr.src, &hdr.dst, data, our_mac, our_ip),
        super::igmp::IP_PROTO_IGMP => super::igmp::handle(data),
        IP_PROTO_UDP  => match ingress {
            Ingress::Loopback { label } => super::udp::handle_local(&hdr.src, &hdr.dst, data, label),
            Ingress::Wire { .. } => super::udp::handle_ingress(&hdr.src, &hdr.dst, data, true),
        },
        IP_PROTO_TCP  => super::tcp::handle_ingress(&hdr.src, &hdr.dst, data,
                                                     hdr.dscp_ecn & ECN_MASK == ECN_CE, remote),
        _             => {}
    }
}

/// Echo reply, and Fragmentation Needed handed to TCP. Broadcast echo is not answered (RFC 1122 §3.2.2.6). `handle` admits those so DHCP can hear them.
fn handle_icmp(src_ip: &[u8; 4], dst_ip: &[u8; 4], data: &[u8], our_mac: &[u8; 6], our_ip: &[u8; 4]) {
    if dst_ip != our_ip { return; }
    if data.len() < 8 { return; }
    // Fragmentation Needed (RFC 1191 §4), the one ICMP error acted on. TCP meters it and no reply is sent.
    if data[0] == ICMP_DEST_UNREACHABLE && data[1] == ICMP_FRAG_NEEDED {
        super::tcp::icmp_frag_needed(data, our_ip);
        return;
    }
    // A valid ICMP message sums to 0xFFFF including its checksum. A corrupt request is not echoed.
    if checksum(data) != 0 { return; }
    let icmp_type = data[0];
    if icmp_type != 8 { return; }  // echo request

    let mut reply = [0u8; 1480];
    let rlen = data.len().min(reply.len());
    reply[..rlen].copy_from_slice(&data[..rlen]);
    reply[0] = 0;  // echo reply
    reply[2] = 0;
    reply[3] = 0;
    let cs = checksum(&reply[..rlen]);
    let cb = cs.to_be_bytes();
    reply[2] = cb[0];
    reply[3] = cb[1];

    send(our_mac, our_ip, src_ip, IP_PROTO_ICMP, &reply[..rlen]);
}

// Defined in `checksum.rs` so host tests share this arithmetic. Re-exported as `ip::pseudo_checksum`.
pub use crate::checksum::pseudo_checksum;
