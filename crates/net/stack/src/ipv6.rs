// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Link-local `FE80::/64` and one SLAAC /64, both with RFC 7217 stable opaque interface identifiers (RFC 8064 §3), ICMPv6, UDP and TCP.
//! No extension headers, no neighbour cache (unicast leaves as Ethernet broadcast), no DHCPv6, no DAD of the link-local.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use azos_crypto::ct::secure_zero;
use azos_rings::{Log, Writer};
use azos_sync::SpinLock;

pub const ETH_TYPE_IPV6:    u16 = 0x86DD;

pub const IPV6_VERSION:     u8  = 6;
pub const IPV6_HDR_SIZE:    usize = 40;

pub const ETH_HDR_LEN:      usize = 14;
pub const UDP_HDR_LEN:      usize = 8;
/// No fragmentation, so a payload past this is dropped.
pub const IPV6_UDP_MAX_PAYLOAD: usize = 1500 - IPV6_HDR_SIZE - UDP_HDR_LEN;
pub const IPV6_HOP_LIMIT:   u8  = 64;

pub const NEXTHDR_ICMPV6:   u8  = 58;
pub const NEXTHDR_UDP:      u8  = 17;
pub const NEXTHDR_TCP:      u8  = 6;

/// Destination Unreachable (RFC 4443 §3.1), the answer to a refused packet.
pub const ICMPV6_DEST_UNREACHABLE: u8 = 1;
pub const ICMPV6_ECHO_REQ:  u8  = 128;
pub const ICMPV6_ECHO_REPLY:u8  = 129;
pub const ICMPV6_NS:        u8  = 135;
pub const ICMPV6_NA:        u8  = 136;
pub const ICMPV6_RA:        u8  = 134;
pub const ICMPV6_RS:        u8  = 133;
pub const ICMPV6_REDIRECT:  u8  = 137; // Last of the ND types, 133-137

pub const ICMPV6_ECHO_HDR:  usize = 8;
pub const ICMPV6_NS_SIZE:   usize = 24;
/// Fixed part, options not included.
pub const ICMPV6_NA_SIZE:   usize = 24;

pub const ND_OPT_SOURCE_LLA: u8 = 1;
pub const ND_OPT_TARGET_LLA: u8 = 2;
pub const ND_OPT_PREFIX_INFO: u8 = 3;
/// Type, length (1, in units of 8 octets), and a 6-byte MAC.
pub const ND_OPT_LLA_SIZE:   usize = 8;
/// RFC 4861 §7.1. 255 on every message sent, so a receiver can tell a router did not forward it.
pub const ND_HOP_LIMIT:      u8  = 255;

pub const NA_FLAG_SOLICITED: u32 = 1 << 30;
pub const NA_FLAG_OVERRIDE:  u32 = 1 << 29;

pub const MCAST_ALL_NODES: [u8; 16] = [
    0xFF, 0x02, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0x01,
];
/// `::1`. Never the source a refusal is answered to.
pub const LOOPBACK: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
pub const MCAST_ALL_ROUTERS: [u8; 16] = [
    0xFF, 0x02, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0x02,
];

static LINK_LOCAL: Log<[u8; 16], 1> = Log::new([0u8; 16]);
/// One writer, taken on the first `ipv6_init`. The lock keeps another hart from reading half an address.
static LINK_LOCAL_TX: SpinLock<Option<Writer<'static, [u8; 16], 1>>> = SpinLock::new(None);
static IPV6_READY: AtomicBool = AtomicBool::new(false);

/// One global address from one /64 (RFC 4862). One interface, one default router.
struct Slaac {
    /// All-zero means none.
    global:        [u8; 16],
    /// `u64::MAX` means the address does not expire.
    global_expiry: u64,
    /// PIO `L` flag. On-link neighbours are reached directly. Everything else goes through the router.
    onlink:        bool,
    /// `router_expiry == 0` means there is no default router.
    router_mac:    [u8; 6],
    router_expiry: u64,
    dad:           Dad,
    /// RFC 7217 `Net_Iface`. It only enters the hash.
    mac:           [u8; 6],
    /// RFC 7217 `DAD_Counter` of `global`.
    dad_counter:   u8,
    /// The DAD wait in ticks, from the advertisement that formed `global`.
    dad_wait:      u64,
}

/// One probe (`DupAddrDetectTransmits` 1, RFC 4862 §5.4).
#[derive(Clone, Copy)]
enum Dad {
    /// Tentative until this tick: not a source, not a destination, and a solicitation for it draws no answer.
    Tentative(u64),
    Assigned,
    /// §5.4.5: another node holds every identifier RFC 7217 §6 lets us try. A later advertisement does not try again. It goes when the valid lifetime ends.
    Duplicate,
}

impl Slaac {
    const fn new() -> Self {
        Slaac { global: [0; 16], global_expiry: 0, onlink: false,
                router_mac: [0; 6], router_expiry: 0, dad: Dad::Assigned,
                mac: [0; 6], dad_counter: 0, dad_wait: 0 }
    }

    fn tentative(&self, addr: &[u8; 16], now: u64) -> bool {
        self.global == *addr && *addr != [0u8; 16]
            && matches!(self.dad, Dad::Tentative(until) if now < until)
    }
}

static SLAAC: SpinLock<Slaac> = SpinLock::new(Slaac::new());

/// Tick the DAD wait ends. 0 means none. Read without the SLAAC lock.
static DAD_DUE: AtomicU64 = AtomicU64::new(0);
/// The NIC refused the Router Solicitation (its link is still coming up): [`ipv6_tick`] sends it again.
static RS_OWED: AtomicBool = AtomicBool::new(false);

/// Tick of the next try to bring IPv6 up while the entropy pool is unseeded, or of the next look at an address kept past its lifetime. 0 means none.
static PENDING_DUE: AtomicU64 = AtomicU64::new(0);

/// RFC 7217 `secret_key`. Drawn once from the seeded pool and held in RAM like the stack's other keys: there is no store, so each boot draws a new one.
static IID_KEY: SpinLock<Option<[u8; 32]>> = SpinLock::new(None);

/// RFC 7217 §6 `IDGEN_RETRIES`: identifiers tried after the first one, for a duplicate or a reserved identifier.
pub const IDGEN_RETRIES: u8 = 3;

pub const LINK_LOCAL_PREFIX: [u8; 8] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0];

/// `RetransTimer` when a Router Advertisement leaves it unspecified (RFC 4861 §10, `RETRANS_TIMER`).
const RETRANS_TIMER_MS: u32 = 1000;

/// RFC 4862 §5.5.3 (e): a refresh may not shorten the remaining valid lifetime below two hours, or an off-path forged RA could expire the address.
const SLAAC_TWO_HOURS_S: u64 = 7200;
/// Forever (RFC 4861 §4.6.2).
const LIFETIME_INFINITE: u32 = 0xFFFF_FFFF;

fn secs_to_expiry(now: u64, secs: u32) -> u64 {
    if secs == LIFETIME_INFINITE { return u64::MAX; }
    now.saturating_add((secs as u64).saturating_mul(azos_time::TIMER_FREQ))
}

/// Multi-byte fields are big-endian.
#[repr(C, packed)]
pub struct Ipv6Hdr {
    pub vcf:        [u8; 4],
    pub payload_len: [u8; 2],
    pub next_hdr:   u8,
    pub hop_limit:  u8,
    pub src:        [u8; 16],
    pub dst:        [u8; 16],
}

impl Ipv6Hdr {
    pub fn version(&self) -> u8  { (self.vcf[0] >> 4) & 0xF }
    pub fn payload_length(&self) -> u16 { u16::from_be_bytes(self.payload_len) }
}

fn iid_key() -> Option<[u8; 32]> {
    if let Some(k) = *IID_KEY.lock() { return Some(k); }
    if !crate::net_random_installed() { return None; }
    let mut b = [0u8; 32];
    let seeded = crate::net_random_fill(&mut b);
    let k = seeded.then(|| *IID_KEY.lock().get_or_insert(b));
    secure_zero(&mut b);
    k
}

/// RFC 5453 and the IANA registry: Subnet-Router anycast (all zero), the IANA Ethernet block `0200:5EFF:FExx:xxxx`, and the subnet anycast range `FDFF:FFFF:FFFF:FF80` up (RFC 2526).
pub fn reserved_iid(iid: &[u8; 8]) -> bool {
    *iid == [0; 8]
        || iid[..5] == [0x02, 0x00, 0x5E, 0xFF, 0xFE]
        || (iid[..7] == [0xFD, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF] && iid[7] >= 0x80)
}

/// RFC 7217 §5: the first 64 bits of HMAC-SHA256(`secret_key`; Prefix, Net_Iface, Network_ID, DAD_Counter). A wired link names no Network_ID: its length octet is 0.
/// The address of the first identifier from `counter` on that is not reserved, with its counter. `None` before the pool is seeded or past [`IDGEN_RETRIES`].
pub fn opaque_addr(prefix: &[u8; 8], mac: &[u8; 6], counter: u8) -> Option<([u8; 16], u8)> {
    let mut key = iid_key()?;
    let mut out = None;
    for c in counter..=IDGEN_RETRIES {
        let iid: [u8; 8] = if cfg!(feature = "slaac-eui64-canary") {
            [mac[0] ^ 0x02, mac[1], mac[2], 0xFF, 0xFE, mac[3], mac[4], mac[5]]
        } else {
            let d = azos_crypto::hkdf::hmac_sha256(&key, &[&prefix[..], &mac[..], &[0], &[c]]);
            [d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]
        };
        if !reserved_iid(&iid) {
            let mut addr = [0u8; 16];
            addr[..8].copy_from_slice(prefix);
            addr[8..].copy_from_slice(&iid);
            out = Some((addr, c));
            break;
        }
    }
    secure_zero(&mut key);
    out
}

/// Forget the identifier key, as a reboot does.
#[cfg(test)]
pub(super) fn forget_iid_key() {
    *IID_KEY.lock() = None;
}

/// With the pool unseeded no address is formed, and [`ipv6_tick`] tries again each second.
pub fn ipv6_init(mac: &[u8; 6]) {
    *SLAAC.lock() = Slaac { mac: *mac, ..Slaac::new() };
    DAD_DUE.store(0, Ordering::Release);
    let Some((ll, _)) = opaque_addr(&LINK_LOCAL_PREFIX, mac, 0) else {
        IPV6_READY.store(false, Ordering::Release);
        PENDING_DUE.store(azos_time::now().saturating_add(azos_time::TIMER_FREQ).max(1), Ordering::Release);
        super::tcp::note_deadline(next_deadline());
        return;
    };
    PENDING_DUE.store(0, Ordering::Release);
    LINK_LOCAL.publish(&mut LINK_LOCAL_TX.lock(), ll);
    IPV6_READY.store(true, Ordering::Release);
    // RFC 4861 §6.3.7. Once: a lost solicitation costs one router interval, and the router repeats its advertisement.
    send_router_solicitation(mac);
}

/// All-zero until `ipv6_init`.
#[inline]
pub fn ipv6_link_local() -> [u8; 16] {
    LINK_LOCAL.latest().1
}

#[inline]
pub fn ipv6_ready() -> bool { IPV6_READY.load(Ordering::Acquire) }

/// `None` while tentative, duplicate, or expired (RFC 4862 §5.4). Past the probe's wait the address is ours even if [`ipv6_tick`] has not run.
pub fn ipv6_global() -> Option<[u8; 16]> {
    let now = azos_time::now();
    let (global, expiry, dad) = { let s = SLAAC.lock(); (s.global, s.global_expiry, s.dad) };
    let ours = match dad {
        Dad::Duplicate => false,
        Dad::Tentative(until) if now < until => false,
        _ => global != [0u8; 16],
    };
    (ours && (now < expiry || keep_lapsed(&global, expiry, now))).then_some(global)
}

/// How long a live machine keeps an address past its valid lifetime before it is looked at again.
const KEPT_LOOK_S: u32 = 60;

/// The valid lifetime of `global` ended at `expiry`. A live machine keeps the address, [`KEPT_LOOK_S`] at a time, each recorded; [`ipv6_tick`] looks at the end of each and asks the routers once it is gone.
/// The hold is asked without the SLAAC lock: a refusal writes a record.
fn keep_lapsed(global: &[u8; 16], expiry: u64, now: u64) -> bool {
    use azos_common::envelope::{setting_held, StopSetting};
    if !setting_held(StopSetting::Address) { return false; }
    let mut st = SLAAC.lock();
    if st.global == *global && st.global_expiry == expiry {
        st.global_expiry = secs_to_expiry(now, KEPT_LOOK_S);
        PENDING_DUE.store(st.global_expiry, Ordering::Release);
    }
    true
}

#[inline]
pub fn is_our_addr(addr: &[u8; 16]) -> bool {
    if !ipv6_ready() { return false; }
    let ll = LINK_LOCAL.latest().1;
    *addr == ll || ipv6_global() == Some(*addr)
}

/// `FE80::/10` (RFC 4291 §2.5.6).
#[inline]
pub fn is_link_local(addr: &[u8; 16]) -> bool {
    addr[0] == 0xFE && addr[1] & 0xC0 == 0x80
}

/// `::1` (RFC 4291 §2.5.3) and `::ffff:0:0/96`, an IPv4 address in IPv6 form (§2.5.5.2), are never on a wire.
pub fn never_leaves(dst: &[u8; 16]) -> bool {
    *dst == LOOPBACK || (dst[..10] == [0; 10] && dst[10..12] == [0xFF; 2])
}

/// Link-local for a link-local or multicast destination. `None` for a global destination before SLAAC: a router will not forward `fe80::` to a global address.
pub fn ipv6_source_for(dst: &[u8; 16]) -> Option<[u8; 16]> {
    if never_leaves(dst) { return None; }
    if is_link_local(dst) || is_multicast(dst) { return Some(ipv6_link_local()); }
    ipv6_global()
}

#[inline]
pub fn is_all_nodes(addr: &[u8; 16]) -> bool { addr == &MCAST_ALL_NODES }

/// Format only, not membership. A receive filter wants [`is_joined_group`].
#[inline]
pub fn is_multicast(addr: &[u8; 16]) -> bool { addr[0] == 0xFF }

#[inline]
pub fn is_unspecified(addr: &[u8; 16]) -> bool { addr == &[0u8; 16] }

/// `FF02::1:FFXX:XXXX` from the low 24 bits (RFC 4291 §2.7.1).
pub fn solicited_node(addr: &[u8; 16]) -> [u8; 16] {
    let mut g = [0u8; 16];
    g[0]  = 0xFF;
    g[1]  = 0x02;
    g[11] = 0x01;
    g[12] = 0xFF;
    g[13] = addr[13];
    g[14] = addr[14];
    g[15] = addr[15];
    g
}

/// All-nodes and the solicited-node groups of the link-local and the SLAAC address (RFC 4291 §2.8), tentative included (RFC 4862 §5.4.2): their identifiers differ.
pub fn is_joined_group(addr: &[u8; 16]) -> bool {
    if !ipv6_ready() { return false; }
    if is_all_nodes(addr) || *addr == solicited_node(&ipv6_link_local()) { return true; }
    let g = SLAAC.lock().global;
    g != [0u8; 16] && *addr == solicited_node(&g)
}

/// Unfolded 32-bit sum (RFC 8200 §8.1), so a TCP checksum can add the segment to it.
pub fn pseudo_sum(src: &[u8; 16], dst: &[u8; 16], proto: u8, len: u32) -> u32 {
    let mut sum: u32 = 0;
    for i in (0..16).step_by(2) {
        sum += u16::from_be_bytes([src[i], src[i+1]]) as u32;
        sum += u16::from_be_bytes([dst[i], dst[i+1]]) as u32;
    }
    sum += len >> 16;
    sum += len & 0xFFFF;
    sum += proto as u32;
    sum
}

/// ICMPv6 and UDP checksum over the pseudo-header (RFC 2460 §8.1).
pub fn pseudo_checksum(
    src:      &[u8; 16],
    dst:      &[u8; 16],
    proto:    u8,
    data:     &[u8],
) -> u16 {
    let mut sum = pseudo_sum(src, dst, proto, data.len() as u32);
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i+1]]) as u32;
        i += 2;
    }
    if i < data.len() { sum += (data[i] as u32) << 8; }
    while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16); }
    !(sum as u16)
}

pub fn ipv6_build_header(
    buf:         &mut [u8],
    next_hdr:    u8,
    src:         &[u8; 16],
    dst:         &[u8; 16],
    payload_len: u16,
) {
    debug_assert!(buf.len() >= IPV6_HDR_SIZE);
    buf[0] = IPV6_VERSION << 4;
    buf[1] = 0; buf[2] = 0; buf[3] = 0;
    buf[4] = (payload_len >> 8) as u8;
    buf[5] = payload_len as u8;
    buf[6] = next_hdr;
    buf[7] = IPV6_HOP_LIMIT;
    buf[8..24].copy_from_slice(src);
    buf[24..40].copy_from_slice(dst);
}

/// `payload` starts at the type byte. `true` when handled.
pub fn icmpv6_rx(src: &[u8; 16], dst: &[u8; 16], payload: &[u8]) -> bool {
    if payload.len() < 4 { return false; }
    // RFC 4443 §2.3: the checksum is compulsory.
    if pseudo_checksum(src, dst, NEXTHDR_ICMPV6, payload) != 0 { return false; }
    match payload[0] {
        ICMPV6_ECHO_REQ => {
            // A multicast echo is optional (RFC 4443 §4.1). Answering `ff02::1` would broadcast a spoofed source: there is no neighbour cache.
            if is_our_addr(dst) && !is_unspecified(src) && !is_multicast(src) {
                icmpv6_echo_reply(dst, src, payload);
                return true;
            }
        }
        ICMPV6_NS => {
            // Answer at the solicitor's MAC (RFC 4861 §4.3). A unicast IPv6 reply would otherwise leave as Ethernet broadcast.
            if payload.len() >= ICMPV6_NS_SIZE && payload[1] == 0 {
                let target: [u8; 16] = payload[8..24].try_into().unwrap_or([0u8; 16]);
                // RFC 4862 §5.4.3: a tentative address is never answered. An unspecified-source probe for it means another node wants it too.
                if dad_tentative(&target) {
                    if is_unspecified(src) && *dst == solicited_node(&target)
                        && nd_options(&payload[ICMPV6_NS_SIZE..]) == Some(None)
                    {
                        dad_duplicate(&target);
                    }
                    return true;
                }
                if !is_unspecified(src) && !is_multicast(src) && is_our_addr(&target)
                    && (*dst == target || *dst == solicited_node(&target))
                {
                    if let Some(mac) = nd_source_lla(&payload[ICMPV6_NS_SIZE..]) {
                        icmpv6_neighbor_advertisement(src, Some(&mac), &target,
                            NA_FLAG_SOLICITED | NA_FLAG_OVERRIDE);
                        return true;
                    }
                }
            }
        }
        ICMPV6_NA => {
            // No neighbour cache consumes these. DAD does (RFC 4862 §5.4.4): one for our tentative address means another node holds it.
            if payload.len() >= ICMPV6_NA_SIZE && payload[1] == 0 {
                let target: [u8; 16] = payload[8..24].try_into().unwrap_or([0u8; 16]);
                let solicited = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]])
                    & NA_FLAG_SOLICITED != 0;
                if !is_multicast(&target) && !(is_multicast(dst) && solicited)
                    && dad_tentative(&target)
                {
                    dad_duplicate(&target);
                }
            }
            return true;
        }
        ICMPV6_RA => {
            // Hop limit was checked in `ipv6_rx`, which still has the header.
            ra_process(src, payload);
            return true;
        }
        _ => {}
    }
    false
}

/// `local` is the address the request was sent to. A ping of the global address is answered from it.
fn icmpv6_echo_reply(local: &[u8; 16], dst: &[u8; 16], request: &[u8]) {
    if request.len() < ICMPV6_ECHO_HDR { return; }

    let payload_len = request.len();
    let frame_len   = 14 + IPV6_HDR_SIZE + payload_len;

    let mut frame = [0u8; if cfg!(feature = "ipv6-echo-short-buffer-canary") { 1500 } else { super::ethernet::ETH_FRAME_MAX }];
    if frame_len > frame.len() { return; }

    let src = *local;
    ipv6_build_header(&mut frame[14..], NEXTHDR_ICMPV6, &src, dst,
        payload_len as u16);

    let icmp = &mut frame[14 + IPV6_HDR_SIZE..14 + IPV6_HDR_SIZE + payload_len];
    icmp.copy_from_slice(request);
    icmp[0] = ICMPV6_ECHO_REPLY;
    icmp[1] = 0;
    icmp[2] = 0; icmp[3] = 0;
    let csum = pseudo_checksum(&src, dst, NEXTHDR_ICMPV6, icmp);
    icmp[2] = (csum >> 8) as u8;
    icmp[3] = csum as u8;

    emit(&mut frame, frame_len, dst);
}

/// Unicast MAC from the Source Link-Layer Address option. `None` when the solicitation must not be answered. A group MAC would make the reply an Ethernet broadcast.
pub fn nd_source_lla(options: &[u8]) -> Option<[u8; 6]> {
    let mac = nd_options(options)??;
    // Group bit (broadcast, 33:33:… multicast) or all-zero: replying there is a broadcast.
    if mac[0] & 0x01 != 0 || mac == [0u8; 6] { return None; }
    Some(mac)
}

/// `None` discards the message: a length of 0 never advances the walk (RFC 4861 §4.6), or an option runs past the end. A later bad option still discards the packet.
fn nd_options(options: &[u8]) -> Option<Option<[u8; 6]>> {
    let mut found: Option<[u8; 6]> = None;
    let mut i = 0usize;
    while i < options.len() {
        if options.len() - i < 2 { return None; }
        let kind = options[i];
        let octets = options[i + 1] as usize * 8;
        if octets == 0 { return None; }
        if octets > options.len() - i { return None; }
        // One unit is the length for a 6-octet MAC (RFC 2464 §6). A longer option is not an Ethernet address.
        if kind == ND_OPT_SOURCE_LLA && found.is_none() && octets == ND_OPT_LLA_SIZE {
            let mut mac = [0u8; 6];
            mac.copy_from_slice(&options[i + 2..i + 8]);
            found = Some(mac);
        }
        i += octets;
    }
    Some(found)
}

/// `dst_mac` is the solicitor's link address. Unsolicited ([`ipv6_tick`]) passes `None`. RFC 4861 §7.2.4 wants our MAC when the solicitation was multicast, so it is always sent.
fn icmpv6_neighbor_advertisement(dst: &[u8; 16], dst_mac: Option<&[u8; 6]>, target: &[u8; 16], flags: u32) {
    let src = *target;
    let payload_len = ICMPV6_NA_SIZE + ND_OPT_LLA_SIZE;
    let frame_len   = 14 + IPV6_HDR_SIZE + payload_len;

    let mut frame = [0u8; 1500];
    ipv6_build_header(&mut frame[14..], NEXTHDR_ICMPV6, &src, dst,
        payload_len as u16);
    // RFC 4861 §7.1.2: a receiver discards an advertisement whose hop limit is not 255.
    frame[14 + 7] = ND_HOP_LIMIT;

    let na = &mut frame[14 + IPV6_HDR_SIZE..14 + IPV6_HDR_SIZE + payload_len];
    na[0] = ICMPV6_NA;
    na[1] = 0;
    na[2] = 0; na[3] = 0;
    na[4] = (flags >> 24) as u8;
    na[5] = (flags >> 16) as u8;
    na[6] = (flags >> 8)  as u8;
    na[7] = flags as u8;
    na[8..24].copy_from_slice(&src);
    na[24] = ND_OPT_TARGET_LLA;
    na[25] = 1;
    na[26..32].copy_from_slice(&super::net_get_mac());

    let csum = pseudo_checksum(&src, dst, NEXTHDR_ICMPV6, na);
    na[2] = (csum >> 8) as u8;
    na[3] = csum as u8;

    emit_to(&mut frame, frame_len, dst, dst_mac);
}

/// `frame` is the Ethernet payload. A next-header this stack does not handle, including an extension header, is dropped.
pub fn ipv6_rx(frame: &[u8], frame_len: usize) {
    deliver(frame, frame_len, true);
}

/// Host tests: a packet of ours to an address of ours, which no wire carried.
#[cfg(test)]
pub(super) fn loopback_rx(packet: &[u8]) {
    deliver(packet, packet.len(), false);
}

fn deliver(frame: &[u8], frame_len: usize, wire: bool) {
    // `frame_len` is the caller's claim. The slices below trust it.
    if frame_len < IPV6_HDR_SIZE || frame_len > frame.len() { return; }
    if (frame[0] >> 4) != IPV6_VERSION { return; }

    let payload_len = u16::from_be_bytes([frame[4], frame[5]]) as usize;
    if IPV6_HDR_SIZE + payload_len > frame_len { return; }

    let src: &[u8; 16] = frame[8..24].try_into().unwrap();
    let dst: &[u8; 16] = frame[24..40].try_into().unwrap();
    // RFC 4291 §2.7: a multicast source would be the destination of every reply this stack builds.
    if is_multicast(src) { return; }
    // RFC 4291 §2.5.3: `::1` stays inside a host, and a frame that says it comes from us does not.
    if wire && (*src == LOOPBACK || (!is_unspecified(src) && is_our_addr(src))) && !cfg!(feature = "ipv6-loopback-src-canary") {
        super::ip::note_martian_drop();
        return;
    }
    // RFC 4291 §2.5.2: `::` is a source only for ND (DAD, RS). TCP or UDP from it is answered nowhere, and a SYN holds a half-open slot.
    if is_unspecified(src)
        && frame[6] != NEXTHDR_ICMPV6
        && !cfg!(feature = "ipv6-unspecified-src-canary")
    {
        return;
    }

    // `::ffff:0:0/96` is an IPv4 address that never travels as IPv6 (RFC 4291 §2.5.5.2).
    if src[..10] == [0; 10] && src[10..12] == [0xFF; 2]
        && !cfg!(feature = "ipv6-mapped-src-canary")
    {
        super::ip::note_martian_drop();
        return;
    }

    if !is_our_addr(dst) && !is_joined_group(dst) { return; }

    let next_hdr = frame[6];
    let payload  = &frame[IPV6_HDR_SIZE..IPV6_HDR_SIZE + payload_len];

    // RFC 4861 §6.1.2, §7.1.1: types 133 to 137 with a hop limit other than 255 crossed a router. An off-link RA could set our address. An off-link NS option could name the MAC.
    let off_link_nd = next_hdr == NEXTHDR_ICMPV6
        && payload.first().is_some_and(|t| (ICMPV6_RS..=ICMPV6_REDIRECT).contains(t))
        && frame[7] != ND_HOP_LIMIT;
    // After the checks above, and only for an arm below. A filter sees datagrams this stack would have delivered.
    let taken = match next_hdr {
        NEXTHDR_ICMPV6 => !off_link_nd,
        NEXTHDR_UDP => true,
        NEXTHDR_TCP => is_our_addr(dst),
        _ => false,
    };
    if !taken { return; }
    // Canary (host suite `net-tests`): IPv6 skips the filter.
    if !cfg!(feature = "fw-ipv6-canary")
        && !super::filter::ingress_v6(&frame[..IPV6_HDR_SIZE + payload_len])
    {
        return;
    }

    match next_hdr {
        NEXTHDR_ICMPV6 => { icmpv6_rx(src, dst, payload); }
        NEXTHDR_UDP    => { super::udp::udpv6_rx(src, dst, payload); }
        // ECN is the low two bits of Traffic Class (RFC 3168 §5, RFC 8200 §7): bits 4..5 of the second octet.
        NEXTHDR_TCP    => {
            let ce = (frame[1] >> 4) & super::ip::ECN_MASK == super::ip::ECN_CE;
            super::tcp::handle_checked_v6(src, dst, payload, ce);
        }
        _ => {}
    }
}

/// Ports are host byte order. Answers as `udp::sendto`.
pub fn udpv6_send(
    dst_addr: &[u8; 16],
    src_port: u16,
    dst_port: u16,
    data:     &[u8],
) -> i32 {
    // The copy below resets the board if this bound and the frame disagree.
    if data.len() > IPV6_UDP_MAX_PAYLOAD { return -1; }
    let Some(src_addr) = ipv6_source_for(dst_addr) else { return -1 };

    let udp_len = (8 + data.len()) as u16;
    let mut udp_buf = [0u8; UDP_HDR_LEN + IPV6_UDP_MAX_PAYLOAD];
    udp_buf[0] = (src_port >> 8) as u8;
    udp_buf[1] = src_port as u8;
    udp_buf[2] = (dst_port >> 8) as u8;
    udp_buf[3] = dst_port as u8;
    udp_buf[4] = (udp_len >> 8) as u8;
    udp_buf[5] = udp_len as u8;
    udp_buf[6] = 0; udp_buf[7] = 0;
    udp_buf[8..8 + data.len()].copy_from_slice(data);

    let csum = pseudo_checksum(&src_addr, dst_addr, NEXTHDR_UDP,
        &udp_buf[..udp_len as usize]);
    udp_buf[6] = (csum >> 8) as u8;
    udp_buf[7] = csum as u8;

    let frame_len = ETH_HDR_LEN + IPV6_HDR_SIZE + udp_len as usize;
    let mut frame = [0u8; super::ethernet::ETH_FRAME_MAX];
    // The bound above is arithmetic elsewhere. A miss resets the board.
    if frame_len > frame.len() { return -1; }
    ipv6_build_header(&mut frame[ETH_HDR_LEN..], NEXTHDR_UDP, &src_addr, dst_addr, udp_len);
    frame[ETH_HDR_LEN + IPV6_HDR_SIZE..frame_len]
        .copy_from_slice(&udp_buf[..udp_len as usize]);

    emit(&mut frame, frame_len, dst_addr)
}

const ICMPV6_RA_SIZE: usize = 16;
/// Length field 4, in units of 8 octets.
const ND_OPT_PIO_SIZE: usize = 32;
/// On-link (`L`) and autonomous configuration (`A`).
const PIO_FLAG_ONLINK: u8 = 0x80;
const PIO_FLAG_AUTO: u8 = 0x40;
const SLAAC_PREFIX_LEN: u8 = 64;

/// Built here, with the MAC we were given. `send_ipv6_to_mac` calls `net_get_mac()`, and `net_init` holds that lock around `ipv6_init`.
fn send_router_solicitation(mac: &[u8; 6]) {
    const RS_LEN: usize = 8 + ND_OPT_LLA_SIZE;
    let src = ipv6_link_local();
    let frame_len = ETH_HDR_LEN + IPV6_HDR_SIZE + RS_LEN;
    let mut frame = [0u8; ETH_HDR_LEN + IPV6_HDR_SIZE + RS_LEN];
    // 33:33:00:00:00:02, the multicast MAC of FF02::2 (RFC 2464 §7).
    frame[0..6].copy_from_slice(&[0x33, 0x33, 0, 0, 0, 0x02]);
    frame[6..12].copy_from_slice(mac);
    frame[12..14].copy_from_slice(&ETH_TYPE_IPV6.to_be_bytes());
    ipv6_build_header(&mut frame[ETH_HDR_LEN..], NEXTHDR_ICMPV6, &src,
        &MCAST_ALL_ROUTERS, RS_LEN as u16);
    frame[ETH_HDR_LEN + 7] = ND_HOP_LIMIT;
    let rs = &mut frame[ETH_HDR_LEN + IPV6_HDR_SIZE..];
    rs[0] = ICMPV6_RS;
    rs[8] = ND_OPT_SOURCE_LLA;
    rs[9] = 1;
    rs[10..16].copy_from_slice(mac);
    let csum = pseudo_checksum(&src, &MCAST_ALL_ROUTERS, NEXTHDR_ICMPV6, rs);
    rs[2..4].copy_from_slice(&csum.to_be_bytes());
    let refused = egress_refused(&frame[..frame_len]).is_none() && super::net_raw_send(&frame[..frame_len]) < 0;
    RS_OWED.store(refused && !cfg!(feature = "link-refused-forgotten-canary"), Ordering::Release);
}

/// RFC 4861 §6.1.2, then §6.3.4 and RFC 4862 §5.5.3. Hop limit was checked in `ipv6_rx`. A length of 0, or an option past the end, discards the advertisement.
fn ra_process(src: &[u8; 16], ra: &[u8]) {
    if !ipv6_ready() || !is_link_local(src) { return; }
    if ra.len() < ICMPV6_RA_SIZE || ra[1] != 0 { return; }
    let router_lifetime = u16::from_be_bytes([ra[6], ra[7]]) as u32;
    // Retrans Timer (RFC 4861 §6.3.4): 0 leaves the default. It is the DAD wait for an address this advertisement forms.
    let retrans_ms = match u32::from_be_bytes([ra[12], ra[13], ra[14], ra[15]]) {
        0 => RETRANS_TIMER_MS,
        ms => ms,
    };
    let opts = &ra[ICMPV6_RA_SIZE..];

    let mut slla: Option<[u8; 6]> = None;
    let mut pio: Option<&[u8]> = None;
    let mut i = 0usize;
    while i < opts.len() {
        if opts.len() - i < 2 { return; }
        let octets = opts[i + 1] as usize * 8;
        if octets == 0 || octets > opts.len() - i { return; }
        if opts[i] == ND_OPT_SOURCE_LLA && slla.is_none() && octets == ND_OPT_LLA_SIZE {
            let mut mac = [0u8; 6];
            mac.copy_from_slice(&opts[i + 2..i + 8]);
            // A group or all-zero address is not a router's unicast MAC.
            if mac[0] & 0x01 == 0 && mac != [0u8; 6] { slla = Some(mac); }
        }
        if opts[i] == ND_OPT_PREFIX_INFO && pio.is_none()
            && octets == ND_OPT_PIO_SIZE
            && opts[i + 2] == SLAAC_PREFIX_LEN
            && opts[i + 3] & PIO_FLAG_AUTO != 0
        {
            pio = Some(&opts[i..i + octets]);
        }
        i += octets;
    }

    let now = azos_time::now();
    // After `now`: a live machine keeps an address whose lifetime ends here, and another prefix does not replace it.
    let _ = ipv6_global();
    let mut st = SLAAC.lock();

    if router_lifetime == 0 {
        st.router_expiry = 0;
    } else if let Some(mac) = slla {
        st.router_mac = mac;
        st.router_expiry = secs_to_expiry(now, router_lifetime);
    }

    let Some(p) = pio else { return };
    let valid = u32::from_be_bytes([p[4], p[5], p[6], p[7]]);
    let preferred = u32::from_be_bytes([p[8], p[9], p[10], p[11]]);
    let mut prefix = [0u8; 16];
    prefix[..8].copy_from_slice(&p[16..24]);
    // ::/8 (unspecified, loopback, IPv4-compatible), link-local, or multicast is not for SLAAC. Preferred past valid is an error (§5.5.3 c). A zero valid lifetime offers nothing.
    if is_link_local(&prefix) || is_multicast(&prefix) || prefix[0] == 0x00
        || valid == 0 || preferred > valid
    {
        return;
    }
    let mut p8 = [0u8; 8];
    p8.copy_from_slice(&prefix[..8]);

    let held = st.global != [0u8; 16] && now < st.global_expiry;
    let mut probe = None;
    if !held {
        let Some((addr, counter)) = opaque_addr(&p8, &st.mac, 0) else { return };
        st.global = addr;
        st.dad_counter = counter;
        st.dad_wait = (retrans_ms as u64 * azos_time::TIMER_FREQ / 1000).max(1);
        st.global_expiry = secs_to_expiry(now, valid);
        // §5.4: tentative until one RetransTimer passes with no claim.
        // Canary (host suite `net-tests`): it is ours at once, with no probe.
        if cfg!(feature = "slaac-no-dad-canary") {
            st.dad = Dad::Assigned;
        } else {
            let until = now.saturating_add(st.dad_wait);
            st.dad = Dad::Tentative(until);
            DAD_DUE.store(until, Ordering::Release);
            probe = Some(addr);
        }
    } else if st.global[..8] == p8 {
        // §5.5.3 (e): a shorter lifetime may lower what remains only to two hours, so a forged RA cannot expire an address in use.
        // Canary (host suite `net-tests`): any valid lifetime up to what remains is lowered to two hours, a three-hour one included.
        let remaining_s = if st.global_expiry == u64::MAX { u64::MAX } else {
            (st.global_expiry - now) / azos_time::TIMER_FREQ
        };
        let over_two_hours = valid as u64 > SLAAC_TWO_HOURS_S
            && !cfg!(feature = "slaac-two-hours-canary");
        if valid == LIFETIME_INFINITE || over_two_hours || valid as u64 > remaining_s {
            st.global_expiry = secs_to_expiry(now, valid);
        } else if remaining_s > SLAAC_TWO_HOURS_S {
            st.global_expiry = secs_to_expiry(now, SLAAC_TWO_HOURS_S as u32);
        }
    } else {
        // One address per host while the first is still valid.
        return;
    }
    st.onlink = p[3] & PIO_FLAG_ONLINK != 0;
    drop(st);
    if let Some(addr) = probe {
        dad_probe(&addr);
        // An inline `net_poll` is not the poller. Wake it for the end of the wait.
        super::tcp::note_deadline(next_deadline());
    }
}

/// RFC 4862 §5.4.2. RFC 4861 §4.3 forbids a Source Link-Layer Address option from `::`.
fn dad_probe(target: &[u8; 16]) {
    let dst = solicited_node(target);
    let frame_len = ETH_HDR_LEN + IPV6_HDR_SIZE + ICMPV6_NS_SIZE;
    let mut frame = [0u8; ETH_HDR_LEN + IPV6_HDR_SIZE + ICMPV6_NS_SIZE];
    ipv6_build_header(&mut frame[ETH_HDR_LEN..], NEXTHDR_ICMPV6, &[0u8; 16], &dst,
        ICMPV6_NS_SIZE as u16);
    frame[ETH_HDR_LEN + 7] = ND_HOP_LIMIT;
    let ns = &mut frame[ETH_HDR_LEN + IPV6_HDR_SIZE..];
    ns[0] = ICMPV6_NS;
    ns[8..24].copy_from_slice(target);
    let csum = pseudo_checksum(&[0u8; 16], &dst, NEXTHDR_ICMPV6, ns);
    ns[2..4].copy_from_slice(&csum.to_be_bytes());
    emit(&mut frame, frame_len, &dst);
}

fn dad_tentative(addr: &[u8; 16]) -> bool {
    SLAAC.lock().tentative(addr, azos_time::now())
}

/// RFC 4862 §5.4.5 and RFC 7217 §6: the next `DAD_Counter` forms another address and probes it, up to [`IDGEN_RETRIES`]. The console line is the RFCs' "log a system management error".
/// No IDGEN_DELAY: the probe leaves at once.
fn dad_duplicate(addr: &[u8; 16]) {
    let now = azos_time::now();
    let retry = {
        let mut st = SLAAC.lock();
        if !st.tentative(addr, now) { return; }
        let mut p8 = [0u8; 8];
        p8.copy_from_slice(&addr[..8]);
        let next = st.dad_counter.checked_add(1).and_then(|c| opaque_addr(&p8, &st.mac, c));
        match next {
            Some((a, c)) => {
                let until = now.saturating_add(st.dad_wait);
                st.global = a;
                st.dad_counter = c;
                st.dad = Dad::Tentative(until);
                DAD_DUE.store(until, Ordering::Release);
                Some(a)
            }
            None => {
                st.dad = Dad::Duplicate;
                DAD_DUE.store(0, Ordering::Release);
                None
            }
        }
    };
    azos_records::kprintln!(
        "[NET] IPv6 SLAAC: {:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:\
         {:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x} is in use on the link (DAD): {}",
        addr[0], addr[1], addr[2], addr[3], addr[4], addr[5], addr[6], addr[7],
        addr[8], addr[9], addr[10], addr[11], addr[12], addr[13], addr[14], addr[15],
        if retry.is_some() { "trying another identifier" } else { "not assigned" }
    );
    if let Some(a) = retry {
        dad_probe(&a);
        super::tcp::note_deadline(next_deadline());
    }
}

/// End of the DAD wait or of the wait for a seeded pool, folded into `tcp::next_deadline`.
pub fn next_deadline() -> Option<u64> {
    [DAD_DUE.load(Ordering::Acquire), PENDING_DUE.load(Ordering::Acquire)]
        .into_iter().filter(|&d| d != 0).min()
}

/// A finished DAD wait assigns the address and tells all-routers (RFC 9131 §4.1). Solicited and Override stay clear, so the advertisement creates a router entry and does not replace one.
pub fn ipv6_tick() {
    if RS_OWED.load(Ordering::Acquire) {
        send_router_solicitation(&crate::net_get_mac());
    }
    let pending = PENDING_DUE.load(Ordering::Acquire);
    if pending != 0 && azos_time::now() >= pending
        && PENDING_DUE.compare_exchange(pending, 0, Ordering::AcqRel, Ordering::Acquire).is_ok()
    {
        // Kept again while the machine is live, which sets the next look.
        let _ = ipv6_global();
        let (mac, gone) = {
            let st = SLAAC.lock();
            (st.mac, st.global == [0u8; 16] || azos_time::now() >= st.global_expiry)
        };
        if gone { ipv6_init(&mac); }
    }
    let due = DAD_DUE.load(Ordering::Acquire);
    if due == 0 { return; }
    let now = azos_time::now();
    if now < due { return; }
    let addr = {
        let mut st = SLAAC.lock();
        DAD_DUE.store(0, Ordering::Release);
        match st.dad {
            Dad::Tentative(until) if now >= until && st.global != [0u8; 16] => {
                st.dad = Dad::Assigned;
                st.global
            }
            _ => return,
        }
    };
    azos_records::kprintln!(
        "[NET] IPv6 SLAAC: {:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:\
         {:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x} assigned",
        addr[0], addr[1], addr[2], addr[3], addr[4], addr[5], addr[6], addr[7],
        addr[8], addr[9], addr[10], addr[11], addr[12], addr[13], addr[14], addr[15]
    );
    icmpv6_neighbor_advertisement(&MCAST_ALL_ROUTERS, None, &addr, 0);
}

/// The default router's MAC for an off-link unicast. `None` leaves unicast as Ethernet broadcast: there is no neighbour cache.
fn next_hop_mac(dst: &[u8; 16]) -> Option<[u8; 6]> {
    if is_multicast(dst) || is_link_local(dst) { return None; }
    let st = SLAAC.lock();
    if st.router_expiry == 0 || azos_time::now() >= st.router_expiry {
        return None;
    }
    if st.onlink && dst[..8] == st.global[..8] { return None; }
    Some(st.router_mac)
}

fn emit(frame: &mut [u8], frame_len: usize, dst: &[u8; 16]) -> i32 {
    emit_to(frame, frame_len, dst, None)
}

/// 0 when the driver took the frame or the filter dropped it, `ip::SEND_FULL` when its ring is full, -1 when it could not leave or the filter rejected it. The Router Solicitation asks the filter itself.
fn emit_to(frame: &mut [u8], frame_len: usize, dst: &[u8; 16], mac: Option<&[u8; 6]>) -> i32 {
    if frame_len > frame.len() || frame_len < ETH_HDR_LEN { return -1; }
    if let Some(v) = egress_refused(&frame[..frame_len]) {
        return if v == super::filter::Verdict::Drop { 0 } else { -1 };
    }
    match mac.copied().or_else(|| next_hop_mac(dst)) {
        Some(mac) => super::ethernet::send_ipv6_to_mac(frame, frame_len, &mac),
        None      => super::ethernet::send_ipv6(frame, frame_len, dst),
    }
}

fn egress_refused(frame: &[u8]) -> Option<super::filter::Verdict> {
    // Canary (host suite `net-tests`): see `ipv6_rx`.
    if cfg!(feature = "fw-ipv6-canary") { return None; }
    match super::filter::egress(&frame[ETH_HDR_LEN..]) {
        super::filter::Verdict::Accept => None,
        v => Some(v),
    }
}

/// Minimum IPv6 MTU, 1280, minus the header (RFC 4443 §2.4 (c)).
const ICMPV6_ERROR_MAX: usize = 1280 - IPV6_HDR_SIZE;

/// `invoking` is the offending packet, header first. `true` when the error left.
pub fn icmpv6_send_error(src: &[u8; 16], dst: &[u8; 16], kind: u8, code: u8, invoking: &[u8]) -> bool {
    let quoted = invoking.len().min(ICMPV6_ERROR_MAX - 8);
    let msg_len = 8 + quoted;
    let frame_len = ETH_HDR_LEN + IPV6_HDR_SIZE + msg_len;
    let mut frame = [0u8; ETH_HDR_LEN + 1280];
    ipv6_build_header(&mut frame[ETH_HDR_LEN..], NEXTHDR_ICMPV6, src, dst, msg_len as u16);
    let msg = &mut frame[ETH_HDR_LEN + IPV6_HDR_SIZE..frame_len];
    msg[0] = kind;
    msg[1] = code;
    msg[8..].copy_from_slice(&invoking[..quoted]);
    let csum = pseudo_checksum(src, dst, NEXTHDR_ICMPV6, msg);
    msg[2..4].copy_from_slice(&csum.to_be_bytes());
    emit(&mut frame, frame_len, dst) == 0
}

/// `segment` already includes its checksum. Answers as `ip::send`.
pub fn tcp_send(src: &[u8; 16], dst: &[u8; 16], segment: &[u8], ecn: u8) -> i32 {
    let frame_len = ETH_HDR_LEN + IPV6_HDR_SIZE + segment.len();
    let mut frame = [0u8; super::ethernet::ETH_FRAME_MAX];
    if frame_len > frame.len() { return -1; }
    ipv6_build_header(&mut frame[ETH_HDR_LEN..], NEXTHDR_TCP, src, dst, segment.len() as u16);
    // ECN in the Traffic Class's low bits (RFC 3168 §5).
    frame[ETH_HDR_LEN + 1] |= (ecn & super::ip::ECN_MASK) << 4;
    frame[ETH_HDR_LEN + IPV6_HDR_SIZE..frame_len].copy_from_slice(segment);
    emit(&mut frame, frame_len, dst)
}
