// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// UDP send and receive. `UDP_MAX_SOCKETS` bound ports, one full-MTU ring each.

use core::sync::atomic::{AtomicU32, Ordering};

use azos_sync::SpinLock;
use super::ip;

pub const UDP_MAX_SOCKETS: usize = azos_limits::UDP_MAX_SOCKETS;
const UDP_RX_SLOTS: usize = azos_limits::UDP_RX_SLOTS;

const UDP_MAX_DGRAM: usize = ip::ETH_MTU - ip::IP_HDR_MIN;

/// A full-MTU datagram. A shorter cap truncates TFTP DATA (516 with its header) and long DHCP options, and the short copy looks complete.
const UDP_RX_PKT_MAX: usize = UDP_MAX_DGRAM - UDP_HDR_SIZE;

#[repr(C, packed)]
struct UdpHdr {
    src_port: [u8; 2],
    dst_port: [u8; 2],
    length:   [u8; 2],
    checksum: [u8; 2],
}

const UDP_HDR_SIZE: usize = core::mem::size_of::<UdpHdr>();

static RX_OVERSIZE_DROPS: AtomicU32 = AtomicU32::new(0);

static RX_RING_FULL_DROPS: AtomicU32 = AtomicU32::new(0);

static RX_TRUNCATED_DELIVERIES: AtomicU32 = AtomicU32::new(0);

/// `(oversize, ring_full, truncated)`. Monotonic and never reset, so compare a delta.
pub fn rx_drop_stats() -> (u32, u32, u32) {
    (
        RX_OVERSIZE_DROPS.load(Ordering::Relaxed),
        RX_RING_FULL_DROPS.load(Ordering::Relaxed),
        RX_TRUNCATED_DELIVERIES.load(Ordering::Relaxed),
    )
}

struct UdpRxPkt {
    data:     [u8; UDP_RX_PKT_MAX],
    len:      usize,
    /// IPv4 in the first four bytes, the rest zero, or a full IPv6 address.
    src_ip:   [u8; 16],
    src_port: u16,
}

impl UdpRxPkt {
    const fn new() -> Self {
        UdpRxPkt { data: [0u8; UDP_RX_PKT_MAX], len: 0, src_ip: [0; 16], src_port: 0 }
    }
}

// Not `Copy`. A ring is ~6 KiB and a secondary hart has a 16 KiB stack.
struct UdpRxBuf {
    pkts: [UdpRxPkt; UDP_RX_SLOTS],
    head: usize,   // next slot to read
    tail: usize,   // next slot to write
    count: usize,
}

impl UdpRxBuf {
    const fn new() -> Self {
        UdpRxBuf {
            pkts: [const { UdpRxPkt::new() }; UDP_RX_SLOTS],
            head: 0,
            tail: 0,
            count: 0,
        }
    }

    /// Drop queued datagrams without zeroing the slots. `pop` stops at `count == 0` and never reads past `len`.
    fn clear(&mut self) {
        self.head  = 0;
        self.tail  = 0;
        self.count = 0;
    }

    fn push(&mut self, src_ip: [u8; 16], src_port: u16, payload: &[u8]) {
        // Size first, eviction second. The other order drops an accepted datagram to make room for one we then refuse.
        if payload.len() > UDP_RX_PKT_MAX {
            RX_OVERSIZE_DROPS.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if self.count >= UDP_RX_SLOTS {
            // Head-drop. A stale sample is worse than a gap, and after an overflow N no longer implies N-1.
            RX_RING_FULL_DROPS.fetch_add(1, Ordering::Relaxed);
            self.head = (self.head + 1) % UDP_RX_SLOTS;
            self.count -= 1;
        }
        let n = payload.len();
        let slot = &mut self.pkts[self.tail];
        slot.data[..n].copy_from_slice(&payload[..n]);
        slot.len      = n;
        slot.src_ip   = src_ip;
        slot.src_port = src_port;
        self.tail  = (self.tail + 1) % UDP_RX_SLOTS;
        self.count += 1;
    }

    fn pop(&mut self, buf: &mut [u8], src_ip: &mut [u8; 16], src_port: &mut u16) -> i32 {
        if self.count == 0 {
            return if cfg!(feature = "udp-recv-zero-canary") { 0 } else { RECV_EMPTY };
        }
        let slot = &self.pkts[self.head];
        // Truncate to the caller's buffer. Returning the real length would break callers that slice `&buf[..n]`. The loss is counted.
        let n = slot.len.min(buf.len());
        if n < slot.len {
            RX_TRUNCATED_DELIVERIES.fetch_add(1, Ordering::Relaxed);
        }
        buf[..n].copy_from_slice(&slot.data[..n]);
        *src_ip   = slot.src_ip;
        *src_port = slot.src_port;
        self.head  = (self.head + 1) % UDP_RX_SLOTS;
        self.count -= 1;
        n as i32
    }
}

/// Socket identity. The payload rings live beside these, not inside them.
pub struct UdpSocket {
    pub local_port:  u16,
    pub remote_ip:   u32,
    pub remote_port: u16,
    pub bound:       bool,
    /// IPv6 datagrams only. Every other socket receives IPv4 only.
    pub v6:          bool,
}

impl UdpSocket {
    pub const fn new() -> Self {
        UdpSocket {
            local_port:  0,
            remote_ip:   0,
            remote_port: 0,
            bound:       false,
            v6:          false,
        }
    }
}

/// Identities and rings under one lock. A second lock would let `unbind` recycle a socket between the scan and the delivery.
/// `socks` is first, so taking the lock pulls the scan data in with it.
struct UdpTable {
    socks: [UdpSocket; UDP_MAX_SOCKETS],
    rx:    [UdpRxBuf;  UDP_MAX_SOCKETS],
    /// Peer of a connected IPv6 socket, kept out of `socks` so the identity stays small.
    peer6: [[u8; 16]; UDP_MAX_SOCKETS],
}

impl UdpTable {
    const fn new() -> Self {
        UdpTable {
            socks: [const { UdpSocket::new() }; UDP_MAX_SOCKETS],
            rx:    [const { UdpRxBuf::new()  }; UDP_MAX_SOCKETS],
            peer6: [[0; 16]; UDP_MAX_SOCKETS],
        }
    }
}

// A fat field in `UdpSocket` would push the dispatch scan off two cache lines, and no test can tell the layouts apart.
const _: () = assert!(
    core::mem::size_of::<UdpSocket>() <= 16,
    "a socket identity must stay 16 bytes: dispatch scans all \
     UDP_MAX_SOCKETS of them (two cache lines at the default 8) for every \
     arriving datagram",
);

const _: () = assert!(
    UDP_RX_SLOTS.is_power_of_two(),
    "UDP_RX_SLOTS must be a power of two or the ring indexing costs a divide",
);

static UDP_SOCKETS: SpinLock<UdpTable> = SpinLock::new(UdpTable::new());

/// Bind to `port`. The socket index, or -1 when the table is full or `port` is taken (the e-stop ingress port always is). `dispatch` hands a port to the first socket.
pub fn bind(port: u16) -> i32 {
    bind_family(port, false)
}

/// [`bind`] for a socket that receives IPv6. The port space is shared.
pub fn bind6(port: u16) -> i32 {
    bind_family(port, true)
}

fn bind_family(port: u16, v6: bool) -> i32 {
    #[cfg(feature = "estop-ingress-udp")]
    if port == ESTOP_INGRESS_PORT && !cfg!(feature = "estop-udp-bind-canary") {
        return -1;
    }
    let mut t = UDP_SOCKETS.lock();
    if !cfg!(feature = "udp-dup-bind-canary")
        && t.socks.iter().any(|s| s.bound && s.local_port == port)
    {
        return -1;
    }
    for i in 0..UDP_MAX_SOCKETS {
        if !t.socks[i].bound {
            t.socks[i].bound       = true;
            t.socks[i].local_port  = port;
            t.socks[i].remote_ip   = 0;
            t.peer6[i]             = [0; 16];
            t.socks[i].remote_port = 0;
            t.socks[i].v6          = v6;
            t.rx[i].clear();
            return i as i32;
        }
    }
    -1
}

/// Fix the peer of an IPv4 socket. From here it receives datagrams from that address and port only.
pub fn connect_peer(idx: usize, ip: [u8; 4], port: u16) {
    if idx >= UDP_MAX_SOCKETS { return; }
    let mut t = UDP_SOCKETS.lock();
    if !t.socks[idx].bound || t.socks[idx].v6 { return; }
    t.socks[idx].remote_ip   = u32::from_be_bytes(ip);
    t.socks[idx].remote_port = port;
}

/// [`connect_peer`] for an IPv6 socket.
pub fn connect_peer6(idx: usize, ip: [u8; 16], port: u16) {
    if idx >= UDP_MAX_SOCKETS { return; }
    let mut t = UDP_SOCKETS.lock();
    if !t.socks[idx].bound || !t.socks[idx].v6 { return; }
    t.peer6[idx]             = ip;
    t.socks[idx].remote_port = port;
}

fn from_peer(s: &UdpSocket, peer6: &[u8; 16], ip: [u8; 16], port: u16) -> bool {
    if cfg!(feature = "udp-any-source-canary") {
        return true;
    }
    if s.remote_port == 0 { return true; }
    let same = if s.v6 {
        *peer6 == ip
    } else {
        ip[4..] == [0; 12] && s.remote_ip == u32::from_be_bytes([ip[0], ip[1], ip[2], ip[3]])
    };
    same && s.remote_port == port
}

pub fn unbind(idx: usize) {
    if idx >= UDP_MAX_SOCKETS { return; }
    let mut t = UDP_SOCKETS.lock();
    t.socks[idx].bound = false;
}

/// Send to `dst_ip:dst_port`. 0 on success, -1 on error.
pub fn sendto(
    sock:     i32,
    dst_ip:   &[u8; 4],
    dst_port: u16,
    data:     &[u8],
) -> i32 {
    if sock < 0 || sock as usize >= UDP_MAX_SOCKETS { return -1; }
    let idx = sock as usize;
    let (bound, src_port) = {
        let t = UDP_SOCKETS.lock();
        (t.socks[idx].bound, t.socks[idx].local_port)
    };
    if !bound { return -1; }

    let (mac, ip) = (crate::net_get_mac(), crate::net_get_ip());
    send_raw(&mac, &ip, dst_ip, src_port, dst_port, data)
}

pub fn send_raw(
    our_mac:  &[u8; 6],
    our_ip:   &[u8; 4],
    dst_ip:   &[u8; 4],
    src_port: u16,
    dst_port: u16,
    data:     &[u8],
) -> i32 {
    let total_len = UDP_HDR_SIZE + data.len();
    if total_len > UDP_MAX_DGRAM { return -1; }

    let mut buf = [0u8; UDP_MAX_DGRAM];
    let hdr = unsafe { &mut *(buf.as_mut_ptr() as *mut UdpHdr) };
    hdr.src_port = src_port.to_be_bytes();
    hdr.dst_port = dst_port.to_be_bytes();
    hdr.length   = (total_len as u16).to_be_bytes();
    hdr.checksum = [0, 0];  // Optional for IPv4 UDP
    buf[UDP_HDR_SIZE..total_len].copy_from_slice(data);

    ip::send(our_mac, our_ip, dst_ip, ip::IP_PROTO_UDP, &buf[..total_len])
}

/// What a receive answers while nothing is queued: `Again`. `0` is an empty datagram, which UDP allows, and must not read as "nothing yet".
pub const RECV_EMPTY: i32 = -(azos_abi::error::Status::Again as i32);

/// Bytes copied (0 for an empty datagram), [`RECV_EMPTY`] if nothing is pending, -1 on error.
pub fn recvfrom(
    sock:     i32,
    buf:      &mut [u8],
    src_ip:   &mut [u8; 4],
    src_port: &mut u16,
) -> i32 {
    let mut wide = [0u8; 16];
    let n = recvfrom_any(sock, buf, &mut wide, src_port, false);
    src_ip.copy_from_slice(&wide[..4]);
    n
}

/// [`recvfrom`] for a [`bind6`] socket. `src_ip` is the sender's IPv6 address.
pub fn recvfrom6(
    sock:     i32,
    buf:      &mut [u8],
    src_ip:   &mut [u8; 16],
    src_port: &mut u16,
) -> i32 {
    recvfrom_any(sock, buf, src_ip, src_port, true)
}

fn recvfrom_any(sock: i32, buf: &mut [u8], src_ip: &mut [u8; 16], src_port: &mut u16, v6: bool) -> i32 {
    if sock < 0 || sock as usize >= UDP_MAX_SOCKETS { return -1; }
    let idx = sock as usize;
    let mut t = UDP_SOCKETS.lock();
    if !t.socks[idx].bound || t.socks[idx].v6 != v6 { return -1; }
    t.rx[idx].pop(buf, src_ip, src_port)
}

/// [`recvfrom`] without the sender's address.
pub fn recv(idx: usize, buf: &mut [u8]) -> i32 {
    if idx >= UDP_MAX_SOCKETS { return -1; }
    let mut t = UDP_SOCKETS.lock();
    if !t.socks[idx].bound { return -1; }
    let mut _ip  = [0u8; 16];
    let mut _port = 0u16;
    t.rx[idx].pop(buf, &mut _ip, &mut _port)
}

pub fn close(sock: i32) {
    if sock < 0 { return; }
    unbind(sock as usize);
}

/// True if a socket holds `port`. The resolver will not pick such a port. A reply to it would be taken by the intercept in `dispatch`.
pub fn port_bound(port: u16) -> bool {
    #[cfg(feature = "estop-ingress-udp")]
    if port == ESTOP_INGRESS_PORT {
        return true;
    }
    let t = UDP_SOCKETS.lock();
    t.socks.iter().any(|s| s.bound && s.local_port == port)
}

/// Taken by the e-stop ingress before the socket table: no socket binds it and no DNS query leaves from it.
#[cfg(feature = "estop-ingress-udp")]
pub const ESTOP_INGRESS_PORT: u16 = azos_limits::ESTOP_INGRESS_UDP_PORT as u16;

/// An ephemeral range `lo..=hi` that held `port` would make every connect race the ingress for it.
#[cfg(feature = "estop-ingress-udp")]
pub(crate) const fn port_outside_range(port: u32, lo: u32, hi: u32) -> bool {
    port < lo || port > hi
}

#[cfg(feature = "estop-ingress-udp")]
const _: () = assert!(
    port_outside_range(
        azos_limits::ESTOP_INGRESS_UDP_PORT as u32,
        azos_limits::TCP_EPHEMERAL_PORT_MIN as u32,
        azos_limits::TCP_EPHEMERAL_PORT_MAX as u32,
    ) && port_outside_range(
        azos_limits::ESTOP_INGRESS_UDP_PORT as u32,
        azos_limits::NAT_PORT_MIN as u32,
        azos_limits::NAT_PORT_MAX as u32,
    ),
    "ESTOP_INGRESS_UDP_PORT must lie outside TCP_EPHEMERAL_PORT_MIN..MAX and NAT_PORT_MIN..MAX",
);

/// Intercept NTP responses before socket dispatch. The resolver must not pick it as a source port.
pub(crate) const NTP_CLIENT_PORT: u16 = 1123;

/// Trim to the UDP length (RFC 768). Padding and a length past the bytes received are rejected before any slice is taken from the field.
fn udp_segment(data: &[u8]) -> Option<&[u8]> {
    if data.len() < UDP_HDR_SIZE { return None; }
    let hdr = unsafe { &*(data.as_ptr() as *const UdpHdr) };
    let len = u16::from_be_bytes(hdr.length) as usize;
    if cfg!(feature = "estop-udp-length-canary") { return Some(data); }
    if len < UDP_HDR_SIZE || len > data.len() { return None; }
    Some(&data[..len])
}

/// Ingress path. Both addresses are required because the checksum covers the IPv4 pseudo-header. There is no unvalidated entry.
pub fn handle_checked(src_ip: &[u8; 4], dst_ip: &[u8; 4], data: &[u8]) {
    let seg = match udp_segment(data) { Some(s) => s, None => return };

    // RFC 768: over IPv4 a zero checksum means the sender computed none, and the datagram is accepted. DHCP and TFTP send that way.
    let hdr  = unsafe { &*(seg.as_ptr() as *const UdpHdr) };
    let csum = u16::from_be_bytes(hdr.checksum);
    if csum != 0 && !cfg!(feature = "estop-udp-sum-canary") {
        // The sum includes the stored checksum. A correct datagram folds to 0xFFFF, so the complement is zero. A computed zero is sent as 0xFFFF.
        let pseudo = ip::pseudo_checksum(src_ip, dst_ip, ip::IP_PROTO_UDP, seg.len() as u16);
        if super::tcp::tcp_checksum(pseudo, seg) != 0 { return; }
    }

    dispatch(src_ip, seg);
}

fn dispatch(src_ip: &[u8; 4], seg: &[u8]) {
    let hdr = unsafe { &*(seg.as_ptr() as *const UdpHdr) };
    let dst_port = u16::from_be_bytes(hdr.dst_port);
    let src_port = u16::from_be_bytes(hdr.src_port);
    let payload  = &seg[UDP_HDR_SIZE..];

    // DNS matches the outstanding query's source port (RFC 5452 §9.2), not a fixed 5353.
    // With none outstanding `active_port` is 0 and a late reply falls through to the socket table. The source, not `dst_port`, separates an answer from an injection.
    let dns_port = super::dns::active_port();
    if dns_port != 0 && dst_port == dns_port {
        super::dns::handle_response(src_ip, src_port, dst_port, payload);
        return;
    }

    if dst_port == NTP_CLIENT_PORT {
        super::ntp::handle_response(src_ip, src_port, payload);
        return;
    }

    #[cfg(feature = "estop-ingress-udp")]
    if dst_port == ESTOP_INGRESS_PORT {
        super::estop_tap::udp_rx(src_ip, src_port, payload);
        return;
    }

    let mut t = UDP_SOCKETS.lock();
    for i in 0..UDP_MAX_SOCKETS {
        if t.socks[i].bound && t.socks[i].local_port == dst_port && !t.socks[i].v6 {
            let mut wide = [0u8; 16];
            wide[..4].copy_from_slice(src_ip);
            if from_peer(&t.socks[i], &t.peer6[i], wide, src_port) {
                t.rx[i].push(wide, src_port, payload);
            }
            return;
        }
    }
}

/// A UDP-over-IPv6 datagram. Delivered only to a [`bind6`] socket. An IPv4 socket's consumers compare four bytes, which an IPv6 sender controls.
pub fn udpv6_rx(src_ipv6: &[u8; 16], dst_ipv6: &[u8; 16], data: &[u8]) {
    let seg = match udp_segment(data) { Some(s) => s, None => return };
    let hdr = unsafe { &*(seg.as_ptr() as *const UdpHdr) };

    // RFC 8200 §8.1 inverts the IPv4 rule. Over IPv6 the checksum is mandatory, and a zero field is dropped.
    if u16::from_be_bytes(hdr.checksum) == 0 { return; }
    // Complement over the pseudo-header plus `seg`. A valid datagram folds to 0xFFFF, so the complement is zero.
    if super::ipv6::pseudo_checksum(src_ipv6, dst_ipv6, super::ipv6::NEXTHDR_UDP, seg) != 0 {
        return;
    }

    let dst_port = u16::from_be_bytes(hdr.dst_port);
    let src_port = u16::from_be_bytes(hdr.src_port);
    let payload  = &seg[UDP_HDR_SIZE..];

    let mut t = UDP_SOCKETS.lock();
    for i in 0..UDP_MAX_SOCKETS {
        if t.socks[i].bound && t.socks[i].local_port == dst_port {
            if (t.socks[i].v6 || cfg!(feature = "udp-any-source-canary"))
                && from_peer(&t.socks[i], &t.peer6[i], *src_ipv6, src_port)
            {
                t.rx[i].push(*src_ipv6, src_port, payload);
            }
            return;
        }
    }
}
