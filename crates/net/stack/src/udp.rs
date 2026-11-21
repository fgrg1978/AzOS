// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// UDP send/receive: `UDP_MAX_SOCKETS` bound ports, one full-MTU ring each.

use core::sync::atomic::{AtomicU32, Ordering};

use azos_sync::SpinLock;
use super::ip;

/// Kconfig `UDP_MAX_SOCKETS` (default 8): the bound ports.
pub const UDP_MAX_SOCKETS: usize = azos_limits::UDP_MAX_SOCKETS;
/// Kconfig `UDP_RX_SLOTS` (default 4; a power of two, asserted below and
/// in crates/core/limits/build.rs).
const UDP_RX_SLOTS: usize = azos_limits::UDP_RX_SLOTS;

/// Maximum UDP payload including header (MTU minus IP header).
const UDP_MAX_DGRAM: usize = ip::ETH_MTU - ip::IP_HDR_MIN;

/// Largest payload a receive slot holds: a full-MTU datagram.
///
/// A shorter cap silently truncates TFTP DATA (516 with its header) and long
/// DHCP option lists, and the short copy looks like a complete datagram.
const UDP_RX_PKT_MAX: usize = UDP_MAX_DGRAM - UDP_HDR_SIZE;

#[repr(C, packed)]
struct UdpHdr {
    src_port: [u8; 2],
    dst_port: [u8; 2],
    length:   [u8; 2],
    checksum: [u8; 2],
}

const UDP_HDR_SIZE: usize = core::mem::size_of::<UdpHdr>();

/// Datagrams refused at queue time for exceeding a receive slot.
static RX_OVERSIZE_DROPS: AtomicU32 = AtomicU32::new(0);

/// Oldest datagrams evicted because the ring was full (head-drop, not a refused arrival).
static RX_RING_FULL_DROPS: AtomicU32 = AtomicU32::new(0);

/// Deliveries where the caller's buffer was smaller than the datagram, so the
/// tail was discarded.
static RX_TRUNCATED_DELIVERIES: AtomicU32 = AtomicU32::new(0);

/// Receive-path drop counters: `(oversize, ring_full, truncated)`.
///
/// Monotonic and never reset, so a caller comparing them must take a snapshot
/// and assert on the delta, not on an absolute value.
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
    /// Sender: IPv4 in the first four bytes (rest zero), or a full IPv6 address.
    src_ip:   [u8; 16],
    src_port: u16,
}

impl UdpRxPkt {
    const fn new() -> Self {
        UdpRxPkt { data: [0u8; UDP_RX_PKT_MAX], len: 0, src_ip: [0; 16], src_port: 0 }
    }
}

// Not `Copy`: a ring is ~6 KiB and a secondary hart has a 16 KiB stack.
// Missing the derive makes a by-value move a compile error.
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

    /// Drop queued datagrams without zeroing the slots.
    ///
    /// `pop` returns while `count` is 0 and never reads past `len`. Zeroing
    /// ~6 KiB, or assigning a fresh ring, only burns stack and time.
    fn clear(&mut self) {
        self.head  = 0;
        self.tail  = 0;
        self.count = 0;
    }

    fn push(&mut self, src_ip: [u8; 16], src_port: u16, payload: &[u8]) {
        // Size first, eviction second. The other order drops a datagram we
        // already accepted in order to make room for one we are about to
        // refuse — paying for the refusal with somebody else's data.
        if payload.len() > UDP_RX_PKT_MAX {
            RX_OVERSIZE_DROPS.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if self.count >= UDP_RX_SLOTS {
            // Head-drop: this ring carries sensor samples, where a stale reading
            // is worse than a gap. Tail-drop suits a command socket; this is
            // not one. Survivors stay ordered but are the newest window, not a
            // contiguous prefix — N no longer implies N-1 after an overflow.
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
        // Truncate to the caller's buffer. Returning the real length would break
        // callers that slice `&buf[..n]`; POSIX would set MSG_TRUNC instead.
        // Until that flag exists, the loss is counted.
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
    /// Receives IPv6 datagrams only; every other socket receives IPv4 only.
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

/// Identities and rings side by side, under one lock.
///
/// `dispatch` scans `bound` and `local_port` on every datagram; contiguous
/// identities fit in two cache lines and the rings stay cold until one matches.
/// A second lock would let `unbind` recycle a socket between the scan and the
/// delivery. `socks` is first so taking the lock pulls the scan data in with it.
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

// A fat field in `UdpSocket` would push the dispatch scan off two cache lines,
// and no test can tell the layouts apart.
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

/// Bind a UDP socket to a local port.  Returns socket index, or -1 when the
/// table is full or another socket holds `port`: a second one would never see
/// a datagram, and `dispatch` hands them to the first.
pub fn bind(port: u16) -> i32 {
    bind_family(port, false)
}

/// [`bind`] for a socket that receives IPv6 datagrams instead of IPv4 ones.
/// The port space is shared: a port one family holds is taken for both.
pub fn bind6(port: u16) -> i32 {
    bind_family(port, true)
}

fn bind_family(port: u16, v6: bool) -> i32 {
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

/// Fix the peer of an IPv4 socket (`connect`): from here on it receives
/// datagrams from that address and port only.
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

/// Whether a datagram from `ip:port` (`ip` as a receive slot holds it) is for
/// socket `s`, as far as its peer goes: any datagram for an unconnected one,
/// the peer's alone for a connected one.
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

/// Unbind (close) a UDP socket.
pub fn unbind(idx: usize) {
    if idx >= UDP_MAX_SOCKETS { return; }
    let mut t = UDP_SOCKETS.lock();
    t.socks[idx].bound = false;
}

/// Send a UDP datagram to `dst_ip:dst_port`.
/// Returns 0 on success, -1 on error.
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

/// Send a raw UDP datagram (used internally and by DHCP).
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

/// What a receive answers while nothing is queued: `Again`. `0` is a
/// datagram with no payload, which UDP allows and which must not read as
/// "nothing yet".
pub const RECV_EMPTY: i32 = -(azos_abi::error::Status::Again as i32);

/// Receive a datagram from a bound socket (non-blocking).
/// Returns bytes copied (0 for an empty datagram), [`RECV_EMPTY`] if nothing
/// is pending, -1 on error.
/// Fills `src_ip` and `src_port` with the sender's address.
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

/// [`recvfrom`] for a socket of [`bind6`]: the sender's IPv6 address.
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

/// Receive without the sender's address; answers as [`recvfrom`].
pub fn recv(idx: usize, buf: &mut [u8]) -> i32 {
    if idx >= UDP_MAX_SOCKETS { return -1; }
    let mut t = UDP_SOCKETS.lock();
    if !t.socks[idx].bound { return -1; }
    let mut _ip  = [0u8; 16];
    let mut _port = 0u16;
    t.rx[idx].pop(buf, &mut _ip, &mut _port)
}

/// Close a UDP socket by index.
pub fn close(sock: i32) {
    if sock < 0 { return; }
    unbind(sock as usize);
}

/// True if a socket is bound to `port`.
///
/// The DNS resolver asks before it picks a query's source port: a reply to a
/// port some socket owns would otherwise be taken by the resolver's intercept
/// in `dispatch`, and that socket's traffic with it.
pub fn port_bound(port: u16) -> bool {
    #[cfg(feature = "estop-ingress-udp")]
    if port == ESTOP_INGRESS_PORT {
        return true;
    }
    let t = UDP_SOCKETS.lock();
    t.socks.iter().any(|s| s.bound && s.local_port == port)
}

/// The e-stop ingress's port (Kconfig `ESTOP_INGRESS_UDP_PORT`): taken by the
/// ingress before the socket table, and never a DNS query's source port.
#[cfg(feature = "estop-ingress-udp")]
pub const ESTOP_INGRESS_PORT: u16 = azos_limits::ESTOP_INGRESS_UDP_PORT as u16;

/// NTP client source port — intercept NTP responses before socket dispatch.
/// Crate-visible so the DNS resolver never picks it as a query's source port.
pub(crate) const NTP_CLIENT_PORT: u16 = 1123;

/// Validate the UDP length field against what IP actually delivered and return
/// the datagram trimmed to it.
///
/// RFC 768: `length` covers header + payload and is never below the 8-byte
/// header.  IP may hand us trailing padding (minimum Ethernet frame size), and
/// a crafted packet may declare a length longer than the bytes received — both
/// must be rejected/trimmed *before* any range is derived from the field, or
/// the slice below panics (kernel halt under `panic = "abort"`).
fn udp_segment(data: &[u8]) -> Option<&[u8]> {
    if data.len() < UDP_HDR_SIZE { return None; }
    let hdr = unsafe { &*(data.as_ptr() as *const UdpHdr) };
    let len = u16::from_be_bytes(hdr.length) as usize;
    if len < UDP_HDR_SIZE || len > data.len() { return None; }
    Some(&data[..len])
}

/// Handle an incoming UDP datagram with receive-side checksum validation.
/// Called from `ip::handle`, which forwards both IP endpoints.
///
/// Requires both endpoints because the UDP checksum covers the IPv4
/// pseudo-header (src, dst, proto, length).  This is the ONLY ingress path:
/// there is deliberately no unvalidated entry point, so a future caller cannot
/// accidentally bypass the checks below.
pub fn handle_checked(src_ip: &[u8; 4], dst_ip: &[u8; 4], data: &[u8]) {
    let seg = match udp_segment(data) { Some(s) => s, None => return };

    // RFC 768: for IPv4 the UDP checksum is OPTIONAL, and an all-zero field
    // means "the sender did not compute one".  Such a datagram must be
    // accepted unvalidated, not dropped — `dhcp.rs` transmits this way and so
    // do many real DHCP/TFTP servers, so rejecting it here would silently
    // break address acquisition.
    let hdr  = unsafe { &*(seg.as_ptr() as *const UdpHdr) };
    let csum = u16::from_be_bytes(hdr.checksum);
    if csum != 0 {
        // Verification sums the segment *including* the stored checksum; a
        // correct datagram folds to 0xFFFF, so the complement must be zero.
        // (A computed zero is transmitted as 0xFFFF, which verifies the same.)
        let pseudo = ip::pseudo_checksum(src_ip, dst_ip, ip::IP_PROTO_UDP, seg.len() as u16);
        if super::tcp::tcp_checksum(pseudo, seg) != 0 { return; }
    }

    dispatch(src_ip, seg);
}

/// Route a length-validated datagram to its interceptor or bound socket.
/// `seg` is guaranteed to be at least `UDP_HDR_SIZE` bytes by `udp_segment`.
fn dispatch(src_ip: &[u8; 4], seg: &[u8]) {
    let hdr = unsafe { &*(seg.as_ptr() as *const UdpHdr) };
    let dst_port = u16::from_be_bytes(hdr.dst_port);
    let src_port = u16::from_be_bytes(hdr.src_port);
    let payload  = &seg[UDP_HDR_SIZE..];

    // DNS and NTP see the source endpoint, not just the payload. `dst_port`
    // only names which local port was aimed at — public, and what an off-path
    // forgery targets. The source, checked against the server the query went
    // to, is what separates an answer from an injection.
    //
    // DNS matches the outstanding query's source port (RFC 5452 §9.2), not a
    // fixed 5353. With none outstanding `active_port` is 0 and a late reply
    // falls through to the socket table.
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

/// Receive a UDP-over-IPv6 datagram (`next_hdr == NEXTHDR_UDP`).
///
/// Delivered only to a [`bind6`] socket, whose slot holds the full sender.
/// An IPv4 socket is never handed one: its consumers compare four bytes, which
/// an IPv6 sender controls. [`recvfrom6`] reports the sender.
pub fn udpv6_rx(src_ipv6: &[u8; 16], dst_ipv6: &[u8; 16], data: &[u8]) {
    let seg = match udp_segment(data) { Some(s) => s, None => return };
    let hdr = unsafe { &*(seg.as_ptr() as *const UdpHdr) };

    // RFC 8200 §8.1 INVERTS the IPv4 rule: over IPv6 the UDP checksum is
    // mandatory.  A zero checksum field is not "sender opted out" — it is
    // malformed and MUST be dropped.  A non-zero checksum must verify against
    // the IPv6 pseudo-header (both 128-bit addresses, UDP length, next-header).
    if u16::from_be_bytes(hdr.checksum) == 0 { return; }
    // `ipv6::pseudo_checksum` returns the RFC-1071 complement over the
    // pseudo-header plus `seg` (checksum field included); a valid datagram
    // folds to 0xFFFF, so the complement must be zero.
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
