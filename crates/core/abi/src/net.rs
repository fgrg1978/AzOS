// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Native sockets: the kind word `DOMAIN_SOCKET` takes and the one address
//! shape every socket op reads and writes.
//!
//! There are no address families, socket types or protocol numbers here. A
//! socket is named by what it carries ([`SocketKind`]), an address is one
//! 24-byte [`SockAddr`] for IPv4 and IPv6 alike. The Linux personality
//! (`azos_linux_abi::net`) translates `socket(2)`'s words and
//! `sockaddr_in`/`sockaddr_in6` to these.

use crate::error::Status;

/// What `DOMAIN_SOCKET` makes (its `w0`): the transport in the low byte, then
/// flags. Every bit not named here is reserved and refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(transparent)]
pub struct SocketKind(u32);

/// The transport of a [`SocketKind`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Transport {
    /// A TCP stream.
    Tcp,
    /// UDP datagrams.
    Udp,
    /// Whole link-layer frames of one EtherType (the kernel's own sockets).
    Raw,
}

impl SocketKind {
    /// The transport's byte.
    pub const TRANSPORT_MASK: u32 = 0xFF;
    /// Transport byte: TCP.
    pub const TRANSPORT_TCP: u32 = 1;
    /// Transport byte: UDP.
    pub const TRANSPORT_UDP: u32 = 2;
    /// Transport byte: raw link-layer frames.
    pub const TRANSPORT_RAW: u32 = 3;
    /// Flag: over IPv6 (an IPv4 socket otherwise).
    pub const V6: u32 = 1 << 8;
    /// Flag: share the bound port with other sockets of the caller. Reserved
    /// and frozen as such in this ABI: `DOMAIN_SOCKET` refuses a kind with it
    /// with `Unsupported`, and a later version gives it a meaning.
    pub const REUSE_PORT: u32 = 1 << 9;
    const KNOWN: u32 = Self::TRANSPORT_MASK | Self::V6 | Self::REUSE_PORT;

    /// A TCP socket over IPv4.
    pub const TCP4: SocketKind = SocketKind(Self::TRANSPORT_TCP);
    /// A TCP socket over IPv6.
    pub const TCP6: SocketKind = SocketKind(Self::TRANSPORT_TCP | Self::V6);
    /// A UDP socket over IPv4.
    pub const UDP4: SocketKind = SocketKind(Self::TRANSPORT_UDP);
    /// A UDP socket over IPv6.
    pub const UDP6: SocketKind = SocketKind(Self::TRANSPORT_UDP | Self::V6);
    /// A raw link-layer socket.
    pub const RAW: SocketKind = SocketKind(Self::TRANSPORT_RAW);

    /// The kind `word` names, or `Invalid` for a word with a reserved bit set,
    /// an unknown transport, or a raw socket asked for over IPv6.
    pub const fn from_word(word: u64) -> Result<SocketKind, Status> {
        let known = if cfg!(feature = "kind-reserved-bits-canary") { u32::MAX } else { Self::KNOWN };
        if word > u32::MAX as u64 || word as u32 & !known != 0 {
            return Err(Status::Invalid);
        }
        let k = SocketKind(word as u32);
        match k.0 & Self::TRANSPORT_MASK {
            Self::TRANSPORT_TCP | Self::TRANSPORT_UDP => Ok(k),
            Self::TRANSPORT_RAW if k.0 & Self::V6 == 0 => Ok(k),
            _ => Err(Status::Invalid),
        }
    }

    /// The word `DOMAIN_SOCKET` takes.
    pub const fn word(self) -> u64 {
        self.0 as u64
    }

    /// The transport.
    pub const fn transport(self) -> Transport {
        match self.0 & Self::TRANSPORT_MASK {
            Self::TRANSPORT_TCP => Transport::Tcp,
            Self::TRANSPORT_UDP => Transport::Udp,
            _ => Transport::Raw,
        }
    }

    /// Over IPv6.
    pub const fn v6(self) -> bool {
        self.0 & Self::V6 != 0
    }

    /// [`Self::REUSE_PORT`] is set.
    pub const fn reuse_port(self) -> bool {
        self.0 & Self::REUSE_PORT != 0
    }

    /// The family a bind or a peer of this socket is named in.
    pub const fn family(self) -> u8 {
        if self.v6() { FAMILY_V6 } else { FAMILY_V4 }
    }
}

/// The target of a `net` grant of a topology row: the objects the row may make, joined with `+`, each once, and how far each reaches.
///
/// ```text
///   connect                       dial anybody
///   connect>10.0.0.0/8:443        dial port 443 of that network
///   connect>*:123-124             dial those ports of anybody
///   connect>[fd00::]/8            an IPv6 prefix is in brackets
///   listen:22                     open that port
///   listen:22>10.0.0.0/8          and take connections from that network alone
///   dgram:319-320>224.0.1.129     open those ports and send to that address alone
/// ```
pub mod grant {
    use super::{SockAddr, FAMILY_V4, FAMILY_V6};
    use crate::registry::op_class::net;

    /// An inclusive range of ports.
    pub type Ports = (u16, u16);

    const ANY_PORTS: Ports = (0, u16::MAX);

    /// How far one kind of object reaches: the local ports it opens and the peers it talks to.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct Reach {
        local: Ports,
        remote: Ports,
        /// The address family of `net`, 0 for a peer of any.
        family: u8,
        /// Bits of `net` that a peer must share.
        bits: u8,
        net: [u8; 16],
    }

    impl Reach {
        /// No limit.
        pub const ANY: Self = Self { local: ANY_PORTS, remote: ANY_PORTS, family: 0, bits: 0, net: [0; 16] };
        /// Words of a stored reach.
        pub const WORDS: usize = 4;

        /// May the object open local port `port`? A port the stack picks is 0, and only a reach with no local limit has it.
        pub const fn opens(&self, port: u16) -> bool {
            self.local.0 <= port && port <= self.local.1
        }

        /// May the object talk to `peer`?
        pub fn reaches(&self, peer: &SockAddr) -> bool {
            self.remote.0 <= peer.port() && peer.port() <= self.remote.1 && self.covers(peer)
        }

        /// Is the address of `peer` within the reach, whatever its port?
        pub fn covers(&self, peer: &SockAddr) -> bool {
            self.family == 0 || (peer.family == self.family && shares(&self.net, &peer.addr, self.bits))
        }

        /// The reach as words, for a table of atomics.
        pub fn to_words(&self) -> [u64; Self::WORDS] {
            let half = |r: core::ops::Range<usize>| self.net[r].iter().fold(0u64, |w, &b| w << 8 | u64::from(b));
            [
                u64::from(self.local.0) | u64::from(self.local.1) << 16 | u64::from(self.remote.0) << 32 | u64::from(self.remote.1) << 48,
                u64::from(self.family) | u64::from(self.bits) << 8,
                half(0..8),
                half(8..16),
            ]
        }

        /// The reach [`to_words`](Self::to_words) gave.
        pub fn from_words(w: &[u64; Self::WORDS]) -> Self {
            let mut net = [0; 16];
            net[..8].copy_from_slice(&w[2].to_be_bytes());
            net[8..].copy_from_slice(&w[3].to_be_bytes());
            Self {
                local: (w[0] as u16, (w[0] >> 16) as u16),
                remote: ((w[0] >> 32) as u16, (w[0] >> 48) as u16),
                family: w[1] as u8,
                bits: (w[1] >> 8) as u8,
                net,
            }
        }
    }

    /// Do the first `bits` bits of `a` and `b` agree?
    fn shares(a: &[u8; 16], b: &[u8; 16], bits: u8) -> bool {
        let (whole, rest) = (usize::from(bits / 8).min(16), bits % 8);
        a[..whole] == b[..whole] && (rest == 0 || whole == 16 || (a[whole] ^ b[whole]) >> (8 - rest) == 0)
    }

    /// The objects a grant names and the reach of each.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct Scope {
        /// Streams the holder dials.
        pub connect: Reach,
        /// Listeners.
        pub listen: Reach,
        /// UDP ports.
        pub dgram: Reach,
    }

    impl Scope {
        /// No limit on any object.
        pub const ANY: Self = Self { connect: Reach::ANY, listen: Reach::ANY, dgram: Reach::ANY };
    }

    /// The op classes `target` opens on the authority, as an `OP_MASK` argument, and how far each object reaches; `None` for a target
    /// that is not one. `raw` is no word of it: no kernel makes a raw object, so no row asks for one.
    pub fn parse(target: &[u8]) -> Option<(u64, Scope)> {
        let (mut classes, mut scope) = (0u64, Scope::ANY);
        for item in core::str::from_utf8(target).ok()?.split('+') {
            let (own, peer) = item.split_once('>').map_or((item, None), |(a, b)| (a, Some(b)));
            let (word, local) = own.split_once(':').map_or((own, None), |(a, b)| (a, Some(b)));
            let (class, reach) = match word {
                // The local port of a dial is the stack's to pick.
                "connect" if local.is_none() => (net::CONNECT, &mut scope.connect),
                "listen" => (net::LISTEN, &mut scope.listen),
                "dgram" => (net::DGRAM, &mut scope.dgram),
                _ => return None,
            };
            if classes >> class & 1 != 0 {
                return None;
            }
            classes |= 1 << class;
            if let Some(p) = local {
                reach.local = ports(p)?;
            }
            if let Some(p) = peer {
                peers(p, reach)?;
            }
        }
        Some((classes, scope))
    }

    /// `N` or `A-B`, neither 0, in order.
    fn ports(s: &str) -> Option<Ports> {
        let (a, b) = s.split_once('-').unwrap_or((s, s));
        let (a, b) = (number(a)?, number(b)?);
        (a != 0 && a <= b).then_some((a, b))
    }

    /// Decimal digits alone, with no leading zero.
    fn number(s: &str) -> Option<u16> {
        let plain = !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit());
        if plain { s.parse().ok() } else { None }
    }

    /// `ADDRESS[/BITS][:PORTS]` into `reach`: the address `*`, IPv4, or IPv6 in brackets.
    fn peers(s: &str, reach: &mut Reach) -> Option<()> {
        let (addr, rest, family, all) = if let Some(rest) = s.strip_prefix('*') {
            ([0; 16], rest, 0, 0)
        } else if let Some(v6) = s.strip_prefix('[') {
            let (a, rest) = v6.split_once(']')?;
            (a.parse::<core::net::Ipv6Addr>().ok()?.octets(), rest, FAMILY_V6, 128)
        } else {
            let end = s.find(['/', ':']).unwrap_or(s.len());
            let mut addr = [0; 16];
            addr[..4].copy_from_slice(&s[..end].parse::<core::net::Ipv4Addr>().ok()?.octets());
            (addr, &s[end..], FAMILY_V4, 32)
        };
        let (prefix, port) = rest.split_once(':').map_or((rest, None), |(a, b)| (a, Some(b)));
        let bits = match prefix.strip_prefix('/') {
            Some("0") if family != 0 => 0,
            Some(n) if family != 0 => u8::try_from(number(n)?).ok().filter(|&n| n <= all)?,
            None if prefix.is_empty() => all,
            _ => return None,
        };
        // A bit past the prefix would be dropped without a word.
        let mut kept = addr;
        for (i, b) in kept.iter_mut().enumerate() {
            let left = u32::from(bits).saturating_sub(8 * i as u32).min(8);
            *b &= !(0xFFu32 >> left) as u8;
        }
        if kept != addr || (family == 0 && port.is_none()) {
            return None;
        }
        (reach.family, reach.bits, reach.net) = (family, bits, addr);
        if let Some(p) = port {
            reach.remote = ports(p)?;
        }
        Some(())
    }
}

/// [`SockAddr::family`] of an IPv4 address.
pub const FAMILY_V4: u8 = 4;
/// [`SockAddr::family`] of an IPv6 address.
pub const FAMILY_V6: u8 = 6;
/// Bytes of a [`SockAddr`].
pub const SOCKADDR_LEN: usize = 24;

/// A socket address, the same shape for both families: the family, a zero
/// byte, the port in network byte order, the IPv6 scope id (the interface a
/// link-local address is on; 0 for IPv4 and for no scope) and 16 address
/// bytes (an IPv4 address in the first four, zeros after it). There is no
/// flow information.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct SockAddr {
    /// [`FAMILY_V4`] or [`FAMILY_V6`].
    pub family: u8,
    /// Zero.
    pub pad: u8,
    /// The port, big-endian bytes.
    pub port: [u8; 2],
    /// The scope id, little-endian bytes; 0 for IPv4.
    pub scope_id: [u8; 4],
    /// The address.
    pub addr: [u8; 16],
}

const _: () = assert!(core::mem::size_of::<SockAddr>() == SOCKADDR_LEN);
const _: () = assert!(core::mem::align_of::<SockAddr>() == 1);

impl SockAddr {
    /// The IPv4 address `ip`, port `port`.
    pub const fn v4(ip: [u8; 4], port: u16) -> SockAddr {
        let mut addr = [0u8; 16];
        addr[0] = ip[0];
        addr[1] = ip[1];
        addr[2] = ip[2];
        addr[3] = ip[3];
        SockAddr { family: FAMILY_V4, pad: 0, port: port.to_be_bytes(), scope_id: [0; 4], addr }
    }

    /// The IPv6 address `ip`, port `port`, with no scope.
    pub const fn v6(ip: [u8; 16], port: u16) -> SockAddr {
        SockAddr::v6_scoped(ip, port, 0)
    }

    /// The IPv6 address `ip` on the interface `scope_id`, port `port`.
    pub const fn v6_scoped(ip: [u8; 16], port: u16, scope_id: u32) -> SockAddr {
        SockAddr { family: FAMILY_V6, pad: 0, port: port.to_be_bytes(), scope_id: scope_id.to_le_bytes(), addr: ip }
    }

    /// The port.
    pub const fn port(&self) -> u16 {
        u16::from_be_bytes(self.port)
    }

    /// The scope id (0: none).
    pub const fn scope(&self) -> u32 {
        u32::from_le_bytes(self.scope_id)
    }

    /// The IPv4 address, `None` for an IPv6 one.
    pub const fn ipv4(&self) -> Option<[u8; 4]> {
        if self.family == FAMILY_V4 {
            Some([self.addr[0], self.addr[1], self.addr[2], self.addr[3]])
        } else {
            None
        }
    }

    /// The bytes a call passes.
    pub const fn to_bytes(&self) -> [u8; SOCKADDR_LEN] {
        let mut b = [0u8; SOCKADDR_LEN];
        b[0] = self.family;
        b[1] = self.pad;
        b[2] = self.port[0];
        b[3] = self.port[1];
        let mut i = 0;
        while i < 4 {
            b[4 + i] = self.scope_id[i];
            i += 1;
        }
        let mut j = 0;
        while j < 16 {
            b[8 + j] = self.addr[j];
            j += 1;
        }
        b
    }

    /// Read the bytes a call passed: `Invalid` for an unknown family, a
    /// non-zero pad byte, or an IPv4 address with a scope or with bytes past
    /// its four.
    pub fn from_bytes(b: &[u8; SOCKADDR_LEN]) -> Result<SockAddr, Status> {
        let mut addr = [0u8; 16];
        addr.copy_from_slice(&b[8..]);
        let a = SockAddr { family: b[0], pad: b[1], port: [b[2], b[3]], scope_id: [b[4], b[5], b[6], b[7]], addr };
        let tail_clear = cfg!(feature = "sockaddr-v4-tail-canary") || a.addr[4..].iter().all(|&x| x == 0);
        let unscoped = cfg!(feature = "sockaddr-v4-scope-canary") || a.scope() == 0;
        match a.family {
            _ if a.pad != 0 => Err(Status::Invalid),
            FAMILY_V4 if tail_clear && unscoped => Ok(a),
            FAMILY_V6 => Ok(a),
            _ => Err(Status::Invalid),
        }
    }
}

/// The request an `OP_NET_CONNECT` ring entry names in the ring's data
/// buffer: the peer, and the absolute deadline of the handshake in
/// nanoseconds on the time counter (`u64::MAX`: the stack's own handshake
/// budget).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct ConnectReq {
    /// The peer.
    pub to: SockAddr,
    /// The deadline, little-endian bytes of the nanosecond instant.
    pub deadline_ns: [u8; 8],
}

/// Bytes of a [`ConnectReq`].
pub const CONNECT_REQ_LEN: usize = 32;
const _: () = assert!(core::mem::size_of::<ConnectReq>() == CONNECT_REQ_LEN);

impl ConnectReq {
    /// A connect to `to`, finished by `deadline_ns`.
    pub const fn new(to: SockAddr, deadline_ns: u64) -> ConnectReq {
        ConnectReq { to, deadline_ns: deadline_ns.to_le_bytes() }
    }

    /// The deadline.
    pub const fn deadline(&self) -> u64 {
        u64::from_le_bytes(self.deadline_ns)
    }

    /// The bytes an entry's window holds.
    pub const fn to_bytes(&self) -> [u8; CONNECT_REQ_LEN] {
        let mut b = [0u8; CONNECT_REQ_LEN];
        let a = self.to.to_bytes();
        let mut i = 0;
        while i < SOCKADDR_LEN {
            b[i] = a[i];
            i += 1;
        }
        let mut j = 0;
        while j < 8 {
            b[SOCKADDR_LEN + j] = self.deadline_ns[j];
            j += 1;
        }
        b
    }

    /// Read an entry's window: `Invalid` for a bad peer.
    pub fn from_bytes(b: &[u8; CONNECT_REQ_LEN]) -> Result<ConnectReq, Status> {
        let mut a = [0u8; SOCKADDR_LEN];
        a.copy_from_slice(&b[..SOCKADDR_LEN]);
        let to = SockAddr::from_bytes(&a)?;
        let mut d = [0u8; 8];
        d.copy_from_slice(&b[SOCKADDR_LEN..]);
        Ok(ConnectReq { to, deadline_ns: d })
    }
}
