// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use azos_sync::SpinLock;
use super::{ethernet, igmp, ip, ipv6, tcp, udp};
pub use azos_limits::MAX_SOCKETS;
use azos_common::envelope::{classify_v4, classify_v6, DestClass};

use azos_abi::net::{SocketKind, Transport};

pub const FAMILY_V4: u16 = azos_abi::net::FAMILY_V4 as u16;
/// A stream socket bound over IPv6: [`SockAddr`] holds its port only.
pub const FAMILY_V6: u16 = azos_abi::net::FAMILY_V6 as u16;
/// A packet socket's sender: `port` is the interface the frame came in on.
pub const FAMILY_LINK: u16 = 0x11;

/// EtherType meaning "every frame". Any other value is the one EtherType the socket receives and may send, in host order (`0x88F7`, not byte-swapped).
pub const ETH_P_ALL: u32 = 0x0003;

#[derive(Clone, Copy)]
pub struct SockAddr {
    pub family: u16,
    pub port:   u16,    // host byte order
    pub addr:   [u8; 4],
}

impl SockAddr {
    pub const fn new() -> Self {
        SockAddr { family: 0, port: 0, addr: [0; 4] }
    }

    pub const fn v4(addr: [u8; 4], port: u16) -> Self {
        SockAddr { family: FAMILY_V4, port, addr }
    }
}

/// Separate from [`SockAddr`]: that type's four address bytes and field layout are what the syscall layer builds by struct literal.
#[derive(Clone, Copy)]
pub struct SockAddr6 {
    pub port: u16,      // host byte order
    pub addr: [u8; 16],
}

/// A task's `azos_abi::net::SockAddr`, in the stack's two forms.
#[derive(Clone, Copy)]
pub enum WireAddr {
    V4(SockAddr),
    V6(SockAddr6),
}

impl WireAddr {
    /// The native address. `SockAddr::from_bytes` already checked it.
    pub fn from_native(a: &azos_abi::net::SockAddr) -> WireAddr {
        match a.ipv4() {
            Some(ip) => WireAddr::V4(SockAddr::v4(ip, a.port())),
            None => WireAddr::V6(SockAddr6 { port: a.port(), addr: a.addr }),
        }
    }

    pub const fn v6(&self) -> bool {
        matches!(self, WireAddr::V6(_))
    }
}

#[derive(Clone, Copy, PartialEq)]
enum SockKind {
    Free,
    Tcp,
    Udp,
    /// A packet socket: `Socket::slot` is its ring in [`PACKETS`].
    Packet,
}

/// Kernel-owned sockets. No live TID equals `u32::MAX` (`NEXT_TID` skips 0 and the value is only compared), so userspace cannot name one.
pub const SOCK_OWNER_KERNEL: u32 = u32::MAX;

/// Nobody owns the slot. `NEXT_TID` starts at 1 and skips 0, so 0 is never a live TID. [`socket_owner`] reports it as `None`.
const SOCK_OWNER_NONE: u32 = 0;

#[derive(Clone, Copy)]
struct Socket {
    kind:   SockKind,
    slot:   i32,   // tcp conn index or udp socket index
    /// TCP connection plus generation. Operations use this, never `slot`: a slot freed by RST and reissued is then out of this fd's reach.
    tcp:    Option<tcp::TcpHandle>,
    local:  SockAddr,
    remote: SockAddr,
    remote6: SockAddr6,
    /// Created over IPv6: listens, accepts and connects over IPv6 only. `local.port` holds the bound port.
    v6:     bool,
    /// Stamped at create or accept, not read from the scheduler: poll runs with `user_pt == 0`. Read it through [`socket_owner`].
    owner:  u32,
    /// Groups this socket joined, [`NO_GROUP`] in the unused entries. Each is one IGMP reference [`close_slot`] gives back; without the record a closed socket leaves the group joined.
    mcast:  [[u8; 4]; MAX_MCAST_PER_SOCKET],
    /// Last IPv4 destination the egress gate cleared, `0.0.0.0` for none. Connect and `sendto` ask once per destination, not on every packet.
    egress_to: [u8; 4],
    /// Envelope level when the gate cleared `egress_to`. A tighter level asks again.
    egress_level: u8,
    /// The "no egress gate" admission ([`EGRESS_GATE_UNSET`]) was recorded for this socket. Cleared when the slot is made again.
    egress_unset_noted: bool,
    /// Owner changed since `egress_level` was taken ([`socket_move_owner`]): that clearance was another envelope's, so the next packet asks the new owner's.
    egress_moved: bool,
    /// The connect that holds the socket, 0 for none. Set before the SYN leaves, so a close or a new connect in the meantime is seen when the connection is handed over.
    attempt: u32,
}

impl Socket {
    const fn new() -> Self {
        Socket {
            kind:   SockKind::Free,
            slot:   -1,
            tcp:    None,
            local:  SockAddr::new(),
            remote: SockAddr::new(),
            remote6: SockAddr6 { port: 0, addr: [0; 16] },
            v6:     false,
            owner:  SOCK_OWNER_NONE,
            mcast:  [NO_GROUP; MAX_MCAST_PER_SOCKET],
            egress_to: [0; 4],
            egress_level: 0,
            egress_unset_noted: false,
            egress_moved: false,
            attempt: 0,
        }
    }
}

/// Most multicast groups one socket may hold. The per-task bound is [`MAX_MCAST_GROUPS_PER_TASK`].
pub const MAX_MCAST_PER_SOCKET: usize = 4;

/// Most multicast groups one task may hold across its sockets. Half of `igmp::MAX_GROUPS`: one task cannot fill the machine table alone.
pub const MAX_MCAST_GROUPS_PER_TASK: usize = igmp::MAX_GROUPS / 2;

/// Unused membership entry. `0.0.0.0` is not multicast, so it never collides with a group.
const NO_GROUP: [u8; 4] = [0; 4];

struct SocketTable {
    sockets: [Socket; MAX_SOCKETS],
    /// Last connect attempt id handed out.
    attempts: u32,
}

impl SocketTable {
    const fn new() -> Self {
        SocketTable { sockets: [Socket::new(); MAX_SOCKETS], attempts: 0 }
    }

    /// A connect attempt id: positive as an `i32`, so [`socket_connect_start`] can return it.
    fn next_attempt(&mut self) -> u32 {
        self.attempts = if self.attempts >= i32::MAX as u32 { 1 } else { self.attempts + 1 };
        self.attempts
    }

    fn alloc(&mut self) -> Option<usize> {
        for i in 0..MAX_SOCKETS {
            if self.sockets[i].kind == SockKind::Free { return Some(i); }
        }
        None
    }
}

/// Most sockets one ring-3 task may hold. Half the table. Kernel-owned sockets are exempt, so the kernel does not compete with userspace for the rest.
pub const MAX_SOCKETS_PER_TASK: usize = MAX_SOCKETS / 2;

static SOCKS: SpinLock<SocketTable> = SpinLock::new(SocketTable::new());

/// Effect-gate hook this crate cannot depend on (`KIND_NET_EGRESS`). `false`: the owner's egress envelope stops at a nearer class and the call returns [`EGRESS_REFUSED`].
/// Asked once per connect, and once per `sendto` destination. Not for loopback, the node's own addresses, or a kernel-owned socket.
pub type EgressGate = fn(owner: u32, class: DestClass, dest: u32, port: u16) -> bool;

azos_common::ro_hook! {
    static EGRESS_GATE: EgressGate;
}

/// Install the egress gate (boot, once). Unset, every destination is admitted.
pub fn set_egress_gate(f: EgressGate) {
    EGRESS_GATE.set(f);
}

/// Level the gate holds `owner`'s next packet to: `Full` (0) up to `Contained`. A higher level reaches fewer classes, and a socket asks again once its level is tighter.
pub type EgressLevel = fn(owner: u32) -> u8;

azos_common::ro_hook! {
    static EGRESS_LEVEL: EgressLevel;
}

/// Install the level probe (boot, once). Unset, the level is always `Full`.
pub fn set_egress_level_probe(f: EgressLevel) {
    EGRESS_LEVEL.set(f);
}

#[cfg(not(target_os = "none"))]
pub fn clear_egress_level_probe_for_test() {
    EGRESS_LEVEL.clear_for_tests();
}

/// Sends the syscall layer lets through whatever the envelope says. The companion link carries the operator's clear and must survive a level that rises mid-stream.
pub type EgressExempt = fn(fd: i32) -> bool;

azos_common::ro_hook! {
    static EGRESS_EXEMPT: EgressExempt;
}

/// Install the exemption probe (boot, once). Unset, no send is exempt.
pub fn set_egress_exempt_probe(f: EgressExempt) {
    EGRESS_EXEMPT.set(f);
}

#[cfg(not(target_os = "none"))]
pub fn clear_egress_exempt_probe_for_test() {
    EGRESS_EXEMPT.clear_for_tests();
}

fn egress_level_of(owner: u32) -> u8 {
    EGRESS_LEVEL.get().map_or(0, |f| f(owner))
}

#[cfg(not(target_os = "none"))]
pub fn clear_egress_gate_for_test() {
    EGRESS_GATE.clear_for_tests();
}

/// `level` of the one `EnvelopeEgress` admission written when a Domain-owned socket sends with no gate installed: no level was consulted. The destination is not named. The subject is the owner.
pub const EGRESS_GATE_UNSET: u64 = u64::MAX;

/// Canary `egress-gate-unset-global-canary`: one flag for the whole boot.
static GATE_UNSET_NOTED_GLOBAL: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);


/// What `connect` and `sendto` return when the gate refuses: `Denied`.
pub const EGRESS_REFUSED: i32 = -(azos_abi::error::Status::Denied as i32);

/// Owner to ask about the next packet to `cache` (`None`: a socket asked only once). `None` when nothing is asked: no gate, a kernel owner, or this destination was already cleared.
fn egress_owner(fd: usize, cache: Option<[u8; 4]>) -> Option<u32> {
    // Gate canary (host suites only): no envelope check, every packet goes.
    if cfg!(feature = "envelope-egress-canary") {
        return None;
    }
    if !EGRESS_GATE.is_set() {
        // Said once that nothing was asked: with no gate a Domain's traffic leaves unexamined, and the record is what tells that from an examined allow. Decided under the table lock; the record is written with no lock held.
        let owner = {
            let mut t = SOCKS.lock();
            let s = &mut t.sockets[fd];
            let domain_owned = s.owner != SOCK_OWNER_KERNEL && s.owner != SOCK_OWNER_NONE;
            let first = if cfg!(feature = "egress-gate-unset-global-canary") {
                domain_owned && !GATE_UNSET_NOTED_GLOBAL.swap(true, core::sync::atomic::Ordering::Relaxed)
            } else {
                domain_owned && !s.egress_unset_noted
            };
            s.egress_unset_noted |= domain_owned;
            first.then_some(s.owner)
        };
        if let Some(owner) = owner {
            if !cfg!(feature = "egress-gate-unset-silent-canary") {
                azos_decision::record(
                    azos_decision::Rule::EnvelopeEgress,
                    azos_decision::Verdict::Admit,
                    owner,
                    [0, 0, EGRESS_GATE_UNSET],
                );
            }
        }
        return None;
    }
    let (owner, cleared_to, cleared_at) = {
        let t = SOCKS.lock();
        let s = &t.sockets[fd];
        (s.owner, s.egress_to, s.egress_level)
    };
    if owner == SOCK_OWNER_KERNEL || owner == SOCK_OWNER_NONE {
        return None;
    }
    if cache.is_some_and(|a| a == cleared_to)
        && (cfg!(feature = "egress-level-cache-canary") || egress_level_of(owner) <= cleared_at)
    {
        return None;
    }
    Some(owner)
}

/// May `fd` start talking to class `class` (`word` is the address the gate records)? The hook runs with no lock held, because it writes a decision record. On admission, `cache` is stored with the level asked.
fn egress_ask(fd: usize, owner: u32, class: DestClass, word: u32, port: u16, cache: Option<[u8; 4]>) -> bool {
    let Some(gate) = EGRESS_GATE.get() else { return true };
    let level = egress_level_of(owner);
    if !gate(owner, class, word, port) {
        return false;
    }
    let mut t = SOCKS.lock();
    if t.sockets[fd].owner == owner {
        if let Some(a) = cache { t.sockets[fd].egress_to = a; }
        t.sockets[fd].egress_level = level;
        t.sockets[fd].egress_moved = false;
    }
    true
}

/// The connected peer is still inside the owner's envelope. Asked again when the level is tighter than when the peer was cleared. The companion link is exempt ([`EgressExempt`]).
fn egress_still_admitted(fd: usize) -> bool {
    if !EGRESS_GATE.is_set() {
        return true;
    }
    if !cfg!(feature = "egress-exempt-canary") && EGRESS_EXEMPT.get().is_some_and(|f| f(fd as i32)) {
        return true;
    }
    let (peer, peer6, v6, owner, cleared_at, moved) = {
        let t = SOCKS.lock();
        let s = &t.sockets[fd];
        (s.remote, s.remote6, s.v6, s.owner, s.egress_level, s.egress_moved)
    };
    if !v6 {
        return peer.port == 0 || egress_admitted_v4(fd, &peer);
    }
    if peer6.port == 0 || owner == SOCK_OWNER_KERNEL || owner == SOCK_OWNER_NONE
        || cfg!(feature = "egress-level-cache-canary")
        || (!moved && egress_level_of(owner) <= cleared_at)
    {
        return true;
    }
    egress_admitted_v6(fd, &peer6)
}

/// May `fd` start talking to IPv4 `dst`? Loopback and the node's own addresses stay on the node and are not asked about.
fn egress_admitted_v4(fd: usize, dst: &SockAddr) -> bool {
    let Some(class) = classify_v4(dst.addr) else { return true };
    let Some(owner) = egress_owner(fd, Some(dst.addr)) else { return true };
    if ip::iface_owning(&dst.addr).is_some() {
        return true;
    }
    egress_ask(fd, owner, class, u32::from_be_bytes(dst.addr), dst.port, Some(dst.addr))
}

/// [`egress_admitted_v4`] for IPv6. The gate records the address's last four bytes, and the socket is asked once, at connect.
fn egress_admitted_v6(fd: usize, dst: &SockAddr6) -> bool {
    let Some(class) = classify_v6(dst.addr) else { return true };
    let Some(owner) = egress_owner(fd, None) else { return true };
    let a = &dst.addr;
    egress_ask(fd, owner, class, u32::from_be_bytes([a[12], a[13], a[14], a[15]]), dst.port, None)
}

/// [`egress_admitted_v4`] or [`egress_admitted_v6`] by the family of `to`.
fn egress_admitted(fd: usize, to: &WireAddr) -> bool {
    match to {
        WireAddr::V4(a) => egress_admitted_v4(fd, a),
        WireAddr::V6(a) => egress_admitted_v6(fd, a),
    }
}

/// A new socket owned by the kernel: fd index, or -1. Carries [`SOCK_OWNER_KERNEL`], so the syscall gate cannot reach it. Userspace uses [`socket_create_owned`].
pub fn socket_create(kind: SocketKind) -> i32 {
    socket_create_owned(kind, SOCK_OWNER_KERNEL)
}

/// A new socket stamped with `owner` (a TID the caller supplies, so this crate stays scheduler-agnostic): fd index, or -1. A shared port is refused. A raw socket is [`socket_create_packet`].
pub fn socket_create_owned(kind: SocketKind, owner: u32) -> i32 {
    if kind.reuse_port() {
        return -1;
    }
    let v6 = kind.v6();
    let kind = match kind.transport() {
        Transport::Tcp => SockKind::Tcp,
        Transport::Udp => SockKind::Udp,
        _ => return -1,
    };
    let mut t = SOCKS.lock();

    // Counted under the same lock that allocates. Checking, then locking, would let two of a task's threads both pass and both allocate.
    if owner != SOCK_OWNER_KERNEL && owner != SOCK_OWNER_NONE {
        let held = t.sockets.iter()
            .filter(|s| s.kind != SockKind::Free && s.owner == owner)
            .count();
        if held >= MAX_SOCKETS_PER_TASK { return -1; }
    }

    let idx = t.alloc().ok_or(-1i32).unwrap_or_else(|_| usize::MAX);
    if idx == usize::MAX { return -1; }
    // Every field is written. A recycled slot that kept the previous owner's TID would invert the check: the new task could not use it, and the previous owner still could.
    t.sockets[idx].kind   = kind;
    t.sockets[idx].slot   = -1;
    t.sockets[idx].tcp    = None;
    t.sockets[idx].local  = SockAddr::new();
    t.sockets[idx].remote = SockAddr::new();
    t.sockets[idx].remote6 = SockAddr6 { port: 0, addr: [0; 16] };
    t.sockets[idx].v6     = v6;
    t.sockets[idx].owner  = owner;
    t.sockets[idx].mcast  = [NO_GROUP; MAX_MCAST_PER_SOCKET];
    t.sockets[idx].egress_to = [0; 4];
    t.sockets[idx].egress_level = 0;
    t.sockets[idx].egress_unset_noted = false;
    t.sockets[idx].egress_moved = false;
    t.sockets[idx].attempt = 0;
    idx as i32
}

/// TID that owns `fd`, or `None` if it is out of range, free, or unowned. The syscall layer's ownership gate reads this.
pub fn socket_owner(fd: i32) -> Option<u32> {
    if fd < 0 || fd as usize >= MAX_SOCKETS { return None; }
    // Masked after the check (Spectre v1, `azos_limits::nospec`).
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, MAX_SOCKETS) as i32;
    let t = SOCKS.lock();
    let s = &t.sockets[fd as usize];
    if s.kind == SockKind::Free || s.owner == SOCK_OWNER_NONE {
        return None;
    }
    Some(s.owner)
}

/// What [`socket_move_owner`] did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OwnerMove {
    /// The socket is `to`'s now.
    Moved,
    /// The socket is not `from`'s (or not a socket): nothing changed.
    NotOwned,
    /// `to` holds its share of sockets or groups already: nothing changed.
    OverQuota,
}

/// Hand `fd` from `from` to `to`. A `Cap<Socket>` is a bare index, so only the current owner's socket moves. The receiver's quotas hold. The old egress clearance does not travel.
pub fn socket_move_owner(fd: i32, from: u32, to: u32) -> OwnerMove {
    move_owner(fd, from, to, true)
}

/// Give `fd` back from `holder` to `owner`, undoing [`socket_move_owner`]. No quota: the socket was `owner`'s.
pub fn socket_give_back(fd: i32, holder: u32, owner: u32) -> bool {
    move_owner(fd, holder, owner, false) == OwnerMove::Moved
}

fn move_owner(fd: i32, from: u32, to: u32, quota: bool) -> OwnerMove {
    let sentinel = |o: u32| o == SOCK_OWNER_KERNEL || o == SOCK_OWNER_NONE;
    if fd < 0 || fd as usize >= MAX_SOCKETS || sentinel(from) || sentinel(to) || from == to {
        return OwnerMove::NotOwned;
    }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, MAX_SOCKETS);
    let mut t = SOCKS.lock();
    let s = &t.sockets[fd];
    if s.kind == SockKind::Free || (s.owner != from && !cfg!(feature = "socket-move-any-owner-canary")) {
        return OwnerMove::NotOwned;
    }
    let joins = |s: &Socket| s.mcast.iter().filter(|g| **g != NO_GROUP).count();
    let groups = joins(s);
    let (socks, joined) = t.sockets.iter()
        .filter(|s| s.kind != SockKind::Free && s.owner == to)
        .fold((0, 0), |(n, g), s| (n + 1, g + joins(s)));
    if quota
        && (socks >= MAX_SOCKETS_PER_TASK || joined + groups > MAX_MCAST_GROUPS_PER_TASK)
        && !cfg!(feature = "socket-move-over-quota-canary")
    {
        return OwnerMove::OverQuota;
    }
    let s = &mut t.sockets[fd];
    s.owner = to;
    if !cfg!(feature = "socket-move-keeps-egress-canary") {
        s.egress_to = [0; 4];
        s.egress_unset_noted = false;
        s.egress_moved = true;
    }
    OwnerMove::Moved
}

/// IPv4 peer of a connected stream socket. `None` for any other, or one not connected yet.
pub fn socket_peer_v4(fd: i32) -> Option<([u8; 4], u16)> {
    if fd < 0 || fd as usize >= MAX_SOCKETS { return None; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, MAX_SOCKETS) as i32;
    let t = SOCKS.lock();
    let s = &t.sockets[fd as usize];
    (s.kind == SockKind::Tcp && !s.v6 && s.tcp.is_some()).then_some((s.remote.addr, s.remote.port))
}

pub fn socket_tcp_conn(fd: i32) -> Option<tcp::TcpHandle> {
    if fd < 0 || fd as usize >= MAX_SOCKETS { return None; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, MAX_SOCKETS) as i32;
    let t = SOCKS.lock();
    let s = &t.sockets[fd as usize];
    if s.kind == SockKind::Tcp { s.tcp } else { None }
}

/// Socket of `kind` for `owner`, bound to `bind` when it names an address. -1 if none could be made. The bind's own answer if the address could not be taken (the socket is closed again).
pub fn socket_open(kind: SocketKind, bind: Option<&WireAddr>, owner: u32) -> i32 {
    let fd = socket_create_owned(kind, owner);
    if fd < 0 {
        return fd;
    }
    if let Some(a) = bind {
        let r = if cfg!(feature = "bind-at-create-skipped-canary") { 0 } else { socket_bind_wire(fd, a) };
        if r < 0 {
            socket_close(fd);
            return r;
        }
    }
    fd
}

pub fn socket_bind(fd: i32, addr: &SockAddr) -> i32 {
    if fd < 0 || fd as usize >= MAX_SOCKETS { return -1; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, MAX_SOCKETS) as i32;
    let fd = fd as usize;
    let kind = { SOCKS.lock().sockets[fd].kind };
    match kind {
        SockKind::Udp => {
            if SOCKS.lock().sockets[fd].v6 { return -1; }
            let slot = udp::bind(addr.port);
            if slot < 0 { return -1; }
            let mut t = SOCKS.lock();
            t.sockets[fd].slot  = slot;
            t.sockets[fd].local = *addr;
            0
        }
        SockKind::Tcp => {
            // TCP bind stores the local port. `socket_listen_bound` is what calls `tcp::listen`.
            SOCKS.lock().sockets[fd].local = *addr;
            0
        }
        // `addr.port` is the interface: the 16-byte `sockaddr_in` has no room for a `sockaddr_ll`. 0 is every interface, which is also what an unbound packet socket receives.
        SockKind::Packet => {
            let slot = SOCKS.lock().sockets[fd].slot;
            packet_bind(slot, addr.port)
        }
        SockKind::Free => -1,
    }
}

/// Bind an IPv6 socket to a local port. `addr.addr` must be `::` or one of ours. The listener takes the whole family either way: the address does not narrow it.
pub fn socket_bind6(fd: i32, addr: &SockAddr6) -> i32 {
    if fd < 0 || fd as usize >= MAX_SOCKETS { return -1; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, MAX_SOCKETS) as i32;
    if addr.addr != [0u8; 16] && !ipv6::is_our_addr(&addr.addr) { return -1; }
    let (kind, v6) = { let t = SOCKS.lock(); (t.sockets[fd as usize].kind, t.sockets[fd as usize].v6) };
    if !v6 { return -1; }
    match kind {
        SockKind::Tcp => {
            SOCKS.lock().sockets[fd as usize].local =
                SockAddr { family: FAMILY_V6, port: addr.port, addr: [0; 4] };
            0
        }
        SockKind::Udp => {
            let slot = udp::bind6(addr.port);
            if slot < 0 { return -1; }
            let mut t = SOCKS.lock();
            t.sockets[fd as usize].slot  = slot;
            t.sockets[fd as usize].local = SockAddr { family: FAMILY_V6, port: addr.port, addr: [0; 4] };
            0
        }
        _ => -1,
    }
}

/// `NODE_BIND` for either family. An IPv4 address does not bind a socket made over IPv6.
pub fn socket_bind_wire(fd: i32, addr: &WireAddr) -> i32 {
    match addr {
        WireAddr::V4(_) if socket_is_v6(fd) => -1,
        WireAddr::V4(a) => socket_bind(fd, a),
        WireAddr::V6(a) => socket_bind6(fd, a),
    }
}

pub fn socket_listen_bound(fd: i32) -> i32 {
    if fd < 0 || fd as usize >= MAX_SOCKETS { return -1; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, MAX_SOCKETS) as i32;
    let fd_idx = fd as usize;
    let (kind, port, v6) = {
        let t = SOCKS.lock();
        (t.sockets[fd_idx].kind, t.sockets[fd_idx].local.port, t.sockets[fd_idx].v6)
    };
    if kind != SockKind::Tcp && !(cfg!(feature = "udp-listens-canary") && kind == SockKind::Udp) { return -1; }
    if port == 0 { return -1; }
    let Some(h) = (if v6 { tcp::TcpHandle::listen6(port) } else { tcp::TcpHandle::listen(port) })
    else { return -1 };
    let mut t = SOCKS.lock();
    t.sockets[fd_idx].slot = h.slot() as i32;
    t.sockets[fd_idx].tcp  = Some(h);
    0
}

/// Accept one connection. A new fd, or -1 if none is ready.
pub fn socket_accept(fd: i32) -> i32 {
    socket_accept_owned(fd, SOCK_OWNER_KERNEL)
}

/// Accept and stamp the new socket with `owner`, the accepting task, not the recycled slot and not whoever later polls. This stamps only. The caller checks permission to accept.
pub fn socket_accept_owned(fd: i32, owner: u32) -> i32 {
    if fd < 0 || fd as usize >= MAX_SOCKETS { return -1; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, MAX_SOCKETS) as i32;
    let (port, v6) = {
        let t = SOCKS.lock();
        let s = &t.sockets[fd as usize];
        if s.kind != SockKind::Tcp { return -1; }
        (s.local.port, s.v6)
    };
    let Some(h) = (if v6 { tcp::TcpHandle::accept6(port) } else { tcp::TcpHandle::accept(port) })
    else { return -1 };
    let peer = h.peer();
    let mut t = SOCKS.lock();
    match t.alloc() {
        Some(i) => {
            t.sockets[i].kind       = SockKind::Tcp;
            t.sockets[i].slot       = h.slot() as i32;
            t.sockets[i].tcp        = Some(h);
            t.sockets[i].local      = SockAddr::new();
            t.sockets[i].local.port = port;
            t.sockets[i].remote     = SockAddr::new();
            t.sockets[i].v6         = v6;
            t.sockets[i].owner      = owner;
            t.sockets[i].mcast      = [NO_GROUP; MAX_MCAST_PER_SOCKET];
            t.sockets[i].egress_to  = [0; 4];
            t.sockets[i].egress_level = 0;
            t.sockets[i].egress_unset_noted = false;
            t.sockets[i].egress_moved = false;
            t.sockets[i].attempt    = 0;
            match peer {
                Some((tcp::IpAddr::V4(a), p)) => t.sockets[i].remote = SockAddr { family: 2, port: p, addr: a },
                Some((tcp::IpAddr::V6(a), p)) => t.sockets[i].remote6 = SockAddr6 { port: p, addr: a },
                None => {}
            }
            drop(t);
            // A connection a peer opened is held to the owner's envelope as a dial of its own is: the peer's class is asked once.
            let admitted = match peer {
                Some((tcp::IpAddr::V4(a), p)) => egress_admitted_v4(i, &SockAddr { family: 2, port: p, addr: a }),
                Some((tcp::IpAddr::V6(a), p)) => egress_admitted_v6(i, &SockAddr6 { port: p, addr: a }),
                None => true,
            };
            if !admitted && !cfg!(feature = "accept-ungated-canary") {
                close_slot(i);
                return EGRESS_REFUSED;
            }
            i as i32
        }
        None => -1,
    }
}

/// Non-blocking: queue the SYN and return in `SynSent`. Waiting here would busy-spin a hart through the handshake. Userspace uses [`socket_connect_with_yield`].
pub fn socket_connect(fd: i32, addr: &SockAddr, src_port: u16) -> i32 {
    if fd < 0 || fd as usize >= MAX_SOCKETS { return -1; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, MAX_SOCKETS) as i32;
    let fd = fd as usize;
    let kind = { SOCKS.lock().sockets[fd].kind };

    // UDP connect names the peer so `send` works. This ABI's `sendto` carries no address, so connect is the only way to name one.
    if kind == SockKind::Udp {
        return udp_connect(fd, &WireAddr::V4(*addr));
    }

    match tcp_connect_open(fd, &WireAddr::V4(*addr), || tcp::TcpHandle::connect(addr.addr, addr.port, src_port)) {
        Ok(_) => 0,
        Err(e) => e,
    }
}

/// Claim `fd` for one connect: the attempt id, or `None` when it is not a stream socket of that family, or a connection or another connect holds it. A connection that ended (a handshake nobody looked at, a peer's reset) is replaced.
fn connect_claim(fd: usize, v6: bool) -> Option<u32> {
    let (kind, is_v6, attempt, held) = {
        let t = SOCKS.lock();
        let s = &t.sockets[fd];
        (s.kind, s.v6, s.attempt, s.tcp)
    };
    if kind != SockKind::Tcp || is_v6 != v6 { return None; }
    // The state is read with `SOCKS` released: the TCP lock is never taken under it.
    match held {
        Some(h) if h.state() != tcp::TcpState::Closed => return None,
        None if attempt != 0 => return None,
        _ => {}
    }
    let mut t = SOCKS.lock();
    let s = &t.sockets[fd];
    if s.kind != SockKind::Tcp || s.attempt != attempt || s.tcp != held { return None; }
    let id = t.next_attempt();
    let s = &mut t.sockets[fd];
    s.attempt = id;
    s.tcp     = None;
    s.slot    = -1;
    Some(id)
}

/// Attempt `id` ends without a connection: `fd` may connect again.
fn connect_unclaim(fd: usize, id: u32) {
    let mut t = SOCKS.lock();
    if t.sockets[fd].attempt == id { t.sockets[fd].attempt = 0; }
}

/// Hand `h` to `fd` if attempt `id` still holds it. False when the socket was closed or claimed again while the SYN left.
fn connect_install(fd: usize, id: u32, h: tcp::TcpHandle, to: &WireAddr) -> bool {
    let mut t = SOCKS.lock();
    let s = &mut t.sockets[fd];
    if s.attempt != id { return false; }
    s.slot = h.slot() as i32;
    s.tcp  = Some(h);
    match to {
        WireAddr::V4(a) => s.remote = *a,
        WireAddr::V6(a) => s.remote6 = *a,
    }
    true
}

/// Claim `fd`, ask the egress gate, open the connection with `open` and hand it to `fd`. The claim is taken before the SYN leaves: a loopback or another hart can end the handshake, or close and reuse the socket, before `open` returns.
fn tcp_connect_open(fd: usize, to: &WireAddr, open: impl FnOnce() -> Option<tcp::TcpHandle>) -> Result<(u32, tcp::TcpHandle), i32> {
    let Some(id) = connect_claim(fd, to.v6()) else { return Err(-1) };
    if !egress_admitted(fd, to) {
        connect_unclaim(fd, id);
        return Err(EGRESS_REFUSED);
    }
    let Some(h) = open() else {
        connect_unclaim(fd, id);
        return Err(-1);
    };
    if !connect_install(fd, id, h, to) {
        // Nobody can reach this connection any more.
        h.abort();
        return Err(-1);
    }
    Ok((id, h))
}

/// Claim `fd` for one datagram connect: the attempt id, or `None` when it is not a datagram socket of that family or another connect holds it.
fn udp_claim(fd: usize, v6: bool) -> Option<u32> {
    let mut t = SOCKS.lock();
    let s = &t.sockets[fd];
    if s.kind != SockKind::Udp || s.v6 != v6 || s.attempt != 0 { return None; }
    let id = t.next_attempt();
    t.sockets[fd].attempt = id;
    Some(id)
}

/// A free port from the ephemeral draw, bound for `v6`: its datagram slot and the port. A port some socket bound by number holds is skipped.
fn udp_bind_ephemeral(v6: bool) -> Option<(i32, u16)> {
    (0..UDP_EPHEMERAL_TRIES).find_map(|_| {
        let port = ephemeral_port();
        let slot = if v6 { udp::bind6(port) } else { udp::bind(port) };
        (slot >= 0).then_some((slot, port))
    })
}

/// `connect` on a datagram socket: fix its peer, binding an ephemeral port first when it has none (demanding a prior `bind` would force userspace to invent one). The claim holds `fd` while the port is drawn with `SOCKS` released: a socket closed and made again in between gets neither the port nor the peer.
fn udp_connect(fd: usize, to: &WireAddr) -> i32 {
    let Some(id) = udp_claim(fd, to.v6()) else { return -1 };
    if !egress_admitted(fd, to) {
        connect_unclaim(fd, id);
        return EGRESS_REFUSED;
    }
    let fresh = if SOCKS.lock().sockets[fd].slot < 0 {
        let Some(b) = udp_bind_ephemeral(to.v6()) else {
            connect_unclaim(fd, id);
            return -1;
        };
        Some(b)
    } else {
        None
    };
    let mut t = SOCKS.lock();
    let s = &mut t.sockets[fd];
    let lost = s.attempt != id;
    let spare = fresh.filter(|_| lost || s.slot >= 0).map(|(slot, _)| slot as usize);
    if lost {
        drop(t);
        if let Some(slot) = spare { udp::unbind(slot); }
        return -1;
    }
    s.attempt = 0;
    if let (Some((slot, port)), None) = (fresh, spare) {
        s.slot  = slot;
        s.local = if to.v6() { SockAddr { family: FAMILY_V6, port, addr: [0; 4] } } else { SockAddr::v4([0; 4], port) };
    }
    match to {
        WireAddr::V4(a) => {
            s.remote = *a;
            udp::connect_peer(s.slot as usize, a.addr, a.port);
        }
        WireAddr::V6(a) => {
            s.remote6 = *a;
            udp::connect_peer6(s.slot as usize, a.addr, a.port);
        }
    }
    drop(t);
    if let Some(slot) = spare { udp::unbind(slot); }
    0
}

/// Draws of [`ephemeral_port`] before `connect` gives up.
const UDP_EPHEMERAL_TRIES: u32 = 16;

/// Ephemeral port for an unbound UDP `connect`: the TCP ephemeral range, monotonic, so a port is not reused until the range wraps and a late reply misses the new socket.
fn ephemeral_port() -> u16 {
    use core::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let span = tcp::EPHEMERAL_MAX as u32 - tcp::EPHEMERAL_MIN as u32 + 1;
    tcp::EPHEMERAL_MIN + (NEXT.fetch_add(1, Ordering::Relaxed) % span) as u16
}

/// How long a blocking connect waits, in µs of `azos_time::now()`, before -1. A yield count is not a duration.
pub const CONNECT_HANDSHAKE_BUDGET_US: u64 = 10_000_000;

/// Cap on `yield_fn` calls. Not the budget (the deadline is). It only keeps a counter that stops advancing from turning the wait into a hang.
pub const CONNECT_HANDSHAKE_SPIN_CAP: u32 = 5_000_000;

/// Connect and wait until established, calling `yield_fn` between looks, for at most [`CONNECT_HANDSHAKE_BUDGET_US`]. `send` requires `Established`. `yield_fn` keeps this crate scheduler-agnostic.
pub fn socket_connect_with_yield<F: FnMut()>(
    fd: i32,
    addr: &SockAddr,
    src_port: u16,
    deadline: u64,
    mut yield_fn: F,
) -> i32 {
    if fd < 0 || fd as usize >= MAX_SOCKETS { return -1; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, MAX_SOCKETS) as i32;
    let fd = fd as usize;
    let kind = { SOCKS.lock().sockets[fd].kind };

    // UDP has no handshake to wait for, so there is nothing to yield for.
    if kind == SockKind::Udp {
        return socket_connect(fd as i32, addr, src_port);
    }

    let open = || tcp::TcpHandle::connect_with_yield(addr.addr, addr.port, src_port, &mut yield_fn);
    match tcp_connect_open(fd, &WireAddr::V4(*addr), open) {
        Ok((id, h)) => await_handshake(fd, id, h, deadline, &mut yield_fn),
        Err(e) => e,
    }
}

/// Dial an IPv6 stream socket and wait. No ARP step: IPv6 frames leave without a neighbour lookup (`ethernet::send_ipv6`).
pub fn socket_connect6_with_yield<F: FnMut()>(
    fd: i32,
    addr: &SockAddr6,
    src_port: u16,
    deadline: u64,
    mut yield_fn: F,
) -> i32 {
    if fd < 0 || fd as usize >= MAX_SOCKETS { return -1; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, MAX_SOCKETS);
    {
        let t = SOCKS.lock();
        let s = &t.sockets[fd];
        if !s.v6 { return -1; }
        if s.kind == SockKind::Udp {
            drop(t);
            return udp_connect(fd, &WireAddr::V6(*addr));
        }
    }
    match tcp_connect_open(fd, &WireAddr::V6(*addr), || tcp::TcpHandle::connect(addr.addr, addr.port, src_port)) {
        Ok((id, h)) => await_handshake(fd, id, h, deadline, &mut yield_fn),
        Err(e) => e,
    }
}

/// `NODE_CONNECT` for either family.
pub fn socket_connect_wire_with_yield<F: FnMut()>(fd: i32, addr: &WireAddr, src_port: u16, deadline: u64, yield_fn: F) -> i32 {
    match addr {
        WireAddr::V4(a) => socket_connect_with_yield(fd, a, src_port, deadline, yield_fn),
        WireAddr::V6(a) => socket_connect6_with_yield(fd, a, src_port, deadline, yield_fn),
    }
}

/// Handshake not finished by the deadline: `TimedOut`.
pub const CONNECT_TIMED_OUT: i32 = -(azos_abi::error::Status::TimedOut as i32);

/// Deadline in counter ticks. [`NO_DEADLINE`] means [`CONNECT_HANDSHAKE_BUDGET_US`] from `start`.
fn handshake_end(start: u64, deadline: u64) -> u64 {
    if deadline != NO_DEADLINE && !cfg!(feature = "connect-deadline-ignored-canary") {
        return deadline;
    }
    let budget_ticks = CONNECT_HANDSHAKE_BUDGET_US
        .saturating_mul(azos_time::TIMER_FREQ) / 1_000_000;
    start.saturating_add(budget_ticks)
}

/// Deadline word meaning the stack's own handshake budget.
pub const NO_DEADLINE: u64 = u64::MAX;

/// Wait out the handshake of attempt `id`: 0 established, -1 refused or reset, [`CONNECT_TIMED_OUT`] at the deadline. Either failure gives the connection up, so an unreachable peer does not look connected.
fn await_handshake<F: FnMut()>(fd: usize, id: u32, h: tcp::TcpHandle, deadline: u64, yield_fn: &mut F) -> i32 {
    let start = azos_time::now();
    let end = handshake_end(start, deadline);
    let mut yields: u32 = 0;
    // The SYN-ACK, or the RST, wakes this task (`crate::wait`).
    let armed = crate::wait::TCP_WAITERS.arm();
    loop {
        match connect_progress(h) {
            0 => break,
            CONNECT_PENDING => {}
            _ => { forget_connect(fd, id, h); return -1; }
        }
        let timed_out = azos_time::now() >= end;
        if timed_out || yields >= CONNECT_HANDSHAKE_SPIN_CAP {
            // Nobody holds the connection after this: give its slot back now, instead of leaving it to the SYN retry timer.
            forget_connect(fd, id, h);
            return if timed_out { CONNECT_TIMED_OUT } else { -1 };
        }
        armed.wait(end, &mut *yield_fn);
        yields += 1;
    }
    0
}

/// [`socket_connect_poll`]: the handshake was started and has not finished.
pub const CONNECT_PENDING: i32 = 1;

/// Start a connect and do not wait. Returns 0 on success, a negative result on failure, or while the handshake is in progress the attempt id (positive): [`socket_connect_poll`] and [`socket_connect_abort`] act on that attempt only. A loopback reply can establish or reset TCP before the SYN send returns.
pub fn socket_connect_start(fd: i32, addr: &WireAddr) -> i32 {
    if fd < 0 || fd as usize >= MAX_SOCKETS { return -1; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, MAX_SOCKETS);
    let kind = { SOCKS.lock().sockets[fd].kind };
    match (kind, addr) {
        (SockKind::Udp, WireAddr::V4(a)) => socket_connect(fd as i32, a, 0),
        (SockKind::Tcp, _) => {
            let open = || match addr {
                WireAddr::V4(a) => tcp::TcpHandle::connect(a.addr, a.port, 0),
                WireAddr::V6(a) => tcp::TcpHandle::connect(a.addr, a.port, 0),
            };
            match tcp_connect_open(fd, addr, open) {
                Ok((id, h)) => match finish_connect(fd, id, h) {
                    CONNECT_PENDING => id as i32,
                    r => r,
                },
                Err(e) => e,
            }
        }
        _ => -1,
    }
}

/// 0 established, [`CONNECT_PENDING`] while the handshake runs, -1 if it failed, or `attempt` is not the socket's connect any more. On failure the connection is given up and the socket may connect again.
pub fn socket_connect_poll(fd: i32, attempt: u32) -> i32 {
    if fd < 0 || fd as usize >= MAX_SOCKETS { return -1; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, MAX_SOCKETS);
    match attempt_conn(fd, attempt) {
        None => -1,
        Some(None) => CONNECT_PENDING,
        Some(Some(h)) => finish_connect(fd, attempt, h),
    }
}

/// `Some` while `attempt` holds `fd`: its connection, `None` before the SYN send returned.
fn attempt_conn(fd: usize, attempt: u32) -> Option<Option<tcp::TcpHandle>> {
    let t = SOCKS.lock();
    let s = &t.sockets[fd];
    (attempt != 0 && s.kind == SockKind::Tcp && s.attempt == attempt).then_some(s.tcp)
}

fn connect_progress(h: tcp::TcpHandle) -> i32 {
    match h.state() {
        tcp::TcpState::Established | tcp::TcpState::CloseWait => 0,
        tcp::TcpState::SynSent | tcp::TcpState::SynRcvd => CONNECT_PENDING,
        _ => -1,
    }
}

fn finish_connect(fd: usize, id: u32, h: tcp::TcpHandle) -> i32 {
    let result = connect_progress(h);
    if result < 0 { forget_connect(fd, id, h); }
    result
}

/// Drop `h` from `fd` only if attempt `id` still holds it there, and give its slot back.
fn forget_connect(fd: usize, id: u32, h: tcp::TcpHandle) {
    {
        let mut t = SOCKS.lock();
        let s = &mut t.sockets[fd];
        if s.attempt == id && s.tcp == Some(h) {
            s.tcp = None;
            s.slot = -1;
            s.attempt = 0;
        }
    }
    h.close();
}

/// Give up `attempt` if it is still `fd`'s connect and in its handshake. The slot goes back and the socket may connect again. An established connection, or a later attempt, is left as it is.
pub fn socket_connect_abort(fd: i32, attempt: u32) {
    if fd < 0 || fd as usize >= MAX_SOCKETS { return; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, MAX_SOCKETS);
    if let Some(Some(h)) = attempt_conn(fd, attempt) {
        if matches!(h.state(), tcp::TcpState::SynSent | tcp::TcpState::SynRcvd) {
            forget_connect(fd, attempt, h);
        }
    }
}

pub fn socket_listen(fd: i32, port: u16) -> i32 {
    if fd < 0 || fd as usize >= MAX_SOCKETS { return -1; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, MAX_SOCKETS) as i32;
    let fd = fd as usize;
    let kind = { SOCKS.lock().sockets[fd].kind };
    if kind != SockKind::Tcp { return -1; }
    let v6 = SOCKS.lock().sockets[fd].v6;
    let Some(h) = (if v6 { tcp::TcpHandle::listen6(port) } else { tcp::TcpHandle::listen(port) })
    else { return -1 };
    let mut t = SOCKS.lock();
    t.sockets[fd].slot = h.slot() as i32;
    t.sockets[fd].tcp  = Some(h);
    0
}

/// [`socket_send`], but the TCP layer may yield while it resolves the peer's MAC. The closure keeps this crate scheduler-agnostic. UDP goes straight through: a datagram may be lost.
pub fn socket_send_with_yield<F: FnMut()>(fd: i32, data: &[u8], yield_fn: F) -> i32 {
    if fd < 0 || fd as usize >= MAX_SOCKETS { return -1; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, MAX_SOCKETS) as i32;
    let (kind, slot, h) = {
        let t = SOCKS.lock();
        let s = &t.sockets[fd as usize];
        (s.kind, s.slot, s.tcp)
    };
    if slot < 0 { return -1; }
    if kind == SockKind::Tcp && !egress_still_admitted(fd as usize) {
        return EGRESS_REFUSED;
    }
    match kind {
        SockKind::Tcp => h.map_or(-1, |h| h.send_data_with_yield(data, yield_fn)),
        _ => socket_send(fd, data),
    }
}

pub fn socket_send(fd: i32, data: &[u8]) -> i32 {
    if fd < 0 || fd as usize >= MAX_SOCKETS { return -1; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, MAX_SOCKETS) as i32;
    let (kind, slot, h) = {
        let t = SOCKS.lock();
        let s = &t.sockets[fd as usize];
        (s.kind, s.slot, s.tcp)
    };
    if slot < 0 { return -1; }
    if matches!(kind, SockKind::Tcp | SockKind::Udp) && !egress_still_admitted(fd as usize) {
        return EGRESS_REFUSED;
    }
    match kind {
        SockKind::Tcp => h.map_or(-1, |h| h.send_data(data)),
        // Destination is the peer `connect` fixed: this ABI's `sendto` carries none.
        SockKind::Udp if SOCKS.lock().sockets[fd as usize].v6 => {
            let (peer, local) = {
                let t = SOCKS.lock();
                (t.sockets[fd as usize].remote6, t.sockets[fd as usize].local.port)
            };
            if peer.port == 0 { return -1; }
            if ipv6::udpv6_send(&peer.addr, local, peer.port, data) { data.len() as i32 } else { -1 }
        }
        SockKind::Udp => {
            let remote = { SOCKS.lock().sockets[fd as usize].remote };
            if remote.port == 0 || remote.addr == [0, 0, 0, 0] {
                // No prior `connect`: nowhere to send. Refuse rather than emit to 0.0.0.0:0.
                return -1;
            }
            // `udp::sendto` returns 0 on success; `send` returns bytes sent.
            match udp::sendto(slot, &remote.addr, remote.port, data) {
                r if r < 0 => r,
                _ => data.len() as i32,
            }
        }
        SockKind::Packet => packet_send(slot, data),
        _ => -1,
    }
}

/// Send to an explicit address (unconnected UDP). TCP ignores it: the connection fixes the peer, as POSIX does.
pub fn socket_sendto(fd: i32, data: &[u8], dst: &SockAddr) -> i32 {
    if fd < 0 || fd as usize >= MAX_SOCKETS { return -1; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, MAX_SOCKETS) as i32;
    let (kind, slot, h) = {
        let t = SOCKS.lock();
        let s = &t.sockets[fd as usize];
        (s.kind, s.slot, s.tcp)
    };
    if slot < 0 { return -1; }
    match kind {
        SockKind::Tcp => h.map_or(-1, |h| h.send_data(data)),
        SockKind::Udp => {
            if SOCKS.lock().sockets[fd as usize].v6 { return -1; }
            if dst.port == 0 || dst.addr == [0, 0, 0, 0] { return -1; }
            if !egress_admitted_v4(fd as usize, dst) { return EGRESS_REFUSED; }
            match udp::sendto(slot, &dst.addr, dst.port, data) {
                r if r < 0 => r,
                // Bytes sent, not 0: same contract as `socket_send`.
                _ => data.len() as i32,
            }
        }
        // The frame names its own link and peer; there is no other address.
        SockKind::Packet => packet_send(slot, data),
        _ => -1,
    }
}

pub fn socket_is_v6(fd: i32) -> bool {
    if fd < 0 || fd as usize >= MAX_SOCKETS { return false; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, MAX_SOCKETS);
    let t = SOCKS.lock();
    t.sockets[fd].kind != SockKind::Free && t.sockets[fd].v6
}

/// A datagram socket: the kind whose message may be empty.
pub fn socket_is_datagram(fd: i32) -> bool {
    if fd < 0 || fd as usize >= MAX_SOCKETS { return false; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, MAX_SOCKETS);
    matches!(SOCKS.lock().sockets[fd].kind, SockKind::Udp)
}

pub fn socket_recvfrom6(fd: i32, buf: &mut [u8], src: &mut SockAddr6) -> i32 {
    if fd < 0 || fd as usize >= MAX_SOCKETS { return -1; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, MAX_SOCKETS);
    let (kind, slot) = { let t = SOCKS.lock(); (t.sockets[fd].kind, t.sockets[fd].slot) };
    if slot < 0 || kind != SockKind::Udp { return -1; }
    udp::recvfrom6(slot, buf, &mut src.addr, &mut src.port)
}

pub fn socket_recvfrom(fd: i32, buf: &mut [u8], src: &mut SockAddr) -> i32 {
    if fd < 0 || fd as usize >= MAX_SOCKETS { return -1; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, MAX_SOCKETS) as i32;
    let (kind, slot, _) = {
        let t = SOCKS.lock();
        let s = &t.sockets[fd as usize];
        (s.kind, s.slot, s.tcp)
    };
    if slot < 0 { return -1; }
    match kind {
        SockKind::Udp => {
            let mut ip = [0u8; 4];
            let mut port = 0u16;
            let n = udp::recvfrom(slot, buf, &mut ip, &mut port);
            if n >= 0 {
                src.family = FAMILY_V4;
                src.addr = ip;
                src.port = port;
            }
            n
        }
        // The frame names its sender. `port` is the interface it came in on, as `socket_bind` takes it.
        SockKind::Packet => {
            let (n, ifindex) = packet_recv(slot, buf);
            if n > 0 {
                src.family = FAMILY_LINK;
                src.port = ifindex as u16;
            }
            n
        }
        // On TCP the sender is the connection's peer. Fill it from the socket instead of leaving zeros.
        SockKind::Tcp => {
            let n = socket_recv(fd, buf);
            if n > 0 { *src = SOCKS.lock().sockets[fd as usize].remote; }
            n
        }
        _ => -1,
    }
}

pub fn socket_recv(fd: i32, buf: &mut [u8]) -> i32 {
    if fd < 0 || fd as usize >= MAX_SOCKETS { return -1; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, MAX_SOCKETS) as i32;
    let (kind, slot, h) = {
        let t = SOCKS.lock();
        let s = &t.sockets[fd as usize];
        (s.kind, s.slot, s.tcp)
    };
    if slot < 0 { return -1; }
    match kind {
        // `recv` decides "closed" under the lock it reads the ring with. Reading the state again after a 0 races a FIN and reports closed while bytes are still unread.
        SockKind::Tcp => {
            let Some(h) = h else { return -1 };
            h.recv(buf)
        }
        SockKind::Udp => udp::recv(slot as usize, buf),
        SockKind::Packet => packet_recv(slot, buf).0,
        SockKind::Free => -1,
    }
}

/// TCP connection ended, so a `recv` of -1 means the stream is over and not a refusal. Past the peer's FIN, reset, or close it stays true: no more data is coming.
pub fn socket_stream_ended(fd: i32) -> bool {
    if fd < 0 || fd as usize >= MAX_SOCKETS { return false; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, MAX_SOCKETS) as i32;
    let h = {
        let t = SOCKS.lock();
        let s = &t.sockets[fd as usize];
        if s.kind != SockKind::Tcp { return false; }
        s.tcp
    };
    h.is_some_and(|h| matches!(
        h.state(),
        tcp::TcpState::CloseWait | tcp::TcpState::LastAck | tcp::TcpState::TimeWait | tcp::TcpState::Closed
    ))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum McastError {
    BadSocket,
    /// Not UDP. Group traffic is datagrams.
    NotUdp,
    /// Not a group [`mcast_group_joinable`] allows.
    BadGroup,
    /// The socket holds [`MAX_MCAST_PER_SOCKET`] groups, or its task holds [`MAX_MCAST_GROUPS_PER_TASK`] across its sockets.
    SocketFull,
    TableFull,
    NotJoined,
}

/// Inside `224.0.0.0/4` and outside `224.0.0.0/24`. That block is the Local Network Control Block (RFC 5771 §4): `224.0.0.1` is joined implicitly, and the rest belong to routing protocols.
pub fn mcast_group_joinable(group: &[u8; 4]) -> bool {
    igmp::is_multicast(group) && !(group[0] == 224 && group[1] == 0 && group[2] == 0)
}

/// Join `group` on a UDP socket. A repeat join is a no-op: one IGMP reference per socket, and only the first holder sends a report.
/// The record and the reference are taken together under `SOCKS` (then `igmp`, which never takes `SOCKS`). The report goes out after the lock. A kernel owner is exempt from the per-task quota.
pub fn socket_mcast_join(fd: i32, group: &[u8; 4]) -> Result<(), McastError> {
    if fd < 0 || fd as usize >= MAX_SOCKETS { return Err(McastError::BadSocket); }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, MAX_SOCKETS) as i32;
    if !mcast_group_joinable(group) { return Err(McastError::BadGroup); }
    let first = {
        let mut t = SOCKS.lock();
        let fd = fd as usize;
        match t.sockets[fd].kind {
            SockKind::Udp => {}
            SockKind::Tcp | SockKind::Packet => return Err(McastError::NotUdp),
            SockKind::Free => return Err(McastError::BadSocket),
        }
        if t.sockets[fd].mcast.iter().any(|g| g == group) { return Ok(()); }
        let free = match t.sockets[fd].mcast.iter().position(|g| *g == NO_GROUP) {
            Some(i) => i,
            None => return Err(McastError::SocketFull),
        };

        // Counted under the same lock that records the membership. Checking, then locking, would let two of the task's sockets both pass.
        let owner = t.sockets[fd].owner;
        if owner != SOCK_OWNER_KERNEL && owner != SOCK_OWNER_NONE {
            let held: usize = t.sockets.iter()
                .filter(|s| s.kind != SockKind::Free && s.owner == owner)
                .map(|s| s.mcast.iter().filter(|g| **g != NO_GROUP).count())
                .sum();
            if held >= MAX_MCAST_GROUPS_PER_TASK { return Err(McastError::SocketFull); }
        }

        let first = match igmp::acquire(group) {
            Ok(first) => first,
            Err(-1) => return Err(McastError::BadGroup),
            Err(_) => return Err(McastError::TableFull),
        };
        t.sockets[fd].mcast[free] = *group;
        first
    };
    if first { igmp::send_report(group); }
    Ok(())
}

/// Leave `group`, giving back the reference its join took. Only a group this socket holds. The Leave goes out only when this was the last holder.
pub fn socket_mcast_leave(fd: i32, group: &[u8; 4]) -> Result<(), McastError> {
    if fd < 0 || fd as usize >= MAX_SOCKETS { return Err(McastError::BadSocket); }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, MAX_SOCKETS) as i32;
    if !mcast_group_joinable(group) { return Err(McastError::BadGroup); }
    let last = {
        let mut t = SOCKS.lock();
        let s = &mut t.sockets[fd as usize];
        match s.kind {
            SockKind::Udp => {}
            SockKind::Tcp | SockKind::Packet => return Err(McastError::NotUdp),
            SockKind::Free => return Err(McastError::BadSocket),
        }
        let i = match s.mcast.iter().position(|g| g == group) {
            Some(i) => i,
            None => return Err(McastError::NotJoined),
        };
        s.mcast[i] = NO_GROUP;
        matches!(igmp::release(group), Ok(true))
    };
    if last { igmp::send_leave(group); }
    Ok(())
}

pub const PACKET_SOCKETS: usize = azos_limits::NET_PACKET_SOCKETS;

pub const PACKET_RX_SLOTS: usize = azos_limits::NET_PACKET_RX_SLOTS;

#[derive(Clone, Copy)]
struct PacketFrame {
    len:     u16,
    ifindex: ip::IfIndex,
    data:    [u8; ethernet::ETH_FRAME_MAX],
}

#[derive(Clone, Copy)]
struct PacketSock {
    used:      bool,
    /// [`ETH_P_ALL`] as a u16, or the one EtherType wanted.
    ethertype: u16,
    /// 0: every interface.
    ifindex:   ip::IfIndex,
    head:      u8,
    count:     u8,
    ring:      [PacketFrame; PACKET_RX_SLOTS],
}

impl PacketSock {
    const fn new() -> Self {
        PacketSock {
            used: false, ethertype: 0, ifindex: 0, head: 0, count: 0,
            ring: [PacketFrame { len: 0, ifindex: 0, data: [0; ethernet::ETH_FRAME_MAX] };
                   PACKET_RX_SLOTS],
        }
    }

    fn wants(&self, ifindex: ip::IfIndex, et: u16) -> bool {
        self.used
            && (self.ifindex == 0 || self.ifindex == ifindex)
            && (self.ethertype == ETH_P_ALL as u16 || self.ethertype == et)
    }
}

/// Lock order: `SOCKS`, then `PACKETS`. The receive pass takes `PACKETS` alone.
static PACKETS: SpinLock<[PacketSock; PACKET_SOCKETS]> =
    SpinLock::new([PacketSock::new(); PACKET_SOCKETS]);

/// Open packet sockets. The receive pass reads this first, so with none open a frame costs one relaxed load and no lock.
static PACKET_OPEN: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static PACKET_DELIVERED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static PACKET_DROPPED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// `(delivered, dropped)` since boot. `dropped` rising means a reader is slower than `NET_PACKET_RX_SLOTS`.
pub fn packet_stats() -> (u64, u64) {
    use core::sync::atomic::Ordering::Relaxed;
    (PACKET_DELIVERED.load(Relaxed), PACKET_DROPPED.load(Relaxed))
}

/// Raw link socket for `owner` receiving `ethertype` ([`ETH_P_ALL`]: every frame). Kernel only: a socket that can put any frame on the wire can forge any layer-2 peer.
pub fn socket_create_packet(ethertype: u32, owner: u32) -> i32 {
    if owner != SOCK_OWNER_KERNEL { return -1; }
    let Ok(ethertype) = u16::try_from(ethertype) else { return -1 };
    let mut t = SOCKS.lock();
    let Some(idx) = t.alloc() else { return -1 };
    let mut p = PACKETS.lock();
    let Some(ps) = p.iter().position(|x| !x.used) else { return -1 };
    // Field by field: the ring is kilobytes, and a whole `PacketSock` here would sit on a task stack. Stale frames are unreachable behind `count`.
    p[ps].used = true;
    p[ps].ethertype = ethertype;
    p[ps].ifindex = 0;
    p[ps].head = 0;
    p[ps].count = 0;
    PACKET_OPEN.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    t.sockets[idx] = Socket { kind: SockKind::Packet, slot: ps as i32, owner, ..Socket::new() };
    idx as i32
}

fn packet_bind(slot: i32, ifindex: u16) -> i32 {
    let Ok(ifindex) = ip::IfIndex::try_from(ifindex) else { return -1 };
    if ifindex != 0 && ip::iface_get(ifindex).is_none() { return -1; }
    match PACKETS.lock().get_mut(slot as usize) {
        Some(p) if p.used => { p.ifindex = ifindex; 0 }
        _ => -1,
    }
}

fn packet_release(slot: i32) {
    if let Some(p) = PACKETS.lock().get_mut(slot as usize) {
        if p.used {
            p.used = false;
            p.count = 0;
            PACKET_OPEN.fetch_sub(1, core::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// Offer a received frame to the packet sockets, before the stack handles it. A full ring drops the newest frame.
pub fn packet_rx(ifindex: ip::IfIndex, frame: &[u8]) {
    use core::sync::atomic::Ordering::Relaxed;
    if PACKET_OPEN.load(Relaxed) == 0 || frame.len() < ethernet::EthHdr::SIZE
        || frame.len() > ethernet::ETH_FRAME_MAX
    {
        return;
    }
    let et = u16::from_be_bytes([frame[12], frame[13]]);
    let mut p = PACKETS.lock();
    for sock in p.iter_mut().filter(|s| s.wants(ifindex, et)) {
        if sock.count as usize == PACKET_RX_SLOTS {
            PACKET_DROPPED.fetch_add(1, Relaxed);
            continue;
        }
        let at = (sock.head as usize + sock.count as usize) % PACKET_RX_SLOTS;
        let slot = &mut sock.ring[at];
        slot.len = frame.len() as u16;
        slot.ifindex = ifindex;
        slot.data[..frame.len()].copy_from_slice(frame);
        sock.count += 1;
        PACKET_DELIVERED.fetch_add(1, Relaxed);
    }
}

/// Oldest queued frame into `buf`, cut to fit: `(bytes, interface)`. `(0, 0)` when nothing is queued, `(-1, 0)` for a bad socket.
fn packet_recv(slot: i32, buf: &mut [u8]) -> (i32, ip::IfIndex) {
    let mut p = PACKETS.lock();
    let Some(sock) = p.get_mut(slot as usize).filter(|s| s.used) else { return (-1, 0) };
    if sock.count == 0 { return (0, 0); }
    let f = &sock.ring[sock.head as usize];
    let n = (f.len as usize).min(buf.len());
    buf[..n].copy_from_slice(&f.data[..n]);
    let ifindex = f.ifindex;
    sock.head = ((sock.head as usize + 1) % PACKET_RX_SLOTS) as u8;
    sock.count -= 1;
    (n as i32, ifindex)
}

/// Send a whole frame out of the interface that owns its source MAC. Refused when no interface does, the socket is bound elsewhere, the EtherType differs, or it is longer than the link carries: not a way to speak as someone else's MAC.
fn packet_send(slot: i32, frame: &[u8]) -> i32 {
    if frame.len() < ethernet::EthHdr::SIZE { return -1; }
    let mut src = [0u8; 6];
    src.copy_from_slice(&frame[6..12]);
    let et = u16::from_be_bytes([frame[12], frame[13]]);
    let (want_et, bound) = match PACKETS.lock().get(slot as usize).filter(|s| s.used) {
        Some(s) => (s.ethertype, s.ifindex),
        None => return -1,
    };
    let Some(ifindex) = ip::iface_by_mac(&src) else { return -1 };
    if bound != 0 && bound != ifindex { return -1; }
    if want_et != ETH_P_ALL as u16 && want_et != et { return -1; }
    let Some(link) = ip::iface_get(ifindex) else { return -1 };
    if frame.len() > ethernet::EthHdr::SIZE + link.mtu as usize { return -1; }
    if super::net_raw_send(frame) > 0 { frame.len() as i32 } else { -1 }
}

/// Tear down `fd` (already range-checked). The transport close runs with `SOCKS` released: `tcp::close` and `udp::unbind` take their own locks, and holding `SOCKS` across them would invert the order `net_poll` relies on.
fn close_slot(fd: usize) {
    let (kind, slot, h) = {
        let t = SOCKS.lock();
        (t.sockets[fd].kind, t.sockets[fd].slot, t.sockets[fd].tcp)
    };
    if slot >= 0 {
        match kind {
            SockKind::Tcp => if let Some(h) = h { h.close() },
            SockKind::Udp => udp::unbind(slot as usize),
            SockKind::Packet => packet_release(slot),
            SockKind::Free => {}
        }
    }
    // Reset the whole entry. A stale TID left here is inherited by the next task that draws the same fd, and the ownership check passes for the wrong task.
    // Memberships leave in the same critical section. A join between the read and the reset would take an IGMP reference no record remembers. Leaves go out after the lock, like the FIN above.
    let mut last = [false; MAX_MCAST_PER_SOCKET];
    let groups = {
        let mut t = SOCKS.lock();
        let groups = t.sockets[fd].mcast;
        t.sockets[fd] = Socket::new();
        for (i, g) in groups.iter().enumerate() {
            if *g != NO_GROUP {
                last[i] = matches!(igmp::release(g), Ok(true));
            }
        }
        groups
    };
    for (g, last) in groups.iter().zip(last) {
        if last { igmp::send_leave(g); }
    }
}

pub fn socket_close(fd: i32) {
    if fd < 0 || fd as usize >= MAX_SOCKETS { return; }
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, MAX_SOCKETS) as i32;
    close_slot(fd as usize);
}

/// Close every socket `tid` owns. `NEXT_TID` wraps, so a leftover would pass to the next task with that TID and its slot would leak. [`SOCK_OWNER_KERNEL`] and [`SOCK_OWNER_NONE`] return immediately.
/// `tcp::close` may push one FIN, or drop it if ARP is unresolved, and does not yield. The last holder of a group sends an IGMP Leave. No lock is held across the transmit. `SOCKS` is unreachable from IRQ (`ip::handle` touches `TCP`, never this table).
pub fn socket_release_all(tid: u32) {
    if tid == SOCK_OWNER_KERNEL || tid == SOCK_OWNER_NONE { return; }
    for fd in 0..MAX_SOCKETS {
        let owned = {
            let t = SOCKS.lock();
            let s = &t.sockets[fd];
            s.kind != SockKind::Free && s.owner == tid
        };
        if owned {
            close_slot(fd);
        }
    }
}
