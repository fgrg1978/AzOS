// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use azos_sync::SpinLock;
use super::{ethernet, igmp, ip, ipv6, tcp, udp};
pub use azos_limits::MAX_SOCKETS;
use azos_common::envelope::{classify_v4, classify_v6, DestClass};
use azos_common::slot_ref::Layout;

use azos_abi::ipc_msg::{LABEL_AGENT, LABEL_REMOTE};
use azos_abi::net::{SocketKind, Transport};
use core::sync::atomic::{AtomicBool, Ordering};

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

/// A socket number (`fd`): the table index, and above it the generation of the socket made there. What `Cap<Socket>` stores.
/// Every operation compares the generation in the lock hold in which it reads or writes the entry, so a number whose socket closed names nothing, whoever took the entry since.
pub const SOCKET_ID: Layout = Layout::for_slots(MAX_SOCKETS);

/// Last generation of an entry. Half the field: a socket number is positive as an `i32`, so it is never taken for a refusal.
pub const SOCKET_GEN_MAX: u32 = SOCKET_ID.gen_max() >> 1;

azos_common::ro_hook! {
    /// Revokes every `Cap<Socket>` at a table index, in every table. Called with no lock of this module held.
    pub static SWEEP_HOOK: fn(u32);
}

/// Install the sweep (boot, once). Unset, an entry at its last generation is retired, never reused unswept.
pub fn set_sweep_hook(f: fn(u32)) {
    SWEEP_HOOK.set(f);
}

/// A socket as one caller uses it: its number, and whose egress envelope holds beside the owner's. A bare number is the owner's own use, or the kernel's.
#[derive(Clone, Copy)]
pub struct Use {
    fd: i32,
    by: u32,
    /// The label of the caller's Domain, which no later one gets: what a clearance is kept for. 0 keeps none.
    domain: u64,
    /// The thread that runs the call. Its scope is its own, not its process's.
    thread: u32,
    /// Provenance of the data it sends ([`DATA_LABELS`]).
    label:  u32,
}

/// The labels a delivery inside the node keeps: the data came over a wire, or from an agent.
const DATA_LABELS: u32 = LABEL_REMOTE | LABEL_AGENT;

impl Use {
    /// `fd` used by task `caller` of the Domain labelled `domain`, who may hold a capability to another task's socket.
    pub const fn by(fd: i32, caller: u32, domain: u64) -> Use {
        Use { fd, by: caller, domain, thread: caller, label: 0 }
    }

    /// The same use, run by thread `tid` of `caller`'s process: its envelope holds as well.
    pub const fn on_thread(self, tid: u32) -> Use {
        Use { thread: tid, ..self }
    }

    /// The same, sending data whose label is `label`.
    pub const fn carrying(self, label: u32) -> Use {
        Use { label: label & DATA_LABELS, ..self }
    }
}

impl From<i32> for Use {
    fn from(fd: i32) -> Use {
        Use { fd, by: SOCK_OWNER_NONE, domain: 0, thread: SOCK_OWNER_NONE, label: 0 }
    }
}

/// One admission of the egress gate that still holds. Connect and `sendto` ask once per destination, not on every packet.
#[derive(Clone, Copy)]
struct Clearance {
    set:         bool,
    /// The label of the Domain that used the socket, 0 for its owner.
    who:         u64,
    /// The destination, an IPv4 one in its mapped form.
    to:          [u8; 16],
    /// The envelope levels it was admitted at, the caller side's (`who` and the thread that ran the call) and the owner's. A tighter one asks again.
    level:       u8,
    owner_level: u8,
}

/// Holders beside the owner whose last clearance a socket keeps. They use it in turns without being asked each time.
const CLEARED_GUESTS: usize = 2;

type Cleared = [Clearance; 1 + CLEARED_GUESTS];

const NOT_CLEARED: Cleared =
    [Clearance { set: false, who: 0, to: [0; 16], level: 0, owner_level: 0 }; 1 + CLEARED_GUESTS];

fn mapped(v4: [u8; 4]) -> [u8; 16] {
    let mut a = [0; 16];
    (a[10], a[11]) = (0xFF, 0xFF);
    a[12..].copy_from_slice(&v4);
    a
}

#[derive(Clone, Copy)]
struct Socket {
    kind:   SockKind,
    /// Generation of the socket in this entry. 0 while free.
    gen:    u32,
    slot:   i32,   // tcp conn index or udp socket index
    /// Which bind of UDP entry `slot` is this socket's. Read both through [`Socket::udp`].
    udp_gen: u32,
    /// TCP connection plus generation. Operations use this, never `slot`: a slot freed by RST and reissued is then out of this fd's reach.
    tcp:    Option<tcp::TcpHandle>,
    local:  SockAddr,
    remote: SockAddr,
    remote6: SockAddr6,
    /// Created over IPv6: listens, accepts and connects over IPv6 only. `local.port` holds the bound port.
    v6:     bool,
    /// Bound to a loopback address: nothing from the wire reaches the port.
    node_only: bool,
    /// Stamped at create or accept, not read from the scheduler: poll runs with `user_pt == 0`. Read it through [`socket_owner`].
    owner:  u32,
    /// Owner moves since the socket was made: a question asked of one owner does not stand for the next, even one that moved back.
    moves:  u32,
    /// Groups this socket joined, [`NO_GROUP`] in the unused entries. Each is one IGMP reference [`close_entry`] gives back; without the record a closed socket leaves the group joined.
    mcast:  [[u8; 4]; MAX_MCAST_PER_SOCKET],
    /// The owner's clearance, then those of the guests, newest first.
    cleared: Cleared,
    /// The "no egress gate" admission ([`EGRESS_GATE_UNSET`]) was recorded for this socket. Cleared when the slot is made again.
    egress_unset_noted: bool,
    /// The connect that holds the socket, 0 for none. Set before the SYN leaves, so a close or a new connect in the meantime is seen when the connection is handed over.
    attempt: u32,
}

impl Socket {
    const fn new() -> Self {
        Socket {
            kind:   SockKind::Free,
            gen:    0,
            slot:   -1,
            udp_gen: 0,
            tcp:    None,
            local:  SockAddr::new(),
            remote: SockAddr::new(),
            remote6: SockAddr6 { port: 0, addr: [0; 16] },
            v6:     false,
            node_only: false,
            owner:  SOCK_OWNER_NONE,
            moves:  0,
            mcast:  [NO_GROUP; MAX_MCAST_PER_SOCKET],
            cleared: NOT_CLEARED,
            egress_unset_noted: false,
            attempt: 0,
        }
    }

    /// The datagram port of this socket. Names nothing when it has none, or once it is closed and the entry bound again.
    fn udp(&self) -> udp::UdpHandle { udp::UdpHandle::new(self.slot as u32, self.udp_gen) }

    fn set_udp(&mut self, h: udp::UdpHandle, local: SockAddr) {
        self.slot    = h.slot() as i32;
        self.udp_gen = h.gen();
        self.local   = local;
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
    /// Generation the next socket at each entry takes. 0 while [`SWEEP_HOOK`] walks the entry, and for good on a retired one.
    next_gen: [u32; MAX_SOCKETS],
    /// Where the search for a free entry starts: indexes are used in turn, so one is not worn out alone.
    cursor: usize,
    /// Last connect attempt id handed out.
    attempts: u32,
}

impl SocketTable {
    const fn new() -> Self {
        SocketTable { sockets: [Socket::new(); MAX_SOCKETS], next_gen: [1; MAX_SOCKETS], cursor: 0, attempts: 0 }
    }

    /// A connect attempt id: positive as an `i32`, so [`socket_connect_start`] can return it.
    fn next_attempt(&mut self) -> u32 {
        self.attempts = if self.attempts >= i32::MAX as u32 { 1 } else { self.attempts + 1 };
        self.attempts
    }

    /// The entry of the live socket `fd` names. A number whose socket closed is `None`, also when another socket took the entry, and so is an orphan's.
    fn index(&self, fd: i32) -> Option<usize> {
        let r = u32::try_from(fd).ok()?;
        let i = SOCKET_ID.idx(r) as usize;
        if i >= MAX_SOCKETS { return None; }
        // Masked after the check (Spectre v1, `azos_limits::nospec`).
        let i = azos_limits::nospec::array_index_nospec(i, MAX_SOCKETS);
        let s = &self.sockets[i];
        let same = s.gen == SOCKET_ID.gen(r) || cfg!(feature = "socket-gen-ignored-canary");
        (s.kind != SockKind::Free && s.owner != SOCK_OWNER_NONE && same).then_some(i)
    }

    fn get(&self, fd: i32) -> Option<&Socket> {
        self.index(fd).map(|i| &self.sockets[i])
    }

    fn get_mut(&mut self, fd: i32) -> Option<&mut Socket> {
        let i = self.index(fd)?;
        Some(&mut self.sockets[i])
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

/// Has task `tid` begun to end, or is it gone?
pub type OwnerEnded = fn(tid: u32) -> bool;

azos_common::ro_hook! {
    static OWNER_ENDED: OwnerEnded;
}

/// Install the probe (boot, once). Unset, no task has ended.
pub fn set_owner_ended_probe(f: OwnerEnded) {
    OWNER_ENDED.set(f);
}

/// The boot asks before it seals the hooks.
pub fn owner_ended_probe_installed() -> bool {
    OWNER_ENDED.is_set()
}

#[cfg(not(target_os = "none"))]
pub fn clear_owner_ended_probe_for_test() {
    OWNER_ENDED.clear_for_tests();
}

/// Task numbers are given again, so nothing may be stamped with, or judged by, the number of a task that ended. The kernel acts for a ring's owner after it ended.
fn owner_ended(tid: u32) -> bool {
    egress_task(tid).is_some_and(|t| OWNER_ENDED.get().is_some_and(|f| f(t)))
}

/// The gate's answer for `tid`. The end is looked at after it: a task alive then had its envelope when the gate read it. The gate refuses a task that ended before it was asked.
fn gate_admits(gate: EgressGate, tid: u32, class: DestClass, word: u32, port: u16) -> bool {
    gate(tid, class, word, port) && !owner_ended(tid)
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

/// What a dial to an address the stack neither delivers inside the node nor sends answers: `Unsupported`.
pub const NOT_DELIVERED: i32 = -(azos_abi::error::Status::Unsupported as i32);

/// Who is still to be asked about the next packet, and the clearance that holds if they all admit it.
struct Due {
    /// The owner read, asked or not, and the moves the socket had made then.
    owner: u32,
    moves: u32,
    ask_owner: bool,
    /// The caller, when it is another task than the owner.
    guest: Option<u32>,
    /// The thread that runs the call, when it is neither.
    thread: Option<u32>,
    clears: Clearance,
}

fn egress_task(tid: u32) -> Option<u32> {
    (tid != SOCK_OWNER_KERNEL && tid != SOCK_OWNER_NONE).then_some(tid)
}

/// The task whose envelope holds beside `owner`'s.
fn egress_guest(owner: u32, by: u32) -> Option<u32> {
    egress_task(by).filter(|&g| g != owner && !cfg!(feature = "egress-guest-unasked-canary"))
}

/// The thread whose envelope holds beside its process's: a thread that took a request carries that request's scope, which its leader does not.
fn egress_thread(owner: u32, u: &Use) -> Option<u32> {
    egress_task(u.thread).filter(|&t| t != owner && t != u.by && !cfg!(feature = "egress-thread-unasked-canary"))
}

/// Clearance taken at `level` still stands for `tid`. The end is looked at after the level, as in [`gate_admits`].
fn egress_stands(tid: u32, level: u8) -> bool {
    cfg!(feature = "egress-level-cache-canary") || (egress_level_of(tid) <= level && !owner_ended(tid))
}

/// `owner` sends off the node and no gate was asked.
fn note_gate_unset(owner: u32) {
    if !cfg!(feature = "egress-gate-unset-silent-canary") {
        azos_decision::record(
            azos_decision::Rule::EnvelopeEgress,
            azos_decision::Verdict::Admit,
            owner,
            [0, 0, EGRESS_GATE_UNSET],
        );
    }
}

/// Whose envelopes the next packet to `to` is still to be shown to. `None` when nobody is asked: no gate, only the kernel, or the destination was already cleared for the owner and the caller. -1 when `u` names no socket.
fn egress_due(u: Use, to: [u8; 16]) -> Result<Option<Due>, i32> {
    // Gate canary (host suites only): no envelope check, every packet goes.
    if cfg!(feature = "envelope-egress-canary") {
        return Ok(None);
    }
    if !EGRESS_GATE.is_set() {
        // Said once that nothing was asked: with no gate a Domain's traffic leaves unexamined, and the record is what tells that from an examined allow. Decided under the table lock; the record is written with no lock held.
        let owner = {
            let mut t = SOCKS.lock();
            let s = t.get_mut(u.fd).ok_or(-1)?;
            let domain_owned = egress_task(s.owner).is_some();
            let first = if cfg!(feature = "egress-gate-unset-global-canary") {
                domain_owned && !GATE_UNSET_NOTED_GLOBAL.swap(true, core::sync::atomic::Ordering::Relaxed)
            } else {
                domain_owned && !s.egress_unset_noted
            };
            s.egress_unset_noted |= domain_owned;
            first.then_some(s.owner)
        };
        if let Some(owner) = owner {
            note_gate_unset(owner);
        }
        return Ok(None);
    }
    let (owner, moves, cleared) = {
        let t = SOCKS.lock();
        let s = t.get(u.fd).ok_or(-1)?;
        (s.owner, s.moves, s.cleared)
    };
    let here = |c: &&Clearance| c.set && c.to == to;
    let owns = Some(&cleared[0]).filter(here);
    let guest = egress_guest(owner, u.by);
    let who = if guest.is_some() { u.domain } else { 0 };
    let mine = cleared[1..].iter().filter(here).find(|c| who != 0 && c.who == who);
    let owner_level = egress_task(owner)
        .and_then(|o| [mine, owns].into_iter().flatten().map(|c| c.owner_level).find(|&l| egress_stands(o, l)));
    let ask_owner = egress_task(owner).is_some() && owner_level.is_none();
    let ask_guest = guest.filter(|&g| !mine.is_some_and(|c| egress_stands(g, c.level)));
    let side = if who != 0 { mine } else { owns };
    let ask_thread = egress_thread(owner, &u).filter(|&t| !side.is_some_and(|c| egress_stands(t, c.level)));
    if !ask_owner && ask_guest.is_none() && ask_thread.is_none() {
        return Ok(None);
    }
    let clears = Clearance { set: true, who, to, level: side.map_or(0, |c| c.level), owner_level: owner_level.unwrap_or(0) };
    Ok(Some(Due { owner, moves, ask_owner, guest: ask_guest, thread: ask_thread, clears }))
}

/// May the socket start talking to class `class` (`word` is the address the gate records)? The owner's envelope and the caller's must both admit it. The hook runs with no lock held, because it writes a decision record. On admission the clearance is stored with the levels asked.
fn egress_ask(fd: i32, due: Due, class: DestClass, word: u32, port: u16) -> Result<(), i32> {
    let Some(gate) = EGRESS_GATE.get() else { return Ok(()) };
    let mut c = due.clears;
    if due.ask_owner {
        c.owner_level = egress_level_of(due.owner);
        if !gate_admits(gate, due.owner, class, word, port) { return Err(EGRESS_REFUSED); }
    }
    if let Some(g) = due.guest {
        c.level = egress_level_of(g);
        if !gate_admits(gate, g, class, word, port) { return Err(EGRESS_REFUSED); }
    }
    // One level for the caller side: the gate admits by level, so what cleared one of them clears any at or below it.
    if let Some(th) = due.thread {
        c.level = c.level.max(egress_level_of(th));
        if !gate_admits(gate, th, class, word, port) { return Err(EGRESS_REFUSED); }
    }
    let mut t = SOCKS.lock();
    let s = t.get_mut(fd).ok_or(-1)?;
    // The moves, not the owner's number: a socket that went and came back is asked about again, whoever has the number now.
    if s.moves == due.moves {
        keep_clearance(&mut s.cleared, c);
    }
    Ok(())
}

/// Each user of the socket keeps one clearance. A new guest takes the place of the one that came first.
fn keep_clearance(cleared: &mut Cleared, c: Clearance) {
    if c.who == 0 {
        cleared[0] = c;
        return;
    }
    let guests = &mut cleared[1..];
    let kept = if cfg!(feature = "egress-one-guest-canary") { 1 } else { CLEARED_GUESTS };
    match guests.iter().position(|g| g.set && g.who == c.who) {
        Some(i) => guests[i] = c,
        None => {
            guests[..kept].rotate_right(1);
            guests[0] = c;
        }
    }
}

/// The connected peer is still inside the envelopes that hold. Asked again when a level is tighter than when the peer was cleared, or for a caller it was not cleared for. The companion link is exempt ([`EgressExempt`]).
fn egress_still_admitted(u: Use) -> Result<(), i32> {
    if !EGRESS_GATE.is_set() {
        return Ok(());
    }
    if !cfg!(feature = "egress-exempt-canary") && EGRESS_EXEMPT.get().is_some_and(|f| f(u.fd)) {
        return Ok(());
    }
    let (peer, peer6, v6) = {
        let t = SOCKS.lock();
        let s = t.get(u.fd).ok_or(-1)?;
        (s.remote, s.remote6, s.v6)
    };
    match v6 {
        false if peer.port != 0 => egress_admitted_v4(u, &peer),
        true if peer6.port != 0 => egress_admitted_v6(u, &peer6),
        _ => Ok(()),
    }
}

/// May `u` start talking to IPv4 `dst`? Loopback and the node's own addresses stay on the node and are not asked about.
fn egress_admitted_v4(u: Use, dst: &SockAddr) -> Result<(), i32> {
    let Some(class) = classify_v4(dst.addr) else { return Ok(()) };
    let Some(due) = egress_due(u, mapped(dst.addr))? else { return Ok(()) };
    if ip::iface_owning(&dst.addr).is_some() {
        return Ok(());
    }
    egress_ask(u.fd, due, class, u32::from_be_bytes(dst.addr), dst.port)
}

/// [`egress_admitted_v4`] for IPv6. The gate records the address's last four bytes.
/// `::1` and an IPv4 address in its IPv6 form are refused by name: neither is delivered inside the node, and neither may leave it.
fn egress_admitted_v6(u: Use, dst: &SockAddr6) -> Result<(), i32> {
    if ipv6::never_leaves(&dst.addr) { return Err(NOT_DELIVERED); }
    let Some(class) = classify_v6(dst.addr) else { return Ok(()) };
    let Some(due) = egress_due(u, dst.addr)? else { return Ok(()) };
    let a = &dst.addr;
    egress_ask(u.fd, due, class, u32::from_be_bytes([a[12], a[13], a[14], a[15]]), dst.port)
}

/// [`egress_admitted_v4`] or [`egress_admitted_v6`] by the family of `to`.
fn egress_admitted(u: Use, to: &WireAddr) -> Result<(), i32> {
    match to {
        WireAddr::V4(a) => egress_admitted_v4(u, a),
        WireAddr::V6(a) => egress_admitted_v6(u, a),
    }
}

/// A program's question to a name server, which the stack sends in the program's place: held to its egress envelope as a datagram it sends to that server is.
pub struct QueryPass {
    by: u32,
    thread: u32,
    /// The server the gate admitted, and the highest level it was asked at.
    cleared: Option<([u8; 4], u8)>,
}

impl QueryPass {
    /// `by`: the process that asks.
    pub const fn new(by: u32) -> QueryPass {
        QueryPass { by, thread: by, cleared: None }
    }

    /// The question is asked by thread `tid` of the process: its envelope holds as well, as on a socket.
    pub const fn on_thread(self, tid: u32) -> QueryPass {
        QueryPass { thread: tid, ..self }
    }

    /// May the question go to `server` now? The gate is asked once, and again for another server or a tighter level.
    pub fn admits(&mut self, server: &[u8; 4]) -> bool {
        let Some(by) = egress_task(self.by) else { return false };
        let thread = egress_task(self.thread).filter(|&t| t != by && !cfg!(feature = "egress-thread-unasked-canary"));
        let Some(class) = classify_v4(*server) else { return true };
        let stands = |level: u8| egress_stands(by, level) && thread.is_none_or(|t| egress_stands(t, level));
        if ip::iface_owning(server).is_some() || self.cleared.is_some_and(|(to, level)| to == *server && stands(level)) {
            return true;
        }
        let mut level = 0;
        for who in [Some(by), thread].into_iter().flatten() {
            level = level.max(egress_level_of(who));
            match EGRESS_GATE.get() {
                Some(gate) if !gate_admits(gate, who, class, u32::from_be_bytes(*server), super::dns::DNS_SERVER_PORT) => return false,
                Some(_) => {}
                None => note_gate_unset(who),
            }
        }
        self.cleared = Some((*server, level));
        true
    }
}

/// A new socket owned by the kernel: its number, or -1. Carries [`SOCK_OWNER_KERNEL`], so the syscall gate cannot reach it. Userspace uses [`socket_create_owned`].
pub fn socket_create(kind: SocketKind) -> i32 {
    socket_create_owned(kind, SOCK_OWNER_KERNEL)
}

/// A new socket stamped with `owner` (a TID the caller supplies, so this crate stays scheduler-agnostic): its number, or -1. A shared port is refused. A raw socket is [`socket_create_packet`].
pub fn socket_create_owned(kind: SocketKind, owner: u32) -> i32 {
    if kind.reuse_port() {
        return -1;
    }
    match kind.transport() {
        Transport::Tcp => make(SockKind::Tcp, kind.v6(), owner),
        Transport::Udp => make(SockKind::Udp, kind.v6(), owner),
        _ => -1,
    }
}

/// Take a free entry for `owner`: the new socket's number, or -1 when the table is full, `owner` holds its share or it ended.
/// A generation is handed out once. Past the last one the entry waits for the sweep that revokes the capabilities still naming its earlier sockets.
fn make(kind: SockKind, v6: bool, owner: u32) -> i32 {
    close_orphans();
    loop {
        let mut t = SOCKS.lock();
        // In the lock hold that stamps: an exit marks itself before its sweep takes this lock, so the sweep finds the socket or this finds the exit.
        if owner_ended(owner) { return -1; }
        // Counted under the same lock that allocates. Checking, then locking, would let two of a task's threads both pass and both allocate.
        if owner != SOCK_OWNER_KERNEL && owner != SOCK_OWNER_NONE {
            let held = t.sockets.iter()
                .filter(|s| s.kind != SockKind::Free && s.owner == owner)
                .count();
            if held >= MAX_SOCKETS_PER_TASK { return -1; }
        }
        let from = if cfg!(feature = "socket-lowest-index-canary") { 0 } else { t.cursor };
        let Some(i) = (from..MAX_SOCKETS).chain(0..from).find(|&i| t.sockets[i].kind == SockKind::Free && t.next_gen[i] != 0) else {
            return -1;
        };
        let gen = t.next_gen[i];
        if gen > SOCKET_GEN_MAX {
            t.next_gen[i] = 0;
            drop(t);
            let Some(sweep) = SWEEP_HOOK.get() else { continue };
            if !cfg!(feature = "socket-wrap-no-sweep-canary") {
                sweep(i as u32);
            }
            SOCKS.lock().next_gen[i] = 1;
            continue;
        }
        t.next_gen[i] = gen + 1;
        t.cursor = (i + 1) % MAX_SOCKETS;
        // The whole entry: nothing of the previous socket stays.
        t.sockets[i] = Socket { kind, gen, v6, owner, ..Socket::new() };
        return SOCKET_ID.pack(i as u32, gen) as i32;
    }
}

/// TID that owns `fd`, or `None` if it names no live socket or an unowned one. Whose exit closes it and whose quota and envelope it counts against, not who may use it.
pub fn socket_owner(fd: i32) -> Option<u32> {
    SOCKS.lock().get(fd).map(|s| s.owner).filter(|&o| o != SOCK_OWNER_NONE)
}

/// `fd` names a socket that is still open. Once false it stays false, so an operation that failed on `fd` can ask afterwards whether that was why.
pub fn socket_live(fd: i32) -> bool {
    let live = SOCKS.lock().get(fd).is_some();
    unlocked_gap(fd);
    live
}

/// Marks a point where `fd` was looked at, the table is unlocked, and the act comes next. Nothing but a host test runs here.
#[inline(always)]
fn unlocked_gap(_fd: i32) {
    #[cfg(not(target_os = "none"))]
    if let Some(f) = GAP_SEAM.get() { f(_fd); }
}

#[cfg(not(target_os = "none"))]
azos_common::ro_hook! {
    /// Host tests: what another CPU does in an [`unlocked_gap`].
    pub static GAP_SEAM: fn(i32);
}

/// Host tests: close every socket.
#[cfg(not(target_os = "none"))]
pub fn close_all_for_test() {
    for i in 0..MAX_SOCKETS {
        close_entry(|_| Some(i));
    }
    SOCKS.lock().cursor = 0;
}

/// Host tests: the search for a free entry starts at `fd`'s index.
#[cfg(not(target_os = "none"))]
pub fn reuse_index_for_test(fd: i32) {
    SOCKS.lock().cursor = SOCKET_ID.idx(fd as u32) as usize;
}

/// Host tests: the number of the live socket at table index `i`.
#[cfg(not(target_os = "none"))]
pub fn socket_at_for_test(i: usize) -> Option<i32> {
    let t = SOCKS.lock();
    (t.sockets[i].kind != SockKind::Free).then(|| SOCKET_ID.pack(i as u32, t.sockets[i].gen) as i32)
}

/// Host tests: the next socket at table index `i` takes generation `gen`.
#[cfg(not(target_os = "none"))]
pub fn set_generation_for_test(i: usize, gen: u32) {
    SOCKS.lock().next_gen[i] = gen;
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
    /// `to` has begun to end: nothing changed.
    Ended,
}

/// Hand `fd` from `from` to `to`. Only the current owner's socket moves. The receiver's quotas hold. The old egress clearance does not travel.
pub fn socket_move_owner(fd: i32, from: u32, to: u32) -> OwnerMove {
    move_owner(fd, from, to, true)
}

/// Give `fd` back from `holder` to `owner`, undoing [`socket_move_owner`]. No quota: the socket was `owner`'s. One that has begun to end may be past its sweep:
/// the socket is then nobody's, no number names it, and [`close_orphans`] closes it, since the caller holds the capability tables.
pub fn socket_give_back(fd: i32, holder: u32, owner: u32) -> bool {
    move_owner(fd, holder, owner, false) == OwnerMove::Moved
}

fn move_owner(fd: i32, from: u32, to: u32, quota: bool) -> OwnerMove {
    let sentinel = |o: u32| o == SOCK_OWNER_KERNEL || o == SOCK_OWNER_NONE;
    if sentinel(from) || sentinel(to) || from == to {
        return OwnerMove::NotOwned;
    }
    let mut t = SOCKS.lock();
    // In the lock hold that stamps, as in [`make`].
    let ended = owner_ended(to);
    let Some(i) = t.index(fd) else { return OwnerMove::NotOwned };
    let s = &t.sockets[i];
    if s.owner != from && !cfg!(feature = "socket-move-any-owner-canary") {
        return OwnerMove::NotOwned;
    }
    if quota && ended { return OwnerMove::Ended; }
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
    let s = &mut t.sockets[i];
    s.owner = if ended { SOCK_OWNER_NONE } else { to };
    if ended { ORPHANS.store(true, Ordering::Release); }
    s.moves = s.moves.wrapping_add(1);
    if !cfg!(feature = "socket-move-keeps-egress-canary") {
        s.cleared = NOT_CLEARED;
        s.egress_unset_noted = false;
    }
    OwnerMove::Moved
}

/// IPv4 peer of a connected stream socket. `None` for any other, or one not connected yet.
pub fn socket_peer_v4(fd: i32) -> Option<([u8; 4], u16)> {
    let t = SOCKS.lock();
    let s = t.get(fd)?;
    (s.kind == SockKind::Tcp && !s.v6 && s.tcp.is_some()).then_some((s.remote.addr, s.remote.port))
}

pub fn socket_tcp_conn(fd: i32) -> Option<tcp::TcpHandle> {
    let t = SOCKS.lock();
    t.get(fd).filter(|s| s.kind == SockKind::Tcp)?.tcp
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
    let Some(kind) = socket_kind(fd) else { return -1 };
    if matches!(kind, SockKind::Udp | SockKind::Tcp) && !ip::may_bind(&addr.addr) { return -1; }
    match kind {
        SockKind::Udp => udp_bind_socket(fd, false, *addr, ip::is_loopback(&addr.addr)),
        SockKind::Tcp => set_local(fd, *addr, ip::is_loopback(&addr.addr)),
        // `addr.port` is the interface: the 16-byte `sockaddr_in` has no room for a `sockaddr_ll`. 0 is every interface, which is also what an unbound packet socket receives.
        SockKind::Packet => packet_bind(fd, addr.port),
        SockKind::Free => -1,
    }
}

fn socket_kind(fd: i32) -> Option<SockKind> {
    SOCKS.lock().get(fd).map(|s| s.kind)
}

/// TCP bind stores the local port. `socket_listen_bound` is what calls `tcp::listen`.
fn set_local(fd: i32, local: SockAddr, node_only: bool) -> i32 {
    match SOCKS.lock().get_mut(fd) {
        Some(s) => { s.local = local; s.node_only = node_only; 0 }
        None => -1,
    }
}

/// Give datagram socket `fd` the port of `local`. One port per socket: a second bind is refused, or the first entry would stay taken with nobody to release it.
fn udp_bind_socket(fd: i32, v6: bool, local: SockAddr, node_only: bool) -> i32 {
    let Some(id) = udp_claim(fd, v6) else { return -1 };
    let unbound = SOCKS.lock().get(fd).is_some_and(|s| s.slot < 0 || cfg!(feature = "udp-rebind-leak-canary"));
    let h = if unbound { udp::bind_handle(local.port, v6, node_only) } else { None };
    let mut t = SOCKS.lock();
    let ours = t.get_mut(fd).filter(|s| s.attempt == id);
    let kept = match (ours, h) {
        (Some(s), Some(h)) => {
            s.attempt = 0;
            s.set_udp(h, local);
            true
        }
        (Some(s), None) => {
            s.attempt = 0;
            false
        }
        // Closed, and maybe made again, while the port was being bound.
        (None, _) => false,
    };
    drop(t);
    if kept { return 0; }
    if let Some(h) = h { udp::unbind(h); }
    -1
}

/// Bind an IPv6 socket to a local port. `addr.addr` must be `::`, `::1` or one of ours. `::1` closes the port to the wire. One of ours does not narrow it: the listener takes the whole family.
pub fn socket_bind6(fd: i32, addr: &SockAddr6) -> i32 {
    let node_only = addr.addr == ipv6::LOOPBACK;
    if addr.addr != [0u8; 16] && !node_only && !ipv6::is_our_addr(&addr.addr) { return -1; }
    let local = SockAddr { family: FAMILY_V6, port: addr.port, addr: [0; 4] };
    if !socket_is_v6(fd) { return -1; }
    match socket_kind(fd) {
        Some(SockKind::Tcp) => set_local(fd, local, node_only),
        Some(SockKind::Udp) => udp_bind_socket(fd, true, local, node_only),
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
    socket_listen_bound_backlog(fd, 0)
}

/// [`socket_listen_bound`] with the backlog the application asks for: 0 is `TCP_ACCEPT_BACKLOG`, and more than `TCP_LISTEN_BACKLOG_MAX` is lowered to it.
pub fn socket_listen_bound_backlog(fd: i32, backlog: usize) -> i32 {
    let (kind, port, v6, node_only, held) = {
        let t = SOCKS.lock();
        let Some(s) = t.get(fd) else { return -1 };
        (s.kind, s.local.port, s.v6, s.node_only, s.tcp)
    };
    if kind != SockKind::Tcp && !(cfg!(feature = "udp-listens-canary") && kind == SockKind::Udp) { return -1; }
    if port == 0 || holds_connection(held) { return -1; }
    let Some(h) = tcp::TcpHandle::listen_with_backlog(port, v6, node_only, backlog)
    else { return -1 };
    install_listener(fd, kind, held, h)
}

/// `held` is still a listener or a connection. Replacing it would leave its port taken with nobody to release it.
fn holds_connection(held: Option<tcp::TcpHandle>) -> bool {
    !cfg!(feature = "tcp-relisten-leak-canary") && held.is_some_and(|h| h.state() != tcp::TcpState::Closed)
}

/// Hand listener `h` to `fd` unless the socket changed, or closed, while the port was being taken.
fn install_listener(fd: i32, kind: SockKind, held: Option<tcp::TcpHandle>, h: tcp::TcpHandle) -> i32 {
    unlocked_gap(fd);
    let installed = match SOCKS.lock().get_mut(fd) {
        Some(s) if s.kind == kind && s.tcp == held => {
            s.slot = h.slot() as i32;
            s.tcp  = Some(h);
            true
        }
        _ => false,
    };
    if installed { return 0; }
    h.close();
    -1
}

/// Accept one connection. A new fd, or -1 if none is ready.
pub fn socket_accept(fd: i32) -> i32 {
    socket_accept_owned(fd, SOCK_OWNER_KERNEL)
}

/// What accept returns when a connection waits and `owner` can hold no more sockets, or the table is full: `TableFull`. The connection stays in the listener's queue.
pub const ACCEPT_NO_SOCKET: i32 = -(azos_abi::error::Status::TableFull as i32);

/// Accept and stamp the new socket with `owner`, the accepting task, not the recycled slot and not whoever later polls. This stamps only. The caller checks permission to accept.
/// The socket is made first and counts against `owner`'s share: a connection taken with no socket to hold it would keep its slot with nobody to close it.
pub fn socket_accept_owned(fd: i32, owner: u32) -> i32 {
    let (listener, port, v6, listens_for) = {
        let t = SOCKS.lock();
        let Some(s) = t.get(fd) else { return -1 };
        if s.kind != SockKind::Tcp { return -1; }
        // Bound but not listening: it received nothing.
        let Some(l) = s.tcp else { return -1 };
        (l, s.local.port, s.v6, s.owner)
    };
    // Asked first, so a poll of an empty queue makes no socket.
    if !listener.has_waiting() { return -1; }
    let made = socket_create_owned(if v6 { SocketKind::TCP6 } else { SocketKind::TCP4 }, owner);
    if made < 0 {
        if cfg!(feature = "tcp-accept-loses-canary") { listener.accept_next(); }
        return ACCEPT_NO_SOCKET;
    }
    let Some(id) = connect_claim(made, v6) else { return -1 };
    let Some(h) = listener.accept_next() else {
        socket_close(made);
        return -1;
    };
    let peer = match h.peer() {
        Some((tcp::IpAddr::V4(a), p)) => WireAddr::V4(SockAddr::v4(a, p)),
        Some((tcp::IpAddr::V6(a), p)) => WireAddr::V6(SockAddr6 { port: p, addr: a }),
        // Reset since: the reader learns it from the connection.
        None if v6 => WireAddr::V6(SockAddr6 { port: 0, addr: [0; 16] }),
        None => WireAddr::V4(SockAddr::v4([0; 4], 0)),
    };
    if !accept_install(made, id, h, &peer, port) {
        // The owner ended while the connection was being taken.
        h.abort();
        return -1;
    }
    // A connection a peer opened is held to the owner's envelope as a dial of its own is, and to that of whoever owns the listener: the peer's class is asked once.
    if let (Err(e), false) = (egress_admitted(Use::by(made, listens_for, 0), &peer), cfg!(feature = "accept-ungated-canary")) {
        socket_close(made);
        return e;
    }
    made
}

/// The peer of connection `fd`; the unspecified address for one that was reset before it was taken.
pub fn socket_peer(fd: i32) -> Option<WireAddr> {
    SOCKS.lock().get(fd).map(|s| if s.v6 { WireAddr::V6(s.remote6) } else { WireAddr::V4(s.remote) })
}

/// A tag of the network `peer` is in, for the program whose root Domain is `program`, which may compare networks and not learn an address: that of its
/// IPv4 address, or of the first 64 bits of its IPv6 one, which one host may have all of. 0 for no program, and while the pool has no seed.
pub fn network_tag(program: u32, peer: &WireAddr) -> u64 {
    match peer {
        WireAddr::V4(a) => tcp::peer_tag::peer_tag(program, &a.addr),
        WireAddr::V6(a) => tcp::peer_tag::peer_tag(program, &a.addr[..8]),
    }
    .unwrap_or(0)
}

/// [`connect_install`] for a connection a listener on `port` received.
fn accept_install(fd: i32, id: u32, h: tcp::TcpHandle, peer: &WireAddr, port: u16) -> bool {
    if !connect_install(fd, id, h, peer) { return false; }
    if let Some(s) = SOCKS.lock().get_mut(fd).filter(|s| s.attempt == id) {
        s.attempt = 0;
        s.local.port = port;
    }
    true
}

/// Non-blocking: queue the SYN and return in `SynSent`. Waiting here would busy-spin a hart through the handshake. Userspace uses [`socket_connect_with_yield`].
pub fn socket_connect(u: impl Into<Use>, addr: &SockAddr, src_port: u16) -> i32 {
    let u = u.into();
    // UDP connect names the peer so `send` works. This ABI's `sendto` carries no address, so connect is the only way to name one.
    if socket_kind(u.fd) == Some(SockKind::Udp) {
        return udp_connect(u, &WireAddr::V4(*addr));
    }

    match tcp_connect_open(u, &WireAddr::V4(*addr), || tcp::TcpHandle::connect(addr.addr, addr.port, src_port)) {
        Ok(_) => 0,
        Err(e) => e,
    }
}

/// Claim `fd` for one connect: the attempt id, or `None` when it is not a stream socket of that family, or a connection or another connect holds it. A connection that ended (a handshake nobody looked at, a peer's reset) is replaced.
fn connect_claim(fd: i32, v6: bool) -> Option<u32> {
    let (kind, is_v6, attempt, held) = {
        let t = SOCKS.lock();
        let s = t.get(fd)?;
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
    let i = t.index(fd)?;
    let s = &t.sockets[i];
    if s.kind != SockKind::Tcp || s.attempt != attempt || s.tcp != held { return None; }
    let id = t.next_attempt();
    let s = &mut t.sockets[i];
    s.attempt = id;
    s.tcp     = None;
    s.slot    = -1;
    Some(id)
}

/// Attempt `id` ends without a connection: `fd` may connect again.
fn connect_unclaim(fd: i32, id: u32) {
    if let Some(s) = SOCKS.lock().get_mut(fd).filter(|s| s.attempt == id) { s.attempt = 0; }
}

/// Hand `h` to `fd` if attempt `id` still holds it. False when the socket was closed or claimed again while the SYN left.
fn connect_install(fd: i32, id: u32, h: tcp::TcpHandle, to: &WireAddr) -> bool {
    let mut t = SOCKS.lock();
    let Some(s) = t.get_mut(fd).filter(|s| s.attempt == id) else { return false };
    s.slot = h.slot() as i32;
    s.tcp  = Some(h);
    match to {
        WireAddr::V4(a) => s.remote = *a,
        WireAddr::V6(a) => s.remote6 = *a,
    }
    true
}

/// Claim `fd`, ask the egress gate, open the connection with `open` and hand it to `fd`. The claim is taken before the SYN leaves: a loopback or another hart can end the handshake, or close and reuse the socket, before `open` returns.
fn tcp_connect_open(u: Use, to: &WireAddr, open: impl FnOnce() -> Option<tcp::TcpHandle>) -> Result<(u32, tcp::TcpHandle), i32> {
    let fd = u.fd;
    let Some(id) = connect_claim(fd, to.v6()) else { return Err(-1) };
    if let Err(e) = egress_admitted(u, to) {
        connect_unclaim(fd, id);
        return Err(e);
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
fn udp_claim(fd: i32, v6: bool) -> Option<u32> {
    let mut t = SOCKS.lock();
    let i = t.index(fd)?;
    let s = &t.sockets[i];
    if s.kind != SockKind::Udp || s.v6 != v6 || s.attempt != 0 { return None; }
    let id = t.next_attempt();
    t.sockets[i].attempt = id;
    Some(id)
}

/// A free port from the ephemeral draw, bound for `v6`: its datagram slot and the port. A port some socket bound by number holds is skipped.
fn udp_bind_ephemeral(v6: bool) -> Option<(udp::UdpHandle, u16)> {
    (0..UDP_EPHEMERAL_TRIES).find_map(|_| {
        let port = ephemeral_port();
        udp::bind_handle(port, v6, false).map(|h| (h, port))
    })
}

/// The port `fd` sends from: the one it has, or an ephemeral one bound now, which it keeps. Drawn with `SOCKS` released, as [`udp_connect`] draws it: the bind that came first stands.
fn udp_source(fd: i32) -> Option<udp::UdpHandle> {
    let has = SOCKS.lock().get(fd).filter(|s| s.slot >= 0).map(|s| s.udp());
    if has.is_some() { return has; }
    let (h, port) = udp_bind_ephemeral(false)?;
    let mut t = SOCKS.lock();
    let first = match t.get_mut(fd) {
        Some(s) if s.slot < 0 => {
            s.set_udp(h, SockAddr::v4([0; 4], port));
            return Some(h);
        }
        s => s.map(|s| s.udp()),
    };
    drop(t);
    udp::unbind(h);
    first
}

/// `connect` on a datagram socket: fix its peer, binding an ephemeral port first when it has none (demanding a prior `bind` would force userspace to invent one). The claim holds `fd` while the port is drawn with `SOCKS` released: a socket closed and made again in between gets neither the port nor the peer.
fn udp_connect(u: Use, to: &WireAddr) -> i32 {
    let fd = u.fd;
    let Some(id) = udp_claim(fd, to.v6()) else { return -1 };
    if let Err(e) = egress_admitted(u, to) {
        connect_unclaim(fd, id);
        return e;
    }
    let unbound = SOCKS.lock().get(fd).is_some_and(|s| s.slot < 0);
    let fresh = if unbound {
        let Some(b) = udp_bind_ephemeral(to.v6()) else {
            connect_unclaim(fd, id);
            return -1;
        };
        Some(b)
    } else {
        None
    };
    let mut t = SOCKS.lock();
    let Some(s) = t.get_mut(fd).filter(|s| s.attempt == id) else {
        drop(t);
        if let Some((h, _)) = fresh { udp::unbind(h); }
        return -1;
    };
    let spare = fresh.filter(|_| s.slot >= 0).map(|(h, _)| h);
    s.attempt = 0;
    if let (Some((h, port)), None) = (fresh, spare) {
        s.set_udp(h, if to.v6() { SockAddr { family: FAMILY_V6, port, addr: [0; 4] } } else { SockAddr::v4([0; 4], port) });
    }
    match to {
        WireAddr::V4(a) => {
            s.remote = *a;
            udp::connect_peer(s.udp(), a.addr, a.port);
        }
        WireAddr::V6(a) => {
            s.remote6 = *a;
            udp::connect_peer6(s.udp(), a.addr, a.port);
        }
    }
    drop(t);
    if let Some(h) = spare { udp::unbind(h); }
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
    u: impl Into<Use>,
    addr: &SockAddr,
    src_port: u16,
    deadline: u64,
    mut yield_fn: F,
) -> i32 {
    let u = u.into();
    // UDP has no handshake to wait for, so there is nothing to yield for.
    if socket_kind(u.fd) == Some(SockKind::Udp) {
        return socket_connect(u, addr, src_port);
    }

    let open = || tcp::TcpHandle::connect_with_yield(addr.addr, addr.port, src_port, &mut yield_fn);
    match tcp_connect_open(u, &WireAddr::V4(*addr), open) {
        Ok((id, h)) => await_handshake(u.fd, id, h, deadline, &mut yield_fn),
        Err(e) => e,
    }
}

/// Dial an IPv6 stream socket and wait. No ARP step: IPv6 frames leave without a neighbour lookup (`ethernet::send_ipv6`).
pub fn socket_connect6_with_yield<F: FnMut()>(
    u: impl Into<Use>,
    addr: &SockAddr6,
    src_port: u16,
    deadline: u64,
    mut yield_fn: F,
) -> i32 {
    let u = u.into();
    if !socket_is_v6(u.fd) { return -1; }
    if socket_kind(u.fd) == Some(SockKind::Udp) {
        return udp_connect(u, &WireAddr::V6(*addr));
    }
    match tcp_connect_open(u, &WireAddr::V6(*addr), || tcp::TcpHandle::connect(addr.addr, addr.port, src_port)) {
        Ok((id, h)) => await_handshake(u.fd, id, h, deadline, &mut yield_fn),
        Err(e) => e,
    }
}

/// `NODE_CONNECT` for either family.
pub fn socket_connect_wire_with_yield<F: FnMut()>(u: impl Into<Use>, addr: &WireAddr, src_port: u16, deadline: u64, yield_fn: F) -> i32 {
    match addr {
        WireAddr::V4(a) => socket_connect_with_yield(u, a, src_port, deadline, yield_fn),
        WireAddr::V6(a) => socket_connect6_with_yield(u, a, src_port, deadline, yield_fn),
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
fn await_handshake<F: FnMut()>(fd: i32, id: u32, h: tcp::TcpHandle, deadline: u64, yield_fn: &mut F) -> i32 {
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
pub fn socket_connect_start(u: impl Into<Use>, addr: &WireAddr) -> i32 {
    let u = u.into();
    match (socket_kind(u.fd), addr) {
        (Some(SockKind::Udp), WireAddr::V4(a)) => socket_connect(u, a, 0),
        (Some(SockKind::Tcp), _) => {
            let open = || match addr {
                WireAddr::V4(a) => tcp::TcpHandle::connect(a.addr, a.port, 0),
                WireAddr::V6(a) => tcp::TcpHandle::connect(a.addr, a.port, 0),
            };
            match tcp_connect_open(u, addr, open) {
                Ok((id, h)) => match finish_connect(u.fd, id, h) {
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
    match attempt_conn(fd, attempt) {
        None => -1,
        Some(None) => CONNECT_PENDING,
        Some(Some(h)) => finish_connect(fd, attempt, h),
    }
}

/// `Some` while `attempt` holds `fd`: its connection, `None` before the SYN send returned.
fn attempt_conn(fd: i32, attempt: u32) -> Option<Option<tcp::TcpHandle>> {
    let t = SOCKS.lock();
    let s = t.get(fd)?;
    (attempt != 0 && s.kind == SockKind::Tcp && s.attempt == attempt).then_some(s.tcp)
}

fn connect_progress(h: tcp::TcpHandle) -> i32 {
    match h.state() {
        tcp::TcpState::Established | tcp::TcpState::CloseWait => 0,
        tcp::TcpState::SynSent | tcp::TcpState::SynRcvd => CONNECT_PENDING,
        _ => -1,
    }
}

fn finish_connect(fd: i32, id: u32, h: tcp::TcpHandle) -> i32 {
    let result = connect_progress(h);
    if result < 0 { forget_connect(fd, id, h); }
    result
}

/// Drop `h` from `fd` only if attempt `id` still holds it there, and give its slot back.
fn forget_connect(fd: i32, id: u32, h: tcp::TcpHandle) {
    if let Some(s) = SOCKS.lock().get_mut(fd).filter(|s| s.attempt == id && s.tcp == Some(h)) {
        s.tcp = None;
        s.slot = -1;
        s.attempt = 0;
    }
    h.close();
}

/// Give up `attempt` if it is still `fd`'s connect and in its handshake. The slot goes back and the socket may connect again. An established connection, or a later attempt, is left as it is.
pub fn socket_connect_abort(fd: i32, attempt: u32) {
    if let Some(Some(h)) = attempt_conn(fd, attempt) {
        if matches!(h.state(), tcp::TcpState::SynSent | tcp::TcpState::SynRcvd) {
            forget_connect(fd, attempt, h);
        }
    }
}

pub fn socket_listen(fd: i32, port: u16) -> i32 {
    let (kind, v6, node_only, held) = {
        let t = SOCKS.lock();
        let Some(s) = t.get(fd) else { return -1 };
        (s.kind, s.v6, s.node_only, s.tcp)
    };
    if kind != SockKind::Tcp || holds_connection(held) { return -1; }
    let Some(h) = tcp::TcpHandle::listen_with_backlog(port, v6, node_only, 0) else { return -1 };
    install_listener(fd, kind, held, h)
}

/// [`socket_send`], but the TCP layer may yield while it resolves the peer's MAC. The closure keeps this crate scheduler-agnostic. UDP goes straight through.
pub fn socket_send_with_yield<F: FnMut()>(u: impl Into<Use>, data: &[u8], yield_fn: F) -> i32 {
    let u = u.into();
    let (kind, slot, h) = {
        let t = SOCKS.lock();
        let Some(s) = t.get(u.fd) else { return -1 };
        (s.kind, s.slot, s.tcp)
    };
    if slot < 0 { return -1; }
    if kind != SockKind::Tcp { return socket_send(u, data); }
    if let Err(e) = egress_still_admitted(u) { return e; }
    h.map_or(-1, |h| {
        tcp::label_sent(h, u.label);
        cut_named(h, h.send_data_with_yield(data, yield_fn))
    })
}

fn send_stream(u: Use, h: tcp::TcpHandle, data: &[u8]) -> i32 {
    tcp::label_sent(h, u.label);
    cut_named(h, h.send_data(data))
}

/// A stream send's answer `n` on connection `h`: the bare refusal of a connection the stack cut says how, `PeerReset` for a
/// reset it took and `PeerLost` for a peer that stopped answering.
fn cut_named(h: tcp::TcpHandle, n: i32) -> i32 {
    use azos_abi::error::Status;
    if n != -1 { return n; }
    match tcp::end::of(h) {
        Some(tcp::end::End::Reset) => -(Status::PeerReset as i32),
        Some(tcp::end::End::Lost) => -(Status::PeerLost as i32),
        None => n,
    }
}

pub fn socket_send(u: impl Into<Use>, data: &[u8]) -> i32 {
    let u = u.into();
    let fd = u.fd;
    let (kind, slot, h, port) = {
        let t = SOCKS.lock();
        let Some(s) = t.get(fd) else { return -1 };
        (s.kind, s.slot, s.tcp, s.udp())
    };
    if slot < 0 { return -1; }
    if matches!(kind, SockKind::Tcp | SockKind::Udp) {
        if let Err(e) = egress_still_admitted(u) { return e; }
    }
    match kind {
        SockKind::Tcp => h.map_or(-1, |h| send_stream(u, h, data)),
        // Destination is the peer `connect` fixed: this ABI's `sendto` carries none.
        SockKind::Udp if socket_is_v6(fd) => {
            let Some((peer, local)) = SOCKS.lock().get(fd).map(|s| (s.remote6, s.local.port)) else { return -1 };
            if peer.port == 0 { return -1; }
            match ipv6::udpv6_send(&peer.addr, local, peer.port, data) {
                r if r < 0 => r,
                _ => data.len() as i32,
            }
        }
        SockKind::Udp => {
            let Some(remote) = SOCKS.lock().get(fd).map(|s| s.remote) else { return -1 };
            if remote.port == 0 || remote.addr == [0, 0, 0, 0] {
                // No prior `connect`: nowhere to send. Refuse rather than emit to 0.0.0.0:0.
                return -1;
            }
            // `udp::sendto` returns 0 on success; `send` returns bytes sent.
            match udp::sendto_labeled(port, &remote.addr, remote.port, data, u.label) {
                r if r < 0 => r,
                _ => data.len() as i32,
            }
        }
        SockKind::Packet => packet_send(fd, data),
        _ => -1,
    }
}

/// Send to an explicit address (unconnected UDP). A datagram socket with no port takes one at its first send. TCP ignores the address: the connection fixes the peer, as POSIX does.
pub fn socket_sendto(u: impl Into<Use>, data: &[u8], dst: &SockAddr) -> i32 {
    let u = u.into();
    let fd = u.fd;
    let (kind, slot, h) = {
        let t = SOCKS.lock();
        let Some(s) = t.get(fd) else { return -1 };
        (s.kind, s.slot, s.tcp)
    };
    if slot < 0 && kind != SockKind::Udp { return -1; }
    match kind {
        // The same stream as `socket_send`, so the same question: naming an address is no way around the envelope.
        SockKind::Tcp => match egress_still_admitted(u) {
            Err(e) if !cfg!(feature = "sendto-stream-ungated-canary") => e,
            _ => h.map_or(-1, |h| send_stream(u, h, data)),
        },
        SockKind::Udp => {
            if socket_is_v6(fd) { return -1; }
            if dst.port == 0 || dst.addr == [0, 0, 0, 0] { return -1; }
            if let Err(e) = egress_admitted_v4(u, dst) { return e; }
            let Some(port) = udp_source(fd) else { return -1 };
            match udp::sendto_labeled(port, &dst.addr, dst.port, data, u.label) {
                r if r < 0 => r,
                // Bytes sent, not 0: same contract as `socket_send`.
                _ => data.len() as i32,
            }
        }
        // The frame names its own link and peer; there is no other address.
        SockKind::Packet => packet_send(fd, data),
        _ => -1,
    }
}

pub fn socket_is_v6(fd: i32) -> bool {
    SOCKS.lock().get(fd).is_some_and(|s| s.v6)
}

/// The largest payload of one datagram on any socket ([`socket_datagram_max`] is the one for a socket).
pub const DATAGRAM_PAYLOAD_MAX: usize = udp::MAX_PAYLOAD;

/// The largest payload one datagram on `fd` carries: the stack does not fragment.
pub fn socket_datagram_max(fd: i32) -> usize {
    if socket_is_v6(fd) { ipv6::IPV6_UDP_MAX_PAYLOAD } else { udp::MAX_PAYLOAD }
}

/// A datagram socket: the kind whose message may be empty.
pub fn socket_is_datagram(fd: i32) -> bool {
    socket_kind(fd) == Some(SockKind::Udp)
}

/// A datagram socket with no peer: each datagram it reads is a request of its own. A connected one reads answers to its own questions.
pub fn socket_takes_requests(fd: i32) -> bool {
    SOCKS.lock().get(fd).is_some_and(|s| s.kind == SockKind::Udp && s.remote.port == 0 && s.remote6.port == 0)
}

pub fn socket_recvfrom6(fd: i32, buf: &mut [u8], src: &mut SockAddr6) -> i32 {
    socket_recvfrom6_labeled(fd, buf, src).0
}

pub fn socket_recvfrom6_labeled(fd: i32, buf: &mut [u8], src: &mut SockAddr6) -> (i32, u32) {
    let Some(port) = SOCKS.lock().get(fd).filter(|s| s.kind == SockKind::Udp).map(|s| s.udp()) else { return (-1, 0) };
    let mut label = 0;
    let n = udp::recvfrom6_labeled(port, buf, &mut src.addr, &mut src.port, &mut label);
    (n, label)
}

pub fn socket_recvfrom(fd: i32, buf: &mut [u8], src: &mut SockAddr) -> i32 {
    socket_recvfrom_labeled(fd, buf, src).0
}

/// Bytes received and their provenance, determined by the receive path.
pub fn socket_recvfrom_labeled(fd: i32, buf: &mut [u8], src: &mut SockAddr) -> (i32, u32) {
    let mut label = 0;
    let n = recvfrom_inner(fd, buf, src, &mut label);
    (n, label)
}

fn recvfrom_inner(fd: i32, buf: &mut [u8], src: &mut SockAddr, label: &mut u32) -> i32 {
    let (kind, slot, bound) = {
        let t = SOCKS.lock();
        let Some(s) = t.get(fd) else { return -1 };
        (s.kind, s.slot, s.udp())
    };
    if slot < 0 { return -1; }
    match kind {
        SockKind::Udp => {
            let mut ip = [0u8; 4];
            let mut port = 0u16;
            let n = udp::recvfrom_labeled(bound, buf, &mut ip, &mut port, label);
            if n >= 0 {
                src.family = FAMILY_V4;
                src.addr = ip;
                src.port = port;
            }
            n
        }
        // The frame names its sender. `port` is the interface it came in on, as `socket_bind` takes it.
        SockKind::Packet => {
            let (n, ifindex) = packet_recv(fd, buf);
            if n > 0 {
                *label = LABEL_REMOTE;
                src.family = FAMILY_LINK;
                src.port = ifindex as u16;
            }
            n
        }
        // On TCP the sender is the connection's peer. Fill it from the socket instead of leaving zeros.
        SockKind::Tcp => {
            let n = recv_inner(fd, buf, label);
            if n > 0 { if let Some(s) = SOCKS.lock().get(fd) { *src = s.remote; } }
            n
        }
        _ => -1,
    }
}

pub fn socket_recv(fd: i32, buf: &mut [u8]) -> i32 {
    socket_recv_labeled(fd, buf).0
}

/// As [`socket_recv`], with the provenance of the bytes or datagram dequeued.
pub fn socket_recv_labeled(fd: i32, buf: &mut [u8]) -> (i32, u32) {
    let mut label = 0;
    let n = recv_inner(fd, buf, &mut label);
    (n, label)
}

fn recv_inner(fd: i32, buf: &mut [u8], label: &mut u32) -> i32 {
    let (kind, slot, h, port) = {
        let t = SOCKS.lock();
        let Some(s) = t.get(fd) else { return -1 };
        (s.kind, s.slot, s.tcp, s.udp())
    };
    if slot < 0 { return -1; }
    match kind {
        // `recv` decides "closed" under the lock it reads the ring with. Reading the state again after a 0 races a FIN and reports closed while bytes are still unread.
        SockKind::Tcp => {
            let Some(h) = h else { return -1 };
            tcp::recv_labeled(h, buf, label)
        }
        SockKind::Udp => udp::recv_labeled(port, buf, label),
        SockKind::Packet => {
            let n = packet_recv(fd, buf).0;
            if n > 0 { *label = LABEL_REMOTE; }
            n
        }
        SockKind::Free => -1,
    }
}

/// TCP connection ended, so a `recv` of -1 means the stream is over and not a refusal. Past the peer's FIN, reset, or close it stays true: no more data is coming.
pub fn socket_stream_ended(fd: i32) -> bool {
    let h = {
        let t = SOCKS.lock();
        let Some(s) = t.get(fd).filter(|s| s.kind == SockKind::Tcp) else { return false };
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
    /// An egress envelope of the owner or the caller does not reach the group.
    Refused,
}

/// Inside `224.0.0.0/4` and outside `224.0.0.0/24`. That block is the Local Network Control Block (RFC 5771 §4): `224.0.0.1` is joined implicitly, and the rest belong to routing protocols.
pub fn mcast_group_joinable(group: &[u8; 4]) -> bool {
    igmp::is_multicast(group) && !(group[0] == 224 && group[1] == 0 && group[2] == 0)
}

/// Join `group` on a UDP socket. A repeat join is a no-op: one IGMP reference per socket, and only the first holder sends a report.
/// The record and the reference are taken together under `SOCKS` (then `igmp`, which never takes `SOCKS`). The report goes out after the lock. A kernel owner is exempt from the per-task quota.
/// The report leaves for the group, so the egress envelopes are asked as for a datagram sent to it. The gate runs with no lock held, so the join takes
/// the membership only for the socket and the owner that were asked: the socket number carries the generation, and [`Socket::moves`] the owner.
pub fn socket_mcast_join(u: impl Into<Use>, group: &[u8; 4]) -> Result<(), McastError> {
    let u = u.into();
    let fd = u.fd;
    if !mcast_group_joinable(group) { return Err(McastError::BadGroup); }
    let asked = match SOCKS.lock().get(fd).map(|s| (s.kind, s.moves)) {
        Some((SockKind::Udp, moves)) => moves,
        Some((SockKind::Tcp | SockKind::Packet, _)) => return Err(McastError::NotUdp),
        Some((SockKind::Free, _)) | None => return Err(McastError::BadSocket),
    };
    match mcast_egress(u, group) {
        Err(-1) => return Err(McastError::BadSocket),
        Err(_) => return Err(McastError::Refused),
        Ok(()) => {}
    }
    let first = {
        let mut t = SOCKS.lock();
        let fd = t.index(fd).ok_or(McastError::BadSocket)?;
        match t.sockets[fd].kind {
            SockKind::Udp => {}
            SockKind::Tcp | SockKind::Packet => return Err(McastError::NotUdp),
            SockKind::Free => return Err(McastError::BadSocket),
        }
        if t.sockets[fd].moves != asked {
            return Err(McastError::Refused);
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
    if first { igmp::announce(group); }
    Ok(())
}

/// Leave `group`, giving back the reference its join took. Only a group this socket holds. The Leave goes out only when this was the last holder, and only if the envelopes reach the group:
/// the membership is given back either way, and a router that hears no Leave lets it lapse.
pub fn socket_mcast_leave(u: impl Into<Use>, group: &[u8; 4]) -> Result<(), McastError> {
    let u = u.into();
    let fd = u.fd;
    if !mcast_group_joinable(group) { return Err(McastError::BadGroup); }
    let last = {
        let mut t = SOCKS.lock();
        let s = t.get_mut(fd).ok_or(McastError::BadSocket)?;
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
    if last {
        if mcast_egress(u, group).is_ok() { igmp::withdraw(group) } else { super::rx_filter_changed() }
    }
    Ok(())
}

/// The egress envelopes asked about a membership message to `group`.
fn mcast_egress(u: Use, group: &[u8; 4]) -> Result<(), i32> {
    if cfg!(feature = "mcast-ungated-canary") {
        return Ok(());
    }
    egress_admitted_v4(u, &SockAddr::v4(*group, 0))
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
    /// The socket that holds the ring, by number. 0, which numbers no socket, is a free ring.
    fd:        i32,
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
            fd: 0, ethertype: 0, ifindex: 0, head: 0, count: 0,
            ring: [PacketFrame { len: 0, ifindex: 0, data: [0; ethernet::ETH_FRAME_MAX] };
                   PACKET_RX_SLOTS],
        }
    }

    fn wants(&self, ifindex: ip::IfIndex, et: u16) -> bool {
        self.fd != 0
            && (self.ifindex == 0 || self.ifindex == ifindex)
            && (self.ethertype == ETH_P_ALL as u16 || self.ethertype == et)
    }
}

/// Never held with `SOCKS`.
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
    let fd = make(SockKind::Packet, false, owner);
    if fd < 0 { return -1; }
    let taken = {
        let mut p = PACKETS.lock();
        p.iter().position(|x| x.fd == 0).inspect(|&i| {
            // Field by field: the ring is kilobytes, and a whole `PacketSock` here would sit on a task stack. Stale frames are unreachable behind `count`.
            p[i].fd = fd;
            p[i].ethertype = ethertype;
            p[i].ifindex = 0;
            p[i].head = 0;
            p[i].count = 0;
        })
    };
    let Some(ring) = taken else {
        socket_close(fd);
        return -1;
    };
    PACKET_OPEN.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    if let Some(s) = SOCKS.lock().get_mut(fd) { s.slot = ring as i32; }
    super::rx_filter_changed();
    fd
}

/// The ring socket `fd` holds.
fn packet_ring(p: &mut [PacketSock; PACKET_SOCKETS], fd: i32) -> Option<&mut PacketSock> {
    p.iter_mut().find(|s| s.fd != 0 && s.fd == fd)
}

fn packet_bind(fd: i32, ifindex: u16) -> i32 {
    let Ok(ifindex) = ip::IfIndex::try_from(ifindex) else { return -1 };
    if ifindex != 0 && ip::iface_get(ifindex).is_none() { return -1; }
    match packet_ring(&mut PACKETS.lock(), fd) {
        Some(p) => { p.ifindex = ifindex; 0 }
        None => -1,
    }
}

fn packet_release(fd: i32) {
    if let Some(p) = packet_ring(&mut PACKETS.lock(), fd) {
        p.fd = 0;
        p.count = 0;
        PACKET_OPEN.fetch_sub(1, core::sync::atomic::Ordering::Relaxed);
    }
    super::rx_filter_changed();
}

/// A packet socket is open: it may want any group.
pub fn packet_open() -> bool {
    PACKET_OPEN.load(core::sync::atomic::Ordering::Relaxed) != 0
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
fn packet_recv(fd: i32, buf: &mut [u8]) -> (i32, ip::IfIndex) {
    let mut p = PACKETS.lock();
    let Some(sock) = packet_ring(&mut p, fd) else { return (-1, 0) };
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
fn packet_send(fd: i32, frame: &[u8]) -> i32 {
    if frame.len() < ethernet::EthHdr::SIZE { return -1; }
    let mut src = [0u8; 6];
    src.copy_from_slice(&frame[6..12]);
    let et = u16::from_be_bytes([frame[12], frame[13]]);
    let (want_et, bound) = match packet_ring(&mut PACKETS.lock(), fd) {
        Some(s) => (s.ethertype, s.ifindex),
        None => return -1,
    };
    let Some(ifindex) = ip::iface_by_mac(&src) else { return -1 };
    if bound != 0 && bound != ifindex { return -1; }
    if want_et != ETH_P_ALL as u16 && want_et != et { return -1; }
    let Some(link) = ip::iface_get(ifindex) else { return -1 };
    if frame.len() > ethernet::EthHdr::SIZE + link.mtu as usize { return -1; }
    match ip::sent(super::net_raw_send(frame)) {
        r if r < 0 => r,
        _ => frame.len() as i32,
    }
}

/// Tear down the entry `find` names, asked with the table locked.
/// The entry leaves the table in that same lock hold, memberships included: a second close finds it free, and never a socket made there since. The transport close runs after it: `tcp::close` and `udp::unbind` take their own locks, and holding `SOCKS` across them would invert the order `net_poll` relies on.
fn close_entry(find: impl FnOnce(&SocketTable) -> Option<usize>) {
    let mut last = [false; MAX_MCAST_PER_SOCKET];
    let (old, fd) = {
        let mut t = SOCKS.lock();
        let Some(i) = find(&*t) else { return };
        let old = core::mem::replace(&mut t.sockets[i], Socket::new());
        for (g, last) in old.mcast.iter().zip(&mut last) {
            *last = *g != NO_GROUP && matches!(igmp::release(g), Ok(true));
        }
        let fd = SOCKET_ID.pack(i as u32, old.gen) as i32;
        (old, fd)
    };
    match old.kind {
        SockKind::Tcp => if let Some(h) = old.tcp { h.close() },
        SockKind::Udp => udp::unbind(old.udp()),
        SockKind::Packet => packet_release(fd),
        SockKind::Free => {}
    }
    for (g, last) in old.mcast.iter().zip(last) {
        if last { igmp::withdraw(g); }
    }
}

pub fn socket_close(fd: i32) {
    close_entry(|t| t.index(fd));
}

/// Close `fd` if it is `caller`'s. A holder that does not own it gives up its handle and leaves the socket open.
pub fn socket_close_by(fd: i32, caller: u32) {
    unlocked_gap(fd);
    close_entry(|t| t.index(fd).filter(|&i| t.sockets[i].owner == caller || cfg!(feature = "socket-guest-closes-canary")));
}

/// Close every socket `tid` owns. `NEXT_TID` wraps, so a leftover would pass to the next task with that TID and its slot would leak. [`SOCK_OWNER_KERNEL`] and [`SOCK_OWNER_NONE`] return immediately.
/// `tcp::close` may push one FIN, or drop it if ARP is unresolved, and does not yield. The last holder of a group sends an IGMP Leave. No lock is held across the transmit. `SOCKS` is unreachable from IRQ (`ip::handle` touches `TCP`, never this table).
pub fn socket_release_all(tid: u32) {
    if tid == SOCK_OWNER_KERNEL || tid == SOCK_OWNER_NONE { return; }
    for i in 0..MAX_SOCKETS {
        close_entry(|t| (t.sockets[i].kind != SockKind::Free && t.sockets[i].owner == tid).then_some(i));
    }
    close_orphans();
}

/// [`socket_give_back`] left a socket nobody owns. Stored under `SOCKS`, after the entry.
static ORPHANS: AtomicBool = AtomicBool::new(false);

/// Close the sockets that came back to a task that had ended.
fn close_orphans() {
    if !ORPHANS.swap(false, Ordering::AcqRel) { return; }
    for i in 0..MAX_SOCKETS {
        close_entry(|t| (t.sockets[i].kind != SockKind::Free && t.sockets[i].owner == SOCK_OWNER_NONE).then_some(i));
    }
}
