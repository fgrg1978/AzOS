// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A taken queue's frames go to [`Sink`] ([`pass`]), not to sockets, ARP, or IP.
//! The stack sends nothing on it ([`stack_may_send`]). [`QUEUES_PER_NIC`] is 1, so queue 0 is the whole NIC.
//! [`verdict`] refuses the primary and the link peer's egress. Both are `Rule::NicQueue` records.
//! Checked when the queue is taken: the NIC and the peer's route can change after the seed.

use crate::ip::{self, IfIndex, MAX_IFS, PRIMARY_IF};
use azos_sync::SpinLock;
use core::sync::atomic::{AtomicBool, Ordering};

/// One receive ring and one transmit ring on each NIC.
pub const QUEUES_PER_NIC: u16 = 1;

/// Why a queue was not taken.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    NoNic,
    NoQueue,
    Taken,
    /// The node's own stack runs on the primary interface.
    Primary,
    /// The route to the link peer (the e-stop and the link) leaves by it.
    LinkPath,
}

/// `why` of a `Rule::NicQueue` record that is no refusal: the holder's capability was revoked or moved, so its attachment ended.
pub const WHY_AUTHORITY_GONE: u64 = 3;

impl Refusal {
    /// `why` of a `Rule::NicQueue` record. `Primary` is 1, `LinkPath` is 2. The rest are 0 and are not recorded.
    pub const fn code(self) -> u64 {
        match self {
            Refusal::Primary => 1,
            Refusal::LinkPath => 2,
            Refusal::NoNic | Refusal::NoQueue | Refusal::Taken => 0,
        }
    }
}

/// `has_nic`: a NIC is attached. `taken`: an attachment holds it. `link_egress`: the peer's route, or `None`.
pub fn verdict(ifindex: IfIndex, queue: u16, has_nic: bool, taken: bool, link_egress: Option<IfIndex>) -> Result<(), Refusal> {
    if !has_nic {
        return Err(Refusal::NoNic);
    }
    if queue >= QUEUES_PER_NIC {
        return Err(Refusal::NoQueue);
    }
    if ifindex == PRIMARY_IF {
        return Err(Refusal::Primary);
    }
    if link_egress == Some(ifindex) {
        return Err(Refusal::LinkPath);
    }
    if taken {
        return Err(Refusal::Taken);
    }
    Ok(())
}

/// When a frame crossed, in ns of the monotonic clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub ns: u64,
    /// The NIC took it on the wire. Otherwise the kernel, at the driver.
    pub hw: bool,
}

impl Stamp {
    /// The NIC's (`at`), or else the kernel's, now.
    #[inline]
    pub fn of(at: Option<u64>) -> Stamp {
        let now = || azos_abi::time::ticks_to_ns(azos_time::now(), azos_time::TIMER_FREQ);
        Stamp { ns: at.unwrap_or_else(now), hw: at.is_some() }
    }
}

/// One frame and its stamp. No lock of this crate is held. Must not block.
pub type Sink = fn(ifindex: IfIndex, frame: &[u8], stamp: Stamp);
/// The receive pass is done with a taken interface. The sink rings its reader once.
pub type SinkEnd = fn(ifindex: IfIndex);
/// Address of the node's link peer, when it has one.
pub type LinkPeer = fn() -> Option<[u8; 4]>;

azos_common::ro_hook! {
    static SINK: Sink;
}
azos_common::ro_hook! {
    static SINK_END: SinkEnd;
}
azos_common::ro_hook! {
    static LINK_PEER: LinkPeer;
}

/// Install the sink and the link-peer hook. Once, at boot, before any task runs.
pub fn set_hooks(sink: Sink, end: SinkEnd, link_peer: LinkPeer) {
    SINK.set(sink);
    SINK_END.set(end);
    LINK_PEER.set(link_peer);
}

/// Taken interfaces, indexed by `ifindex - 1`.
static TAKEN: [AtomicBool; MAX_IFS] = [const { AtomicBool::new(false) }; MAX_IFS];

fn slot(ifindex: IfIndex) -> Option<&'static AtomicBool> {
    TAKEN.get((ifindex as usize).checked_sub(1)?)
}

#[inline]
pub fn taken(ifindex: IfIndex) -> bool {
    slot(ifindex).is_some_and(|t| t.load(Ordering::Acquire))
}

/// Take the queue. Frames then go to the sink and the stack sends nothing. `tid` is the subject of a refusal record.
pub fn take(tid: u32, ifindex: IfIndex, queue: u16) -> Result<[u8; 6], Refusal> {
    let iface = ip::iface_get(ifindex).filter(|i| i.attached());
    let link_egress = LINK_PEER.get().and_then(|f| f()).and_then(|peer| ip::route(&peer)).map(|e| e.ifindex);
    let now_taken = taken(ifindex);
    let r = verdict(ifindex, queue, iface.is_some(), now_taken, link_egress);
    let r = match (r, iface, slot(ifindex)) {
        (Ok(()), Some(i), Some(t)) => match t.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                super::rx_filter_changed();
                Ok(i.mac)
            }
            Err(_) => Err(Refusal::Taken),
        },
        (Ok(()), _, _) => Err(Refusal::NoNic),
        (Err(e), _, _) => Err(e),
    };
    if let Err(e) = r {
        if e.code() != 0 {
            azos_decision::record(
                azos_decision::Rule::NicQueue,
                azos_decision::Verdict::Refuse,
                tid,
                [ifindex as u64, queue as u64, e.code()],
            );
        }
    }
    r
}

pub fn give_back(ifindex: IfIndex) {
    if let Some(t) = slot(ifindex) {
        // The next holder starts with every group again.
        forget_groups(ifindex);
        t.store(false, Ordering::Release);
        super::rx_filter_changed();
    }
}

/// Groups one taken queue may name.
pub const MAX_GROUPS: usize = azos_limits::NET_NICQ_GROUPS as usize;

/// What the holder of a taken queue asked to receive.
#[derive(Clone, Copy)]
struct Named {
    macs: [[u8; 6]; MAX_GROUPS],
    n: usize,
    /// It named a group, so every other one stops. It stays so once the last is left.
    any: bool,
}

const NAMED_NONE: Named = Named { macs: [[0; 6]; MAX_GROUPS], n: 0, any: false };
static NAMED: SpinLock<[Named; MAX_IFS]> = SpinLock::new([NAMED_NONE; MAX_IFS]);

fn forget_groups(ifindex: IfIndex) {
    if let Some(g) = (ifindex as usize).checked_sub(1).filter(|i| *i < MAX_IFS) {
        NAMED.lock()[g] = NAMED_NONE;
    }
}

/// Why a group was not joined or left.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GroupError {
    NotTaken,
    /// [`MAX_GROUPS`] are joined.
    Full,
    /// Not joined, so not left.
    Absent,
}

/// The holder of `ifindex`'s queue joins the multicast group `mac`, or leaves it.
pub fn group(ifindex: IfIndex, mac: [u8; 6], join: bool) -> Result<(), GroupError> {
    if !taken(ifindex) {
        return Err(GroupError::NotTaken);
    }
    {
        let mut t = NAMED.lock();
        let g = &mut t[ifindex as usize - 1];
        match (join, g.macs[..g.n].iter().position(|m| *m == mac)) {
            (true, Some(_)) => return Ok(()),
            (true, None) if g.n == MAX_GROUPS => return Err(GroupError::Full),
            (true, None) => {
                g.macs[g.n] = mac;
                g.n += 1;
                g.any = true;
            }
            (false, Some(k)) => {
                g.n -= 1;
                g.macs[k] = g.macs[g.n];
            }
            (false, None) => return Err(GroupError::Absent),
        }
    }
    super::rx_filter_changed();
    Ok(())
}

/// The groups a taken queue receives. `None`: every one, its holder named none.
pub fn groups(ifindex: IfIndex) -> Option<([[u8; 6]; MAX_GROUPS], usize)> {
    let g = *NAMED.lock().get((ifindex as usize).checked_sub(1)?)?;
    g.any.then_some((g.macs, g.n))
}

#[inline]
pub fn stack_may_send(ifindex: IfIndex) -> bool {
    !taken(ifindex)
}

/// Up to `budget` frames via `recv` (the NIC `reap_rx`), each stamped by the NIC if it says when it `came`.
/// `None` when the stack still owns the interface.
pub fn pass(
    ifindex: IfIndex,
    budget: usize,
    came: &dyn Fn() -> Option<u64>,
    recv: &mut dyn FnMut(usize, &mut dyn FnMut(&[u8])) -> usize,
) -> Option<usize> {
    if cfg!(feature = "nic-queue-blind-canary") || !taken(ifindex) {
        return None;
    }
    let sink = SINK.get();
    let mac = ip::iface_get(ifindex).map(|i| i.mac);
    let mut deliver = |frame: &[u8]| {
        // Another host's frame, from a NIC that does not filter: seeing it takes the `PROMISC` class, which no grant gives.
        if let (Some(mac), Some(dst)) = (&mac, frame.first_chunk()) {
            if !super::ethernet::for_host(dst, mac) {
                ip::note_foreign_l2_drop();
                return;
            }
        }
        let stamp = Stamp::of(came());
        if let Some(f) = sink {
            f(ifindex, frame, stamp);
        }
    };
    let mut got = 0usize;
    while got < budget {
        let n = recv(budget - got, &mut deliver);
        if n == 0 {
            break;
        }
        got += n;
    }
    if got != 0 {
        if let Some(end) = SINK_END.get() {
            end(ifindex);
        }
    }
    Some(got)
}

#[cfg(not(target_os = "none"))]
pub fn reset_for_tests() {
    for t in TAKEN.iter() {
        t.store(false, Ordering::Release);
    }
    *NAMED.lock() = [NAMED_NONE; MAX_IFS];
    SINK.clear_for_tests();
    SINK_END.clear_for_tests();
    LINK_PEER.clear_for_tests();
}
