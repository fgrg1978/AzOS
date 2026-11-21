// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Interfaces whose NIC queue a ring-3 program took from the stack.
//!
//! The rings live in `azos_syscall::nicq`; this crate only changes what the
//! stack does while a queue is taken, and who may take one.
//!
//! A taken queue's frames go to the kernel's [`Sink`] ([`pass`]), stamped at
//! the driver boundary, not to packet sockets, ARP, or IP. The stack sends
//! nothing by it ([`stack_may_send`]); the taker sends with
//! `crate::nic_queue_send`. The address and routes stay; a send is refused as
//! if the NIC were gone.
//!
//! [`QUEUES_PER_NIC`] is 1, so queue 0 is the whole NIC. [`verdict`] requires a
//! NIC and a free queue, and refuses the primary (every kernel service) and
//! the link peer's egress (the e-stop). Those two refusals are
//! `Rule::NicQueue` records. The checks run at attach: a NIC and the peer's
//! route can change after the seed.

use crate::ip::{self, IfIndex, MAX_IFS, PRIMARY_IF};
use core::sync::atomic::{AtomicBool, Ordering};

/// Queues of every NIC the stack drives: one receive and one transmit ring.
pub const QUEUES_PER_NIC: u8 = 1;

/// Why a queue was not taken.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    /// The interface does not exist or has no NIC.
    NoNic,
    /// The NIC has no such queue.
    NoQueue,
    /// Another attachment holds it.
    Taken,
    /// It is the primary interface: the node's own stack runs on it.
    Primary,
    /// The route to the link peer (the e-stop's and the link's path) leaves
    /// by it.
    LinkPath,
}

impl Refusal {
    /// The `why` field of the `Rule::NicQueue` record (`Primary` and
    /// `LinkPath`, the refusals that protect the node); 0 for the others,
    /// which are not recorded.
    pub const fn code(self) -> u64 {
        match self {
            Refusal::Primary => 1,
            Refusal::LinkPath => 2,
            Refusal::NoNic | Refusal::NoQueue | Refusal::Taken => 0,
        }
    }
}

/// May queue `queue` of `ifindex` be taken?
///
/// `has_nic`: a NIC is attached. `taken`: an attachment holds it.
/// `link_egress`: the link peer's route (`None` if there is no peer or no route).
pub fn verdict(ifindex: IfIndex, queue: u8, has_nic: bool, taken: bool, link_egress: Option<IfIndex>) -> Result<(), Refusal> {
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

/// One received frame of a taken interface, and its stamp (ns of the
/// monotonic clock, read at the driver boundary). Runs in the receive pass,
/// with no lock of this crate held; it must not block.
pub type Sink = fn(ifindex: IfIndex, frame: &[u8], stamp_ns: u64);
/// The receive pass is done with a taken interface for now: the sink's
/// chance to ring its reader once for the frames it pushed.
pub type SinkEnd = fn(ifindex: IfIndex);
/// The address of the node's link peer, when it has one: the e-stop and the
/// link arrive from it.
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

/// Install the receive sink of the attachments and the link peer's address
/// (boot, once, before any task runs).
pub fn set_hooks(sink: Sink, end: SinkEnd, link_peer: LinkPeer) {
    SINK.set(sink);
    SINK_END.set(end);
    LINK_PEER.set(link_peer);
}

/// Taken interfaces, by `ifindex - 1`.
static TAKEN: [AtomicBool; MAX_IFS] = [const { AtomicBool::new(false) }; MAX_IFS];

fn slot(ifindex: IfIndex) -> Option<&'static AtomicBool> {
    TAKEN.get((ifindex as usize).checked_sub(1)?)
}

/// Is a queue of `ifindex` taken from the stack now?
#[inline]
pub fn taken(ifindex: IfIndex) -> bool {
    slot(ifindex).is_some_and(|t| t.load(Ordering::Acquire))
}

/// Take queue `queue` of `ifindex` for task `tid`. Returns the interface MAC.
///
/// From here the receive pass hands that interface's frames to the sink, and
/// the stack sends nothing by it. `tid` is the subject of a refusal record.
pub fn take(tid: u32, ifindex: IfIndex, queue: u8) -> Result<[u8; 6], Refusal> {
    let iface = ip::iface_get(ifindex).filter(|i| i.attached());
    let link_egress = LINK_PEER.get().and_then(|f| f()).and_then(|peer| ip::route(&peer)).map(|e| e.ifindex);
    let now_taken = taken(ifindex);
    let r = verdict(ifindex, queue, iface.is_some(), now_taken, link_egress);
    let r = match (r, iface, slot(ifindex)) {
        (Ok(()), Some(i), Some(t)) => match t.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => Ok(i.mac),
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

/// Give `ifindex` back to the stack.
pub fn give_back(ifindex: IfIndex) {
    if let Some(t) = slot(ifindex) {
        t.store(false, Ordering::Release);
    }
}

/// May the stack send a frame by `ifindex`? Not while its queue is taken.
#[inline]
pub fn stack_may_send(ifindex: IfIndex) -> bool {
    !taken(ifindex)
}

/// The stamp of a frame crossing the driver boundary now: ns of the
/// monotonic clock.
#[inline]
pub fn stamp_now() -> u64 {
    azos_abi::time::ticks_to_ns(azos_time::now(), azos_time::TIMER_FREQ)
}

/// Drain up to `budget` frames of a taken `ifindex` into the sink.
///
/// `recv` is the NIC's `reap_rx`. Returns how many were delivered, or `None`
/// when the stack still owns the interface. A taken queue's frame never
/// reaches packet sockets, ARP, or IP.
pub fn pass(ifindex: IfIndex, budget: usize, recv: &mut dyn FnMut(usize, &mut dyn FnMut(&[u8])) -> usize) -> Option<usize> {
    if cfg!(feature = "nic-queue-blind-canary") || !taken(ifindex) {
        return None;
    }
    let sink = SINK.get();
    let mut deliver = |frame: &[u8]| {
        let stamp = stamp_now();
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

/// Host-test hygiene: no interface taken, no hook installed.
#[cfg(not(target_os = "none"))]
pub fn reset_for_tests() {
    for t in TAKEN.iter() {
        t.store(false, Ordering::Release);
    }
    SINK.clear_for_tests();
    SINK_END.clear_for_tests();
    LINK_PEER.clear_for_tests();
}
