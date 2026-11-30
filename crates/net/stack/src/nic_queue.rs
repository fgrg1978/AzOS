// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A taken queue's frames go to [`Sink`] ([`pass`]), not to sockets, ARP, or IP.
//! The stack sends nothing on it ([`stack_may_send`]). [`QUEUES_PER_NIC`] is 1, so queue 0 is the whole NIC.
//! [`verdict`] refuses the primary and the link peer's egress. Both are `Rule::NicQueue` records.
//! Checked when the queue is taken: the NIC and the peer's route can change after the seed.

use crate::ip::{self, IfIndex, MAX_IFS, PRIMARY_IF};
use core::sync::atomic::{AtomicBool, Ordering};

/// One receive ring and one transmit ring on each NIC.
pub const QUEUES_PER_NIC: u8 = 1;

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

/// One frame and its monotonic stamp in ns, read at the driver. No lock of this crate is held. Must not block.
pub type Sink = fn(ifindex: IfIndex, frame: &[u8], stamp_ns: u64);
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

pub fn give_back(ifindex: IfIndex) {
    if let Some(t) = slot(ifindex) {
        t.store(false, Ordering::Release);
    }
}

#[inline]
pub fn stack_may_send(ifindex: IfIndex) -> bool {
    !taken(ifindex)
}

/// Monotonic ns for a frame crossing the driver boundary.
#[inline]
pub fn stamp_now() -> u64 {
    azos_abi::time::ticks_to_ns(azos_time::now(), azos_time::TIMER_FREQ)
}

/// Up to `budget` frames via `recv` (the NIC `reap_rx`). `None` when the stack still owns the interface.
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

#[cfg(not(target_os = "none"))]
pub fn reset_for_tests() {
    for t in TAKEN.iter() {
        t.store(false, Ordering::Release);
    }
    SINK.clear_for_tests();
    SINK_END.clear_for_tests();
    LINK_PEER.clear_for_tests();
}
