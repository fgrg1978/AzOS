// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A NIC queue on rings the program made. The kernel keeps a packed reference and the geometry, never an address, and re-resolves every step. A freed region ends the attachment.
//! Every index in the region is untrusted. Receive keeps its own head and reads only the tail. A full ring drops the newest frame. Transmit frames of one kick share a doorbell.
//! Attachment lock before the region lock, never across a driver call. A completion publishes only if `gen` is still the one the kick started from.
//! The attachment belongs to the capability it was made with: whoever holds that kicks and detaches, and it ends when the capability leaves its table ([`nicq_cap_event`]) or the NIC goes ([`nic_gone`]).

use azos_abi::cap::{ty, CapHandle, CapPerms};
use azos_abi::error::Status;
use azos_abi::invoke::{QUEUE_NICQ_ATTACH, QUEUE_NICQ_DETACH, QUEUE_NICQ_FILTER, QUEUE_NICQ_KICK};
use azos_abi::nic_queue::{self as nq, Desc};
use azos_caps::cap::{caveat, degraded_active, targets, Cap, CapError, Warrant};
use azos_caps::cap_store::{self, CapEvent};
use azos_net::nic_queue::{self as taken, Refusal, Stamp};
use azos_drv_api::net::NetError;
use azos_net::{IfIndex, MAX_IFS};
use azos_rings::region::{BytesProducer, Publish, RingSleep, RingStep, SlotInfo, SpscBytes, RING_HEAD, RING_SLOTS, SLOT_HDR_BYTES};
use azos_sync::SpinLock;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::devices::{ring_region, RegionRefusal};
use crate::invoke::{errno_cap, Call};

/// Bytes of one slot of either ring (`nic_queue::SLOT_BYTES`): the slot
/// header, the descriptor and the longest frame, a multiple of 8.
pub const SLOT_BYTES: u32 = nq::SLOT_BYTES;
const _: () = assert!(
    SLOT_HDR_BYTES + nq::SLOT_PAYLOAD <= SLOT_BYTES as usize && SLOT_BYTES % 8 == 0 && nq::RING_HEADER_BYTES == RING_SLOTS,
    "the slot geometry the ABI states is not the ring code's"
);

const _: () = assert!(nq::FRAME_MAX == azos_drv_api::net::ETH_FRAME_MAX, "a slot and a driver disagree on the longest frame");

/// The slots of a ring in a region of `bytes`: the most a power of two fits,
/// `None` below two.
fn slots_in(bytes: usize) -> Option<u32> {
    let room = bytes.checked_sub(SpscBytes::bytes(0, SLOT_BYTES))? / SLOT_BYTES as usize;
    if room < 2 {
        return None;
    }
    Some(1u32 << (usize::BITS - 1 - room.leading_zeros()).min(30))
}

fn view(base: usize, cap: u32) -> SpscBytes {
    SpscBytes { base, cap, slot_bytes: SLOT_BYTES }
}

/// The kernel's end of a queue's receive ring: the region (a packed reference,
/// no address), the slot count its size implies, and the producer with its own
/// head, sequence and counts.
pub struct RxRing {
    region: u32,
    cap: u32,
    prod: BytesProducer,
    /// A push asked for the reader's doorbell since the last ring.
    wake: bool,
}

impl RxRing {
    /// Lay the ring out in `region` of `bytes`: header zeroed, geometry
    /// written. `None` for a region too small for two slots, or one the kernel
    /// cannot touch as one piece.
    pub fn lay_out(region: u32, bytes: usize) -> Option<RxRing> {
        let cap = slots_in(bytes)?;
        let prod = azos_ipc::memobj::memobj_with_span_ref(region, SpscBytes::bytes(cap, SLOT_BYTES), |base| {
            BytesProducer::new(view(base, cap))
        });
        Some(RxRing { region, cap, prod: prod.ok()??, wake: false })
    }

    /// Push `desc`, then `frame` (cut to a slot). A full ring drops it (and
    /// counts it); `Err` when the region can no longer be touched.
    pub fn push(&mut self, desc: Desc, frame: &[u8], stamp_ns: u64) -> Result<(), ()> {
        let head = desc.encode();
        let frame = &frame[..frame.len().min(nq::FRAME_MAX)];
        let prod = &mut self.prod;
        let step = azos_ipc::memobj::memobj_with_span_ref(self.region, SpscBytes::bytes(self.cap, SLOT_BYTES), |base| {
            prod.rebase(base);
            prod.push_parts(stamp_ns, &head, frame)
        });
        match step {
            Ok(Some(p)) => {
                self.wake |= p == Publish::Wake;
                Ok(())
            }
            _ => Err(()),
        }
    }

    /// The region whose head word to wake, once, when a push since the last
    /// call found the reader announced asleep.
    pub fn take_wake(&mut self) -> Option<u32> {
        core::mem::take(&mut self.wake).then_some(self.region)
    }
}

/// The kernel's end of a queue's transmit ring: the region and its slot count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxRing {
    region: u32,
    cap: u32,
}

impl TxRing {
    /// Lay the ring out in `region` of `bytes`, as [`RxRing::lay_out`].
    pub fn lay_out(region: u32, bytes: usize) -> Option<TxRing> {
        let cap = slots_in(bytes)?;
        let laid = azos_ipc::memobj::memobj_with_span_ref(region, SpscBytes::bytes(cap, SLOT_BYTES), |base| {
            view(base, cap).init()
        });
        matches!(laid, Ok(Some(()))).then_some(TxRing { region, cap })
    }

    /// Slots of the ring.
    pub fn slots(&self) -> u32 {
        self.cap
    }

    /// Take the answered slot `done` off the ring and copy the next one into
    /// `buf` (none asked: `None`), leaving it there. The word to wake the
    /// producer on when it said it may be asleep, then the slot and its header.
    /// `Err` when the region can no longer be touched, or its head is no head of this ring.
    pub fn advance(
        &self,
        done: Option<u32>,
        buf: Option<&mut [u8; nq::SLOT_PAYLOAD]>,
    ) -> Result<(Option<usize>, Option<(u32, SlotInfo)>), ()> {
        let step = azos_ipc::memobj::memobj_with_span_ref(self.region, SpscBytes::bytes(self.cap, SLOT_BYTES), |base| {
            let ring = view(base, self.cap);
            let wake = done.and_then(|t| match ring.release(t) {
                RingStep::DoneWake { addr } => Some(addr - base),
                _ => None,
            });
            // The head is the program's word. One further ahead than the ring holds would name slots for ever.
            (ring.len() <= self.cap).then(|| (wake, buf.and_then(|b| ring.peek(b))))
        });
        step.ok().flatten().flatten().ok_or(())
    }

    /// Say on the ring whether anyone drains it: `true` when nobody does and it is empty, so the next push has to kick. `false`:
    /// it holds frames, and says nothing. A region that is gone has none.
    fn sleep(&self) -> bool {
        let r = azos_ipc::memobj::memobj_with_span_ref(self.region, SpscBytes::bytes(self.cap, SLOT_BYTES), |base| {
            view(base, self.cap).consumer_sleep()
        });
        r.ok().flatten() != Some(RingSleep::Retry)
    }

    /// Nobody drains the ring until its program kicks, whatever is on it.
    fn leave(&self) {
        let _ = azos_ipc::memobj::memobj_with_span_ref(self.region, SpscBytes::bytes(self.cap, SLOT_BYTES), |base| {
            view(base, self.cap).consumer_left()
        });
    }

    /// Someone drains the ring: a push needs no kick.
    fn wake(&self) {
        let _ = azos_ipc::memobj::memobj_with_span_ref(self.region, SpscBytes::bytes(self.cap, SLOT_BYTES), |base| {
            view(base, self.cap).consumer_woke()
        });
    }
}

/// What a transmit slot asks: its descriptor, and the frame when it may leave
/// from `mac`, or why not (`nq::REFUSED_*`). `len` is the slot header's
/// length, untrusted: one past the slot names a frame that was cut.
pub fn tx_frame(buf: &[u8; nq::SLOT_PAYLOAD], len: u32, mac: [u8; 6]) -> (Desc, Result<&[u8], u16>) {
    let n = (len as usize).min(nq::SLOT_PAYLOAD);
    let desc = Desc::decode(&buf[..n]).unwrap_or_default();
    let frame = &buf[nq::DESC_BYTES.min(n)..n];
    let unknown = desc.kind != nq::DESC_TX || desc.flags & !nq::TX_FLAGS != 0 || desc.aux != 0 || desc.tx_seq != 0;
    let r = if unknown && !cfg!(feature = "nicq-unknown-field-canary") {
        Err(nq::REFUSED_FIELD)
    } else if len as usize > nq::SLOT_PAYLOAD || frame.len() < nq::FRAME_MIN {
        Err(nq::REFUSED_LENGTH)
    } else if frame[6..12] != mac {
        Err(nq::REFUSED_SOURCE)
    } else {
        Ok(frame)
    };
    (desc, r)
}

/// One taken queue.
struct Attachment {
    /// The capability it was made with: the table that held it and what it names.
    table: usize,
    resource: u32,
    /// The thread that attached, for the records.
    by: u32,
    /// Which attachment of the interface this is (bumped by every attach, never 0).
    gen: u32,
    /// The stack gave the queue up; before that, only the attach may end it.
    taken: bool,
    mac: [u8; 6],
    rx: RxRing,
    tx: TxRing,
    /// A kick or the poller is draining the transmit ring.
    draining: bool,
    /// The poller drains the transmit ring too (`nic_queue::ATTACH_NEED_WAKEUP`).
    polled: bool,
    /// The last drain left the ring for a reason the poller does not watch ([`Left`]): it tries again when it runs next.
    held: bool,
    /// The last drain mostly refused ([`Left::Kick`]).
    refused: bool,
    /// When the authority it was made with ends, in ns of the monotonic clock. `u64::MAX`: never. No event says so.
    until: u64,
}

/// What [`drain`] left a transmit ring for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Left {
    /// A frame that comes.
    Push,
    /// Room in the NIC or the end of containment. Either wakes the poller.
    Room,
    /// Its program's next kick: most of what it held could not be sent, and the poller does not work for that.
    Kick,
}

/// When the authority of `w` ends.
fn deadline(w: &Warrant) -> u64 {
    let added = w.caveats.as_slice().iter().filter(|c| c.kind == caveat::EXPIRY).map(|c| c.arg);
    Some(w.expiry_ns).filter(|&t| t != 0).into_iter().chain(added).min().unwrap_or(u64::MAX)
}

fn passed(until: u64) -> bool {
    until != u64::MAX && Stamp::of(None).ns >= until
}

/// The attachments, by `ifindex - 1`, and the last generation each slot gave.
static ATTACHED: SpinLock<[(Option<Attachment>, u32); MAX_IFS]> = SpinLock::new([const { (None, 0) }; MAX_IFS]);

/// The generation of the attachment that may move frames, by `ifindex - 1`. 0: none, or its capability is gone and the queue is
/// not back with the stack yet ([`reap`]). Written under the attachment lock.
static LIVE: [AtomicU32; MAX_IFS] = [const { AtomicU32::new(0) }; MAX_IFS];

/// Interfaces whose attachment is `polled`, one bit each, so a poller with none looks no further.
static POLLED: AtomicU32 = AtomicU32::new(0);

fn live(i: usize, gen: u32) -> bool {
    LIVE[i].load(Ordering::Acquire) == gen
}

fn index(ifindex: IfIndex) -> Option<usize> {
    (ifindex as usize).checked_sub(1).filter(|i| *i < MAX_IFS)
}

/// The ops on a `ty::NIC_QUEUE` handle.
pub(crate) fn nicq_op(c: &mut Call) -> i64 {
    let (need, contained_ok) = match c.op {
        QUEUE_NICQ_ATTACH => (CapPerms::RW, false),
        QUEUE_NICQ_KICK | QUEUE_NICQ_FILTER => (CapPerms::WRITE, false),
        // Letting go is never an effect outside: a contained program may.
        QUEUE_NICQ_DETACH => (CapPerms::WRITE, true),
        _ => return crate::invoke::UNKNOWN_OP,
    };
    if matches!(c.op, QUEUE_NICQ_ATTACH | QUEUE_NICQ_KICK) {
        if let Err(e) = crate::rt_socket::rt_socket_open(c.tid) {
            return e;
        }
    }
    let handle = CapHandle::from_word(c.handle).unwrap_or(azos_abi::cap::CAP_NULL);
    let cap: Cap<targets::NicQueue> = Cap::from_raw(handle);
    // Under the table's lock: a row's grant carries an op mask, which a free could reuse under a reader without it.
    let r = cap_store::with_table(c.tid, |t| {
        if contained_ok { t.get_op_uncontained(cap, need, c.op) } else { t.get_op(cap, need, c.op) }
    });
    let resource = match r.unwrap_or(Err(CapError::Stale)) {
        Ok(res) => res,
        Err(e) => {
            crate::handlers::note_typed_denial_for(c.tid, ty::NIC_QUEUE, e);
            return errno_cap(e);
        }
    };
    if !azos_limits::NET_NIC_QUEUES {
        return Status::Unsupported.to_syscall_ret();
    }
    if !current(resource) {
        return errno_cap(CapError::Stale);
    }
    let ifindex = nq::ifindex_of(resource);
    match c.op {
        QUEUE_NICQ_ATTACH => match attach(c.tid, handle, resource, c.w[0], c.w[1], c.w[2]) {
            Ok((mac, granted)) => {
                c.rep[..3].copy_from_slice(&[
                    nq::mac_word(mac),
                    nq::geometry_word(nq::FRAME_MAX as u32, SLOT_BYTES),
                    nq::grant_word(nq::STAMP_SW | if azos_net::nic_queue_stamps(ifindex) { nq::STAMP_HW } else { 0 }, granted),
                ]);
                c.nrep = 3;
                0
            }
            Err(e) => e,
        },
        QUEUE_NICQ_KICK => kick(c.tid, ifindex),
        QUEUE_NICQ_FILTER => filter(c.tid, ifindex, c.w[0], c.w[1]),
        _ => detach(c.tid, ifindex),
    }
}

/// Does `resource` name the queue of the NIC its interface has now?
fn current(resource: u32) -> bool {
    let generation = nq::generation_of(resource);
    generation != nq::GENERATION_SPENT && generation == azos_net::ip::iface_generation(nq::ifindex_of(resource))
}

/// The errno of a region refusal.
fn errno_region(e: RegionRefusal) -> i64 {
    match e {
        RegionRefusal::NotARegion => Status::CapKind.to_syscall_ret(),
        RegionRefusal::Denied => Status::CapPerms.to_syscall_ret(),
        RegionRefusal::Swappable => Status::Invalid.to_syscall_ret(),
    }
}

/// The errno of a refused take.
fn errno_refusal(e: Refusal) -> i64 {
    match e {
        Refusal::NoNic | Refusal::NoQueue => Status::NoDevice.to_syscall_ret(),
        Refusal::Taken => Status::Busy.to_syscall_ret(),
        Refusal::Primary | Refusal::LinkPath => Status::Refused.to_syscall_ret(),
    }
}

/// [`QUEUE_NICQ_ATTACH`] with the capability `handle` of `tid`'s table, which names `resource`: the interface's MAC and the
/// flags granted, or the errno.
fn attach(tid: u32, handle: CapHandle, resource: u32, rx_raw: u64, tx_raw: u64, flags: u64) -> Result<([u8; 6], u64), i64> {
    if flags & !nq::ATTACH_FLAGS != 0 {
        return Err(Status::Invalid.to_syscall_ret());
    }
    let stale = || errno_cap(CapError::Stale);
    let cap: Cap<targets::NicQueue> = Cap::from_raw(handle);
    let (warrant, may_kick) = cap_store::with_table(tid, |t| {
        Some((t.warrant_of(handle)?, t.continues_op(cap, resource, CapPerms::WRITE, QUEUE_NICQ_KICK)))
    }).flatten().ok_or_else(stale)?;
    // The poller sends without the call that would ask every other caveat (a quota, a receipt): such a holder kicks.
    let unasked = may_kick && warrant.caveats.as_slice().iter().all(|c| matches!(c.kind, caveat::EXPIRY | caveat::OP_MASK));
    let granted = if azos_limits::NET_NICQ_NEED_WAKEUP && unasked { flags } else { 0 };
    let polled = granted & nq::ATTACH_NEED_WAKEUP != 0;
    let (ifindex, queue) = (nq::ifindex_of(resource), nq::queue_of(resource));
    let Some(i) = index(ifindex) else { return Err(Status::NoDevice.to_syscall_ret()) };
    // The frames of a taken interface go to its program, a signed stop's among them.
    if azos_common::envelope::setting_held(azos_common::envelope::StopSetting::Nic { ifindex }) {
        return Err(Status::Refused.to_syscall_ret());
    }
    let (Some(rx), Some(tx)) = (crate::caps::open_handle(tid, rx_raw).ok(), crate::caps::open_handle(tid, tx_raw).ok()) else {
        return Err(Status::Invalid.to_syscall_ret());
    };
    let (rx_region, rx_bytes) = ring_region(tid, rx, CapPerms::WRITE, azos_decision::numbers::RingSite::NicQueue).map_err(errno_region)?;
    let (tx_region, tx_bytes) = ring_region(tid, tx, CapPerms::READ, azos_decision::numbers::RingSite::NicQueue).map_err(errno_region)?;
    if rx_region == tx_region {
        return Err(Status::Invalid.to_syscall_ret());
    }
    // Lay both rings out (header zeroed, geometry written), each in one step
    // of its region; a region too small, or one the kernel cannot touch as one
    // piece, is refused.
    let (Some(rx), Some(tx)) = (RxRing::lay_out(rx_region, rx_bytes), TxRing::lay_out(tx_region, tx_bytes)) else {
        return Err(Status::Invalid.to_syscall_ret());
    };
    if polled {
        // Nobody drains it yet: the first push kicks.
        tx.sleep();
    }
    let table = cap_store::table_slot(tid).ok_or_else(stale)?;
    reap();
    // Booked before the take: the receive pass finds the attachment as soon as
    // the queue is taken, and no frame of it is lost to an empty slot.
    let gen = {
        let mut t = ATTACHED.lock();
        let (slot, last) = &mut t[i];
        if slot.is_some() {
            return Err(Status::Busy.to_syscall_ret());
        }
        *last = last.wrapping_add(1).max(1);
        *slot = Some(Attachment {
            table, resource, by: tid, gen: *last, taken: false, mac: [0; 6], rx, tx, draining: false, polled, held: false, refused: false,
            until: deadline(&warrant),
        });
        LIVE[i].store(*last, Ordering::Release);
        *last
    };
    let took = taken::take(tid, ifindex, queue);
    {
        let mut t = ATTACHED.lock();
        match (took, t[i].0.as_mut()) {
            (Ok(mac), Some(a)) => {
                (a.taken, a.mac) = (true, mac);
                if polled {
                    POLLED.fetch_or(1 << i, Ordering::AcqRel);
                }
            }
            _ => {
                LIVE[i].store(0, Ordering::Release);
                t[i].0 = None;
            }
        }
    }
    let mac = took.map_err(errno_refusal)?;
    // The capability or the NIC may have gone before the booking was there to be found.
    let held = cap_store::with_table(tid, |t| t.peek_stored(handle)).flatten().is_some_and(|(_, _, r)| r == resource);
    if !(held && live(i, gen) && current(resource)) {
        end(ifindex, Some(gen));
        return Err(stale());
    }
    Ok((mac, granted))
}

/// End the attachment of `ifindex` (when `gen` is given, only if it is still
/// that one): the queue goes back to the stack.
fn end(ifindex: IfIndex, gen: Option<u32>) {
    let Some(i) = index(ifindex) else { return };
    let ended = {
        let mut t = ATTACHED.lock();
        let slot = &mut t[i].0;
        match slot {
            Some(a) if a.taken && gen.map_or(true, |g| g == a.gen) => {
                if LIVE[i].swap(0, Ordering::AcqRel) != 0 && passed(a.until) {
                    record_gone(a);
                }
                POLLED.fetch_and(!(1 << i), Ordering::AcqRel);
                slot.take().is_some()
            }
            _ => false,
        }
    };
    if ended {
        taken::give_back(ifindex);
    }
}

/// Who attached `a`. 0 once that thread ended and a task of another Domain has its number: the attachment is its table's and outlives the thread.
fn attached_by(a: &Attachment) -> u32 {
    let reissued = azos_sched::tid_domain(a.by).is_some_and(|d| azos_sched::domain::index(d) != a.table);
    if reissued { 0 } else { a.by }
}

/// The authority `a` was made with ended.
fn record_gone(a: &Attachment) {
    azos_decision::record(
        azos_decision::Rule::NicQueue,
        azos_decision::Verdict::Deny,
        attached_by(a),
        [nq::ifindex_of(a.resource) as u64, nq::queue_of(a.resource) as u64, taken::WHY_AUTHORITY_GONE],
    );
}

/// A capability left a table (the kernel's `CapEventHook`, under that table's lock). The attachment made with it receives nothing
/// from here on, and hands the NIC no frame but the one a running drain is at. What the NIC already has still leaves. The network
/// poller gives the queue back ([`reap`]).
pub fn nicq_cap_event(e: CapEvent) {
    let (table, gone) = match e {
        CapEvent::Revoked { slot, kind, perms, resource } if kind == ty::NIC_QUEUE && perms.contains(CapPerms::RW) => (slot, Some(resource)),
        CapEvent::Moved { from, kind, resource, .. } if kind == ty::NIC_QUEUE => (from, Some(resource)),
        CapEvent::Wiped { slot } => (slot, None),
        _ => return,
    };
    let mut ended = false;
    let t = ATTACHED.lock();
    for (i, a) in t.iter().enumerate().filter_map(|(i, (a, _))| Some((i, a.as_ref()?))) {
        if a.table != table || gone.is_some_and(|r| r != a.resource) || LIVE[i].swap(0, Ordering::AcqRel) == 0 {
            continue;
        }
        ended = true;
        if gone.is_some() {
            record_gone(a);
        }
    }
    drop(t);
    if ended {
        azos_drv_api::net::kick_worker();
    }
}

/// Give back every queue whose capability is gone or expired. The network poller, once a pass.
pub fn reap() {
    for i in 0..MAX_IFS {
        let gen = ATTACHED.lock()[i].0.as_ref().filter(|a| !live(i, a.gen) || passed(a.until)).map(|a| a.gen);
        if let Some(g) = gen {
            end((i + 1) as IfIndex, Some(g));
        }
    }
}

/// The NIC of `ifindex` is gone and its generation passed: whoever held the queue does not hold the next one's.
pub fn nic_gone(ifindex: IfIndex) {
    end(ifindex, None);
}

/// What a descriptor says of `stamp`.
fn stamp_flag(stamp: Stamp) -> u8 {
    if stamp.hw { nq::STAMP_HW } else { nq::STAMP_SW }
}

/// The receive pass's sink (`azos_net::nic_queue::Sink`): one frame of a
/// taken queue, and its stamp.
pub fn rx_sink(ifindex: IfIndex, frame: &[u8], stamp: Stamp) {
    let Some(i) = index(ifindex) else { return };
    let gone = {
        let mut t = ATTACHED.lock();
        match t[i].0.as_mut() {
            Some(a) if !live(i, a.gen) || stamp.ns >= a.until => Some(a.gen),
            Some(a) => a.rx.push(Desc { kind: nq::DESC_RX, flags: stamp_flag(stamp), ..Desc::default() }, frame, stamp.ns)
                .is_err()
                .then_some(a.gen),
            None => None,
        }
    };
    if let Some(g) = gone {
        end(ifindex, Some(g));
    }
}

/// The receive pass is done with `ifindex` for now
/// (`azos_net::nic_queue::SinkEnd`): ring the reader if a push asked for it.
pub fn rx_end(ifindex: IfIndex) {
    let Some(i) = index(ifindex) else { return };
    let ring = {
        let mut t = ATTACHED.lock();
        t[i].0.as_mut().and_then(|a| a.rx.take_wake())
    };
    if let Some(region) = ring {
        crate::vdso_notify::notify_wake_kernel(region, RING_HEAD as u32, 1);
    }
}

/// A transmit ring its claimant alone drains, until [`drain`] is done with it.
struct Claim {
    i: usize,
    gen: u32,
    tx: TxRing,
    mac: [u8; 6],
    polled: bool,
    until: u64,
}

/// Claim the transmit ring of interface `i + 1` if its attachment is one `who` asks for.
fn claim(i: usize, who: impl FnOnce(&Attachment) -> bool) -> Result<Claim, Status> {
    let mut t = ATTACHED.lock();
    let Some(a) = t[i].0.as_mut().filter(|a| a.taken && who(a)) else { return Err(Status::NotFound) };
    if a.draining {
        return Err(Status::Busy);
    }
    a.draining = true;
    Ok(Claim { i, gen: a.gen, tx: a.tx, mac: a.mac, polled: a.polled, until: a.until })
}

/// [`QUEUE_NICQ_KICK`]: drain the transmit ring of the attachment made on `ifindex` from
/// `tid`'s capability table into the NIC.
fn kick(tid: u32, ifindex: IfIndex) -> i64 {
    let Some(i) = index(ifindex) else { return Status::NotFound.to_syscall_ret() };
    let table = cap_store::table_slot(tid);
    let c = match claim(i, |a| Some(a.table) == table) {
        Ok(c) => c,
        Err(e) => return e.to_syscall_ret(),
    };
    let (tx, polled) = (c.tx, c.polled);
    let (sent, left) = drain(c);
    // One frame is a program that sends now and then: its next push kicks again. More is load, and the poller takes the ring over
    // until it finds it empty.
    let handed = match left {
        Left::Push => sent > 1 || !tx.sleep(),
        Left::Room => true,
        Left::Kick => false,
    };
    if polled && handed {
        azos_drv_api::net::kick_worker();
    }
    sent
}

/// Drain the transmit rings the poller has ([`nq::ATTACH_NEED_WAKEUP`]). The network poller, after its receive pass. `true`: frames
/// left, so it looks again before it sleeps.
pub fn tx_pass() -> bool {
    let mut moved = false;
    for i in (0..MAX_IFS).filter(|i| POLLED.load(Ordering::Acquire) & (1 << i) != 0) {
        if let Ok(c) = claim(i, |a| a.polled) {
            c.tx.wake();
            let (sent, left) = drain(c);
            moved |= sent != 0 && left != Left::Kick;
        }
    }
    moved
}

/// The network poller is about to sleep: from here on a push on a ring it drains asks for a kick. `false`: a frame came meanwhile.
pub fn tx_sleep() -> bool {
    (0..MAX_IFS).filter(|i| POLLED.load(Ordering::Acquire) & (1 << i) != 0).all(|i| {
        let tx = ATTACHED.lock()[i].0.as_ref().filter(|a| a.taken && !a.held && !a.draining).map(|a| a.tx);
        tx.is_none_or(|tx| tx.sleep())
    })
}

/// Hand the frames of a claimed ring to the NIC and answer the slots that asked: how many it took, and what the rest waits for.
/// The poller has no call that checks the holder, so each frame asks for the authority and for containment again.
fn drain(c: Claim) -> (i64, Left) {
    let Claim { i, gen, tx, mac, polled, until } = c;
    let ifindex = (i + 1) as IfIndex;
    let mut left = Left::Push;
    let mut refusals = 0i64;
    let batch = if cfg!(feature = "nicq-no-batch-canary") { None } else { azos_net::nic_queue_batch_begin(ifindex) };
    let mut sent = 0i64;
    let mut wake_producer = None;
    let mut gone = false;
    let mut buf = [0u8; nq::SLOT_PAYLOAD];
    let mut answered = None;
    // One frame of a kick may wait for the NIC's stamp, so the caller waits once.
    let mut waited = false;
    // At most one ring's worth: a producer that keeps pushing cannot hold the
    // caller here. The last turn only takes the last answered slot off.
    for turns in (0..=tx.slots()).rev() {
        if !live(i, gen) || passed(until) {
            gone = true;
            break;
        }
        if degraded_active() {
            left = Left::Room;
        }
        let more = turns != 0 && left == Left::Push;
        let Ok((wake, slot)) = tx.advance(answered.take(), more.then_some(&mut buf)) else {
            gone = true;
            break;
        };
        wake_producer = wake.or(wake_producer);
        let Some((at, info)) = slot else { break };
        let (desc, frame) = tx_frame(&buf, info.len, mac);
        let wants_stamp = desc.flags & nq::TX_STAMP != 0;
        let mut stamp = Stamp::of(None);
        let mut ticket = None;
        let refused = match frame.map(|f| azos_net::nic_queue_send(ifindex, f, wants_stamp && !waited)) {
            Ok(Ok(t)) => {
                ticket = t;
                None
            }
            // The slot stays on the ring for the next kick.
            Ok(Err(NetError::QueueFull)) if !cfg!(feature = "nicq-full-nic-drops-canary") => {
                left = Left::Room;
                break;
            }
            Ok(Err(NetError::BadLength)) => Some(nq::REFUSED_LENGTH),
            Ok(Err(_)) => Some(nq::REFUSED_NIC),
            Err(why) => Some(why),
        };
        answered = Some(at);
        sent += refused.is_none() as i64;
        refusals += refused.is_some() as i64;
        if wants_stamp || refused == Some(nq::REFUSED_FIELD) {
            // A stamp is the departure time: the frame leaves now, not with
            // the rest of the kick.
            if refused.is_none() && !cfg!(feature = "nicq-no-stamp-flush-canary") {
                azos_net::nic_queue_flush(ifindex);
                waited |= ticket.is_some();
                if let Some(left) = ticket.and_then(|t| azos_net::nic_queue_left_at(ifindex, t)) {
                    stamp = Stamp::of(Some(left));
                }
            }
            let done = Desc {
                kind: nq::DESC_TX_DONE,
                flags: if refused.is_none() { stamp_flag(stamp) } else { nq::TX_REFUSED },
                aux: refused.unwrap_or(0),
                tx_seq: info.seq,
            };
            let mut t = ATTACHED.lock();
            if let Some(a) = t[i].0.as_mut().filter(|a| a.gen == gen) {
                gone |= a.rx.push(done, &[], stamp.ns).is_err();
            }
        }
        if gone {
            break;
        }
    }
    if let Some(nic) = batch.filter(|_| !cfg!(feature = "nicq-gated-close-canary") || taken::taken(ifindex)) {
        azos_net::nic_queue_batch_end(nic);
    }
    if left == Left::Push && refusals > sent {
        left = Left::Kick;
    }
    let mut twice = false;
    let rx_ring = {
        let mut t = ATTACHED.lock();
        t[i].0.as_mut().filter(|a| a.gen == gen).and_then(|a| {
            (a.draining, a.held) = (false, left != Left::Push);
            twice = core::mem::replace(&mut a.refused, left == Left::Kick);
            a.rx.take_wake()
        })
    };
    // Only now: until here a kick was told that whoever has the ring sees its push. What came meanwhile gets one more look.
    if polled && left == Left::Kick && !tx.sleep() {
        if twice {
            tx.leave();
        } else {
            left = Left::Push;
            if let Some(a) = ATTACHED.lock()[i].0.as_mut().filter(|a| a.gen == gen) {
                a.held = false;
            }
        }
    }
    if gone {
        end(ifindex, Some(gen));
    }
    if let Some(off) = wake_producer {
        crate::vdso_notify::notify_wake_kernel(tx.region, off as u32, 1);
    }
    if let Some(region) = rx_ring {
        crate::vdso_notify::notify_wake_kernel(region, RING_HEAD as u32, 1);
    }
    (sent, left)
}

/// [`QUEUE_NICQ_FILTER`]: join or leave the group `mac` on the attachment made on `ifindex` from `tid`'s capability table.
fn filter(tid: u32, ifindex: IfIndex, mac: u64, join: u64) -> i64 {
    let addr = nq::mac_of_word(mac);
    if mac >> 48 != 0 || addr[0] & 1 == 0 || addr == [0xff; 6] || join > 1 {
        return Status::Invalid.to_syscall_ret();
    }
    let table = cap_store::table_slot(tid);
    let held = index(ifindex).is_some_and(|i| {
        ATTACHED.lock()[i].0.as_ref().is_some_and(|a| a.taken && live(i, a.gen) && Some(a.table) == table)
    });
    if !held {
        return Status::NotFound.to_syscall_ret();
    }
    match taken::group(ifindex, addr, join == 1) {
        Ok(()) => 0,
        Err(taken::GroupError::Full) => Status::TableFull.to_syscall_ret(),
        Err(taken::GroupError::NotTaken | taken::GroupError::Absent) => Status::NotFound.to_syscall_ret(),
    }
}

/// [`QUEUE_NICQ_DETACH`]: give the attachment made on `ifindex` from `tid`'s capability table back.
fn detach(tid: u32, ifindex: IfIndex) -> i64 {
    let Some(i) = index(ifindex) else { return Status::NotFound.to_syscall_ret() };
    let table = cap_store::table_slot(tid);
    let gen = match ATTACHED.lock()[i].0.as_ref() {
        Some(a) if Some(a.table) == table => a.gen,
        _ => return Status::NotFound.to_syscall_ret(),
    };
    end(ifindex, Some(gen));
    0
}
