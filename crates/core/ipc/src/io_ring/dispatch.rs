// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One entry: shape, window and the opcode's effect.

use super::*;

/// What one SQ entry does in a pass: completes now, or parks.
pub(super) enum Step {
    Done(OpResult),
    /// An [`OP_FSYNC`] whose flush was already done: completes now, durable.
    Durable(i32),
    /// Parks; the `u32` is [`Parked::attempt`].
    Park(ParkedOn, u32),
    /// A block entry the request layer could not take (or, a read,
    /// [`BlockStart::Dirty`]): the worker runs it ([`io_ring_worker_pass`]).
    Handoff,
    /// The worker's: a block entry with no slot now. It stays at the head of its ring and is tried again.
    Held(Lacks),
    /// [`OP_SQPOLL_START`], admitted by seccomp; the pass decides the rest.
    StartSqpoll,
    /// [`OP_CANCEL`] with the tag it names: the pass owns the parked set.
    Cancel(u64),
    /// An accept that minted this handle word.
    Accepted(u64),
}

/// The slot a held block entry waits for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Lacks {
    /// One of the request layer's, which every ring shares.
    Layer,
    /// A parked slot of its own ring.
    Parked,
}

/// [`OP_NET_CONNECT`]: the request copied out of its window once, then the
/// connect started. A started handshake needs a parked slot to finish in, so
/// with none free the entry is refused before anything is started.
#[inline(never)]
fn dispatch_connect(
    sqe: &SqEntry,
    data: SharedWindow<'_>,
    ops: &IoRingOps,
    owner_tid: u32,
    label: u32,
    parked_free: bool,
    admitted: &Admitted,
) -> Step {
    use azos_abi::net::{ConnectReq, CONNECT_REQ_LEN};
    debug_assert_eq!(admitted.gate(), OpGate::Op(azos_abi::invoke::NODE_CONNECT));
    let (offset, len) = (sqe.param1 as usize, sqe.param2 as usize);
    let Some(win) = data.part(offset, len).filter(|_| len == CONNECT_REQ_LEN) else {
        return Step::Done(Err(IO_ERR_INVALID_PARAM));
    };
    let mut raw = [0u8; CONNECT_REQ_LEN];
    win.copy_out(&mut raw);
    let Ok(req) = ConnectReq::from_bytes(&raw) else {
        return Step::Done(Err(IO_ERR_INVALID_PARAM));
    };
    if !parked_free {
        return Step::Done(Err(IO_ERR_PARKED_FULL));
    }
    match (ops.net_connect)(owner_tid, sqe.handle(), &req, label) {
        Ok(a) if a > 0 => Step::Park(ParkedOn::Connect(sqe.handle(), req.deadline()), a as u32),
        r => Step::Done(r),
    }
}

/// Did a completion fail, for the entry linked after it: a negative word that
/// is not a handle, or a refusal.
#[inline(always)]
pub(super) const fn failed(result: i32, flags: u32) -> bool {
    result < 0 || flags & CQE_F_REFUSED != 0
}

/// [`dispatch_sqe`], plus the two opcodes that may complete later.
///
/// Every opcode but `OP_NOP` is admitted here, once, before its arm runs. A
/// wait resolves its capability on every look (in
/// [`IoRingOps::notify_word`]), a timer names no object. Whatever is decided
/// when an entry parks — the profile, the argument — is decided then, as a
/// blocking syscall decides at entry.
#[inline(always)]
pub(super) fn dispatch_entry(
    sqe: &SqEntry,
    data: SharedWindow<'_>,
    bufs: &mut RegBufSet,
    ops: &IoRingOps,
    owner_tid: u32,
    owner_priv: bool,
    may_block: bool,
    worker: bool,
    parked: u32,
    deadline: u64,
    limits: &Limits,
) -> Step {
    if !limits.allows(sqe.opcode) {
        (ops.note_denial)(owner_tid, ty::IORING);
        return Step::Done(Err(IO_ERR_RESTRICTED));
    }
    if !sqe_shape_ok(sqe) {
        return Step::Done(Err(IO_ERR_INVALID_PARAM));
    }
    if sqe.opcode == OP_NOP {
        return Step::Done(Ok(IO_OK));
    }
    if sqe.opcode == OP_CANCEL {
        return Step::Cancel(sqe.param0 as u64 | (sqe.param1 as u64) << 32);
    }
    if cfg!(feature = "ring-reserved-op-honoured-canary") && sqe.opcode == azos_abi::io_ring::OP_BUF_PROVIDE {
        return Step::Done(Ok(IO_OK));
    }
    let admitted = match admit_entry(ops, owner_tid, sqe.opcode) {
        Ok(a) => a,
        Err(e) => return Step::Done(Err(e)),
    };
    let by_slot;
    let sqe = if limits.by_list(sqe) {
        by_slot = match limits.named(sqe, ops, owner_tid) {
            Ok(e) => e,
            Err(e) => return Step::Done(Err(e)),
        };
        &by_slot
    } else {
        sqe
    };
    // Every opcode below `OP_TIMER` completes now: one compare, not a chain,
    // on the path every ring entry takes.
    if sqe.opcode < OP_TIMER {
        return Step::Done(dispatch_sqe(sqe, data, bufs, ops, owner_tid, deadline, &admitted, limits));
    }
    match sqe.opcode {
        OP_TIMER if sqe.param2 != 0 || sqe.param3 != 0 => clocked_timer(sqe, ops),
        OP_TIMER => {
            let deadline = sqe.param0 as u64 | (sqe.param1 as u64) << 32;
            if (ops.deadline_reached)(deadline) {
                Step::Done(Ok(1))
            } else {
                Step::Park(ParkedOn::Timer(deadline), 0)
            }
        }
        OP_NOTIFY_WAIT => match (ops.notify_word)(owner_tid, sqe.handle(), sqe.param1) {
            Err(e) => Step::Done(Err(e)),
            Ok(v) if v != sqe.param2 => Step::Done(Ok(1)),
            Ok(_) => Step::Park(ParkedOn::Word(sqe.handle(), sqe.param1, sqe.param2), 0),
        },
        OP_SQPOLL_START => Step::StartSqpoll,
        OP_BLOCK_READ | OP_BLOCK_WRITE => {
            let parked_free = parked < PARKED_SLOTS as u32;
            dispatch_block(limits.ring, sqe, data, bufs, ops, owner_tid, owner_priv, may_block, worker, parked_free, deadline, &admitted)
        }
        OP_NET_ACCEPT => match (ops.net_accept)(owner_tid, sqe.handle()) {
            Some(Ok(handle)) => Step::Accepted(handle),
            Some(Err(e)) => Step::Done(Err(e)),
            None => Step::Park(ParkedOn::Accept(sqe.handle()), 0),
        },
        OP_DOMAIN_WAIT => match (ops.child_note)(owner_tid, sqe.handle()) {
            Some(r) => Step::Done(r),
            None => Step::Park(ParkedOn::Child(sqe.handle()), 0),
        },
        OP_NET_CONNECT => {
            let parked_free = parked < RING_MAX_PARKED as u32;
            dispatch_connect(sqe, data, ops, owner_tid, left::entry_label(limits.ring, owner_tid), parked_free, &admitted)
        }
        OP_FSYNC => {
            let ticket = match (ops.file_fsync)(owner_tid, sqe.handle()) {
                Ok(t) => t,
                Err(e) => return Step::Done(Err(e)),
            };
            // The canary restores the synchronous answer: the entry completes
            // in the submit, durable or not.
            if cfg!(feature = "ioring-sync-fsync-canary") {
                return Step::Durable(0);
            }
            match (ops.fsync_done)(ticket) {
                Some(r) => Step::Durable(r),
                None => Step::Park(ParkedOn::Flush(ticket), 0),
            }
        }
        _ => Step::Done(dispatch_sqe(sqe, data, bufs, ops, owner_tid, deadline, &admitted, limits)),
    }
}

/// An [`OP_TIMER`] on a clock other than the monotonic one, with an interval, or to cancel on a step: converted to the monotonic clock now and on every look, so a step of the wall clock moves it.
#[inline(never)]
fn clocked_timer(sqe: &SqEntry, ops: &IoRingOps) -> Step {
    let target = sqe.param0 as u64 | (sqe.param1 as u64) << 32;
    let interval_us = sqe.param3;
    let flags = sqe.param2 & !TIMER_CLOCK_MASK;
    let too_fast = interval_us != 0 && (interval_us as u64) < azos_limits::PORT_TIMER_MIN_INTERVAL_US as u64;
    if flags & !TIMER_F_CANCEL_ON_STEP != 0 || too_fast || (interval_us != 0 && sqe.flags & SQE_F_LINK != 0) {
        return Step::Done(Err(IO_ERR_INVALID_PARAM));
    }
    let kind = (sqe.param2 & TIMER_CLOCK_MASK) as u8;
    let (off, now) = (ops.clock_now)();
    let Some(due) = off.mono_of(kind, target) else { return Step::Done(Err(IO_ERR_NO_OPS)) };
    if interval_us == 0 && now >= due {
        return Step::Done(Ok(1));
    }
    let cancel = if flags != 0 { TIMER_CANCEL_BIT } else { 0 };
    Step::Park(ParkedOn::Clocked(target, interval_us, kind as u16 | cancel), off.step_gen as u32)
}

/// Is the entry's shape one this ABI names, before anything else about it is
/// read: no flag bit outside `SQE_F_KNOWN`, a registered buffer
/// ([`SQE_F_FIXED`]) only on an opcode that moves bytes, an index
/// ([`SQE_F_SLOT`]) only on one that names a capability, and zero in every
/// field the opcode does not read (`azos_abi::io_ring::sqe_fields`), so a
/// later version can give each of them a meaning. A table read and six
/// compares on the path every entry takes. Canaries
/// `ioring-sqe-flags-unchecked-canary` (any flag bit passes) and
/// `ioring-sqe-params-unchecked-canary` (any field passes).
#[inline(always)]
fn sqe_shape_ok(sqe: &SqEntry) -> bool {
    use azos_abi::io_ring::{names_cap, sqe_fields, SQE_ADDR, SQE_F_KNOWN, SQE_P0, SQE_P1, SQE_P2, SQE_P3, SQE_REG};
    let fixed = sqe.flags & SQE_F_FIXED != 0;
    if fixed && !takes_fixed(sqe.opcode) || sqe.flags & SQE_F_SLOT != 0 && !names_cap(sqe.opcode) {
        return false;
    }
    if sqe.flags & !SQE_F_KNOWN != 0 && !cfg!(feature = "ioring-sqe-flags-unchecked-canary") {
        return false;
    }
    let set = if sqe.param0 != 0 { SQE_P0 } else { 0 }
        | if sqe.param1 != 0 { SQE_P1 } else { 0 }
        | if sqe.param2 != 0 { SQE_P2 } else { 0 }
        | if sqe.addr != 0 { SQE_ADDR } else { 0 }
        | if sqe.reg != 0 { SQE_REG } else { 0 }
        | if sqe.param3 != 0 { SQE_P3 } else { 0 };
    set & !sqe_fields(sqe.opcode, fixed) == 0 || cfg!(feature = "ioring-sqe-params-unchecked-canary")
}

/// Does opcode `op` take [`SQE_F_FIXED`]: the ones that move bytes between a
/// kernel object and a window of ring 3 memory. A block entry's `reg` is then
/// the slot, not a part of its sector ([`SqEntry::block_sector`]).
#[inline(always)]
const fn takes_fixed(op: u16) -> bool {
    azos_limits::IORING_REGBUFS
        && matches!(op, OP_NET_SEND | OP_NET_RECV | OP_FILE_READ | OP_FILE_WRITE | OP_BLOCK_READ | OP_BLOCK_WRITE)
}

/// Does the ring's owner hold an endpoint of the kernel-hosted interface `key`
/// carrying `badge` with the op class the entry needs? The badge is the
/// resource (a partition of the `block` interface), the rights
/// the op class: `READ` for a read (a WRITE-only grant must not read through the
/// ring), `WRITE` for an act. No containment step here (a write is refused after
/// the capability, so a task that does not hold the device learns nothing from
/// the degrade level).
fn ring_dev_ok(owner_tid: u32, owner_privileged: bool, key: u16, badge: u32, need_write: bool) -> bool {
    if owner_privileged {
        return true;
    }
    let need = if need_write { CapPerms::WRITE } else { CapPerms::READ };
    crate::cap_store::with_table(owner_tid, |t| {
        crate::endpoint::table_holds_host_badge_right_uncontained(t, key, badge, need)
    })
    .unwrap_or(false)
}

/// The place a file entry names: the word at `at` in the data buffer, copied once so ring 3 cannot change it after the
/// check. `None` for a word past the buffer or not aligned, one that names no place, and the shared place of a foreign
/// program, which is not a ring's.
fn file_place(data: SharedWindow<'_>, at: u16) -> Option<azos_abi::fs::Place> {
    use azos_abi::fs::Place;
    let win = data.part(at as usize, 8).filter(|_| at % 8 == 0)?;
    let mut word = [0u8; 8];
    win.copy_out(&mut word);
    Place::from_word(u64::from_le_bytes(word)).filter(|p| *p != Place::Cursor)
}

/// The bytes an entry's `param1`/`param2` name: a part of the ring's data
/// buffer, or, with [`SQE_F_FIXED`], of the registered buffer in slot `reg`.
/// `sink`: the kernel writes into it. A registered buffer must still be one the
/// kernel may reach for `owner_tid` ([`IoRingOps::buf_usable`]).
///
/// A registered buffer costs one slot read and the sink test: no user range is
/// validated, no page of ring 3 walked and no bytes bounced, which is what the
/// registration paid for once.
#[inline(always)]
fn sqe_window<'p>(
    owner_tid: u32,
    sqe: &SqEntry,
    data: SharedWindow<'p>,
    bufs: &'p RegBufSet,
    ops: &IoRingOps,
    sink: bool,
) -> Result<SharedWindow<'p>, i32> {
    let offset = sqe.param1 as usize;
    let len = sqe.param2 as usize;
    if sqe.flags & SQE_F_FIXED == 0 {
        return data.part(offset, len).ok_or(IO_ERR_INVALID_PARAM);
    }
    fixed_window(owner_tid, sqe.reg, offset, len, bufs, ops, sink)
}

/// `OP_BLOCK_READ` / `OP_BLOCK_WRITE`: the checks of every device entry, in the
/// order of [`dispatch_sqe`] (seccomp and pledge, the capability, containment
/// for a write, the window), then the run.
///
/// A partition is named by the `block` endpoint's badge, as a pin or a wheel
/// is. The capability and containment come first; then the run must be whole
/// sectors inside the data buffer, or, with [`SQE_F_FIXED`], inside the
/// registered buffer, whose slot and pin the parked entry keeps so that a
/// read's bytes land there only while the slot holds that pin. The first sector is [`SqEntry::block_sector`],
/// relative to the partition: the op-table entry
/// adds the partition's start and refuses a run past its end.
///
/// A real-time owner's run is refused before anything else ([`IoRingOps::block_gate`]);
/// then a run of a pass whose deadline has passed, as an [`OP_CALL`] is.
/// The run is then QUEUED ([`IoRingOps::block_start`], Kconfig `IORING_ASYNC`)
/// and the entry PARKS: no device work and no sleep in this pass, the worker
/// starts the request and posts the completion. An entry with no slot, of the
/// layer or of its ring's parked set, waits: the pass hands it over
/// ([`Step::Handoff`]) and the worker holds it ([`Step::Held`]) until a request
/// ends. Behind one the layer held, no submit takes the slot it waits for. The
/// worker runs [`IoRingOps::block_io`] only for a run the layer never takes and a
/// read it must write back first. Every try asks the seccomp question again, so an
/// audited profile records each; it is the rare path.
fn dispatch_block(
    ring: usize,
    sqe: &SqEntry,
    data: SharedWindow<'_>,
    bufs: &RegBufSet,
    ops: &IoRingOps,
    owner_tid: u32,
    owner_priv: bool,
    may_block: bool,
    worker: bool,
    parked_free: bool,
    deadline: u64,
    admitted: &Admitted,
) -> Step {
    let write = sqe.opcode == OP_BLOCK_WRITE;
    debug_assert_eq!(admitted.gate(), OpGate::Iface(azos_devif::key::BLOCK));
    let badge = sqe.param0;
    if !ring_dev_ok(owner_tid, owner_priv, azos_devif::key::BLOCK, badge, write) {
        (ops.note_denial)(owner_tid, ty::ENDPOINT);
        return Step::Done(Err(IO_ERR_PERM));
    }
    if write && !owner_priv && (ops.write_contained)() {
        return Step::Done(Err(IO_ERR_CONTAINED));
    }
    let len = sqe.param2 as usize;
    // The completion answers the length as an `i32`; a registered buffer can be longer.
    if len == 0 || len % azos_devif::block::SECTOR_BYTES != 0 || len > i32::MAX as usize {
        return Step::Done(Err(IO_ERR_INVALID_PARAM));
    }
    let win = match sqe_window(owner_tid, sqe, data, bufs, ops, !write) {
        Ok(w) => w,
        Err(e) => return Step::Done(Err(e)),
    };
    let sector = sqe.block_sector();
    if !cfg!(feature = "ioring-block-gate-skipped-canary") {
        if let Err(e) = (ops.block_gate)(owner_tid, write, sector, &|| rt_writer::previous(ring)) {
            return Step::Done(Err(e));
        }
    }
    let deadline = if azos_limits::IPC_DEADLINE_CHAIN { deadline } else { 0 };
    if deadline != 0 && (ops.deadline_reached)(deadline) {
        return Step::Done(Err(IO_ERR_DEADLINE));
    }
    if azos_limits::IORING_ASYNC {
        let start = if !parked_free || !worker && LAYER_WAITED.load(Ordering::Relaxed) {
            BlockStart::Full
        } else {
            (ops.block_start)(owner_tid, badge, write, sector, win, deadline)
        };
        match start {
            BlockStart::Queued(token) => {
                let (pin, reg) = (entry_pin(sqe, bufs), sqe.reg);
                return Step::Park(ParkedOn::Block { token, off: sqe.param1, len: sqe.param2, pin, reg, write }, 0);
            }
            BlockStart::Refused(e) => return Step::Done(Err(e)),
            BlockStart::Full if worker => return Step::Held(if parked_free { Lacks::Layer } else { Lacks::Parked }),
            BlockStart::Full | BlockStart::Unqueueable | BlockStart::Dirty => {}
        }
    }
    if !may_block || (azos_limits::IORING_ASYNC && !worker) {
        return Step::Handoff;
    }
    Step::Done((ops.block_io)(badge, write, sector, win))
}

/// Dispatch a single SQ entry that completes now, already [`Admitted`].
///
/// **The order of the checks.** An opcode this kernel does not execute is
/// refused first; then the owner's seccomp profile and its Domain's pledge mask
/// for the call the opcode stands for ([`opcode_gate`]), once, in
/// [`dispatch_entry`]; then the entry's windows; then the op-table entry,
/// which resolves the entry's handle in the owner's table and calls what the
/// typed call calls. A device is reached only
/// through [`OP_CALL`], whose op-table entry is the call's own resolve, mask
/// and interface dispatch. A refusal at any step completes the entry with a
/// negative errno and [`CQE_F_REFUSED`].
pub(super) fn dispatch_sqe(
    sqe: &SqEntry,
    data: SharedWindow<'_>,
    bufs: &mut RegBufSet,
    ops: &IoRingOps,
    owner_tid: u32,
    deadline: u64,
    admitted: &Admitted,
    limits: &Limits,
) -> OpResult {
    let cap = sqe.handle();
    let p1 = sqe.param1;
    let p2 = sqe.param2;
    debug_assert_eq!(opcode_gate(sqe.opcode), Some(admitted.gate()));

    match sqe.opcode {
        // `param0` is a `Cap<Socket>` handle in the owner's table, as the
        // typed socket calls take it; the op-table entry resolves it (WRITE,
        // containment) and records a refusal as `NODE_SEND` does, then
        // queues the bytes without waiting. A send that queued completes
        // `CQE_F_QUEUED`. The window is bounded first, in the data buffer or
        // (`SQE_F_FIXED`) in a registered buffer.
        OP_NET_SEND => {
            let win = sqe_window(owner_tid, sqe, data, bufs, ops, false)?;
            (ops.net_send)(owner_tid, cap, win, &|| left::entry_label(limits.ring, owner_tid))
        }

        // The receive twin: `READ` on the same kind of handle, the bytes taken
        // off the socket straight into the window (it is the sink, so a
        // registered buffer must still be one the kernel may write).
        OP_NET_RECV => {
            let win = sqe_window(owner_tid, sqe, data, bufs, ops, true)?;
            (ops.net_recv)(owner_tid, cap, win, &|labels| left::arrived(limits.ring, owner_tid, labels))
        }

        OP_BUF_REGISTER => {
            let slot = reg_slot(sqe.reg)?;
            if bufs.e[slot].r != 0 {
                return Err(IO_ERR_INVALID_PARAM);
            }
            let pin = (ops.buf_pin)(owner_tid, cap, p1, p2)?;
            bufs.e[slot] = RegBuf { r: pin.r, holder: pin.holder, len: p2, kva: pin.kva };
            Ok(IO_OK)
        }

        OP_BUF_UNREGISTER => {
            let slot = reg_slot(sqe.reg)?;
            let b = core::mem::replace(&mut bufs.e[slot], RegBuf::FREE);
            if b.r == 0 {
                return Err(IO_ERR_INVALID_PARAM);
            }
            (ops.buf_unpin)(b.r, b.holder);
            Ok(IO_OK)
        }

        // A file and a channel are named by a capability HANDLE in the owner's
        // table, not by a resource number, so the op-table entry resolves it
        // (and records a refusal) exactly as the typed call does; containment
        // of a file write is `CapTable::get`'s, as in `NODE_WRITE`.
        OP_FILE_READ | OP_FILE_WRITE => {
            let write = sqe.opcode == OP_FILE_WRITE;
            let place = file_place(data, sqe.addr).ok_or(IO_ERR_INVALID_PARAM)?;
            let win = sqe_window(owner_tid, sqe, data, bufs, ops, !write)?;
            (ops.file_io)(owner_tid, cap, place, write, win)
        }

        // The request is copied out of the window once, so ring 3 rewriting it
        // during the pass cannot change what was checked; the reply is
        // written back whole, zeros past its last word.
        OP_CALL => {
            let (offset, n) = (p1 as usize, p2 as usize);
            if n == 0 || n > CALL_WORDS || offset % 8 != 0 {
                return Err(IO_ERR_INVALID_PARAM);
            }
            let win = data.part(offset, CALL_WINDOW).ok_or(IO_ERR_INVALID_PARAM)?;
            let mut raw = [0u8; CALL_WINDOW];
            win.copy_out(&mut raw[..n * 8]);
            let mut req = [0u64; CALL_WORDS];
            for (w, b) in req.iter_mut().zip(raw.chunks_exact(8)).take(n) {
                *w = u64::from_ne_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
            }
            let mut rep = [0u64; CALL_WORDS];
            let answered = (ops.idl_call)(owner_tid, cap, &req, n, deadline, left::entry_label(limits.ring, owner_tid), &mut rep);
            // The reply goes back whole, zeros past its last word; a refusal
            // that has a receipt leaves it in the window, the one that has none
            // leaves the window as ring 3 wrote it.
            if answered.is_ok() || rep[0] != 0 {
                for (b, w) in raw.chunks_exact_mut(8).zip(rep.iter()) {
                    b.copy_from_slice(&w.to_ne_bytes());
                }
                win.copy_in(&raw);
            }
            answered?;
            Ok(rep[0].min(i32::MAX as u64) as i32)
        }

        // `OP_TIMER`, `OP_NOTIFY_WAIT` and the block opcodes complete
        // asynchronously or by the worker and are decided by `dispatch_entry`
        // (`dispatch_block`); reached here directly they refuse like any
        // opcode this function does not execute.

        // Any other opcode, the unassigned 22 and up included, executes
        // nothing and says so: a completion of `IO_OK` for work not done is
        // indistinguishable, for the client, from the work done.
        _ => Err(IO_ERR_INVALID_OP),
    }
}
