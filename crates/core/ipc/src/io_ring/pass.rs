// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One pass over the submission queue.

use super::*;

/// The SQ head each ring's passes keep. `IoRing::sq_head` on the user page only tells ring 3 how
/// much room is left; the kernel never reads it back. One pass at a time owns a slot (`in_flight`).
pub(super) static SQ_HEAD: [AtomicU32; MAX_IO_RINGS] = [const { AtomicU32::new(0) }; MAX_IO_RINGS];

/// Process all pending SQ entries for a ring. Returns number of completions,
/// or a negative error code: [`IO_ERR_INVALID_PARAM`] for an out-of-range
/// ring id, then [`IO_ERR_NO_OPS`] for every in-range id, active or not, while
/// no table is registered (see [`io_ring_register_ops`]). Only with a table
/// registered does an inactive ring get [`IO_ERR_INVALID_PARAM`], and a ring
/// whose CQ is full with an entry pending [`IO_ERR_CQ_FULL`].
///
/// This runs inline in the submitting syscall (`SYS_RING_ENTER`) — no separate kernel thread.
/// Processes all entries from sq_head to sq_tail in batch.
pub fn io_ring_submit(ring_id: u32) -> i32 {
    if ring_id as usize >= MAX_IO_RINGS {
        return IO_ERR_INVALID_PARAM;
    }

    let Some(ops) = ops_table() else { return IO_ERR_NO_OPS };

    // Take an exclusive in-flight claim, then drop the table lock before
    // dispatching: `dispatch_sqe` calls into drivers and must not run with
    // interrupts disabled. `release_ring` below closes the claim.
    let (phys, owner_tid, owner_privileged) = match claim_ring(ring_id) {
        Some(v) => v,
        None => return IO_ERR_INVALID_PARAM,
    };
    submit_claimed(ring_id, None, phys, owner_tid, owner_privileged, ops)
}

/// [`io_ring_submit`] through a packed reference; the generation is compared
/// inside the lock the claim takes. `CqFull` when the pass executed nothing
/// because the completion queue had no room.
///
/// A ring another pass holds answers 0 too, and the worker runs the submitted entries once that pass ends
/// (`Busy`, with nothing owed, in a build without the worker). `CqFull` there too when that pass could run none of
/// them. One it cannot reach, for a completion queue that fills or a link that waits, is owed no more: the owner
/// submits again, as after a pass of its own.
///
/// With no op table registered nothing executes and no claim is taken, so the
/// compare takes the table lock once on its own: a stale reference answers
/// `Stale` and a live one `SubmitError(IO_ERR_NO_OPS)`. That one extra hold on
/// a path that executes nothing is accepted (
/// Q4): answering `IO_ERR_NO_OPS` for any capability would let
/// a stale one read as live.
///
/// # `caller_tid`
///
/// Every device-capability check inside a submit pass is resolved on the
/// ring's **owner** — `state.owner_task`, stamped once by [`create_core`] and
/// never touched again ([`ring_dev_ok`] for the block entries, and the
/// op-table entries, which resolve each handle in the owner's table). That was sound under decision 3 ("a capability may never be handed
/// to another task"): the only task that could ever present a live
/// `Cap<IoRing>` for this ring **was** its owner, so "the owner's table" and
/// "the caller's table" were the same table by construction.
///
/// Decision 38 amended that: a
/// capability MOVE can hand a live `Cap<IoRing>` to a task that never created
/// the ring and holds no device capability of its own. `cap_store::move_cap`
/// is kind-erased — nothing about it is specific to `Cap<Socket>`, the kind
/// the gap-2 ring-3 exercise happened to use — and `SYS_IPC_CALL`
/// (582) is the one live syscall that reaches it. Without this check, a task
/// that received a moved `Cap<IoRing>` this way could submit device calls and
/// block entries that would be authorized against the
/// **original owner's** table: a confused deputy that runs hardware
/// operations under a different task's authority than the one that actually
/// called this syscall, entirely without that task presenting any device
/// capability of its own.
///
/// `caller_tid` is the task that resolved `r` through its own capability
/// table (`sys_ioring_submit_typed` already computes it) — the only party a
/// syscall can honestly attribute the call to. Refusing before
/// [`submit_claimed`] runs preserves the kernel-context batch path
/// ([`io_ring_submit`], which has no ring-3 caller and is why `ring_dev_ok`
/// is keyed on the owner in the first place, not on `current_task_tid()`: see
/// its doc) — this only closes the one entry point where a real caller
/// exists and can be compared against the owner it will be authorized as.
pub fn io_ring_submit_ref(caller_tid: u32, r: u32) -> Result<u32, IoRingCapError> {
    let Some(ops) = ops_table() else {
        let rings = IO_RINGS.lock_irqsave();
        live_index(&rings, r)?;
        return Err(IoRingCapError::SubmitError(IO_ERR_NO_OPS));
    };
    // A ring an SQ poller runs is not claimed here: the poller holds the
    // claim whenever it is mid-pass, and taking it inline would race that
    // pass. The submit is the wake-up ring 3 sends when the poller has
    // parked (`SQ_F_NEED_WAKEUP`), and answers 0 completions.
    let (ring_id, (phys, owner_tid, owner_privileged)) = match claim_ring_ref(caller_tid, r, ops.handoff_kick.is_some())? {
        RefClaim::Claimed(i, c) => (i, c),
        RefClaim::Polled { poller } => {
            sqpoll_wake(poller);
            return Ok(0);
        }
        RefClaim::Owed => return Ok(0),
    };
    let n = submit_claimed(ring_id, Some(r), phys, owner_tid, owner_privileged, ops);
    if n >= 0 {
        Ok(n as u32)
    } else if n == IO_ERR_CQ_FULL {
        Err(IoRingCapError::CqFull)
    } else if n == IO_ERR_INVALID_PARAM {
        Err(IoRingCapError::ReservedTail)
    } else {
        Err(IoRingCapError::SubmitError(n))
    }
}

/// One submit pass over a ring claimed by [`claim_ring`] or `claim_ring_ref`,
/// ending with [`release_ring_with`]. Returns the number of completions, or
/// [`IO_ERR_CQ_FULL`] when an entry was pending and none could run.
///
/// `r` is the ring's packed reference, which an [`OP_SQPOLL_START`] hands to
/// the poller it spawns; `None` on the untyped kernel path, which cannot start
/// one.
fn submit_claimed(
    ring_id: u32,
    r: Option<u32>,
    phys: usize,
    owner_tid: u32,
    owner_privileged: bool,
    ops: &IoRingOps,
) -> i32 {
    // SAFETY: the claim was taken by the caller and is released just below.
    let may_block = (ops.may_block)();
    let out = unsafe { run_pass(ring_id, r, phys, owner_tid, owner_privileged, ops, false, may_block, None) };
    release_ring_with(ring_id, out.started, out.n > 0);
    if out.handoff || out.blocks {
        kick_for(ops, ring_id, owner_tid);
    }
    out.n
}

/// What a pass did, for its caller.
pub(super) struct PassOut {
    /// Completions written, [`IO_ERR_CQ_FULL`], or [`IO_ERR_INVALID_PARAM`] for a page whose reserved tail is set.
    pub(super) n: i32,
    /// `(poller TID, idle ms)` when this pass started an SQ poller.
    pub(super) started: Option<(u32, u32)>,
    /// Earliest deadline of a parked timer, `u64::MAX` for none.
    pub(super) next_deadline_ns: u64,
    /// Is a notify wait parked (which only a later look can complete)?
    pub(super) words: bool,
    /// The pass stopped at a file entry it may not run: kick the worker.
    pub(super) handoff: bool,
    /// The pass queued a block request ([`ParkedOn::Block`]): kick the worker,
    /// which starts it and posts its completion.
    pub(super) blocks: bool,
}

/// The body of a pass over a claimed ring. Does not release the claim.
///
/// # Safety
/// The caller holds slot `ring_id`'s in-flight claim and `phys` is its page.
/// The one read of SQ entry `idx` a pass makes (OVSwrap review F4): a relaxed-atomic
/// copy of the 32-byte entry out of the ring page, which ring 3 maps RW and may
/// rewrite during the pass. Everything after works on this copy — the opcode,
/// the handle, the offsets [`SharedWindow::part`] bounds — so the value checked is the
/// value used.
///
/// `#[inline(never)]` on purpose: a function of its own makes "the entry is copied exactly once
/// per entry" a property the gate checks in the disassembly (`ioring_sqe_once_row`: this symbol
/// exists, loads its 32 bytes, and has exactly one call site). The words are relaxed atomic loads:
/// ring 3 may write them meanwhile, so no plain read or slice over them.
///
/// # Safety
/// `at` is an SQ entry of a claimed ring ([`View::sqe`]).
///
/// Four `u64` words, not the struct: one load per field and per padding hole cost ~12 instructions
/// per entry on the vsbench ring lanes. `SqEntry` is `repr(C)`, 32 bytes, 8-aligned, every field
/// an integer, so any 32 bytes are a valid one.
#[inline(never)]
unsafe fn sqe_snapshot(at: *const SqEntry) -> SqEntry {
    const _: () = assert!(core::mem::size_of::<SqEntry>() == 32 && core::mem::align_of::<SqEntry>() == 8);
    let src = at.cast::<AtomicU64>();
    let words = [
        (*src).load(Ordering::Relaxed),
        (*src.add(1)).load(Ordering::Relaxed),
        (*src.add(2)).load(Ordering::Relaxed),
        (*src.add(3)).load(Ordering::Relaxed),
    ];
    core::mem::transmute::<[u64; 4], SqEntry>(words)
}

/// One pass over ring `ring_id`'s SQ: run its pending entries (up to `upto`
/// for the worker's pass) and answer what it did.
///
/// # Safety
///
/// The caller holds `ring_id`'s in-flight claim and releases it after the
/// pass; `phys` is that slot's page, which the claim keeps allocated.
//
// Not `inline(always)`: tried, and it cut ~33 instructions from each submit
// but added ~20 to every entry of the loop (vsbench, both ISAs), so a batch of
// two or more paid more.
#[allow(clippy::too_many_arguments, reason = "one parameter per input of a ring pass")]
pub(super) unsafe fn run_pass(
    ring_id: u32,
    r: Option<u32>,
    phys: usize,
    owner_tid: u32,
    owner_privileged: bool,
    ops: &IoRingOps,
    via_poller: bool,
    may_block: bool,
    upto: Option<u32>,
) -> PassOut {
    let mut started: Option<(u32, u32)> = None;
    let mut handoff = false;
    let mut blocks = false;
    // Only the io_ring worker's pass is bounded by `upto`: it is the pass the
    // others hand off to, so it runs every entry itself.
    let worker = upto.is_some();
    // SAFETY: the in-flight claim keeps `io_ring_destroy` from freeing the
    // page for the duration of this block.
    let completions = {
        // `phys` is PHYSICAL; the kernel writes the ring through its own
        // view of that page — identity on riscv64, upper half on aarch64.
        let view = View::of(ring_id as usize, phys);
        let ring = view.ring;
        // The deadline of the pass, read once: ring 3 rewriting it during the
        // pass cannot change what the entries were checked against.
        let pass_deadline = if cfg!(feature = "ring-deadline-canary") { 0 } else { (*ring).deadline.load(Ordering::Acquire) };
        // The reserved tail is zero until a version gives it a meaning: a page
        // that sets it is refused whole, before anything runs or is consumed.
        if !(*ring).tail.is_zero() {
            return PassOut {
                n: IO_ERR_INVALID_PARAM,
                started: None,
                next_deadline_ns: u64::MAX,
                words: false,
                handoff: false,
                blocks: false,
            };
        }
        if via_poller {
            // The poller is awake and polling: ring 3 need not wake it.
            (*ring).sq_flags.fetch_and(!SQ_F_NEED_WAKEUP, Ordering::SeqCst);
        }

        let mut head = SQ_HEAD[ring_id as usize].load(Ordering::Acquire);
        let tail = (*ring).sq_tail.load(Ordering::Acquire);
        let mut completions: i32 = 0;

        // W2-C4: `sq_tail` lives on the page mapped into userspace, is read once
        // per pass and is not validated on write — a producer bug (or hostile
        // userspace) can set it arbitrarily far from the private head. `head != tail`
        // alone is unbounded:
        // with wrapping u32 arithmetic this can take up to 2^32 iterations to
        // converge, hanging this hart (this runs inline in SYS_IO_SUBMIT) and
        // re-dispatching real actuator ops (motor/gpio/i2c) every iteration
        // until the watchdog resets the board. Bound the work done per call to
        // the ring's actual physical capacity — a well-behaved producer never
        // lets more than the queue holds be outstanding at once.
        let mut pending = tail.wrapping_sub(head).min(view.sq_len);
        if let Some(t) = upto {
            // The worker runs what the handing-off pass saw submitted, no more.
            pending = pending.min(entries_to(t, head));
        }
        let mut cq_full = false;

        // SAFETY: this pass holds slot `ring_id`'s in-flight claim.
        let parked = parked_of(ring_id as usize);
        // SAFETY: the same claim.
        let bufs = regbufs_of(ring_id as usize);
        // Parked entries first: they were submitted before anything now in
        // the SQ, and each already holds its completion slot.
        if parked.n != 0 {
            completions += reap_parked(&view, parked, ops, owner_tid);
        }

        // The CQ slots new entries may use: those the parked entries hold are
        // not theirs. Kept in a local, and moved with every park below.
        let mut room = view.cq_len - parked.n;
        // A parked linked entry is a barrier: nothing behind it runs yet.
        let pending = if parked.barrier { 0 } else { pending };
        // Set by a park whose end is posted from outside the pass.
        let mut look_again = false;
        let limits = Limits::of(ring_id as usize);
        for _ in 0..pending {
            // **Back-pressure: an entry runs only if its completion can be
            // recorded.** The CQ is written at `cq_tail` modulo the CQ's entries, and
            // nothing here used to read `cq_head`: a second submit before the
            // consumer drained overwrote completions it had not read, while the
            // actuator entries behind them still executed. So the pass stops
            // at a full CQ and `sq_head` stays on the first entry not run; the
            // next submit, after a drain, runs it. Nothing is buffered on the
            // kernel side. A `cq_head` ahead of `cq_tail` (a consumer bug, or a
            // hostile one on its own ring) wraps to a huge count and reads as
            // full: the pass fails closed. Every parked entry holds one slot,
            // so "full" is reached `parked.n` completions early.
            let cq_head = (*ring).cq_head.load(Ordering::Acquire);
            let cq_tail = (*ring).cq_tail.load(Ordering::Acquire);
            if cq_tail.wrapping_sub(cq_head) >= room {
                cq_full = true;
                break;
            }

            let sqe = sqe_snapshot(view.sqe(head));
            // Owner rule: a pass that may not do this entry's work (an RT
            // task's; every task's file entry under Kconfig `IORING_ASYNC`)
            // hands the rest of the pass, from this entry on, to the worker.
            // A canceled entry runs nothing, so it never needs the worker.
            macro_rules! hand_off {
                () => {{
                    if ops.handoff_kick.is_some() {
                        {
                            let _rings = IO_RINGS.lock_irqsave();
                            owe_pass(ring_id as usize, tail);
                        }
                        handoff = true;
                        break;
                    }
                    // No worker: refused, never run inline.
                    view.push(cq_tail, sqe.user_data, IO_ERR_WOULD_BLOCK, CQE_F_REFUSED);
                    completions += 1;
                    head = head.wrapping_add(1);
                    parked.cancel_next = sqe.flags & SQE_F_LINK != 0;
                    continue;
                }};
            }
            if !parked.cancel_next && limits.allows(sqe.opcode) && needs_worker(ops, sqe.opcode, may_block, worker) {
                hand_off!();
            }
            let linked = sqe.flags & SQE_F_LINK != 0;
            if parked.cancel_next {
                // Not run: the entry it is linked to failed. The chain goes
                // on while the canceled entries are linked too.
                view.push(cq_tail, sqe.user_data, IO_ERR_CANCELED, CQE_F_REFUSED);
                completions += 1;
                head = head.wrapping_add(1);
                parked.cancel_next = linked;
                continue;
            }

            let r_entry = match dispatch_entry(
                &sqe, data_window(ring), bufs, ops, owner_tid, owner_privileged,
                may_block, worker, parked.n < RING_MAX_PARKED as u32, pass_deadline, &limits,
            ) {
                Step::Done(res) => res,
                // A block entry the request layer could not take, from a pass
                // that may not wait for the device.
                Step::Handoff => hand_off!(),
                // Rare paths, out of line so they do not weigh on the loop.
                Step::Durable(res) => {
                    view.push(cq_tail, sqe.user_data, res, if res == 0 { CQE_F_DURABLE } else { 0 });
                    completions += 1;
                    head = head.wrapping_add(1);
                    parked.cancel_next = linked && res != 0;
                    continue;
                }
                Step::Park(on, attempt) => {
                    if park_entry(parked, on, attempt, sqe.user_data, linked) {
                        if matches!(on, ParkedOn::Flush(_)) {
                            FLUSH_PARKED[ring_id as usize].store(true, Ordering::SeqCst);
                            look_again = true;
                        }
                        if matches!(on, ParkedOn::Child(_)) {
                            set_child_waiter(ring_id as usize, owner_tid);
                            look_again = true;
                        }
                        if matches!(on, ParkedOn::Block(..)) {
                            BLOCK_PARKED[ring_id as usize].store(true, Ordering::SeqCst);
                            blocks = true;
                        }
                        room -= 1;
                        head = head.wrapping_add(1);
                        if linked {
                            // The barrier: the rest waits for its completion.
                            break;
                        }
                        continue;
                    }
                    // Every parked slot is taken: refused, and completed now
                    // with the slot the check above guaranteed.
                    Err(IO_ERR_PARKED_FULL)
                }
                Step::Accepted(handle) => {
                    let (result, flags) = give_handle(&view, cq_tail, handle);
                    view.push(cq_tail, sqe.user_data, result, flags);
                    completions += 1;
                    head = head.wrapping_add(1);
                    continue;
                }
                Step::Cancel(tag) => {
                    let (res, n) = cancel_parked(parked, tag);
                    for i in 0..n {
                        view.push(cq_tail.wrapping_add(i), tag, IO_ERR_CANCELED, CQE_F_REFUSED);
                    }
                    room += n;
                    let (result, flags) = match res {
                        Ok(v) => (v, 0),
                        Err(e) => (e, CQE_F_REFUSED),
                    };
                    view.push(cq_tail.wrapping_add(n), sqe.user_data, result, flags);
                    completions += n as i32 + 1;
                    head = head.wrapping_add(1);
                    if linked {
                        parked.cancel_next = failed(result, flags);
                    }
                    continue;
                }
                Step::StartSqpoll => {
                    let res = if !azos_limits::IORING_SQPOLL {
                        Err(IO_ERR_INVALID_OP)
                    } else if via_poller || started.is_some() {
                        // Already polled: nothing to start.
                        Ok(0)
                    } else {
                        start_sqpoll(ring, r, owner_tid, owner_privileged).map(|p| {
                            started = Some(p);
                            0
                        })
                    };
                    if res.is_ok() {
                        // Once a poller runs the ring, the entries behind this
                        // one are the poller's to run.
                        view.push(cq_tail, sqe.user_data, 0, 0);
                        completions += 1;
                        head = head.wrapping_add(1);
                        break;
                    }
                    res
                }
            };
            let (result, flags) = match r_entry {
                // A write or a send that succeeded is QUEUED, not durable.
                Ok(v) if v > 0 && (sqe.opcode == OP_FILE_WRITE || sqe.opcode == OP_NET_SEND) => {
                    (v, CQE_F_QUEUED)
                }
                Ok(v) => (v, 0),
                Err(errno) => (errno, CQE_F_REFUSED),
            };
            view.push(cq_tail, sqe.user_data, result, flags);
            completions += 1;
            head = head.wrapping_add(1);
            if linked {
                parked.cancel_next = failed(result, flags);
            }
        }

        if look_again {
            // A flush or a child that ended between the entry's look and its hint above
            // found no hint to post by: look once more, after the hint.
            completions += reap_parked(&view, parked, ops, owner_tid);
        }

        // Advance SQ head
        SQ_HEAD[ring_id as usize].store(head, Ordering::Release);
        (*ring).sq_head.store(head, Ordering::Release);
        if completions == 0 && cq_full { IO_ERR_CQ_FULL } else { completions }
    };

    // What is left parked, for a poller deciding how long it may sleep. A
    // submit has no use for it, and does not pay for the scan.
    // SAFETY: still under the claim.
    let parked = parked_of(ring_id as usize);
    let mut next_deadline_ns = u64::MAX;
    let mut words = false;
    if via_poller && parked.n != 0 {
        for p in parked.e.iter() {
            match p.on {
                ParkedOn::Timer(d) => next_deadline_ns = next_deadline_ns.min(d),
                ParkedOn::Clocked(t, _, spec) => {
                    if let Some(d) = (ops.clock_now)().0.mono_of((spec & 0xff) as u8, t) {
                        next_deadline_ns = next_deadline_ns.min(d);
                    }
                }
                // Nothing posts a socket's readiness to the ring: only a later
                // look completes these, as a notify wait.
                ParkedOn::Word(..) | ParkedOn::Accept(_) => words = true,
                ParkedOn::Connect(_, d) => {
                    words = true;
                    next_deadline_ns = next_deadline_ns.min(d);
                }
                // Posted by the flush path (`io_ring_flush_posted`) and the
                // worker (`io_ring_worker_pass`).
                ParkedOn::Flush(_) | ParkedOn::Block(..) | ParkedOn::Free => {}
                // With no worker only a later look completes it.
                ParkedOn::Child(_) => words |= ops.handoff_kick.is_none(),
            }
        }
    }
    PassOut { n: completions, started, next_deadline_ns, words, handoff, blocks }
}

/// The completion word and flags of an [`OP_NET_ACCEPT`]: the handle word it minted goes in the entry's slot of
/// `cq_handles`, before the entry is published.
///
/// # Safety
/// The caller holds the ring's claim.
pub(super) unsafe fn give_handle(view: &View, cq_tail: u32, handle: u64) -> (i32, u32) {
    if cfg!(feature = "accept-cqe-no-handle-canary") {
        return (0, 0);
    }
    view.handle(cq_tail).store(handle, Ordering::Relaxed);
    (0, CQE_F_HANDLE)
}
