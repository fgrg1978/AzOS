// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Entries that wait: park, reap and cancel.

use super::*;

/// What a parked entry waits for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum ParkedOn {
    Free,
    /// [`OP_TIMER`]: the deadline in nanoseconds.
    Timer(u64),
    /// [`OP_TIMER`] with a clock or an interval: the next deadline on its clock, the interval in microseconds (0: once), and `clock kind | cancel flag << 8`. The step generation it was parked under is [`Parked::attempt`].
    Clocked(u64, u32, u16),
    /// [`OP_NOTIFY_WAIT`]: `(Cap<Shm> handle, offset, expected)`.
    Word(u64, u32, u32),
    /// [`OP_FSYNC`]: the flush ticket [`IoRingOps::file_fsync`] answered.
    Flush(u64),
    /// [`OP_BLOCK_READ`] / [`OP_BLOCK_WRITE`] queued on the block request
    /// layer: the token [`IoRingOps::block_start`] answered, the offset and
    /// byte length of the window, the pin of the registered buffer in slot
    /// `reg` the window lies in (0: the data buffer, and `reg` means nothing),
    /// and whether it is a write.
    Block { token: u32, off: u32, len: u32, pin: u32, reg: u16, write: bool },
    /// [`OP_NET_ACCEPT`]: the listener's `Cap<Socket>` handle, resolved again
    /// on every look.
    Accept(u64),
    /// [`OP_NET_CONNECT`] with its handshake running: the socket's handle and
    /// the deadline in nanoseconds (`u64::MAX`: the stack's own budget); the
    /// attempt its start answered is [`Parked::attempt`].
    Connect(u64, u64),
    /// [`OP_DOMAIN_WAIT`]: the child's `Cap<Domain>` handle, resolved again on every look.
    Child(u64),
}

/// One parked entry: what it waits for and the tag its completion carries.
#[derive(Clone, Copy)]
pub(super) struct Parked {
    pub(super) on: ParkedOn,
    pub(super) user_data: u64,
    /// The connect attempt a [`ParkedOn::Connect`] looks at, or the low 32 bits of the step generation a [`ParkedOn::Clocked`] was parked under; 0 otherwise.
    /// Kept out of [`ParkedOn`] so the slot stays 40 bytes.
    pub(super) attempt: u32,
    /// The entry carried [`SQE_F_LINK`]: it is the ring's barrier.
    pub(super) link: bool,
}

/// The slots of a parked set. The last is a block entry's alone: a ring whose timers and waits hold all the others
/// still queues one, and a request always ends, so an entry held for a parked slot gets one.
pub(super) const PARKED_SLOTS: usize = RING_MAX_PARKED + azos_limits::IORING_ASYNC as usize;

/// The entries one ring holds parked, kernel-side (never on the shared page,
/// which ring 3 can rewrite).
#[derive(Clone, Copy)]
pub(super) struct ParkedSet {
    pub(super) e: [Parked; PARKED_SLOTS],
    /// Occupied entries; each holds one reserved completion slot.
    pub(super) n: u32,
    /// A linked entry is parked: the SQ is not consumed until it completes.
    pub(super) barrier: bool,
    /// A failed linked entry cancels its successor, even across passes.
    pub(super) cancel_next: bool,
}

impl ParkedSet {
    pub(super) const EMPTY: Self = Self {
        e: [Parked { on: ParkedOn::Free, user_data: 0, attempt: 0, link: false }; PARKED_SLOTS],
        n: 0,
        barrier: false,
        cancel_next: false,
    };
}

/// Slot `i` may hold a parked [`OP_FSYNC`]: set by the pass that parks one,
/// consumed by [`io_ring_flush_posted`] under the claim's table lock. A hint only
/// (a stale `true` costs one claim); the parked set is the truth.
pub(super) static FLUSH_PARKED: [AtomicBool; MAX_IO_RINGS] = [const { AtomicBool::new(false) }; MAX_IO_RINGS];

/// Slot `i` may hold a parked block entry: set by the pass that parks one,
/// kept by the worker while the entry stays parked, cleared when it posts the
/// last one. A hint only, as [`FLUSH_PARKED`] is; the parked set is the truth.
pub(super) static BLOCK_PARKED: [AtomicBool; MAX_IO_RINGS] = [const { AtomicBool::new(false) }; MAX_IO_RINGS];

/// The owner whose child slot `i` may hold a parked [`OP_DOMAIN_WAIT`] for, 0 for none: set by the pass that parks one,
/// put right by the worker's next look. A hint only, as [`FLUSH_PARKED`] is. Relaxed: a pass looks for the notice after
/// it sets this and an exit queues the notice before it reads it, both under the notice table's lock, which orders them.
static CHILD_WAITER: [AtomicU32; MAX_IO_RINGS] = [const { AtomicU32::new(0) }; MAX_IO_RINGS];
/// Slots of [`CHILD_WAITER`] that name an owner: with none, an exit reads this word alone.
pub(super) static CHILD_WAITERS: AtomicU32 = AtomicU32::new(0);
/// A child of slot `i`'s waiting owner ended: the worker owes the ring a look.
pub(super) static CHILD_ENDED: [AtomicBool; MAX_IO_RINGS] = [const { AtomicBool::new(false) }; MAX_IO_RINGS];

/// Slot `i` waits for a child of `owner_tid`, 0 for none. The caller holds slot `i`'s [`Claim`], or the table lock
/// with the slot idle.
pub(super) fn set_child_waiter(i: usize, owner_tid: u32) {
    match (CHILD_WAITER[i].swap(owner_tid, Ordering::Relaxed), owner_tid) {
        (0, 0) => {}
        (0, _) => { CHILD_WAITERS.fetch_add(1, Ordering::Relaxed); }
        (_, 0) => { CHILD_WAITERS.fetch_sub(1, Ordering::Relaxed); }
        _ => {}
    }
}

/// A child of process `parent_tid` ended and its notice can be taken. The exit path calls it, so it marks, lends the
/// worker the owner's urgency and wakes it: the notice is taken and the completion written by a pass, the only writer
/// of a completion queue.
pub fn io_ring_child_ended(parent_tid: u32) {
    if parent_tid == 0 || CHILD_WAITERS.load(Ordering::Relaxed) == 0 {
        return;
    }
    let Some(ops) = ops_table() else { return };
    let mut waited = false;
    for (i, waiter) in CHILD_WAITER.iter().enumerate() {
        if waiter.load(Ordering::Relaxed) == parent_tid {
            // SeqCst with the wake below: a wake that finds the worker already told orders nothing for it.
            CHILD_ENDED[i].store(true, Ordering::SeqCst);
            lend_worker(i, parent_tid);
            waited = true;
        }
    }
    if waited {
        kick_worker(ops);
    }
}

#[cfg(test)]
pub(super) static PARKED_GAP: crate::port_link::TestHook = crate::port_link::TestHook::new();

/// The filesystem's flusher finished a flush: post every parked [`OP_FSYNC`]
/// it made durable, from here, so the completion does not wait for the ring's
/// next submit. Called by the kernel's `fs-wb` task (never RT) with no lock
/// held. A ring a pass holds is marked, and that claim's release posts.
pub fn io_ring_flush_posted() {
    for i in 0..MAX_IO_RINGS {
        if FLUSH_PARKED[i].load(Ordering::SeqCst) {
            post_parked(i, ParkedWake::Sweep(&FLUSH_PARKED[i]));
        }
    }
}

pub(super) enum ParkedWake<'a> {
    Sweep(&'a AtomicBool),
    Deferred(u32),
}

/// Claim slot `i` and complete its parked entries that are ready (a flush
/// that ended, a block request that is over); when a pass holds the claim,
/// leave the reap to that claim's release.
pub(super) fn post_parked(i: usize, wake: ParkedWake<'_>) -> bool {
    #[cfg(test)]
    PARKED_GAP.run(true);
    let Some(ops) = ops_table() else { return false };
    let claim = {
        let mut rings = IO_RINGS.lock_irqsave();
        // Neither the sweep hint nor a deferred reap may cross slot reuse.
        let pending = match wake {
            ParkedWake::Sweep(hint) => hint.swap(false, Ordering::SeqCst),
            ParkedWake::Deferred(r) => live_index(&rings, r).is_ok(),
        };
        if !pending {
            return false;
        }
        let st = &mut rings[i];
        if st.active && st.in_flight {
            st.reap_again = true;
        }
        claim_locked(st)
    };
    let Some(mut claim) = claim else { return true };
    let (phys, owner_tid) = (claim.phys(), claim.owner_tid());
    let (parked, bufs) = claim.sets();
    // SAFETY: the claim keeps the page alive until its release below.
    let done = unsafe { reap_parked(&View::of(i, phys), parked, bufs, ops, owner_tid) };
    if parked.e.iter().any(|p| matches!(p.on, ParkedOn::Flush(_))) {
        FLUSH_PARKED[i].store(true, Ordering::Release);
    }
    if parked.e.iter().any(|p| matches!(p.on, ParkedOn::Block { .. })) {
        BLOCK_PARKED[i].store(true, Ordering::Release);
    }
    if !parked.e.iter().any(|p| matches!(p.on, ParkedOn::Child(_))) {
        set_child_waiter(i, 0);
    }
    claim.release(None, done > 0);
    true
}

/// Park an entry in a free slot of `parked`; `false` when every slot it may take is taken.
#[inline(never)]
pub(super) fn park_entry(parked: &mut ParkedSet, on: ParkedOn, attempt: u32, user_data: u64, link: bool) -> bool {
    if parked.n >= RING_MAX_PARKED as u32 && !matches!(on, ParkedOn::Block { .. }) {
        return false;
    }
    match parked.e.iter_mut().find(|p| p.on == ParkedOn::Free) {
        Some(slot) => {
            *slot = Parked { on, user_data, attempt, link };
            parked.n += 1;
            parked.barrier |= link;
            true
        }
        None => false,
    }
}

/// Complete every parked entry whose condition now holds; answers how many.
///
/// Each completes into the slot it reserved when it parked, so room is there
/// unless the consumer moved `cq_head` backwards on its own ring; then the
/// pass stops, as the SQ loop does, and the entries stay parked.
///
/// # Safety
/// `view` is the claimed ring's, `parked` its parked set and `bufs` its registered buffers.
#[inline(never)]
pub(super) unsafe fn reap_parked(view: &View, parked: &mut ParkedSet, bufs: &RegBufSet, ops: &IoRingOps, owner_tid: u32) -> i32 {
    let ring = view.ring;
    let mut done = 0;
    for p in parked.e.iter_mut() {
        if p.on == ParkedOn::Free {
            continue;
        }
        // Room first: a block entry's poll collects its request, so it may
        // only be asked when the completion can be written.
        let cq_head = (*ring).cq_head.load(Ordering::Acquire);
        let cq_tail = (*ring).cq_tail.load(Ordering::Acquire);
        if cq_tail.wrapping_sub(cq_head) >= view.cq_len {
            break;
        }
        let mut minted = None;
        let mut more = false;
        let r = match p.on {
            ParkedOn::Free => continue,
            ParkedOn::Clocked(target, interval_us, spec) => {
                let (off, now) = (ops.clock_now)();
                let kind = (spec & 0xff) as u8;
                if spec & TIMER_CANCEL_BIT != 0 && kind == ClockId::KIND_REAL && !cfg!(feature = "ioring-timer-gen-canary") && off.step_gen as u32 != p.attempt {
                    Err(IO_ERR_CANCELED)
                } else {
                    let Some(due) = off.mono_of(kind, target) else { continue };
                    if now < due {
                        continue;
                    }
                    if interval_us == 0 {
                        Ok(0)
                    } else {
                        let interval_ns = interval_us as u64 * 1000;
                        let periods = (now - due) / interval_ns + 1;
                        p.on = ParkedOn::Clocked(target.saturating_add(periods.saturating_mul(interval_ns)), interval_us, spec);
                        more = !cfg!(feature = "ioring-timer-once-canary");
                        Ok(periods.min(i32::MAX as u64) as i32)
                    }
                }
            }
            ParkedOn::Timer(deadline) => {
                if !(ops.deadline_reached)(deadline) {
                    continue;
                }
                Ok(0)
            }
            ParkedOn::Word(cap, offset, expected) => match (ops.notify_word)(owner_tid, cap, offset) {
                Ok(v) if v == expected => continue,
                Ok(_) => Ok(0),
                Err(e) => Err(e),
            },
            ParkedOn::Flush(ticket) => match (ops.fsync_done)(ticket) {
                None => continue,
                Some(r) => Ok(r),
            },
            // A read's bytes land in its window now, in the ring page or the
            // registered buffer this claim keeps alive; a write's were taken
            // when it was queued. A window that is gone ends the request unread.
            ParkedOn::Block { token, off, len, pin, reg, write } => {
                let win = match (write, pin) {
                    (true, _) => data_window(ring).part(0, 0).ok_or(IO_ERR_INVALID_PARAM),
                    (false, 0) => data_window(ring).part(off as usize, len as usize).ok_or(IO_ERR_INVALID_PARAM),
                    (false, _) => pinned_window(owner_tid, reg, pin, off, len, bufs, ops),
                };
                match win.map(|w| (ops.block_poll)(token, w)) {
                    Ok(None) => continue,
                    // Never started: refused, unlike a run the device failed.
                    Ok(Some(IO_ERR_DEADLINE)) => Err(IO_ERR_DEADLINE),
                    Ok(Some(r)) => Ok(r),
                    Err(e) => {
                        (ops.block_orphan)(token);
                        Err(e)
                    }
                }
            }
            ParkedOn::Accept(cap) => match (ops.net_accept)(owner_tid, cap) {
                None => continue,
                Some(r) => r.map(|handle| {
                    minted = Some(handle);
                    0
                }),
            },
            ParkedOn::Child(cap) => match (ops.child_note)(owner_tid, cap) {
                None => continue,
                Some(r) => r,
            },
            ParkedOn::Connect(cap, deadline) => match (ops.net_connect_poll)(owner_tid, cap, deadline, p.attempt) {
                None => continue,
                Some(r) => r,
            },
        };
        let (result, flags) = match r {
            Ok(0) if matches!(p.on, ParkedOn::Flush(_)) => (0, CQE_F_DURABLE),
            // A block write the device completed is on the device, not yet
            // durable: `OP_FSYNC` is the flush point.
            Ok(v) if v > 0 && matches!(p.on, ParkedOn::Block { write: true, .. }) => (v, CQE_F_QUEUED),
            Ok(v) => (v, 0),
            Err(e) => (e, CQE_F_REFUSED),
        };
        let (result, flags) = match minted {
            Some(handle) => give_handle(view, cq_tail, handle),
            None => (result, flags),
        };
        let flags = if more { flags | CQE_F_MORE } else { flags };
        view.push(cq_tail, p.user_data, result, flags);
        if more {
            done += 1;
            continue;
        }
        if p.link {
            // The barrier is down; a failure cancels what it guarded.
            parked.barrier = false;
            parked.cancel_next = failed(result, flags);
        }
        *p = Parked { on: ParkedOn::Free, user_data: 0, attempt: 0, link: false };
        parked.n -= 1;
        done += 1;
    }
    done
}

/// [`OP_CANCEL`]: free every parked timer, wait, accept or wait for a child tagged `tag`; each held a slot
/// reserved for its completion. Answers the count (`Busy` when the tag names only entries
/// that cannot be withdrawn) and how many slots it freed, one `Canceled` completion each
/// for the caller to write.
#[inline(never)]
pub(super) fn cancel_parked(parked: &mut ParkedSet, tag: u64) -> (OpResult, u32) {
    let (mut withdrawn, mut held) = (0u32, false);
    for p in parked.e.iter_mut().filter(|p| p.on != ParkedOn::Free && p.user_data == tag) {
        if !matches!(p.on, ParkedOn::Timer(_) | ParkedOn::Clocked(..) | ParkedOn::Word(..) | ParkedOn::Accept(_) | ParkedOn::Child(_)) {
            held = true;
            continue;
        }
        if p.link {
            parked.barrier = false;
            parked.cancel_next = true;
        }
        *p = Parked { on: ParkedOn::Free, user_data: 0, attempt: 0, link: false };
        parked.n -= 1;
        withdrawn += 1;
    }
    match (withdrawn, held) {
        (0, true) => (Err(azos_abi::error::Status::Busy.to_syscall_ret() as i32), 0),
        _ => (Ok(withdrawn as i32), withdrawn),
    }
}

/// How many entries slot `i` holds parked (host tests).
#[cfg(test)]
pub fn __io_ring_parked_for_tests(i: usize) -> u32 {
    let _rings = IO_RINGS.lock_irqsave();
    sets_for_tests(i).0.n
}
