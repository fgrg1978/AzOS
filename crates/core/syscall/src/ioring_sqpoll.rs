// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One kernel task per polled ring, at the owner's base priority as it is at each pass and never for a real-time owner (one that becomes real-time gets its ring back), only when the topology row declares `sqpoll_idle_ms`. It passes while entries arrive. After `idle_ms` of an empty queue it parks until a submit, the earliest parked timer, or one millisecond while a notify wait is parked. The notify wake does not reach it. While its next entry waits for the worker, a linked timer or room in the CQ it passes once a wait slice, and at the earliest timer.
//! When the ring is destroyed or the owner exits, the pass reads `Gone`. Every entry is decided by `run_pass`, the same as a submitted one.

use azos_records::{kprintln, kwarn};
use azos_time::{now, TIMER_FREQ};
use azos_ipc::io_ring::{self, SqpollHooks, SqpollPark, SqpollPass};

/// A successfully seeded row replaces any previous permission for this TID.
pub(crate) fn apply_permit(tid: u32, idle_ms: u32) {
    let ok = io_ring::io_ring_permit_sqpoll(tid, idle_ms);
    if idle_ms != 0 {
        if ok {
            kprintln!("[SQPOLL] permitted tid={} idle {} ms", tid, idle_ms);
        } else {
            kwarn!("[SQPOLL] refused tid={} idle {} ms: disabled or permit table full", tid, idle_ms);
        }
    }
}

/// The hooks `install` registers.
static HOOKS: SqpollHooks = SqpollHooks { spawn, wake };

/// Register the SQ poller hooks with the ring module. Called once at boot,
/// after the op table.
pub fn install() {
    io_ring::io_ring_register_sqpoll(&HOOKS);
}

/// `OP_SQPOLL_START`'s task: named `ioring-sqpoll`, at the owner's base priority (a lent
/// boost never puts it in the real-time band; a real-time owner is refused, recorded
/// under `topo_sched::SITE_SQPOLL_RT_OWNER`, and keeps submitting), pinned to a hart OTHER than the owner's. Created with
/// `try_task_create_affinity`, which is fallible and is also what `fork` uses
/// from a syscall.
///
/// A poller sharing its owner's hart only takes turns with it: measured:
/// SQPOLL on one hart cost 2126/2394 instructions per op at x1 against
/// ~1000 for a plain submit. So a machine with ONE
/// online hart refuses the poller — the ring keeps working by submit — and the
/// refusal is recorded (`SAFETY_TOPO_CLASS_REFUSED`, site
/// `topo_sched::SITE_SQPOLL_SHARED_HART`); with more harts the poller is pinned
/// to the next one after the owner's. `pass` runs in the owner's submit
/// syscall, so the current hart is the owner's.
fn spawn(r: u32, owner_tid: u32) -> Option<u32> {
    if azos_sched::thread_is_realtime(owner_tid) && !cfg!(feature = "sqpoll-rt-owner-banded-canary") {
        crate::topo_sched::record_refusal(crate::topo_sched::SITE_SQPOLL_RT_OWNER, owner_tid);
        return None;
    }
    let prio = if cfg!(feature = "sqpoll-rt-owner-banded-canary") {
        azos_sched::task_priority(owner_tid)?
    } else {
        azos_sched::scheduler::task_base_priority(owner_tid)?
    };
    let harts = azos_sched::smp::NUM_ONLINE_CPUS.load(core::sync::atomic::Ordering::Acquire);
    if harts < 2 {
        crate::topo_sched::record_refusal(crate::topo_sched::SITE_SQPOLL_SHARED_HART, owner_tid);
        kwarn!(
            "[SQPOLL] refused for tid {}: one online hart, the poller would share it with its owner",
            owner_tid);
        return None;
    }
    let hart = (azos_sched::current_task_hart() + 1) % harts;
    let idx = azos_sched::try_task_create_affinity(
        "ioring-sqpoll", poller, r as usize, prio, hart as i8)?;
    azos_sched::tid_for_idx(idx)
}

/// Wake a parked poller. The predicate accepts any wait: the poller blocks in
/// one place only, and a wake that lands before it has committed to blocking
/// must be stamped, which a predicate on the not-yet-set wait reason
/// would refuse.
fn wake(poller_tid: u32) {
    let _ = azos_sched::scheduler::wake_task_by_tid(poller_tid, &|_| true);
}

/// Keep the poller at its owner's base priority, read anew at each pass: `SYS_SCHEDCTL` may have moved it. `false` when the owner is real-time now: a fair task would run its entries, so the poller ends, recorded as a refused start is.
pub(crate) fn follow(owner_tid: u32) -> bool {
    if cfg!(feature = "sqpoll-owner-unfollowed-canary") {
        return true;
    }
    if azos_sched::thread_is_realtime(owner_tid) {
        crate::topo_sched::record_refusal(crate::topo_sched::SITE_SQPOLL_RT_OWNER, owner_tid);
        return false;
    }
    if let Some(base) = azos_sched::scheduler::task_base_priority(owner_tid) {
        let (mine, class) = azos_sched::current_sched_params();
        if mine != base {
            azos_sched::set_current_sched_params(base, class);
        }
    }
    true
}

fn ms_to_ticks(ms: u32) -> u64 {
    azos_abi::time::ns_to_ticks_ceil(ms as u64 * 1_000_000, TIMER_FREQ)
}

/// When a poller whose next entry waits passes again: in a slice, or at the earliest parked timer.
fn next_look(pass_start: u64, next_deadline_ns: u64) -> u64 {
    let slice = now().saturating_add(azos_abi::time::ns_to_ticks_ceil(azos_sync::waitstat::SLICE_NS, TIMER_FREQ));
    let due = azos_abi::time::ns_to_ticks_ceil(next_deadline_ns, TIMER_FREQ);
    // A timer already due at that pass waits for room in the CQ: its time would end every sleep at once.
    let ahead = due > pass_start || cfg!(feature = "sqpoll-due-timer-spins-canary");
    if ahead && !cfg!(feature = "sqpoll-linked-timer-late-canary") { slice.min(due) } else { slice }
}

/// The poller's body. `arg` is the ring's packed reference.
fn poller(arg: usize) {
    let r = arg as u32;
    let born = now();
    let first_hart = azos_sched::current_task_hart();
    let (mut passes, mut empty, mut parks, mut ran, mut busy) = (0u64, 0u64, 0u64, 0u64, 0u64);
    let mut last_work = now();
    let mut stuck = false;
    loop {
        let t0 = now();
        let p = io_ring::io_ring_sqpoll_pass(r);
        busy = busy.wrapping_add(now().wrapping_sub(t0));
        match p {
            SqpollPass::Gone => break,
            SqpollPass::Busy => azos_sched::task_yield(),
            SqpollPass::Done { owner, ran: n, idle_ms, next_deadline_ns, words } => {
                passes += 1;
                if !follow(owner) {
                    while !io_ring::io_ring_sqpoll_retire(r) {
                        azos_sched::task_yield();
                    }
                    break;
                }
                if n != 0 {
                    ran += n as u64;
                    last_work = now();
                    stuck = false;
                    azos_sched::task_yield();
                    continue;
                }
                empty += 1;
                if now().wrapping_sub(last_work) < ms_to_ticks(idle_ms) {
                    azos_sched::task_yield();
                    continue;
                }
                match io_ring::io_ring_sqpoll_prepare_park(r) {
                    SqpollPark::Gone => break,
                    SqpollPark::Busy | SqpollPark::NotIdle => {
                        // An entry that came this moment runs in the next pass. One that pass left waits for the worker or the CQ's reader.
                        if core::mem::replace(&mut stuck, true) && !cfg!(feature = "sqpoll-spins-behind-held-canary") {
                            azos_sched::wait::task_block(azos_sched::WaitReason::Timer(next_look(t0, next_deadline_ns)));
                        }
                    }
                    SqpollPark::Parked => {
                        parks += 1;
                        stuck = false;
                        let until = if words {
                            now().saturating_add(ms_to_ticks(1))
                        } else if next_deadline_ns != u64::MAX {
                            azos_abi::time::ns_to_ticks_ceil(next_deadline_ns, TIMER_FREQ)
                        } else {
                            u64::MAX
                        };
                        azos_sched::wait::task_block(azos_sched::WaitReason::Timer(until));
                        last_work = now();
                    }
                }
            }
        }
    }
    // Under `-icount` a tick count is an instruction count, so `busy` is the
    // hart time the poller spent in passes and `life` the time it existed.
    kprintln!(
        "[SQPOLL] ring={:#x} passes={} empty={} parks={} ran={} busy_ticks={} life_ticks={} hart={}->{}",
        r, passes, empty, parks, ran, busy, now().wrapping_sub(born),
        first_hart, azos_sched::current_task_hart()
    );
    azos_sched::task_exit();
}
