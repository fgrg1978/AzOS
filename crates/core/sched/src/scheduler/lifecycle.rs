// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Exit, wait and the switch entry points. Kept in the `scheduler` module so they see the pool.

use super::*;
pub use azos_abi::ushell::StopReason;
use azos_arch::ArchPlatform;


/// Once, before `task_create` / `start`.
pub fn init() {
    // Before any task exists, so filling the pool cannot collide.
    #[cfg(feature = "sched-tick-probe")]
    {
        run_tick_sweep_probe(false);
        run_tick_sweep_probe(true);
    }

    // The sweep probe never dispatches, so the placement cost is measured on its own.
    #[cfg(feature = "sched-tick-probe")]
    {
        run_placement_probe(15);
        run_placement_probe(MAX_TASKS);
    }
}

/// Tick-sweep cost probe: fills the pool to `MAX_TASKS - 1` with synthetic `Blocked` tasks on a wait queue (never `Timer`, so no wake matches), runs one `wake_expired_timers` and one `reap_stamped_sleepers` pass and prints `[SCHED] tick instr=N`.
///
/// The slots are never dispatched or enqueued and are made invalid again before returning. Meaningful only under `-icount shift=0,sleep=off`.
#[cfg(feature = "sched-tick-probe")]
fn run_tick_sweep_probe(on_timer: bool) {
    use crate::task::sched_word;
    unsafe {
        let sstatus = azos_arch::ARCH.disable_all();
        let mut pool = PoolGuard::acquire();

        let target = MAX_TASKS.saturating_sub(1);
        let mut filled = [false; MAX_TASKS];
        let mut filled_count = 0usize;
        for i in 0..MAX_TASKS {
            if filled_count >= target {
                break;
            }
            if TASK_VALID[i].load(Ordering::Relaxed) {
                continue;
            }
            let t = task_mut(i);
            t.clear_tid(); // never a live TID; `idx_for_tid` never matches 0.
            // `on_timer`: asleep on a timer never due in this probe, so the per-sleeper cost is paid without a wake.
            t.wait_reason.store(if on_timer {
                WaitReason::Timer(u64::MAX - 1)
            } else {
                WaitReason::WaitQueue
            });
            t.context_saving.store(false, Ordering::Relaxed);
            t.state_word.store(sched_word::pack(TaskState::Blocked), Ordering::Relaxed);
            publish_filter_word(i);
            core::sync::atomic::fence(Ordering::Release);
            pool.claim_slot(i);
            TASK_VALID[i].store(true, Ordering::Relaxed);
            if on_timer {
                timer_sleepers::arm(i, u64::MAX - 1);
            }
            filled[i] = true;
            filled_count += 1;
        }

        let before = azos_time::now();
        crate::wait::wake_expired_timers(before);
        let mid = azos_time::now();
        reap_stamped_sleepers();
        let after = azos_time::now();
        let _ = nearest_timer_deadline();
        let near_ticks = azos_time::now().saturating_sub(after);

        for i in 0..MAX_TASKS {
            if filled[i] {
                timer_sleepers::cancel(i);
                pool.slot_free(i);
                TASKS[i].wait_reason.store(WaitReason::None);
                (*TASKS.get_mut(i)).clear_tid();
            }
        }
        core::sync::atomic::fence(Ordering::Release);

        azos_arch::ARCH.restore(sstatus);

        let ticks = after.saturating_sub(before);
        // `-icount shift=0` is one nanosecond per instruction, so instr is about ticks * (1e9 / `TIMER_FREQ`).
        let instr = ticks.saturating_mul(1_000_000_000)
            / (azos_time::TIMER_FREQ as u64).max(1);
        let per = |t: u64| t.saturating_mul(1_000_000_000)
            / (azos_time::TIMER_FREQ as u64).max(1);
        azos_records::kprintln!(
            "[SCHED] tick{} instr={} (ticks={} at {} filled slots, TIMER_FREQ={}) \
             wake_expired_timers={} reap_stamped_sleepers={} nearest_timer_deadline={}",
            if on_timer { "-timer" } else { "" },
            instr, ticks, filled_count, azos_time::TIMER_FREQ,
            per(mid.saturating_sub(before)), per(after.saturating_sub(mid)),
            per(near_ticks),
        );
    }
}

/// Placement-query cost probe: one `find_best_cpu` and the O(`MAX_TASKS`) scan with `fill` synthetic `Ready` residents spread across `MAX_CPUS` harts.
///
/// `NUM_ONLINE_CPUS` is forced to `MAX_CPUS` meanwhile (it is 1 this early in boot, which makes the query return at once); the filled slots are freed before returning. Meaningful only under `-icount shift=0,sleep=off`.
#[cfg(feature = "sched-tick-probe")]
fn run_placement_probe(fill: usize) {
    unsafe {
        let sstatus = azos_arch::ARCH.disable_all();
        let mut pool = PoolGuard::acquire();

        let saved_online = NUM_ONLINE_CPUS.load(Ordering::Relaxed);
        NUM_ONLINE_CPUS.store(MAX_CPUS, Ordering::Relaxed);

        let target = fill.min(MAX_TASKS.saturating_sub(1));
        let mut filled = [false; MAX_TASKS];
        let mut filled_count = 0usize;
        for i in 0..MAX_TASKS {
            if filled_count >= target {
                break;
            }
            if TASK_VALID[i].load(Ordering::Relaxed) {
                continue;
            }
            let cpu = filled_count % MAX_CPUS;
            let prio = (filled_count * 7) as u32 % NUM_PRIORITIES as u32;
            let t = task_mut(i);
            t.clear_tid(); // never a live TID; `idx_for_tid` never matches 0.
            t.set_affinity(-1);
            t.context.tp = cpu as CtxReg;
            t.priority.store(prio, Ordering::Relaxed);
            t.state_word.store(
                crate::task::sched_word::pack(TaskState::Ready),
                Ordering::Relaxed,
            );
            publish_filter_word(i);
            core::sync::atomic::fence(Ordering::Release);
            pool.claim_slot(i);
            TASK_VALID[i].store(true, Ordering::Relaxed);
            hist_reaccount(i);
            filled[i] = true;
            filled_count += 1;
        }

        // `exclude = MAX_TASKS` matches no slot (a creation-time query); prio 16 so a meaningful share of the residents outrank it.
        let t0 = azos_time::now();
        let pick = find_best_cpu(16, MAX_TASKS);
        let t1 = azos_time::now();
        let scan = find_best_cpu_scan(16, MAX_TASKS, MAX_CPUS);
        let t2 = azos_time::now();
        let scan_pick = pick_cpu_by_load(&scan[..MAX_CPUS]);

        for i in 0..MAX_TASKS {
            if filled[i] {
                pool.slot_free(i);
                hist_reaccount(i);
                (*TASKS.get_mut(i)).clear_tid();
                TASKS[i].set_affinity(-1);
            }
        }
        core::sync::atomic::fence(Ordering::Release);
        NUM_ONLINE_CPUS.store(saved_online, Ordering::Relaxed);

        azos_arch::ARCH.restore(sstatus);

        let per = |ticks: u64| ticks.saturating_mul(1_000_000_000)
            / (azos_time::TIMER_FREQ as u64).max(1);
        azos_records::kprintln!(
            "[SCHED] placement fill={} find_best_cpu instr={} scan-only instr={} pick={} scan_pick={} o1={}",
            filled_count,
            per(t1.saturating_sub(t0)),
            per(t2.saturating_sub(t1)),
            pick,
            scan_pick,
            cfg!(feature = "sched-o1-placement"),
        );
    }
}

/// Names that survive a `bench-minimal` boot: `idle` keeps a hart from falling out of `do_schedule`, `autorun` is the measured program, and `ipc-census` is a diagnostic task that exists only when the kernel enables it. Numbers taken with the census running are for hunting, not for measuring.
#[cfg(feature = "bench-minimal")]
/// `fs-wb` is the FAT32 write-back flusher: parked, a disk lane's writer would do every write-back itself.
const BENCH_MINIMAL_KEEP: [&str; 4] = ["idle", "autorun", "ipc-census", "fs-wb"];

/// Set once the parked-task banner has been printed.
#[cfg(feature = "bench-minimal")]
static BENCH_MINIMAL_ANNOUNCED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Entry substituted for every non-allowlisted task under `bench-minimal`: the task is created, so the slots, names and indices later code relies on stay valid, and it blocks forever. `Timer(u64::MAX)` is never reached by a sweep and every consumer compares it or folds it with `min`; none adds to it, so `overflow-checks` cannot trip.
#[cfg(feature = "bench-minimal")]
fn bench_minimal_park(_: usize) {
    loop {
        crate::task_block(crate::WaitReason::Timer(u64::MAX));
    }
}

/// Create a kernel task. `affinity`: -1 places it with `find_best_cpu`, otherwise pins it to that hart. Returns the pool index and panics if the pool is exhausted, so only the boot may use it. After it, a kernel task is made with [`task_create_if_room`], and a path reachable from userspace (`fork()`) uses [`try_task_create_affinity`]: a panic is a board reset.
pub fn task_create_affinity(
    name: &str,
    entry_fn: fn(usize),
    arg: usize,
    priority: u32,
    affinity: i8,
) -> usize {
    task_create_if_room(name, entry_fn, arg, priority, affinity)
        .expect("sched: task pool full")
}

/// [`task_create_affinity`] for a kernel task made once the machine runs: `None` when the pool is exhausted.
pub fn task_create_if_room(
    name: &str,
    entry_fn: fn(usize),
    arg: usize,
    priority: u32,
    affinity: i8,
) -> Option<usize> {
    // A pin to a CPU this boot lacks (at or past `nr_cpu_ids`) has no ready queue: re-pin it, loudly. The pin is rewritten, not clamped per use: a pin naming another CPU than the task runs on refuses the IPC direct switch (`ipc_direct::refusal`).
    let affinity = if affinity >= 0 && affinity as usize >= ncpu() {
        // SAFETY: a racy load scan, as at every other call site.
        let to = unsafe { find_best_cpu(priority, MAX_TASKS) }.min(ncpu() - 1);
        azos_records::kwarn!(
            "[SMP] task '{}' pinned to CPU {}, which this boot does not have (nr_cpu_ids {}) — pinned to CPU {} instead",
            name, affinity, ncpu(), to
        );
        to as i8
    } else {
        affinity
    };
    // `bench-minimal`: park every task the measurement does not need, so the benchmark runs on a quiet machine like the Linux guest's single process. The gate is here, not at the call sites, to keep one place to audit.
    //
    // Forked children are not parked: `fork()` builds its child through `try_task_create_affinity`, which never reaches this gate, and the IPC round-trip lane's forked pair depends on it.
    #[cfg(feature = "bench-minimal")]
    let entry_fn = if BENCH_MINIMAL_KEEP.contains(&name) {
        entry_fn
    } else {
        // Announce once: `vsbench_compare.sh` refuses its bench-minimal column unless this exact line (`BENCH_MINIMAL_BANNER`) is in the boot log, so change both together.
        if !BENCH_MINIMAL_ANNOUNCED.swap(true, Ordering::Relaxed) {
            azos_records::kwarn!("[BENCH] bench-minimal: only idle+autorun run; all other tasks parked");
        }
        bench_minimal_park as fn(usize)
    };

    try_task_create_affinity(name, entry_fn, arg, priority, affinity)
}

/// Task-pool slots not in use right now (a racy snapshot), for callers that size optional work to what is left.
pub fn free_task_slots() -> usize {
    PoolGuard::acquire().free_count()
}

/// Fallible variant of [`task_create_affinity`]: `None` instead of a panic when the pool is exhausted.
pub fn try_task_create_affinity(
    name: &str,
    entry_fn: fn(usize),
    arg: usize,
    priority: u32,
    affinity: i8,
) -> Option<usize> {
    try_task_create_init(name, entry_fn, arg, priority, affinity, TaskInit::default())
}

/// The `task_satp` of a task without a user address space: the kernel root, so `context_switch.S`'s same-root test skips the switch between kernel tasks. Cached once the kernel table exists (`kernel_pagetable()` takes a lock and this runs under `POOL_LOCK`); where the root is separate ([`ArchPlatform::KERNEL_ROOT_SEPARATE`]) it is the 0 sentinel.
#[inline]
pub fn kernel_task_satp() -> u64 {
    // aarch64: the sentinel, with no table to look up.
    if <azos_arch::ArchImpl as ArchPlatform>::KERNEL_ROOT_SEPARATE {
        return 0;
    }
    static KERNEL_ROOT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    let cached = KERNEL_ROOT.load(Ordering::Relaxed);
    if cached != 0 {
        return cached;
    }
    let kpt = azos_mm::vmm::kernel_pagetable();
    let root = azos_arch::ARCH.kernel_task_root(kpt);
    if kpt != 0 {
        KERNEL_ROOT.store(root, Ordering::Relaxed);
    }
    root
}

/// Create a task with its security and scheduling identity installed in the same `POOL_LOCK` section that fills the slot, before `cpu_enqueue_locked` publishes it: no observer sees it half-initialised. See [`TaskInit`].
pub fn try_task_create_init(
    name: &str,
    entry_fn: fn(usize),
    arg: usize,
    priority: u32,
    affinity: i8,
    init: TaskInit,
) -> Option<usize> {
    try_task_create_in_state(name, entry_fn, arg, priority, affinity, init, TaskState::Ready)
}

pub(super) fn try_task_create_in_state(
    name: &str, entry_fn: fn(usize), arg: usize, priority: u32, affinity: i8,
    init: TaskInit, initial: TaskState,
) -> Option<usize> {
    reseed_stack_canary();
    // The kernel stack, before any lock: a fresh one is frames to map.
    let stack = azos_mm::kstack::alloc()?;
    // Every task has a domain: a thread joins its creator's, any other task gets a fresh one as a child of its creator's (a kernel task is a root; a creator already gone gives none). Taken before interrupts go off, under the Domain table's own lock: a fresh Domain is a table scan and cost 2.3 us of the masked window. A creation refused below gives it back (`refused_dom`).
    let dom = if let Some(k) = init.domain {
        crate::domain::join(k).then_some(k)
    } else {
        let parent = if init.parent == 0 {
            Some(crate::domain::NONE)
        } else {
            idx_for_tid(init.parent).map(task_domain).or(cfg!(feature = "domain-orphan-root-canary").then_some(crate::domain::NONE))
        };
        // The pressure cells are cleared before the poll can find the Domain: a look in between would take the old occupant's counters as where this one starts.
        parent.and_then(new_domain)
    };
    let mut refused_dom = None;

    // Three bounded steps, each masked only by its own lock: the slot under `POOL_LOCK`, the wait-graph reset, the enqueue under the target CPU's lock. Between them the slot holds a Ready task in no queue that nothing has a TID for: a creator preempted there only starts it later.

    // Address spaces the slot's previous occupant left behind are captured under `POOL_LOCK` and destroyed after interrupts are back on: a teardown walks hundreds of frames.
    let mut stale_space: Option<azos_mm::aspace::SpaceRef> = None;
    let mut stale_exec_old: Option<azos_mm::aspace::SpaceRef> = None;

    let result = unsafe {
        let alloc = {
            let mut pool = PoolGuard::acquire();
            // Gate canary `pool-lock-spin-canary`: this step, interrupts masked, held twice the RT contract's bound (`LOCK_MAX_HOLD_US`). Never in a real build.
            #[cfg(feature = "pool-lock-spin-canary")]
            {
                use azos_time::{now, TIMER_FREQ};
                let end = now() + TIMER_FREQ * 2 * azos_limits::LOCK_MAX_HOLD_US / 1_000_000;
                while now() < end {
                    core::hint::spin_loop();
                }
            }

            // A child whose exit will be reported needs room for its notice (`exit_note::admits`): one atomic load when no notice is queued.
            let admitted = init.parent == 0 || {
                let notices = EXIT_NOTICES_QUEUED.load(Ordering::Acquire) as usize;
                notices == 0 || exit_note::admits(pool.free_count(), notices)
            };
            if !admitted {
                EXIT_NOTICE_REFUSALS.fetch_add(1, Ordering::Relaxed);
            }

            match if admitted && dom.is_some() { alloc_slot(&mut pool) } else { None } {
                None => {
                    refused_dom = dom;
                    None
                }
                Some(idx) => {
                    // A slot reclaimed at claim time still names its previous stack.
                    azos_mm::kstack::free(KSTACK[idx].swap(stack, Ordering::Relaxed));
                    PARENT_TID[idx].store(init.parent, Ordering::Relaxed);
                    if initial == TaskState::Held {
                        held::made_by_caller(idx);
                    }
                    let task = task_mut(idx);

                    // `alloc_tid` skips any candidate a live task still holds once the counter has wrapped.
                    let tid = alloc_tid();
                    // The new TID under the slot lock: a priority write for the previous occupant lands before the reset or finds the new TID and does nothing (`TaskDonation::holds`).
                    let dc = TaskDonation::new(idx, 0);
                    crate::donation::DonationCell::lock(&dc);
                    // Before the TID is published, so whoever resolves it (`idx_for_tid`) finds the domain and the name in place.
                    task.mem.reset();
                    task.domain.store(dom.unwrap_or(crate::domain::NONE), Ordering::Relaxed);
                    task.syscall_filter.store(&init.syscall_filter.unwrap_or_else(SyscallFilter::disabled));
                    let name_bytes = name.as_bytes();
                    let len = name_bytes.len().min(31);
                    task.name[..len].copy_from_slice(&name_bytes[..len]);
                    task.name[len] = 0;
                    task.publish_tid(tid);
                    TID_SLOT[tid as usize & (TID_SLOT_LEN - 1)].store(idx as u16, Ordering::Relaxed);

                    task.priority.store(priority, Ordering::Relaxed);
                    task.base_priority.store(priority, Ordering::Relaxed);
                    crate::donation::DonationCell::unlock(&dc);
                    // Slot-reuse hazards for the cross-hart flags: a stale `wake_pending` is a phantom wakeup on the first block; a stale `fork_ctx_ready` makes a new fork child enter the previous process's image; `context_saving` is cleared as insurance; a stale `queued` makes the task un-enqueueable as a duplicate.
                    task.queued.store(false, Ordering::Relaxed);
                    task.fork_ctx_ready.store(false, Ordering::Relaxed);
                    task.fork_entry   = 0;
                    task.fork_user_sp = 0;
                    task.fork_satp    = 0;
                    // Same for the exec hand-off: a stale `exec_ctx_ready` would make the next ecall enter the dead process's image, and its pending `exec_old_space` goes to the reuse-time reclaim instead of leaking.
                    if task.exec_ctx_ready.swap(false, Ordering::Relaxed) {
                        crate::syscall_work::down(crate::syscall_work::EXEC);
                        stale_exec_old = task.exec_old_space.get();
                    }
                    task.exec_entry   = 0;
                    task.exec_user_sp = 0;
                    task.exec_sstatus = 0;
                    task.exec_satp    = 0;
                    task.exec_seed    = 0;
                    task.exec_old_space.set(None);
                    task.context_saving.store(false, Ordering::Relaxed);
                    task.set_affinity(affinity);
                    // One plain store resets the state and clears a stale wake stamp. A TID-directed waker may still hold this slot: the new generation fails its CAS on the old word, and Release orders the new TID before this word for its `addressee` check (`sched_word::wake_transition`).
                    task.state_word.store(
                        crate::task::sched_word::reused_in(task.state_word.load(Ordering::Relaxed), initial),
                        Ordering::Release,
                    );
                    // K-C26 provenance — see `Task::ready_site`.
                    task.ready_site.store(
                        crate::task::ready_site::at(crate::task::ready_site::CREATE, current_cpu_id()),
                        Ordering::Relaxed,
                    );
                    task.wait_reason.store(WaitReason::None);
                    // A reservation the previous occupant still held (it died without passing the dispatch tail's reap) leaves its hart's set and ledger.
                    rt::release(idx);
                    classes::on_slot_reset(idx, priority);
                    crate::group::slot_reset(idx);
                    task.stack_idx      = idx;
                    task.entry_fn       = entry_fn as usize;
                    task.entry_arg      = arg;

                    // The plain entry points (`task_create`, `task_create_affinity`) default to `BestEffort`.
                    task.sched_class_raw     = init
                        .class_raw
                        .unwrap_or(crate::task::DEFAULT_SCHED_CLASS_RAW);
                    classes::on_row_class(idx, task.sched_class_raw);
                    crate::fp::reset(idx);
                    crate::ioport::reset(idx);
                    // A stale set of PAC keys must not reach the next task in this slot.
                    crate::pac::clear(idx);
                    task.abi = if azos_limits::PERSONALITY_LINUX { init.abi } else { crate::task::ABI_NATIVE };
                    #[cfg(feature = "personality-state")]
                    task.personality_state.set(init.personality_state);
                    publish_filter_word(idx);

                    let stack_top = task_stack_top(idx);
                    let stack_top = stack_top - <azos_arch::ArchImpl as ArchPlatform>::TASK_ENTRY_SP_BIAS;

                    let entry_addr = task_entry_wrapper as *const () as usize as CtxReg;
                    let target_cpu = if initial == TaskState::Held {
                        current_cpu_id()
                    } else {
                        pick_target_cpu(affinity, priority, idx)
                    };
                    task.context = TaskContext {
                        sp: stack_top as CtxReg,
                        pc: entry_addr,
                        ra: entry_addr,
                        tp: target_cpu as CtxReg,
                        ..Default::default()
                    };
                    // The slot's home is now known: until here its placement-histogram key was `NONE`, which `pick_target_cpu(.., idx)` excluded.
                    hist_reaccount(idx);
                    band_reaccount(idx);

                    // Fallback reclaim: `task_exit()` frees the dying task's address space itself (`release_address_space_at_exit`), so an `aspace` found here belongs to a task that never ran that path (a child published after it exited). Captured under `POOL_LOCK`, destroyed after interrupts are back on (`stale_space`).
                    //
                    // Residual window: the Zombie arm clears `TASK_VALID` shortly before `context_switch()` writes `satp`, so a claim can land while the freeing hart is still on the dying table. That hart only runs straight-line IRQ-off code through kernel tables the teardown borrows and never frees; the root, which it still needs, is freed last. A host that deschedules the vCPU inside that tail broke the argument, so the teardown refuses a root any hart still publishes (`Mmu::root_holders`) and the race becomes a leaked address space.
                    {
                        // A new task starts on the kernel's root; a user address space is installed later by `set_task_user_info` / `set_current_user_info`. Copying the creator's live `satp` once ran an io_ring poller on a user table that its owner's exit frees (see `kernel_task_satp`).
                        task.task_satp = kernel_task_satp();
                        stale_space    = task.aspace.take();
                        task.user_brk  = 0;
                        task.user_mmap_low = 0;
                        task.reap_on_resume = 0;
                        // A resume point is spent by every resume; reset it anyway, as `reap_on_resume`, so no path that ends a task without resuming it hands one on.
                        task.fast_resume_pc.store(0, Ordering::Relaxed);
                    }

                    // Stack canary at the lowest address, where an overflow lands first (`stack_canary_check()`); skipped with guard pages, where that page is unmapped.
                    if !GUARD_PAGES_ACTIVE.load(Ordering::Acquire) {
                        (KSTACK[idx].load(Ordering::Relaxed) as *mut u64).write_volatile(stack_canary());
                    }

                    Some((idx, target_cpu))
                }
            }
        }; // pool lock released here

        match alloc {
            None => None,
            Some((idx, target_cpu)) => {
                // `target_cpu` may differ from the creating CPU: always the locked wrapper. A brand-new task is never a duplicate, so a refused enqueue means the queue is full: fail the creation and give the slot back rather than return an index that never runs (`fork()` reports -1).
                //
                // The previous occupant's wait-graph state (effective attribute, boost floor, owner references) is reset before the enqueue, outside `POOL_LOCK`: a reset takes the graph lock three times.
                classes::on_slot_graph_reset(idx);
                if initial == TaskState::Ready && !cpu_enqueue_locked::<false>(target_cpu, idx) {
                    {
                        let mut pool = PoolGuard::acquire();
                        pool.slot_free(idx);
                        azos_mm::kstack::free(KSTACK[idx].swap(0, Ordering::Relaxed));
                        hist_reaccount(idx);
                        crate::domain::leave(TASKS[idx].take_domain());
                        // Mirror of `alloc_slot`'s sentinel protocol: unpublish, fence, clear the tid, so no lock-free scan matches this TID against the slot's next life.
                        core::sync::atomic::fence(Ordering::Release);
                        (*TASKS.get_mut(idx)).clear_tid();
                    }
                    // The claim already took the slot's `aspace`: the captured stale spaces must be destroyed on this exit too, or they become unreachable.
                    if stale_space.is_some() || stale_exec_old.is_some() {
                        REUSE_TEARDOWNS.fetch_add(1, Ordering::Relaxed);
                        reclaim_stale_spaces(stale_space, stale_exec_old, azos_mm::pmm::Books::Kernel);
                    }
                    return None;
                }

                Some(idx)
            }
        }
    };

    if let Some(k) = refused_dom {
        crate::domain::leave(k);
    }
    if result.is_none() {
        azos_mm::kstack::free(stack);
    }
    // The task list shows the task before its creator learns its TID.
    if let Some(idx) = result {
        view_note(idx);
    }
    // The proc class's spawn record (every task, kernel or user, fork or spawn, is created here).
    if azos_trace::proc_on() {
        if let Some(idx) = result {
            azos_trace::raw::proc_spawn(task_ref(idx).tid(), current_task_tid());
        }
    }
    // Reuse-time reclaim of the previous occupant's address spaces, with interrupts on. The new task is already enqueued, which is harmless: it holds no `aspace`. It finds something only in the cases `release_address_space_at_exit` lists.
    if stale_space.is_some() || stale_exec_old.is_some() {
        REUSE_TEARDOWNS.fetch_add(1, Ordering::Relaxed);
        reclaim_stale_spaces(stale_space, stale_exec_old, azos_mm::pmm::Books::Kernel);
    }
    result
}

/// Destroy address spaces recovered from an exiting task ([`release_address_space_at_exit`]) or a reused slot, only for tables no hart can still hold in satp or TLB. Goes through `process::destroy_user_address_space`, which spares the frames of shared and physical-range mappings (owned by the shm registry or the hardware).
/// `books`: the exiting task's Domain, or the kernel's for a slot whose last task left none behind.
/// Of each of the two, what it held if its teardown was refused.
fn reclaim_stale_spaces(space: Option<azos_mm::aspace::SpaceRef>, exec_old: Option<azos_mm::aspace::SpaceRef>, books: azos_mm::pmm::Books) -> [Option<azos_mm::space_bill::Left>; 2] {
    [space, exec_old].map(|s| s.and_then(|r| crate::process::destroy_user_address_space(r, books)))
}

/// Create a kernel task, auto-assigned to the CPU where a task of this priority will get dispatched ([`find_best_cpu`]). Returns the pool index.
pub fn task_create(name: &str, entry_fn: fn(usize), arg: usize, priority: u32) -> usize {
    task_create_affinity(name, entry_fn, arg, priority, -1)
}

/// Does slot `idx` hold the live task `tid`? A read for a slot a caller kept as a hint, not a promise.
#[inline(always)]
pub fn slot_holds(idx: usize, tid: u32) -> bool {
    tid != 0 && idx < MAX_TASKS && (TASK_VALID[idx].load(Ordering::Relaxed) && TASKS[idx].tid() == tid)
}

/// The task pool as the TID lookup reads it.
pub(super) struct Pool;

impl crate::tid_scan::Slots for Pool {
    #[inline(always)]
    fn live(&self, idx: usize) -> bool {
        TASK_VALID[idx].load(Ordering::Relaxed)
    }
    #[inline(always)]
    fn tid(&self, idx: usize) -> u32 {
        TASKS[idx].tid()
    }
}

/// Slot index of `tid`: O(1) on a `TID_SLOT` hint hit, an O(`MAX_TASKS`) scan on a miss. Every wake path, the exit-note orphan check and `alloc_tid`'s post-wrap search rely on the hit being cheap.
pub fn idx_for_tid(tid: u32) -> Option<usize> {
    // The hint is checked like any scanned slot: a stale or colliding one costs the scan.
    let hint = TID_SLOT[tid as usize & (TID_SLOT_LEN - 1)].load(Ordering::Relaxed) as usize;
    let found = crate::tid_scan::find(&Pool, hint, tid, MAX_TASKS)?;
    if found.scanned {
        // Re-publish the hint. A later TID sharing this bucket overwrote it at its creation and nothing put it
        // back when that task exited: every lookup of this TID then walked the table.
        TID_SLOT[tid as usize & (TID_SLOT_LEN - 1)].store(found.idx as u16, Ordering::Relaxed);
    }
    Some(found.idx)
}

/// Translate a slot index in `TASKS[]` to its `tid`. Inverse of
/// [`idx_for_tid`]. Returns `None` if the slot is not a valid task.
pub fn tid_for_idx(idx: usize) -> Option<u32> {
    if idx >= MAX_TASKS {
        return None;
    }
    if TASK_VALID[idx].load(Ordering::Relaxed) {
        Some(TASKS[idx].tid())
    } else {
        None
    }
}

pub(crate) fn invoke_task_exec_hook(tid: u32, old_root: usize) {
    crate::task_hooks::exec(tid, old_root);
}

/// Slot `idx`'s row of the task list changed ([`crate::TaskHooks::view`]).
#[inline]
pub(crate) fn view_note(idx: usize) {
    crate::task_hooks::view(idx);
}

/// Does the live task `tid` still hold a user address space? `false` for a kernel task, a task whose exit tore it down, and a TID with no slot.
pub fn tid_holds_address_space(tid: u32) -> bool {
    match idx_for_tid(tid) {
        Some(idx) => task_ref(idx).aspace.is_some(),
        None => false,
    }
}

/// The fork-time capability grant ([`crate::TaskHooks::fork`]): a no-op before the boot install, so a host test or early fork never fails for lacking it.
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
pub(crate) fn invoke_task_fork_hook(parent_tid: u32, child_tid: u32) {
    crate::task_hooks::forked(parent_tid, child_tid);
}

/// Tear down the exiting task's address space on its own exit path, after the exit hook and before the Zombie mark. Interrupts are on, so a tick may switch this task out and back in anywhere; the order is load-bearing:
///
/// 1. `task_satp` becomes the kernel root and `aspace` is taken first: a switch back in installs the kernel root, never the table being freed.
/// 2. This hart leaves the user table (riscv64 `csrw satp`; aarch64 `TTBR0_EL1` to the device-only low-half root plus a local `tlbi vmalle1`); kernel text, data and stacks keep resolving.
/// 3. Then the teardown. No hart holds the table: no thread of the process is left on another hart, and a switch to a kernel task installs the kernel root on every ISA. Stale entries under `TLB_RETAIN` carry the space's ASID, which is not reissued before a rollover that flushes every hart, so no `TLBI ASIDE1IS` is needed. `Mmu::root_holders` checks the claim: a hart still on the table gets the space refused and leaked, never freed under it.
///
/// A pending exec hand-off leaves the replaced table in `exec_old_space`; it is freed here too. The reuse-time reclaim in `try_task_create_affinity` stays as the fallback for a table published on a slot after its task passed this point.
unsafe fn release_address_space_at_exit(idx: usize) {
    let task = task_mut(idx);
    if task.aspace.is_none() && !task.exec_ctx_ready.load(Ordering::Relaxed) {
        return; // a kernel task: nothing to release, nothing to switch
    }

    // Where the kernel root is published late (aarch64's device-only low-half root), a task that left before it keeps both tables for the reuse fallback.
    let Some(kernel_root) = azos_arch::ARCH.exit_root_published() else {
        return;
    };

    // Step 1.
    task.task_satp = kernel_task_satp();
    let space = task.aspace.take();
    task.user_brk = 0;
    task.user_mmap_low = 0;
    let exec_old = if task.exec_ctx_ready.swap(false, Ordering::Relaxed) {
        crate::syscall_work::down(crate::syscall_work::EXEC);
        task.exec_old_space.take()
    } else {
        None
    };
    // The switch below must not be hoisted above the stores that tell a context switch which root to install for this task.
    core::sync::atomic::compiler_fence(Ordering::SeqCst);

    // Step 2. `exit-satp-canary` (gate canary) skips it: the teardown then finds this hart still on the table and must refuse it (see step 3).
    #[cfg(not(feature = "exit-satp-canary"))]
    crate::asid::leave_user_root(kernel_root);
    #[cfg(feature = "exit-satp-canary")]
    let _ = kernel_root;

    // Step 3.
    EXIT_TEARDOWNS.fetch_add(1, Ordering::Relaxed);
    // Taken while the space is one, given back once its frames are free. An exec already gave back the bill of `exec_old`.
    let left = space.map(|s| s.bill().take());
    let [refused, old_refused] = reclaim_stale_spaces(space, exec_old, azos_mm::pmm::Books::of(Some(task.domain())));
    let kept = left.filter(|_| refused.is_some());
    super::space_bill::torn_down(task.domain(), left, refused.is_some());
    if let Some(kept) = kept {
        say_kept_bill(task.domain(), kept);
    }
    if let Some(held) = old_refused {
        super::space_bill::charge_again(|| task.domain(), held);
    }
}

/// A refused teardown keeps the frames of `kept`: the Domain `key` must pay on for them. Read after the bill was settled.
fn say_kept_bill(key: crate::domain::Key, kept: azos_mm::space_bill::Left) {
    let (used, limit) = crate::domain::used_limit(key);
    let d = crate::domain::index(key);
    azos_records::kwarn!("[MM] exit teardown refused: Domain {} pays on for {} pages and {} bytes of page tables ({} of {} pages charged)",
        d, kept.pages, kept.table_bytes, used, limit);
    if !kept.paid_by(used) {
        azos_records::kerr!("[MM] FAILED: Domain {} is charged {} pages, fewer than the {} its refused teardown kept", d, used, kept.pages);
    }
}

/// Address spaces torn down on the exit path ([`release_address_space_at_exit`]).
pub static EXIT_TEARDOWNS: AtomicU32 = AtomicU32::new(0);

/// Address spaces the slot-reuse fallback (K-C22(B)) found and tore down. Zero on a run where every exit released its own.
pub static REUSE_TEARDOWNS: AtomicU32 = AtomicU32::new(0);

/// Exit notices published while the exiting task still held its address space ([`note_exit`]); nonzero means a parent could reap a child whose memory was not back.
pub static EARLY_EXIT_NOTICES: AtomicU32 = AtomicU32::new(0);

/// Totals of the exit path since boot, over every task: the admin introspection
/// region's `metrics/exits`.
#[derive(Clone, Copy, Debug)]
pub struct ExitCounts {
    /// Address spaces released on their own task's exit path.
    pub teardowns: u32,
    /// Address spaces a slot claim found still allocated.
    pub reuse_teardowns: u32,
    /// Notices published while the exiting task still held its address space.
    pub early_notices: u32,
    /// Notices that found no room.
    pub notice_drops: u32,
    /// Spawns refused because unreaped notices hold the free slots.
    pub notice_refusals: u32,
}

pub fn exit_counts() -> ExitCounts {
    let read = |c: &AtomicU32| c.load(Ordering::Relaxed);
    ExitCounts {
        teardowns: read(&EXIT_TEARDOWNS),
        reuse_teardowns: read(&REUSE_TEARDOWNS),
        early_notices: read(&EARLY_EXIT_NOTICES),
        notice_drops: read(&EXIT_NOTICE_DROPS),
        notice_refusals: read(&EXIT_NOTICE_REFUSALS),
    }
}

/// Never returns.
pub fn task_exit() -> ! { task_exit_with_code(0) }

/// End only the calling thread (Linux `exit`). For a task in no thread group it is [`task_exit_with_code`]; a group leader waits until it is the last member.
pub fn thread_exit(code: i32) -> ! {
    if let Some(idx) = current_slot() {
        crate::group::mark_thread_only(idx);
    }
    task_exit_with_code(code)
}

/// The thread-group half of an exit, run first.
///
/// A whole-process exit (anything but [`thread_exit`]) marks the group ending
/// with `code` and stops every other member. A member (not the leader) then
/// ends here, alone: its clear-tid word cleared and woken while its address
/// space is still installed, its own objects released by the exit hook (the
/// shared tables are skipped there, `group::shares_tables`), its slot moved
/// off the shared root WITHOUT destroying it, and no exit notice (a thread
/// is nobody's child). The leader waits until it is the last member and then
/// returns the code its exit reports (the group's, when the group ended);
/// the rest of its exit releases what the group shared. When the last member
/// left it a new image, it enters that and does not come back (`exec`).
unsafe fn group_exit(idx: usize, tid: u32, code: i32) -> i32 {
    let lead = crate::group::lead_of_idx(idx);
    if lead == 0 {
        let _ = crate::group::take_thread_only(idx);
        // A process with no other thread: nobody of its own can wait on its robust words, but they are marked as Linux marks them.
        robust_list_exit(idx, tid, tid);
        return code;
    }
    // The leader's robust words go before it waits to be alone: the siblings it outlives may be blocked on them.
    if lead == tid {
        robust_list_exit(idx, tid, lead);
        // What the walk could not read, or the list does not name, by the kernel's own state.
        classes::release_pi_futexes(idx, true);
    }
    if !crate::group::take_thread_only(idx) && crate::group::begin_exit(lead, code) {
        let mut members = [0u32; crate::group::GROUP_THREADS_MAX as usize];
        let n = crate::group::members_of(lead, tid, &mut members).min(members.len());
        for &m in &members[..n] {
            let _ = task_stop(m, true, StopReason::SHUTDOWN);
        }
    }
    if lead != tid {
        member_exit(idx, tid, lead, code);
    }
    // The leader's own clear-tid word is cleared and woken as a member's is, while the address space is installed and only while another thread shares it (`mm_users > 1`), as Linux `mm_release` does. A leader ending by `pthread_exit` while its threads run is the case: musl holds its thread-list lock across that exit and relies on this clear, or the next `pthread_create` waits forever.
    if crate::group::live_members(lead) > 1 && !cfg!(feature = "leader-cleartid-canary") {
        clear_tid_word(idx, lead);
    }
    // The leader waits to be alone. Each member's exit wakes it; the deadline backstops a wake that found it not yet asleep.
    while crate::group::live_members(lead) > 1 {
        #[cfg(feature = "personality-linux")]
        super::exec::claim_from_thread(idx, lead);
        let deadline = azos_time::now()
            .saturating_add(azos_time::TIMER_FREQ / 100);
        crate::task_block(WaitReason::Timer(deadline));
    }
    #[cfg(feature = "personality-linux")]
    super::exec::enter_if_handed(idx, lead);
    let code = crate::group::exiting(lead).unwrap_or(code);
    crate::group::dissolve(lead, idx);
    code
}

/// Clear and wake the clear-tid word of the task in slot `idx` (process `proc_id`) while its address space is installed. Best effort. A word of a shm region wakes the region's key (`futex::wake_in`).
unsafe fn clear_tid_word(idx: usize, proc_id: u32) {
    let addr = crate::group::take_clear_tid(idx);
    // Gate canary only: the word is never cleared (a join never returns).
    if cfg!(feature = "threads-no-cleartid-canary") {
        return;
    }
    if addr == 0 || addr & 3 != 0 {
        return;
    }
    if crate::UserPtr::<u32>::new(addr).write(&0).is_ok() {
        let _ = crate::futex::wake_in(proc_id, addr, 1);
    }
}

/// Hand the robust futex list of the task in slot `idx` (thread `tid` of
/// process `proc_id`; Linux `set_robust_list`) to the personality's walk while
/// its address space is installed. Run before the clear-tid wake: a joiner may
/// free the thread's stack, where musl keeps the list head, once that word
/// is cleared.
#[cfg(not(feature = "personality-linux"))]
fn robust_list_exit(_idx: usize, _tid: u32, _proc_id: u32) {}

#[cfg(feature = "personality-linux")]
fn robust_list_exit(idx: usize, tid: u32, proc_id: u32) {
    let head = crate::group::take_robust_list(idx);
    // Gate canary only: the list is never walked (a lock its owner died holding stays held; the next locker sleeps).
    if head == 0 || cfg!(feature = "robust-list-canary") {
        return;
    }
    crate::linux_hooks::robust_exit(proc_id, idx, head, tid);
}

/// The current task execs, its old image's root still installed: the locks that image held go to their waiters, in this
/// process or another, as at an exit (Linux `futex_exec_release`). The TID lives on, so no waiter would ever find its owner dead.
pub(crate) fn release_image_locks() {
    let Some(idx) = current_slot() else { return };
    let tid = TASKS[idx].tid();
    robust_list_exit(idx, tid, crate::group::proc_of(idx, tid));
    classes::release_pi_futexes(idx, false);
}

/// The exit of a thread-group member that is not the leader (see
/// [`group_exit`]). Never returns.
pub(super) unsafe fn member_exit(idx: usize, tid: u32, lead: u32, code: i32) -> ! {
    TASK_EXITING[idx].store(true, Ordering::Release);
    let last = depart_domain(idx);
    robust_list_exit(idx, tid, lead);
    clear_tid_word(idx, lead);
    TASK_EXIT_CODE[idx].store(code, Ordering::Relaxed);
    crate::task_hooks::exit(tid);
    crate::domain::end_member(task_domain(idx), last, code);
    // Off the shared root, never destroying it: a slot reused with `aspace` still set would tear the group's address space down.
    {
        let task = task_mut(idx);
        task.task_satp = kernel_task_satp();
        let kernel_root = azos_arch::ARCH.exit_root_published().unwrap_or(0);
        task.aspace.set(None);
        task.user_brk = 0;
        task.user_mmap_low = 0;
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
        crate::asid::leave_user_root(kernel_root);
    }
    // D2: out of the domain BEFORE the leader can learn it is alone, so its exit finds the domain unshared and takes the capability table with it.
    leave_domain(idx);
    let _ = crate::group::member_gone(lead, tid);
    wake_task_by_tid(lead, &|r| matches!(r, WaitReason::Timer(_)));
    classes::on_task_exit(idx);
    // after the graph's owner-died hand-over, the held table forgets the locks this task dies holding (the panic policy's `mutex-held`).
    azos_sync::held::held_forget(tid);
    azos_sync::claim::held_forget(tid);
    {
        let _pool = PoolGuard::acquire();
        task_mut(idx).set_state(TaskState::Zombie);
        hist_reaccount(idx);
        band_reaccount(idx);
        view_note(idx);
    }
    let _ = azos_arch::ARCH.disable_all();
    do_schedule(SwitchReason::Voluntary);
    loop {
        azos_arch::ARCH.enable_all();
        azos_arch::Cpu::wait_for_interrupt(&azos_arch::ARCH);
    }
}

/// Same as [`task_exit`] but preserving the exit code for the parent.
pub fn task_exit_with_code(code: i32) -> ! {
    // A fault or forced stop at a return to user mode arrives with the trap's mask still on, and the exit hook takes sleeping locks. Gate canary `exit-irq-masked-canary` leaves it masked.
    if !cfg!(feature = "exit-irq-masked-canary") {
        azos_arch::ARCH.enable_all();
    }
    // Exit cannot be refused or deferred. A task exiting inside a critical section is a bug, but refusing to switch away from a Zombie strands the hart. Force the depth to 0 and continue; the counter records it.
    // Masked: the depth read is this hart's, not one the task has just left.
    let irq = azos_arch::ARCH.disable_all();
    if azos_sync::preempt::disabled() {
        preempt_audit::bump(&preempt_audit::EXIT_WHILE_ATOMIC);
        azos_sync::preempt::force_zero_depth();
    }
    azos_arch::ARCH.restore(irq);
    let t_exit = crate::prof::t();
    if azos_trace::proc_on() {
        azos_trace::raw::proc_exit(current_task_tid(), code);
    }
    unsafe {
        let (cpu, idx) = here();
        #[cfg(feature = "exit-stale-hart-canary")]
        stale_hart_canary::arm(cpu, idx);
        #[cfg(not(feature = "exit-stale-hart-canary"))]
        let _ = cpu;
        // A thread group's member ends here alone; its leader waits to be the last and exits with the group's code. So the re-parenting below (`note_exit`) runs once, when the last thread is gone: a member posts no notice, has no children of its own (a fork from it is its process's child, `current_proc_tid`) and is never re-parented (its parent link is 0).
        let code = if idx != usize::MAX {
            held::cancel_on_exit(idx);
            group_exit(idx, TASKS[idx].tid(), code)
        } else { code };
        // Publish "exiting" before anything else below (`note_exit`, the driver-crash notice, the exit hook `task_release_all`): see `TASK_EXITING`.
        if idx != usize::MAX {
            // Whether `note_exit` re-parents this task's children, published with (before) the exiting mark that readers pair it with.
            EXIT_REPARENTS[idx].store(
                task_ref(idx).aspace.is_some() && !cfg!(feature = "orphan-reparent-canary"),
                Ordering::Relaxed,
            );
            TASK_EXITING[idx].store(true, Ordering::Release);
        }
        let last = idx != usize::MAX && depart_domain(idx);
        // Give back the row instance this task held before the exit notice: a parent woken by `note_exit` may spawn again at once. Taken to 0 first, so it is returned once.
        if idx != usize::MAX {
            row_end(TASKS[idx].mem.row.swap(0, Ordering::Relaxed), code == 0);
        }
        if idx != usize::MAX {
            // Read the dying task's identity before anything else touches it. The driver manager and the exit hook are keyed on `exit_tid`, not `idx`: a slot number names whoever sits there now, and slots are recycled.
            let exit_tid = task_mut(idx).tid();
            // Tell the driver manager if this was a registered driver, so auto-restart can start. Keyed on the TID: a slot index would blame whichever driver last occupied the slot.
            crate::driver::driver_on_crash_with_time(exit_tid, azos_time::awake_now_ms());

            // Release resources keyed by this TID before the slot can be reused. Do not move this block: the exit hook (`azos_ipc::task_release_all`, which calls `cap_store::reset`) resolves the TID to a slot and succeeds only while `TASK_VALID[idx]` is true, so it must run before the `Zombie` marking below, or typed capabilities stop being revoked on exit without any error.
            TASK_EXIT_CODE[idx].store(code, Ordering::Relaxed);
            let t_ph = crate::prof::t();
            crate::task_hooks::exit(exit_tid);

            // The address space goes here, in the exiting task's own context: after the exit hook (whose shm and io_ring unmaps walk `current_user_pt()`), before the Zombie mark. Freed at slot reuse instead, an unrelated later `fork` paid ~47k instructions for a dead process's tables.
            crate::prof::add(12, t_ph);
            let t_ph = crate::prof::t();
            release_address_space_at_exit(idx);
            crate::prof::add(13, t_ph);
            let t_ph = crate::prof::t();

            // The post-teardown hook wakes the driver supervisor here, not from the exit hook, so a restart never runs beside the dead driver's address space.
            crate::task_hooks::exit_late(exit_tid);

            // The exit notice goes out here, after the exit hook and the address-space teardown (Linux's `exit_mm` before `exit_notify`): a parent's `wait` returns only once this task's capabilities, handles and memory are back, so a parent that reaps and at once forks never competes with a half-torn-down child. Before the Zombie mark, because from there the slot may be freed on any switch. A parent polling `wait` with `yield` at a higher priority on this hart stalled it when the notice sat earlier; the cure is on the waiting side, a poll sleeps between looks. `note_exit` counts a notice published while the address space is still held (`EARLY_EXIT_NOTICES`, syscall 605).
            crate::prof::add(15, t_ph);
            let t_ph = crate::prof::t();
            // Before the notice: whoever it wakes to see that all of a subtree ended finds this one over.
            let ended = crate::domain::record_end(task_domain(idx), last, code);
            // Off the task list first ([`task_ended_at`]): a parent on another CPU reaps the moment the notice is out, and a reaped child is not listed.
            view_note(idx);
            note_exit(idx, code);
            crate::prof::add(14, t_ph);
            // The process's end is told to the ports bound to its Domain after its exit notice, in the task's own context (a wake is not safe where the slot is reaped).
            if ended {
                crate::domain::tell_end(task_domain(idx), code);
            }

            classes::on_task_exit(idx);
            azos_sync::held::held_forget(exit_tid);
            azos_sync::claim::held_forget(exit_tid);
            // Mark Zombie only: `TASK_VALID` stays true and `current_idx` keeps pointing at `idx` until `do_schedule()` can free it.
            {
                let _pool = PoolGuard::acquire();
                task_mut(idx).set_state(TaskState::Zombie);
                hist_reaccount(idx);
                band_reaccount(idx);
                view_note(idx);
            } // pool lock released
        }

        crate::prof::add(11, t_exit);
        crate::prof::report(11, 40);
        let _ = azos_arch::ARCH.disable_all();
        do_schedule(SwitchReason::Voluntary);
    }

    loop {
        azos_arch::ARCH.enable_all();
        azos_arch::Cpu::wait_for_interrupt(&azos_arch::ARCH);
        // Timer interrupt → schedule() → do_schedule() → may context-switch away. If not, we just loop again.
    }
}

/// Voluntarily yield the CPU to the next ready task. A yield inside a critical section is refused, not deferred: the hart must keep running the only task that can release the lock. This is also the deferred-reschedule callback's guard, so a guard drop nested in another critical section cannot switch early.
#[inline]
pub fn task_yield() {
    yield_as(SwitchReason::Voluntary);
}

/// The deferred-reschedule callback (`preempt::set_resched_callback`): a tick that found this hart inside a critical section recorded a debt (`tick_admit`'s `Defer` arm), and the outermost guard's drop pays it here. The switch is the timer taking the CPU, so it counts as `Preempted`, as Linux counts a preemption on the way out of a syscall in `nivcsw`.
pub fn task_preempt_deferred() {
    yield_as(SwitchReason::Preempted);
}

#[inline(always)]
fn yield_as(why: SwitchReason) {
    use azos_sync::preempt_core::VoluntaryAdmission;
    if azos_sync::preempt_core::voluntary_admission(azos_sync::preempt::depth())
        == VoluntaryAdmission::RefuseAtomic
    {
        preempt_audit::bump(&preempt_audit::YIELD_WHILE_ATOMIC);
        return;
    }
    crate::swcensus::yield_enter();

    let sstatus = azos_arch::ARCH.disable_all();

    unsafe { do_schedule(why); }

    azos_arch::ARCH.restore(sstatus);
}

/// Called from the timer interrupt handler. RT tasks are preempted only by a strictly higher-priority ready task, fair tasks by EEVDF (`fairq::tick`); the idle task is switched at every tick. On a hart with RT state (`rt::active`), `rt::tick` charges and may preempt first: band budget, CBS budget, EDF order inside a level.
#[wcet(30_us)]
pub fn schedule() {
    debug_assert!(!azos_arch::Interrupts::interrupts_enabled(&azos_arch::ARCH), "schedule runs from the timer trap, interrupts masked");
    let cpu = current_cpu_id();
    // The interrupt that brought us here may be the slice end itself.
    fairq::lower_cover(cpu);
    // The preemption check is not here but at each of the two `do_schedule` sites below, after the tick bookkeeping: runtime accounting and the RT band / CBS charge must happen whether or not this hart is in a critical section.
    unsafe {
        let current_idx = PER_CPU[cpu].current_idx.load(Ordering::Relaxed);
        // A lingering Zombie (`task_exit()` found no ready task and idles on its own stack) is not the task currently running: crediting its runtime is wrong, and the preemption-avoidance branches below could `return` without calling `do_schedule()`, starving this CPU of dispatches. Treat it like the idle case (`current_idx == MAX`); `do_schedule()` frees the slot once it finds a next task.
        let current_idx = if current_idx != usize::MAX
            && task_mut(current_idx).state() == TaskState::Zombie
        {
            usize::MAX
        } else {
            current_idx
        };
        // The tick updates the running task's and this CPU's utilisation (an idle tick, the CPU's alone).
        #[cfg(feature = "energy")]
        energy::on_tick(cpu, current_idx);
        if current_idx != usize::MAX {
            let task = task_mut(current_idx);
            task.total_runtime += 1;

            // Band budget, CBS budget and EDF order. A hart with none of them pays one per-hart load here.
            if rt::active(cpu) && rt::tick(cpu, current_idx) {
                RT_TICK_PREEMPTS.fetch_add(1, Ordering::Relaxed);
                if tick_admit() { do_schedule(SwitchReason::Preempted); }
                return;
            }

            // The class of the running task decides; a better class with a task queued always takes the CPU.
            if !classes::tick(cpu, current_idx) {
                fairq::cover_current(cpu, current_idx);
                return;
            }
        } else if rt::active(cpu) && rt::tick(cpu, usize::MAX) {
            // Nothing real runs (idle-equivalent): a replenished reservation or a rolled band window is dispatched below like any tick.
            RT_TICK_PREEMPTS.fetch_add(1, Ordering::Relaxed);
        }
        if tick_admit() { do_schedule(SwitchReason::Preempted); }
    }
}

/// Involuntary-preemption admission for the tick and reschedule-IPI path: `true` if this tick may enter `do_schedule`. Call it after the tick bookkeeping and immediately before the switch; the accounting is not preemption and must run in a critical section too.
///
/// The `Defer` arm records a debt, paid by the drop of the outermost `PreemptGuard` through the resched callback once interrupts are on. The `Switch` arm clears the debt: a tick that reached the scheduler served what an earlier deferred tick was owed.
#[inline]
fn tick_admit() -> bool {
    use azos_sync::preempt_core::TickDispatch;
    match azos_sync::preempt_core::tick_dispatch(azos_sync::preempt::depth()) {
        TickDispatch::Defer => {
            azos_sync::preempt::set_need_resched();
            false
        }
        TickDispatch::Switch => {
            azos_sync::preempt::clear_need_resched();
            true
        }
    }
}

/// Ticks on which `rt::tick` asked for a preemption (band or CBS budget, EDF order). Read by the SCHED-RT rows.
pub static RT_TICK_PREEMPTS: AtomicU32 = AtomicU32::new(0);

/// Start the scheduler on the calling CPU (boot CPU).
///
/// Picks the first ready task from this CPU's queue and switches to it.
/// Never returns.
pub fn start() -> ! {
    let cpu = current_cpu_id();
    // Interrupts are already on when `start()` runs, so a tick in the window below would enter `do_schedule()` and mutate this CPU's queue and `current_idx` concurrently with the inline dequeue and dispatch. They are not restored here: `task_entry_wrapper`, the entry of the task we switch to, re-enables them. Hence `let _`: the token is dropped on purpose, since this function never returns.
    let _ = azos_arch::ARCH.disable_all();
    unsafe {
        // Locked: another hart may race via `task_create` (assignment can target a CPU that has not called `start()`) or a very early cross-CPU wake.
        let next_idx = match cpu_dequeue_locked(cpu) {
            Some(idx) => idx,
            None => panic!("sched_start: no tasks for CPU {}", cpu),
        };
        let next = task_mut(next_idx);
        next.set_state(TaskState::Running);
        set_current_task(cpu, next_idx, true);
        core_started(cpu, next_idx);
        rt::on_switch(cpu, next_idx);
        // And accrues utilisation from here.
        #[cfg(feature = "energy")]
        energy::on_switch(cpu, usize::MAX, next_idx);

        azos_sync::lockdep::switch(None, next_idx);
        azos_sync::qsbr::switch();
        crate::asid::prepare_switch(next as *mut Task);
        context_switch(core::ptr::null_mut(), next as *mut Task);
    }
    unreachable!()
}


/// Move every ready task stranded on a hart that failed to start during SMP bring-up onto one that came up. Call once from the boot hart, after `wake_harts()` returned and [`crate::smp::NUM_ONLINE_CPUS`] was corrected, and before [`start()`]. Returns the number moved.
///
/// Source side: tasks created before `wake_harts()` were spread by the optimistic online count, so some queued on a hart that never started. Nothing but the boot hart ever touches those queues, as that hart never runs a scheduler pass, so no lock is needed there.
///
/// Destination side: a started hart runs `secondary_main()` on its own and may call `schedule()` on its first tick before the boot hart reaches `start()`, so every queue touch goes through `cpu_dequeue_locked` / `cpu_enqueue_locked`. The cost is boot-time only, at most `MAX_TASKS` operations.
///
/// Each dead hart's queue is drained by priority and each task is handed to [`find_best_cpu`]. The saved `tp` (`context.tp`, the task's home for wakes and balance) and a pin's `cpu_affinity` are rewritten to the new CPU: left alone, a woken task would be placed by the dead hart's id and stranded again. Breaking an explicit pin is logged per task. No work stealing is added at runtime.
pub fn rebalance_from_offline_cpus(online: usize, _total: usize) -> usize {
    // Sweep up to `nr_cpu_ids`, not up to the DTB count: tasks are created with an explicit affinity that is not bounded by the DTB count, so with `-smp 1` a `1..total` loop never runs while the queues of CPUs 1 to 3 hold tasks, and the user program never starts. Every queue above `online` is drained, whether the task got there by balancing or by a pin. `total` is kept in the signature and unused.
    let total = ncpu();
    if online == 0 || online >= total {
        return 0; // Nothing offline, or nothing online to rescue onto.
    }

    let mut moved = 0usize;
    let mut moved_per_dead = [0usize; MAX_CPUS];

    unsafe {
        for dead_cpu in online..total {
            loop {
                let idx = match cpu_drain_locked(dead_cpu) {
                    Some(idx) => idx,
                    None => break, // This dead hart's queue is fully drained.
                };

                let task = task_mut(idx);
                let target_cpu = find_best_cpu(task.priority.load(Ordering::Relaxed), idx);

                if task.affinity() >= 0 {
                    // A pin to a hart that never came up cannot be honoured: move the task anyway and make that visible.
                    let len = task.name.iter().position(|&b| b == 0).unwrap_or(TASK_NAME_MAX_LEN);
                    let name = core::str::from_utf8(&task.name[..len]).unwrap_or("<?>");
                    azos_records::kwarn!(
                        "[SMP] task '{}' (tid {}) was pinned to dead hart {} — \
                         reassigning to hart {} (affinity broken: hart never started)",
                        name, task.tid(), dead_cpu, target_cpu
                    );
                    task.set_affinity(target_cpu as i8);
                    band_reaccount(idx);
                }

                // Keep the saved tp consistent with the queue the task now lives on: wake and balance read it as the task's home.
                task.context.tp = target_cpu as CtxReg;
                hist_reaccount(idx);

                // K-C26 discriminator 2: the task is already `Ready`; a refusal here strands it in no queue. Counted, not ignored.
                task.ready_site.store(
                    crate::task::ready_site::at(crate::task::ready_site::REBALANCE, target_cpu),
                    Ordering::Relaxed,
                );
                if !cpu_enqueue_locked::<false>(target_cpu, idx) {
                    SCHED_ENQ_REFUSED.fetch_add(1, Ordering::Relaxed);
                }
                moved_per_dead[dead_cpu] += 1;
                moved += 1;
            }
        }
    }

    if moved > 0 {
        for dead_cpu in online..total {
            if moved_per_dead[dead_cpu] > 0 {
                azos_records::kprintln!(
                    "[SMP] rebalanced {} boot task(s) off dead hart {}",
                    moved_per_dead[dead_cpu], dead_cpu
                );
            }
        }
        azos_records::kprintln!(
            "[SMP] rebalance summary: {} task(s) moved off {} dead hart(s) onto {} online hart(s)",
            moved, total - online, online
        );
    }

    moved
}

/// CPU hotplug (Kconfig `CPU_HOTPLUG`): how many tasks other than `cpu`'s own idle task are pinned to it. A hotplug request is refused while there is one (`hart_set::HotplugReason::Pinned`), since moving it would break the pin. Read unlocked, like `fairq::rt_cpu`: a pin that appears later is caught by [`migrate_off_cpu`].
pub(crate) fn pinned_to(cpu: usize) -> u32 {
    let mut n = 0;
    for idx in 0..MAX_TASKS {
        if !TASK_VALID[idx].load(Ordering::Relaxed) {
            continue;
        }
        let t = task_ref(idx);
        if t.affinity() == cpu as i8
            && t.priority.load(Ordering::Relaxed) != crate::task::IDLE_PRIORITY
            && !matches!(t.state(), TaskState::Zombie | TaskState::Invalid)
        {
            n += 1;
        }
    }
    n
}

/// CPU hotplug: does `cpu` hold real-time state now (`fairq::rt_cpu`: a band task running or queued, an admitted reservation)? Read unlocked.
pub(crate) fn cpu_has_rt_state(cpu: usize) -> bool {
    // SAFETY: reads the CPU's scheduling state, as the balancer does.
    cpu < MAX_CPUS && fairq::rt_cpu(cpu)
}

/// CPU hotplug: the CPUs of `isolcpus`.
pub(crate) fn isolated_cpu_mask() -> topo::Mask {
    fairq::isolated_cpus()
}

/// The profiler (Kconfig `PROFILER_PMU`): is `cpu` a real-time CPU now, one
/// of `isolcpus` or one holding real-time state ([`cpu_has_rt_state`])? Its
/// overflow sampling is refused and its tick samples only the PC. Read
/// unlocked, from the CPU's own tick and PMU interrupt.
pub fn cpu_is_real_time(cpu: usize) -> bool {
    fairq::is_isolated(cpu) || cpu_has_rt_state(cpu)
}

/// CPU hotplug: move every ready task of `cpu`'s queue to another CPU so it can stop. Returns the number moved, or `Err(moved)` when it found a task pinned there (other than the CPU's own idle task): that task and the ones behind it stay, the CPU stays online, and the tasks already moved stay moved.
///
/// Runs on `cpu` itself (idle task, interrupts masked, the online prefix already cut), or on another CPU once `cpu` has stopped; every queue touch goes through the locked wrappers. Each task goes where [`find_best_cpu`] puts a new one, which looks only at the online prefix, and its saved `tp` follows. The decision per entry is `hart_set::disposition`; the CPU's own idle task (pinned, lowest priority) is put back.
///
/// # Safety
/// `cpu` is a real CPU and not in `0..NUM_ONLINE_CPUS`.
pub(crate) unsafe fn migrate_off_cpu(cpu: usize) -> Result<usize, usize> {
    migrate_queue_off(cpu, false)
}

/// CPU hotplug: `cpu` is stopping or stopped (`smp::cpu_is_stopped`): move its deferred wakes and ready tasks to the online CPUs, a pinned task too. The stopping CPU's last drain, the requester's and a waker's may overlap. Returns the number moved.
///
/// # Safety
/// `cpu` is a real CPU and not in `0..NUM_ONLINE_CPUS`.
pub(crate) unsafe fn drain_stopped_cpu(cpu: usize) -> usize {
    core::sync::atomic::fence(Ordering::SeqCst);
    let mut moved = 0;
    if !(azos_limits::CANARY_RUNTIME && CANARY_STOPPED_LIST_STAYS.load(Ordering::Relaxed)) {
        moved = crate::wake_list::drain(&REMOTE_WAKE_HEAD[cpu], &REMOTE_WAKE_NEXT, |i| {
            off_wake_list(i);
            if i < MAX_TASKS && TASK_VALID[i].load(Ordering::Relaxed) {
                unsafe { move_ready_task(i) };
            } else {
                on_this_hart(|me| wake_counts_on(me).add(Counter::Stale, 1));
            }
        });
        on_this_hart(|me| wake_counts_on(me).add(Counter::Drained, moved as u64));
    }
    moved + migrate_queue_off(cpu, true).unwrap_or(0)
}

/// Runtime canary `hotplug-wake-list-skip`: [`drain_stopped_cpu`] leaves the deferred list.
static CANARY_STOPPED_LIST_STAYS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// See [`CANARY_STOPPED_LIST_STAYS`].
pub fn canary_stopped_list_stays() {
    CANARY_STOPPED_LIST_STAYS.store(true, Ordering::Relaxed);
}

/// Put ready task `idx`, on no queue, where a new one would go.
unsafe fn move_ready_task(idx: usize) {
    let task = task_mut(idx);
    let target = find_best_cpu(task.priority.load(Ordering::Relaxed), idx);
    task.context.tp = target as CtxReg;
    hist_reaccount(idx);
    task.ready_site.store(
        crate::task::ready_site::at(crate::task::ready_site::REBALANCE, target),
        Ordering::Relaxed,
    );
    if !cpu_enqueue_locked::<false>(target, idx) {
        SCHED_ENQ_REFUSED.fetch_add(1, Ordering::Relaxed);
    }
}

/// Back on `cpu`'s queue, without its doorbell: `cpu` is this one or a stopped one.
unsafe fn put_back_silent(cpu: usize, idx: usize) {
    let _g = CpuLockGuard::acquire(cpu);
    let _ = cpu_enqueue(cpu, idx);
}

unsafe fn migrate_queue_off(cpu: usize, move_pinned: bool) -> Result<usize, usize> {
    use crate::smp::hart_set::{disposition, Disposition};
    let mut moved = 0usize;
    // The idle tasks found: put back after the drain (a dequeue pops the highest priority first, so they come last).
    let mut idle = [usize::MAX; 4];
    let mut n_idle = 0;
    let mut pinned_stop = false;
    unsafe {
        while let Some(idx) = cpu_drain_locked(cpu) {
            let task = task_mut(idx);
            let is_idle = task.priority.load(Ordering::Relaxed) == crate::task::IDLE_PRIORITY;
            let pinned = task.affinity() >= 0 && !move_pinned;
            match disposition(is_idle, pinned) {
                Disposition::KeepIdle => {
                    if n_idle < idle.len() {
                        idle[n_idle] = idx;
                        n_idle += 1;
                    } else {
                        // More idle-class tasks than the model has: leave this one where it is rather than lose it.
                        put_back_silent(cpu, idx);
                        break;
                    }
                }
                Disposition::Pinned => {
                    put_back_silent(cpu, idx);
                    pinned_stop = true;
                    break;
                }
                Disposition::Move => {
                    move_ready_task(idx);
                    moved += 1;
                }
            }
        }
        for &idx in idle.iter().take(n_idle) {
            put_back_silent(cpu, idx);
        }
    }
    if pinned_stop { Err(moved) } else { Ok(moved) }
}

/// CPU hotplug: move the timer sleepers of `from`'s heap to `to`'s (`timer_sleepers::migrate_off`). Returns how many moved; the caller rings `to`.
pub(crate) fn migrate_timers_off_cpu(from: usize, to: usize) -> usize {
    timer_sleepers::migrate_off(from, to)
}

/// Runtime canary `hotplug-timers-stay`: a CPU that stops leaves its timer sleepers behind.
pub fn canary_hotplug_timers_stay() {
    timer_sleepers::canary_timers_stay();
}

/// Parent of each pool slot, for `wait`; 0 is no parent. Outside `Task` because a new field would shift `TASK_SATP_OFFSET`, which is layout-frozen for `context_switch.S`.
pub(super) static PARENT_TID: [core::sync::atomic::AtomicU32; MAX_TASKS] =
    [const { core::sync::atomic::AtomicU32::new(0) }; MAX_TASKS];

/// `true` from the earliest instant of `task_exit_with_code`, before `note_exit`, the driver-crash notice and the exit hook ([`crate::TaskHooks::exit`]), until the slot is freed and reused.
///
/// `tid_exists` alone is not safe to target: it stays true for the whole teardown, until `do_schedule()` frees the slot, so a fast IPC call on another hart could start a new interaction with a tid whose capabilities `cap_store::reset` is revoking. This flag gives the ipc side a second check (`tid_is_exiting`) to refuse that window.
///
/// Outside `Task`, like [`PARENT_TID`]. A plain `Release` store is enough: only the exiting task writes its slot `true`, and only `alloc_slot` under `POOL_LOCK` writes it back to `false`, so no writer race needs a CAS.
pub(super) static TASK_EXITING: [core::sync::atomic::AtomicBool; MAX_TASKS] =
    [const { core::sync::atomic::AtomicBool::new(false) }; MAX_TASKS];

/// What the task's exit was told when it counted itself out of its Domain ([`crate::domain::depart`]): one answer per exit, read by everything that goes with the Domain's last member and given back at its `leave`.
pub(super) static DOMAIN_DEPART: [core::sync::atomic::AtomicU8; MAX_TASKS] =
    [const { core::sync::atomic::AtomicU8::new(DEPART_NONE) }; MAX_TASKS];
pub(super) use crate::domain::{DEPART_NONE, DEPART_SHARED};

/// Count the exiting task in slot `idx` out of its Domain, before its exit hook: `true` when it is the Domain's last member.
fn depart_domain(idx: usize) -> bool {
    crate::domain::depart_once(&DOMAIN_DEPART[idx], || {
        // Only a live update moves a task that runs: without one there is nothing to wait for.
        if cfg!(feature = "driver-swap") {
            crate::domain::depart_from(|| task_domain(idx))
        } else {
            crate::domain::depart(task_domain(idx))
        }
    })
}

/// The exiting task in slot `idx` leaves its Domain (it departed first).
fn leave_domain(idx: usize) {
    crate::domain::fold_exit(idx);
    DOMAIN_DEPART[idx].store(DEPART_NONE, Ordering::Release);
    // SAFETY: the exiting task's own slot.
    crate::domain::leave_departed(unsafe { task_mut(idx) }.take_domain());
}

/// The code the exiting task's slot is leaving with, stored by [`task_exit_with_code`] before the exit hook (a `fn(u32)`) runs, so the hook can tell `exit(0)` from a failure: the supervisor restarts a driver only on the second.
static TASK_EXIT_CODE: [core::sync::atomic::AtomicI32; MAX_TASKS] =
    [const { core::sync::atomic::AtomicI32::new(0) }; MAX_TASKS];

/// The exit code of the CURRENT task, for the exit hook it runs. Meaningful only from inside that hook (before, it is a stale value).
pub fn current_exit_code() -> i32 {
    let idx = my_idx();
    if idx >= MAX_TASKS { return 0; }
    TASK_EXIT_CODE[idx].load(Ordering::Relaxed)
}

/// [`idx_for_tid`] for a task that is not mid-exit (`TASK_EXITING`): the PI futex owner lookup never resolves an exiting slot, so a locker cannot make a dying task a word's owner after its exit's handover ran.
pub fn live_idx_for_tid(tid: u32) -> Option<usize> {
    idx_for_tid(tid).filter(|&i| crate::tid_scan::live_after(&Pool, i, tid, |i| TASK_EXITING[i].load(Ordering::Acquire)))
}

/// Is `tid` mid-exit (or fully gone)? `false` for a tid with no valid slot as well as for one whose slot has not started exiting, so `false` alone does not promise the tid is alive (pair it with `idx_for_tid`). [`tid_is_exiting`] for a slot the caller already resolved saves the second lookup (~30 instructions) on the fast-IPC call.
#[inline]
pub fn slot_is_exiting(idx: usize) -> bool {
    idx < MAX_TASKS && TASK_EXITING[idx].load(Ordering::Acquire)
}

pub fn tid_is_exiting(tid: u32) -> bool {
    match idx_for_tid(tid) {
        Some(idx) => TASK_EXITING[idx].load(Ordering::Acquire),
        None => false,
    }
}

/// Exit notices waiting to be reaped: `(parent, child, code)`.
///
/// Decoupled from the zombie's slot: `do_schedule` frees it as soon as it switches, and the notice outlives it. As Linux keeps zombies until reaped, one entry per task slot, and creating a child with a parent is refused while the queued notices could use up the free slots (`exit_note::admits`, under `POOL_LOCK`): the notice holds the place its slot would have held. So the table never fills with live parents' notices, and a parent that never waits makes its own `fork`/`spawn` fail. A parent's exit releases its notices (`exit_note::purge_parent` in [`note_exit`]).
const EXIT_NOTES: usize = MAX_TASKS;
static EXIT_NOTE: azos_sync::SpinLock<[exit_note::ExitNote; EXIT_NOTES]> =
    azos_sync::SpinLock::new([(0, 0, 0, 0); EXIT_NOTES]);
/// Entries of [`EXIT_NOTE`] in use. Written only under its lock; read without it by the creation admission and to skip the scans when 0.
static EXIT_NOTICES_QUEUED: AtomicU32 = AtomicU32::new(0);
/// Notices `exit_note::insert` could not place. Zero unless the admission is
/// broken: the table is sized so it cannot fill ([`exit_counts`]).
pub static EXIT_NOTICE_DROPS: AtomicU32 = AtomicU32::new(0);
/// Creations of a child refused because queued notices hold the slots that
/// were free ([`exit_counts`]).
pub static EXIT_NOTICE_REFUSALS: AtomicU32 = AtomicU32::new(0);

/// Pure `EXIT_NOTE` insertion and orphan-eviction logic, in its own file so `tests/host/sched-wake-tests` can compile it, as `smp::hart_set`.
#[path = "../exit_note.rs"]
pub mod exit_note;

/// The slot's task is a child subreaper (Linux `PR_SET_CHILD_SUBREAPER`): orphaned descendants are re-parented to it rather than to [`INIT_TID`]. Written only by the task itself ([`task_subreaper`]); cleared when its slot is claimed.
pub(super) static SUBREAPER: [core::sync::atomic::AtomicBool; MAX_TASKS] =
    [const { core::sync::atomic::AtomicBool::new(false) }; MAX_TASKS];

/// The reaper of last resort, Linux's init: the task the autorun image runs as (`set_init_tid`). 0 is none, and an orphan with no subreaper ancestor is left with no parent.
static INIT_TID: AtomicU32 = AtomicU32::new(0);

/// Make `tid` the reaper of last resort ([`INIT_TID`]).
pub fn set_init_tid(tid: u32) {
    INIT_TID.store(tid, Ordering::Release);
}

/// The reaper of last resort, 0 for none.
pub fn init_tid() -> u32 {
    INIT_TID.load(Ordering::Acquire)
}

/// `DOMAIN_SUBREAPER` / Linux `prctl(PR_{SET,GET}_CHILD_SUBREAPER)` for the current task: `Some(on)` sets or clears the mark, `None` reads it. Returns the mark afterwards.
pub fn task_subreaper(set: Option<bool>) -> bool {
    let idx = my_idx();
    if idx >= MAX_TASKS {
        return false;
    }
    // The mark is the process's (its group leader's slot), as on Linux, whichever thread sets it: a process's children name the leader.
    let idx = proc_slot(idx);
    if let Some(on) = set {
        // `subreaper-mark-canary`: the mark is never set (`lxhello`'s orphan line must go missing).
        let on = on && !cfg!(feature = "subreaper-mark-canary");
        SUBREAPER[idx].store(on, Ordering::Release);
    }
    SUBREAPER[idx].load(Ordering::Acquire)
}

/// Who adopts the children of the exiting task in `idx` (TID `dying`): `exit_note::reaper_for` over the live slots, under `EXIT_NOTE`, which serialises every exit's re-parenting.
fn reaper_of(idx: usize, dying: u32) -> u32 {
    let look = |tid: u32| {
        let i = idx_for_tid(tid)?;
        Some(exit_note::Ancestor {
            parent: PARENT_TID[i].load(Ordering::Relaxed),
            subreaper: SUBREAPER[i].load(Ordering::Acquire),
            can_adopt: !TASK_EXITING[i].load(Ordering::Acquire),
        })
    };
    exit_note::reaper_for(
        dying,
        PARENT_TID[idx].load(Ordering::Relaxed),
        INIT_TID.load(Ordering::Acquire),
        look,
        stop_policy::MAX_ANCESTRY,
    )
}

/// The slot's task, now exiting, will re-parent its children in [`note_exit`]: it ran a user address space and the canary is off. Written just before [`TASK_EXITING`] is published, so a reader that sees the latter sees this. Only a user task's children are re-parented; a kernel task's children (the ring-3 drivers and the shell the boot launcher starts) are the kernel's and keep their link.
pub(super) static EXIT_REPARENTS: [core::sync::atomic::AtomicBool; MAX_TASKS] =
    [const { core::sync::atomic::AtomicBool::new(false) }; MAX_TASKS];

azos_common::ro_hook! {
    /// `fn(parent process)`, `azos_ipc::io_ring::io_ring_child_ended`: a notice for it was queued or given over to it.
    /// Runs in the exiting task with no lock held and must not block. Unset: only a task's own wait hears of it.
    static CHILD_ENDED_HOOK: fn(u32);
}

/// Once, during boot, before the seal.
pub fn set_child_ended_hook(f: fn(u32)) {
    CHILD_ENDED_HOOK.set(f);
}

/// Wake `tid` if it is parked waiting for a child's exit notice, and tell the rings that wait for one.
fn wake_child_waiter(tid: u32) {
    if let Some(f) = CHILD_ENDED_HOOK.get() {
        f(tid);
    }
    // A parent parked in `LOG_CONSOLE_WAIT` waits for exactly this. One load when nobody waits; the wake stamps a parent that has not blocked yet.
    if let Some(pidx) = idx_for_tid(tid) {
        if WAITS_CHILD[pidx].load(Ordering::Acquire) {
            wake_task_by_tid(tid, &|r| matches!(r, WaitReason::Timer(_)));
        }
    }
}

/// Records that the task in `idx` finished with `code`.
pub fn note_exit(idx: usize, code: i32) {
    if idx >= MAX_TASKS { return; }
    let (child, still_mapped) = {
        let t = task_ref(idx);
        (t.tid(), t.aspace.is_some())
    };
    // Called by the exiting task for its own slot after `release_address_space_at_exit` took `aspace`: a space still here means the notice goes out ahead of the teardown.
    if still_mapped {
        EARLY_EXIT_NOTICES.fetch_add(1, Ordering::Relaxed);
    }
    // The lock is taken before the parent link is cleared: clearing first left a window where the link said no parent and no notice existed yet, and `take_exit_note_for` answered `NotChild` (never resolves) for a child that was mid-exit. Holding `EXIT_NOTE` across both makes the transition atomic against it; it checks the parent link under the same lock.
    let mut t = EXIT_NOTE.lock();
    // This task's children go to the nearest live ancestor marked a child subreaper, else to init (`reaper_of`), and the notices of its unreaped children go with them. With nobody to adopt them they get no parent and the notices are dropped (TIDs are never reused, so nothing could reap them). Under this lock, which every exit takes, no live task names this one as parent after this point. A kernel task's children, and `orphan-reparent-canary`, keep the plain purge with no re-link (`EXIT_REPARENTS`).
    let reparent = EXIT_REPARENTS[idx].load(Ordering::Relaxed);
    let reaper = if reparent { reaper_of(idx, child) } else { 0 };
    if reparent {
        for i in 0..MAX_TASKS {
            if i != idx && tid_for_idx(i).is_some() && PARENT_TID[i].load(Ordering::Relaxed) == child {
                PARENT_TID[i].store(reaper, Ordering::Relaxed);
                view_note(i);
                #[cfg(feature = "orphan-late-adopter-canary")]
                LATE_ADOPTER_TID.store(child, Ordering::Relaxed);
            }
        }
    }
    let mut adopted = 0;
    if EXIT_NOTICES_QUEUED.load(Ordering::Relaxed) != 0 {
        adopted = exit_note::readdress(&mut *t, child, reaper);
        if adopted == 0 {
            let purged = exit_note::purge_parent(&mut *t, child);
            if purged > 0 {
                EXIT_NOTICES_QUEUED.fetch_sub(purged as u32, Ordering::Release);
            }
        }
    }
    let parent = PARENT_TID[idx].swap(0, Ordering::Relaxed);
    // How the child ended (a signal, for a Linux parent's `wait4`) is recorded before its notice can be taken: a parent on another hart takes it the instant it is queued.
    #[cfg(feature = "personality-linux")]
    signal::note_child_end(idx, child, parent);
    // Without this, every child of a parent that already exited queued a notice addressed to a TID no `wait` will present again (TIDs are never reused), and enough of them evicted a live parent's real notice. `exit_note::should_queue` / `insert` hold the decision logic (host-tested in `sched-wake-tests`); `idx_for_tid`, the O(1)-on-hint lookup every wake path uses, is the `is_alive` predicate. A parent mid-exit that re-parents (`EXIT_REPARENTS`) will move this notice to its reaper, so it counts as alive; one that does not counts as gone, its purge may already have run.
    let parent_alive = |tid: u32| match idx_for_tid(tid) {
        Some(p) => !TASK_EXITING[p].load(Ordering::Acquire) || EXIT_REPARENTS[p].load(Ordering::Relaxed),
        None => false,
    };
    let queued = exit_note::should_queue(parent, parent_alive);
    if queued {
        match exit_note::insert(&mut *t, (parent, child, code, task_domain(idx)), parent_alive) {
            exit_note::Placed::Empty => {
                EXIT_NOTICES_QUEUED.fetch_add(1, Ordering::Release);
            }
            exit_note::Placed::Orphan => {}
            exit_note::Placed::Full => {
                EXIT_NOTICE_DROPS.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    drop(t);
    if queued {
        wake_child_waiter(parent);
    }
    if adopted > 0 {
        wake_child_waiter(reaper);
    }
    // `SIGCHLD` to a Linux parent (a native parent has no signal state: `NotLinux`, nothing done). Discarded unless it set a handler.
    #[cfg(feature = "personality-linux")]
    if !cfg!(feature = "linux-sigchld-canary") {
        let _ = signal::post(parent, 17, child);
    }
}

/// Take the exit notice for one named child of `parent_tid`: `Some((child_tid, code))` when that child has finished and its notice is queued, [`WaitpidMiss::NotYet`] when `child_tid` is a live child of this parent, [`WaitpidMiss::NotOurs`] otherwise.
///
/// The two misses are different answers: `take_exit_note` returns the first notice for the parent, so a caller waiting for one child had to consume its siblings' notices. Not finished yet is a reason to poll again; not your child never becomes true.
///
/// `PARENT_TID[idx]` holds the parent while the child lives and `note_exit` clears it on the way out, so after a reap the same query answers `NotOurs`. A second reap of one child is thus indistinguishable from a TID that was never ours, which is deliberate: neither will produce a notice, and telling them apart would need a record of dead children.
#[cfg(any(feature = "personality-linux", feature = "ktest", feature = "wait-by-tid-canary"))]
pub fn take_exit_note_for(parent_tid: u32, child_tid: u32) -> Result<(u32, i32), WaitpidMiss> {
    // Both reads under one hold of `EXIT_NOTE`: releasing between them left a window where `note_exit` had cleared the link and not yet published the notice.
    let mut t = EXIT_NOTE.lock();
    for e in t.iter_mut() {
        if e.0 == parent_tid && e.1 == child_tid {
            let r = (e.1, e.2);
            *e = (0, 0, 0, 0);
            EXIT_NOTICES_QUEUED.fetch_sub(1, Ordering::Release);
            #[cfg(feature = "orphan-late-adopter-canary")]
            {
                drop(t);
                late_adopter_delay(child_tid);
            }
            return Ok(r);
        }
    }
    match idx_for_tid(child_tid) {
        Some(idx) if PARENT_TID[idx].load(Ordering::Relaxed) == parent_tid => {
            Err(WaitpidMiss::NotYet)
        }
        _ => Err(WaitpidMiss::NotOurs),
    }
}

/// Take the exit notice of the child of `parent_tid` that ran in the Domain `domain` (a `Cap<Domain>`'s key): `(child_tid, code)`. [`WaitpidMiss::NotYet`] while a live child of this parent is still in that Domain, [`WaitpidMiss::NotOurs`] otherwise. The parent link and the notice are read under one hold of `EXIT_NOTE`, as in [`take_exit_note_for`]: a child mid-exit is one or the other, never neither.
pub fn take_exit_note_of_domain(parent_tid: u32, domain: crate::domain::Key) -> Result<(u32, i32), WaitpidMiss> {
    let mut t = EXIT_NOTE.lock();
    if let Some(r) = exit_note::take_of_domain(&mut *t, parent_tid, domain) {
        EXIT_NOTICES_QUEUED.fetch_sub(1, Ordering::Release);
        return Ok(r);
    }
    let live = live_child_of_domain(parent_tid, domain);
    drop(t);
    Err(if live { WaitpidMiss::NotYet } else { WaitpidMiss::NotOurs })
}

/// Under `EXIT_NOTE`, so a child that is ending is still this or has its notice.
fn live_child_of_domain(parent_tid: u32, domain: crate::domain::Key) -> bool {
    parent_tid != 0
        && domain != crate::domain::NONE
        && (0..MAX_TASKS).any(|i| {
            PARENT_TID[i].load(Ordering::Relaxed) == parent_tid && task_domain(i) == domain && tid_for_idx(i).is_some()
        })
}

/// Would [`take_exit_note_of_domain`] answer now or later: a child of `parent_tid` runs in `domain`, or its notice waits. Takes nothing.
pub fn has_child_of_domain(parent_tid: u32, domain: crate::domain::Key) -> bool {
    let t = EXIT_NOTE.lock();
    exit_note::waits_of_domain(&*t, parent_tid, domain) || live_child_of_domain(parent_tid, domain)
}

/// The Domain the ended child `child_tid` of `parent_tid` ran in, while its notice waits to be reaped.
#[cfg(any(feature = "personality-linux", feature = "personality-foreign", feature = "domain-child-cap-canary"))]
pub fn exit_note_domain(parent_tid: u32, child_tid: u32) -> Option<crate::domain::Key> {
    exit_note::domain_of(&*EXIT_NOTE.lock(), parent_tid, child_tid)
}

/// Why [`take_exit_note_for`] found no notice. Gate canary (`orphan-late-adopter-canary`): the last task whose exit re-parented a child of its own.
#[cfg(feature = "orphan-late-adopter-canary")]
static LATE_ADOPTER_TID: AtomicU32 = AtomicU32::new(0);

/// Gate canary: the reap of that task returns 1.5 s late, as on a loaded host, so its orphan's adopter lists it late.
#[cfg(feature = "orphan-late-adopter-canary")]
fn late_adopter_delay(child_tid: u32) {
    if child_tid == 0 || LATE_ADOPTER_TID.compare_exchange(child_tid, 0, Ordering::AcqRel, Ordering::Relaxed).is_err() {
        return;
    }
    let until = azos_time::now()
        .saturating_add(azos_time::TIMER_FREQ * 3 / 2);
    while azos_time::now() < until {
        crate::task_block(WaitReason::Timer(until));
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WaitpidMiss {
    /// A live child of this parent that has not exited. Poll again.
    NotYet,
    /// Not a child of this parent, or already reaped. Polling will not help.
    NotOurs,
}

/// Take an exit notice for `parent_tid`: the child's TID, or `None` if none has finished. `WNOHANG` semantics: it does not block, since blocking would need a wait queue and a wake of the parent from the exit path; the caller polls.
pub fn take_exit_note(parent_tid: u32) -> Option<(u32, i32)> {
    if parent_tid == 0 || EXIT_NOTICES_QUEUED.load(Ordering::Acquire) == 0 {
        return None;
    }
    let mut t = EXIT_NOTE.lock();
    for e in t.iter_mut() {
        if e.0 == parent_tid {
            let r = (e.1, e.2);
            *e = (0, 0, 0, 0);
            EXIT_NOTICES_QUEUED.fetch_sub(1, Ordering::Release);
            return Some(r);
        }
    }
    None
}

// Per slot, beside `PARENT_TID` and for the same reason. An entry that names a task carries its TID, so a slot reused by another task never inherits a stale request and no clearing on creation is needed.

/// Slots whose task blocks in `LOG_CONSOLE_WAIT` and wants a child's exit notice to wake it ([`note_exit`]).
static WAITS_CHILD: [core::sync::atomic::AtomicBool; MAX_TASKS] =
    [const { core::sync::atomic::AtomicBool::new(false) }; MAX_TASKS];
/// The TID a pending stop request in [`STOP_WORD`] is for; 0 = none.
pub(super) static STOP_TID: [core::sync::atomic::AtomicU32; MAX_TASKS] =
    [const { core::sync::atomic::AtomicU32::new(0) }; MAX_TASKS];
/// The pending stop request (`stop_policy::Stop::encode`).
static STOP_WORD: [core::sync::atomic::AtomicU32; MAX_TASKS] =
    [const { core::sync::atomic::AtomicU32::new(0) }; MAX_TASKS];
/// Per slot: what [`task_stop`] asked of its task (`stop_policy::asked_add`).
pub(super) static ASKED_STOP: [core::sync::atomic::AtomicU64; MAX_TASKS] =
    [const { core::sync::atomic::AtomicU64::new(0) }; MAX_TASKS];
/// The TID of a child spawned with `SPAWN_F_DIE_WITH_PARENT` in this slot; 0 = none.
static DWP_TID: [core::sync::atomic::AtomicU32; MAX_TASKS] =
    [const { core::sync::atomic::AtomicU32::new(0) }; MAX_TASKS];
/// A child the component manager spawned, in this slot: `child << 32 | manager`; 0 is none. The child's own mark, read in its exit hook, when its parent's slot may be freed.
static MANAGED: [core::sync::atomic::AtomicU64; MAX_TASKS] =
    [const { core::sync::atomic::AtomicU64::new(0) }; MAX_TASKS];
/// The task in this slot was stopped by its parent's death: `child << 32 | parent`; 0 = not. Taken by the child's exit hook.
static DWP_STOPPED: [core::sync::atomic::AtomicU64; MAX_TASKS] =
    [const { core::sync::atomic::AtomicU64::new(0) }; MAX_TASKS];
/// Forced stops issued that have not ended their task yet, machine-wide: what the user-mode timer tick tests before its own slot. Changed only through `stop_policy::forced_*` on [`FORCED_ACCT`].
pub(super) static FORCED_PENDING: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// Per slot: the forced-stop accounting word (`stop_policy::forced_count`).
pub(super) static FORCED_ACCT: [core::sync::atomic::AtomicU64; MAX_TASKS] =
    [const { core::sync::atomic::AtomicU64::new(stop_policy::ACCT_NONE) }; MAX_TASKS];

/// The pure half: the ancestor relation and the request word.
#[path = "../stop_policy.rs"]
pub mod stop_policy;

/// The count of slots with work at their return to user mode.
#[path = "../return_work.rs"]
pub mod return_work;

/// The per-task signal words of Linux tasks.
#[cfg(feature = "personality-linux")]
#[path = "../signal_state.rs"]
pub mod signal;

/// The slot of the task running here, `None` when none is: [`my_idx`] with the bounds test callers want.
#[inline(always)]
pub(crate) fn current_slot() -> Option<usize> {
    let idx = my_idx();
    (idx < MAX_TASKS).then_some(idx)
}

/// The current task does (or no longer does) want a child's exit notice to wake it.
pub fn set_current_waits_child(on: bool) {
    if let Some(idx) = current_slot() {
        WAITS_CHILD[idx].store(on, Ordering::Release);
    }
}

/// Is an exit notice queued for `parent_tid`? Does not take it.
pub fn has_exit_note(parent_tid: u32) -> bool {
    parent_tid != 0
        && EXIT_NOTICES_QUEUED.load(Ordering::Acquire) != 0
        && EXIT_NOTE.lock().iter().any(|e| e.0 == parent_tid)
}

/// Has `parent` a child it could still reap, a live one or an untaken exit notice? Tells a Linux `wait4(-1)` `ECHILD` from "not yet".
pub fn has_reapable_child(parent: u32) -> bool {
    if parent == 0 {
        return false;
    }
    if has_exit_note(parent) {
        return true;
    }
    (0..MAX_TASKS).any(|idx| {
        tid_for_idx(idx).is_some() && PARENT_TID[idx].load(Ordering::Relaxed) == parent
    })
}

/// The parent of live task `tid`, 0 when it has none or is gone.
pub fn parent_of_tid(tid: u32) -> u32 {
    idx_for_tid(tid)
        .and_then(|idx| crate::tid_scan::read_held(&Pool, idx, tid, |i| PARENT_TID[i].load(Ordering::Relaxed)))
        .unwrap_or(0)
}

/// Is `caller` an ancestor of live task `target` (at most `stop_policy::MAX_ANCESTRY` steps up)?
pub fn task_is_ancestor(caller: u32, target: u32) -> bool {
    stop_policy::is_ancestor(caller, target, parent_of_tid, stop_policy::MAX_ANCESTRY)
}

/// The live descendants of `root` (within the ancestry bound), into `out`. Returns how many were found, which may exceed `out.len()`.
pub fn descendants_of(root: u32, out: &mut [u32]) -> usize {
    let mut n = 0;
    for idx in 0..MAX_TASKS {
        let Some(tid) = tid_for_idx(idx) else { continue };
        if task_is_ancestor(root, tid) {
            if n < out.len() {
                out[n] = tid;
            }
            n += 1;
        }
    }
    n
}

/// Ask every live task of the Domain `key` names to stop ([`task_stop`]), and with `subtree` every task of every Domain beneath it ([`crate::domain::stop_reaches`]); the caller's own Domain is never stopped. Returns how many were told.
pub fn domain_stop(key: crate::domain::Key, subtree: bool, force: bool, reason: StopReason) -> usize {
    let own = task_domain(idx_for_tid(current_task_tid()).unwrap_or(usize::MAX));
    stop_domains(|dom| dom != own && crate::domain::stop_reaches(dom, key, subtree), force, reason)
}

/// End the Domain `key` names, the caller's own too: the caller ends at its return to user mode. Returns how many tasks were told;
/// none for `NONE`, which is the kernel's.
pub fn domain_end(key: crate::domain::Key, reason: StopReason) -> usize {
    if key == crate::domain::NONE {
        return 0;
    }
    stop_domains(|dom| dom == key, true, reason)
}

fn stop_domains(hit: impl Fn(crate::domain::Key) -> bool, force: bool, reason: StopReason) -> usize {
    (0..MAX_TASKS).filter(|&idx| tid_for_idx(idx).is_some_and(|tid| hit(task_domain(idx)) && task_stop(tid, force, reason))).count()
}

/// Ask live task `tid` to stop (`force`: end it), for `reason`, which goes into its stop record. A blocked target sees `Interrupted` or dies at the wake. A forced stop also empties the target's syscall filter: its next syscall is refused and the refusal path (`seccomp_deny_kill`) ends it at a syscall boundary, as a user-mode fault does. `false` for a TID with no live task.
pub fn task_stop(tid: u32, force: bool, reason: StopReason) -> bool {
    let Some(idx) = idx_for_tid(tid) else { return false };
    // A Linux task is asked by the signal the reason maps to, not by the sticky stop word: a task that handles `SIGINT` (an interactive shell) must not find every later wait interrupted. A forced stop stays the forced path for both ABIs. A request to a thread of a Linux process is its process's signal, posted once, by the leader.
    #[cfg(feature = "personality-linux")]
    if let Some(sig) = crate::linux_hooks::stop_signal(reason).filter(|_| !force) {
        let p = crate::group::proc_tid(tid);
        if p != tid && signal::post(p, sig, 0) != signal::Posted::NotLinux {
            return true;
        }
        match signal::post(tid, sig, current_proc_tid()) {
            signal::Posted::NotLinux => {}
            _ => return true,
        }
    }
    if !record_stop(idx, tid, stop_policy::Stop { force, reason }, true) {
        return false;
    }
    wake_stopped(tid, force);
    true
}

/// Wake a task just asked to stop. A request wakes the `Timer` waits that answer `Interrupted`; a forced stop wakes it out of any wait: every wait a task makes in its own syscall blocks through `wait::task_block_killable`, which refuses to block once the stop is pending. Woken from a `Timer` wait only, a task parked on a port or a fast-IPC exchange stayed parked and its exit hook never ran.
pub(super) fn wake_stopped(tid: u32, force: bool) {
    #[cfg(not(feature = "kill-wake-timer-only-canary"))]
    wake_task_by_tid(tid, &|r| force || matches!(r, WaitReason::Timer(_)));
    #[cfg(feature = "kill-wake-timer-only-canary")]
    { let _ = force; wake_task_by_tid(tid, &|r| matches!(r, WaitReason::Timer(_))); }
}

/// Record stop request `new` for task `tid` in slot `idx` (merged with one pending): the request word, the machine-wide forced count and a forced stop's empty filter. The caller wakes the task. `false`, with nothing written, when the slot no longer holds `tid`: the check is under the slot's lock, which slot reuse also takes to write the next TID. `asked`: not an exec's stop of its own process's threads.
pub(super) fn record_stop(idx: usize, tid: u32, new: stop_policy::Stop, asked: bool) -> bool {
    let slot = TaskDonation::new(idx, tid);
    crate::donation::DonationCell::lock(&slot);
    let held = crate::donation::DonationCell::holds(&slot);
    if held {
        if asked {
            stop_policy::asked_add(&ASKED_STOP[idx], tid, new);
        }
        record_stop_locked(idx, tid, new);
    }
    crate::donation::DonationCell::unlock(&slot);
    held
}

pub(super) fn record_stop_locked(idx: usize, tid: u32, new: stop_policy::Stop) {
    let old = if STOP_TID[idx].load(Ordering::Acquire) == tid {
        stop_policy::Stop::decode(STOP_WORD[idx].load(Ordering::Acquire))
    } else {
        None
    };
    let merged = stop_policy::Stop::merge(old, new);
    STOP_WORD[idx].store(merged.encode(), Ordering::Release);
    STOP_TID[idx].store(tid, Ordering::Release);
    if merged.force {
        let _ = stop_policy::forced_count(&FORCED_ACCT[idx], &FORCED_PENDING, tid);
    }
    if merged.force && !old.is_some_and(|o| o.force) {
        if TASKS[idx].tid() == tid {
            TASKS[idx].syscall_filter.force_stop();
        }
    }
}

/// The stop request pending for the current task. Sticky: every interruptible wait it enters after answers `Interrupted`.
pub fn current_stop_request() -> Option<stop_policy::Stop> {
    let idx = current_slot()?;
    let tid = TASKS[idx].tid();
    if STOP_TID[idx].load(Ordering::Acquire) != tid {
        return None;
    }
    stop_policy::Stop::decode(STOP_WORD[idx].load(Ordering::Acquire))
}

/// The exit code the current task must end with now, if a forced stop is pending for it.
pub fn current_forced_exit() -> Option<i32> {
    current_stop_request().filter(|s| s.force).map(|s| s.exit_code())
}

/// Is a forced stop pending anywhere? One load: what the timer tick from user mode asks before [`current_forced_exit`].
#[inline]
pub fn forced_stop_pending() -> bool {
    FORCED_PENDING.load(Ordering::Relaxed) != 0
}

/// End the current task now if a forced stop is pending. Call only at a safe point: no lock held, not inside a syscall that holds the console.
pub fn exit_if_forced() {
    let reason = current_stop_request().map(|s| s.reason.word());
    if let Some(code) = take_current_forced_exit() {
        // A thread group's member stopped because its group is ending (`exit_group`, a fault) is not news.
        if !crate::group::current_group_ending() {
            azos_records::kprintln!(
                "[KILL] tid={} stopped by an ancestor: reason {:#x} exit {:#x}", current_task_tid(), reason.unwrap_or(0), code,
            );
        }
        task_exit_with_code(code);
    }
}

/// Consume the current task's forced stop: it leaves the machine-wide count and the slot's request clears, so the exit hook after `seccomp_deny_kill` finds nothing. Returns its exit code.
pub fn take_current_forced_exit() -> Option<i32> {
    let idx = current_slot()?;
    let code = current_forced_exit()?;
    let tid = STOP_TID[idx].swap(0, Ordering::AcqRel);
    if tid != 0 {
        let _ = stop_policy::forced_uncount(&FORCED_ACCT[idx], &FORCED_PENDING, tid);
    }
    Some(code)
}

/// Task `tid`, in slot `idx`, is exiting (the exit hook, after [`take_current_forced_exit`]): a forced stop still counted for it is settled and none recorded from now on is counted. Without the seal, a stop landing after the hook kept the machine-wide count up for good and every user-mode tick on every hart took the slow path ([`forced_stop_pending`]).
pub fn seal_forced_stop(idx: usize, tid: u32) {
    if let Some(w) = FORCED_ACCT.get(idx) {
        stop_policy::forced_seal(w, &FORCED_PENDING, tid);
    }
}

/// Forced stops counted and not consumed, machine-wide (ktest).
pub fn forced_stops_pending() -> u32 {
    FORCED_PENDING.load(Ordering::Relaxed)
}

/// `tid` (a child just spawned, still parked) dies with its parent.
pub fn set_die_with_parent(tid: u32) {
    if let Some(idx) = idx_for_tid(tid) {
        DWP_TID[idx].store(tid, Ordering::Release);
    }
}

/// `tid` (a child just spawned, still parked) was spawned by the component manager `manager`.
pub fn set_managed(tid: u32, manager: u32) {
    if let Some(idx) = idx_for_tid(tid) {
        MANAGED[idx].store((tid as u64) << 32 | manager as u64, Ordering::Release);
    }
}

/// The component manager that spawned `tid`, if one did. Its own mark, valid while its slot is.
pub fn managed_by(tid: u32) -> Option<u32> {
    let w = MANAGED[idx_for_tid(tid)?].load(Ordering::Acquire);
    (tid != 0 && w >> 32 == tid as u64).then_some(w as u32)
}

/// Was `tid` spawned by the component manager?
pub fn is_managed(tid: u32) -> bool {
    managed_by(tid).is_some()
}

/// `dead` is exiting: force-stop (`PARENT_ENDED`) every live child spawned with `SPAWN_F_DIE_WITH_PARENT`, each marked as stopped by `dead` ([`take_stopped_with_parent`]). Returns how many. Called from the exit hook while `dead`'s slot is valid.
pub fn stop_die_with_parent_children(dead: u32) -> usize {
    let mut n = 0;
    for idx in 0..MAX_TASKS {
        let Some(tid) = tid_for_idx(idx) else { continue };
        if DWP_TID[idx].load(Ordering::Acquire) != tid || PARENT_TID[idx].load(Ordering::Relaxed) != dead {
            continue;
        }
        let mark = (tid as u64) << 32 | dead as u64;
        DWP_STOPPED[idx].store(mark, Ordering::Release);
        if task_stop(tid, true, StopReason::PARENT_ENDED) {
            n += 1;
        } else {
            let _ = DWP_STOPPED[idx].compare_exchange(mark, 0, Ordering::AcqRel, Ordering::Relaxed);
        }
    }
    n
}

/// `tid`, in its exit hook: the parent whose death stopped it, once.
pub fn take_stopped_with_parent(tid: u32) -> Option<u32> {
    let idx = idx_for_tid(tid)?;
    let w = DWP_STOPPED[idx].swap(0, Ordering::AcqRel);
    (w >> 32 == tid as u64 && w != 0).then_some(w as u32)
}

/// Pick the next task for `cpu` and context-switch to it, by the class walk (`classes::pick`): stop, DL (EDF + CBS), the band (fixed priority, band budget), fair (EEVDF), idle.
///
/// # Safety
/// Interrupts are disabled on the calling CPU. Every ready-queue touch goes through the IRQ-safe `cpu_dequeue_locked` / `cpu_enqueue_locked`, and no `CPU_LOCKS` guard is held across `context_switch()`, which may not return.

/// Clear the outgoing task's `context_saving` when `do_schedule` returns without switching. The flag means its registers are being saved now, and is normally cleared by the save tail in `context_switch.S`; `block_current` sets it before committing to `Blocked`, so a return that does not switch would leave it set and a hart that picks the task waits at its gate.
///
/// A `Blocked` current is a block that did not switch: the word goes back to `Running` first and the flag clears after, so no waker can read the flag clear and then win its CAS against a task that is executing.
#[inline(always)]
pub(super) unsafe fn clear_saving_on_no_switch(cpu: usize) {
    let idx = PER_CPU[cpu].current_idx.load(Ordering::Relaxed);
    if idx >= MAX_TASKS { return; }
    let task = task_ref(idx);
    match task.state() {
        TaskState::Running => task.context_saving.store(false, Ordering::Release),
        TaskState::Blocked => unsafe { take_back_unswitched_block(idx) },
        _ => {}
    }
}

/// Runtime canary `unswitched-block-stays` (`kernel/src/canary_rt.rs`): a block
/// that does not switch leaves the task `Blocked` (ktest
/// `unswitched_block_returns_running`).
static CANARY_UNSWITCHED_STAYS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// See [`CANARY_UNSWITCHED_STAYS`].
pub fn canary_unswitched_stays() {
    CANARY_UNSWITCHED_STAYS.store(true, Ordering::Relaxed);
}

/// Ktest `unswitched_block_returns_running`, on the hart `tid` (parked, slot `h`, more urgent than anything here) is pinned to: wake it into this hart's queue with its save marked as still running so `do_schedule`'s gate gives it up, then block and yield. Each must come back with this task `Running`, out of the queue, its flag clear. Everything is put right before it answers.
///
/// Ktest of CPU hotplug: wake parked `tid` as a waker that placed it on `cpu` before `cpu` left the prefix would: through the direct enqueue, or (`deferred`) through the deferred list, as if the waker lost `cpu`'s lock. Whether it woke.
#[cfg(feature = "ktest")]
pub fn ktest_wake_placed_on(tid: u32, cpu: usize, deferred: bool) -> bool {
    KTEST_PLACED_TID.store(tid, Ordering::Relaxed);
    KTEST_PLACED_CPU.store(cpu as u32, Ordering::Relaxed);
    KTEST_PLACED_DEFER.store(deferred, Ordering::Relaxed);
    let woke = wake_task_by_tid(tid, &|_| true);
    KTEST_PLACED_TID.store(0, Ordering::Relaxed);
    woke
}

/// Ktest of CPU hotplug: pin `tid` to `cpu` (or unpin, `-1`) as a pin written after the request's check would.
#[cfg(feature = "ktest")]
pub fn ktest_set_pin(tid: u32, cpu: i8) -> bool {
    let Some(idx) = idx_for_tid(tid) else { return false };
    unsafe { task_mut(idx).set_affinity(cpu) };
    band_reaccount(idx);
    true
}

/// Ktest of CPU hotplug: what a canary left on the stopped `cpu`.
#[cfg(feature = "ktest")]
pub fn ktest_rescue_stopped(cpu: usize) {
    CANARY_STOPPED_LIST_STAYS.store(false, Ordering::Relaxed);
    unsafe { drain_stopped_cpu(cpu) };
}

/// Ktest of the save gate: wake parked `tid` onto this hart's queue with the save of slot `h` (its own) marked as still running.
#[cfg(feature = "ktest")]
pub fn ktest_wake_held(h: usize, tid: u32) {
    if h >= MAX_TASKS {
        return;
    }
    let irq = azos_arch::ARCH.disable_all();
    wq_wake_by_tid(tid);
    task_ref(h).context_saving.store(true, Ordering::Release);
    azos_arch::ARCH.restore(irq);
}

/// Ktest of the save gate: the save of slot `h` has finished.
#[cfg(feature = "ktest")]
pub fn ktest_release_save(h: usize) {
    if h < MAX_TASKS {
        task_ref(h).context_saving.store(false, Ordering::Release);
    }
}

/// Ktest of the save gate: mark this hart's idle task's save as still running (`stuck`) or finished, so a pass that finds nothing else has no one to switch to.
#[cfg(feature = "ktest")]
pub fn ktest_stick_idle(stuck: bool) -> bool {
    // SAFETY: the idle task is taken off the queue and put back under the CPU
    // lock, with interrupts masked.
    unsafe {
        let irq = azos_arch::ARCH.disable_all();
        let cpu = current_cpu_id();
        let found = cpu_take_idle(cpu);
        if let Some(i) = found {
            task_ref(i).context_saving.store(stuck, Ordering::Release);
            cpu_requeue_self(cpu, i);
        }
        azos_arch::ARCH.restore(irq);
        found.is_some()
    }
}

#[cfg(feature = "ktest")]
pub fn ktest_unswitched_block(h: usize, tid: u32) -> Result<(), &'static str> {
    use crate::task::sched_word::{state_of, take_back_unswitched};
    if h >= MAX_TASKS {
        return Err("the helper does not exist");
    }
    let irq = azos_arch::ARCH.disable_all();
    let cpu = current_cpu_id();
    let me = PER_CPU[cpu].current_idx.load(Ordering::Relaxed);
    let (task, held) = (task_ref(me), task_ref(h));
    let gave_up = SPIN_GATE_EXPIRED.load(Ordering::Relaxed);
    wq_wake_by_tid(tid);
    held.context_saving.store(true, Ordering::Release);
    azos_arch::ARCH.restore(irq);
    // The pass that gives up the held helper draws the next candidate: with the idle task stuck too it has none, and the block stays unswitched.
    if !ktest_stick_idle(true) {
        return Err("this hart has no idle task in its queue");
    }

    block_current(cpu, WaitReason::Timer(azos_time::now() + azos_time::TIMER_FREQ));
    let irq = azos_arch::ARCH.disable_all();
    let blocked_word = task.state_word.load(Ordering::Acquire);
    let blocked_saving = task.context_saving.load(Ordering::Acquire);
    if take_back_unswitched(&task.state_word) {
        task.wait_reason.store(WaitReason::None);
        hist_reaccount(me);
    }
    task.context_saving.store(false, Ordering::Release);
    azos_arch::ARCH.restore(irq);

    task_yield();
    let irq = azos_arch::ARCH.disable_all();
    let yielded = task.state();
    let yielded_queued = task.queued.load(Ordering::Acquire);
    let yielded_saving = task.context_saving.load(Ordering::Acquire);
    held.context_saving.store(false, Ordering::Release);
    azos_arch::ARCH.restore(irq);
    ktest_stick_idle(false);

    if SPIN_GATE_EXPIRED.load(Ordering::Relaxed).wrapping_sub(gave_up) < 2 {
        return Err("the save gate did not give up: not the route under test");
    }
    if state_of(blocked_word) != TaskState::Running {
        return Err("a block that did not switch left the task Blocked");
    }
    if blocked_saving {
        return Err("a block that did not switch left context_saving set");
    }
    if yielded != TaskState::Running || yielded_queued || yielded_saving {
        return Err("a yield that did not switch left the task queued while it runs");
    }
    Ok(())
}

#[cold]
#[inline(never)]
unsafe fn take_back_unswitched_block(idx: usize) {
    if azos_limits::CANARY_RUNTIME && CANARY_UNSWITCHED_STAYS.load(Ordering::Relaxed) {
        return;
    }
    let task = task_ref(idx);
    if crate::task::sched_word::take_back_unswitched(&task.state_word) {
        task.wait_reason.store(WaitReason::None);
        hist_reaccount(idx);
        task.context_saving.store(false, Ordering::Release);
    }
}

/// Early-return accounting for [`do_schedule`], split by whether the current task had already committed to `Blocked`. A return without switching is normal for a `Running` task; with a `Blocked` current it is a block that did not sleep: the caller gets a spurious wake ([`clear_saving_on_no_switch`]) and spins. One counter per early return, so a single run names the line.
#[path = "../unswitched.rs"]
pub mod unswitched;

/// Wake latency: how long a task sat `Ready` before a hart ran it, and whether the doorbell was rung for it. A task made runnable that nobody dispatches until the tick rescues it has two shapes with opposite fixes: the bell was rung and swallowed on the target hart, or it was never rung (`cpu_enqueue_locked` rings only `if appended`). Global counters cannot separate them, so this records the delay per task and splits the long ones by whether a doorbell accompanied the enqueue.
///
/// Side arrays, not `Task` fields: `Task` is layout-frozen by the `TASK_SATP_OFFSET` assertion.
#[cfg(feature = "ipc-census")]
#[path = "../wakelat.rs"]
pub mod wakelat;

/// The tasks with the most `total_runtime`, to name whoever is hogging a hart; `schedule()` bumps it every tick.
#[cfg(feature = "ipc-census")]
pub(super) static SCHED_BY_TASK: [core::sync::atomic::AtomicU32; MAX_TASKS] =
    [const { core::sync::atomic::AtomicU32::new(0) }; MAX_TASKS];

/// Who enters `do_schedule`, per task: the global counters say how many switches happen, only this says who asks for them.
#[cfg(feature = "ipc-census")]
pub fn top_sched_callers(out: &mut [(u32, u32, [u8; 8])]) -> usize {
    let mut n = 0usize;
    for i in 0..MAX_TASKS {
        if !TASK_VALID[i].load(Ordering::Relaxed) { continue; }
        let c = SCHED_BY_TASK[i].load(Ordering::Relaxed);
        if c == 0 { continue; }
        let t = task_ref(i);
        let mut nm = [0u8; 8];
        for (k, b) in t.name.iter().take(8).enumerate() { nm[k] = *b; }
        let e = (t.tid(), c, nm);
        if n < out.len() { out[n] = e; n += 1; }
        else {
            let mut worst = 0usize;
            for k in 1..out.len() { if out[k].1 < out[worst].1 { worst = k; } }
            if out[worst].1 < e.1 { out[worst] = e; }
        }
    }
    out[..n].sort_unstable_by(|a, b| b.1.cmp(&a.1));
    n
}

pub fn top_runtime(out: &mut [(u32, u64, [u8; 8], u8)]) -> usize {
    let mut n = 0usize;
    for i in 0..MAX_TASKS {
        if !TASK_VALID[i].load(Ordering::Relaxed) { continue; }
        let t = task_ref(i);
        let mut nm = [0u8; 8];
        for (k, b) in t.name.iter().take(8).enumerate() { nm[k] = *b; }
        let e = (t.tid(), t.total_runtime, nm, t.state() as u8);
        if n < out.len() { out[n] = e; n += 1; }
        else {
            let mut worst = 0usize;
            for k in 1..out.len() { if out[k].1 < out[worst].1 { worst = k; } }
            if out[worst].1 < e.1 { out[worst] = e; }
        }
    }
    out[..n].sort_unstable_by(|a, b| b.1.cmp(&a.1));
    n
}

/// Is the task currently on `cpu` already committed to `Blocked`?
#[cfg(feature = "ipc-census")]
#[inline(always)]
pub(super) fn current_is_blocked(cpu: usize) -> bool {
    let idx = PER_CPU[cpu].current_idx.load(Ordering::Relaxed);
    if idx >= MAX_TASKS { return false; }
    task_ref(idx).state() == TaskState::Blocked
}

/// Why a task is giving up the CPU. It travels with the call, not in a per-CPU flag, which someone forgets to clear and which would be wrong when a tick arrives during a voluntary schedule.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SwitchReason {
    /// The task asked: `task_yield`, `task_block`, `task_exit`.
    Voluntary,
    /// The timer took the CPU away.
    Preempted,
}

/// Tickless idle: the re-arm for an idle hart whose run queue is empty. The two "nothing to pick" early returns reach that state and carried no re-arm, and the idle task is never in the queue, so the self-pick arm never ran; the periodic tick stood on every tick. Same arming as that arm, only when the current task is idle.
#[inline]
pub(super) unsafe fn tickless_rearm_if_idle(cpu: usize) {
    let ci = PER_CPU[cpu].current_idx.load(Ordering::Relaxed);
    if ci < MAX_TASKS
        && task_ref(ci).priority.load(Ordering::Relaxed) == crate::task::IDLE_PRIORITY
    {
        azos_time::set_next_tick_tickless(
            cpu as u32, nearest_timer_deadline(), true,
        );
        // A throttled reservation or an exhausted band window on this hart must not be slept past (SCHED-RT).
        rt::rearm(cpu);
        rearm_refill(cpu);
    }
}

/// The context-saving gate's wait: spin until `next`'s save has finished, bounded by wall clock (`SCHED_SAVING_GATE_US`); `false` when the bound ran out. Out of line: a clock read is needed only when the flag is still set.
#[inline(never)]
pub(super) fn wait_context_saved(next: &Task) -> bool {
    // Kconfig SCHED_SAVING_GATE_US (1000) and SCHED_SAVING_GATE_CLOCK_EVERY (256): the bound and how often the clock is read while waiting.
    let deadline = azos_time::now()
        + (azos_time::TIMER_FREQ as u64)
            * azos_limits::SCHED_SAVING_GATE_US as u64 / 1_000_000;
    let every = (azos_limits::SCHED_SAVING_GATE_CLOCK_EVERY as u32).max(1);
    let mut spins: u32 = 0;
    while next.context_saving.load(Ordering::Acquire) {
        core::hint::spin_loop();
        spins = spins.wrapping_add(1);
        if spins % every == 0 && azos_time::now() >= deadline {
            return false;
        }
    }
    true
}


/// Runtime canary `save-gate-no-redraw` (`kernel/src/canary_rt.rs`): the pass
/// ends at the first task that outlasts the gate (ktest
/// `save_gate_stuck_top_lets_lower_run`).
static CANARY_GATE_NO_REDRAW: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// See [`CANARY_GATE_NO_REDRAW`].
pub fn canary_gate_no_redraw() {
    CANARY_GATE_NO_REDRAW.store(true, Ordering::Relaxed);
}

/// `first`, picked for `cpu`, outlasted the context-saving gate: leave it and every later candidate that does the same out of this pass, put them back on the queue and return the first candidate whose save is done. `None` when there is none, when the running task keeps the hart, or on a core-scheduled hart (`smt`), which draws through `topo::core_pick` only. At most `SCHED_SAVING_GATE_REDRAWS` draws bound the time spent with interrupts masked.
#[cold]
#[inline(never)]
pub(super) unsafe fn redraw_past_stuck(
    cpu: usize, old_idx: usize, smt: bool, rt_force: &mut bool, first: usize,
    prev_competes: bool, active: bool,
) -> Option<usize> {
    let mut stash = [usize::MAX; azos_limits::SCHED_SAVING_GATE_REDRAWS as usize + 1];
    let mut n = 0;
    let mut cand = first;
    let pick = loop {
        SPIN_GATE_EXPIRED.fetch_add(1, Ordering::Relaxed);
        task_mut(cand).set_state(TaskState::Ready);
        stash[n] = cand;
        n += 1;
        if smt || n == stash.len() || (azos_limits::CANARY_RUNTIME && CANARY_GATE_NO_REDRAW.load(Ordering::Relaxed)) {
            break None;
        }
        let drawn = match classes::pick(cpu, old_idx, prev_competes, active) {
            Step::Run { idx, force } => { *rt_force |= force; Some(idx) }
            Step::Keep | Step::Pass => None,
        };
        let Some(j) = drawn else { break None };
        if j == old_idx {
            if !matches!(task_ref(j).state(), TaskState::Blocked | TaskState::Zombie) {
                stash[n] = j;
                n += 1;
            }
            break None;
        }
        let next = task_ref(j);
        if !next.context_saving.load(Ordering::Acquire) || wait_context_saved(next) {
            break Some(j);
        }
        cand = j;
    };
    for &i in &stash[..n] {
        if !cpu_requeue_self(cpu, i) {
            SCHED_ENQ_REFUSED.fetch_add(1, Ordering::Relaxed);
        }
    }
    pick
}


/// Gate-only probe (`ctx-probe`): the invariants a switch relies on, checked where they must hold. The first violation is printed (`[CTXPROBE]`, both task ids, the hart, the site) and the kernel panics; a second hart that fails meanwhile spins, so the line is whole.
/// - every `do_schedule` entry and every resume: `tp` is this hart and `sp` is on the current task's stack;
/// - every dispatch: the saved `sp` is on the task's own stack, its `ra` is not 0, its slot is valid, it is current on no other hart, and the switching hart is still on the outgoing task's stack;
/// - every reap: no hart runs on the slot being freed.
#[cfg(feature = "ctx-probe")]
#[path = "../ctx_probe.rs"]
pub(crate) mod ctx_probe;

/// Gate canary `exit-stale-hart-canary`: an exiting task sleeps 1 ms with its affinity on the next hart, so it wakes there, and its next `do_schedule` is handed the hart it entered the exit on, as `task_exit_with_code` once did.
#[cfg(feature = "exit-stale-hart-canary")]
#[path = "../stale_hart_canary.rs"]
pub(super) mod stale_hart_canary;

/// A Zombie's slot is freed only after the switch away from it, by the task switched to, on its own stack: the hart that switches from the Zombie stores the slot in the next task's `reap_on_resume`, and that task frees it first thing (`finish_switch`, after every `context_switch` that resumes a task and at the top of `task_entry_wrapper`). Freed in `do_schedule`'s Zombie arm before `context_switch`, the hart still ran on the Zombie's stack through the dispatch tail while another hart could take the slot and its stack: two harts on one stack. `reap-window-canary` reproduces the old order. Linux frees a dead task's stack in `finish_task_switch` on the next task's stack; this is the same rule.
///
/// The store is made after the dispatch gate, so a `do_schedule` that gives its pick back and stays on the Zombie leaves nothing to free.
#[inline(always)]
pub(crate) unsafe fn finish_switch(me: *mut Task) {
    #[cfg(feature = "ctx-probe")]
    ctx_probe::check_running(ctx_probe::RESUME);
    let r = unsafe { (*me).reap_on_resume };
    if r != 0 {
        finish_switch_slow(me, r - 1);
    }
}

#[inline(never)]
#[cold]
unsafe fn finish_switch_slow(me: *mut Task, idx: usize) {
    unsafe {
        (*me).reap_on_resume = 0;
        // SAFETY: `idx` is the Zombie the hart switched from to resume
        // `me`; nothing runs on its stack any more and its slot is still
        // valid (`TASK_VALID` true until this reap).
        reap_zombie_on_switch(idx);
    }
}

/// `do_schedule`'s reap of a Zombie it is switching away from, out of line: a rare arm with a lock, two prints and a TTBR1 probe would make every switch's prologue save registers only it needs. The slot is free when this returns. Called from [`finish_switch`], once this hart is off the Zombie's stack.
#[inline(never)]
pub(super) unsafe fn reap_zombie_on_switch(old_idx: usize) {
    #[cfg(feature = "ctx-probe")]
    ctx_probe::check_reap(current_cpu_id(), old_idx);
    let old = task_mut(old_idx);
    // `task_exit()` marks the task Zombie but does not free its slot or clear `current_idx`: it still runs on this task's stack (directly in `do_schedule()`, or idling in WFI on it until a task is ready), and freeing the slot would let another hart's `alloc_slot()` reuse and dispatch onto the same stack. This is the only safe place to free it: the same `do_schedule()` call that is about to `context_switch()` away, whether on the tick `task_exit()` called us or many ticks later (a lingering Zombie is treated as nothing running meanwhile). `TASK_VALID` stayed true, so no hart reused the slot.
    let mut pool = PoolGuard::acquire();
    // arch-only: a trace line, the marker the aarch64 gate rows read; no other ISA has such a row. Not on the host tests' aarch64, which has no UART.
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    azos_records::kprintln!(
        "[SCHED] aarch64 reaped tid={} slot={}", old.tid(), old_idx);
    // TTBR1 split proof, second half: the boot-time marker proves the alias table at boot; this proves it stays that way after real `TTBR0_EL1` switches. Hart 0 only: `TTBR1_EL1` is banked per CPU and `aarch64_early_ttbr1_alias` (`boot.S`) runs on the primary only, so a secondary's register reads its reset state (0 on QEMU) and a first reap on hart 1 printed FAILED in 8 of 10 `-smp 2` runs. Every row this runs in reaps many tasks, so waiting for a hart-0 reap still fires. Only where the kernel has a root of its own to prove still installed.
    if <azos_arch::ArchImpl as ArchPlatform>::KERNEL_ROOT_SEPARATE && crate::smp::current_cpu_id() == 0 {
        static CHECKED: AtomicBool = AtomicBool::new(false);
        if !CHECKED.swap(true, Ordering::AcqRel) {
            // TTBR1 holds the kernel's real page table, not the boot alias: the invariant is that it still points there after user tasks switched TTBR0.
            let kpt = azos_mm::vmm::kernel_pagetable();
            if kpt != 0 {
                let now = azos_arch::ARCH.kernel_root_live();
                if now == kpt {
                    azos_records::kprintln!(
                        "[AARCH64-TTBR1-POST] after a user task's own TTBR0_EL1 \
                         switches: TTBR1_EL1 still the kernel table on hart 0 ({:#x})", now);
                } else {
                    azos_records::kerr!(
                        "[AARCH64-TTBR1-POST] FAILED: hart 0's TTBR1_EL1 is not the \
                         kernel table after user activity — kernel PT {:#x}, TTBR1 {:#x}",
                        kpt, now);
                }
            }
        }
    }
    // Its reservation, if any, leaves the hart's set and ledger before the slot can be claimed again.
    rt::release(old_idx);
    pool.slot_free(old_idx);
    azos_mm::kstack::free(KSTACK[old_idx].swap(0, Ordering::Relaxed));
    hist_reaccount(old_idx);
    view_note(old_idx);
    // D2: the task's place in its domain ends with its slot (a thread left it already, in `member_exit`); the last one out frees the domain.
    let departed = DOMAIN_DEPART[old_idx].swap(DEPART_NONE, Ordering::AcqRel) != DEPART_NONE;
    crate::domain::fold_exit(old_idx);
    let key = old.take_domain();
    if departed { crate::domain::leave_departed(key) } else { crate::domain::leave(key) };
    // Sentinel protocol (see `alloc_slot`): unpublish, fence, clear the tid, so a dead TID never matches this slot's next occupant in the lock-free scan.
    core::sync::atomic::fence(Ordering::Release);
    old.clear_tid();
}
