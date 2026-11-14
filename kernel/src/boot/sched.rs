// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Scheduler wiring: the hook table, the task-exit
//! resource release, and the system watchdog task.

use crate::*;

/// `WaitQueue::wait_if_for`'s block: sleep on a timer for at most `slice_ns`,
/// a TID wake ([`wq_wake_timed`]) ending it early. Says whether the block
/// happened at all and whether the deadline had passed when it returned; a
/// block the scheduler refuses (a critical section is open) is `Refused`.
fn wq_block_for(slice_ns: u64) -> azos_sync::waitqueue::Slept {
    use azos_sync::waitqueue::Slept;
    let ticks = slice_ns.saturating_mul(azos_drv_sys::timebase::TIMER_FREQ) / 1_000_000_000;
    let deadline = azos_drv_sys::timebase::now().saturating_add(ticks);
    match azos_sched::task_block_outcome(azos_sched::WaitReason::Timer(deadline)) {
        azos_sched::BlockOutcome::Refused => Slept::Refused,
        azos_sched::BlockOutcome::Returned if azos_drv_sys::timebase::now() >= deadline => Slept::Expired,
        azos_sched::BlockOutcome::Returned => Slept::Woken,
    }
}

/// The wake of a task asleep in [`wq_block_for`] (on a timer, not on the wait
/// queue's reason): by TID, stamped when the task has not blocked yet, so a
/// wake between the sleeper's last look and its block is not lost.
fn wq_wake_timed(tid: u32) {
    azos_sched::scheduler::wake_task_by_tid(tid, &|r| matches!(r, azos_sched::WaitReason::Timer(_)));
}

/// Wire the four scheduler callbacks that `crates/core/sync`/`crates/core/sched`
/// register a function pointer for instead of depending on each other
/// directly, plus the exit hook that reclaims a dying task's resources.
///
/// Must run before any task can be woken, blocked, boosted, or can exit —
/// in practice, before `wake_harts()`/`scheduler::start()` on either ISA,
/// since task creation itself only enqueues (`install_topology` runs first
/// on both ISAs for the same "before anything spawns" reason, and this
/// follows immediately after `azos_sched::init()` on riscv64; aarch64
/// has no equivalent `init()` call at all — a separate, still-open gap,
/// not fixed by this function — so this is called as early as this
/// `kernel_main` safely can, right after `install_ring3_seams`).
///
/// Shared between both `kernel_main`s: riscv64 had all four calls inline
/// in its own body until this hoist; aarch64 never called any of them,
/// which is a silent-failure class distinct from `install_topology`'s
/// (that one halts the board on a REFUSED deadline admission — loud).
/// Every one of these degrades quietly instead:
///
///   - `preempt::set_resched_callback`: K-C29's deferred-preemption debt
///     is paid here when the outermost `PreemptGuard` drops with a tick
///     owed. INERT today on both ISAs — nothing constructs a guard until
///     `SpinLockGuard` carries one — registered anyway so the mechanism
///     is never half-wired (a deferral with no callback is a tick
///     silently dropped the day something does construct one).
///   - `azos_sched::set_task_exit_hook`: without it,
///     `task_release_all_resources` never runs on task exit, so typed
///     capabilities, legacy IPC handles, shared-memory references, file
///     descriptors and driver-server slots all leak silently on every
///     exit — `crates/core/sched/src/scheduler.rs`'s own doc for this hook
///     states there is no error and no failing test for the omission.
///   - `waitqueue::wq_set_callbacks`: without it, `WaitQueue::wait()`
///     degrades to a busy spinloop instead of blocking (`crates/core/sync/src/
///     waitqueue.rs`'s own doc, "safe for early boot" — but never
///     upgraded past that boot-time fallback on aarch64). This is what
///     `Completion` blocks on; it does NOT gate
///     `sys::sleep` (`crates/core/syscall/src/sleep.rs` blocks through
///     `task_block_outcome(WaitReason::Timer)` directly, not through a
///     WaitQueue), so `reflex`'s own 25 ms polling period is unaffected
///     by this particular gap — static analysis plus an empirical boot
///     (`aarch64: sched hooks` gate row exercises what this DOES fix; see
///     kernel/src/main.rs's task history for the reflex reboot check).
///
/// `task_release_all_resources` used to be `#[cfg(target_arch =
/// "riscv64")]` — dead code on aarch64 with no caller, same reasoning
/// `install_board_hw`'s own doc gives for its own former gate — and lost
/// that `#[cfg]` in the same change that added this function, since it is
/// now called from both `kernel_main`s.
/// The deferred-preemption callback: [`azos_sched::task_preempt_deferred`]
/// once the boot CPU has entered the scheduler (`trap::RESCHED`'s gate),
/// nothing before. `kernel_main` is no task: a switch away from it saves
/// nothing, so the rest of it never runs, `arch_enter_scheduler` included
/// (riscv64: `sie.STIE` never set, every task asleep on a timer that cannot
/// fire). The boot network self-test's loopback deliveries under
/// `loopback-preempt-probe` did exactly that (`net: loopback preempted (rv)`
/// hung with `sie=0x202`, `sip.STIP` pending, no "[SCHED] Starting
/// scheduler"); a wake that outranks the current slot during boot sets the
/// same debt. The debt is already cleared when this runs, and dropping it is
/// right: before the gate there is nothing to preempt.
fn preempt_deferred() {
    if crate::trap::RESCHED.is_live() {
        azos_sched::task_preempt_deferred();
    }
}

#[inline(always)]
pub(crate) fn install_sched_hooks() {
    // A deferred TICK preemption, paid at the guard drop: counted as one.
    azos_sync::preempt::set_resched_callback(preempt_deferred);
    // FX12: a FAT32 claim waiter (log-flush in fat32_fsync) lends its
    // priority to the claim's owner (fs-wb), so prio 13..19 load cannot
    // starve the owner while the waiter waits.
    azos_fs::fat32_claim_pi_hooks(&FAT_CLAIM_PI_HOOKS);
    // Kconfig LOCKDEP: which task is real-time, by its base
    // priority (its class, not a donation). With LOCKDEP=y outside ktest
    // the `log-flush` task prints lockdep's reports (never a lock path).
    if azos_sync::lockdep::RT_CROSS_CPU {
        azos_sync::lockdep::set_rt_probe(|| {
            azos_sched::scheduler::current_task_base_priority() < azos_sched::RT_PRIORITY_THRESHOLD
        });
    }
    if azos_sync::lockdep::DRAIN_IN_LOG {
        azos_actuation::logger::logger_set_pass_hook(crate::lockdep_log::drain);
    }
    // W3-F7: this hook used to be `handle_revoke_all`, which cleans only the
    // legacy global handle table. Two other per-task resource classes leaked
    // through it: typed capabilities (`cap_store`, whose own doc claimed
    // task_exit reset it while having zero callers) and shared-memory
    // references. `task_release_all_resources` is the single entry point
    // that does all three; registering anything narrower here re-opens the
    // leak silently, because nothing reports an un-revoked capability.
    azos_sched::set_task_exit_hook(task_release_all_resources);
    // An exec forgets the shared-memory mapping records of the image it leaves.
    azos_sched::set_task_exec_hook(azos_ipc::memobj::memobj_exec);
    // An exec keeps the frames the Domain's MemObjs and io_rings hold in its budget.
    azos_sched::domain::set_retained_hook(azos_ipc::exec_retained_pages);
    // A Domain's end is told to the ports bound to it (`PORT_SRC_DOMAIN`).
    if azos_limits::DOMAIN_DEATH_NOTICE {
        azos_sched::domain::set_death_hook(azos_ipc::port::port_domain_gone);
    }
    // What must wait for the dying task's address space to
    // go — the driver supervisor's wake.
    azos_sched::set_task_exit_late_hook(crate::drv_supervisor::exit_after_teardown);
    // An exec from a thread that is not its process's
    // leader takes the leader's identity; what is kept per pool slot outside
    // `azos_sched` moves with it.
    azos_sched::set_task_identity_hook(task_identity_moved);
    // The component manager starts the console program, so the console's
    // start timeout begins at that `SYS_SPAWN_EX`, and the program gets its
    // console there (`console_mode::console_start`).
    azos_syscall::ushell::set_spawn_ex_hook(crate::console_mode::note_spawn_ex);
    azos_syscall::ushell::set_sup_give_up_hook(drv_supervisor::manager_gives_up);
    azos_syscall::ushell::set_console_start_hook(crate::console_mode::console_start);
    // A MOVE, a revoke or a shrink of a MemObj removes a holder's mapping
    // through this hook. Before the first user task.
    azos_ipc::memobj::install_host();
    azos_ipc::memobj::set_unmap_hook(mapping_unmap);
    // The reclaimer's take clears a page's leaves under the object table and
    // shoots them down after it.
    azos_ipc::memobj::set_take_hooks(azos_mm::vmm::clear_user_leaf_unflushed, take_shoot);
    // `SYS_MO_MAP`'s protect form changes a mapping's write permission
    // through this hook.
    azos_ipc::memobj::set_protect_hook(mapping_protect);
    // D4/L6: a MOVE of a MemObj capability hands the object's references,
    // charge and ownership to the receiver and removes the sender's mapping
    // (`azos_ipc::memobj::memobj_move`). Before the first user task.
    azos_ipc::cap_store::set_move_hook(azos_ipc::memobj::memobj_moved);
    // A revoked share loses its mapping: the sweep that revokes the
    // descendants of a warrant (`SYS_CAP_REVOKE`) hands each swept `Cap<Shm>` to
    // `azos_ipc::memobj::memobj_warrant_swept`, which unmaps the Domain's
    // holders on every hart and gives back their references. Before the first
    // user task.
    azos_ipc::cap_store::set_swept_hook(azos_ipc::memobj::memobj_warrant_swept);
    // A channel/io_ring port binding dies with the
    // capability it was made through and follows it when it moves
    // (`azos_ipc::port::port_cap_event`); the I/O ports a thread opened
    // close with theirs (`azos_syscall::ioport::ioport_cap_event`). Before
    // the first user task.
    azos_ipc::cap_store::set_cap_event_hook(cap_event);
    // KMEM-CHARGE: the capability table, endpoints and MemObjs a Domain owns
    // are charged to its kernel-memory ledger (`azos_sched::domain`), against
    // its row's `kmem_kib`. Before the first user task.
    azos_ipc::cap_store::set_kmem_hooks(kmem_charge, kmem_discharge);
    azos_ipc::cap_store::set_kmem_atomic_hook(kmem_charge_atomic);
    // D3/L4: a warrant's deadline is read against the monotonic clock the v2
    // call's deadline uses (`ipc_v2::sys_ipc_call_v2`). Before the first user
    // task: unset, a warrant with a deadline reads as expired.
    azos_ipc::cap::set_clock(cap_clock_ns);
    // B3: a `RECEIPT` caveat on a warrant is read against the flight
    // recorder's receipt index (what a device last did, O(1)). Unset, the
    // caveat finds no receipt and refuses. The two "no receipt" ages are one
    // value.
    const _: () = assert!(azos_actuation::logger::NO_RECEIPT_AGE == azos_ipc::cap::NO_RECEIPT);
    azos_ipc::cap::set_receipt_probe(azos_actuation::logger::receipt_ages);
    // Runtime canary: a dead server's in-service calls are never
    // completed with PeerDied.
    if canary!("ipc-no-peer-died") {
        azos_ipc::ep_queue::canary_no_peer_died();
    }
    if canary!("port-calls-none") {
        azos_ipc::ep_queue::canary_port_calls_none();
    }
    // Chain E stage a runtime canary: the IPC fast path (Kconfig
    // IPC_FASTPATH) is off, every call takes the ordinary path (ktest
    // `ipc_fastpath_taken_when_parked`; vsbench shows the ordinary cost).
    if canary!("ipc-force-slow") {
        azos_syscall::fastpath::force_slow();
    }
    // Chain E commit 9 runtime canaries (Kconfig IPC_FASTPATH_RESUME): no
    // resume point is left (ktest `ipc_fastpath_resumes_at_the_point`; vsbench
    // shows the unwound cost), or one is kept by a resume that did not use it
    // (ktests `ipc_fastpath_resume_point_*`).
    if !canary!("ipc-resume-off") {
        azos_syscall::fastpath::set_resume_stub(crate::entry::ipc_resume_stub());
    }
    if canary!("ipc-resume-stale") {
        azos_sched::scheduler::canary_ipc_resume_stale();
    }
    // N6 runtime canary: the dispatch-class walk runs its precedence
    // backwards (idle > fair > RT > DL > stop).
    if canary!("sched-class-invert") {
        azos_sched::sc::canary_invert_precedence();
    }
    if canary!("ipc-handover-abort-no-wake") {
        azos_ipc::endpoint::canary_handover_abort_no_wake();
    }
    // Runtime canary: a futex requeue wakes every waiter and
    // moves none (ktest `futex_requeue_wakes_one_not_the_herd`).
    if canary!("futex-requeue-wake-all") {
        azos_sched::futex::canary_requeue_wake_all();
    }
    // N6b runtime canary: a reservation is ranked inside its
    // level again (ktest `sched_dl_above_rt`).
    if canary!("sched-dl-in-level") {
        azos_sched::classes::canary_dl_in_level();
    }
    // N6b runtime canary: `SYS_SCHEDCTL` binds RT and DL without a time
    // warrant (ktest `schedctl_self_promotion_refused`).
    if canary!("schedctl-no-warrant") {
        azos_syscall::schedctl::canary_no_warrant();
    }
    // N12 runtime canary: an ASID rollover does not flush the TLB.
    if canary!("asid-rollover-noflush") {
        azos_sched::asid::CANARY_NO_ROLLOVER_FLUSH.store(true, core::sync::atomic::Ordering::Relaxed);
    }
    // N12b runtime canary: switch-ins do not record their hart in the
    // per-address-space hart mask.
    if canary!("tlb-space-mask-drop") {
        azos_arch_api::tlb_gen::CANARY_SPACE_MASK_DROP.store(true, core::sync::atomic::Ordering::Relaxed);
    }
    // N12c runtime canary: a re-tag takes a fresh ASID per thread instead of
    // the space's recorded one.
    if canary!("asid-per-thread") {
        azos_sched::asid::CANARY_ASID_PER_THREAD.store(true, core::sync::atomic::Ordering::Relaxed);
    }
    // Runtime canary: the end of an address space leaves its records.
    if canary!("as-stale-root") {
        azos_mm::aspace::CANARY_STALE_ROOT.store(true, core::sync::atomic::Ordering::Relaxed);
    }
    // A locked row's region is zeroed at admission, not at the exec's commit.
    if canary!("arena-zero-early") {
        azos_sched::process::CANARY_ARENA_ZERO_EARLY.store(true, core::sync::atomic::Ordering::Relaxed);
    }
    // Every send capability to an
    // endpoint is counted where a table slot changes, and an endpoint left
    // with none tells the port its server bound it to. Before the first
    // user task (the topology seed grants the first ones).
    if azos_limits::IPC_PORT_NOTICES {
        azos_ipc::cap::senders::set_hooks(azos_ipc::endpoint::sender_delta, azos_ipc::endpoint::flush_notices);
    }
    // Runtime canaries: a task's exit forgets its send capabilities; a gone
    // port source stays bound and silent.
    if canary!("cap-gen-retire") {
        azos_ipc::cap::canary_gen_retire(true);
    }
    if canary!("cap-full-silent") {
        azos_ipc::cap::canary_full_silent(true);
    }
    if canary!("exec-grant-skip") {
        azos_syscall::exec_grant::SKIP_CHECK.store(true, core::sync::atomic::Ordering::Relaxed);
    }
    if canary!("ipc-no-senders-wipe") {
        azos_ipc::cap::senders::canary_no_wipe();
    }
    if canary!("port-no-vanish") {
        azos_ipc::port::canary_no_vanish();
    }
    // Runtime canary: a second reply on one reply warrant is
    // delivered instead of refused.
    if canary!("ipc-reply-twice") {
        azos_ipc::ep_queue::canary_reply_twice();
    }
    // Runtime canary: the v2 accept reads every call as v1.
    if canary!("ipc-desc-as-regs") {
        azos_syscall::ipc_v2::canary_desc_as_regs();
    }
    // Runtime canary: a nested call is not held to the ceiling of the call it
    // works on.
    if canary!("ipc-chain-canary") {
        azos_syscall::ipc_v2::canary_chain_off();
    }
    // Runtime canaries: a hosted call or ring entry under an expired deadline is refused
    // before the gate; the register reply answers a deadline call.
    if canary!("ipc-hosted-chain-canary") {
        azos_syscall::ipc_deadline::canary_hosted_refuse();
    }
    if canary!("ipc-reg-reply-canary") {
        azos_syscall::ipc_v2::canary_reg_reply();
    }
    if canary!("ipc-cancel-notice-canary") {
        azos_ipc::fastcall::canary_no_cancel_notice();
    }
    // Runtime canary: an answer after the ceiling of its call is not late.
    if canary!("ipc-late-canary") {
        azos_syscall::ipc_v2::canary_late_off();
    }
    // Runtime canary: a server's budget per call is not enforced; the
    // reservation it runs on is throttled instead.
    if canary!("ipc-budget-canary") {
        azos_sched::rt::canary_budget_off();
    }
    // The kernel's call by name is made under containment whatever it does.
    if canary!("kcall-contain-skip") {
        azos_syscall::ipc_v2::canary_contain_skip();
    }
    // Runtime canary: the v1 accept takes a v2 call.
    if canary!("ipc-v1-takes-v2") {
        azos_ipc::ep_queue::canary_v1_takes_v2();
    }
    // the wait graph's scheduler side, before the first task can block
    // on a graph object.
    azos_sync::waitgraph::register_sched(&azos_sched::classes::PI);
    // N7 runtime canary: every wait-graph walk stops after one owner, so a
    // transitive chain is not boosted past its first link.
    if canary!("pi-depth-1") {
        azos_sync::waitgraph::canary_cap_depth(1);
    }
    // N8 runtime canary: `Mutex::unlocked_for_io` keeps the mutex across
    // the device wait (rule F1 broken); ktest `kmutex_unlocked_for_io` red.
    if canary!("kmutex-io-held") {
        azos_sync::kmutex::canary_io_held();
    }
    // N8b runtime canary: a contended release frees the word with a waiter
    // queued (the steal rule broken); ktest `kmutex_steal_rule_holds_for_top_waiter`.
    if canary!("kmutex-steal-any") {
        azos_sync::kmutex::canary_steal_any();
    }
    // Runtime canary: a held-back newcomer parks on its word alone, the
    // bucket's wake generation ignored, after a window that lets the queued
    // waiter take and release; the wake is lost (ktest
    // `kmutex_held_back_newcomer_is_in_the_graph`).
    if canary!("kmutex-park-aba") {
        azos_sync::kmutex::canary_park_aba();
    }
    // N7b runtime canary: the exit path keeps the task's wait-graph state
    // (ktest `waitgraph_exit_clears_state`).
    if canary!("exit-keeps-graph") {
        azos_sched::classes::canary_exit_keeps_graph();
    }
    // N7c runtime canary: an owner exiting with waiters only detaches its
    // objects, no OwnerDiedHook runs (ktest `kmutex_owner_died_wakes_waiter`).
    if canary!("owner-died-silent") {
        azos_sync::waitgraph::canary_owner_died_silent(true);
    }
    // N7d runtime canary: a dead Mutex holder stays in the held table
    // (ktest `kmutex_dead_holder_leaves_the_held_table`).
    if canary!("held-keeps-dead") {
        azos_sync::held::canary_held_keeps_dead();
    }
    // A dead claim owner stays in the F1 table (ktest
    // `claim_dead_owner_leaves_the_held_table`).
    if canary!("claim-held-keeps-dead") {
        azos_sync::claim::canary_held_keeps_dead();
    }
    // Rule F1: the gate feature `exec-bounce-pi-canary` makes the owner of
    // `EXEC_BOUNCE` keep the claim's exchange mutex, so a Mutex is held
    // across its image read; the `lat-fat` smoke's `pi_io_site` line names
    // `EXEC_BOUNCE`. (Runtime canary `claim-mutex-held` does the same for the
    // ktest's own claim, in the ktest.)
    if cfg!(feature = "exec-bounce-pi-canary") {
        azos_sync::claim::canary_mutex_held(azos_syscall::handlers::exec_bounce_addr());
    }
    // A wait-graph boost ignores the ring-3 floor
    // (ktest `waitgraph_ring3_owner_floored`).
    if canary!("timer-record-16") {
        azos_drv_sys::timebase::canary_record_16();
    }
    if canary!("pi-boost-stale-bucket") {
        azos_sched::scheduler::canary_boost_stale_bucket();
    }
    if canary!("unswitched-block-stays") {
        azos_sched::scheduler::canary_unswitched_stays();
    }
    if canary!("save-gate-no-redraw") {
        azos_sched::scheduler::canary_gate_no_redraw();
    }
    #[cfg(feature = "ktest")]
    {
        use azos_sched::scheduler::fairq::misfit_canary as mc;
        if canary!("asym-misfit-off") {
            mc::arm(mc::OFF);
        }
        if canary!("asym-misfit-rt") {
            mc::arm(mc::RT);
        }
        if canary!("asym-misfit-pinned") {
            mc::arm(mc::PINNED);
        }
        if canary!("asym-place-small") {
            azos_sched::scheduler::canary_place_small();
        }
        if canary!("asym-row-any-class") {
            azos_sched::rt::canary_row_any_class_arm();
        }
        if canary!("asym-rt-place-flat") {
            azos_sched::scheduler::canary_rt_place_flat();
        }
        if canary!("asym-admit-skip") {
            azos_sched::rt::canary_class_skip();
        }
    }
    if canary!("rcu-stop-holds-gp") {
        azos_sync::qsbr::canary_stop_holds_gp();
    }
    if canary!("rcu-back-unseen") {
        azos_sched::smp::canary_back_unseen();
    }
    if canary!("hotplug-wake-list-skip") {
        azos_sched::scheduler::canary_stopped_list_stays();
    }
    if canary!("irq-move-skip") {
        azos_ipc::irq_bind::canary_move_skip_arm();
    }
    if canary!("hotplug-stale-wake-stays") {
        azos_sched::scheduler::canary_stopped_wake_stays();
    }
    if canary!("wake-no-ipi") {
        azos_sched::scheduler::canary_wake_no_ipi();
    }
    if canary!("pi-lent-keeps-class") {
        azos_sched::classes::canary_pi_lent_class();
    }
    if canary!("pi-lent-sticky") {
        azos_sched::classes::canary_pi_lent_sticky();
    }
    if canary!("pi-donation-base-key") {
        azos_sched::classes::canary_pi_donation_base_key();
    }
    if canary!("pi-ring3-unclamped") {
        azos_sched::classes::canary_pi_ring3_unclamped();
    }
    if canary!("pi-dl-top-level") {
        azos_sched::classes::canary_pi_dl_top_level();
    }
    // A fast call boosts its server through the wait graph
    // (ktest `waitgraph_ipc_call_boosts_server`); the canary takes no edge.
    if canary!("ipc-call-no-edge") {
        azos_ipc::fastcall::canary_ipc_call_no_edge();
    }
    // Runtime canary: admission books a task that runs on another hart.
    if canary!("reserve-running-elsewhere") {
        azos_sched::rt::canary_running_elsewhere();
    }
    // Runtime canary: a thread's exit drops a process signal pending on it.
    #[cfg(feature = "personality-linux")]
    if canary!("sig-exit-drop") {
        azos_sched::scheduler::signal::canary_exit_drop();
    }
    // Runtime canary: a signal slot is cleared without waiting for its posts.
    #[cfg(feature = "personality-linux")]
    if canary!("sig-stale-slot") {
        azos_sched::scheduler::signal::canary_no_quiesce();
    }
    // Runtime canary: the masks `rt_sigsuspend` saves are one cell for every task.
    #[cfg(feature = "personality-linux")]
    if canary!("sigsuspend-shared") {
        azos_sched::scheduler::signal::canary_suspend_shared();
    }
    // The robust exit walk keys a word of a shm region
    // by (region, offset), as the Linux personality keys a shared futex.
    if azos_sched::futex_table::SHARED {
        azos_sched::futex::register_shm_word_of(robust_shm_word_of);
    }
    // N10, Kconfig FUTEX_PI: the PI futex operations and the slot ->
    // TID map their words need, and the futex table's PiTable that runs
    // them under the key's lock for the Linux personality and the robust exit.
    // Runtime canary: a PI waiter never boosts the word's owner.
    if azos_sync::pi_futex::ENABLED {
        azos_sync::pi_futex::register_tid_of(pi_futex_tid_of);
        azos_sync::pi_futex::register(&azos_sync::pi_futex::PI_FUTEX);
        azos_sync::pi_futex::register_table(&azos_sched::futex::PI_TABLE);
        if canary!("futex-pi-no-edge") {
            azos_sync::pi_futex::canary_no_edge();
        }
        // an owner that exits holding a PI word with waiters hands it
        // to the top waiter (Linux exit_pi_state_list; the graph calls the
        // hook after the robust walk). Runtime canary: the hook does nothing.
        azos_sync::waitgraph::register_owner_died(
            azos_sync::waitgraph::EdgeKind::FutexPi,
            &azos_sched::futex::PI_TABLE,
        );
        if canary!("futex-pi-exit-silent") {
            azos_sync::pi_futex::canary_exit_silent();
        }
        if canary!("futex-requeue-pi-plain") {
            azos_sched::futex::canary_requeue_pi_plain();
        }
        if canary!("futex-requeue-pi-no-proxy") {
            azos_sched::futex::canary_requeue_pi_no_proxy();
        }
    }
    // Page tables charged to the task that owns them, and user
    // page faults counted per task. Before the first user address space.
    azos_sched::install_mm_hooks();
    // The fork-time mirror of the hook above. Without this,
    // `sys_fork_impl`'s `invoke_task_fork_hook` call finds nothing
    // registered and every forked child's cap table stays empty — silently,
    // same failure shape the exit hook's own doc warns about. See
    // `azos_ipc::task_fork_grant` and `azos_ipc::endpoint::
    // endpoint_inherit_at_fork` for the relation minted (owner_tid ==
    // parent_tid, not capability class).
    azos_sched::set_task_fork_hook(azos_ipc::task_fork_grant);
    azos_sync::waitqueue::wq_set_callbacks(
        azos_sched::wq_block_current,
        azos_sched::wq_wake_by_tid,
        // Per-CPU, deliberately: see `WQ_TID_FN`'s own note on why the
        // global current-tid is wrong the moment a second core exists.
        azos_sched::scheduler::current_task_tid,
    );
    // The timed half: a sleep that waits for another task or a device blocks
    // on a timer for at most one slice (`WaitQueue::wait_if_for`).
    azos_sync::waitqueue::wq_set_timed_callbacks(wq_block_for, wq_wake_timed);
    // The kernel mutex's adaptive-spin probe and wait-graph ids.
    azos_sync::kmutex::set_probes(&KMUTEX_PROBES);
    // a Mutex owner that exits holding it hands
    // it to its top waiter (EOWNERDEAD).
    azos_sync::kmutex::register_owner_died();
    // Owner rule: an RT task never does block I/O. Dev builds
    // (Kconfig RT_BLOCK_IO_CHECK) panic at the block layer's entry.
    azos_drv_block::blkdev::set_rt_io_check(rt_block_io_check);
    // The block request layer charges a request to the calling task's Domain.
    azos_drv_block::blkdev::set_owner_source(block_request_owner);
    // A task that waits for a block request sleeps on a timer and is woken by
    // TID: the same pair the disk's completion interrupt uses, so no wait in
    // the request layer is unbounded.
    azos_drv_block::queue::set_sleep_hooks(super::blk_block_until, super::blk_wake);
    // ... and the bytes of every write the device completes to its ledger.
    azos_drv_block::write_observer::set_account(azos_sched::domain::add_written);
    // Owner rule: an RT caller of the kernel log only appends
    // to the console (Kconfig CONSOLE_RT_APPEND_ONLY); dev builds (Kconfig
    // RT_CONSOLE_WIRE_CHECK) panic if one waits for the wire.
    azos_drv_sys::uart::set_rt_console_hooks(rt_console_caller, rt_console_wire_check);
    // Gate canary `console-drop` (XC): the ktest probe's kernel line may not
    // wait for the console, and is dropped into the full deferred buffer.
    if canary!("console-drop") {
        azos_drv_sys::uart::set_console_wait_veto(console_drop_veto);
    }
    // A synchronous I2C transfer sleeps between the
    // controller steps of its own transaction (DesignWare, K1).
    #[cfg(any(feature = "i2c-dw", feature = "k1"))]
    azos_drv_bus::i2c::set_sleep_hook(i2c_sleep_us);
    // A SPI transfer sleeps for the wire between its steps, the lock released
    // (Kconfig SPI_CLOCK_FLOOR).
    #[cfg(any(feature = "spi-pl022", feature = "spi-dw"))]
    azos_drv_bus::spi::set_sleep_hook(i2c_sleep_us);
    // The flight recorder asks the same question: an RT caller of
    // `logger_flush` hands the flush to the `log-flush` task.
    azos_actuation::logger::logger_set_rt_probe(current_task_is_rt);
    // Kconfig BLK_IOSCHED_RT_DEADLINE: which block requests are of the
    // real-time class.
    azos_drv_block::queue::set_rt_class_source(block_request_serves_record);
    // A command that times out, a device found dead, and what the device
    // timeout policy did (reset, latched) are decision records.
    crate::drv_supervisor::register_block_sink();
    // Kconfig DECISION_REFUSALS_DURABLE: a refusal that goes through
    // `azos_decision::record` also becomes a flight-recorder record. The
    // recorder defers the write of an RT caller, and of one that may not block,
    // to the flusher, and the sink does nothing until the recorder is armed.
    if azos_decision::DURABLE {
        azos_decision::set_durable_sink(azos_actuation::logger::decision_refusal_sink);
    }
    if azos_decision::DURABLE || azos_decision::ON {
        // Records are stamped on TAI: the timebase plus
        // the offset the vDSO publishes once PTP or NTP has set it.
        azos_decision::set_tai_offset(|| azos_mm::vdso::clock_offsets().tai);
    }
    // The guards the CPU lacked at the `[ISA]` report leave their records now
    // that the sink and the clock exist.
    crate::boot::isa::record_fallbacks();
}

/// `azos_fs::ClaimPiHooks` (FX12): the graph id of a claim's owner and waiters.
static FAT_CLAIM_PI_HOOKS: azos_fs::ClaimPiHooks = azos_fs::ClaimPiHooks { graph_id: kmutex_graph_id };

/// `azos_sync::kmutex::Probes`. All lock-free: the TID's
/// published slot (`idx_for_tid`, O(1) on its hint) and the per-CPU current
/// task (O(NR_CPUS)).
static KMUTEX_PROBES: azos_sync::kmutex::Probes = azos_sync::kmutex::Probes {
    on_cpu: kmutex_on_cpu,
    graph_id: kmutex_graph_id,
    attr: kmutex_attr,
};

/// The steal rule's attribute: the graph's boost of the task if it holds
/// one, else its base attribute from the dispatch classes.
fn kmutex_attr(tid: u32) -> Option<azos_sync::waitgraph::PiAttr> {
    use azos_sync::waitgraph::SchedPi;
    let i = azos_sched::scheduler::idx_for_tid(tid)? as u32;
    Some(azos_sync::waitgraph::effective(i).unwrap_or_else(|| azos_sched::classes::PI.base_attr(i)))
}

fn kmutex_on_cpu(tid: u32) -> bool {
    azos_sched::scheduler::idx_for_tid(tid)
        .is_some_and(|i| azos_sched::scheduler::classes::on_cpu(i) != azos_sched::sc::NO_CPU)
}

fn kmutex_graph_id(tid: u32) -> Option<u32> {
    azos_sched::scheduler::idx_for_tid(tid).map(|i| i as u32)
}

/// The TID a PI futex word holds for scheduler slot `t` (Kconfig FUTEX_PI).
fn pi_futex_tid_of(t: u32) -> Option<u32> {
    azos_sched::scheduler::tid_for_idx(t as usize)
}

/// The robust walk's shm lookup (sched -> ipc): `(region, offset)` of the
/// word at `va` of process `proc_id`, if a shm region it maps holds it.
/// Takes `MEMOBJS` only; never called under the futex table lock.
fn robust_shm_word_of(proc_id: u32, va: u64) -> Option<(u32, u32)> {
    let (region, off) = azos_ipc::memobj::memobj_resolve_mapped(proc_id, usize::try_from(va).ok()?)?;
    Some((region, u32::try_from(off).ok()?))
}

/// `azos_ipc::memobj::ProtectHook`: take the write permission from
/// (`write == false`) or give it back to (`true`) the holder's user leaves in
/// the range, then shoot the range down on every hart
/// (`vmm::set_user_range_write`). Called with the MemObj table held, never
/// from an interrupt, as `mapping_unmap` is.
fn mapping_protect(root: usize, va: usize, pages: usize, write: bool) -> usize {
    let end = va.saturating_add(pages.saturating_mul(azos_arch::PAGE_SIZE));
    azos_mm::vmm::set_user_range_write(root, va, end, write)
}

/// The capability store's one event hook (`cap_store::CapEventHook`): the
/// port bindings, then the I/O ports.
fn cap_event(e: azos_ipc::cap_store::CapEvent) {
    azos_ipc::port::port_cap_event(e);
    azos_syscall::ioport::ioport_cap_event(e);
}

/// `azos_ipc::memobj::UnmapHook`: remove a MOVE's, a revoke's or a shrink's
/// mapping from the holder's page table and shoot it down on every hart that may hold it. No frame
/// is freed: they are the region's, given back by the booked reference
/// afterwards. Called with the MemObj table held, never
/// from an interrupt: the walk's kernel-table guard takes `KERNEL_PT`'s plain
/// lock.
fn mapping_unmap(root: usize, va: usize, pages: usize) {
    let end = va.saturating_add(pages.saturating_mul(azos_arch::PAGE_SIZE));
    azos_mm::vmm::unmap_user_range_keep(root, va, end);
}

/// The take's second half (`memobj::ShootdownHook`), with no lock held.
fn take_shoot(root: usize, va: usize, pages: usize) {
    azos_mm::vmm::shootdown_user_range(root, va, pages.saturating_mul(azos_arch::PAGE_SIZE));
}

/// The process's per-slot state outside `azos_sched`
/// moves from the leader's slot `from` to the exec'ing thread's `to`, now
/// named `tid` (`scheduler::exec_take_over`): the seed row a fork reseeds
/// from. The capability table and the frame budget stay where they are, in
/// the process's domain.
fn task_identity_moved(from: usize, to: usize, tid: u32) {
    azos_syscall::seed_row::hand_over(from, to, tid);
}

/// The dying task `tid`'s wheels: every wheel it still commands is stopped
/// (duty 0, coast) and the stop recorded with its reason; it does not latch
/// the e-stop (Kconfig `MOTOR_COMMANDER_EXIT_STOP`,
/// `azos_syscall::motor_commander`).
fn commander_exit_stop(tid: u32) {
    azos_syscall::authority_host::release(tid);
    let (taken, stopped) = azos_syscall::motor_commander::exit_stop(tid);
    if taken != 0 {
        #[cfg(all(feature = "ktest", feature = "use-robot"))]
        crate::smokes::commander_exit::note_stopped(tid);
        use azos_actuation::{estop, logger};
        let detail = estop::commander_lost_detail(tid, taken);
        let _ = logger::log_safety_violation_durable(
            logger::SAFETY_ESTOP, estop::ESTOP_ACTION_COMMANDER_LOST, detail);
        azos_drv_sys::kwarn!(
            "[MOTOR] commander tid {} exited: wheels {:#x} SAFE STOP (duty 0 on {:#x}; SAFETY_ESTOP action {} detail {:#x}, not latched)",
            tid, taken, stopped, estop::ESTOP_ACTION_COMMANDER_LOST, detail);
    }
}

/// Release every per-task resource when a task dies.
///
/// The exit hook takes a single `fn(u32)`, and two crates need to clean up:
/// `azos_ipc` (legacy handles, typed caps, shared-memory references) and
/// `azos_net` (sockets). Neither can call the other — `crates/net/stack` is
/// deliberately scheduler-agnostic and `crates/core/ipc` has no business knowing
/// about sockets — so the kernel is the only place the two can be joined.
///
/// **Ordering is deliberate: IPC first, sockets second.** `socket_release_all`
/// is not pure bookkeeping — for a socket in `Established`/`CloseWait` it
/// TRANSMITS a FIN synchronously through the NIC. Doing that after the
/// capability teardown means a task cannot be holding a half-revoked
/// capability while its connection is still being closed on the wire.
///
/// **Do not move this hook later in `task_exit`.** `cap_store::reset` resolves
/// the TID back to a task-pool slot and only works while `TASK_VALID[idx]` is
/// still true; the hook fires before the Zombie marking and long before
/// `do_schedule` frees the slot. Moved past either point it becomes a silent
/// no-op, which is exactly the failure mode this cleanup exists to prevent.
///
/// Shared between both ISAs since `install_sched_hooks` registers this on
/// both — nothing in the body below is riscv64-specific (every crate it
/// calls, `azos_syscall`/`azos_ipc`/`azos_net`, is a plain `[dependencies]`
/// entry in `kernel/Cargo.toml`, not ISA-gated). The `#[cfg(target_arch =
/// "riscv64")]` this used to carry existed only because aarch64 had no
/// caller, same as `install_board_hw`'s former gate.
fn task_release_all_resources(tid: u32) {
    let t_ph = azos_sched::prof::t();
    // A ring-3 task that dies commanding a wheel
    // leaves it at a SAFE STOP (duty 0), first of all: before every release
    // below, the file writeback above all, which can wait on the disk while
    // the wheel would keep turning (`commander_exit_stop`). Runtime canary
    // `commander-exit-late`: the stop runs after the releases instead (ktest
    // `motor_commander_exit_stops_its_wheels`).
    let stop_late = canary!("commander-exit-late");
    if !stop_late {
        commander_exit_stop(tid);
    }
    // A `mem = "locked"` task reports its page faults when it
    // exits, the dying task being the current one here. The gate reads the
    // NUMBER: a locked task must end with `faults=0`.
    {
        let (faults, peak, locked) = azos_sched::current_mem_report();
        if locked {
            kprintln!("[MEM] locked task {} exits: faults={} peak={} pages", tid, faults, peak);
        }
    }
    // The dying task's shared file mappings go back to their files while the
    // object bookings that mark their pages dirty still stand (the references
    // are given back by `task_release_all` below).
    azos_syscall::file_map::exit_writeback(tid);
    // Its per-task vDSO page leaves the group's address space before the pool
    // slot (and the page) can go to another task.
    azos_syscall::vdso_notify::release_task_page(tid);
    // The queues the dying task attached to a `Uart` port or an `Adc` channel
    // end with it (`azos_syscall::devices`).
    azos_syscall::devices::release_all(tid);
    // The NIC queues it took from the stack go back to it.
    azos_syscall::nicq::release_all(tid);
    // The display server's claim on the screen ends with it: the text console
    // draws again and the surfaces it attached are let go (`azos_syscall::display`).
    azos_syscall::display::release_all(tid);
    #[cfg(all(feature = "ktest", feature = "use-robot"))]
    crate::smokes::commander_exit::note_released(tid);
    if stop_late {
        commander_exit_stop(tid);
    }
    // Is this a task the kernel's supervisor will restart? Then its named
    // endpoints and its service names are HELD for the successor instead of
    // released (everything else is released as for any task). Decided first; the supervisor is woken last, once
    // everything it will hand over is held.
    let sup = drv_supervisor::exit_verdict(tid);
    let held = sup.holds();
    let code = azos_sched::current_exit_code();
    // The named endpoints of a child the component manager starts again are
    // kept too (`console_mode::manager_restarts`): the manager, not the
    // kernel's supervisor, restarts every ring-3 row but its own. Runtime
    // canary `manager-hold-skip`: they are freed, and the `sup-smoke`
    // capability taken before a kill is refused after it.
    let manager_hold = !held && crate::console_mode::manager_restarts(tid, code) && !canary!("manager-hold-skip");
    let keep_endpoints = held || manager_hold;
    // The console's input owner (the user shell) releases it here,
    // and the console mode learns whether a successor is coming.
    if azos_drv_sys::uart::CONSOLE_RX.release(tid) {
        crate::console_mode::user_shell_exited(tid, held || crate::console_mode::restart_expected(tid, code));
    }
    // A job the input was lent to gives it back, and its signal
    // words go (nothing is delivered to a task that has exited).
    let _ = azos_drv_sys::uart::CONSOLE_RX.end_lend(tid);
    #[cfg(feature = "personality-linux")]
    azos_sched::scheduler::signal::detach(tid);
    // Children spawned with `SPAWN_F_DIE_WITH_PARENT` stop with
    // it, and a forced stop that ended this task is settled.
    let orphans = azos_sched::scheduler::stop_die_with_parent_children(tid);
    if orphans > 0 {
        kprintln!("[KILL] {} child(ren) of tid {} stopped with it (die-with-parent)", orphans, tid);
        // A successor of this task waits for their exit hooks.
        drv_supervisor::children_stopping(&sup, orphans);
    }
    let _ = azos_sched::scheduler::take_current_forced_exit();
    // The dying task's slot, resolved once for the per-slot releases below;
    // valid until the slot is freed, long after this hook.
    let slot = azos_sched::scheduler::idx_for_tid(tid);
    if let Some(idx) = slot {
        azos_sched::scheduler::seal_forced_stop(idx, tid);
        // The slot's endpoint resolve cache goes with its task (Kconfig
        // IPC_RESOLVE_CACHE; a later task in the slot would miss on its TID
        // anyway).
        azos_ipc::endpoint::resolve_cache::clear(idx);
    }
    // A task killed mid-flood must not take its suppressed-denial count with it.
    azos_syscall::handlers::cap_denial_task_exit(tid);
    // A restarted task's named endpoints are held for its successor.
    azos_sched::prof::add(22, t_ph);
    let t_ph = azos_sched::prof::t();
    if keep_endpoints {
        azos_ipc::task_release_all_supervised(tid);
    } else {
        azos_ipc::task_release_all(tid);
    }
    if manager_hold {
        // The receipt: written by the supervisor task, not on this path.
        drv_supervisor::manager_child_died(tid);
    }
    azos_sched::prof::add(18, t_ph);
    let t_ph = azos_sched::prof::t();
    azos_net::socket_release_all(tid);
    azos_sched::prof::add(20, t_ph);
    let t_ph = azos_sched::prof::t();
    // File descriptors were the one object table this hook did not reclaim,
    // because `FileDesc` had no owner field to reclaim by. A ring-3 task that
    // opened a file and was then killed — by the watchdog, by a fault, by
    // anything that is not a clean `exit` — left its slot in use forever,
    // against a table sized for the whole machine. Nothing could even
    // attribute the leak, since there was no owner recorded.
    //
    // Goes through the `FileOps` seam rather than touching a table directly:
    // this crate is the composition root, but `crates/core/syscall` is core and
    // must not learn that a descriptor table exists.
    if let Some(ops) = azos_syscall::file_ops::file_ops() {
        let freed = ops.release_all(tid);
        if freed > 0 {
            kprintln!("[FS] reclaimed {} fd(s) from task {}", freed, tid);
        }
    }
    // Dead client: a Linux module server's
    // unused verification tokens go with it instead of holding a slot until
    // some later grant evicts them.
    #[cfg(feature = "lx-server")]
    {
        let tokens = azos_syscall::module_ops::module_tokens_release(tid);
        if tokens > 0 {
            kprintln!("[LX] dropped {} module token(s) of task {}", tokens, tid);
        }
    }
    azos_sched::prof::add(19, t_ph);
    let t_ph = azos_sched::prof::t();
    drv_supervisor::exit_done(tid, sup);
    // Stopped by its parent's death: one exit hook fewer before the parent's
    // successor may start (its endpoints are held by now).
    if let Some(parent) = azos_sched::scheduler::take_stopped_with_parent(tid) {
        drv_supervisor::child_gone(parent);
    }
    azos_sched::prof::add(21, t_ph);
}

/// Create one effect loop an extension registered: on the effect loops' CPU
/// (Kconfig `TASK_CONTROL_PLACE`), exempt from the real-time band's budget,
/// and a safety task, so a fault in it is never contained.
fn spawn_effect_loop(l: &'static azos_ext_api::EffectLoop) {
    let hart = crate::tasks::place::pin(crate::tasks::place::EFFECT_LOOPS);
    let idx = azos_sched::task_create_affinity(l.name, l.body, 0, l.priority, hart);
    azos_sched::rt::exempt_from_band_cap(idx);
    crate::panic::register_safety_task(idx, l.name);
    kprintln!("[SCHED] Created {} task (effect loop, prio {}) [hart {}]", l.name, l.priority, hart);
}

/// Create the Phase 16 system watchdog. Both ISAs, one call site each.
///
/// `hart` is the pin, and it is a PARAMETER rather than a constant because
/// the two ISAs do not have the same harts. riscv64 passes a literal 2 — see
/// `WATCHDOG_PRIORITY`'s measured four-run matrix for why the pin and the
/// priority are both load-bearing there, and why hart 2 specifically (its
/// only other resident is `behavior` at 14). aarch64 boots gate rows at
/// `-smp 2`, where a literal 2 names a hart that never comes online and the
/// task would sit in a queue nothing drains — the same stale-pin hazard
/// `net_poll_task`'s own comment documents on that ISA — so it passes
/// `min(2, dtb_num_cpus - 1)`: hart 2 wherever the board has one, the last
/// online hart otherwise.
///
/// The priority is NOT a parameter. 11 is a property of what the task
/// carries, not of the board: inside the RT band so a canary sweep is not
/// cut in half by the tick, and below the two control loops at 8 so the
/// watchdog can never preempt the actuation it supervises.
pub(crate) fn create_sys_wdt_task(hart: i8) {
    let idx = azos_sched::task_create_affinity(
        "sys-wdt", system_wdt_task, 0, azos_sched::WATCHDOG_PRIORITY, hart);
    // It latches the actuators on a stack overflow: in the safety path, so
    // exempt from the RT band budget like the control loops.
    azos_sched::rt::exempt_from_band_cap(idx);
    kprintln!("[SCHED] Created sys-wdt task (Phase 16: canaries + timer liveness) \
               [hart {}]", hart);
    // The extensions' and base providers' tasks (the GPIO kill switch), with
    // the watchdog, so every kernel that runs one runs them.
    azos_actuation::providers::start_tasks(super::blk_irq::enable_line, spawn_effect_loop);
    // The extensions' enforcers, in one task on the watchdog's CPU.
    let enforcers = azos_actuation::enforce::enforcer_count();
    // Each manifest asserts its own count at build time; this is their sum.
    assert!(enforcers <= azos_actuation::enforce::MAX_ENFORCERS,
        "{} enforcers registered, the enforcement task runs {}", enforcers, azos_actuation::enforce::MAX_ENFORCERS);
    if enforcers > 0 {
        let idx = azos_sched::task_create_affinity(
            "enforce", azos_actuation::enforce::enforce_task, 0,
            azos_actuation::enforce::ENFORCE_PRIORITY, hart);
        azos_sched::rt::exempt_from_band_cap(idx);
        crate::panic::register_safety_task(idx, "enforce");
        kprintln!("[SCHED] Created enforce task ({} enforcer(s), prio {}) [hart {}]",
            enforcers, azos_actuation::enforce::ENFORCE_PRIORITY, hart);
    }
    // Owner rule: an RT task never does block I/O. The watchdog
    // above is RT (11): its periodic flush, its durable e-stop records and
    // the OTA boot-good mark go to this task, outside the RT band. Created
    // with it so every kernel that runs the watchdog runs the flusher.
    azos_sched::task_create(
        "log-flush", azos_actuation::logger::logger_flusher_task, 0,
        azos_limits::LOG_FLUSHER_PRIORITY as u32);
    kprintln!("[SCHED] Created log-flush task (prio {})", azos_limits::LOG_FLUSHER_PRIORITY);
    // Runtime canary: a durable record flushes in a caller that may not block.
    if canary!("log-atomic-flush") {
        azos_actuation::logger::logger_canary_atomic_flush(true);
    }
    // Runtime canary: the latching record's durable write is deferred past
    // any kill (logger.rs `LOG_CANARY_LATCH_DEFER`).
    if canary!("log-latch-defer") {
        azos_actuation::logger::logger_canary_latch_defer();
    }
    // Runtime canary: a full recorder queue drops what it answers taken.
    if canary!("log-queue-full-drops") {
        azos_actuation::logger::logger_canary_full_drops();
    }
    // Runtime canary: FAT32 claim waiters lend no priority (fat32.rs
    // `ClaimPi`; ktest `fat_claim_waiter_donates_to_owner`).
    if canary!("claim-no-donate") {
        azos_fs::fat32_canary_claim_no_donate();
    }
}

/// The `fs-wb` task's TID once it runs (0 before): the watermark waker's target.
static FS_WB_TID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// Set by a writer that crossed the dirty watermark; ends the task's sleep.
static FS_WB_KICK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// A system suspend holds the write-back: the task writes nothing while set.
static FS_WB_HOLD: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// The task is in a write-back pass.
static FS_WB_IN_PASS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Hold FAT32's write-back (`on`) or let it go on. Holding waits, bounded by
/// `POWER_OFF_STEP_TIMEOUT_MS`, for a pass in progress to end; `false` when it
/// did not (the hold is still set, and the pass's writes wait in the queue
/// for the disk to come back).
#[cfg(any(feature = "system-suspend", feature = "ktest"))]
pub(crate) fn fs_wb_hold(on: bool) -> bool {
    use core::sync::atomic::Ordering::SeqCst;
    use azos_drv_sys::timebase::{now, TIMER_FREQ};
    FS_WB_HOLD.store(on, SeqCst);
    if !on {
        fs_wb_wake();
        return true;
    }
    let deadline = now().saturating_add(azos_limits::POWER_OFF_STEP_TIMEOUT_MS as u64 * TIMER_FREQ / 1000);
    while FS_WB_IN_PASS.load(SeqCst) {
        if now() >= deadline {
            return false;
        }
        azos_sched::task_block(azos_sched::WaitReason::Timer(now().saturating_add((TIMER_FREQ / 1000).max(1))));
    }
    true
}

pub(crate) fn fs_wb_now_ms() -> u64 {
    azos_drv_sys::timebase::now() / (azos_drv_sys::timebase::TIMER_FREQ / 1000).max(1)
}

/// The watermark waker of FAT32's cache and of the page cache (any task
/// context, no lock held).
pub(crate) fn fs_wb_wake() {
    use core::sync::atomic::Ordering::SeqCst;
    if FS_WB_KICK.swap(true, SeqCst) { return; }
    let tid = FS_WB_TID.load(SeqCst);
    if tid != 0 {
        azos_sched::scheduler::wake_task_by_tid(tid, &|r| matches!(r, azos_sched::WaitReason::Timer(_)));
    }
}

/// Kconfig `FS_WRITEBACK`: the task that writes the FAT32 cache's dirty lines
/// back (`azos_fs::fat32_writeback_tick`) every quarter of
/// `FS_WRITEBACK_MAX_AGE_MS`, or at once when a writer crosses
/// `FS_WRITEBACK_WATERMARK_PCT`. Never RT (owner rule: an RT task never does
/// block I/O). Created by `kernel_main` on every ISA once FAT32 is mounted;
/// with the option off it is not created.
fn fs_writeback_task(_: usize) {
    use core::sync::atomic::Ordering::SeqCst;
    FS_WB_TID.store(azos_sync::waitqueue::caller_tid(), SeqCst);
    // Evidence for the interrupt-driven disk (`boot::blk_irq`): one
    // read from task context, then the driver's counts. Taken > 0 and slept
    // > 0: a waiter slept and the line woke it.
    if azos_drv_virtio::virtio::blk::irq_mode() {
        let mut s0 = [0u8; 512];
        let _ = azos_drv_block::blkdev::read_quiet(0, 1, &mut s0);
        let (taken, slept) = azos_drv_virtio::virtio::blk::blk_irq_counts();
        kprintln!("[VIRTIO-BLK] by interrupt: {} taken, {} waits slept", taken, slept);
    }
    // The same evidence for an NVMe boot disk (Kconfig DRV_NVME): a read of
    // sector 0 from task context, a flush, then the MSI counts. `taken` > 0
    // and `slept` > 0 show the completion interrupt woke a sleeping waiter.
    #[cfg(feature = "nvme")]
    if azos_drv_block::nvme::irq_mode() {
        let mut s0 = [0u8; 512];
        let rd = azos_drv_block::blkdev::read_quiet(0, 1, &mut s0).is_ok();
        let fl = azos_drv_block::blkdev::flush();
        let (taken, slept) = azos_drv_block::nvme::irq_counts();
        kprintln!("[NVME] by interrupt: {} taken, {} waits slept (read {}, flush {:?}, sig {:02x}{:02x})",
            taken, slept, if rd { "ok" } else { "FAILED" }, fl, s0[510], s0[511]);
        nvme_prp_selftest();
    }
    // The same evidence for a SATA boot disk (Kconfig DRV_AHCI).
    #[cfg(feature = "ahci")]
    if azos_drv_block::ahci::irq_mode() {
        let mut s0 = [0u8; 512];
        let rd = azos_drv_block::blkdev::read_quiet(0, 1, &mut s0).is_ok();
        let fl = azos_drv_block::blkdev::flush();
        let (taken, slept) = azos_drv_block::ahci::irq_counts();
        kprintln!("[AHCI] by interrupt: {} taken, {} waits slept (read {}, flush {:?}, sig {:02x}{:02x})",
            taken, slept, if rd { "ok" } else { "FAILED" }, fl, s0[510], s0[511]);
        #[cfg(feature = "boot-selftests")]
        ahci_queue_selftest();
    }
    let per_ms = (azos_drv_sys::timebase::TIMER_FREQ / 1000).max(1);
    loop {
        FS_WB_KICK.store(false, SeqCst);
        // Set before the hold is read: a suspend that sets the hold then sees
        // this pass and waits for it.
        FS_WB_IN_PASS.store(true, SeqCst);
        if !FS_WB_HOLD.load(SeqCst) {
            // io_ring OP_FSYNC (K1): a flush asked for runs now, whatever the
            // age, and its completions are posted from here.
            if azos_fs::fat32_flush_service() {
                azos_ipc::io_ring::io_ring_flush_posted();
            }
            azos_fs::fat32_writeback_tick(fs_wb_now_ms());
        }
        FS_WB_IN_PASS.store(false, SeqCst);
        let end = azos_drv_sys::timebase::now() + azos_fs::fat32_writeback_period_ms() * per_ms;
        while azos_drv_sys::timebase::now() < end && !FS_WB_KICK.load(SeqCst) {
            azos_sched::task_block(azos_sched::WaitReason::Timer(end));
        }
    }
}

/// The `ioring-wk` task's TID once it runs (0 before).
static IORING_WK_TID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// Set by a hand-off; ends the worker's sleep.
static IORING_WK_KICK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The io_ring worker's waker (any task context, no lock held): an RT
/// submitter's pass handed a ring off (`io_ring_worker_pass`).
fn ioring_wk_wake() {
    use core::sync::atomic::Ordering::SeqCst;
    if IORING_WK_KICK.swap(true, SeqCst) { return; }
    let tid = IORING_WK_TID.load(SeqCst);
    if tid != 0 {
        azos_sched::scheduler::wake_task_by_tid(tid, &|r| matches!(r, azos_sched::WaitReason::Timer(_)));
    }
}

/// Kconfig `IORING_WORKER`: runs the file entries (and the passes behind
/// them) that a real-time submitter may not run itself (owner rule: RT only
/// enqueues). Never RT. Sleeps until kicked; the 100 ms bound only covers a
/// kick that raced the sleep's start.
fn ioring_worker_task(_: usize) {
    use core::sync::atomic::Ordering::SeqCst;
    IORING_WK_TID.store(azos_sync::waitqueue::caller_tid(), SeqCst);
    let per_ms = (azos_drv_sys::timebase::TIMER_FREQ / 1000).max(1);
    loop {
        IORING_WK_KICK.store(false, SeqCst);
        azos_ipc::io_ring::io_ring_worker_pass();
        let end = azos_drv_sys::timebase::now() + 100 * per_ms;
        while azos_drv_sys::timebase::now() < end && !IORING_WK_KICK.load(SeqCst) {
            azos_sched::task_block(azos_sched::WaitReason::Timer(end));
        }
    }
}

/// Create the io_ring worker (Kconfig `IORING_WORKER`, every ISA, disk or
/// not) and arm the `ioring-rt-inline` runtime canary.
pub(crate) fn create_ioring_worker_task() {
    if canary!("ioring-rt-inline") {
        azos_syscall::ioring_ops::RT_INLINE_CANARY.store(true, core::sync::atomic::Ordering::SeqCst);
    }
    if !azos_limits::IORING_WORKER { return; }
    azos_syscall::ioring_ops::set_worker_wake(ioring_wk_wake);
    azos_sched::task_create(
        "ioring-wk", ioring_worker_task, 0, azos_limits::IORING_WORKER_PRIORITY as u32);
    kprintln!("[SCHED] Created ioring-wk task (prio {})", azos_limits::IORING_WORKER_PRIORITY);
}

fn rcu_now_ms() -> u64 {
    azos_drv_sys::timebase::now() / (azos_drv_sys::timebase::TIMER_FREQ / 1000).max(1)
}

/// A grace-period waiter's sleep (`qsbr::set_hooks`): a timer block.
fn rcu_sleep_ms(ms: u64) {
    let per_ms = (azos_drv_sys::timebase::TIMER_FREQ / 1000).max(1);
    let due = azos_drv_sys::timebase::now().saturating_add(ms.saturating_mul(per_ms));
    azos_sched::task_block(azos_sched::WaitReason::Timer(due));
}

fn rcu_callback_task(_: usize) {
    azos_sync::qsbr::callback_task()
}

/// Kconfig RCU_QSBR: the clock and sleep of grace-period
/// waiters, and the callback task, pinned to the lowest CPU outside
/// RCU_NOCBS_CPUS (every ISA). Arms the `rcu-free-no-grace` runtime canary.
pub(crate) fn create_rcu_callback_task() {
    if !azos_sync::qsbr::ON { return; }
    if canary!("rcu-free-no-grace") {
        azos_sync::qsbr::canary_free_without_grace();
    }
    azos_sync::qsbr::set_hooks(rcu_now_ms, rcu_sleep_ms);
    let (cpu, inside_rt_set) = azos_sync::qsbr::callback_placement();
    let rt = azos_sync::qsbr::rt_cpus();
    // A boot with one CPU has no choice to record.
    if inside_rt_set && azos_percpu::nr_cpu_ids() > 1 {
        let by_hand = azos_sync::qsbr_core::callback_cpu(azos_percpu::nr_cpu_ids(),
            azos_limits::RCU_NOCBS_CPUS | azos_sync::qsbr::isolated_cpus(), azos_percpu::cpu_possible).is_none();
        if by_hand {
            azos_drv_sys::kwarn!("[RCU] RT CPUs {:#x} name every CPU: callbacks run on CPU 0", rt);
        } else {
            kprintln!("[RCU] RT CPUs {:#x} (the cluster) leave no CPU outside: callbacks run on CPU 0", rt);
        }
        azos_decision::record(azos_decision::Rule::RcuCallbackCpu, azos_decision::Verdict::Place,
            azos_percpu::nr_cpu_ids() as u32, [rt as u64, cpu as u64, 0]);
    }
    // Gate canary `rcu-nocbs-off`: the mask is ignored, the task goes to the lowest CPU.
    let cpu = if canary!("rcu-nocbs-off") { 0 } else { cpu };
    azos_sched::task_create_affinity("rcu-cb", rcu_callback_task, 0,
        azos_limits::RCU_CALLBACK_PRIORITY as u32, cpu as i8);
    kprintln!("[SCHED] Created rcu-cb task (prio {}, CPU {}, rt cpus {:#x})",
        azos_limits::RCU_CALLBACK_PRIORITY, cpu, rt);
}

pub(crate) fn create_fs_writeback_task() {
    if !azos_limits::FS_WRITEBACK { return; }
    azos_fs::fat32_writeback_hooks(fs_wb_now_ms, fs_wb_wake);
    azos_sched::task_create(
        "fs-wb", fs_writeback_task, 0, azos_limits::FS_WRITEBACK_PRIORITY as u32);
    kprintln!("[SCHED] Created fs-wb task (prio {}, age {} ms, watermark {}%)",
        azos_limits::FS_WRITEBACK_PRIORITY, azos_limits::FS_WRITEBACK_MAX_AGE_MS,
        azos_limits::FS_WRITEBACK_WATERMARK_PCT);
}

/// Whether the task running on this CPU is real-time: its own (base)
/// priority is in the RT band. A donation does not make a task RT.
fn current_task_is_rt() -> bool {
    azos_sched::RT_PRIORITY_THRESHOLD > azos_sched::scheduler::current_task_base_priority()
}

/// The console's "is the caller real-time" question (`uart::RT_CALLER_*`):
/// the task running on this CPU has its own priority in the RT band. Gate
/// canary `rt-console-own`: the canary's task is told to wait for the wire.
fn rt_console_caller() -> u8 {
    if !current_task_is_rt() {
        return azos_drv_sys::uart::RT_CALLER_NONE;
    }
    if (canary!("rt-console-own") || canary!("rt-console-own-user"))
        && crate::canary_rt::RT_CONSOLE_TID.load(core::sync::atomic::Ordering::Relaxed)
            == azos_sched::current_task_tid()
    {
        return azos_drv_sys::uart::RT_CALLER_CANARY;
    }
    azos_drv_sys::uart::RT_CALLER_RT
}

/// Gate canary `console-drop`: is the caller the ktest probe it applies to?
fn console_drop_veto() -> bool {
    let tid = crate::canary_rt::CONSOLE_DROP_TID.load(core::sync::atomic::Ordering::Relaxed);
    tid != 0 && tid == azos_sched::current_task_tid()
}

/// Kconfig `RT_CONSOLE_WIRE_CHECK`: an RT task is about to wait for room on
/// the console wire. Panics naming the task (dev builds only). Not once a
/// panic is under way: the panic report goes out synchronously by design.
fn rt_console_wire_check() {
    if current_task_is_rt() && !azos_common::is_panicked() {
        panic!("[RT-CONSOLE] tid {} '{}' (base prio {}) waited for the console wire: \
                an RT task only appends",
            azos_sched::current_task_tid(), azos_sched::current_task_name(),
            azos_sched::scheduler::current_task_base_priority());
    }
}

/// A synchronous I2C or SPI transfer's wait between controller steps: sleep `us`
/// if this context may sleep (a task, preemption on, interrupts on), else
/// return `false` and the caller steps again at once (early boot, a caller
/// under a spinlock).
#[cfg(any(feature = "i2c-dw", feature = "k1", feature = "spi-pl022", feature = "spi-dw"))]
fn i2c_sleep_us(us: u64) -> bool {
    use azos_arch::Interrupts;
    if azos_sched::current_task_tid() == 0
        || azos_sync::preempt::depth() != 0
        || !azos_arch::ARCH.interrupts_enabled()
    {
        return false;
    }
    let ticks = (azos_drv_sys::timebase::TIMER_FREQ * us / 1_000_000).max(1);
    azos_sched::task_block(azos_sched::WaitReason::Timer(azos_drv_sys::timebase::now() + ticks));
    true
}

/// Kconfig `RT_BLOCK_IO_CHECK`: the block layer's entry check. A task whose
/// own (base) priority is in the RT band has reached the disk — the owner
/// rule says it never does; its records go through the logger's ring and the
/// `log-flush` task. Panics naming the task (dev builds only; the option is
/// off in every deployment profile, where nothing registers this). Not once
/// a panic is under way: the panic path's crash-log dump is the one disk
/// write a dying RT task makes.
fn rt_block_io_check() {
    if current_task_is_rt() && !azos_common::is_panicked() {
        panic!("[RT-IO] tid {} '{}' (base prio {}) entered the block layer: \
                an RT task never does block I/O",
            azos_sched::current_task_tid(), azos_sched::current_task_name(),
            azos_sched::scheduler::current_task_base_priority());
    }
}

/// Kconfig `BLK_IOSCHED_RT_DEADLINE`: does the block request made now serve a
/// durable flight-recorder record (the e-stop latch, the release nonce floor,
/// a decision refusal) that waits for the medium? The flush that carries it,
/// or a write-back pass of the FAT32 cache its lines go through (the `fs-wb`
/// task, or any task that runs a pass meanwhile).
fn block_request_serves_record() -> bool {
    azos_actuation::logger::rt_request_class_now()
        || (azos_fs::fat32_wb_pass_here() && azos_actuation::logger::durable_record_pending())
}

/// The Domain a block request made now is for: the running task's (0, which
/// the block layer reads as the kernel, in a context with none).
fn block_request_owner() -> u32 {
    azos_sched::scheduler::current_task_slot().map_or(0, |(idx, _)| azos_sched::task_domain(idx))
}

// A wake that lands between a task being listed on a WaitQueue and its commit
// of `Blocked`. The wake must see "not blocked yet" and stamp, or see `Blocked`
// with the reason this block published; it must never see `Blocked` with the
// reason from before. That is one lost task and every waiter behind it (a
// kmutex's queued top waiter, whose lock nobody else may then take). The block
// holds the window open, so each round lands in it; canary `wake-reason-first`:
// the waker reads the reason first, `not ok` in the first round.
#[cfg(feature = "ktest")]
mod wq_window_ktests {
    use azos_sync::waitqueue::WaitQueue;
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    const ROUNDS: u32 = 8;
    const PRIO: u32 = 16;
    static Q: WaitQueue = WaitQueue::new();
    static ROUND: AtomicU32 = AtomicU32::new(0);
    static ANSWERED: AtomicU32 = AtomicU32::new(0);
    static TID: AtomicU32 = AtomicU32::new(0);
    static WAKER_DONE: AtomicBool = AtomicBool::new(false);
    static LOST: AtomicBool = AtomicBool::new(false);

    fn waiter(_: usize) {
        TID.store(azos_sched::current_task_tid(), Ordering::Release);
        for r in 1..=ROUNDS {
            while ROUND.load(Ordering::Acquire) < r {
                Q.wait_if(|| ROUND.load(Ordering::Acquire) < r);
            }
            ANSWERED.store(r, Ordering::Release);
        }
    }

    fn waker(_: usize) {
        for r in 1..=ROUNDS {
            while Q.is_empty() {
                core::hint::spin_loop();
            }
            ROUND.store(r, Ordering::Release);
            Q.wake_all();
            // Spinning first: the next round's window opens as soon as this
            // one is answered, and it is shorter than the shortest sleep.
            let spin_until = azos_drv_sys::timebase::now() + azos_drv_sys::timebase::TIMER_FREQ / 50;
            while ANSWERED.load(Ordering::Acquire) < r && azos_drv_sys::timebase::now() < spin_until {
                core::hint::spin_loop();
            }
            if !crate::ktest::until(|| ANSWERED.load(Ordering::Acquire) >= r) {
                LOST.store(true, Ordering::Release);
                ROUND.store(ROUNDS, Ordering::Release);
                azos_sched::wq_wake_by_tid(TID.load(Ordering::Acquire));
                break;
            }
        }
        WAKER_DONE.store(true, Ordering::Release);
    }

    azos_ktest::ktest_late! {
        fn wq_wake_in_the_block_window_is_kept() {
            let harts = azos_percpu::nr_cpu_ids();
            if harts < 2 {
                return Ok(());
            }
            let (waiter_hart, waker_hart) = ((harts - 1) as i8, (harts - 2) as i8);
            azos_sched::task_create_affinity("wq-window", waiter, 0, PRIO, waiter_hart);
            crate::ktest::wait("the waiter never started", || TID.load(Ordering::Acquire) != 0)?;
            azos_sched::scheduler::set_wake_window(TID.load(Ordering::Acquire), canary!("wake-reason-first"));
            azos_sched::task_create_affinity("wq-waker", waker, 0, PRIO, waker_hart);
            // Past the waker's own bound on one round, so a lost wake is told as one.
            let done = || WAKER_DONE.load(Ordering::Acquire);
            let finished = crate::ktest::until(done) || crate::ktest::until(done);
            azos_sched::scheduler::set_wake_window(0, false);
            if !finished {
                return Err("the waker never finished");
            }
            if LOST.load(Ordering::Acquire) {
                return Err("a wake inside the block window was lost: the waiter slept on");
            }
            Ok(())
        }
    }
}

// A TID-directed wake resolves its slot, then acts on it. If the addressee
// exits and its slot goes to a new task in between, the wake must not stamp
// that task: its next block would return at once (a fast-IPC caller's
// spurious -1). The new task blocks with no deadline, so only a stamp ends
// that block before this test wakes it. Two injections, each its own test:
// the slot is freed and refilled before the wake first reads the word (the
// TID check stops it), and after it (the reuse's new generation stops the
// CAS). Canaries `tid-stamp-canary` (both) and `tid-reuse-gen-canary` (the
// second): `not ok # ... stamped the slot's new task`.
//
// The tasks run on CPU 0 at the runner's priority: the old one is `Ready`
// (never running) while the runner reads the word, and the new one cannot
// start before the wake's CAS. The slot is taken deterministically:
// `alloc_slot` hands out the lowest free one, so fillers hold every free
// slot below the old task's first.
#[cfg(feature = "ktest")]
mod tid_stamp_ktests {
    use azos_sched::scheduler::{idx_for_tid, ktest_wake_task_by_tid_after_read, ktest_wake_task_by_tid_between};
    use azos_sched::{free_task_slots, try_task_create_affinity, WaitReason, MAX_TASKS};
    use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

    const PRIO: u32 = azos_limits::KTEST_LATE_PRIORITY as u32;
    const TRIES: u32 = 8;
    static GO: AtomicBool = AtomicBool::new(false);
    static BLOCK: AtomicBool = AtomicBool::new(false);
    static WOKEN: AtomicBool = AtomicBool::new(false);
    static AT_ONCE: AtomicBool = AtomicBool::new(false);
    static BACK: AtomicBool = AtomicBool::new(false);
    static FREED: AtomicBool = AtomicBool::new(false);
    static TID: AtomicU32 = AtomicU32::new(0);
    static NEW_TID: AtomicU32 = AtomicU32::new(0);
    /// The slot the new task got, plus one; 0 for none.
    static REUSED: AtomicUsize = AtomicUsize::new(0);
    static HOLD_FREE: AtomicBool = AtomicBool::new(false);
    static HOLD_LIVE: AtomicU32 = AtomicU32::new(0);

    /// The CPU the runner is pinned to (`ktest::late_run`).
    fn runner_cpu() -> i8 {
        azos_sched::smp::current_cpu_id() as i8
    }

    fn old(_: usize) {
        TID.store(azos_sched::current_task_tid(), Ordering::Release);
        while !GO.load(Ordering::Acquire) {
            azos_sched::task_yield();
        }
    }

    fn new(_: usize) {
        NEW_TID.store(azos_sched::current_task_tid(), Ordering::Release);
        while !BLOCK.load(Ordering::Acquire) {
            azos_sched::task_yield();
        }
        azos_sched::task_block(WaitReason::Timer(u64::MAX));
        AT_ONCE.store(!WOKEN.load(Ordering::Acquire), Ordering::Release);
        BACK.store(true, Ordering::Release);
    }

    fn hold(_: usize) {
        while !HOLD_FREE.load(Ordering::Acquire) {
            azos_syscall::sleep::sleep_ms(20);
        }
        HOLD_LIVE.fetch_sub(1, Ordering::Release);
    }

    /// Fillers in every free slot below `slot`, until they are dropped.
    struct Held {
        free_before: usize,
    }

    impl Held {
        fn below(slot: usize) -> Held {
            HOLD_FREE.store(false, Ordering::Release);
            let held = Held { free_before: free_task_slots() };
            for _ in 0..MAX_TASKS {
                if free_task_slots() <= 2 {
                    break;
                }
                HOLD_LIVE.fetch_add(1, Ordering::AcqRel);
                match try_task_create_affinity("tid-hold", hold, 0, PRIO, -1) {
                    Some(s) if s < slot => {}
                    Some(_) => break,
                    None => {
                        HOLD_LIVE.fetch_sub(1, Ordering::AcqRel);
                        break;
                    }
                }
            }
            held
        }
    }

    impl Drop for Held {
        fn drop(&mut self) {
            HOLD_FREE.store(true, Ordering::Release);
            crate::ktest::until_for(500, || HOLD_LIVE.load(Ordering::Acquire) == 0);
            crate::ktest::until_for(500, || free_task_slots() >= self.free_before);
        }
    }

    /// The injection: the old task exits, its slot is freed, a new task takes it.
    fn refill() {
        GO.store(true, Ordering::Release);
        let tid = TID.load(Ordering::Acquire);
        let freed = crate::ktest::until(|| idx_for_tid(tid).is_none());
        FREED.store(freed, Ordering::Release);
        if freed {
            if let Some(s) = try_task_create_affinity("tid-new", new, 0, PRIO, runner_cpu()) {
                REUSED.store(s + 1, Ordering::Release);
            }
        }
    }

    /// Lets the tasks of a try go whichever way it ends.
    struct Stop;

    impl Drop for Stop {
        fn drop(&mut self) {
            GO.store(true, Ordering::Release);
            BLOCK.store(true, Ordering::Release);
        }
    }

    /// One try. `Ok(false)`: the new task did not get the old one's slot, the
    /// window was not reproduced.
    fn attempt(after_read: bool, stamped: &'static str) -> Result<bool, &'static str> {
        for f in [&GO, &BLOCK, &WOKEN, &AT_ONCE, &BACK, &FREED] {
            f.store(false, Ordering::Release);
        }
        TID.store(0, Ordering::Release);
        NEW_TID.store(0, Ordering::Release);
        REUSED.store(0, Ordering::Release);
        let Some(slot) = try_task_create_affinity("tid-old", old, 0, PRIO, runner_cpu()) else {
            return Err("no task slot for the old task");
        };
        let _held = Held::below(slot);
        let _stop = Stop;
        crate::ktest::wait("the old task never started", || TID.load(Ordering::Acquire) != 0)?;
        let tid = TID.load(Ordering::Acquire);
        if idx_for_tid(tid) != Some(slot) {
            return Err("the old task is not in the slot it was created in");
        }
        if after_read {
            ktest_wake_task_by_tid_after_read(tid, &|_| true, refill);
        } else {
            ktest_wake_task_by_tid_between(tid, &|_| true, refill);
        }
        if !FREED.load(Ordering::Acquire) {
            return Err("the old slot was never freed");
        }
        let reused = REUSED.load(Ordering::Acquire);
        if reused == 0 {
            return Err("no task slot for the new task");
        }
        crate::ktest::wait("the new task never started", || NEW_TID.load(Ordering::Acquire) != 0)?;
        let new_tid = NEW_TID.load(Ordering::Acquire);
        BLOCK.store(true, Ordering::Release);
        if !crate::ktest::until_for(200, || BACK.load(Ordering::Acquire)) {
            WOKEN.store(true, Ordering::Release);
            azos_sched::scheduler::wake_task_by_tid(new_tid, &|r| matches!(r, WaitReason::Timer(_)));
        }
        crate::ktest::wait("the new task never woke", || BACK.load(Ordering::Acquire))?;
        crate::ktest::wait("the new task never exited", || idx_for_tid(new_tid).is_none())?;
        if reused != slot + 1 {
            return Ok(false);
        }
        if AT_ONCE.load(Ordering::Acquire) {
            Err(stamped)
        } else {
            Ok(true)
        }
    }

    fn reproduce(after_read: bool, stamped: &'static str) -> Result<(), &'static str> {
        for _ in 0..TRIES {
            if attempt(after_read, stamped)? {
                return Ok(());
            }
        }
        Err("the old slot was never reused")
    }

    azos_ktest::ktest_late! {
        fn tid_wake_leaves_a_reused_slot_alone() {
            reproduce(false, "a wake for an exited TID stamped the slot's new task: its block returned at once")
        }
    }

    azos_ktest::ktest_late! {
        fn tid_wake_after_read_leaves_a_reused_slot_alone() {
            reproduce(true, "a wake that read the word before the slot's reuse stamped the slot's new task: its block returned at once")
        }
    }
}

// A block `do_schedule` could not switch away from returns to its caller with
// the task executing, and a caller that then finds its condition true runs on
// with no wake to stamp it: the word must say `Running`, or the next switch
// parks it for good (a kmutex's new holder, and every waiter behind it). A
// helper queued here with its save held "in progress" makes the pick wait out
// the save gate and give up, the one route that needs no timing. The same for a
// yield, which must keep the task out of the queue. Late. Canary
// `unswitched-block-stays`: `not ok`.
#[cfg(feature = "ktest")]
mod unswitched_ktests {
    use azos_sync::waitqueue::WaitQueue;
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    /// The prober is more urgent than the runner and the daemons, so its CPU
    /// runs nothing else; the helper more urgent still, so the pick takes it.
    const PROBER_PRIO: u32 = 3;
    const HELPER_PRIO: u32 = 2;
    static Q: WaitQueue = WaitQueue::new();
    static GO: AtomicBool = AtomicBool::new(false);
    static HELPER: AtomicU32 = AtomicU32::new(0);
    static HELPER_RAN: AtomicBool = AtomicBool::new(false);
    static DONE: AtomicBool = AtomicBool::new(false);
    /// What the probe found wrong.
    static REASON: azos_sync::SpinLock<Option<&'static str>> = azos_sync::SpinLock::new(None);

    fn helper(_: usize) {
        HELPER.store(azos_sched::current_task_tid(), Ordering::Release);
        while !GO.load(Ordering::Acquire) {
            Q.wait_if(|| !GO.load(Ordering::Acquire));
        }
        HELPER_RAN.store(true, Ordering::Release);
    }

    fn prober(cpu: usize) {
        let slot = azos_sched::task_create_affinity("unswitched-h", helper, 0, HELPER_PRIO, cpu as i8);
        let tid = loop {
            let t = HELPER.load(Ordering::Acquire);
            if t != 0 && azos_sched::scheduler::ktest_parked(t) {
                break t;
            }
            // Sleeping: the helper needs the CPU to reach its wait.
            let until = azos_drv_sys::timebase::now() + azos_drv_sys::timebase::TIMER_FREQ / 500;
            azos_sched::task_block(azos_sched::WaitReason::Timer(until));
        };
        GO.store(true, Ordering::Release);
        let got = azos_sched::scheduler::ktest_unswitched_block(slot, tid);
        *REASON.lock() = got.err();
        while !HELPER_RAN.load(Ordering::Acquire) {
            azos_sched::task_yield();
        }
        DONE.store(true, Ordering::Release);
    }

    azos_ktest::ktest_late! {
        fn unswitched_block_returns_running() {
            // Alone with the daemons a blocked prober is never picked again:
            // every pick takes the helper it holds unsaved, gives it up and
            // returns to the task on the CPU.
            if azos_percpu::nr_cpu_ids() < 2 {
                return Err("needs 2 CPUs (a CPU the daemons are not pinned to)");
            }
            let cpu = azos_percpu::nr_cpu_ids() - 1;
            azos_sched::task_create_affinity("unswitched-p", prober, cpu, PROBER_PRIO, cpu as i8);
            crate::ktest::wait("the probe never finished", || DONE.load(Ordering::Acquire))?;
            match *REASON.lock() {
                Some(reason) => Err(reason),
                None => Ok(()),
            }
        }
    }

    // A task that outlasts the save gate on the queue top must not starve the
    // ones below it: the lower task runs while the top one's save is held, and
    // the top one runs once it is done. Canary `save-gate-no-redraw`: `not ok`.
    const STUCK_PRIO: u32 = 2;
    const LOWER_PRIO: u32 = 4;
    static Q2: WaitQueue = WaitQueue::new();
    static GO2: AtomicBool = AtomicBool::new(false);
    static STUCK: AtomicU32 = AtomicU32::new(0);
    static STUCK_RAN: AtomicBool = AtomicBool::new(false);
    static LOWER_RAN: AtomicBool = AtomicBool::new(false);
    static DONE2: AtomicBool = AtomicBool::new(false);
    static REASON2: azos_sync::SpinLock<Option<&'static str>> = azos_sync::SpinLock::new(None);

    fn stuck_task(_: usize) {
        STUCK.store(azos_sched::current_task_tid(), Ordering::Release);
        while !GO2.load(Ordering::Acquire) {
            Q2.wait_if(|| !GO2.load(Ordering::Acquire));
        }
        STUCK_RAN.store(true, Ordering::Release);
    }

    fn lower_task(_: usize) {
        LOWER_RAN.store(true, Ordering::Release);
    }

    /// Sleep 2 ms at a time, at most `ROUNDS` times, until `done`.
    fn sleep_until(done: impl Fn() -> bool) -> bool {
        const ROUNDS: u32 = 50;
        for _ in 0..ROUNDS {
            if done() {
                return true;
            }
            let until = azos_drv_sys::timebase::now() + azos_drv_sys::timebase::TIMER_FREQ / 500;
            azos_sched::task_block(azos_sched::WaitReason::Timer(until));
        }
        done()
    }

    fn prober2(cpu: usize) {
        let slot = azos_sched::task_create_affinity("save-gate-s", stuck_task, 0, STUCK_PRIO, cpu as i8);
        let found = sleep_until(|| {
            let t = STUCK.load(Ordering::Acquire);
            t != 0 && azos_sched::scheduler::ktest_parked(t)
        });
        let reason = if !found {
            Some("the stuck task never parked")
        } else {
            GO2.store(true, Ordering::Release);
            azos_sched::task_create_affinity("save-gate-l", lower_task, 0, LOWER_PRIO, cpu as i8);
            azos_sched::scheduler::ktest_wake_held(slot, STUCK.load(Ordering::Acquire));
            let lower = sleep_until(|| LOWER_RAN.load(Ordering::Acquire));
            azos_sched::scheduler::ktest_release_save(slot);
            let stuck = sleep_until(|| STUCK_RAN.load(Ordering::Acquire));
            if !lower {
                Some("a task whose save is held on the queue top starved the one below it")
            } else if !stuck {
                Some("the task did not run once its save was done")
            } else {
                None
            }
        };
        *REASON2.lock() = reason;
        DONE2.store(true, Ordering::Release);
    }

    azos_ktest::ktest_late! {
        fn save_gate_stuck_top_lets_lower_run() {
            if azos_percpu::nr_cpu_ids() < 2 {
                return Err("needs 2 CPUs (a CPU the daemons are not pinned to)");
            }
            let cpu = azos_percpu::nr_cpu_ids() - 1;
            azos_sched::task_create_affinity("save-gate-p", prober2, cpu, PROBER_PRIO, cpu as i8);
            crate::ktest::wait("the probe never finished", || DONE2.load(Ordering::Acquire))?;
            match *REASON2.lock() {
                Some(reason) => Err(reason),
                None => Ok(()),
            }
        }
    }
}

// A real CPU stop and start (`smp::cpu_offline`, `cpu_online`) with a grace period
// and with wakes in the windows a race would need, reached through
// `smp::ktest_hook` on the stopping CPU. Late; a kernel without CPU_HOTPLUG has no
// saved-context path, so these skip and the `ktest hotplug` rows run them on a
// kernel with it. Canaries `rcu-stop-holds-gp`,
// `rcu-back-unseen`, `hotplug-wake-list-skip`, `hotplug-stale-wake-stays`: `not ok`,
// each in its test.
#[cfg(feature = "ktest")]
mod hotplug_ktests {
    use azos_sched::smp::ktest_hook::{self, Stage};
    use azos_sched::WaitReason;
    use azos_sync::qsbr::Gp;
    use azos_sync::SpinLock;
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    /// More urgent than the runner and the daemons on CPU 0, so the change runs
    /// from a CPU it may not take away, whichever the runner is on.
    const DRIVER_PRIO: u32 = 3;
    const PARKED_PRIO: u32 = 16;
    /// A wait no sweep or timer ends: only the wake under test does.
    const PARK: WaitReason = WaitReason::Port(0xFFFF_FF0E);

    static GP: SpinLock<Option<Gp>> = SpinLock::new(None);
    static BACK_WAITED_FOR: AtomicBool = AtomicBool::new(false);
    static PARKED: [AtomicU32; 3] = [const { AtomicU32::new(0) }; 3];
    static RAN: [AtomicBool; 3] = [const { AtomicBool::new(false) }; 3];
    static DONE: AtomicBool = AtomicBool::new(false);
    static VERDICT: SpinLock<Result<(), &'static str>> = SpinLock::new(Ok(()));
    static BODY: SpinLock<Option<fn(usize) -> Result<(), &'static str>>> = SpinLock::new(None);

    /// Wait on the running clock, not the KTEST_LATE timeout: a canary's wait ends
    /// here, and a stop in a healthy kernel takes well under this.
    fn settle(mut done: impl FnMut() -> bool) -> bool {
        let end = azos_drv_sys::timebase::now() + azos_drv_sys::timebase::TIMER_FREQ * 3;
        while !done() {
            let now = azos_drv_sys::timebase::now();
            if now >= end {
                return false;
            }
            // Asleep: the driver outranks what it waits for on its own CPU.
            azos_sched::task_block(WaitReason::Timer(now + azos_drv_sys::timebase::TIMER_FREQ / 500));
        }
        true
    }

    fn parked_task(n: usize) {
        PARKED[n].store(azos_sched::current_task_tid(), Ordering::Release);
        azos_sched::task_block(PARK);
        RAN[n].store(true, Ordering::Release);
    }

    /// Start the parked task `n`, and wait until it really sleeps.
    fn park(n: usize) -> Result<u32, &'static str> {
        PARKED[n].store(0, Ordering::Release);
        RAN[n].store(false, Ordering::Release);
        azos_sched::task_create_affinity("hotplug-park", parked_task, n, PARKED_PRIO, -1);
        let ok = settle(|| {
            let t = PARKED[n].load(Ordering::Acquire);
            t != 0 && azos_sched::scheduler::ktest_parked(t)
        });
        if ok { Ok(PARKED[n].load(Ordering::Acquire)) } else { Err("the parked task never slept") }
    }

    /// A band task passing through the CPU, or the last change's thread still on
    /// its way out, refuses the request for that moment: asked again.
    fn offline(cpu: usize) -> Result<(), &'static str> {
        use azos_sched::smp::hart_set::HotplugReason as Why;
        let mut verdict = Err("the CPU never stopped being refused");
        settle(|| match azos_sched::smp::cpu_offline(cpu) {
            Err(w @ (Why::RealTime | Why::Busy)) => {
                verdict = Err(w.name());
                false
            }
            r => {
                verdict = r.map(|_| ()).map_err(|w| w.name());
                true
            }
        });
        verdict
    }

    fn driver(cpu: usize) {
        let body = (*BODY.lock()).take();
        let r = body.map_or(Err("no body"), |b| b(cpu));
        ktest_hook::set(None);
        // Whatever the body found, the CPU comes back for the tests after it.
        let back = match azos_sched::smp::cpu_online(cpu) {
            Err(w) if w != azos_sched::smp::hart_set::HotplugReason::NoChange => Err("the CPU did not come back"),
            _ => Ok(()),
        };
        *VERDICT.lock() = r.and(back);
        DONE.store(true, Ordering::Release);
    }

    fn run(body: fn(usize) -> Result<(), &'static str>) -> Result<(), &'static str> {
        let cpu = azos_percpu::nr_cpu_ids() - 1;
        if !azos_limits::CPU_HOTPLUG {
            return azos_ktest::skip!("needs CPU_HOTPLUG: the `ktest hotplug` rows");
        }
        if cpu == 0 {
            return azos_ktest::skip!("one CPU: none to stop");
        }
        DONE.store(false, Ordering::Release);
        *BODY.lock() = Some(body);
        // Not `cpu`: the lowest CPU online, the one a change never takes.
        let home = (0..cpu).find(|&c| azos_percpu::cpu_online(c)).unwrap_or(0);
        azos_sched::task_create_affinity("hotplug-drv", driver, cpu, DRIVER_PRIO, home as i8);
        crate::ktest::wait("the change never finished", || DONE.load(Ordering::Acquire))?;
        *VERDICT.lock()
    }

    fn snapshot_in_the_window(stage: Stage, _cpu: usize) {
        if stage == Stage::Stopping {
            *GP.lock() = Some(Gp::start(rcu_ms(), 0));
        }
    }

    fn rcu_ms() -> u64 {
        azos_drv_sys::timebase::now() / (azos_drv_sys::timebase::TIMER_FREQ / 1000)
    }

    azos_ktest::ktest_late! {
        fn hotplug_stop_ends_a_grace_period() {
            run(|cpu| {
                *GP.lock() = None;
                ktest_hook::set(Some(snapshot_in_the_window));
                offline(cpu)?;
                let mut gp = GP.lock().take().ok_or("the window never ran")?;
                if !gp.waits_for(cpu) {
                    return Err("the snapshot did not wait for the stopping CPU");
                }
                if !settle(|| gp.poll_within(rcu_ms(), u64::MAX)) {
                    return Err("the grace period still waits for a stopped CPU");
                }
                Ok(())
            })
        }
    }

    fn snapshot_on_the_way_back(stage: Stage, _cpu: usize) {
        if stage == Stage::Back {
            let gp = Gp::start(rcu_ms(), 0);
            BACK_WAITED_FOR.store(gp.waits_for(azos_sched::smp::current_cpu_id()), Ordering::Release);
        }
    }

    azos_ktest::ktest_late! {
        fn hotplug_cpu_coming_back_is_waited_for() {
            run(|cpu| {
                BACK_WAITED_FOR.store(false, Ordering::Release);
                ktest_hook::set(Some(snapshot_on_the_way_back));
                offline(cpu)?;
                azos_sched::smp::cpu_online(cpu).map_err(|w| w.name())?;
                if BACK_WAITED_FOR.load(Ordering::Acquire) {
                    Ok(())
                } else {
                    Err("a CPU running again before its requester was skipped by a grace period")
                }
            })
        }
    }

    fn wake_in_the_window(stage: Stage, cpu: usize) {
        if stage == Stage::Stopping {
            azos_sched::scheduler::ktest_wake_placed_on(PARKED[0].load(Ordering::Acquire), cpu, true);
        }
    }

    azos_ktest::ktest_late! {
        fn hotplug_deferred_wake_in_the_stop_window_runs() {
            run(|cpu| {
                park(0)?;
                ktest_hook::set(Some(wake_in_the_window));
                offline(cpu)?;
                if settle(|| RAN[0].load(Ordering::Acquire)) {
                    return Ok(());
                }
                azos_sched::scheduler::ktest_rescue_stopped(cpu);
                settle(|| RAN[0].load(Ordering::Acquire));
                Err("a deferred wake left on the stopping CPU never ran")
            })
        }
    }

    azos_ktest::ktest_late! {
        fn hotplug_irq_line_moves_off_the_stopped_cpu() {
            run(|cpu| {
                use azos_ipc::irq_bind::{self, Route};
                const LINE: u32 = 0x7EC;
                let tid = azos_sched::current_task_tid();
                let Some(port) = azos_ipc::port::port_create_ref(tid as usize) else { return Err("no port") };
                irq_bind::set_test_line(Some(LINE));
                let verdict = (|| {
                    irq_bind::irq_bind_port_plain(LINE, tid, port, 1, Route::Cpu(cpu as u32))
                        .map_err(|_| "the bind was refused")?;
                    offline(cpu)?;
                    let now = irq_bind::irq_binding_cpu(LINE);
                    if now.is_none_or(|c| c as usize == cpu) {
                        return Err("the line stayed on the stopped CPU");
                    }
                    irq_bind::irq_dispatch(LINE);
                    let ev = azos_ipc::port::port_poll_ref(port).map_err(|_| "the next interrupt was not delivered")?;
                    if Some(ev.cpu as u32) != now {
                        return Err("the delivery named the stopped CPU");
                    }
                    // The CPU is back: the move to it again, as the topology's `irq_return` asks.
                    azos_sched::smp::cpu_online(cpu).map_err(|w| w.name())?;
                    irq_bind::irq_move_cpu(cpu as u32, 0, true, |_, _| true);
                    if irq_bind::irq_binding_cpu(LINE) != Some(cpu as u32) {
                        return Err("the line did not return to its CPU");
                    }
                    Ok(())
                })();
                irq_bind::irq_unbind_all(tid);
                irq_bind::set_test_line(None);
                let _ = azos_ipc::port::port_destroy_ref(port);
                verdict
            })
        }
    }

    azos_ktest::ktest_late! {
        fn hotplug_wake_placed_on_the_stopped_cpu_runs() {
            run(|cpu| {
                let (direct, listed, pinned) = (park(0)?, park(1)?, park(2)?);
                offline(cpu)?;
                let cases: [(usize, &'static str); 3] = [
                    (0, "a wake placed on the stopped CPU never ran"),
                    (1, "a deferred wake pushed on the stopped CPU never ran"),
                    (2, "a task pinned to the stopped CPU never ran its wake"),
                ];
                azos_sched::scheduler::ktest_wake_placed_on(direct, cpu, false);
                azos_sched::scheduler::ktest_wake_placed_on(listed, cpu, true);
                // Through the real placement: `wake_target_cpu` answers the pin.
                azos_sched::scheduler::ktest_set_pin(pinned, cpu as i8);
                azos_sched::scheduler::wake_task_by_tid(pinned, &|r| *r == PARK);
                let mut verdict = Ok(());
                for (n, why) in cases {
                    if !settle(|| RAN[n].load(Ordering::Acquire)) && verdict.is_ok() {
                        verdict = Err(why);
                    }
                }
                if verdict.is_err() {
                    azos_sched::scheduler::ktest_rescue_stopped(cpu);
                    settle(|| RAN.iter().all(|r| r.load(Ordering::Acquire)));
                }
                verdict
            })
        }
    }
}

// Every CPU id this build can run keeps a record of its comparator, or a timed
// sleeper and an RT enforcement instant never move it there. Only a row of more
// than 16 CPUs (`ktest 17 cpus`) reaches the old limit. Late. Canary
// `timer-record-16` in that row: `not ok`.
#[cfg(feature = "ktest")]
mod timer_record_ktests {
    use core::sync::atomic::{AtomicU32, Ordering};

    const NOT_RUN: u32 = 0;
    const RECORDED: u32 = 1;
    const NO_RECORD: u32 = 2;
    static GOT: AtomicU32 = AtomicU32::new(NOT_RUN);

    fn on_last_cpu(_: usize) {
        let armed = azos_drv_sys::timebase::programmed() != azos_drv_sys::timer_arm::NOT_ARMED;
        GOT.store(if armed { RECORDED } else { NO_RECORD }, Ordering::Release);
    }

    azos_ktest::ktest_late! {
        fn timer_record_on_the_last_cpu() {
            let last = azos_percpu::nr_cpu_ids() - 1;
            azos_sched::task_create_affinity("timer-rec", on_last_cpu, 0, 16, last as i8);
            crate::ktest::wait("the task on the last CPU never ran", || GOT.load(Ordering::Acquire) != NOT_RUN)?;
            if GOT.load(Ordering::Acquire) != RECORDED {
                return Err("the last CPU's comparator is not recorded");
            }
            Ok(())
        }
    }
}

// A wake (or a migration, or a preemption) that reads a task's priority under its
// queue's lock while a boost is writing it links the task into the old priority's
// list. The boost that does not find it there leaves it behind every level between
// the two, and no removal can reach it: unbounded inversion against the waiter.
// The wake runs here inside `apply_prio`'s window, after its look at the state,
// with interrupts masked on the task's CPU so nothing dispatches it first. Late.
// Canary `pi-boost-stale-bucket`: `not ok`.
#[cfg(feature = "ktest")]
mod pi_boost_ktests {
    use azos_arch::Interrupts;
    use azos_sync::waitqueue::WaitQueue;
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    const TARGET_PRIO: u32 = 20;
    const BOOST: u32 = 10;
    const DRIVER_PRIO: u32 = 4;
    static Q: WaitQueue = WaitQueue::new();
    static GO: AtomicBool = AtomicBool::new(false);
    static TID: AtomicU32 = AtomicU32::new(0);
    static ANSWER: AtomicU32 = AtomicU32::new(0);
    const PASSED: u32 = 1;
    const STALE: u32 = 2;

    fn target(_: usize) {
        TID.store(azos_sched::current_task_tid(), Ordering::Release);
        while !GO.load(Ordering::Acquire) {
            Q.wait_if(|| !GO.load(Ordering::Acquire));
        }
        // Only a wake and the boost's return left to prove: it runs at all.
        while ANSWER.load(Ordering::Acquire) == 0 {
            azos_sched::task_yield();
        }
    }

    fn driver(_: usize) {
        let tid = loop {
            let t = TID.load(Ordering::Acquire);
            if t != 0 && azos_sched::scheduler::ktest_parked(t) {
                break t;
            }
            // Sleeping: a yield never hands the CPU to a worse priority.
            let until = azos_drv_sys::timebase::now() + azos_drv_sys::timebase::TIMER_FREQ / 500;
            azos_sched::task_block(azos_sched::WaitReason::Timer(until));
        };
        GO.store(true, Ordering::Release);
        let irq = azos_arch::ARCH.disable_all();
        let good = azos_sched::scheduler::ktest_boost_during_wake(tid, BOOST);
        azos_arch::ARCH.restore(irq);
        azos_sched::scheduler::restore_ready_task(tid);
        ANSWER.store(if good { PASSED } else { STALE }, Ordering::Release);
    }

    azos_ktest::ktest_late! {
        fn pi_boost_lands_on_a_racing_wake() {
            let cpu = azos_percpu::nr_cpu_ids() - 1;
            azos_sched::task_create_affinity("pi-target", target, 0, TARGET_PRIO, cpu as i8);
            azos_sched::task_create_affinity("pi-driver", driver, 0, DRIVER_PRIO, cpu as i8);
            crate::ktest::wait("the boost driver never finished", || ANSWER.load(Ordering::Acquire) != 0)?;
            if ANSWER.load(Ordering::Acquire) != PASSED {
                return Err("the boost left the woken task in its old priority's list");
            }
            Ok(())
        }
    }
}

// The fair tree against the ready lists, at the moments they could part: each
// test parks a fair task pinned to the driver's CPU, and the driver, more urgent
// and not a fair candidate, wakes it with interrupts masked and steps through
// one interleaving.
//
// `fair_unlink_keeps_the_claim`: a delayed duplicate waker on another CPU
// meets the claim, not the node. Canary `eevdf-late-unlink-canary`, the claim
// goes first: the waker reaches a linked node, with
// `zz_no_tree_refusal_since_boot` red too.
// `fair_enqueue_reads_one_priority`: a restore between the enqueue's read of the
// priority and its link. Canary `eevdf-place-reread-canary`.
// `fair_take_recovers_a_stale_node`, `fair_take_leaves_a_reservation`: what the
// pick does with a node the lists do not back. Canary
// `eevdf-take-unchecked-canary`.
#[cfg(feature = "ktest")]
mod fair_tree_ktests {
    use azos_arch::Interrupts;
    use azos_sched::scheduler as sched;
    use azos_sync::waitqueue::WaitQueue;
    use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

    const TARGET_PRIO: u32 = 20;
    const DRIVER_PRIO: u32 = 4;
    const BAND_PRIO: u32 = 8;
    static Q: WaitQueue = WaitQueue::new();
    static GO: AtomicBool = AtomicBool::new(false);
    static TID: AtomicU32 = AtomicU32::new(0);
    static ANSWER: AtomicU32 = AtomicU32::new(0);
    static STEP: AtomicUsize = AtomicUsize::new(0);
    const PASSED: u32 = 1;
    const FAILED: u32 = 2;
    const STEPS: [fn(u32) -> Result<(), &'static str>; 4] = [
        sched::ktest_late_waker,
        |tid| sched::ktest_restore_during_enqueue(tid, BAND_PRIO),
        sched::ktest_take_stale,
        sched::ktest_take_reserved,
    ];

    fn target(_: usize) {
        TID.store(azos_sched::current_task_tid(), Ordering::Release);
        while !GO.load(Ordering::Acquire) {
            Q.wait_if(|| !GO.load(Ordering::Acquire));
        }
    }

    fn driver(_: usize) {
        let tid = loop {
            let t = TID.load(Ordering::Acquire);
            if t != 0 && sched::ktest_parked(t) {
                break t;
            }
            let until = azos_drv_sys::timebase::now() + azos_drv_sys::timebase::TIMER_FREQ / 500;
            azos_sched::task_block(azos_sched::WaitReason::Timer(until));
        };
        GO.store(true, Ordering::Release);
        let irq = azos_arch::ARCH.disable_all();
        let r = STEPS[STEP.load(Ordering::Acquire)](tid);
        azos_arch::ARCH.restore(irq);
        if let Err(why) = r {
            azos_drv_sys::kprintln!("# fair tree: {}", why);
        }
        ANSWER.store(if r.is_ok() { PASSED } else { FAILED }, Ordering::Release);
    }

    fn run(step: usize) -> Result<(), &'static str> {
        if azos_percpu::nr_cpu_ids() < 2 {
            return azos_ktest::skip!("these interleavings need a second CPU");
        }
        GO.store(false, Ordering::Release);
        TID.store(0, Ordering::Release);
        ANSWER.store(0, Ordering::Release);
        STEP.store(step, Ordering::Release);
        let cpu = azos_percpu::nr_cpu_ids() - 1;
        azos_sched::task_create_affinity("tree-target", target, 0, TARGET_PRIO, cpu as i8);
        azos_sched::task_create_affinity("tree-driver", driver, 0, DRIVER_PRIO, cpu as i8);
        let finished = crate::ktest::wait("the fair tree driver never finished", || ANSWER.load(Ordering::Acquire) != 0);
        // A step that discards the node leaves the target asleep, pinned to the last CPU, where it
        // would refuse that CPU's hotplug: wake it with GO set, so it returns.
        Q.wake_all();
        let tid = TID.load(Ordering::Acquire);
        let _ = crate::ktest::until_for(1000, || !sched::ktest_parked(tid));
        finished?;
        if ANSWER.load(Ordering::Acquire) != PASSED {
            return Err("the tree and the lists parted (the line above says how)");
        }
        Ok(())
    }

    azos_ktest::ktest_late! {
        fn fair_unlink_keeps_the_claim() {
            run(0)
        }
    }

    azos_ktest::ktest_late! {
        fn fair_enqueue_reads_one_priority() {
            run(1)
        }
    }

    azos_ktest::ktest_late! {
        fn fair_take_recovers_a_stale_node() {
            run(2)
        }
    }

    azos_ktest::ktest_late! {
        fn fair_take_leaves_a_reservation() {
            run(3)
        }
    }

    // Last by name: nothing in the whole boot was refused by a tree.
    azos_ktest::ktest_late! {
        fn zz_no_tree_refusal_since_boot() {
            if sched::ktest_tree_refused() != 0 {
                return Err("a fair tree refused a node during this boot");
            }
            Ok(())
        }
    }
}

// The accessors of "the task running here" (`current_task_slot`,
// `current_proc_tid`, `current_user_pt`, the syscall-filter verdicts, the
// writer `set_current_task_satp`, ...) read the hart id and then a per-hart
// table; a tick between the two moves the task and the second read returns
// another hart's task (found: a kernel page fault copying to a
// user VA). Late: the runner calls each, every one opens the masked window
// (`on_this_hart`) and returns what its own slot holds. Canary cargo feature
// `percpu-accessor-race-canary` (no mask): `not ok`.
#[cfg(feature = "ktest")]
mod percpu_accessor_ktests {
    azos_ktest::ktest_late! {
        fn percpu_accessors_read_masked() {
            azos_sched::scheduler::accessor_audit::ktest_accessor_contracts()
        }
    }
}

// arm-tpidr-all-tasks: every task's aarch64 `TPIDR_EL0` is its own across a
// switch (relibc writes it from EL0), and a new task starts with 0, not the
// value its hart's previous task left (`fp::switch_thread_pointer`). Late:
// (1) two native kernel tasks pinned to one CPU each write their own value and
// take turns, sleeping while the other runs; each must read its own back
// every turn. (2) A task writes a value and ends; a new task on the same CPU
// must read 0. riscv64 (`tp`, in every trap frame) and x86_64 (FS base, which
// ring 3 can only zero: `fs_base_ktests` in `entry/x86_64/boot_hooks.rs`) have no EL0-written register
// to test this way. Canary
// cargo feature `tpidr-foreign-only-canary` (only a Linux task's is kept, the
// old rule): both `not ok`.
// arch-only: TPIDR_EL0 is aarch64's EL0-writable thread pointer (see above).
#[cfg(all(feature = "ktest", target_arch = "aarch64"))]
mod tpidr_ktests {
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    const VALUE: [u64; 2] = [0x7d1d_0000_0000_0a01, 0x7d1d_0000_0000_0b02];
    const ROUNDS: usize = 4;
    /// Whose turn it is: task `i` checks at `2 * round + i`, then adds 1.
    static STEP: AtomicUsize = AtomicUsize::new(0);
    /// Tasks finished.
    static DONE: AtomicUsize = AtomicUsize::new(0);
    /// The first wrong value a task read back (0: none), or what the new
    /// task found.
    static SEEN: AtomicU64 = AtomicU64::new(0);

    /// This CPU's `TPIDR_EL0` becomes `v`; returns what it held.
    fn swap_tpidr_el0(v: u64) -> u64 {
        let old: u64;
        // SAFETY: the kernel never uses TPIDR_EL0; these test tasks own it
        // while they run.
        unsafe { core::arch::asm!("mrs {0}, TPIDR_EL0", "msr TPIDR_EL0, {1}", out(reg) old, in(reg) v) };
        old
    }

    fn take_turns(i: usize) {
        let mine = VALUE[i];
        swap_tpidr_el0(mine);
        for round in 0..ROUNDS {
            // Asleep, the other task runs on this CPU and writes its own.
            if crate::ktest::wait("", || STEP.load(Ordering::Acquire) == 2 * round + i).is_err() {
                break;
            }
            let got = swap_tpidr_el0(mine);
            if got != mine {
                let _ = SEEN.compare_exchange(0, got, Ordering::Relaxed, Ordering::Relaxed);
            }
            STEP.fetch_add(1, Ordering::Release);
        }
        DONE.fetch_add(1, Ordering::Release);
    }

    fn leave_value(_: usize) {
        swap_tpidr_el0(VALUE[0]);
        DONE.fetch_add(1, Ordering::Release);
    }

    fn read_value(_: usize) {
        SEEN.store(swap_tpidr_el0(0), Ordering::Relaxed);
        DONE.fetch_add(1, Ordering::Release);
    }

    fn spawn(name: &str, entry: fn(usize), arg: usize, cpu: i8) -> Result<(), &'static str> {
        azos_sched::try_task_create_init(name, entry, arg, azos_sched::DEFAULT_PRIORITY, cpu,
            azos_sched::filter::TaskInit::default())
            .map(|_| ())
            .ok_or("no slot for a test task")
    }

    azos_ktest::ktest_late! {
        fn native_tasks_keep_tpidr_el0() {
            let cpu = (azos_percpu::nr_cpu_ids() - 1) as i8;
            STEP.store(0, Ordering::Relaxed);
            DONE.store(0, Ordering::Relaxed);
            SEEN.store(0, Ordering::Relaxed);
            spawn("ktest-tp-a", take_turns, 0, cpu)?;
            spawn("ktest-tp-b", take_turns, 1, cpu)?;
            crate::ktest::wait("the two tasks did not finish within KTEST_LATE_TIMEOUT_MS",
                || DONE.load(Ordering::Acquire) == 2)?;
            if STEP.load(Ordering::Relaxed) != 2 * ROUNDS {
                return Err("the two tasks did not take every turn");
            }
            match SEEN.load(Ordering::Relaxed) {
                0 => Ok(()),
                v if VALUE.contains(&v) => Err("a native task read the other task's TPIDR_EL0"),
                _ => Err("a native task read a TPIDR_EL0 neither task wrote"),
            }
        }
    }

    azos_ktest::ktest_late! {
        fn new_task_starts_with_tpidr_el0_zero() {
            let cpu = (azos_percpu::nr_cpu_ids() - 1) as i8;
            DONE.store(0, Ordering::Relaxed);
            SEEN.store(u64::MAX, Ordering::Relaxed);
            spawn("ktest-tp-old", leave_value, 0, cpu)?;
            crate::ktest::wait("the first task did not finish within KTEST_LATE_TIMEOUT_MS",
                || DONE.load(Ordering::Acquire) == 1)?;
            spawn("ktest-tp-new", read_value, 0, cpu)?;
            crate::ktest::wait("the new task did not finish within KTEST_LATE_TIMEOUT_MS",
                || DONE.load(Ordering::Acquire) == 2)?;
            match SEEN.load(Ordering::Relaxed) {
                0 => Ok(()),
                v if v == VALUE[0] => Err("a new task started with the previous task's TPIDR_EL0"),
                _ => Err("a new task started with a TPIDR_EL0 nobody gave it"),
            }
        }
    }
}

// tls-hygiene, el0-state-audit: the user-visible per-CPU state no task owns
// is set on every CPU before ring 3 runs there, never left at its reset value
// (UNKNOWN on silicon). Late: a probe pinned to each CPU in turn asks its
// ISA's reader (`boot_hooks::user_visible_state_wrong`, one per ISA, which
// names each register in `boot_hooks::USER_STATE`). Canary cargo feature
// `el0-state-canary` (each ISA leaves its registers at a stand-in for the
// reset value): `not ok`, and the summary line names every register the
// canary left (the gate row matches it, so each register's check is seen to
// fire). Where QEMU resets a register to the right value only the canary
// shows its check can fail: aarch64 TPIDRRO_EL0, CNTKCTL_EL1, riscv64
// senvcfg. Where it does not, this test is red without the fix: aarch64
// SCTLR_EL1 (SPAN, TSCXT) and MDSCR_EL1 (TDCC) on a boot at EL1, x86_64
// IA32_TSC_AUX on every CPU but 0.
#[cfg(feature = "ktest")]
mod user_state_ktests {
    use core::sync::atomic::{AtomicU32, Ordering};

    /// Bit i: some CPU held `USER_STATE[i]` wrong.
    static BAD: AtomicU32 = AtomicU32::new(0);

    fn check(cpu: usize) {
        crate::boot_hooks::user_visible_state_wrong(cpu, &mut |i, v| {
            if BAD.fetch_or(1 << i, Ordering::Relaxed) & (1 << i) == 0 {
                azos_drv_sys::kprintln!("# cpu {} holds {} = {:#x}", cpu, crate::boot_hooks::USER_STATE[i], v);
            }
        });
    }

    /// The registers of `bad`, in `USER_STATE` order.
    struct Names(u32);

    impl core::fmt::Display for Names {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            for (i, name) in crate::boot_hooks::USER_STATE.iter().enumerate() {
                if self.0 & (1 << i) != 0 {
                    write!(f, " {}", name)?;
                }
            }
            Ok(())
        }
    }

    azos_ktest::ktest_late! {
        fn user_visible_state_is_set_on_every_cpu() {
            BAD.store(0, Ordering::Relaxed);
            for cpu in 0..azos_percpu::nr_cpu_ids() {
                crate::ktest::probe("ktest-user-state", check, cpu, azos_sched::DEFAULT_PRIORITY, cpu as i8)?;
            }
            match BAD.load(Ordering::Relaxed) {
                0 => Ok(()),
                bad => {
                    azos_drv_sys::kprintln!("# user-visible state left unset:{}", Names(bad));
                    Err("a CPU holds user-visible state no task was given")
                }
            }
        }
    }
}

// the dispatch-class model. Early: the precedence walk takes stop > DL >
// RT > fair > idle, a compiled-out class is skipped, preemption across
// classes follows precedence. Late: the running task's SC holds the class its
// priority puts it in (the hooks fired) and this CPU's live walk finds a
// runnable task. Canary `canary=sched-class-invert` (the walk runs
// backwards): `sched_class_precedence` is `not ok`.
#[cfg(feature = "ktest")]
mod sched_class_ktests {
    use azos_sched::sc::{walk, Class, ClassStep, Step, WalkCtx};

    /// The walk over stub classes: each class holds at most one task, and the
    /// running task competes in `prev`'s class.
    struct Ctx {
        queued: [Option<usize>; Class::COUNT],
        prev: Option<Class>,
    }
    impl WalkCtx for Ctx {
        fn prev_class(&self) -> Option<Class> { self.prev }
    }
    struct Stub<const K: u8, const ON: bool>;
    impl<const K: u8, const ON: bool> ClassStep<Ctx> for Stub<K, ON> {
        const CLASS: Class = match Class::from_raw(K) { Some(c) => c, None => Class::Idle };
        const ON: bool = ON;
        fn pick_next(ctx: &mut Ctx) -> Step {
            match ctx.queued[K as usize].take() {
                Some(idx) => Step::Run { idx, force: false },
                None if ctx.prev == Some(Self::CLASS) => Step::Keep,
                None => Step::Pass,
            }
        }
    }
    type All = (Stub<0, true>, (Stub<1, true>, (Stub<2, true>, (Stub<3, true>, (Stub<4, true>, ())))));
    type NoDl = (Stub<0, true>, (Stub<1, false>, (Stub<2, true>, (Stub<3, true>, (Stub<4, true>, ())))));

    azos_ktest::ktest! {
        fn sched_class_precedence() {
            let q = [None, Some(11), Some(22), Some(33), Some(44)];
            if walk::<Ctx, All>(&mut Ctx { queued: q, prev: None }) != (Step::Run { idx: 11, force: false }) {
                return Err("the class walk did not take DL first (stop empty)");
            }
            if walk::<Ctx, NoDl>(&mut Ctx { queued: q, prev: None }) != (Step::Run { idx: 22, force: false }) {
                return Err("with DL compiled out the walk did not take RT");
            }
            let fair_only = [None, None, None, Some(33), Some(44)];
            if walk::<Ctx, All>(&mut Ctx { queued: fair_only, prev: Some(Class::Rt) }) != Step::Keep
                || walk::<Ctx, All>(&mut Ctx { queued: q, prev: Some(Class::Fair) }) != (Step::Run { idx: 11, force: false })
            {
                return Err("preemption across classes does not follow precedence");
            }
            Ok(())
        }
    }

    // a reservation at the band's least urgent level ranks before an
    // RT task at level 0, in the pick, the tick and the exempt-loop test,
    // through the same switch (`dl_above_band`) and rank functions
    // `rt::pick` / `rt::tick` read. The exempt band loops are the stop
    // class and run before any reservation. Canary
    // `canary=sched-dl-in-level`: `not ok`.
    azos_ktest::ktest! {
        fn sched_dl_above_rt() {
            use azos_sched::rt_core::{self, dl_rank, edf_before, exempt_first};
            let worst_band = azos_sched::task::RT_PRIORITY_THRESHOLD.saturating_sub(1);
            let on = azos_sched::classes::dl_above_band();
            let r = dl_rank(on, worst_band);
            // Pick: `bp <= l` against band level 0.
            if r > 0 {
                return Err("a reservation at the band's last level does not rank above RT level 0");
            }
            // The exempt band loops (e-stop, watchdog,
            // actuation) are the stop class, above DL, even at the band's
            // last level and while the band is skipped.
            if !exempt_first(on, worst_band, Some(r))
                || rt_core::stop_pick(None, Some(worst_band)) != rt_core::StopPick::Take
                || rt_core::stop_pick(Some(worst_band), None) != rt_core::StopPick::Keep
                || !rt_core::stop_preempts(false, true)
            {
                return Err("an eligible reservation runs before an exempt (stop-class) loop");
            }
            // Between reservations: deadline alone, whatever their levels.
            if !edf_before(dl_rank(on, worst_band), 10, dl_rank(on, 0), 20) {
                return Err("reservations are not ordered by deadline alone");
            }
            Ok(())
        }
    }

    // `SYS_SCHEDCTL` refuses a self-promotion to RT or DL without a
    // time warrant: the late runner is a kernel task whose table holds no
    // a `time` endpoint capability, so both calls fail and its class and base
    // priority are unchanged. Canary `canary=schedctl-no-warrant`: the RT
    // call succeeds (`not ok`; the runner's base priority is put back).
    azos_ktest::ktest_late! {
        fn schedctl_self_promotion_refused() {
            use azos_abi::syscall_nr::{SCHEDCTL_CLASS_DL, SCHEDCTL_CLASS_RT};
            let Some(me) = azos_sched::classes::current() else {
                return Err("the late runner is not a task");
            };
            let base = azos_sched::scheduler::current_task_base_priority();
            let class = azos_sched::classes::class_of(me);
            let rt = azos_syscall::schedctl::sys_schedctl(0, SCHEDCTL_CLASS_RT, 1, 0, 0, 0);
            // DL only once RT was refused: a canary boot must not leave the
            // runner holding a reservation.
            let dl = if rt < 0 {
                azos_syscall::schedctl::sys_schedctl(0, SCHEDCTL_CLASS_DL, 1, 1_000, 10_000, 0)
            } else {
                -1
            };
            let moved = azos_sched::scheduler::current_task_base_priority() != base
                || azos_sched::classes::class_of(me) != class;
            if rt >= 0 {
                azos_sched::rt::set_base_priority(me, base);
            }
            if rt >= 0 || dl >= 0 {
                return Err("SYS_SCHEDCTL bound RT or DL without a time warrant");
            }
            if moved {
                return Err("a refused SYS_SCHEDCTL changed the caller's class or priority");
            }
            Ok(())
        }
    }

    // QoS timer tolerance: only the fair class has timer slack. Early: the
    // policy `timer_slack_us` over every class, mode, hint and row flag with
    // every tier non-zero (the table the kernel configured may be all zero,
    // which would prove nothing). Late: the same through the real path the
    // timer heap takes at each arm (`timer_sleepers::slack_ticks`): the
    // runner's own SC, put in the RT band with the most generous hint and its
    // row's flag, gets no window; put back in the fair class, it gets the
    // tier's window when the build has one (the policy half of it is judged
    // in every build; `slack_ticks` itself only where QOS_TIMER_TOLERANCE is
    // on). Cargo-feature canary `qos-rt-slack-canary` (a hot path takes no
    // runtime canary): both `not ok`.
    azos_ktest::ktest! {
        fn qos_timer_slack_never_real_time() {
            use azos_sched::sc::{timer_slack_us, Class, SlackMode, QOS_MAX};
            let tiers = [1_000; azos_sched::sc::QOS_LEVELS];
            for class in [Class::Stop, Class::Dl, Class::Rt, Class::Idle] {
                for mode in [SlackMode::Off, SlackMode::Rows, SlackMode::All] {
                    for qos in 0..=QOS_MAX {
                        if timer_slack_us(class, qos, true, mode, &tiers) != 0 {
                            return Err("a stop, deadline, real-time or idle task was given timer slack");
                        }
                    }
                }
            }
            if timer_slack_us(Class::Fair, QOS_MAX, true, SlackMode::All, &tiers) != 1_000 {
                return Err("a fair task did not get its tier's slack");
            }
            Ok(())
        }
    }

    azos_ktest::ktest_late! {
        fn qos_timer_slack_rt_task_gets_zero() {
            use azos_sched::scheduler::timer_sleepers::slack_ticks;
            use azos_sched::sc::{timer_slack_us, SlackMode};
            let Some(me) = azos_sched::classes::current() else {
                return Err("the late runner is not a task");
            };
            let Some(sc) = azos_sched::classes::sc_of(me) else {
                return Err("the late runner has no scheduling context");
            };
            let base = azos_sched::scheduler::current_task_base_priority();
            let (qos, row) = (sc.qos(), sc.timer_slack_row());
            sc.set_qos(azos_sched::sc::QOS_BACKGROUND);
            sc.set_timer_slack_row(true);
            azos_sched::rt::set_base_priority(me, 1);
            let rt_class = azos_sched::classes::class_of(me);
            let rt_slack = slack_ticks(me);
            // The policy over the class the SC really holds, in every mode
            // with every tier non-zero: a kernel without the option (the
            // gate's) still judges the class rule on a live SC.
            let tiers = [1_000; azos_sched::sc::QOS_LEVELS];
            let rt_policy = rt_class.map(|c| timer_slack_us(c, sc.qos(), true, SlackMode::All, &tiers));
            azos_sched::rt::set_base_priority(me, 20);
            let fair_class = azos_sched::classes::class_of(me);
            let fair_slack = slack_ticks(me);
            let fair_policy = fair_class.map(|c| timer_slack_us(c, sc.qos(), true, SlackMode::All, &tiers));
            azos_sched::rt::set_base_priority(me, base);
            sc.set_qos(qos);
            sc.set_timer_slack_row(row);
            if azos_limits::SCHED_CLASS_RT && rt_class != Some(azos_sched::sc::Class::Rt) {
                return Err("priority 1 did not put the runner in the RT class");
            }
            if fair_class != Some(azos_sched::sc::Class::Fair) {
                return Err("priority 20 did not put the runner in the fair class");
            }
            if rt_class == Some(azos_sched::sc::Class::Rt) && (rt_slack != 0 || rt_policy != Some(0)) {
                return Err("a real-time task armed a timer with a slack window");
            }
            if fair_policy != Some(1_000) {
                return Err("a fair task's slack is not its tier's");
            }
            // The control: the same task, fair, background, its row's flag set.
            let want = azos_limits::QOS_TIMER_TOLERANCE && azos_limits::QOS_SLACK_BACKGROUND_US > 0;
            if want != (fair_slack != 0) {
                return Err("a fair background task's window does not follow the configuration");
            }
            Ok(())
        }
    }

    // QoS timer tolerance, the integrated arm path (`arm` -> `coalesce_target`
    // -> the slot's slack -> `fire_of`/`live_on` -> `peek_live` -> the instant
    // `block_current` programs), on a heap of its own and two forged sleepers
    // (`timer_sleepers::ktest_coalescing`), in every build: a kernel with the
    // option off keeps the slack storage under `ktest`. The two halves the
    // other tests cover (the class rule, `slack_ticks`) are not repeated.
    // Cargo-feature canaries `qos-fire-canary` (the slack is forgotten) and
    // `qos-armed-at-canary` (the bare deadline is reported): `not ok`.
    azos_ktest::ktest_late! {
        fn qos_timer_coalescing_path() {
            azos_sched::scheduler::timer_sleepers::ktest_coalescing()
        }
    }

    // Late: the scheduler runs, so the runner is a task created through
    // `try_task_create_init` (its SC written there) and this CPU's idle task
    // is queued.
    azos_ktest::ktest_late! {
        fn sched_class_live() {
            let Some(cur) = azos_sched::classes::current() else {
                return Err("the late runner is not a task");
            };
            let base = azos_sched::scheduler::current_task_base_priority();
            if azos_sched::classes::class_of(cur) != Some(azos_sched::classes::class_for(cur, base)) {
                return Err("the running task's SC is not in its priority's class");
            }
            if !azos_sched::classes::runnable_here() {
                return Err("no task is queued on this CPU (its idle task is)");
            }
            Ok(())
        }
    }

    // N10, Kconfig FUTEX_PI: the PI word protocol in the kernel's own
    // environment (the real slot -> TID map), on a word the test owns. The
    // contended half (graph waiters, a LOCK_PI chain through a kernel Mutex,
    // the robust handover to a sleeper) needs N7, N8 and N9's table.
    azos_ktest::ktest_late! {
        fn futex_pi_word_protocol() {
            use azos_sync::pi_futex::*;
            if !ENABLED {
                return Ok(());
            }
            struct Word(u32, u32);
            impl PiBucket for Word {
                fn pi_slot(&mut self) -> &mut u32 { &mut self.1 }
                fn read_word(&self) -> Result<u32, UserFault> { Ok(self.0) }
                fn cmpxchg_word(&mut self, e: u32, n: u32) -> Result<u32, UserFault> {
                    let seen = self.0;
                    if seen == e { self.0 = n; }
                    Ok(seen)
                }
                fn task_of_tid(&self, tid: u32) -> Option<u32> {
                    azos_sched::scheduler::live_idx_for_tid(tid).map(|i| i as u32)
                }
            }
            let tid = azos_sched::scheduler::current_task_tid();
            let Some(me) = azos_sched::scheduler::idx_for_tid(tid).map(|i| i as u32) else {
                return Err("the late runner has no scheduler slot");
            };
            let Some(ops) = ops() else { return Err("FUTEX_PI is y but nothing is registered") };
            let mut w = Word(0, 0);
            if !matches!(ops.lock_pi_prepare(&mut w, me, false), LockPiStep::Acquired) || w.0 != tid {
                return Err("LOCK_PI on a free word did not write the caller's TID");
            }
            if !matches!(ops.lock_pi_prepare(&mut w, me, true), LockPiStep::Err(e) if e == -DEADLOCK) {
                return Err("a second LOCK_PI by the owner was not Deadlock");
            }
            if ops.unlock_pi(&mut w, me) != Ok(None) || w.0 != 0 {
                return Err("UNLOCK_PI with no waiter did not free the word");
            }
            w.0 = tid | FUTEX_WAITERS;
            if ops.owner_died(&mut w, me) != Ok(None) || w.0 != FUTEX_OWNER_DIED | FUTEX_WAITERS {
                return Err("the robust exit did not leave FUTEX_OWNER_DIED");
            }
            if w.1 != 0 {
                return Err("an uncontended word took a pi_state");
            }
            Ok(())
        }
    }
}

// the wait graph, stage 1. Early, on a private graph driven by a
// recording scheduler (the kernel's graph moves real tasks): the transitive chain A <- B <- C boosts A to
// C and each release gives back what it no longer earns; a cycle is EDEADLK
// with both tasks unchanged; a DL donor's absolute deadline is inherited;
// `attr_changed` of a waiter re-boosts its owner; a chain one link past
// PI_MAX_DEPTH is counted and not boosted at its root. Late: the
// registered class hooks read the running task. Canary
// `canary=pi-depth-1` (one owner per walk): `waitgraph_transitive_chain`,
// `waitgraph_dl_donor_and_attr_changed` (attr_changed never reaches the
// owner) and `waitgraph_depth_cap` (only the last link is boosted) are
// `not ok`; `waitgraph_cycle_edeadlk` stays `ok`.
#[cfg(feature = "ktest")]
mod waitgraph_ktests {
    use azos_sync::spinlock::SpinLock;
    use azos_sync::waitgraph::{
        EdgeKind, Graph, PiAttr, PiWaiters, SchedPi, TaskId, UnblockReason, WaitError, WaitObj,
        PI_MAX_DEPTH,
    };
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    const N: usize = 64;

    struct Rec {
        base: SpinLock<[PiAttr; N]>,
        cur: SpinLock<[PiAttr; N]>,
        on: [AtomicUsize; N],
    }

    impl Rec {
        fn set_base(&self, t: TaskId, a: PiAttr) {
            self.base.lock_irqsave()[t as usize] = a;
            self.cur.lock_irqsave()[t as usize] = a;
        }
        fn cur(&self, t: TaskId) -> PiAttr {
            self.cur.lock_irqsave()[t as usize]
        }
    }

    impl SchedPi for Rec {
        fn base_attr(&self, t: TaskId) -> PiAttr { self.base.lock_irqsave()[t as usize] }
        fn boost(&self, t: TaskId, to: PiAttr) { self.cur.lock_irqsave()[t as usize] = to; }
        fn unboost(&self, t: TaskId, to: PiAttr) { self.cur.lock_irqsave()[t as usize] = to; }
        fn set_blocked_on(&self, t: TaskId, on: Option<WaitObj>) {
            self.on[t as usize].store(on.map_or(0, WaitObj::addr), Ordering::Relaxed);
        }
        fn blocked_on(&self, t: TaskId) -> Option<WaitObj> {
            WaitObj::from_addr(self.on[t as usize].load(Ordering::Relaxed))
        }
        fn on_cpu(&self, _t: TaskId) -> bool { false }
    }

    static S: Rec = Rec {
        base: SpinLock::new([PiAttr::Fair { prio: 20 }; N]),
        cur: SpinLock::new([PiAttr::Fair { prio: 20 }; N]),
        on: [const { AtomicUsize::new(0) }; N],
    };
    static G: Graph<N> = Graph::new();
    static REG: AtomicBool = AtomicBool::new(false);
    static O: [PiWaiters; 48] = [const { PiWaiters::new(EdgeKind::Mutex) }; 48];

    fn g() -> &'static Graph<N> {
        if !REG.swap(true, Ordering::Relaxed) {
            G.register_sched(&S);
        }
        &G
    }

    const fn rt(p: u8) -> PiAttr {
        PiAttr::Rt { prio: p }
    }

    azos_ktest::ktest! {
        fn waitgraph_transitive_chain() {
            let g = g();
            S.set_base(1, PiAttr::Fair { prio: 20 });
            S.set_base(2, rt(20));
            S.set_base(3, rt(5));
            g.set_owner(&O[0], Some(1));
            g.set_owner(&O[1], Some(2));
            g.block_on(2, &O[0]).map_err(|_| "B could not block on A's object")?;
            g.block_on(3, &O[1]).map_err(|_| "C could not block on B's object")?;
            if S.cur(2) != rt(5) {
                return Err("B was not boosted to C");
            }
            if S.cur(1) != rt(5) {
                return Err("A was not boosted to C through B (transitive inversion)");
            }
            if g.release(1, &O[0]) != Some(2) || S.cur(1) != (PiAttr::Fair { prio: 20 }) {
                return Err("A's release did not unboost it or name B");
            }
            g.set_owner(&O[0], Some(2));
            g.unblock(2, &O[0], UnblockReason::Acquired);
            if g.release(2, &O[1]) != Some(3) || S.cur(2) != rt(20) {
                return Err("B's release of O1 left C's boost");
            }
            g.unblock(3, &O[1], UnblockReason::Acquired);
            let _ = g.release(2, &O[0]);
            Ok(())
        }
    }

    azos_ktest::ktest! {
        fn waitgraph_cycle_edeadlk() {
            let g = g();
            S.set_base(6, rt(30));
            S.set_base(7, rt(10));
            g.set_owner(&O[3], Some(6));
            g.set_owner(&O[4], Some(7));
            g.block_on(6, &O[4]).map_err(|_| "D could not block on E's object")?;
            let before = (S.cur(6), S.cur(7), g.stats().deadlocks);
            if g.block_on(7, &O[3]) != Err(WaitError::Deadlock)
                || WaitError::Deadlock.status() != azos_abi::error::Status::Deadlock
            {
                return Err("the cycle D -> E -> D was not refused with Deadlock");
            }
            if S.blocked_on(7).is_some() || O[3].has_waiters() {
                return Err("the refused block stayed enqueued");
            }
            if (S.cur(6), S.cur(7), g.stats().deadlocks) != (before.0, before.1, before.2 + 1) {
                return Err("a refused block moved a priority or was not counted");
            }
            g.unblock(6, &O[4], UnblockReason::Interrupted);
            Ok(())
        }
    }

    azos_ktest::ktest! {
        fn waitgraph_dl_donor_and_attr_changed() {
            let g = g();
            S.set_base(8, rt(30));
            S.set_base(9, PiAttr::Dl { deadline_ns: 1_000 });
            g.set_owner(&O[6], Some(8));
            g.block_on(9, &O[6]).map_err(|_| "the DL donor could not block")?;
            if S.cur(8) != (PiAttr::Dl { deadline_ns: 1_000 }) {
                return Err("the owner did not inherit the DL donor's deadline");
            }
            S.set_base(11, PiAttr::Fair { prio: 20 });
            S.set_base(12, rt(40));
            g.set_owner(&O[7], Some(11));
            g.block_on(12, &O[7]).map_err(|_| "the RT waiter could not block")?;
            S.set_base(12, rt(3));
            g.attr_changed(12);
            if S.cur(11) != rt(3) {
                return Err("attr_changed of a waiter did not re-boost its owner");
            }
            g.unblock(9, &O[6], UnblockReason::Timeout);
            g.unblock(12, &O[7], UnblockReason::Timeout);
            if S.cur(8) != rt(30) || S.cur(11) != (PiAttr::Fair { prio: 20 }) {
                return Err("leaving waiters left their owners boosted");
            }
            Ok(())
        }
    }

    azos_ktest::ktest! {
        fn waitgraph_depth_cap() {
            let g = g();
            // A chain of PI_MAX_DEPTH + 1 owners, built from its root.
            let links = PI_MAX_DEPTH + 1;
            let (first, obj0) = (13u32, 8usize);
            if first as usize + links + 1 > N || obj0 + links > O.len() {
                return Err("the ktest's graph is too small for PI_MAX_DEPTH");
            }
            for k in 0..=links as u32 {
                S.set_base(first + k, PiAttr::Fair { prio: 20 });
            }
            for k in 0..links {
                g.set_owner(&O[obj0 + k], Some(first + k as u32));
            }
            for k in 1..links {
                g.block_on(first + k as u32, &O[obj0 + k - 1]).map_err(|_| "a chain link could not block")?;
            }
            let capped = g.stats().depth_capped;
            S.set_base(first + links as u32, rt(1));
            g.block_on(first + links as u32, &O[obj0 + links - 1]).map_err(|_| "the chain's head could not block")?;
            if g.stats().depth_capped != capped + 1 {
                return Err("a walk past PI_MAX_DEPTH was not counted");
            }
            if S.cur(first) != (PiAttr::Fair { prio: 20 }) || S.cur(first + 1) != rt(1) {
                return Err("the walk did not stop boosting exactly at PI_MAX_DEPTH");
            }
            Ok(())
        }
    }

    // Late: the registered hooks read the running task (a created task).
    azos_ktest::ktest_late! {
        fn waitgraph_live_hooks() {
            let Some(cur) = azos_sched::classes::current() else {
                return Err("the late runner is not a task");
            };
            let pi = &azos_sched::classes::PI;
            let t = cur as TaskId;
            if pi.blocked_on(t).is_some() || !pi.on_cpu(t) {
                return Err("the running task looks blocked or off-CPU to the graph");
            }
            let base = azos_sched::scheduler::current_task_base_priority();
            let want = match azos_sched::classes::class_of(cur) {
                Some(azos_sched::sc::Class::Rt) => PiAttr::Rt { prio: base as u8 },
                Some(azos_sched::sc::Class::Fair) => PiAttr::Fair { prio: base as u8 },
                _ => return Ok(()),
            };
            if pi.base_attr(t) != want {
                return Err("ClassPi::base_attr disagrees with the task's class and base");
            }
            Ok(())
        }
    }

    // D4: a DL waiter's boost gives the owner its donor's deadline in the DL
    // step (`classes::dl_boost`, read by `rt::step_dl` and the tick), and the
    // unboost takes it away. On the running kernel task (no ring-3 floor),
    // for the instant between the two calls. `canary=pi-dl-top-level`: the
    // boost is the band's top level only, not ok.
    azos_ktest::ktest_late! {
        fn waitgraph_dl_boost_competes_by_deadline() {
            let Some(cur) = azos_sched::classes::current() else {
                return Err("the late runner is not a task");
            };
            let pi = &azos_sched::classes::PI;
            let t = cur as TaskId;
            let base = pi.base_attr(t);
            pi.boost(t, PiAttr::Dl { deadline_ns: 7_000_000 });
            let boosted = azos_sched::classes::dl_boost(cur);
            pi.unboost(t, base);
            let after = azos_sched::classes::dl_boost(cur);
            if boosted != Some(7_000) {
                return Err("a DL boost does not give the owner its donor's deadline");
            }
            if after.is_some() {
                return Err("the unboost left the donor's deadline behind");
            }
            Ok(())
        }
    }

    // Chain E cut 6: the quiet key each live task carries is its base
    // attribute's (`ClassPi::base_attr`, out of line, from the SC's class
    // and `base_priority`), for every task the boot created, autorun
    // re-classed and admission reserved. A key a writer missed stays at its
    // initial `Fair` (or a previous occupant's), so a missed store on an RT,
    // idle or DL task is a mismatch. A writer racing this read (a spawn
    // installing its base) is re-read after a yield before it fails.
    azos_ktest::ktest_late! {
        fn waitgraph_quiet_keys_match_base() {
            let pi = &azos_sched::classes::PI;
            let ok = |idx: usize| {
                azos_sched::scheduler::tid_for_idx(idx).is_none()
                    || azos_sched::classes::quiet_key(idx) == pi.base_attr(idx as TaskId).quiet_key()
            };
            let mut live = 0;
            for idx in 0..azos_limits::MAX_TASKS {
                if azos_sched::scheduler::tid_for_idx(idx).is_some() {
                    live += 1;
                }
                let mut tries = 0;
                while !ok(idx) {
                    tries += 1;
                    if tries > 3 {
                        azos_drv_sys::kprintln!(
                            "[KTEST] quiet key of slot {} is {:#x}, its base attribute's is {:#x}",
                            idx, azos_sched::classes::quiet_key(idx),
                            pi.base_attr(idx as TaskId).quiet_key());
                        return Err("a live task's quiet key is not its base attribute's");
                    }
                    azos_sched::task_yield();
                }
            }
            if live < 2 {
                return Err("fewer than two live tasks: nothing was compared");
            }
            Ok(())
        }
    }
}

// the kernel mutex in a task (late: `lock` names its caller by TID).
// Rule F1: `unlocked_for_io` frees the mutex for the device wait, so another
// task could take it there; lockdep notes a Mutex held across
// `might_wait_device`. Canary `canary=kmutex-io-held` (the mutex stays held
// across the wait): `kmutex_unlocked_for_io` is `not ok`. N8b: Canary `canary=kmutex-steal-any` (a release frees the word
// with a waiter queued): `kmutex_steal_rule_holds_for_top_waiter` not ok.
#[cfg(feature = "ktest")]
mod kmutex_ktests {
    use azos_sync::kmutex::Mutex;
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use azos_sched::{current_task_tid, task_create_affinity, task_exit, task_priority, wq_wake_by_tid};

    const CPU0: i8 = 0;
    /// The runner outranks everything it waits for and blocks, never spins.
    const RUNNER_PRIO: u32 = 1;
    /// Above the standing RT tasks (priority 8).
    const RT_WAITER_PRIO: u32 = 4;
    /// A fair owner: at or past RT_PRIORITY_THRESHOLD (12).
    const FAIR_OWNER_PRIO: u32 = azos_sched::task::RT_PRIORITY_THRESHOLD + 4;
    const HOLD_WORK: u32 = 2_000_000;

    static PM: Mutex<u32> = Mutex::new(0);
    static PI_RUNNER: AtomicU32 = AtomicU32::new(0);
    static PI_CONTENDING: AtomicBool = AtomicBool::new(false);
    static PI_ACQUIRED: AtomicBool = AtomicBool::new(false);
    static PI_HELD: AtomicU32 = AtomicU32::new(u32::MAX);
    static PI_AFTER: AtomicU32 = AtomicU32::new(u32::MAX);

    fn pi_owner(_: usize) {
        let g = PM.lock();
        let _ = task_create_affinity("kmx-rt-waiter", pi_waiter, 0, RT_WAITER_PRIO, CPU0);
        // The flag precedes the waiter's `lock`: only its queueing is the contention.
        let _ = crate::ktest::until_for(10_000, || PI_CONTENDING.load(Ordering::SeqCst)
            && PM.wait_node().has_waiters());
        // No yield: only the boost lets this fair task run past the RT
        // waiter's band; sample the best priority seen while holding.
        let me = current_task_tid();
        let mut acc = 0u32;
        for i in 0..HOLD_WORK {
            acc = acc.wrapping_add(i);
            if i % 4_096 == 0 {
                if let Some(now) = task_priority(me) {
                    PI_HELD.fetch_min(now, Ordering::SeqCst);
                }
            }
        }
        core::hint::black_box(acc);
        drop(g);
        PI_AFTER.store(task_priority(me).unwrap_or(u32::MAX), Ordering::SeqCst);
        task_exit();
    }

    fn pi_waiter(_: usize) {
        PI_CONTENDING.store(true, Ordering::SeqCst);
        let g = PM.lock();
        PI_ACQUIRED.store(true, Ordering::SeqCst);
        drop(g);
        wq_wake_by_tid(PI_RUNNER.load(Ordering::SeqCst));
        task_exit();
    }

    fn pi_run(_: usize) {
        PI_RUNNER.store(current_task_tid(), Ordering::SeqCst);
        let _ = task_create_affinity("kmx-fair-owner", pi_owner, 0, FAIR_OWNER_PRIO, CPU0);
        let _ = crate::ktest::until_for(10_000, || PI_ACQUIRED.load(Ordering::SeqCst));
    }

    // An RT waiter boosts a fair owner of a kernel Mutex through the wait
    // graph, and the owner is back at its base priority after the unlock.
    azos_ktest::ktest_late! {
        fn kmutex_pi_rt_waiter_boosts_fair_owner() {
            crate::ktest::probe("kmx-pi", pi_run, 0, RUNNER_PRIO, CPU0)?;
            if !PI_ACQUIRED.load(Ordering::SeqCst) {
                Err("the RT waiter never acquired the Mutex")
            } else if PI_HELD.load(Ordering::SeqCst) > RT_WAITER_PRIO {
                Err("no boost: the fair owner ran below the RT waiter's priority while it held the Mutex")
            } else if PI_AFTER.load(Ordering::SeqCst) != FAIR_OWNER_PRIO {
                Err("not restored: the owner kept a boost after the unlock")
            } else {
                Ok(())
            }
        }
    }

    // The graph's boost keeps the ring-3 floor. A
    // kernel RT waiter (4) on a Mutex held by a task flagged ring-3 lifts it
    // to RT_PRIORITY_THRESHOLD (12), not to 4. Canary
    // `canary=pi-ring3-unclamped`: not ok (the owner reaches 4).
    static RM: Mutex<u32> = Mutex::new(0);
    static R_RUNNER: AtomicU32 = AtomicU32::new(0);
    static R_CONTENDING: AtomicBool = AtomicBool::new(false);
    static R_ACQUIRED: AtomicBool = AtomicBool::new(false);
    static R_HELD: AtomicU32 = AtomicU32::new(u32::MAX);

    fn r_owner(_: usize) {
        azos_sched::scheduler::ktest_flag_ring3(azos_sched::classes::current());
        let g = RM.lock();
        let _ = task_create_affinity("kmx-r3-waiter", r_waiter, 0, RT_WAITER_PRIO, CPU0);
        let _ = crate::ktest::until_for(10_000, || R_CONTENDING.load(Ordering::SeqCst)
            && RM.wait_node().has_waiters());
        let me = current_task_tid();
        let mut acc = 0u32;
        for i in 0..HOLD_WORK {
            acc = acc.wrapping_add(i);
            if i % 4_096 == 0 {
                if let Some(now) = task_priority(me) {
                    R_HELD.fetch_min(now, Ordering::SeqCst);
                }
            }
        }
        core::hint::black_box(acc);
        drop(g);
        azos_sched::scheduler::ktest_flag_ring3(None);
        task_exit();
    }

    fn r_waiter(_: usize) {
        R_CONTENDING.store(true, Ordering::SeqCst);
        let g = RM.lock();
        R_ACQUIRED.store(true, Ordering::SeqCst);
        drop(g);
        wq_wake_by_tid(R_RUNNER.load(Ordering::SeqCst));
        task_exit();
    }

    fn r_run(_: usize) {
        R_RUNNER.store(current_task_tid(), Ordering::SeqCst);
        let _ = task_create_affinity("kmx-r3-owner", r_owner, 0, FAIR_OWNER_PRIO, CPU0);
        let _ = crate::ktest::until_for(10_000, || R_ACQUIRED.load(Ordering::SeqCst));
        azos_sched::scheduler::ktest_flag_ring3(None);
    }

    azos_ktest::ktest_late! {
        fn waitgraph_ring3_owner_floored() {
            crate::ktest::probe("kmx-r3", r_run, 0, RUNNER_PRIO, CPU0)?;
            let held = R_HELD.load(Ordering::SeqCst);
            if !R_ACQUIRED.load(Ordering::SeqCst) {
                Err("the RT waiter never acquired the Mutex")
            } else if held >= FAIR_OWNER_PRIO {
                Err("no boost at all: the test proves nothing")
            } else if held < azos_sched::task::RT_PRIORITY_THRESHOLD {
                Err("a ring-3 owner was boosted past RT_PRIORITY_THRESHOLD by the wait graph")
            } else {
                Ok(())
            }
        }
    }

    static CM: Mutex<u32> = Mutex::new(0);
    static C_RUNNER: AtomicU32 = AtomicU32::new(0);
    static C_QUEUED: AtomicU32 = AtomicU32::new(0);
    static C_DONE: AtomicU32 = AtomicU32::new(0);
    /// Acquisition order: each waiter appends its priority (4 bits each).
    static C_ORDER: AtomicU32 = AtomicU32::new(0);
    static C_TRY_WHILE_QUEUED: AtomicBool = AtomicBool::new(false);
    static C_STOLE: AtomicBool = AtomicBool::new(false);
    /// The owner (RT 6), a more urgent waiter (RT 3), a less urgent one
    /// (RT 7) and a late one created after the release (RT 10), on CPU 0.
    const C_OWNER_PRIO: u32 = 6;
    const C_HI: u32 = 3;
    const C_LO: u32 = 7;
    const C_LATE: u32 = 10;

    fn c_waiter(prio: usize) {
        C_QUEUED.fetch_add(1, Ordering::SeqCst);
        {
            let mut g = CM.lock();
            let n = *g;
            // Exclusion: a second holder would interleave here.
            azos_sched::task_yield();
            *g = n + 1;
            let _ = C_ORDER.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |o| Some(o << 4 | prio as u32));
        }
        C_DONE.fetch_add(1, Ordering::SeqCst);
        wq_wake_by_tid(C_RUNNER.load(Ordering::SeqCst));
        task_exit();
    }

    fn c_owner(_: usize) {
        let g = CM.lock();
        // Both outrank this owner: each runs at creation and blocks on CM.
        let _ = task_create_affinity("kmx-hi", c_waiter, C_HI as usize, C_HI, CPU0);
        let _ = task_create_affinity("kmx-lo", c_waiter, C_LO as usize, C_LO, CPU0);
        let _ = crate::ktest::until_for(10_000, || C_QUEUED.load(Ordering::SeqCst) == 2);
        drop(g);
        // C_HI preempted at the wake and C_LO (less urgent than this owner)
        // still waits. Its wake left the word ownerless with C_LO queued.
        let _ = task_create_affinity("kmx-late", c_waiter, C_LATE as usize, C_LATE, CPU0);
        task_exit();
    }

    fn c_run(_: usize) {
        C_RUNNER.store(current_task_tid(), Ordering::SeqCst);
        let _ = task_create_affinity("kmx-owner", c_owner, 0, C_OWNER_PRIO, CPU0);
        let _ = crate::ktest::until_for(10_000, || C_DONE.load(Ordering::SeqCst) == 3);
    }

    // Contended: an owner and three RT waiters on one CPU. Every waiter
    // acquires once, the count is exact (exclusion across a yield inside
    // the section), and the waiters acquire most urgent first.
    azos_ktest::ktest_late! {
        fn kmutex_contended_most_urgent_first() {
            crate::ktest::probe("kmx-cont", c_run, 0, RUNNER_PRIO, CPU0)?;
            let want = (C_HI << 8) | (C_LO << 4) | C_LATE;
            if C_DONE.load(Ordering::SeqCst) != 3 {
                Err("a waiter never acquired the contended Mutex")
            } else if *CM.lock() != 3 {
                Err("exclusion broken: the count is not one per holder")
            } else if C_ORDER.load(Ordering::SeqCst) != want {
                Err("the waiters did not acquire most urgent first")
            } else {
                Ok(())
            }
        }
    }

    static S_M: Mutex<u32> = Mutex::new(0);
    static S_QUEUED: AtomicBool = AtomicBool::new(false);
    static S_DONE: AtomicBool = AtomicBool::new(false);
    static S_RUNNER: AtomicU32 = AtomicU32::new(0);
    /// A queued waiter less urgent than the releasing owner.
    const S_WAITER_PRIO: u32 = 10;
    const S_OWNER_PRIO: u32 = 5;

    fn s_waiter(_: usize) {
        S_QUEUED.store(true, Ordering::SeqCst);
        drop(S_M.lock());
        S_DONE.store(true, Ordering::SeqCst);
        wq_wake_by_tid(S_RUNNER.load(Ordering::SeqCst));
        task_exit();
    }

    fn s_owner(_: usize) {
        let g = S_M.lock();
        let _ = task_create_affinity("kmx-steal-w", s_waiter, 0, S_WAITER_PRIO, CPU0);
        // The waiter is less urgent: sleep until it is queued in the graph.
        let _ = crate::ktest::until_for(10_000, || S_QUEUED.load(Ordering::SeqCst)
            && S_M.wait_node().has_waiters());
        drop(g);
        // Woken, the waiter cannot preempt this more urgent owner. The rule:
        // the word stays ownerless (try_lock's one CAS fails), and this
        // strictly more urgent task may still take it through lock().
        C_TRY_WHILE_QUEUED.store(S_M.try_lock().is_some(), Ordering::SeqCst);
        let g = S_M.lock();
        C_STOLE.store(true, Ordering::SeqCst);
        drop(g);
        task_exit();
    }

    fn s_run(_: usize) {
        S_RUNNER.store(current_task_tid(), Ordering::SeqCst);
        let _ = task_create_affinity("kmx-steal-o", s_owner, 0, S_OWNER_PRIO, CPU0);
        let _ = crate::ktest::until_for(10_000, || S_DONE.load(Ordering::SeqCst));
    }

    // Steal rule (KMUTEX_STEAL_RULE): after a release with a waiter queued
    // the fast path cannot take the Mutex, a strictly more urgent task can,
    // and the queued waiter still gets it afterwards.
    azos_ktest::ktest_late! {
        fn kmutex_steal_rule_holds_for_top_waiter() {
            if !azos_sync::kmutex::STEAL_RULE {
                return Ok(());
            }
            crate::ktest::probe("kmx-steal", s_run, 0, RUNNER_PRIO, CPU0)?;
            if C_TRY_WHILE_QUEUED.load(Ordering::SeqCst) {
                Err("the one-CAS path took a released Mutex ahead of its queued waiter")
            } else if !C_STOLE.load(Ordering::SeqCst) {
                Err("a more urgent task could not take the Mutex ahead of a less urgent waiter")
            } else if !S_DONE.load(Ordering::SeqCst) {
                Err("the queued waiter never acquired after the steal")
            } else {
                Ok(())
            }
        }
    }

    // a task that waited behind a Mutex owner leaves the wait graph on
    // its exit path, not at its slot's reuse. The owner, contended by an RT
    // waiter (so the graph computed its effective attribute), releases and
    // exits; the runner waits for its graph state to go while the slot is
    // still a Zombie. Canary `canary=exit-keeps-graph`: not ok (the state
    // survives until the slot is reused).
    static X_M: Mutex<u32> = Mutex::new(0);
    static X_CONTENDING: AtomicBool = AtomicBool::new(false);
    static X_DONE: AtomicBool = AtomicBool::new(false);
    static X_RUNNER: AtomicU32 = AtomicU32::new(0);
    static X_SLOT: AtomicU32 = AtomicU32::new(u32::MAX);
    static X_IN_GRAPH: AtomicBool = AtomicBool::new(false);

    fn x_waiter(_: usize) {
        X_CONTENDING.store(true, Ordering::SeqCst);
        drop(X_M.lock());
        X_DONE.store(true, Ordering::SeqCst);
        wq_wake_by_tid(X_RUNNER.load(Ordering::SeqCst));
        task_exit();
    }

    fn x_owner(_: usize) {
        let g = X_M.lock();
        let _ = task_create_affinity("kmx-exit-w", x_waiter, 0, RT_WAITER_PRIO, CPU0);
        let _ = crate::ktest::until_for(10_000, || X_CONTENDING.load(Ordering::SeqCst)
            && X_M.wait_node().has_waiters());
        drop(g);
        let me = azos_sched::classes::current().map_or(u32::MAX, |i| i as u32);
        X_IN_GRAPH.store(azos_sync::waitgraph::effective(me).is_some(), Ordering::SeqCst);
        X_SLOT.store(me, Ordering::SeqCst);
        task_exit();
    }

    fn x_run(_: usize) {
        X_RUNNER.store(current_task_tid(), Ordering::SeqCst);
        let _ = task_create_affinity("kmx-exit-o", x_owner, 0, FAIR_OWNER_PRIO, CPU0);
        let _ = crate::ktest::until_for(10_000, || X_DONE.load(Ordering::SeqCst)
            && X_SLOT.load(Ordering::SeqCst) != u32::MAX);
        // The owner runs its exit path after the waiter: poll until its
        // graph state is gone (bounded; the canary keeps it).
        let slot = X_SLOT.load(Ordering::SeqCst);
        let _ = crate::ktest::until_for(2_000, || azos_sync::waitgraph::effective(slot).is_none());
    }

    azos_ktest::ktest_late! {
        fn waitgraph_exit_clears_state() {
            crate::ktest::probe("kmx-exit", x_run, 0, RUNNER_PRIO, CPU0)?;
            let slot = X_SLOT.load(Ordering::SeqCst);
            if !X_DONE.load(Ordering::SeqCst) || slot == u32::MAX {
                Err("the contended owner or its waiter never finished")
            } else if !X_IN_GRAPH.load(Ordering::SeqCst) {
                Err("the contended owner was never in the wait graph (the test proves nothing)")
            } else if azos_sync::waitgraph::effective(slot).is_some() {
                Err("an exited task kept its wait-graph state")
            } else {
                Ok(())
            }
        }
    }

    // a Mutex owner that exits still holding it,
    // with an RT waiter queued in the wait graph, does not strand the
    // waiter: the graph's OwnerDiedHook frees the word and wakes the bucket,
    // and the waiter takes the Mutex within the bound; its guard reports
    // `owner_died()`, and the lock after its unlock does not. Canary
    // `canary=owner-died-silent`: not ok (the waiter sleeps on; the bound is
    // wall clock, so the run is not held up).
    static OD_M: Mutex<u32> = Mutex::new(0);
    static OD_QUEUED: AtomicBool = AtomicBool::new(false);
    static OD_GOT: AtomicBool = AtomicBool::new(false);
    static OD_RUNNER: AtomicU32 = AtomicU32::new(0);
    // the waiter's guard reported owner-died; the next lock did not.
    static OD_FLAG: AtomicBool = AtomicBool::new(false);
    static OD_CLEARED: AtomicBool = AtomicBool::new(false);

    fn od_waiter(_: usize) {
        let g = OD_M.lock();
        OD_FLAG.store(g.owner_died(), Ordering::SeqCst);
        drop(g);
        OD_CLEARED.store(!OD_M.lock().owner_died(), Ordering::SeqCst);
        OD_GOT.store(true, Ordering::SeqCst);
        wq_wake_by_tid(OD_RUNNER.load(Ordering::SeqCst));
        task_exit();
    }

    fn od_owner(_: usize) {
        let g = OD_M.lock();
        let _ = task_create_affinity("kmx-died-w", od_waiter, 0, RT_WAITER_PRIO, CPU0);
        let _ = crate::ktest::until_for(10_000, || OD_M.wait_node().has_waiters());
        OD_QUEUED.store(OD_M.wait_node().has_waiters(), Ordering::SeqCst);
        // Exit holding the Mutex (the kernel bug this rule survives). Its
        // lockdep entry is dropped first, so the exit is not a lockdep
        // violation charged to this ktest: the property here is the wake.
        azos_sync::lockdep::release(&OD_M as *const Mutex<u32> as usize, azos_sync::lockdep::Kind::Mutex);
        core::mem::forget(g);
        task_exit();
    }

    fn od_run(_: usize) {
        OD_RUNNER.store(current_task_tid(), Ordering::SeqCst);
        let _ = task_create_affinity("kmx-died-o", od_owner, 0, FAIR_OWNER_PRIO, CPU0);
        let _ = crate::ktest::until_for(30_000, || OD_GOT.load(Ordering::SeqCst));
    }

    azos_ktest::ktest_late! {
        fn kmutex_owner_died_wakes_waiter() {
            let before = azos_sync::kmutex::owner_died_count();
            crate::ktest::probe("kmx-died", od_run, 0, RUNNER_PRIO, CPU0)?;
            if !OD_QUEUED.load(Ordering::SeqCst) {
                Err("the waiter never queued in the wait graph (the test proves nothing)")
            } else if !OD_GOT.load(Ordering::SeqCst) {
                Err("EOWNERDEAD: the waiter of a dead Mutex owner was never woken")
            } else if azos_sync::kmutex::owner_died_count() == before {
                Err("the waiter took the Mutex without the owner-died hook")
            } else if !OD_FLAG.load(Ordering::SeqCst) {
                Err("EOWNERDEAD: the next owner's guard did not report owner_died()")
            } else if !OD_CLEARED.load(Ordering::SeqCst) {
                Err("owner_died() survived the next owner's unlock")
            } else {
                Ok(())
            }
        }
    }

    // a task that exits holding a Mutex is no longer counted in
    // `held`'s table once its exit ran, so
    // the panic policy's `mutex-held` check never sees a dead holder.
    // Canary `canary=held-keeps-dead`: not ok.
    static HD_L: Mutex<u32> = Mutex::new(0);
    static HD_TID: AtomicU32 = AtomicU32::new(0);
    static HD_COUNTED: AtomicU32 = AtomicU32::new(0);

    fn hd_holder(_: usize) {
        let me = current_task_tid();
        HD_L.lock().leak();
        HD_COUNTED.store(azos_sync::held::held_by(me), Ordering::SeqCst);
        HD_TID.store(me, Ordering::SeqCst);
        task_exit();
    }

    fn hd_run(_: usize) {
        let _ = task_create_affinity("pil-dead-h", hd_holder, 0, FAIR_OWNER_PRIO, CPU0);
        // The exit path drops the count before the slot turns Zombie, so a
        // reaped holder has run it; the canary stops waiting there too.
        let _ = crate::ktest::until_for(30_000, || {
            let t = HD_TID.load(Ordering::SeqCst);
            t != 0 && (azos_sync::held::held_by(t) == 0 || azos_sched::scheduler::idx_for_tid(t).is_none())
        });
    }

    azos_ktest::ktest_late! {
        fn kmutex_dead_holder_leaves_the_held_table() {
            crate::ktest::probe("pil-dead", hd_run, 0, RUNNER_PRIO, CPU0)?;
            let t = HD_TID.load(Ordering::SeqCst);
            if t == 0 || HD_COUNTED.load(Ordering::SeqCst) == 0 {
                Err("the holder was never counted in the held table (the test proves nothing)")
            } else if azos_sync::held::held_by(t) != 0 {
                if azos_sched::scheduler::idx_for_tid(t).is_some() {
                    return Err("the holder did not finish exiting within the bound (the test proves nothing)");
                }
                Err("a dead Mutex holder is still counted in the held table")
            } else {
                Ok(())
            }
        }
    }

    // Rule F1: a task that exits owning claims
    // (`azos_sync::claim`, the table `claim::held_by` the panic path reads) is
    // no longer counted once its exit ran. Canary `canary=claim-held-keeps-dead`:
    // not ok.
    static CD_A: azos_sync::claim::Claim<u32> = azos_sync::claim::Claim::new(0);
    static CD_B: azos_sync::claim::Claim<u32> = azos_sync::claim::Claim::new(0);
    static CD_TID: AtomicU32 = AtomicU32::new(0);
    static CD_COUNTED: AtomicU32 = AtomicU32::new(0);

    fn cd_owner(_: usize) {
        let me = current_task_tid();
        // Exit owning both (the kernel bug this table survives).
        core::mem::forget(CD_A.acquire());
        core::mem::forget(CD_B.acquire());
        CD_COUNTED.store(azos_sync::claim::held_by(me), Ordering::SeqCst);
        CD_TID.store(me, Ordering::SeqCst);
        task_exit();
    }

    fn cd_run(_: usize) {
        let _ = task_create_affinity("claim-dead-o", cd_owner, 0, FAIR_OWNER_PRIO, CPU0);
        let _ = crate::ktest::until_for(30_000, || {
            let t = CD_TID.load(Ordering::SeqCst);
            t != 0 && (azos_sync::claim::held_by(t) == 0 || azos_sched::scheduler::idx_for_tid(t).is_none())
        });
    }

    azos_ktest::ktest_late! {
        fn claim_dead_owner_leaves_the_held_table() {
            crate::ktest::probe("claim-dead", cd_run, 0, RUNNER_PRIO, CPU0)?;
            let t = CD_TID.load(Ordering::SeqCst);
            if t == 0 || CD_COUNTED.load(Ordering::SeqCst) != 2 {
                Err("the owner was never counted in the claim table (the test proves nothing)")
            } else if azos_sync::claim::held_by(t) != 0 {
                if azos_sched::scheduler::idx_for_tid(t).is_some() {
                    return Err("the owner did not finish exiting within the bound (the test proves nothing)");
                }
                Err("a dead claim owner is still counted in the held table")
            } else {
                Ok(())
            }
        }
    }

    // Rule F1 on the claim: its owner holds no Mutex, so a device wait made
    // while it owns the claim is not "a Mutex held across a device wait"
    // (lockdep's note count does not move) and the held-Mutex count is 0.
    // The held-Mutex check needs no lockdep. Canary `canary=claim-mutex-held`:
    // the owner keeps the exchange mutex of this test's claim, not ok.
    static CM_C: azos_sync::claim::Claim<u32> = azos_sync::claim::Claim::new(0);

    azos_ktest::ktest_late! {
        fn claim_holds_no_mutex_across_a_device_wait() {
            if canary!("claim-mutex-held") {
                azos_sync::claim::canary_mutex_held(&CM_C as *const _ as usize);
            }
            let me = current_task_tid();
            let g = CM_C.acquire();
            let notes = azos_sync::lockdep::stats().device_wait_notes;
            let held = azos_sync::held::held_by(me);
            azos_sync::lockdep::might_wait_device("ktest device wait under a claim");
            let noted = azos_sync::lockdep::stats().device_wait_notes != notes;
            drop(g);
            if held != 0 {
                Err("F1: the claim's owner holds a Mutex")
            } else if noted {
                Err("F1: lockdep noted a Mutex held across a device wait under a claim")
            } else if azos_sync::held::held_by(me) != 0 {
                Err("the claim's release left a Mutex held")
            } else {
                Ok(())
            }
        }
    }

    // The claim excludes across the owner's wait (it sleeps, as on a device)
    // and gives the resource to a contender that slept on it: the contender
    // does not enter while the claim is owned, and enters after the release.
    static CE_C: azos_sync::claim::Claim<u32> = azos_sync::claim::Claim::new(0);
    static CE_TRYING: AtomicBool = AtomicBool::new(false);
    static CE_OWNED: AtomicBool = AtomicBool::new(false);
    static CE_EARLY: AtomicBool = AtomicBool::new(false);
    static CE_GOT: AtomicBool = AtomicBool::new(false);

    fn ce_contender(_: usize) {
        CE_TRYING.store(true, Ordering::SeqCst);
        let mut g = CE_C.acquire();
        CE_EARLY.store(CE_OWNED.load(Ordering::SeqCst), Ordering::SeqCst);
        *g += 1;
        CE_GOT.store(true, Ordering::SeqCst);
        drop(g);
        task_exit();
    }

    fn ce_run(_: usize) {
        if canary!("claim-no-exclude") {
            azos_sync::claim::canary_no_exclude(&CE_C as *const _ as usize);
        }
        if canary!("claim-release-silent") {
            azos_sync::claim::canary_release_silent(&CE_C as *const _ as usize);
        }
        let mut g = CE_C.acquire();
        CE_OWNED.store(true, Ordering::SeqCst);
        *g += 1;
        // The runner outranks the contender (priority 1): the contender runs
        // once this task sleeps for its "device wait" and sleeps on the claim.
        let _ = task_create_affinity("claim-excl-c", ce_contender, 0, FAIR_OWNER_PRIO, CPU0);
        // The "device wait": the claim is owned and this task sleeps until
        // the contender sleeps on it, or a release would wake nobody.
        // `canary=claim-no-exclude`: it never does, it has entered.
        crate::ktest::until(|| CE_C.waiters() != 0 || CE_GOT.load(Ordering::SeqCst));
        CE_OWNED.store(false, Ordering::SeqCst);
        drop(g);
        let _ = crate::ktest::until_for(30_000, || CE_GOT.load(Ordering::SeqCst));
    }

    azos_ktest::ktest_late! {
        fn claim_excludes_across_a_wait_and_wakes_a_contender() {
            let site = azos_sync::waitstat::Site::Claim;
            let lost0 = azos_sync::waitstat::stats(site).1;
            crate::ktest::probe("claim-excl", ce_run, 0, RUNNER_PRIO, CPU0)?;
            if !CE_TRYING.load(Ordering::SeqCst) {
                Err("the contender never ran (the test proves nothing)")
            } else if CE_EARLY.load(Ordering::SeqCst) {
                Err("the contender entered while the claim was owned across the wait")
            } else if !CE_GOT.load(Ordering::SeqCst) {
                Err("the contender was never woken by the claim's release")
            } else if azos_sync::waitstat::stats(site).1 != lost0 {
                Err("the claim's release left its waiter to its time slice (a lost wake)")
            } else if *CE_C.acquire() != 2 {
                Err("an owner's update was lost")
            } else {
                Ok(())
            }
        }
    }

    // Rule F1 on the raw block path: `block_io` (the io_ring's `OP_BLOCK_READ`)
    // takes a bounce buffer of its own, so two readers on two harts never see each other's sectors
    // (they shared one buffer behind a sleeping lock held across the device
    // wait). Two tasks read two different sectors over and over through
    // the call; each must always get its own. Ok at once without a disk. No
    // runtime canary: the race needs the shared buffer put back unlocked
    // (the host guard `no_syscall_handler_keeps_an_unsynchronised_static_mut_buffer`
    // reads the source for it).
    static DB_REF: azos_sync::SpinLock<[[u8; 512]; 2]> = azos_sync::SpinLock::new([[0; 512]; 2]);
    static DB_SECTOR_B: AtomicU32 = AtomicU32::new(0);
    static DB_BAD: AtomicU32 = AtomicU32::new(0);
    static DB_READS: AtomicU32 = AtomicU32::new(0);
    static DB_DONE: AtomicU32 = AtomicU32::new(0);
    const DB_ROUNDS: u32 = 48;

    fn db_reader(which: usize) {
        let sector = if which == 0 { 0 } else { DB_SECTOR_B.load(Ordering::SeqCst) as u64 };
        let mut buf = [0u8; 512];
        for _ in 0..DB_ROUNDS {
            if azos_syscall::block_host::block_io(1, false, sector, buf.as_mut_ptr(), 512).is_err() {
                DB_BAD.fetch_add(1, Ordering::SeqCst);
                break;
            }
            DB_READS.fetch_add(1, Ordering::SeqCst);
            if buf != DB_REF.lock()[which] {
                DB_BAD.fetch_add(1, Ordering::SeqCst);
            }
        }
        DB_DONE.fetch_add(1, Ordering::SeqCst);
        task_exit();
    }

    fn db_run(_: usize) {
        let _ = task_create_affinity("disk-bounce-a", db_reader, 0, FAIR_OWNER_PRIO, 0);
        let _ = task_create_affinity("disk-bounce-b", db_reader, 1, FAIR_OWNER_PRIO, -1);
        let _ = crate::ktest::until(|| DB_DONE.load(Ordering::SeqCst) == 2);
    }

    azos_ktest::ktest_late! {
        fn block_read_has_a_bounce_buffer_per_call() {
            if !azos_fs::fat32_mounted() {
                return Ok(());
            }
            // Two sectors with different bytes, as the device holds them.
            // Partition 0 (badge 1), sectors named relative to it.
            let Some((start, plen)) = azos_drv_block::partition::partition(0) else {
                return Ok(());
            };
            let mut a = [0u8; 512];
            if azos_drv_block::blkdev::read_raw(start, 1, &mut a).is_err() {
                return Err("the partition's first sector could not be read");
            }
            let mut b = [0u8; 512];
            let mut found = 0u32;
            for sec in 1u64..256.min(plen) {
                if azos_drv_block::blkdev::read_raw(start + sec, 1, &mut b).is_err() {
                    return Err("a sector could not be read");
                }
                if b != a {
                    found = sec as u32;
                    break;
                }
            }
            if found == 0 {
                return Ok(());
            }
            *DB_REF.lock() = [a, b];
            DB_SECTOR_B.store(found, Ordering::SeqCst);
            crate::ktest::probe("disk-bounce", db_run, 0, RUNNER_PRIO, CPU0)?;
            if DB_DONE.load(Ordering::SeqCst) != 2 {
                Err("a reader never finished")
            } else if DB_READS.load(Ordering::SeqCst) == 0 {
                Err("no block read succeeded (the test proves nothing)")
            } else if DB_BAD.load(Ordering::SeqCst) != 0 {
                Err("a block read returned another call's sector")
            } else {
                Ok(())
            }
        }
    }

    // a newcomer the steal rule holds back joins
    // the wait graph before it sleeps, so the task that takes the Mutex next
    // inherits from it. The owner and its queued waiter share one priority:
    // the woken waiter does not preempt the releasing owner, which then
    // calls `lock` on the ownerless word as an equally urgent newcomer (not
    // strictly more urgent: held back). The waiter, now holding the Mutex,
    // samples: it is the graph owner and the newcomer is its top waiter,
    // blocked on this Mutex. A tick in that window can run the waiter first:
    // it takes the Mutex with nobody queued, so no owner is linked until the
    // newcomer blocks behind it, as any contender does. Nobody was held back
    // and the round proves nothing, so another one runs.
    static D_M: Mutex<u32> = Mutex::new(0);
    static D_NOT_HELD_BACK: AtomicBool = AtomicBool::new(false);
    /// Rounds a tick may spoil before the test gives up on a held-back newcomer.
    const D_ROUNDS: u32 = 16;
    static D_QUEUED: AtomicBool = AtomicBool::new(false);
    static D_WINDOW: AtomicBool = AtomicBool::new(false);
    static D_SEEN: AtomicU32 = AtomicU32::new(0);
    static D_DONE: AtomicU32 = AtomicU32::new(0);
    static D_RUNNER: AtomicU32 = AtomicU32::new(0);
    static D_NEWCOMER: AtomicU32 = AtomicU32::new(u32::MAX);
    const D_PRIO: u32 = 10;
    /// D_SEEN bits, set by the waiter while it holds the Mutex.
    const D_OWNER_OK: u32 = 1;
    const D_TOP_OK: u32 = 2;
    const D_BLOCKED_OK: u32 = 4;

    fn d_waiter(_: usize) {
        D_QUEUED.store(true, Ordering::SeqCst);
        let g = D_M.lock();
        use azos_sync::waitgraph::{SchedPi, WaitObj};
        let me = azos_sched::classes::current().map_or(u32::MAX, |i| i as u32);
        let nc = D_NEWCOMER.load(Ordering::SeqCst);
        let node = D_M.wait_node();
        D_NOT_HELD_BACK.store(node.owner().is_none() && !node.has_waiters(), Ordering::SeqCst);
        let mut seen = 0;
        if node.owner() == Some(me) {
            seen |= D_OWNER_OK;
        }
        if azos_sync::waitgraph::top_waiter(node).is_some_and(|(t, _)| t == nc) {
            seen |= D_TOP_OK;
        }
        if azos_sched::classes::PI.blocked_on(nc) == Some(WaitObj::of(node)) {
            seen |= D_BLOCKED_OK;
        }
        D_SEEN.store(seen, Ordering::SeqCst);
        drop(g);
        D_DONE.fetch_add(1, Ordering::SeqCst);
        wq_wake_by_tid(D_RUNNER.load(Ordering::SeqCst));
        task_exit();
    }

    fn d_owner(_: usize) {
        let g = D_M.lock();
        D_NEWCOMER.store(azos_sched::classes::current().map_or(u32::MAX, |i| i as u32), Ordering::SeqCst);
        let _ = task_create_affinity("kmx-defer-w", d_waiter, 0, D_PRIO, CPU0);
        let _ = crate::ktest::until(|| D_QUEUED.load(Ordering::SeqCst) && D_M.wait_node().has_waiters());
        drop(g);
        // The ownerless window: released, the waiter still queued.
        D_WINDOW.store(!D_M.is_locked() && D_M.wait_node().has_waiters(), Ordering::SeqCst);
        drop(D_M.lock());
        D_DONE.fetch_add(1, Ordering::SeqCst);
        wq_wake_by_tid(D_RUNNER.load(Ordering::SeqCst));
        task_exit();
    }

    fn d_run(_: usize) {
        D_RUNNER.store(current_task_tid(), Ordering::SeqCst);
        let _ = task_create_affinity("kmx-defer-o", d_owner, 0, D_PRIO, CPU0);
        let _ = crate::ktest::until(|| D_DONE.load(Ordering::SeqCst) == 2);
    }

    azos_ktest::ktest_late! {
        fn kmutex_held_back_newcomer_is_in_the_graph() {
            if !azos_sync::kmutex::STEAL_RULE {
                return Ok(());
            }
            for _ in 0..D_ROUNDS {
                for a in [&D_QUEUED, &D_WINDOW, &D_NOT_HELD_BACK] {
                    a.store(false, Ordering::SeqCst);
                }
                D_SEEN.store(0, Ordering::SeqCst);
                D_DONE.store(0, Ordering::SeqCst);
                crate::ktest::probe("kmx-defer", d_run, 0, RUNNER_PRIO, CPU0)?;
                if D_DONE.load(Ordering::SeqCst) != 2 {
                    return Err("the owner or the waiter never finished");
                }
                if D_NOT_HELD_BACK.load(Ordering::SeqCst) {
                    continue;
                }
                let seen = D_SEEN.load(Ordering::SeqCst);
                return if !D_WINDOW.load(Ordering::SeqCst) {
                    Err("no ownerless window: the newcomer was never held back (the test proves nothing)")
                } else if seen & D_OWNER_OK == 0 {
                    Err("the waiter that took the Mutex is not its graph owner")
                } else if seen & (D_TOP_OK | D_BLOCKED_OK) != D_TOP_OK | D_BLOCKED_OK {
                    Err("the held-back newcomer slept outside the wait graph: it boosts nobody")
                } else {
                    Ok(())
                };
            }
            Err("no newcomer was held back in any round, or it slept outside the wait graph")
        }
    }

    static M: Mutex<u32> = Mutex::new(0);

    azos_ktest::ktest_late! {
        fn kmutex_unlocked_for_io() {
            let mut g = M.lock();
            if M.try_lock().is_some() {
                return Err("try_lock took a held Mutex");
            }
            *g += 1;
            let free = g.unlocked_for_io("ktest blk wait", || M.try_lock().map(|mut h| *h += 1).is_some());
            if !free {
                return Err("F1: the Mutex stayed held across the device wait");
            }
            if !M.is_locked() || *g != 2 {
                return Err("the Mutex was not re-acquired after the wait");
            }
            drop(g);
            if M.is_locked() {
                return Err("the Mutex is still held after the guard dropped");
            }
            Ok(())
        }
    }

    // N8c, rule F1 on the disk path: `BLK_LOCK` is a kmutex and a FAT32
    // write's device waits (`virtio-blk wait`, `might_wait_device`) run with
    // no Mutex held: lockdep's held-across-device-wait note count does not
    // move. Ok at once without lockdep or with no FAT32 volume mounted. No canary reaches this path yet: the driver drops
    // the lock before the wait itself (not through `unlocked_for_io`), and
    // `blk-lock-wait-canary` takes it after `might_wait_device` has run.
    azos_ktest::ktest_late! {
        fn fat_write_device_wait_holds_no_mutex() {
            if !azos_sync::lockdep::ON || !azos_fs::fat32_mounted() {
                return Ok(());
            }
            use azos_fs::{FileSystem as _, FAT32_FS};
            let data = [0x5au8; 1536];
            let Some(key) = FAT32_FS.key_for(b"KTN8C.TMP") else {
                return Err("the scratch name is not a FAT32 name");
            };
            let before = azos_sync::lockdep::stats().device_wait_notes;
            if FAT32_FS.write_all(&key, &data).is_err() || FAT32_FS.fsync(&key).is_err() {
                return Err("the FAT32 write failed");
            }
            if azos_sync::lockdep::stats().device_wait_notes != before {
                return Err("F1: a Mutex was held across a FAT32 write's device wait");
            }
            Ok(())
        }
    }

    azos_ktest::ktest_late! {
        fn kmutex_held_across_device_wait_is_noted() {
            if !azos_sync::lockdep::ON {
                return Ok(());
            }
            static H: Mutex<()> = Mutex::new(());
            let before = azos_sync::lockdep::stats().device_wait_notes;
            {
                let _g = H.lock();
                azos_sync::lockdep::might_wait_device("ktest device wait under a Mutex");
            }
            if azos_sync::lockdep::stats().device_wait_notes <= before {
                return Err("lockdep did not note a Mutex held across a device wait");
            }
            Ok(())
        }
    }
}

// The classes `azos_ipc::cap_store` charges are bytes, numbered as the ledger's.
const _: () = {
    use azos_ipc::cap_store::{KMEM_BOUNCE, KMEM_CAP_TABLE, KMEM_EP_QUEUE, KMEM_IO_RING, KMEM_MEMOBJ_META, KMEM_PORT};
    use azos_sched::domain::KmemClass;
    assert!(KMEM_CAP_TABLE == KmemClass::CapTable as u8);
    assert!(KMEM_EP_QUEUE == KmemClass::EpQueue as u8);
    assert!(KMEM_MEMOBJ_META == KmemClass::MemObjMeta as u8);
    assert!(KMEM_IO_RING == KmemClass::IoRing as u8);
    assert!(KMEM_PORT == KmemClass::Port as u8);
    assert!(KMEM_BOUNCE == KmemClass::Bounce as u8);
};

/// `azos_ipc::cap_store::set_kmem_hooks`: charge a Domain's ledger. A class
/// the ledger does not know is refused (the const assertions above keep the
/// numbering equal, so this is unreachable).
fn kmem_charge(key: u32, class: u8, bytes: u64) -> bool {
    azos_mm::budget::KmemClass::from_index(class)
        .is_some_and(|c| azos_sched::domain::kmem_charge(key, c, bytes))
}

/// `azos_ipc::cap_store::set_kmem_atomic_hook`: [`kmem_charge`] for a context
/// that may hold a spinlock or be a real-time submit; its refusal is recorded
/// in the lock-free ring only.
fn kmem_charge_atomic(key: u32, class: u8, bytes: u64) -> bool {
    azos_mm::budget::KmemClass::from_index(class)
        .is_some_and(|c| azos_sched::domain::kmem_charge_atomic(key, c, bytes))
}

/// `azos_ipc::cap_store::set_kmem_hooks`: give a Domain's ledger back.
fn kmem_discharge(key: u32, class: u8, bytes: u64) {
    if let Some(c) = azos_mm::budget::KmemClass::from_index(class) {
        azos_sched::domain::kmem_discharge(key, c, bytes);
    }
}

/// The monotonic nanoseconds a capability's deadline is compared with
/// (`azos_ipc::cap::set_clock`).
fn cap_clock_ns() -> u64 {
    azos_abi::time::ticks_to_ns(azos_drv_sys::timebase::now(), azos_drv_sys::timebase::TIMER_FREQ)
}

// A signal post resolves the target's slot, checks the slot is still its,
// then writes the pending bit. If the target exits and its slot goes to a
// new task in between, the bit must not land on that task: a stray signal
// would run its default action there. The hook lets the target exit inside
// the window; the exit must wait for the post, so the slot cannot be reused
// until the post is done. Canary `sig-stale-slot-canary` (the exit does not
// wait): `not ok`.
#[cfg(all(feature = "ktest", feature = "personality-linux"))]
mod sig_stale_slot_ktests {
    use azos_sched::scheduler::idx_for_tid;
    use azos_sched::scheduler::signal as sig;
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    const PRIO: u32 = 16;
    const TRIES: u32 = 8;
    const SIGUSR2: u32 = 12;
    static GO: AtomicBool = AtomicBool::new(false);
    static DONE: AtomicBool = AtomicBool::new(false);
    static OLD: AtomicU32 = AtomicU32::new(0);
    static NEW: AtomicU32 = AtomicU32::new(0);

    fn old(_: usize) {
        OLD.store(azos_sched::current_task_tid(), Ordering::Release);
        while !GO.load(Ordering::Acquire) {
            azos_sched::task_yield();
        }
    }

    fn new(_: usize) {
        NEW.store(azos_sched::current_task_tid(), Ordering::Release);
        while !DONE.load(Ordering::Acquire) {
            azos_sched::task_yield();
        }
    }

    fn start_new() -> Result<u32, &'static str> {
        azos_sched::task_create("sig-new", new, 0, PRIO);
        crate::ktest::wait("the new task never started", || NEW.load(Ordering::Acquire) != 0)?;
        let t = NEW.load(Ordering::Acquire);
        if !sig::attach(t, 0, 0) {
            return Err("attach refused the new task");
        }
        Ok(t)
    }

    azos_ktest::ktest_late! {
        fn signal_post_leaves_a_reused_slot_alone() {
            for _ in 0..TRIES {
                for f in [&GO, &DONE] {
                    f.store(false, Ordering::Release);
                }
                OLD.store(0, Ordering::Release);
                NEW.store(0, Ordering::Release);
                azos_sched::task_create("sig-old", old, 0, PRIO);
                crate::ktest::wait("the old task never started", || OLD.load(Ordering::Acquire) != 0)?;
                let tid = OLD.load(Ordering::Acquire);
                let Some(slot) = idx_for_tid(tid) else { return Err("the old task has no slot") };
                if !sig::attach(tid, 0, 0) {
                    return Err("attach refused the old task");
                }
                let mut new_tid = Ok(0);
                let _ = sig::ktest_post_thread_between(tid, SIGUSR2, 0, || {
                    GO.store(true, Ordering::Release);
                    // The exit waits for this post: the slot stays the old
                    // task's until the hook returns. Only without the wait is
                    // it freed here, and then the next task takes it.
                    if crate::ktest::until_for(50, || idx_for_tid(tid).is_none()) {
                        new_tid = start_new();
                    }
                });
                crate::ktest::wait("the old slot was never freed", || idx_for_tid(tid).is_none())?;
                let new_tid = match new_tid? {
                    0 => start_new()?,
                    t => t,
                };
                let stray = sig::ktest_pending_on(new_tid, SIGUSR2);
                let same = idx_for_tid(new_tid) == Some(slot);
                sig::detach(new_tid);
                DONE.store(true, Ordering::Release);
                crate::ktest::wait("the new task never exited", || idx_for_tid(new_tid).is_none())?;
                if !same {
                    continue;
                }
                return if stray {
                    Err("a signal posted to an exited thread landed on the slot's new task")
                } else {
                    Ok(())
                };
            }
            Err("the old slot was never reused")
        }
    }
}

// A priority boost resolves the target's slot, then takes its donation lock
// and raises it. If the target exits and its slot goes to a new task in
// between, the new task must keep its own priority: the donor's return can
// never find it, so a boost that landed would stay for that task's life. The
// hook frees and refills the slot inside the window. Canary
// `donation-stale-slot-canary` (the lock does not check the slot's TID):
// `not ok`.
#[cfg(feature = "ktest")]
mod donation_stale_slot_ktests {
    use azos_sched::scheduler::idx_for_tid;
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    const PRIO: u32 = 20;
    const BOOST: u32 = 14;
    const TRIES: u32 = 8;
    static GO: AtomicBool = AtomicBool::new(false);
    static DONE: AtomicBool = AtomicBool::new(false);
    static OLD: AtomicU32 = AtomicU32::new(0);
    static NEW: AtomicU32 = AtomicU32::new(0);

    fn old(_: usize) {
        OLD.store(azos_sched::current_task_tid(), Ordering::Release);
        while !GO.load(Ordering::Acquire) {
            azos_sched::task_yield();
        }
    }

    fn new(_: usize) {
        NEW.store(azos_sched::current_task_tid(), Ordering::Release);
        while !DONE.load(Ordering::Acquire) {
            azos_sched::task_yield();
        }
    }

    azos_ktest::ktest_late! {
        fn donation_boost_leaves_a_reused_slot_alone() {
            for _ in 0..TRIES {
                for f in [&GO, &DONE] {
                    f.store(false, Ordering::Release);
                }
                OLD.store(0, Ordering::Release);
                NEW.store(0, Ordering::Release);
                azos_sched::task_create("don-old", old, 0, PRIO);
                crate::ktest::wait("the old task never started", || OLD.load(Ordering::Acquire) != 0)?;
                let tid = OLD.load(Ordering::Acquire);
                let Some(slot) = idx_for_tid(tid) else { return Err("the old task has no slot") };
                let mut fail = None;
                azos_sched::scheduler::ktest_boost_between(tid, BOOST, || {
                    GO.store(true, Ordering::Release);
                    if let Err(e) = crate::ktest::wait("the old slot was never freed", || idx_for_tid(tid).is_none()) {
                        fail = Some(e);
                        return;
                    }
                    azos_sched::task_create("don-new", new, 0, PRIO);
                    if let Err(e) = crate::ktest::wait("the new task never started", || NEW.load(Ordering::Acquire) != 0) {
                        fail = Some(e);
                    }
                });
                if let Some(e) = fail {
                    return Err(e);
                }
                let new_tid = NEW.load(Ordering::Acquire);
                let prio = azos_sched::scheduler::task_priority(new_tid);
                let same = idx_for_tid(new_tid) == Some(slot);
                DONE.store(true, Ordering::Release);
                crate::ktest::wait("the new task never exited", || idx_for_tid(new_tid).is_none())?;
                if !same {
                    continue;
                }
                return if prio != Some(PRIO) {
                    Err("a boost for an exited TID raised the slot's new task")
                } else {
                    Ok(())
                };
            }
            Err("the old slot was never reused")
        }
    }
}
