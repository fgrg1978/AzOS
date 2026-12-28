// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#[inline(always)]
pub(in crate::boot) fn install_ipc_runtime() {
    // Runtime canary: a dead server's in-service calls are never completed with PeerDied.
    if canary!("ipc-no-peer-died") {
        azos_ipc::ep_queue::canary_no_peer_died();
    }
    if canary!("port-calls-none") {
        azos_ipc::ep_queue::canary_port_calls_none();
    }
    // Runtime canary: the IPC fast path is off. Every call takes the ordinary path.
    if canary!("ipc-force-slow") {
        azos_syscall::fastpath::force_slow();
    }
    // Runtime canary: a descriptor-form call is always queued, never handed to a parked server.
    if canary!("ipc-typed-fast-skip-canary") {
        azos_syscall::fastpath::desc_slow();
    }
    // Runtime canary: no resume point is left, or one is kept by a resume that did not use it.
    if !canary!("ipc-resume-off") {
        azos_syscall::fastpath::set_resume_stub(crate::entry::this::ipc_resume_stub());
    }
    if canary!("ipc-resume-stale") {
        azos_sched::scheduler::canary_ipc_resume_stale();
    }
    // Runtime canary: the class walk of the precedence tests runs backwards, the live pick of one CPU among them.
    if canary!("sched-class-invert") {
        azos_sched::scheduler::classes::canary_invert_precedence();
    }
    if canary!("ipc-handover-abort-no-wake") {
        azos_ipc::endpoint::canary_handover_abort_no_wake();
    }
    // Runtime canary: a futex requeue wakes every waiter and moves none.
    if canary!("futex-requeue-wake-all") {
        azos_sched::futex::canary_requeue_wake_all();
    }
    // Runtime canary: a reservation is ranked inside its level.
    if canary!("sched-dl-in-level") {
        azos_sched::classes::canary_dl_in_level();
    }
    // Runtime canary: `SYS_SCHEDCTL` binds RT and DL without a time warrant.
    if canary!("schedctl-no-warrant") {
        azos_syscall::schedctl::canary_no_warrant();
    }
    // Runtime canary: an ASID rollover does not flush the TLB.
    if canary!("asid-rollover-noflush") {
        azos_sched::asid::CANARY_NO_ROLLOVER_FLUSH.store(true, core::sync::atomic::Ordering::Relaxed);
    }
    // Runtime canary: switch-ins do not record their hart in the per-address-space hart mask.
    if canary!("tlb-space-mask-drop") {
        azos_arch_api::tlb_gen::CANARY_SPACE_MASK_DROP.store(true, core::sync::atomic::Ordering::Relaxed);
    }
    // Runtime canary: a re-tag takes a fresh ASID per thread instead of the space's.
    if canary!("asid-per-thread") {
        azos_sched::asid::CANARY_ASID_PER_THREAD.store(true, core::sync::atomic::Ordering::Relaxed);
    }
    // Runtime canary: a first entry to user mode loads the root word it was handed, whatever ASID the space has by then.
    if canary!("entry-root-as-handed") {
        azos_sched::asid::CANARY_ROOT_AS_HANDED.store(true, core::sync::atomic::Ordering::Relaxed);
    }
    // Runtime canary: the end of an address space leaves its records.
    if canary!("as-stale-root") {
        azos_mm::aspace::CANARY_STALE_ROOT.store(true, core::sync::atomic::Ordering::Relaxed);
    }
    // A locked row's region is zeroed at admission, not at the exec's commit.
    if canary!("arena-zero-early") {
        azos_sched::process::CANARY_ARENA_ZERO_EARLY.store(true, core::sync::atomic::Ordering::Relaxed);
    }
    for (armed, how) in [
        (canary!("image-zeros-eager"), azos_sched::process::ZERO_RUN_EAGER),
        (canary!("image-zeros-lazy"), azos_sched::process::ZERO_RUN_LAZY),
        (canary!("image-zeros-uncharged"), azos_sched::process::ZERO_RUN_UNCHARGED),
    ] {
        if armed {
            azos_sched::process::ZERO_RUN_CANARY.store(how, core::sync::atomic::Ordering::Relaxed);
        }
    }
    if canary!("stack-whole") {
        azos_sched::process::CANARY_STACK_WHOLE.store(true, core::sync::atomic::Ordering::Relaxed);
    }
    // Every send capability to an
    // endpoint is counted where a table slot changes, and an endpoint left
    // with none tells the port its server bound it to. Before the first
    // user task (the topology seed grants the first ones).
    if azos_limits::IPC_PORT_NOTICES {
        azos_caps::cap::senders::set_hooks(azos_ipc::endpoint::sender_delta, azos_ipc::endpoint::flush_notices);
    }
    // A member of a server group stays one while its Domain holds a serve
    // capability to the endpoint: a table slot that clears tells the endpoint.
    if azos_limits::IPC_GROUP_MAX > 1 {
        azos_caps::cap::serving::set_hooks(azos_ipc::endpoint::serve_gone, azos_ipc::endpoint::flush_serve);
    }
    // Runtime canaries: a task's exit forgets its send capabilities; a gone
    // port source stays bound and silent.
    if canary!("cap-gen-retire") {
        azos_caps::cap::canary_gen_retire(true);
    }
    if canary!("cap-full-silent") {
        azos_caps::cap::canary_full_silent(true);
    }
    if canary!("console-answer-lost") {
        azos_syscall::ushell::canary_answer_lost();
    }
    if canary!("sensor-describe-short") {
        azos_syscall::sensor_host::canary_describe_short();
    }
    if canary!("host-right-unread") {
        azos_syscall::khost::canary_right_unread();
    }
    if canary!("write-notice-skip") {
        azos_syscall::caps::canary_write_notice_skip();
    }
    if canary!("exec-grant-skip") {
        azos_syscall::exec_grant::SKIP_CHECK.store(true, core::sync::atomic::Ordering::Relaxed);
    }
    if canary!("ipc-no-senders-wipe") {
        azos_caps::cap::senders::canary_no_wipe();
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
        azos_syscall::ipc_deadline::canary_chain_off();
    }
    // Runtime canaries: a hosted call or ring entry under an expired deadline is refused
    // before the gate; the register reply answers a deadline call.
    if canary!("ipc-hosted-chain-canary") {
        azos_syscall::ipc_deadline::canary_hosted_refuse();
    }
    if canary!("ipc-reg-reply-canary") {
        azos_syscall::ipc_v2::canary_reg_reply();
    }
    // Runtime canary: a refusal's receipt is the record's id.
    if canary!("receipt-global-id") {
        azos_sched::domain::canary_receipt_global_id();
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
    // Runtime canary: any reservation on a hart refuses its IPC direct switches.
    if canary!("ipc-direct-resv") {
        azos_sched::rt::canary_direct_resv();
    }
    // Runtime canary: any reservation on a hart keeps it out of fair balancing and energy-aware placement.
    if canary!("resv-out-of-balance") {
        azos_sched::rt::canary_resv_out_of_balance();
    }
    // Runtime canary: a real-time booking that ends is free at once, however far its task ran ahead of its rate.
    if canary!("rt-ended-owes-nothing") {
        azos_sched::rt::canary_ended_owes_nothing();
    }
    // Runtime canary: a declared caller lends its band level to no ring-3 server.
    if canary!("rt-lend-off") {
        azos_sched::rt::canary_lend_off();
    }
    // Runtime canary: what a ring-3 server runs at a lent level is charged to nobody.
    if canary!("rt-lend-unpaid") {
        azos_sched::rt::canary_lend_unpaid();
    }
    // Runtime canary: a declared caller that wakes waits behind the ring-3 server it pays for.
    if canary!("rt-lend-caller-queues") {
        azos_sched::rt::canary_lend_caller_queues();
    }
    // Runtime canary: a fair wake never takes the CPU from the running fair task.
    if canary!("fair-wake-preempt") {
        azos_sched::scheduler::fairq::canary_fair_wake_preempt();
    }
    // Runtime canary: a task that stops being ready or running stays in its Domain's runnable count.
    if canary!("runnable-lost-leave") {
        azos_sched::scheduler::canary_runnable_lost_leave();
    }
    // Runtime canary: a task leaving a ready queue stays in its Domain's ready count.
    if canary!("psi-lost-unready") {
        azos_sched::scheduler::canary_psi_lost_unready();
    }
    // Runtime canary: no dispatch arms the timer for the end of a fair slice.
    if canary!("slice-timer-off") {
        azos_sched::scheduler::fairq::canary_slice_timer_off();
    }
    // Runtime canary: a fair wake goes where the fewest tasks live, asleep or not.
    if canary!("wake-place-by-residents") {
        azos_sched::scheduler::fairq::canary_wake_place_by_residents();
    }
    // Runtime canary: a latency hint also gives the task four times the weight.
    if canary!("qos-hint-weighs") {
        azos_sched::scheduler::fairq::canary_qos_hint_weighs();
    }
    // Runtime canary: a declared CPU share is ignored, every task competes for itself.
    if canary!("domain-share-flat") {
        azos_sched::scheduler::fairq::canary_domain_share_flat();
    }
    // Runtime canary: a Domain past its CPU ceiling runs on.
    if canary!("domain-cap-off") {
        azos_sched::scheduler::fairq::canary_domain_cap_off();
    }
    // Runtime canary: a reservation at a fair level is billed to its Domain's ceiling.
    if canary!("domain-cap-bills-reservation") {
        azos_sched::scheduler::fairq::canary_domain_cap_bills_reservation();
    }
    // Runtime canary: a task somebody comes to wait for stays held back with its Domain.
    if canary!("domain-cap-holds-owner") {
        azos_sched::scheduler::fairq::canary_domain_cap_holds_owner();
    }
    // Runtime canary: a waker never uses the word an idle CPU watches.
    if canary!("idle-word-ignored") {
        azos_sched::scheduler::canary_idle_word_ignored();
    }
    // Runtime canary: every enqueue on another CPU rings its doorbell.
    if canary!("doorbell-every-wake") {
        azos_sched::scheduler::fairq::canary_doorbell_every_wake();
    }
    // Runtime canary: the energy-aware placement ignores the model and keeps the CPU the task last ran on.
    #[cfg(feature = "energy")]
    if canary!("eas-place-ignores-model") {
        azos_sched::energy::canary_eas_place_ignores_model();
    }
    // The kernel's call by name is made under containment whatever it does.
    if canary!("kcall-contain-skip") {
        azos_syscall::ipc_v2::canary_contain_skip();
    }
    // A call that times out in the queue strands what it moved.
    if canary!("call-timeout-strands-caps") {
        azos_syscall::ipc_v2::canary_timeout_strands();
    }
    // Runtime canary: the v1 accept takes a v2 call.
    if canary!("ipc-v1-takes-v2") {
        azos_ipc::ep_queue::canary_v1_takes_v2();
    }
}

#[inline(always)]
pub(in crate::boot) fn install_sched_runtime() {
    // A wait-graph boost ignores the ring-3 floor
    // (ktest `waitgraph_ring3_owner_floored`).
    if canary!("timer-record-16") {
        azos_time::canary_record_16();
    }
    if canary!("tick-rate-fixed") {
        azos_time::canary_fixed_tick();
    }
    if canary!("pi-boost-stale-bucket") {
        azos_sched::scheduler::canary_boost_stale_bucket();
    }
    if canary!("bound-band-drift") {
        azos_sched::scheduler::canary_bound_band_drift();
    }
    if canary!("slot-free-on-wake-list") {
        azos_sched::scheduler::canary_slot_free_on_wake_list();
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
    if canary!("hotplug-timers-stay") {
        azos_sched::scheduler::canary_hotplug_timers_stay();
    }
    if canary!("hotplug-stale-wake-stays") {
        azos_sched::scheduler::canary_stopped_wake_stays();
    }
    if canary!("wake-no-ipi") {
        azos_sched::scheduler::canary_wake_no_ipi();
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
}
