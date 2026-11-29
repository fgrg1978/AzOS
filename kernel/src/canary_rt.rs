// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Runtime gate canaries (Kconfig `CANARY_RUNTIME`).
//!
//! A gate canary breaks one property on purpose so the row that checks the
//! property can be seen to turn red. A cargo-feature canary needs a kernel
//! of its own; a runtime canary is armed for one boot by the kernel command
//! line, `canary=<name>[,<name>]` (`/chosen/bootargs`, QEMU `-append`), so
//! the canary row boots its base row's kernel.
//!
//! **Never on a hot path.** A `canary!` site costs a load and a bit test
//! every time it runs. The syscall, IPC, context-switch and fault paths keep
//! cargo-feature canaries, which compile to nothing.
//!
//! Off (`CANARY_RUNTIME=n`, every deployment profile, and always under the
//! `secure-boot-enforced` feature): `canary!` is a constant `false`, so the
//! parser, the names and the broken branch of every site compile out.
//!
//! A name used in the source must be listed in [`NAMES`]: `canary!("typo")`
//! fails to compile (the compile-error bucket a cargo feature also has).

use core::sync::atomic::{AtomicU64, Ordering};

/// Every runtime canary, by its command-line name. The bit of a name is its
/// index. Add a name here, then use it at its site with `canary!`.
pub(crate) const NAMES: &[&str] = &[
    // boot/thermal.rs `ClassSensors`: the runtime reads a constant, not the
    // zone's sensor instance (gate rows `thermal: ... class canary`).
    "thermal-class",
    // syscall/module_ops.rs: one bit of a module's text is flipped after the
    // flip to read-execute (gate row `lx: post-relocation tamper refused`).
    "lx-postreloc-tamper",
    // syscall/module_ops.rs: the module text is made executable before its
    // digest is taken, as a one-phase flip would (gate row `lx: post-relocation
    // commit-first canary`).
    "lx-postreloc-commit-first",
    // syscall/module_ops.rs: the post-relocation compare is not made (gate row
    // `lx: post-relocation canary (no digest)`).
    "lx-postreloc-skip",
    // syscall/module_ops.rs: DOMAIN_MODULE_VERIFY does not ask what the admitted
    // devices justify (gate row `lx: unlisted module canary (rv)`).
    "lx-unjustified",
    // boot/hwbus.rs: the skeleton's decompression test node is not added, so
    // the server's module list is the test leaf alone (gate rows `lx: unlisted
    // module refused`).
    "lx-skel-xz-absent",
    // boot/fan.rs `tach_pulses`: every fan's tachometer reads as spinning,
    // whatever its line did (gate rows `thermal: ... fan canary`).
    "fan-spin",
    // boot/early.rs: no task stack gets its guard page
    // (ktest `sched_stack_guards_unmapped`).
    "stack-guard-skip",
    // entry/x86_64/fp.rs: a fork's child gets the initial FP state, not the
    // parent's (ktest `x86_ring3_syscall_fork_fp`, x86_64 only).
    "x86-fork-fp-skip",
    // boot/dma.rs: ring 3 is refused memory for a device no IOMMU confines,
    // whatever DMA_RING3_WITHOUT_IOMMU accepts (the `ring-3 virtio-rng,
    // refused` rows).
    "dma-ring3-refusal",
    // boot/dma.rs: a writable window on a device that masters the bus is
    // granted to ring 3 whatever the policy (the `ring-3 virtio-rng,
    // refused` rows' canary).
    "dma-ring3-window-anyway",
    // boot/dma.rs `iommu_settle`: a function whose driver gave up stays as the
    // boot placed it (gate rows `... fail open canary`).
    "iommu-fail-open",
    // drivers/dma/src/alloc.rs `unmap_and_free`: a frame whose unmap failed
    // goes back to the allocator (ktest `dma_failed_unmap_keeps_the_frame`).
    "dma-unmap-frees",
    // boot/chaos.rs: `azos_chaos::arm` arms nothing (every `chaos_*` ktest
    // but the parser's).
    "chaos-inert",
    // boot/chaos.rs: an injected frame failure loses a frame
    // (ktest `chaos_frame_alloc_no_leak`).
    "chaos-leak",
    // boot/chaos.rs: no decision record is written (ktests
    // `decision_admission_recorded`, `decision_cap_denial_recorded`,
    // `why_resolves_a_refused_reservation`).
    "decision-skip",
    // boot/chaos.rs: the admin region's row of a decision is overwritten after
    // the record (ktest `decision_view_row_is_the_record_lookup_answers`).
    "decision-view-stale",
    // boot/chaos.rs: the first kernel log line after the record handover is
    // written under a stale sequence; `logd` must drop it and count it (gate
    // row `records logd drops a stale sequence`).
    "record-stale",
    // boot/klog_region.rs: one actuation telemetry event (a mode change) is
    // recorded right after the record handover, so the read-back rows have a
    // telemetry line to find (gate rows `records read back from logd`).
    "record-telemetry-event",
    // boot/chaos.rs: the durable rate limit of caller-paced refusals holds
    // nothing back (ktest `refusal_flood_costs_no_other_domain`).
    "refusal-limit-off",
    // entry/x86_64/boot_hooks.rs `mmu_enabled`: the first kernel text page
    // is mapped 1:1 in the low half again (ktest `x86_low_half_maps_no_ram`,
    // x86_64 only).
    "x86-low-alias",
    // entry/x86_64/boot_hooks.rs `pmm_floor`: the boot tables keep to the first
    // BOOT_MAP_GIB GiB of RAM, so `vmm::init` writes a page-table page above
    // them and the boot faults (gate row `ktest above 4 GiB canary (x86)`,
    // x86_64 only).
    "x86-boot-map-narrow",
    // entry/x86_64/ext/tsc_watchdog.rs: the TSC is made to run four times the
    // watchdog's bound fast, so the watchdog must demote it (gate row
    // `x86_64: TSC watchdog demotes a skewed TSC (q35)`, x86_64 only).
    "x86-tsc-skew",
    // entry/aarch64/boot_hooks.rs `pmm_floor`: the boot alias keeps to its first
    // gigabyte of RAM, so `vmm::init` writes a page-table page above it and
    // the boot faults (gate row `ktest above 4 GiB canary (arm)`, aarch64 only).
    "a64-boot-alias-narrow",
    // entry/aarch64/pan_patch.rs: the A64_PAN=probe sites are not rewritten
    // at boot (ktest `a64_pan_sites_patched`, aarch64 only).
    "pan-patch-skip",
    // tasks/reclaim.rs: the pressure of every Domain goes untold (rows
    // `reclaim: pressure canary`).
    "reclaim-pressure-skip",
    // tasks/reclaim.rs: a restore past the limit does not wait for the reclaim
    // task, so a task that reads back fast empties the allocator and dies
    // (`reclaim: aarch64 kill-order`).
    "reclaim-restore-no-wait",
    // tasks/reclaim.rs: stage 0 of a pass purges nothing (`reclaim: purge canary`).
    "reclaim-purge-skip",
    // tasks/reclaim.rs: every Domain counts as a locked one to the storm, so no
    // page may reach the pool (`reclaim: pinned page never compressed`).
    "reclaim-pin-storm",
    // boot/swap.rs: every Domain counts as a locked one to swap, so a page may
    // reach the pool and no segment may leave it (`reclaim: pinned page never swapped`).
    "reclaim-pin-swap",
    // boot/swap.rs: a segment read back from the swap file has one bit changed,
    // as a medium that was written behind the kernel's back
    // (`reclaim: changed on the medium`).
    "swap-read-flip",
    // boot/blk_irq.rs: virtio-blk reapers check and set a slot's report with no
    // lock (ktest `blk_reap_reports_once`).
    "blk-reap-unlocked",
    // boot/driver_records.rs: virtio-blk's unbind leaves its interrupt line
    // bound (ktest `driver_records_unbind_and_rebind_each_bound_driver`).
    "unbind-leaves-irq",
    // boot/driver_records.rs: virtio-blk lets go of a disk with a volume or
    // swap on it (ktest `driver_records_unbind_and_rebind_each_bound_driver`).
    "unbind-ignores-openers",
    // boot/driver_records.rs: virtio-blk's suspend does nothing (ktest
    // `driver_records_quiesce_and_bring_back_every_kernel_device`).
    "suspend-leaves-disk-up",
    // scheduler/wake.rs `wq_wake_by_tid`: a WaitQueue wake of the ktest's task
    // reads the reason before the state word (ktest
    // `wq_wake_in_the_block_window_is_kept`).
    "wake-reason-first",
    // scheduler/lifecycle.rs `take_back_unswitched_block`: a block that does
    // not switch leaves the task `Blocked` (ktest
    // `unswitched_block_returns_running`).
    "unswitched-block-stays",
    // scheduler/lifecycle.rs `redraw_past_stuck`: a task that outlasts the save
    // gate ends the pass, as the only candidate (ktest
    // `save_gate_stuck_top_lets_lower_run`).
    "save-gate-no-redraw",
    // The asym ktests (`boot/asym_ktests.rs`). Not breakage but the machine QEMU
    // cannot build: the last CPU lacks one hwcap bit (seams.rs); on x86_64 the
    // CPUs report core types, the first half efficiency (hybrid.rs).
    "asym-weak-last-cpu",
    "x86-hybrid-synth",
    // The same: the last CPU lacks a bit no SHA-256 backend reads.
    "asym-weak-other-bit",
    // boot/smp.rs: the last CPU differs from what the boot CPU committed to.
    "asym-cpu-mismatch-last",
    // boot/smp.rs: such a CPU is not refused.
    "asym-cpu-refusal-off",
    // boot/smp.rs, entry/x86_64/ext/hybrid.rs: the classes stay, every capacity is
    // the full one.
    "asym-capacity-flat",
    // scheduler: real-time tasks, and pinned ones, are moved as misfits too.
    "asym-misfit-rt",
    "asym-misfit-pinned",
    // scheduler: placement wants the smallest CPU (`pick_for`).
    "asym-place-small",
    // syscall/topo_sched.rs: a row placed before the core types were known stays
    // on any class.
    "asym-row-any-class",
    // boot/topology.rs: the x86 built-in rows go through the late core class
    // check as signed rows do, which they fail: the only way to run its refusal
    // without a signed volume.
    "asym-late-check-rows",
    // boot/seams.rs: the hwcap word stays the boot CPU's.
    "asym-hwcap-boot-only",
    // scheduler: nothing is marked misfit (`fairq::misfit_look`).
    "asym-misfit-off",
    // scheduler: real-time placement ignores capacity (`pick_for`).
    "asym-rt-place-flat",
    // sched/rt.rs: run-time admission ignores core classes (`reserve`).
    "asym-admit-skip",
    // boot/smp.rs: differing CPUs with SCHED_ASYM_CPUS off go unsaid.
    "asym-n-silent",
    // cap.rs `unpark`: a slot past its last generation is lost for the domain's
    // life (ktest `cap_slot_restarts_past_its_last_generation`).
    "cap-gen-retire",
    // cap.rs `note_no_slot`: a grant into a full table is refused without a
    // record (ktest `cap_table_full_refuses_with_a_record`).
    "cap-full-silent",
    // syscall/src/exec_grant.rs `decide`: every image counts as granted
    // (ktest `exec_without_a_grant_is_refused_with_a_record`; gate rows
    // `linux: execve launch canary`).
    "exec-grant-skip",
    // core/time/src/lib.rs `record`: a CPU id from 16 up has no comparator
    // record (ktest `timer_record_on_the_last_cpu`; the row needs -smp 17).
    "timer-record-16",
    // arch/x86_64/src/tlb.rs `remote`: the shootdown request lock is held with
    // preemption on (ktest `tlb_request_holder_keeps_its_cpu`).
    "tlb-request-preemptible",
    // arch/aarch64/src/tlb.rs `holders`: only the executing PE's TTBR0 base is
    // read (ktest `tlb_shootdown_cross_cpu`, aarch64 only).
    "ttbr0-holders-self",
    // arch/x86_64/src/tlb.rs `run_request`: the ack wait runs with interrupts
    // masked (ktest `tlb_request_wait_takes_interrupts`).
    "tlb-request-wait-masked",
    // kernel/src/entry/x86_64/boot_hooks.rs: a shootdown from interrupt context
    // (ktest `tlb_no_shootdown_from_an_interrupt`).
    "tlb-shootdown-in-irq",
    // scheduler/donation.rs `apply_prio`: a priority change does not look for a
    // wake that linked the task under the old priority (ktest
    // `pi_boost_lands_on_a_racing_wake`).
    "pi-boost-stale-bucket",
    // boot/net.rs: the virtio-net driver rings a doorbell per frame and per
    // RX re-post, batches and NO_NOTIFY ignored (QEMU trace
    // `virtio_queue_notify` count == frames; gate rows `network: TX batch canary`).
    "net-kick-per-frame",
    // boot/net.rs: the end of a TX batch rings no doorbell, so frames wait for
    // the bound or the next pass (gate row `net queue: lane gate canary`: the
    // vsbench TCP bulk lanes move).
    "net-no-end-ring",
    // boot/rt/mod.rs `rt_console_caller`: a real-time task's console output
    // waits for the wire (ktest `console_rt_lines_only_append`).
    "rt-console-own",
    // The same for the probe's ring-3 console writes only
    // (`uart::console_write_ring3`), after its kernel lines went out.
    "rt-console-own-user",
    // boot/net.rs: every `net_poll` drains the RX ring on its own again, no
    // single owner of the pass (the OTA stress counts resets and lost
    // transfers, `[NET] rx passes: 0 contended`).
    "net-rx-two-consumers",
    // boot/net.rs: the receive pass copies each frame out under the driver
    // lock again, one lock per frame (N2 step 2; `ifconfig`'s rx cycles per
    // frame move back).
    "net-rx-copy",
    // boot/net.rs: with EVENT_IDX negotiated, interrupts are still switched
    // with avail.flags, which the device ignores (`ifconfig` irqs ~ frames).
    "net-event-idx-flags",
    // boot/seams.rs `fsync_request_as`: an io_ring OP_FSYNC flushes inline,
    // the submitter waiting on the device, and completes in the submit
    // (ktest `ioring_fsync_completes_after_flush`; the K1 "before" number).
    "ioring-fsync-inline",
    // boot/seams.rs `sync_all`: no volume is synced, by the power service's
    // `Power::sync` or by the orderly power-off (gate rows `sh: power-off
    // keeps a written file` and its canary).
    "power-off-sync-skip",
    // boot/seams.rs `clean_unmount`: the orderly power-off leaves the boot
    // volume mounted, so it is not marked clean and the next boot checks it
    // (gate row `boot count: orderly reboot`).
    "power-off-unmount-skip",
    // smokes/mod.rs: start the probe of the ring-3 behaviour engine's choice
    // (gate row `robot: ring-3 engine chooses`).
    "behave-smoke",
    // smokes/mod.rs: the kernel's L1 switch is off, so the engine must not
    // turn (the canary row of `robot: ring-3 engine chooses`).
    "behave-switch",
    // tasks/cam_capture.rs `camera_with_frame`: each reader of the camera
    // frame pool captures and encodes a frame of its own again, as before
    // B2 (ktest `camera_one_encode_per_frame`).
    "camera-encode-per-consumer",
    // tasks/cam_capture.rs `camera_capture_once`: the capture task commits a
    // frame of zeros, so what reaches a reader is not what the camera
    // produced (gate row `frame reaches ring 3` and its canary).
    "frame-blank",
    // boot/ipc/mod.rs `create_ioring_worker_task`: an RT submitter's io_ring
    // file entries run inline again, so a disk boot's RT block-I/O check
    // panics (ktest `ioring_rt_file_entries_never_block`).
    "ioring-rt-inline",
    // kernel/src/ktest.rs (N1): two SpinLocks taken in both orders, then a
    // SpinLock held across a block-layer read; lockdep must report each
    // (ktest `lockdep_lock_order_consistent`,
    // `lockdep_no_spinlock_across_block_io`).
    "lockdep-abba",
    "lockdep-spin-blk",
    // crates/core/ipc/src/endpoint.rs: an aborted handover does not wake its
    // server (ktest `ipc_handover_abort_wakes_the_old_server`).
    "ipc-handover-abort-no-wake",
    // kernel/src/smokes/futex_requeue.rs: a look that reads the word as a
    // syscall's copy does, under the futex table; lockdep must report it (ktest
    // `futex_look_under_the_table_faults_nothing`).
    "futex-look-faults",
    // kernel/src/ktest.rs (N1b): another CPU's CpuOwned from interrupt
    // context; a PerCpu reached with preemption on; an IRQ-safe class
    // taken with interrupts on; a SpinLock held twice LOCK_MAX_HOLD_US; a
    // Mutex contended by RT tasks on two CPUs (rule F7). Tests
    // `lockdep_scope_rules`, `lockdep_irq_safe_class_taken_irqsave`,
    // `lockdep_spinlock_hold_bounded`, `lockdep_rt_tasks_share_only_spinlocks`.
    "lockdep-scope-irq",
    "lockdep-scope-preempt",
    "lockdep-irq-inversion",
    "lockdep-hold",
    "lockdep-rt-pi",
    // kernel/src/ktest.rs: two `lock_irqsave` guards released outer first,
    // which restores "interrupts on" under the inner one; lockdep must report
    // the inner release (ktest `lockdep_irqsave_guards_release_in_reverse_order`).
    "irqsave-out-of-order",
    // kernel/src/ktest.rs `preempt_count_survives_irq_nesting`: the timer
    // interrupt's probe keeps the preempt guard it takes, a handler that is
    // not depth-balanced; the non-atomic per-hart count must come out wrong
    // and the test fail (Chain E commit 7).
    "preempt-isr-leak",
    // entry/<isa>/boot_hooks.rs `cpu_features`: the spin extensions are
    // claimed present whatever the CPU reports (RV_ZACAS/RV_ZAWRS,
    // A64_LSE, X86_WAITPKG at probe). riscv64: the execution probe must
    // refute the claim (`[SPIN] ... refuted`); aarch64/x86_64: the first
    // CAS or wait on a CPU without it traps (Undefined Instruction / #UD).
    "spin-ext-claim",
    // boot/entropy.rs `install_entropy`: the CPU's entropy instruction
    // (Zkr seed, RNDRRS, RDSEED/RDRAND) is not drawn, as on a CPU without
    // one: with no virtio-rng the pool stays unseeded. Also what the
    // persisted-seed rows boot with to model a board with no source at all
    // on QEMU `-cpu max` (aarch64 has no switch for FEAT_RNG).
    "entropy-cpu-skip",
    // boot/spin_patch.rs: the SpinWait probe sites are not rewritten at
    // boot; every site stays linked to the fallback (ktest
    // `spin_sites_patched`).
    "spin-patch-skip",
    // entry/aarch64/ext/hyp_monitor.rs: a split image's tree is taken to list
    // a spin-table CPU / the PSCI conduit is taken to be absent, so the halt
    // runs on QEMU `virt` (gate rows `hyp: F3 ...`, aarch64 split only).
    "hyp-fake-spin-table",
    "hyp-fake-no-conduit",
    // The same file: a split image is taken to be the confidential posture, so
    // a DMA master outside any IOMMU halts the boot on QEMU `virt` (rows
    // `hyp: F9 ...`).
    "hyp-fake-confidential",
    // The same file: Kconfig HYP_ACCEPT_DMA_HOLE is taken to be y.
    "hyp-fake-accept",
    // The same file: no halt is taken (the rows' canary).
    "hyp-halt-skip",
    // The same file: `lock_ro_data` is taken to have been refused, so a
    // confidential split image must stop (row `hyp: M-3 ...`).
    "hyp-fake-ro-refused",
    // The same file: Kconfig HYP_ALLOW_DEGRADED is taken to be y.
    "hyp-fake-allow-degraded",
    // kernel/src/ktest.rs `power_off`: the run's verdict is dropped, so a
    // failed run powers off with a clean run's QEMU exit status (riscv64 0,
    // aarch64 0, x86_64 1); the gate's ktest rows must fail on the status
    // (rows `ktest exit status canary (rv|arm|x86)`).
    "ktest-exit-pass",
    // crates/core/ipc/src/irq_bind.rs: the budget rule is off. A throttle
    // leaves an idle interrupt line live and an ACK unmasks a line whose
    // handler's budget is spent (ktest `irq_storm_is_contained`).
    "irq-storm",
    // smokes/hung.rs: the hung-task scan reads no task / the stuck-CPU scan
    // reads no CPU (ktests `hung_task_detector_reports_a_blocked_owner_wait`,
    // `stuck_cpu_detector_names_the_cpu`).
    // drv_supervisor.rs `hung_act`: the detector reports and the action is not run
    // (`hung: restart ...`, `hung: safe stop ...` rows).
    "hung-action-skip",
    // powermon.rs `endpoint_call`: the ring-3 INA219 host answers a voltage one
    // mV off (rows `... INA219 wrong-value canary`).
    "ina219-wrong-value",
    // powermon.rs `endpoint_call`: the call goes through a capability minted
    // into the reader's own table (ktest
    // `a_power_read_leaves_no_capability_with_the_reader`).
    "powermon-mint",
    // powermon.rs `endpoint_call`: a power read waits for the ring-3 host's
    // answer however long it takes (ktest `a_power_read_of_a_hung_host_is_bounded`).
    "powermon-unbounded",
    // call_task.rs `Lent`: a client lends the call task no priority (ktest
    // `a_power_read_of_a_hung_host_is_bounded`).
    "call-no-lend",
    // smokes/ring3_drv_smoke.rs `ring3_idle_wakes_per_s`: the smoke calls the
    // ring-3 INA219 host through its quiet window (rows `... INA219 idle
    // wake-up canary`).
    "ina219-idle-busy",
    // boot/sched/exit.rs task-exit hook: the named endpoints of a component
    // manager child it restarts are freed, not held (rows `userspace: a
    // crashed ring-3 driver is restarted ... hold canary`).
    "manager-hold-skip",
    "hung-task-blind",
    "hung-cpu-blind",
    "rcu-idle-qs-skip",
    "rcu-free-no-grace",
    // boot/sched/kthreads.rs `create_rcu_callback_task`: the callback task ignores the RT mask and
    // takes CPU 0 (ktest `rcu_callbacks_stay_off_the_rt_cpus`).
    "rcu-nocbs-off",
    "lockdep-rcu-sleep",
    // sync/src/qsbr.rs `cpu_stop_begin`: a stopping CPU stays "in the kernel", so a
    // grace period that snapshotted it never ends (ktest
    // `hotplug_stop_ends_a_grace_period`).
    "rcu-stop-holds-gp",
    // sched/src/smp.rs `offline_here`: a CPU that came back stays out of the online
    // mask until its requester runs, and grace periods skip its readers (ktest
    // `hotplug_cpu_coming_back_is_waited_for`).
    "rcu-back-unseen",
    // scheduler/lifecycle.rs `drain_stopped_cpu`: a stopping CPU's deferred wakes
    // stay on its list (ktest `hotplug_deferred_wake_in_the_stop_window_runs`).
    "hotplug-wake-list-skip",
    // scheduler/mod.rs `ring_doorbell`: a wake placed on a CPU that stopped stays
    // there (ktest `hotplug_wake_placed_on_the_stopped_cpu_runs`).
    "hotplug-stale-wake-stays",
    // core/irq/src/lines.rs `irq_move_cpu`: a stopping CPU keeps the interrupts bound
    // to it (ktest `hotplug_irq_line_moves_off_the_stopped_cpu`).
    "irq-move-skip",
    // kernel/src/panic.rs `quiesce`: the panic handler does not stop the
    // other CPUs (no stop IPI, no wait); it still owns the console. The
    // `panic: other CPUs parked` rows must fail on the parked count.
    "panic-stop-skip",
    // The same, and the console is not claimed either: the panic report goes
    // out while the other CPUs keep printing (row
    // `panic: report not spliced by a console flood` must splice).
    "panic-quiesce-skip",
    // Not a canary: a mode of the `panic-splice-smoke` kernel (the command
    // line is read only here, before paging). Its culprit takes a kernel
    // page fault instead of panicking, so the `[FATAL]` halt path
    // (`panic::halt_begin`) is the one judged (rows `fatal: ...`). With
    // `panic-quiesce-skip` too, that report must splice.
    "panic-splice-fatal",
    // Not a canary either: the `panic-splice-smoke` kernel's handler panics
    // once more inside its report (`panic_splice_smoke::panic_in_report`), so
    // the nested path (`panic::nested`) is the one judged (rows `panic: a
    // panic inside the handler ...`).
    "panic-nested",
    // kernel/src/panic.rs `panic`: a panic inside the handler runs the whole
    // report again, instead of `nested`'s one line
    // (rows `panic: ... second report canary` must see a second banner).
    "panic-nested-report",
    // crates/core/ipc/src/ep_queue.rs `drain`: a server's death leaves its
    // accepted calls in service, so their callers are never completed
    // (ktest `ipc_server_death_completes_call_peer_died`).
    "ipc-no-peer-died",
    // crates/core/syscall/src/fastpath.rs: the IPC fast path (Kconfig
    // IPC_FASTPATH) is off for the boot, every fast call and reply takes the
    // ordinary dispatch (ktest `ipc_fastpath_taken_when_parked`).
    "ipc-force-slow",
    // crates/core/syscall/src/fastpath.rs: no side of the IPC fast path
    // leaves a resume point (Kconfig IPC_FASTPATH_RESUME), every resume
    // returns where it blocked (ktest `ipc_fastpath_resumes_at_the_point`).
    "ipc-resume-off",
    // crates/core/sched/src/scheduler.rs `direct_switch_block`: a task the
    // fast path parked that resumes where it blocked keeps its resume point
    // (ktests `ipc_fastpath_resume_point_*`).
    "ipc-resume-stale",
    // crates/core/sched/src/rt.rs `holds_direct_switch`: any reservation on the
    // hart refuses the IPC fast path's direct switch, as if the pair held it.
    "ipc-direct-resv",
    // crates/core/sched/src/classes.rs `PickCtx::inverted`: the class walk runs
    // the precedence backwards, idle first (ktest `sched_class_precedence`).
    "sched-class-invert",
    // sched/futex.rs: a futex requeue wakes every waiter on the source word
    // and moves none, the herd (ktest `futex_requeue_wakes_one_not_the_herd`).
    "futex-requeue-wake-all",
    // crates/core/sched/src/asid.rs `prepare_switch`: a hart switching into
    // an ASID of a newer generation does not flush, so a reused ASID meets
    // its previous owner's entries (ktest
    // `asid_rollover_no_stale_translation`).
    "asid-rollover-noflush",
    // arch/api/src/tlb_gen.rs `note_ran`: a switch-in records
    // nothing in the per-address-space hart mask, so a shootdown misses the
    // harts that ran the space (ktest `tlb_space_mask_reaches_the_harts_that_ran`).
    "tlb-space-mask-drop",
    // crates/core/sched/src/asid.rs `alloc`: a re-tag ignores the space's
    // ASID record and takes a fresh ASID per thread, so one space carries
    // two ASIDs (ktest `asid_one_per_space_across_rollover`).
    "asid-per-thread",
    // crates/core/mm/src/aspace.rs `destroy`: the end of an address space
    // leaves its records in the object, so the next space made from it
    // starts with them (ktest `aspace_made_again_starts_with_no_records`).
    "as-stale-root",
    // crates/core/sched/src/process.rs `install_locked_arena`: a locked row's
    // region is zeroed at the exec's admission, before the exec is certain
    // (ktest `locked_region_is_not_zeroed_by_admission`).
    "arena-zero-early",
    // crates/core/caps/src/cap.rs `clear_all`: a table wipe (a task's exit)
    // does not count its endpoint send capabilities out, so no no-senders
    // notice follows a sender's exit (ktests
    // `ipc_no_senders_on_sender_exit`, `ipc_no_senders_once_after_staggered_exits`).
    "ipc-no-senders-wipe",
    // crates/core/ipc/src/port.rs `port_source_gone`: a destroyed source
    // stays bound and silent, so its waiter times out (ktest
    // `port_source_gone_wakes_the_waiter`).
    "port-no-vanish",
    // crates/core/ipc/src/ep_queue.rs `call_linked`: a call that finds its
    // queue empty signals no port (ktest
    // `port_serves_a_call_and_an_irq_on_one_wait`).
    "port-calls-none",
    // crates/core/ipc/src/ep_queue.rs `reply_warrant`: a reply on a warrant
    // whose call was already answered is delivered again
    // (ktest `ipc_reply_warrant_moves_to_worker_and_is_send_once`).
    "ipc-reply-twice",
    // crates/core/syscall/src/ipc_v2.rs `sys_ipc_accept_v2`: every call is
    // read as v1 (no badge, four words, one capability) (ktest
    // `ipc_v2_call_carries_caps_words_and_badge`).
    "ipc-desc-as-regs",
    // crates/core/syscall/src/ipc_v2.rs `chain_deadline`: a call made by a server
    // working on a deadline call is not held to that call's ceiling (ktest
    // `ipc_chain_holds_a_nested_call_to_the_ceiling`).
    "ipc-chain-canary",
    // ipc_v2.rs `sys_ipc_reply_v2`: no answer carries MSG_LATE and none writes
    // the late record (ktest `ipc_late_answer_says_so`).
    "ipc-late-canary",
    // ipc_v2.rs `chain_deadline_soft`, ioring_ops.rs `idl_call`: a hosted call or ring
    // entry under an expired deadline is refused before the effect gate (ktest
    // `ipc_chain_stop_lands_under_an_expired_ceiling`).
    "ipc-hosted-chain-canary",
    // dispatch.rs `fast_ipc_reply_words`: the register reply answers a call with a
    // ceiling (ktest `ipc_chain_register_reply_of_a_deadline_call_is_refused`).
    "ipc-reg-reply-canary",
    // sched/domain.rs `hand_out`: a refusal's receipt is the record's id, a
    // count over every Domain (gate row `receipts: a refused task's own
    // receipt canary`, abitest `check_own_receipt`).
    "receipt-global-id",
    // crates/core/ipc/src/fastcall.rs `post_canceled`: a withdrawn call's server is not told
    // (ktest `ipc_chain_cancel_notice_reaches_the_server`).
    "ipc-cancel-notice-canary",
    // crates/core/sched/src/rt.rs `budget_on`: a server's budget per call is not
    // enforced (ktest `ipc_call_budget_stops_the_donation_and_keeps_the_roots_budget`).
    "ipc-budget-canary",
    // ipc_v2.rs `kernel_call_admitted`: a call by name that acts is made under
    // containment (ktest `kernel_named_act_call_is_refused_under_containment`).
    "kcall-contain-skip",
    // ipc_v2.rs `call_task_served`: a call that times out in the queue does not
    // give its capabilities back (ktest
    // `a_user_call_that_times_out_in_the_queue_gets_its_capability_back`).
    "call-timeout-strands-caps",
    // crates/core/ipc/src/ep_queue.rs `take_locked`: the v1 accept takes a
    // v2 call (four words, first capability) instead of refusing it (ktest
    // `ipc_v2_call_refused_by_v1_accept`).
    "ipc-v1-takes-v2",
    // crates/core/sync/src/waitgraph.rs `walk`: every chain walk stops after
    // one owner (ktests `waitgraph_transitive_chain`,
    // `waitgraph_dl_donor_and_attr_changed`, `waitgraph_depth_cap`).
    "pi-depth-1",
    // crates/core/sync/src/kmutex.rs `unlocked_for_io`: the mutex stays held
    // across the device wait, rule F1 (ktest `kmutex_unlocked_for_io`).
    "kmutex-io-held",
    // crates/core/sync/src/kmutex.rs `unlock_slow`: a release frees the word
    // with a waiter queued, so a newcomer overtakes it (KMUTEX_STEAL_RULE;
    // ktest `kmutex_steal_rule_holds_for_top_waiter`).
    "kmutex-steal-any",
    // crates/core/sync/src/kmutex.rs `lock_slow`: a held-back newcomer parks
    // on its word alone, after a widened window, so the word's ABA loses the
    // wake (ktest `kmutex_held_back_newcomer_is_in_the_graph`).
    "kmutex-park-aba",
    // crates/core/sched/src/classes.rs `on_task_exit`: the exit path keeps
    // the task's wait-graph state until its slot is reused (ktest
    // `waitgraph_exit_clears_state`).
    "exit-keeps-graph",
    // crates/core/sync/src/waitgraph.rs `task_exit`: an owner exiting with
    // waiters only detaches its objects, no OwnerDiedHook wakes them (ktest
    // `kmutex_owner_died_wakes_waiter`).
    "owner-died-silent",
    // crates/core/sync/src/held.rs `held_forget`: a task that exits
    // holding a Mutex stays counted in the held table (ktest
    // `kmutex_dead_holder_leaves_the_held_table`).
    "held-keeps-dead",
    // crates/core/sync/src/claim.rs `held_forget`: a task that exits owning
    // a claim stays counted in the F1 table (ktest
    // `claim_dead_owner_leaves_the_held_table`).
    "claim-held-keeps-dead",
    // kernel/src/smokes/safety.rs `geofence_smoke_task`: the read at the
    // fence's centre is stale and not waited out (ktest
    // `safety_geofence_breach_latches_estop`).
    "geofence-stale-read",
    // crates/core/sync/src/claim.rs `acquire`: the ktest's claim admits a
    // contender while it is owned (ktest
    // `claim_excludes_across_a_wait_and_wakes_a_contender`).
    "claim-no-exclude",
    // crates/core/sync/src/claim.rs: the release of the ktest's claim wakes
    // nobody (the same ktest).
    "claim-release-silent",
    // crates/core/sync/src/claim.rs `acquire`: the owner keeps the claim's
    // exchange mutex, so a Mutex is held across its device waits, rule F1
    // (ktest `claim_holds_no_mutex_across_a_device_wait`).
    "claim-mutex-held",
    // crates/core/sync/src/pi_futex.rs `block_commit`: a PI futex waiter is
    // enqueued but the walk is dropped, so the word's owner is never boosted
    // (the RT-vs-normal inversion program; same binary on Linux; ktest
    // `futex_pi_boosts_the_owner` under FUTEX_PI).
    "futex-pi-no-edge",
    // crates/core/sync/src/pi_futex.rs `exit_handover`: an owner that exits
    // holding a PI word with waiters leaves them asleep (ktest
    // `futex_pi_owner_exit_hands_over` under FUTEX_PI).
    "futex-pi-exit-silent",
    // crates/core/sched/src/futex.rs `cmp_requeue_pi`: FUTEX_CMP_REQUEUE_PI
    // takes no PI word for the top waiter and wakes every waiter as a plain
    // wake, so FUTEX_WAIT_REQUEUE_PI returns Again owning nothing (ktest
    // `futex_requeue_pi_hands_the_mutex_over` under FUTEX_PI).
    "futex-requeue-pi-plain",
    // crates/core/sched/src/futex.rs `cmp_requeue_pi`: FUTEX_CMP_REQUEUE_PI
    // enqueues no waiter on the PI word's wait-graph object by proxy; each
    // wakes requeued and runs its own LOCK_PI (N10d), so the owner is not
    // boosted while they sleep (ktest `futex_requeue_pi_hands_the_mutex_over`
    // under FUTEX_PI).
    "futex-requeue-pi-no-proxy",
    // boot/rt/mod.rs `console_drop_veto`: the ktest's probe task may not wait
    // for the console, so its line is dropped into the full deferred buffer
    // as before XC (ktest `console_task_line_waits_never_drops`).
    "console-drop",
    // boot/rt/mod.rs `install_rt_hooks`: the flight recorder's RT-caller
    // probe is never installed, so an RT caller of `logger_flush` flushes
    // itself (ktest `logger_rt_probe_installed`).
    "rt-probe-skip",
    // crates/core/sched/src/classes.rs `dl_above_band`: a reservation is
    // ranked by its level again, so DL runs above the band only inside its
    // level (ktest `sched_dl_above_rt`).
    "sched-dl-in-level",
    // crates/core/syscall/src/schedctl.rs: an RT or DL binding skips the
    // time-warrant check, so a task promotes itself (ktest
    // `schedctl_self_promotion_refused`).
    "schedctl-no-warrant",
    // crates/core/sched/src/signal_state.rs `detach`: a process-directed
    // signal pending on a non-leader thread is dropped with the thread
    // (ktest `signal_retarget_on_thread_detach`).
    "sig-exit-drop",
    // crates/core/sched/src/rt.rs `running_elsewhere`: admission does not
    // look where the task runs (ktest `reserve_refuses_a_task_running_elsewhere`).
    "reserve-running-elsewhere",
    // crates/core/sched/src/signal_state.rs `quiesce`: a slot's signal words
    // are cleared without waiting for the posts already past their check
    // (ktest `signal_post_leaves_a_reused_slot_alone`).
    "sig-stale-slot",
    // crates/core/sched/src/signal_state.rs `suspend_cell`: the mask
    // `rt_sigsuspend` saves is one cell for every task, as the per-process
    // field was (ktest `sigsuspend_saves_the_mask_per_thread`).
    "sigsuspend-shared",
    // crates/core/sched/src/classes.rs `graph_floored`: a wait-graph boost
    // lifts a ring-3 owner past RT_PRIORITY_THRESHOLD (ktest
    // `waitgraph_ring3_owner_floored`).
    "pi-ring3-unclamped",
    // classes.rs `graph_base`: a priority lent to a task is no part of its
    // attribute for the wait graph, as before (ktest
    // `a_power_read_of_a_hung_host_is_bounded`).
    "pi-donation-base-key",
    // classes.rs `lent_adjust`: a lent number is read in the lent-to task's own
    // class, so an RT client lends a fair priority (ktest
    // `a_lent_priority_reaches_the_host_in_its_own_class`).
    "pi-lent-keeps-class",
    // classes.rs `lent_remove`: a returned lender stays lent (ktest
    // `a_lent_priority_follows_the_lenders_that_remain`).
    "pi-lent-sticky",
    // scheduler/mod.rs `ring_doorbell`: a wake of a task on another hart rings
    // no doorbell (ktest `a_cross_hart_wake_reaches_an_idle_hart_at_once`).
    "wake-no-ipi",
    // Not a fault: the boot is under `-icount`, so ktest
    // `a_cross_hart_wake_reaches_an_idle_hart_at_once` may judge its bound.
    "wake-ipi-virtual-time",
    // smokes/kbench.rs `other`: the second task of a cross-CPU scenario goes
    // to the first one's CPU (ktest `kbench_ipc_cross_core`).
    "kbench-same-cpu",
    // crates/core/sched/src/classes.rs `dl_boost_for`: a DL waiter's boost is
    // the band's top level only, so a later-deadline reservation out-ranks
    // the owner (ktest `waitgraph_dl_boost_competes_by_deadline`).
    "pi-dl-top-level",
    // crates/core/mm/src/vmm_fault.rs `canary_private_l1`: a root built after the
    // boot gets a private copy of the first kernel-only slot's L1 instead of
    // a link (ktest `kernel_half_shared_by_every_root`, riscv64 only).
    "kernel-l1-copy",
    // crates/core/ipc/src/fastcall.rs `CallEdge::lend`: a fast call takes no
    // wait-graph edge, so its server is not boosted (ktest
    // `waitgraph_ipc_call_boosts_server`).
    "ipc-call-no-edge",
    // boot/early.rs (ktest.rs `lockdep_early_abba`): two SpinLocks taken in
    // both orders before the scheduler, an ABBA lockdep reports from boot
    // (ktest `lockdep_boot_phase_clean`).
    "lockdep-early-abba",
    // crates/core/actuation/src/logger.rs `logger_flush_now`: every flush
    // is held back while a latching SAFETY_ESTOP is pending, so its durable
    // write is deferred past the kill (rows `safety: kill switch (gpio)`,
    // no durable marker, and `safety: latch survives reboot`).
    "log-latch-defer",
    // crates/core/actuation/src/logger.rs `queue_push`: a full per-CPU queue
    // answers as if it took the record and keeps nothing (ktest
    // `logger_a_full_queue_refuses_an_effect_and_keeps_the_reserve`).
    "log-queue-full-drops",
    // crates/core/sync/src/pi_owner.rs `ClaimPi::lend`: a FAT32 claim waiter
    // lends its priority to nobody, so the claim owner keeps its own while
    // the waiter blocks (ktest `fat_claim_waiter_donates_to_owner`).
    "claim-no-donate",
    // boot/early.rs: the boot skips `enforce_wx` (the image keeps its
    // boot-time RWX leaves) or `strip_exec_outside_image` (RAM outside the
    // image stays executable): ktests `mm_wx_image`, `mm_nx_outside_image`.
    "wx-skip",
    "nx-skip",
    // boot/early.rs: the boot leaves the RAM map's alias of the image's writable
    // sections mapped (ktest `mm_image_data_alias_unmapped`).
    "data-alias-keep",
    // entry/riscv64/smp.rs `publish_kernel_satp`: on a slid boot the secondaries
    // are handed the boot root and run on it until their first switch
    // (ktest `rv_secondary_leaves_boot_root`).
    "secondary-boot-root",
    // boot/early.rs `mm_readback_failed`: a failed page-table read-back does
    // not stop the boot (gate row `mm: failed read-back halts`; the ktest
    // canary rows set it so their tests can read the broken mapping).
    "mm-fail-continue",
    // kernel_main: the boot never seals the hooks and leaves
    // `.data.ro_after_init` writable (ktest `mm_ro_after_init_sealed`).
    "ro-seal-skip",
    // kernel_main: the boot does not lock the page-table pool with the
    // supervisor key (ktest `mm_pt_pool_is_write_protected`, on a CPU with PKS).
    "pt-lock-skip",
    // entry/aarch64/boot_hooks.rs `guard_kernel_text`: the kernel text stays
    // unguarded (ktest `cfi_kernel_text_is_branch_target_guarded`, A64_BTI_ENFORCE).
    "bti-guard-skip",
    // entry/aarch64/boot_hooks.rs `enable_s1pie`: the boot leaves stage-1
    // indirect permissions off, or gives the kernel GCS index plain read-write
    // (ktest `cfi_gcs_page_refuses_a_plain_store`, A64_S1PIE).
    "s1pie-skip",
    "s1pie-gcs-rw",
    // ktest.rs `mm_pan_refuses_an_el1_read_of_a_user_page`: the scratch page is
    // a kernel one, so the read the test expects to fault goes through.
    "pan-read-kernel-page",
    // vmm: a closed software page-table window leaves its page writable (ktest
    // `mm_pt_pool_stays_read_only_between_writes`, PT_PROTECTION_SOFT).
    "pt-soft-leak",
    // entry/riscv64/boot_hooks.rs `cpu_features`: the DTB's Zicboz is ignored,
    // the scalar fallback stays (ktest `mm_zicboz_zero_fill`, riscv64 only).
    "zicboz-skip",
    // crates/core/sched/src/process.rs `kernel_ctx_addr_ok`: a task with no
    // user page table is no longer refused a user-range VA by the copy
    // helpers (ktest `copyout_refused_in_kernel_context`).
    "copyout-raw-kernel-ctx",
    // boot/sched/exit.rs `task_release_all_resources`: a dying commander's wheels
    // are stopped after its writeback and device releases, not first (ktest
    // `motor_commander_exit_stops_its_wheels`).
    "commander-exit-late",
    // boot/early.rs: the device tree blob is not taken out of the page
    // allocator (ktest `mm_fdt_reserved`, riscv64 and aarch64).
    "fdt-reserve-skip",
    // entry/x86_64/arch_entry.rs `secondary_tlb_online`: an AP raises the
    // shootdown's scan bound but publishes no CR3, so a CPU that has only run
    // kernel tasks is no target of a kernel-wide shootdown or of
    // `icache_sync_all` (ktest `tlb_kernel_shootdown_names_every_online_cpu`,
    // x86_64 only).
    "x86-tlb-join-skip",
    // tasks/reclaim.rs `storm`: the storm's decision record is written holding
    // AGES, and a storm with no candidate writes it as a refusal, so a durable
    // record reaches the recorder under a SpinLock (gate row `boot: x86_64
    // desktop, durable refusal under a SpinLock`, which stays green).
    "storm-record-locked",
    // boot/seams.rs `sync_all`: an orderly power-off leaves the logger's ring
    // as it is (gate row `power-off: the log ring is drained`, canary).
    "orderly-drain-skip",
    // crates/core/actuation/src/logger.rs `atomic_caller`: a caller that may
    // not block flushes itself (with `storm-record-locked`: gate row `boot:
    // x86_64 desktop reaches the shell, canary`).
    "log-atomic-flush",
    // boot/usb.rs: the lister guard drops last and leaves interrupts masked,
    // armed only inside ktest `inspect_refresh_leaves_interrupts_as_they_were`.
    "usb-refresh-tail-guard",
    // ktest.rs `kheap_leaks_reports_a_block_nobody_freed`: the test leaves one 24-byte block
    // allocated, which the runner's `# leak:` note must name (gate rows `ktest leak note`).
    "kheap-leak-kept",
    // ktest.rs `kasan_reports_*`: a kernel without the sanitizer runs the bad reads and fails
    // the tests instead of skipping them (gate row `ktest kasan off canary (arm)`).
    "kasan-expected",
    // entry/aarch64/boot_hooks.rs: one post-indexed store to a GIC register,
    // which HVF cannot emulate (gate row `aarch64 hvf: a writeback store on a
    // device aborts`).
    "mmio-writeback",
    // entry/aarch64/boot_hooks.rs: the raw counter is taken for the clock, as if
    // CNTFRQ_EL0 were TIMER_FREQ (ktest `clock_timeout_holds_against_counter`).
    "clock-scale-skip",
    // boot/sysimage.rs: a refused SYSIMG.ELF leaves no decision record (gate
    // row `sysimage: unrecorded refusal canary`).
    "sysimage-unrecorded",
];
const _: () = assert!(NAMES.len() <= azos_limits::CANARY_RUNTIME_MAX as usize);

/// Words of the armed set: Kconfig `CANARY_RUNTIME_MAX` bits, rounded up.
const WORDS: usize = (azos_limits::CANARY_RUNTIME_MAX as usize).div_ceil(64);

/// The one task `rt-console-own` applies to (the ktest
/// `console_rt_lines_only_append`'s probe stores its own tid); `0`: none.
/// Only that task, so every other RT line of the boot (rt-motor's) keeps
/// the fixed path and the canary fails one test, not the run.
pub(crate) static RT_CONSOLE_TID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// The one task `console-drop` applies to (the ktest
/// `console_task_line_waits_never_drops`'s probe stores its own tid); `0`:
/// none. Every other line of the boot keeps the wait.
pub(crate) static CONSOLE_DROP_TID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Built in, and not refused by a signed image or a release build (Kconfig
/// already makes CANARY_RUNTIME depend on BUILD_TYPE_DEV).
pub(crate) const ON: bool = azos_limits::CANARY_RUNTIME
    && azos_limits::BUILD_TYPE_DEV
    && !cfg!(feature = "secure-boot-enforced");

/// The armed canaries, one bit per [`NAMES`] index (bit `i % 64` of word
/// `i / 64`). Written once on the boot hart before any other hart or task
/// runs.
static ARMED: [AtomicU64; WORDS] = [const { AtomicU64::new(0) }; WORDS];

const fn str_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// The bit of `name`; a compile error (const evaluation) for a name not in
/// [`NAMES`].
pub(crate) const fn index(name: &str) -> usize {
    let mut i = 0;
    while i < NAMES.len() {
        if str_eq(NAMES[i], name) {
            return i;
        }
        i += 1;
    }
    panic!("canary!: name not listed in kernel/src/canary_rt.rs NAMES");
}

/// Is the canary in word `word`, bit `mask` armed? `canary!` passes both as
/// constants, so a site is one load and one bit test.
#[inline(always)]
pub(crate) fn armed(word: usize, mask: u64) -> bool {
    ON && ARMED[word].load(Ordering::Relaxed) & mask != 0
}

/// `canary!("name")`: is runtime canary `name` armed on this boot? A constant
/// `false` when `CANARY_RUNTIME` is off. Not for a hot path (module doc).
macro_rules! canary {
    ($name:literal) => {{
        const BIT: usize = $crate::canary_rt::index($name);
        const WORD: usize = BIT / 64;
        const MASK: u64 = 1 << (BIT % 64);
        $crate::canary_rt::armed(WORD, MASK)
    }};
}

/// Arm the canaries the command line names. Called once from `early_main`,
/// on the boot hart, before paging; `read` is the ISA's
/// `ArchEntry::kernel_cmdline` (device tree on riscv64/aarch64, PVH on x86_64).
pub(crate) fn arm_from_cmdline(read: impl FnOnce(&mut [u8]) -> Option<usize>) {
    if ON {
        arm(read);
        #[cfg(all(any(feature = "lx-server", feature = "az-modules"), feature = "canary-runtime"))]
        azos_syscall::module_ops::arm_postreloc_canaries(
            canary!("lx-postreloc-tamper"),
            canary!("lx-postreloc-skip"),
            canary!("lx-postreloc-commit-first"),
            canary!("lx-unjustified"),
        );
    }
}

#[inline(never)]
fn arm(read: impl FnOnce(&mut [u8]) -> Option<usize>) {
    let mut line = [0u8; azos_limits::KERNEL_CMDLINE_MAX as usize];
    let Some(n) = read(&mut line) else {
        return;
    };
    let n = n.min(line.len());
    let Some(list) = line[..n].split(|&b| b == b' ').find_map(|w| w.strip_prefix(b"canary=")) else {
        return;
    };
    let mut bits = [0u64; WORDS];
    for name in list.split(|&b| b == b',').filter(|w| !w.is_empty()) {
        match NAMES.iter().position(|k| k.as_bytes() == name) {
            Some(i) => bits[i / 64] |= 1 << (i % 64),
            None => azos_records::kwarn!(
                "[CANARY] canary={} ignored: not a runtime canary",
                core::str::from_utf8(name).unwrap_or("?")
            ),
        }
    }
    for (w, b) in ARMED.iter().zip(bits) {
        w.store(b, Ordering::Relaxed);
    }
    for (i, k) in NAMES.iter().enumerate() {
        if bits[i / 64] & (1 << (i % 64)) != 0 {
            azos_records::kwarn!("[CANARY] armed: {} (this boot breaks its property on purpose)", k);
        }
    }
}
