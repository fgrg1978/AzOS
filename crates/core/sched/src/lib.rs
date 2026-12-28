// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]

// `class` is unconditional: `Task::sched_class_raw` and the topology admission path use `SchedClass`.
pub mod class;
pub use azos_sched_core::sc;
pub mod eevdf_core;
pub mod eevdf_tree;
pub mod eevdf_groups;
pub mod donation;
pub mod port_lend;
pub mod filter;
pub mod task;
pub mod ready_list;
pub use azos_sched_core::rt_core;
pub mod rt_receipt;
pub mod row_gate;
pub mod freeze_rule;
pub mod tally;
pub mod misfit_rule;
pub mod seed_row;
pub mod timer_heap;
pub mod wake_list;
pub mod doorbell;
pub mod idle_word;
pub mod wake_place;
pub mod whole;
pub mod pin;
pub mod scheduler;
pub mod tid_scan;
pub mod place;
pub mod lockdep_log;
mod task_hooks;
pub use task_hooks::{install_task_hooks, view_hook, TaskHooks};
#[cfg(feature = "personality-linux")]
pub mod linux_hooks;
pub mod asid;
mod root_entry;
/// Partition tag written on switch (Ssqosid `srmcfg`, MPAM, RDT).
pub mod qos;
pub mod timeprot;
pub mod swcensus;
pub mod work_word;
pub mod syscall_work;
/// ktest only: hart-id-then-table reads of the fixed sites are masked.
#[cfg(feature = "ktest")]
pub mod percpu_audit;
#[cfg(feature = "ktest")]
pub mod read_stall;
pub mod smp;
/// SMT, cluster, LLC, node and package masks, from the DT cpu-map, the ACPI PPTT, or CPUID.
pub mod topo;
pub mod wait;
pub mod hung;
pub mod hung_chain;
pub mod driver;
pub mod supervisor;
pub mod process;
pub(crate) mod aslr;
pub mod aslr_draw;
pub mod prof;
/// Gate only: `current_cpu_id()` against the hardware id.
#[cfg(feature = "cpuid-probe")]
pub mod cpuid_probe;
pub mod domain;
#[cfg(feature = "personality-linux")]
mod exec_turn;
pub mod psi;
pub mod runnable_count;
pub mod stop_loops;
#[cfg(feature = "wcet")]
mod stop_timing;
pub mod group;
mod group_table;
pub mod futex;
pub mod futex_table;
pub mod spawn;
pub mod sysimage;
pub mod fp;
/// Each thread's open ports, reloaded on every switch.
pub mod ioport;
pub mod pac;
#[cfg(feature = "personality-foreign")]
pub mod foreign;
pub mod linux_vdso;
pub mod vdso_window;
pub use azos_mm::uaccess::UserError;
/// `azos_mm::uaccess` on the memory of the running task.
pub type UserPtr<T> = azos_mm::uaccess::UserPtr<T, Current>;
pub type UserSlice<T> = azos_mm::uaccess::UserSlice<T, Current>;
pub type UserCStr = azos_mm::uaccess::UserCStr<Current>;

pub use scheduler::{
    init, start, schedule, task_create, task_create_affinity, task_create_if_room, try_task_create_affinity, free_task_slots,
    try_task_create_init,
    task_yield, task_preempt_deferred, task_exit, tid_holds_address_space, task_row, task_row_at, task_ended_at, task_switches_at, TaskRow,
    idx_for_tid, live_idx_for_tid, tid_for_idx, tid_is_exiting,
    mm_charge, mm_charge_request, mm_discharge, mm_reset_charge, set_current_user_page_limit,
    mm_discharge_tid, mm_charge_if_current, install_mm_hooks, take_current_pt_build,
    current_mem_policy, current_mem_locked, current_mem_report, mm_install_frames,
    set_task_mem, MemRefusal, note_mm_quota_refusal,
    set_current_sched_params, current_sched_params, task_class_raw, thread_is_realtime, thread_has_guarantee, thread_pins_memory, domain_pinning_task,
    task_aspace, mm_charge_request_tid, mm_charge_domain, mm_discharge_domain, mm_charge_restore_domain,
    current_user_pages, mm_quota_refusals, mm_budget_growths, mm_peak_pages, mm_peak_global,
    Current, current_task_name, current_task_tid, current_task_slot, current_task_parent_tid, current_task_stack_top,
    current_task_switches, current_task_hart,
    current_user_pt, current_aspace, task_space_root, domain_of_tid, tid_domain, in_slot_of, read_slot_of, kernel_task_satp, current_proc_tid, current_task_satp,
    task_domain, domain_spaces, domain_untouched, ROOTS_PER_DOMAIN, domain_runnable, domain_shared,
    stack_canary_check, stack_guard_pages_active, MAX_CPUS, STACK_CANARY,
    task_priority,
    lend_edge, unlend_edge, async_lend, async_unlend,
    task_cpu_affinity,
    set_pi_floor_recorder,
    task_running_on_other_hart,
    task_exit_with_code, current_exit_code, take_exit_note, take_exit_note_of_domain, has_child_of_domain, WaitpidMiss,
    exit_counts, ExitCounts,
    task_census, wake_counters, blocked_fastipc_ids, blocked_task_at, BlockedRow, ready_unqueued_ids, unswitched, top_runtime,
    reap_stamped_sleepers, current_snapshot,
    alloc_asid, set_hw_asid_bits, asid_rollovers,
    wq_block_current, wq_wake_by_tid,
    current_syscall_filter, current_syscall_filter_enabled, set_current_syscall_filter,
    set_task_syscall_filter,
    nearest_timer_deadline,
    rebalance_from_offline_cpus,
    cpu_is_real_time,
};
#[cfg(any(feature = "personality-linux", feature = "ktest", feature = "wait-by-tid-canary"))]
pub use scheduler::take_exit_note_for;
#[cfg(any(feature = "personality-linux", feature = "personality-foreign", feature = "domain-child-cap-canary"))]
pub use scheduler::exit_note_domain;
#[cfg(feature = "driver-swap")]
pub use scheduler::{task_adopt_domain, Adopted};

pub use scheduler::rt;
pub use scheduler::stamp_pending;
pub use scheduler::attrib as wake_log;
pub use scheduler::{wake_irq_enter, wake_irq_leave};

#[cfg(feature = "energy")]
pub use scheduler::energy;
pub use scheduler::RT_TICK_PREEMPTS;

/// `(resched_deferred, yield_atomic, block_atomic, exit_atomic, switch_atomic, last_block_offender_packed)`.
pub use scheduler::preempt_audit;

#[cfg(feature = "ipc-census")]
pub use scheduler::top_sched_callers;

/// Times the `context_saving` spin-gate gave the task back. Must stay zero.
pub use scheduler::spin_gate_expired;
pub use scheduler::ring_claim_audit;

/// `(long, long_with_bell, max_delay_ticks, measured)`.
#[cfg(feature = "ipc-census")]
pub fn wakelat_read() -> (u32, u32, u64, u32) { scheduler::wakelat::read() }

/// Canary proving `wakelat` was actually compiled into this crate.
#[cfg(feature = "ipc-census")]
pub fn wakelat_canary() -> u32 { scheduler::wakelat::CANARY }

/// `(ipi_sent, ipi_err, ipi_recv)`.
#[cfg(feature = "ipc-census")]
pub fn wakelat_ipi() -> (u32, u32, u32) { scheduler::wakelat::ipi_read() }

#[cfg(feature = "ipc-census")]
pub fn wakelat_ipi_recv() { scheduler::wakelat::ipi_recv() }

/// `(tid, ready_site_tag, hart, b1, b2, b4, b8)`.
#[cfg(feature = "ipc-census")]
pub fn wakelat_worst() -> (u32, u32, u32, u32, u32, u32, u32) {
    scheduler::wakelat::worst()
}

pub use scheduler::classes;
pub use scheduler::{setup_stack_guard_pages, stack_guard_readback, stack_guard_addr};

pub use scheduler::{
    set_current_user_info, set_task_user_info, update_user_brk, update_user_mmap_low,
};

pub use task::{
    DEFAULT_PRIORITY, IDLE_PRIORITY, STACK_SIZE, MAX_TASKS,
    HARD_RT_PRIORITY, NET_POLL_PRIORITY,
    WATCHDOG_PRIORITY,
    RT_PRIORITY_THRESHOLD,
    WaitReason, SyscallFilter, TaskInit, SYSCALL_FILTER_MAX,
    UserRegs,
};

pub use driver::{
    driver_register, driver_set_mmio, driver_set_irq,
    driver_start,
    driver_on_crash_with_time, driver_check_health,
    driver_info, driver_count,
    driver_spawn_register,
    DriverState, DriverEntry, DriverDescriptor, MmioRegion,
};

pub use wait::{
    task_block, task_block_outcome, task_block_killable, task_block_unless_killed, current_task_killed, BlockOutcome,
    wake_expired_timers,
    wake_fast_ipc_server,
};
#[cfg(feature = "ktest")]
pub use wait::{ktest_take_tick_pass_max, ktest_wake_order, ktest_wake_order_reset};

/// Linux mmap area `[floor, ceiling)`. `sys_mmap` places mappings here, top-down, apart from the break.
pub fn user_mmap_area() -> (usize, usize) {
    (process::USER_MMAP_FLOOR, process::USER_MMAP_CEILING)
}

/// Where the current task's address space has the vDSO data page; the fixed base without one.
#[inline(always)]
pub fn current_vdso_base() -> usize {
    current_aspace().filter(|s| s.key() != 0).map_or(azos_abi::vdso::VDSO_USER_BASE, |s| s.vdso_base())
}

pub use process::{
    exec_user, exec_user_mem, MemSpec, take_current_task_exec_ctx, sret_to_user, ExecHandoff,
};
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
pub use process::note_clone_invariant;

/// Per-CPU vars for `setup_per_cpu_areas`. Attach every one for every CPU before the first task.
pub fn for_each_percpu_var(f: &mut dyn FnMut(&'static dyn azos_percpu::PerCpuVar)) {
    f(&scheduler::PER_CPU_QUEUES);
    f(&scheduler::rt::RT_CPU);
    f(&scheduler::timer_sleepers::TIMER_HEAPS);
}
