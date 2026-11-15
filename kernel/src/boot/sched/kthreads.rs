// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::*;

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
    azos_actuation::providers::start_tasks(super::super::blk_irq::enable_line, spawn_effect_loop);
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
    // Runtime canary: FAT32 claim waiters lend no priority (pi_owner.rs
    // `ClaimPi`; ktest `fat_claim_waiter_donates_to_owner`).
    if canary!("claim-no-donate") {
        azos_sync::pi_owner::canary_no_donate();
    }
}

fn rcu_callback_task(_: usize) {
    azos_sync::qsbr::callback_task()
}

/// Kconfig RCU_QSBR: the callback task, pinned to the lowest CPU outside
/// RCU_NOCBS_CPUS (every ISA). Arms the `rcu-free-no-grace` runtime canary.
pub(crate) fn create_rcu_callback_task() {
    if !azos_sync::qsbr::ON { return; }
    if canary!("rcu-free-no-grace") {
        azos_sync::qsbr::canary_free_without_grace();
    }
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
