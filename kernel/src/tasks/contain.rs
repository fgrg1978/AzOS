// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The worker that brings the writable shared file mappings down when containment starts and gives them back when it ends.
//! It is in the stop class: a real-time load on every other CPU must not keep a store from being refused.

use crate::kprintln;

fn contain_task(_: usize) {
    let mut applied = false;
    loop {
        azos_mm::contain::contain_serve(&mut applied, azos_caps::cap::degraded_active);
    }
}

/// On the lowest CPU outside the real-time set, or CPU 0 when that set is every CPU. Before any user task.
pub(crate) fn create_contain_task() {
    let isolated = azos_topology::get().map_or(0, |t| t.sched_config().isolcpus as usize);
    let cpu = azos_sync::qsbr_core::callback_cpu(azos_percpu::nr_cpu_ids(), azos_sync::qsbr::NOCBS_CPUS | isolated, azos_percpu::cpu_possible).unwrap_or(0);
    if !canary!("contain-hook-unset") {
        azos_caps::cap::set_degrade_edge_hook(azos_mm::contain::contain_edge);
    }
    let idx = azos_sched::task_create_affinity("contain", contain_task, 0, azos_sched::WATCHDOG_PRIORITY, cpu as i8);
    azos_sched::rt::exempt_from_band_cap(idx);
    kprintln!("[SCHED] Created contain task (stop class, CPU {})", cpu);
}
