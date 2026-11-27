// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use core::sync::atomic::Ordering;
use azos_records::kprintln;

pub(crate) fn wake_secondaries(num_cpus: usize) {

    azos_console::uart::enable_smp_lock();
    kprintln!("[SMP] UART lock enabled");

    {
        kprintln!("[SMP] Starting {} secondary harts via SBI HSM...", num_cpus - 1);
        let online = unsafe { azos_sched::smp::wake_harts(num_cpus) };
        if online != num_cpus {
            azos_records::kwarn!(
                "[SMP] WARNING: only {}/{} harts started — degraded to {} online CPU(s)",
                online, num_cpus, online
            );
        }
        azos_sched::smp::NUM_ONLINE_CPUS.store(online, Ordering::SeqCst);

        // Drain every queue above `online`. Tasks are pinned past `num_cpus`, so
        // `online == num_cpus` still leaves work on harts that never started.
        if online < azos_sched::MAX_CPUS {
            azos_sched::rebalance_from_offline_cpus(online, num_cpus);
        }
    }
}
