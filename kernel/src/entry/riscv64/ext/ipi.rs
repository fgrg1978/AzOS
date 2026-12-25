// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_arch::{ipi, ArchPlatform as _, Interrupts as _, ARCH};
use core::sync::atomic::Ordering;

// With an identity reserved (Kconfig `RV_IPI_IMSIC`, a machine with an IMSIC), a wake of every CPU and the three remote
// fences ask the firmware nothing. Canary `canary=ipi-firmware-forced`.
azos_ktest::ktest_late! {
    fn rv_ipis_leave_the_firmware() {
        if !ipi::reserved() {
            return azos_ktest::skip!("no IMSIC identity for IPIs");
        }
        if azos_percpu::online().weight() < 2 {
            return azos_ktest::skip!("one CPU: nothing is remote");
        }
        static PAGE: u64 = 0;
        let before = ipi::FIRMWARE_CALLS.load(Ordering::Relaxed);
        for cpu in azos_percpu::online().iter() {
            ARCH.send_ipi(cpu);
        }
        ARCH.flush_tlb_page_all(&raw const PAGE as usize & !(azos_arch::PAGE_SIZE - 1));
        ARCH.icache_sync_all();
        if ipi::FIRMWARE_CALLS.load(Ordering::Relaxed) != before {
            return Err("an IPI or a remote fence went to the firmware");
        }
        Ok(())
    }
}
