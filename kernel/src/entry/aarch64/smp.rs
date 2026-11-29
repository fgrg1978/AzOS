// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! PSCI `CPU_ON` per DTB `cpu@` node, then the online readback and a cross-core SGI.

use core::sync::atomic::Ordering;
use azos_records::kprintln;

/// PSCI `CPU_ON` (or the spin table), then the `CORE_ONLINE` readback and a cross-core SGI. riscv64 has no equivalent proof.
pub(crate) fn wake_secondaries(num_cpus: usize) {
    let dtb_num_cpus = num_cpus;
    azos_console::uart::enable_smp_lock();
    kprintln!("[SMP] UART lock enabled");

    kprintln!("[SMP] Starting {} secondary hart(s) via PSCI CPU_ON or the spin table...", dtb_num_cpus - 1);
    // A secondary reads these with the MMU off. Clean to PoC and drop stale stack lines. A no-op on QEMU. Required on silicon.
    for cpu in 0..azos_percpu::nr_cpu_ids() {
        let top = crate::AZOS_SECONDARY_SP[cpu].load(core::sync::atomic::Ordering::Relaxed);
        if top != 0 {
            let stack = azos_mm::addr::phys_to_virt(top - crate::SECONDARY_STACK_SIZE);
            unsafe { azos_arch::cache::dcache_clean_and_invalidate(stack, crate::SECONDARY_STACK_SIZE) };
        }
    }
    unsafe {
        azos_arch::cache::dcache_clean(
            crate::AZOS_SECONDARY_SP.as_ptr() as usize,
            core::mem::size_of_val(&crate::AZOS_SECONDARY_SP),
        );
        let early = &crate::entry::aarch64::AZOS_EARLY_UART;
        azos_arch::cache::dcache_clean(early.as_ptr() as usize, core::mem::size_of_val(early));
    };
    #[cfg(feature = "hyp-cost-probe")]
    let cpu_on_start = azos_time::now();
    let tables = crate::entry::aarch64::boot_tables_digest();
    let online = unsafe { azos_sched::smp::wake_harts(dtb_num_cpus) };
    if online != dtb_num_cpus {
        azos_records::kwarn!("[SMP] WARNING: only {}/{} harts started — degraded to {} online CPU(s)",
            online, dtb_num_cpus, online);
    }
    azos_sched::smp::NUM_ONLINE_CPUS.store(online, Ordering::SeqCst);
    // Each of them notes its FEAT_BBM level as it comes up (`note_cpu_mpidr`);
    // until all have, the superpage promotion breaks before it makes.
    azos_arch::cpu::features::expect_cpus_bbm(online);
    if online < azos_sched::MAX_CPUS {
        let rescued = azos_sched::rebalance_from_offline_cpus(online, dtb_num_cpus);
        if rescued != 0 {
            kprintln!("[SMP] rescued {} task(s) off harts that never came up", rescued);
        }
    }

    // Bounded spin. A fixed delay flakes under load or pads the common case.
    {
        use azos_arch::{Cpu, ARCH};
        let deadline = ARCH.now_ticks().wrapping_add(azos_arch::timer::freq_hz().saturating_mul(2));
        for hart in 1..online {
            while !crate::entry::aarch64::CORE_ONLINE[hart].load(Ordering::Acquire) {
                if ARCH.now_ticks() >= deadline {
                    azos_records::kerr!("[SMP] FAILED: hart {} never published online \
                               (CORE_ONLINE timed out)", hart);
                    break;
                }
                ARCH.wait_for_interrupt();
            }
            if crate::entry::aarch64::CORE_ONLINE[hart].load(Ordering::Acquire) {
                #[cfg(feature = "hyp-cost-probe")]
                if hart == 1 {
                    crate::entry::aarch64::ext::hyp_cost::cpu_on_online(azos_time::now() - cpu_on_start);
                }
                let mpidr = crate::entry::aarch64::CORE_MPIDR[hart].load(Ordering::Acquire);
                let got_id = crate::entry::aarch64::CORE_HART_ID[hart].load(Ordering::Acquire);
                kprintln!("[SMP] hart {} online: MPIDR_EL1={:#x} current_cpu_id()={}",
                    hart, mpidr, got_id);
                // boot.S's canary (b) (drop its TPIDR_EL1 write) passes this line and fails the TTBR and CPACR readbacks.
                if got_id != hart as u64 {
                    azos_records::kerr!("[SMP] FAILED: hart {} current_cpu_id() reported {} \
                               (TPIDR_EL1 not set to this core's own id)", hart, got_id);
                }

                // Bits [11:0] (CnP) are masked off. TTBR1 must be the kernel table, not the boot alias. TTBR0 is the device-only root.
                let got_ttbr0 = crate::entry::aarch64::CORE_TTBR0[hart].load(Ordering::Acquire);
                let got_ttbr1 = crate::entry::aarch64::CORE_TTBR1[hart].load(Ordering::Acquire);
                let want_ttbr0 = crate::entry::aarch64::SECONDARY_TTBR0_PA.load(Ordering::Acquire) as u64;
                let want_ttbr1 = azos_mm::vmm::kernel_pagetable() as u64;
                let ttbr0_ok = (got_ttbr0 & !0xFFF) == (want_ttbr0 & !0xFFF);
                let ttbr1_ok = (got_ttbr1 & !0xFFF) == (want_ttbr1 & !0xFFF);
                kprintln!("[SMP] hart {} TTBR0_EL1={:#x} TTBR1_EL1={:#x}",
                    hart, got_ttbr0, got_ttbr1);
                if !ttbr0_ok {
                    azos_records::kerr!("[SMP] FAILED: hart {} TTBR0_EL1={:#x}, expected the \
                               device-only root {:#x}", hart, got_ttbr0, want_ttbr0);
                }
                if !ttbr1_ok {
                    azos_records::kerr!("[SMP] FAILED: hart {} TTBR1_EL1={:#x}, expected the \
                               kernel page table {:#x} (still the boot alias?)",
                               hart, got_ttbr1, want_ttbr1);
                }
                let got_tcr = crate::entry::aarch64::CORE_TCR[hart].load(Ordering::Acquire);
                let want_tcr = azos_arch::mmu::setup::TCR_BOOT_VALUE.load(Ordering::Acquire);
                if got_tcr != want_tcr {
                    azos_records::kerr!("[SMP] FAILED: hart {} TCR_EL1={:#x}, expected the boot CPU's {:#x}",
                        hart, got_tcr, want_tcr);
                }

                // The periodic timer was armed just before `CORE_ONLINE`, so a few ticks should already be close.
                const MIN_TICKS: u64 = 3;
                let tick_deadline = ARCH.now_ticks()
                    .wrapping_add(azos_arch::timer::freq_hz().saturating_mul(2));
                while crate::entry::aarch64::TICK_PER_HART[hart].load(Ordering::Acquire) < MIN_TICKS {
                    if ARCH.now_ticks() >= tick_deadline {
                        break;
                    }
                    ARCH.wait_for_interrupt();
                }
                let ticks = crate::entry::aarch64::TICK_PER_HART[hart].load(Ordering::Acquire);
                if ticks < MIN_TICKS {
                    azos_records::kerr!("[SMP] FAILED: hart {} took only {} tick(s), expected >= {}",
                        hart, ticks, MIN_TICKS);
                } else {
                    kprintln!("[SMP] hart {} took {} ticks (>= {})", hart, ticks, MIN_TICKS);
                }
            }
        }
    }

    // CPACR_EL1.FPEN must read 0b01. Left at 0b11, user FP never traps and is never saved.
    if crate::entry::aarch64::boot_tables_digest() != tables {
        azos_records::kerr!("[SMP] FAILED: a secondary wrote the boot identity tables while they were live");
    }
    for hart in 0..online {
        let cpacr = crate::entry::aarch64::CORE_CPACR[hart].load(Ordering::Acquire);
        let fpen = (cpacr >> 20) & 0b11;
        if fpen == 0b01 {
            kprintln!("[FP] hart {} CPACR_EL1.FPEN=0b01: EL0 FP traps (lazy save)", hart);
        } else {
            azos_records::kerr!("[FP] FAILED: hart {} CPACR_EL1={:#x} (FPEN={:#04b}), expected FPEN=0b01",
                hart, cpacr, fpen);
        }
    }

    if online > 1 {
        use azos_arch::{Cpu, Interrupts, ARCH};
        let target_hart = 1usize;
        let before = crate::entry::aarch64::SGI_RECEIVED[target_hart].load(Ordering::Acquire);
        kprintln!("[SGI] hart 0 sending SGI 0 to hart {}...", target_hart);
        ARCH.send_ipi(target_hart);
        let deadline = ARCH.now_ticks().wrapping_add(azos_arch::timer::freq_hz().saturating_mul(2));
        loop {
            let now_count = crate::entry::aarch64::SGI_RECEIVED[target_hart].load(Ordering::Acquire);
            if now_count > before { break; }
            if ARCH.now_ticks() >= deadline {
                azos_records::kerr!("[SGI] FAILED: hart 0 sent SGI 0 to hart {} — never received \
                           ({} == {})", target_hart, now_count, before);
                break;
            }
            ARCH.wait_for_interrupt();
        }
        let after = crate::entry::aarch64::SGI_RECEIVED[target_hart].load(Ordering::Acquire);
        if after > before {
            kprintln!("[SGI] sent by hart 0, received by hart {}: count={}",
                target_hart, after);
        }
    }
}
