// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use core::sync::atomic::{AtomicUsize, Ordering};
use azos_records::kprintln;

/// The `satp` `_secondary_start` installs before its stack or any Rust: the kernel root. 0 parks the hart.
#[unsafe(no_mangle)]
pub static AZOS_RV64_KERNEL_SATP: AtomicUsize = AtomicUsize::new(0);

// boot.S indexes `AZOS_HART_SATP` by a CPU id it checked against `MAX_HARTS`.
const _: () = assert!(crate::MAX_HARTS <= azos_arch::tlb::TLB_MAX_HARTS);

/// Boot hart, right after paging on, before any `hart_start`. Canary
/// `secondary-boot-root`: a slid boot hands out the boot root instead.
pub(crate) fn publish_kernel_satp() {
    let satp = if canary!("secondary-boot-root") && azos_arch::mmu::kaslr::image_slid() {
        azos_arch::mmu::kaslr::AZOS_RV64_BOOT_SATP.load(Ordering::Relaxed) as usize
    } else {
        azos_arch::cpu::read_satp()
    };
    AZOS_RV64_KERNEL_SATP.store(satp, Ordering::Relaxed);
}

#[cfg(feature = "ktest")]
static ENTRY_SATP: [AtomicUsize; crate::MAX_HARTS] = [const { AtomicUsize::new(usize::MAX) }; crate::MAX_HARTS];

/// A CPU's first Rust step in `_secondary_start`: the root its entry left it on.
#[inline(always)]
pub(crate) fn note_entry_satp(cpu: usize) {
    #[cfg(feature = "ktest")]
    if let Some(slot) = ENTRY_SATP.get(cpu) {
        slot.store(azos_arch::cpu::read_satp(), Ordering::Release);
    }
    let _ = cpu;
}

/// Hart ids the boot left out, `+ 1`; 0 ends the list.
static DROPPED: [AtomicUsize; crate::MAX_HARTS] = [const { AtomicUsize::new(0) }; crate::MAX_HARTS];

/// Boot hart, while the console is up and the decision log is not.
pub(crate) fn note_dropped_harts(harts: &[u64]) {
    for (slot, &hart) in DROPPED.iter().zip(harts) {
        azos_records::kerr!("[SMP] hart {} refused: its device-tree ISA lacks an extension this kernel requires: it stays offline", hart);
        slot.store(hart as usize + 1, Ordering::Relaxed);
    }
}

/// Refused from the device tree, never started. Such a hart has no CPU number, so its id is the value.
fn record_dropped_harts() {
    for hart in DROPPED.iter().map(|s| s.load(Ordering::Relaxed)).take_while(|&h| h != 0) {
        azos_decision::numbers::record_cpu_refused(azos_decision::Verdict::Refuse, u32::MAX, azos_decision::numbers::CpuFact::NeverStarted, 0, hart as u64 - 1);
    }
}

pub(crate) fn wake_secondaries(num_cpus: usize) {
    record_dropped_harts();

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

// Every online secondary reached Rust on the kernel root, never on the boot
// root or Bare, and at least one did. The boot CPU's slot is skipped: its
// resume also enters `_secondary_start`. Canary: `canary=secondary-boot-root`
// (a slid boot); this test alone goes not ok.
#[cfg(feature = "ktest")]
azos_ktest::ktest_late! {
    fn rv_secondary_leaves_boot_root() {
        if azos_percpu::possible().weight() < 2 {
            return azos_ktest::skip!("one CPU: no secondary to check");
        }
        let kernel = azos_arch::mmu::make_satp(azos_mm::vmm::kernel_pagetable(), 0);
        let mut seen = 0;
        for (cpu, slot) in ENTRY_SATP.iter().enumerate().filter(|&(cpu, _)| cpu != crate::boot::BOOT_CPU) {
            match slot.load(Ordering::Acquire) {
                usize::MAX if azos_percpu::cpu_online(cpu) => return Err("an online secondary never reached Rust"),
                usize::MAX => {}
                satp if satp == kernel => seen += 1,
                _ => return Err("a secondary reached Rust on a root other than the kernel root"),
            }
        }
        if seen == 0 {
            return Err("no secondary reached Rust");
        }
        Ok(())
    }
}

// The boot probed satp and every online hart takes the mode the kernel runs, which stays within the cap and the
// layout. The live `satp` and a freshly built word both name it.
#[cfg(feature = "ktest")]
azos_ktest::ktest_late! {
    fn rv_satp_mode_is_probed_and_taken() {
        use azos_arch::mmu::satp;
        let active = satp::active();
        let Some(all) = satp::supported() else {
            return Err("no hart ran the satp mode probe");
        };
        if all < active {
            return Err("a hart that does not take the active satp mode joined");
        }
        if active > satp::CAP || active > satp::LAYOUT_MAX {
            return Err("the active satp mode is past the cap or the layout");
        }
        if azos_arch::cpu::read_satp() >> 60 != active.bits() {
            return Err("the live satp names another mode");
        }
        if azos_arch::mmu::make_satp(azos_mm::vmm::kernel_pagetable(), 0) >> 60 != active.bits() {
            return Err("a built satp word names another mode");
        }
        Ok(())
    }
}
