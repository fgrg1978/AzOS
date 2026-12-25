// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_arch::irq::gic;
use azos_arch::ArchEntry;
use core::sync::atomic::Ordering;

/// The [`shared`](azos_arch::cpu::features::shared) extensions this build uses. IESB has no Kconfig policy.
const SELECTED: u64 = {
    use azos_arch::cpu::features::shared::*;
    use azos_arch_api::isa::aarch64 as p;
    let policies = [
        (p::LSE, LSE), (p::WFXT, WFXT), (p::TLBIRANGE, TLBIRANGE), (p::RNG, RNG), (p::PAN, PAN),
        (p::SPECRES, SPECRES | SPECRES2), (p::MPAM, MPAM), (p::PMU, PMU),
    ];
    let mut m = IESB | if azos_limits::A64_BTI_ENFORCE && p::BTI.allowed() { BTI } else { 0 };
    let mut i = 0;
    while i < policies.len() {
        if policies[i].0.allowed() {
            m |= policies[i].1;
        }
        i += 1;
    }
    m
};

/// A predictor keyed by `SCXTNUM_EL0`, which every CPU needs once the boot CPU chose it for Domain changes. Past the last bit of
/// [`shared`](azos_arch::cpu::features::shared).
const SCXT: u64 = azos_arch::cpu::features::shared::PMU << 1;

pub struct Entry;

impl ArchEntry for Entry {
    type Firmware = crate::boot_hooks::Firmware;
    type DeviceTree = azos_dtb::DtbInfo;
    type IrqController = azos_dtb::IrqController;
    type IrqTriggers = azos_dtb::IrqTriggers;
    const THREADS_KERNEL_LINES: bool = true;
    fn kernel_line_bottom_half(&self, line: u32) { crate::entry::aarch64::irq::kernel_line_bottom_half(line) }
    const PAGE_TABLES: &'static str = "aarch64 3-level page tables";
    #[inline(always)]
    fn pre_console(&self, fw_table: usize, dt: Option<&azos_dtb::DtbInfo>) { crate::boot_hooks::pre_console(fw_table, dt) }
    #[inline(always)]
    fn trap_init(&self) { crate::boot_hooks::trap_init() }
    #[inline(always)]
    fn boot_banner(&self, hart_id: usize, fw_table: usize) { crate::boot_hooks::boot_banner(hart_id, fw_table) }
    #[inline(always)]
    fn firmware_table(&self, hart_id: usize, fw_table: usize, dt: Option<azos_dtb::DtbInfo>)
        -> Self::Firmware
    {
        crate::boot_hooks::firmware_table(hart_id, fw_table, dt)
    }
    #[inline(always)]
    fn kernel_cmdline(&self, fw_table: usize, out: &mut [u8]) -> Option<usize> {
        crate::boot_hooks::kernel_cmdline(fw_table, out)
    }
    fn irqchip_probe(&self, fw: &Self::Firmware) { crate::boot_hooks::irqchip_probe(fw) }
    #[inline(always)]
    fn timer_probe(&self, fw: &Self::Firmware) { crate::boot_hooks::timer_probe(fw) }
    #[inline(always)]
    fn cpu_features(&self, fw: &Self::Firmware) { crate::boot_hooks::cpu_features(fw) }
    #[inline(always)]
    fn firmware_memory(&self, fw: &Self::Firmware) -> azos_arch::FirmwareMemory {
        crate::boot_hooks::firmware_memory(fw)
    }
    #[inline(always)]
    fn pmm_floor(&self, mem_start: usize, mem_size: usize, image_start_pa: usize, image_end_pa: usize) -> usize {
        crate::boot_hooks::pmm_floor(mem_start, mem_size, image_start_pa, image_end_pa)
    }
    #[inline(always)]
    fn irq_trigger_controller(&self) -> Option<azos_dtb::IrqController> {
        crate::boot_hooks::irq_trigger_controller()
    }
    #[inline(always)]
    fn firmware_done(&self, fw_table: usize, num_cpus: usize) { crate::boot_hooks::firmware_done(fw_table, num_cpus) }
    #[inline(always)]
    fn kernel_mmio_windows(&self) -> impl Iterator<Item = (usize, usize)> {
        azos_arch::ext::board_map::kernel_mmio_windows()
    }
    #[inline(always)]
    fn mmu_enabled(&self) { crate::boot_hooks::mmu_enabled() }
    #[inline(always)]
    fn text_final(&self) { crate::boot_hooks::guard_kernel_text() }
    #[inline(always)]
    fn restrict_low_half(&self) { crate::boot_hooks::restrict_low_half() }
    #[inline(always)]
    fn verify_guards(&self) { crate::boot_hooks::verify_guards() }
    #[inline(always)]
    fn post_heap(&self, heap_start: usize, kernel_end_aligned: usize) {
        crate::boot_hooks::post_heap(heap_start, kernel_end_aligned)
    }
    #[inline(always)]
    fn timebase_hz(&self) -> u64 { crate::boot_hooks::timebase_hz() }
    #[inline(always)]
    fn irqchip_init(&self, hart_id: usize, fw_table: usize) { crate::boot_hooks::irqchip_init(hart_id, fw_table) }
    #[inline(always)]
    fn irq_enable_early(&self) { crate::boot_hooks::irq_enable_early() }
    #[inline(always)]
    fn console_irq(&self, hart_id: usize, fw_table: usize) { crate::boot_hooks::console_irq(hart_id, fw_table) }
    #[inline(always)]
    fn irq_triggers(&self, triggers: Option<azos_dtb::IrqTriggers>) {
        crate::boot_hooks::irq_triggers(triggers)
    }
    #[inline(always)]
    fn msi_hooks(&self) -> azos_arch_api::MsiHooks { crate::boot_hooks::msi_hooks() }
    #[inline(always)]
    fn irq_routing_init(&self, hart_id: usize) { crate::boot_hooks::irq_routing_init(hart_id) }
    #[inline(always)]
    fn smp_probe(&self, fw_table: usize) { crate::boot_hooks::smp_probe(fw_table) }
    #[inline(always)]
    fn timer_init(&self) { crate::boot_hooks::timer_init() }
    #[inline(always)]
    fn boot_selftests(&self) { crate::entry::aarch64::ext::selftests::boot_selftests() }

    #[inline(always)]
    fn map_late_mmio(&self) {
        crate::boot_hooks::arch_map_late_mmio()
    }

    #[inline(always)]
    fn boot_patch(&self, text_start: usize, text_end: usize) {
        crate::entry::aarch64::ext::pan_patch::patch(text_start, text_end);
        crate::boot::spin_patch::patch(text_start, text_end)
    }
    fn cpu_commitments(&self) -> (u64, u64) {
        use azos_arch::ext::qos;
        let regs = azos_arch::cpu::features::read_id_regs();
        let pauth = if azos_arch_api::isa::aarch64::PAUTH.allowed() { regs.pauth_algorithm() } else { 0 };
        let scxt = if qos::scxt_selected() && qos::csv2(regs.pfr0) >= 2 { SCXT } else { 0 };
        (pauth, regs.shared_features() & SELECTED | scxt)
    }

    /// The mitigations from bit 0, the errata from bit 8. Each CPU applies its own, and one that a `require` leaves open stops the
    /// machine by itself (`azos_spec_apply`).
    fn open_defects(&self) -> (u64, bool) {
        use azos_arch::ext::mitigations as m;
        let pol = m::policies();
        let r = m::decide(&m::probe_with_firmware(&pol), &pol);
        (azos_arch_api::vuln::open_mask(r.rows()) | crate::boot_hooks::open_errata() << 8, r.refusal(&pol).is_some())
    }

    fn wake_secondaries(&self, num_cpus: usize) {
        crate::entry::aarch64::smp::wake_secondaries(num_cpus)
    }

    #[inline(always)]
    fn enter_scheduler(&self, hart_id: usize) -> ! {
        crate::boot_hooks::arch_enter_scheduler(hart_id)
    }

    /// Broadcast `TLBI ...IS` reaches every PE, so there is no scan set to join. The resident monitor pins this PE here, after its last write to the translation controls.
    #[inline(always)]
    fn secondary_tlb_online(&self, cpu: usize) {
        #[cfg(feature = "hyp-monitor")]
        crate::entry::aarch64::ext::hyp_monitor::pin_secondary(cpu);
        #[cfg(not(feature = "hyp-monitor"))]
        let _ = cpu;
    }

    /// The redistributor is this PE's MPIDR affinity, not the hart index. GICv2 has none: `secondary_init` returns 0. `CNTKCTL_EL1` and `TPIDRRO_EL0` are per PE.
    #[inline(always)]
    fn secondary_irq_init(&self, cpu: usize) {
        let rd_base = azos_arch::smp::secondary_init();
        crate::boot_hooks::its_attach_cpu(cpu, rd_base);
        gic::enable_ppi_at(rd_base, 0);
        gic::enable_ppi_at(rd_base, crate::entry::aarch64::timer_ppi());
        if azos_arch::pmu::irq() != 0 {
            gic::enable_ppi_at(rd_base, azos_arch::pmu::irq());
        }
        azos_arch::sysregs::init_el0_state();
        azos_arch::cpu::features::init_ras();
        // PMUv3 is per PE.
        azos_arch::pmu::start_this_cpu();
    }

    /// `CNTV_CTL_EL0` and `CNTV_CVAL_EL0` are banked per PE.
    #[inline(always)]
    fn secondary_timer_init(&self, _cpu: usize) {
        if crate::entry::aarch64::TICK_ARMED.load(Ordering::Relaxed) {
            crate::entry::aarch64::irq::arm_periodic_timer();
        }
    }

    /// `CORE_ONLINE` is Release after the Relaxed MPIDR and hart-id stores, so one Acquire on the boot CPU sees them. The hart id is a fresh `MRS TPIDR_EL1`, not the argument.
    /// boot.S's canary (b) drops `msr TPIDR_EL1` and still passes this readback: `secondary_main` already rewrote `TPIDR_EL1`. It fails the TTBR0/TTBR1 and CPACR_EL1 readbacks.
    #[inline(always)]
    fn secondary_publish_online(&self, cpu: usize) {
        let mpidr_raw = azos_arch::cpu::read_mpidr().raw;
        azos_arch::cpu::note_cpu_mpidr(cpu, mpidr_raw);
        if let Some(slot) = crate::entry::aarch64::CORE_MPIDR.get(cpu) {
            slot.store(mpidr_raw, Ordering::Relaxed);
        }
        if let Some(slot) = crate::entry::aarch64::CORE_HART_ID.get(cpu) {
            slot.store(azos_sched::smp::current_cpu_id() as u64, Ordering::Relaxed);
        }
        if let Some(slot) = crate::entry::aarch64::CORE_ONLINE.get(cpu) {
            slot.store(true, Ordering::Release);
        }
    }

    #[inline(always)]
    fn vdso_counter_scale(&self) -> Option<(u64, u64, u64)> {
        Some((0, 0, azos_arch::timer::counter_to_ticks_mult()))
    }

    fn vdso_clock(&self) -> Option<(u64, u64)> {
        let hz = crate::entry::aarch64::VDSO_TIMEBASE_HZ.load(Ordering::Relaxed);
        let now = azos_time::now();
        if now != 0 && hz >= 1000 {
            Some((crate::entry::aarch64::TICK_COUNT.load(Ordering::Relaxed), now / (hz / 1000)))
        } else {
            None
        }
    }
}
