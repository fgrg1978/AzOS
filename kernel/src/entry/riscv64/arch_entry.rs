// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use azos_arch::{cpu, ArchEntry};

pub struct Entry;

impl ArchEntry for Entry {
    type Firmware = crate::boot_hooks::Firmware;
    type DeviceTree = azos_dtb::DtbInfo;
    type IrqController = azos_dtb::IrqController;
    type IrqTriggers = azos_dtb::IrqTriggers;
    const THREADS_KERNEL_LINES: bool = true;
    fn kernel_line_bottom_half(&self, line: u32) { crate::entry::riscv64::irq::kernel_line_bottom_half(line) }
    const PAGE_TABLES: &'static str = "Sv39 page tables";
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
    fn irq_trigger_controller(&self) -> Option<azos_dtb::IrqController> {
        crate::boot_hooks::irq_trigger_controller()
    }
    #[inline(always)]
    fn firmware_done(&self, fw_table: usize, num_cpus: usize) { crate::boot_hooks::firmware_done(fw_table, num_cpus) }
    #[inline(always)]
    fn kernel_mmio_windows(&self) -> impl Iterator<Item = (usize, usize)> {
        crate::entry::riscv64::board_map::kernel_mmio_windows()
    }
    #[inline(always)]
    fn mmu_enabled(&self) { crate::boot_hooks::mmu_enabled() }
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
    fn boot_selftests(&self) { crate::boot_hooks::boot_selftests() }

    #[inline(always)]
    fn map_late_mmio(&self) {
        crate::boot_hooks::arch_map_late_mmio()
    }

    #[inline(always)]
    fn boot_patch(&self, text_start: usize, text_end: usize) {
        crate::boot::spin_patch::patch(text_start, text_end)
    }
    fn cpu_commitments(&self) -> (u64, u64) {
        let mut have = azos_arch::ext::commit::selected_on_this_hart();
        // Canary `canary=rv-last-hart-lacks-ext`: the last hart does not run one selected extension.
        let cpu = { use azos_arch::Cpu as _; azos_arch::ARCH.percpu_base() };
        if canary!("rv-last-hart-lacks-ext") && cpu != crate::boot::BOOT_CPU && cpu + 1 == azos_percpu::nr_cpu_ids() {
            have &= have.wrapping_sub(1);
        }
        // The vector save area is sized from the boot hart's `vlenb`. A hart whose vector unit must stay off has none to offer.
        let vector = azos_arch::cpu::errata::vector_allowed(crate::boot_hooks::this_core());
        (if vector { azos_arch::fp::vlen_commitment() as u64 } else { 0 }, have)
    }

    fn open_defects(&self) -> (u64, bool) {
        (azos_arch_api::vuln::open_mask([("ghostwrite", azos_arch::cpu::errata::ghostwrite(crate::boot_hooks::this_core()))]), false)
    }

    fn wake_secondaries(&self, num_cpus: usize) {
        crate::entry::riscv64::smp::wake_secondaries(num_cpus)
    }

    #[inline(always)]
    fn enter_scheduler(&self, hart_id: usize) -> ! {
        crate::boot_hooks::arch_enter_scheduler(hart_id)
    }

    /// A hart that was not started must still be in the shootdown scan before it publishes a root.
    #[inline(always)]
    fn secondary_tlb_online(&self, cpu: usize) {
        if !azos_arch::tlb::note_hart_online(cpu) {
            use azos_arch::{Cpu, ARCH};
            ARCH.halt();
        }
    }

    /// OpenSBI leaves the S-context threshold at 7. Every hart claims `SEIE`: a ring-3 line is pinned to one hart.
    #[inline(always)]
    fn secondary_irq_init(&self, cpu: usize) {
        azos_irq::irqchip::init(cpu as u32);
        let sie = cpu::read_sie();
        #[cfg(not(feature = "irq-secondary-seie-canary"))]
        cpu::write_sie(sie | cpu::SIE_STIE | cpu::SIE_SSIE | cpu::SIE_SEIE);
        // SEIE stays clear, so a ring-3 line routed here is never taken.
        #[cfg(feature = "irq-secondary-seie-canary")]
        cpu::write_sie(sie | cpu::SIE_STIE | cpu::SIE_SSIE);
        azos_irq::user_irq::hart_ready(cpu as u32);
        azos_arch::pmu::start_this_cpu();
        azos_arch::ext::senvcfg::init_this_hart();
        crate::boot_hooks::misaligned_hart_init(cpu);
        if !azos_arch::mmu::svadu_hart_init(azos_arch::firmware::ask_pte_ad_update) {
            azos_records::kwarn!("[MM] WARNING: cpu {} refused the hardware A/D update: every CPU uses the software one", cpu);
        }
    }

    #[inline(always)]
    fn secondary_timer_init(&self, cpu: usize) {
        azos_time::set_next_tick(cpu as u32);
    }

    /// `hart_start`'s return is the readback. There is no per-hart online flag.
    #[inline(always)]
    fn secondary_publish_online(&self, _cpu: usize) {}

    #[inline(always)]
    fn vdso_counter_scale(&self) -> Option<(u64, u64, u64)> {
        // `None` where `rdtime` traps.
        let native = !cfg!(feature = "vdso-force-syscall") && azos_arch::cpu::time_readable();
        native.then_some((0, 0, azos_arch::timer::counter_to_ticks_mult()))
    }

    fn vdso_clock(&self) -> Option<(u64, u64)> {
        let now = azos_time::now();
        Some((azos_actuation::watchdog::ticks(), now / (azos_time::TIMER_FREQ / 1000)))
    }
}
