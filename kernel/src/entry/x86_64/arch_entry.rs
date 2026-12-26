// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use azos_arch::ArchEntry;

pub struct Entry;

impl ArchEntry for Entry {
    type Firmware = ();
    type DeviceTree = azos_dtb::DtbInfo;
    type IrqController = azos_dtb::IrqController;
    type IrqTriggers = azos_dtb::IrqTriggers;
    const PAGE_TABLES: &'static str = "x86-64 4-level page tables, 5 under LA57";
    /// COM1 is port I/O.
    const CONSOLE_MMIO: bool = false;
    /// The PCI and virtio lines are level and masked while they are served. The ISA ones (COM1, PS/2) are edge, which the IOAPIC loses
    /// under a mask, and stay open instead (`IrqChip::loses_masked_edge`).
    const THREADS_KERNEL_LINES: bool = true;
    fn kernel_line_bottom_half(&self, line: u32) { crate::entry::x86_64::irq::kernel_line_bottom_half(line) }

    fn pre_console(&self, fw_table: usize, dt: Option<&azos_dtb::DtbInfo>) { crate::boot_hooks::pre_console(fw_table, dt) }
    fn trap_init(&self) { crate::boot_hooks::trap_init() }
    fn boot_banner(&self, hart_id: usize, fw_table: usize) { crate::boot_hooks::boot_banner(hart_id, fw_table) }
    fn firmware_table(&self, hart_id: usize, fw_table: usize, dt: Option<azos_dtb::DtbInfo>)
        -> Self::Firmware
    {
        crate::boot_hooks::firmware_table(hart_id, fw_table, dt)
    }
    fn kernel_cmdline(&self, fw_table: usize, out: &mut [u8]) -> Option<usize> {
        crate::boot_hooks::kernel_cmdline(fw_table, out)
    }
    fn boot_partition(&self) -> Option<azos_arch_api::BootPartition> { crate::boot_hooks::boot_partition() }
    fn irqchip_probe(&self, fw: &Self::Firmware) { crate::boot_hooks::irqchip_probe(fw) }
    fn timer_probe(&self, fw: &Self::Firmware) { crate::boot_hooks::timer_probe(fw) }
    fn cpu_features(&self, fw: &Self::Firmware) { crate::boot_hooks::cpu_features(fw) }
    fn firmware_memory(&self, fw: &Self::Firmware) -> azos_arch::FirmwareMemory {
        crate::boot_hooks::firmware_memory(fw)
    }
    fn irq_trigger_controller(&self) -> Option<azos_dtb::IrqController> {
        crate::boot_hooks::irq_trigger_controller()
    }
    fn firmware_done(&self, fw_table: usize, num_cpus: usize) { crate::boot_hooks::firmware_done(fw_table, num_cpus) }
    fn pmm_floor(&self, mem_start: usize, mem_size: usize, image_start_pa: usize, image_end_pa: usize) -> usize {
        crate::boot_hooks::pmm_floor(mem_start, mem_size, image_start_pa, image_end_pa)
    }
    fn reserve_firmware_table(&self, fw_table: usize) { crate::boot_hooks::reserve_firmware_table(fw_table) }
    fn kernel_mmio_windows(&self) -> impl Iterator<Item = (usize, usize)> {
        crate::boot_hooks::kernel_mmio_windows()
    }
    fn mmu_enabled(&self) { crate::boot_hooks::mmu_enabled() }
    fn restrict_low_half(&self) { crate::boot_hooks::restrict_low_half() }
    fn verify_guards(&self) { crate::boot_hooks::verify_guards() }
    fn post_heap(&self, heap_start: usize, kernel_end_aligned: usize) {
        crate::boot_hooks::post_heap(heap_start, kernel_end_aligned)
    }
    fn timebase_hz(&self) -> u64 { crate::boot_hooks::timebase_hz() }
    fn irqchip_init(&self, hart_id: usize, fw_table: usize) { crate::boot_hooks::irqchip_init(hart_id, fw_table) }
    fn irq_enable_early(&self) { crate::boot_hooks::irq_enable_early() }
    fn console_irq(&self, hart_id: usize, fw_table: usize) { crate::boot_hooks::console_irq(hart_id, fw_table) }
    fn irq_triggers(&self, triggers: Option<azos_dtb::IrqTriggers>) {
        crate::boot_hooks::irq_triggers(triggers)
    }
    fn msi_hooks(&self) -> azos_arch_api::MsiHooks { crate::boot_hooks::msi_hooks() }
    fn irq_routing_init(&self, hart_id: usize) { crate::boot_hooks::irq_routing_init(hart_id) }
    fn smp_probe(&self, fw_table: usize) { crate::boot_hooks::smp_probe(fw_table) }
    fn timer_init(&self) { crate::boot_hooks::timer_init() }
    fn boot_selftests(&self) { crate::boot_hooks::boot_selftests() }

    fn map_late_mmio(&self) {
        crate::boot_hooks::arch_map_late_mmio()
    }

    /// No `SpinWait` probe site is linked, so the rewrite finds none.
    fn boot_patch(&self, text_start: usize, text_end: usize) {
        crate::boot::spin_patch::patch(text_start, text_end)
    }
    fn cpu_commitments(&self) -> (u64, u64) {
        // The enabled FP state sizes and lays out every saved one, and XSAVEOPT saves it;
        // PCID and INVPCID key the address space switch. A `require`d SMEP, SMAP or UMIP is a guard every CPU must have.
        use azos_arch_api::isa::x86_64 as p;
        let mut f = azos_arch::cpu::features::detect();
        f.smap &= !(canary!("x86-ap-smap-absent") && ap_is_last());
        let guards = azos_arch::cpu::guards::required_present(&azos_arch::cpu::guards::user_guards(&f, p::SMEP, p::SMAP, p::UMIP));
        (azos_arch::fp::enabled_bytes_this_cpu() as u64,
         f.pcid as u64 | (f.invpcid as u64) << 1 | guards << 2 | (p::XSAVEOPT.gate(f.xsaveopt) as u64) << 5)
    }

    /// From this CPU's own CPUID and MSRs; every CPU applies the boot CPU's plan.
    fn open_defects(&self) -> (u64, bool) {
        azos_arch::ext::mitigations::exposure_this_cpu(&crate::boot_hooks::mitigation_policies())
    }

    fn wake_secondaries(&self, num_cpus: usize) {
        crate::boot_hooks::arch_wake_secondaries(num_cpus)
    }

    fn enter_scheduler(&self, hart_id: usize) -> ! {
        crate::boot_hooks::arch_enter_scheduler(hart_id)
    }

    /// No broadcast TLB invalidate. A CPU that only runs kernel tasks never has its CR3 written by the switch, so it joins here.
    fn secondary_tlb_online(&self, cpu: usize) {
        // Runtime canary `x86-tlb-join-skip`: the scan bound only.
        let joined = if canary!("x86-tlb-join-skip") {
            azos_arch::tlb::note_hart_online(cpu)
        } else {
            azos_arch::tlb::join(cpu)
        };
        if !joined {
            use azos_arch::{Cpu, ARCH};
            ARCH.halt();
        }
    }

    fn secondary_irq_init(&self, cpu: usize) {
        azos_arch::irq::apic::init_local(cpu);
        crate::entry::x86_64::ext::mca::start_this_cpu(cpu);
        crate::entry::x86_64::ext::pv::start_this_cpu(cpu);
        azos_arch::pmu::start_this_cpu();
        azos_irq::user_irq::hart_ready(cpu as u32);
    }

    fn secondary_timer_init(&self, _cpu: usize) {
        azos_arch::timer::init_local();
        if crate::entry::x86_64::irq::TICK_ARMED.load(core::sync::atomic::Ordering::Relaxed) {
            crate::entry::x86_64::irq::arm_periodic_timer();
        }
    }

    fn secondary_publish_online(&self, cpu: usize) {
        #[cfg(feature = "ktest")]
        crate::entry::x86_64::smp::note_joined(cpu);
        if let Some(slot) = crate::entry::x86_64::irq::CORE_ONLINE.get(cpu) {
            slot.store(true, core::sync::atomic::Ordering::Release);
        }
    }

    /// `None` while the clock is not the TSC: ring 3 asks the kernel.
    fn vdso_counter_scale(&self) -> Option<(u64, u64, u64)> {
        if cfg!(feature = "vdso-force-syscall") || azos_arch::timer::clock() != azos_arch::timer::Clocksource::Tsc {
            return None;
        }
        Some(azos_arch::timer::counter_scale())
    }

    fn vdso_clock(&self) -> Option<(u64, u64)> {
        let hz = azos_arch::timer::TICK_HZ;
        let now = azos_time::now();
        if now != 0 && hz >= 1000 {
            Some((crate::entry::x86_64::irq::TICK_COUNT.load(core::sync::atomic::Ordering::Relaxed), now / (hz / 1000)))
        } else {
            None
        }
    }
}

/// Gate canary only: the last CPU, which is never the boot CPU.
fn ap_is_last() -> bool {
    use azos_arch::Cpu;
    let cpu = azos_arch::ARCH.percpu_base();
    cpu != 0 && cpu + 1 == azos_percpu::nr_cpu_ids()
}
