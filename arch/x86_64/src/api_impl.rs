// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Off x86_64 each CPU-touching body is the `todo!()` from `on_x86!`.

#[cfg(target_arch = "x86_64")]
use crate::{cpu, firmware, irq, smp, timer};
use crate::{mmu, tlb, Boot, Cpu, HartStartError, InterruptState, Interrupts, Mmu, MmuError, PagePerms, Vector, PAGE_SIZE};
#[cfg(all(feature = "lat-trace", target_arch = "x86_64"))]
use crate::lat_hook;

pub struct X86_64;

pub static X86_64_ARCH: X86_64 = X86_64;

impl Cpu for X86_64 {
    /// LAPIC id via `CPUID.0BH`/`1FH`, or the slot at `%gs:0`.
    #[inline]
    fn hart_id(&self) -> usize {
        on_x86!(cpu::percpu_id(), "x86_64: hart_id: the dense CPU id at %gs:0 (cpu::PerCpu)")
    }
    /// With IF clear, only an NMI ends `hlt`.
    #[inline]
    fn wait_for_interrupt(&self) {
        on_x86!(cpu::hlt(), "x86_64: wfi: hlt (mwait where the idle governor allows)")
    }
    /// A depth past the ladder or the boot cap is the deepest state, never a deeper one.
    /// No ladder, or IF clear, is `hlt`. Clock is `timer::now_ticks`.
    #[inline]
    fn cpu_idle(&self, _depth: u8) -> u64 {
        on_x86!({
            let t0 = timer::now_ticks();
            let ladder = cpu::idle::ladder();
            match ladder.pick(_depth.min(cpu::idle::depth_cap())) {
                // `mwait` is entered with `sti`, so an IF-clear wait is `hlt`.
                Some(s) if cpu::rflags() & cpu::RFLAGS_IF != 0 => {
                    // percpu-hint: the idle task is pinned to its CPU
                    let id = cpu::percpu_id();
                    // SAFETY: the first word of this CPU's own area is its id. It never changes, so only an interrupt ends the wait.
                    let word = unsafe { &*(cpu::percpu_area(id) as *const core::sync::atomic::AtomicU32) };
                    cpu::idle::enter_while(ladder.wait(), s.hint, word, id as u32)
                }
                _ => self.wait_for_interrupt(),
            }
            azos_arch_api::ticks_to_us(timer::now_ticks().wrapping_sub(t0), timer::TICK_HZ)
        }, "x86_64: cpu_idle: hlt, or mwait at the depth the idle governor picked")
    }
    /// Every `mwait` state keeps the monitor armed. Depth 0 then waits in C1 by `mwait` hint 0, the state `hlt` enters.
    #[inline]
    fn idle_watches(&self, _depth: u8) -> bool {
        on_x86!(!cpu::idle::ladder().states().is_empty() && cpu::rflags() & cpu::RFLAGS_IF != 0, "x86_64: idle_watches: mwait")
    }
    #[inline]
    fn cpu_idle_on(&self, _depth: u8, _word: &core::sync::atomic::AtomicU32, _expected: u32) -> u64 {
        on_x86!({
            let t0 = timer::now_ticks();
            let ladder = cpu::idle::ladder();
            let hint = ladder.pick(_depth.min(cpu::idle::depth_cap())).map_or(0, |s| s.hint);
            cpu::idle::enter_while(ladder.wait(), hint, _word, _expected);
            azos_arch_api::ticks_to_us(timer::now_ticks().wrapping_sub(t0), timer::TICK_HZ)
        }, "x86_64: cpu_idle_on: mwait on the caller's word")
    }
    #[inline]
    fn halt(&self) -> ! {
        on_x86!(cpu::halt_forever(), "x86_64: halt: cli; hlt loop")
    }
    /// Invariant TSC (`rdtsc`, `CPUID.80000007H:EDX[8]`). Out of line: ~80 bytes, ~300 callers.
    fn now_ticks(&self) -> u64 {
        on_x86!(timer::now_ticks(), "x86_64: now_ticks: invariant TSC via rdtsc")
    }
    #[inline(always)]
    fn now_ticks_inline(&self) -> u64 {
        on_x86!(timer::now_ticks(), "x86_64: now_ticks_inline: invariant TSC via rdtsc")
    }
    #[inline]
    fn clock_calibrated(&self) -> bool {
        on_x86!(timer::tsc_hz() != 0, "x86_64: clock_calibrated")
    }
    #[inline]
    fn timer_freq(&self) -> u64 { azos_limits::TIMER_FREQ as u64 }
    /// `%gs:0` is the id. `swapgs` exchanges it with `IA32_KERNEL_GS_BASE`.
    #[inline(always)]
    fn percpu_base(&self) -> usize {
        on_x86!(cpu::percpu_id(), "x86_64: percpu_base: the CPU id at %gs:0")
    }
    #[inline(always)]
    fn set_percpu_base(&self, _base: usize) {
        on_x86!(cpu::set_percpu(_base), "x86_64: set_percpu_base: IA32_GS_BASE = &PerCpu[id]")
    }

    #[inline(always)]
    fn qos_max_partition(&self) -> u16 {
        if !azos_arch_api::isa::x86_64::RDT.allowed() {
            return 0;
        }
        crate::ext::qos::max_partition()
    }

    #[inline]
    fn set_qos_tag(&self, partition: u16) -> bool {
        crate::ext::qos::set_tag(self.percpu_base(), partition)
    }

    fn qos_controller(&self) -> azos_arch_api::qos::Controller {
        crate::ext::qos::controller()
    }

    fn time_protect_caps(&self) -> u8 {
        crate::ext::qos::caps()
    }

    #[inline]
    fn time_protect(&self, mask: u8) -> u8 {
        crate::ext::qos::flush(mask)
    }
}

impl Interrupts for X86_64 {
    #[cfg_attr(feature = "lat-trace", track_caller)]
    fn disable_all(&self) -> InterruptState {
        on_x86!({
            let f = cpu::rflags();
            cpu::cli();
            #[cfg(feature = "lat-trace")]
            if f & cpu::RFLAGS_IF != 0 {
                lat_hook::irq_off(core::panic::Location::caller());
            }
            InterruptState(f & cpu::RFLAGS_IF)
        }, "x86_64: disable_all: pushfq; cli -> RFLAGS.IF")
    }
    #[cfg_attr(feature = "lat-trace", track_caller)]
    fn restore(&self, _prev: InterruptState) {
        on_x86!({
            #[cfg(feature = "lat-trace")]
            if _prev.0 & cpu::RFLAGS_IF != 0 && cpu::rflags() & cpu::RFLAGS_IF == 0 {
                lat_hook::irq_on(core::panic::Location::caller());
            }
            if _prev.0 & cpu::RFLAGS_IF != 0 { cpu::sti() } else { cpu::cli() }
        }, "x86_64: restore: write the saved IF back")
    }
    #[cfg_attr(feature = "lat-trace", track_caller)]
    fn enable_all(&self) {
        on_x86!({
            #[cfg(feature = "lat-trace")]
            if cpu::rflags() & cpu::RFLAGS_IF == 0 {
                lat_hook::irq_on(core::panic::Location::caller());
            }
            cpu::sti()
        }, "x86_64: enable_all: sti")
    }
    fn interrupts_enabled(&self) -> bool {
        on_x86!(cpu::rflags() & cpu::RFLAGS_IF != 0, "x86_64: interrupts_enabled: pushfq, test IF")
    }
    /// LAPIC timer in TSC-deadline mode (`IA32_TSC_DEADLINE`), one-shot.
    fn set_timer_deadline(&self, _deadline_ticks: u64) {
        on_x86!(timer::set_deadline(_deadline_ticks), "x86_64: set_timer_deadline: wrmsr IA32_TSC_DEADLINE")
    }
    /// A fixed-vector IPI through the LAPIC ICR (x2APIC `wrmsr 0x830`).
    fn send_ipi(&self, _target_hart: usize) {
        on_x86!({ irq::apic::send_ipi(_target_hart, irq::encode::RESCHED_VECTOR); }, "x86_64: send_ipi: LAPIC ICR fixed vector")
    }
}

impl Mmu for X86_64 {
    const PAGE_SIZE: usize = PAGE_SIZE;
    /// PML4, or 5 levels when boot.S set LA57 (`X86_LA57`).
    #[inline]
    fn levels(&self) -> usize { mmu::levels() }
    #[inline]
    fn entries_per_table(&self) -> usize { mmu::PT_ENTRIES }
    #[inline]
    fn vpn(&self, va: usize, level: usize) -> usize { mmu::vpn(va, level) }
    /// No TLB conflict abort on a same-map table-to-leaf change. `INVLPG` (or the shootdown) after the store is enough.
    #[inline]
    fn block_change_needs_bbm(&self) -> bool { false }
    #[inline]
    fn pte_empty(&self) -> u64 { mmu::empty() }
    #[inline]
    fn pte_is_valid(&self, word: u64) -> bool { mmu::is_valid(word) }
    #[inline]
    fn pte_is_table(&self, word: u64, level: usize) -> bool { mmu::is_table(word, level) }
    #[inline]
    fn pte_is_leaf(&self, word: u64, level: usize) -> bool { mmu::is_leaf(word, level) }
    #[inline]
    fn pte_phys(&self, word: u64) -> usize { mmu::phys_addr(word) }
    #[inline]
    fn pte_make_table(&self, pa: usize) -> u64 { mmu::make_table(pa) }
    #[inline]
    fn pte_make_leaf(&self, pa: usize, perms: PagePerms, level: usize) -> Result<u64, MmuError> {
        mmu::make_leaf(pa, perms, level)
    }
    #[inline]
    fn pte_perms(&self, word: u64) -> PagePerms { mmu::perms_of(word) }
    #[inline]
    fn pte_is_cow(&self, word: u64) -> bool { mmu::is_cow(word) }
    fn guards_user_text(&self) -> bool { crate::cpu::cfi::user_ibt() }
    #[inline]
    fn pte_share_cow(&self, word: u64) -> u64 { mmu::share_cow(word) }
    #[inline]
    fn pte_break_cow(&self, word: u64) -> u64 { mmu::break_cow(word) }
    /// `mov cr3` with the no-flush bit clear, so the incoming PCID's entries go.
    fn switch_pt(&self, _root_phys: usize, _asid: u16) {
        // percpu-hint: the arch contract: the switch path and boot, interrupts off
        on_x86!(tlb::switch_root(self.hart_id(), _root_phys, _asid), "x86_64: switch_pt: mov cr3, root|PCID")
    }
    /// The kernel half is in every root. PCID 0 is the kernel-only write.
    fn switch_kernel_pt(&self, _root_phys: usize) {
        // percpu-hint: the arch contract: the switch path and boot, interrupts off
        on_x86!(tlb::switch_root(self.hart_id(), _root_phys, 0), "x86_64: switch_kernel_pt: mov cr3, PCID 0")
    }
    /// `invpcid` type 2 (globals too), else a CR4.PGE toggle.
    fn flush_tlb_all(&self) {
        on_x86!({
            // The flush and the CPU left out of the stale marks are one window.
            let irq = self.disable_all();
            mmu::cpu::flush_all();
            // Local only: other CPUs keep retained PCIDs (Kconfig `TLB_RETAIN`).
            azos_arch_api::tlb_gen::mark_all_stale(self.hart_id());
            self.restore(irq);
        }, "x86_64: flush_tlb_all: invpcid all / CR4.PGE toggle")
    }
    /// 12 with CR4.PCIDE, 11 when ring 3 has a PCID beside the kernel's, else 0.
    fn asid_bits(&self) -> u32 {
        if mmu::pcid_on() { mmu::PCID_BITS - mmu::isolate::on() as u32 } else { 0 }
    }
    #[inline]
    fn asid_bits_readable(&self) -> bool { true }
    fn flush_tlb_page(&self, _va: usize) {
        on_x86!(tlb::flush_page(_va), "x86_64: flush_tlb_page: invlpg")
    }
    /// INVLPGB when probed (0 CPUs interrupted), else an IPI runs `invlpg` on each CPU that holds the root.
    fn tlb_shootdown(&self, _root_phys: usize, _va: usize, _len: usize) -> usize {
        on_x86!(tlb::shootdown(_root_phys, _va, _len), "x86_64: tlb_shootdown: IPI to holders + invlpg each")
    }
    #[inline]
    fn root_holders(&self, root_phys: usize) -> azos_arch_api::CpuMask { tlb::holders(root_phys) }
    #[inline]
    fn user_root_is_pair(&self) -> bool { mmu::isolate::on() }
    fn user_root_init(&self, root_phys: usize) {
        let template = mmu::isolate::template();
        // The kernel's own root is made before the template, and ring 3 never runs on it.
        if template != 0 {
            // SAFETY: two frames of page tables the caller just allocated, and the template's, which lives for ever. In the direct map.
            unsafe {
                mmu::isolate::fill_kernel_half(&*self.table_word(root_phys).cast(), &*self.table_word(template).cast())
            }
        }
    }
    /// The A bit, bit 5 of every paging-structure entry.
    #[inline]
    fn pte_accessed_bit(&self) -> u64 { mmu::A }
    /// Direct map (`mm::addr::phys_to_virt`; identity on the host).
    #[inline]
    fn table_word(&self, pa: usize) -> *const core::sync::atomic::AtomicU64 {
        #[cfg(target_os = "none")]
        { (pa + mmu::DIRECT_MAP_BASE as usize) as *const core::sync::atomic::AtomicU64 }
        #[cfg(not(target_os = "none"))]
        { pa as *const core::sync::atomic::AtomicU64 }
    }
    /// The walker always sets A. There is no mode to turn off, so a harvest never faults.
    #[inline]
    fn accessed_in_hardware(&self) -> bool { true }

    /// D, bit 6: the walker sets it with an atomic update on the first store through a leaf that has it clear. A shadow-stack page
    /// has none to clear: D is what makes it one.
    #[inline]
    fn dirty_in_hardware(&self) -> bool { true }
    #[inline]
    fn pte_hw_dirty(&self, word: u64) -> Option<bool> { (!mmu::is_shadow(word)).then(|| mmu::is_dirty(word)) }
    #[inline]
    fn pte_clear_dirty(&self, word: u64) -> u64 { mmu::clear_dirty(word) }
    #[inline]
    fn pte_set_dirty(&self, word: u64) -> u64 { mmu::set_dirty(word) }
}

impl Boot for X86_64 {
    /// ACPI S5 (`\_S5`). If that is refused, the CPU stops with the machine on.
    /// QEMU `X86_QEMU_DEBUG_EXIT`: isa-debug-exit status 1.
    fn shutdown(&self) -> ! {
        on_x86!({
            cpu::cli();
            cpu::qemu_debug_exit(0);
            let _ = firmware::power::power_off(firmware::platform::platform().acpi.fadt.as_ref(), &mut firmware::platform::HwPower);
            azos_arch_api::power_refused::power_off_refused();
            cpu::halt_forever()
        }, "x86_64: shutdown: ACPI S5 via FADT PM1a_CNT")
    }
    /// FADT `RESET_REG`, port 0xCF9, the 8042, then a triple fault.
    /// QEMU `X86_QEMU_DEBUG_EXIT`: isa-debug-exit status 5.
    fn reboot(&self) -> ! {
        on_x86!({
            cpu::cli();
            cpu::qemu_debug_exit(2);
            firmware::power::reset(firmware::platform::platform().acpi.fadt.as_ref(), &mut firmware::platform::HwPower);
            cpu::triple_fault()
        }, "x86_64: reboot: FADT RESET_REG / port 0xCF9")
    }
    fn prepare_starts(&self, _cpus: usize) {
        on_x86!(smp::prepare_starts(_cpus), "x86_64: prepare_starts: one INIT and one wait for every secondary")
    }
    /// INIT-SIPI-SIPI to the MADT APIC id, trampoline below 1 MiB.
    fn hart_start(&self, _hart_id: usize, _start_pc: usize, _opaque: usize) -> Result<(), HartStartError> {
        on_x86!(smp::hart_start(_hart_id, _start_pc, _opaque), "x86_64: hart_start: INIT-SIPI-SIPI to the MADT APIC ID")
    }
}

impl Vector for X86_64 {
    /// Soft-float kernel (`x86_64-unknown-none`): scalar loop.
    fn dot_f32(&self, a: &[f32], b: &[f32]) -> f32 {
        let mut acc = 0.0f32;
        for (x, y) in a.iter().zip(b.iter()) {
            acc += x * y;
        }
        acc
    }
}

/// `stac` / `clac` only with CR4.SMAP set. They are #UD on a CPU without SMAP.
pub struct UserAccess;

impl Drop for UserAccess {
    #[inline]
    fn drop(&mut self) {
        #[cfg(target_arch = "x86_64")]
        if mmu::smap_on() {
            mmu::cpu::clac();
        }
    }
}

impl azos_arch_api::IntrRemap for X86_64 {
    const SUPPORTED: bool = true;
    #[inline]
    fn intr_remap_install(&self, _route: azos_arch_api::RemapRoute, _unroute: azos_arch_api::RemapUnroute) -> bool {
        on_x86!(
            {
                let named = irq::ioapic::all_named();
                if named {
                    irq::remap::install(_route, _unroute);
                }
                named
            },
            "x86_64: intr_remap_install: the remap seam of arch/x86_64/src/irq/remap.rs"
        )
    }
    #[inline]
    fn intr_remap_set_on(&self) -> bool {
        on_x86!(
            {
                irq::remap::set_on();
                irq::remap::on()
            },
            "x86_64: intr_remap_set_on: the remap seam of arch/x86_64/src/irq/remap.rs"
        )
    }
    #[inline]
    fn intr_remap_on(&self) -> bool {
        on_x86!(irq::remap::on(), "x86_64: intr_remap_on: the remap seam of arch/x86_64/src/irq/remap.rs")
    }
    #[inline]
    fn intr_remap_wide_ids(&self) -> bool {
        on_x86!(irq::apic::x2apic(), "x86_64: intr_remap_wide_ids: x2APIC mode")
    }
    #[inline]
    fn intr_remap_far_ids(&self) -> bool {
        on_x86!(firmware::platform::platform().far_apic_ids(), "x86_64: intr_remap_far_ids: the MADT's APIC ids")
    }
    #[inline]
    fn intr_remap_sources_closed(&self) -> bool {
        on_x86!(irq::ioapic::remap_live(), "x86_64: intr_remap_sources_closed: IOAPIC remap_live")
    }
}
