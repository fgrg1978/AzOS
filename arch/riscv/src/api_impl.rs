// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! [`azos_arch_api`] for this ISA. In-crate callers still use the free functions.

use azos_arch_api::{
    Boot, Cpu, HartStartError, InterruptState, Interrupts, Mmu, MmuError,
    MemType, PagePerms, ArchId, Vector,
};

/// ZST for every arch-api trait. Pass `&RISCV64`.
pub struct Riscv64;

pub static RISCV64: Riscv64 = Riscv64;

pub const ARCH_ID: ArchId = ArchId::Riscv64;

use crate::firmware::{IdleLadder, SuspendState};
use core::sync::atomic::{AtomicU8, Ordering};

static IDLE_LADDERS: [IdleLadder; azos_limits::NR_CPUS] = [const { IdleLadder::EMPTY }; azos_limits::NR_CPUS];

/// 0 not asked, 1 no `hart_suspend`, 2 yes.
static HART_SUSPEND: AtomicU8 = AtomicU8::new(0);

impl Riscv64 {
    /// Bit `d - 1` if depth `d` is entered as itself. 0 with no `hart_suspend` or no slot.
    pub fn install_idle_states(&self, cpu: usize, states: &[SuspendState]) -> u8 {
        let Some(ladder) = IDLE_LADDERS.get(cpu) else { return 0 };
        if HART_SUSPEND.load(Ordering::Relaxed) == 0 {
            let has = crate::firmware::hart_suspend_available();
            HART_SUSPEND.store(if has { 2 } else { 1 }, Ordering::Relaxed);
        }
        if HART_SUSPEND.load(Ordering::Relaxed) != 2 {
            return 0;
        }
        ladder.install(states)
    }

    /// Depths that lose context (bit `d - 1`). 0 until installed.
    pub fn idle_powerdown_depths(&self, cpu: usize) -> u8 {
        IDLE_LADDERS.get(cpu).map_or(0, IdleLadder::powerdown_mask)
    }
}

impl Cpu for Riscv64 {
    fn clock_calibrated(&self) -> bool {
        crate::timer::clock_calibrated()
    }

    #[inline]
    fn timer_freq(&self) -> u64 {
        crate::timer::TICK_HZ
    }

    fn counter_freq(&self) -> u64 {
        crate::timer::counter_hz()
    }

    #[inline]
    fn hart_id(&self) -> usize {
        crate::cpu::hart_id()
    }

    #[inline]
    fn wait_for_interrupt(&self) {
        crate::cpu::wfi();
    }

    #[inline]
    fn cpu_idle(&self, depth: u8) -> u64 {
        // No enterable state, or a suspend that did not sleep: `wfi`.
        let t0 = self.now_ticks();
        let slept = depth != 0
            && IDLE_LADDERS
                .get(self.percpu_base())
                .is_some_and(|l| l.enter(depth, crate::firmware::hart_suspend_retentive));
        if !slept {
            crate::cpu::wfi();
        }
        azos_arch_api::ticks_to_us(self.now_ticks().wrapping_sub(t0), crate::timer::TICK_HZ)
    }

    /// `wrs.nto` on the word's reservation. A firmware suspend drops the reservation, so only the shallow state watches.
    #[inline]
    fn idle_watches(&self, depth: u8) -> bool {
        depth == 0 && crate::spin::zawrs_on()
    }

    #[inline]
    fn cpu_idle_on(&self, _depth: u8, word: &core::sync::atomic::AtomicU32, expected: u32) -> u64 {
        let t0 = self.now_ticks();
        azos_arch_api::SpinWait::wait_hint32(self, word, expected);
        azos_arch_api::ticks_to_us(self.now_ticks().wrapping_sub(t0), azos_limits::TIMER_FREQ as u64)
    }

    #[inline]
    fn halt(&self) -> ! {
        let _ = self.disable_all();
        // `wfi` ends on a pending interrupt that `sie` enables, masked in `sstatus` or not.
        crate::cpu::write_sie(0);
        loop {
            crate::cpu::wfi();
        }
    }

    #[inline]
    fn now_ticks(&self) -> u64 {
        crate::timer::now_ticks()
    }

    #[inline(always)]
    fn percpu_base(&self) -> usize {
        let b: usize;
        unsafe { core::arch::asm!("mv {}, tp", out(reg) b, options(nomem, nostack, preserves_flags)) };
        b
    }

    #[inline(always)]
    fn set_percpu_base(&self, base: usize) {
        unsafe { core::arch::asm!("mv tp, {}", in(reg) base, options(nomem, nostack, preserves_flags)) };
    }

    #[inline(always)]
    fn qos_max_partition(&self) -> u16 {
        // `n` is a constant 0, so the switch hook is not compiled.
        if !azos_arch_api::isa::riscv64::SSQOSID.allowed() {
            return 0;
        }
        crate::ext::ssqosid::max_partition()
    }

    #[inline]
    fn set_qos_tag(&self, partition: u16) -> bool {
        crate::ext::ssqosid::set_tag(partition)
    }

    fn qos_controller(&self) -> azos_arch_api::qos::Controller {
        crate::ext::qos::controller()
    }

    fn qos_dt_controllers(&self) -> Option<azos_arch_api::qos::DtSpec> {
        crate::ext::qos::dt_spec()
    }

    fn qos_apply_plan(&self) {
        if azos_arch_api::isa::riscv64::CBQRI.allowed() {
            crate::ext::qos::apply_plan(&crate::ext::qos::CONTROLLERS, &azos_arch_api::qos::PLAN);
        }
    }

    fn time_protect_caps(&self) -> u8 {
        crate::ext::qos::caps()
    }
}

impl Interrupts for Riscv64 {
    #[inline]
    #[cfg_attr(feature = "lat-trace", track_caller)]
    fn disable_all(&self) -> InterruptState {
        let prev = crate::cpu::read_sstatus();
        crate::cpu::write_sstatus(prev & !crate::cpu::SSTATUS_SIE);
        #[cfg(feature = "lat-trace")]
        if prev & crate::cpu::SSTATUS_SIE != 0 {
            crate::lat_hook::irq_off(core::panic::Location::caller());
        }
        InterruptState(prev as u64)
    }

    /// Writes `SIE` only. `sstatus` also holds `SPIE`, `SPP`, `FS`, `SUM`,
    /// `MXR`, and `SD`, so storing the saved word back would revert them.
    #[inline]
    #[cfg_attr(feature = "lat-trace", track_caller)]
    fn restore(&self, prev: InterruptState) {
        let current = crate::cpu::read_sstatus();
        let sie = crate::cpu::SSTATUS_SIE;
        #[cfg(feature = "lat-trace")]
        if current & sie == 0 && (prev.0 as usize) & sie != 0 {
            crate::lat_hook::irq_on(core::panic::Location::caller());
        }
        crate::cpu::write_sstatus((current & !sie) | ((prev.0 as usize) & sie));
    }

    #[inline]
    #[cfg_attr(feature = "lat-trace", track_caller)]
    fn enable_all(&self) {
        #[cfg(feature = "lat-trace")]
        if crate::cpu::read_sstatus() & crate::cpu::SSTATUS_SIE == 0 {
            crate::lat_hook::irq_on(core::panic::Location::caller());
        }
        // One `csrsi`: sets the bit and writes no other `sstatus` field.
        unsafe {
            core::arch::asm!("csrsi sstatus, {0}", const crate::cpu::SSTATUS_SIE, options(nostack));
        }
    }

    #[inline]
    fn interrupts_enabled(&self) -> bool {
        crate::cpu::read_sstatus() & crate::cpu::SSTATUS_SIE != 0
    }

    #[inline]
    fn set_timer_deadline(&self, deadline_ticks: u64) {
        // Sstc `stimecmp` or SBI `set_timer`. Both are per hart; the id is unused.
        crate::irq::clint::set_timer(0, crate::timer::ticks_to_counter(deadline_ticks));
    }

    #[inline]
    fn send_ipi(&self, target_hart: usize) {
        // Logical id. `send_ipi` maps it to `mhartid`.
        let _ = crate::firmware::send_ipi(target_hart);
    }
}

// Sv39 leaf-ness is R|W|X on the word, at any level, so `level` is only
// the trait's. `#[inline]`: LTO is off, and these run on every PTE write.
impl Mmu for Riscv64 {
    const PAGE_SIZE: usize = crate::mmu::PAGE_SIZE;

    #[inline]
    fn levels(&self) -> usize { crate::mmu::satp::active().levels() }

    #[inline]
    fn entries_per_table(&self) -> usize { crate::mmu::PT_ENTRIES }

    #[inline]
    fn vpn(&self, va: usize, level: usize) -> usize {
        crate::mmu::vpn(va, level)
    }

    /// No break-before-make: no TLB conflict abort. `sfence.vma` after the store is enough.
    #[inline]
    fn block_change_needs_bbm(&self) -> bool { false }

    /// Svnapot's 64 KiB run, or 0 when it is off.
    #[inline]
    fn contig_run_pages(&self) -> usize {
        if crate::ext::napot::on() { crate::ext::napot::NAPOT_PAGES } else { 0 }
    }

    /// Every member is the same word. `index` is unused.
    #[inline]
    fn pte_make_contig_leaf(&self, run_pa: usize, _index: usize, perms: PagePerms) -> Result<u64, MmuError> {
        if !crate::ext::napot::on() {
            return Err(MmuError::UnrepresentablePerms);
        }
        if run_pa & (crate::ext::napot::NAPOT_SIZE - 1) != 0 {
            return Err(MmuError::NotAligned);
        }
        Ok(crate::ext::napot::make_64k(run_pa, riscv_leaf_flags(perms)?))
    }

    #[inline]
    fn pte_is_contig(&self, word: u64) -> bool { crate::ext::napot::is_napot(word) }

    #[inline]
    fn pte_contig_member(&self, word: u64, index: usize) -> u64 { crate::ext::napot::member(word, index) }

    /// A NAPOT PPN names the run. The page offset is modulo 64 KiB.
    #[inline]
    fn pte_leaf0_span(&self, word: u64) -> usize {
        if crate::ext::napot::is_napot(word) { crate::ext::napot::NAPOT_SIZE } else { crate::mmu::PAGE_SIZE }
    }

    #[inline]
    fn pte_empty(&self) -> u64 {
        crate::mmu::Pte::empty().0
    }

    #[inline]
    fn pte_is_valid(&self, word: u64) -> bool {
        crate::mmu::Pte(word).is_valid()
    }

    #[inline]
    fn pte_is_table(&self, word: u64, _level: usize) -> bool {
        let p = crate::mmu::Pte(word);
        p.is_valid() && !p.is_leaf()
    }

    #[inline]
    fn pte_is_leaf(&self, word: u64, _level: usize) -> bool {
        crate::mmu::Pte(word).is_leaf()
    }

    #[inline]
    fn pte_phys(&self, word: u64) -> usize {
        crate::mmu::Pte(word).phys_addr()
    }

    #[inline]
    fn pte_make_table(&self, pa: usize) -> u64 {
        crate::mmu::Pte::new(pa, crate::mmu::PteFlags::VALID).0
    }

    #[inline]
    fn pte_make_leaf(&self, pa: usize, perms: PagePerms, _level: usize) -> Result<u64, MmuError> {
        if pa & (Self::PAGE_SIZE - 1) != 0 {
            return Err(MmuError::NotAligned);
        }
        Ok(crate::mmu::Pte::new(pa, riscv_leaf_flags(perms)?).0)
    }

    #[inline]
    fn pte_global_bit(&self) -> u64 {
        crate::mmu::PteFlags::GLOBAL.bits()
    }

    #[inline]
    fn pte_perms(&self, word: u64) -> PagePerms {
        let f = crate::mmu::Pte(word).flags();
        PagePerms {
            read:  f.contains(crate::mmu::PteFlags::READ),
            write: f.contains(crate::mmu::PteFlags::WRITE),
            exec:  f.contains(crate::mmu::PteFlags::EXEC),
            user:  f.contains(crate::mmu::PteFlags::USER),
            mem: mem_of(f),
            accessed: f.contains(crate::mmu::PteFlags::ACCESSED),
            dirty:    f.contains(crate::mmu::PteFlags::DIRTY),
            guarded:  false,
        }
    }

    #[inline]
    fn pte_is_cow(&self, word: u64) -> bool {
        crate::mmu::is_cow(word)
    }

    #[inline]
    fn pte_share_cow(&self, word: u64) -> u64 {
        let p = crate::mmu::Pte(word);
        let flags = (p.flags() - crate::mmu::PteFlags::WRITE) | crate::mmu::PteFlags::COW;
        crate::mmu::Pte::new(p.phys_addr(), flags).0
    }

    #[inline]
    fn pte_break_cow(&self, word: u64) -> u64 {
        let p = crate::mmu::Pte(word);
        let flags = (p.flags() - crate::mmu::PteFlags::COW)
            | crate::mmu::PteFlags::WRITE
            | crate::mmu::PteFlags::DIRTY;
        crate::mmu::Pte::new(p.phys_addr(), flags).0
    }

    #[inline]
    fn switch_pt(&self, root_phys: usize, asid: u16) {
        // `write_satp` already does `sfence.vma`.
        let satp = crate::mmu::make_satp(root_phys, asid);
        crate::cpu::write_satp(satp);
    }

    #[inline]
    fn switch_kernel_pt(&self, root_phys: usize) {
        self.switch_pt(root_phys, 0);
    }

    #[inline]
    fn flush_tlb_all(&self) {
        // The flush and the hart left unmarked are one window. A tick between
        // them would name a hart that has not flushed.
        let irq = self.disable_all();
        crate::cpu::sfence_vma();
        // Local only. Retained ASIDs flush at the next user switch.
        azos_arch_api::tlb_gen::mark_all_stale(crate::cpu::hart_id());
        self.restore(irq);
    }

    /// `satp.ASID` (bits 59:44) is WARL: all-ones reads back as the implemented bits.
    /// Root and mode stay; the old word is restored and the TLB flushed.
    fn asid_bits(&self) -> u32 {
        let old = crate::cpu::read_satp();
        if old >> 60 == 0 {
            return 0; // bare: no ASID field
        }
        let back: usize;
        // SAFETY: same root and mode; only the ASID tag changes. The flush
        // drops entries tagged with the probe value.
        unsafe {
            core::arch::asm!(
                "csrw satp, {probe}",
                "csrr {back}, satp",
                "csrw satp, {old}",
                "sfence.vma zero, zero",
                probe = in(reg) old | (0xFFFF << 44),
                back = out(reg) back,
                old = in(reg) old,
                options(nostack),
            );
        }
        ((back >> 44) & 0xFFFF).count_ones()
    }

    fn asid_bits_readable(&self) -> bool {
        crate::cpu::read_satp() >> 60 != 0
    }

    /// The kernel reads its page tables through its map of RAM.
    #[inline]
    fn table_word(&self, pa: usize) -> *const core::sync::atomic::AtomicU64 {
        (pa + crate::mmu::kaslr::LINEAR_OFFSET as usize) as *const core::sync::atomic::AtomicU64
    }

    #[inline]
    fn flush_tlb_page(&self, va: usize) {
        // One window, as `flush_tlb_all`.
        let irq = self.disable_all();
        crate::cpu::sfence_vma_addr(va);
        // Every ASID on this hart. A hart that left keeps the entry (`TLB_RETAIN`).
        azos_arch_api::tlb_gen::mark_all_stale(crate::cpu::hart_id());
        self.restore(irq);
    }

    #[inline]
    fn tlb_shootdown(&self, root_phys: usize, va: usize, len: usize) -> usize {
        crate::tlb::shootdown(root_phys, va, len)
    }

    #[inline]
    fn root_holders(&self, root_phys: usize) -> azos_arch_api::CpuMask {
        crate::tlb::holders(root_phys)
    }

    #[inline]
    fn pte_accessed_bit(&self) -> u64 { crate::mmu::PteFlags::ACCESSED.bits() }

    #[inline]
    fn accessed_in_hardware(&self) -> bool { crate::mmu::svadu_on() }

    /// With Svadu a store sets D in the leaf itself. Under Svade a leaf with D clear faults, and a leaf with D set tells nothing.
    #[inline]
    fn dirty_in_hardware(&self) -> bool { crate::mmu::svadu_on() }

    /// Kconfig `RV_DIRTY_FAULT`, and only where the hart does not set D itself (no Svadu): a leaf with W set and D clear faults on a store, and the handler sets D.
    #[inline]
    fn dirty_by_fault(&self) -> bool { azos_limits::RV_DIRTY_FAULT && !crate::mmu::svadu_on() }

    #[inline]
    fn pte_hw_dirty(&self, word: u64) -> Option<bool> { Some(word & crate::mmu::PteFlags::DIRTY.bits() != 0) }

    #[inline]
    fn pte_clear_dirty(&self, word: u64) -> u64 { word & !crate::mmu::PteFlags::DIRTY.bits() }

    #[inline]
    fn pte_set_dirty(&self, word: u64) -> u64 { word | crate::mmu::PteFlags::DIRTY.bits() }
}

/// Svpbmt field. `WC` and `NC` share an encoding, so `WC` reads back as `NC`.
#[inline]
fn mem_of(f: crate::mmu::PteFlags) -> MemType {
    if f.contains(crate::mmu::PteFlags::PBMT_IO) { MemType::Device }
    else if f.contains(crate::mmu::PteFlags::PBMT_NC) { MemType::NC }
    else { MemType::WB }
}

/// Leaf flags without `VALID`. Memory type is the Svpbmt field; PMAs do the rest.
#[inline]
fn riscv_leaf_flags_no_valid(perms: PagePerms) -> u64 {
    let mut flags = crate::mmu::PteFlags::empty();
    if perms.read  { flags |= crate::mmu::PteFlags::READ; }
    if perms.write { flags |= crate::mmu::PteFlags::WRITE; }
    if perms.exec  { flags |= crate::mmu::PteFlags::EXEC; }
    if perms.user  { flags |= crate::mmu::PteFlags::USER; }
    if perms.accessed { flags |= crate::mmu::PteFlags::ACCESSED; }
    if perms.dirty     { flags |= crate::mmu::PteFlags::DIRTY; }
    flags.bits()
        | crate::mmu::pbmt_bits(
            matches!(perms.mem, MemType::WC | MemType::NC),
            matches!(perms.mem, MemType::Device),
        )
}

#[inline]
fn riscv_leaf_flags(perms: PagePerms) -> Result<crate::mmu::PteFlags, MmuError> {
    let flags = crate::mmu::PteFlags::from_bits_truncate(riscv_leaf_flags_no_valid(perms));
    if !crate::mmu::is_leaf_shape(flags) {
        return Err(MmuError::UnrepresentablePerms);
    }
    Ok(crate::mmu::PteFlags::VALID | flags)
}

impl Boot for Riscv64 {
    #[inline]
    fn shutdown(&self) -> ! {
        crate::firmware::shutdown()
    }

    #[inline]
    fn reboot(&self) -> ! {
        crate::firmware::reboot()
    }

    #[inline]
    fn hart_start(
        &self,
        hart_id: usize,
        start_pc: usize,
        opaque: usize,
    ) -> Result<(), HartStartError> {
        // Logical id. SBI has no AlreadyOn/InvalidHartId split, so every error is `Other`.
        let rc = crate::firmware::hart_start(hart_id, start_pc, opaque);
        if rc == 0 {
            Ok(())
        } else {
            Err(HartStartError::Other(rc as i32))
        }
    }
}

// `rvv` is per platform. Off, or `usable()` false: the scalar kernels.
impl Vector for Riscv64 {
    #[inline]
    fn dot_f32(&self, a: &[f32], b: &[f32]) -> f32 {
        #[cfg(feature = "rvv")]
        if crate::fp::usable() {
            return crate::fp::dot_f32_rvv(a, b);
        }
        crate::fp::dot_f32_scalar(a, b)
    }
}
// No port space. Devices are MMIO; the defaults load nothing.
impl azos_arch_api::IoPorts for Riscv64 {}

azos_arch_api::impl_intr_remap_unsupported!(Riscv64);
