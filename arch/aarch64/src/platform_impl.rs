// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! [`ArchPlatform`] for aarch64: thin `#[inline]` wrappers over this crate's
//! own modules, so a shared crate calls `ARCH.<method>` instead of naming
//! `cache`/`sysregs` (which a new ISA would not have).

use crate::api_impl::Aarch64;
use azos_arch_api::{ArchPlatform, Mmu, ThreadPointer};

/// The device-only low-half root `context_switch.S` installs for a task with
/// no user table, published by the kernel's boot (`kernel/src/entry/aarch64/mod.rs`);
/// 0 until then.
#[inline]
fn kernel_ttbr0() -> u64 {
    unsafe extern "C" {
        static AARCH64_KERNEL_TTBR0: core::sync::atomic::AtomicU64;
    }
    // SAFETY: a static the kernel defines, read-only here.
    unsafe { AARCH64_KERNEL_TTBR0.load(core::sync::atomic::Ordering::Acquire) }
}

impl ArchPlatform for Aarch64 {
    const KERNEL_PHYS_TO_VIRT_OFFSET: usize = crate::mmu::KERNEL_VA_OFFSET as usize;
    const KERNEL_IMAGE_OFFSET: usize = Self::KERNEL_PHYS_TO_VIRT_OFFSET;
    #[inline(always)]
    fn image_is_separate(&self) -> bool {
        crate::mmu::kaslr::image_slid()
    }
    #[inline(always)]
    fn is_image_va(&self, va: usize) -> bool {
        crate::mmu::kaslr::is_image_va(va as u64)
    }
    #[inline(always)]
    fn image_to_phys(&self, va: usize) -> usize {
        crate::mmu::kaslr::image_phys(va as u64) as usize
    }
    const KERNEL_HALF_IN_USER_ROOT: bool = false;
    const KERNEL_ROOT_SEPARATE: bool = true;
    const ELF_MACHINE: u16 = 0xb7;
    #[inline(always)]
    fn syscall_resume_pc(&self, trap_pc: u64) -> u64 {
        trap_pc
    }
    /// Nothing: `TLBI ...IS` reaches every PE without a scan.
    #[inline]
    fn tlb_join(&self, _cpu: usize) {}
    #[inline]
    fn tlb_leave(&self, cpu: usize) -> usize {
        let old = crate::tlb::AZOS_HART_TTBR0[cpu].load(core::sync::atomic::Ordering::Relaxed);
        crate::tlb::publish(cpu, 0);
        old
    }
    #[inline]
    fn tlb_return(&self, cpu: usize, word: usize) {
        crate::tlb::publish(cpu, word)
    }
    #[inline]
    fn cpu_stop_available(&self, _cpu: usize) -> bool {
        crate::firmware::cpu_stop_available()
    }
    #[inline]
    unsafe fn cpu_stop_current(&self) -> isize {
        // SAFETY: the caller's contract.
        unsafe { crate::firmware::stop_current() }
    }
    #[inline]
    fn cpu_stop_resumed(&self, r: isize) -> bool {
        r == crate::firmware::RESUMED
    }
    /// PSCI `AFFINITY_INFO` of the PE's MPIDR affinity is `OFF`.
    #[inline]
    fn cpu_confirm_stopped(&self, cpu: usize) -> bool {
        azos_percpu::hw_id(cpu).is_some_and(|a| {
            let target = crate::cpu::Mpidr::pack_for_psci(a as u8, (a >> 8) as u8, (a >> 16) as u8, (a >> 24) as u8);
            crate::firmware::affinity_info(target) == crate::firmware::AFFINITY_OFF
        })
    }
    #[inline(always)]
    fn irq_token_enabled(&self, token: u64) -> bool {
        token & crate::sysregs::DAIF_I == 0
    }
    #[inline(always)]
    fn irq_mask(&self) -> usize {
        let t: usize;
        // SAFETY: masks IRQ and FIQ and returns the old `DAIF`; no `nomem`, so
        // the caller's accesses stay inside the window.
        unsafe { core::arch::asm!("mrs {0}, DAIF", "msr DAIFSet, #3", out(reg) t, options(nostack, preserves_flags)) };
        t
    }
    #[inline(always)]
    fn irq_unmask(&self, token: usize) {
        // SAFETY: `DAIF` holds only the masks; the token is the whole word.
        unsafe { core::arch::asm!("msr DAIF, {0}", in(reg) token, options(nostack, preserves_flags)) };
    }
    fn pt_tag_leaf(&self, word: u64) -> u64 {
        crate::mmu::ptwin::tag(word)
    }
    fn pt_key_present(&self) -> bool {
        let regs = crate::cpu::features::read_id_regs();
        azos_arch_api::isa::aarch64::POE.gate(regs.s1poe() && regs.tcr2())
    }
    fn pt_lock_this_cpu(&self) -> bool {
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        {
            crate::mmu::ptwin::lock_this_cpu()
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
        unreachable!("aarch64: pt_lock_this_cpu on a host build")
    }
    fn pt_locked_this_cpu(&self) -> bool {
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        {
            crate::mmu::ptwin::locked_this_cpu()
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
        unreachable!("aarch64: pt_locked_this_cpu on a host build")
    }
    #[inline(always)]
    fn pt_window_open(&self) -> u64 {
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        {
            crate::mmu::ptwin::open()
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
        unreachable!("aarch64: pt_window_open on a host build")
    }
    #[inline(always)]
    fn pt_window_close(&self, _saved: u64) {
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        crate::mmu::ptwin::close(_saved);
        #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
        unreachable!("aarch64: pt_window_close on a host build")
    }

    /// Arm's instruction fetch does not snoop the data cache: written lines
    /// must be cleaned to the PoU (`DC CVAU`) before the I-cache invalidate.
    #[inline]
    fn icache_needs_dcache_clean(&self) -> bool {
        true
    }

    #[inline]
    unsafe fn dcache_clean(&self, va: usize, len: usize) {
        // SAFETY: forwarded caller contract.
        unsafe { crate::cache::dcache_clean(va, len) }
    }

    /// `IC IALLUIS` (broadcast to the inner-shareable domain) with its
    /// barriers.
    #[inline]
    fn icache_sync_all(&self) {
        crate::cache::icache_invalidate_all();
    }

    /// `svc #0; ret`; zero words are `udf #0`; `ELR_EL1` is past the `svc`.
    #[inline]
    fn vdso_syscall_entry(&self) -> azos_arch_api::VdsoSyscallEntry {
        azos_arch_api::VdsoSyscallEntry { code: [0x01, 0, 0, 0xD4, 0xC0, 0x03, 0x5F, 0xD6], fill: 0, trap_pc: 4 }
    }

    /// A broadcast `TLBI ...IS` needs nothing from the other CPUs.
    fn tlb_remote_flush_masked_ok(&self) -> bool { true }

    /// `flush_tlb_page` is already `TLBI VAAE1IS`, broadcast on this ISA.
    #[inline]
    fn flush_tlb_page_all(&self, va: usize) {
        Mmu::flush_tlb_page(self, va);
    }

    #[inline]
    unsafe fn zero_memory(&self, va: usize, len: usize) {
        // SAFETY: forwarded caller contract.
        unsafe { crate::cache::zero_memory(va, len) }
    }

    /// FEAT_RNG `RNDRRS`, when the boot selected it (`seed::select`).
    fn cpu_seed(&self, out: &mut [u8]) -> azos_arch_api::entropy::CpuSeed {
        crate::seed::fill(out)
    }

    /// `TTBR0_EL1`: ASID in bits 63:48 (`TCR_EL1.A1` = 0 takes it from
    /// TTBR0), the table PA below. User leaves carry nG, so their TLB
    /// entries are tagged with it (N12, Kconfig `TLB_RETAIN`).
    #[inline]
    fn user_root_word(&self, root_phys: usize, asid: u16) -> usize {
        ((asid as usize) << 48) | (root_phys & 0x0000_ffff_ffff_fffe)
    }

    #[inline]
    fn user_root_asid(&self, word: usize) -> u16 {
        (word >> 48) as u16
    }

    #[inline]
    fn user_root_with_asid(&self, word: usize, asid: u16) -> usize {
        (word & 0x0000_ffff_ffff_ffff) | ((asid as usize) << 48)
    }

    /// The table PA's frame number (BADDR, bits 47:1, without the CnP bit):
    /// the key of the space's ASID record. `tlb_space_key` stays 0 (broadcast
    /// TLBI, no hart mask).
    #[inline]
    fn user_root_frame(&self, word: usize) -> usize {
        (word & 0x0000_ffff_ffff_fffe) >> 12
    }

    /// Zero means "keep the kernel's own table" on this ISA (no root lives at
    /// PA 0), so it leaves `TTBR0_EL1` alone.
    #[inline]
    fn install_user_root_local(&self, word: usize) {
        if word != 0 {
            // percpu-hint: the arch contract: called on the switch and exec paths with interrupts off
            crate::tlb::publish(crate::cpu::hart_id(), word);
            crate::sysregs::install_ttbr0_flush_local(word);
            // Outside the generation scheme: the next user switch flushes
            // (Kconfig `TLB_RETAIN`), and until then this PE may run the
            // space under an ASID that is not its record, so no ASID-scoped
            // shootdown counts on it (`tlb_gen::UNTRACKED`).
            // percpu-hint: the arch contract: called on the switch and exec paths with interrupts off
            azos_arch_api::tlb_gen::mark_untracked(crate::cpu::hart_id());
        }
    }

    type CalleeSaved = crate::ext::callee_saved::CalleeSaved;
    type ForkRegs = crate::fork_regs::ForkRegs;

    #[inline(always)]
    fn fork_regs_clear_clobbers(&self, r: &mut crate::fork_regs::ForkRegs) {
        for i in crate::fork_regs::SYSCALL_CLOBBERED {
            r.gpr[i] = 0;
        }
    }

    /// `SP_EL0` is banked outside the 31 GPRs; `x1` is the second argument.
    #[inline(always)]
    fn fork_regs_spawn_start(&self, r: &mut crate::fork_regs::ForkRegs, user_sp: u64, arg1: u64) {
        r.sp_el0 = user_sp;
        r.gpr[1] = arg1;
    }

    /// `SP_EL0`, `TPIDR_EL0` and the third argument `x2`.
    #[inline(always)]
    fn fork_regs_thread_start(&self, r: &mut crate::fork_regs::ForkRegs, stack: u64, tls: Option<u64>, arg: Option<u64>) {
        r.sp_el0 = stack;
        if let Some(t) = tls {
            r.tpidr_el0 = t;
        }
        if let Some(a) = arg {
            r.gpr[2] = a;
        }
    }

    /// The sentinel: `context_switch.S` resolves 0 to `AARCH64_KERNEL_TTBR0`.
    #[inline(always)]
    fn kernel_task_root(&self, _kernel_pt: usize) -> u64 {
        0
    }

    const TASK_ENTRY_SP_BIAS: usize = 0;
    const KERNEL_BELOW_USER_CEILING: bool = false;
    const USER_FRAME_TAG_OFF: isize = 0;

    #[inline]
    fn exit_root_published(&self) -> Option<usize> {
        match kernel_ttbr0() {
            0 => None,
            root => Some(root as usize),
        }
    }

    /// The device-only low-half root, published for the shootdown record and
    /// installed with this CPU's stale entries flushed. Unlike
    /// `install_user_root_local`, no generation mark: the next user switch
    /// flushes.
    #[inline]
    fn leave_user_root_local(&self, _word: usize, published: usize) {
        if published != 0 {
            // percpu-hint: the arch contract: called on the exit path with interrupts off
            crate::tlb::publish(crate::cpu::hart_id(), published);
            crate::sysregs::install_ttbr0_flush_local(published);
        }
    }

    #[inline]
    fn kernel_root_live(&self) -> usize {
        crate::sysregs::read_ttbr1_el1() as usize & !0xFFF
    }

    /// `TPIDR_EL0`: EL0 writes it without a call (relibc's `activate_tls`,
    /// a thread's start shim, musl). The kernel's own hart id is `TPIDR_EL1`.
    const THREAD_POINTER: ThreadPointer = ThreadPointer::UserWritten;
    #[inline(always)]
    fn user_tp_read(&self) -> u64 {
        let v: u64;
        // SAFETY: reading this hart's EL0 thread pointer.
        unsafe { core::arch::asm!("mrs {0}, TPIDR_EL0", out(reg) v, options(nomem, nostack, preserves_flags)) };
        v
    }
    #[inline(always)]
    fn user_tp_write(&self, v: u64) {
        // SAFETY: EL1 writes the EL0 thread pointer; the kernel itself does
        // not use TPIDR_EL0.
        unsafe { core::arch::asm!("msr TPIDR_EL0, {0}", in(reg) v, options(nomem, nostack, preserves_flags)) };
    }
    #[inline(always)]
    fn user_tp_clear(&self) {
        // SAFETY: as `user_tp_write`.
        unsafe { core::arch::asm!("msr TPIDR_EL0, xzr") };
    }
    #[inline(always)]
    fn user_tp_to_load(&self, _have: u64, want: u64) -> Option<u64> {
        Some(want)
    }
    #[inline(always)]
    fn user_tp_forget_selectors(&self) {}

    type UserAccess = crate::sysregs::UserAccess;

    #[inline]
    fn user_access(&self) -> Self::UserAccess {
        crate::sysregs::UserAccess::enable()
    }
}
