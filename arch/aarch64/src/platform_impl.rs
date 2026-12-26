// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! [`ArchPlatform`] for aarch64.

use crate::api_impl::Aarch64;
use azos_arch_api::{ArchPlatform, Mmu, ThreadPointer};

/// Device-only low-half root for a task with no user table. 0 until the kernel publishes it.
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
    /// The `TTBR0_EL1` range of the granule: 39 bits at 4 and 16 KiB (48 and 47 with `A64_VA_48`), 48 at 64 KiB.
    const DEVICE_REACH: usize = 1 << crate::mmu::GRANULE.va_bits;
    const RAM_MAP_REACH: usize = crate::mmu::kaslr::LINEAR_MAP_BYTES as usize;
    const ELF_MACHINE: u16 = 0xb7;

    // movz x0, at[15:0]; movk x0, at[31:16], lsl 16; str xzr, [x0]; movz x0, 0; str xzr, [x0]
    fn store_then_fault(at: u32) -> [u32; 6] {
        let (low, high) = ((at & 0xffff) << 5, (at >> 16) << 5);
        [0xd280_0000 | low, 0xf2a0_0000 | high, 0xf900_001f, 0xd280_0000, 0xf900_001f, 0]
    }

    fn user_elf_flags(&self) -> u32 { 0 }
    #[inline(always)]
    fn syscall_resume_pc(&self, trap_pc: u64) -> u64 {
        trap_pc
    }
    /// `TLBI ...IS` already reaches every PE.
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
    /// `SP_EL1` at the `eret` is where the next exception from EL0 stores its frame.
    unsafe fn restart_stack(&self, top: usize, f: extern "C" fn() -> !) -> ! {
        // SAFETY: the caller's contract. `br x16` may land on the `bti c` a function starts with (`A64_BTI`), and pushes
        // nothing. `x29` and `x30` 0 end a frame walk; the frames left behind are never authenticated.
        unsafe {
            core::arch::asm!(
                "mov sp, {top}", "mov x29, xzr", "mov x30, xzr", "br x16",
                top = in(reg) top, in("x16") f, options(noreturn),
            )
        }
    }
    #[inline]
    fn cpu_stop_resumed(&self, r: isize) -> bool {
        r == crate::firmware::RESUMED
    }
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
        // SAFETY: masks IRQ and FIQ and returns the old `DAIF`. No `nomem`, so the caller's accesses stay inside the window.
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
    #[inline(always)]
    fn mem_tags_on(&self) -> bool {
        crate::mmu::mte::on()
    }
    #[inline(always)]
    fn mem_tag_load(&self, p: *const u8) -> u8 {
        crate::mmu::mte::load(p)
    }
    #[inline(always)]
    fn mem_tag_set(&self, p: *mut u8, len: usize, avoid: u16) -> *mut u8 {
        crate::mmu::mte::set(p, len, avoid)
    }
    #[inline(always)]
    fn mem_tag_async_fault(&self) -> bool {
        crate::mmu::mte::take_async_fault()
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

    /// Instruction fetch does not snoop the data cache. Written lines must be cleaned to the PoU (`DC CVAU`) first.
    #[inline]
    fn icache_needs_dcache_clean(&self) -> bool {
        true
    }

    #[inline]
    unsafe fn dcache_clean(&self, va: usize, len: usize) {
        // SAFETY: forwarded caller contract.
        unsafe { crate::cache::dcache_clean(va, len) }
    }

    #[inline]
    fn icache_sync_all(&self) {
        crate::cache::icache_invalidate_all();
    }

    /// `svc #0; ret`. Zero words are `udf #0`. `ELR_EL1` is past the `svc`.
    #[inline]
    fn vdso_syscall_entry(&self) -> azos_arch_api::VdsoSyscallEntry {
        azos_arch_api::VdsoSyscallEntry { code: [0x01, 0, 0, 0xD4, 0xC0, 0x03, 0x5F, 0xD6], fill: 0, trap_pc: 4 }
    }

    /// A broadcast `TLBI ...IS` needs nothing from the other CPUs.
    fn tlb_remote_flush_masked_ok(&self) -> bool { true }

    /// `flush_tlb_page` is already `TLBI VAAE1IS`.
    #[inline]
    fn flush_tlb_page_all(&self, va: usize) {
        Mmu::flush_tlb_page(self, va);
    }

    #[inline]
    unsafe fn zero_memory(&self, va: usize, len: usize) {
        // SAFETY: forwarded caller contract.
        unsafe { crate::cache::zero_memory(va, len) }
    }

    fn cpu_seed(&self, out: &mut [u8]) -> azos_arch_api::entropy::CpuSeed {
        crate::seed::fill(out)
    }

    /// `TTBR0_EL1`: ASID in bits 63:48 (`TCR_EL1.A1` = 0). User leaves are nG, so entries carry the ASID.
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

    /// Frame number of the table PA (BADDR, bits 47:1, CnP excluded).
    #[inline]
    fn user_root_frame(&self, word: usize) -> usize {
        (word & 0x0000_ffff_ffff_fffe) >> 12
    }

    /// Zero means keep the kernel table. No root lives at PA 0.
    #[inline]
    fn install_user_root_local(&self, word: usize) {
        if word != 0 {
            // percpu-hint: the arch contract: called on the switch and exec paths with interrupts off
            crate::tlb::publish(crate::cpu::hart_id(), word);
            crate::sysregs::install_ttbr0_flush_local(word);
            // Outside the generation scheme: the next user switch flushes (`TLB_RETAIN`).
            // Until then this PE may hold the space under another ASID (`tlb_gen::UNTRACKED`).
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

    /// `SP_EL0` is banked outside the 31 GPRs. `x1` is the second argument.
    #[inline(always)]
    fn fork_regs_spawn_start(&self, r: &mut crate::fork_regs::ForkRegs, user_sp: u64, startup: u64, seed_word: u64) {
        r.set_spawn_regs(user_sp, startup, seed_word);
    }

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

    /// `context_switch.S` resolves 0 to `AARCH64_KERNEL_TTBR0`.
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

    /// Installed with this CPU's stale entries flushed, then published. No generation mark: the next user switch flushes.
    #[inline]
    fn leave_user_root_local(&self, _word: usize, published: usize) {
        if published != 0 {
            // percpu-hint: the arch contract: called on the exit path with interrupts off
            let pe = crate::cpu::hart_id();
            azos_arch_api::tlb_gen::leave_root(
                || crate::sysregs::install_ttbr0_flush_local(published),
                || crate::tlb::publish(pe, published),
            );
        }
    }

    #[inline]
    fn kernel_root_live(&self) -> usize {
        crate::sysregs::read_ttbr1_el1() as usize & !0xFFF
    }

    /// EL0 writes `TPIDR_EL0` itself. The kernel's hart id is `TPIDR_EL1`.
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
        // SAFETY: EL1 writes the EL0 thread pointer. The kernel does not use TPIDR_EL0.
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

    #[inline]
    unsafe fn user_copy(&self, dst: *mut u8, src: *const u8, n: usize) -> bool {
        // SAFETY: the caller's contract.
        unsafe { crate::user_copy::copy(dst, src, n) }
    }

    fn user_copy_recovery(&self, pc: usize) -> Option<usize> {
        crate::user_copy::recovery(pc)
    }

    type UserAccess = crate::sysregs::UserAccess;

    #[inline]
    fn user_access(&self) -> Self::UserAccess {
        crate::sysregs::UserAccess::enable()
    }

    #[inline]
    fn user_access_open(&self) -> bool {
        crate::sysregs::pan_in_use() && !crate::sysregs::pan_set()
    }
}
