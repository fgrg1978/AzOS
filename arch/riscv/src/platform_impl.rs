// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! [`ArchPlatform`] for riscv64: thin `#[inline]` wrappers over this crate's
//! own modules, so a shared crate calls `ARCH.<method>` instead of naming
//! `firmware`/`cpu`/`cache` (which a new ISA would not have).

use crate::api_impl::Riscv64;
use azos_arch_api::{ArchPlatform, Mmu, ThreadPointer};

impl ArchPlatform for Riscv64 {
    const KERNEL_PHYS_TO_VIRT_OFFSET: usize = crate::mmu::kaslr::LINEAR_OFFSET as usize;
    const KERNEL_IMAGE_OFFSET: usize = 0;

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

    const KERNEL_HALF_IN_USER_ROOT: bool = true;
    const KERNEL_ROOT_SEPARATE: bool = false;
    /// The lower half of Sv39.
    const DEVICE_REACH: usize = 1 << 38;
    /// The RAM map is the identity.
    const RAM_MAP_REACH: usize = Self::DEVICE_REACH;
    const ELF_MACHINE: u16 = 0xf3;

    // lui t0, at; sd zero, 0(t0); sd zero, 0(zero)
    fn store_then_fault(at: u32) -> [u32; 6] {
        [at | 0x2b7, 0x0002_b023, 0x0000_3023, 0, 0, 0]
    }

    fn user_elf_flags(&self) -> u32 {
        crate::ext::user_isa::elf_flags()
    }

    #[inline(always)]
    fn syscall_resume_pc(&self, trap_pc: u64) -> u64 {
        trap_pc + 4
    }

    #[inline]
    fn tlb_join(&self, cpu: usize) {
        assert!(crate::tlb::note_hart_online(cpu), "boot CPU outside the TLB table");
    }

    #[inline]
    fn tlb_leave(&self, cpu: usize) -> usize {
        if crate::ipi::on() {
            return crate::ipi::leave(cpu);
        }
        let old = crate::tlb::AZOS_HART_SATP[cpu].load(core::sync::atomic::Ordering::Relaxed);
        crate::tlb::publish(cpu, 0);
        old
    }

    #[inline]
    fn tlb_return(&self, cpu: usize, word: usize) {
        crate::tlb::publish(cpu, word);
        crate::cpu::sfence_vma();
        // SAFETY: an instruction-fetch fence only.
        unsafe { core::arch::asm!("fence.i", options(nostack, preserves_flags)) };
    }

    #[inline]
    fn cpu_stop_available(&self, _cpu: usize) -> bool {
        crate::firmware::hart_stop_available()
    }

    #[inline]
    unsafe fn cpu_stop_current(&self) -> isize {
        // SAFETY: the caller's contract.
        unsafe { crate::firmware::stop_current() }
    }

    /// The entry writes `sp` to `sscratch`, and the frame tag just under it: both stay for the task's life.
    unsafe fn restart_stack(&self, top: usize, f: extern "C" fn() -> !) -> ! {
        // SAFETY: the caller's contract. An interrupt between the two builds its frame under `top`. `s0` 0 ends a
        // frame walk; `jr` leaves no return address.
        unsafe {
            core::arch::asm!(
                "mv sp, t1", "li s0, 0", "li ra, 0", "jr t0",
                in("t1") top, in("t0") f, options(noreturn),
            )
        }
    }

    #[inline]
    fn cpu_stop_resumed(&self, r: isize) -> bool {
        r == crate::firmware::RESUMED
    }

    #[inline]
    fn cpu_confirm_stopped(&self, cpu: usize) -> bool {
        crate::firmware::hart_is_stopped(cpu)
    }

    #[inline(always)]
    fn irq_token_enabled(&self, token: u64) -> bool {
        token & crate::cpu::SSTATUS_SIE as u64 != 0
    }

    #[inline(always)]
    fn irq_mask(&self) -> usize {
        let t: usize;
        // SAFETY: clears `sstatus.SIE` and returns the old word; no `nomem`, so
        // the caller's accesses stay inside the window.
        unsafe { core::arch::asm!("csrrci {0}, sstatus, 2", out(reg) t, options(nostack)) };
        t
    }

    #[inline(always)]
    fn irq_unmask(&self, token: usize) {
        // SAFETY: sets `sstatus.SIE` back only when the token had it.
        unsafe { core::arch::asm!("csrs sstatus, {0}", in(reg) token & crate::cpu::SSTATUS_SIE, options(nostack)) };
    }

    /// RISC-V instruction fetch is made coherent by `fence.i` (Zifencei), not
    /// by data-cache maintenance.
    #[inline]
    fn icache_needs_dcache_clean(&self) -> bool {
        false
    }

    #[inline]
    unsafe fn dcache_clean(&self, _va: usize, _len: usize) {}

    /// Local `fence rw, rw` + `fence.i`, then SBI RFENCE `remote_fence_i` to
    /// every hart (`hart_mask_base == -1`). A refused remote fence is retried
    /// once and then stops the kernel: a hart would run stale instructions
    /// (`tlb::settle_remote_fence`), `NOT_SUPPORTED` with other harts running
    /// included. With [`crate::ipi::on`] an IPI instead of RFENCE.
    #[inline]
    fn icache_sync_all(&self) {
        // SAFETY: memory and instruction-fetch fences only.
        unsafe { core::arch::asm!("fence rw, rw", "fence.i", options(nostack, preserves_flags)) };
        // No other hart has been started: nothing remote to fence, and an SBI
        // without RFENCE (which has no other path in this kernel) is not asked.
        if crate::tlb::hart_bound() <= 1 {
            return;
        }
        if crate::ipi::on() {
            return crate::ipi::request(&crate::ipi::everyone(), crate::ipi::Remote::Fetch);
        }
        let fence = || crate::firmware::remote_fence_i(0, usize::MAX);
        if let Err(e) = crate::tlb::settle_remote_fence(fence(), fence) {
            panic!("icache sync: remote fence.i failed (SBI error {e})");
        }
    }

    /// `ecall; ret`; zero words are illegal instructions; `sepc` is the
    /// `ecall` itself.
    #[inline]
    fn vdso_syscall_entry(&self) -> azos_arch_api::VdsoSyscallEntry {
        azos_arch_api::VdsoSyscallEntry { code: [0x73, 0, 0, 0, 0x67, 0x80, 0, 0], fill: 0, trap_pc: 0 }
    }

    /// The SBI remote fence waits in firmware; no other hart takes an interrupt. The IMSIC's needs one, or a wait that serves.
    fn tlb_remote_flush_masked_ok(&self) -> bool { !crate::ipi::on() }

    /// Local `sfence.vma va`, then SBI `remote_sfence_vma` of that page to
    /// every hart. A refused remote fence is retried for the whole space and
    /// then stops the kernel (`tlb::settle_remote_fence`).
    #[inline]
    fn flush_tlb_page_all(&self, va: usize) {
        Mmu::flush_tlb_page(self, va);
        if crate::tlb::hart_bound() <= 1 {
            return;
        }
        if crate::ipi::on() {
            return crate::ipi::request(&crate::ipi::everyone(), crate::ipi::Remote::KernelPage(va));
        }
        let rc = crate::firmware::remote_sfence_vma(0, usize::MAX, va, crate::mmu::PAGE_SIZE);
        let all = || crate::firmware::remote_sfence_vma(0, usize::MAX, 0, usize::MAX);
        if let Err(e) = crate::tlb::settle_remote_fence(rc, all) {
            panic!("tlb flush: remote sfence.vma failed (SBI error {e}) for {va:#x}");
        }
    }

    #[inline]
    unsafe fn zero_memory(&self, va: usize, len: usize) {
        // SAFETY: forwarded caller contract.
        unsafe { crate::cache::zero_memory(va, len) }
    }

    /// Zkr `seed`, when the boot selected it (`seed::select`).
    fn cpu_seed(&self, out: &mut [u8]) -> azos_arch_api::entropy::CpuSeed {
        crate::seed::fill(out)
    }

    #[inline]
    fn user_root_word(&self, root_phys: usize, asid: u16) -> usize {
        crate::mmu::make_satp(root_phys, asid)
    }

    /// `satp.ASID`, bits 59:44.
    #[inline]
    fn user_root_asid(&self, word: usize) -> u16 {
        (word >> 44) as u16
    }

    #[inline]
    fn user_root_with_asid(&self, word: usize, asid: u16) -> usize {
        (word & !(0xFFFF << 44)) | ((asid as usize) << 44)
    }

    /// `satp.PPN`, bits 43:0: the root frame number `tlb::shootdown` keys on.
    #[inline]
    fn tlb_space_key(&self, word: usize) -> usize {
        word & ((1usize << 44) - 1)
    }

    /// `AZOS_HART_SATP[hart]` (`tlb::publish`), what `tlb::shootdown` scans.
    #[inline]
    fn publish_user_root(&self, word: usize) {
        // percpu-hint: the arch contract: called on the switch and exec paths with interrupts off; the record and the install are one hart
        crate::tlb::publish(crate::cpu::hart_id(), word);
    }

    /// The word's ASID is not 0, so entries of every other space stay.
    #[inline]
    fn order_root_walks_local(&self, word: usize) {
        crate::cpu::sfence_vma_asid(self.user_root_asid(word) as usize);
    }

    /// `csrw satp` + `sfence.vma` (and the publish `write_satp` does).
    /// Written unconditionally.
    #[inline]
    fn install_user_root_local(&self, word: usize) {
        crate::cpu::write_satp(word);
    }

    #[inline]
    fn leave_user_root_local(&self, word: usize, _published: usize) {
        crate::cpu::leave_satp(word);
    }

    type CalleeSaved = CalleeSaved;
    /// The trap frame's own register file, `x0..x31` (`sp` at `x2`).
    type ForkRegs = [u64; 32];

    #[inline(always)]
    fn fork_regs_clear_clobbers(&self, r: &mut [u64; 32]) {
        for i in crate::trap::SYSCALL_CLOBBERED {
            r[i] = 0;
        }
    }

    /// `x2` and `a1` (`x11`).
    #[inline(always)]
    fn fork_regs_spawn_start(&self, r: &mut [u64; 32], user_sp: u64, startup: u64, seed_word: u64) {
        crate::trap::set_spawn_regs(r, user_sp, startup, seed_word);
    }

    /// `sp` (`x2`), `tp` (`x4`) and the third argument `a2` (`x12`).
    #[inline(always)]
    fn fork_regs_thread_start(&self, r: &mut [u64; 32], stack: u64, tls: Option<u64>, arg: Option<u64>) {
        r[2] = stack;
        if let Some(t) = tls {
            r[4] = t;
        }
        if let Some(a) = arg {
            r[12] = a;
        }
    }

    const TASK_ENTRY_SP_BIAS: usize = 0;
    const KERNEL_BELOW_USER_CEILING: bool = crate::mmu::kaslr::LINEAR_OFFSET == 0;

    /// The kernel table's `satp` (ASID 0); the live `satp` until it exists.
    #[inline]
    fn kernel_task_root(&self, kernel_pt: usize) -> u64 {
        if kernel_pt == 0 {
            return crate::cpu::read_satp() as u64;
        }
        crate::mmu::make_satp(kernel_pt, 0) as u64
    }

    /// Interrupts off first, then the root published: the asm that follows
    /// keeps them off until the `sret`. Published but not yet installed, a
    /// switch away from this task would skip the install (idle after a kernel
    /// task compares equal to the live `satp`) and leave this hart naming a
    /// root it never ran.
    #[inline(always)]
    fn user_entry_prepare(&self, word: usize) {
        crate::cpu::write_sstatus(crate::cpu::read_sstatus() & !crate::cpu::SSTATUS_SIE);
        // percpu-hint: SIE was cleared on the line above, so the id cannot go stale
        crate::tlb::publish(crate::cpu::hart_id(), word);
    }

    /// Every trap from U-mode builds its frame at the same address
    /// (`sscratch` less the frame size) and none writes its `regs[0]`, so the
    /// tag written there once, at the first entry, tags them all; a task's ABI
    /// is fixed at its slot's creation.
    #[inline(always)]
    fn user_frame_tag(&self, foreign: bool) -> u64 {
        if foreign { crate::trap::FRAME_TAG_FULL } else { crate::trap::FRAME_TAG_NATIVE }
    }

    /// The frame's `regs[0]`, relative to the `sscratch` the first entry sets
    /// (the frame's top).
    const USER_FRAME_TAG_OFF: isize = core::mem::offset_of!(crate::trap::TrapFrame, regs) as isize
        - core::mem::size_of::<crate::trap::TrapFrame>() as isize;

    /// `tp` is a general register: every trap frame saves it and every
    /// syscall preserves it (`azos_abi::syscall_nr`).
    const THREAD_POINTER: ThreadPointer = ThreadPointer::InFrame;
    #[inline(always)]
    fn user_tp_read(&self) -> u64 { 0 }
    #[inline(always)]
    fn user_tp_write(&self, _v: u64) {}
    #[inline(always)]
    fn user_tp_clear(&self) {}
    #[inline(always)]
    fn user_tp_to_load(&self, _have: u64, _want: u64) -> Option<u64> { None }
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

    type UserAccess = crate::cpu::UserAccess;

    #[inline]
    fn user_access(&self) -> Self::UserAccess {
        crate::cpu::UserAccess::enable()
    }

    #[inline]
    fn user_access_open(&self) -> bool {
        crate::cpu::read_sstatus() & crate::cpu::SSTATUS_SUM != 0
    }
}

/// `s0..s11`, the RISC-V calling convention's callee-saved integer set.
#[repr(C)]
#[derive(Default)]
pub struct CalleeSaved {
    pub s0: u64,
    pub s1: u64,
    pub s2: u64,
    pub s3: u64,
    pub s4: u64,
    pub s5: u64,
    pub s6: u64,
    pub s7: u64,
    pub s8: u64,
    pub s9: u64,
    pub s10: u64,
    pub s11: u64,
}
const _: () = assert!(core::mem::size_of::<CalleeSaved>() == 12 * 8);
