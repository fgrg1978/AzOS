// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The real `mmu.rs`, via `#[path]`. A host has no Zicboz, so the scalar zero is the real fallback.

#[path = "../../../../../../arch/riscv/src/mmu.rs"]
pub mod mmu;

pub mod cache {
    /// # Safety
    ///
    /// Same contract as `core::ptr::write_bytes(addr, 0, len)`.
    pub unsafe fn zero_memory(addr: usize, len: usize) {
        unsafe { core::ptr::write_bytes(addr as *mut u8, 0, len) };
    }
}

pub use azos_arch_api::ArchPlatform;
pub use mmu::{PAGE_SHIFT, PAGE_SIZE};

pub struct Arch;
pub static ARCH: Arch = Arch;
pub type ArchImpl = Arch;

impl azos_arch_api::UserFp for Arch {
    type State = ();
    const ZERO_STATE: () = ();
    const FIRST_USE: azos_arch_api::FpFirstUse = azos_arch_api::FpFirstUse::Trap;
    fn fp_init(&self, _s: &mut ()) {}
    unsafe fn fp_save(&self, _s: *mut ()) {}
    unsafe fn fp_load(&self, _s: *const ()) {}
    fn fp_live(&self, _cpu: usize) -> usize { 0 }
    fn fp_set_live(&self, _cpu: usize, _area: usize) {}
    fn fp_user_enable(&self, _frame: usize) {}
    fn fp_user_disable(&self, _frame: usize) {}
    fn fp_scrub(&self) {}
    fn fp_dirty(&self, _frame: usize) -> bool { true }
    fn fp_without_task(&self) -> bool { false }
}

impl azos_arch_api::ArchPlatform for Arch {
    fn icache_needs_dcache_clean(&self) -> bool { false }
    unsafe fn dcache_clean(&self, _va: usize, _len: usize) {}
    fn icache_sync_all(&self) {}
    fn vdso_syscall_entry(&self) -> azos_arch_api::VdsoSyscallEntry {
        azos_arch_api::VdsoSyscallEntry { code: [0x73, 0, 0, 0, 0x67, 0x80, 0, 0], fill: 0, trap_pc: 0 }
    }
    fn flush_tlb_page_all(&self, _va: usize) {}
    unsafe fn zero_memory(&self, va: usize, len: usize) {
        unsafe { core::ptr::write_bytes(va as *mut u8, 0, len) };
    }
    fn cpu_seed(&self, _out: &mut [u8]) -> azos_arch_api::entropy::CpuSeed {
        azos_arch_api::entropy::CpuSeed::NONE
    }
    fn user_root_word(&self, root_phys: usize, asid: u16) -> usize { mmu::make_satp(root_phys, asid) }
    fn install_user_root_local(&self, _word: usize) {}
    fn leave_user_root_local(&self, _word: usize, _published: usize) {}
    const KERNEL_PHYS_TO_VIRT_OFFSET: usize = 0;
    const KERNEL_IMAGE_OFFSET: usize = 0;
    fn image_is_separate(&self) -> bool { false }
    fn is_image_va(&self, _va: usize) -> bool { false }
    fn image_to_phys(&self, va: usize) -> usize { va }
    const KERNEL_HALF_IN_USER_ROOT: bool = false;
    const KERNEL_ROOT_SEPARATE: bool = false;
    const DEVICE_REACH: usize = 1 << 38;
    const RAM_MAP_REACH: usize = 1 << 38;
    const ELF_MACHINE: u16 = 0xf3;
    fn store_then_fault(_: u32) -> [u32; 6] { [0; 6] }
    /// Compressed instructions only, as a hart without F and D.
    fn user_elf_flags(&self) -> u32 { 1 }
    fn syscall_resume_pc(&self, trap_pc: u64) -> u64 { trap_pc + 4 }
    fn tlb_join(&self, _cpu: usize) {}
    fn tlb_leave(&self, _cpu: usize) -> usize { 0 }
    fn tlb_return(&self, _cpu: usize, _word: usize) {}
    fn cpu_stop_available(&self, _cpu: usize) -> bool { false }
    unsafe fn cpu_stop_current(&self) -> isize { -1 }
    unsafe fn restart_stack(&self, _top: usize, _f: extern "C" fn() -> !) -> ! { unreachable!("no task has a kernel stack here") }
    fn cpu_stop_resumed(&self, _r: isize) -> bool { false }
    fn cpu_confirm_stopped(&self, _cpu: usize) -> bool { false }
    fn irq_token_enabled(&self, _token: u64) -> bool { true }
    fn irq_mask(&self) -> usize { 0 }
    fn irq_unmask(&self, _token: usize) {}
    // A task context and a fork register file of the riscv64 shape the
    // host's ISA-neutral code is written against: no callee-saved words.
    type CalleeSaved = ();
    type ForkRegs = [u64; 32];
    fn fork_regs_clear_clobbers(&self, _r: &mut [u64; 32]) {}
    fn fork_regs_spawn_start(&self, r: &mut [u64; 32], user_sp: u64, startup: u64, seed_word: u64) {
        r[2] = user_sp;
        r[11] = startup;
        r[12] = seed_word;
    }
    fn fork_regs_thread_start(&self, r: &mut [u64; 32], stack: u64, tls: Option<u64>, arg: Option<u64>) {
        r[2] = stack;
        if let Some(t) = tls {
            r[4] = t;
        }
        if let Some(a) = arg {
            r[12] = a;
        }
    }
    fn kernel_task_root(&self, _kernel_pt: usize) -> u64 { 0 }
    const TASK_ENTRY_SP_BIAS: usize = 0;
    const KERNEL_BELOW_USER_CEILING: bool = false;
    const USER_FRAME_TAG_OFF: isize = 0;
    // No thread pointer to switch: the host runs no task.
    const THREAD_POINTER: azos_arch_api::ThreadPointer = azos_arch_api::ThreadPointer::InFrame;
    fn user_tp_read(&self) -> u64 { 0 }
    fn user_tp_write(&self, _v: u64) {}
    fn user_tp_clear(&self) {}
    fn user_tp_to_load(&self, _have: u64, _want: u64) -> Option<u64> { None }
    fn user_tp_forget_selectors(&self) {}
    type UserAccess = ();
    fn user_access(&self) {}
    fn user_access_open(&self) -> bool { false }
    unsafe fn user_copy(&self, dst: *mut u8, src: *const u8, n: usize) -> bool {
        // SAFETY: the caller's contract.
        unsafe { core::ptr::copy_nonoverlapping(src, dst, n) };
        true
    }
    fn user_copy_recovery(&self, _pc: usize) -> Option<usize> { None }
}
