// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Off x86_64 each body that touches the CPU is the `todo!()` naming its mechanism (`on_x86!`).

use crate::{cpu, mmu, seed, tlb, InterruptState, Interrupts, UserAccess, X86_64};
#[cfg(target_arch = "x86_64")]
use crate::{Cpu, PAGE_SIZE};
use azos_arch_api::{ArchPlatform, ThreadPointer};

impl ArchPlatform for X86_64 {
    const KERNEL_PHYS_TO_VIRT_OFFSET: usize = mmu::DIRECT_MAP_BASE as usize;
    const KERNEL_IMAGE_OFFSET: usize = mmu::KERNEL_VA_OFFSET as usize;
    #[inline(always)]
    fn image_is_separate(&self) -> bool {
        true
    }
    #[inline(always)]
    fn is_image_va(&self, va: usize) -> bool {
        va >= Self::KERNEL_IMAGE_OFFSET
    }
    #[inline(always)]
    fn image_to_phys(&self, va: usize) -> usize {
        mmu::image_phys(va as u64) as usize
    }
    const KERNEL_HALF_IN_USER_ROOT: bool = false;
    const KERNEL_ROOT_SEPARATE: bool = false;
    /// The lower half of a 48-bit address.
    const DEVICE_REACH: usize = 1 << 47;
    const RAM_MAP_REACH: usize = mmu::DIRECT_MAP_BYTES as usize;
    const ELF_MACHINE: u16 = 0x3e;

    // mov dword [at], 0; mov dword [0], 0
    fn store_then_fault(at: u32) -> [u32; 6] {
        [0x0025_04c7 | at << 24, at >> 8, 0xc700_0000, 0x0000_2504, 0, 0]
    }

    fn user_elf_flags(&self) -> u32 { 0 }
    /// Below the page `sysret` may not return from (`mmu::user_top`).
    fn user_half_end(&self) -> usize {
        crate::mmu::user_top(crate::mmu::levels()) - azos_arch_api::PAGE_SIZE
    }
    /// `syscall` leaves RIP (RCX) past itself.
    #[inline(always)]
    fn syscall_resume_pc(&self, trap_pc: u64) -> u64 {
        trap_pc
    }
    #[inline]
    fn tlb_join(&self, cpu: usize) {
        assert!(tlb::note_hart_online(cpu), "boot CPU outside the TLB table");
    }
    #[inline]
    fn tlb_leave(&self, cpu: usize) -> usize {
        tlb::leave(cpu)
    }
    #[inline]
    fn tlb_return(&self, cpu: usize, word: usize) {
        tlb::stay(cpu, word)
    }
    #[inline]
    fn cpu_stop_available(&self, _cpu: usize) -> bool {
        on_x86!(crate::smp::cpu_stop_available(_cpu), "x86_64: cpu_stop_available: APIC ID + trampoline")
    }
    #[inline]
    unsafe fn cpu_stop_current(&self) -> isize {
        // SAFETY: the caller's contract.
        on_x86!(unsafe { crate::smp::stop_current() }, "x86_64: cpu_stop_current: park in hlt")
    }
    /// `trap_return` writes the end of the frame it leaves by to `TSS.RSP0` and to the syscall entry's stack word.
    unsafe fn restart_stack(&self, _top: usize, _f: extern "C" fn() -> !) -> ! {
        // SAFETY: the caller's contract. `ret`, as `context_switch` enters a new task: IBT does not track it and it needs
        // no retpoline. The 0 under it is the return address, so `f` starts with `rsp` 8 mod 16. `rbp` 0 ends a frame walk.
        on_x86!(unsafe {
            core::arch::asm!(
                "mov rsp, {top}", "xor ebp, ebp", "push 0", "push {f}", "ret",
                top = in(reg) _top, f = in(reg) _f, options(noreturn),
            )
        }, "x86_64: restart_stack")
    }
    #[inline]
    fn cpu_stop_resumed(&self, _r: isize) -> bool {
        on_x86!(_r == crate::smp::RESUMED, "x86_64: cpu_stop_resumed")
    }
    /// The CPU said it halted; an INIT then puts it in wait-for-SIPI.
    #[inline]
    fn cpu_confirm_stopped(&self, _cpu: usize) -> bool {
        on_x86!(crate::smp::cpu_parked(_cpu) && crate::smp::park_init(_cpu), "x86_64: cpu_confirm_stopped: parked + INIT")
    }
    #[inline(always)]
    fn irq_token_enabled(&self, token: u64) -> bool {
        token & cpu::RFLAGS_IF != 0
    }
    #[inline(always)]
    fn irq_mask(&self) -> usize {
        self.disable_all().0 as usize
    }
    #[inline(always)]
    fn irq_unmask(&self, token: usize) {
        self.restore(InterruptState(token as u64))
    }
    fn pt_tag_leaf(&self, word: u64) -> u64 {
        mmu::ptwin::tag(word)
    }
    fn pt_key_present(&self) -> bool {
        on_x86!(azos_arch_api::isa::x86_64::PKS.gate(cpu::features::detect().pks), "x86_64: pt_key_present: CPUID + Kconfig")
    }
    fn pt_lock_this_cpu(&self) -> bool {
        on_x86!(mmu::ptwin::lock_this_cpu(), "x86_64: pt_lock_this_cpu: CR4.PKS + IA32_PKRS")
    }
    #[inline(always)]
    fn pt_window_open(&self) -> u64 {
        on_x86!(mmu::ptwin::open(), "x86_64: pt_window_open: IA32_PKRS")
    }
    fn pt_locked_this_cpu(&self) -> bool {
        on_x86!(mmu::ptwin::locked_this_cpu(), "x86_64: pt_locked_this_cpu: CR4.PKS + IA32_PKRS")
    }
    fn pt_window_shut(&self) -> u64 {
        on_x86!(mmu::ptwin::shut(), "x86_64: pt_window_shut: IA32_PKRS")
    }
    #[inline(always)]
    fn pt_window_close(&self, _saved: u64) {
        on_x86!(mmu::ptwin::close(_saved), "x86_64: pt_window_close: IA32_PKRS")
    }
    /// x86 instruction fetch snoops the data cache (self-modifying code is
    /// coherent after a serializing instruction): no clean needed.
    fn icache_needs_dcache_clean(&self) -> bool { false }
    unsafe fn dcache_clean(&self, _va: usize, _len: usize) {}
    /// A serializing instruction on every CPU: `cpuid` here, and on every
    /// other online CPU (each publishes its root when it joins, `tlb::join`)
    /// the shootdown IPI with an empty range (its `iretq` serializes),
    /// waited for as a shootdown is.
    fn icache_sync_all(&self) {
        on_x86!({
            let _ = crate::firmware::platform::cpuid(0, 0);
            tlb::shootdown_kernel(0, 0);
        }, "x86_64: icache_sync_all: IPI + serialize on every CPU")
    }

    /// `syscall; jmp r12`, padded with `int3`, which fills the page too;
    /// `RCX` is past the `syscall`.
    #[inline]
    fn vdso_syscall_entry(&self) -> azos_arch_api::VdsoSyscallEntry {
        azos_arch_api::VdsoSyscallEntry { code: [0x0F, 0x05, 0x41, 0xFF, 0xE4, 0xCC, 0xCC, 0xCC], fill: 0xCC, trap_pc: 2 }
    }

    fn flush_tlb_page_all(&self, _va: usize) {
        on_x86!({ tlb::shootdown_kernel(_va, PAGE_SIZE); }, "x86_64: flush_tlb_page_all: invlpg + IPI shootdown")
    }

    unsafe fn zero_memory(&self, _va: usize, _len: usize) {
        // SAFETY: the caller owns `[_va, _va + _len)`, mapped writable. DF is
        // clear in the kernel (the ABI; every entry path clears it).
        on_x86!(unsafe {
            core::arch::asm!("rep stosb", inout("rdi") _va => _, inout("rcx") _len => _,
                in("al") 0u8, options(nostack, preserves_flags));
        }, "x86_64: zero_memory: rep stosb")
    }
    /// RDSEED, else RDRAND, when the boot selected one (`seed::select`);
    /// nothing on the host stub, where nothing selects.
    fn cpu_seed(&self, out: &mut [u8]) -> azos_arch_api::entropy::CpuSeed {
        seed::fill(out)
    }

    fn boot_seed(&self, out: &mut [u8]) -> usize {
        crate::ext::bootseed::take(out)
    }

    fn user_root_word(&self, root_phys: usize, asid: u16) -> usize {
        mmu::make_cr3(root_phys, asid, mmu::pcid_on()) as usize
    }

    fn user_root_asid(&self, word: usize) -> u16 {
        (word as u64 & mmu::CR3_PCID_MASK) as u16
    }
    fn user_root_with_asid(&self, word: usize, asid: u16) -> usize {
        let w = word as u64 & !(mmu::CR3_PCID_MASK | mmu::CR3_NOFLUSH);
        (w | (asid as u64 & mmu::CR3_PCID_MASK)) as usize
    }

    fn tlb_space_key(&self, word: usize) -> usize {
        mmu::cr3_root(word as u64) >> 12
    }
    /// `invpcid` all contexts, else a CR4.PGE toggle: every PCID.
    fn flush_tlb_all_contexts_local(&self) {
        on_x86!(mmu::cpu::flush_all(), "x86_64: flush_tlb_all_contexts_local")
    }

    fn publish_user_root(&self, _word: usize) {
        // percpu-hint: the arch contract: the switch and exec paths, interrupts off
        on_x86!(tlb::publish(self.hart_id(), _word & !(mmu::CR3_NOFLUSH as usize)), "x86_64: publish_user_root")
    }

    fn install_user_root_local(&self, _word: usize) {
        on_x86!({
            // percpu-hint: the arch contract: the switch and exec paths, interrupts off
            tlb::install_word(self.hart_id(), _word as u64);
            // Outside the generation scheme: the next user switch flushes.
            azos_arch_api::tlb_gen::mark_stale(self.hart_id());
        }, "x86_64: install_user_root_local: mov cr3")
    }

    fn leave_user_root_local(&self, _word: usize, _published: usize) {
        // percpu-hint: the arch contract: called on the exit path with interrupts off
        on_x86!(tlb::leave_word(self.hart_id(), _word as u64), "x86_64: leave_user_root_local: mov cr3")
    }

    type CalleeSaved = CalleeSaved;
    /// SysV has no callee-saved FP/SIMD register: the ring-3 XMM/YMM state
    /// is the FPU path's (saved at the switch, restored on the way to ring 3).
    type ForkRegs = crate::fork_regs::TaskForkRegs;

    #[inline(always)]
    fn fork_regs_clear_clobbers(&self, r: &mut crate::fork_regs::TaskForkRegs) {
        for i in crate::fork_regs::SYSCALL_CLOBBERED {
            r.gpr[i] = 0;
        }
    }


    #[inline(always)]
    fn fork_regs_spawn_start(&self, r: &mut crate::fork_regs::TaskForkRegs, user_sp: u64, startup: u64, seed_word: u64) {
        r.rsp = user_sp;
        r.gpr[crate::fork_regs::gpr::RSI] = startup;
        r.gpr[crate::fork_regs::gpr::RDX] = seed_word;
    }

    /// `rsp`, the FS base, and the `(0, stack, arg)` a native entry is
    /// promised in `rdi`, `rsi`, `rdx`. A native entry is a System V function
    /// entered as if called: `rsp + 8` is the 16-byte-aligned `stack` (the
    /// slot below it stands for a return address the `-> !` entry never
    /// uses). A Linux clone resumes after its `syscall` on `stack` itself.
    #[inline(always)]
    fn fork_regs_thread_start(&self, r: &mut crate::fork_regs::TaskForkRegs, stack: u64, tls: Option<u64>, arg: Option<u64>) {
        use crate::fork_regs::gpr;
        r.rsp = stack;
        if let Some(t) = tls {
            r.fs_base = t;
        }
        if let Some(a) = arg {
            r.rsp = stack - 8;
            r.gpr[gpr::RSI] = stack;
            r.gpr[gpr::RDX] = a;
        }
    }

    const TASK_ENTRY_SP_BIAS: usize = 8;
    const KERNEL_BELOW_USER_CEILING: bool = false;
    const USER_FRAME_TAG_OFF: isize = 0;

    /// The kernel's PML4 word (PCID 0), so a kernel task does not keep the
    /// last user root live in CR3 (published, that root could never be torn
    /// down: `root_holders` would refuse it while this CPU names it); 0
    /// before the kernel table exists (`context_switch.S` keeps the live root).
    #[inline]
    fn kernel_task_root(&self, kernel_pt: usize) -> u64 {
        if kernel_pt == 0 {
            return 0;
        }
        self.user_root_word(kernel_pt, 0) as u64
    }

    /// The FS base. Ring 3 cannot write it (FSGSBASE is not enabled), only
    /// zero it with a selector load.
    const THREAD_POINTER: ThreadPointer = ThreadPointer::KernelWritten;
    #[inline(always)]
    fn user_tp_read(&self) -> u64 {
        on_x86!(cpu::rdmsr(cpu::IA32_FS_BASE), "x86_64: user_tp_read: IA32_FS_BASE")
    }
    #[inline(always)]
    fn user_tp_write(&self, _v: u64) {
        on_x86!(cpu::wrmsr(cpu::IA32_FS_BASE, _v), "x86_64: user_tp_write: IA32_FS_BASE")
    }
    #[inline(always)]
    fn user_tp_clear(&self) {
        self.user_tp_write(0)
    }
    #[inline(always)]
    fn user_tp_to_load(&self, have: u64, want: u64) -> Option<u64> {
        cpu::fs_base_to_load(have, want)
    }

    #[inline(always)]
    fn user_tp_forget_selectors(&self) {
        on_x86!(if cpu::user_selectors() != 0 {
            cpu::null_user_selectors();
        }, "x86_64: user_tp_forget_selectors: FS/GS selectors")
    }

    #[inline]
    unsafe fn user_copy(&self, dst: *mut u8, src: *const u8, n: usize) -> bool {
        // SAFETY: the caller's contract.
        unsafe { crate::user_copy::copy(dst, src, n) }
    }

    fn user_copy_recovery(&self, pc: usize) -> Option<usize> {
        crate::user_copy::recovery(pc)
    }

    type UserAccess = UserAccess;

    #[inline]
    fn user_access(&self) -> UserAccess {
        #[cfg(target_arch = "x86_64")]
        if mmu::smap_on() {
            mmu::cpu::stac();
        }
        UserAccess
    }

    #[inline]
    fn user_access_open(&self) -> bool {
        on_x86!(mmu::smap_on() && cpu::rflags() & cpu::features::RFLAGS_AC != 0, "x86_64: user_access_open: RFLAGS.AC")
    }
}

/// `rbx`, `rbp`, `r12..r15`, in the order `context_switch.S` saves them.
#[repr(C)]
#[derive(Default)]
pub struct CalleeSaved {
    pub rbx: u64,
    pub rbp: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
}
const _: () = assert!(core::mem::size_of::<CalleeSaved>() == 6 * 8);
