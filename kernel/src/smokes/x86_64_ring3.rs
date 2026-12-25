// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! x86_64: ring 3 without a user image (ktest `x86_ring3_syscall_fork_fp`).
//! Calls go through the vDSO, so `SYSCALL_VDSO_ONLY` is covered either way. Fork's XSAVE image keeps the child's XMM0. `wait` writes through SMAP and breaks the COW stack page.
//! The result page is `LOCKED_ARENA_VA`: fork neither shares nor copies it, and tearing the space down does not free it.

use core::sync::atomic::{AtomicUsize, Ordering};

use azos_arch::PagePerms;
use azos_mm::{addr, pmm, vmm};

/// User half, which holds no kernel RAM (`KERNEL_VA_OFFSET`), outside every table the kernel shares.
const CODE_VA: usize = 0x4000_0000;
const STACK_TOP: usize = azos_sched::process::USER_STACK_TOP;
const RESULT_VA: usize = azos_sched::process::LOCKED_ARENA_VA;
const MARK: u64 = 0x1122_3344_5566_7788;
const DONE: u64 = 0x600d;
const BAD: u64 = 0xbad;
/// First word of the result page the #DB test uses as ring 3's stack.
const FILL_FROM: usize = 8;

core::arch::global_asm!(
    ".pushsection .rodata.x86_ring3_code, \"a\"",
    ".globl x86_ring3_code_start",
    ".globl x86_ring3_code_end",
    // A call refuses a register it does not name unless it is zero.
    ".macro x86_ring3_no_args",
    "    xorl %edi, %edi",
    "    xorl %esi, %esi",
    "    xorl %edx, %edx",
    "    xorl %r10d, %r10d",
    "    xorl %r8d, %r8d",
    "    xorl %r9d, %r9d",
    ".endm",
    "x86_ring3_code_start:",
    "    subq $64, %rsp",
    "    movabsq ${result}, %r15",
    "    movabsq ${mark}, %rax",
    "    movq %rax, %xmm0",
    "    x86_ring3_no_args",
    "    movl ${yield_}, %eax",
    "    leaq 8f(%rip), %r12",
    "    movabsq ${yield__e}, %r11",
    "    jmp *%r11",
    "8:",
    "    movq %rax, 0(%r15)",
    "    movq %xmm0, %rbx",
    "    movabsq ${mark}, %rcx",
    "    cmpq %rcx, %rbx",
    "    jne 9f",
    "    movq $1, 8(%r15)",
    "    x86_ring3_no_args",
    "    movl ${foreign_entry}, %eax",
    "    movl ${entry}, %edi",
    "    leaq 8f(%rip), %r12",
    "    movabsq ${foreign_entry_e}, %r11",
    "    jmp *%r11",
    "8:",
    "    testq %rax, %rax",
    "    jnz 9f",
    "    x86_ring3_no_args",
    "    movl ${foreign_fork}, %eax",
    "    leaq 8f(%rip), %r12",
    "    movabsq ${foreign_fork_e}, %r11",
    "    jmp *%r11",
    "8:",
    "    testq %rax, %rax",
    "    js 9f",
    "    jz 5f",
    "    movq %rax, %r14",
    "    movq %rax, 16(%r15)",
    "1:  movq ${wait_ns}, %rdx",
    "    xorl %r10d, %r10d",
    "    xorl %r8d, %r8d",
    "    xorl %r9d, %r9d",
    "    movl ${self_}, %edi",
    "    movl ${wait_op}, %esi",
    "    movl ${invoke}, %eax",
    "    leaq 8f(%rip), %r12",
    "    movabsq ${invoke_e}, %r11",
    "    jmp *%r11",
    "8:",
    "    cmpq %r14, %rax",
    "    je 2f",
    "    x86_ring3_no_args",
    "    movl ${yield_}, %eax",
    "    leaq 8f(%rip), %r12",
    "    movabsq ${yield__e}, %r11",
    "    jmp *%r11",
    "8:",
    "    jmp 1b",
    "2:  movslq %edx, %rax",
    "    movq %rax, 24(%r15)",
    "    movq ${done}, 32(%r15)",
    "    xorl %edi, %edi",
    "    movl ${exit}, %eax",
    "    leaq 8f(%rip), %r12",
    "    movabsq ${exit_e}, %r11",
    "    jmp *%r11",
    "8:",
    "5:  movq %xmm0, %rbx",
    "    movabsq ${mark}, %rcx",
    "    cmpq %rcx, %rbx",
    "    jne 6f",
    "    movl $42, %edi",
    "    movl ${exit}, %eax",
    "    leaq 8f(%rip), %r12",
    "    movabsq ${exit_e}, %r11",
    "    jmp *%r11",
    "8:",
    "6:  movl $43, %edi",
    "    movl ${exit}, %eax",
    "    leaq 8f(%rip), %r12",
    "    movabsq ${exit_e}, %r11",
    "    jmp *%r11",
    "8:",
    "9:  movq ${bad}, 32(%r15)",
    "    movl $1, %edi",
    "    movl ${exit}, %eax",
    "    leaq 8f(%rip), %r12",
    "    movabsq ${exit_e}, %r11",
    "    jmp *%r11",
    "8:",
    "x86_ring3_code_end:",
    ".popsection",
    // The stack is the rest of the result page, filled here and never used: one `syscall`, then `int3`, and it must still hold the fill.
    ".pushsection .rodata.x86_ring3_debug, \"a\"",
    ".globl x86_ring3_debug_start",
    ".globl x86_ring3_debug_end",
    "x86_ring3_debug_start:",
    "    movabsq ${result}, %r15",
    "    leaq ${page}(%r15), %rsp",
    "    movabsq ${mark}, %rax",
    "    movl ${fill_from}, %ecx",
    "7:  movq %rax, (%r15,%rcx,8)",
    "    incl %ecx",
    "    cmpl ${page} / 8, %ecx",
    "    jne 7b",
    "    movl ${getpid}, %eax",
    "    leaq 8f(%rip), %r12",
    "    movabsq ${getpid_e}, %r11",
    "    jmp *%r11",
    "8:",
    "    movq %rax, 0(%r15)",
    "    int3",
    "    movq ${bad}, 32(%r15)",
    "9:  jmp 9b",
    "x86_ring3_debug_end:",
    ".popsection",
    result = const RESULT_VA,
    mark = const MARK,
    done = const DONE,
    bad = const BAD,
    page = const azos_arch::PAGE_SIZE,
    fill_from = const FILL_FROM,
    getpid = const azos_abi::syscall_nr::SYS_GETPID,
    getpid_e = const azos_abi::vdso::syscall_entry_at(azos_abi::vdso::VDSO_USER_BASE, azos_abi::syscall_nr::SYS_GETPID),
    invoke = const azos_abi::syscall_nr::SYS_INVOKE,
    self_ = const azos_abi::invoke::DOMAIN_SELF.to_word(),
    foreign_entry = const azos_abi::syscall_nr::SYS_FOREIGN_ENTRY,
    foreign_fork = const azos_abi::syscall_nr::SYS_FOREIGN_FORK,
    entry = const CODE_VA,
    wait_op = const azos_abi::invoke::INVOKE_REGS as u32 | azos_abi::invoke::DOMAIN_WAIT as u32,
    wait_ns = const 1_000_000_000u64,
    yield_ = const azos_abi::syscall_nr::SYS_YIELD,
    exit = const azos_abi::syscall_nr::SYS_EXIT,
    exit_e = const azos_abi::vdso::syscall_entry_at(azos_abi::vdso::VDSO_USER_BASE, azos_abi::syscall_nr::SYS_EXIT),
    foreign_entry_e = const azos_abi::vdso::syscall_entry_at(azos_abi::vdso::VDSO_USER_BASE, azos_abi::syscall_nr::SYS_FOREIGN_ENTRY),
    foreign_fork_e = const azos_abi::vdso::syscall_entry_at(azos_abi::vdso::VDSO_USER_BASE, azos_abi::syscall_nr::SYS_FOREIGN_FORK),
    invoke_e = const azos_abi::vdso::syscall_entry_at(azos_abi::vdso::VDSO_USER_BASE, azos_abi::syscall_nr::SYS_INVOKE),
    yield__e = const azos_abi::vdso::syscall_entry_at(azos_abi::vdso::VDSO_USER_BASE, azos_abi::syscall_nr::SYS_YIELD),
    options(att_syntax),
);

unsafe extern "C" {
    static x86_ring3_code_start: u8;
    static x86_ring3_code_end: u8;
    static x86_ring3_debug_start: u8;
    static x86_ring3_debug_end: u8;
}

static ROOT: AtomicUsize = AtomicUsize::new(0);
static RESULT_FRAME: AtomicUsize = AtomicUsize::new(0);

fn user_task(_: usize) {
    use azos_arch::ArchPlatform;
    let root = ROOT.load(Ordering::Acquire);
    let word = azos_arch::ARCH.user_root_word(root, 0);
    let space = azos_mm::aspace::create(root);
    if let Some(space) = space {
        let page = azos_arch::PAGE_SIZE;
        let frame = RESULT_FRAME.load(Ordering::Acquire);
        let _ = azos_mm::pager::reserve_phys(space, RESULT_VA, RESULT_VA + page, true, frame, azos_arch_api::MemType::WB, false);
    }
    azos_sched::set_current_user_info(word as u64, space, 0);
    // SAFETY: `root` maps the code and stack pages USER and every kernel entry; this kernel task never returns to its kernel stack.
    unsafe { azos_sched::sret_to_user(CODE_VA, STACK_TOP, word, 0) }
}

fn result(i: usize) -> u64 {
    let p = addr::phys_to_virt(RESULT_FRAME.load(Ordering::Acquire)) as *const u64;
    // SAFETY: the result frame is this test's, mapped in the kernel's RAM map.
    unsafe { core::ptr::read_volatile(p.add(i)) }
}

fn setup(start: usize, end: usize) -> Result<(), &'static str> {
    let page = |_| pmm::alloc_page().map(|p| p.as_usize()).map_err(|_| "no frame");
    let (code, stack, res) = (page(0)?, page(1)?, page(2)?);
    let len = end - start;
    // SAFETY: a fresh frame, mapped in the kernel's RAM map; the code block is `len` bytes of .rodata.
    unsafe { core::ptr::copy_nonoverlapping(start as *const u8, addr::phys_to_virt(code) as *mut u8, len) };
    let root = vmm::create_pagetable().map_err(|_| "no page table")?;
    let ps = azos_arch::PAGE_SIZE;
    let vdso_code = azos_mm::vdso::code_page_phys();
    if vdso_code == 0
        || vmm::map(root, azos_mm::vdso::VDSO_CODE_VA, vdso_code, PagePerms::USER_RX).is_err()
        || vmm::map(root, CODE_VA, code, PagePerms::USER_RX).is_err()
        || vmm::map(root, STACK_TOP - ps, stack, PagePerms::USER_RW).is_err()
        || vmm::map(root, RESULT_VA, res, PagePerms::USER_RW).is_err()
    {
        return Err("could not map the user pages");
    }
    // Kernel entries last (the loader's order): nothing of the task's own tables may sit where a kernel entry must go.
    if vmm::kernel_entry_collision(root).is_some() {
        return Err("the hand-built table collides with a kernel entry");
    }
    vmm::copy_kernel_entries_to_user(root);
    RESULT_FRAME.store(res, Ordering::Release);
    ROOT.store(root, Ordering::Release);
    Ok(())
}

azos_ktest::ktest_late! {
    fn x86_ring3_syscall_fork_fp() {
        setup((&raw const x86_ring3_code_start) as usize, (&raw const x86_ring3_code_end) as usize)?;
        azos_sched::task_create("x86-ring3", user_task, 0, azos_sched::DEFAULT_PRIORITY);
        crate::ktest::wait("the ring-3 process never wrote its verdict", || result(4) != 0)?;
        if result(4) == BAD {
            return Err("ring 3: XMM0 changed across SYS_YIELD, or the fork failed");
        }
        if result(4) != DONE {
            return Err("ring 3: the verdict word is neither done nor bad");
        }
        if result(0) != 0 {
            return Err("SYS_YIELD did not answer 0");
        }
        if result(1) != 1 {
            return Err("XMM0 did not survive the syscall");
        }
        if result(2) == 0 {
            return Err("the fork returned no child TID");
        }
        match result(3) {
            42 => Ok(()),
            43 => Err("the forked child's XMM0 is not the parent's"),
            _ => Err("the wait wrote another status than the child's 42"),
        }
    }
}

static DISARMED: AtomicUsize = AtomicUsize::new(0);

fn watched_task(_: usize) {
    crate::entry::x86_64::trap::watch_entries(true);
    user_task(0);
}

fn disarm_task(_: usize) {
    crate::entry::x86_64::trap::watch_entries(false);
    DISARMED.store(1, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn x86_debug_trap_own_stack() {
        use crate::entry::x86_64::trap::{KERNEL_DEBUG_SLOTS, KERNEL_DEBUG_TRAPS};
        let cpu = i8::from(azos_percpu::cpu_online(1));
        setup((&raw const x86_ring3_debug_start) as usize, (&raw const x86_ring3_debug_end) as usize)?;
        DISARMED.store(0, Ordering::Release);
        let before = KERNEL_DEBUG_TRAPS.load(Ordering::Acquire);
        KERNEL_DEBUG_SLOTS.store(0, Ordering::Release);
        azos_sched::task_create_affinity("x86-debug", watched_task, 0, azos_sched::DEFAULT_PRIORITY, cpu);
        let ran = crate::ktest::wait("the watched ring-3 task made no syscall, or its int3 did not reach the stub", || {
            result(0) != 0 && KERNEL_DEBUG_SLOTS.load(Ordering::Acquire) == 0b11
        });
        azos_sched::task_create_affinity("x86-disarm", disarm_task, 0, azos_sched::DEFAULT_PRIORITY, cpu);
        crate::ktest::wait("the breakpoints were not cleared", || DISARMED.load(Ordering::Acquire) != 0)?;
        ran?;
        if KERNEL_DEBUG_TRAPS.load(Ordering::Acquire) < before + 2 {
            return Err("fewer than two #DB counted");
        }
        if (FILL_FROM..azos_arch::PAGE_SIZE / 8).any(|i| result(i) != MARK) {
            return Err("a #DB frame was written on ring 3's stack");
        }
        if result(4) != 0 {
            return Err("ring 3 ran on past its int3");
        }
        Ok(())
    }
}
