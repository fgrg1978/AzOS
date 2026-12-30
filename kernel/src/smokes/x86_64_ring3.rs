// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! x86_64: ring 3 without a user image (ktest `x86_ring3_syscall_fork_fp`).
//! Calls go through the vDSO, so `SYSCALL_VDSO_ONLY` is covered either way. Fork's XSAVE image keeps the child's XMM0. `wait` writes through SMAP and breaks the COW stack page.
//! The result page is `LOCKED_ARENA_VA`: fork neither shares nor copies it, and tearing the space down does not free it.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use azos_arch::PagePerms;
use azos_mm::{addr, pmm, vmm};

/// User half, which holds no kernel RAM (`KERNEL_VA_OFFSET`), outside every table the kernel shares.
const CODE_VA: usize = 0x4000_0000;
const STACK_TOP: usize = azos_sched::process::USER_STACK_TOP;
const RESULT_VA: usize = azos_sched::process::LOCKED_ARENA_VA;
const MARK: u64 = 0x1122_3344_5566_7788;
const DONE: u64 = 0x600d;
const BAD: u64 = 0xbad;
/// Pages ring 3 touches for the first time under the NMI flood, one at a time.
const TOUCH_VA: usize = 0x5000_0000;
const TOUCH_PAGES: usize = 1000;
const NMI_FLOOD: usize = 10_000;
/// A positive 32-bit immediate: `cmpq` sign-extends it.
const PATTERN: u64 = 0x5AFE_1DEA;
const _: () = assert!(NMI_FLOOD % TOUCH_PAGES == 0 && TOUCH_VA < 1 << 31);
/// First word of the result page the #DB test uses as ring 3's stack.
const FILL_FROM: usize = 8;
/// Fork test words: 5 the last wait answer, 6 the handle ring 3 waits on, written by the kernel: a handle is a full word, and a
/// `movl` keeps only its low half. Everything the code does load with `movl` must fit one.
const LAST_WAIT: usize = 5;
const WAIT_HANDLE: usize = 6;
const _: () = assert!(
    CODE_VA as u64 <= u32::MAX as u64
        && (azos_abi::invoke::INVOKE_REGS | azos_abi::invoke::DOMAIN_WAIT as u64) <= u32::MAX as u64
        && azos_abi::error::Status::TimedOut.to_syscall_ret() >= i32::MIN as i64
);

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
    "    movl ${guest_entry}, %eax",
    "    movl ${entry}, %edi",
    "    leaq 8f(%rip), %r12",
    "    movabsq ${guest_entry_e}, %r11",
    "    jmp *%r11",
    "8:",
    "    testq %rax, %rax",
    "    jnz 9f",
    "    x86_ring3_no_args",
    "    movl ${guest_copy}, %eax",
    "    leaq 8f(%rip), %r12",
    "    movabsq ${guest_copy_e}, %r11",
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
    "    movq 48(%r15), %rdi",
    "    movl ${wait_op}, %esi",
    "    movl ${invoke}, %eax",
    "    leaq 8f(%rip), %r12",
    "    movabsq ${invoke_e}, %r11",
    "    jmp *%r11",
    "8:",
    "    movq %rax, 40(%r15)",
    "    cmpq %r14, %rax",
    "    je 2f",
    "    cmpq ${timed_out}, %rax",
    "    jne 9f",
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
    "    leaq {page}(%r15), %rsp",
    "    movabsq ${mark}, %rax",
    "    movl ${fill_from}, %ecx",
    "7:  movq %rax, (%r15,%rcx,8)",
    "    incl %ecx",
    "    cmpl ${page} / 8, %ecx",
    "    jne 7b",
    "    movl ${guest_id}, %eax",
    "    leaq 8f(%rip), %r12",
    "    movabsq ${guest_id_e}, %r11",
    "    jmp *%r11",
    "8:",
    "    movq %rax, 0(%r15)",
    "    int3",
    "    movq ${bad}, 32(%r15)",
    "9:  jmp 9b",
    "x86_ring3_debug_end:",
    ".popsection",
    // Ring 3 under a flood of NMIs: every register but rsp and the two addresses holds `pattern` over a store that may fault and a run of
    // instructions, then the ones a call keeps over a call. Result words: 0 rounds, 4 verdict, 5 stop, 6 pages open, 7 pages touched, 8 rsp, 9 pid.
    ".pushsection .rodata.x86_ring3_flood, \"a\"",
    ".globl x86_ring3_flood_start",
    ".globl x86_ring3_flood_end",
    ".macro x86_ring3_guest_id",
    "    x86_ring3_no_args",
    "    movl ${guest_id}, %eax",
    "    leaq 8f(%rip), %r12",
    "    movabsq ${guest_id_e}, %r11",
    "    jmp *%r11",
    "8:",
    ".endm",
    "x86_ring3_flood_start:",
    "    subq $64, %rsp",
    "    movabsq ${result}, %r15",
    "    movq ${touch}, %r14",
    "    movq %rsp, 64(%r15)",
    "    x86_ring3_guest_id",
    "    movq %rax, 72(%r15)",
    "1:",
    ".irp reg, rax, rbx, rcx, rdx, rsi, rdi, rbp, r8, r9, r10, r11, r12, r13",
    "    movq ${pattern}, %\\reg",
    ".endr",
    "    movb $1, (%r14)",
    ".rept 64",
    "    nop",
    ".endr",
    ".irp reg, rax, rbx, rcx, rdx, rsi, rdi, rbp, r8, r9, r10, r11, r12, r13",
    "    cmpq ${pattern}, %\\reg",
    "    jne 9f",
    ".endr",
    "    x86_ring3_guest_id",
    "    cmpq 72(%r15), %rax",
    "    jne 9f",
    ".irp reg, rbx, rbp, r13",
    "    cmpq ${pattern}, %\\reg",
    "    jne 9f",
    ".endr",
    "    cmpq 64(%r15), %rsp",
    "    jne 9f",
    "    movq 56(%r15), %rax",
    "    cmpq 48(%r15), %rax",
    "    jae 2f",
    "    incq 56(%r15)",
    "    addq ${page}, %r14",
    "2:  incq (%r15)",
    "    cmpq $0, 40(%r15)",
    "    je 1b",
    "    movq ${done}, 32(%r15)",
    "    jmp 4f",
    "9:  movq ${bad}, 32(%r15)",
    "4:  x86_ring3_no_args",
    "    movl ${exit}, %eax",
    "    leaq 8f(%rip), %r12",
    "    movabsq ${exit_e}, %r11",
    "    jmp *%r11",
    "8:",
    "x86_ring3_flood_end:",
    ".popsection",
    result = const RESULT_VA,
    touch = const TOUCH_VA,
    pattern = const PATTERN,
    mark = const MARK,
    done = const DONE,
    bad = const BAD,
    page = const azos_arch::PAGE_SIZE,
    fill_from = const FILL_FROM,
    guest_id = const azos_abi::syscall_nr::SYS_GETPID,
    guest_id_e = const azos_abi::vdso::syscall_entry_at(azos_abi::vdso::VDSO_USER_BASE, azos_abi::syscall_nr::SYS_GETPID),
    invoke = const azos_abi::syscall_nr::SYS_INVOKE,
    timed_out = const azos_abi::error::Status::TimedOut.to_syscall_ret(),
    guest_entry = const azos_abi::syscall_nr::SYS_FOREIGN_ENTRY,
    guest_copy = const azos_abi::syscall_nr::SYS_FOREIGN_FORK,
    entry = const CODE_VA,
    wait_op = const azos_abi::invoke::INVOKE_REGS as u32 | azos_abi::invoke::DOMAIN_WAIT as u32,
    wait_ns = const 1_000_000_000u64,
    yield_ = const azos_abi::syscall_nr::SYS_YIELD,
    exit = const azos_abi::syscall_nr::SYS_EXIT,
    exit_e = const azos_abi::vdso::syscall_entry_at(azos_abi::vdso::VDSO_USER_BASE, azos_abi::syscall_nr::SYS_EXIT),
    guest_entry_e = const azos_abi::vdso::syscall_entry_at(azos_abi::vdso::VDSO_USER_BASE, azos_abi::syscall_nr::SYS_FOREIGN_ENTRY),
    guest_copy_e = const azos_abi::vdso::syscall_entry_at(azos_abi::vdso::VDSO_USER_BASE, azos_abi::syscall_nr::SYS_FOREIGN_FORK),
    invoke_e = const azos_abi::vdso::syscall_entry_at(azos_abi::vdso::VDSO_USER_BASE, azos_abi::syscall_nr::SYS_INVOKE),
    yield__e = const azos_abi::vdso::syscall_entry_at(azos_abi::vdso::VDSO_USER_BASE, azos_abi::syscall_nr::SYS_YIELD),
    options(att_syntax),
);

unsafe extern "C" {
    static x86_ring3_code_start: u8;
    static x86_ring3_code_end: u8;
    static x86_ring3_debug_start: u8;
    static x86_ring3_debug_end: u8;
    static x86_ring3_flood_start: u8;
    static x86_ring3_flood_end: u8;
}

static ROOT: AtomicUsize = AtomicUsize::new(0);
static RESULT_FRAME: AtomicUsize = AtomicUsize::new(0);

/// `touch`: pages reserved at [`TOUCH_VA`], each of which faults once.
fn user_task(touch: usize) {
    use azos_arch::ArchPlatform;
    let root = ROOT.load(Ordering::Acquire);
    let word = azos_arch::ARCH.user_root_word(root, 0);
    let space = azos_mm::aspace::create(root);
    if let Some(space) = space {
        let page = azos_arch::PAGE_SIZE;
        let frame = RESULT_FRAME.load(Ordering::Acquire);
        let _ = azos_mm::pager::reserve_phys(space, RESULT_VA, RESULT_VA + page, true, frame, azos_arch_api::MemType::WB, false);
        if touch != 0 {
            let _ = azos_mm::pager::reserve(space, TOUCH_VA, TOUCH_VA + touch * page, true);
        }
    }
    azos_sched::set_current_user_info(word as u64, space, 0);
    // SAFETY: `root` maps the code and stack pages USER and every kernel entry; this kernel task never returns to its kernel stack.
    unsafe { azos_sched::sret_to_user(CODE_VA, STACK_TOP, word, 0) }
}

fn word(i: usize) -> &'static AtomicU64 {
    let p = addr::phys_to_virt(RESULT_FRAME.load(Ordering::Acquire)) as *mut u64;
    assert!(i < azos_arch::PAGE_SIZE / 8);
    // SAFETY: the result frame is this test's until the machine stops, mapped in the kernel's RAM map.
    unsafe { AtomicU64::from_ptr(p.add(i)) }
}

fn result(i: usize) -> u64 {
    word(i).load(Ordering::Acquire)
}

fn tell(i: usize, v: u64) {
    word(i).store(v, Ordering::Release);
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
        let own = azos_abi::invoke::DOMAIN_SELF.to_word() as u64;
        tell(WAIT_HANDLE, if canary!("x86-clone-wait-handle-cut") { own as u32 as u64 } else { own });
        azos_sched::task_create("x86-ring3", user_task, 0, azos_sched::DEFAULT_PRIORITY);
        let told = crate::ktest::wait("the ring-3 process never wrote its verdict", || result(4) != 0);
        if told.is_err() || result(4) != DONE {
            crate::kprintln!(
                "[KTEST] x86 ring3 fork: yield {:#x} xmm {:#x} child {:#x} status {:#x} verdict {:#x} last wait {}",
                result(0), result(1), result(2), result(3), result(4), result(LAST_WAIT) as i64
            );
        }
        told?;
        if result(4) == BAD {
            return Err("ring 3: XMM0 changed across SYS_YIELD, the fork failed, or the wait answered an error");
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

/// NMIs CPU 1 took so far.
static FLOOD_SENT: AtomicUsize = AtomicUsize::new(0);
/// 0 while the sender runs, else how it ended.
static FLOOD_OVER: AtomicUsize = AtomicUsize::new(0);
const ALL_TAKEN: usize = 1;
const ONE_LOST: usize = 2;
const RING3_ENDED: usize = 3;

/// One NMI at a time: two in a row are one to the CPU that has not taken the first. The gap between them walks over the loop of ring 3.
fn flood_task(_: usize) {
    use crate::entry::x86_64::trap::{send_nmi, NMIS};
    use azos_arch::{Cpu, ARCH};
    let mut over = ALL_TAKEN;
    for i in 0..NMI_FLOOD {
        if i % (NMI_FLOOD / TOUCH_PAGES) == 0 {
            tell(6, (i / (NMI_FLOOD / TOUCH_PAGES)) as u64);
        }
        let before = NMIS.load(Ordering::Acquire);
        let sent = send_nmi(1);
        let start = ARCH.now_ticks();
        while sent && NMIS.load(Ordering::Acquire) == before && ARCH.now_ticks().wrapping_sub(start) < ARCH.timer_freq() {
            core::hint::spin_loop();
        }
        if NMIS.load(Ordering::Acquire) != before + 1 {
            over = ONE_LOST;
            break;
        }
        if result(4) != 0 {
            over = RING3_ENDED;
            break;
        }
        FLOOD_SENT.store(i + 1, Ordering::Release);
        for _ in 0..i % 97 {
            core::hint::spin_loop();
        }
    }
    tell(5, 1);
    FLOOD_OVER.store(over, Ordering::Release);
}

// NMIs that find a CPU in ring 3, in the kernel and, with the kernel isolated, on ring 3's root in the entry code. Canary:
// `canary=x86-nmi-spoils-rbx`, an NMI from ring 3 gives back another rbx.
azos_ktest::ktest_late! {
    fn x86_nmi_flood_spares_ring3() {
        use crate::entry::x86_64::trap::{ring3_isolated, NMIS_FROM_RING3, NMIS_IN_ENTRY};
        if !azos_percpu::cpu_online(1) {
            return azos_ktest::skip!("needs 2 CPUs (the sender and ring 3)");
        }
        setup((&raw const x86_ring3_flood_start) as usize, (&raw const x86_ring3_flood_end) as usize)?;
        FLOOD_SENT.store(0, Ordering::Release);
        FLOOD_OVER.store(0, Ordering::Release);
        let (from_ring3, in_entry) = (NMIS_FROM_RING3.load(Ordering::Acquire), NMIS_IN_ENTRY.load(Ordering::Acquire));
        let flooded = i8::from(azos_percpu::cpu_online(1));
        azos_sched::task_create_affinity("x86-flooded", user_task, TOUCH_PAGES, azos_sched::DEFAULT_PRIORITY, flooded);
        crate::ktest::wait("ring 3 made no round", || result(0) != 0 || result(4) != 0)?;
        azos_sched::task_create_affinity("x86-nmi-flood", flood_task, 0, azos_sched::DEFAULT_PRIORITY, azos_sched::place::boot());
        while FLOOD_OVER.load(Ordering::Acquire) == 0 {
            let sent = FLOOD_SENT.load(Ordering::Acquire);
            crate::ktest::wait("the sender stopped", || FLOOD_OVER.load(Ordering::Acquire) != 0 || FLOOD_SENT.load(Ordering::Acquire) != sent)?;
        }
        if result(4) == BAD {
            return Err("ring 3 found a register, its stack or its pid changed");
        }
        match FLOOD_OVER.load(Ordering::Acquire) {
            ALL_TAKEN => {}
            ONE_LOST => return Err("an NMI was not taken once: CPU 1 stopped, or another source sends them"),
            _ => return Err("ring 3 ended before the flood did"),
        }
        crate::ktest::wait("ring 3 did not end after the flood", || result(4) != 0)?;
        // CPU 1 still schedules.
        crate::ktest::probe("x86-after-flood", |_| {}, 0, azos_sched::DEFAULT_PRIORITY, 1)?;
        if result(4) != DONE {
            return Err("ring 3 found a register, its stack or its pid changed");
        }
        if result(7) == 0 || NMIS_FROM_RING3.load(Ordering::Acquire) == from_ring3 {
            return Err("no page fault, or no NMI in ring 3: the flood proved nothing");
        }
        if ring3_isolated() && NMIS_IN_ENTRY.load(Ordering::Acquire) == in_entry {
            return Err("no NMI landed in the entry code: the flood proved nothing of it");
        }
        Ok(())
    }
}
