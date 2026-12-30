// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A ring-3 task writes `f0`, so its `sstatus.FS` is Dirty, then calls `SYS_YIELD` with a marker in `a0`. The syscall
//! records the live FS it runs with. Canary `rv-fs-entry-canary` (both entries keep FS): not ok.

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use azos_arch::cpu::read_sstatus;
use azos_arch::trap::TrapFrame;
use azos_arch::user_fp::{SSTATUS_FS_DIRTY, SSTATUS_FS_MASK};
use azos_arch::{ArchPlatform, PagePerms};
use azos_mm::{addr, pmm, vmm};

const CODE_VA: usize = 0x4000_0000;
const STACK_TOP: usize = azos_sched::process::USER_STACK_TOP;
const MARK: u64 = 0x5eed_f00d_cafe_0001;
const NONE: usize = usize::MAX;

core::arch::global_asm!(
    ".pushsection .rodata.rv_ring3_fs, \"a\"",
    ".globl rv_ring3_fs_start",
    ".globl rv_ring3_fs_end",
    ".balign 4",
    "rv_ring3_fs_start:",
    ".option push",
    ".option arch, +d",
    "    li   t0, {mark}",
    "    fmv.d.x f0, t0",
    ".option pop",
    "    li   a0, {mark}",
    "    li   a7, {yield_}",
    "    li   t1, {yield_e}",
    "    jalr ra, 0(t1)",
    "    li   a0, 0",
    "    li   a7, {exit}",
    "    li   t1, {exit_e}",
    "    jalr ra, 0(t1)",
    "1:  j 1b",
    "rv_ring3_fs_end:",
    ".popsection",
    mark = const MARK,
    yield_ = const azos_abi::syscall_nr::SYS_YIELD, // trap-lint: ok
    exit = const azos_abi::syscall_nr::SYS_EXIT, // trap-lint: ok
    yield_e = const azos_abi::vdso::syscall_entry_at(azos_abi::vdso::VDSO_USER_BASE, azos_abi::syscall_nr::SYS_YIELD), // trap-lint: ok
    exit_e = const azos_abi::vdso::syscall_entry_at(azos_abi::vdso::VDSO_USER_BASE, azos_abi::syscall_nr::SYS_EXIT), // trap-lint: ok
);

unsafe extern "C" {
    static rv_ring3_fs_start: u8;
    static rv_ring3_fs_end: u8;
}

static ARMED: AtomicBool = AtomicBool::new(false);
static LIVE: AtomicUsize = AtomicUsize::new(NONE);
static USER_FS: AtomicUsize = AtomicUsize::new(NONE);
static ROOT: AtomicUsize = AtomicUsize::new(0);

/// Called by every native syscall: the marked one records the FS the kernel runs with and what the frame kept.
pub(crate) fn probe(frame: &TrapFrame) {
    if frame.regs[10] != MARK || frame.regs[17] != azos_abi::syscall_nr::SYS_YIELD || !ARMED.swap(false, Ordering::AcqRel) { // trap-lint: ok
        return;
    }
    USER_FS.store(frame.sstatus as usize & SSTATUS_FS_MASK as usize, Ordering::Release);
    LIVE.store(read_sstatus() & SSTATUS_FS_MASK as usize, Ordering::Release);
}

fn user_task(_: usize) {
    let root = ROOT.load(Ordering::Acquire);
    let word = azos_arch::ARCH.user_root_word(root, 0);
    let space = azos_mm::aspace::create(root);
    azos_sched::set_current_user_info(word as u64, space, 0);
    // SAFETY: `root` maps the code and stack pages USER and every kernel entry; this kernel task never returns to its kernel stack.
    unsafe { azos_sched::sret_to_user(CODE_VA, STACK_TOP, word, 0) }
}

fn setup() -> Result<(), &'static str> {
    let page = || pmm::alloc_page().map(|p| p.as_usize()).map_err(|_| "no frame");
    let (code, stack) = (page()?, page()?);
    let start = (&raw const rv_ring3_fs_start) as usize;
    let len = (&raw const rv_ring3_fs_end) as usize - start;
    // SAFETY: a fresh frame, mapped in the kernel's RAM map; the code block is `len` bytes of .rodata.
    unsafe { core::ptr::copy_nonoverlapping(start as *const u8, addr::phys_to_virt(code) as *mut u8, len) };
    azos_arch::ARCH.icache_sync_all();
    let root = vmm::create_pagetable().map_err(|_| "no page table")?;
    let vdso_code = azos_mm::vdso::code_page_phys();
    if vdso_code == 0
        || vmm::map(root, azos_mm::vdso::VDSO_CODE_VA, vdso_code, PagePerms::USER_RX).is_err()
        || vmm::map(root, CODE_VA, code, PagePerms::USER_RX).is_err()
        || vmm::map(root, STACK_TOP - azos_arch::PAGE_SIZE, stack, PagePerms::USER_RW).is_err()
    {
        return Err("could not map the user pages");
    }
    if vmm::kernel_entry_collision(root).is_some() {
        return Err("the hand-built table collides with a kernel entry");
    }
    vmm::copy_kernel_entries_to_user(root);
    ROOT.store(root, Ordering::Release);
    Ok(())
}

azos_ktest::ktest_late! {
    fn rv_syscall_clears_fs() {
        LIVE.store(NONE, Ordering::Release);
        USER_FS.store(NONE, Ordering::Release);
        setup()?;
        ARMED.store(true, Ordering::Release);
        azos_sched::task_create("rv-fs", user_task, 0, azos_sched::DEFAULT_PRIORITY);
        let seen = crate::ktest::wait("the ring-3 task never made the marked call", || LIVE.load(Ordering::Acquire) != NONE);
        ARMED.store(false, Ordering::Release);
        seen?;
        if USER_FS.load(Ordering::Acquire) != SSTATUS_FS_DIRTY as usize {
            return Err("the frame does not hold the Dirty FS ring 3 left");
        }
        match LIVE.load(Ordering::Acquire) {
            0 => Ok(()),
            _ => Err("a syscall from a task with FS Dirty ran with FS on"),
        }
    }
}
