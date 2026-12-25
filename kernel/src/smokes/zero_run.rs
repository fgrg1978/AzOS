// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a program's zeroed pages cost, on a real image with a 1 MiB buffer no file byte fills.
//!
//! Runtime canaries: `image-zeros-eager`, `image-zeros-lazy` and `image-zeros-uncharged` (the test each one breaks says so).

use azos_abi::exit_note::{ExitNote, FaultKind, LimitKind};
use azos_abi::invoke::{DOMAIN_MEMORY, DOMAIN_MEMORY_BYTES, DOMAIN_SELF, INVOKE_REGS, MEMORY_COMMITTED};
use azos_abi::syscall_nr::SYS_INVOKE;
use azos_arch::PAGE_SIZE;
use azos_arch_api::ArchPlatform;
use azos_ktest::skip;
use azos_mm::{access::Access, aspace::SpaceRef, pager, pmm, vmm};
use azos_sched::{idx_for_tid, process, scheduler, spawn};
use azos_sync::SpinLock;

type Verdict = Result<(), &'static str>;

const TEXT: usize = 0x20_0000;
const DATA: usize = 0x30_0000;
const BUFFER: usize = 1 << 20;
const PAGES: usize = BUFFER / PAGE_SIZE - 1;
/// The buffer's first whole page. Its 16-page block also holds the page with file bytes, so a touch here takes one frame.
const FIRST: usize = DATA + PAGE_SIZE;
const HEADERS: usize = 64 + 2 * 56;
const FILE: usize = HEADERS + 24 + 8;
/// Pages a launch records: the buffer and the vDSO data page, which is never charged.
const RECORDED: usize = PAGES + 1;
/// Frames such a program may take at launch: its two pages, its stack, the seed's and its tables.
const LAUNCH_FRAMES: usize = azos_limits::USER_STACK_SIZE_BYTES / PAGE_SIZE + 12;

fn image() -> [u8; FILE] {
    let mut elf = [0; FILE];
    elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
    elf[16..18].copy_from_slice(&2u16.to_le_bytes());
    elf[18..20].copy_from_slice(&<azos_arch::ArchImpl as ArchPlatform>::ELF_MACHINE.to_le_bytes());
    elf[24..32].copy_from_slice(&(TEXT as u64).to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&2u16.to_le_bytes());
    let segments = [(5u32, HEADERS, TEXT, 24, 24), (6, HEADERS + 24, DATA, 8, BUFFER)];
    for (ph, (flags, offset, at, filesz, memsz)) in elf[64..HEADERS].chunks_exact_mut(56).zip(segments) {
        ph[..4].copy_from_slice(&1u32.to_le_bytes());
        ph[4..8].copy_from_slice(&flags.to_le_bytes());
        for (word, v) in [(8, offset), (16, at), (32, filesz), (40, memsz), (48, PAGE_SIZE)] {
            ph[word..word + 8].copy_from_slice(&(v as u64).to_le_bytes());
        }
    }
    // The death at address 0 says whether the store to `FIRST` went through.
    let program = <azos_arch::ArchImpl as ArchPlatform>::store_then_fault(FIRST as u32);
    for (to, word) in elf[HEADERS..HEADERS + 24].chunks_exact_mut(4).zip(program) {
        to.copy_from_slice(&word.to_le_bytes());
    }
    elf[HEADERS + 24..].fill(0xa5);
    elf
}

fn launch(limit: u32, locked: bool) -> Result<spawn::SpawnPrepared, spawn::SpawnError> {
    let mem = process::MemSpec { limit, locked, row: 0, instances: 0, huge_mib: 0, kmem_kib: 0, ceiling: 0, partition: 0, wide_va: false };
    spawn::spawn_prepare(spawn::ElfImage::Bytes(&image()), azos_sched::filter::SyscallFilter::disabled(), "zero-run", None, mem,
        azos_abi::personality::PersonalityId::NATIVE, false, -1, false)
}

fn launched(locked: bool) -> Result<(spawn::SpawnPrepared, SpaceRef), &'static str> {
    let child = launch(0, locked).map_err(|_| "the program was not launched")?;
    match scheduler::task_aspace(child.tid()) {
        Some(space) => Ok((child, space)),
        None => Err("the program has no address space"),
    }
}

fn charged(tid: u32) -> usize {
    idx_for_tid(tid).map_or(0, |i| azos_sched::domain::used_limit(scheduler::task_domain(i)).0 as usize)
}

fn gone(tid: u32) -> Verdict {
    crate::ktest::wait("the program never ended", || idx_for_tid(tid).is_none())
}

fn end(child: spawn::SpawnPrepared) -> Verdict {
    let tid = child.tid();
    spawn::spawn_abort(child);
    gone(tid)?;
    let _ = scheduler::take_exit_note_for(azos_sched::current_task_tid(), tid);
    Ok(())
}

/// Lets the program run and returns how it ended.
fn run(child: spawn::SpawnPrepared) -> Result<i32, &'static str> {
    let tid = child.tid();
    if !spawn::spawn_release(child) {
        return Err("the program was not started");
    }
    gone(tid)?;
    scheduler::take_exit_note_for(azos_sched::current_task_tid(), tid).map(|n| n.1).map_err(|_| "the program left no exit note")
}

const DEMAND: bool = !pager::taken_whole(false, false);

// Canary `image-zeros-eager`: the buffer is taken at launch.
azos_ktest::ktest_late! {
    fn untouched_buffer_takes_few_frames() {
        if !DEMAND {
            return skip!("this build takes memory whole");
        }
        let (child, space) = launched(false)?;
        let (promised, taken) = pager::space_pages(space);
        let untouched = pager::untouched_pages(space);
        let frames = charged(child.tid()).saturating_sub(untouched);
        let mapped = pager::user_leaves(space, DATA, DATA + BUFFER);
        end(child)?;
        if (promised, taken, untouched) != (RECORDED, 0, PAGES) || mapped != 1 {
            return Err("the launch took a page of the buffer no byte of the file fills");
        }
        if frames > LAUNCH_FRAMES {
            return Err("the launch took more frames than the image, its stack and its tables");
        }
        Ok(())
    }
}

azos_ktest::ktest_late! {
    fn one_touch_takes_one_frame() {
        if !DEMAND {
            return skip!("this build takes memory whole");
        }
        let (child, space) = launched(false)?;
        let before = charged(child.tid());
        let touched = vmm::handle_user_fault(space, FIRST, Access::Write);
        let (_, taken) = pager::space_pages(space);
        let mapped = pager::user_leaves(space, DATA, DATA + BUFFER);
        let exec = matches!(vmm::user_page(space.root(), FIRST), vmm::UserPage::Leaf { exec: true });
        let grown = charged(child.tid()).saturating_sub(before);
        end(child)?;
        if touched != vmm::UserFault::Resolved || (taken, mapped) != (1, 2) {
            return Err("a touch of one page took another number of frames");
        }
        if exec {
            return Err("a page of zeros became executable");
        }
        // The page was paid for at launch: only a table can come with it.
        if grown > 1 { Err("a touch was charged again") } else { Ok(()) }
    }
}

// Canary `image-zeros-uncharged`: the row's ceiling does not see the buffer.
azos_ktest::ktest_late! {
    fn untouched_buffer_is_charged() {
        let (child, _) = launched(false)?;
        let all = charged(child.tid());
        end(child)?;
        if all <= PAGES {
            return Err("the program was not charged for the buffer it was promised");
        }
        match launch(PAGES as u32, false) {
            Err(spawn::SpawnError::OverBudget) => Ok(()),
            Err(_) => Err("the launch over its ceiling was refused for another reason"),
            Ok(child) => {
                end(child)?;
                Err("a program was promised more memory than its ceiling")
            }
        }
    }
}

// Canary `image-zeros-lazy`: pages are missing, so the program would fault after its launch.
azos_ktest::ktest_late! {
    fn locked_image_is_taken_whole() {
        let (child, space) = launched(true)?;
        let mapped = pager::user_leaves(space, DATA, DATA + BUFFER);
        let untouched = pager::untouched_pages(space);
        end(child)?;
        if (mapped, untouched) != (PAGES + 1, 0) {
            return Err("a locked program has pages left to its first touch");
        }
        Ok(())
    }
}

fn syscall_probe() -> Verdict {
    if process::exec_user(&image()) != 0 {
        return Err("exec refused");
    }
    let _ = process::take_current_task_exec_ctx().ok_or("missing exec hand-off")?;
    let space = azos_sched::current_aspace().ok_or("the exec left no address space")?;
    if DEMAND && pager::space_pages(space) != (RECORDED, 0) {
        return Err("the exec took the buffer");
    }
    let mut out = azos_syscall::SyscallOut::new();
    let rc = super::kcall::dispatch(SYS_INVOKE,
        [DOMAIN_SELF.to_word() as u64, INVOKE_REGS | u64::from(DOMAIN_MEMORY), FIRST as u64, DOMAIN_MEMORY_BYTES as u64, 0, 0], &mut out);
    let mut told = [0u8; 8];
    let read = azos_mm::uaccess::copy_in(space.root(), told.as_mut_ptr(), FIRST, told.len());
    if rc != DOMAIN_MEMORY_BYTES as i64 || !read || u64::from_le_bytes(told) & 1 << MEMORY_COMMITTED == 0 {
        return Err("a syscall did not write its answer into an untouched page");
    }
    if DEMAND && pager::space_pages(space) != (RECORDED, 1) {
        return Err("the answer took another number of frames");
    }
    Ok(())
}

azos_ktest::ktest_late! {
    fn syscall_writes_an_untouched_page() {
        static RESULT: SpinLock<Verdict> = SpinLock::new(Err("the probe did not report"));
        crate::ktest::probe("zero-run-call", |_| {
            let verdict = syscall_probe();
            *RESULT.lock() = verdict;
        }, 0, azos_sched::DEFAULT_PRIORITY, -1)?;
        *RESULT.lock()
    }
}

/// No single frame can be had while it lives.
struct NoFrames;

impl NoFrames {
    fn begin() -> Self {
        azos_chaos::arm(azos_chaos::Point::FrameAlloc, 1, 0);
        NoFrames
    }
}

impl Drop for NoFrames {
    fn drop(&mut self) {
        azos_chaos::disarm(azos_chaos::Point::FrameAlloc);
    }
}

azos_ktest::ktest_late! {
    fn dry_touch_ends_one_program() {
        if !DEMAND || !azos_chaos::ON {
            return skip!("needs demand memory and fault injection");
        }
        let (first, _) = launched(false)?;
        let (second, space) = launched(false)?;
        let dry = {
            let _none = NoFrames::begin();
            run(first)?
        };
        let intact = pager::space_pages(space) == (RECORDED, 0);
        let after = run(second)?;
        if dry != ExitNote::Limit(LimitKind::Pages).code() {
            return Err("a touch with no free frame did not end its program as a memory death");
        }
        if !intact || after != ExitNote::Faulted(FaultKind::Access).code() {
            return Err("a program that touched nothing then paid for it");
        }
        Ok(())
    }
}

/// Ticks of `ROUNDS` launches, the program's end left out.
fn launch_ticks(locked: bool) -> Result<u64, &'static str> {
    let mut ticks = 0;
    for _ in 0..ROUNDS {
        let from = azos_time::now();
        let (child, _) = launched(locked)?;
        ticks += azos_time::now().wrapping_sub(from);
        end(child)?;
    }
    Ok(ticks)
}

const ROUNDS: usize = 32;

azos_ktest::ktest_late! {
    fn lazy_launch_is_the_faster() {
        if !DEMAND {
            return skip!("this build takes memory whole");
        }
        let (lazy, whole) = (launch_ticks(false)?, launch_ticks(true)?);
        let us = |ticks: u64| azos_abi::time::ticks_to_ns(ticks, azos_time::TIMER_FREQ) / 1000 / ROUNDS as u64;
        azos_records::kprintln!("[KTEST] launch with a {} KiB zeroed buffer: {} us, taken whole {} us", BUFFER / 1024, us(lazy), us(whole));
        if lazy >= whole { Err("leaving the buffer to its first touch saves no launch time") } else { Ok(()) }
    }
}

azos_ktest::ktest_late! {
    fn exit_returns_every_frame() {
        // The machine's other tasks move the count by a few frames; one frame lost a launch moves it by `ROUNDS`.
        let once = || {
            let (child, space) = launched(false)?;
            let _ = vmm::handle_user_fault(space, FIRST, Access::Write);
            end(child)
        };
        once()?;
        let before = pmm::free_pages();
        for _ in 0..ROUNDS {
            once()?;
        }
        crate::ktest::wait("a launch and its end lose frames", || pmm::free_pages() + ROUNDS / 2 > before)
    }
}
