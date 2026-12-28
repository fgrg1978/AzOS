// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A program's stack: below its top page left to its touches, or taken whole for a locked or real-time program; charged at launch.
//!
//! Runtime canary `stack-whole` and build canary `mem-locked-canary` (the test each one breaks says so).

use azos_arch::PAGE_SIZE;
use azos_ktest::skip;
use azos_mm::{access::Access, aspace::SpaceRef, pager, vmm};
use azos_sched::{process, scheduler, spawn};

use super::zero_run::{charged, end, image};

fn launch(locked: bool, sched: Option<(u32, u8)>) -> Result<(spawn::SpawnPrepared, SpaceRef), &'static str> {
    let mem = process::MemSpec { limit: 0, locked, row: 0, instances: 0, huge_mib: 0, kmem_kib: 0, ceiling: 0, partition: 0, wide_va: false };
    let child = spawn::spawn_prepare(spawn::ElfImage::Bytes(&image()), azos_sched::filter::SyscallFilter::disabled(), "stack-demand",
        sched, mem, azos_abi::personality::PersonalityId::NATIVE, false, -1, false, azos_sched::row_gate::Seat::Own)
        .map_err(|_| "the program was not launched")?;
    match scheduler::task_aspace(child.tid()) {
        Some(space) => Ok((child, space)),
        None => Err("the program has no address space"),
    }
}

/// `(bottom, top)` of the stack the image asked for.
fn bounds(child: &spawn::SpawnPrepared) -> (usize, usize) {
    let (top, bytes) = child.ktest_stack();
    (top - bytes, top)
}

const ON_DEMAND: bool = pager::stack_on_demand(false, false);

// Canary `stack-whole`: the stack is taken at launch.
// covers: CONFIG_MM_STACK_ON_DEMAND test
azos_ktest::ktest_late! {
    fn fair_stack_waits_for_touches() {
        if !ON_DEMAND {
            return skip!("this build takes stacks whole");
        }
        let (child, space) = launch(false, None)?;
        let (lo, top) = bounds(&child);
        let mapped = pager::user_leaves(space, lo, top);
        let reserved = space.lazy_stack();
        let all = charged(child.tid());
        let touched = vmm::handle_user_fault(space, top - 2 * PAGE_SIZE, Access::Write);
        let grown = charged(child.tid()).saturating_sub(all);
        let after = pager::user_leaves(space, lo, top);
        let guard = vmm::handle_user_fault(space, lo - PAGE_SIZE, Access::Write);
        end(child)?;
        if mapped != 1 || reserved != (lo, top - PAGE_SIZE) {
            return Err("the launch took more of the stack than its top page");
        }
        if all < (top - lo) / PAGE_SIZE {
            return Err("the program was not charged for the stack it was promised");
        }
        if touched != vmm::UserFault::Resolved || after != 2 || grown > 1 {
            return Err("a touch of the stack took another number of pages, or was charged again");
        }
        if guard == vmm::UserFault::Resolved { Err("the page below the stack was mapped") } else { Ok(()) }
    }
}

// Canary `mem-locked-canary` (a build of its own): a locked or real-time program's stack waits for its touches.
azos_ktest::ktest_late! {
    fn locked_and_rt_stacks_whole() {
        let rt = (azos_sched::RT_PRIORITY_THRESHOLD - 1, azos_sched::class::SchedClass::SoftRT as u8);
        for (locked, sched) in [(true, None), (false, Some(rt))] {
            let (child, space) = launch(locked, sched)?;
            let (lo, top) = bounds(&child);
            let (mapped, reserved) = (pager::user_leaves(space, lo, top), space.lazy_stack());
            end(child)?;
            if mapped != (top - lo) / PAGE_SIZE || reserved != (0, 0) {
                return Err("a locked or real-time program has stack pages left to its first touch");
            }
        }
        Ok(())
    }
}

// Mutant: `make_stack_room` does not take the block's pages first, so the write is refused.
azos_ktest::ktest_late! {
    fn startup_block_takes_its_pages() {
        if !ON_DEMAND {
            return skip!("this build takes stacks whole");
        }
        let (mut child, space) = launch(false, None)?;
        let (lo, top) = bounds(&child);
        let max = 2 * PAGE_SIZE + 64;
        let written = child.write_startup(max, &mut |_: u64, buf: &mut [u8]| Some(buf.len()));
        let (sp, _, _) = child.ktest_start_args();
        let first = sp as usize & !(PAGE_SIZE - 1);
        let block = pager::user_leaves(space, first.max(lo), top);
        let below = first > lo && pager::user_leaves(space, first - PAGE_SIZE, first) != 0;
        end(child)?;
        if !written {
            return Err("a startup block was refused on a stack left to its touches");
        }
        if block != (top - first.max(lo)) / PAGE_SIZE {
            return Err("the block's pages were not all taken before it was written");
        }
        if below { Err("the block took a page below its own") } else { Ok(()) }
    }
}

// Mutant: `take_stack_whole` keeps its record and takes nothing.
azos_ktest::ktest_late! {
    fn rt_entry_takes_whole_stack() {
        if !ON_DEMAND {
            return skip!("this build takes stacks whole");
        }
        let (child, space) = launch(false, None)?;
        let (lo, top) = bounds(&child);
        let taken = pager::take_stack_whole(space).is_ok() && pager::take_stack_whole(space).is_ok();
        let (mapped, reserved) = (pager::user_leaves(space, lo, top), space.lazy_stack());
        end(child)?;
        if !taken || mapped != (top - lo) / PAGE_SIZE || reserved != (0, 0) {
            return Err("the stack was not taken whole for a real-time class");
        }
        Ok(())
    }
}
