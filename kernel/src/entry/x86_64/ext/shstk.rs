// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The shadow stack of each ring-3 thread (Kconfig `X86_CET_USER_SHSTK`). A thread takes the lowest stack its process does not use
//! as it enters ring 3, and a page of it when a call first needs one, charged to its Domain. The pages stay with the address space.

use azos_arch::cpu::cfi;
use azos_arch::cpu::shstk::Stacks;
use azos_arch_api::{PagePerms, PAGE_SIZE};
use azos_mm::{pmm, vmm};
use azos_sync::SpinLock;

pub(crate) const STACKS: Stacks = Stacks {
    base: 0x3000_0000,
    bytes: azos_limits::X86_SHADOW_STACK_KB as usize * 1024,
    page: PAGE_SIZE,
    count: azos_limits::GROUP_THREADS_MAX as usize,
};
const _: () = assert!(STACKS.bytes % PAGE_SIZE == 0);
const _: () = assert!(STACKS.base >= azos_abi::foreign::RUNTIME_LIMIT && STACKS.end() <= azos_sched::process::LOCKED_ARENA_VA,
    "the shadow stacks fit between the runtime's window and the locked rows' region: lower X86_SHADOW_STACK_KB or GROUP_THREADS_MAX");

/// `guarded` on data that is read only and dirty is the shadow stack's form (`arch/x86_64/src/mmu.rs`).
const PAGE: PagePerms = PagePerms { write: false, accessed: true, dirty: true, guarded: true, ..PagePerms::USER_RW };

/// Whose stack `n` is, by task slot. A line of a thread that ended names a TID its slot no longer has.
#[derive(Clone, Copy)]
struct Line {
    tid: u32,
    root: usize,
    n: usize,
}
static LINES: SpinLock<[Line; azos_sched::MAX_TASKS]> = SpinLock::new([Line { tid: 0, root: 0, n: 0 }; azos_sched::MAX_TASKS]);

/// A stack for the current thread in the space `root`, with its first page: the SSP to start with. `None`: no stack, or no page.
pub(crate) fn take(root: usize) -> Option<u64> {
    let (me, tid) = azos_sched::current_task_slot()?;
    let n = {
        let mut lines = LINES.lock_irqsave();
        let used = |n: usize| {
            lines.iter().enumerate().any(|(i, l)| i != me && l.tid != 0 && l.root == root && l.n == n && azos_sched::tid_for_idx(i) == Some(l.tid))
        };
        let n = STACKS.free(used)?;
        *lines.get_mut(me)? = Line { tid, root, n };
        n
    };
    let top = STACKS.top(n);
    page_in(root, top - 8).then_some(top as u64)
}

/// A shadow-stack access of ring 3 faulted at `va`. `true`: the page is there now.
#[cold]
pub(crate) fn grow(va: u64) -> bool {
    let [word, ssp] = cfi::user_words();
    word & cfi::U_CET_SHSTK != 0
        && STACKS.grows(va as usize, ssp as usize)
        && azos_sched::current_aspace().is_some_and(|s| page_in(s.root(), va as usize))
}

fn page_in(root: usize, va: usize) -> bool {
    let va = va & !(PAGE_SIZE - 1);
    // A thread that ended left its pages, and a stack is handed on with them.
    if let Some(word) = vmm::running_leaf(root, va) {
        return azos_arch::mmu::is_shadow(word);
    }
    let Some((me, _)) = azos_sched::current_task_slot() else { return false };
    let key = azos_sched::scheduler::task_domain(me);
    if azos_sched::domain::charge(key, 1).is_none() {
        return false;
    }
    let mapped = pmm::alloc_page().is_ok_and(|frame| {
        let ok = vmm::map(root, va, frame.as_usize(), PAGE).is_ok();
        if !ok {
            pmm::free_page(frame);
        }
        ok
    });
    if !mapped {
        azos_sched::domain::discharge(key, 1);
        return false;
    }
    let tables = azos_sched::take_current_pt_build();
    if tables != 0 {
        azos_sched::domain::charge_unrefused(key, tables);
    }
    true
}
