// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel's own hold keeps the count above zero, so no task exit frees a frame another maps.

use azos_arch_api::{PagePerms, PAGE_SIZE};
use core::sync::atomic::{AtomicUsize, Ordering};
use crate::held_frame::page_decref_kept;
use crate::{cow_table, pmm, vmm};

/// Two runs for each of the two system images, three for the Linux runtime and its vDSO.
pub const MAX_RUNS: usize = 7;

static BASE: [AtomicUsize; MAX_RUNS] = [const { AtomicUsize::new(0) }; MAX_RUNS];
static PAGES: [AtomicUsize; MAX_RUNS] = [const { AtomicUsize::new(0) }; MAX_RUNS];
static NEXT: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Run {
    pub pa: usize,
    pub pages: usize,
    pub exec: bool,
}

pub fn seal(bytes: &[u8], exec: bool) -> Option<Run> {
    seal_with(bytes.len().div_ceil(PAGE_SIZE), exec, |run| run[..bytes.len()].copy_from_slice(bytes))
}

/// `fill` runs before the run is published.
pub fn seal_with(pages: usize, exec: bool, fill: impl FnOnce(&mut [u8])) -> Option<Run> {
    draft(pages, exec, |run| {
        fill(run);
        true
    })?
    .seal()
}

/// Seal every draft of one image, or none: [`MAX_RUNS`] leaves room for all of them before the first is kept.
pub fn seal_all<const N: usize>(drafts: [Draft; N]) -> Option<[Run; N]> {
    let mut slot = NEXT.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| (n + N <= MAX_RUNS).then_some(n + N)).ok()?;
    Some(drafts.map(|draft| {
        slot += 1;
        draft.keep(slot - 1)
    }))
}

/// A run that is written and not sealed yet. Dropped, its frames are free again.
pub struct Draft {
    frames: pmm::NewFrames,
    pages: usize,
    exec: bool,
}

/// `None`: no memory for it, or `fill` refused.
pub fn draft(pages: usize, exec: bool, fill: impl FnOnce(&mut [u8]) -> bool) -> Option<Draft> {
    if pages == 0 || !cfg!(feature = "sealed") {
        return None;
    }
    let mut frames = pmm::NewFrames::zeroed(pages).ok()?;
    if !fill(frames.bytes()) {
        return None;
    }
    Some(Draft { frames, pages, exec })
}

impl Draft {
    /// The kernel keeps the frames for good. `None`: [`MAX_RUNS`] are sealed.
    pub fn seal(self) -> Option<Run> {
        seal_all([self]).map(|[run]| run)
    }

    /// In the slot [`seal_all`] took for it.
    fn keep(self, slot: usize) -> Run {
        if self.exec {
            self.frames.clean_code();
            crate::shoot::code();
        }
        let pa = self.frames.hand_over().as_usize();
        PAGES[slot].store(self.pages, Ordering::Relaxed);
        BASE[slot].store(pa, Ordering::Release);
        Run { pa, pages: self.pages, exec: self.exec }
    }
}

pub fn contains(phys: usize) -> bool {
    if !cfg!(feature = "sealed") {
        return false;
    }
    (0..MAX_RUNS).any(|i| {
        let base = BASE[i].load(Ordering::Acquire);
        base != 0 && phys >= base && phys < base + PAGES[i].load(Ordering::Relaxed) * PAGE_SIZE
    })
}

/// What a page of `run` grants. `guarded`: its text has landing pads and the CPU holds branches to them (`Mmu::guards_user_text`).
pub fn perms(run: &Run, guarded: bool) -> PagePerms {
    if run.exec {
        PagePerms { accessed: true, guarded, ..PagePerms::USER_RX }
    } else {
        PagePerms { accessed: true, ..PagePerms::USER_RO }
    }
}

/// On `None` the pages mapped so far stay. Teardown releases them.
pub fn map(run: Run, user_pt: usize, va: usize) -> Option<()> {
    map_with(run, user_pt, va, false)
}

/// [`map`], its text guarded as [`perms`] says.
pub fn map_with(run: Run, user_pt: usize, va: usize, guarded: bool) -> Option<()> {
    let perms = perms(&run, guarded);
    for i in 0..run.pages {
        let pa = run.pa + i * PAGE_SIZE;
        cow_table::page_addref(pa).ok()?;
        if vmm::map(user_pt, va + i * PAGE_SIZE, pa, perms).is_err() {
            // The run holds its frames for good.
            page_decref_kept(pa);
            return None;
        }
    }
    Some(())
}
