// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel's own hold keeps the count above zero, so no task exit frees a frame another maps.

use azos_arch::{ArchPlatform as _, ARCH};
use azos_arch_api::{PagePerms, PAGE_SIZE};
use core::sync::atomic::{AtomicUsize, Ordering};
use crate::addr::phys_to_virt;
use crate::{cow_table, pmm, vmm};

pub const MAX_RUNS: usize = 4;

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
    if pages == 0 || !cfg!(feature = "sealed") {
        return None;
    }
    let slot = NEXT.fetch_add(1, Ordering::AcqRel);
    if slot >= MAX_RUNS {
        return None;
    }
    let pa = pmm::alloc_contiguous(pages).ok()?.as_usize();
    // SAFETY: a fresh run of `pages` zeroed frames, reached through the
    // kernel's map of RAM, published only by the stores below.
    fill(unsafe { core::slice::from_raw_parts_mut(phys_to_virt(pa) as *mut u8, pages * PAGE_SIZE) });
    if exec {
        if ARCH.icache_needs_dcache_clean() {
            // SAFETY: the run just written, through the kernel's alias of it.
            unsafe { ARCH.dcache_clean(phys_to_virt(pa), pages * PAGE_SIZE) };
        }
        ARCH.icache_sync_all();
    }
    PAGES[slot].store(pages, Ordering::Relaxed);
    BASE[slot].store(pa, Ordering::Release);
    Some(Run { pa, pages, exec })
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

/// On `None` the pages mapped so far stay. Teardown releases them.
pub fn map(run: Run, user_pt: usize, va: usize) -> Option<()> {
    let perms = if run.exec {
        PagePerms { accessed: true, ..PagePerms::USER_RX }
    } else {
        PagePerms { accessed: true, ..PagePerms::USER_RO }
    };
    for i in 0..run.pages {
        let pa = run.pa + i * PAGE_SIZE;
        cow_table::page_addref(pa).ok()?;
        if vmm::map(user_pt, va + i * PAGE_SIZE, pa, perms).is_err() {
            let _ = cow_table::page_decref(pa);
            return None;
        }
    }
    Some(())
}
