// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Every invalidation that waits for other CPUs. Lockdep orders each as a wait (`lockdep::SHOOT`), so nothing else may call the ISA's (tools/lint/shootdown_lint.py).

use azos_arch::{ArchPlatform as _, ARCH};
use azos_arch_api::Mmu as _;
use azos_sync::lockdep::SHOOT;

/// The user range `[va, va + len)` of the table at `root`, then the wait for the kernel's copies still using the old leaf. Answers the CPUs interrupted.
#[cfg_attr(feature = "lockdep", track_caller)]
pub(crate) fn user(root: usize, va: usize, len: usize) -> usize {
    SHOOT.enter();
    let told = ARCH.tlb_shootdown(root, va, len);
    crate::uaccess::wait_readers();
    SHOOT.leave();
    told
}

/// [`user`] without the wait for the copies: no frame is freed after it.
#[cfg_attr(feature = "lockdep", track_caller)]
pub fn space(root: usize, va: usize, len: usize) -> usize {
    SHOOT.enter();
    let told = ARCH.tlb_shootdown(root, va, len);
    SHOOT.leave();
    told
}

/// The kernel page at `va`.
#[cfg_attr(feature = "lockdep", track_caller)]
pub fn kernel_page(va: usize) {
    SHOOT.enter();
    ARCH.flush_tlb_page_all(va);
    SHOOT.leave();
}

/// Every CPU's instruction fetch, after a write of code.
#[cfg_attr(feature = "lockdep", track_caller)]
pub fn code() {
    SHOOT.enter();
    ARCH.icache_sync_all();
    SHOOT.leave();
}

/// [`kernel_page`] with interrupts masked and a raw lock held: only where the ISA needs no answer from a masked CPU, so it is no wait. Elsewhere nothing is sent.
#[cfg(feature = "pt-protection-soft")]
pub(crate) fn kernel_page_masked(va: usize) {
    if ARCH.tlb_remote_flush_masked_ok() {
        ARCH.flush_tlb_page_all(va);
    }
}
