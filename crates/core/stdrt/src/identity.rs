// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What `std::process::id` answers. In a file of its own so that only a program that names it lists the call.

use azos_abi::invoke as inv;
use azos_abi::vdso::VTP_DOMAIN_LABEL;
use core::sync::atomic::{AtomicU64, Ordering};

static LABEL: AtomicU64 = AtomicU64::new(0);

/// The label of this process's Domain: one number for all its threads, never given to another process before a reboot.
/// It is for a log or a file name; no call takes it. 0 when the page that holds it could not be mapped.
pub fn process_label() -> u64 {
    let known = LABEL.load(Ordering::Relaxed);
    if known != 0 {
        return known;
    }
    let (page, _) = crate::sys::invoke(inv::DOMAIN_SELF.to_word(), inv::DOMAIN_VDSO_MAP, [0; 4]);
    if page <= 0 {
        return 0;
    }
    // SAFETY: the kernel mapped this thread's page read-only at `page` and wrote the label before it answered.
    let label = unsafe { core::ptr::read_volatile((page as usize + VTP_DOMAIN_LABEL) as *const u64) };
    LABEL.store(label, Ordering::Relaxed);
    label
}
