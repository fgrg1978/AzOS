// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Per-process pointer-authentication keys (aarch64, Kconfig `A64_PAUTH_PROC_KEYS`). A fork child keeps its parent's keys: the copied stack holds return addresses the parent signed, and `autiasp` would fail under fresh keys. A thread shares its process's keys. Only `spawn` and `exec` draw fresh keys.
//! First entry and the return from `exec` do not pass through a switch-in after the keys are final, so the hand-off calls [`install_current`] on the hart that will `eret`. A preemption before `eret` is harmless: [`switch_in`] installs the same keys. Other ISAs have no keys and every call is empty.

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
mod imp {
    use crate::task::MAX_TASKS;
    use azos_arch::cpu::cfi::{self, KeyTable, KEY_BYTES};
    use azos_arch::Interrupts;

    static TABLE: KeyTable<MAX_TASKS> = KeyTable::new();

    #[inline(always)]
    fn active() -> bool {
        azos_limits::A64_PAUTH_PROC_KEYS && cfi::proc_keys_active()
    }

    /// Fresh keys for an image starting in `slot`, from the DRBG. An unseeded pool uses `cfi::derive_user_keys`.
    pub fn draw(slot: usize) {
        if !active() {
            return;
        }
        let mut buf = [0u8; KEY_BYTES];
        // The pool's spin lock does not mask interrupts. An interrupt that drew from the pool while this held it would spin on this hart for good.
        let saved = azos_arch::ARCH.disable_all();
        let seeded = azos_crypto::entropy::fill(&mut buf);
        azos_arch::ARCH.restore(saved);
        let keys = cfi::fresh_user_keys(seeded.then_some(&buf), cfi::kernel_key(), cfi::counter(), slot as u64);
        TABLE.draw(slot, &keys);
        // The random bytes are the keys: do not leave them on the stack.
        for b in buf.iter_mut() {
            // SAFETY: `b` is a valid, aligned, exclusive reference.
            unsafe { core::ptr::write_volatile(b, 0) };
        }
    }

    /// `child` runs the current task's address space (a fork's copy or a thread): its keys.
    pub fn inherit_from_current(child: usize) {
        if !active() {
            return;
        }
        match crate::scheduler::current_slot() {
            Some(parent) => {
                TABLE.inherit(child, parent);
            }
            None => TABLE.clear(child),
        }
    }

    /// Slot `slot` is a new task: it has no keys until an image gives it some.
    pub fn clear(slot: usize) {
        TABLE.clear(slot);
    }

    /// The current task is about to run on this hart. Interrupts are masked.
    pub fn switch_in() {
        if !active() {
            return;
        }
        if let Some(keys) = crate::scheduler::current_slot().and_then(|s| TABLE.get(s)) {
            cfi::load_user_keys(&keys);
        }
    }

    /// About to return to EL0 for the first time with keys it did not have at the last switch-in (a new image or a new child).
    pub fn install_current() {
        if !active() {
            return;
        }
        let saved = azos_arch::ARCH.disable_all();
        switch_in();
        azos_arch::ARCH.restore(saved);
    }
}

#[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
mod imp {
    #[inline(always)]
    pub fn draw(_slot: usize) {}
    #[inline(always)]
    pub fn inherit_from_current(_child: usize) {}
    #[inline(always)]
    pub fn clear(_slot: usize) {}
    #[inline(always)]
    pub fn switch_in() {}
    #[inline(always)]
    pub fn install_current() {}
}

pub use imp::*;
